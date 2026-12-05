//! Cancellation-safe ownership of the partial macOS MCP group and reader.
//!
//! This closes ModelWarden's stdout reader explicitly; it does not infer that
//! every external writer or a descendant outside the managed group is gone.

use std::io;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use super::macos::GroupChild;

const CLEANUP_BUDGET: Duration = Duration::from_secs(3);
const READER_RESERVE: Duration = Duration::from_millis(50);

#[derive(Clone, Debug)]
struct Failure {
    kind: io::ErrorKind,
    message: String,
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: error.to_string(),
        }
    }
}

type CleanupReport = Result<(), Failure>;

#[derive(Debug)]
struct State {
    reader: Option<JoinHandle<()>>,
    process: GroupChild,
}

impl Drop for State {
    fn drop(&mut self) {
        if let Some(reader) = &self.reader {
            reader.abort();
        }
        // The process owner handles its own synchronous Drop custody. No
        // numeric process/group signal or competing wait is performed here.
    }
}

#[derive(Debug)]
struct Completion {
    receiver: watch::Receiver<Option<CleanupReport>>,
    deadline: Instant,
}

#[derive(Debug)]
pub(super) struct ManagedSession {
    state: Mutex<Option<State>>,
    completion: OnceLock<Completion>,
}

impl ManagedSession {
    pub(super) fn new(process: GroupChild, reader: JoinHandle<()>) -> Self {
        Self {
            state: Mutex::new(Some(State {
                reader: Some(reader),
                process,
            })),
            completion: OnceLock::new(),
        }
    }

    fn begin_cleanup(&self) -> Completion {
        let deadline = Instant::now() + CLEANUP_BUDGET;
        let (sender, receiver) = watch::channel(None);
        // This lock protects only a synchronous move. No process operation,
        // reader work or await holds it. OnceLock admits exactly one mover.
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        match state {
            Some(state) => {
                // The task owns all cleanup resources. A caller cancelling its
                // wait must not cancel cleanup or create another time budget.
                // Runtime shutdown still drops State/GroupChild explicitly.
                drop(tokio::spawn(async move {
                    let result = finish(state, deadline).await.map_err(Failure::from);
                    let _ = sender.send(Some(result));
                }));
            }
            None => {
                let _ = sender.send(Some(Err(Failure::from(io::Error::other(
                    "macOS MCP cleanup owner is unavailable",
                )))));
            }
        }
        Completion { receiver, deadline }
    }

    pub(super) async fn cleanup(&self) -> io::Result<()> {
        let completion = self.completion.get_or_init(|| self.begin_cleanup());
        let mut receiver = completion.receiver.clone();
        loop {
            if let Some(result) = receiver.borrow_and_update().clone() {
                return result.map_err(|error| io::Error::new(error.kind, error.message));
            }
            match timeout_at(completion.deadline, receiver.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    return Err(io::Error::other(
                        "macOS MCP cleanup task ended without a terminal result",
                    ));
                }
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "macOS MCP cleanup exceeded its original deadline",
                    ));
                }
            }
        }
    }
}

async fn finish(mut state: State, deadline: Instant) -> io::Result<()> {
    let process_result = state.process.cleanup(deadline - READER_RESERVE).await;
    let reader_result = match state.reader.as_mut() {
        Some(reader) => {
            // Closing our reader cancels response waiters at session shutdown;
            // EOF is not used as evidence about detached external processes.
            reader.abort();
            match timeout_at(deadline, reader).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) if error.is_cancelled() => Ok(()),
                Ok(Err(error)) => Err(io::Error::other(format!(
                    "macOS MCP stdout reader failed during cleanup: {error}"
                ))),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "macOS MCP stdout reader did not stop before the cleanup deadline",
                )),
            }
        }
        None => Ok(()),
    };
    match (process_result, reader_result) {
        (Ok(()), result) => result,
        (Err(primary), Ok(())) => Err(primary),
        (Err(primary), Err(reader)) => Err(io::Error::new(
            primary.kind(),
            format!("{primary}; reader cleanup also failed: {reader}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::oneshot;

    struct ReaderGuard(Arc<AtomicBool>);

    impl Drop for ReaderGuard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    async fn session() -> (Arc<ManagedSession>, Arc<AtomicBool>) {
        let process = GroupChild::spawn(
            &["/bin/sh".into(), "-c".into(), "exec /bin/sleep 30".into()],
            &BTreeMap::new(),
        )
        .expect("owned Unix process-group fixture");
        let stopped = Arc::new(AtomicBool::new(false));
        let reader_stopped = stopped.clone();
        let (started, ready) = oneshot::channel();
        let reader = tokio::spawn(async move {
            let _guard = ReaderGuard(reader_stopped);
            let _ = started.send(());
            std::future::pending::<()>().await;
        });
        ready.await.expect("reader fixture started");
        (Arc::new(ManagedSession::new(process, reader)), stopped)
    }

    #[tokio::test]
    async fn cancellation_of_waiter_does_not_cancel_owned_cleanup() {
        let (session, reader_stopped) = session().await;
        let waiter_session = session.clone();
        let waiter = tokio::spawn(async move { waiter_session.cleanup().await });
        timeout_at(Instant::now() + Duration::from_secs(1), async {
            while session.completion.get().is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cleanup started");
        let deadline = session.completion.get().unwrap().deadline;
        waiter.abort();
        let _ = waiter.await;
        session.cleanup().await.expect("shared cleanup completes");
        assert!(reader_stopped.load(Ordering::SeqCst));
        session.cleanup().await.expect("cached idempotent cleanup");
        assert_eq!(deadline, session.completion.get().unwrap().deadline);
    }

    #[tokio::test]
    async fn concurrent_cleanup_waiters_share_one_owner_and_deadline() {
        let (session, reader_stopped) = session().await;
        let (first, second) = tokio::join!(session.cleanup(), session.cleanup());
        first.expect("first cleanup caller");
        second.expect("second cleanup caller");
        assert!(reader_stopped.load(Ordering::SeqCst));
        assert!(session.state.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn reader_panic_is_reported_and_cached_after_process_cleanup() {
        let process = GroupChild::spawn(&["/bin/sleep".into(), "30".into()], &BTreeMap::new())
            .expect("owned Unix process-group fixture");
        let reader = tokio::spawn(async { panic!("intentional reader failure fixture") });
        timeout_at(Instant::now() + Duration::from_secs(1), async {
            while !reader.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reader reached injected failure");
        let session = ManagedSession::new(process, reader);
        let first = session.cleanup().await.unwrap_err();
        assert!(first.to_string().contains("stdout reader failed"));
        let second = session.cleanup().await.unwrap_err();
        assert_eq!(first.to_string(), second.to_string());
    }
}
