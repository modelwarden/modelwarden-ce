use super::{Event, FailureKind};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

const CAPACITY: usize = 64;
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);
const STDERR_DEADLINE: Duration = Duration::from_millis(100);

/// One bounded worker owned by the stdio session. No IPC or disk wait occurs
/// on the request/response path. Unconfirmed delivery is explicit on stderr.
pub(crate) struct Reporter {
    sender: Option<mpsc::Sender<Event>>,
    task: JoinHandle<()>,
    dropped: Arc<AtomicUsize>,
    shutdown: Option<oneshot::Sender<()>>,
}

impl Reporter {
    pub(crate) fn new(path: PathBuf, persistence_allowed: bool) -> Self {
        let (sender, mut receiver) = mpsc::channel::<Event>(CAPACITY);
        let dropped = Arc::new(AtomicUsize::new(0));
        let worker_dropped = dropped.clone();
        let (shutdown, mut shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut closing = false;
            loop {
                let event = tokio::select! {
                    biased;
                    _ = &mut shutdown_rx, if !closing => {
                        receiver.close();
                        closing = true;
                        continue;
                    }
                    event = receiver.recv() => event,
                };
                let Some(event) = event else {
                    break;
                };
                let delivery = super::dispatch(&path, event, persistence_allowed).await;
                status(&format!(
                    "MCP runtime operation failed ({}). {}",
                    event.kind.label(),
                    delivery.description()
                ))
                .await;
                report_dropped(&worker_dropped).await;
            }
            report_dropped(&worker_dropped).await;
        });
        Self {
            sender: Some(sender),
            task,
            dropped,
            shutdown: Some(shutdown),
        }
    }

    pub(crate) fn record(&self, kind: FailureKind) {
        // Fixed category only; neither client/child values nor raw errors may
        // reach stderr or the cross-process diagnostic protocol through here.
        if self
            .sender
            .as_ref()
            .is_none_or(|sender| sender.try_send(Event::new(kind)).is_err())
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) async fn finish(mut self) {
        self.sender.take();
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        match tokio::time::timeout(SHUTDOWN_DEADLINE, &mut self.task).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                status(
                    "MCP diagnostic worker stopped unexpectedly; pending delivery is unconfirmed.",
                )
                .await
            }
            Err(_) => {
                self.task.abort();
                let _ = (&mut self.task).await;
                status(
                    "MCP diagnostic shutdown deadline reached; pending delivery is unconfirmed.",
                )
                .await;
            }
        }
        report_dropped(&self.dropped).await;
    }

    pub(crate) fn observer(
        &self,
    ) -> impl Fn(&mw_core::observability::ErrorReport) + Send + Sync + 'static {
        let sender = self.sender.clone();
        let dropped = self.dropped.clone();
        move |report| {
            if let Some(event) = super::pipeline_reports::event(report)
                && sender
                    .as_ref()
                    .is_none_or(|sender| sender.try_send(event).is_err())
            {
                dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

async fn report_dropped(dropped: &AtomicUsize) {
    let count = dropped.swap(0, Ordering::Relaxed);
    if count > 0 {
        status(&format!("MCP diagnostic queue unavailable or full; {count} failures were not submitted to dashboard Errors.")).await;
    }
}

async fn status(message: &str) {
    // Stderr may be a stalled pipe. The response path never writes to it;
    // shutdown never waits indefinitely for it. OS writes already admitted
    // by Tokio's blocking stdio adapter can finish after cancellation.
    let _ = write_status(&mut tokio::io::stderr(), message).await;
}

async fn write_status(writer: &mut (impl AsyncWrite + Unpin), message: &str) -> bool {
    tokio::time::timeout(STDERR_DEADLINE, async {
        writer.write_all(message.as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await
    })
    .await
    .is_ok_and(|result| result.is_ok())
}

impl Drop for Reporter {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FailureKind {
    fn label(self) -> &'static str {
        match self {
            Self::LaunchCredentials => "launch credentials",
            Self::WrapperCredentials => "wrapper credentials",
            Self::ChildSpawn => "child startup",
            Self::ChildTimeout => "child request timeout",
            Self::ChildClosed => "child output closed",
            Self::ChildTransport => "child request transport",
            Self::NotificationDelivery => "notification delivery",
            Self::ClientRead => "client input read",
            Self::ClientWrite => "client response write",
            Self::JudgeUnavailable => "required judge unavailable",
            Self::AuditPersistence => "audit persistence",
            Self::LogDrainConfiguration => "log drain configuration",
            Self::LogDrainDelivery => "log drain delivery",
            Self::PipelineFailure => "safety pipeline",
            Self::AllocationEnforcement => "allocation enforcement",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stalled_worker_keeps_submission_bounded_and_preserves_event_identity() {
        let (sender, mut receiver) = mpsc::channel(CAPACITY);
        let task = tokio::spawn(std::future::pending());
        let reporter = Reporter {
            sender: Some(sender),
            task,
            dropped: Arc::new(AtomicUsize::new(0)),
            shutdown: None,
        };
        for _ in 0..CAPACITY + 1 {
            reporter.record(FailureKind::ChildTimeout);
        }
        assert_eq!(receiver.len(), CAPACITY);
        assert_eq!(reporter.dropped.load(Ordering::Relaxed), 1);
        let first = receiver.try_recv().unwrap();
        let second = receiver.try_recv().unwrap();
        assert_ne!(first.id, second.id);
        assert!(first.timestamp_ms <= mw_core::observability::trace::current_unix_ms());
        assert!(matches!(first.kind, FailureKind::ChildTimeout));
        let task_abort = reporter.task.abort_handle();
        drop(reporter);
        tokio::task::yield_now().await;
        assert!(task_abort.is_finished());
    }

    #[tokio::test]
    async fn shutdown_bounds_an_unresponsive_delivery_and_joins_its_cancellation() {
        let (sender, _receiver) = mpsc::channel(CAPACITY);
        let task = tokio::spawn(std::future::pending());
        let abort = task.abort_handle();
        let reporter = Reporter {
            sender: Some(sender),
            task,
            dropped: Arc::new(AtomicUsize::new(0)),
            shutdown: None,
        };
        let started = std::time::Instant::now();
        tokio::time::timeout(
            SHUTDOWN_DEADLINE + Duration::from_secs(3),
            reporter.finish(),
        )
        .await
        .unwrap();
        assert!(started.elapsed() >= SHUTDOWN_DEADLINE);
        assert!(
            abort.is_finished(),
            "finish must observe the worker's terminal state"
        );
    }

    #[tokio::test]
    async fn stalled_stderr_does_not_extend_the_delivery_deadline() {
        let (mut writer, _unread) = tokio::io::duplex(1);
        assert!(
            !tokio::time::timeout(
                Duration::from_secs(1),
                write_status(&mut writer, "bounded diagnostic")
            )
            .await
            .unwrap()
        );
    }
}
