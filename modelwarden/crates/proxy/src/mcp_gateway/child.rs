//! MCP child-process supervision for Linux and macOS.
//!
//! Spawns the configured MCP stdio server with a minimal platform-specific
//! environment plus explicitly resolved configuration values. It does not
//! inherit the gateway's full environment. Explicit mappings may pass authorized
//! secrets. Stdout is the JSON-RPC channel; stderr is inherited so server
//! diagnostics reach the operator's terminal.
//!
//! Request/response demux: each outbound request registers a oneshot sender
//! keyed by the JSON-RPC id in a pending map; a background reader task
//! routes child responses to waiters and tolerates child notifications
//! (e.g. `notifications/cancelled`) and non-JSON garbage lines without
//! failing the session. `notifications/cancelled` is tolerated-not-demuxed:
//! cancellation decisions belong to the child.
//!
//! Lifecycle: `kill_on_drop` plus explicit [`McpChild::kill`] on client stdin
//! EOF. Linux keeps immediate-child cleanup. macOS bounds cleanup of an owned
//! process group and its reader task; detached descendants and controller death
//! remain outside that partial mechanism.

use std::sync::Arc;
use std::time::Duration;
use std::{
    collections::{BTreeMap, HashMap},
    io,
};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(not(target_os = "macos"))]
use tokio::process::Child;
use tokio::process::ChildStdin;
use tokio::sync::{Mutex, oneshot};

#[cfg(any(target_os = "macos", all(test, unix)))]
mod macos;
#[cfg(any(target_os = "macos", all(test, unix)))]
mod macos_session;

#[cfg(any(target_os = "macos", all(test, unix)))]
struct ReaderCancellation(Arc<std::sync::Mutex<HashMap<Value, oneshot::Sender<Value>>>>);

#[cfg(any(target_os = "macos", all(test, unix)))]
impl Drop for ReaderCancellation {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

/// Failure modes for a child round-trip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChildRequestError {
    /// The configured per-request timeout elapsed.
    Timeout,
    /// The child closed stdout / exited before answering.
    ChildClosed,
    /// The child's stdin is no longer writable (process gone).
    Transport(String),
}

impl std::fmt::Display for ChildRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => write!(f, "MCP server request timed out"),
            Self::ChildClosed => write!(f, "MCP server closed its output"),
            Self::Transport(error) => write!(f, "MCP server transport failure: {error}"),
        }
    }
}

/// A supervised MCP stdio child process.
#[derive(Debug)]
pub struct McpChild {
    stdin: Mutex<ChildStdin>,
    #[cfg(not(target_os = "macos"))]
    child: Mutex<Child>,
    #[cfg(target_os = "macos")]
    child: macos_session::ManagedSession,
    pending: Arc<std::sync::Mutex<HashMap<Value, oneshot::Sender<Value>>>>,
}

/// Build a minimal platform-specific child environment plus the explicit
/// config allowlist.
/// Nothing else is inherited — deliberately pure so it is unit-testable.
pub fn build_child_env(env_allowlist: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    if let Ok(path) = std::env::var("PATH") {
        env.insert("PATH".to_string(), path);
    }
    if let Ok(home) = std::env::var("HOME") {
        env.insert("HOME".to_string(), home);
    }
    for (key, value) in env_allowlist {
        if !key.trim().is_empty() {
            env.insert(key.clone(), value.clone());
        }
    }
    env
}

impl McpChild {
    /// Spawn the child with the minimal environment allowlist.
    pub fn spawn(
        command: &[String],
        env_allowlist: &BTreeMap<String, String>,
    ) -> std::io::Result<Self> {
        let Some(program) = command.first() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "MCP server command is empty",
            ));
        };
        #[cfg(target_os = "macos")]
        let mut child = macos::GroupChild::spawn(command, &build_child_env(env_allowlist))?;
        #[cfg(not(target_os = "macos"))]
        let mut child = {
            let mut cmd = tokio::process::Command::new(program);
            cmd.args(&command[1..]);
            cmd.env_clear();
            cmd.envs(build_child_env(env_allowlist));
            cmd.stdin(std::process::Stdio::piped());
            cmd.stdout(std::process::Stdio::piped());
            cmd.stderr(std::process::Stdio::inherit());
            cmd.kill_on_drop(true);
            cmd.spawn()?
        };

        #[cfg(target_os = "macos")]
        let _ = program;
        #[cfg(not(target_os = "macos"))]
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("child stdin unavailable"))?;
        #[cfg(target_os = "macos")]
        let stdin = child
            .take_stdin()
            .ok_or_else(|| std::io::Error::other("child stdin unavailable"))?;
        #[cfg(not(target_os = "macos"))]
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("child stdout unavailable"))?;
        #[cfg(target_os = "macos")]
        let stdout = child
            .take_stdout()
            .ok_or_else(|| std::io::Error::other("child stdout unavailable"))?;

        let pending: Arc<std::sync::Mutex<HashMap<Value, oneshot::Sender<Value>>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let reader_pending = pending.clone();
        // Construct before spawning so cancellation before the task's first
        // poll also wakes requests. An aborted future does not run the normal
        // EOF cleanup at the bottom of the reader loop.
        #[cfg(target_os = "macos")]
        let reader_cancellation = ReaderCancellation(reader_pending.clone());
        let reader = tokio::spawn(async move {
            #[cfg(target_os = "macos")]
            let _reader_cancellation = reader_cancellation;
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                match serde_json::from_str::<Value>(&line) {
                    Ok(value) => {
                        let id = value.get("id").filter(|id| !id.is_null()).cloned();
                        match id {
                            Some(id) => {
                                let sender =
                                    reader_pending.lock().expect("pending lock").remove(&id);
                                match sender {
                                    Some(sender) => {
                                        let _ = sender.send(value);
                                    }
                                    None => {
                                        tracing::debug!(
                                            ?id,
                                            "MCP child response without a pending request; dropped"
                                        );
                                    }
                                }
                            }
                            None => {
                                // Child notifications (e.g.
                                // notifications/cancelled) are tolerated,
                                // never demuxed.
                                tracing::debug!("MCP child notification tolerated");
                            }
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "MCP child emitted a non-JSON line; skipped");
                    }
                }
            }
            // Child stdout closed: wake every waiter with an error by
            // dropping the senders.
            reader_pending.lock().expect("pending lock").clear();
        });
        // Dropping a JoinHandle preserves the historical detached reader on
        // Linux. The Mac lifecycle owner retains and joins its reader.
        #[cfg(not(target_os = "macos"))]
        drop(reader);

        Ok(Self {
            stdin: Mutex::new(stdin),
            #[cfg(not(target_os = "macos"))]
            child: Mutex::new(child),
            #[cfg(target_os = "macos")]
            child: macos_session::ManagedSession::new(child, reader),
            pending,
        })
    }

    /// Send a JSON-RPC request to the child and await its response, bounded
    /// by `timeout`.
    pub async fn request(
        &self,
        id: Value,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ChildRequestError> {
        let (sender, receiver) = oneshot::channel();
        self.pending
            .lock()
            .expect("pending lock")
            .insert(id.clone(), sender);

        let line = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let write_result = async {
            let mut stdin = self.stdin.lock().await;
            stdin.write_all(line.to_string().as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            stdin.flush().await
        };
        if let Err(error) = write_result.await {
            self.pending.lock().expect("pending lock").remove(&id);
            return Err(ChildRequestError::Transport(error.to_string()));
        }

        match tokio::time::timeout(timeout, receiver).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_sender_dropped)) => Err(ChildRequestError::ChildClosed),
            Err(_elapsed) => {
                self.pending.lock().expect("pending lock").remove(&id);
                Err(ChildRequestError::Timeout)
            }
        }
    }

    /// Forward a client notification verbatim (fire and forget).
    pub async fn notify(&self, method: &str, params: Value) -> Result<(), ChildRequestError> {
        let line = json!({"jsonrpc": "2.0", "method": method, "params": params});
        let write_result = async {
            let mut stdin = self.stdin.lock().await;
            stdin.write_all(line.to_string().as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            stdin.flush().await
        };
        write_result
            .await
            .map_err(|error| ChildRequestError::Transport(error.to_string()))
    }

    /// Kill the child process (client disconnect / shutdown).
    ///
    /// macOS checks bounded managed-group/reader cleanup. Linux keeps its
    /// historical best-effort immediate-child cancellation behavior.
    pub async fn kill(&self) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            let result = self.child.cleanup().await;
            self.pending.lock().expect("pending lock").clear();
            result
        }
        #[cfg(not(target_os = "macos"))]
        {
            if let Ok(mut child) = self.child.try_lock() {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
            Ok(())
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn macos_reader_abort_before_first_poll_closes_pending_waiters() {
        let (sender, receiver) = oneshot::channel();
        let pending = Arc::new(std::sync::Mutex::new(HashMap::from([(json!(1), sender)])));
        let cancellation = ReaderCancellation(pending.clone());
        let reader = tokio::spawn(async move {
            let _cancellation = cancellation;
            std::future::pending::<()>().await;
        });
        reader.abort();
        assert!(reader.await.unwrap_err().is_cancelled());
        assert!(receiver.await.is_err());
        assert!(pending.lock().unwrap().is_empty());
    }

    #[test]
    fn env_allowlist_is_minimal_and_explicit() {
        let mut allowlist = BTreeMap::new();
        allowlist.insert("NODE_ENV".to_string(), "production".to_string());
        let env = build_child_env(&allowlist);
        // Only PATH, HOME, and the explicit allowlist may be present.
        for key in env.keys() {
            assert!(
                matches!(key.as_str(), "PATH" | "HOME" | "NODE_ENV"),
                "unexpected env key leaked to child: {key}"
            );
        }
        assert_eq!(env.get("NODE_ENV").map(String::as_str), Some("production"));
        assert!(env.contains_key("PATH"), "PATH must be provided");
    }

    #[test]
    fn empty_allowlist_leaves_only_path_home() {
        let env = build_child_env(&BTreeMap::new());
        assert!(
            env.keys()
                .all(|key| matches!(key.as_str(), "PATH" | "HOME"))
        );
    }

    #[test]
    fn blank_env_keys_are_rejected() {
        let mut allowlist = BTreeMap::new();
        allowlist.insert("  ".to_string(), "value".to_string());
        allowlist.insert("VALID".to_string(), "value".to_string());
        let env = build_child_env(&allowlist);
        assert!(!env.contains_key("  "));
        assert!(env.contains_key("VALID"));
    }

    #[tokio::test]
    async fn spawn_rejects_empty_command() {
        let error = McpChild::spawn(&[], &BTreeMap::new()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn request_times_out_per_configuration() {
        // `sleep` never speaks JSON-RPC; the request must time out.
        let child = McpChild::spawn(&["sleep".to_string(), "30".to_string()], &BTreeMap::new())
            .expect("spawn sleep");
        let error = child
            .request(
                json!(1),
                "tools/list",
                json!({}),
                Duration::from_millis(200),
            )
            .await
            .unwrap_err();
        assert_eq!(error, ChildRequestError::Timeout);
        child.kill().await.expect("MCP child cleanup");
    }

    #[tokio::test]
    async fn request_fails_when_child_exits_immediately() {
        let child = McpChild::spawn(&["true".to_string()], &BTreeMap::new()).expect("spawn true");
        let result = child
            .request(json!(1), "tools/list", json!({}), Duration::from_secs(5))
            .await;
        assert!(
            matches!(
                result,
                Err(ChildRequestError::ChildClosed | ChildRequestError::Transport(_))
            ),
            "expected child-closed/transport error, got {result:?}"
        );
        // An exited child still needs checked cleanup: on macOS a dropped
        // owner is retained and refuses every later launch in this process.
        child.kill().await.expect("MCP child cleanup");
    }

    #[tokio::test]
    async fn echo_child_round_trips_and_tolerates_notifications() {
        // `cat` echoes our JSON-RPC line back verbatim: a minimal compliant
        // "server". A notification write must also succeed.
        let child = McpChild::spawn(&["cat".to_string()], &BTreeMap::new()).expect("spawn cat");
        let response = child
            .request(
                json!("id-1"),
                "tools/list",
                json!({}),
                Duration::from_secs(5),
            )
            .await
            .expect("echo round trip");
        assert_eq!(response["id"], json!("id-1"));
        assert_eq!(response["method"], json!("tools/list"));
        child
            .notify("notifications/cancelled", json!({"requestId": 1}))
            .await
            .expect("notification passthrough");
        let second = child
            .request(json!(2), "tools/list", json!({}), Duration::from_secs(5))
            .await
            .expect("second round trip after notification");
        assert_eq!(second["id"], json!(2));
        child.kill().await.expect("MCP child cleanup");
    }

    #[tokio::test]
    async fn garbage_child_lines_are_tolerated() {
        // `sh -c` prints garbage to stdout, then echoes the request line.
        let script = "echo 'garbage line'; while IFS= read -r line; do echo \"$line\"; done";
        let child = McpChild::spawn(
            &["sh".to_string(), "-c".to_string(), script.to_string()],
            &BTreeMap::new(),
        )
        .expect("spawn sh");
        let response = child
            .request(json!(1), "tools/list", json!({}), Duration::from_secs(5))
            .await
            .expect("response despite garbage line");
        assert_eq!(response["id"], json!(1));
        child.kill().await.expect("MCP child cleanup");
    }
}
