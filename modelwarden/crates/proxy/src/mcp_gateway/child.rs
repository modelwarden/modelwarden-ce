//! MCP child-process supervision.
//!
//! Spawns the configured MCP stdio server with a minimal platform-specific
//! environment plus explicitly resolved configuration values. It does not
//! inherit the gateway's full environment. Explicit mappings may pass authorized
//! secrets. Stdout is the JSON-RPC channel. Only ordinary stdio inherits
//! stderr. The offline child has no direct diagnostic channel to the host.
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
//! remain outside that partial mechanism. Windows assigns the child to a secured
//! kill-on-close Job Object before execution so cancellation contains descendants.

mod broker;
mod container;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use std::{
    collections::{BTreeMap, HashMap},
    io,
};

use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufReader};
#[cfg(not(target_os = "macos"))]
use tokio::process::Child;
use tokio::process::ChildStdin;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;

use super::framing::{
    BoundedLine, BoundedLineBuffer, max_mcp_line_bytes, method_not_found_response, ping_response,
    read_bounded_line_buffered,
};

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
#[cfg(windows)]
mod windows;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
mod isolated;

/// Default bounded write timeout for fire-and-forget client notifications.
pub const DEFAULT_NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);
/// Bounded timeout for writing `-32601` / `ping` replies to child-initiated requests.
const SERVER_REPLY_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// Capacity of the bounded child→gateway notification channel.
const CHILD_NOTIFICATION_CHANNEL_CAPACITY: usize = 128;
/// Capacity of the bounded gateway→child server-request reply queue.
const SERVER_REPLY_CHANNEL_CAPACITY: usize = 64;

/// A JSON-RPC notification emitted by the MCP child process (e.g.
/// `notifications/tools/list_changed`, `notifications/progress`).
#[derive(Debug, Clone, PartialEq)]
pub struct ChildNotification {
    pub method: String,
    pub params: Value,
}

/// Strict classification of one parsed JSON-RPC frame from child stdout.
#[derive(Debug, Clone, PartialEq)]
pub enum ChildInboundMessage {
    /// Genuine response to a gateway-initiated request (`method` MUST be
    /// absent, and either `result` or `error` MUST be present with a non-null `id`).
    Response { id: Value },
    /// Server-initiated JSON-RPC request (`method` present + non-null `id`).
    /// Never matches `pending` (prevents ID-collision hijacking).
    ServerRequest { id: Value, method: String },
    /// Server-initiated JSON-RPC notification (`method` present, no non-null `id`).
    Notification { method: String, params: Value },
    /// Unrecognized / malformed frame — safely ignored.
    Ignore,
}

/// Classify a parsed JSON value emitted on child stdout without ever letting
/// a server-initiated request hijack a pending `tools/call` response waiter.
pub fn classify_child_message(value: &Value) -> ChildInboundMessage {
    let Some(obj) = value.as_object() else {
        return ChildInboundMessage::Ignore;
    };
    let id = obj.get("id").filter(|id| !id.is_null()).cloned();
    if obj.get("method").is_none() && (obj.get("result").is_some() || obj.get("error").is_some()) {
        return match id {
            Some(id) => ChildInboundMessage::Response { id },
            None => ChildInboundMessage::Ignore,
        };
    }
    if let Some(method) = obj.get("method").and_then(Value::as_str) {
        return match id {
            Some(id) => ChildInboundMessage::ServerRequest {
                id,
                method: method.to_string(),
            },
            None => ChildInboundMessage::Notification {
                method: method.to_string(),
                params: obj.get("params").cloned().unwrap_or_else(|| json!({})),
            },
        };
    }
    ChildInboundMessage::Ignore
}

/// Preserved upstream HTTP `401 Unauthorized` / `403 Forbidden` challenge
/// from a remote MCP server (RFC 9728 / MCP OAuth). Never flattened into a
/// misleading HTTP `200` / opaque `-32603` error so clients can perform OAuth
/// token refresh or scope step-up cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteHttpAuthError {
    pub status: u16,
    /// Preserved `WWW-Authenticate` response header values (bounded and
    /// control-char stripped).
    pub www_authenticate: Vec<String>,
}

/// Failure modes for a child round-trip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChildRequestError {
    /// The configured per-request timeout elapsed.
    Timeout,
    /// The child closed stdout / exited before answering.
    ChildClosed,
    /// Upstream remote MCP HTTP `401`/`403` authentication/authorization
    /// challenge with preserved `WWW-Authenticate` header(s).
    HttpAuthChallenge(RemoteHttpAuthError),
    /// The child's stdin is no longer writable (process gone).
    Transport(String),
}

impl std::fmt::Display for ChildRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => write!(f, "MCP server request timed out"),
            Self::ChildClosed => write!(f, "MCP server closed its output"),
            Self::HttpAuthChallenge(auth) => {
                if auth.www_authenticate.is_empty() {
                    write!(f, "remote MCP server returned HTTP {}", auth.status)
                } else {
                    write!(
                        f,
                        "remote MCP server returned HTTP {} (WWW-Authenticate: {})",
                        auth.status,
                        auth.www_authenticate.join(", ")
                    )
                }
            }
            Self::Transport(error) => write!(f, "MCP server transport failure: {error}"),
        }
    }
}

/// A supervised MCP stdio child process.
#[derive(Debug)]
pub struct McpChild {
    stdin: Arc<Mutex<ChildStdin>>,
    #[cfg(not(target_os = "macos"))]
    child: Mutex<Child>,
    #[cfg(not(target_os = "macos"))]
    reader_task: std::sync::Mutex<Option<JoinHandle<()>>>,
    #[cfg(target_os = "macos")]
    child: macos_session::ManagedSession,
    reply_task: std::sync::Mutex<Option<JoinHandle<()>>>,
    // Dropping this job closes it with KILL_ON_JOB_CLOSE, which terminates
    // every descendant even if the immediate MCP process already exited.
    #[cfg(windows)]
    job: windows::JobObject,
    // Keep the no-follow executable/script and ancestor handles alive until
    // the interpreter process is gone. In particular, a .cmd script is only
    // opened by cmd.exe after its suspended initial thread resumes. This field
    // follows `job` so JobObject::drop establishes an empty job before these
    // path handles release.
    #[cfg(windows)]
    binding: windows::LaunchBinding,
    pending: Arc<std::sync::Mutex<HashMap<Value, oneshot::Sender<Value>>>>,
    tools_list_generation: Arc<AtomicU64>,
    notifications_rx: std::sync::Mutex<Option<mpsc::Receiver<ChildNotification>>>,
}

impl Drop for McpChild {
    fn drop(&mut self) {
        if let Some(handle) = self
            .reply_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            handle.abort();
        }
        #[cfg(not(target_os = "macos"))]
        if let Some(handle) = self
            .reader_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            handle.abort();
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        if let Ok(child) = self.child.try_lock()
            && let Some(pid) = child.id().and_then(|id| libc::pid_t::try_from(id).ok())
            && pid > 0
            && pid != unsafe { libc::getpid() }
        {
            // Best-effort process-group termination on synchronous drop while
            // the leader PID/PGID is still unreaped and reserved.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
}

/// Build a minimal platform-specific child environment plus the explicit
/// config allowlist.
/// Nothing else is inherited — deliberately pure so it is unit-testable.
pub fn build_child_env(env_allowlist: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    #[cfg(windows)]
    return windows::build_child_env(env_allowlist);

    #[cfg(not(windows))]
    {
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
}

impl McpChild {
    /// Spawn the child with the minimal environment allowlist.
    pub fn spawn(
        command: &[String],
        env_allowlist: &BTreeMap<String, String>,
    ) -> std::io::Result<Self> {
        Self::spawn_configured(command, env_allowlist, None)
    }

    /// An empty file map still requests isolation. Neither passthrough mode
    /// nor a startup error may downgrade an isolated server to plain stdio.
    pub(super) fn spawn_configured(
        command: &[String],
        env_allowlist: &BTreeMap<String, String>,
        isolated: Option<&mw_core::config::McpServerConfig>,
    ) -> std::io::Result<Self> {
        use mw_core::config::McpServerTransport;
        if isolated.is_some_and(|s| !s.validate_launch().is_empty()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let container = isolated
            .filter(|s| s.transport == McpServerTransport::ContainerStdio)
            .map(|s| container::Launch::prepare(s, command, env_allowlist))
            .transpose()?;
        let isolated_files = isolated
            .filter(|s| s.transport == McpServerTransport::IsolatedStdio)
            .map(|s| &s.read_only_files);
        if isolated.is_some() && isolated_files.is_none() && container.is_none() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut broker = isolated
            .filter(|s| !s.https_origins.is_empty())
            .map(|s| broker::Broker::new(&s.https_origins));
        let empty_environment = BTreeMap::new();
        let (command, env_allowlist) = match container.as_ref() {
            Some(guest) => (guest.args.as_slice(), &empty_environment),
            None => (command, env_allowlist),
        };
        let Some(program) = command.first() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "MCP server command is empty",
            ));
        };
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "aarch64", target_arch = "x86_64")
        )))]
        if isolated_files.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "isolated_stdio requires Linux x86_64 or aarch64",
            ));
        }
        #[cfg(windows)]
        let (mut child, job, binding) = windows::spawn(command, env_allowlist)?;
        #[cfg(target_os = "macos")]
        let mut child = macos::GroupChild::spawn(command, &build_child_env(env_allowlist))?;
        #[cfg(not(any(windows, target_os = "macos")))]
        let mut child = {
            let mut cmd = if let Some(files) = isolated_files {
                #[cfg(all(
                    target_os = "linux",
                    any(target_arch = "aarch64", target_arch = "x86_64")
                ))]
                {
                    isolated::command(command, env_allowlist, files)?
                }
                #[cfg(not(all(
                    target_os = "linux",
                    any(target_arch = "aarch64", target_arch = "x86_64")
                )))]
                {
                    let _ = files;
                    return Err(io::ErrorKind::Unsupported.into());
                }
            } else {
                let mut cmd = tokio::process::Command::new(program);
                cmd.args(&command[1..]);
                cmd.env_clear();
                cmd.envs(build_child_env(env_allowlist));
                cmd.stderr(std::process::Stdio::inherit());
                cmd
            };
            cmd.stdin(std::process::Stdio::piped());
            cmd.stdout(std::process::Stdio::piped());
            cmd.kill_on_drop(true);
            #[cfg(unix)]
            cmd.process_group(0);
            #[cfg(target_os = "linux")]
            {
                let parent_pid = unsafe { libc::getpid() };
                // SAFETY: only async-signal-safe syscalls (`prctl`, `getppid`,
                // `raise`) execute inside `pre_exec` between `fork` and `exec`.
                unsafe {
                    cmd.pre_exec(move || {
                        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                            return Err(io::Error::last_os_error());
                        }
                        if libc::getppid() != parent_pid {
                            libc::raise(libc::SIGTERM);
                        }
                        Ok(())
                    });
                }
            }
            cmd.spawn()?
        };

        #[cfg(any(windows, target_os = "macos"))]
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

        let stdin = Arc::new(Mutex::new(stdin));
        if let Some(guest) = container {
            // Reserve stdin before publishing McpChild. Do not interleave any
            // protocol packet with the guest's private setup frame.
            let mut writer = stdin
                .clone()
                .try_lock_owned()
                .map_err(|_| io::ErrorKind::WouldBlock)?;
            tokio::spawn(async move {
                if !matches!(
                    tokio::time::timeout(
                        SERVER_REPLY_WRITE_TIMEOUT,
                        writer.write_all(&guest.frame)
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    let _ = writer.shutdown().await;
                }
            });
        }
        let pending: Arc<std::sync::Mutex<HashMap<Value, oneshot::Sender<Value>>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let tools_list_generation = Arc::new(AtomicU64::new(0));
        let (notif_tx, notif_rx) =
            mpsc::channel::<ChildNotification>(CHILD_NOTIFICATION_CHANNEL_CAPACITY);
        let (reply_tx, mut reply_rx) = mpsc::channel::<Value>(SERVER_REPLY_CHANNEL_CAPACITY);

        let reply_stdin = stdin.clone();
        let reply_task = tokio::spawn(async move {
            while let Some(reply) = reply_rx.recv().await {
                let mut payload = reply.to_string();
                payload.push('\n');
                let write_fut = async {
                    let mut guard = reply_stdin.lock().await;
                    guard.write_all(payload.as_bytes()).await?;
                    guard.flush().await
                };
                match tokio::time::timeout(SERVER_REPLY_WRITE_TIMEOUT, write_fut).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        tracing::debug!(
                            %error,
                            "MCP child stdin closed while replying to server request"
                        );
                        break;
                    }
                    Err(_elapsed) => {
                        tracing::warn!(
                            "MCP child stdin write timed out while replying to server request"
                        );
                    }
                }
            }
        });

        let reader_pending = pending.clone();
        let reader_gen = tools_list_generation.clone();
        // Construct before spawning so cancellation before the task's first
        // poll also wakes requests. An aborted future does not run the normal
        // EOF cleanup at the bottom of the reader loop.
        #[cfg(target_os = "macos")]
        let reader_cancellation = ReaderCancellation(reader_pending.clone());
        let reader = tokio::spawn(async move {
            #[cfg(target_os = "macos")]
            let _reader_cancellation = reader_cancellation;
            let mut reader = BufReader::new(stdout);
            let mut line_buf = BoundedLineBuffer::new();
            loop {
                match read_bounded_line_buffered(&mut reader, &mut line_buf, max_mcp_line_bytes())
                    .await
                {
                    Ok(BoundedLine::Eof) => break,
                    Ok(BoundedLine::TooLong { discarded_bytes }) => {
                        tracing::warn!(
                            limit = max_mcp_line_bytes(),
                            discarded_bytes,
                            "MCP child emitted oversized line (> max_mcp_line_bytes); skipped"
                        );
                        continue;
                    }
                    Ok(BoundedLine::InvalidUtf8) => {
                        tracing::warn!("MCP child emitted non-UTF-8 bytes; skipped");
                        continue;
                    }
                    Ok(BoundedLine::Line(line)) => {
                        if line.trim().is_empty() {
                            continue;
                        }
                        match serde_json::from_str::<Value>(&line) {
                            Ok(value) => match classify_child_message(&value) {
                                ChildInboundMessage::Response { id } => {
                                    let sender = reader_pending
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .remove(&id);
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
                                ChildInboundMessage::ServerRequest { id, method } => {
                                    if method == broker::METHOD
                                        && let Some(broker) = broker.as_mut()
                                    {
                                        broker.submit(id, &value["params"], &reply_tx);
                                        continue;
                                    }
                                    tracing::debug!(
                                        ?id,
                                        %method,
                                        "MCP child emitted server-initiated request; replying without matching pending"
                                    );
                                    let reply = if method == "ping" {
                                        ping_response(&id)
                                    } else {
                                        method_not_found_response(&id, &method)
                                    };
                                    if reply_tx.try_send(reply).is_err() {
                                        tracing::warn!(
                                            %method,
                                            "MCP child server-request reply queue full or closed; dropped reply"
                                        );
                                    }
                                }
                                ChildInboundMessage::Notification { method, params } => {
                                    if method == "notifications/tools/list_changed" {
                                        reader_gen.fetch_add(1, Ordering::SeqCst);
                                    }
                                    let _ = notif_tx.try_send(ChildNotification { method, params });
                                }
                                ChildInboundMessage::Ignore => {
                                    tracing::debug!("MCP child frame ignored");
                                }
                            },
                            Err(error) => {
                                tracing::warn!(
                                    %error,
                                    "MCP child emitted a non-JSON line; skipped"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::debug!(%error, "MCP child stdout read failed; closing reader");
                        break;
                    }
                }
            }
            // Child stdout closed: wake every waiter with an error by
            // dropping the senders.
            reader_pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        });

        Ok(Self {
            stdin,
            #[cfg(not(target_os = "macos"))]
            child: Mutex::new(child),
            #[cfg(not(target_os = "macos"))]
            reader_task: std::sync::Mutex::new(Some(reader)),
            #[cfg(target_os = "macos")]
            child: macos_session::ManagedSession::new(child, reader),
            reply_task: std::sync::Mutex::new(Some(reply_task)),
            #[cfg(windows)]
            job,
            #[cfg(windows)]
            binding,
            pending,
            tools_list_generation,
            notifications_rx: std::sync::Mutex::new(Some(notif_rx)),
        })
    }

    /// Monotonically incremented whenever the child emits
    /// `notifications/tools/list_changed`.
    pub fn tools_list_generation(&self) -> u64 {
        self.tools_list_generation.load(Ordering::SeqCst)
    }

    /// Take the bounded receiver for child-emitted JSON-RPC notifications.
    pub fn take_notifications_rx(&self) -> Option<mpsc::Receiver<ChildNotification>> {
        self.notifications_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Send a JSON-RPC request to the child and await its response, bounded
    /// by `timeout` across BOTH stdin write and stdout response wait.
    pub async fn request(
        &self,
        id: Value,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ChildRequestError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let (sender, receiver) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), sender);

        let mut payload =
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string();
        payload.push('\n');
        let write_result = async {
            let mut stdin = self.stdin.lock().await;
            stdin.write_all(payload.as_bytes()).await?;
            stdin.flush().await
        };
        match tokio::time::timeout_at(deadline, write_result).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                self.pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&id);
                return Err(ChildRequestError::Transport(error.to_string()));
            }
            Err(_elapsed) => {
                self.pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&id);
                return Err(ChildRequestError::Timeout);
            }
        }

        match tokio::time::timeout_at(deadline, receiver).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_sender_dropped)) => Err(ChildRequestError::ChildClosed),
            Err(_elapsed) => {
                self.pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&id);
                Err(ChildRequestError::Timeout)
            }
        }
    }

    /// Forward a client notification verbatim (fire and forget, bounded by
    /// [`DEFAULT_NOTIFY_TIMEOUT`]).
    pub async fn notify(&self, method: &str, params: Value) -> Result<(), ChildRequestError> {
        self.notify_with_timeout(method, params, DEFAULT_NOTIFY_TIMEOUT)
            .await
    }

    /// Forward a client notification with an explicit write timeout.
    pub async fn notify_with_timeout(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<(), ChildRequestError> {
        let mut payload = json!({"jsonrpc": "2.0", "method": method, "params": params}).to_string();
        payload.push('\n');
        let write_result = async {
            let mut stdin = self.stdin.lock().await;
            stdin.write_all(payload.as_bytes()).await?;
            stdin.flush().await
        };
        match tokio::time::timeout(timeout, write_result).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(ChildRequestError::Transport(error.to_string())),
            Err(_elapsed) => Err(ChildRequestError::Timeout),
        }
    }

    /// Kill the child process (client disconnect / shutdown).
    ///
    /// Windows reports the checked Job Object/reap postcondition to the
    /// caller. macOS checks bounded managed-group/reader cleanup. Linux/Unix
    /// signals the child's process group (`-pgid`) while unreaped and reaps
    /// the direct child without skipping on lock contention.
    pub async fn kill(&self) -> io::Result<()> {
        if let Some(handle) = self
            .reply_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            handle.abort();
        }
        #[cfg(windows)]
        {
            if let Some(handle) = self
                .reader_task
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                handle.abort();
            }
            // Windows cancellation must not silently skip a checked job/reap
            // postcondition when another task briefly owns the mutex.
            let mut child = self.child.lock().await;
            // The binding is intentionally retained through this call;
            // cmd.exe may still be opening its script while cancellation
            // races process exit.
            let _ = &self.binding;
            let result = windows::kill(&self.job, &mut child).await;
            self.pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            result
        }
        #[cfg(target_os = "macos")]
        {
            let result = self.child.cleanup().await;
            self.pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            result
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            if let Some(handle) = self
                .reader_task
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                handle.abort();
            }
            let mut child = self.child.lock().await;
            #[cfg(unix)]
            if let Some(pid) = child.id().and_then(|id| libc::pid_t::try_from(id).ok())
                && pid > 0
                && pid != unsafe { libc::getpid() }
            {
                // Target the entire managed process group (child + npx/uvx
                // descendants) while the leader PID/PGID is still reserved.
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
            }
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            self.pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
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
        // Minimal compliant JSON-RPC responder that echoes `method` inside `result`.
        let script = r#"
import json, sys
for raw in sys.stdin:
    msg = json.loads(raw)
    if "id" in msg and msg["id"] is not None:
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"echoed": msg.get("method")}}), flush=True)
"#;
        let child = McpChild::spawn(
            &[
                "python3".to_string(),
                "-u".to_string(),
                "-c".to_string(),
                script.to_string(),
            ],
            &BTreeMap::new(),
        )
        .expect("spawn python3 json-rpc responder");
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
        assert_eq!(response["result"]["echoed"], json!("tools/list"));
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
        // Child prints non-JSON garbage AND invalid UTF-8 bytes before answering.
        let script = r#"
import json, sys
sys.stdout.buffer.write(b"garbage line\n")
sys.stdout.buffer.write(b"\xff\xfeinvalid-utf8\n")
sys.stdout.buffer.flush()
for raw in sys.stdin:
    msg = json.loads(raw)
    if "id" in msg and msg["id"] is not None:
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"ok": True}}), flush=True)
"#;
        let child = McpChild::spawn(
            &[
                "python3".to_string(),
                "-u".to_string(),
                "-c".to_string(),
                script.to_string(),
            ],
            &BTreeMap::new(),
        )
        .expect("spawn python3");
        let response = child
            .request(json!(1), "tools/list", json!({}), Duration::from_secs(5))
            .await
            .expect("response despite garbage and invalid UTF-8 lines");
        assert_eq!(response["id"], json!(1));
        assert_eq!(response["result"]["ok"], json!(true));
        child.kill().await.expect("MCP child cleanup");
    }

    #[tokio::test]
    async fn server_initiated_request_with_colliding_id_cannot_hijack_pending_call() {
        // Child receives request id=1, emits a server-initiated request with the
        // SAME id=1 (`roots/list`), waits for our -32601 reply on stdin, and only
        // then returns the genuine response with id=1 carrying the received reply.
        let script = r#"
import json, sys
req = json.loads(sys.stdin.readline())
req_id = req["id"]
# Send colliding server-initiated request with identical id
print(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": "roots/list", "params": {}}), flush=True)
# Read the gateway's -32601 error reply to our server-initiated request
reply = json.loads(sys.stdin.readline())
# Also emit a notification before the real result
print(json.dumps({"jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": {}}), flush=True)
# Now send the real response for req_id
print(json.dumps({
    "jsonrpc": "2.0",
    "id": req_id,
    "result": {
        "content": [{"type": "text", "text": "real-result"}],
        "server_request_reply_code": reply.get("error", {}).get("code"),
    }
}), flush=True)
"#;
        let child = McpChild::spawn(
            &[
                "python3".to_string(),
                "-u".to_string(),
                "-c".to_string(),
                script.to_string(),
            ],
            &BTreeMap::new(),
        )
        .expect("spawn colliding responder");
        let mut notifs = child
            .take_notifications_rx()
            .expect("take child notifications receiver");
        assert_eq!(child.tools_list_generation(), 0);
        let response = child
            .request(
                json!(1),
                "tools/call",
                json!({"name": "demo", "arguments": {}}),
                Duration::from_secs(5),
            )
            .await
            .expect("real response must not be hijacked by colliding server request");
        assert_eq!(response["id"], json!(1));
        assert_eq!(
            response["result"]["content"][0]["text"],
            json!("real-result")
        );
        assert_eq!(
            response["result"]["server_request_reply_code"],
            json!(-32601)
        );
        assert_eq!(child.tools_list_generation(), 1);
        let notif = tokio::time::timeout(Duration::from_secs(2), notifs.recv())
            .await
            .expect("notification timeout")
            .expect("notification present");
        assert_eq!(notif.method, "notifications/tools/list_changed");
        child.kill().await.expect("MCP child cleanup");
    }

    #[tokio::test]
    async fn full_stdin_pipe_write_times_out_instead_of_deadlocking() {
        // `sleep 30` never reads stdin; pushing >256 KiB fills the OS pipe buffer.
        let child = McpChild::spawn(&["sleep".to_string(), "30".to_string()], &BTreeMap::new())
            .expect("spawn sleep");
        let huge = "A".repeat(2 * 1024 * 1024);
        let err = child
            .notify_with_timeout(
                "notifications/cancelled",
                json!({"blob": huge}),
                Duration::from_millis(150),
            )
            .await
            .unwrap_err();
        assert_eq!(err, ChildRequestError::Timeout);
        child.kill().await.expect("MCP child cleanup");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_kill_terminates_process_group_grandchild() {
        // Spawn a shell that spawns a background sleep grandchild and reports its PID.
        let script = r#"
import json, subprocess, sys
grandchild = subprocess.Popen(["sleep", "60"])
for raw in sys.stdin:
    msg = json.loads(raw)
    if "id" in msg and msg["id"] is not None:
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"grandchild_pid": grandchild.pid}}), flush=True)
        break
grandchild.wait()
"#;
        let child = McpChild::spawn(
            &[
                "python3".to_string(),
                "-u".to_string(),
                "-c".to_string(),
                script.to_string(),
            ],
            &BTreeMap::new(),
        )
        .expect("spawn grandchild fixture");
        let response = child
            .request(json!(1), "ping", json!({}), Duration::from_secs(5))
            .await
            .expect("read grandchild pid");
        let gpid = response["result"]["grandchild_pid"]
            .as_i64()
            .expect("grandchild pid") as libc::pid_t;
        assert!(gpid > 0);
        // Grandchild is alive before kill.
        assert_eq!(unsafe { libc::kill(gpid, 0) }, 0);
        child.kill().await.expect("kill process group");
        // Wait briefly for kernel to tear down the killed grandchild.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut gone = false;
        while tokio::time::Instant::now() < deadline {
            if unsafe { libc::kill(gpid, 0) } != 0
                && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(gone, "grandchild pid {gpid} survived McpChild::kill()");
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_script(name: &str) -> (tempfile::TempDir, PathBuf) {
        let container = tempfile::Builder::new()
            .prefix("modelwarden-mcp-retained-")
            .tempdir()
            .expect("create owned script parent outside shared TEMP rename targets");
        let script = container.path().join(format!("modelwarden mcp {name}.cmd"));
        (container, script)
    }

    #[tokio::test]
    async fn cmd_binding_retains_script_handles_until_child_drop() {
        let (_fixture, script) = temp_script("retained");
        let moved = script.with_extension("moved.cmd");
        let _ = std::fs::remove_file(&script);
        let _ = std::fs::remove_file(&moved);
        std::fs::write(&script, b"@echo off\r\nexit /b 0\r\n").expect("write .cmd fixture");

        let command = vec![script.to_string_lossy().into_owned()];
        let child = McpChild::spawn(&command, &BTreeMap::new()).expect("spawn .cmd fixture");
        {
            let mut process = child.child.lock().await;
            tokio::time::timeout(super::windows::JOB_WAIT_DEADLINE, process.wait())
                .await
                .expect("cmd.exe wait exceeded bounded test deadline")
                .expect("reap cmd.exe before rename");
        }

        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&script)
                .is_err(),
            "retained script leaf must block writes after cmd.exe is reaped"
        );
        assert!(
            std::fs::rename(&script, &moved).is_err(),
            "retained binding must block replacement after cmd.exe is reaped"
        );

        drop(child);
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&script)
                .expect("script leaf write pin released after McpChild drop"),
        );
        std::fs::rename(&script, &moved).expect("script handle released after McpChild drop");
        std::fs::remove_file(moved).expect("remove .cmd fixture");
    }
}
