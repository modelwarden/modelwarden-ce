use super::{Delivery, Event, FailureKind};
use mw_core::observability::{ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        io::{AsRawFd, FromRawFd},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex, TryLockError},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    task::{JoinHandle, JoinSet},
};
use uuid::Uuid;

const MAX_MESSAGE: usize = 1024;
const MAX_CLIENTS: usize = 8;
const IO_DEADLINE: Duration = Duration::from_millis(750);
const CONTEXT_SETUP_DEADLINE: Duration = Duration::from_secs(2);
const CLOCK_SLOP_MS: i64 = 300_000;
fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or memory preconditions.
    unsafe { libc::geteuid() }
}

fn now() -> i64 {
    mw_core::observability::current_unix_ms()
}

fn private(metadata: &fs::Metadata) -> bool {
    metadata.uid() == uid() && metadata.mode() & 0o077 == 0
}

fn private_directory(metadata: &fs::Metadata) -> bool {
    metadata.is_dir() && metadata.uid() == uid() && metadata.mode() & 0o7777 == 0o700
}

fn trusted_system_ancestor(_path: &Path, metadata: &fs::Metadata) -> bool {
    // Linux compatibility retains /tmp as the fixed rendezvous parent. macOS
    // TMPDIRs can sit below /var/folders. These ancestors are accepted only
    // when they are root-owned and not writable by group/other, except for
    // the sticky shared roots themselves.
    metadata.is_dir()
        && (metadata.uid() == 0 || metadata.uid() == uid())
        && ((metadata.mode() & 0o022 == 0) || (metadata.mode() & 0o1000 != 0))
}

fn open_directory_at(parent: i32, name: &std::ffi::OsStr) -> io::Result<File> {
    let name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::other("runtime directory contains a NUL byte"))?;
    // O_NOFOLLOW is applied to every component. The descriptor is retained
    // through validation and mkdirat/openat, reducing pathname TOCTOU.
    let fd = unsafe {
        libc::openat(
            parent,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open_root_directory() -> io::Result<File> {
    open_directory_at(libc::AT_FDCWD, std::ffi::OsStr::new("/"))
}

fn walk_directory(path: &Path, create: bool) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(io::Error::other("runtime directory must be absolute"));
    }
    if path
        .as_os_str()
        .as_bytes()
        .split(|byte| *byte == b'/')
        .any(|component| component == b"." || component == b"..")
    {
        return Err(io::Error::other(
            "runtime directory contains a traversal component",
        ));
    }
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::RootDir => {}
            std::path::Component::Normal(name) => components.push(name.to_os_string()),
            std::path::Component::CurDir | std::path::Component::ParentDir => {
                return Err(io::Error::other(
                    "runtime directory contains a traversal component",
                ));
            }
            std::path::Component::Prefix(_) => {
                return Err(io::Error::other(
                    "runtime directory has an unsupported prefix",
                ));
            }
        }
    }
    if components.is_empty() {
        return Err(io::Error::other(
            "runtime directory must not be the filesystem root",
        ));
    }

    // At most the ModelWarden runtime root and its protocol-specific child
    // may be created. Existing ancestors are always opened no-follow and
    // checked before the next component is considered.
    const MAX_CREATED_COMPONENTS: usize = 2;
    let mut current = open_root_directory()?;
    let mut current_path = PathBuf::from("/");
    let mut created = 0;
    for (index, component) in components.iter().enumerate() {
        current_path.push(component);
        let final_component = index + 1 == components.len();
        let next = match open_directory_at(current.as_raw_fd(), component) {
            Ok(next) => next,
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                if created >= MAX_CREATED_COMPONENTS {
                    return Err(io::Error::other(
                        "runtime directory creation exceeded its bounded depth",
                    ));
                }
                let name = CString::new(component.as_bytes())
                    .map_err(|_| io::Error::other("runtime directory contains a NUL byte"))?;
                let result = unsafe { libc::mkdirat(current.as_raw_fd(), name.as_ptr(), 0o700) };
                if result < 0 {
                    let mkdir_error = io::Error::last_os_error();
                    if mkdir_error.kind() != io::ErrorKind::AlreadyExists {
                        return Err(mkdir_error);
                    }
                }
                created += 1;
                open_directory_at(current.as_raw_fd(), component)?
            }
            Err(error) => return Err(error),
        };
        let metadata = next.metadata()?;
        if final_component {
            if !private_directory(&metadata) {
                return Err(io::Error::other("unsafe diagnostic runtime directory"));
            }
        } else if !private_directory(&metadata)
            && !trusted_system_ancestor(&current_path, &metadata)
        {
            return Err(io::Error::other("unsafe diagnostic runtime ancestor"));
        }
        current = next;
    }
    Ok(())
}

fn check_directory(path: &Path) -> io::Result<()> {
    walk_directory(path, false)
}

fn ensure_directory(path: &Path) -> io::Result<()> {
    walk_directory(path, true)
}

struct FileLease(File);

impl Drop for FileLease {
    fn drop(&mut self) {
        // Release the logical lease even if another thread forked/duplicated
        // this open file description. Closing just our descriptor could leave
        // the lock alive past the receiver/queue operation's lifetime.
        // SAFETY: this File owns a live descriptor and flock retains no pointer.
        let _ = unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn lock(path: &Path) -> io::Result<FileLease> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || !private(&metadata) {
        return Err(io::Error::other("unsafe diagnostic lock"));
    }
    // SAFETY: the descriptor belongs to the live File; flock does not retain
    // pointers. FileLease explicitly releases this ownership on drop.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(FileLease(file))
}

#[derive(Clone)]
struct Context {
    id: String,
    runtime: PathBuf,
    socket: PathBuf,
    receiver_lock: PathBuf,
}

async fn bounded_context_setup<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    // Blocking filesystem calls cannot be cancelled once admitted. A timeout
    // means unconfirmed delivery; it never claims that context setup completed
    // or that an admitted operating-system call was cancelled. The failing CLI can still return its nonzero exit.
    tokio::time::timeout(CONTEXT_SETUP_DEADLINE, tokio::task::spawn_blocking(work))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "diagnostic context setup deadline"))?
        .map_err(|_| io::Error::other("diagnostic context setup worker unavailable"))?
}

impl Context {
    fn new(path: &Path) -> io::Result<Self> {
        let path = fs::canonicalize(path)?;
        if !path.is_file() {
            return Err(io::Error::other("diagnostic config must be a file"));
        }
        let id = format!("{:x}", Sha256::digest(path.as_os_str().as_bytes()));
        // A short, fixed rendezvous path avoids Unix socket path-length limits
        // for deep config paths. The core layout helper validates the digest,
        // rejects NULs, and applies Darwin's pre-bind byte limit. It contains
        // no config filename or credentials.
        let layout = mw_core::config_paths::unix_ipc_paths(
            mw_core::config_paths::UnixIpcKind::Diagnostics,
            &id,
            uid(),
        )
        .map_err(|error| {
            io::Error::other(format!("diagnostic runtime paths unavailable: {error}"))
        })?;
        let runtime = layout.runtime_dir;
        let socket = layout.socket;
        let receiver_lock = layout.receiver_lock;
        Ok(Self {
            id,
            runtime,
            socket,
            receiver_lock,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Notice {
    version: u8,
    config: String,
    id: Uuid,
    timestamp_ms: i64,
    kind: FailureKind,
    #[serde(default, skip_serializing_if = "is_false")]
    fatal: bool,
}

fn is_false(value: &bool) -> bool {
    !value
}

/// The report an event raised inside this process becomes: the same report a
/// received notice becomes (an owner-evaluated MCP call, no wire involved).
pub(super) fn local_report(event: Event) -> ErrorReport {
    Notice {
        version: 1,
        config: String::new(),
        id: event.id,
        timestamp_ms: event.timestamp_ms,
        kind: event.kind,
        fatal: event.fatal,
    }
    .into_report()
}

impl Notice {
    #[cfg(test)]
    fn new(context: &Context, kind: FailureKind) -> Self {
        Self::from_event(context, Event::new(kind))
    }

    fn from_event(context: &Context, event: Event) -> Self {
        Self {
            version: 1,
            config: context.id.clone(),
            id: event.id,
            timestamp_ms: event.timestamp_ms,
            kind: event.kind,
            fatal: event.fatal,
        }
    }

    fn valid(&self, context: &Context, oldest: i64) -> bool {
        self.version == 1
            && self.config == context.id
            && !self.id.is_nil()
            && self.timestamp_ms >= oldest
            && self.timestamp_ms <= now().saturating_add(CLOCK_SLOP_MS)
    }

    fn into_report(self) -> ErrorReport {
        let (message, fingerprint) = match self.kind {
            FailureKind::LaunchCredentials => (
                "MCP startup failed: launch credentials are unavailable. Check the configured argument and environment sources.",
                "mcp.startup.credentials",
            ),
            FailureKind::ChildSpawn => (
                "MCP startup failed: the child process could not be started. Check the executable and its permissions.",
                "mcp.startup.spawn",
            ),
            FailureKind::ChildTimeout => (
                "MCP runtime operation failed: the child did not answer the request before its deadline.",
                "mcp.runtime.child_timeout",
            ),
            FailureKind::ChildClosed => (
                "MCP runtime operation failed: the child closed its output before answering the request.",
                "mcp.runtime.child_closed",
            ),
            FailureKind::ChildTransport => (
                "MCP runtime operation failed: the request could not be delivered to the child.",
                "mcp.runtime.child_transport",
            ),
            FailureKind::NotificationDelivery => (
                "MCP runtime operation failed: a client notification could not be delivered to the child.",
                "mcp.runtime.notification_delivery",
            ),
            FailureKind::ClientRead => (
                "MCP runtime operation failed: the client input could not be read.",
                "mcp.runtime.client_read",
            ),
            FailureKind::ClientWrite => (
                "MCP runtime operation failed: the response could not be written to the client.",
                "mcp.runtime.client_write",
            ),
            FailureKind::JudgeUnavailable => (
                "MCP safety pipeline failed: the required judge did not return a verdict. Check provider availability and credential sources.",
                "mcp.pipeline.judge_unavailable",
            ),
            FailureKind::AllocationEnforcement => (
                "MCP allocation enforcement failed; the tool call was not forwarded. Check allocation storage and its owner.",
                "mcp.runtime.allocation_enforcement",
            ),
            FailureKind::PipelineFailure => (
                "MCP safety pipeline failed: an internal operational error was recorded.",
                "mcp.pipeline.internal",
            ),
        };
        let startup = matches!(
            self.kind,
            FailureKind::LaunchCredentials | FailureKind::ChildSpawn
        );
        let category = match self.kind {
            FailureKind::LaunchCredentials | FailureKind::ChildSpawn => ErrorCategory::ConfigError,
            FailureKind::JudgeUnavailable => ErrorCategory::JudgeFailure,
            FailureKind::ClientRead
            | FailureKind::ClientWrite
            | FailureKind::PipelineFailure
            | FailureKind::AllocationEnforcement => ErrorCategory::InternalError,
            _ => ErrorCategory::UpstreamError,
        };
        let mut report = ErrorReport::new(
            category,
            if self.fatal {ErrorSeverity::Fatal} else {ErrorSeverity::Error},
            message.into(),
            String::new(),
        )
        .with_fingerprint(fingerprint)
        .with_metadata(serde_json::json!({"component":"mcp_gateway","phase":if startup {"startup"} else {"runtime"}}));
        report.id = self.id;
        report.timestamp_ms = self.timestamp_ms;
        report
    }
}

fn record(store: &mut ErrorStore, notice: Notice) {
    if store.get(notice.id).is_none() {
        store.push(notice.into_report());
    }
}

struct SocketLease {
    _lock: FileLease,
    path: PathBuf,
    identity: (u64, u64),
}

impl Drop for SocketLease {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|m| {
            m.file_type().is_socket() && private(&m) && (m.dev(), m.ino()) == self.identity
        }) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn bind(context: &Context) -> io::Result<(UnixListener, SocketLease)> {
    ensure_directory(&context.runtime)?;
    let lock = lock(&context.receiver_lock)?;
    match fs::symlink_metadata(&context.socket) {
        Ok(metadata) if metadata.file_type().is_socket() && private(&metadata) => {
            fs::remove_file(&context.socket)?
        }
        Ok(_) => return Err(io::Error::other("unsafe diagnostic socket")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(&context.socket)?;
    let metadata = fs::symlink_metadata(&context.socket)?;
    let lease = SocketLease {
        _lock: lock,
        path: context.socket.clone(),
        identity: (metadata.dev(), metadata.ino()),
    };
    fs::set_permissions(&context.socket, fs::Permissions::from_mode(0o600))?;
    Ok((listener, lease))
}

async fn receive(
    mut stream: UnixStream,
    context: Arc<Context>,
    store: Arc<Mutex<ErrorStore>>,
) -> io::Result<()> {
    if stream.peer_cred()?.uid() != uid() {
        return Err(io::Error::other("diagnostic peer rejected"));
    }
    let mut bytes = Vec::new();
    (&mut stream)
        .take((MAX_MESSAGE + 1) as u64)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > MAX_MESSAGE {
        return Err(io::Error::other("diagnostic message too large"));
    }
    let notice: Notice = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::other("invalid diagnostic message"))?;
    if !notice.valid(&context, now().saturating_sub(CLOCK_SLOP_MS)) {
        return Err(io::Error::other("diagnostic scope or time rejected"));
    }
    let id = notice.id;
    let mut pending = Some(notice);
    loop {
        let accepted = {
            match store.try_lock() {
                Ok(mut store) => {
                    record(
                        &mut store,
                        pending
                            .take()
                            .ok_or_else(|| io::Error::other("diagnostic already consumed"))?,
                    );
                    store.get(id).is_some()
                }
                Err(TryLockError::WouldBlock) => false,
                Err(TryLockError::Poisoned(_)) => {
                    return Err(io::Error::other("diagnostic store unavailable"));
                }
            }
        };
        if accepted {
            break;
        }
        if pending.is_none() {
            return Err(io::Error::other("diagnostic store did not accept record"));
        }
        // Store contention must not block a Tokio worker. The caller bounds
        // this wait and acknowledgement follows actual live admission.
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    stream.write_all(id.as_bytes()).await
}

async fn send(context: &Context, notice: &Notice) -> io::Result<()> {
    check_directory(&context.runtime)?;
    let metadata = fs::symlink_metadata(&context.socket)?;
    if !metadata.file_type().is_socket() || !private(&metadata) {
        return Err(io::Error::other("unsafe diagnostic socket"));
    }
    let mut stream = UnixStream::connect(&context.socket).await?;
    if stream.peer_cred()?.uid() != uid() {
        return Err(io::Error::other("diagnostic receiver rejected"));
    }
    let bytes =
        serde_json::to_vec(notice).map_err(|_| io::Error::other("invalid diagnostic message"))?;
    stream.write_all(&bytes).await?;
    stream.shutdown().await?;
    let mut acknowledgement = [0; 16];
    stream.read_exact(&mut acknowledgement).await?;
    if acknowledgement != *notice.id.as_bytes() {
        return Err(io::Error::other("diagnostic acknowledgement rejected"));
    }
    Ok(())
}

#[cfg(test)]
async fn report(path: &Path, kind: FailureKind) -> Delivery {
    report_event(path, Event::new(kind)).await
}

pub(super) async fn report_event(path: &Path, event: Event) -> Delivery {
    let path = path.to_owned();
    let Ok(context) = bounded_context_setup(move || Context::new(&path)).await else {
        return Delivery::Unavailable;
    };
    let notice = Notice::from_event(&context, event);
    if tokio::time::timeout(IO_DEADLINE, send(&context, &notice))
        .await
        .is_ok_and(|r| r.is_ok())
    {
        return Delivery::Received;
    }
    Delivery::Unavailable
}

struct Receiver(JoinHandle<()>);
impl Drop for Receiver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) fn attach(
    router: axum::Router,
    path: Option<&Path>,
    store: Arc<Mutex<ErrorStore>>,
) -> axum::Router {
    let Some(path) = path else {
        return router;
    };
    let Ok(context) = Context::new(path) else {
        return router;
    };
    let (listener, lease) = match bind(&context) {
        Ok(bound) => bound,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return router,
        Err(_) => {
            if let Ok(mut store) = store.lock() {
                store.push(ErrorReport::new(ErrorCategory::InternalError, ErrorSeverity::Error,
                    "The local MCP startup-error receiver is unavailable. Gateway startup errors remain on stderr.".into(), String::new()).with_fingerprint("mcp.diagnostics.receiver"));
            }
            return router;
        }
    };
    let context = Arc::new(context);
    let task = tokio::spawn(async move {
        let _lease = lease;
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                result = listener.accept() => {
                    let Ok((stream, _)) = result else {
                        if let Ok(mut store) = store.lock() {
                            store.push(ErrorReport::new(ErrorCategory::InternalError, ErrorSeverity::Error,
                                "The local MCP startup-error receiver stopped after a listener failure. Restart the proxy to resume local delivery.".into(), String::new()).with_fingerprint("mcp.diagnostics.receiver"));
                        }
                        break;
                    };
                    if clients.len() < MAX_CLIENTS {
                        let context = context.clone(); let store = store.clone();
                        clients.spawn(async move { let _ = tokio::time::timeout(IO_DEADLINE, receive(stream, context, store)).await; });
                    }
                }
                _ = clients.join_next(), if !clients.is_empty() => {},

            }
        }
    });
    router.layer(axum::Extension(Arc::new(Receiver(task))))
}

#[cfg(test)]
mod tests;
