use super::{Delivery, Event, FailureKind};
use mw_core::{
    config::ModelWardenConfig,
    observability::{ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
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
    sync::RwLock,
    task::{JoinHandle, JoinSet},
};
use uuid::Uuid;

const MAX_MESSAGE: usize = 1024;
const MAX_QUEUED: usize = 64;
const MAX_CLIENTS: usize = 8;
const IO_DEADLINE: Duration = Duration::from_millis(750);
const DISK_DEADLINE: Duration = Duration::from_secs(2);
const CLOCK_SLOP_MS: i64 = 300_000;
// Interrupted writes, the lock, the set-aside folder and foreign names are
// skipped without consuming the MAX_QUEUED record bound, so they cannot hide
// valid records. This separate, generous bound on raw entries keeps a
// directory flooded with such names from making a one-second drain unbounded.
const MAX_SCANNED: usize = 16 * MAX_QUEUED;
const INVALID_DIRECTORY: &str = "invalid";

fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or memory preconditions.
    unsafe { libc::geteuid() }
}

fn now() -> i64 {
    mw_core::observability::trace::current_unix_ms()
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
    queue: PathBuf,
}

fn queue_lock(path: &Path) -> io::Result<FileLease> {
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    loop {
        match lock(path) {
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            result => return result,
        }
    }
}

async fn bounded_disk<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    // Blocking filesystem calls cannot be cancelled once admitted. A timeout
    // means unconfirmed delivery, never a claim that a queue write succeeded
    // or did not happen. The failing CLI can still return its nonzero exit.
    tokio::time::timeout(DISK_DEADLINE, tokio::task::spawn_blocking(work))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "diagnostic disk deadline"))?
        .map_err(|_| io::Error::other("diagnostic disk worker unavailable"))?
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
        let sidecar = |suffix: &str| {
            let mut name = path.as_os_str().to_os_string();
            name.push(suffix);
            PathBuf::from(name)
        };
        Ok(Self {
            id,
            runtime,
            socket,
            receiver_lock,
            queue: sidecar(".mcp-errors"),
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
            FailureKind::WrapperCredentials => (
                "MCP startup failed: remote wrapper credentials are unavailable. Check the configured wrapper credential source.",
                "mcp.startup.wrapper",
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
            FailureKind::AuditPersistence => (
                "MCP safety pipeline failed: an audit event could not be persisted. Check audit storage and permissions.",
                "mcp.pipeline.audit_persistence",
            ),
            FailureKind::LogDrainConfiguration => (
                "MCP safety pipeline failed: a log drain is unavailable because its configuration or credential sources could not be used.",
                "mcp.pipeline.log_drain_configuration",
            ),
            FailureKind::LogDrainDelivery => (
                "MCP safety pipeline failed: an audit event could not be delivered to a log drain.",
                "mcp.pipeline.log_drain_delivery",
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
            FailureKind::LaunchCredentials
                | FailureKind::WrapperCredentials
                | FailureKind::ChildSpawn
        );
        let mut report = ErrorReport::new(
            match self.kind {
                FailureKind::LaunchCredentials | FailureKind::WrapperCredentials | FailureKind::ChildSpawn => ErrorCategory::ConfigError,
                FailureKind::LogDrainConfiguration => ErrorCategory::ConfigError,
                FailureKind::JudgeUnavailable => ErrorCategory::JudgeFailure,
                FailureKind::ClientRead | FailureKind::ClientWrite | FailureKind::AuditPersistence | FailureKind::LogDrainDelivery | FailureKind::PipelineFailure | FailureKind::AllocationEnforcement => ErrorCategory::InternalError,
                _ => ErrorCategory::UpstreamError,
            },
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

/// A notice's id is its delivery key: the acknowledgement, the queue import
/// and a repeated delivery all look it up, so it is stored as its own entry.
fn record(store: &mut ErrorStore, notice: Notice) {
    if store.get(notice.id).is_none() {
        store.push_distinct(notice.into_report());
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
        // A queue flush must not block a Tokio worker or create an unbounded
        // collection of detached blocking tasks. The caller bounds this wait.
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

fn enqueue(context: &Context, notice: &Notice) -> io::Result<()> {
    ensure_directory(&context.queue)?;
    let _lock = queue_lock(&context.queue.join(".lock"))?;
    let mut count = 0;
    // Set-aside records live below their own bounded folder and never consume
    // queue capacity.
    for entry in fs::read_dir(&context.queue)?.take(MAX_QUEUED + 3) {
        let name = entry?.file_name();
        if name != ".lock" && name != INVALID_DIRECTORY {
            count += 1;
        }
    }
    if count >= MAX_QUEUED {
        return Err(io::Error::other("diagnostic queue full"));
    }
    let bytes =
        serde_json::to_vec(notice).map_err(|_| io::Error::other("invalid diagnostic message"))?;
    let temporary = context.queue.join(format!("{}.tmp", notice.id));
    let target = context.queue.join(format!("{}.json", notice.id));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = (|| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, target)?;
        File::open(&context.queue)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

fn read_notice(path: &Path) -> io::Result<Notice> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || !private(&metadata) || metadata.len() > MAX_MESSAGE as u64 {
        return Err(io::Error::other("unsafe queued diagnostic"));
    }
    let mut bytes = Vec::new();
    Read::take(&mut file, (MAX_MESSAGE + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_MESSAGE {
        return Err(io::Error::other("queued diagnostic too large"));
    }
    serde_json::from_slice(&bytes).map_err(|_| io::Error::other("invalid queued diagnostic"))
}

enum Queued {
    Notice(Notice),
    Invalid,
    Missing,
    Transient(io::Error),
}

fn classify(entry: &fs::DirEntry) -> Queued {
    // The listed type never follows the entry. Links, sockets, FIFOs and
    // directories are rejected without being opened.
    if entry
        .file_type()
        .is_ok_and(|file_type| !file_type.is_file())
    {
        return Queued::Invalid;
    }
    match read_notice(&entry.path()) {
        Ok(notice) => Queued::Notice(notice),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Queued::Missing,
        // read_notice reports its own type, mode, size and parse checks as
        // Other. ELOOP is a link that replaced the entry after listing.
        Err(error)
            if error.kind() == io::ErrorKind::Other
                || error.raw_os_error() == Some(libc::ELOOP) =>
        {
            Queued::Invalid
        }
        // EACCES, EIO, EMFILE and similar may clear; the record stays queued.
        Err(error) => Queued::Transient(error),
    }
}

// Imports validated records and removes those the store admitted.
fn import(store: &Mutex<ErrorStore>, pending: Vec<(PathBuf, Notice)>) -> io::Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let mut store = store
        .lock()
        .map_err(|_| io::Error::other("diagnostic store unavailable"))?;
    if !store.is_persistent() {
        return Ok(());
    }
    let paths: Vec<_> = pending
        .iter()
        .map(|(path, notice)| (path.clone(), notice.id))
        .collect();
    for (_, notice) in pending {
        record(&mut store, notice);
    }
    store.flush_persistence()?;
    // Keep the queue when eligibility changed or the store did not admit a
    // record. The journal remains owned solely by the dashboard ErrorStore.
    if store.is_persistent() {
        for (path, id) in paths {
            if store.get(id).is_some() {
                fs::remove_file(path)?;
            }
        }
    }
    Ok(())
}

fn touch(path: &Path) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("diagnostic path contains a NUL byte"))?;
    // SAFETY: the path is NUL-terminated and outlives the call. Null times
    // mean "now"; AT_SYMLINK_NOFOLLOW updates a link itself, never its target.
    let result = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            path.as_ptr(),
            std::ptr::null(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// Moves rejected records into the queue's invalid folder once, so they no
// longer fail every import. rename moves a link itself, never its target.
// The folder holds at most MAX_QUEUED entries; further rejected records are
// deleted instead. Returns how many records were set aside.
fn set_aside(context: &Context, rejected: Vec<std::ffi::OsString>) -> io::Result<usize> {
    if rejected.is_empty() {
        return Ok(0);
    }
    let count = rejected.len();
    let invalid = context.queue.join(INVALID_DIRECTORY);
    ensure_directory(&invalid)?;
    let mut held = fs::read_dir(&invalid)?.take(MAX_QUEUED).count();
    let mut moved = false;
    for name in rejected {
        let source = context.queue.join(&name);
        if held >= MAX_QUEUED {
            fs::remove_file(source)?;
            continue;
        }
        // rename replaces an existing target, so an earlier record with the
        // same name keeps its place and this one gets a unique suffix.
        let target = match fs::symlink_metadata(invalid.join(&name)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => invalid.join(name),
            Ok(_) => {
                let mut unique = name;
                unique.push(format!(".{}", Uuid::new_v4()));
                invalid.join(unique)
            }
            Err(error) => return Err(error),
        };
        fs::rename(source, &target)?;
        // rename keeps the record's own mtime. Retention starts when it is
        // set aside; a failed update only allows earlier pruning.
        let _ = touch(&target);
        held += 1;
        moved = true;
    }
    if moved {
        File::open(invalid)?.sync_all()?;
    }
    File::open(&context.queue)?.sync_all()?;
    Ok(count)
}

// Removes set-aside entries whose mtime is older than the retention window.
// Directories are kept and links are never followed. The scan is bounded.
fn prune(context: &Context, oldest: i64) -> io::Result<()> {
    let invalid = context.queue.join(INVALID_DIRECTORY);
    match fs::symlink_metadata(&invalid) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
        Ok(metadata) if !private_directory(&metadata) => {
            return Err(io::Error::other("unsafe diagnostic queue directory"));
        }
        Ok(_) => {}
    }
    let mut removed = false;
    for entry in fs::read_dir(&invalid)?.take(MAX_SCANNED) {
        let path = entry?.path();
        let metadata = match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        if metadata.is_dir() || metadata.mtime().saturating_mul(1000) >= oldest {
            continue;
        }
        fs::remove_file(path)?;
        removed = true;
    }
    if removed {
        File::open(invalid)?.sync_all()?;
    }
    Ok(())
}

fn drain(context: &Context, store: &Mutex<ErrorStore>, retention_days: u32) -> io::Result<usize> {
    if !store
        .lock()
        .map_err(|_| io::Error::other("diagnostic store unavailable"))?
        .is_persistent()
    {
        return Ok(0);
    }
    match fs::symlink_metadata(&context.queue) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
        Ok(metadata) if !metadata.file_type().is_dir() => {
            return Err(io::Error::other("unsafe diagnostic queue directory"));
        }
        Ok(_) => {}
    }
    check_directory(&context.queue)?;
    let _lock = queue_lock(&context.queue.join(".lock"))?;
    let oldest = now().saturating_sub(i64::from(retention_days.max(1)).saturating_mul(86_400_000));
    let mut pending = Vec::new();
    // Rejected names are collected and moved only after read_dir completes.
    let mut rejected = Vec::new();
    let mut transient = None;
    let mut records = 0;
    for entry in fs::read_dir(&context.queue)?.take(MAX_SCANNED) {
        let entry = entry?;
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        if records > MAX_QUEUED {
            break;
        }
        records += 1;
        let notice = match classify(&entry) {
            Queued::Notice(notice) => notice,
            Queued::Invalid => {
                rejected.push(entry.file_name());
                continue;
            }
            Queued::Missing => continue,
            Queued::Transient(error) => {
                transient = Some(error);
                continue;
            }
        };
        if path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| Uuid::parse_str(s).ok())
            != Some(notice.id)
        {
            rejected.push(entry.file_name());
            continue;
        }
        if notice.config != context.id || notice.version != 1 || notice.id.is_nil() {
            rejected.push(entry.file_name());
            continue;
        }
        if notice.timestamp_ms < oldest {
            fs::remove_file(path)?;
            continue;
        }
        if notice.valid(context, oldest) {
            pending.push((path, notice));
        } else {
            rejected.push(entry.file_name());
        }
    }
    import(store, pending)?;
    // Records are set aside only after a complete import, so every Ok count
    // is reported with valid records already imported. After a failure they
    // stay queued and are set aside by the next complete drain.
    if let Some(error) = transient {
        return Err(error);
    }
    prune(context, oldest)?;
    set_aside(context, rejected)
}

#[cfg(test)]
async fn report(path: &Path, kind: FailureKind, persistence_allowed: bool) -> Delivery {
    report_event(path, Event::new(kind), persistence_allowed).await
}

pub(super) async fn report_event(path: &Path, event: Event, persistence_allowed: bool) -> Delivery {
    let path = path.to_owned();
    let Ok(context) = bounded_disk(move || Context::new(&path)).await else {
        return Delivery::Unavailable;
    };
    let notice = Notice::from_event(&context, event);
    if tokio::time::timeout(IO_DEADLINE, send(&context, &notice))
        .await
        .is_ok_and(|r| r.is_ok())
    {
        return Delivery::Received;
    }
    if persistence_allowed
        && bounded_disk(move || enqueue(&context, &notice))
            .await
            .is_ok()
    {
        Delivery::Queued
    } else {
        Delivery::Unavailable
    }
}

fn set_aside_report(count: usize) -> ErrorReport {
    // Paths are deliberately omitted, matching the other queue reports.
    let message = if count == 1 {
        "1 queued MCP diagnostic record was invalid and was set aside in the \"invalid\" folder of the \".mcp-errors\" queue next to the config file. Any valid records were imported.".to_owned()
    } else {
        format!(
            "{count} queued MCP diagnostic records were invalid and were set aside in the \"invalid\" folder of the \".mcp-errors\" queue next to the config file. Any valid records were imported."
        )
    };
    ErrorReport::new(
        ErrorCategory::InternalError,
        ErrorSeverity::Warning,
        message,
        String::new(),
    )
    .with_fingerprint("mcp.diagnostics.queue.invalid")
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
    config: Arc<RwLock<ModelWardenConfig>>,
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
        let mut queue_jobs = JoinSet::new();
        let mut queue_error_reported = false;
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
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
                _ = interval.tick(), if queue_jobs.is_empty() => {
                    let Some(retention) = config.try_read().ok().map(|config| config.audit.retention_days) else { continue; };
                    let context = context.clone(); let queue_store = store.clone();
                    // Disk replay and its bounded journal flush never run on a
                    // Tokio worker. The queue's own lock serializes importers.
                    queue_jobs.spawn_blocking(move || drain(&context, &queue_store, retention));
                }
                result = queue_jobs.join_next(), if !queue_jobs.is_empty() => {
                    match result {
                        Some(Ok(Ok(count))) => {
                            queue_error_reported = false;
                            if count > 0 && let Ok(mut store) = store.lock() {
                                store.push(set_aside_report(count));
                            }
                        }
                        Some(Ok(Err(error))) if error.kind() == io::ErrorKind::WouldBlock => {},
                        None => {},
                        _ if !queue_error_reported => {
                            if let Ok(mut store) = store.lock() {
                                store.push(ErrorReport::new(ErrorCategory::InternalError, ErrorSeverity::Error,
                                    "Queued MCP startup errors could not be imported completely. Check the diagnostic queue and storage permissions; unacknowledged records are retained.".into(), String::new()).with_fingerprint("mcp.diagnostics.queue"));
                            }
                            queue_error_reported = true;
                        }
                        _ => {},
                    }
                }
            }
        }
    });
    router.layer(axum::Extension(Arc::new(Receiver(task))))
}

#[cfg(test)]
mod tests;
