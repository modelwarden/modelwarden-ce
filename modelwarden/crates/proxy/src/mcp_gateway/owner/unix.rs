use super::{OwnerReply, OwnerRequest, evaluate_with_deadline};
use crate::server::AppState;
use mw_core::observability::{ErrorCategory, ErrorReport, ErrorSeverity};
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
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    task::{JoinHandle, JoinSet},
};

const MAX_CLIENTS: usize = 8;
const IO_DEADLINE: Duration = Duration::from_secs(2);
/// R3-M1: fixed-size per-boot random auth token pinning the owner socket
/// against pathname TOCTOU and same-UID spoofing.
const OWNER_TOKEN_BYTES: usize = 32;

fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or memory preconditions.
    unsafe { libc::geteuid() }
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
                return Err(io::Error::other("unsafe MCP owner runtime directory"));
            }
        } else if !private_directory(&metadata)
            && !trusted_system_ancestor(&current_path, &metadata)
        {
            return Err(io::Error::other("unsafe MCP owner runtime ancestor"));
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
        // Release the logical lease even when another descriptor refers to the
        // same open file description.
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
        return Err(io::Error::other("unsafe MCP owner lock"));
    }
    // SAFETY: the descriptor belongs to the live File and flock retains no
    // pointer. FileLease explicitly releases the lock on drop.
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

impl Context {
    fn token_path(&self) -> PathBuf {
        self.socket.with_extension("token")
    }
    fn new(config_path: &Path) -> io::Result<Self> {
        let canonical = fs::canonicalize(config_path)?;
        let metadata = fs::symlink_metadata(&canonical)?;
        if !metadata.is_file() {
            return Err(io::Error::other("MCP owner config must be a file"));
        }
        let id = format!("{:x}", Sha256::digest(canonical.as_os_str().as_bytes()));
        // The shared core helper preserves Linux's historical path and uses
        // the short `o` namespace directly below validated macOS TMPDIR.
        // It validates the full digest and the Darwin pre-bind byte limit.
        let layout = mw_core::config_paths::unix_ipc_paths(
            mw_core::config_paths::UnixIpcKind::Owner,
            &id,
            uid(),
        )
        .map_err(|error| {
            io::Error::other(format!("MCP owner runtime paths unavailable: {error}"))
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

    fn check_socket(&self) -> io::Result<(u64, u64)> {
        check_directory(&self.runtime)?;
        let metadata = fs::symlink_metadata(&self.socket)?;
        if !metadata.file_type().is_socket() || !private(&metadata) {
            return Err(io::Error::other("unsafe MCP owner socket"));
        }
        Ok((metadata.dev(), metadata.ino()))
    }
}

fn generate_owner_token() -> [u8; OWNER_TOKEN_BYTES] {
    let mut token = [0_u8; OWNER_TOKEN_BYTES];
    token[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    token[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    token
}

fn write_owner_token(path: &Path, token: &[u8; OWNER_TOKEN_BYTES]) -> io::Result<(u64, u64)> {
    use std::io::Write;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() && private(&meta) => {
            fs::remove_file(path)?;
        }
        Ok(_) => return Err(io::Error::other("unsafe MCP owner token file")),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.write_all(token)?;
    file.sync_all()?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || !private(&meta) || meta.nlink() != 1 {
        return Err(io::Error::other("unsafe MCP owner token metadata"));
    }
    Ok((meta.dev(), meta.ino()))
}

fn read_owner_token_with_identity(
    path: &Path,
) -> io::Result<([u8; OWNER_TOKEN_BYTES], (u64, u64))> {
    use std::io::Read;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file()
        || !private(&meta)
        || meta.nlink() != 1
        || meta.len() != OWNER_TOKEN_BYTES as u64
    {
        return Err(io::Error::other("unsafe MCP owner token file"));
    }
    let mut token = [0_u8; OWNER_TOKEN_BYTES];
    let mut reader = file;
    reader.read_exact(&mut token)?;
    Ok((token, (meta.dev(), meta.ino())))
}

#[cfg(test)]
fn read_owner_token(path: &Path) -> io::Result<[u8; OWNER_TOKEN_BYTES]> {
    read_owner_token_with_identity(path).map(|(token, _)| token)
}

struct SocketLease {
    _lock: FileLease,
    path: PathBuf,
    identity: (u64, u64),
    token_path: PathBuf,
    token_identity: (u64, u64),
    auth_token: [u8; OWNER_TOKEN_BYTES],
}

impl Drop for SocketLease {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.file_type().is_socket()
                && private(&metadata)
                && (metadata.dev(), metadata.ino()) == self.identity
        }) {
            let _ = fs::remove_file(&self.path);
        }
        if fs::symlink_metadata(&self.token_path).is_ok_and(|metadata| {
            metadata.file_type().is_file()
                && private(&metadata)
                && (metadata.dev(), metadata.ino()) == self.token_identity
        }) {
            let _ = fs::remove_file(&self.token_path);
        }
    }
}

fn bind(context: &Context) -> io::Result<(UnixListener, SocketLease)> {
    ensure_directory(&context.runtime)?;
    let lock = lock(&context.receiver_lock)?;
    match fs::symlink_metadata(&context.socket) {
        Ok(metadata) if metadata.file_type().is_socket() && private(&metadata) => {
            fs::remove_file(&context.socket)?;
        }
        Ok(_) => return Err(io::Error::other("unsafe MCP owner socket")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(&context.socket)?;
    fs::set_permissions(&context.socket, fs::Permissions::from_mode(0o600))?;
    let metadata = fs::symlink_metadata(&context.socket)?;
    let auth_token = generate_owner_token();
    let token_path = context.token_path();
    let token_identity = write_owner_token(&token_path, &auth_token)?;
    let lease = SocketLease {
        _lock: lock,
        path: context.socket.clone(),
        identity: (metadata.dev(), metadata.ino()),
        token_path,
        token_identity,
        auth_token,
    };
    Ok((listener, lease))
}

async fn read_frame(stream: &mut UnixStream, limit: usize) -> io::Result<Vec<u8>> {
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).await?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > limit {
        return Err(io::Error::other("MCP owner frame size rejected"));
    }
    let bytes = crate::input_budget::read_payload(stream, length).await?;
    let mut trailing = [0_u8; 1];
    if stream.read(&mut trailing).await? != 0 {
        return Err(io::Error::other("MCP owner trailing frame data rejected"));
    }
    Ok(bytes)
}

async fn read_frame_exact(stream: &mut UnixStream, limit: usize) -> io::Result<Vec<u8>> {
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).await?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > limit {
        return Err(io::Error::other("MCP owner frame size rejected"));
    }
    let bytes = crate::input_budget::read_payload(stream, length).await?;
    // Reject any immediately buffered trailing bytes without waiting for EOF so
    // the client can keep its write half open for disconnect detection.
    let mut trailing = [0_u8; 1];
    match stream.try_read(&mut trailing) {
        Ok(0) => {}
        Ok(_) => return Err(io::Error::other("MCP owner trailing frame data rejected")),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
        Err(err) => return Err(err),
    }
    Ok(bytes)
}

async fn write_frame_keep_open(
    stream: &mut UnixStream,
    bytes: &[u8],
    limit: usize,
) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > limit || bytes.len() > u32::MAX as usize {
        return Err(io::Error::other("MCP owner frame size rejected"));
    }
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(bytes).await?;
    stream.flush().await
}

async fn wait_client_disconnect(stream: &mut UnixStream) {
    let mut byte = [0_u8; 1];
    // EOF (Ok(0)), read error, or unexpected trailing bytes all cancel owner work.
    let _ = stream.read(&mut byte).await;
}

async fn write_frame(stream: &mut UnixStream, bytes: &[u8], limit: usize) -> io::Result<()> {
    write_frame_keep_open(stream, bytes, limit).await?;
    stream.shutdown().await
}

struct BoundedBytes {
    bytes: Vec<u8>,
    limit: usize,
}

impl io::Write for BoundedBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self
            .bytes
            .len()
            .checked_add(bytes.len())
            .is_none_or(|length| length > self.limit)
        {
            return Err(io::Error::other("MCP owner serialization limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialize_bounded(value: &impl serde::Serialize, limit: usize) -> io::Result<Vec<u8>> {
    let mut output = BoundedBytes {
        bytes: Vec::with_capacity(limit.min(4096)),
        limit,
    };
    serde_json::to_writer(&mut output, value)
        .map_err(|_| io::Error::other("invalid or oversized MCP owner message"))?;
    Ok(output.bytes)
}

async fn read_request(stream: &mut UnixStream, context: &Context) -> io::Result<OwnerRequest> {
    let bytes = read_frame_exact(stream, crate::input_budget::frame_bytes()).await?;
    let request: OwnerRequest = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::other("invalid MCP owner request"))?;
    if !request.valid_context(&context.id) {
        return Err(io::Error::other("MCP owner request context rejected"));
    }
    Ok(request)
}

async fn write_reply(stream: &mut UnixStream, reply: &OwnerReply) -> io::Result<()> {
    let limit = reply.max_wire_bytes();
    let bytes = serialize_bounded(reply, limit)?;
    write_frame(stream, &bytes, limit).await
}

async fn receive(
    mut stream: UnixStream,
    context: Arc<Context>,
    state: AppState,
    expected_token: [u8; OWNER_TOKEN_BYTES],
) -> io::Result<()> {
    if stream.peer_cred()?.uid() != uid() {
        return Err(io::Error::other("MCP owner peer rejected"));
    }
    let presented_token = tokio::time::timeout(IO_DEADLINE, async {
        let mut buf = [0_u8; OWNER_TOKEN_BYTES];
        stream.read_exact(&mut buf).await?;
        Ok::<_, io::Error>(buf)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MCP owner token deadline"))??;
    if !crate::auth::constant_time_eq(&presented_token, &expected_token) {
        return Err(io::Error::other("MCP owner auth token rejected"));
    }
    let request = tokio::time::timeout(IO_DEADLINE, read_request(&mut stream, &context))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MCP owner receive deadline"))??;
    let eval_deadline = super::evaluation_deadline(&state).await;
    let eval_deadline_at = tokio::time::Instant::now() + eval_deadline;
    // R18-M-3: propagate client disconnect/timeout cancellation immediately to
    // owner evaluation so HeldMcpApprovalGuard withdraws pending approval cards
    // and no late conflicting audit row or approval card survives fallback.
    let reply = tokio::select! {
        biased;
        () = wait_client_disconnect(&mut stream) => {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "MCP owner client disconnected before reply",
            ));
        }
        res = tokio::time::timeout_at(
            eval_deadline_at,
            evaluate_with_deadline(&state, request, Some(eval_deadline_at)),
        ) => {
            res.map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "MCP owner evaluation deadline")
            })?
        }
    };
    tokio::time::timeout(IO_DEADLINE, write_reply(&mut stream, &reply))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MCP owner write deadline"))?
}

fn listener_report(message: &'static str) -> ErrorReport {
    ErrorReport::new(
        ErrorCategory::InternalError,
        ErrorSeverity::Error,
        message.into(),
        String::new(),
    )
    .with_fingerprint("mcp.allocation_owner.listener")
}

fn record_listener_failure(state: &AppState, message: &'static str) {
    if let Ok(mut errors) = state.error_store.lock() {
        errors.push(listener_report(message));
    }
}

fn owner_required(state: &AppState) -> bool {
    state
        .config
        .try_read()
        .map_or(true, |config| config.allocations.enabled)
}

struct Receiver(JoinHandle<()>);

impl Drop for Receiver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) fn attach(router: axum::Router, state: AppState) -> axum::Router {
    let required = owner_required(&state);
    let Some(config_path) = state.config_file_path.as_deref() else {
        if required {
            record_listener_failure(
                &state,
                "The local MCP allocation owner could not start. Standalone gateways with allocation enforcement enabled will fail closed.",
            );
        }
        return router;
    };
    let context = match Context::new(config_path) {
        Ok(context) => context,
        Err(_) => {
            let config_absent = matches!(
                fs::symlink_metadata(config_path),
                Err(error) if error.kind() == io::ErrorKind::NotFound
            );
            if required || !config_absent {
                record_listener_failure(
                    &state,
                    "The local MCP allocation owner could not start. Standalone gateways with allocation enforcement enabled will fail closed.",
                );
            }
            return router;
        }
    };
    let (listener, lease) = match bind(&context) {
        Ok(bound) => bound,
        Err(_) => {
            record_listener_failure(
                &state,
                "The local MCP allocation owner could not start. Standalone gateways with allocation enforcement enabled will fail closed.",
            );
            return router;
        }
    };
    let auth_token = lease.auth_token;
    let context = Arc::new(context);
    let task = tokio::spawn(async move {
        let _lease = lease;
        let mut clients = JoinSet::new();
        loop {
            if clients.len() >= MAX_CLIENTS {
                let _ = clients.join_next().await;
                continue;
            }
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        record_listener_failure(
                            &state,
                            "The local MCP allocation owner stopped after a listener failure. Restart the proxy to restore standalone gateway enforcement.",
                        );
                        break;
                    };
                    clients.spawn(receive(stream, context.clone(), state.clone(), auth_token));
                }
                _ = clients.join_next(), if !clients.is_empty() => {}
            }
        }
        clients.abort_all();
        while clients.join_next().await.is_some() {}
    });
    router.layer(axum::Extension(Arc::new(Receiver(task))))
}

async fn exchange_inner(
    context: &Context,
    request: &OwnerRequest,
    contacted: &mut bool,
) -> io::Result<OwnerReply> {
    let sock_id_before = context.check_socket()?;
    let (token, token_id_before) = read_owner_token_with_identity(&context.token_path())?;
    let mut stream = UnixStream::connect(&context.socket).await?;
    let sock_id_after = context.check_socket()?;
    if sock_id_before != sock_id_after {
        return Err(io::Error::other("MCP owner socket changed during connect"));
    }
    let (token_after, token_id_after) = read_owner_token_with_identity(&context.token_path())?;
    if token_id_before != token_id_after || !crate::auth::constant_time_eq(&token, &token_after) {
        return Err(io::Error::other("MCP owner token changed during connect"));
    }
    if stream.peer_cred()?.uid() != uid() {
        return Err(io::Error::other("MCP owner receiver rejected"));
    }
    stream.write_all(&token).await?;
    let bytes = serialize_bounded(request, crate::input_budget::frame_bytes())?;
    // Keep the client write half open while awaiting the reply so the server
    // detects client timeout/disconnect immediately via EOF/error.
    write_frame_keep_open(&mut stream, &bytes, crate::input_budget::frame_bytes()).await?;
    // Contact becomes sticky only after peer verification and framed request
    // delivery: a rejected peer or pre-delivery failure does not poison the
    // client, while a lost reply after delivery never enables offline fallback.
    *contacted = true;
    let bytes = read_frame(&mut stream, request.max_reply_bytes()).await?;
    serde_json::from_slice(&bytes).map_err(|_| io::Error::other("invalid MCP owner reply"))
}

async fn exchange_context(
    context: &Context,
    mut request: OwnerRequest,
    deadline: Duration,
    contacted: &mut bool,
) -> io::Result<OwnerReply> {
    request.context.clone_from(&context.id);
    let expected = request.id;
    let reply = tokio::time::timeout(deadline, exchange_inner(context, &request, contacted))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MCP owner exchange deadline"))??;
    if reply.id() != expected {
        return Err(io::Error::other("MCP owner reply identity rejected"));
    }
    Ok(reply)
}

pub(super) async fn exchange(
    path: &Path,
    request: OwnerRequest,
    deadline: Duration,
    contacted: &mut bool,
) -> io::Result<OwnerReply> {
    let context = Context::new(path)?;
    exchange_context(&context, request, deadline, contacted).await
}

#[cfg(test)]
pub(super) struct HangingOwnerGuard {
    task: JoinHandle<()>,
    _lease: SocketLease,
}

#[cfg(test)]
impl Drop for HangingOwnerGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
pub(super) fn spawn_hanging_owner(config_path: &Path) -> io::Result<HangingOwnerGuard> {
    let context = Context::new(config_path)?;
    let (listener, lease) = bind(&context)?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _keep_open = stream;
                std::future::pending::<()>().await;
            });
        }
    });
    Ok(HangingOwnerGuard {
        task,
        _lease: lease,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn world() -> (tempfile::TempDir, PathBuf, Context) {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config = directory.path().join("config.json");
        fs::write(&config, "{}").unwrap();
        let mut context = Context::new(&config).unwrap();
        context.runtime = directory.path().join("owner-runtime");
        context.socket = context.runtime.join(format!("{}.sock", &context.id[..32]));
        context.receiver_lock = context.runtime.join(format!("{}.lock", &context.id[..32]));
        (directory, config, context)
    }

    fn request(id: uuid::Uuid) -> OwnerRequest {
        OwnerRequest {
            version: 1,
            context: "caller-value-must-be-overwritten".into(),
            id,
            session: uuid::Uuid::new_v4(),
            call_index: 3,
            config_revision: "0".repeat(64),
            server: "fixture-server".into(),
            server_digest: "1".repeat(64),
            tool: "shell".into(),
            arguments: json!({"command":"echo inert-owner-test"}),
            action: super::super::OwnerAction::Evaluate,
            poison_flag_reason: None,
            schema_drift_ask_reason: None,
            audit_event: None,
            client_cwd: None,
            post_tool_result: None,
        }
    }

    #[tokio::test]
    async fn exchange_uses_private_context_and_rejects_wrong_reply_identity() {
        let (_directory, _config, context) = world();
        let (listener, lease) = bind(&context).unwrap();
        let expected_token = lease.auth_token;
        let seen_context = context.id.clone();
        let server_context = context.clone();
        let wrong = uuid::Uuid::new_v4();
        let server = tokio::spawn(async move {
            let _lease = lease;
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut tok = [0_u8; OWNER_TOKEN_BYTES];
            stream.read_exact(&mut tok).await.unwrap();
            assert_eq!(tok, expected_token);
            let request = read_request(&mut stream, &server_context).await.unwrap();
            assert_eq!(request.context, seen_context);
            write_reply(
                &mut stream,
                &OwnerReply::Verdict {
                    id: wrong,
                    allowed: true,
                    reason: String::new(),
                    notice: None,
                },
            )
            .await
            .unwrap();
        });
        let result = exchange_context(
            &context,
            request(uuid::Uuid::new_v4()),
            Duration::from_secs(2),
            &mut false,
        )
        .await;
        assert!(result.is_err());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn exchange_accepts_a_bounded_matching_reply() {
        let (_directory, _config, context) = world();
        let (listener, lease) = bind(&context).unwrap();
        let expected_token = lease.auth_token;
        let server_context = context.clone();
        let id = uuid::Uuid::new_v4();
        let server = tokio::spawn(async move {
            let _lease = lease;
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut tok = [0_u8; OWNER_TOKEN_BYTES];
            stream.read_exact(&mut tok).await.unwrap();
            assert_eq!(tok, expected_token);
            let request = read_request(&mut stream, &server_context).await.unwrap();
            write_reply(
                &mut stream,
                &OwnerReply::Verdict {
                    id: request.id,
                    allowed: false,
                    reason: "fixture denial".into(),
                    notice: None,
                },
            )
            .await
            .unwrap();
        });
        let reply = exchange_context(&context, request(id), Duration::from_secs(2), &mut false)
            .await
            .unwrap();
        assert_eq!(reply.id(), id);
        assert!(matches!(
            reply,
            OwnerReply::Verdict {
                allowed: false,
                reason,
                ..
            } if reason == "fixture denial"
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn lease_preserves_active_socket_and_never_removes_a_replacement() {
        let (_directory, _config, context) = world();
        let (listener, lease) = bind(&context).unwrap();
        let identity = fs::symlink_metadata(&context.socket).unwrap();
        assert_eq!(identity.mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(&context.runtime).unwrap().mode() & 0o777,
            0o700
        );
        assert!(matches!(
            bind(&context),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock
        ));
        assert_eq!((identity.dev(), identity.ino()), {
            let current = fs::symlink_metadata(&context.socket).unwrap();
            (current.dev(), current.ino())
        });
        fs::remove_file(&context.socket).unwrap();
        let replacement = std::os::unix::net::UnixListener::bind(&context.socket).unwrap();
        fs::set_permissions(&context.socket, fs::Permissions::from_mode(0o600)).unwrap();
        let replacement_identity = fs::symlink_metadata(&context.socket).unwrap().ino();
        drop(listener);
        drop(lease);
        assert_eq!(
            fs::symlink_metadata(&context.socket).unwrap().ino(),
            replacement_identity
        );
        drop(replacement);
    }

    #[tokio::test]
    async fn malformed_oversized_and_context_mismatched_frames_are_rejected() {
        let (_directory, _config, context) = world();
        for bytes in [
            b"not-json".to_vec(),
            serde_json::to_vec(&request(uuid::Uuid::new_v4())).unwrap(),
        ] {
            let (listener, lease) = bind(&context).unwrap();
            let server_context = context.clone();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::time::timeout(IO_DEADLINE, read_request(&mut stream, &server_context))
                    .await
                    .unwrap()
            });
            let mut stream = UnixStream::connect(&context.socket).await.unwrap();
            write_frame(&mut stream, &bytes, crate::input_budget::frame_bytes())
                .await
                .unwrap();
            assert!(server.await.unwrap().is_err());
            drop(lease);
        }

        // On wide hosts the request ceiling can exceed the largest length
        // on this wire. Exercise the reader at a representable boundary.
        let frame_limit = crate::input_budget::frame_bytes().min(4096);
        let oversized = u32::try_from(frame_limit + 1).unwrap();
        let (listener, lease) = bind(&context).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::time::timeout(IO_DEADLINE, read_frame(&mut stream, frame_limit))
                .await
                .unwrap()
        });
        let mut stream = UnixStream::connect(&context.socket).await.unwrap();
        stream.write_all(&oversized.to_be_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let refusal = server.await.unwrap().unwrap_err();
        assert_eq!(refusal.to_string(), "MCP owner frame size rejected");
        drop(lease);
    }

    #[test]
    fn unsafe_runtime_directory_and_socket_are_rejected() {
        let (_directory, _config, context) = world();
        fs::create_dir(&context.runtime).unwrap();
        fs::set_permissions(&context.runtime, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(bind(&context).is_err());
        fs::set_permissions(&context.runtime, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&context.socket, "not-a-socket").unwrap();
        assert!(bind(&context).is_err());
        fs::remove_file(&context.socket).unwrap();
        std::os::unix::fs::symlink("config.json", &context.socket).unwrap();
        assert!(bind(&context).is_err());
    }

    #[test]
    fn symlinked_receiver_lock_is_rejected() {
        let (_directory, config, context) = world();
        fs::create_dir(&context.runtime).unwrap();
        fs::set_permissions(&context.runtime, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(config, &context.receiver_lock).unwrap();
        assert!(bind(&context).is_err());
        assert!(!context.socket.exists());
    }

    #[test]
    fn config_context_uses_the_complete_canonical_path_digest() {
        let (_directory, config, context) = world();
        let canonical = fs::canonicalize(config).unwrap();
        assert_eq!(
            context.id,
            format!("{:x}", Sha256::digest(canonical.as_os_str().as_bytes()))
        );
        assert_eq!(context.id.len(), 64);
    }

    #[test]
    fn serialization_rejects_a_reply_before_exceeding_the_wire_bound() {
        let reply = OwnerReply::Verdict {
            id: uuid::Uuid::new_v4(),
            allowed: false,
            reason: "x".repeat(super::super::MAX_STANDARD_REPLY_BYTES),
            notice: None,
        };
        assert!(serialize_bounded(&reply, super::super::MAX_STANDARD_REPLY_BYTES).is_err());
    }

    #[tokio::test]
    async fn a_lost_reply_latches_owner_contact_before_any_later_offline_fallback() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("config.json");
        fs::write(&path, "{}").unwrap();
        let context = Context::new(&path).unwrap();
        let (listener, lease) = bind(&context).unwrap();
        let expected_token = lease.auth_token;
        let mut client = super::super::OwnerClient::new(
            &path,
            &mw_core::config::ModelWardenConfig::default_valid(),
            &mw_core::config::McpServerConfig {
                name: "fixture".into(),
                ..Default::default()
            },
        );
        assert!(!client.required);
        let server = tokio::spawn(async move {
            let _lease = lease;
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut tok = [0_u8; OWNER_TOKEN_BYTES];
            stream.read_exact(&mut tok).await.unwrap();
            assert_eq!(tok, expected_token);
            let request = read_request(&mut stream, &context).await.unwrap();
            assert_eq!(request.arguments, json!({"command":"echo uncertain-owner"}));
            // Simulate evaluation followed by connection loss: no reply exists.
        });
        let session = uuid::Uuid::new_v4().to_string();
        let params = json!({"arguments":{"command":"echo uncertain-owner"}});
        assert!(
            client
                .evaluate(
                    uuid::Uuid::new_v4(),
                    &session,
                    1,
                    "shell",
                    &params,
                    None,
                    None,
                    Duration::from_secs(2),
                )
                .await
                .is_err()
        );
        server.await.unwrap();
        assert!(client.bound, "contact must survive a missing reply");
        assert!(
            client
                .evaluate(
                    uuid::Uuid::new_v4(),
                    &session,
                    2,
                    "shell",
                    &params,
                    None,
                    None,
                    Duration::from_secs(2),
                )
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn ninth_concurrent_client_is_queued_instead_of_dropped() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("config.json");
        let mut config = mw_core::config::ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = true;
        config.allocations.enabled = false;
        config.mcp_gateway.enabled = true;
        config.mcp_gateway.servers = vec![mw_core::config::McpServerConfig {
            name: "burst".into(),
            ..Default::default()
        }];
        let config = crate::free_config::effective_config(&config);
        fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let state = crate::server::config_write_state(
            Arc::new(tokio::sync::RwLock::new(config.clone())),
            path.clone(),
        );
        crate::pipeline::template::install_for_test(
            &state,
            &config,
            crate::pipeline::template::TemplateParts::test_stores(&state),
        )
        .await;
        let _router = attach(axum::Router::new(), state.clone());
        let context = Context::new(&path).unwrap();

        // Hold MAX_CLIENTS connections open without writing their request yet
        // (occupying all 8 active handler tasks).
        let mut holders = Vec::new();
        for _ in 0..MAX_CLIENTS {
            holders.push(UnixStream::connect(&context.socket).await.unwrap());
        }
        // Let the accept loop spawn all MAX_CLIENTS handlers.
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Spawn the 9th concurrent client while all 8 slots are occupied.
        let path_9 = path.clone();
        let config_9 = config.clone();
        let server_9 = config.mcp_gateway.servers[0].clone();
        let ninth = tokio::spawn(async move {
            let mut client = super::super::OwnerClient::new(&path_9, &config_9, &server_9);
            client
                .evaluate(
                    uuid::Uuid::new_v4(),
                    &uuid::Uuid::new_v4().to_string(),
                    1,
                    "echo",
                    &json!({"arguments": {"text": "ninth-client"}}),
                    None,
                    None,
                    Duration::from_secs(10),
                )
                .await
        });

        tokio::time::sleep(Duration::from_millis(40)).await;
        // Release one occupied slot; the queued 9th client must now be accepted
        // and receive a real verdict instead of a dropped connection.
        holders.pop();
        let result = tokio::time::timeout(Duration::from_secs(10), ninth)
            .await
            .expect("9th client timed out")
            .expect("9th client task panicked")
            .expect("9th client must not be dropped when MAX_CLIENTS are busy");
        assert!(
            matches!(result, Some(ref verdict) if verdict.allowed),
            "expected allowed verdict for 9th client, got {result:?}"
        );
        drop(holders);
    }

    #[test]
    fn r3_m1_owner_token_round_trips_with_0600_mode_and_rejects_wrong_size() {
        let (_directory, _config, context) = world();
        fs::create_dir_all(&context.runtime).unwrap();
        fs::set_permissions(&context.runtime, fs::Permissions::from_mode(0o700)).unwrap();
        let token_path = context.token_path();
        let token = generate_owner_token();
        let _id = write_owner_token(&token_path, &token).unwrap();
        let meta = fs::symlink_metadata(&token_path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(read_owner_token(&token_path).unwrap(), token);
        fs::write(&token_path, b"short").unwrap();
        assert!(read_owner_token(&token_path).is_err());

        // Hardlinked token file must be rejected.
        let _id = write_owner_token(&token_path, &token).unwrap();
        let link_path = context.runtime.join("token.hardlink");
        fs::hard_link(&token_path, &link_path).unwrap();
        assert!(read_owner_token(&token_path).is_err());
        let _ = fs::remove_file(&link_path);
    }

    #[tokio::test]
    async fn r18_m3_wait_client_disconnect_fires_on_drop_and_stays_pending_when_open() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let payload = br#"{"hello":1}"#;
        write_frame_keep_open(&mut client, payload, 1024)
            .await
            .unwrap();
        let got = read_frame_exact(&mut server, 1024).await.unwrap();
        assert_eq!(got, payload);

        let stayed_open = tokio::time::timeout(
            Duration::from_millis(50),
            wait_client_disconnect(&mut server),
        )
        .await;
        assert!(
            stayed_open.is_err(),
            "disconnect waiter must not fire while client write half remains open"
        );

        drop(client);
        let closed =
            tokio::time::timeout(Duration::from_secs(2), wait_client_disconnect(&mut server)).await;
        assert!(closed.is_ok(), "disconnect waiter must fire on client drop");
    }
}
