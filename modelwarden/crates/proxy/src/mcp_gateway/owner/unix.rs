use super::{OwnerReply, OwnerRequest, evaluate};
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

const MAX_REQUEST_BYTES: usize = 10 * 1024 * 1024;
const MAX_REPLY_BYTES: usize = 64 * 1024;
const MAX_CLIENTS: usize = 8;
const IO_DEADLINE: Duration = Duration::from_secs(2);
const EVALUATION_DEADLINE: Duration = Duration::from_secs(60);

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

    fn check_socket(&self) -> io::Result<()> {
        check_directory(&self.runtime)?;
        let metadata = fs::symlink_metadata(&self.socket)?;
        if !metadata.file_type().is_socket() || !private(&metadata) {
            return Err(io::Error::other("unsafe MCP owner socket"));
        }
        Ok(())
    }
}

struct SocketLease {
    _lock: FileLease,
    path: PathBuf,
    identity: (u64, u64),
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
    let lease = SocketLease {
        _lock: lock,
        path: context.socket.clone(),
        identity: (metadata.dev(), metadata.ino()),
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
    let mut bytes = vec![0_u8; length];
    stream.read_exact(&mut bytes).await?;
    let mut trailing = [0_u8; 1];
    if stream.read(&mut trailing).await? != 0 {
        return Err(io::Error::other("MCP owner trailing frame data rejected"));
    }
    Ok(bytes)
}

async fn write_frame(stream: &mut UnixStream, bytes: &[u8], limit: usize) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > limit || bytes.len() > u32::MAX as usize {
        return Err(io::Error::other("MCP owner frame size rejected"));
    }
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(bytes).await?;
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
    let bytes = read_frame(stream, MAX_REQUEST_BYTES).await?;
    let request: OwnerRequest = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::other("invalid MCP owner request"))?;
    if !request.valid_context(&context.id) {
        return Err(io::Error::other("MCP owner request context rejected"));
    }
    Ok(request)
}

async fn write_reply(stream: &mut UnixStream, reply: &OwnerReply) -> io::Result<()> {
    let bytes = serialize_bounded(reply, MAX_REPLY_BYTES)?;
    write_frame(stream, &bytes, MAX_REPLY_BYTES).await
}

async fn receive(mut stream: UnixStream, context: Arc<Context>, state: AppState) -> io::Result<()> {
    if stream.peer_cred()?.uid() != uid() {
        return Err(io::Error::other("MCP owner peer rejected"));
    }
    let request = tokio::time::timeout(IO_DEADLINE, read_request(&mut stream, &context))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MCP owner receive deadline"))??;
    let reply = tokio::time::timeout(EVALUATION_DEADLINE, evaluate(&state, request))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MCP owner evaluation deadline"))?;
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
    let context = Arc::new(context);
    let task = tokio::spawn(async move {
        let _lease = lease;
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        record_listener_failure(
                            &state,
                            "The local MCP allocation owner stopped after a listener failure. Restart the proxy to restore standalone gateway enforcement.",
                        );
                        break;
                    };
                    if clients.len() < MAX_CLIENTS {
                        clients.spawn(receive(stream, context.clone(), state.clone()));
                    }
                }
                _ = clients.join_next(), if !clients.is_empty() => {}
            }
        }
    });
    router.layer(axum::Extension(Arc::new(Receiver(task))))
}

async fn exchange_inner(
    context: &Context,
    request: &OwnerRequest,
    contacted: &mut bool,
) -> io::Result<OwnerReply> {
    context.check_socket()?;
    let mut stream = UnixStream::connect(&context.socket).await?;
    // Contact is sticky before any write: a lost reply must never enable a
    // later offline fallback that skips an owner which may have evaluated.
    *contacted = true;
    if stream.peer_cred()?.uid() != uid() {
        return Err(io::Error::other("MCP owner receiver rejected"));
    }
    let bytes = serialize_bounded(request, MAX_REQUEST_BYTES)?;
    write_frame(&mut stream, &bytes, MAX_REQUEST_BYTES).await?;
    let bytes = read_frame(&mut stream, MAX_REPLY_BYTES).await?;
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
        }
    }

    #[tokio::test]
    async fn exchange_uses_private_context_and_rejects_wrong_reply_identity() {
        let (_directory, _config, context) = world();
        let (listener, _lease) = bind(&context).unwrap();
        let seen_context = context.id.clone();
        let server_context = context.clone();
        let wrong = uuid::Uuid::new_v4();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request(&mut stream, &server_context).await.unwrap();
            assert_eq!(request.context, seen_context);
            write_reply(
                &mut stream,
                &OwnerReply::Verdict {
                    id: wrong,
                    allowed: true,
                    reason: String::new(),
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
        let (listener, _lease) = bind(&context).unwrap();
        let server_context = context.clone();
        let id = uuid::Uuid::new_v4();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request(&mut stream, &server_context).await.unwrap();
            write_reply(
                &mut stream,
                &OwnerReply::Verdict {
                    id: request.id,
                    allowed: false,
                    reason: "fixture denial".into(),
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
            write_frame(&mut stream, &bytes, MAX_REQUEST_BYTES)
                .await
                .unwrap();
            assert!(server.await.unwrap().is_err());
            drop(lease);
        }

        let (listener, lease) = bind(&context).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::time::timeout(IO_DEADLINE, read_frame(&mut stream, MAX_REQUEST_BYTES))
                .await
                .unwrap()
        });
        let mut stream = UnixStream::connect(&context.socket).await.unwrap();
        stream
            .write_all(&((MAX_REQUEST_BYTES as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        assert!(server.await.unwrap().is_err());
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
            reason: "x".repeat(MAX_REPLY_BYTES),
        };
        assert!(serialize_bounded(&reply, MAX_REPLY_BYTES).is_err());
    }

    #[tokio::test]
    async fn a_lost_reply_latches_owner_contact_before_any_later_offline_fallback() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("config.json");
        fs::write(&path, "{}").unwrap();
        let context = Context::new(&path).unwrap();
        let (listener, lease) = bind(&context).unwrap();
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
                    Duration::from_secs(2)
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
                    Duration::from_secs(2)
                )
                .await
                .is_err()
        );
    }
}
