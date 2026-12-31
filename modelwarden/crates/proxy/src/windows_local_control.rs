//! Account-bound Windows named-pipe primitives for local proxy control.
//!
//! These helpers deliberately fail closed when the current account SID, a
//! protected pipe descriptor, peer identity, or first-instance claim cannot
//! be established. Pipe names are scoped to the canonical config path digest
//! and the account SID, so separate configs and accounts do not share an
//! endpoint.

#![cfg(windows)]

use std::{
    ffi::c_void, io, mem::size_of, os::windows::ffi::OsStrExt, path::Path, ptr::null_mut,
    time::Duration,
};

use sha2::Digest;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions,
    },
    sync::mpsc,
    task::JoinHandle,
};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HANDLE, LocalFree, SetLastError},
    Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    },
    Security::{
        EqualSid, GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    System::{
        Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
        Threading::{
            CreateMutexW, GetCurrentProcess, OpenProcess, OpenProcessToken,
            PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

#[cfg(test)]
const MAX_FRAME_BYTES: usize = 10 * 1024 * 1024;
const MAX_PIPE_INSTANCES: usize = 8;
const CLIENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Debug)]
pub(crate) struct AccountIdentity {
    sid_text: String,
    sid: Vec<u8>,
}

impl AccountIdentity {
    pub(crate) fn current() -> io::Result<Self> {
        let token = current_process_token()?;
        token_user_sid(token.as_raw_handle().cast())
    }

    pub(crate) fn endpoint_name(&self, purpose: &str, config_digest: &str) -> io::Result<String> {
        if purpose.is_empty()
            || !purpose
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || config_digest.len() != 64
            || !config_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Windows local endpoint identity",
            ));
        }
        let account = self
            .sid_text
            .bytes()
            .map(|byte| if byte == b'-' { '_' } else { byte as char })
            .collect::<String>();
        Ok(format!(
            r"\\.\pipe\ModelWarden.{purpose}.{account}.{config_digest}"
        ))
    }

    fn security_attributes(&self) -> io::Result<OwnedSecurityAttributes> {
        let sddl = format!("D:P(A;;GA;;;{})(A;;GA;;;SY)", self.sid_text);
        OwnedSecurityAttributes::from_sddl(&sddl)
    }

    pub(crate) fn acquire_endpoint_lease(
        &self,
        purpose: &str,
        config_digest: &str,
    ) -> io::Result<EndpointLease> {
        let name = self.endpoint_name(purpose, config_digest)?;
        let mutex_name = format!(
            "Global\\{}.lease",
            name.rsplit('\\').next().unwrap_or_default()
        );
        let wide = mutex_name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let attributes = self.security_attributes()?;
        unsafe { SetLastError(0) };
        // SAFETY: the name is NUL-terminated and the protected security
        // attributes remain alive for the synchronous CreateMutexW call.
        let handle = unsafe { CreateMutexW(&attributes.raw, 0, wide.as_ptr()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let already_exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        // SAFETY: CreateMutexW returned a non-null live kernel handle; this
        // standard owner closes it exactly once and is safe to move into the
        // Tokio task that retains the existence lease.
        let handle = unsafe { OwnedHandle::from_raw_handle(handle.cast()) };
        if already_exists {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "Windows local endpoint is already owned",
            ));
        }
        Ok(EndpointLease { _handle: handle })
    }

    fn matches_sid(&self, sid: *mut c_void) -> bool {
        if sid.is_null() || self.sid.is_empty() {
            return false;
        }
        // The SID bytes are owned by `self` and remain live for this call.
        unsafe { EqualSid(self.sid.as_ptr().cast_mut().cast(), sid) != 0 }
    }
}

pub(crate) struct EndpointLease {
    _handle: OwnedHandle,
}

pub(crate) fn config_path_digest(path: &Path) -> io::Result<String> {
    let canonical = std::fs::canonicalize(path)?;
    let digest = sha2::Sha256::digest(
        canonical
            .as_os_str()
            .encode_wide()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    Ok(format!("{digest:x}"))
}

pub(crate) fn create_server(
    identity: &AccountIdentity,
    name: &str,
    first_instance: bool,
) -> io::Result<NamedPipeServer> {
    let attributes = identity.security_attributes()?;
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first_instance)
        .reject_remote_clients(true)
        .pipe_mode(PipeMode::Byte)
        .max_instances(MAX_PIPE_INSTANCES)
        .in_buffer_size(64 * 1024)
        .out_buffer_size(64 * 1024);
    // SAFETY: `attributes` owns a correctly initialized SECURITY_ATTRIBUTES
    // and the descriptor remains alive for this synchronous CreateNamedPipe
    // call; Tokio stores its own kernel object afterwards.
    unsafe {
        options.create_with_security_attributes_raw(
            name,
            (&attributes.raw as *const SECURITY_ATTRIBUTES)
                .cast_mut()
                .cast(),
        )
    }
}

pub(crate) async fn connect_client(
    identity: &AccountIdentity,
    name: &str,
) -> io::Result<NamedPipeClient> {
    connect_client_waiting(identity, name, true).await
}

/// Connect within the shared bound. A busy existing endpoint is always
/// retried. An endpoint with no pipe instance (`NotFound`) is retried only
/// when `wait_for_absent` is set; otherwise that definite absence is returned
/// at once, matching a Unix connect to a missing socket.
pub(crate) async fn connect_client_waiting(
    identity: &AccountIdentity,
    name: &str,
    wait_for_absent: bool,
) -> io::Result<NamedPipeClient> {
    let deadline = tokio::time::Instant::now() + CLIENT_CONNECT_TIMEOUT;
    loop {
        match ClientOptions::new().pipe_mode(PipeMode::Byte).open(name) {
            Ok(client) => {
                validate_server_peer(&client, identity)?;
                return Ok(client);
            }
            Err(error)
                if (error.kind() == io::ErrorKind::WouldBlock
                    || (wait_for_absent && error.kind() == io::ErrorKind::NotFound))
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

pub(crate) fn validate_client_peer(
    server: &NamedPipeServer,
    identity: &AccountIdentity,
) -> io::Result<()> {
    let mut pid = 0_u32;
    // SAFETY: Tokio owns an open named-pipe server handle for the duration of
    // this call and the output pointer is valid.
    if unsafe { GetNamedPipeClientProcessId(server.as_raw_handle().cast(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let process = open_process(pid)?;
    let token = process_token(process.as_raw_handle().cast())?;
    let (sid, system) = token_user_sid_and_system(token.as_raw_handle().cast())?;
    if system || !identity.matches_sid(sid.as_ptr().cast_mut().cast()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Windows named-pipe client account rejected",
        ));
    }
    Ok(())
}

fn validate_server_peer(client: &NamedPipeClient, identity: &AccountIdentity) -> io::Result<()> {
    let mut pid = 0_u32;
    // SAFETY: Tokio owns an open named-pipe client handle for the duration of
    // this call and the output pointer is valid.
    if unsafe { GetNamedPipeServerProcessId(client.as_raw_handle().cast(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let process = open_process(pid)?;
    let token = process_token(process.as_raw_handle().cast())?;
    let (sid, system) = token_user_sid_and_system(token.as_raw_handle().cast())?;
    if system || !identity.matches_sid(sid.as_ptr().cast_mut().cast()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Windows named-pipe server account rejected",
        ));
    }
    Ok(())
}

pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut header = [0_u8; 4];
    reader.read_exact(&mut header).await?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > limit || length > crate::input_budget::frame_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows local IPC frame size rejected",
        ));
    }
    crate::input_budget::read_payload(reader, length).await
}

pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    limit: usize,
) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > limit || bytes.len() > crate::input_budget::frame_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows local IPC frame size rejected",
        ));
    }
    let length = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "IPC frame too large"))?;
    writer.write_all(&length.to_be_bytes()).await?;
    writer.write_all(bytes).await?;
    writer.flush().await
}

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ControlCommand {
    Activate,
    Clear,
    Stop,
    /// Read-only (owner D5): before an upgrade stops this instance, the
    /// installer asks how many approvals are open. It sends no event.
    Status,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlEvent {
    KillSwitch(bool),
    Stop,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlRequest {
    version: u8,
    config_digest: String,
    request_id: uuid::Uuid,
    command: ControlCommand,
}

impl ControlRequest {
    fn valid_for(&self, config_digest: &str) -> bool {
        self.version == 1 && self.config_digest == config_digest && !self.request_id.is_nil()
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlReply {
    version: u8,
    request_id: uuid::Uuid,
    accepted: bool,
    /// Only in a `status` reply, so `stop`, `activate` and `clear` replies stay
    /// byte-identical for older clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    open_holds: Option<u32>,
}

/// Counts the open approval holds and queued approvals for a `status` reply.
pub type StatusProbe = std::sync::Arc<dyn Fn() -> u32 + Send + Sync>;

pub struct ControlServer {
    events: mpsc::Receiver<ControlEvent>,
    task: JoinHandle<()>,
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ControlServer {
    /// Wait for the next authenticated same-account control event. `None`
    /// means the listener task ended and the serving process must fail closed.
    pub async fn recv(&mut self) -> Option<ControlEvent> {
        self.events.recv().await
    }
}

pub async fn start_control_server(
    config_path: &Path,
    status: StatusProbe,
) -> io::Result<ControlServer> {
    let config_digest = config_path_digest(config_path)?;
    let identity = AccountIdentity::current()?;
    let name = identity.endpoint_name("control", &config_digest)?;
    let lease = identity.acquire_endpoint_lease("control", &config_digest)?;
    let first = create_server(&identity, &name, true)?;
    let (sender, events) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        let _lease = lease;
        let mut next = Some(first);
        loop {
            let server = match next.take() {
                Some(server) => server,
                None => match create_server(&identity, &name, false) {
                    Ok(server) => server,
                    Err(_) => break,
                },
            };
            if server.connect().await.is_err() {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            let result = receive_control(server, &identity, &config_digest, &sender, &status).await;
            if result.is_err() {
                continue;
            }
        }
    });
    Ok(ControlServer { events, task })
}

async fn receive_control(
    mut pipe: NamedPipeServer,
    identity: &AccountIdentity,
    config_digest: &str,
    sender: &mpsc::Sender<ControlEvent>,
    status: &StatusProbe,
) -> io::Result<()> {
    validate_client_peer(&pipe, identity)?;
    let bytes = tokio::time::timeout(CLIENT_CONNECT_TIMEOUT, read_frame(&mut pipe, 1024))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "control request deadline"))??;
    let request: ControlRequest =
        serde_json::from_slice(&bytes).map_err(|_| io::Error::other("invalid control request"))?;
    let valid = request.valid_for(config_digest);
    // A command that changes state takes effect only after its acknowledgement
    // reached the client. Native x64 w4-v65: a stop queued before the reply let
    // the shutdown drop the ControlServer, which aborts this task mid-write, so
    // the upgrade saw no acknowledgement from a proxy that did stop.
    let (accepted, open_holds, pending) = match control_event(request.command) {
        Some(event) => match valid.then(|| sender.try_reserve()) {
            Some(Ok(permit)) => (true, None, Some((permit, event))),
            _ => (false, None, None),
        },
        // Status changes nothing; only an identity-valid request is answered.
        None => (valid, valid.then(|| status()), None),
    };
    let reply = ControlReply {
        version: 1,
        request_id: request.request_id,
        accepted,
        open_holds,
    };
    let bytes = serde_json::to_vec(&reply).map_err(|_| io::Error::other("control ack failed"))?;
    tokio::time::timeout(CLIENT_CONNECT_TIMEOUT, write_frame(&mut pipe, &bytes, 256))
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "control acknowledgement deadline")
        })??;
    if !accepted {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "control request identity or receiver state rejected",
        ));
    }
    if let Some((permit, event)) = pending {
        // The reply said "accepted", so the event is always sent now. Waiting
        // (bounded) for the client to close its end first only gives it time
        // to read the reply before a shutdown can take the pipe away (Reviewer).
        // The listener is serial, so a client that hangs after reading delays
        // the next caller by up to this bound. An abort during the wait (the
        // ControlServer already being dropped at shutdown) drops the permit
        // unsent; no await separates the wait from the send (Reviewer).
        let mut probe = [0_u8; 1];
        let _ = tokio::time::timeout(CLIENT_CONNECT_TIMEOUT, pipe.read(&mut probe)).await;
        permit.send(event);
    }
    Ok(())
}

fn control_event(command: ControlCommand) -> Option<ControlEvent> {
    match command {
        ControlCommand::Activate => Some(ControlEvent::KillSwitch(true)),
        ControlCommand::Clear => Some(ControlEvent::KillSwitch(false)),
        ControlCommand::Stop => Some(ControlEvent::Stop),
        ControlCommand::Status => None,
    }
}

pub async fn request_control(config_path: &Path, command: ControlCommand) -> io::Result<()> {
    let config_digest = config_path_digest(config_path)?;
    let identity = AccountIdentity::current()?;
    let name = identity.endpoint_name("control", &config_digest)?;
    let mut pipe = connect_client(&identity, &name).await?;
    let request_id = uuid::Uuid::new_v4();
    let request = ControlRequest {
        version: 1,
        config_digest,
        request_id,
        command,
    };
    let bytes = serde_json::to_vec(&request)
        .map_err(|_| io::Error::other("control request serialization failed"))?;
    tokio::time::timeout(CLIENT_CONNECT_TIMEOUT, async {
        write_frame(&mut pipe, &bytes, 1024).await?;
        let bytes = read_frame(&mut pipe, 256).await?;
        let reply: ControlReply = serde_json::from_slice(&bytes)
            .map_err(|_| io::Error::other("invalid control reply"))?;
        if reply.version != 1 || reply.request_id != request_id || !reply.accepted {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Windows local control was not accepted",
            ));
        }
        Ok(())
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "Windows local control exchange deadline",
        )
    })?
}

struct OwnedSecurityAttributes {
    raw: SECURITY_ATTRIBUTES,
}

impl OwnedSecurityAttributes {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let wide = sddl.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let mut descriptor: *mut c_void = null_mut();
        // SAFETY: `wide` is NUL-terminated and `descriptor` is a valid output.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            raw: SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            },
        })
    }
}

impl Drop for OwnedSecurityAttributes {
    fn drop(&mut self) {
        if !self.raw.lpSecurityDescriptor.is_null() {
            // SAFETY: the descriptor was allocated by ConvertString... and
            // has not been freed before.
            unsafe { LocalFree(self.raw.lpSecurityDescriptor) };
            self.raw.lpSecurityDescriptor = null_mut();
        }
    }
}

fn current_process_token() -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle and `token` is a valid
    // output pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: successful OpenProcessToken populated a distinct owned token
        // handle; OwnedHandle closes it once with CloseHandle.
        Ok(unsafe { OwnedHandle::from_raw_handle(token.cast()) })
    }
}

fn open_process(pid: u32) -> io::Result<OwnedHandle> {
    // SAFETY: the PID is supplied by the operating system from a pipe handle.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: successful OpenProcess returned a distinct owned process
        // handle; OwnedHandle closes it once with CloseHandle.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle.cast()) })
    }
}

fn process_token(process: HANDLE) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: `process` is an owned process handle and `token` is a valid
    // output pointer.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: successful OpenProcessToken populated a distinct owned token
        // handle; OwnedHandle closes it once with CloseHandle.
        Ok(unsafe { OwnedHandle::from_raw_handle(token.cast()) })
    }
}

fn token_user_sid(token: HANDLE) -> io::Result<AccountIdentity> {
    let (sid, system) = token_user_sid_and_system(token)?;
    if system {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SYSTEM cannot own a per-user ModelWarden endpoint",
        ));
    }
    let mut string_sid = null_mut();
    // SAFETY: `sid` contains one complete SID copied from the process token.
    if unsafe { ConvertSidToStringSidW(sid.as_ptr().cast_mut().cast(), &mut string_sid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let text = unsafe { wide_ptr_to_string(string_sid) };
    // SAFETY: ConvertSidToStringSidW allocated this buffer with LocalAlloc.
    unsafe { LocalFree(string_sid.cast()) };
    Ok(AccountIdentity {
        sid_text: text?,
        sid,
    })
}

fn token_user_sid_and_system(token: HANDLE) -> io::Result<(Vec<u8>, bool)> {
    let mut required = 0_u32;
    // SAFETY: null/zero is the documented size query for GetTokenInformation.
    let first = unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut required) };
    if first != 0 || required == 0 {
        return Err(io::Error::other("unexpected token SID query result"));
    }
    let mut storage = vec![0_usize; (required as usize).div_ceil(size_of::<usize>())];
    // SAFETY: `storage` is suitably aligned and sized according to the first
    // query; `token` is an open token handle.
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            storage.as_mut_ptr().cast(),
            required,
            &mut required,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful TokenUser query initializes a TOKEN_USER at the
    // beginning of the buffer; its SID is valid for the buffer lifetime.
    let user = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
    let sid_ptr = user.User.Sid;
    if sid_ptr.is_null() {
        return Err(io::Error::other("process token has no primary account SID"));
    }
    let length = unsafe { windows_sys::Win32::Security::GetLengthSid(sid_ptr) } as usize;
    if length == 0 || length > 1024 {
        return Err(io::Error::other(
            "process token returned an invalid account SID",
        ));
    }
    let sid = unsafe { std::slice::from_raw_parts(sid_ptr.cast::<u8>(), length) }.to_vec();
    // S-1-5-18 is LocalSystem. The protocol rejects it even though the DACL
    // includes SYSTEM for administrative cleanup and diagnostics.
    let system = sid == [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    Ok((sid, system))
}

unsafe fn wide_ptr_to_string(pointer: *const u16) -> io::Result<String> {
    if pointer.is_null() {
        return Err(io::Error::other("Windows returned a null SID string"));
    }
    let mut length = 0_usize;
    // SAFETY: caller provides a NUL-terminated buffer from a Windows SID
    // formatter. The length cap prevents unbounded scanning on corruption.
    while length < 256 && unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }
    if length == 256 {
        return Err(io::Error::other("Windows returned an oversized SID string"));
    }
    String::from_utf16(unsafe { std::slice::from_raw_parts(pointer, length) })
        .map_err(|_| io::Error::other("Windows returned malformed SID text"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_contains_account_and_canonical_config_digest() {
        let identity = AccountIdentity {
            sid_text: "S-1-5-21-100-200-300-1001".into(),
            sid: vec![1],
        };
        let digest = "ab".repeat(32);
        let name = identity.endpoint_name("owner", &digest).unwrap();
        assert!(name.starts_with(r"\\.\pipe\ModelWarden.owner.S_1_5_21_100_200_300_1001."));
        assert!(name.ends_with(&digest));
        assert!(identity.endpoint_name("owner", "not-a-digest").is_err());
        assert!(identity.endpoint_name("owner/other", &digest).is_err());
    }

    #[test]
    fn sddl_is_protected_and_restricts_access_to_account_and_system() {
        let identity = AccountIdentity {
            sid_text: "S-1-5-21-100-200-300-1001".into(),
            sid: vec![1],
        };
        let sddl = format!("D:P(A;;GA;;;{})(A;;GA;;;SY)", identity.sid_text);
        assert!(sddl.starts_with("D:P"));
        assert!(sddl.contains(";;;S-1-5-21-100-200-300-1001)"));
        assert!(sddl.ends_with("(A;;GA;;;SY)"));
        assert!(!sddl.contains("WD"));
        assert!(!sddl.contains("AN"));
    }

    /// A real named-pipe pair for `receive_control`, unique per test.
    async fn control_pair(
        sender: mpsc::Sender<ControlEvent>,
    ) -> (NamedPipeClient, JoinHandle<io::Result<()>>, String) {
        let identity = AccountIdentity::current().unwrap();
        let digest = format!(
            "{:x}",
            sha2::Sha256::digest(uuid::Uuid::new_v4().as_bytes())
        );
        let name = identity.endpoint_name("controltest", &digest).unwrap();
        let server = create_server(&identity, &name, true).unwrap();
        let server_identity = identity.clone();
        let server_digest = digest.clone();
        let task = tokio::spawn(async move {
            server.connect().await?;
            let status: StatusProbe = std::sync::Arc::new(|| 0);
            receive_control(server, &server_identity, &server_digest, &sender, &status).await
        });
        let client = connect_client(&identity, &name).await.unwrap();
        (client, task, digest)
    }

    async fn send_request(
        client: &mut NamedPipeClient,
        digest: &str,
        command: ControlCommand,
    ) -> ControlReply {
        let request = ControlRequest {
            version: 1,
            config_digest: digest.to_string(),
            request_id: uuid::Uuid::new_v4(),
            command,
        };
        write_frame(client, &serde_json::to_vec(&request).unwrap(), 1024)
            .await
            .unwrap();
        serde_json::from_slice(&read_frame(client, 256).await.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn stop_takes_effect_only_after_the_client_has_the_acknowledgement() {
        // Native x64 w4-v65: the stop was queued before the reply, so a fast
        // shutdown aborted the reply and P2 refused an upgrade that had stopped
        // the proxy.
        let (sender, mut events) = mpsc::channel(8);
        let (mut client, task, digest) = control_pair(sender).await;
        let reply = send_request(&mut client, &digest, ControlCommand::Stop).await;
        assert!(reply.accepted);
        // The client holds the reply, but nothing is queued until it closes.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(events.try_recv().is_err());
        drop(client);
        let event = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .unwrap();
        assert_eq!(event, Some(ControlEvent::Stop));
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn an_accepted_command_takes_effect_even_if_the_client_closes_late() {
        // "accepted" never lies the other way either: after the bounded wait the
        // event is sent although the client still holds its end (Reviewer).
        let (sender, mut events) = mpsc::channel(8);
        let (mut client, task, digest) = control_pair(sender).await;
        let reply = send_request(&mut client, &digest, ControlCommand::Activate).await;
        assert!(reply.accepted);
        task.await.unwrap().unwrap();
        assert_eq!(events.try_recv().ok(), Some(ControlEvent::KillSwitch(true)));
        drop(client);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn request_control_is_acknowledged_by_a_proxy_that_stops_at_once() {
        // Reviewer: the serving loop drops its ControlServer the moment Stop
        // arrives (as main's shutdown does), which aborts the listener task.
        // The client must still receive its acknowledgement.
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.json");
        std::fs::write(&config, "{}").unwrap();
        let status: StatusProbe = std::sync::Arc::new(|| 0);
        let mut server = start_control_server(&config, status).await.unwrap();
        let receiver = tokio::spawn(async move {
            let event = server.recv().await;
            drop(server);
            event
        });
        request_control(&config, ControlCommand::Stop)
            .await
            .unwrap();
        assert_eq!(receiver.await.unwrap(), Some(ControlEvent::Stop));
    }

    #[tokio::test]
    async fn frame_limits_reject_zero_and_oversized_lengths() {
        for length in [0_u32, (MAX_FRAME_BYTES + 1) as u32] {
            let (mut writer, mut reader) = tokio::io::duplex(16);
            writer.write_all(&length.to_be_bytes()).await.unwrap();
            assert!(read_frame(&mut reader, MAX_FRAME_BYTES).await.is_err());
        }
    }

    #[test]
    fn control_commands_remain_distinct_and_config_bound() {
        assert_eq!(
            control_event(ControlCommand::Activate),
            Some(ControlEvent::KillSwitch(true))
        );
        assert_eq!(
            control_event(ControlCommand::Clear),
            Some(ControlEvent::KillSwitch(false))
        );
        assert_eq!(
            control_event(ControlCommand::Stop),
            Some(ControlEvent::Stop)
        );
        // Status is read-only: it never becomes an event.
        assert_eq!(control_event(ControlCommand::Status), None);
        let request = ControlRequest {
            version: 1,
            config_digest: "a".repeat(64),
            request_id: uuid::Uuid::new_v4(),
            command: ControlCommand::Stop,
        };
        assert!(request.valid_for(&"a".repeat(64)));
        assert!(!request.valid_for(&"b".repeat(64)));
    }

    #[test]
    fn status_reply_carries_open_holds_and_other_replies_stay_identical() {
        let request_id = uuid::Uuid::new_v4();
        let stop = ControlReply {
            version: 1,
            request_id,
            accepted: true,
            open_holds: None,
        };
        let text = serde_json::to_string(&stop).unwrap();
        assert_eq!(
            text,
            format!(r#"{{"version":1,"request_id":"{request_id}","accepted":true}}"#)
        );
        let status = ControlReply {
            version: 1,
            request_id,
            accepted: true,
            open_holds: Some(3),
        };
        let text = serde_json::to_string(&status).unwrap();
        assert!(text.ends_with(r#""accepted":true,"open_holds":3}"#));
        assert!(text.len() <= 256, "the reply frame bound is 256 bytes");
        let parsed: ControlReply = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed.open_holds, Some(3));
        let command: ControlCommand = serde_json::from_str(r#""status""#).unwrap();
        assert_eq!(command, ControlCommand::Status);
    }
}
