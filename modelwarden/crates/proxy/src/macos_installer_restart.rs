//! macOS D5: an unprivileged, detached installer worker. No shell executes
//! recorded data; identity refusal leaves the process untouched and visible.
use crate::instance_manifest::{InstanceManifest, LaunchMode, MAX_MANIFEST_BYTES};
use async_trait::async_trait;
use mw_core::sensitive_file;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    ffi::{CStr, OsString},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[path = "macos_installer_restart_native.rs"]
mod native;
pub use native::{ProcessIdentity, process_identity};
pub const PACKAGE_EXE: &str = "/usr/local/libexec/modelwarden/mw-proxy";
const OUTGOING: &str = "/usr/local/share/modelwarden/outgoing-executable.json";
const PRIVATE_OUTGOING_FILE: &str = "outgoing-executable.json";
const STOP_TIMEOUT: Duration = Duration::from_secs(45);
const HEALTH_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RESULT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Commit,
    Worker,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Outgoing {
    device: u64,
    inode: u64,
}

#[derive(Debug, Serialize)]
struct Outcome {
    pid: Option<u32>,
    config_path: Option<String>,
    outcome: &'static str,
    new_pid: Option<u32>,
    reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason_code: Option<&'static str>,
    command: Option<String>,
}
impl Outcome {
    fn blocked(code: &'static str, reason: impl Into<String>) -> Self {
        Self {
            pid: None,
            config_path: None,
            outcome: "blocked",
            new_pid: None,
            reason: Some(reason.into()),
            reason_code: Some(code),
            command: None,
        }
    }
    fn set(&mut self, outcome: &'static str, code: &'static str, reason: impl Into<String>) {
        self.outcome = outcome;
        self.reason_code = Some(code);
        self.reason = Some(reason.into());
    }
}

#[derive(Clone, Copy, Debug)]
struct LaunchRefusal {
    code: &'static str,
    reason: &'static str,
}

fn unprivileged_uid(real: u32, effective: u32) -> io::Result<u32> {
    if effective == 0 || real != effective {
        Err(io::Error::other(
            "restart helper requires an unprivileged user",
        ))
    } else {
        Ok(effective)
    }
}

#[derive(Serialize)]
struct Report {
    schema_version: u8,
    operation: &'static str,
    utc: String,
    notes: Vec<String>,
    instances: Vec<Outcome>,
}

/// Resolve by effective UID, without trusting a caller's HOME/USER for paths.
/// sudo -u '#uid' -H establishes the user's environment for secret references;
/// it never chooses the identity used by the worker.
fn user_home() -> io::Result<PathBuf> {
    let uid = unprivileged_uid(unsafe { libc::getuid() }, unsafe { libc::geteuid() })?;
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    let mut storage = vec![0u8; 64 * 1024];
    // SAFETY: getpwuid_r writes only to the supplied passwd and byte buffer;
    // the returned directory is copied before either buffer is dropped.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            entry.as_mut_ptr(),
            storage.as_mut_ptr().cast(),
            storage.len(),
            &mut result,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    if result.is_null() {
        return Err(io::Error::other("UID has no home directory"));
    }
    let entry = unsafe { entry.assume_init() };
    if entry.pw_dir.is_null() {
        return Err(io::Error::other("UID has no home directory"));
    }
    let home = unsafe { CStr::from_ptr(entry.pw_dir) }
        .to_str()
        .map_err(|_| io::Error::other("home is not UTF-8"))?;
    let home = PathBuf::from(home);
    if !home.is_absolute() {
        return Err(io::Error::other("home is not absolute"));
    }
    Ok(home)
}

fn open_log(home: &Path) -> io::Result<File> {
    let dir = home.join("Library/Logs/ModelWarden");
    sensitive_file::create_private_directory_tree(&dir)?;
    let log = sensitive_file::open_protected_file_for_append(&dir.join("installer-restart.log"))?;
    log.file().try_clone()
}

/// Two-call confstr seam: the reported size includes the trailing NUL.
/// Reject truncation/size drift, embedded NUL, empty and non-absolute paths.
fn tmpdir_from_confstr(mut query: impl FnMut(Option<&mut [u8]>) -> usize) -> io::Result<PathBuf> {
    let required = query(None);
    if !(2..=4096).contains(&required) {
        return Err(io::Error::other("TMPDIR baseline confstr size unavailable"));
    }
    let mut bytes = vec![0u8; required];
    if query(Some(&mut bytes)) != required {
        return Err(io::Error::other(
            "TMPDIR baseline confstr value unavailable or changed",
        ));
    }
    let value = CStr::from_bytes_with_nul(&bytes)
        .map_err(|_| io::Error::other("TMPDIR baseline contains an invalid NUL"))?
        .to_str()
        .map_err(|_| io::Error::other("TMPDIR baseline is not UTF-8"))?;
    let path = PathBuf::from(value);
    if value.is_empty() || !path.is_absolute() {
        return Err(io::Error::other("TMPDIR baseline is empty or not absolute"));
    }
    Ok(path)
}

fn darwin_user_tmpdir() -> io::Result<PathBuf> {
    tmpdir_from_confstr(|buffer| {
        let (pointer, length) = match buffer {
            Some(bytes) => (bytes.as_mut_ptr().cast(), bytes.len()),
            None => (std::ptr::null_mut(), 0),
        };
        // SAFETY: first call uses null/zero for the size; the second supplies
        // exactly the writable capacity. Darwin resolves this for geteuid().
        unsafe { libc::confstr(libc::_CS_DARWIN_USER_TEMP_DIR, pointer, length) }
    })
}

#[derive(Clone)]
struct TmpdirInspection {
    canonical: PathBuf,
    directory: bool,
    symlink: bool,
    uid: u32,
    mode: u32,
}

fn inspect_user_tmpdir(path: &Path) -> io::Result<TmpdirInspection> {
    // Strip trailing separators before lstat: lstat("symlink/") can otherwise
    // resolve the final component. This function never creates or writes here.
    let normalized: PathBuf = path.components().collect();
    let metadata = std::fs::symlink_metadata(&normalized)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(io::Error::other(
            "TMPDIR baseline final component is not a real directory",
        ));
    }
    Ok(TmpdirInspection {
        // canonicalize uses the native realpath resolution on macOS.
        canonical: std::fs::canonicalize(normalized)?,
        directory: metadata.is_dir(),
        symlink: metadata.file_type().is_symlink(),
        uid: metadata.uid(),
        mode: metadata.mode(),
    })
}

fn validate_user_tmpdir(
    path: &Path,
    expected_uid: u32,
    inspect: impl FnOnce(&Path) -> io::Result<TmpdirInspection>,
) -> io::Result<PathBuf> {
    if !path.is_absolute()
        || path.as_os_str().is_empty()
        || path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(io::Error::other(
            "TMPDIR baseline is not an absolute directory",
        ));
    }
    let observed = inspect(path)?;
    if !observed.directory
        || observed.symlink
        || observed.uid != expected_uid
        || observed.mode & 0o077 != 0
    {
        return Err(io::Error::other(
            "TMPDIR baseline has unsafe type, owner or permissions",
        ));
    }
    let permitted = [Path::new("/private/var/folders"), Path::new("/var/folders")]
        .iter()
        .any(|root| observed.canonical.starts_with(root) && observed.canonical.as_path() != *root);
    if !permitted {
        return Err(io::Error::other(
            "TMPDIR baseline realpath is outside /var/folders",
        ));
    }
    Ok(observed.canonical)
}

/// Worker-only seam. Verify credentials BEFORE confstr; neither an inherited
/// environment value nor a manifest field participates in resolution.
fn worker_tmpdir(
    real_uid: u32,
    effective_uid: u32,
    resolve: impl FnOnce() -> io::Result<PathBuf>,
    inspect: impl FnOnce(&Path) -> io::Result<TmpdirInspection>,
) -> io::Result<PathBuf> {
    let uid = unprivileged_uid(real_uid, effective_uid)?;
    validate_user_tmpdir(&resolve()?, uid, inspect)
}

/// Commit strips inherited TMPDIR but does not resolve/install an OS value in
/// the worker environment. Only the eventual proxy child's env receives it.
fn worker_environment(
    inherited: impl IntoIterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    inherited
        .into_iter()
        .filter(|(name, _)| name != "TMPDIR")
        .collect()
}

/// Commit itself returns as soon as posix_spawn has started an independent
/// session. Only the private worker waits for SIGTERM/health, never Installer.app.
pub async fn run(action: Action) -> io::Result<()> {
    let home = user_home()?;
    let log = open_log(&home)?;
    match action {
        Action::Commit => {
            snapshot_outgoing_for_worker(&home);
            let environment = worker_environment(std::env::vars_os());
            native::spawn(
                Path::new(PACKAGE_EXE),
                &["installer-restart".into(), "worker".into()],
                &home,
                &environment,
                &log,
            )?;
            Ok(())
        }
        Action::Worker => {
            // Already the target UID after sudo; failures are retained as a
            // missing backend baseline so each restartable instance gets a
            // visible tmpdir_unavailable receipt rather than an early exit.
            let tmpdir = worker_tmpdir(
                unsafe { libc::getuid() },
                unsafe { libc::geteuid() },
                darwin_user_tmpdir,
                inspect_user_tmpdir,
            )
            .ok();
            if let Some(path) = &tmpdir {
                let _ = writeln!(&log, "TMPDIR {}", path.display());
            }
            commit(&home, log, tmpdir).await
        }
    }
}

fn trusted_root_chain(path: &Path) -> io::Result<()> {
    for ancestor in path.ancestors() {
        let m = std::fs::symlink_metadata(ancestor)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(io::Error::other(
                "outgoing identity has an untrusted parent",
            ));
        }
    }
    Ok(())
}

fn read_outgoing_at(path: &Path) -> io::Result<Outgoing> {
    trusted_root_chain(
        path.parent()
            .ok_or_else(|| io::Error::other("no receipt parent"))?,
    )?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file()
        || m.uid() != 0
        || m.mode() & 0o7777 != 0o644
        || m.nlink() != 1
        || m.len() > 1024
    {
        return Err(io::Error::other(
            "outgoing identity is not a root-owned 0644 regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(1025).read_to_end(&mut bytes)?;
    if bytes.len() > 1024 {
        return Err(io::Error::other("outgoing identity is oversized"));
    }
    let receipt: Outgoing = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::other("invalid outgoing identity"))?;
    if receipt.inode == 0 {
        return Err(io::Error::other("missing outgoing inode"));
    }
    Ok(receipt)
}

fn snapshot_outgoing_for_worker(home: &Path) {
    let Ok(receipt) = read_outgoing_at(Path::new(OUTGOING)) else {
        return;
    };
    let transactions = home
        .join("Library/Application Support/modelwarden")
        .join("InstallerTransactions");
    if sensitive_file::create_private_directory_tree(&transactions).is_err() {
        return;
    }
    if let Ok(bytes) = serde_json::to_vec(&receipt) {
        let _ = sensitive_file::write_protected_file_sync(
            &transactions.join(PRIVATE_OUTGOING_FILE),
            &bytes,
        );
    }
}

fn read_private_outgoing_snapshot(transactions: &Path) -> io::Result<Outgoing> {
    let path = transactions.join(PRIVATE_OUTGOING_FILE);
    let snapshot = sensitive_file::read_sensitive_file_snapshot_sync(&path, 1024)?;
    let _ = sensitive_file::remove_protected_file_if_identity(&path, &snapshot.identity);
    let receipt: Outgoing = serde_json::from_slice(&snapshot.bytes)
        .map_err(|_| io::Error::other("invalid private outgoing identity snapshot"))?;
    if receipt.inode == 0 {
        return Err(io::Error::other("missing outgoing inode"));
    }
    Ok(receipt)
}

fn identity_matches(
    m: &InstanceManifest,
    live: ProcessIdentity,
    outgoing: Outgoing,
    uid: u32,
) -> bool {
    m.executable == PACKAGE_EXE
        && live.uid == uid
        && m.unix_identity.as_ref().is_some_and(|recorded| {
            recorded.start_time_us == live.start_time_us
                && recorded.device == outgoing.device
                && recorded.inode == outgoing.inode
                && live.device == outgoing.device
                && live.inode == outgoing.inode
        })
}

fn typed_arguments(m: &InstanceManifest) -> Vec<String> {
    let mut args = vec!["--config".into(), m.config_path.clone()];
    if let Some(host) = &m.host {
        args.extend(["--host".into(), host.clone()]);
    }
    if let Some(port) = m.port {
        args.extend(["--port".into(), port.to_string()]);
    }
    args
}

fn explicit_environment(
    m: &InstanceManifest,
    tmpdir: Option<&Path>,
    get: impl Fn(&str) -> Option<OsString>,
) -> Vec<(OsString, OsString)> {
    let names: BTreeSet<&str> = ["HOME", "USER", "PATH", "LANG", "TMPDIR"]
        .into_iter()
        .chain(m.env_names_set.iter().map(String::as_str))
        .collect();
    names
        .into_iter()
        .filter_map(|name| {
            let value = if name == "TMPDIR" {
                tmpdir.map(|path| path.as_os_str().to_owned())
            } else {
                get(name)
            };
            value.map(|value| (name.into(), value))
        })
        .collect()
}

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}
fn start_command(m: &InstanceManifest) -> String {
    let mut args = typed_arguments(m);
    if m.tui {
        args.push("--tui".into());
    }
    if m.init {
        args.push("--init".into());
    }
    format!(
        "cd -- {} && {} {}",
        quote(&m.working_directory),
        quote(PACKAGE_EXE),
        args.iter().map(|s| quote(s)).collect::<Vec<_>>().join(" ")
    )
}

fn health_addr(m: &InstanceManifest) -> io::Result<SocketAddr> {
    let mut addr: SocketAddr = m
        .listen_addr
        .parse()
        .map_err(|_| io::Error::other("invalid listen address"))?;
    if addr.port() == 0 {
        return Err(io::Error::other("invalid listen port"));
    }
    // SocketAddr parsing precludes DNS and URL/userinfo injection. Map a bind
    // wildcard to loopback; preserve a recorded concrete interface address.
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::from([127, 0, 0, 1])
        } else {
            IpAddr::from(std::net::Ipv6Addr::LOCALHOST)
        });
    }
    Ok(addr)
}

#[async_trait]
trait Backend {
    fn lifetime(&self, pid: u32) -> io::Result<Option<(u64, u32)>>;
    fn preflight(&self, _m: &InstanceManifest) -> Result<(), LaunchRefusal> {
        Ok(())
    }
    fn live(&self, pid: u32, outgoing: Outgoing) -> io::Result<Option<ProcessIdentity>>;
    async fn stop(&self, pid: u32, expected: ProcessIdentity) -> io::Result<bool>;
    fn start(&self, m: &InstanceManifest) -> io::Result<u32>;
    async fn healthy(&self, pid: u32, addr: SocketAddr, m: &InstanceManifest) -> io::Result<bool>;
}
struct Native {
    log: File,
    tmpdir: Option<PathBuf>,
}
#[async_trait]
impl Backend for Native {
    fn lifetime(&self, pid: u32) -> io::Result<Option<(u64, u32)>> {
        native::process_lifetime(pid)
    }
    fn live(&self, pid: u32, outgoing: Outgoing) -> io::Result<Option<ProcessIdentity>> {
        native::process_identity_for_vnode(pid, outgoing.device, outgoing.inode)
    }
    fn preflight(&self, m: &InstanceManifest) -> Result<(), LaunchRefusal> {
        let uid = unprivileged_uid(unsafe { libc::getuid() }, unsafe { libc::geteuid() }).map_err(
            |_| LaunchRefusal {
                code: "uid_mismatch",
                reason: "helper UID no longer matches its unprivileged user",
            },
        )?;
        let tmpdir = self.tmpdir.as_deref().ok_or(LaunchRefusal {
            code: "tmpdir_unavailable",
            reason: "OS TMPDIR baseline unavailable; process left running",
        })?;
        validate_user_tmpdir(tmpdir, uid, inspect_user_tmpdir).map_err(|_| LaunchRefusal {
            code: "tmpdir_unavailable",
            reason: "OS TMPDIR baseline no longer passes lstat/owner/0700/var-folders checks",
        })?;
        if !Path::new(&m.working_directory).is_dir() {
            return Err(LaunchRefusal {
                code: "workdir_unavailable",
                reason: "recorded working directory unavailable; process left running",
            });
        }
        Ok(())
    }
    async fn stop(&self, pid: u32, expected: ProcessIdentity) -> io::Result<bool> {
        if native::process_identity_for_vnode(pid, expected.device, expected.inode)?
            != Some(expected)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                native::IdentityReadFailure::IdentityChanged,
            ));
        }
        let pid = libc::pid_t::try_from(pid).map_err(|_| io::Error::other("PID out of range"))?;
        // SAFETY: positive PID checked above; only SIGTERM is sent. Darwin has
        // no pidfd signal API; the final identity-check/kill race is noted for review.
        if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        let deadline = Instant::now() + STOP_TIMEOUT;
        loop {
            if native::process_lifetime(pid as u32)? != Some((expected.start_time_us, expected.uid))
            {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    fn start(&self, m: &InstanceManifest) -> io::Result<u32> {
        let home_fallback = user_home().ok().map(|path| path.into_os_string());
        let env = explicit_environment(
            m,
            Some(
                self.tmpdir
                    .as_deref()
                    .ok_or_else(|| io::Error::other("OS TMPDIR baseline unavailable"))?,
            ),
            |name| {
                std::env::var_os(name).or_else(|| match name {
                    "HOME" => home_fallback.clone(),
                    "PATH" => Some(OsString::from(
                        "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
                    )),
                    _ => None,
                })
            },
        );
        native::spawn(
            Path::new(PACKAGE_EXE),
            &typed_arguments(m),
            Path::new(&m.working_directory),
            &env,
            &self.log,
        )
    }
    async fn healthy(&self, pid: u32, addr: SocketAddr, m: &InstanceManifest) -> io::Result<bool> {
        let incoming = std::fs::metadata(PACKAGE_EXE)?;
        let expected = native::process_identity_for_vnode(pid, incoming.dev(), incoming.ino())?
            .ok_or_else(|| io::Error::other("spawned process exited"))?;
        let (client, urls) = crate::instance_manifest::build_health_probe_plan(addr, m)?;
        let deadline = Instant::now() + HEALTH_TIMEOUT;
        loop {
            if native::process_identity_for_vnode(pid, expected.device, expected.inode)?
                != Some(expected)
            {
                return Ok(false);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            for url in &urls {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(false);
                }
                if let Ok(Ok(response)) = tokio::time::timeout(
                    remaining.min(Duration::from_secs(2)),
                    client.get(url).send(),
                )
                .await
                    && response.status().is_success()
                    && native::process_identity_for_vnode(pid, expected.device, expected.inode)?
                        == Some(expected)
                {
                    return Ok(true);
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

fn identity_diagnostic(context: &str, error: &io::Error) -> String {
    if native::identity_failure_code(error).is_some() {
        // Only our typed reason/errno and bounded optional path diagnostics are added.
        format!("{context}: {error}")
    } else {
        context.to_owned()
    }
}

/// Returns a stale flag so removal can bind to the protected read handle.
async fn handle(
    m: &InstanceManifest,
    outgoing: Outgoing,
    uid: u32,
    backend: &impl Backend,
) -> (Outcome, bool) {
    let mut result = Outcome {
        pid: Some(m.pid),
        config_path: Some(m.config_path.clone()),
        outcome: "blocked",
        new_pid: None,
        reason: None,
        reason_code: None,
        command: Some(start_command(m)),
    };
    match backend.lifetime(m.pid) {
        Ok(None) => {
            result.set(
                "stale_removed",
                "stale_removed",
                "recorded process has exited",
            );
            return (result, true);
        }
        Ok(Some((start, _)))
            if m.unix_identity
                .as_ref()
                .is_some_and(|recorded| recorded.start_time_us != start) =>
        {
            result.set("stale_removed", "stale_removed", "PID start time changed");
            return (result, true);
        }
        Ok(Some((_, owner))) if owner != uid => {
            result.set(
                "blocked",
                "uid_mismatch",
                "live process UID differs from helper UID",
            );
            return (result, false);
        }
        Ok(_) => (),
        Err(_) => {
            result.set(
                "blocked",
                "identity_unreadable",
                "process BSD lifetime could not be verified",
            );
            return (result, false);
        }
    }
    if m.launch_mode == LaunchMode::BackgroundRun {
        // Phase 1 may already have published the incoming executable inode.
        // This branch never signals or spawns a background instance.
        result.set(
            "background_skipped",
            "background_skipped",
            "the loaded LaunchAgent owns this instance",
        );
        return (result, false);
    }
    if outgoing.inode == 0 {
        result.set(
            "blocked",
            "receipt_unavailable",
            "outgoing executable receipt unavailable or untrusted",
        );
        return (result, false);
    }
    let Some(recorded) = m.unix_identity else {
        result.set(
            "blocked",
            "invalid_manifest",
            "manifest lacks Unix process identity",
        );
        return (result, false);
    };
    if recorded.device != outgoing.device || recorded.inode != outgoing.inode {
        result.set(
            "blocked",
            "inode_mismatch",
            "manifest vnode differs from outgoing executable receipt",
        );
        return (result, false);
    }
    let live = match backend.live(m.pid, outgoing) {
        Ok(None) => {
            result.set(
                "stale_removed",
                "stale_removed",
                "recorded process has exited",
            );
            return (result, true);
        }
        Ok(Some(live)) => live,
        Err(error) => {
            let code = if native::identity_failure_code(&error) == Some("inode_mismatch") {
                "inode_mismatch"
            } else {
                "identity_unreadable"
            };
            result.set(
                "blocked",
                code,
                identity_diagnostic("live process identity could not be verified", &error),
            );
            return (result, false);
        }
    };
    if recorded.start_time_us != live.start_time_us {
        result.set(
            "stale_removed",
            "stale_removed",
            "PID start time changed during identity check",
        );
        return (result, true);
    }
    if live.uid != uid {
        result.set(
            "blocked",
            "uid_mismatch",
            "live process UID changed during identity check",
        );
        return (result, false);
    }
    if m.executable != PACKAGE_EXE
        || !Path::new(&m.config_path).is_absolute()
        || !Path::new(&m.working_directory).is_absolute()
        || m.host.as_ref().is_some_and(|host| host.contains('\0'))
    {
        result.set(
            "blocked",
            "unsafe_launch_inputs",
            "recorded package path/options are not safe typed launch inputs",
        );
        return (result, false);
    }
    if !identity_matches(m, live, outgoing, uid) {
        result.set(
            "blocked",
            "inode_mismatch",
            "outgoing executable TEXT vnode differs",
        );
        return (result, false);
    }
    let addr = match health_addr(m) {
        Ok(addr) => addr,
        Err(_) => {
            result.set(
                "blocked",
                "invalid_health_addr",
                "recorded health address is invalid",
            );
            return (result, false);
        }
    };
    if !m.restart_blockers.is_empty() {
        use crate::instance_manifest::RestartBlocker;
        let code = if m.restart_blockers.contains(&RestartBlocker::Tui) {
            "blocker_tui"
        } else if m.restart_blockers.contains(&RestartBlocker::Init) {
            "blocker_init"
        } else {
            "blocker_env_dependent"
        };
        result.set(
            "blocked",
            code,
            format!(
                "restart blockers: {:?}; left running without SIGTERM so the dashboard and active sessions stay up — restart manually with `mw-proxy` (environment names: {:?})",
                m.restart_blockers, m.env_names_set
            ),
        );
        return (result, false);
    }
    if let Err(refusal) = backend.preflight(m) {
        result.set("blocked", refusal.code, refusal.reason);
        return (result, false);
    }
    match backend.stop(m.pid, live).await {
        Ok(true) => (),
        Ok(false) => {
            result.set(
                "not_stopped",
                "not_stopped",
                "still running after 45 seconds of SIGTERM; no force kill",
            );
            return (result, false);
        }
        Err(error) => {
            result.set(
                "not_stopped",
                "not_stopped",
                identity_diagnostic("SIGTERM or process-exit verification failed", &error),
            );
            return (result, false);
        }
    }
    match backend.start(m) {
        Ok(pid) => {
            result.new_pid = Some(pid);
            match backend.healthy(pid, addr, m).await {
                Ok(true) => {
                    result.outcome = "restarted";
                    result.reason_code = Some("restarted");
                }
                Ok(false) => result.set(
                    "restart_failed",
                    "health_timeout",
                    "new process did not serve /health within 60 seconds",
                ),
                Err(error) => {
                    let code = match native::identity_failure_code(&error) {
                        Some("inode_mismatch") => "inode_mismatch",
                        Some(_) => "identity_unreadable",
                        None => "health_failed",
                    };
                    result.set(
                        "restart_failed",
                        code,
                        identity_diagnostic("new process health verification failed", &error),
                    );
                }
            }
        }
        Err(_) => result.set(
            "restart_failed",
            "spawn_failed",
            "posix_spawn failed; use the recorded command",
        ),
    }
    (result, false)
}

async fn process_record(
    path: &Path,
    outgoing: Outgoing,
    uid: u32,
    backend: &impl Backend,
) -> io::Result<Outcome> {
    let snapshot = sensitive_file::read_sensitive_file_snapshot_sync(path, MAX_MANIFEST_BYTES)?;
    let bytes = &snapshot.bytes;
    let value: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(_) => {
            return Ok(Outcome::blocked(
                "invalid_manifest",
                "manifest is not valid JSON",
            ));
        }
    };
    if value
        .get("manifest_version")
        .and_then(serde_json::Value::as_u64)
        != Some(u64::from(crate::instance_manifest::MANIFEST_VERSION))
    {
        return Ok(Outcome::blocked(
            "unsupported_version",
            "unsupported manifest_version; upgrade drift requires review",
        ));
    }
    let m = match InstanceManifest::decode(bytes) {
        Ok(m) => m,
        Err(_) => {
            return Ok(Outcome::blocked(
                "invalid_manifest",
                "manifest validation refused; process left alone",
            ));
        }
    };
    if path.file_name().and_then(|name| name.to_str())
        != Some(format!("{}-{}.json", m.config_digest, m.pid).as_str())
    {
        return Ok(Outcome::blocked(
            "filename_mismatch",
            "manifest filename does not match config digest and PID",
        ));
    }
    let receipt = outgoing;
    let (mut result, stale) = handle(&m, receipt, uid, backend).await;
    if stale && sensitive_file::remove_protected_file_if_identity(path, &snapshot.identity).is_err()
    {
        result.set(
            "blocked",
            "invalid_manifest",
            "stale manifest changed or could not be removed",
        );
    }
    Ok::<_, io::Error>(result)
}

async fn commit(home: &Path, log: File, tmpdir: Option<PathBuf>) -> io::Result<()> {
    let state = home.join("Library/Application Support/modelwarden");
    let transactions = state.join("InstallerTransactions");
    sensitive_file::create_private_directory_tree(&transactions)?;
    let lock = sensitive_file::open_protected_file_for_append(&transactions.join("restart.lock"))?;
    // SAFETY: flock receives a live descriptor, held until the report is saved.
    if unsafe { libc::flock(lock.file().as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::other(
            "another restart worker holds the transaction lock",
        ));
    }
    let mut report = Report {
        schema_version: 1,
        operation: "Commit",
        utc: chrono::Utc::now().to_rfc3339(),
        notes: vec![],
        instances: vec![],
    };
    let backend = Native { log, tmpdir };
    let uid = unsafe { libc::geteuid() };
    let directory = state.join("instances");
    // Validate/create the private directory before enumeration. Readers still
    // open every leaf through protected helpers (never follow a manifest link).
    sensitive_file::create_private_directory_tree(&directory)?;
    let outgoing = read_outgoing_at(Path::new(OUTGOING))
        .or_else(|_| read_private_outgoing_snapshot(&transactions));
    let _ = sensitive_file::remove_protected_file(&transactions.join(PRIVATE_OUTGOING_FILE));
    if outgoing.is_err() {
        report.notes.push("Outgoing executable identity receipt unavailable or untrusted; running instances were left alone".into());
    }
    let mut paths = std::fs::read_dir(&directory)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    paths.sort();
    for path in paths
        .into_iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
    {
        // Stale records can be removed without a receipt; zero cannot
        // authorize any live inode accepted by manifest validation.
        let receipt = outgoing.as_ref().copied().unwrap_or(Outgoing {
            device: 0,
            inode: 0,
        });
        let outcome = process_record(&path, receipt, uid, &backend).await;
        report.instances.push(outcome.unwrap_or_else(|_| {
            Outcome::blocked(
                "invalid_manifest",
                "manifest is not a private readable file of this user",
            )
        }));
    }
    let bytes = serde_json::to_vec_pretty(&report).map_err(io::Error::other)?;
    if bytes.len() > MAX_RESULT_BYTES {
        return Err(io::Error::other(
            "restart result exceeds dashboard size bound",
        ));
    }
    sensitive_file::write_protected_file_sync(&transactions.join("restart-result.json"), &bytes)
        .map_err(io::Error::other)
}

#[cfg(test)]
#[path = "macos_installer_restart_tests.rs"]
mod tests;
