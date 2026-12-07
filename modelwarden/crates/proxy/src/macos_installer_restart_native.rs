//! Darwin-only process identity and session spawning for installer restart.
//!
//! In particular, an executable's pathname is not its identity after an
//! upgrade. Read the vnode of its mapped executable TEXT region from libproc;
//! never substitute `stat(proc_pidpath(...))`, which would see the new payload.

#![cfg(target_os = "macos")]

use std::{
    ffi::{CString, OsString},
    fs::File,
    io,
    mem::{self, MaybeUninit},
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::Path,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub start_time_us: u64,
    pub device: u64,
    pub inode: u64,
    pub uid: u32,
}

/// A refused native identity read, retained inside `io::Error` so installer
/// receipts distinguish unreadable TEXT, a different executable vnode and
/// changed process identity without accepting any failure as permission to signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityReadFailure {
    BsdBeforeUnreadable { errno: Option<i32> },
    BsdAfterUnreadable { errno: Option<i32> },
    TextRegionUnmatched { errno: Option<i32> },
    InodeMismatch,
    IdentityChanged,
}

impl IdentityReadFailure {
    pub fn code(self) -> &'static str {
        match self {
            Self::BsdBeforeUnreadable { .. } => "bsd_before_unreadable",
            Self::BsdAfterUnreadable { .. } => "bsd_after_unreadable",
            Self::TextRegionUnmatched { .. } => "text_region_unmatched",
            Self::InodeMismatch => "inode_mismatch",
            Self::IdentityChanged => "identity_changed",
        }
    }

    fn into_error(self) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, self)
    }
}

impl std::fmt::Display for IdentityReadFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())?;
        match self {
            Self::BsdBeforeUnreadable { errno: Some(errno) }
            | Self::BsdAfterUnreadable { errno: Some(errno) }
            | Self::TextRegionUnmatched { errno: Some(errno) } => {
                write!(formatter, " (errno {errno})")
            }
            _ => Ok(()),
        }
    }
}

impl std::error::Error for IdentityReadFailure {}

#[derive(Debug)]
struct IdentityReadDiagnostic {
    failure: IdentityReadFailure,
    pidpath: Option<String>,
    region_path: Option<String>,
}

impl std::fmt::Display for IdentityReadDiagnostic {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.failure, formatter)?;
        if let Some(path) = &self.pidpath {
            write!(formatter, "; pidpath={path:?}")?;
        }
        if let Some(path) = &self.region_path {
            write!(formatter, "; region_path={path:?}")?;
        }
        Ok(())
    }
}

impl std::error::Error for IdentityReadDiagnostic {}

/// Classify only our typed native failure, never arbitrary error strings.
pub fn identity_failure_code(error: &io::Error) -> Option<&'static str> {
    let payload = error.get_ref()?;
    if let Some(failure) = payload.downcast_ref::<IdentityReadFailure>() {
        return Some(failure.code());
    }
    payload
        .downcast_ref::<IdentityReadDiagnostic>()
        .map(|diagnostic| diagnostic.failure.code())
}

// Darwin sys/proc_info.h. These local definitions cover the region-with-path
// flavor, which is not available in every libc crate revision. Reviewer must
// verify these ABI layouts against both native SDKs before landing this draft.
#[repr(C)]
struct RegionInfo {
    protection: u32,
    max_protection: u32,
    inheritance: u32,
    flags: u32,
    offset: u64,
    behavior: u32,
    user_wired_count: u32,
    user_tag: u32,
    pages_resident: u32,
    pages_shared_now_private: u32,
    pages_swapped_out: u32,
    pages_dirtied: u32,
    ref_count: u32,
    shadow_depth: u32,
    share_mode: u32,
    private_pages_resident: u32,
    shared_pages_resident: u32,
    object_id: u32,
    depth: u32,
    address: u64,
    size: u64,
}

#[repr(C)]
struct VnodeStat {
    device: u32,
    mode: u16,
    nlink: u16,
    inode: u64,
    uid: u32,
    gid: u32,
    atime: i64,
    atime_nsec: i64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
    birthtime: i64,
    birthtime_nsec: i64,
    size: i64,
    blocks: i64,
    block_size: i32,
    flags: u32,
    generation: u32,
    rdev: u32,
    spare: [i64; 2],
}

#[repr(C)]
struct VnodeInfo {
    stat: VnodeStat,
    kind: i32,
    pad: i32,
    fsid: [i32; 2],
}

#[repr(C)]
struct VnodePath {
    vnode: VnodeInfo,
    path: [libc::c_char; 1024],
}

#[repr(C)]
struct RegionPathInfo {
    region: RegionInfo,
    vnode: VnodePath,
}

const PROC_PIDTBSDINFO: libc::c_int = 3;
const PROC_PIDREGIONPATHINFO: libc::c_int = 8;
const VM_PROT_EXECUTE: u32 = 4;
const MAX_REGIONS: usize = 65_536;
// Darwin spawn.h extensions. Keep these local until native SDK verification;
// using SETSID is mandatory and unsupported kernels must return an error.
const POSIX_SPAWN_SETSID: libc::c_short = 0x0400;
const POSIX_SPAWN_CLOEXEC_DEFAULT: libc::c_short = 0x4000;

#[link(name = "proc")]
unsafe extern "C" {
    fn proc_pidinfo(
        pid: libc::c_int,
        flavor: libc::c_int,
        arg: u64,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
    fn proc_pidpath(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
}

unsafe extern "C" {
    fn posix_spawn_file_actions_addchdir_np(
        actions: *mut libc::posix_spawn_file_actions_t,
        path: *const libc::c_char,
    ) -> libc::c_int;
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn bsd_identity(pid: libc::pid_t) -> io::Result<Option<(u64, u32)>> {
    let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = mem::size_of::<libc::proc_bsdinfo>();
    // SAFETY: initialized output storage has the exact BSD-info buffer size.
    let received = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size as i32,
        )
    };
    if received == 0 {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(None)
        } else {
            Err(error)
        };
    }
    if received as usize != size {
        return Err(invalid("libproc returned an incomplete BSD identity"));
    }
    // SAFETY: libproc returned the full structure.
    let info = unsafe { info.assume_init() };
    if info.pbi_pid != pid as u32 || info.pbi_start_tvusec >= 1_000_000 {
        return Err(invalid("libproc returned an invalid BSD identity"));
    }
    // Darwin SZOMB: the process has exited even if its parent has not
    // reaped it. No executable mappings remain to inspect in this state.
    const SZOMB: u32 = 5;
    if info.pbi_status == SZOMB {
        return Ok(None);
    }
    let start = info
        .pbi_start_tvsec
        .checked_mul(1_000_000)
        .and_then(|seconds| seconds.checked_add(info.pbi_start_tvusec))
        .filter(|value| *value != 0)
        .ok_or_else(|| invalid("libproc returned an invalid process start time"))?;
    Ok(Some((start, info.pbi_uid)))
}

fn bounded_c_string(bytes: &[libc::c_char]) -> io::Result<&[u8]> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| invalid("libproc pathname is not terminated"))?;
    // SAFETY: c_char has the same size and alignment as u8; borrowed lifetime
    // is that of the original buffer, bounded before the terminator.
    Ok(unsafe { std::slice::from_raw_parts(bytes.as_ptr().cast(), end) })
}

/// BSD-only lifetime probe for stale detection and waiting after SIGTERM.
/// A zombie has exited; inaccessible BSD identity is always an error.
pub fn process_lifetime(pid: u32) -> io::Result<Option<(u64, u32)>> {
    let pid = libc::pid_t::try_from(pid).map_err(|_| invalid("PID is out of range"))?;
    if pid <= 0 {
        return Err(invalid("PID must be positive"));
    }
    bsd_identity(pid)
}

fn finish_identity_observation(
    before: (u64, u32),
    after: Option<(u64, u32)>,
    text_vnode: Option<(u64, u64)>,
    saw_executable_vnode: bool,
    region_errno: Option<i32>,
) -> io::Result<Option<ProcessIdentity>> {
    let Some(after) = after else { return Ok(None) };
    if before != after {
        return Err(IdentityReadFailure::IdentityChanged.into_error());
    }
    let (device, inode) = text_vnode.ok_or_else(|| {
        if saw_executable_vnode {
            IdentityReadFailure::InodeMismatch.into_error()
        } else {
            IdentityReadFailure::TextRegionUnmatched {
                errno: region_errno,
            }
            .into_error()
        }
    })?;
    Ok(Some(ProcessIdentity {
        start_time_us: before.0,
        uid: before.1,
        device,
        inode,
    }))
}

fn matching_vnode(info: &RegionPathInfo, expected: (u64, u64)) -> Option<(u64, u64)> {
    let vnode = (
        u64::from(info.vnode.vnode.stat.device),
        info.vnode.vnode.stat.inode,
    );
    (info.region.protection & VM_PROT_EXECUTE != 0 && vnode.1 != 0 && vnode == expected)
        .then_some(vnode)
}

fn identity_diagnostic(
    pid: libc::pid_t,
    error: io::Error,
    region_path: Option<String>,
) -> io::Error {
    let Some(failure) = error
        .get_ref()
        .and_then(|payload| payload.downcast_ref::<IdentityReadFailure>())
        .copied()
    else {
        return error;
    };
    let mut path = [0 as libc::c_char; 4096];
    // SAFETY: the optional diagnostic has a writable, bounded output buffer.
    // Its return value and path contents never participate in acceptance.
    let length = unsafe { proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
    let pidpath = if length > 0 {
        bounded_c_string(&path)
            .ok()
            .filter(|path| !path.is_empty())
            .map(|path| String::from_utf8_lossy(path).into_owned())
    } else {
        None
    };
    io::Error::new(
        io::ErrorKind::InvalidData,
        IdentityReadDiagnostic {
            failure,
            pidpath,
            region_path,
        },
    )
}

/// Publication convenience for this process only. The expected vnode comes
/// from its own executable before publication, never from proc_pidpath.
/// Other processes require the caller's trusted outgoing vnode identity.
pub fn process_identity(pid: u32) -> io::Result<Option<ProcessIdentity>> {
    if pid != std::process::id() {
        return Err(invalid(
            "another process requires an expected executable vnode",
        ));
    }
    let metadata = std::fs::metadata(std::env::current_exe()?)?;
    process_identity_for_vnode(pid, metadata.dev(), metadata.ino())
}

/// Match a live executable mapping by vnode identity even after its pathname
/// has been unlinked. Paths are optional failure diagnostics only. `None`
/// means ESRCH or an exited zombie; an unreadable or mismatched mapping is an
/// error and never permission to signal. Both BSD observations must agree.
pub fn process_identity_for_vnode(
    pid: u32,
    expected_device: u64,
    expected_inode: u64,
) -> io::Result<Option<ProcessIdentity>> {
    let pid = libc::pid_t::try_from(pid).map_err(|_| invalid("PID is out of range"))?;
    if pid <= 0 || expected_inode == 0 {
        return Err(invalid("PID and expected executable inode must be nonzero"));
    }
    let before = bsd_identity(pid).map_err(|error| {
        identity_diagnostic(
            pid,
            IdentityReadFailure::BsdBeforeUnreadable {
                errno: error.raw_os_error(),
            }
            .into_error(),
            None,
        )
    })?;
    let Some(before) = before else {
        return Ok(None);
    };
    let expected = (expected_device, expected_inode);
    let mut address = 0_u64;
    let mut text_vnode = None;
    let mut saw_executable_vnode = false;
    let mut region_errno = None;
    let mut region_path = None;
    let mut scan_finished = false;
    for _ in 0..MAX_REGIONS {
        let mut info = MaybeUninit::<RegionPathInfo>::zeroed();
        let size = mem::size_of::<RegionPathInfo>();
        // SAFETY: output is writable for exactly this flavor's ABI size.
        let received = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDREGIONPATHINFO,
                address,
                info.as_mut_ptr().cast(),
                size as i32,
            )
        };
        if received == 0 {
            region_errno = io::Error::last_os_error().raw_os_error();
            scan_finished = true;
            break;
        }
        if received as usize != size {
            let error = IdentityReadFailure::TextRegionUnmatched { errno: None }.into_error();
            return Err(identity_diagnostic(pid, error, region_path));
        }
        // SAFETY: full structure returned by libproc.
        let info = unsafe { info.assume_init() };
        if info.region.protection & VM_PROT_EXECUTE != 0 && info.vnode.vnode.stat.inode != 0 {
            saw_executable_vnode = true;
            // Retain only an optional diagnostic; empty, stale, malformed or
            // missing pathname output cannot reject a matching vnode.
            region_path = bounded_c_string(&info.vnode.path)
                .ok()
                .filter(|path| !path.is_empty())
                .map(|path| String::from_utf8_lossy(path).into_owned());
        }
        if let Some(vnode) = matching_vnode(&info, expected) {
            text_vnode = Some(vnode);
            scan_finished = true;
            break;
        }
        let Some(next) = info
            .region
            .address
            .checked_add(info.region.size)
            .filter(|next| *next > address)
        else {
            let error = IdentityReadFailure::TextRegionUnmatched { errno: None }.into_error();
            return Err(identity_diagnostic(pid, error, region_path));
        };
        address = next;
    }
    if !scan_finished {
        let error = IdentityReadFailure::TextRegionUnmatched { errno: None }.into_error();
        return Err(identity_diagnostic(pid, error, region_path));
    }
    let after = bsd_identity(pid).map_err(|error| {
        identity_diagnostic(
            pid,
            IdentityReadFailure::BsdAfterUnreadable {
                errno: error.raw_os_error(),
            }
            .into_error(),
            region_path.clone(),
        )
    })?;
    finish_identity_observation(
        before,
        after,
        text_vnode,
        saw_executable_vnode,
        region_errno,
    )
    .map_err(|error| identity_diagnostic(pid, error, region_path))
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid("path contains NUL"))
}

fn spawn_status(status: libc::c_int) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status))
    }
}

struct SpawnActions(libc::posix_spawn_file_actions_t);
impl Drop for SpawnActions {
    fn drop(&mut self) {
        // SAFETY: value is constructed only after successful initialization.
        unsafe {
            libc::posix_spawn_file_actions_destroy(&mut self.0);
        }
    }
}

struct SpawnAttributes(libc::posix_spawnattr_t);
impl Drop for SpawnAttributes {
    fn drop(&mut self) {
        // SAFETY: value is constructed only after successful initialization.
        unsafe {
            libc::posix_spawnattr_destroy(&mut self.0);
        }
    }
}

/// Spawn a detached session with explicit argv/envp, cwd, and append log
/// handle. No shell or inherited environment is consulted here. The caller
/// opens and owner-checks the append handle through protected-file helpers.
pub fn spawn(
    executable: &Path,
    args: &[String],
    cwd: &Path,
    environment: &[(OsString, OsString)],
    log: &File,
) -> io::Result<u32> {
    let executable = c_path(executable)?;
    let cwd = c_path(cwd)?;
    let mut argv = vec![executable.clone()];
    for arg in args {
        argv.push(CString::new(arg.as_bytes()).map_err(|_| invalid("argument contains NUL"))?);
    }
    let mut envp = Vec::with_capacity(environment.len());
    for (name, value) in environment {
        let name = name.as_os_str().as_bytes();
        if name.is_empty() || name.contains(&b'=') {
            return Err(invalid("environment name is invalid"));
        }
        let mut entry = name.to_vec();
        entry.push(b'=');
        entry.extend_from_slice(value.as_os_str().as_bytes());
        envp.push(CString::new(entry).map_err(|_| invalid("environment contains NUL"))?);
    }
    let mut argv_ptrs = argv
        .iter()
        .map(|arg| arg.as_ptr().cast_mut())
        .collect::<Vec<_>>();
    argv_ptrs.push(std::ptr::null_mut());
    let mut envp_ptrs = envp
        .iter()
        .map(|entry| entry.as_ptr().cast_mut())
        .collect::<Vec<_>>();
    envp_ptrs.push(std::ptr::null_mut());
    let mut raw_actions = MaybeUninit::<libc::posix_spawn_file_actions_t>::uninit();
    // SAFETY: initialization writes into valid storage; RAII owns it after success.
    spawn_status(unsafe { libc::posix_spawn_file_actions_init(raw_actions.as_mut_ptr()) })?;
    let mut actions = SpawnActions(unsafe { raw_actions.assume_init() });
    let mut raw_attr = MaybeUninit::<libc::posix_spawnattr_t>::uninit();
    // SAFETY: same lifetime contract as the actions object above.
    spawn_status(unsafe { libc::posix_spawnattr_init(raw_attr.as_mut_ptr()) })?;
    let mut attributes = SpawnAttributes(unsafe { raw_attr.assume_init() });
    // SAFETY: initialized actions and live NUL-terminated paths; descriptors
    // are borrowed only until posix_spawn completes.
    unsafe {
        spawn_status(posix_spawn_file_actions_addchdir_np(
            &mut actions.0,
            cwd.as_ptr(),
        ))?;
        spawn_status(libc::posix_spawn_file_actions_addopen(
            &mut actions.0,
            libc::STDIN_FILENO,
            c"/dev/null".as_ptr(),
            libc::O_RDONLY,
            0,
        ))?;
        spawn_status(libc::posix_spawn_file_actions_adddup2(
            &mut actions.0,
            log.as_raw_fd(),
            libc::STDOUT_FILENO,
        ))?;
        spawn_status(libc::posix_spawn_file_actions_adddup2(
            &mut actions.0,
            log.as_raw_fd(),
            libc::STDERR_FILENO,
        ))?;
        let mut empty = mem::zeroed::<libc::sigset_t>();
        spawn_status(libc::sigemptyset(&mut empty))?;
        spawn_status(libc::posix_spawnattr_setsigmask(&mut attributes.0, &empty))?;
        let mut defaults = empty;
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGPIPE, libc::SIGHUP] {
            spawn_status(libc::sigaddset(&mut defaults, signal))?;
        }
        spawn_status(libc::posix_spawnattr_setsigdefault(
            &mut attributes.0,
            &defaults,
        ))?;
        spawn_status(libc::posix_spawnattr_setflags(
            &mut attributes.0,
            POSIX_SPAWN_SETSID
                | POSIX_SPAWN_CLOEXEC_DEFAULT
                | libc::POSIX_SPAWN_SETSIGMASK as libc::c_short
                | libc::POSIX_SPAWN_SETSIGDEF as libc::c_short,
        ))?;
        let mut pid = 0;
        spawn_status(libc::posix_spawn(
            &mut pid,
            executable.as_ptr(),
            &actions.0,
            &attributes.0,
            argv_ptrs.as_ptr(),
            envp_ptrs.as_ptr(),
        ))?;
        u32::try_from(pid).map_err(|_| invalid("posix_spawn returned an invalid PID"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region_fixture(device: u32, inode: u64, path: &[u8]) -> RegionPathInfo {
        // SAFETY: every member is an integer or integer array, so all-zero
        // initialization is a valid synthetic libproc region observation.
        let mut info: RegionPathInfo = unsafe { mem::zeroed() };
        info.region.protection = VM_PROT_EXECUTE;
        info.vnode.vnode.stat.device = device;
        info.vnode.vnode.stat.inode = inode;
        for (destination, byte) in info.vnode.path.iter_mut().zip(path) {
            *destination = *byte as libc::c_char;
        }
        info
    }

    #[test]
    fn unlinked_text_vnode_matches_with_empty_stale_or_unterminated_paths() {
        for path in [b"".as_slice(), b"/stale/replaced-proxy".as_slice()] {
            let info = region_fixture(7, 8, path);
            assert_eq!(matching_vnode(&info, (7, 8)), Some((7, 8)));
        }
        let mut info = region_fixture(7, 8, b"");
        info.vnode.path.fill(b'x' as libc::c_char);
        assert_eq!(matching_vnode(&info, (7, 8)), Some((7, 8)));
        // A non-executable mapping cannot authorize the process, even with
        // exactly the expected vnode and a plausible package pathname.
        info.region.protection = 1;
        assert_eq!(matching_vnode(&info, (7, 8)), None);
    }

    #[test]
    fn same_package_path_with_new_inode_is_refused() {
        let info = region_fixture(7, 99, b"/usr/local/libexec/modelwarden/mw-proxy");
        assert_eq!(matching_vnode(&info, (7, 8)), None);
        let error = finish_identity_observation((100, 501), Some((100, 501)), None, true, None)
            .unwrap_err();
        assert_eq!(identity_failure_code(&error), Some("inode_mismatch"));
    }

    #[test]
    fn missing_text_match_and_changed_identity_have_distinct_typed_reasons() {
        let before = (100, 501);
        let missing =
            finish_identity_observation(before, Some(before), None, false, Some(libc::EACCES))
                .unwrap_err();
        assert_eq!(
            identity_failure_code(&missing),
            Some("text_region_unmatched")
        );
        assert!(
            missing
                .to_string()
                .contains(&format!("errno {}", libc::EACCES))
        );
        for after in [(101, 501), (100, 502)] {
            let changed =
                finish_identity_observation(before, Some(after), Some((7, 8)), true, None)
                    .unwrap_err();
            assert_eq!(identity_failure_code(&changed), Some("identity_changed"));
            assert_eq!(changed.to_string(), "identity_changed");
        }
        assert_eq!(
            finish_identity_observation(before, None, None, false, Some(libc::ESRCH)).unwrap(),
            None
        );
        assert_eq!(
            finish_identity_observation(before, Some(before), Some((7, 8)), true, None).unwrap(),
            Some(ProcessIdentity {
                start_time_us: 100,
                uid: 501,
                device: 7,
                inode: 8
            })
        );
    }

    #[test]
    fn identity_reason_classification_requires_the_typed_payload() {
        let unrelated = io::Error::other("pidpath_unavailable");
        assert_eq!(identity_failure_code(&unrelated), None);
        assert_eq!(
            identity_failure_code(&io::Error::from_raw_os_error(libc::EACCES)),
            None
        );
        let diagnostic = io::Error::new(
            io::ErrorKind::InvalidData,
            IdentityReadDiagnostic {
                failure: IdentityReadFailure::InodeMismatch,
                pidpath: Some("/stale/replaced-proxy".into()),
                region_path: None,
            },
        );
        assert_eq!(identity_failure_code(&diagnostic), Some("inode_mismatch"));
        assert!(diagnostic.to_string().contains("pidpath="));
    }

    #[test]
    fn bsd_read_phase_codes_and_errno_survive_optional_diagnostics() {
        for (failure, code) in [
            (
                IdentityReadFailure::BsdBeforeUnreadable {
                    errno: Some(libc::EACCES),
                },
                "bsd_before_unreadable",
            ),
            (
                IdentityReadFailure::BsdAfterUnreadable {
                    errno: Some(libc::EPERM),
                },
                "bsd_after_unreadable",
            ),
        ] {
            let direct = failure.into_error();
            assert_eq!(identity_failure_code(&direct), Some(code));
            assert!(direct.to_string().starts_with(code));
            assert!(direct.to_string().contains("errno "));
            let diagnostic = io::Error::new(
                io::ErrorKind::InvalidData,
                IdentityReadDiagnostic {
                    failure,
                    pidpath: None,
                    region_path: Some("/stale/replaced-proxy".into()),
                },
            );
            assert_eq!(identity_failure_code(&diagnostic), Some(code));
            assert!(diagnostic.to_string().starts_with(code));
            assert!(diagnostic.to_string().contains("region_path="));
        }
    }

    #[test]
    fn darwin_region_abi_sizes_are_pinned() {
        assert_eq!(mem::size_of::<RegionInfo>(), 96);
        assert_eq!(mem::size_of::<VnodeStat>(), 136);
        assert_eq!(mem::size_of::<VnodeInfo>(), 152);
        assert_eq!(mem::size_of::<RegionPathInfo>(), 1272);
    }

    #[test]
    fn current_process_text_vnode_matches_executable_stat_and_start_is_stable() {
        use std::os::unix::fs::MetadataExt;
        let first = process_identity(std::process::id()).unwrap().unwrap();
        let metadata = std::fs::metadata(std::env::current_exe().unwrap()).unwrap();
        let second = process_identity_for_vnode(std::process::id(), metadata.dev(), metadata.ino())
            .unwrap()
            .unwrap();
        assert_eq!(first, second);
        assert!(first.start_time_us > 0);
        assert_eq!(first.uid, unsafe { libc::geteuid() });
        assert_eq!(first.device, metadata.dev());
        assert_eq!(first.inode, metadata.ino());
    }

    #[test]
    fn invalid_process_numbers_do_not_become_signal_targets() {
        assert!(process_identity(0).is_err());
        assert!(process_identity(u32::MAX).is_err());
    }

    #[test]
    fn exited_unreaped_child_is_not_a_live_restart_target() {
        use std::time::{Duration, Instant};
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let gone = loop {
            match process_lifetime(child.id()).unwrap() {
                None => break true,
                Some(_) if Instant::now() >= deadline => break false,
                _ => std::thread::sleep(Duration::from_millis(10)),
            }
        };
        // Deliberately reap only after probing the zombie/exited state.
        child.wait().unwrap();
        assert!(gone, "unreaped child was still treated as live");
    }

    /// Selected in a child test executable by the parent test below. The
    /// marker is absent in ordinary test runs, so this produces no receipt.
    #[test]
    fn spawn_child_receipt() {
        if std::env::var_os("MW_D5_NATIVE_CHILD").is_none() {
            return;
        }
        let mut names = std::env::vars_os()
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        names.sort();
        println!(
            "D5-NATIVE {}",
            serde_json::json!({
                "cwd": std::env::current_dir().unwrap(),
                "pid": std::process::id(),
                "sid": unsafe { libc::getsid(0) },
                "names": names,
                "value": std::env::var("MW_D5_CHILD_VALUE").unwrap(),
            })
        );
        eprintln!("D5-STDERR example.test");
    }

    #[test]
    fn spawn_uses_own_session_exact_environment_cwd_and_append_log() {
        use std::io::Write;
        use std::time::{Duration, Instant};

        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("spawn.log");
        let mut log = std::fs::OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(log, "existing log line").unwrap();
        let environment = vec![
            (OsString::from("MW_D5_NATIVE_CHILD"), OsString::from("1")),
            (
                OsString::from("MW_D5_CHILD_VALUE"),
                OsString::from("example.test"),
            ),
        ];
        let pid = spawn(
            &std::env::current_exe().unwrap(),
            &[
                "--nocapture".into(),
                "--test-threads=1".into(),
                "spawn_child_receipt".into(),
            ],
            directory.path(),
            &environment,
            &log,
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut status = 0;
        loop {
            let waited = unsafe { libc::waitpid(pid as i32, &mut status, libc::WNOHANG) };
            assert!(waited >= 0, "waitpid failed");
            if waited > 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "spawned test process did not exit"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
        let output = std::fs::read_to_string(&path).unwrap();
        assert!(output.starts_with("existing log line\n"));
        assert!(output.contains("D5-STDERR example.test"));
        // The harness prefixes stdout with the test name, so find the marker
        // inside a line rather than assuming it starts at column zero.
        let receipt = output
            .lines()
            .find_map(|line| line.split_once("D5-NATIVE "))
            .map(|(_, json)| serde_json::from_str::<serde_json::Value>(json).unwrap())
            .unwrap();
        assert_eq!(receipt["pid"], pid);
        assert_eq!(receipt["sid"], pid);
        assert_eq!(
            receipt["cwd"],
            serde_json::json!(directory.path().canonicalize().unwrap())
        );
        assert_eq!(receipt["value"], "example.test");
        let names = receipt["names"]
            .as_array()
            .expect("child environment names");
        for forbidden in ["PATH", "HOME", "CARGO", "CARGO_PKG_NAME"] {
            assert!(
                !names.iter().any(|name| name.as_str() == Some(forbidden)),
                "parent-only environment variable leaked: {forbidden}"
            );
        }
        // CoreFoundation may add this one runtime variable after native startup,
        // at most once; the filter must not hide a duplicate (review #7045).
        #[cfg(target_os = "macos")]
        assert!(
            names
                .iter()
                .filter(|name| name.as_str() == Some("__CF_USER_TEXT_ENCODING"))
                .count()
                <= 1,
            "__CF_USER_TEXT_ENCODING appears more than once"
        );
        #[cfg(target_os = "macos")]
        let names = names
            .iter()
            .filter(|name| name.as_str() != Some("__CF_USER_TEXT_ENCODING"))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            serde_json::json!(names),
            serde_json::json!(["MW_D5_CHILD_VALUE", "MW_D5_NATIVE_CHILD"])
        );
    }
}
