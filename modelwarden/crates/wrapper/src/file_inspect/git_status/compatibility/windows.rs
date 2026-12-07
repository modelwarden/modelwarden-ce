#![cfg(windows)]

//! Windows trust boundary for compatibility Git inspection.
//!
//! Git discovery is intentionally a fixed allowlist. Handles for every path
//! component stay open without write/delete sharing from verification through
//! process creation, which prevents ordinary Win32 namespace replacement
//! between the trust check and `CreateProcessW`. Snapshot inputs use the same
//! handle, final-path, and file-ID checks, without imposing installation ACL
//! policy on a user's repository.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::mem::{offset_of, size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::RawHandle;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use tokio::process::{Child, Command};

#[cfg(test)]
use windows_sys::Win32::Foundation::GetHandleInformation;
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation, WAIT_FAILED, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION,
    CONTAINER_INHERIT_ACE, CreateWellKnownSid, EqualSid, GetAce, GetAclInformation, GetLengthSid,
    GetSecurityDescriptorDacl, GetSecurityDescriptorLength, INHERIT_ONLY_ACE, IsValidAcl,
    IsValidSid, NO_PROPAGATE_INHERIT_ACE, OBJECT_INHERIT_ACE, PSID, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_DELETE_CHILD,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_NAME_NORMALIZED,
    FILE_SHARE_READ, FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
    FileAttributeTagInfo, FileIdInfo, GetFileInformationByHandleEx, GetFileType,
    GetFinalPathNameByHandleW, OPEN_EXISTING, READ_CONTROL, VOLUME_NAME_DOS, WRITE_DAC,
    WRITE_OWNER,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
#[cfg(test)]
use windows_sys::Win32::System::Threading::CREATE_BREAKAWAY_FROM_JOB;
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, GetCurrentProcess, OpenThread, QueryFullProcessImageNameW, ResumeThread,
    THREAD_SUSPEND_RESUME, TerminateProcess, WaitForSingleObject,
};

const MAX_PATH_UNITS: usize = 32_768;
const MAX_PATH_COMPONENTS: usize = 256;
const MAX_ACES: u32 = 4096;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const LAUNCH_CLEANUP_WAIT_MS: u32 = 5_000;
const TRUSTED_GIT_CREATION_FLAGS: u32 = CREATE_SUSPENDED;
const TRUSTED_GIT_JOB_LIMIT_FLAGS: u32 = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity {
    volume: u64,
    file: [u8; 16],
}

struct CheckedHandle {
    file: File,
    path: PathBuf,
    identity: Identity,
    directory: bool,
}

pub(super) struct VerifiedGit {
    pub(super) path: PathBuf,
    identity: Identity,
    handles: Vec<CheckedHandle>,
}

/// Retain the checked directory and its ancestors while path-based directory
/// enumeration and recursive snapshot copying use the same namespace object.
pub(super) struct DirectoryGuard {
    _handles: Vec<CheckedHandle>,
}

/// An unnamed job owned only by this launch. The handle remains live in the
/// caller until the child has been waited, so KILL_ON_JOB_CLOSE also covers a
/// descendant that survives the immediate Git process.
pub(super) struct JobObject(OwnedHandle);

impl std::fmt::Debug for JobObject {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("JobObject([HANDLE])")
    }
}

impl JobObject {
    fn raw_handle(&self) -> HANDLE {
        self.0.as_raw_handle().cast()
    }

    fn create() -> io::Result<Self> {
        // Null name and security attributes create an anonymous job with no
        // inheritable handle by default. SetHandleInformation makes the
        // non-inheritance contract explicit before any child is created.
        // SAFETY: null attributes/name request a private unnamed job object.
        let handle = unsafe { CreateJobObjectW(null(), null()) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0 {
            let error = io::Error::last_os_error();
            // SAFETY: handle was returned by CreateJobObjectW and remains owned here.
            unsafe { CloseHandle(handle) };
            return Err(error);
        }

        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = TRUSTED_GIT_JOB_LIMIT_FLAGS;
        // SAFETY: `limits` has the structure required by this information class.
        if unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            let error = io::Error::last_os_error();
            // SAFETY: handle was returned by CreateJobObjectW and remains owned here.
            unsafe { CloseHandle(handle) };
            return Err(error);
        }
        // SAFETY: the handle is valid and ownership is transferred exactly
        // once to OwnedHandle after all initial job configuration succeeded.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle.cast()) }))
    }

    fn assign_and_verify(&self, process: HANDLE) -> io::Result<()> {
        // CREATE_BREAKAWAY_FROM_JOB is deliberately never set. Assignment
        // failure includes a host-job nesting refusal and is fail-closed.
        // SAFETY: both handles are live and owned by this launch.
        if unsafe { AssignProcessToJobObject(self.raw_handle(), process) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut in_job = 0;
        // SAFETY: process/job handles are live and `in_job` is writable.
        if unsafe { IsProcessInJob(process, self.raw_handle(), &mut in_job) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if in_job == 0 {
            return Err(io::Error::other(
                "trusted Git process was not positively verified in its job",
            ));
        }
        Ok(())
    }

    fn terminate(&self) -> io::Result<()> {
        // SAFETY: this is the live job retained for this launch.
        if unsafe { TerminateJobObject(self.raw_handle(), 1) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

/// Spawn the fixed, already-configured Git command with no opportunity for
/// its initial thread to execute before containment and image checks finish.
/// The returned job must stay alive until the caller has waited the child.
pub(super) fn spawn_trusted(
    mut command: Command,
    git: &VerifiedGit,
) -> io::Result<(Child, JobObject)> {
    let host_job = current_process_is_in_job()?;
    command
        .as_std_mut()
        .creation_flags(TRUSTED_GIT_CREATION_FLAGS);
    let job = JobObject::create()?;
    let child = command.spawn()?;
    let process = match child.raw_handle() {
        Some(process) => process.cast::<core::ffi::c_void>(),
        None => {
            return Err(fail_launch(
                child,
                job,
                io::Error::other("suspended Git process has no process handle"),
            ));
        }
    };
    if let Err(error) = job.assign_and_verify(process) {
        let error = if host_job {
            io::Error::new(
                error.kind(),
                format!(
                    "trusted Git private-job nesting was refused while ModelWarden was already in a host job: {error}"
                ),
            )
        } else {
            error
        };
        return Err(fail_launch(child, job, error));
    }

    if let Err(error) = verify_spawned_process(Some(process.cast()), git) {
        return Err(fail_launch(child, job, error));
    }

    let pid = child
        .id()
        .ok_or_else(|| io::Error::other("suspended Git process has no process ID"));
    let pid = match pid {
        Ok(pid) => pid,
        Err(error) => return Err(fail_launch(child, job, error)),
    };
    let thread = match primary_thread(pid) {
        Ok(thread) => thread,
        Err(error) => return Err(fail_launch(child, job, error)),
    };
    // SAFETY: all containment, membership, retained-image, and primary-thread
    // checks succeeded while CREATE_SUSPENDED kept the sole initial thread
    // stopped. This is the one and only ResumeThread call for this launch.
    let previous_suspend_count = unsafe { ResumeThread(thread) };
    // SAFETY: `thread` remains owned here after the one ResumeThread call.
    unsafe { CloseHandle(thread) };
    if previous_suspend_count != 1 {
        let error = if previous_suspend_count == u32::MAX {
            io::Error::last_os_error()
        } else {
            io::Error::other("trusted Git primary thread had an unexpected suspend count")
        };
        return Err(fail_launch(child, job, error));
    }
    Ok((child, job))
}

fn fail_launch(mut child: Child, job: JobObject, error: io::Error) -> io::Error {
    let job_error = job.terminate().err();
    let process_error = terminate_and_wait_child(&mut child).err();
    // Closing the last job handle is the final containment action if explicit
    // termination could not reach an assigned process or any descendant.
    drop(job);
    if job_error.is_none() && process_error.is_none() {
        return error;
    }

    let mut cleanup = Vec::new();
    if let Some(job_error) = job_error {
        cleanup.push(format!("job termination: {job_error}"));
    }
    if let Some(process_error) = process_error {
        cleanup.push(format!("process termination/reap: {process_error}"));
    }
    io::Error::new(
        error.kind(),
        format!(
            "{error}; trusted Git launch cleanup was incomplete ({})",
            cleanup.join("; ")
        ),
    )
}

fn current_process_is_in_job() -> io::Result<bool> {
    let mut in_job = 0;
    // A null job handle asks whether this process belongs to any job. Windows
    // 11 permits valid nested jobs, so membership is observed explicitly and
    // a later private-job assignment is supported only when Windows accepts
    // and positively verifies the nested association.
    if unsafe { IsProcessInJob(GetCurrentProcess(), null_mut(), &mut in_job) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(in_job != 0)
}

fn terminate_and_wait_child(child: &mut Child) -> io::Result<()> {
    let process = child
        .raw_handle()
        .map(|handle| handle.cast::<core::ffi::c_void>())
        .ok_or_else(|| io::Error::other("suspended Git process has no cleanup handle"))?;

    // The process may already be terminating because TerminateJobObject ran.
    // If it is still live, direct termination also covers the pre-assignment
    // failure path where the private job cannot contain it yet.
    let initial_wait = unsafe { WaitForSingleObject(process, 0) };
    if initial_wait == WAIT_FAILED {
        return Err(io::Error::last_os_error());
    }
    let terminate_error = (initial_wait != WAIT_OBJECT_0
        && unsafe { TerminateProcess(process, 1) } == 0)
        .then(io::Error::last_os_error);

    match unsafe { WaitForSingleObject(process, LAUNCH_CLEANUP_WAIT_MS) } {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => {
            let detail = terminate_error.map_or_else(
                || "termination was requested".to_string(),
                |error| format!("TerminateProcess failed first: {error}"),
            );
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out waiting for failed trusted Git process termination; {detail}"),
            ));
        }
        WAIT_FAILED => return Err(io::Error::last_os_error()),
        result => {
            return Err(io::Error::other(format!(
                "unexpected failed-process wait result {result}"
            )));
        }
    }

    match child.try_wait()? {
        Some(_) => Ok(()),
        None => Err(io::Error::other(
            "failed trusted Git process remained live after the process handle was signaled",
        )),
    }
}

pub(super) fn discover() -> io::Result<VerifiedGit> {
    // This list is deliberately independent of PATH, the registry, and all
    // process environment values. Do not expand it from installer metadata.
    const CANDIDATES: [&str; 2] = [
        r"C:\Program Files\Git\cmd\git.exe",
        r"C:\Program Files (x86)\Git\cmd\git.exe",
    ];

    for candidate in CANDIDATES {
        let path = Path::new(candidate);
        if let Ok(handles) = open_checked_chain(path, false, true) {
            let executable = handles.last().ok_or_else(unavailable)?;
            if executable.identity.file == [0; 16] {
                continue;
            }
            return Ok(VerifiedGit {
                path: executable.path.clone(),
                identity: executable.identity,
                handles,
            });
        }
    }
    Err(unavailable())
}

/// Confirm that the process created from the locked Git path has that image
/// identity. The open ancestor and executable handles held by `VerifiedGit`
/// prevent path substitution until the spawned image has been inspected.
pub(super) fn verify_spawned_process(
    process_handle: Option<RawHandle>,
    git: &VerifiedGit,
) -> io::Result<()> {
    verify_handles(&git.handles, true)?;
    // Tokio's Child retains the process handle across exit and exposes it as a
    // borrowed raw handle. Querying that handle avoids a PID reuse race and
    // never takes ownership of or closes Tokio's handle.
    let process = process_handle
        .ok_or_else(unavailable)?
        .cast::<core::ffi::c_void>();
    let image_path = query_process_image(process)?;
    let image_path = normalize_absolute_dos_path(&image_path)?;
    if !paths_equal_ordinal_ignore_case(&image_path, &git.path)? {
        return Err(unavailable());
    }

    // Reopen the reported image through the same no-follow and ACL path walk.
    // Its file ID must equal the object retained across process creation.
    let image = open_checked_chain(&image_path, false, true)?;
    let image = image.last().ok_or_else(unavailable)?;
    if image.identity != git.identity {
        return Err(unavailable());
    }
    verify_handles(&git.handles, true)
}

pub(super) fn validate_directory(path: &Path) -> io::Result<()> {
    let _ = open_checked_chain(path, true, false)?;
    Ok(())
}

/// Validate the sole environment value passed to Git. It cannot select Git,
/// but Windows DLL loading consults `SystemRoot`, so require its directory to
/// have the same protected owner/DACL and no-reparse ancestry as the fixed Git
/// installation before placing it in the otherwise-empty child environment.
pub(super) fn checked_system_root(path: &Path) -> io::Result<PathBuf> {
    let handles = open_checked_chain(path, true, true)?;
    verify_handles(&handles, true)?;
    handles
        .last()
        .map(|handle| handle.path.clone())
        .ok_or_else(unavailable)
}

pub(super) fn open_directory(path: &Path) -> io::Result<DirectoryGuard> {
    Ok(DirectoryGuard {
        _handles: open_checked_chain(path, true, false)?,
    })
}

/// Read a bounded regular file from the already-verified handle. Reparse
/// points and unsupported path aliases fail closed; bytes are never read from
/// a second path-based open.
pub(super) fn read_regular_file(path: &Path, cap: usize) -> io::Result<Vec<u8>> {
    let mut handles = open_checked_chain(path, false, false)?;
    let leaf = handles.last().ok_or_else(unavailable)?;
    let initial = leaf.file.metadata()?;
    if !initial.is_file() || initial.len() > cap as u64 {
        return Err(unavailable());
    }
    let expected = leaf.identity;
    let mut bytes = Vec::new();
    leaf.file
        .try_clone()?
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > cap {
        return Err(unavailable());
    }
    verify_handles(&handles, false)?;
    let after = handles.last().ok_or_else(unavailable)?.file.metadata()?;
    if after.len() != initial.len()
        || after.modified().ok() != initial.modified().ok()
        || bytes.len() as u64 != initial.len()
        || handles.last().ok_or_else(unavailable)?.identity != expected
    {
        return Err(unavailable());
    }
    // Make the lifetime of all ancestor locks explicit through the final
    // comparison above; dropping now cannot change the returned byte buffer.
    handles.clear();
    Ok(bytes)
}

fn open_checked_chain(
    path: &Path,
    final_is_directory: bool,
    trusted_installation: bool,
) -> io::Result<Vec<CheckedHandle>> {
    let normalized = normalize_absolute_dos_path(path.as_os_str())?;
    let wide = normalized.as_os_str().encode_wide().collect::<Vec<_>>();
    let root_len = 7usize; // `\\?\C:\`
    if wide.len() < root_len {
        return Err(unavailable());
    }
    let mut components = Vec::new();
    let mut start = root_len;
    for index in root_len..=wide.len() {
        if index == wide.len() || wide[index] == b'\\' as u16 {
            if index == start {
                if index == wide.len() && index == root_len {
                    break;
                }
                return Err(unavailable());
            }
            let component = &wide[start..index];
            validate_component(component)?;
            components.push(component.to_vec());
            start = index + 1;
        }
    }
    if components.len() > MAX_PATH_COMPONENTS {
        return Err(unavailable());
    }
    if components.is_empty() && !final_is_directory {
        return Err(unavailable());
    }

    let mut handles = Vec::with_capacity(components.len() + 1);
    handles.push(open_checked_component(
        PathBuf::from(OsString::from_wide(&wide[..root_len])).as_path(),
        true,
        trusted_installation,
    )?);
    for index in 0..components.len() {
        let final_component = index + 1 == components.len();
        // Rebuild the prefix from the original UTF-16 units; this avoids an
        // encoding round-trip for non-ASCII repository path components.
        let end = component_end_offset(&wide, root_len, index)?;
        let prefix = PathBuf::from(OsString::from_wide(&wide[..end]));
        handles.push(open_checked_component(
            &prefix,
            if final_component {
                final_is_directory
            } else {
                true
            },
            trusted_installation,
        )?);
    }
    Ok(handles)
}

fn component_end_offset(
    wide: &[u16],
    root_len: usize,
    component_index: usize,
) -> io::Result<usize> {
    let mut start = root_len;
    let mut current = 0usize;
    for index in root_len..=wide.len() {
        if index == wide.len() || wide[index] == b'\\' as u16 {
            if index == start {
                return Err(unavailable());
            }
            if current == component_index {
                return Ok(index);
            }
            current += 1;
            start = index + 1;
        }
    }
    Err(unavailable())
}

fn validate_component(component: &[u16]) -> io::Result<()> {
    if component.is_empty()
        || component
            .iter()
            .any(|unit| *unit == 0 || *unit == b':' as u16 || *unit == b'/' as u16 || *unit < 0x20)
        || matches!(component.last(), Some(unit) if *unit == b'.' as u16 || *unit == b' ' as u16)
    {
        return Err(unavailable());
    }
    let name = String::from_utf16(component).map_err(|_| unavailable())?;
    let base = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    if matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (base.len() == 4
            && (base.starts_with("COM") || base.starts_with("LPT"))
            && matches!(base.as_bytes()[3], b'1'..=b'9'))
        || matches!(
            base.as_str(),
            "COM¹" | "COM²" | "COM³" | "LPT¹" | "LPT²" | "LPT³"
        )
    {
        return Err(unavailable());
    }
    Ok(())
}

fn normalize_absolute_dos_path(path: &OsStr) -> io::Result<PathBuf> {
    let mut wide = path.encode_wide().collect::<Vec<_>>();
    if wide.contains(&0) {
        return Err(unavailable());
    }
    let extended =
        wide.len() >= 7 && wide[..4] == [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    if extended {
        if !is_ascii_drive_root(&wide[4..7]) {
            return Err(unavailable());
        }
    } else {
        if wide.len() < 3 || !is_ascii_drive_root(&wide[..3]) {
            return Err(unavailable());
        }
        let mut prefixed = vec![b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
        prefixed.extend_from_slice(&wide);
        wide = prefixed;
    }
    if wide.len() > MAX_PATH_UNITS {
        return Err(unavailable());
    }
    if wide.len() > 7 && wide.last() == Some(&(b'\\' as u16)) {
        wide.pop();
    }
    Ok(PathBuf::from(OsString::from_wide(&wide)))
}

fn is_ascii_drive_root(wide: &[u16]) -> bool {
    wide.len() == 3
        && ((b'A' as u16..=b'Z' as u16).contains(&wide[0])
            || (b'a' as u16..=b'z' as u16).contains(&wide[0]))
        && wide[1] == b':' as u16
        && wide[2] == b'\\' as u16
}

fn is_normalized_volume_root(path: &Path) -> bool {
    let wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
    wide.len() == 7
        && wide[..4] == [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]
        && is_ascii_drive_root(&wide[4..])
}

fn open_checked_component(
    path: &Path,
    directory: bool,
    trusted_installation: bool,
) -> io::Result<CheckedHandle> {
    let normalized = normalize_absolute_dos_path(path.as_os_str())?;
    let wide = nul_terminated(normalized.as_os_str())?;
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        };
    // Both trusted-installation and snapshot handles deny write sharing. This
    // keeps a snapshot coherent for the complete read and prevents a checked
    // name from being replaced while its ancestors and leaf are retained.
    // `trusted_installation` still selects the stricter owner/DACL policy
    // below; it must not weaken the handle's sharing contract.
    let share_mode = FILE_SHARE_READ;
    // SAFETY: `wide` is NUL terminated and all remaining inputs are constants.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | READ_CONTROL,
            share_mode,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned a valid owned handle.
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    let (identity, attributes) = handle_identity_and_attributes(&file)?;
    let is_directory = attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    // SAFETY: `file` owns a live Win32 file handle.
    if unsafe { GetFileType(file.as_raw_handle().cast()) } != FILE_TYPE_DISK
        || attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE) != 0
        || is_directory != directory
    {
        return Err(unavailable());
    }
    if !paths_equal_ordinal_ignore_case(&final_path(&file)?, &normalized)? {
        return Err(unavailable());
    }
    if trusted_installation {
        validate_trusted_security(&file, is_normalized_volume_root(&normalized))?;
    }
    Ok(CheckedHandle {
        file,
        path: normalized,
        identity,
        directory,
    })
}

fn handle_identity_and_attributes(file: &File) -> io::Result<(Identity, u32)> {
    let handle = file.as_raw_handle().cast();
    let mut id: FILE_ID_INFO = unsafe { zeroed() };
    // SAFETY: output structures are initialized and sized according to the API.
    let id_ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&mut id as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if id_ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut tag: FILE_ATTRIBUTE_TAG_INFO = unsafe { zeroed() };
    // SAFETY: output structures are initialized and sized according to the API.
    let tag_ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if tag_ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        Identity {
            volume: id.VolumeSerialNumber,
            file: id.FileId.Identifier,
        },
        tag.FileAttributes,
    ))
}

fn verify_handles(handles: &[CheckedHandle], trusted_installation: bool) -> io::Result<()> {
    for checked in handles {
        let (identity, attributes) = handle_identity_and_attributes(&checked.file)?;
        if identity != checked.identity
            || !paths_equal_ordinal_ignore_case(&final_path(&checked.file)?, &checked.path)?
            || attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE) != 0
            || (attributes & FILE_ATTRIBUTE_DIRECTORY != 0) != checked.directory
        {
            return Err(unavailable());
        }
        if trusted_installation {
            validate_trusted_security(&checked.file, is_normalized_volume_root(&checked.path))?;
        }
    }
    Ok(())
}

fn final_path(file: &File) -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 512];
    loop {
        let length = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle().cast(),
                buffer.as_mut_ptr(),
                u32::try_from(buffer.len()).map_err(|_| unavailable())?,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        };
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        let length = usize::try_from(length).map_err(|_| unavailable())?;
        if length < buffer.len() {
            return normalize_absolute_dos_path(OsString::from_wide(&buffer[..length]).as_os_str());
        }
        if length > MAX_PATH_UNITS {
            return Err(unavailable());
        }
        buffer.resize(length.saturating_add(1), 0);
    }
}

fn paths_equal_ordinal_ignore_case(left: &Path, right: &Path) -> io::Result<bool> {
    let left = nul_free_utf16(left.as_os_str())?;
    let right = nul_free_utf16(right.as_os_str())?;
    let left_len = i32::try_from(left.len()).map_err(|_| unavailable())?;
    let right_len = i32::try_from(right.len()).map_err(|_| unavailable())?;

    // SAFETY: both vectors are live, NUL-free UTF-16 strings and their
    // lengths are supplied explicitly, so the API never scans beyond either
    // allocation. CompareStringOrdinal performs the native ordinal
    // case-insensitive comparison without lossy Unicode conversion.
    let result =
        unsafe { CompareStringOrdinal(left.as_ptr(), left_len, right.as_ptr(), right_len, 1) };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result == CSTR_EQUAL)
}

fn nul_free_utf16(value: &OsStr) -> io::Result<Vec<u16>> {
    let wide = value.encode_wide().collect::<Vec<_>>();
    if wide.is_empty() || wide.len() > MAX_PATH_UNITS || wide.contains(&0) {
        return Err(unavailable());
    }
    Ok(wide)
}

fn validate_trusted_security(file: &File, volume_root: bool) -> io::Result<()> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: the file handle is live and all returned pointers are released
    // with LocalFree after the descriptor has been inspected.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle().cast(),
            SE_FILE_OBJECT,
            windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION
                | windows_sys::Win32::Security::DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor.cast()) };
        }
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if descriptor.is_null() {
        return Err(unavailable());
    }
    let result = (|| {
        let descriptor_length = usize::try_from(unsafe { GetSecurityDescriptorLength(descriptor) })
            .map_err(|_| unavailable())?;
        let descriptor_base = descriptor.cast::<u8>() as usize;
        if descriptor_length < size_of::<ACL>() || owner.is_null() {
            return Err(unavailable());
        }
        let owner_base = owner.cast::<u8>() as usize;
        let owner_offset = bounded_range(descriptor_base, descriptor_length, owner_base, 8)
            .ok_or_else(unavailable)?;
        let descriptor_bytes = unsafe {
            // SAFETY: GetSecurityDescriptorLength reports the allocation
            // extent for the live descriptor returned by GetSecurityInfo.
            std::slice::from_raw_parts(descriptor.cast::<u8>(), descriptor_length)
        };
        let owner_length = checked_sid_length(
            descriptor_length,
            owner_offset,
            descriptor_bytes
                .get(owner_offset..)
                .ok_or_else(unavailable)?,
        )
        .ok_or_else(unavailable)?;
        if unsafe { IsValidSid(owner) } == 0
            || usize::try_from(unsafe { GetLengthSid(owner) }).map_err(|_| unavailable())?
                != owner_length
        {
            return Err(unavailable());
        }
        let admins = well_known_sid(WinBuiltinAdministratorsSid)?;
        let system = well_known_sid(WinLocalSystemSid)?;
        let trusted_installer = trusted_installer_sid()?;
        if !sid_equal(owner, &admins)
            && !sid_equal(owner, &system)
            && !sid_equal(owner, &trusted_installer)
        {
            return Err(unavailable());
        }

        let mut dacl_present = 0;
        let mut dacl_defaulted = 0;
        // SAFETY: descriptor came from GetSecurityInfo and is live here.
        let dacl_ok = unsafe {
            GetSecurityDescriptorDacl(
                descriptor,
                &mut dacl_present,
                &mut dacl,
                &mut dacl_defaulted,
            )
        };
        if dacl_ok == 0 || dacl_present == 0 || dacl.is_null() {
            return Err(unavailable());
        }
        let dacl_base = dacl.cast::<u8>() as usize;
        if bounded_range(
            descriptor_base,
            descriptor_length,
            dacl_base,
            size_of::<ACL>(),
        )
        .is_none()
        {
            return Err(unavailable());
        }
        // Read only the already-bounded fixed header, then prove the header's
        // complete ACL extent lies inside the returned descriptor before any
        // Win32 routine can walk its variable records.
        let acl_header = unsafe { std::ptr::read_unaligned(dacl.cast::<ACL>()) };
        let acl_size = usize::from(acl_header.AclSize);
        if bounded_range(descriptor_base, descriptor_length, dacl_base, acl_size).is_none() {
            return Err(unavailable());
        }
        if unsafe { IsValidAcl(dacl) } == 0 {
            return Err(unavailable());
        }
        let mut info: ACL_SIZE_INFORMATION = unsafe { zeroed() };
        // SAFETY: the full ACL extent is inside the descriptor and IsValidAcl
        // accepted its variable layout; `info` has the documented size.
        let acl_ok = unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                windows_sys::Win32::Security::AclSizeInformation,
            )
        };
        if acl_ok == 0 || info.AceCount > MAX_ACES {
            return Err(unavailable());
        }
        // GetAclInformation reports the allocation and used portions, while
        // the ACL header supplies the object-level count and total size.
        // Reconcile both before asking GetAce for any pointer into the ACL.
        let acl_bytes_in_use = usize::try_from(info.AclBytesInUse).map_err(|_| unavailable())?;
        let acl_bytes_free = usize::try_from(info.AclBytesFree).map_err(|_| unavailable())?;
        let ace_count = usize::from(acl_header.AceCount);
        validate_acl_layout(
            acl_header.AclRevision,
            acl_header.Sbz1,
            acl_header.Sbz2,
            acl_size,
            ace_count,
            acl_bytes_in_use,
            acl_bytes_free,
            usize::try_from(info.AceCount).map_err(|_| unavailable())?,
        )
        .ok_or_else(unavailable)?;

        let mut next_ace_offset = size_of::<ACL>();
        for index in 0..info.AceCount {
            let mut ace_ptr = std::ptr::null_mut();
            // SAFETY: the ACL pointer came from the live descriptor, and the
            // index is bounded by the reconciled ACL metadata above.
            if unsafe { GetAce(dacl, index, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                return Err(unavailable());
            }
            let ace_base = ace_ptr.cast::<u8>() as usize;
            // Only read the ACE header after its complete fixed-size range is
            // proven to be inside both the ACL allocation and used bytes.
            if bounded_range(
                dacl_base,
                acl_bytes_in_use,
                ace_base,
                size_of::<ACE_HEADER>(),
            )
            .is_none()
            {
                return Err(unavailable());
            }
            // SAFETY: bounded_range proved that the complete header is inside
            // the live ACL allocation; read_unaligned handles the ABI's byte
            // alignment without manufacturing a wider reference.
            let header = unsafe { std::ptr::read_unaligned(ace_ptr.cast::<ACE_HEADER>()) };
            let ace_size = usize::from(header.AceSize);
            let (ace_offset, ace_end) = checked_ace_bounds(
                dacl_base,
                acl_size,
                acl_bytes_in_use,
                ace_base,
                header.AceSize,
            )
            .ok_or_else(unavailable)?;
            if ace_offset != next_ace_offset {
                return Err(unavailable());
            }
            next_ace_offset = ace_end;
            let ace_bytes = unsafe {
                // SAFETY: checked_ace_bounds proved the whole ACE range is
                // inside the live ACL allocation and used region.
                std::slice::from_raw_parts(ace_ptr.cast::<u8>(), ace_size)
            };

            // All ACE types not explicitly handled are rejected. This keeps
            // callback/object ACE conditions from silently widening access.
            let sid_offset = match u32::from(header.AceType) {
                ACCESS_DENIED_ACE_TYPE => offset_of!(ACCESS_DENIED_ACE, SidStart),
                ACCESS_ALLOWED_ACE_TYPE => offset_of!(ACCESS_ALLOWED_ACE, SidStart),
                _ => return Err(unavailable()),
            };
            let sid_area = ace_bytes.get(sid_offset..).ok_or_else(unavailable)?;
            let sid_len =
                checked_sid_length(ace_size, sid_offset, sid_area).ok_or_else(unavailable)?;
            let mask_bytes = ace_bytes
                .get(offset_of!(ACCESS_ALLOWED_ACE, Mask)..)
                .and_then(|bytes| bytes.get(..size_of::<u32>()))
                .ok_or_else(unavailable)?;
            let mask = u32::from_ne_bytes(mask_bytes.try_into().map_err(|_| unavailable())?);
            let sid = sid_area
                .get(..sid_len)
                .ok_or_else(unavailable)?
                .as_ptr()
                .cast_mut()
                .cast();
            if unsafe { IsValidSid(sid) } == 0 {
                return Err(unavailable());
            }
            let reported_sid_len =
                usize::try_from(unsafe { GetLengthSid(sid) }).map_err(|_| unavailable())?;
            if reported_sid_len != sid_len || reported_sid_len > ace_size - sid_offset {
                return Err(unavailable());
            }
            // The end is retained in the local proof so future changes cannot
            // accidentally use a slice that extends past the checked ACE.
            debug_assert!(ace_end <= acl_bytes_in_use && ace_end <= acl_size);
            let grants_access = u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE;
            if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
                // An inherit-only ACE grants no access to this object, but its
                // type, size, and SID were fully validated above before this
                // skip. Effective inherited grants are checked on each child.
                continue;
            }
            let writable = mask & writable_access_mask() != 0;
            if grants_access
                && writable
                && !sid_equal(sid, &admins)
                && !sid_equal(sid, &system)
                && !sid_equal(sid, &trusted_installer)
                && !volume_root_namespace_grant_is_safe(
                    volume_root,
                    mask,
                    u32::from(header.AceFlags),
                )
            {
                return Err(unavailable());
            }
        }
        if next_ace_offset != acl_bytes_in_use {
            return Err(unavailable());
        }
        let _ = dacl_defaulted;
        Ok(())
    })();
    // SAFETY: GetSecurityInfo allocates this descriptor with LocalAlloc.
    unsafe { LocalFree(descriptor.cast()) };
    result
}

fn bounded_range(
    base: usize,
    allocation_len: usize,
    pointer: usize,
    length: usize,
) -> Option<usize> {
    let allocation_end = base.checked_add(allocation_len)?;
    let pointer_end = pointer.checked_add(length)?;
    if pointer < base || pointer_end > allocation_end {
        return None;
    }
    pointer.checked_sub(base)
}

// Each argument is one ACL header or size-information field; a struct would
// only rename them for this single validator.
#[allow(clippy::too_many_arguments)]
fn validate_acl_layout(
    acl_revision: u8,
    acl_sbz1: u8,
    acl_sbz2: u16,
    acl_size: usize,
    acl_ace_count: usize,
    acl_bytes_in_use: usize,
    acl_bytes_free: usize,
    reported_ace_count: usize,
) -> Option<()> {
    if !matches!(acl_revision, 2 | 4)
        || acl_sbz1 != 0
        || acl_sbz2 != 0
        || acl_size < size_of::<ACL>()
        || !acl_size.is_multiple_of(size_of::<u32>())
        || acl_bytes_in_use < size_of::<ACL>()
        || !acl_bytes_in_use.is_multiple_of(size_of::<u32>())
        || acl_bytes_in_use > acl_size
        || acl_bytes_in_use.checked_add(acl_bytes_free)? != acl_size
        || acl_ace_count != reported_ace_count
        || acl_ace_count > MAX_ACES as usize
    {
        return None;
    }
    let ace_bytes_available = acl_bytes_in_use.checked_sub(size_of::<ACL>())?;
    if acl_ace_count > ace_bytes_available / size_of::<ACE_HEADER>() {
        return None;
    }
    Some(())
}

fn checked_ace_bounds(
    acl_base: usize,
    acl_size: usize,
    acl_bytes_in_use: usize,
    ace_base: usize,
    ace_size: u16,
) -> Option<(usize, usize)> {
    let ace_size = usize::from(ace_size);
    if ace_size < size_of::<ACE_HEADER>() || ace_size % size_of::<u32>() != 0 {
        return None;
    }
    let ace_offset = bounded_range(
        acl_base,
        acl_bytes_in_use,
        ace_base,
        size_of::<ACE_HEADER>(),
    )?;
    if ace_offset < size_of::<ACL>() {
        return None;
    }
    let ace_end = ace_offset.checked_add(ace_size)?;
    if ace_end > acl_bytes_in_use || ace_end > acl_size {
        return None;
    }
    Some((ace_offset, ace_end))
}

fn checked_sid_length(ace_size: usize, sid_offset: usize, sid_area: &[u8]) -> Option<usize> {
    const SID_HEADER_SIZE: usize = 8;
    if sid_offset > ace_size
        || ace_size.checked_sub(sid_offset)? < SID_HEADER_SIZE
        || sid_area.len() < SID_HEADER_SIZE
    {
        return None;
    }
    let length = SID_HEADER_SIZE.checked_add(usize::from(sid_area[1]).checked_mul(4)?)?;
    if length > 68 || length > ace_size.checked_sub(sid_offset)? || length > sid_area.len() {
        return None;
    }
    Some(length)
}

fn writable_access_mask() -> u32 {
    DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | FILE_DELETE_CHILD
        | MAXIMUM_ALLOWED
        | GENERIC_WRITE
        | GENERIC_ALL
}

fn volume_root_namespace_grant_is_safe(volume_root: bool, mask: u32, ace_flags: u32) -> bool {
    const ROOT_NAMESPACE_CREATE_RIGHTS: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA;
    const PROPAGATION_FLAGS: u32 =
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE | INHERIT_ONLY_ACE;

    if !volume_root || ace_flags & PROPAGATION_FLAGS != 0 {
        return false;
    }
    let write_rights = mask & writable_access_mask();
    write_rights != 0 && write_rights & !ROOT_NAMESPACE_CREATE_RIGHTS == 0
}

fn well_known_sid(kind: i32) -> io::Result<Vec<u32>> {
    let mut sid = vec![0u32; 17];
    let mut size = u32::try_from(sid.len() * size_of::<u32>()).map_err(|_| unavailable())?;
    // SAFETY: `sid` has the documented maximum SID buffer size and is aligned.
    let ok = unsafe {
        CreateWellKnownSid(
            kind,
            std::ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    sid.truncate(
        usize::try_from(size)
            .map_err(|_| unavailable())?
            .div_ceil(4),
    );
    Ok(sid)
}

fn trusted_installer_sid() -> io::Result<Vec<u32>> {
    let mut sid: PSID = std::ptr::null_mut();
    let wide = TRUSTED_INSTALLER_SID
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    // SAFETY: the constant SID string is NUL-terminated UTF-16.
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let result = (|| {
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return Err(unavailable());
        }
        let length = unsafe { windows_sys::Win32::Security::GetLengthSid(sid) } as usize;
        if length == 0 || length > 68 {
            return Err(unavailable());
        }
        let mut copy = vec![0u32; length.div_ceil(4)];
        unsafe {
            std::ptr::copy_nonoverlapping(sid.cast::<u8>(), copy.as_mut_ptr().cast::<u8>(), length);
        }
        Ok(copy)
    })();
    // SAFETY: ConvertStringSidToSidW allocates this SID with LocalAlloc.
    unsafe { LocalFree(sid) };
    result
}

fn sid_equal(left: PSID, right: &[u32]) -> bool {
    !left.is_null() && unsafe { EqualSid(left, right.as_ptr().cast_mut().cast()) } != 0
}

fn query_process_image(process: HANDLE) -> io::Result<OsString> {
    let mut buffer = vec![0u16; 512];
    loop {
        let mut length = u32::try_from(buffer.len()).map_err(|_| unavailable())?;
        // SAFETY: process is live and buffer has the exact writable capacity.
        let ok =
            unsafe { QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut length) };
        if ok != 0 {
            let length = usize::try_from(length).map_err(|_| unavailable())?;
            if length > buffer.len() {
                return Err(unavailable());
            }
            return Ok(OsString::from_wide(&buffer[..length]));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(122) || buffer.len() >= MAX_PATH_UNITS {
            return Err(error);
        }
        buffer.resize((buffer.len() * 2).min(MAX_PATH_UNITS), 0);
    }
}

fn primary_thread(pid: u32) -> io::Result<HANDLE> {
    // SAFETY: the snapshot flag is valid and the returned handle is owned here.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    // SAFETY: `entry` is correctly sized and the snapshot handle is live.
    let mut has_entry = unsafe { Thread32First(snapshot, &mut entry) } != 0;
    let mut found = None;
    while has_entry {
        if entry.th32OwnerProcessID == pid {
            if found.is_some() {
                // SAFETY: snapshot is still owned by this function.
                unsafe { CloseHandle(snapshot) };
                return Err(io::Error::other(
                    "suspended Git process exposed more than one initial thread",
                ));
            }
            found = Some(entry.th32ThreadID);
        }
        entry.dwSize = size_of::<THREADENTRY32>() as u32;
        // SAFETY: same live snapshot and writable entry buffer.
        has_entry = unsafe { Thread32Next(snapshot, &mut entry) } != 0;
    }
    // SAFETY: snapshot is still owned by this function.
    unsafe { CloseHandle(snapshot) };
    let thread_id = found.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "suspended Git process primary thread was not found",
        )
    })?;
    // SAFETY: the ID came from the system snapshot for this process.
    let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, thread_id) };
    if thread.is_null() || thread == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(thread)
    }
}

fn nul_terminated(path: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide = path.encode_wide().collect::<Vec<_>>();
    if wide.is_empty() || wide.contains(&0) || wide.len() >= MAX_PATH_UNITS {
        return Err(unavailable());
    }
    wide.push(0);
    Ok(wide)
}

fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Windows Git or repository path failed its trust checks",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};

    #[test]
    fn component_policy_rejects_reserved_and_ambiguous_names() {
        for name in ["CON", "aux.txt", "COM1", "LPT9.log", "COM¹", "name."] {
            let units = name.encode_utf16().collect::<Vec<_>>();
            assert!(validate_component(&units).is_err(), "accepted {name:?}");
        }
        for name in ["Résumé", "Δelta", "report.txt", "COM10"] {
            let units = name.encode_utf16().collect::<Vec<_>>();
            assert!(validate_component(&units).is_ok(), "rejected {name:?}");
        }
    }

    #[test]
    fn component_policy_rejects_control_separator_and_trailing_space() {
        for units in [
            vec![b'a' as u16, 0],
            vec![b'a' as u16, b'/' as u16],
            vec![b'a' as u16, b':' as u16],
            vec![b'a' as u16, 0x001f],
            vec![b'a' as u16, b' ' as u16],
        ] {
            assert!(validate_component(&units).is_err());
        }
    }

    #[test]
    fn trusted_acl_write_mask_distinguishes_read_control_from_generic_write() {
        let writable = writable_access_mask();
        assert_eq!(
            writable & READ_CONTROL,
            0,
            "the composite FILE_GENERIC_WRITE mask must not classify READ_CONTROL as writable"
        );
        assert_ne!(writable & GENERIC_WRITE, 0);
        assert_ne!(writable & GENERIC_ALL, 0);
        assert_ne!(writable & FILE_DELETE_CHILD, 0);
    }

    #[test]
    fn volume_root_exception_allows_only_local_namespace_creation() {
        assert!(volume_root_namespace_grant_is_safe(
            true,
            FILE_WRITE_DATA | FILE_APPEND_DATA | READ_CONTROL,
            0,
        ));
        assert!(!volume_root_namespace_grant_is_safe(
            false,
            FILE_WRITE_DATA,
            0,
        ));
        assert!(!volume_root_namespace_grant_is_safe(true, READ_CONTROL, 0,));
        assert!(!volume_root_namespace_grant_is_safe(
            true,
            FILE_APPEND_DATA | WRITE_DAC,
            0,
        ));
        assert!(!volume_root_namespace_grant_is_safe(
            true,
            FILE_APPEND_DATA,
            CONTAINER_INHERIT_ACE,
        ));
        assert!(!volume_root_namespace_grant_is_safe(true, GENERIC_WRITE, 0,));
    }

    #[test]
    fn normalized_volume_root_detection_is_exact() {
        assert!(is_normalized_volume_root(Path::new(r"\\?\C:\")));
        assert!(!is_normalized_volume_root(Path::new(
            r"\\?\C:\Program Files"
        )));
        assert!(!is_normalized_volume_root(Path::new(r"C:\")));
    }

    #[test]
    fn acl_and_ace_bounds_reject_truncation_and_pointer_escape() {
        let acl_base = 0x1000usize;
        let acl_size = size_of::<ACL>() + 12;
        assert!(validate_acl_layout(2, 0, 0, acl_size, 1, acl_size, 0, 1).is_some());
        assert!(validate_acl_layout(2, 0, 0, acl_size, 1, acl_size - 1, 1, 1).is_none());
        assert!(validate_acl_layout(2, 0, 0, acl_size, 2, acl_size, 0, 1).is_none());
        assert!(validate_acl_layout(2, 0, 0, acl_size, 1, acl_size, 0, 2).is_none());
        assert!(validate_acl_layout(3, 0, 0, acl_size, 1, acl_size, 0, 1).is_none());

        assert!(
            checked_ace_bounds(
                acl_base,
                acl_size,
                acl_size,
                acl_base + size_of::<ACL>(),
                12,
            )
            .is_some()
        );
        assert!(
            checked_ace_bounds(
                acl_base,
                acl_size,
                acl_size,
                acl_base + size_of::<ACL>() - 1,
                12,
            )
            .is_none()
        );
        assert!(
            checked_ace_bounds(
                acl_base,
                acl_size,
                acl_size,
                acl_base + size_of::<ACL>(),
                16,
            )
            .is_none()
        );
        assert!(
            checked_ace_bounds(
                acl_base,
                acl_size,
                acl_size,
                acl_base + size_of::<ACL>(),
                10,
            )
            .is_none()
        );
    }

    #[test]
    fn sid_bounds_require_the_complete_variable_sid() {
        let valid_sid = vec![1, 1, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0];
        assert_eq!(checked_sid_length(20, 8, &valid_sid), Some(12));
        assert!(checked_sid_length(19, 8, &valid_sid).is_none());
        assert!(checked_sid_length(12, 8, &valid_sid[..8]).is_none());

        let too_many_subauthorities = vec![1, 16, 0, 0, 0, 0, 0, 5];
        assert!(checked_sid_length(72, 8, &too_many_subauthorities).is_none());
    }

    #[test]
    fn trusted_git_creation_flags_suspend_without_breakaway() {
        assert_eq!(TRUSTED_GIT_CREATION_FLAGS, CREATE_SUSPENDED);
        assert_eq!(TRUSTED_GIT_CREATION_FLAGS & CREATE_BREAKAWAY_FROM_JOB, 0);
        assert_eq!(
            TRUSTED_GIT_JOB_LIMIT_FLAGS,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        );
    }

    #[tokio::test]
    async fn native_job_assignment_precedes_first_child_instruction() {
        const CHILD_MARKER: &str = "MW_WRAPPER_SUSPENDED_JOB_CHILD_MARKER";
        if let Some(marker) = std::env::var_os(CHILD_MARKER) {
            fs::write(marker, b"started").unwrap();
            return;
        }

        let fixture = tempfile::tempdir().unwrap();
        let marker = fixture.path().join("child-started");
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .arg("--exact")
            .arg(
                "file_inspect::git_status::compatibility::windows::tests::native_job_assignment_precedes_first_child_instruction",
            )
            .arg("--nocapture")
            .env(CHILD_MARKER, &marker)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        command
            .as_std_mut()
            .creation_flags(TRUSTED_GIT_CREATION_FLAGS);

        let job = JobObject::create().unwrap();
        let mut handle_flags = 0;
        assert_ne!(
            unsafe { GetHandleInformation(job.raw_handle(), &mut handle_flags) },
            0
        );
        assert_eq!(handle_flags & HANDLE_FLAG_INHERIT, 0);

        let mut child = command.spawn().unwrap();
        let process = child.raw_handle().unwrap().cast::<core::ffi::c_void>();
        job.assign_and_verify(process).unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(
            !marker.exists(),
            "the suspended child executed before assignment and resume"
        );

        let thread = primary_thread(child.id().unwrap()).unwrap();
        let previous_suspend_count = unsafe { ResumeThread(thread) };
        unsafe { CloseHandle(thread) };
        assert_eq!(previous_suspend_count, 1);

        let status = tokio::time::timeout(std::time::Duration::from_secs(15), child.wait())
            .await
            .expect("resumed child exceeded the native test deadline")
            .unwrap();
        assert!(status.success());
        assert_eq!(fs::read(&marker).unwrap(), b"started");
        drop(job);
    }

    #[tokio::test]
    async fn native_preassignment_failure_terminates_and_reaps_suspended_child() {
        const CHILD_MARKER: &str = "MW_WRAPPER_FAILED_LAUNCH_CHILD_MARKER";
        if let Some(marker) = std::env::var_os(CHILD_MARKER) {
            fs::write(marker, b"unexpected execution").unwrap();
            return;
        }

        // The host-job query is a mandatory launch precondition regardless of
        // whether this native test runner is itself hosted in a job.
        current_process_is_in_job().unwrap();

        let fixture = tempfile::tempdir().unwrap();
        let marker = fixture.path().join("child-started");
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .arg("--exact")
            .arg(
                "file_inspect::git_status::compatibility::windows::tests::native_preassignment_failure_terminates_and_reaps_suspended_child",
            )
            .arg("--nocapture")
            .env(CHILD_MARKER, &marker)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        command
            .as_std_mut()
            .creation_flags(TRUSTED_GIT_CREATION_FLAGS);

        let mut child = command.spawn().unwrap();
        terminate_and_wait_child(&mut child).unwrap();
        assert!(child.try_wait().unwrap().is_some());
        assert!(
            !marker.exists(),
            "the suspended child executed during pre-assignment cleanup"
        );
    }

    #[test]
    fn native_final_path_comparison_covers_drive_components_and_unicode() {
        let expected = Path::new(r"\\?\C:\Résumé\Δelta\payload.txt");
        let actual = Path::new(r"\\?\c:\rÉSUMÉ\δELTA\PAYLOAD.TXT");
        assert!(paths_equal_ordinal_ignore_case(expected, actual).unwrap());

        let distinct = Path::new(r"\\?\c:\rÉSUMÉ\δELTA\payload.bin");
        assert!(!paths_equal_ordinal_ignore_case(expected, distinct).unwrap());

        // Ordinal comparison does not perform a lossy ASCII conversion or a
        // locale-sensitive expansion such as German sharp-s to "SS".
        let sharp_s = Path::new(r"\\?\C:\straße\payload.txt");
        let expanded = Path::new(r"\\?\c:\STRASSE\payload.txt");
        assert!(!paths_equal_ordinal_ignore_case(sharp_s, expanded).unwrap());
    }

    #[test]
    fn native_snapshot_handle_denies_same_size_write_and_leaf_replacement() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("snapshot.txt");
        let moved = fixture.path().join("snapshot.moved.txt");
        fs::write(&path, b"stable snapshot").unwrap();
        let canonical = fs::canonicalize(&path).unwrap();
        let handles = open_checked_chain(&canonical, false, false).unwrap();
        let before = handles.last().unwrap().identity;

        let write_attempt = OpenOptions::new().write(true).open(&canonical);
        assert!(
            write_attempt.is_err(),
            "snapshot handle shared write access"
        );
        assert!(
            fs::rename(&canonical, &moved).is_err(),
            "snapshot handle shared leaf replacement"
        );
        assert_eq!(handles.last().unwrap().identity, before);
        assert_eq!(
            read_regular_file(&canonical, 64).unwrap(),
            b"stable snapshot"
        );
    }

    #[test]
    #[ignore = "requires a native Windows Git installation with the protected ACL policy"]
    fn native_trusted_git_security_policy_gate() {
        let git = discover().expect("native fixture must provide fixed-path Git");
        verify_handles(&git.handles, true).unwrap();
    }
}
