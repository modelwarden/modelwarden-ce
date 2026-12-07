use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs::File,
    io,
    mem::{size_of, zeroed},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};

use tokio::process::{Child, Command};
#[cfg(test)]
use windows_sys::Win32::Foundation::GetHandleInformation;
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GENERIC_READ, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
        SetHandleInformation, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Globalization::{CSTR_EQUAL, CompareStringOrdinal},
    Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_ID_INFO, FILE_NAME_NORMALIZED, FILE_SHARE_READ, FILE_TYPE_DISK, FileAttributeTagInfo,
        FileIdInfo, GetFileInformationByHandleEx, GetFileType, GetFinalPathNameByHandleW,
        GetLongPathNameW, OPEN_EXISTING, VOLUME_NAME_DOS,
    },
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
        },
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation,
            JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
            TerminateJobObject,
        },
        SystemInformation::GetWindowsDirectoryW,
        Threading::{
            CREATE_SUSPENDED, GetCurrentProcess, OpenThread, QueryFullProcessImageNameW,
            ResumeThread, THREAD_SUSPEND_RESUME, TerminateProcess, WaitForSingleObject,
        },
    },
};

pub(super) const JOB_WAIT_DEADLINE: Duration = Duration::from_secs(5);
const JOB_WAIT_MILLIS: u32 = 5_000;
const JOB_POLL_INTERVAL: Duration = Duration::from_millis(5);
const MAX_PATH_UNITS: usize = 32_768;
const MAX_PATH_COMPONENTS: usize = 256;
const MAX_LONG_PATH_QUERIES: usize = 4;
const MAX_FAILURE_DETAIL_CHARS: usize = 200;
const MAX_SECONDARY_FAILURES: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileIdentity {
    volume: u64,
    file: [u8; 16],
}

#[derive(Debug)]
struct PinnedFile {
    file: File,
    path: PathBuf,
    identity: FileIdentity,
    directory: bool,
}

/// A path is represented by all of its opened ancestors and leaf. The handles
/// deliberately omit write/delete sharing and use OPEN_REPARSE_POINT, so the
/// namespace objects checked here stay pinned until process-image verification
/// finishes.
#[derive(Debug)]
struct PinnedChain {
    handles: Vec<PinnedFile>,
    path: PathBuf,
    identity: FileIdentity,
}

pub(super) struct LaunchBinding {
    /// The configured .exe or .cmd path and every ancestor remain open during
    /// CreateProcess and the post-create image check.
    executable: PinnedChain,
    /// For .cmd, the actual image is independently pinned System32\\cmd.exe.
    /// For .exe, the configured executable is the actual image.
    image: Option<PinnedChain>,
}

impl std::fmt::Debug for LaunchBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The retained chains contain configured filesystem paths. Keep
        // McpChild's derived Debug representation useful without disclosing
        // those paths or their identities.
        formatter.write_str("LaunchBinding([retained executable/image handles])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostJobPolicy {
    Standalone,
    OsDelegatedNested,
}

impl std::fmt::Display for HostJobPolicy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Standalone => formatter.write_str("standalone private-job policy"),
            Self::OsDelegatedNested => {
                formatter.write_str("OS-delegated host-job nesting policy (fail closed)")
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostJobObservation {
    policy: HostJobPolicy,
}

#[derive(Debug)]
struct AssignmentFailure {
    error: io::Error,
    assigned: bool,
}

pub(super) struct JobObject(OwnedHandle);

impl std::fmt::Debug for JobObject {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("JobObject([HANDLE])")
    }
}

impl JobObject {
    fn create() -> io::Result<Self> {
        // An unnamed job with null SECURITY_ATTRIBUTES is not inheritable by
        // default. SetHandleInformation makes that security property explicit
        // before any child process can be created.
        // SAFETY: null attributes/name request a private unnamed job object.
        let handle = unsafe { CreateJobObjectW(null(), null()) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0 {
            let error = io::Error::last_os_error();
            // SAFETY: handle was returned by CreateJobObjectW and is owned here.
            unsafe { CloseHandle(handle) };
            return Err(error);
        }

        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // No breakaway flag is ever requested. A child-created process remains
        // in this job hierarchy or launch/containment fails closed.
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `limits` has the structure expected for this information class.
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
            // SAFETY: handle was returned by CreateJobObjectW and is owned here.
            unsafe { CloseHandle(handle) };
            return Err(error);
        }
        // SAFETY: all configuration succeeded and ownership transfers exactly
        // once to OwnedHandle, whose Drop closes the kill-on-close job.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle.cast()) }))
    }

    fn raw_handle(&self) -> HANDLE {
        self.0.as_raw_handle().cast()
    }

    fn assign_and_verify(
        &self,
        process: HANDLE,
        host: HostJobObservation,
    ) -> Result<(), AssignmentFailure> {
        // A host job may permit a nested private job on supported Windows
        // versions. The OS makes that decision. If it refuses nesting,
        // assignment fails and the caller terminates/reaps the still-
        // suspended process; there is no uncontained fallback.
        let host_policy = host.policy;
        tracing::debug!(policy = %host_policy, "MCP child host-job policy observed");
        // SAFETY: both handles are live and owned by this launch.
        if unsafe { AssignProcessToJobObject(self.raw_handle(), process) } == 0 {
            let error = io::Error::last_os_error();
            return Err(AssignmentFailure {
                error: io::Error::new(
                    error.kind(),
                    format!(
                        "MCP child private-job assignment rejected under {host_policy}: {error}"
                    ),
                ),
                assigned: false,
            });
        }
        let mut in_job = 0;
        // SAFETY: process/job handles are live and `in_job` is writable.
        if unsafe { IsProcessInJob(process, self.raw_handle(), &mut in_job) } == 0 {
            let error = io::Error::last_os_error();
            return Err(AssignmentFailure {
                error: io::Error::new(
                    error.kind(),
                    format!(
                        "MCP child private-job membership query failed under {host_policy}: {error}"
                    ),
                ),
                assigned: true,
            });
        }
        if in_job == 0 {
            return Err(AssignmentFailure {
                error: io::Error::other(format!(
                    "MCP child was not positively verified in its private job under {host_policy}"
                )),
                assigned: true,
            });
        }
        Ok(())
    }

    fn terminate(&self) -> io::Result<()> {
        // SAFETY: this is the live Job Object retained by McpChild.
        if unsafe { TerminateJobObject(self.raw_handle(), 1) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn active_processes(&self) -> io::Result<u32> {
        let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        let mut return_length = 0_u32;
        // SAFETY: `accounting` and `return_length` are writable buffers of the
        // exact type/size required by JobObjectBasicAccountingInformation.
        if unsafe {
            QueryInformationJobObject(
                self.raw_handle(),
                JobObjectBasicAccountingInformation,
                (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                &mut return_length,
            )
        } == 0
        {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                error.kind(),
                format!("QueryInformationJobObject(ActiveProcesses) failed: {error}"),
            ));
        }
        let expected_length = size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32;
        if return_length < expected_length {
            return Err(io::Error::other(format!(
                "QueryInformationJobObject returned {return_length} bytes; expected {expected_length}"
            )));
        }
        Ok(accounting.ActiveProcesses)
    }

    fn wait_empty_sync(&self) -> io::Result<()> {
        let deadline = Instant::now() + JOB_WAIT_DEADLINE;
        loop {
            let active = self.active_processes()?;
            if active == 0 {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "MCP child job remained non-empty after bounded drop wait ({active} active process(es))"
                    ),
                ));
            }
            std::thread::sleep(remaining.min(JOB_POLL_INTERVAL));
        }
    }

    async fn wait_empty(&self) -> io::Result<()> {
        let deadline = Instant::now() + JOB_WAIT_DEADLINE;
        loop {
            let active = self.active_processes()?;
            if active == 0 {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "MCP child job remained non-empty after bounded cancellation wait ({active} active process(es))"
                    ),
                ));
            }
            tokio::time::sleep(remaining.min(JOB_POLL_INTERVAL)).await;
        }
    }
}

impl Drop for JobObject {
    fn drop(&mut self) {
        if let Err(error) = self.terminate() {
            tracing::error!(%error, "MCP child Job Object termination failed during drop");
        }
        if let Err(error) = self.wait_empty_sync() {
            tracing::error!(%error, "MCP child Job Object did not reach an empty postcondition during drop");
        }
    }
}

/// Query the host-job state explicitly. Windows 8+ may form a nested
/// hierarchy; this implementation delegates the supported/unsupported choice
/// to the OS and fails closed if assignment or the child-specific positive
/// membership query is rejected.
fn observe_host_job() -> io::Result<HostJobObservation> {
    let mut in_job = 0;
    // SAFETY: GetCurrentProcess returns a valid pseudo-handle and a null job
    // asks IsProcessInJob to inspect any job containing the current process.
    if unsafe { IsProcessInJob(GetCurrentProcess(), null_mut(), &mut in_job) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(HostJobObservation {
        policy: if in_job != 0 {
            HostJobPolicy::OsDelegatedNested
        } else {
            HostJobPolicy::Standalone
        },
    })
}

pub(super) fn build_child_env(allowlist: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    if let Ok(system_root) = system_root()
        && let Some(value) = system_root.to_str()
    {
        env.insert("SystemRoot".to_string(), value.to_string());
    }
    for key in ["PATH", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
        if let Some(value) = std::env::var_os(key)
            && let Some(value) = value.to_str()
        {
            env.insert(key.to_string(), value.to_string());
        }
    }
    for (key, value) in allowlist {
        if valid_environment_entry(key, value) && !key.eq_ignore_ascii_case("SystemRoot") {
            // Environment names are case-insensitive on Windows. Remove a
            // differently cased base entry before inserting the explicit one.
            env.retain(|existing, _| !existing.eq_ignore_ascii_case(key));
            env.insert(key.clone(), value.clone());
        }
    }
    env
}

fn valid_environment_entry(key: &str, value: &str) -> bool {
    !key.trim().is_empty() && !key.contains('=') && !key.contains('\0') && !value.contains('\0')
}

fn system_root() -> io::Result<PathBuf> {
    let mut buffer = vec![0_u16; MAX_PATH_UNITS];
    // SAFETY: `buffer` is writable and its length is supplied in UTF-16 units.
    let length = unsafe { GetWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if length == 0 || length as usize >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(OsString::from_wide(
        &buffer[..length as usize],
    )))
}

pub(super) fn spawn(
    command: &[String],
    env_allowlist: &BTreeMap<String, String>,
) -> io::Result<(Child, JobObject, LaunchBinding)> {
    spawn_with_probe(command, env_allowlist, |_process, _job| Ok(()))
}

/// The probe is a source-level/native test seam. Production passes a no-op;
/// Windows tests use it to inspect membership and side effects while the sole
/// initial thread remains suspended, immediately before the one ResumeThread.
fn spawn_with_probe<F>(
    command: &[String],
    env_allowlist: &BTreeMap<String, String>,
    before_resume: F,
) -> io::Result<(Child, JobObject, LaunchBinding)>
where
    F: FnOnce(HANDLE, &JobObject) -> io::Result<()>,
{
    spawn_with_image_verifier(command, env_allowlist, before_resume, verify_spawned_image)
}

// The production entry point always supplies verify_spawned_image. Native
// controls inject verification failures at this same pre-resume cleanup edge.
fn spawn_with_image_verifier<F, V>(
    command: &[String],
    env_allowlist: &BTreeMap<String, String>,
    before_resume: F,
    verify_image: V,
) -> io::Result<(Child, JobObject, LaunchBinding)>
where
    F: FnOnce(HANDLE, &JobObject) -> io::Result<()>,
    V: FnOnce(HANDLE, &LaunchBinding) -> io::Result<()>,
{
    let Some(program) = command.first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MCP server command is empty",
        ));
    };

    let host = observe_host_job()?;
    let env = build_child_env(env_allowlist);
    let binding = resolve_program(program, &env)?;
    let extension = binding
        .executable
        .path
        .extension()
        .and_then(OsStr::to_str)
        .unwrap_or_default()
        .to_ascii_lowercase();

    let mut cmd = if extension == "exe" {
        let command_path = command_path(&binding.executable.path);
        let mut cmd = Command::new(command_path);
        cmd.args(&command[1..]);
        cmd
    } else if extension == "cmd" {
        let script_path = command_path(&binding.executable.path);
        let shell_command = command_script_line(&script_path, &command[1..])?;
        let image = binding
            .image
            .as_ref()
            .ok_or_else(|| io::Error::other(".cmd launch has no independently bound shell"))?;
        let mut cmd = Command::new(command_path(&image.path));
        // `raw_arg` appends after the standard argument separator. Keep the
        // validated `/S /C` fragment literal so std does not reinterpret the
        // nested quotes using CommandLineToArgvW rules.
        cmd.arg("/D").raw_arg(format!("/S /C {shell_command}"));
        cmd
    } else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MCP executable must resolve to an explicit .exe or .cmd file",
        ));
    };

    cmd.env_clear();
    cmd.envs(env);
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::inherit());
    cmd.kill_on_drop(true);
    // The initial thread cannot execute configured code until the containment,
    // image, and sole-thread checks below all succeed.
    cmd.as_std_mut().creation_flags(CREATE_SUSPENDED);

    let job = JobObject::create()?;
    let child = match cmd.spawn() {
        Ok(child) => child,
        Err(error) => {
            drop(job);
            return Err(error);
        }
    };
    let process = process_handle(&child);
    let process = match process {
        Some(process) => process,
        None => {
            return Err(fail_launch(
                child,
                job,
                io::Error::other("suspended MCP process has no process handle"),
                false,
            ));
        }
    };
    let pid = child
        .id()
        .ok_or_else(|| io::Error::other("suspended MCP process has no process ID"));
    let pid = match pid {
        Ok(pid) => pid,
        Err(error) => return Err(fail_launch(child, job, error, false)),
    };

    if let Err(failure) = job.assign_and_verify(process, host) {
        return Err(fail_launch(child, job, failure.error, failure.assigned));
    }
    // The path-bound handles are still live here. Query the actual process
    // image and compare its final opened handle path and file ID before resume.
    if let Err(error) = verify_image(process, &binding) {
        return Err(fail_launch(child, job, error, true));
    }

    let thread = match primary_thread(pid) {
        Ok(thread) => thread,
        Err(error) => return Err(fail_launch(child, job, error, true)),
    };
    if let Err(error) = before_resume(process, &job) {
        // SAFETY: `thread` is the only handle opened by primary_thread.
        unsafe { CloseHandle(thread) };
        return Err(fail_launch(child, job, error, true));
    }
    // SAFETY: containment, membership, image identity, and sole-thread checks
    // succeeded while CREATE_SUSPENDED held this one initial thread stopped.
    // This is the one and only ResumeThread call for this launch.
    let previous_suspend_count = unsafe { ResumeThread(thread) };
    // SAFETY: `thread` remains owned here after the one ResumeThread call.
    unsafe { CloseHandle(thread) };
    if previous_suspend_count != 1 {
        let error = if previous_suspend_count == u32::MAX {
            io::Error::last_os_error()
        } else {
            io::Error::other("suspended MCP primary thread had an unexpected suspend count")
        };
        return Err(fail_launch(child, job, error, true));
    }
    Ok((child, job, binding))
}

fn process_handle(child: &Child) -> Option<HANDLE> {
    let raw: RawHandle = child.raw_handle()?;
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        None
    } else {
        Some(raw.cast())
    }
}

#[derive(Default)]
struct FailureNotes {
    primary: Option<String>,
    secondary: Vec<String>,
    omitted: usize,
}

impl FailureNotes {
    fn push(&mut self, label: &str, detail: impl std::fmt::Display) {
        let note = format!("{label}: {}", bounded_error_detail(detail));
        if self.primary.is_none() {
            self.primary = Some(note);
        } else if self.secondary.len() < MAX_SECONDARY_FAILURES {
            self.secondary.push(note);
        } else {
            self.omitted = self.omitted.saturating_add(1);
        }
    }

    fn render(&self) -> String {
        let mut rendered = self
            .primary
            .as_deref()
            .unwrap_or("unknown checked cleanup failure")
            .to_string();
        if !self.secondary.is_empty() {
            rendered.push_str("; secondary cleanup: ");
            rendered.push_str(&self.secondary.join("; "));
        }
        if self.omitted != 0 {
            rendered.push_str(&format!(
                "; {} additional cleanup failure(s) omitted",
                self.omitted
            ));
        }
        rendered
    }
}

fn bounded_error_detail(detail: impl std::fmt::Display) -> String {
    let text = detail.to_string();
    let mut chars = text.chars();
    let prefix: String = chars.by_ref().take(MAX_FAILURE_DETAIL_CHARS).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

/// Terminate and synchronously reap a failed pre-resume process. A Job Object
/// termination covers descendants after assignment; direct TerminateProcess is
/// still required for an assignment failure, where the child is not yet known
/// to be in the private job. The final close of `job` remains the containment
/// backstop if an API reports an error.
fn cleanup_failed_launch(child: &mut Child, job: &JobObject, assigned: bool) -> io::Result<()> {
    let mut errors = Vec::new();
    if assigned && let Err(error) = job.terminate() {
        errors.push(format!("TerminateJobObject: {error}"));
    }

    let process = process_handle(child)
        .ok_or_else(|| io::Error::other("failed MCP launch no longer exposed a process handle"));
    match process {
        Err(error) => errors.push(error.to_string()),
        Ok(process) => {
            let initial = unsafe { WaitForSingleObject(process, 0) };
            if initial == WAIT_TIMEOUT {
                // SAFETY: process is the borrowed live Tokio child handle.
                if unsafe { TerminateProcess(process, 1) } == 0 {
                    let terminate_error = io::Error::last_os_error();
                    // A concurrent exit is acceptable only if the bounded
                    // reaping wait below confirms the process is gone.
                    errors.push(format!("TerminateProcess: {terminate_error}"));
                }
            } else if initial == WAIT_FAILED {
                errors.push(format!(
                    "WaitForSingleObject(initial): {}",
                    io::Error::last_os_error()
                ));
            } else if initial != WAIT_OBJECT_0 {
                errors.push(format!(
                    "WaitForSingleObject(initial) returned unexpected status {initial:#x}"
                ));
            }

            let final_wait = unsafe { WaitForSingleObject(process, JOB_WAIT_MILLIS) };
            if final_wait != WAIT_OBJECT_0 {
                if final_wait == WAIT_FAILED {
                    errors.push(format!(
                        "WaitForSingleObject(reap): {}",
                        io::Error::last_os_error()
                    ));
                } else if final_wait == WAIT_TIMEOUT {
                    errors.push("WaitForSingleObject(reap): timeout".to_string());
                } else {
                    errors.push(format!(
                        "WaitForSingleObject(reap) returned unexpected status {final_wait:#x}"
                    ));
                }
            } else {
                // If TerminateProcess raced with a natural exit, successful
                // reaping is the required cleanup postcondition.
                errors.retain(|entry| !entry.starts_with("TerminateProcess:"));
                match child.try_wait() {
                    Ok(Some(_status)) => {}
                    Ok(None) => errors.push(
                        "Tokio child status remained live after Win32 reaping wait".to_string(),
                    ),
                    Err(error) => errors.push(format!("Tokio child reap: {error}")),
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(errors.join("; ")))
    }
}

fn fail_launch(
    mut child: Child,
    job: JobObject,
    launch_error: io::Error,
    assigned: bool,
) -> io::Error {
    let cleanup = cleanup_failed_launch(&mut child, &job, assigned);
    drop(child);
    drop(job);
    match cleanup {
        Ok(()) => launch_error,
        Err(cleanup_error) => io::Error::new(
            launch_error.kind(),
            format!(
                "{launch_error}; pre-resume cleanup failed: {}",
                bounded_error_detail(&cleanup_error)
            ),
        ),
    }
}

pub(super) async fn kill(job: &JobObject, child: &mut Child) -> io::Result<()> {
    // A successful immediate-child wait is not enough: if the job call failed,
    // descendants may still be running after the MCP process exits. Keep the
    // job result as a separate postcondition and retry it before reporting
    // cancellation failure. If the checked postcondition still fails, the
    // first failure remains primary and only bounded secondary notes follow it.
    let mut failures = FailureNotes::default();
    let mut job_terminated = match job.terminate() {
        Ok(()) => true,
        Err(error) => {
            failures.push("TerminateJobObject", &error);
            false
        }
    };
    let mut reaped = match tokio::time::timeout(JOB_WAIT_DEADLINE, child.wait()).await {
        Ok(Ok(_)) => true,
        Ok(Err(error)) => {
            failures.push("child wait", &error);
            false
        }
        Err(_) => {
            failures.push("child wait", "timeout");
            false
        }
    };

    if !job_terminated {
        job_terminated = match job.terminate() {
            Ok(()) => true,
            Err(error) => {
                failures.push("TerminateJobObject retry", &error);
                false
            }
        };
    }

    if !reaped {
        // Direct termination is only a bounded fallback for the immediate
        // child. The private job must still terminate successfully before this
        // function can report a checked containment result.
        let direct_kill = child.start_kill();
        let retry_wait = tokio::time::timeout(JOB_WAIT_DEADLINE, child.wait()).await;
        reaped = matches!(&retry_wait, Ok(Ok(_)));
        if let Err(error) = direct_kill {
            failures.push("TerminateProcess", &error);
        }
        if !reaped {
            match retry_wait {
                Ok(Err(error)) => failures.push("child wait retry", &error),
                Err(_) => failures.push("child wait retry", "timeout"),
                Ok(Ok(_)) => {}
            }
        }
    }

    // Query only after the successful child wait when possible: Tokio's wait
    // transitions its fused child to Done and releases the process handle,
    // allowing ActiveProcesses to describe the remaining job tree accurately.
    // If child reaping failed, still perform the bounded query for diagnostics,
    // but the combined postcondition below remains false.
    let job_empty = match job.wait_empty().await {
        Ok(()) => true,
        Err(error) => {
            failures.push("empty-job wait", &error);
            false
        }
    };

    if job_terminated && reaped && job_empty {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "MCP child cancellation postcondition failed (job_terminated={job_terminated}, reaped={reaped}, job_empty={job_empty}): {}",
            failures.render()
        )))
    }
}

fn resolve_program(program: &str, env: &BTreeMap<String, String>) -> io::Result<LaunchBinding> {
    let path = PathBuf::from(program);
    if path.is_absolute() {
        return bind_program(&path);
    }
    if path.components().count() != 1 || path.file_name() != Some(OsStr::new(program)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "relative executable paths are not permitted; use an absolute path or PATH entry",
        ));
    }
    let search_path = env
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("PATH"))
        .map(|(_, value)| value.as_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "PATH is unavailable"))?;
    let has_extension = path.extension().is_some();
    for directory in std::env::split_paths(search_path) {
        if !directory.is_absolute() {
            continue;
        }
        let candidate = directory.join(&path);
        let candidates = if has_extension {
            vec![candidate]
        } else {
            vec![
                candidate.with_extension("exe"),
                candidate.with_extension("cmd"),
            ]
        };
        for candidate in candidates {
            match bind_program(&candidate) {
                Ok(binding) => return Ok(binding),
                Err(error) if is_missing_path_error(&error) => continue,
                Err(error) => return Err(error),
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "configured MCP executable was not found in an absolute PATH directory",
    ))
}

fn is_missing_path_error(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(2 | 3 | 267))
}

fn bind_program(path: &Path) -> io::Result<LaunchBinding> {
    let executable = open_checked_chain(path, false)?;
    let extension = executable
        .path
        .extension()
        .and_then(OsStr::to_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if extension == "exe" {
        if executable
            .path
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.eq_ignore_ascii_case("cmd.exe"))
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "configure a .cmd script explicitly instead of launching cmd.exe directly",
            ));
        }
        Ok(LaunchBinding {
            executable,
            image: None,
        })
    } else if extension == "cmd" {
        let root = system_root()?;
        let shell = open_checked_chain(&root.join("System32").join("cmd.exe"), false)?;
        Ok(LaunchBinding {
            executable,
            image: Some(shell),
        })
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "configured MCP executable must have .exe or .cmd extension",
        ))
    }
}

fn verify_spawned_image(process: HANDLE, binding: &LaunchBinding) -> io::Result<()> {
    verify_spawned_image_with_query(process, binding, query_process_image)
}

// Only the reported spelling is injectable; the reopen, both comparisons, and
// both rounds of retained-handle verification remain the real checks.
fn verify_spawned_image_with_query(
    process: HANDLE,
    binding: &LaunchBinding,
    query: impl FnOnce(HANDLE) -> io::Result<OsString>,
) -> io::Result<()> {
    verify_chain(&binding.executable)?;
    if let Some(image) = &binding.image {
        verify_chain(image)?;
    }
    let reported = normalize_absolute_dos_path(&query(process)?)?;
    let expected = binding.image.as_ref().unwrap_or(&binding.executable);
    // The process may report a short spelling. Resolve it only through the
    // same pinned no-follow walks, then require both path and file-ID equality.
    let reopened = open_checked_chain(&reported, false)?;
    if reopened.identity != expected.identity
        || !paths_equal_ordinal_ignore_case(&reopened.path, &expected.path)?
    {
        return Err(io::Error::other(
            "spawned MCP image file identity did not match the retained executable",
        ));
    }
    verify_chain(&binding.executable)?;
    if let Some(image) = &binding.image {
        verify_chain(image)?;
    }
    Ok(())
}

fn open_checked_chain(path: &Path, final_is_directory: bool) -> io::Result<PinnedChain> {
    open_checked_chain_with(path, final_is_directory, open_checked_component)
}

// Native controls open real owned handles, then perturb one returned metadata
// field to exercise the binding guards independently of later revalidation.
fn open_checked_chain_with(
    path: &Path,
    final_is_directory: bool,
    mut open_component: impl FnMut(&Path, bool, bool) -> io::Result<PinnedFile>,
) -> io::Result<PinnedChain> {
    // Validate every original component before any filesystem query can
    // expand a short name or hide invalid syntax in a resolved spelling.
    let prefixes = checked_path_prefixes(path, final_is_directory)?;
    let mut handles: Vec<PinnedFile> = Vec::with_capacity(prefixes.len() * 2);
    for (index, prefix) in prefixes.iter().enumerate() {
        let directory = index + 1 != prefixes.len() || final_is_directory;
        // Ancestors are already pinned. Check this exact original component
        // with OPEN_REPARSE_POINT before asking for its long spelling.
        let original = open_component(prefix, directory, true)?;
        let expanded = checked_path_prefixes(&original.path, directory)?;
        if expanded.len() != index + 1 {
            return Err(io::Error::other("MCP long path changed component depth"));
        }
        for (ancestor, retained) in expanded[..index].iter().zip(handles.chunks_exact(2)) {
            if !paths_equal_ordinal_ignore_case(ancestor, &retained[0].path)? {
                return Err(io::Error::other("MCP long path changed a pinned ancestor"));
            }
        }
        // Independently walk the expanded spelling as well. Do not accept a
        // name conversion as identity evidence or drop either set of pins.
        let long = open_component(&original.path, directory, false)?;
        if original.identity != long.identity {
            return Err(io::Error::other(
                "MCP short and long path identities differ",
            ));
        }
        handles.push(original);
        handles.push(long);
    }
    let leaf = handles
        .last()
        .ok_or_else(|| io::Error::other("MCP executable path has no leaf"))?;
    let chain = PinnedChain {
        path: leaf.path.clone(),
        identity: leaf.identity,
        handles,
    };
    verify_chain(&chain)?;
    Ok(chain)
}

fn checked_path_prefixes(path: &Path, final_is_directory: bool) -> io::Result<Vec<PathBuf>> {
    let normalized = normalize_absolute_dos_path(path.as_os_str())?;
    let wide = normalized.as_os_str().encode_wide().collect::<Vec<_>>();
    let root_len = 7usize; // `\\?\C:\`
    if wide.len() < root_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MCP executable path is not an absolute DOS path",
        ));
    }
    let mut components = Vec::new();
    let mut start = root_len;
    for index in root_len..=wide.len() {
        if index == wide.len() || wide[index] == b'\\' as u16 {
            if index == start {
                if index == wide.len() && index == root_len {
                    break;
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MCP executable path contains an empty component",
                ));
            }
            let component = &wide[start..index];
            validate_component(component)?;
            components.push(component.to_vec());
            start = index + 1;
        }
    }
    if components.len() > MAX_PATH_COMPONENTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MCP executable path has too many components",
        ));
    }
    if components.is_empty() && !final_is_directory {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MCP executable path names a directory",
        ));
    }

    let mut prefixes = Vec::with_capacity(components.len() + 1);
    prefixes.push(PathBuf::from(OsString::from_wide(&wide[..root_len])));
    for index in 0..components.len() {
        let end = component_end_offset(&wide, root_len, index)?;
        prefixes.push(PathBuf::from(OsString::from_wide(&wide[..end])));
    }
    Ok(prefixes)
}

fn open_checked_component(
    path: &Path,
    directory: bool,
    expand_short_names: bool,
) -> io::Result<PinnedFile> {
    open_checked_component_with_expansion(path, directory, expand_short_names, expand_long_path)
}

fn open_checked_component_with_expansion(
    path: &Path,
    directory: bool,
    expand_short_names: bool,
    expand: impl FnOnce(&Path) -> io::Result<PathBuf>,
) -> io::Result<PinnedFile> {
    let normalized = normalize_absolute_dos_path(path.as_os_str())?;
    let wide = nul_terminated(normalized.as_os_str())?;
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        };
    // Omitting FILE_SHARE_WRITE and FILE_SHARE_DELETE prevents replacement,
    // rename, and delete opens while this identity is retained.
    // SAFETY: `wide` is NUL terminated and all remaining inputs are constants.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            flags,
            null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned an owned handle.
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    let (identity, attributes) = handle_identity_and_attributes(&file)?;
    let is_directory = attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    // SAFETY: `file` owns a live Win32 file handle.
    if unsafe { GetFileType(file.as_raw_handle().cast()) } != FILE_TYPE_DISK
        || attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE) != 0
        || is_directory != directory
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "MCP executable path contains a reparse, device, or non-disk object",
        ));
    }
    if identity.file == [0; 16] {
        return Err(io::Error::other(
            "MCP executable file identity is unavailable",
        ));
    }
    // Expansion is metadata only, after rejecting a reparse/device component
    // and pinning it without write/delete sharing. Never canonicalize through
    // an unchecked ancestor or trust the expanded spelling without its walk.
    let expected = if expand_short_names {
        expand(&normalized)?
    } else {
        normalized
    };
    if !paths_equal_ordinal_ignore_case(&final_path(&file)?, &expected)? {
        return Err(io::Error::other(
            "MCP executable handle resolved to a different final path",
        ));
    }
    Ok(PinnedFile {
        file,
        path: expected,
        identity,
        directory,
    })
}

fn expand_long_path(path: &Path) -> io::Result<PathBuf> {
    query_long_path_with(path, |input, output| {
        // SAFETY: input is NUL-terminated; output has the supplied writable
        // UTF-16 capacity. The helper bounds both input and output allocation.
        let length =
            unsafe { GetLongPathNameW(input.as_ptr(), output.as_mut_ptr(), output.len() as u32) };
        if length == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(length as usize)
        }
    })
}

fn query_long_path_with(
    path: &Path,
    mut query: impl FnMut(&[u16], &mut [u16]) -> io::Result<usize>,
) -> io::Result<PathBuf> {
    checked_path_prefixes(path, true)?;
    let input = nul_terminated(path.as_os_str())?;
    let mut buffer = vec![0xffff_u16; 512];
    for _ in 0..MAX_LONG_PATH_QUERIES {
        buffer.fill(0xffff);
        let length = query(&input, &mut buffer)?;
        if length == 0 {
            return Err(io::Error::other(
                "MCP long path query returned an empty name",
            ));
        }
        if length < buffer.len() {
            if buffer[length] != 0 || buffer[..length].contains(&0) {
                return Err(io::Error::other(
                    "MCP long path query returned an invalid name",
                ));
            }
            let expanded =
                normalize_absolute_dos_path(OsString::from_wide(&buffer[..length]).as_os_str())?;
            checked_path_prefixes(&expanded, true)?;
            return Ok(expanded);
        }
        // Insufficient-buffer results include the terminator. Growth and
        // retries are bounded even if names keep changing during the query.
        if length <= buffer.len() || length > MAX_PATH_UNITS {
            return Err(io::Error::other(
                "MCP long path query exceeded its size bound",
            ));
        }
        buffer.resize(length, 0xffff);
    }
    Err(io::Error::other("MCP long path query did not stabilize"))
}

fn handle_identity_and_attributes(file: &File) -> io::Result<(FileIdentity, u32)> {
    let handle = file.as_raw_handle().cast();
    let mut id: FILE_ID_INFO = unsafe { zeroed() };
    // SAFETY: output structure is initialized and sized according to the API.
    if unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&mut id as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut tag: FILE_ATTRIBUTE_TAG_INFO = unsafe { zeroed() };
    // SAFETY: output structure is initialized and sized according to the API.
    if unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((
        FileIdentity {
            volume: id.VolumeSerialNumber,
            file: id.FileId.Identifier,
        },
        tag.FileAttributes,
    ))
}

fn verify_chain(chain: &PinnedChain) -> io::Result<()> {
    for handle in &chain.handles {
        let (identity, attributes) = handle_identity_and_attributes(&handle.file)?;
        if identity != handle.identity
            || attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE) != 0
            || (attributes & FILE_ATTRIBUTE_DIRECTORY != 0) != handle.directory
            || !paths_equal_ordinal_ignore_case(&final_path(&handle.file)?, &handle.path)?
        {
            return Err(io::Error::other(
                "retained MCP executable path identity changed",
            ));
        }
    }
    Ok(())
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
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MCP executable path contains an empty component",
                ));
            }
            if current == component_index {
                return Ok(index);
            }
            current += 1;
            start = index + 1;
        }
    }
    Err(io::Error::other(
        "MCP executable path component was not found",
    ))
}

fn validate_component(component: &[u16]) -> io::Result<()> {
    if component.is_empty()
        || component
            .iter()
            .any(|unit| *unit == 0 || *unit == b':' as u16 || *unit == b'/' as u16 || *unit < 0x20)
        || matches!(component.last(), Some(unit) if *unit == b'.' as u16 || *unit == b' ' as u16)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MCP executable path contains an invalid component",
        ));
    }
    let name = String::from_utf16(component)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid UTF-16 path"))?;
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
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MCP executable path contains a reserved device name",
        ));
    }
    Ok(())
}

fn normalize_absolute_dos_path(path: &OsStr) -> io::Result<PathBuf> {
    let mut wide = path.encode_wide().collect::<Vec<_>>();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MCP executable path contains NUL",
        ));
    }
    let extended =
        wide.len() >= 7 && wide[..4] == [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    if extended {
        if wide.len() < 7 || !is_ascii_drive_root(&wide[4..7]) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MCP executable path must use a drive-qualified DOS root",
            ));
        }
    } else {
        if wide.len() < 3 || !is_ascii_drive_root(&wide[..3]) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MCP executable path is drive-relative or non-DOS",
            ));
        }
        let mut prefixed = vec![b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
        prefixed.extend_from_slice(&wide);
        wide = prefixed;
    }
    if wide.len() > MAX_PATH_UNITS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MCP executable path is too long",
        ));
    }
    if wide.len() > 7 && wide.last() == Some(&(b'\\' as u16)) {
        wide.pop();
    }
    Ok(PathBuf::from(OsString::from_wide(&wide)))
}

fn command_path(path: &Path) -> PathBuf {
    let wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
    if wide.len() >= 7
        && wide[..4] == [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]
        && is_ascii_drive_root(&wide[4..7])
    {
        // cmd.exe and older CreateProcess consumers are more reliable with a
        // conventional DOS path. The retained no-follow handles and identity
        // checks continue to use the extended normalized path internally.
        PathBuf::from(OsString::from_wide(&wide[4..]))
    } else {
        path.to_owned()
    }
}

fn is_ascii_drive_root(wide: &[u16]) -> bool {
    wide.len() == 3
        && ((b'A' as u16..=b'Z' as u16).contains(&wide[0])
            || (b'a' as u16..=b'z' as u16).contains(&wide[0]))
        && wide[1] == b':' as u16
        && wide[2] == b'\\' as u16
}

fn nul_terminated(value: &OsStr) -> io::Result<Vec<u16>> {
    let wide = value.encode_wide().collect::<Vec<_>>();
    if wide.is_empty() || wide.len() >= MAX_PATH_UNITS || wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MCP executable path is empty, too long, or contains NUL",
        ));
    }
    Ok(wide.into_iter().chain(std::iter::once(0)).collect())
}

fn final_path(file: &File) -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 512];
    loop {
        let length = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle().cast(),
                buffer.as_mut_ptr(),
                u32::try_from(buffer.len()).map_err(|_| io::Error::other("path too long"))?,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        };
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        let length = usize::try_from(length).map_err(|_| io::Error::other("path too long"))?;
        if length < buffer.len() {
            return normalize_absolute_dos_path(OsString::from_wide(&buffer[..length]).as_os_str());
        }
        if length >= MAX_PATH_UNITS {
            return Err(io::Error::other("MCP executable final path is too long"));
        }
        buffer.resize(length.saturating_add(1), 0);
    }
}

fn paths_equal_ordinal_ignore_case(left: &Path, right: &Path) -> io::Result<bool> {
    let left = nul_free_utf16(left.as_os_str())?;
    let right = nul_free_utf16(right.as_os_str())?;
    let left_len = i32::try_from(left.len()).map_err(|_| io::Error::other("path too long"))?;
    let right_len = i32::try_from(right.len()).map_err(|_| io::Error::other("path too long"))?;
    // SAFETY: both vectors are live, NUL-free UTF-16 strings and explicit
    // lengths keep the comparison inside their allocations.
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
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MCP executable path is empty, too long, or contains NUL",
        ));
    }
    Ok(wide)
}

fn query_process_image(process: HANDLE) -> io::Result<OsString> {
    let mut buffer = vec![0u16; 512];
    loop {
        let mut length =
            u32::try_from(buffer.len()).map_err(|_| io::Error::other("path too long"))?;
        // SAFETY: process is live and buffer has the exact writable capacity.
        let ok =
            unsafe { QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut length) };
        if ok != 0 {
            let length = usize::try_from(length).map_err(|_| io::Error::other("path too long"))?;
            if length > buffer.len() {
                return Err(io::Error::other("process image path length was invalid"));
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

fn command_script_line(program: &Path, args: &[String]) -> io::Result<String> {
    fn quote(value: &str) -> io::Result<String> {
        if value.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '"' | '&' | '|' | '<' | '>' | '^' | '%' | '!' | '(' | ')'
                )
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "explicit .cmd arguments contain shell syntax that cannot be passed safely",
            ));
        }
        Ok(format!("\"{value}\""))
    }
    let program = program
        .to_str()
        .ok_or_else(|| io::Error::other("configured .cmd path is not valid Unicode"))?;
    let mut words = vec![quote(program)?];
    words.extend(
        args.iter()
            .map(|argument| quote(argument))
            .collect::<io::Result<Vec<_>>>()?,
    );
    // /S removes the outer pair around this one command string. Metacharacters
    // are rejected above, preventing argument-controlled command chaining or
    // variable expansion while keeping explicit .cmd launch support.
    Ok(format!("\"{}\"", words.join(" ")))
}

fn primary_thread(pid: u32) -> io::Result<HANDLE> {
    // SAFETY: snapshot flags are valid and the returned handle is owned here.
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
                    "suspended MCP process exposed more than one initial thread",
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
            "suspended MCP process primary thread was not found",
        )
    })?;
    // SAFETY: thread ID was returned from the system snapshot for `pid`.
    let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, thread_id) };
    if thread.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(thread)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn short_path_image_fixture() -> (tempfile::TempDir, PathBuf) {
        let (root, script) = short_path_fixture();
        let image = script.with_extension("exe");
        std::fs::copy(std::env::current_exe().unwrap(), &image)
            .expect("copy only this native test executable into the owned fixture");
        (root, image)
    }

    /// Rename a fixture directory after the launcher has released its own pins.
    /// Windows refuses to rename a directory while anything holds a file inside
    /// it open. A refused child's image file can stay referenced for a moment
    /// after the launcher's synchronous reap: until the last handle to the
    /// process closes (CSRSS releases its own asynchronously), or while Defender
    /// scans the freshly copied executable. Seen once, on native Windows ARM64
    /// (W3 v85, os error 5, after the leaf rename had already succeeded). Only
    /// `PermissionDenied` is retried, for at most 5 s: a pin the launcher kept
    /// would outlast that and still fail here, and the caller has already
    /// proven the leaf itself is writable and renamable.
    fn rename_after_external_release(from: &Path, to: &Path, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut retries = 0u32;
        loop {
            match std::fs::rename(from, to) {
                Ok(()) => {
                    if retries > 0 {
                        eprintln!(
                            "{what}: renamed after {retries} retries (external handle released)"
                        );
                    }
                    return;
                }
                Err(error)
                    if error.kind() == io::ErrorKind::PermissionDenied
                        && Instant::now() < deadline =>
                {
                    retries += 1;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) => panic!("{what} can be renamed after error/drop: {error:?}"),
            }
        }
    }

    fn assert_short_path_fixture_unpinned(file: &Path) {
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .open(file)
                .expect("failed binding released the owned leaf pins"),
        );
        let moved = file.with_extension("released");
        std::fs::rename(file, &moved).expect("owned leaf can be renamed after error/drop");
        std::fs::rename(&moved, file).unwrap();
        let directory = file.parent().unwrap();
        let moved_directory = directory.with_file_name("released ancestor");
        rename_after_external_release(directory, &moved_directory, "owned ancestor");
        rename_after_external_release(&moved_directory, directory, "restored ancestor");
        let root = directory.parent().unwrap();
        let moved_root = root.with_extension("released");
        rename_after_external_release(root, &moved_root, "owned fixture root");
        rename_after_external_release(&moved_root, root, "restored fixture root");
        // The extra container is also part of the retained chain. Check its
        // own pin release directly, without a rename targeting shared TEMP.
        use std::os::windows::fs::OpenOptionsExt;
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(root.parent().expect("owned fixture container"))
                .expect("error/drop released the owned container pin"),
        );
    }

    async fn short_path_junction_fixture(root: &Path, target: &Path) -> PathBuf {
        let link = root.join("reported image junction");
        let setup = root.join("create reported image junction.cmd");
        std::fs::write(
            &setup,
            concat!(
                "@echo off\r\n",
                "mklink /J \"%MW_MCP_JUNCTION_LINK%\" \"%MW_MCP_JUNCTION_TARGET%\" >nul\r\n",
                "exit /b %errorlevel%\r\n",
            ),
        )
        .unwrap();
        let env = BTreeMap::from([
            (
                "MW_MCP_JUNCTION_LINK".to_string(),
                link.to_str().unwrap().to_string(),
            ),
            (
                "MW_MCP_JUNCTION_TARGET".to_string(),
                target.to_str().unwrap().to_string(),
            ),
        ]);
        let command = vec![setup.to_str().unwrap().to_string()];
        let (child, job, binding) = spawn_with_probe(&command, &env, |_, _| Ok(()))
            .expect("contained owned junction setup");
        finish_short_path_child(child, job, binding).await;
        use std::os::windows::fs::MetadataExt;
        assert_ne!(
            std::fs::symlink_metadata(&link).unwrap().file_attributes()
                & FILE_ATTRIBUTE_REPARSE_POINT,
            0,
        );
        link
    }

    fn assert_short_path_image_refused(
        image: &Path,
        sentinel: &Path,
        reported: &Path,
        alter_expected: impl FnOnce(&mut PinnedChain),
        expected_kind: io::ErrorKind,
        expected_error: &str,
    ) {
        let (mut command, env) = native_test_command(sentinel);
        command[0] = image.to_str().unwrap().to_string();
        let before_resume = std::cell::Cell::new(false);
        let mut observed_process = None;
        let mut queries = 0;
        let result = spawn_with_image_verifier(
            &command,
            &env,
            |_, _| {
                // If the guard is broken, fail without allowing fixture code
                // to execute. The assertions below still reject that outcome.
                before_resume.set(true);
                Err(io::Error::other("unexpected image acceptance"))
            },
            |process, binding| {
                // SAFETY: this is the live borrowed child handle. Clone it so
                // the post-error check never inspects a closed/reused HANDLE.
                let borrowed =
                    unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(process.cast()) };
                observed_process = Some(borrowed.try_clone_to_owned()?);
                verify_spawned_image(process, binding)?;
                let mut expected = LaunchBinding {
                    executable: open_checked_chain(&binding.executable.path, false)?,
                    image: None,
                };
                assert!(binding.image.is_none(), "fixture must be a direct .exe");
                alter_expected(&mut expected.executable);
                // The retained per-handle records are deliberately unchanged;
                // the independent expected path/ID comparison must reject.
                verify_chain(&expected.executable)?;
                verify_spawned_image_with_query(process, &expected, |_| {
                    queries += 1;
                    Ok(reported.as_os_str().to_os_string())
                })
            },
        );
        let error = result.expect_err("image guard must return no live launch result");
        assert_eq!(
            queries, 1,
            "refusal must reach the reported-name verification"
        );
        assert!(
            !before_resume.get(),
            "image refusal must precede the resume probe"
        );
        assert_eq!(error.kind(), expected_kind);
        assert_eq!(
            error.to_string(),
            expected_error,
            "no cleanup failure suffix"
        );
        let process = observed_process.expect("retain the actually created process");
        // SAFETY: the independent OwnedHandle keeps this exact process object
        // live; a zero wait tests completed cleanup, not a new cleanup attempt.
        assert_eq!(
            unsafe { WaitForSingleObject(process.as_raw_handle().cast(), 0) },
            WAIT_OBJECT_0,
            "failed image verification must synchronously reap the child",
        );
        drop(process);
        assert!(
            !sentinel.exists(),
            "refused image must never execute fixture code"
        );
        assert_short_path_fixture_unpinned(image);
    }

    #[tokio::test]
    async fn short_path_reported_alias_passes_real_reopen_before_resume() {
        let (root, image) = short_path_image_fixture();
        let alias = required_short_path_alias(&image);
        let sentinel = root.path().join("reported alias sentinel.txt");
        let (mut command, env) = native_test_command(&sentinel);
        command[0] = image.to_str().unwrap().to_string();
        let mut queries = 0;
        let before_resume = std::cell::Cell::new(false);
        let (child, job, binding) = spawn_with_image_verifier(
            &command,
            &env,
            |_, _| {
                before_resume.set(true);
                assert!(
                    !sentinel.exists(),
                    "reported alias check must precede execution"
                );
                Ok(())
            },
            |process, binding| {
                // Keep a real QueryFullProcessImageNameW control as well as the
                // deterministic reported-alias input. Neither substitutes the
                // checked reopen or its native path/identity comparisons.
                verify_spawned_image(process, binding)?;
                verify_spawned_image_with_query(process, binding, |_| {
                    queries += 1;
                    Ok(alias.as_os_str().to_os_string())
                })
            },
        )
        .expect("actual short reported name must pass checked reopen");
        finish_short_path_child(child, job, binding).await;
        assert_eq!(queries, 1);
        assert!(before_resume.get());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"child resumed");
        assert_short_path_fixture_unpinned(&image);
    }

    #[tokio::test]
    async fn short_path_reported_image_rejects_wrong_expected_identity_with_equal_path() {
        for change_volume in [false, true] {
            let (root, image) = short_path_image_fixture();
            let reported = expand_long_path(&image).unwrap();
            assert_short_path_image_refused(
                &image,
                &root.path().join("wrong identity sentinel.txt"),
                &reported,
                |expected| {
                    let path = expected.path.clone();
                    let identity = expected.identity;
                    if change_volume {
                        expected.identity.volume ^= 1;
                    } else {
                        expected.identity.file[0] ^= 1;
                    }
                    assert_ne!(expected.identity, identity);
                    assert_eq!(expected.path, path);
                },
                io::ErrorKind::Other,
                "spawned MCP image file identity did not match the retained executable",
            );
        }
    }

    #[tokio::test]
    async fn short_path_reported_image_rejects_wrong_expected_path_with_equal_identity() {
        let (root, image) = short_path_image_fixture();
        let reported = expand_long_path(&image).unwrap();
        assert_short_path_image_refused(
            &image,
            &root.path().join("wrong path sentinel.txt"),
            &reported,
            |expected| {
                let identity = expected.identity;
                let path = expected.path.clone();
                expected.path = path.with_file_name("different expected image.exe");
                assert_ne!(expected.path, path);
                assert_eq!(expected.identity, identity);
            },
            io::ErrorKind::Other,
            "spawned MCP image file identity did not match the retained executable",
        );
    }

    #[tokio::test]
    async fn short_path_reported_reparse_name_is_refused_before_resume() {
        let (root, image) = short_path_image_fixture();
        let link = short_path_junction_fixture(root.path(), image.parent().unwrap()).await;
        let reported = link.join(image.file_name().unwrap());
        assert_short_path_image_refused(
            &image,
            &root.path().join("reparse reported sentinel.txt"),
            &reported,
            |_| {},
            io::ErrorKind::PermissionDenied,
            "MCP executable path contains a reparse, device, or non-disk object",
        );
        std::fs::remove_dir(&link).expect("remove only the owned junction after refusal");
        assert!(image.is_file());
    }

    #[test]
    fn short_path_binding_guards_reject_changed_metadata_and_release_handles() {
        for (case, expected_error) in [
            ("depth", "MCP long path changed component depth"),
            ("ancestor", "MCP long path changed a pinned ancestor"),
            ("file identity", "MCP short and long path identities differ"),
            (
                "volume identity",
                "MCP short and long path identities differ",
            ),
        ] {
            let (_root, file) = short_path_fixture();
            let prefix_count = checked_path_prefixes(&file, false).unwrap().len();
            let mut originals = 0;
            let mut longs = 0;
            let mut alterations = 0;
            let result = open_checked_chain_with(&file, false, |path, directory, expand| {
                // Always obtain a real checked owned handle first. Inject
                // inconsistent metadata only at the last binding boundary.
                let mut pin = open_checked_component(path, directory, expand)?;
                if expand {
                    originals += 1;
                } else {
                    longs += 1;
                }
                if !directory {
                    match (case, expand) {
                        ("depth", true) => {
                            pin.path = pin.path.join("extra component.cmd");
                            alterations += 1;
                        }
                        ("ancestor", true) => {
                            pin.path = pin
                                .path
                                .parent()
                                .unwrap()
                                .with_file_name("different expanded ancestor")
                                .join(pin.path.file_name().unwrap());
                            alterations += 1;
                        }
                        ("file identity", false) => {
                            pin.identity.file[0] ^= 1;
                            alterations += 1;
                        }
                        ("volume identity", false) => {
                            pin.identity.volume ^= 1;
                            alterations += 1;
                        }
                        _ => {}
                    }
                }
                Ok(pin)
            });
            let error = result.expect_err("inconsistent binding must return no chain");
            assert_eq!(error.kind(), io::ErrorKind::Other, "{case}");
            assert_eq!(error.to_string(), expected_error, "{case}");
            assert_eq!(alterations, 1, "{case}");
            assert_eq!(originals, prefix_count, "{case}");
            let stopped_before_long_leaf = matches!(case, "depth" | "ancestor");
            assert_eq!(
                longs,
                prefix_count - usize::from(stopped_before_long_leaf),
                "{case}",
            );
            assert_short_path_fixture_unpinned(&file);
        }
    }

    #[tokio::test]
    async fn short_path_original_reparse_refuses_before_expansion_query() {
        let (root, file) = short_path_fixture();
        let link = short_path_junction_fixture(root.path(), file.parent().unwrap()).await;
        let mut queries = 0;
        let error = open_checked_component_with_expansion(&link, true, true, |path| {
            queries += 1;
            expand_long_path(path)
        })
        .expect_err("original reparse component must return no pinned file");
        assert_eq!(queries, 0, "reparse rejection must precede expansion query");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            error.to_string(),
            "MCP executable path contains a reparse, device, or non-disk object",
        );
        // Positive control: the same seam is reached for a regular object.
        let pin = open_checked_component_with_expansion(&file, false, true, |path| {
            queries += 1;
            expand_long_path(path)
        })
        .expect("regular component must reach the real expansion query");
        assert_eq!(queries, 1);
        drop(pin);
        std::fs::remove_dir(&link).expect("reparse error released its owned handle");
        assert!(
            file.is_file(),
            "remove only the junction, preserving its target"
        );
        assert_short_path_fixture_unpinned(&file);
    }

    fn short_path_fixture() -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::Builder::new()
            .prefix("modelwarden-mcp-long-ancestor-")
            .tempdir()
            .expect("create owned path fixture");
        // Other native tests may pin the shared TEMP ancestor without write
        // sharing. Keep every rename assertion beneath this unique container.
        let fixture_root = root.path().join("owned fixture root");
        std::fs::create_dir(&fixture_root).unwrap();
        let directory = fixture_root.join("long directory ancestor");
        std::fs::create_dir(&directory).unwrap();
        let file = directory.join("long executable fixture.cmd");
        std::fs::write(&file, b"@echo off\r\nexit /b 0\r\n").unwrap();
        (root, file)
    }

    #[test]
    fn native_shared_parent_pin_blocks_rename_without_retaining_leaf() {
        let container = tempfile::Builder::new()
            .prefix("modelwarden-mcp-parent-sharing-")
            .tempdir()
            .expect("create isolated sharing fixture");
        let other = container.path().join("other child");
        std::fs::create_dir(&other).unwrap();
        let peer = other.join("peer.cmd");
        let leaf = container.path().join("unpinned leaf.cmd");
        let moved = container.path().join("renamed leaf.cmd");
        std::fs::write(&peer, b"@echo off\r\nexit /b 0\r\n").unwrap();
        std::fs::write(&leaf, b"owned victim").unwrap();
        std::fs::rename(&leaf, &moved).expect("rename works before the peer binding");
        std::fs::rename(&moved, &leaf).unwrap();

        // A distinct chain pins the common destination parent, but not this leaf.
        // This models concurrent native tests without serializing the test runner.
        let peer_binding = open_checked_chain(&peer, false).expect("pin sibling chain");
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&leaf)
                .expect("peer chain must not retain the victim leaf"),
        );
        let error = std::fs::rename(&leaf, &moved)
            .expect_err("common parent without write sharing blocks rename destination open");
        assert_eq!(error.raw_os_error(), Some(32), "{error}");
        assert_eq!(std::fs::read(&leaf).unwrap(), b"owned victim");
        assert!(!moved.exists());
        drop(peer_binding);
        std::fs::rename(&leaf, &moved).expect("rename succeeds when the peer chain is dropped");
        assert_eq!(std::fs::read(&moved).unwrap(), b"owned victim");
    }

    fn required_short_path_alias(path: &Path) -> PathBuf {
        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
        let alias = query_long_path_with(path, |input, output| {
            // SAFETY: the bounded helper supplies NUL-terminated input and
            // a live writable UTF-16 buffer of this exact capacity.
            let length = unsafe {
                GetShortPathNameW(input.as_ptr(), output.as_mut_ptr(), output.len() as u32)
            };
            if length == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(length as usize)
            }
        })
        .expect("query actual on-disk short alias");
        let long = expand_long_path(path).unwrap();
        assert!(
            !paths_equal_ordinal_ignore_case(&alias, &long).unwrap(),
            "required native 8.3 fixture unavailable; no alias coverage was obtained"
        );
        assert!(
            !paths_equal_ordinal_ignore_case(alias.parent().unwrap(), long.parent().unwrap())
                .unwrap(),
            "required short ancestor fixture unavailable"
        );
        alias
    }

    async fn finish_short_path_child(mut child: Child, job: JobObject, binding: LaunchBinding) {
        let status = tokio::time::timeout(JOB_WAIT_DEADLINE, child.wait()).await;
        // Clean up even when the status wait fails, before asserting its result.
        let cleanup = kill(&job, &mut child).await;
        drop(binding);
        drop(job);
        cleanup.expect("checked fixture job cleanup");
        assert!(
            status
                .expect("bounded fixture wait")
                .expect("fixture status")
                .success()
        );
    }

    #[test]
    fn short_path_original_syntax_is_validated_before_expansion() {
        for path in [
            "",
            r"relative\tool.exe",
            r"C:tool.exe",
            r"\rooted\tool.exe",
            r"\\server\share\tool.exe",
            r"\\.\C:\tool.exe",
            r"\\?\GLOBALROOT\Device\tool.exe",
            r"C:\safe\..\tool.exe",
            r"C:\safe\.\tool.exe",
            r"C:\safe\\tool.exe",
            r"C:\safe\trailing.\tool.exe",
            r"C:\safe\trailing \tool.exe",
            r"C:\safe\NUL.exe",
            r"C:\safe\COM1.exe",
            r"C:\safe\file:stream",
            r"C:\safe/hidden\tool.exe",
            "C:\\safe\\nul\0.exe",
        ] {
            let result = query_long_path_with(Path::new(path), |_, _| {
                panic!("invalid original path reached expansion: {path:?}")
            });
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        for path in [
            format!("C:\\{}", vec!["a"; MAX_PATH_COMPONENTS + 1].join("\\")),
            format!("C:\\{}", "a".repeat(MAX_PATH_UNITS)),
        ] {
            assert!(
                query_long_path_with(Path::new(&path), |_, _| {
                    panic!("oversized original path reached expansion")
                })
                .is_err()
            );
        }
    }

    #[test]
    fn short_path_query_bounds_and_failures_are_closed() {
        let input = Path::new(r"C:\fixture\file.cmd");
        let error =
            query_long_path_with(input, |_, _| Err(io::Error::from_raw_os_error(5))).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(5));
        for length in [0, 512, MAX_PATH_UNITS + 1] {
            assert!(query_long_path_with(input, |_, _| Ok(length)).is_err());
        }
        let mut calls = 0;
        assert!(
            query_long_path_with(input, |_, buffer| {
                calls += 1;
                Ok(buffer.len() + 1)
            })
            .is_err()
        );
        assert_eq!(calls, MAX_LONG_PATH_QUERIES);
        for invalid in [
            r"C:\file:stream",
            r"C:\safe\..\file",
            r"\\server\share\file",
        ] {
            let wide = invalid.encode_utf16().collect::<Vec<_>>();
            assert!(
                query_long_path_with(input, |_, buffer| {
                    buffer[..wide.len()].copy_from_slice(&wide);
                    buffer[wide.len()] = 0;
                    Ok(wide.len())
                })
                .is_err()
            );
        }
        assert!(
            query_long_path_with(input, |_, buffer| {
                buffer[0] = 0;
                buffer[1] = b'x' as u16;
                buffer[2] = 0;
                Ok(2)
            })
            .is_err()
        );
        assert!(query_long_path_with(input, |_, _| Ok(10)).is_err());

        let expected = format!("C:\\{}\\file.cmd", vec!["longcomponent"; 50].join("\\"));
        let wide = expected.encode_utf16().collect::<Vec<_>>();
        let mut calls = 0;
        let expanded = query_long_path_with(input, |_, buffer| {
            calls += 1;
            if buffer.len() <= wide.len() {
                return Ok(wide.len() + 1);
            }
            buffer[..wide.len()].copy_from_slice(&wide);
            buffer[wide.len()] = 0;
            Ok(wide.len())
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(
            expanded,
            normalize_absolute_dos_path(OsStr::new(&expected)).unwrap()
        );
    }

    #[test]
    fn short_path_alias_and_long_name_share_all_pinned_identities() {
        let (_root, file) = short_path_fixture();
        let long = expand_long_path(&file).unwrap();
        let alias = required_short_path_alias(&file);
        let long_chain = open_checked_chain(&long, false).expect("bind long path");
        // The unexpanded primitive retains the original failing comparison.
        let old_error = open_checked_component(&alias, false, false).unwrap_err();
        assert!(old_error.to_string().contains("different final path"));
        let alias_chain = open_checked_chain(&alias, false).expect("bind actual 8.3 alias");
        assert_eq!(alias_chain.identity, long_chain.identity);
        assert!(paths_equal_ordinal_ignore_case(&alias_chain.path, &long_chain.path).unwrap());
        assert_eq!(alias_chain.handles.len(), long_chain.handles.len());
        assert_eq!(alias_chain.handles.len() % 2, 0);
        for (alias_handle, long_handle) in alias_chain.handles.iter().zip(&long_chain.handles) {
            assert_eq!(alias_handle.identity, long_handle.identity);
            assert!(
                paths_equal_ordinal_ignore_case(&alias_handle.path, &long_handle.path).unwrap()
            );
        }
        verify_chain(&alias_chain).unwrap();
        verify_chain(&long_chain).unwrap();
        eprintln!(
            "short-path native evidence: alias={alias:?}, long={long:?}, identity={:?}",
            alias_chain.identity
        );

        let moved = file.with_extension("moved.cmd");
        assert!(std::fs::OpenOptions::new().write(true).open(&file).is_err());
        assert!(std::fs::rename(&file, &moved).is_err());
        let directory = file.parent().unwrap();
        assert!(std::fs::rename(directory, directory.with_file_name("moved ancestor")).is_err());
        drop(alias_chain);
        drop(long_chain);
        std::fs::rename(&file, &moved).expect("pins released after both chains drop");
        std::fs::OpenOptions::new()
            .write(true)
            .open(&moved)
            .unwrap();
        let moved_directory = directory.with_file_name("moved ancestor");
        std::fs::rename(directory, &moved_directory).expect("ancestor pins released after drop");
        std::fs::rename(&moved_directory, directory).unwrap();
    }

    #[test]
    fn short_path_revalidation_rejects_changed_identity_and_path() {
        let (_root, file) = short_path_fixture();
        let mut chain = open_checked_chain(&file, false).unwrap();
        let last = chain.handles.len() - 1;
        let identity = chain.handles[last].identity;
        chain.handles[last].identity.file[0] ^= 1;
        assert!(verify_chain(&chain).is_err());
        chain.handles[last].identity = identity;
        let expected = chain.handles[last].path.clone();
        chain.handles[last].path = expected.with_file_name("different.cmd");
        assert!(verify_chain(&chain).is_err());
        chain.handles[last].path = expected;
        verify_chain(&chain).unwrap();
    }

    #[tokio::test]
    async fn short_path_alias_launch_stays_contained_and_suspended_until_verified() {
        let (root, file) = short_path_fixture();
        let sentinel = root.path().join("sentinel.txt");
        std::fs::write(
            &file,
            b"@echo off\r\n>\"%MW_MCP_TEST_SENTINEL%\" echo resumed\r\n",
        )
        .unwrap();
        let alias = required_short_path_alias(&file);
        let command = vec![alias.to_str().unwrap().to_string()];
        let env = BTreeMap::from([(
            "MW_MCP_TEST_SENTINEL".to_string(),
            sentinel.to_str().unwrap().to_string(),
        )]);
        let (child, job, binding) = spawn_with_probe(&command, &env, |process, job| {
            let mut in_job = 0;
            // SAFETY: the probe receives the live process/private-job handles.
            assert_ne!(
                unsafe { IsProcessInJob(process, job.raw_handle(), &mut in_job) },
                0
            );
            assert_ne!(in_job, 0);
            assert!(
                !sentinel.exists(),
                "alias launch executed before verification/resume"
            );
            Ok(())
        })
        .expect("contained alias launch");
        finish_short_path_child(child, job, binding).await;
        assert_eq!(
            std::fs::read_to_string(&sentinel).unwrap().trim(),
            "resumed"
        );
    }

    #[tokio::test]
    async fn short_path_reparse_leaf_and_ancestor_are_rejected() {
        let (root, file) = short_path_fixture();
        let target = file.parent().unwrap();
        let link = root.path().join("junction fixture");
        let setup = root.path().join("create junction.cmd");
        // A directory junction exercises reparse rejection without calling
        // CreateSymbolicLink or requiring a symbolic-link privilege grant.
        // Setup still fails the test if this native filesystem disallows it.
        std::fs::write(
            &setup,
            concat!(
                "@echo off\r\n",
                "mklink /J \"%MW_MCP_JUNCTION_LINK%\" \"%MW_MCP_JUNCTION_TARGET%\" >nul\r\n",
                "exit /b %errorlevel%\r\n",
            ),
        )
        .unwrap();
        let env = BTreeMap::from([
            (
                "MW_MCP_JUNCTION_LINK".to_string(),
                link.to_str().unwrap().to_string(),
            ),
            (
                "MW_MCP_JUNCTION_TARGET".to_string(),
                target.to_str().unwrap().to_string(),
            ),
        ]);
        let command = vec![setup.to_str().unwrap().to_string()];
        let (child, job, binding) = spawn_with_probe(&command, &env, |_, _| Ok(()))
            .expect("contained junction fixture setup");
        finish_short_path_child(child, job, binding).await;
        let metadata = std::fs::symlink_metadata(&link).unwrap();
        use std::os::windows::fs::MetadataExt;
        assert_ne!(metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT, 0);
        for (path, directory) in [
            (link.clone(), true),
            (link.join(file.file_name().unwrap()), false),
        ] {
            let error = open_checked_chain(&path, directory).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert!(
                error
                    .to_string()
                    .contains("reparse, device, or non-disk object")
            );
        }
        std::fs::remove_dir(&link).expect("remove only the owned junction");
        assert!(
            file.is_file(),
            "junction rejection/cleanup touched its target"
        );
    }

    #[test]
    fn cleanup_notes_keep_first_failure_and_bound_secondary_evidence() {
        let mut notes = FailureNotes::default();
        notes.push("TerminateJobObject", "primary failure");
        notes.push("empty-job wait", "s".repeat(MAX_FAILURE_DETAIL_CHARS + 40));
        notes.push("retry-1", "secondary-1");
        notes.push("retry-2", "secondary-2");
        notes.push("retry-3", "secondary-3");
        let rendered = notes.render();
        assert!(rendered.starts_with("TerminateJobObject: primary failure"));
        assert!(rendered.contains("; secondary cleanup: empty-job wait: "));
        assert!(rendered.contains("…"));
        assert!(rendered.contains("additional cleanup failure(s) omitted"));
        assert!(!rendered.contains(&"s".repeat(MAX_FAILURE_DETAIL_CHARS + 1)));
    }

    #[test]
    fn windows_child_environment_keeps_only_runtime_basics_and_allowlist() {
        let allowlist = BTreeMap::from([
            ("NODE_ENV".to_string(), "production".to_string()),
            ("SystemRoot".to_string(), "C:\\Windows".to_string()),
            ("Bad=Name".to_string(), "ignored".to_string()),
        ]);
        let env = build_child_env(&allowlist);
        assert!(env.keys().all(|key| {
            [
                "SystemRoot",
                "PATH",
                "USERPROFILE",
                "APPDATA",
                "LOCALAPPDATA",
                "NODE_ENV",
            ]
            .iter()
            .any(|allowed| key.eq_ignore_ascii_case(allowed))
        }));
        assert!(!env.keys().any(|key| key.contains('=')));
        assert!(!env.contains_key("Bad=Name"));
        assert!(system_root().is_ok_and(|root| {
            root.to_str()
                .is_some_and(|value| env.get("SystemRoot").is_some_and(|entry| entry == value))
        }));
    }

    #[test]
    fn cmd_arguments_reject_shell_control_syntax_and_quote_plain_values() {
        let line = command_script_line(
            Path::new(r"C:\Program Files\tool.cmd"),
            &["hello world".into()],
        )
        .unwrap();
        assert_eq!(line, r#"""C:\Program Files\tool.cmd" "hello world"""#);
        for unsafe_value in ["%PATH%", "a&b", "a|b", "a^b", "a\"b", "line\nbreak"] {
            assert!(
                command_script_line(Path::new(r"C:\tool.cmd"), &[unsafe_value.into()]).is_err()
            );
        }
    }

    #[test]
    fn executable_resolution_rejects_unsupported_extensions() {
        let result = bind_program(Path::new(r"C:\missing\program.ps1"));
        assert!(result.is_err());
    }

    #[test]
    fn executable_resolution_rejects_relative_paths_instead_of_using_current_directory() {
        let env = BTreeMap::from([("PATH".to_string(), r"C:\trusted".to_string())]);
        for program in [r".\tool.exe", r"nested\tool.exe", r"C:tool.exe"] {
            let error = resolve_program(program, &env).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn native_job_handle_is_explicitly_non_inheritable_and_host_policy_is_observed() {
        let job = JobObject::create().expect("create private job");
        let mut flags = 0;
        // SAFETY: the test owns a live job handle and `flags` is writable.
        assert_ne!(
            unsafe { GetHandleInformation(job.raw_handle(), &mut flags) },
            0
        );
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
        observe_host_job().expect("observe host job policy");
    }

    /// This helper is run by the native pre-resume tests in a second process.
    /// It deliberately has no side effect until the test harness itself starts,
    /// which cannot happen while CREATE_SUSPENDED is holding its initial thread.
    #[test]
    fn windows_child_pre_resume_sentinel() {
        let Ok(path) = std::env::var("MW_MCP_TEST_SENTINEL") else {
            return;
        };
        std::fs::write(path, b"child resumed").expect("write native child sentinel");
    }

    fn native_test_command(sentinel: &Path) -> (Vec<String>, BTreeMap<String, String>) {
        let command = vec![
            std::env::current_exe()
                .expect("current test executable")
                .to_string_lossy()
                .into_owned(),
            "--nocapture".to_string(),
            "windows_child_pre_resume_sentinel".to_string(),
        ];
        let env = BTreeMap::from([(
            "MW_MCP_TEST_SENTINEL".to_string(),
            sentinel.to_string_lossy().into_owned(),
        )]);
        (command, env)
    }

    #[test]
    fn native_membership_and_pre_resume_non_execution_are_verified_before_resume() {
        let sentinel = std::env::temp_dir().join(format!(
            "modelwarden-mcp-pre-resume-{}-{}.sentinel",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&sentinel);
        let (command, env) = native_test_command(&sentinel);
        let (child, job, _binding) = spawn_with_probe(&command, &env, |process, job| {
            let mut in_job = 0;
            // SAFETY: both handles are live during the pre-resume probe.
            assert_ne!(
                unsafe { IsProcessInJob(process, job.raw_handle(), &mut in_job) },
                0
            );
            assert_ne!(in_job, 0, "child must be positively in the private job");
            assert!(!sentinel.exists(), "child code ran before ResumeThread");
            Ok(())
        })
        .expect("suspended native child launch");
        let process = process_handle(&child).expect("native child process handle");
        assert_eq!(
            unsafe { WaitForSingleObject(process, JOB_WAIT_MILLIS) },
            WAIT_OBJECT_0
        );
        drop(child);
        drop(job);
        assert!(sentinel.exists(), "child helper ran after the one resume");
        let _ = std::fs::remove_file(sentinel);
    }

    #[test]
    fn native_pre_resume_failure_reaps_without_running_child_code() {
        let sentinel = std::env::temp_dir().join(format!(
            "modelwarden-mcp-pre-resume-failure-{}-{}.sentinel",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&sentinel);
        let (command, env) = native_test_command(&sentinel);
        let error = spawn_with_probe(&command, &env, |_process, _job| {
            Err(io::Error::other("injected pre-resume failure"))
        })
        .expect_err("injected pre-resume failure must reject launch");
        assert!(error.to_string().contains("injected pre-resume failure"));
        assert!(
            !sentinel.exists(),
            "failed launch must not execute child code"
        );
        let _ = std::fs::remove_file(sentinel);
    }

    #[tokio::test]
    async fn native_cmd_launch_uses_raw_command_line_fragment() {
        let nonce = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        );
        let script = std::env::temp_dir().join(format!("modelwarden mcp raw {nonce}.cmd"));
        let sentinel = std::env::temp_dir().join(format!("modelwarden mcp raw {nonce}.txt"));
        let _ = std::fs::remove_file(&script);
        let _ = std::fs::remove_file(&sentinel);
        std::fs::write(
            &script,
            // %1 retains grouping quotes; %~1 observes the decoded one-argument value.
            b"@echo off\r\n>\"%MW_MCP_TEST_SENTINEL%\" echo [%~1]\r\n",
        )
        .expect("write .cmd raw-argument fixture");
        let command = vec![
            script.to_string_lossy().into_owned(),
            "hello world".to_string(),
        ];
        let env = BTreeMap::from([(
            "MW_MCP_TEST_SENTINEL".to_string(),
            sentinel.to_string_lossy().into_owned(),
        )]);
        let (mut child, job, binding) =
            spawn_with_probe(&command, &env, |_process, _job| Ok(())).expect("spawn .cmd");
        let status = tokio::time::timeout(JOB_WAIT_DEADLINE, child.wait())
            .await
            .expect(".cmd wait exceeded bounded test deadline")
            .expect("wait for .cmd");
        assert!(
            status.success(),
            ".cmd fixture exited unsuccessfully: {status}"
        );
        drop(job);
        drop(binding);
        let output = std::fs::read_to_string(&sentinel).expect("raw .cmd wrote sentinel");
        assert_eq!(output.trim(), "[hello world]");
        let _ = std::fs::remove_file(script);
        let _ = std::fs::remove_file(sentinel);
    }

    #[tokio::test]
    async fn native_cancellation_checks_job_termination_and_reaping() {
        let nonce = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        );
        let script = std::env::temp_dir().join(format!("modelwarden mcp cancel {nonce}.cmd"));
        let _ = std::fs::remove_file(&script);
        std::fs::write(
            &script,
            b"@echo off\r\nstart \"\" /b ping.exe 127.0.0.1 -n 30\r\nexit /b 0\r\n",
        )
        .expect("write .cmd cancellation fixture");
        let command = vec![script.to_string_lossy().into_owned()];
        let (mut child, job, binding) =
            spawn_with_probe(&command, &BTreeMap::new(), |_process, _job| Ok(()))
                .expect("spawn descendant-producing .cmd");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let child_deadline = Instant::now() + JOB_WAIT_DEADLINE;
        let child_exited = loop {
            if child
                .try_wait()
                .expect("inspect descendant fixture child")
                .is_some()
            {
                break true;
            }
            if Instant::now() >= child_deadline {
                break false;
            }
            tokio::time::sleep(JOB_POLL_INTERVAL).await;
        };
        assert!(
            child_exited,
            "descendant fixture's immediate cmd.exe must exit before cancellation"
        );
        assert!(
            job.active_processes()
                .expect("query active descendant fixture")
                >= 1,
            "descendant fixture must have an active process before cancellation"
        );
        kill(&job, &mut child)
            .await
            .expect("checked job termination and bounded reaping");
        assert_eq!(
            job.active_processes().expect("query empty job accounting"),
            0,
            "checked cancellation must leave no active job processes"
        );
        assert!(
            child
                .try_wait()
                .expect("inspect cancellation result")
                .is_some(),
            "checked cancellation must leave an exited child"
        );
        drop(binding);
        drop(job);
        let _ = std::fs::remove_file(script);
    }
}
