use super::{RuntimeObservation, Spec, Status, make_status, merge_observation, require_absolute};
use crate::windows_local_control::{AccountIdentity, ControlCommand, request_control};
use sha2::Digest;
use std::{
    ffi::OsString,
    fs,
    io::{self, Read},
    os::windows::{ffi::OsStringExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::TRUE,
    Globalization::{CSTR_EQUAL, CompareStringOrdinal},
    System::SystemInformation::GetWindowsDirectoryW,
};

const TASK_VERSION: &str = "1.4";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
// The serving shutdown completes within <= 25s (15s drain + <= 8s parallel
// flushes). Wait 45s (> 25s + 15s supervisor margin) before Task Scheduler end.
const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(45);
const FORCED_STOP_TIMEOUT: Duration = Duration::from_secs(6);
const POLL_INTERVAL: Duration = Duration::from_millis(350);
const MAX_COMMAND_OUTPUT: usize = 64 * 1024;

#[derive(Clone, Debug)]
struct NormalizedSpec {
    executable: PathBuf,
    config_path: PathBuf,
    config_digest: String,
    sid: String,
    task_name: String,
}

#[derive(Debug)]
struct TaskRegistration {
    task_name: String,
    xml: String,
    owner_sid: String,
    description: String,
    command: String,
    arguments: String,
}

#[derive(Debug)]
struct CommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

pub(super) fn install(spec: &Spec) -> io::Result<Status> {
    let normalized = normalize_spec(spec)?;
    match query_registration(&normalized)? {
        Some(registration) => {
            let status = status_from_registration(&normalized, &registration, None)?;
            if status.registration_drift || status.config_drift || status.executable_drift {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the current-user task exists with different executable or config paths; uninstall it before reinstalling",
                ));
            }
            Ok(status)
        }
        None => {
            create_task_xml(&normalized)?;
            let registration = query_registration(&normalized)?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "Task Scheduler accepted registration but did not return it",
                )
            })?;
            let status = status_from_registration(&normalized, &registration, None)?;
            if status.registration_drift || status.config_drift || status.executable_drift {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Task Scheduler readback differs from the requested per-user task contract",
                ));
            }
            Ok(status)
        }
    }
}

pub(super) fn start(spec: &Spec) -> io::Result<Status> {
    let normalized = normalize_spec(spec)?;
    let registration = query_registration(&normalized)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "background task is not installed; run background install first",
        )
    })?;
    let initial = status_from_registration(&normalized, &registration, None)?;
    if initial.registration_drift || initial.config_drift || initial.executable_drift {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "background task paths have drifted; uninstall and install it again before start",
        ));
    }
    run_schtasks(
        ["/Run", "/TN"]
            .into_iter()
            .chain([registration.task_name.as_str()]),
        COMMAND_TIMEOUT,
    )?
    .require_success("start the current-user Task Scheduler task")?;
    status(spec, None)
}

pub(super) fn status(spec: &Spec, observation: Option<&RuntimeObservation>) -> io::Result<Status> {
    let normalized = normalize_spec(spec)?;
    let Some(registration) = query_registration(&normalized)? else {
        return Ok(merge_observation(
            spec,
            make_status(
                false,
                Some(false),
                false,
                false,
                false,
                observation,
                false,
                None,
            ),
            observation,
        ));
    };
    let mut result = status_from_registration(&normalized, &registration, observation)?;
    result.running = query_running_state(&registration.task_name)?;
    Ok(merge_observation(spec, result, observation))
}

pub(super) async fn stop(
    spec: &Spec,
    observation: Option<&RuntimeObservation>,
) -> io::Result<Status> {
    let normalized = normalize_spec(spec)?;
    let Some(registration) = query_registration(&normalized)? else {
        return Ok(merge_observation(
            spec,
            make_status(
                false,
                Some(false),
                false,
                false,
                false,
                observation,
                false,
                None,
            ),
            observation,
        ));
    };
    let mut result = status_from_registration(&normalized, &registration, observation)?;
    result.running = query_running_state(&registration.task_name)?;
    if result.running == Some(false) {
        return Ok(merge_observation(spec, result, observation));
    }

    let registered_config = extract_config_argument(&registration.arguments)
        .and_then(|path| validate_protected_file(Path::new(&path), "registered config").ok())
        .unwrap_or_default();
    let graceful_result = if registered_config.is_file() {
        request_control(&registered_config, ControlCommand::Stop).await
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "registered config is absent; authenticated graceful stop is unavailable",
        ))
    };
    let mut stop_note = graceful_result
        .as_ref()
        .err()
        .map(|error| format!("authenticated local-control stop was unavailable: {error}"));

    let graceful_deadline = Instant::now() + GRACEFUL_STOP_TIMEOUT;
    loop {
        if query_running_state(&registration.task_name)? == Some(false) {
            let mut stopped = status_from_registration(&normalized, &registration, observation)?;
            stopped.running = Some(false);
            stopped.stop_note = stop_note;
            return Ok(merge_observation(spec, stopped, observation));
        }
        if Instant::now() >= graceful_deadline {
            break;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }

    let end = run_schtasks(
        ["/End", "/TN"]
            .into_iter()
            .chain([registration.task_name.as_str()]),
        COMMAND_TIMEOUT,
    );
    match end {
        Ok(output) if output.status.success() => {
            stop_note = Some(match stop_note {
                Some(note) => format!(
                    "{note}; forced Task Scheduler end was requested after the drain deadline"
                ),
                None => {
                    "forced Task Scheduler end was requested after the drain deadline".to_owned()
                }
            });
        }
        Ok(output) => {
            let note = output.failure_message("request a bounded Task Scheduler end");
            stop_note = Some(match stop_note {
                Some(existing) => format!("{existing}; {note}"),
                None => note,
            });
        }
        Err(error) => {
            stop_note = Some(match stop_note {
                Some(existing) => format!("{existing}; forced fallback failed: {error}"),
                None => format!("forced fallback failed: {error}"),
            });
        }
    }

    let forced_deadline = Instant::now() + FORCED_STOP_TIMEOUT;
    loop {
        if query_running_state(&registration.task_name)? == Some(false) {
            let mut stopped = status_from_registration(&normalized, &registration, observation)?;
            stopped.running = Some(false);
            stopped.forced_stop = true;
            stopped.stop_note = stop_note;
            return Ok(merge_observation(spec, stopped, observation));
        }
        if Instant::now() >= forced_deadline {
            break;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
    let mut failed = status_from_registration(&normalized, &registration, observation)?;
    failed.running = query_running_state(&registration.task_name)?;
    failed.forced_stop = true;
    failed.stop_note = stop_note;
    let _ = merge_observation(spec, failed.clone(), observation);
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "background task did not stop within the graceful and forced deadlines; running={:?}; fallback detail={}",
            failed.running,
            failed.stop_note.as_deref().unwrap_or("none")
        ),
    ))
}

pub(super) async fn uninstall(
    spec: &Spec,
    observation: Option<&RuntimeObservation>,
) -> io::Result<Status> {
    let before = status(spec, observation)?;
    if !before.installed {
        return Ok(before);
    }
    let stopped = stop(spec, observation).await?;
    let normalized = normalize_spec(spec)?;
    let registration = query_registration(&normalized)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "background task disappeared before uninstall",
        )
    })?;
    if registration.owner_sid != normalized.sid {
        return Err(permission_error(
            "refusing to delete a task owned by another account",
        ));
    }
    run_schtasks(
        ["/Delete", "/TN"]
            .into_iter()
            .chain([registration.task_name.as_str()])
            .chain(["/F"]),
        COMMAND_TIMEOUT,
    )?
    .require_success("delete the current-user Task Scheduler task")?;
    let mut result = status(spec, observation)?;
    result.running = Some(false);
    result.forced_stop = stopped.forced_stop;
    result.stop_note = stopped.stop_note;
    Ok(result)
}

fn canonical_task_name(sid: &str, config_digest: &str) -> String {
    let task_hash = sha2::Sha256::digest(format!("{sid}|{config_digest}").as_bytes());
    let suffix = task_hash[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!(r"\ModelWarden-Proxy-{suffix}")
}

fn canonical_task_description(sid: &str, config_digest: &str) -> String {
    format!("ModelWarden-owned-v2|{sid}|{config_digest}")
}

fn legacy_cli_task_name(sid: &str) -> String {
    let task_hash = sha2::Sha256::digest(sid.as_bytes());
    let suffix = task_hash[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!(r"\ModelWarden-Proxy-{suffix}")
}

fn normalize_spec(spec: &Spec) -> io::Result<NormalizedSpec> {
    let executable = validate_protected_file(&spec.executable, "proxy executable")?;
    let config_path = validate_protected_file(&spec.config_path, "config")?;
    let config_digest = crate::windows_local_control::config_path_digest(&config_path)?;
    let identity = AccountIdentity::current()?;
    let endpoint = identity.endpoint_name("background", &config_digest)?;
    let sid = sid_from_endpoint(&endpoint)?;
    let task_name = canonical_task_name(&sid, &config_digest);
    Ok(NormalizedSpec {
        executable,
        config_path,
        config_digest,
        sid,
        task_name,
    })
}

fn sid_from_endpoint(endpoint: &str) -> io::Result<String> {
    const PREFIX: &str = r"\\.\pipe\ModelWarden.background.";
    let remainder = endpoint.strip_prefix(PREFIX).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "local-control endpoint identity malformed",
        )
    })?;
    let (escaped_sid, digest) = remainder.rsplit_once('.').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "local-control endpoint SID missing",
        )
    })?;
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "local-control endpoint config digest malformed",
        ));
    }
    let sid = escaped_sid.replace('_', "-");
    if !sid.starts_with("S-1-")
        || !sid
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'S' || byte == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "current account SID could not be normalized",
        ));
    }
    Ok(sid)
}

fn validate_protected_file(path: &Path, label: &str) -> io::Result<PathBuf> {
    require_absolute(path, label)?;
    if is_unsafe_windows_alias(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} must use a local DOS path without UNC or device aliases"),
        ));
    }
    if label == "proxy executable"
        && !path
            .extension()
            .is_some_and(|extension| extension.to_string_lossy().eq_ignore_ascii_case("exe"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the Windows background action must be a direct .exe path",
        ));
    }
    let protected = mw_core::sensitive_file::open_protected_file(
        path,
        mw_core::sensitive_file::ProtectedFileAccess::ReadOnly,
    )?;
    let canonical = fs::canonicalize(path)?;
    if canonical.as_path() != protected.identity().final_path() {
        return Err(permission_error(&format!(
            "{label} final path changed during owner validation"
        )));
    }
    Ok(canonical)
}

fn is_unsafe_windows_alias(path: &Path) -> bool {
    let path_text = path.to_string_lossy().replace('/', "\\");
    path_text.starts_with(r"\\") || path_text.starts_with(r"\?") || path_text.starts_with(r"\.")
}

fn query_task_by_name(task_name: &str, expected_sid: &str) -> io::Result<Option<TaskRegistration>> {
    let output = run_schtasks(
        ["/Query", "/TN"]
            .into_iter()
            .chain([task_name])
            .chain(["/XML"]),
        COMMAND_TIMEOUT,
    )?;
    if !output.status.success() {
        if is_task_not_found(&output) {
            return Ok(None);
        }
        return Err(io::Error::other(
            output.failure_message("query the current-user Task Scheduler task"),
        ));
    }
    let xml = decode_task_xml(&output.stdout)?;
    let principal = block(&xml, "Principal")?;
    let owner_sid = text_once(principal, "UserId")?;
    if owner_sid != expected_sid {
        return Err(permission_error(
            "scheduled task belongs to a different account",
        ));
    }
    let description = block(&xml, "RegistrationInfo")
        .and_then(|info| text_once(info, "Description"))
        .unwrap_or_default();
    let exec = block(&xml, "Exec")?;
    let arguments = text_once(exec, "Arguments").unwrap_or_default();
    let command = text_once(exec, "Command")?;
    Ok(Some(TaskRegistration {
        task_name: task_name.to_owned(),
        xml,
        owner_sid,
        description,
        command,
        arguments,
    }))
}

fn query_registration(spec: &NormalizedSpec) -> io::Result<Option<TaskRegistration>> {
    if let Some(found) = query_task_by_name(&spec.task_name, &spec.sid)? {
        return Ok(Some(found));
    }
    for legacy_name in [
        legacy_cli_task_name(&spec.sid),
        format!(r"\ModelWarden-Proxy-{}", spec.sid),
    ] {
        if legacy_name == spec.task_name {
            continue;
        }
        if let Some(found) = query_task_by_name(&legacy_name, &spec.sid)? {
            let matches_config = extract_config_argument(&found.arguments)
                .is_some_and(|path| same_path_text(&path, &spec.config_path))
                || (found.arguments.is_empty()
                    && mw_core::config_paths::config_file_path()
                        .and_then(|p| fs::canonicalize(p).ok())
                        .is_some_and(|default| default == spec.config_path));
            if matches_config {
                return Ok(Some(found));
            }
        }
    }
    Ok(None)
}

fn status_from_registration(
    spec: &NormalizedSpec,
    registration: &TaskRegistration,
    observation: Option<&RuntimeObservation>,
) -> io::Result<Status> {
    if registration.owner_sid != spec.sid {
        return Err(permission_error(
            "scheduled task belongs to a different account",
        ));
    }
    let expected_arguments = task_arguments(&spec.config_path)?;
    let expected_description = canonical_task_description(&spec.sid, &spec.config_digest);
    let executable_drift = !same_path_text(&registration.command, &spec.executable);
    let config_drift = extract_config_argument(&registration.arguments)
        .is_none_or(|path| !same_path_text(&path, &spec.config_path));
    let registration_drift = registration.task_name != spec.task_name
        || registration.description != expected_description
        || !pinned_task_contract(&registration.xml, &spec.sid);
    Ok(make_status(
        true,
        None,
        config_drift || registration.arguments != expected_arguments,
        executable_drift,
        registration_drift,
        observation,
        false,
        None,
    ))
}

fn pinned_task_contract(xml: &str, sid: &str) -> bool {
    let (Ok(trigger), Ok(principal)) = (block(xml, "LogonTrigger"), block(xml, "Principal")) else {
        return false;
    };
    matches!(text_once(trigger, "UserId"), Ok(value) if value == sid)
        && matches!(text_once(principal, "LogonType"), Ok(value) if value == "InteractiveToken")
        && matches!(text_once(principal, "RunLevel"), Ok(value) if value == "LeastPrivilege")
        && xml.matches("<Exec>").count() == 1
        && !xml.contains("<Password>")
        && !xml.contains("<Environment>")
}

fn create_task_xml(spec: &NormalizedSpec) -> io::Result<()> {
    let xml = task_xml(spec)?;
    let paths = mw_core::config_paths::runtime_paths()
        .map_err(|error| io::Error::other(error.to_string()))?;
    let runtime_root = paths.runtime_dir;
    let state_root = runtime_root.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "runtime path has no state root",
        )
    })?;
    mw_core::sensitive_file::create_private_directory(state_root)?;
    mw_core::sensitive_file::create_private_directory(&runtime_root)?;
    let staging_dir = runtime_root.join("background-staging");
    mw_core::sensitive_file::create_private_directory(&staging_dir)?;

    let temp_path = staging_dir.join(format!(
        "modelwarden-task-{}-{}.xml",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    mw_core::sensitive_file::write_protected_file_sync(&temp_path, xml.as_bytes())
        .map_err(|error| error.into_parts().1)?;
    let _cleanup = TempFileCleanup(temp_path.clone());
    let arguments = vec![
        OsString::from("/Create"),
        OsString::from("/TN"),
        OsString::from(&spec.task_name),
        OsString::from("/XML"),
        temp_path.as_os_str().to_owned(),
        OsString::from("/F"),
    ];
    let operation = run_schtasks(arguments, COMMAND_TIMEOUT);
    operation?.require_success("create the current-user Task Scheduler task")
}

struct TempFileCleanup(PathBuf);

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn task_xml(spec: &NormalizedSpec) -> io::Result<String> {
    let executable = task_path_text(&spec.executable)?;
    let working_directory = spec
        .executable
        .parent()
        .map(task_path_text)
        .transpose()?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "executable has no parent"))?;
    let description = canonical_task_description(&spec.sid, &spec.config_digest);
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <Task version=\"{TASK_VERSION}\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n\
           <RegistrationInfo><Author>ModelWarden</Author><Description>{description}</Description></RegistrationInfo>\n\
           <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{sid}</UserId></LogonTrigger></Triggers>\n\
           <Principals><Principal id=\"Author\"><UserId>{sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>\n\
           <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>true</Hidden><RunOnlyIfIdle>false</RunOnlyIfIdle><WakeToRun>false</WakeToRun><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>7</Priority><RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure></Settings>\n\
           <Actions Context=\"Author\"><Exec><Command>{executable}</Command><Arguments>{arguments}</Arguments><WorkingDirectory>{working_directory}</WorkingDirectory></Exec></Actions>\n\
         </Task>\n",
        description = xml_escape(&description),
        sid = xml_escape(&spec.sid),
        executable = xml_escape(&executable),
        arguments = xml_escape(&task_arguments(&spec.config_path)?),
        working_directory = xml_escape(&working_directory),
    ))
}

fn task_arguments(config_path: &Path) -> io::Result<String> {
    let config = task_path_text(config_path)?;
    Ok(["background", "run", "--config", config.as_str()]
        .iter()
        .map(|argument| quote_windows_argument(argument))
        .collect::<Vec<_>>()
        .join(" "))
}

fn task_path_text(path: &Path) -> io::Result<String> {
    let value = path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Task Scheduler paths must use Unicode",
        )
    })?;
    Ok(value.strip_prefix(r"\\?\").unwrap_or(value).to_owned())
}

fn quote_windows_argument(argument: &str) -> String {
    let mut quoted = String::from("\"");
    let mut backslashes = 0usize;
    for character in argument.chars() {
        match character {
            '\\' => backslashes += 1,
            '"' => {
                quoted.push_str(&"\\".repeat(backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            character => {
                quoted.push_str(&"\\".repeat(backslashes));
                quoted.push(character);
                backslashes = 0;
            }
        }
    }
    quoted.push_str(&"\\".repeat(backslashes * 2));
    quoted.push('"');
    quoted
}

fn extract_config_argument(arguments: &str) -> Option<String> {
    let args = split_windows_arguments(arguments)?;
    let index = args.iter().position(|argument| argument == "--config")?;
    args.get(index + 1).cloned()
}

fn split_windows_arguments(arguments: &str) -> Option<Vec<String>> {
    // Minimal inverse for the canonical quoting routine above. It is used only
    // to compare Task Scheduler readback, never to execute parsed text.
    let mut result = Vec::new();
    let mut current = String::new();
    let mut chars = arguments.chars().peekable();
    while chars.peek().is_some() {
        while chars
            .peek()
            .is_some_and(|character| character.is_ascii_whitespace())
        {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        if chars.next()? != '"' {
            return None;
        }
        loop {
            match chars.next()? {
                '"' => break,
                '\\' => {
                    let mut slashes = 1usize;
                    while chars.peek() == Some(&'\\') {
                        chars.next();
                        slashes += 1;
                    }
                    match chars.next()? {
                        '"' => {
                            current.push_str(&"\\".repeat(slashes / 2));
                            if slashes % 2 == 1 {
                                current.push('"');
                            } else {
                                break;
                            }
                        }
                        next => {
                            current.push_str(&"\\".repeat(slashes));
                            current.push(next);
                        }
                    }
                }
                character => current.push(character),
            }
        }
        result.push(std::mem::take(&mut current));
        if chars
            .peek()
            .is_some_and(|character| !character.is_ascii_whitespace())
        {
            return None;
        }
    }
    Some(result)
}

fn xml_escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            character => escaped.push(character),
        }
    }
    escaped
}

fn block<'a>(document: &'a str, tag: &str) -> io::Result<&'a str> {
    let close = format!("</{tag}>");
    let start = find_open_tag(document, tag).ok_or_else(|| invalid_task_xml(tag))?;
    let content_start = document[start..]
        .find('>')
        .map(|offset| start + offset + 1)
        .ok_or_else(|| invalid_task_xml(tag))?;
    let end = document[content_start..]
        .find(&close)
        .map(|offset| content_start + offset)
        .ok_or_else(|| invalid_task_xml(tag))?;
    if find_open_tag(&document[end + close.len()..], tag).is_some() {
        return Err(invalid_task_xml(tag));
    }
    Ok(&document[content_start..end])
}

fn find_open_tag(document: &str, tag: &str) -> Option<usize> {
    let open = format!("<{tag}");
    let mut offset = 0usize;
    while let Some(found) = document[offset..].find(&open) {
        let start = offset + found;
        let boundary = document[start + open.len()..].chars().next()?;
        if boundary == '>' || boundary.is_ascii_whitespace() {
            return Some(start);
        }
        offset = start + open.len();
    }
    None
}

fn text_once(document: &str, tag: &str) -> io::Result<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = document.find(&open).ok_or_else(|| invalid_task_xml(tag))? + open.len();
    if document[start..].contains(&open) {
        return Err(invalid_task_xml(tag));
    }
    let end = document[start..]
        .find(&close)
        .map(|offset| start + offset)
        .ok_or_else(|| invalid_task_xml(tag))?;
    let value = &document[start..end];
    if value.contains('<') || value.contains('>') {
        return Err(invalid_task_xml(tag));
    }
    xml_unescape(value).ok_or_else(|| invalid_task_xml(tag))
}

fn xml_unescape(text: &str) -> Option<String> {
    let mut output = String::new();
    let mut remaining = text;
    while let Some(index) = remaining.find('&') {
        output.push_str(&remaining[..index]);
        let entity_end = remaining[index..].find(';')? + index;
        let entity = &remaining[index + 1..entity_end];
        match entity {
            "amp" => output.push('&'),
            "lt" => output.push('<'),
            "gt" => output.push('>'),
            "quot" => output.push('"'),
            "apos" => output.push('\''),
            entity if entity.starts_with("#x") => {
                output.push(char::from_u32(u32::from_str_radix(&entity[2..], 16).ok()?)?);
            }
            entity if entity.starts_with('#') => {
                output.push(char::from_u32(entity[1..].parse().ok()?)?);
            }
            _ => return None,
        }
        remaining = &remaining[entity_end + 1..];
    }
    output.push_str(remaining);
    Some(output)
}

fn invalid_task_xml(field: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("Task Scheduler XML has an invalid {field} field"),
    )
}

fn decode_task_xml(bytes: &[u8]) -> io::Result<String> {
    if let Some(utf16) = bytes.strip_prefix(&[0xff, 0xfe]) {
        if utf16.len() % 2 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Task Scheduler XML has odd UTF-16 byte length",
            ));
        }
        let units = utf16
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        return String::from_utf16(&units).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Task Scheduler XML is invalid UTF-16",
            )
        });
    }
    if let Some(utf16) = bytes.strip_prefix(&[0xfe, 0xff]) {
        if utf16.len() % 2 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Task Scheduler XML has odd UTF-16 byte length",
            ));
        }
        let units = utf16
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        return String::from_utf16(&units).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Task Scheduler XML is invalid UTF-16",
            )
        });
    }
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    String::from_utf8(bytes.to_vec()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Task Scheduler returned invalid UTF-8 XML",
        )
    })
}

fn same_path_text(value: &str, expected: &Path) -> bool {
    fn normalize(value: &str) -> String {
        let windows_path = value.replace('/', "\\");
        windows_path
            .strip_prefix(r"\\?\")
            .unwrap_or(&windows_path)
            .to_owned()
    }

    let left = normalize(value).encode_utf16().collect::<Vec<_>>();
    let right = normalize(&expected.to_string_lossy())
        .encode_utf16()
        .collect::<Vec<_>>();
    let Ok(left_len) = i32::try_from(left.len()) else {
        return false;
    };
    let Ok(right_len) = i32::try_from(right.len()) else {
        return false;
    };
    // SAFETY: the vectors remain live for the call, and explicit UTF-16
    // lengths prevent the API from reading beyond either allocation.
    let result =
        unsafe { CompareStringOrdinal(left.as_ptr(), left_len, right.as_ptr(), right_len, TRUE) };
    result == CSTR_EQUAL
}

fn query_running_state(task_name: &str) -> io::Result<Option<bool>> {
    let output = run_schtasks(
        ["/Query", "/TN"]
            .into_iter()
            .chain([task_name])
            .chain(["/FO", "LIST", "/V"]),
        COMMAND_TIMEOUT,
    )?;
    if !output.status.success() {
        if is_task_not_found(&output) {
            return Ok(Some(false));
        }
        return Err(io::Error::other(
            output.failure_message("query Task Scheduler running state"),
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("Status") {
            continue;
        }
        let value = value.trim().to_ascii_lowercase();
        if value == "running" {
            return Ok(Some(true));
        }
        if ["ready", "queued", "disabled", "not running"]
            .iter()
            .any(|known| value == *known)
        {
            return Ok(Some(false));
        }
        return Ok(None);
    }
    Ok(None)
}

fn is_task_not_found(output: &CommandOutput) -> bool {
    let combined = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout).to_ascii_lowercase(),
        String::from_utf8_lossy(&output.stderr).to_ascii_lowercase()
    );
    [
        "cannot find the file specified",
        "the system cannot find the file",
        "task does not exist",
        "task could not be found",
    ]
    .iter()
    .any(|needle| combined.contains(needle))
}

fn scheduler_executable() -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: the buffer is writable for its declared length; Windows writes a
    // NUL-terminated system directory path and the return value is bounded by
    // the provided capacity.
    let length = unsafe { GetWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    let root = PathBuf::from(OsString::from_wide(&buffer[..length]));
    let executable = root.join("System32").join("schtasks.exe");
    if !executable.is_absolute() || !fs::metadata(&executable)?.is_file() {
        return Err(permission_error(
            "the system Task Scheduler executable is unavailable",
        ));
    }
    Ok(executable)
}

fn run_schtasks<I, S>(arguments: I, timeout: Duration) -> io::Result<CommandOutput>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    run_bounded(scheduler_executable()?, arguments, timeout)
}

fn run_bounded<I, S>(program: PathBuf, arguments: I, timeout: Duration) -> io::Result<CommandOutput>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let system_root = program
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| permission_error("the Task Scheduler system path is invalid"))?;
    let mut command = Command::new(&program);
    command
        .args(arguments)
        .current_dir(system_root.join("System32"))
        .env_clear()
        .env("SystemRoot", system_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let mut child = command.spawn()?;
    let stdout = child.stdout.take().expect("piped stdout exists");
    let stderr = child.stderr.take().expect("piped stderr exists");
    let stdout_reader = thread::spawn(move || read_capped(stdout, MAX_COMMAND_OUTPUT));
    let stderr_reader = thread::spawn(move || read_capped(stderr, MAX_COMMAND_OUTPUT));
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let mut details = Vec::new();
            if let Err(error) = child.kill() {
                tracing::warn!(%error, "failed to kill timed-out Task Scheduler command");
                details.push(format!("kill failed: {error}"));
            }
            if let Err(error) = child.wait() {
                tracing::warn!(%error, "failed to wait on timed-out Task Scheduler command");
                details.push(format!("wait failed: {error}"));
            }
            if stdout_reader.join().is_err() {
                tracing::warn!("timed-out Task Scheduler stdout reader panicked");
            }
            if stderr_reader.join().is_err() {
                tracing::warn!("timed-out Task Scheduler stderr reader panicked");
            }
            let suffix = if details.is_empty() {
                String::new()
            } else {
                format!(" ({})", details.join("; "))
            };
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("Windows Task Scheduler command exceeded its deadline{suffix}"),
            ));
        }
        thread::sleep(Duration::from_millis(20));
    };
    let (stdout, stdout_overflow) = stdout_reader
        .join()
        .map_err(|_| io::Error::other("Task Scheduler stdout reader failed"))??;
    let (stderr, stderr_overflow) = stderr_reader
        .join()
        .map_err(|_| io::Error::other("Task Scheduler stderr reader failed"))??;
    if stdout_overflow || stderr_overflow {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Windows Task Scheduler command output exceeded {MAX_COMMAND_OUTPUT} byte cap (stdout_overflow={stdout_overflow}, stderr_overflow={stderr_overflow})"
            ),
        ));
    }
    Ok(CommandOutput {
        status,
        stdout,
        stderr,
    })
}

fn read_capped(mut reader: impl Read, limit: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut captured = Vec::new();
    let mut overflowed = false;
    let mut buffer = [0u8; 4096];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok((captured, overflowed));
        }
        let remaining = limit.saturating_sub(captured.len());
        if count > remaining {
            overflowed = true;
        }
        captured.extend_from_slice(&buffer[..count.min(remaining)]);
    }
}

impl CommandOutput {
    fn require_success(self, operation: &str) -> io::Result<()> {
        if self.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(self.failure_message(operation)))
        }
    }

    fn failure_message(&self, operation: &str) -> String {
        let detail = if self.stderr.is_empty() {
            String::from_utf8_lossy(&self.stdout)
        } else {
            String::from_utf8_lossy(&self.stderr)
        };
        let detail = detail.trim();
        if detail.is_empty() {
            format!("could not {operation} (status {})", self.status)
        } else {
            format!("could not {operation} (status {}): {detail}", self.status)
        }
    }
}

fn permission_error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_argument_quoting_round_trips_spaces_quotes_and_trailing_slashes() {
        for argument in [
            "background",
            "run",
            "C:\\Users\\Alice Smith\\modelwarden.json",
            "C:\\path with spaces\\ends\\",
            "a\\\"b",
        ] {
            let encoded = quote_windows_argument(argument);
            assert_eq!(split_windows_arguments(&encoded).unwrap(), [argument]);
        }
    }

    #[test]
    fn same_path_text_uses_ordinal_case_insensitive_normalized_equality() {
        assert!(same_path_text(
            r"C:\Users\Alice\ModelWarden\MW-PROXY.EXE",
            Path::new(r"c:\users\alice\modelwarden\mw-proxy.exe"),
        ));
        assert!(same_path_text(
            r"C:\Users\Ålice\ModelWarden\MW-ProxY.exe",
            Path::new(r"c:\users\åLICE\modelwarden\mw-proxy.EXE"),
        ));
        assert!(same_path_text(
            r"C:/Program Files/ModelWarden/MW-PROXY.EXE",
            Path::new(r"c:\program files\modelwarden\mw-proxy.exe"),
        ));
        assert!(same_path_text(
            r"\\?\C:\Program Files\ModelWarden\mw-proxy.exe",
            Path::new(r"c:\program files\modelwarden\mw-proxy.EXE"),
        ));
        assert!(!same_path_text(
            r"C:\Users\Alice\ModelWarden\mw-proxy.exe",
            Path::new(r"C:\Users\Alice\ModelWarden\other.exe"),
        ));
    }

    #[test]
    fn task_xml_escapes_paths_and_pins_interactive_current_user_execution() {
        let spec = NormalizedSpec {
            executable: PathBuf::from(r"C:\Program Files\ModelWarden\mw-proxy.exe"),
            config_path: PathBuf::from(r"C:\Users\Alice & Bob\modelwarden.xml"),
            config_digest: "a".repeat(64),
            sid: "S-1-5-21-123".to_owned(),
            task_name: r"\ModelWarden-Proxy-deadbeef".to_owned(),
        };
        let xml = task_xml(&spec).unwrap();
        assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(xml.contains(&format!(
            "<Description>ModelWarden-owned-v2|S-1-5-21-123|{}</Description>",
            "a".repeat(64)
        )));
        assert!(xml.contains(
            "<RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>"
        ));
        assert!(xml.contains("C:\\Users\\Alice &amp; Bob\\modelwarden.xml"));
        assert!(!xml.contains("<Password>"));
        assert!(!xml.contains("license_token"));
    }

    #[test]
    fn queried_task_contract_checks_account_and_action_without_shell_strings() {
        let spec = NormalizedSpec {
            executable: PathBuf::from(r"C:\ModelWarden\mw-proxy.exe"),
            config_path: PathBuf::from(r"C:\Users\Alice\modelwarden.json"),
            config_digest: "b".repeat(64),
            sid: "S-1-5-21-123".to_owned(),
            task_name: r"\ModelWarden-Proxy-deadbeef".to_owned(),
        };
        let xml = task_xml(&spec).unwrap();
        assert!(pinned_task_contract(&xml, &spec.sid));
        assert_eq!(
            text_once(block(&xml, "Principal").unwrap(), "UserId").unwrap(),
            spec.sid
        );
        assert_eq!(
            extract_config_argument(&task_arguments(&spec.config_path).unwrap()).as_deref(),
            spec.config_path.to_str()
        );
    }

    #[test]
    fn task_sid_is_derived_from_the_account_scoped_control_name() {
        let sid = sid_from_endpoint(
            r"\\.\pipe\ModelWarden.background.S_1_5_21_123.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        assert_eq!(sid, "S-1-5-21-123");
    }

    #[test]
    fn task_paths_reject_unc_and_device_namespace_aliases() {
        for path in [
            Path::new(r"\\server\share\mw-proxy.exe"),
            Path::new(r"\\?\C:\Users\Alice\mw-proxy.exe"),
            Path::new(r"\\.\C:\Users\Alice\mw-proxy.exe"),
        ] {
            assert!(is_unsafe_windows_alias(path));
        }
        assert!(!is_unsafe_windows_alias(Path::new(
            r"C:\Users\Alice\mw-proxy.exe"
        )));
    }

    #[test]
    fn task_query_xml_decoder_accepts_utf8_and_utf16_boms() {
        assert_eq!(decode_task_xml(b"<Task/>").unwrap(), "<Task/>");
        assert_eq!(
            decode_task_xml(&[0xff, 0xfe, b'<', 0, b'T', 0, b'/', 0, b'>', 0]).unwrap(),
            "<T/>"
        );
        assert_eq!(
            decode_task_xml(&[0xfe, 0xff, 0, b'<', 0, b'T', 0, b'/', 0, b'>']).unwrap(),
            "<T/>"
        );
    }

    #[test]
    fn read_capped_signals_overflow_and_drains_remaining_bytes() {
        let exact = vec![b'a'; 16];
        let (bytes, overflow) = read_capped(exact.as_slice(), 16).unwrap();
        assert_eq!(bytes.len(), 16);
        assert!(!overflow);

        let too_large = vec![b'b'; 17];
        let (bytes, overflow) = read_capped(too_large.as_slice(), 16).unwrap();
        assert_eq!(bytes.len(), 16);
        assert!(overflow);
    }
}
