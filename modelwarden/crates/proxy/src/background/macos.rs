use super::{
    RuntimeObservation, Spec, Status, make_status, merge_observation, require_absolute,
    same_canonical_path,
};
use std::{
    fs,
    future::Future,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    pin::Pin,
    thread,
    time::{Duration, Instant},
};

mod command;
mod path_security;
mod start;
use command::CommandOutput;
use path_security::RegistrationSecurity;

pub(super) fn check_package_paths(phase: crate::package_paths::PackagePathPhase) -> io::Result<()> {
    path_security::check_package_paths(phase)
}

const SHARED_EXECUTABLE: &str = "/usr/local/libexec/modelwarden/mw-proxy";
const AGENT_LABEL: &str = "ai.modelwarden.proxy";
const AGENT_FILENAME: &str = "ai.modelwarden.proxy.plist";
const LAUNCH_AGENT_TEMPLATE: &str =
    include_str!("../../../../packaging/macos/ai.modelwarden.proxy.plist.template");
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_HOOK_TIMEOUT: Duration = Duration::from_secs(3);
const START_TIMEOUT: Duration = Duration::from_secs(20);
// The proxy's bounded shutdown can spend up to roughly 85 seconds draining
// and flushing state; the manager leaves headroom before reporting timeout.
const STOP_TIMEOUT: Duration = Duration::from_secs(120);
const POLL_INTERVAL: Duration = Duration::from_millis(300);
const MAX_COMMAND_OUTPUT: usize = 64 * 1024;

#[derive(Debug)]
struct NormalizedSpec {
    executable: PathBuf,
    config_path: PathBuf,
    uid: u32,
    agent_path: PathBuf,
    log_path: PathBuf,
    error_log_path: PathBuf,
    domain: String,
    target: String,
    // Only pure plist-rendering unit fixtures omit this retained authority.
    // Runtime operations refuse an absent lease.
    security: Option<RegistrationSecurity>,
}

impl NormalizedSpec {
    fn verify_paths(&self) -> io::Result<()> {
        self.security
            .as_ref()
            .ok_or_else(|| {
                permission_error("LaunchAgent operation has no retained path authority")
            })?
            .verify()
    }
}

fn with_retained_paths<T>(
    spec: &NormalizedSpec,
    action: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    spec.security
        .as_ref()
        .ok_or_else(|| permission_error("LaunchAgent operation has no retained path authority"))?
        .with_checked_paths(action)
}

pub(super) fn install(spec: &Spec) -> io::Result<Status> {
    let mut normalized = normalize_spec(spec)?;
    ensure_agent_directories(&mut normalized)?;
    let expected = plist(&normalized)?;
    match read_agent(&normalized)? {
        Some(current) if current == expected.as_bytes() => {
            with_retained_paths(&normalized, || status(spec, None))
        }
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the current-user LaunchAgent plist differs from the requested paths; uninstall it before reinstalling",
        )),
        None => {
            with_retained_paths(&normalized, || {
                mw_core::sensitive_file::write_protected_file_sync(
                    &normalized.agent_path,
                    expected.as_bytes(),
                )
                .map_err(|error| error.into_parts().1)
            })?;
            let written = read_agent(&normalized)?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "LaunchAgent plist disappeared after installation",
                )
            })?;
            if written != expected.as_bytes() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "LaunchAgent plist readback differs from generated content",
                ));
            }
            with_retained_paths(&normalized, || status(spec, None))
        }
    }
}

pub(super) fn start(spec: &Spec) -> io::Result<Status> {
    let normalized = normalize_spec(spec)?;
    let current = read_agent(&normalized)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "background LaunchAgent is not installed; run background install first",
        )
    })?;
    if current != plist(&normalized)?.as_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "LaunchAgent paths have drifted; uninstall and install it again before start",
        ));
    }
    let agent_path = normalized.agent_path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "LaunchAgent path must use Unicode",
        )
    })?;
    start::ensure_started(
        &normalized.domain,
        &normalized.target,
        agent_path,
        || query_start_service(&normalized),
        |arguments| {
            run_launchctl(&normalized, arguments)?
                .require_success("start the current-user LaunchAgent")
        },
    )?;
    wait_for_started(&normalized, START_TIMEOUT)?;
    with_retained_paths(&normalized, || status(spec, None))
}

pub(super) fn status(spec: &Spec, observation: Option<&RuntimeObservation>) -> io::Result<Status> {
    let normalized = normalize_spec(spec)?;
    let existing = read_agent(&normalized)?;
    let installed = existing.is_some();
    let expected = plist(&normalized)?;
    let plist_matches = existing
        .as_ref()
        .is_some_and(|bytes| bytes.as_slice() == expected.as_bytes());
    let (config_drift, executable_drift) = existing
        .as_ref()
        .map(|bytes| registration_path_drift(bytes, &normalized))
        .unwrap_or((false, false));
    let mut result = make_status(
        installed,
        if installed {
            launchd_running(&normalized)?
        } else {
            Some(false)
        },
        config_drift,
        executable_drift,
        installed && !plist_matches,
        observation,
        false,
        None,
    );
    result = merge_observation(spec, result, observation);
    normalized.verify_paths()?;
    Ok(result)
}

pub(super) async fn stop(
    spec: &Spec,
    observation: Option<&RuntimeObservation>,
) -> io::Result<Status> {
    stop_impl(spec, observation, None).await
}

pub(super) async fn stop_with<'a, F, Fut>(
    spec: &'a Spec,
    observation: Option<&RuntimeObservation>,
    request_graceful_stop: F,
) -> io::Result<Status>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = io::Result<()>> + 'a,
{
    stop_impl(spec, observation, Some(Box::pin(request_graceful_stop()))).await
}

async fn stop_impl<'a>(
    spec: &'a Spec,
    observation: Option<&RuntimeObservation>,
    request_graceful_stop: Option<Pin<Box<dyn Future<Output = io::Result<()>> + 'a>>>,
) -> io::Result<Status> {
    let normalized = normalize_spec(spec)?;
    let Some(contents) = read_agent(&normalized)? else {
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
    if !has_expected_label(&contents) {
        return Err(permission_error(
            "refusing to control a LaunchAgent plist with a different label",
        ));
    }
    if !is_loaded(&normalized)? {
        return with_retained_paths(&normalized, || status(spec, observation));
    }

    let mut stop_note = None;
    if launchd_running(&normalized)? != Some(false)
        && let Some(request_graceful_stop) = request_graceful_stop
    {
        normalized.verify_paths()?;
        match tokio::time::timeout(STOP_HOOK_TIMEOUT, request_graceful_stop).await {
            Ok(Ok(())) => {
                if wait_for_process_stopped(&normalized, STOP_TIMEOUT)
                    .await
                    .is_err()
                {
                    stop_note = Some(
                            "graceful stop was accepted but the proxy exceeded its drain deadline; bootout will send SIGTERM".to_owned(),
                        );
                }
            }
            Ok(Err(error)) => {
                stop_note = Some(format!(
                    "same-account graceful stop hook failed; bootout will send SIGTERM: {error}"
                ));
            }
            Err(_) => {
                stop_note = Some("same-account graceful stop hook exceeded its deadline; bootout will send SIGTERM".to_owned());
            }
        }
        normalized.verify_paths()?;
    }

    match run_launchctl_with_timeout(
        &normalized,
        ["bootout", normalized.target.as_str()],
        STOP_TIMEOUT,
    ) {
        Ok(output) if output.status.success() || service_missing(&output) => {}
        Ok(output) => {
            let detail = output.failure_message("boot out the current-user LaunchAgent");
            stop_note = Some(match stop_note {
                Some(existing) => format!("{existing}; {detail}"),
                None => detail,
            });
        }
        Err(error) => {
            stop_note = Some(match stop_note {
                Some(existing) => format!("{existing}; launchctl bootout failed: {error}"),
                None => format!("launchctl bootout failed: {error}"),
            });
        }
    }

    if let Err(error) = wait_for_unloaded(&normalized, STOP_TIMEOUT) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "LaunchAgent did not leave the GUI user domain after bootout; {error}; detail={}",
                stop_note.as_deref().unwrap_or("none")
            ),
        ));
    }
    let mut result = with_retained_paths(&normalized, || status(spec, observation))?;
    result.running = Some(false);
    result.stop_note = stop_note;
    Ok(result)
}

pub(super) async fn uninstall(
    spec: &Spec,
    observation: Option<&RuntimeObservation>,
) -> io::Result<Status> {
    uninstall_impl(spec, observation, None).await
}

pub(super) async fn uninstall_with<'a, F, Fut>(
    spec: &'a Spec,
    observation: Option<&RuntimeObservation>,
    request_graceful_stop: F,
) -> io::Result<Status>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = io::Result<()>> + 'a,
{
    uninstall_impl(spec, observation, Some(Box::pin(request_graceful_stop()))).await
}

async fn uninstall_impl<'a>(
    spec: &'a Spec,
    observation: Option<&RuntimeObservation>,
    request_graceful_stop: Option<Pin<Box<dyn Future<Output = io::Result<()>> + 'a>>>,
) -> io::Result<Status> {
    let before = status(spec, observation)?;
    if !before.installed {
        return Ok(before);
    }
    let stopped = stop_impl(spec, observation, request_graceful_stop).await?;
    let normalized = normalize_spec(spec)?;
    let contents = read_agent(&normalized)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "LaunchAgent plist disappeared before uninstall",
        )
    })?;
    if !has_expected_label(&contents) {
        return Err(permission_error(
            "refusing to remove a LaunchAgent plist with a different label",
        ));
    }
    with_retained_paths(&normalized, || fs::remove_file(&normalized.agent_path))?;
    let mut result = with_retained_paths(&normalized, || status(spec, observation))?;
    result.running = Some(false);
    result.forced_stop = stopped.forced_stop;
    result.stop_note = stopped.stop_note;
    Ok(result)
}

fn normalize_spec(spec: &Spec) -> io::Result<NormalizedSpec> {
    require_absolute(&spec.executable, "proxy executable")?;
    let executable = PathBuf::from(SHARED_EXECUTABLE);
    if spec.executable != executable {
        return Err(permission_error(
            "macOS background execution requires the package-owned shared executable path",
        ));
    }
    let (home, uid) = current_user_home()?;
    let security = RegistrationSecurity::open(&executable, &home, uid)?;
    let config_path = validate_user_file(&spec.config_path, "config")?;
    let launch_agents = home.join("Library/LaunchAgents");
    let logs = home.join("Library/Logs/ModelWarden");
    let agent_path = launch_agents.join(AGENT_FILENAME);
    ensure_safe_destination(&agent_path, uid)?;
    let log_path = logs.join("proxy.log");
    let error_log_path = logs.join("proxy-error.log");
    let domain = format!("gui/{uid}");
    let target = format!("{domain}/{AGENT_LABEL}");
    security.verify()?;
    Ok(NormalizedSpec {
        executable,
        config_path,
        uid,
        agent_path,
        log_path,
        error_log_path,
        domain,
        target,
        security: Some(security),
    })
}

fn ensure_agent_directories(spec: &mut NormalizedSpec) -> io::Result<()> {
    spec.security
        .as_mut()
        .ok_or_else(|| permission_error("LaunchAgent operation has no retained path authority"))?
        .ensure_directories()
}

fn current_user_home() -> io::Result<(PathBuf, u32)> {
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        return Err(permission_error(
            "per-user LaunchAgent registration must run as the signed-in user, not root",
        ));
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "current-user HOME is unavailable")
    })?;
    require_absolute(&home, "current-user home")?;
    Ok((home, uid))
}

fn validate_user_file(path: &Path, label: &str) -> io::Result<PathBuf> {
    require_absolute(path, label)?;
    let protected = mw_core::sensitive_file::open_protected_file(
        path,
        mw_core::sensitive_file::ProtectedFileAccess::ReadOnly,
    )?;
    let canonical = fs::canonicalize(path)?;
    if canonical != protected.identity().final_path() {
        return Err(permission_error(&format!(
            "{label} final path changed during owner validation"
        )));
    }
    Ok(canonical)
}

fn ensure_safe_destination(path: &Path, uid: u32) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.uid() != uid
                || metadata.mode() & 0o077 != 0
            {
                return Err(permission_error(
                    "existing LaunchAgent plist must be a private regular file owned by the current user",
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    Ok(())
}

fn read_agent(spec: &NormalizedSpec) -> io::Result<Option<Vec<u8>>> {
    with_retained_paths(spec, || {
        ensure_safe_destination(&spec.agent_path, spec.uid)?;
        let file = match mw_core::sensitive_file::open_protected_file(
            &spec.agent_path,
            mw_core::sensitive_file::ProtectedFileAccess::ReadOnly,
        ) {
            Ok(file) => file.into_file(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut contents = Vec::new();
        file.take(64 * 1024).read_to_end(&mut contents)?;
        if contents.len() >= 64 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "LaunchAgent plist exceeds its size limit",
            ));
        }
        Ok(Some(contents))
    })
}

fn plist(spec: &NormalizedSpec) -> io::Result<String> {
    let executable = path_text(&spec.executable, "proxy executable")?;
    if executable != SHARED_EXECUTABLE {
        return Err(permission_error(
            "LaunchAgent template is bound to the package-owned shared executable",
        ));
    }
    let config = reject_plist_control_chars(path_text(&spec.config_path, "config")?, "config")?;
    let log = reject_plist_control_chars(path_text(&spec.log_path, "log path")?, "log path")?;
    let error_log = reject_plist_control_chars(
        path_text(&spec.error_log_path, "error log path")?,
        "error log path",
    )?;
    reject_plist_control_chars(executable, "proxy executable")?;
    let mut rendered = LAUNCH_AGENT_TEMPLATE
        .lines()
        .map(str::trim)
        .collect::<String>();
    for (placeholder, value) in [
        ("__MODELWARDEN_CONFIG_PATH__", plist_escape(config)),
        ("__MODELWARDEN_STDOUT_PATH__", plist_escape(log)),
        ("__MODELWARDEN_STDERR_PATH__", plist_escape(error_log)),
    ] {
        if rendered.matches(placeholder).count() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "package-owned LaunchAgent template placeholders have drifted",
            ));
        }
        rendered = rendered.replacen(placeholder, &value, 1);
    }
    if rendered.contains("__MODELWARDEN_")
        || !rendered.contains(&format!(
            "<key>Label</key><string>{}</string>",
            plist_escape(AGENT_LABEL)
        ))
        || !rendered.contains(&format!("<string>{}</string>", plist_escape(executable)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "package-owned LaunchAgent template contract has drifted",
        ));
    }
    rendered.push('\n');
    Ok(rendered)
}

fn reject_plist_control_chars<'a>(text: &'a str, label: &str) -> io::Result<&'a str> {
    if text.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} contains control characters disallowed in plist XML"),
        ));
    }
    Ok(text)
}

fn plist_escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            '\t' => escaped.push_str("&#x9;"),
            '\n' => escaped.push_str("&#xA;"),
            '\r' => escaped.push_str("&#xD;"),
            character if (character as u32) < 0x20 => escaped.push('\u{FFFD}'),
            character => escaped.push(character),
        }
    }
    escaped
}

fn path_text<'a>(path: &'a Path, label: &str) -> io::Result<&'a str> {
    path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} must use Unicode for plist serialization"),
        )
    })
}

fn registration_path_drift(contents: &[u8], spec: &NormalizedSpec) -> (bool, bool) {
    let Ok(text) = std::str::from_utf8(contents) else {
        return (true, true);
    };
    if !has_expected_label(contents) {
        return (true, true);
    }
    let arguments = plist_array_strings(text).unwrap_or_default();
    let executable_drift = arguments
        .first()
        .is_none_or(|path| spec.executable.to_str() != Some(path.as_str()));
    let config_drift = arguments
        .iter()
        .position(|argument| argument == "--config")
        .and_then(|index| arguments.get(index + 1))
        .is_none_or(|path| same_canonical_path(Path::new(path), &spec.config_path) != Some(true));
    (config_drift, executable_drift)
}

fn plist_array_strings(text: &str) -> Option<Vec<String>> {
    let start = text.find("<key>ProgramArguments</key><array>")?
        + "<key>ProgramArguments</key><array>".len();
    let end = start + text[start..].find("</array>")?;
    let mut result = Vec::new();
    let mut remaining = &text[start..end];
    while let Some(found) = remaining.find("<string>") {
        remaining = &remaining[found + "<string>".len()..];
        let end = remaining.find("</string>")?;
        result.push(xml_unescape(&remaining[..end])?);
        remaining = &remaining[end + "</string>".len()..];
    }
    Some(result)
}

fn has_expected_label(contents: &[u8]) -> bool {
    std::str::from_utf8(contents).is_ok_and(|text| {
        text.contains(&format!(
            "<key>Label</key><string>{}</string>",
            plist_escape(AGENT_LABEL)
        ))
    })
}

fn xml_unescape(text: &str) -> Option<String> {
    let mut output = String::new();
    let mut remaining = text;
    while let Some(index) = remaining.find('&') {
        output.push_str(&remaining[..index]);
        let end = remaining[index..].find(';')? + index;
        match &remaining[index + 1..end] {
            "amp" => output.push('&'),
            "lt" => output.push('<'),
            "gt" => output.push('>'),
            "quot" => output.push('"'),
            "apos" => output.push('\''),
            _ => return None,
        }
        remaining = &remaining[end + 1..];
    }
    output.push_str(remaining);
    Some(output)
}

fn parse_launchd_running(stdout: &[u8]) -> Option<bool> {
    let text = String::from_utf8_lossy(stdout);
    let mut explicit_stopped = false;
    for line in text.lines() {
        let line = line.trim();
        if let Some(state) = line.strip_prefix("state = ") {
            let state = state.trim().to_ascii_lowercase();
            if state == "running" {
                return Some(true);
            }
            if matches!(
                state.as_str(),
                "not running" | "waiting" | "spawn scheduled" | "exited" | "stopped" | "inactive"
            ) {
                explicit_stopped = true;
            }
        } else if line.strip_prefix("pid = ").is_some_and(|pid| {
            pid.split_whitespace()
                .next()
                .and_then(|value| value.parse::<u32>().ok())
                .is_some_and(|pid| pid > 0)
        }) {
            return Some(true);
        }
    }
    if explicit_stopped { Some(false) } else { None }
}

fn launchd_running(spec: &NormalizedSpec) -> io::Result<Option<bool>> {
    match print_service(spec) {
        Ok(output) => Ok(parse_launchd_running(&output.stdout)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Some(false)),
        Err(error) => Err(error),
    }
}

fn is_loaded(spec: &NormalizedSpec) -> io::Result<bool> {
    match print_service(spec) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn print_service(spec: &NormalizedSpec) -> io::Result<CommandOutput> {
    let output = run_launchctl(spec, ["print", spec.target.as_str()])?;
    if output.status.success() {
        Ok(output)
    } else if service_missing(&output) {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "LaunchAgent is not bootstrapped",
        ))
    } else {
        Err(io::Error::other(
            output.failure_message("query current-user LaunchAgent state"),
        ))
    }
}

fn service_missing(output: &CommandOutput) -> bool {
    let detail = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout).to_ascii_lowercase(),
        String::from_utf8_lossy(&output.stderr).to_ascii_lowercase()
    );
    [
        "could not find service",
        "service not found",
        "no such process",
    ]
    .iter()
    .any(|needle| detail.contains(needle))
}

// Unlike the legacy status/stop query, Start must distinguish an unavailable
// launchctl executable from a successfully queried, absent service. Only an
// exact service/domain diagnostic authorizes bootstrap; unknown output refuses.
fn query_start_service(spec: &NormalizedSpec) -> io::Result<Option<Vec<u8>>> {
    let output = run_launchctl(spec, ["print", spec.target.as_str()])?;
    if output.status.success() {
        Ok(Some(output.stdout))
    } else if start::service_missing(
        output.status.code(),
        &output.stdout,
        &output.stderr,
        &spec.domain,
        &spec.target,
    ) {
        Ok(None)
    } else {
        Err(io::Error::other(output.failure_message(
            "query current-user LaunchAgent before start",
        )))
    }
}

fn wait_for_started(spec: &NormalizedSpec, timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(bytes) = query_start_service(spec)?
            && start::is_running(&bytes, &spec.target)?
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "LaunchAgent did not reach the requested running state before its deadline",
            ));
        }
        thread::sleep(POLL_INTERVAL);
    }
}

async fn wait_for_process_stopped(spec: &NormalizedSpec, timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if launchd_running(spec)? == Some(false) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "proxy remained running after its graceful stop request",
            ));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

fn wait_for_unloaded(spec: &NormalizedSpec, timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if !is_loaded(spec)? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "LaunchAgent remained registered after bootout",
            ));
        }
        thread::sleep(POLL_INTERVAL);
    }
}

fn run_launchctl<I, S>(spec: &NormalizedSpec, arguments: I) -> io::Result<CommandOutput>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    run_launchctl_with_timeout(spec, arguments, COMMAND_TIMEOUT)
}

fn run_launchctl_with_timeout<I, S>(
    spec: &NormalizedSpec,
    arguments: I,
    timeout: Duration,
) -> io::Result<CommandOutput>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    with_retained_paths(spec, || {
        command::run(arguments, timeout, MAX_COMMAND_OUTPUT)
    })
}

fn permission_error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_spec() -> NormalizedSpec {
        NormalizedSpec {
            executable: PathBuf::from(SHARED_EXECUTABLE),
            config_path: PathBuf::from(
                "/Users/Alice/Library/Application Support/modelwarden/config.xml",
            ),
            uid: 501,
            agent_path: PathBuf::from(
                "/Users/Alice/Library/LaunchAgents/ai.modelwarden.proxy.plist",
            ),
            log_path: PathBuf::from("/Users/Alice/Library/Logs/ModelWarden/proxy.log"),
            error_log_path: PathBuf::from("/Users/Alice/Library/Logs/ModelWarden/proxy-error.log"),
            domain: "gui/501".to_owned(),
            target: "gui/501/ai.modelwarden.proxy".to_owned(),
            security: None,
        }
    }

    #[test]
    fn plist_is_deterministic_uses_absolute_arguments_and_contains_no_environment_secrets() {
        let spec = fixture_spec();
        let first = plist(&spec).unwrap();
        assert_eq!(first, plist(&spec).unwrap());
        assert!(first.contains("<key>RunAtLoad</key><true/>"));
        assert!(first.contains("<key>ThrottleInterval</key><integer>15</integer>"));
        assert!(first.contains("/usr/local/libexec/modelwarden/mw-proxy"));
        assert!(first.contains(
            "<key>ProgramArguments</key><array><string>/usr/local/libexec/modelwarden/mw-proxy</string><string>background</string><string>run</string><string>--init</string><string>--config</string>"
        ));
        assert!(first.contains(
            "<string>/Users/Alice/Library/Application Support/modelwarden/config.xml</string>"
        ));
        assert!(!first.contains("<key>EnvironmentVariables</key>"));
        assert!(!first.contains("license_token"));
        let expected = LAUNCH_AGENT_TEMPLATE
            .lines()
            .map(str::trim)
            .collect::<String>()
            .replace(
                "__MODELWARDEN_CONFIG_PATH__",
                "/Users/Alice/Library/Application Support/modelwarden/config.xml",
            )
            .replace(
                "__MODELWARDEN_STDOUT_PATH__",
                "/Users/Alice/Library/Logs/ModelWarden/proxy.log",
            )
            .replace(
                "__MODELWARDEN_STDERR_PATH__",
                "/Users/Alice/Library/Logs/ModelWarden/proxy-error.log",
            )
            + "\n";
        assert_eq!(
            first, expected,
            "Rust registration must render the packaged template"
        );
    }

    #[test]
    fn plist_text_escapes_xml_metacharacters_without_interpreting_quotes() {
        assert_eq!(
            plist_escape("A&B <C> \"D\""),
            "A&amp;B &lt;C&gt; &quot;D&quot;"
        );
    }

    #[test]
    fn rendering_fixture_cannot_authorize_persistence_or_native_commands() {
        let called = std::cell::Cell::new(false);
        let error = with_retained_paths(&fixture_spec(), || {
            called.set(true);
            Ok(())
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(!called.get());
    }

    #[test]
    fn registration_comparison_reports_changed_executable_and_config() {
        let directory = tempfile::tempdir().unwrap();
        let mut spec = fixture_spec();
        spec.config_path = directory.path().join("config.xml");
        fs::write(&spec.config_path, b"{}").unwrap();
        let contents = plist(&spec).unwrap().replace("/mw-proxy", "/other-proxy");
        assert_eq!(
            registration_path_drift(contents.as_bytes(), &spec),
            (false, true)
        );
        let contents = plist(&spec).unwrap().replace("config.xml", "other.xml");
        assert_eq!(
            registration_path_drift(contents.as_bytes(), &spec),
            (true, false)
        );
    }

    #[test]
    fn plist_rejects_and_sanitizes_control_bytes() {
        let mut spec = fixture_spec();
        spec.config_path = PathBuf::from("/Users/Alice/bad\u{0001}config.json");
        let err = plist(&spec).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let escaped = plist_escape("a\tb\nc\rd\u{0001}e");
        assert_eq!(escaped, "a&#x9;b&#xA;c&#xD;d\u{FFFD}e");
        assert!(!escaped.bytes().any(|b| b < 0x20));
    }

    #[test]
    fn parse_launchd_running_returns_none_for_unparseable_output() {
        assert_eq!(parse_launchd_running(b"state = running\n"), Some(true));
        assert_eq!(parse_launchd_running(b"pid = 4242\n"), Some(true));
        assert_eq!(parse_launchd_running(b"state = not running\n"), Some(false));
        assert_eq!(parse_launchd_running(b"state = waiting\n"), Some(false));
        assert_eq!(parse_launchd_running(b""), None);
        assert_eq!(
            parse_launchd_running(b"unexpected launchctl format\n"),
            None
        );
    }
}
