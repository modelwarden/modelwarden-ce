use super::{
    RuntimeObservation, Spec, Status, make_status, merge_observation, require_absolute,
    same_canonical_path,
};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(10);
const STOP_TIMEOUT: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_millis(250);
const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug)]
struct NormalizedSpec {
    executable: PathBuf,
    config_path: PathBuf,
    unit_name: String,
    unit_path: PathBuf,
}

pub(super) fn install(spec: &Spec) -> io::Result<Status> {
    let normalized = normalize_spec(spec)?;
    ensure_systemd_user_dir(&normalized.unit_path)?;
    let expected = render_unit(&normalized)?;
    match read_unit(&normalized.unit_path)? {
        Some(current) if current == expected.as_bytes() => status(spec, None),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the current-user systemd service differs from the requested paths; uninstall it before reinstalling",
        )),
        None => {
            mw_core::sensitive_file::write_protected_file_sync(
                &normalized.unit_path,
                expected.as_bytes(),
            )
            .map_err(|error| error.into_parts().1)?;
            run_systemctl(&["--user", "daemon-reload"], SYSTEMCTL_TIMEOUT)?;
            run_systemctl(
                &["--user", "enable", &normalized.unit_name],
                SYSTEMCTL_TIMEOUT,
            )?;
            status(spec, None)
        }
    }
}

pub(super) fn start(spec: &Spec) -> io::Result<Status> {
    let normalized = normalize_spec(spec)?;
    let current = read_unit(&normalized.unit_path)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "background systemd user service is not installed; run background install first",
        )
    })?;
    if current != render_unit(&normalized)?.as_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "systemd user service paths have drifted; uninstall and install it again before start",
        ));
    }
    run_systemctl(
        &["--user", "start", &normalized.unit_name],
        SYSTEMCTL_TIMEOUT,
    )?;
    status(spec, None)
}

pub(super) fn status(spec: &Spec, observation: Option<&RuntimeObservation>) -> io::Result<Status> {
    let normalized = normalize_spec(spec)?;
    let existing = read_unit(&normalized.unit_path)?;
    let installed = existing.is_some();
    let expected = render_unit(&normalized)?;
    let unit_matches = existing
        .as_ref()
        .is_some_and(|bytes| bytes.as_slice() == expected.as_bytes());
    let (config_drift, executable_drift) = existing
        .as_ref()
        .map(|bytes| registration_path_drift(bytes, &normalized))
        .unwrap_or((false, false));
    let running = if installed {
        query_active_state(&normalized.unit_name)?
    } else {
        Some(false)
    };
    let result = make_status(
        installed,
        running,
        config_drift,
        executable_drift,
        installed && !unit_matches,
        observation,
        false,
        None,
    );
    Ok(merge_observation(spec, result, observation))
}

pub(super) async fn stop(
    spec: &Spec,
    observation: Option<&RuntimeObservation>,
) -> io::Result<Status> {
    let normalized = normalize_spec(spec)?;
    let mut stop_note = None;
    if read_unit(&normalized.unit_path)?.is_some()
        && let Err(error) = run_systemctl(&["--user", "stop", &normalized.unit_name], STOP_TIMEOUT)
    {
        stop_note = Some(format!("systemctl --user stop reported: {error}"));
    }
    wait_for_stopped(&normalized.unit_name, Duration::from_secs(10));
    let mut result = status(spec, observation)?;
    if let Some(note) = stop_note {
        result.stop_note = Some(note);
    }
    Ok(result)
}

pub(super) async fn uninstall(
    spec: &Spec,
    observation: Option<&RuntimeObservation>,
) -> io::Result<Status> {
    let normalized = normalize_spec(spec)?;
    let _ = stop(spec, observation).await;
    if read_unit(&normalized.unit_path)?.is_some() {
        let _ = run_systemctl(
            &["--user", "disable", &normalized.unit_name],
            SYSTEMCTL_TIMEOUT,
        );
        mw_core::sensitive_file::remove_protected_file(&normalized.unit_path)
            .map_err(|error| error.into_parts().1)?;
        let _ = run_systemctl(&["--user", "daemon-reload"], SYSTEMCTL_TIMEOUT);
    }
    status(spec, observation)
}

fn normalize_spec(spec: &Spec) -> io::Result<NormalizedSpec> {
    require_absolute(&spec.executable, "executable")?;
    require_absolute(&spec.config_path, "config")?;
    let unit_dir = systemd_user_dir()?;
    let digest = config_digest(&spec.config_path)?;
    let unit_name = format!("modelwarden-{digest}.service");
    let unit_path = unit_dir.join(&unit_name);
    Ok(NormalizedSpec {
        executable: spec.executable.clone(),
        config_path: spec.config_path.clone(),
        unit_name,
        unit_path,
    })
}

fn config_digest(config_path: &Path) -> io::Result<String> {
    let canonical = fs::canonicalize(config_path).unwrap_or_else(|_| config_path.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_os_str().as_bytes());
    Ok(format!("{:x}", hasher.finalize())
        .chars()
        .take(16)
        .collect())
}

fn systemd_user_dir() -> io::Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && let Some(raw) = xdg.to_str()
        && !raw.is_empty()
    {
        let path = PathBuf::from(raw);
        require_absolute(&path, "XDG_CONFIG_HOME")?;
        return Ok(path.join("systemd").join("user"));
    }
    let home = std::env::var_os("HOME")
        .and_then(|value| value.into_string().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "HOME or XDG_CONFIG_HOME must be set to install a systemd user unit",
            )
        })?;
    let home_path = PathBuf::from(home);
    require_absolute(&home_path, "HOME")?;
    Ok(home_path.join(".config").join("systemd").join("user"))
}

fn ensure_systemd_user_dir(unit_path: &Path) -> io::Result<()> {
    let Some(user_dir) = unit_path.parent() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "systemd unit path has no parent directory",
        ));
    };
    if let Ok(metadata) = fs::symlink_metadata(user_dir) {
        if metadata.is_dir() {
            return Ok(());
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "systemd user unit directory path exists and is not a directory",
        ));
    }
    mw_core::sensitive_file::create_private_directory_tree(user_dir)
}

fn read_unit(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match mw_core::sensitive_file::read_sensitive_file_sync(path, 64 * 1024) {
        Ok(bytes) => Ok(Some(bytes.as_slice().to_vec())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn systemd_escape_arg(value: &Path) -> io::Result<String> {
    let raw = value
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path must be Unicode"))?;
    if raw.chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "systemd service path contains control characters",
        ));
    }
    let mut escaped = String::with_capacity(raw.len() + 2);
    escaped.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '%' => escaped.push_str("%%"),
            '$' => escaped.push_str("$$"),
            _ => escaped.push(ch),
        }
    }
    escaped.push('"');
    Ok(escaped)
}

fn render_unit(spec: &NormalizedSpec) -> io::Result<String> {
    let exe = systemd_escape_arg(&spec.executable)?;
    let cfg = systemd_escape_arg(&spec.config_path)?;
    Ok(format!(
        "[Unit]\n\
Description=ModelWarden Local AI Safety Proxy ({CURRENT_VERSION})\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
UMask=0077\n\
RuntimeDirectory=modelwarden\n\
RuntimeDirectoryMode=0700\n\
ExecStart={exe} background run --config {cfg}\n\
TimeoutStopSec=45s\n\
Restart=on-failure\n\
RestartSec=5s\n\
\n\
[Install]\n\
WantedBy=default.target\n"
    ))
}

fn parse_exec_start(unit_text: &str) -> Option<(PathBuf, PathBuf)> {
    let line = unit_text
        .lines()
        .find_map(|line| line.strip_prefix("ExecStart="))?;
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '\\' && in_quotes {
            if let Some(next) = chars.next() {
                current.push(next);
            }
        } else if (ch == '%' || ch == '$') && chars.peek() == Some(&ch) {
            current.push(ch);
            let _ = chars.next();
        } else if ch.is_ascii_whitespace() && !in_quotes {
            if !current.is_empty() {
                parts.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }
    match parts.as_slice() {
        [exe, bg, run, flag, cfg] if bg == "background" && run == "run" && flag == "--config" => {
            Some((PathBuf::from(exe), PathBuf::from(cfg)))
        }
        _ => None,
    }
}

fn registration_path_drift(unit_bytes: &[u8], spec: &NormalizedSpec) -> (bool, bool) {
    let Ok(text) = std::str::from_utf8(unit_bytes) else {
        return (true, true);
    };
    let Some((exe, cfg)) = parse_exec_start(text) else {
        return (true, true);
    };
    (
        same_canonical_path(&cfg, &spec.config_path) != Some(true),
        same_canonical_path(&exe, &spec.executable) != Some(true),
    )
}

struct SystemctlOutput {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

fn run_systemctl_output(args: &[&str], timeout: Duration) -> io::Result<SystemctlOutput> {
    let mut child = Command::new("systemctl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            io::Error::new(error.kind(), format!("failed to launch systemctl: {error}"))
        })?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            let output = child.wait_with_output()?;
            return Ok(SystemctlOutput {
                status,
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            });
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("systemctl {} timed out", args.join(" ")),
            ));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn run_systemctl(args: &[&str], timeout: Duration) -> io::Result<String> {
    let output = run_systemctl_output(args, timeout)?;
    if output.status.success() {
        return Ok(output.stdout);
    }
    Err(io::Error::other(format!(
        "systemctl {} exited {}: {}",
        args.join(" "),
        output.status,
        output.stderr.trim()
    )))
}

fn parse_active_state(success: bool, stdout: &str, code: Option<i32>) -> Option<bool> {
    let state = stdout.trim().to_ascii_lowercase();
    match state.as_str() {
        "active" | "reloading" | "activating" => Some(true),
        "inactive" | "failed" => Some(false),
        "unknown" if code == Some(4) => Some(false),
        _ if success && state.is_empty() => Some(true),
        _ => None,
    }
}

fn query_active_state(unit_name: &str) -> io::Result<Option<bool>> {
    let output = run_systemctl_output(&["--user", "is-active", unit_name], SYSTEMCTL_TIMEOUT)?;
    Ok(parse_active_state(
        output.status.success(),
        &output.stdout,
        output.status.code(),
    ))
}

fn wait_for_stopped(unit_name: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if matches!(query_active_state(unit_name), Ok(Some(false))) {
            return;
        }
        thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_hardened_systemd_user_unit_and_parses_exec_start() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let exe_path = dir.path().join("mw-proxy");
        let cfg_path = dir.path().join("config$prod.json");
        mw_core::sensitive_file::write_sensitive_file_sync(&exe_path, b"exe").unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&cfg_path, b"{}").unwrap();
        let spec = NormalizedSpec {
            executable: fs::canonicalize(&exe_path).unwrap(),
            config_path: fs::canonicalize(&cfg_path).unwrap(),
            unit_name: "modelwarden-0123456789abcdef.service".into(),
            unit_path: dir.path().join("modelwarden-0123456789abcdef.service"),
        };
        let rendered = render_unit(&spec).unwrap();
        assert!(rendered.contains("UMask=0077"));
        assert!(rendered.contains("RuntimeDirectory=modelwarden"));
        assert!(rendered.contains("RuntimeDirectoryMode=0700"));
        assert!(rendered.contains("TimeoutStopSec=45s"));
        let parsed = parse_exec_start(&rendered).unwrap();
        assert_eq!(parsed.0, spec.executable);
        assert_eq!(parsed.1, spec.config_path);
        assert_eq!(
            registration_path_drift(rendered.as_bytes(), &spec),
            (false, false)
        );
    }

    #[test]
    fn distinct_configs_produce_isolated_systemd_unit_names() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let cfg_a = dir.path().join("a.json");
        let cfg_b = dir.path().join("b.json");
        assert_ne!(
            config_digest(&cfg_a).unwrap(),
            config_digest(&cfg_b).unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn ensure_systemd_user_dir_creates_0700_unit_dir_when_config_home_exists() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let xdg_config = root.path().join("dot-config");
        fs::create_dir(&xdg_config).unwrap();
        fs::set_permissions(&xdg_config, fs::Permissions::from_mode(0o755)).unwrap();

        let unit_dir = xdg_config.join("systemd").join("user");
        let unit_path = unit_dir.join("modelwarden-0123456789abcdef.service");
        ensure_systemd_user_dir(&unit_path)
            .expect("creates private systemd/user under existing ~/.config");

        let systemd_mode = fs::symlink_metadata(xdg_config.join("systemd"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let user_mode = fs::symlink_metadata(&unit_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(systemd_mode, 0o700);
        assert_eq!(user_mode, 0o700);

        mw_core::sensitive_file::write_protected_file_sync(&unit_path, b"[Unit]\n")
            .expect("write_protected_file_sync must accept newly created 0700 systemd/user");
    }

    #[cfg(unix)]
    #[test]
    fn ensure_systemd_user_dir_rejects_symlink_and_regular_file() {
        let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let target = root.path().join("real-target");
        fs::create_dir(&target).unwrap();
        let link = root.path().join("user-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = ensure_systemd_user_dir(&link.join("unit.service")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let file = root.path().join("user-file");
        fs::write(&file, b"not-a-dir").unwrap();
        let err = ensure_systemd_user_dir(&file.join("unit.service")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn parse_active_state_distinguishes_inactive_failed_and_unknown_errors() {
        assert_eq!(parse_active_state(true, "active\n", Some(0)), Some(true));
        assert_eq!(
            parse_active_state(false, "activating\n", Some(3)),
            Some(true)
        );
        assert_eq!(
            parse_active_state(false, "inactive\n", Some(3)),
            Some(false)
        );
        assert_eq!(parse_active_state(false, "failed\n", Some(3)), Some(false));
        assert_eq!(parse_active_state(false, "unknown\n", Some(4)), Some(false));
        // Unexpected exit code or empty error output must report unknown (None),
        // not falsely assert the service is stopped.
        assert_eq!(parse_active_state(false, "", Some(1)), None);
        assert_eq!(parse_active_state(false, "unknown\n", Some(1)), None);
        assert_eq!(parse_active_state(false, "deactivating\n", Some(3)), None);
    }
}
