//! Opt-in per-user background execution for macOS.
//!
//! The module owns only the native registration metadata. It never serializes
//! the proxy configuration, credentials, or environment values. Callers pass
//! the executable and config paths explicitly and provide a runtime
//! observation when they need to compare the image currently serving requests
//! with the executable now on disk.

use std::{io, path::PathBuf};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub(crate) fn check_package_paths(phase: crate::package_paths::PackagePathPhase) -> io::Result<()> {
    macos::check_package_paths(phase)
}
/// The exact files a per-user registration is allowed to execute and read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Spec {
    pub executable: PathBuf,
    pub config_path: PathBuf,
}

impl Spec {
    pub fn new(executable: PathBuf, config_path: PathBuf) -> Self {
        Self {
            executable,
            config_path,
        }
    }
}

/// Information a same-account runtime status transport can report to the
/// management command.
///
/// On macOS, launchd exposes process state but not the loaded image's
/// ModelWarden version or effective config path. The protected runtime sidecar
/// supplies this metadata only after launchd has established liveness; the
/// sidecar never substitutes for that manager result.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RuntimeObservation {
    pub running_version: Option<String>,
    pub config_path: Option<PathBuf>,
}

/// Structured readback for the per-user registration and running process.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct Status {
    /// A recognizable registration exists for the current account.
    pub installed: bool,
    /// `None` means the OS could not provide an unambiguous running state.
    pub running: Option<bool>,
    /// Version of the executable running this management command.
    pub version: String,
    /// Version observed from the authenticated running proxy, if available.
    pub running_version: Option<String>,
    /// `None` means no running-version observation was supplied.
    pub version_drift: Option<bool>,
    /// The registered or observed config path differs from the requested one.
    pub config_drift: bool,
    /// The registered executable differs from the requested executable.
    pub executable_drift: bool,
    /// The registration exists but differs from the pinned native contract.
    pub registration_drift: bool,
    /// A stop operation needed its forced-stop fallback.
    pub forced_stop: bool,
    /// A stop hook or OS fallback reported an issue worth surfacing.
    pub stop_note: Option<String>,
}

#[cfg(target_os = "macos")]
const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn install(spec: &Spec) -> io::Result<Status> {
    #[cfg(target_os = "macos")]
    {
        macos::install(spec)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = spec;
        Err(unsupported())
    }
}

pub fn start(spec: &Spec) -> io::Result<Status> {
    #[cfg(target_os = "macos")]
    {
        macos::start(spec)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = spec;
        Err(unsupported())
    }
}

pub fn status(spec: &Spec, observation: Option<&RuntimeObservation>) -> io::Result<Status> {
    #[cfg(target_os = "macos")]
    {
        macos::status(spec, observation)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (spec, observation);
        Err(unsupported())
    }
}

/// Gracefully stop the macOS LaunchAgent in the current GUI user domain.
/// `launchctl bootout` delivers SIGTERM to the proxy, whose existing shutdown
/// handler performs bounded HTTP drain and persistence.
#[cfg(target_os = "macos")]
pub async fn stop(spec: &Spec, observation: Option<&RuntimeObservation>) -> io::Result<Status> {
    macos::stop(spec, observation).await
}

/// Stop a macOS LaunchAgent after requesting a graceful stop through an
/// optional caller-provided private same-account runtime-control transport.
/// If no such transport exists, use [`stop`] and let launchd's SIGTERM reach
/// the proxy's existing bounded shutdown handler.
#[cfg(target_os = "macos")]
pub async fn stop_with<'a, F, Fut>(
    spec: &'a Spec,
    observation: Option<&RuntimeObservation>,
    request_graceful_stop: F,
) -> io::Result<Status>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = io::Result<()>> + 'a,
{
    macos::stop_with(spec, observation, request_graceful_stop).await
}

/// Uninstall the per-user LaunchAgent while retaining private config, state,
/// and log data.
#[cfg(target_os = "macos")]
pub async fn uninstall(
    spec: &Spec,
    observation: Option<&RuntimeObservation>,
) -> io::Result<Status> {
    macos::uninstall(spec, observation).await
}

/// Uninstall with an application-level same-account graceful stop hook.
/// Without a transport, [`uninstall`] uses launchd SIGTERM and keeps private
/// config/state/log data.
#[cfg(target_os = "macos")]
pub async fn uninstall_with<'a, F, Fut>(
    spec: &'a Spec,
    observation: Option<&RuntimeObservation>,
    request_graceful_stop: F,
) -> io::Result<Status>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = io::Result<()>> + 'a,
{
    macos::uninstall_with(spec, observation, request_graceful_stop).await
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn make_status(
    installed: bool,
    running: Option<bool>,
    config_drift: bool,
    executable_drift: bool,
    registration_drift: bool,
    observation: Option<&RuntimeObservation>,
    forced_stop: bool,
    stop_note: Option<String>,
) -> Status {
    let running_version = observation.and_then(|value| value.running_version.clone());
    let version_drift = running_version
        .as_ref()
        .map(|running| running != CURRENT_VERSION);
    Status {
        installed,
        running,
        version: CURRENT_VERSION.to_owned(),
        running_version,
        version_drift,
        config_drift,
        executable_drift,
        registration_drift,
        forced_stop,
        stop_note,
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "background registration is supported only on macOS",
    )
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn require_absolute(path: &std::path::Path, label: &str) -> io::Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
        || path.to_str().is_none()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} must be an absolute path without parent traversal and use Unicode"),
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn merge_observation(
    spec: &Spec,
    mut status: Status,
    observation: Option<&RuntimeObservation>,
) -> Status {
    if status.running != Some(true) {
        status.running_version = None;
        status.version_drift = None;
        return status;
    }
    if let Some(observed) = observation {
        if let Some(path) = observed.config_path.as_ref() {
            status.config_drift |= same_canonical_path(path, &spec.config_path) != Some(true);
        }
        status.running_version = observed.running_version.clone();
        status.version_drift = status
            .running_version
            .as_ref()
            .map(|version| version != CURRENT_VERSION);
    }
    status
}

#[cfg(target_os = "macos")]
pub(crate) fn same_canonical_path(left: &std::path::Path, right: &std::path::Path) -> Option<bool> {
    Some(std::fs::canonicalize(left).ok()? == std::fs::canonicalize(right).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_or_parent_traversal_paths_are_rejected() {
        assert!(require_absolute(std::path::Path::new("config.json"), "config").is_err());
        assert!(require_absolute(std::path::Path::new("/tmp/../secret"), "config").is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn status_reports_optional_version_drift_without_secrets() {
        let mut result = make_status(true, Some(true), false, false, false, None, false, None);
        assert_eq!(result.version, CURRENT_VERSION);
        assert_eq!(result.version_drift, None);
        result.running_version = Some("older-version".to_owned());
        result.version_drift = Some(result.running_version.as_deref() != Some(CURRENT_VERSION));
        assert_eq!(result.version_drift, Some(true));
        assert!(!format!("{result:?}").contains("license_token"));
    }
}
