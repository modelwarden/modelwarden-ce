//! The pinned client discovery path (plan `dashboard-auth-store.md`, Reviewer
//! #24059 option B, review #24047).
//!
//! The folder of `client.json` is also the folder of the owner-mode state:
//! the session-mode ledger, policy and key, the dashboard sessions file, the
//! judge's user memory and the plugins' unsigned `session-mode-local/`
//! notes. `proxy.client_discovery.path` in `config.json` could move it, and
//! an agent may be able to write `config.json`: after a restart the proxy
//! would read a folder the agent prepared, and the real folder would lose its
//! protection.
//!
//! So the path is pinned in a file beside the configuration, in the
//! always-on owner-mode set (writes blocked, reads allowed: it holds a path,
//! not a secret). The proxy's first start writes the configured path, so an
//! existing custom install keeps its folder, and reports the pinned path once.
//! Afterwards a different configured path is ignored and reported. Neither a
//! configuration edit nor the launch environment moves it (agents restart the
//! proxy; review #24063): the proxy ignores `MODELWARDEN_DISCOVERY_FILE`, which
//! stays the plugins' hint. The owner moves it with
//! `mw-proxy --move-discovery-pin <path> --config <config>` in their own
//! terminal, read at the next start; an evaluated tool call that runs that
//! command, or writes the pin file, is blocked.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};

/// Appended to the configuration file's name for the pin.
pub const PIN_SUFFIX: &str = ".discovery-pin.json";
const MAX_PIN_BYTES: usize = 8 * 1024;
const PIN_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PinDocument {
    version: u32,
    discovery_file: PathBuf,
}

/// The pin file of `config_path`: in its folder with symlinks resolved, named
/// after the file (the derivation the credential store uses).
pub fn pin_file(config_path: &Path) -> Option<PathBuf> {
    let parent = config_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = std::fs::canonicalize(parent).ok()?;
    let mut name = config_path.file_name()?.to_owned();
    name.push(PIN_SUFFIX);
    Some(parent.join(name))
}

fn is_valid_discovery_path(path: &Path) -> bool {
    path.is_absolute()
        && path.file_name().is_some()
        && !path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
}

/// Canonical parent directory of a discovery file (resolving symlinks when the
/// parent exists, or keeping the absolute path otherwise).
pub fn canonical_parent(discovery_file: &Path) -> Option<PathBuf> {
    let parent = discovery_file
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())?;
    if !parent.is_absolute() {
        return None;
    }
    Some(std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf()))
}

/// Canonical pinned discovery directory for `config_path`, if pinned or
/// resolved at startup in this process.
pub fn pinned_dir(config_path: &Path) -> Option<PathBuf> {
    let pin = pin_file(config_path)?;
    if let Some(started) = resolved()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&pin)
        .cloned()
    {
        return canonical_parent(&started);
    }
    read(&pin)
        .ok()
        .flatten()
        .and_then(|path| canonical_parent(&path))
}

/// Returns `true` only when `candidate_dir` resolves to the exact canonical
/// pinned discovery directory for `config_path` (R8-1).
pub fn pin_matches_dir(config_path: &Path, candidate_dir: &Path) -> bool {
    let Some(expected) = pinned_dir(config_path) else {
        return false;
    };
    if !candidate_dir.is_absolute()
        || candidate_dir
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return false;
    }
    let candidate =
        std::fs::canonicalize(candidate_dir).unwrap_or_else(|_| candidate_dir.to_path_buf());
    candidate == expected
}

/// What the pin says, read fresh. `Ok(None)` when there is no pin yet.
fn read(pin: &Path) -> Result<Option<PathBuf>, ()> {
    // No pin is decided by the file's own absence, before the protected read
    // (which also refuses a folder it can't prove private).
    if matches!(
        std::fs::symlink_metadata(pin),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(None);
    }
    match crate::sensitive_file::read_sensitive_file_sync(pin, MAX_PIN_BYTES) {
        Ok(bytes) => serde_json::from_slice::<PinDocument>(bytes.as_slice())
            .ok()
            .filter(|document| {
                document.version == PIN_VERSION && is_valid_discovery_path(&document.discovery_file)
            })
            .map(|document| Some(document.discovery_file))
            .ok_or(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

fn write(pin: &Path, discovery_file: &Path) -> Result<(), ()> {
    let document = PinDocument {
        version: PIN_VERSION,
        discovery_file: discovery_file.to_path_buf(),
    };
    let mut bytes = serde_json::to_vec_pretty(&document).map_err(|_| ())?;
    bytes.push(b'\n');
    crate::sensitive_file::write_protected_file_sync(pin, &bytes).map_err(|_| ())
}

/// What this process's startup resolved, per pin file: every later reader
/// gets exactly that, so a pin moved while running (or a pin write that
/// failed) never splits the proxy's folder from its registration.
fn resolved() -> &'static Mutex<BTreeMap<PathBuf, PathBuf>> {
    static RESOLVED: OnceLock<Mutex<BTreeMap<PathBuf, PathBuf>>> = OnceLock::new();
    RESOLVED.get_or_init(Mutex::default)
}

fn remember(pin: &Path, discovery_file: &Path) {
    resolved()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(pin.to_path_buf(), discovery_file.to_path_buf());
}

/// A relative path is taken against the process's working directory, as the
/// proxy reads it, so the pin always holds an absolute path.
fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// The discovery file every reader uses: what this process's startup
/// resolved for `config_path`; without a startup (in-memory states), the
/// pinned one when there is a pin, otherwise `configured`. A pin that can't
/// be read gives `fallback`, the default beside the configuration, never the
/// configured value.
pub fn effective(config_path: &Path, configured: PathBuf, fallback: PathBuf) -> PathBuf {
    let Some(pin) = pin_file(config_path) else {
        return configured;
    };
    if let Some(started) = resolved()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&pin)
    {
        return started.clone();
    }
    match read(&pin) {
        Ok(Some(pinned)) => pinned,
        Ok(None) => configured,
        Err(()) => fallback,
    }
}

/// The owner's move (`mw-proxy --move-discovery-pin`): pin `discovery_file`
/// (absolute) for `config_path`, read at the proxy's next start. Returns the
/// path it replaced, if any.
pub fn move_pin(config_path: &Path, discovery_file: &Path) -> Result<Option<PathBuf>, String> {
    if !is_valid_discovery_path(discovery_file) {
        return Err(
            "the discovery file must be an absolute path without parent-directory traversal".into(),
        );
    }
    let pin = pin_file(config_path)
        .ok_or("the configuration's folder can't be resolved, so there is no pin to move")?;
    let previous = read(&pin).ok().flatten();
    write(&pin, discovery_file).map_err(|()| format!("could not write {}", pin.display()))?;
    Ok(previous)
}

/// What the startup step did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinOutcome {
    /// No pin existed (the first start, or a pin the owner removed): the
    /// configured path is now pinned. Reported once, with the path.
    Pinned,
    /// The pin and the configuration agree.
    Kept,
    /// The configuration names another path; it was ignored.
    IgnoredInConfig,
    /// The pin can't be read or written; the default beside the
    /// configuration is used until the owner repairs it.
    Unavailable,
}

impl PinOutcome {
    /// A stable code for logs and alerts.
    pub fn code(self) -> &'static str {
        match self {
            Self::Pinned => "discovery_pinned",
            Self::Kept => "discovery_pin_kept",
            Self::IgnoredInConfig => "discovery_path_in_config_ignored",
            Self::Unavailable => "discovery_pin_unavailable",
        }
    }
}

/// The proxy's own startup, before anything uses the discovery folder.
/// `configured` is the configuration's discovery file, `fallback` the
/// default beside the configuration. Nothing from the environment counts.
pub fn resolve_at_startup(
    config_path: &Path,
    configured: &Path,
    fallback: &Path,
) -> (PathBuf, PinOutcome) {
    let Some(pin) = pin_file(config_path) else {
        return (fallback.to_path_buf(), PinOutcome::Unavailable);
    };
    let configured = absolute(configured);
    let fallback = absolute(fallback);
    let outcome = match read(&pin) {
        Ok(Some(pinned)) if pinned == configured => (pinned, PinOutcome::Kept),
        Ok(Some(pinned)) => (pinned, PinOutcome::IgnoredInConfig),
        Ok(None) if is_valid_discovery_path(&configured) => match write(&pin, &configured) {
            Ok(()) => (configured, PinOutcome::Pinned),
            Err(()) => (fallback, PinOutcome::Unavailable),
        },
        Ok(None) | Err(()) => (fallback, PinOutcome::Unavailable),
    };
    remember(&pin, &outcome.0);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::remove_dir(dir.path()).unwrap();
        crate::sensitive_file::create_private_directory(dir.path()).unwrap();
        let config = dir.path().join("config.json");
        let fallback = std::fs::canonicalize(dir.path())
            .unwrap()
            .join("client.json");
        (dir, config, fallback)
    }

    #[test]
    fn the_first_start_pins_the_configured_path_and_later_values_are_ignored() {
        let (_dir, config, fallback) = install();
        let custom = PathBuf::from("/var/tmp/mw-pin-example/custom/client.json");
        assert_eq!(
            resolve_at_startup(&config, &custom, &fallback),
            (custom.clone(), PinOutcome::Pinned)
        );
        assert_eq!(
            resolve_at_startup(&config, &custom, &fallback),
            (custom.clone(), PinOutcome::Kept)
        );
        let planted = PathBuf::from("/var/tmp/mw-pin-example/agent/client.json");
        assert_eq!(
            resolve_at_startup(&config, &planted, &fallback),
            (custom.clone(), PinOutcome::IgnoredInConfig)
        );
        assert_eq!(effective(&config, planted, fallback.clone()), custom);
    }

    #[test]
    fn the_owner_moves_the_pin_for_the_next_start() {
        let (_dir, config, fallback) = install();
        let first = PathBuf::from("/var/tmp/mw-pin-example/first/client.json");
        let moved = PathBuf::from("/var/tmp/mw-pin-example/moved/client.json");
        resolve_at_startup(&config, &first, &fallback);
        assert_eq!(move_pin(&config, &moved), Ok(Some(first.clone())));
        // The running process keeps what its startup resolved.
        assert_eq!(effective(&config, first.clone(), fallback.clone()), first);
        assert_eq!(
            resolve_at_startup(&config, &first, &fallback),
            (moved.clone(), PinOutcome::IgnoredInConfig)
        );
        assert_eq!(effective(&config, first, fallback), moved);
        assert!(move_pin(&config, Path::new("relative/client.json")).is_err());
    }

    #[test]
    fn every_reader_gets_what_the_startup_resolved() {
        let relative = PathBuf::from("relative-mw-pin-example/client.json");
        let (_dir, config, fallback) = install();
        let started = resolve_at_startup(&config, &relative, &fallback);
        assert_eq!(started, (absolute(&relative), PinOutcome::Pinned));
        assert_eq!(
            effective(&config, relative.clone(), fallback.clone()),
            started.0
        );
        // A relative configured path is compared absolute, so it is kept.
        assert_eq!(
            resolve_at_startup(&config, &relative, &fallback).1,
            PinOutcome::Kept
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let (dir, config, fallback) = install();
            let planted = PathBuf::from("/var/tmp/mw-pin-example/agent/client.json");
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
            let started = resolve_at_startup(&config, &planted, &fallback);
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(started, (fallback.clone(), PinOutcome::Unavailable));
            assert_eq!(effective(&config, planted, fallback.clone()), fallback);
        }
    }

    #[test]
    fn a_damaged_pin_uses_the_default_beside_the_configuration() {
        let (_dir, config, fallback) = install();
        let pin = pin_file(&config).unwrap();
        crate::sensitive_file::write_protected_file_sync(&pin, b"not json").unwrap();
        let planted = PathBuf::from("/var/tmp/mw-pin-example/agent/client.json");
        assert_eq!(
            resolve_at_startup(&config, &planted, &fallback),
            (fallback.clone(), PinOutcome::Unavailable)
        );
        assert_eq!(effective(&config, planted, fallback.clone()), fallback);
    }

    #[test]
    fn without_a_pin_the_configured_path_is_used() {
        let (_dir, config, fallback) = install();
        let configured = PathBuf::from("/var/tmp/mw-pin-example/x/client.json");
        assert_eq!(effective(&config, configured.clone(), fallback), configured);
    }

    #[test]
    fn pinned_dir_enforces_canonical_directory_and_rejects_traversal() {
        let (dir, config, fallback) = install();
        let canonical_root = std::fs::canonicalize(dir.path()).unwrap();
        let pinned_file = canonical_root.join("client.json");
        assert_eq!(
            resolve_at_startup(&config, &pinned_file, &fallback),
            (pinned_file.clone(), PinOutcome::Pinned)
        );
        assert_eq!(pinned_dir(&config), Some(canonical_root.clone()));
        assert!(pin_matches_dir(&config, &canonical_root));
        assert!(!pin_matches_dir(&config, &canonical_root.join("other")));
        assert!(!pin_matches_dir(&config, &canonical_root.join("sub/..")));
        assert!(move_pin(&config, &canonical_root.join("sub/../client.json")).is_err());

        let pin = pin_file(&config).unwrap();
        crate::sensitive_file::write_protected_file_sync(
            &pin,
            br#"{"version":1,"discovery_file":"/var/tmp/a/../b/client.json"}"#,
        )
        .unwrap();
        assert!(read(&pin).is_err());
    }
}
