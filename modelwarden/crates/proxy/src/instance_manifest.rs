//! Private per-user record of a running proxy instance, so a package upgrade
//! can stop it through its control pipe and restart it identically.
//!
//! The installer finds an instance by its control pipe, whose name carries
//! the config digest, so the record lives at
//! `<state_dir>\instances\<config_digest>.json`, not beside the config. It is
//! written atomically through the protected-file backend (private ACL, owner
//! checked again on every read) after the listener and the control pipe are
//! owned, and removed on graceful shutdown. A record left by a crash is
//! expected: the installer accepts it only when its PID and process creation
//! time match the live process.
//!
//! macOS uses `<config_digest>-<pid>.json`, since two hand-started instances
//! may share a config. Its identity is a microsecond process start time and
//! the executable vnode; Windows keeps the released v1 FILETIME encoding.
//!
//! The record holds typed serve options and paths only: never raw argv,
//! config contents, credentials or environment values. Environment variables
//! appear by NAME only, and only names this process actually depends on.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

pub const MANIFEST_VERSION: u8 = 1;
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const MAX_TEXT_BYTES: usize = 4096;
const MAX_ENV_NAMES: usize = 256;

/// Session-level names that serve mode consults, directly (`std::env::var`,
/// `var_os`, `config_paths::env_path`) or implicitly (reqwest system-proxy
/// discovery, native certificate paths). A set one makes the instance
/// `env_dependent`: an upgrade restart runs from the user's default logon
/// environment and could not reproduce it. Names a config
/// `SecretReference::Environment` adds are found at runtime instead.
/// `env_reads_match_the_pinned_lists` keeps this list equal to the source.
pub const SESSION_ENV_NAMES: &[&str] = &[
    "ALL_PROXY",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "MODELWARDEN_OAUTH_STORE_DIR",
    "NO_PROXY",
    "RUST_LOG",
    "SSL_CERT_DIR",
    "SSL_CERT_FILE",
    "TZ",
    "all_proxy",
    "http_proxy",
    "https_proxy",
    "no_proxy",
];

/// Names present in every logon environment, the restart task's included;
/// they never make an instance `env_dependent` (`WSL_DISTRO_NAME`: set by WSL
/// itself in every distribution's logon environment, never on Windows).
pub const BASELINE_ENV_NAMES: &[&str] = &[
    "APPDATA",
    "DBUS_SESSION_BUS_ADDRESS",
    "HOME",
    "LOCALAPPDATA",
    "PATH",
    "TMPDIR",
    "USERPROFILE",
    "WSL_DISTRO_NAME",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    // Read by zbus on Linux (the desktop cards' session-bus fallback when
    // DBUS_SESSION_BUS_ADDRESS is unset). Every systemd login session sets it,
    // so it is never a restart blocker.
    "XDG_RUNTIME_DIR",
];

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LaunchMode {
    /// A manually started `mw-proxy` (or `--config …`): the upgrade restarts it.
    Serve,
    /// The opt-in scheduled task's `background run`: the task hooks own it.
    BackgroundRun,
}

/// Why an upgrade must not restart an instance automatically. The installer
/// stops it, then names the exact command to start it again.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum RestartBlocker {
    /// The terminal UI needs the console it was started in (C5).
    Tui,
    /// `--init` creates a config; repeating it is not a restart.
    Init,
    /// A session-only environment name is set (C2).
    EnvDependent,
    /// The task hooks restore this instance, never the manual path.
    BackgroundRun,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServeOptions {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub tui: bool,
    pub init: bool,
}

/// Unix process identity captured while publishing. Optional on the shared v1
/// record so released Windows v1 records retain their exact wire shape.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UnixIdentity {
    pub start_time_us: u64,
    pub device: u64,
    pub inode: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InstanceManifest {
    pub manifest_version: u8,
    pub pid: u32,
    /// Windows FILETIME of the process creation; with `pid` it identifies
    /// the live process, so a stale record is never trusted.
    #[serde(default)]
    pub process_creation_filetime: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_identity: Option<UnixIdentity>,
    pub executable: String,
    pub config_path: String,
    pub config_digest: String,
    pub listen_addr: String,
    pub working_directory: String,
    pub launch_mode: LaunchMode,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub tui: bool,
    pub init: bool,
    pub env_names_set: Vec<String>,
    pub restart_blockers: Vec<RestartBlocker>,
}

/// Names of every `{"kind":"environment","name":…}` secret reference in the
/// serialized effective config, wherever it sits.
pub fn referenced_env_names(config: &Value) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut stack = vec![config];
    while let Some(value) = stack.pop() {
        match value {
            Value::Object(map) => {
                if map.len() == 2
                    && map.get("kind").and_then(Value::as_str) == Some("environment")
                    && let Some(name) = map.get("name").and_then(Value::as_str)
                {
                    names.insert(name.to_owned());
                }
                stack.extend(map.values());
            }
            Value::Array(items) => stack.extend(items),
            _ => {}
        }
    }
    names
}

/// The session names (pinned list plus config references) that are set now,
/// sorted and unique. Only presence is checked; no value is ever read here.
pub fn env_names_set(config: &Value, is_set: impl Fn(&str) -> bool) -> Vec<String> {
    let mut names: BTreeSet<String> = referenced_env_names(config);
    names.extend(SESSION_ENV_NAMES.iter().map(|name| (*name).to_owned()));
    names.into_iter().filter(|name| is_set(name)).collect()
}

pub fn restart_blockers(
    options: &ServeOptions,
    launch_mode: LaunchMode,
    env_names_set: &[String],
) -> Vec<RestartBlocker> {
    let mut blockers = Vec::new();
    if options.tui {
        blockers.push(RestartBlocker::Tui);
    }
    if options.init {
        blockers.push(RestartBlocker::Init);
    }
    if !env_names_set.is_empty() {
        blockers.push(RestartBlocker::EnvDependent);
    }
    if launch_mode == LaunchMode::BackgroundRun {
        blockers.push(RestartBlocker::BackgroundRun);
    }
    blockers.sort();
    blockers
}

/// macOS needs the per-user launch-session TMPDIR for private IPC. Record
/// its name for explicit environment forwarding, but its baseline presence
/// alone is not a session-secret restart blocker. Windows keeps its existing
/// blocker rules and wire semantics.
pub fn unix_restart_blockers(
    options: &ServeOptions,
    launch_mode: LaunchMode,
    env_names_set: &[String],
) -> Vec<RestartBlocker> {
    let session_names: Vec<String> = env_names_set
        .iter()
        .filter(|name| name.as_str() != "TMPDIR")
        .cloned()
        .collect();
    restart_blockers(options, launch_mode, &session_names)
}

fn valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

impl InstanceManifest {
    /// Strict structural checks shared by the writer and every reader.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.manifest_version != MANIFEST_VERSION {
            return Err("unsupported manifest version");
        }
        if self.pid == 0 {
            return Err("missing process identity");
        }
        match self.unix_identity {
            None if self.process_creation_filetime != 0 => {}
            Some(identity)
                if self.process_creation_filetime == 0
                    && identity.start_time_us != 0
                    && identity.inode != 0 => {}
            _ => return Err("missing or ambiguous process identity"),
        }
        if self.config_digest.len() != 64
            || !self
                .config_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err("config digest is not 64 lowercase hex digits");
        }
        for text in [
            &self.executable,
            &self.config_path,
            &self.listen_addr,
            &self.working_directory,
        ] {
            if text.is_empty() || text.len() > MAX_TEXT_BYTES || text.contains('\0') {
                return Err("empty, oversized or NUL-containing field");
            }
        }
        if self
            .host
            .as_ref()
            .is_some_and(|host| host.is_empty() || host.len() > 255)
        {
            return Err("invalid host option");
        }
        if self.env_names_set.len() > MAX_ENV_NAMES
            || !self.env_names_set.iter().all(|name| valid_env_name(name))
            || !self.env_names_set.windows(2).all(|pair| pair[0] < pair[1])
        {
            return Err("environment names are not sorted, unique and well formed");
        }
        let blocker_rule = if self.unix_identity.is_some() {
            unix_restart_blockers
        } else {
            restart_blockers
        };
        let expected = blocker_rule(
            &ServeOptions {
                host: self.host.clone(),
                port: self.port,
                tui: self.tui,
                init: self.init,
            },
            self.launch_mode,
            &self.env_names_set,
        );
        if self.restart_blockers != expected {
            return Err("restart blockers do not follow from the recorded facts");
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        self.validate()?;
        let mut bytes = serde_json::to_vec_pretty(self).map_err(|_| "manifest encoding failed")?;
        bytes.push(b'\n');
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err("manifest exceeds its size bound");
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.is_empty() || bytes.len() > MAX_MANIFEST_BYTES {
            return Err("manifest size out of bounds");
        }
        let manifest: Self = serde_json::from_slice(bytes).map_err(|_| "manifest is not valid")?;
        manifest.validate()?;
        Ok(manifest)
    }
}

#[cfg(target_os = "macos")]
#[path = "macos_instance_manifest.rs"]
mod macos_publish;
#[cfg(target_os = "macos")]
pub use macos_publish::{PublishedManifest, publish_current};

#[cfg(test)]
#[path = "instance_manifest_tests.rs"]
mod tests;
