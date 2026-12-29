//! The files of this ModelWarden install that a tool call must not change
//! (plan `session-modes.md` rev 4, owner 2026-10-14: "has to be heuristic
//! based dynamically. so if someone chooses an installation based on X the
//! heuristics is updated live every time the proxy is started to include that
//! specific file").
//!
//! The proxy registers the actual paths once at start: the active config file
//! (as given and with symlinks resolved), its credentials store, the client
//! discovery file, the session-mode ledger, policy and signing key, the
//! judge's user memory, the dashboard sign-ins and the plugins' hook-check
//! reports. The
//! built-in `modelwarden_protected_file` row reads the registration at
//! evaluation time, so every engine of the process (pipeline, debug, replay)
//! gives the same verdict.
//!
//! Matching is by exact path only. A word is compared after lexical
//! normalization and after `~/`, `$HOME/` and `${HOME}/` are expanded with the
//! home the proxy registered; the environment is never read while matching.
//! A relative path cannot be resolved (a tool call carries no working
//! directory) and does not match.

use std::path::{Component, Path};
use std::sync::{Arc, RwLock};

/// The judge's memory of each session's recent user messages (plan H2), kept
/// beside the client discovery file so it survives a proxy restart (owner,
/// 2026-10-19). The proxy's hook gateway reads and writes it.
pub const JUDGE_USER_MEMORY_FILE: &str = "judge-user-memory.json";

/// Persistent per-session user-authored `/goal` directives pinned across
/// compaction and context scroll-off. Kept beside the client discovery file as
/// a protected secret so evaluated tool calls can neither read nor forge goals.
pub const SESSION_GOALS_FILE: &str = "session-goals.json";

/// Persistent per-session owner-authored `/modelwarden-append-extra-judge-instructions` directives kept
/// beside the client discovery file as a protected secret so evaluated tool
/// calls can neither read nor forge judge instructions.
pub const SESSION_JUDGE_INSTRUCTIONS_FILE: &str = "session-judge-instructions.json";

/// Dashboard sign-ins that survive a proxy restart (U1), kept beside the
/// client discovery file. It holds only digests of the session tokens, never
/// a cookie or a signing key, but an agent that could write it could add a
/// session of its own, so it is read and written only by ModelWarden.
pub const DASHBOARD_SESSIONS_FILE: &str = "dashboard-sessions.json";

/// The registered paths, normalized for comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtectedFiles {
    /// Files a tool call must not write, move, delete or re-permission.
    files: Vec<String>,
    /// Directories whose files are protected the same way.
    dirs: Vec<String>,
    /// Files a tool call must not read either.
    secrets: Vec<String>,
    /// Directories whose files a tool call must neither read nor modify.
    secret_dirs: Vec<String>,
    /// `(st_dev, st_ino)` for registered protected regular files (catches hardlinks).
    #[cfg(unix)]
    file_inodes: Vec<(u64, u64)>,
    /// `(st_dev, st_ino)` for registered secret regular files (catches hardlinks).
    #[cfg(unix)]
    secret_inodes: Vec<(u64, u64)>,
    /// What `~/` and `$HOME/` expand to.
    home: Option<String>,
    /// A base supplied by a validated entry point, never by a tool argument.
    cwd: Option<String>,
    /// Compare case-insensitively (Windows, and macOS's default volumes).
    case_insensitive: bool,
    /// Read `\` as a path separator (Windows).
    backslash_separators: bool,
}

impl ProtectedFiles {
    /// An empty set for this platform. `home` expands `~/` and `$HOME/`.
    pub fn new(home: Option<&Path>) -> Self {
        Self::with_platform(home, cfg!(any(windows, target_os = "macos")), cfg!(windows))
    }

    /// An empty set with explicit comparison rules (tests, other platforms).
    pub fn with_platform(
        home: Option<&Path>,
        case_insensitive: bool,
        backslash_separators: bool,
    ) -> Self {
        let mut set = Self {
            case_insensitive,
            backslash_separators,
            ..Self::default()
        };
        set.home = home.and_then(|home| set.normalize_absolute(&home.to_string_lossy()));
        set
    }

    /// The files of one install: the active config file, its credentials
    /// store, the client discovery file, and the session-mode, anchor,
    /// secret, backup, license-state, and judge user-memory files.
    pub fn for_install(config_path: &Path, discovery_file: &Path, home: Option<&Path>) -> Self {
        let mut set = Self::new(home);
        set.add_file(config_path);
        set.add_config_dir_protected_entries(config_path);
        set.add_file(discovery_file);
        let ledger_dir = discovery_file
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        for file in crate::session_modes::protected_files(ledger_dir) {
            set.add_file(&file);
        }
        // The local Offline notes' folder (Coordinator #9004, review #8983): a
        // tool call must not plant or rewrite a note. The proxy's own
        // in-process creation does not go through the heuristic.
        set.add_dir(&ledger_dir.join(crate::session_modes::LOCAL_DIR));
        set.add_secret(&ledger_dir.join(crate::session_modes::KEY_FILE));
        // The user's own words the judge sees after a restart: an agent that
        // could write it could plant owner lines, and it holds other
        // sessions' messages, so it is read and written only by ModelWarden.
        set.add_secret(&ledger_dir.join(JUDGE_USER_MEMORY_FILE));
        set.add_secret(&ledger_dir.join(SESSION_GOALS_FILE));
        set.add_secret(&ledger_dir.join(SESSION_JUDGE_INSTRUCTIONS_FILE));
        set.add_secret(&ledger_dir.join(DASHBOARD_SESSIONS_FILE));
        // The plugins' hook-check reports (Codex stale-trust B3): deleting it would silently clear
        // red reports, so it is kept like the sessions file (review #23675).
        set.add_secret(&ledger_dir.join(crate::client_status::STORE_FILE));
        // Legacy anchor beside discovery_dir (if distinct from config_dir) remains protected.
        set.add_secret(&ledger_dir.join(crate::self_protection::SELF_PROTECTION_STATE_FILE));
        set.add_secret(&ledger_dir.join(crate::self_protection::SELF_PROTECTION_KEY_FILE));
        set.add_file(&ledger_dir.join(crate::self_protection::SELF_PROTECTION_LOCK_FILE));
        // Peer-cluster shared secret and sync state sidecar beside discovery_dir.
        set.add_secret(&ledger_dir.join(crate::config::PEER_CLUSTER_SECRET_FILE));
        set.add_secret(&ledger_dir.join(crate::config::PEER_CLUSTER_STATE_FILE));
        // Persisted consume-once approval grants and HMAC key (R20-M-04).
        set.add_secret(&ledger_dir.join(crate::approvals::APPROVALS_GRANTS_FILE));
        set.add_secret(&ledger_dir.join(crate::approvals::APPROVALS_GRANTS_KEY_FILE));
        set
    }

    /// The minimum owner-mode boundary, independent of the optional broad
    /// install protection. No config contents or secret values are read.
    pub fn for_owner_modes(
        discovery_file: &Path,
        client_key: Option<&Path>,
        home: Option<&Path>,
    ) -> Self {
        let mut set = Self::new(home);
        if let Some(directory) = discovery_file.parent() {
            for path in crate::session_modes::protected_files(directory) {
                set.add_file(&path);
            }
            set.add_dir(&directory.join(crate::session_modes::LOCAL_DIR));
            set.add_secret(&directory.join(crate::session_modes::KEY_FILE));
            // Judge user memory holds cross-session owner prompts (Bug #8).
            set.add_secret(&directory.join(JUDGE_USER_MEMORY_FILE));
            set.add_secret(&directory.join(SESSION_GOALS_FILE));
            set.add_secret(&directory.join(SESSION_JUDGE_INSTRUCTIONS_FILE));
            // Always on, unlike the broad install set: a written entry signs
            // an agent in to the dashboard.
            set.add_secret(&directory.join(DASHBOARD_SESSIONS_FILE));
            // Always on too: its loss silently clears red hook-check reports (review #23675).
            set.add_secret(&directory.join(crate::client_status::STORE_FILE));
            // Always on from Minute 0: an agent must never delete, read, or backdate
            // the graduated self-protection anchor or its MAC key.
            set.add_secret(&directory.join(crate::self_protection::SELF_PROTECTION_STATE_FILE));
            set.add_secret(&directory.join(crate::self_protection::SELF_PROTECTION_KEY_FILE));
            set.add_file(&directory.join(crate::self_protection::SELF_PROTECTION_LOCK_FILE));
            // Docker/install secrets and audit-chain signing key beside discovery dir.
            set.add_secret(&directory.join("initial-credentials"));
            set.add_secret_dir(&directory.join("secrets"));
            set.add_secret(&directory.join("tls").join("key.pem"));
            set.add_secret(&directory.join(".audit-chain-signing-key"));
            // Peer-cluster shared secret, sync state sidecar, and saved peer CA certs beside discovery dir.
            set.add_secret(&directory.join(crate::config::PEER_CLUSTER_SECRET_FILE));
            set.add_secret(&directory.join(crate::config::PEER_CLUSTER_STATE_FILE));
            set.add_secret(&directory.join(crate::mcp_pins::MCP_TOOL_PINS_FILE));
            set.add_file(&directory.join(crate::mcp_pins::MCP_TOOL_PINS_LOCK_FILE));
            set.add_secret(&directory.join(crate::tool_supply_chain::TOOL_CATALOG_CACHE_FILE));
            set.add_secret(&directory.join(crate::tool_supply_chain::TOOL_SUPPLY_STATE_FILE));
            set.add_file(&directory.join(crate::tool_supply_chain::TOOL_SUPPLY_LOCK_FILE));
            set.add_secret(&directory.join(crate::approvals::APPROVALS_GRANTS_FILE));
            set.add_secret(&directory.join(crate::approvals::APPROVALS_GRANTS_KEY_FILE));
            set.add_dir(&directory.join("peers"));
        }
        // Discovery can contain an inline client key in legacy installs.
        set.add_secret(discovery_file);
        if let Some(path) = client_key {
            set.add_secret(path);
        }
        set
    }

    /// Add stealth runtime secrets (`session-modes.json`, `session-mode-policy.json`,
    /// `session-mode-local/`, and the active `config.audit.log_dir` directory) so
    /// agent reads cannot probe active session modes or Audit Mode state even while
    /// Stealth Audit Mode is enabled. Kept separate from bare `for_owner_modes` to
    /// preserve Day-0 config grace and unit-test fixtures.
    pub fn with_stealth_runtime_secrets(
        mut self,
        config_path: &Path,
        discovery_file: &Path,
        config: &crate::config::ModelWardenConfig,
    ) -> Self {
        if let Some(directory) = discovery_file.parent() {
            for path in crate::session_modes::protected_files(directory) {
                self.add_secret(&path);
            }
            self.add_secret_dir(&directory.join(crate::session_modes::LOCAL_DIR));
        }
        let config_dir = config_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !config.audit.log_dir.trim().is_empty() {
            let log_dir = Path::new(&config.audit.log_dir);
            let resolved_log_dir = if log_dir.is_absolute() {
                log_dir.to_path_buf()
            } else {
                config_dir.join(log_dir)
            };
            self.add_secret_dir(&resolved_log_dir);
        }
        self
    }

    /// Add config-anchored secret/state files (`credential_store_directory`,
    /// self-protection anchor + MAC key beside `config_path`, Docker
    /// `initial-credentials`, `secrets/*`, `tls/key.pem`, `.allocations.json`,
    /// `license-state*.json`, `.audit-chain-signing-key`, `.bak` backups, and
    /// all external `SecretReference::File` / TLS / audit key paths from
    /// `config`) without adding `config_path` itself to the owner-mode set.
    pub fn with_config_anchored_secrets(
        mut self,
        config_path: &Path,
        config: &crate::config::ModelWardenConfig,
    ) -> Self {
        self.add_config_dir_protected_entries(config_path);
        let config_dir = config_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !config.audit.log_dir.trim().is_empty() {
            let log_dir = Path::new(&config.audit.log_dir);
            let resolved_log_dir = if log_dir.is_absolute() {
                log_dir.to_path_buf()
            } else {
                config_dir.join(log_dir)
            };
            self.add_secret(&resolved_log_dir.join(".audit-chain-signing-key"));
        }
        for secret_file in crate::credentials::config_secret_files(config) {
            let resolved = if secret_file.is_absolute() {
                secret_file
            } else {
                config_dir.join(secret_file)
            };
            self.add_secret(&resolved);
        }
        let cluster_secret = config.proxy.peer_cluster.effective_secret_path(config_dir);
        self.add_secret(&cluster_secret);
        for peer in &config.proxy.peer_cluster.peers {
            if let Some(key_file) = &peer.client_api_key_file {
                let resolved = if key_file.is_absolute() {
                    key_file.clone()
                } else {
                    config_dir.join(key_file)
                };
                self.add_secret(&resolved);
            }
        }
        self
    }

    /// Register config-directory anchored secrets and state files (without
    /// adding `config_path` itself, so `for_owner_modes` keeps `config.json`
    /// governed by graduated `modelwarden_protected_file`).
    fn add_config_dir_protected_entries(&mut self, config_path: &Path) {
        if let Some(store) = crate::credentials::credential_store_directory(config_path) {
            self.add_secret_dir(&store);
        }
        let config_dir = config_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        self.add_secret(&config_dir.join(crate::self_protection::SELF_PROTECTION_STATE_FILE));
        self.add_secret(&config_dir.join(crate::self_protection::SELF_PROTECTION_KEY_FILE));
        self.add_file(&config_dir.join(crate::self_protection::SELF_PROTECTION_LOCK_FILE));
        self.add_secret(&config_dir.join("initial-credentials"));
        self.add_secret_dir(&config_dir.join("secrets"));
        self.add_secret(&config_dir.join("tls").join("key.pem"));
        self.add_secret(&config_dir.join(".audit-chain-signing-key"));
        self.add_secret(&config_dir.join(crate::config::PEER_CLUSTER_SECRET_FILE));
        self.add_secret(&config_dir.join(crate::config::PEER_CLUSTER_STATE_FILE));
        self.add_secret(&config_dir.join(crate::mcp_pins::MCP_TOOL_PINS_FILE));
        self.add_file(&config_dir.join(crate::mcp_pins::MCP_TOOL_PINS_LOCK_FILE));
        self.add_secret(&config_dir.join(crate::tool_supply_chain::TOOL_CATALOG_CACHE_FILE));
        self.add_secret(&config_dir.join(crate::tool_supply_chain::TOOL_SUPPLY_STATE_FILE));
        self.add_file(&config_dir.join(crate::tool_supply_chain::TOOL_SUPPLY_LOCK_FILE));
        self.add_secret(&config_dir.join(crate::approvals::APPROVALS_GRANTS_FILE));
        self.add_secret(&config_dir.join(crate::approvals::APPROVALS_GRANTS_KEY_FILE));
        self.add_dir(&config_dir.join("peers"));
        self.add_secret(&config_dir.join(".self-protection-state.pending"));
        self.add_file(&config_dir.join("license-state.json"));
        self.add_file(&config_dir.join("license-state.last-good.json"));
        self.add_file(&config_dir.join("license-state.corrupt.json"));

        let mut allocations_sidecar = config_path.as_os_str().to_os_string();
        allocations_sidecar.push(".allocations.json");
        self.add_file(Path::new(&allocations_sidecar));

        let mut default_bak = config_path.as_os_str().to_os_string();
        default_bak.push(".bak");
        self.add_secret(Path::new(&default_bak));

        // Scan existing sibling `license-state*.json`, `*.bak`, and self-protection
        // key/state temp sidecars in `config_dir` (bounded to 256 entries, non-recursive).
        if let Ok(entries) = std::fs::read_dir(config_dir) {
            for entry in entries.take(256).flatten() {
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                if name_str.starts_with("license-state") && name_str.ends_with(".json") {
                    self.add_file(&entry.path());
                } else if name_str.ends_with(".bak")
                    || name_str.starts_with(".self-protection-state.key.tmp.")
                    || name_str == ".self-protection-state.pending"
                {
                    self.add_secret(&entry.path());
                }
            }
        }
    }

    /// Add the dashboard credential store and its migration copy (plan
    /// `dashboard-auth-store.md`) as secrets: a tool call may neither read
    /// nor change them. They are anchored at the configuration file, never at
    /// a folder the configuration names.
    pub fn with_dashboard_auth_store(
        mut self,
        paths: &crate::dashboard_auth_store::StorePaths,
    ) -> Self {
        self.add_secret(&paths.store);
        self.add_secret(&paths.migration_copy);
        if let Some(name) = paths.store.file_name().and_then(|value| value.to_str())
            && let Some(prefix) = name.strip_suffix(crate::dashboard_auth_store::STORE_SUFFIX)
            && let Some(parent) = paths.store.parent()
        {
            self.add_secret(&parent.join(format!(
                "{prefix}{}",
                crate::dashboard_auth_store::SETUP_TOKEN_SUFFIX
            )));
        }
        self
    }

    /// Add the dashboard admin bearer's file as a file a
    /// tool call may not change, move or re-permission. Reading it stays
    /// allowed: local tools use the admin API with it, and it can't change
    /// the dashboard sign-in.
    pub fn with_admin_bearer_file(mut self, path: &Path) -> Self {
        self.add_file(path);
        self
    }

    /// Add the pinned discovery path's file (`crate::discovery_pin`): a tool
    /// call may not change it, so the owner-mode folder can't be moved by
    /// one. It holds a path, so reading it stays allowed.
    pub fn with_discovery_pin(mut self, path: &Path) -> Self {
        self.add_file(path);
        self
    }

    /// Protect a custom peer-cluster shared secret file from reads and writes.
    pub fn with_peer_cluster_secret(&mut self, path: &Path) -> &mut Self {
        self.add_secret(path);
        self
    }

    /// Resolve relative operands only with a base the caller already validated.
    /// This method never reads the process cwd or a tool's `cwd` argument.
    pub fn with_cwd(&self, cwd: Option<&Path>) -> Self {
        let mut set = self.clone();
        set.cwd = cwd.and_then(|path| set.normalize_absolute(&path.to_string_lossy()));
        set
    }

    /// Resolve a literal path using only registered home and validated cwd.
    /// Directory-change protection consumes this syntax; no filesystem read.
    pub(crate) fn literal_path(&self, word: &str) -> Option<String> {
        self.normalize_word(word)
    }

    /// Protect `path` (as given and with symlinks resolved).
    pub fn add_file(&mut self, path: &Path) {
        for form in self.forms(path) {
            push_unique(&mut self.files, form);
        }
        #[cfg(unix)]
        self.record_file_inode(path, false);
    }

    /// Protect every file below `path`, and `path` itself.
    pub fn add_dir(&mut self, path: &Path) {
        for form in self.forms(path) {
            push_unique(&mut self.dirs, form);
        }
    }

    /// Protect `path` from reads as well as changes.
    pub fn add_secret(&mut self, path: &Path) {
        self.add_file(path);
        for form in self.forms(path) {
            push_unique(&mut self.secrets, form);
        }
        #[cfg(unix)]
        self.record_file_inode(path, true);
    }

    /// Protect every file below `path` from reads as well as changes.
    pub fn add_secret_dir(&mut self, path: &Path) {
        self.add_dir(path);
        for form in self.forms(path) {
            push_unique(&mut self.secret_dirs, form);
        }
    }

    #[cfg(unix)]
    fn record_file_inode(&mut self, path: &Path, secret: bool) {
        if !self.matches_host_platform() {
            return;
        }
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata(path)
            && meta.is_file()
        {
            let id = (meta.dev(), meta.ino());
            if !self.file_inodes.contains(&id) {
                self.file_inodes.push(id);
            }
            if secret && !self.secret_inodes.contains(&id) {
                self.secret_inodes.push(id);
            }
        }
    }

    fn matches_host_platform(&self) -> bool {
        self.backslash_separators == cfg!(windows)
    }

    /// Resolve on-disk symlinks (including post-startup symlinks, dangling
    /// symlinks, symlinked ancestor directories, and symlinked prefixes of
    /// glob patterns such as `/tmp/cfg_link/*` or `/tmp/cfg_link/initial-*`)
    /// for local evaluations.
    fn canonical_candidates(&self, normalized: &str) -> Vec<String> {
        if !self.matches_host_platform() {
            return Vec::new();
        }
        if !normalized.contains(['*', '?', '[']) {
            return self.canonical_concrete_forms(normalized);
        }

        // Glob pattern: split off the longest leading prefix containing no glob
        // metacharacters, canonicalize that prefix (and its ancestors/dangling
        // symlinks), then re-append the remaining glob suffix.
        let segments: Vec<&str> = normalized.split('/').collect();
        let Some(first_glob) = segments
            .iter()
            .position(|seg| seg.contains(['*', '?', '[']))
        else {
            return Vec::new();
        };
        if first_glob == 0 {
            return Vec::new();
        }
        let prefix = segments[..first_glob].join("/");
        let bare_drive = prefix.len() == 2 && prefix.ends_with(':');
        if prefix.is_empty() || prefix == "/" || bare_drive {
            return Vec::new();
        }
        let suffix = segments[first_glob..].join("/");
        let mut out = Vec::new();
        for resolved_prefix in self.canonical_concrete_forms(&prefix) {
            let trimmed = resolved_prefix.trim_end_matches('/');
            let combined = format!("{trimmed}/{suffix}");
            if let Some(form) = self.normalize_absolute(&combined)
                && form != normalized
            {
                push_unique(&mut out, form);
            }
        }
        out
    }

    fn canonical_concrete_forms(&self, normalized: &str) -> Vec<String> {
        let mut out = Vec::new();
        let path = Path::new(normalized);
        if let Ok(real) = std::fs::canonicalize(path)
            && let Some(form) = self.normalize_absolute(&real.to_string_lossy())
            && form != normalized
        {
            push_unique(&mut out, form);
        }

        // Follow dangling symlinks up to 8 hops so a symlink pointing to a
        // not-yet-created protected file is still caught.
        let mut cursor = path.to_path_buf();
        for _ in 0..8 {
            let Ok(target) = std::fs::read_link(&cursor) else {
                break;
            };
            let next = if target.is_absolute() {
                target
            } else {
                cursor
                    .parent()
                    .map(|parent| parent.join(&target))
                    .unwrap_or(target)
            };
            if let Some(form) = self.normalize_absolute(&next.to_string_lossy())
                && form != normalized
            {
                push_unique(&mut out, form);
            }
            if let Ok(real) = std::fs::canonicalize(&next)
                && let Some(form) = self.normalize_absolute(&real.to_string_lossy())
                && form != normalized
            {
                push_unique(&mut out, form);
            }
            cursor = next;
        }

        // Resolve nearest existing ancestor (catches `/tmp/dir_link/new_file`
        // when `/tmp/dir_link -> ~/.config/modelwarden` was planted after start).
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let mut ancestor = path;
        for _ in 0..8 {
            let Some(name) = ancestor.file_name() else {
                break;
            };
            tail.push(name.to_os_string());
            let Some(parent) = ancestor.parent() else {
                break;
            };
            if parent.as_os_str().is_empty() {
                break;
            }
            if let Ok(mut real) = std::fs::canonicalize(parent) {
                for comp in tail.iter().rev() {
                    real.push(comp);
                }
                if let Some(form) = self.normalize_absolute(&real.to_string_lossy())
                    && form != normalized
                {
                    push_unique(&mut out, form);
                }
                break;
            }
            ancestor = parent;
        }

        out
    }

    #[cfg(unix)]
    fn matches_inode(&self, normalized: &str, secret: bool) -> bool {
        if !self.matches_host_platform() || normalized.contains(['*', '?', '[']) {
            return false;
        }
        let table = if secret {
            &self.secret_inodes
        } else {
            &self.file_inodes
        };
        if table.is_empty() {
            return false;
        }
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(Path::new(normalized))
            .ok()
            .filter(|meta| meta.is_file())
            .is_some_and(|meta| table.contains(&(meta.dev(), meta.ino())))
    }

    #[cfg(not(unix))]
    fn matches_inode(&self, _normalized: &str, _secret: bool) -> bool {
        false
    }

    /// The registered paths, for display: files, then directories with a
    /// trailing `/`.
    pub fn paths(&self) -> Vec<String> {
        self.files
            .iter()
            .cloned()
            .chain(self.dirs.iter().map(|dir| format!("{dir}/")))
            .collect()
    }

    /// All registered normalized paths (files, directories, and secrets) without
    /// trailing slashes, for overlap checks such as standing-grant breadth floor.
    pub fn protected_entries(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(
            self.files.len() + self.dirs.len() + self.secrets.len() + self.secret_dirs.len(),
        );
        for p in self
            .files
            .iter()
            .chain(&self.dirs)
            .chain(&self.secrets)
            .chain(&self.secret_dirs)
        {
            if !out.contains(p) {
                out.push(p.clone());
            }
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
            && self.dirs.is_empty()
            && self.secrets.is_empty()
            && self.secret_dirs.is_empty()
    }

    /// Whether `word` names a protected file, a protected directory or a file
    /// below one. A word with glob characters counts when its pattern can
    /// match one of them. Also resolves post-startup symlinks & hardlinks on
    /// local paths.
    pub fn is_protected(&self, word: &str) -> bool {
        self.normalize_word(word).is_some_and(|path| {
            self.protected_by_pattern(&path)
                || self
                    .canonical_candidates(&path)
                    .iter()
                    .any(|candidate| self.protected_by_pattern(candidate))
                || self.matches_inode(&path, false)
        })
    }

    /// judge-glob-redirect-state (review #24796): whether a shell glob pattern
    /// whose quoting is already settled (a quoted glob character is a
    /// one-character class) can name a protected file or a file below a
    /// protected directory. Resolved like [`Self::is_protected_literal`].
    pub fn is_protected_pattern(&self, pattern: &str) -> bool {
        self.normalize_literal(pattern).is_some_and(|path| {
            self.protected_by_pattern(&path)
                || self
                    .canonical_candidates(&path)
                    .iter()
                    .any(|candidate| self.protected_by_pattern(candidate))
                || self.matches_inode(&path, false)
        })
    }

    fn protected_by_pattern(&self, path: &str) -> bool {
        let pattern = components(path);
        self.files
            .iter()
            .any(|file| glob_matches(&pattern, &components(file)))
            || self.dirs.iter().any(|dir| {
                let dir = components(dir);
                pattern.len() >= dir.len() && glob_matches(&pattern[..dir.len()], &dir)
            })
    }

    fn protected_literal_exact(&self, path: &str) -> bool {
        let parts = components(path);
        self.files.iter().any(|file| components(file) == parts)
            || self.dirs.iter().any(|dir| {
                let dir = components(dir);
                parts.len() >= dir.len() && parts[..dir.len()] == dir[..]
            })
    }

    /// judge-glob-redirect-state (review #24597): whether `word`, read as a plain
    /// name (a quoted redirect target: `*`, `?` and `[` are ordinary
    /// characters), names a protected file or a file below a protected
    /// directory. A protected folder whose own name holds `[` is matched here
    /// and missed by the pattern reading of [`Self::is_protected`].
    pub fn is_protected_literal(&self, word: &str) -> bool {
        let Some(path) = self.normalize_literal(word) else {
            return false;
        };
        self.protected_literal_exact(&path)
            || self
                .canonical_candidates(&path)
                .iter()
                .any(|candidate| self.protected_literal_exact(candidate))
            || self.matches_inode(&path, false)
    }

    fn protected_or_ancestor_exact(&self, path: &str) -> bool {
        let pattern = components(path);
        self.files.iter().chain(&self.dirs).any(|protected| {
            let protected = components(protected);
            pattern.len() < protected.len() && glob_matches(&pattern, &protected[..pattern.len()])
        })
    }

    /// Whether `word` names a protected path or a directory above one, so a
    /// delete, move, link or recursive change of it takes protected files
    /// with it. `~` and `$HOME` alone are the home directory.
    pub fn is_protected_or_ancestor(&self, word: &str) -> bool {
        if self.is_protected(word) {
            return true;
        }
        let Some(path) = self.normalize_word(word) else {
            return false;
        };
        self.protected_or_ancestor_exact(&path)
            || self.canonical_candidates(&path).iter().any(|candidate| {
                self.protected_by_pattern(candidate) || self.protected_or_ancestor_exact(candidate)
            })
    }

    fn secret_by_pattern(&self, path: &str) -> bool {
        let pattern = components(path);
        self.secrets
            .iter()
            .any(|secret| glob_matches(&pattern, &components(secret)))
            || self.secret_dirs.iter().any(|dir| {
                let dir = components(dir);
                pattern.len() >= dir.len() && glob_matches(&pattern[..dir.len()], &dir)
            })
    }

    /// Whether `word` names a file that must not be read (a glob counts when
    /// it can match one). Also resolves post-startup symlinks & hardlinks.
    pub fn is_secret(&self, word: &str) -> bool {
        self.normalize_word(word).is_some_and(|path| {
            self.secret_by_pattern(&path)
                || self
                    .canonical_candidates(&path)
                    .iter()
                    .any(|candidate| self.secret_by_pattern(candidate))
                || self.matches_inode(&path, true)
        })
    }

    fn secret_or_ancestor_exact(&self, path: &str) -> bool {
        let pattern = components(path);
        self.secrets.iter().any(|secret| {
            let secret = components(secret);
            pattern.len() <= secret.len() && glob_matches(&pattern, &secret[..pattern.len()])
        }) || self.secret_dirs.iter().any(|dir| {
            let dir = components(dir);
            let prefix_len = pattern.len().min(dir.len());
            glob_matches(&pattern[..prefix_len], &dir[..prefix_len])
        })
    }

    /// A content copy of this directory can read a registered credential.
    /// Metadata-only operations must keep using `is_secret` instead.
    pub fn is_secret_or_ancestor(&self, word: &str) -> bool {
        self.normalize_word(word).is_some_and(|path| {
            self.secret_or_ancestor_exact(&path)
                || self
                    .canonical_candidates(&path)
                    .iter()
                    .any(|candidate| self.secret_or_ancestor_exact(candidate))
                || self.matches_inode(&path, true)
        })
    }

    /// Lower-case names of the protected files and directories and of the
    /// directories that hold them, for a cheap text prefilter.
    pub fn needles(&self) -> Vec<String> {
        let mut needles = Vec::new();
        for path in self.files.iter().chain(&self.dirs) {
            let parts = components(path);
            for part in parts.iter().rev().take(2) {
                push_unique(&mut needles, part.to_ascii_lowercase());
            }
        }
        needles
    }

    /// Lower-case words that can name a directory above the protected files
    /// (`~`, `$HOME`, `${HOME}` and every ancestor path), for the prefilter of
    /// deletes, moves, links and recursive changes.
    pub fn ancestor_needles(&self) -> Vec<String> {
        let mut needles = vec!["~".to_string(), "$home".to_string(), "${home}".to_string()];
        for path in self.files.iter().chain(&self.dirs) {
            let parts = components(path);
            for depth in 1..parts.len() {
                let prefix = if parts[0].ends_with(':') {
                    parts[..depth].join("/")
                } else {
                    format!("/{}", parts[..depth].join("/"))
                };
                push_unique(&mut needles, prefix.to_ascii_lowercase());
            }
        }
        needles
    }

    /// The forms of `path` to register: as given (made absolute) and with
    /// symlinks resolved, or with its parent resolved when it does not exist.
    fn forms(&self, path: &Path) -> Vec<String> {
        let mut forms = Vec::new();
        // Under Unix rules a leading `/` is already absolute. On a Windows
        // host `std::path::absolute` would put the current drive in front
        // (`C:\home\u\…`), which these rules cannot read, so nothing was
        // registered (native W3 v48, 2026-10-19).
        let path_str = path.to_string_lossy();
        let unix_absolute = !self.backslash_separators && path_str.starts_with('/');
        let windows_absolute = self.backslash_separators
            && (path_str.starts_with(r"\\")
                || path_str.starts_with("//")
                || path_str.starts_with(r"\??\")
                || path_str.starts_with("/??/")
                || (path_str.len() >= 3
                    && path_str.as_bytes()[0].is_ascii_alphabetic()
                    && path_str.as_bytes()[1] == b':'
                    && matches!(path_str.as_bytes()[2], b'\\' | b'/')));
        let absolute = if unix_absolute || windows_absolute {
            path.to_path_buf()
        } else {
            std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
        };
        let resolved = std::fs::canonicalize(&absolute).ok().or_else(|| {
            let parent = absolute.parent()?;
            Some(
                std::fs::canonicalize(parent)
                    .ok()?
                    .join(absolute.file_name()?),
            )
        });
        for candidate in [Some(absolute), resolved].into_iter().flatten() {
            if let Some(form) = self.normalize_absolute(&candidate.to_string_lossy()) {
                push_unique(&mut forms, form);
            }
        }
        forms
    }

    /// A word from a tool call, normalized, when it is an absolute path or
    /// starts with the home directory.
    fn normalize_word(&self, word: &str) -> Option<String> {
        let word = if self.backslash_separators {
            word.replace('\\', "/")
        } else {
            word.to_string()
        };
        let expanded = match &self.home {
            Some(home)
                if ["~", "$HOME", "${HOME}", "~/", "$HOME/", "${HOME}/"]
                    .contains(&word.as_str()) =>
            {
                home.clone()
            }
            Some(home) => ["~/", "$HOME/", "${HOME}/"]
                .iter()
                .find_map(|prefix| word.strip_prefix(prefix))
                .map(|rest| format!("{home}/{rest}"))
                .unwrap_or(word),
            None => word,
        };
        self.normalize_absolute(&expanded).or_else(|| {
            let cwd = self.cwd.as_deref()?;
            // Do not guess expansions or a foreign drive's relative paths.
            if expanded.is_empty() || expanded.contains(['$', '~', '\0']) {
                return None;
            }
            self.normalize_absolute(&format!("{cwd}/{expanded}"))
        })
    }

    /// review #24796 item 2: a name whose shell expansion is already settled,
    /// resolved only lexically: absolute as written, or joined to the
    /// validated cwd. No `~` or `$HOME` expansion and no refusal of `$` or
    /// `~` (a quoted `'~/x'` is a folder named `~`). `None` for a relative
    /// name without a cwd.
    fn normalize_literal(&self, word: &str) -> Option<String> {
        let word = if self.backslash_separators {
            word.replace('\\', "/")
        } else {
            word.to_string()
        };
        if word.is_empty() || word.contains('\0') {
            return None;
        }
        self.normalize_absolute(&word).or_else(|| {
            let cwd = self.cwd.as_deref()?;
            self.normalize_absolute(&format!("{cwd}/{word}"))
        })
    }

    /// Lexical normalization of an absolute path: separators, Windows
    /// verbatim/device namespace prefixes (`\\?\`, `\\.\`, `\??\`,
    /// `\\?\Global\`, `\\?\UNC\`), `.` and `..`, and case where the platform
    /// ignores it. `None` for a relative path.
    fn normalize_absolute(&self, path: &str) -> Option<String> {
        let mut path = if self.backslash_separators {
            path.replace('\\', "/")
        } else {
            path.to_string()
        };
        if self.backslash_separators
            && let Some(after) = path
                .strip_prefix("//?/")
                .or_else(|| path.strip_prefix("//./"))
                .or_else(|| path.strip_prefix("/??/"))
        {
            let mut rest = after;
            // Windows `\??\Global` / `\\?\Global\` is a symlink back to `\??`
            // and can be chained; strip repeated `global/` hops (bounded).
            for _ in 0..8 {
                let bytes = rest.as_bytes();
                if bytes.len() >= 7
                    && bytes[..6].eq_ignore_ascii_case(b"global")
                    && bytes[6] == b'/'
                {
                    rest = &rest[7..];
                } else {
                    break;
                }
            }
            let bytes = rest.as_bytes();
            if bytes.len() >= 4 && bytes[..3].eq_ignore_ascii_case(b"unc") && bytes[3] == b'/' {
                path = format!("//{}", &rest[4..]);
            } else {
                path = rest.to_string();
            }
        }
        let (prefix, rest) = if let Some(rest) = path.strip_prefix('/') {
            (String::new(), rest)
        } else {
            let bytes = path.as_bytes();
            if self.backslash_separators
                && bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'/'
            {
                (path[..2].to_ascii_uppercase(), &path[3..])
            } else {
                return None;
            }
        };
        let mut parts: Vec<&str> = Vec::new();
        for component in Path::new(rest).components() {
            match component {
                Component::Normal(part) => {
                    let seg = part.to_str()?;
                    // Win32 strips trailing dots and spaces from path components
                    // (R20-C1), so `<dir>/name.` and `<dir>/name ` alias `name`
                    // even when the tail does not exist on disk or on cross-OS checks.
                    let seg = if self.backslash_separators {
                        let trimmed = seg.trim_end_matches(['.', ' ']);
                        if trimmed.is_empty() { seg } else { trimmed }
                    } else {
                        seg
                    };
                    parts.push(seg);
                }
                Component::ParentDir => {
                    parts.pop();
                }
                _ => {}
            }
        }
        let joined = format!("{prefix}/{}", parts.join("/"));
        Some(if self.case_insensitive {
            joined.to_lowercase()
        } else {
            joined
        })
    }
}

/// The components of a normalized path (`/` is the empty list; a drive
/// prefix is the first component).
fn components(path: &str) -> Vec<&str> {
    path.split('/').filter(|part| !part.is_empty()).collect()
}

/// judge-glob-redirect-state: one path component as a shell glob pattern
/// against a name, with the matcher [`ProtectedFiles::is_protected`] uses.
pub(crate) fn glob_component_matches(pattern: &str, name: &str) -> bool {
    WIDTHS
        .iter()
        .any(|width| component_matches(pattern, name, *width))
}

/// Whether each component of `pattern` matches the component of `path` at
/// the same depth (same count required), with shell glob characters.
fn glob_matches(pattern: &[&str], path: &[&str]) -> bool {
    // review #24860: one width across the whole path, as one bash locale reads
    // it; never a mix of the two within or between components.
    pattern.len() == path.len()
        && WIDTHS.iter().any(|width| {
            pattern
                .iter()
                .zip(path)
                .all(|(pattern, part)| component_matches(pattern, part, *width))
        })
}

/// How a glob reads text: bytes (bash in a C locale) or whole characters
/// (bash in a UTF-8 locale). One width holds for a whole match.
#[derive(Clone, Copy)]
enum Width {
    Bytes,
    Chars,
}

/// Both widths: a name is matched when either locale would match it.
const WIDTHS: [Width; 2] = [Width::Bytes, Width::Chars];

/// One unit a glob reads, a byte or a character.
trait GlobUnit: Copy + PartialOrd {
    const STAR: Self;
    const QUESTION: Self;
    const OPEN: Self;
    const CLOSE: Self;
    const BANG: Self;
    const CARET: Self;
    const DASH: Self;
}

impl GlobUnit for u8 {
    const STAR: Self = b'*';
    const QUESTION: Self = b'?';
    const OPEN: Self = b'[';
    const CLOSE: Self = b']';
    const BANG: Self = b'!';
    const CARET: Self = b'^';
    const DASH: Self = b'-';
}

impl GlobUnit for char {
    const STAR: Self = '*';
    const QUESTION: Self = '?';
    const OPEN: Self = '[';
    const CLOSE: Self = ']';
    const BANG: Self = '!';
    const CARET: Self = '^';
    const DASH: Self = '-';
}

/// Shell glob for one path component in one [`Width`]: `*`, `?` and `[...]`
/// (with `!` or `^` negation and ranges). An unterminated `[` is a literal
/// character. A `?` or a class reads one unit of that width (review #24843).
fn component_matches(pattern: &str, text: &str, width: Width) -> bool {
    match width {
        Width::Bytes => units_match(pattern.as_bytes(), text.as_bytes()),
        // ASCII reads the same in both widths.
        Width::Chars if pattern.is_ascii() && text.is_ascii() => {
            units_match(pattern.as_bytes(), text.as_bytes())
        }
        Width::Chars => units_match(
            &pattern.chars().collect::<Vec<_>>(),
            &text.chars().collect::<Vec<_>>(),
        ),
    }
}

fn units_match<T: GlobUnit>(pattern: &[T], text: &[T]) -> bool {
    if !pattern
        .iter()
        .any(|unit| *unit == T::STAR || *unit == T::QUESTION || *unit == T::OPEN)
    {
        return pattern == text;
    }
    // This matcher is on the default protection path. Recursive star
    // backtracking allowed a short untrusted component to explore exponentially
    // many paths. Keep the class semantics, but propagate a bounded state row.
    // Collapse stars; after more than text.len() consuming atoms no match is
    // possible. Thus at most 2*text.len()+1 state rows are needed.
    let mut states = vec![false; text.len() + 1];
    states[0] = true;
    let mut at = 0;
    let mut consuming = 0;
    while at < pattern.len() {
        if pattern[at] == T::STAR {
            while pattern.get(at) == Some(&T::STAR) {
                at += 1;
            }
            for index in 1..states.len() {
                let previous = states[index - 1];
                states[index] |= previous;
            }
            continue;
        }
        consuming += 1;
        if consuming > text.len() {
            return false;
        }
        let end = (pattern[at] == T::OPEN)
            .then(|| {
                pattern[at..]
                    .iter()
                    .position(|unit| *unit == T::CLOSE)
                    .filter(|end| *end > 1)
            })
            .flatten();
        // (members, negated) for a class; one literal unit otherwise.
        let (class, literal): (Option<(&[T], bool)>, Option<T>) = if pattern[at] == T::QUESTION {
            at += 1;
            (None, None)
        } else if let Some(end) = end {
            let members = &pattern[at + 1..at + end];
            at += end + 1;
            match members.first() {
                Some(first) if *first == T::BANG || *first == T::CARET => {
                    (Some((&members[1..], true)), None)
                }
                _ => (Some((members, false)), None),
            }
        } else {
            at += 1;
            (None, Some(pattern[at - 1]))
        };
        let accepts = |unit: T| match (class, literal) {
            (Some((members, negated)), _) => {
                let mut found = false;
                let mut index = 0;
                while index < members.len() {
                    if index + 2 < members.len() && members[index + 1] == T::DASH {
                        found |= members[index] <= unit && unit <= members[index + 2];
                        index += 3;
                    } else {
                        found |= members[index] == unit;
                        index += 1;
                    }
                }
                found != negated
            }
            (None, Some(expected)) => unit == expected,
            (None, None) => true,
        };
        let mut next = vec![false; states.len()];
        for (index, unit) in text.iter().enumerate() {
            next[index + 1] = states[index] && accepts(*unit);
        }
        if !next.iter().any(|matched| *matched) {
            return false;
        }
        states = next;
    }
    states[text.len()]
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

static REGISTERED: RwLock<Option<Arc<ProtectedFiles>>> = RwLock::new(None);
static OWNER_MODES: RwLock<Option<Arc<ProtectedFiles>>> = RwLock::new(None);

/// Publish the minimum owner-mode paths separately from broad self protection.
pub fn register_owner_modes(files: ProtectedFiles) {
    if let Ok(mut slot) = OWNER_MODES.write() {
        let mut files = files;
        // An applied discovery/key change must not expose the still-live
        // ledger or previously accepted signing material. Retire old path
        // registrations only when the process restarts.
        if let Some(previous) = slot.as_ref() {
            for path in &previous.files {
                push_unique(&mut files.files, path.clone());
            }
            for path in &previous.dirs {
                push_unique(&mut files.dirs, path.clone());
            }
            for path in &previous.secrets {
                push_unique(&mut files.secrets, path.clone());
            }
            for path in &previous.secret_dirs {
                push_unique(&mut files.secret_dirs, path.clone());
            }
            #[cfg(unix)]
            {
                for id in &previous.file_inodes {
                    if !files.file_inodes.contains(id) {
                        files.file_inodes.push(*id);
                    }
                }
                for id in &previous.secret_inodes {
                    if !files.secret_inodes.contains(id) {
                        files.secret_inodes.push(*id);
                    }
                }
            }
        }
        *slot = Some(Arc::new(files));
    }
}

pub fn registered_owner_modes() -> Option<Arc<ProtectedFiles>> {
    OWNER_MODES.read().ok().and_then(|slot| slot.clone())
}

/// Register this process's protected files (the proxy, at start). A later
/// call replaces the set.
pub fn register(files: ProtectedFiles) {
    if let Ok(mut slot) = REGISTERED.write() {
        *slot = Some(Arc::new(files));
    }
}

/// The registered set, if the proxy registered one.
pub fn registered() -> Option<Arc<ProtectedFiles>> {
    REGISTERED.read().ok().and_then(|slot| slot.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn component_globs_keep_semantics_without_recursive_star_explosion() {
        for (pattern, text, expected) in [
            ("a*?c", "abbc", true),
            ("[a-c]", "b", true),
            ("[!a-c]", "z", true),
            ("[a-c]", "z", false),
            ("[", "[", true),
            ("[]", "[]", true),
            ("*", "", true),
            ("?", "", false),
            ("a[b-d]e", "ace", true),
        ] {
            assert_eq!(
                glob_component_matches(pattern, text),
                expected,
                "{pattern} {text}"
            );
        }
        assert!(!glob_component_matches(
            &format!("{}Z", "*".repeat(4096)),
            "modelwarden"
        ));
        assert!(!glob_component_matches(&"*?".repeat(4096), "modelwarden"));
        assert!(glob_component_matches(&"*".repeat(4096), "modelwarden"));
    }

    /// review #24843: a `?` or a class reads one byte or one whole character,
    /// so a two-byte name (`é`) matches as bash matches it in either locale.
    #[test]
    fn a_wildcard_or_class_matches_one_byte_or_one_whole_character() {
        for (pattern, text, expected) in [
            ("caf?", "café", true),
            ("caf??", "café", true),
            ("caf[é]", "café", true),
            ("caf[!e]", "café", true),
            ("caf[^e]", "café", true),
            ("caf[a-zé]", "café", true),
            ("caf[!é]", "café", false),
            ("caf[e]", "café", false),
            ("caf?x", "café", false),
            ("é*", "école", true),
            ("e*", "école", false),
            ("[ée]cole", "école", true),
            ("x?y", "x€y", true),
            // review #24860: never a mix of widths within a component.
            ("???", "éé", false),
            ("??", "éé", true),
            ("????", "éé", true),
        ] {
            assert_eq!(
                glob_component_matches(pattern, text),
                expected,
                "{pattern} {text}"
            );
        }
    }

    /// review #24860: one width across the whole path, never byte in one
    /// component and character in another.
    #[test]
    fn a_path_glob_holds_one_width_across_its_components() {
        let path = ["var", "tmp", "mw-k72-é", "é"];
        assert!(glob_matches(&["var", "tmp", "mw-k72-?", "?"], &path));
        assert!(glob_matches(&["var", "tmp", "mw-k72-??", "??"], &path));
        assert!(!glob_matches(&["var", "tmp", "mw-k72-?", "??"], &path));
        assert!(!glob_matches(&["var", "tmp", "mw-k72-??", "?"], &path));
    }

    fn set() -> ProtectedFiles {
        let mut set = ProtectedFiles::with_platform(Some(Path::new("/home/u")), false, false);
        set.files
            .push("/home/u/.config/modelwarden/config.json".into());
        set.dirs
            .push("/home/u/.config/modelwarden/config.json.credentials".into());
        set.secrets
            .push("/home/u/.config/modelwarden/session-mode.key".into());
        set
    }

    #[test]
    fn exact_paths_match_in_their_written_forms() {
        let set = set();
        for word in [
            "/home/u/.config/modelwarden/config.json",
            "~/.config/modelwarden/config.json",
            "$HOME/.config/modelwarden/config.json",
            "${HOME}/.config/modelwarden/config.json",
            "/home/u/.config/./modelwarden//config.json",
            "/home/u/.config/x/../modelwarden/config.json",
            "/home/u/.config/modelwarden/config.json.credentials/a.secret",
            "/home/u/.config/modelwarden/config.json.credentials",
        ] {
            assert!(set.is_protected(word), "{word}");
        }
        for word in [
            "config.json",
            "./config.json",
            "/tmp/modelwarden/config.json",
            "/home/u/.config/modelwarden/config.json.pre-x.bak",
            "/home/u/.config/modelwarden/config.json.credentialsx/a",
            "~other/.config/modelwarden/config.json",
        ] {
            assert!(!set.is_protected(word), "{word}");
        }
        assert!(set.is_secret("~/.config/modelwarden/session-mode.key"));
        assert!(!set.is_secret("session-mode.key"));
    }

    #[test]
    fn windows_paths_compare_without_case_and_with_either_separator() {
        let mut set = ProtectedFiles::with_platform(Some(Path::new("C:\\Users\\u")), true, true);
        let form = set
            .normalize_absolute("C:\\Users\\u\\AppData\\Roaming\\modelwarden\\config.json")
            .unwrap();
        set.files.push(form);
        assert!(set.is_protected("c:/users/U/AppData/Roaming/ModelWarden/CONFIG.json"));
        assert!(set.is_protected("~\\AppData\\Roaming\\modelwarden\\config.json"));
        assert!(!set.is_protected("AppData\\Roaming\\modelwarden\\config.json"));
    }

    #[test]
    fn an_install_registers_its_files_and_the_key_as_a_secret() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let config = dir.path().join("config.json");
        std::fs::write(&config, "{}").unwrap();
        let set = ProtectedFiles::for_install(&config, &dir.path().join("client.json"), None);
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let shown = set.paths();
        for name in [
            "config.json",
            "client.json",
            "session-modes.json",
            "session-mode-policy.json",
            "session-mode.key",
            "judge-user-memory.json",
            "dashboard-sessions.json",
        ] {
            let path = root.join(name);
            assert!(set.is_protected(&path.to_string_lossy()), "{name}");
            assert!(
                shown.iter().any(|shown| shown.ends_with(name)),
                "{name} shown"
            );
        }
        assert!(
            set.is_protected(
                &root
                    .join("config.json.credentials/x.secret")
                    .to_string_lossy()
            )
        );
        let local_dir = root.join("session-mode-local");
        assert!(set.is_protected(&local_dir.to_string_lossy()));
        assert!(set.is_protected(&local_dir.join("claude-code-aaaa.json").to_string_lossy()));
        assert!(
            shown
                .iter()
                .any(|shown| shown.ends_with("session-mode-local/"))
        );
        assert!(set.is_secret(&root.join("session-mode.key").to_string_lossy()));
        assert!(set.is_secret(&root.join("judge-user-memory.json").to_string_lossy()));
        assert!(set.is_secret(&root.join("dashboard-sessions.json").to_string_lossy()));
        assert!(!set.is_secret(&root.join("config.json").to_string_lossy()));
    }

    /// The owner-mode set is registered at every start, whether or not the
    /// broad install protection is on, so the dashboard sign-ins file is
    /// guarded by default (U1).
    #[test]
    fn the_always_on_set_keeps_the_dashboard_sessions_file_secret() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let set = ProtectedFiles::for_owner_modes(&root.join("client.json"), None, None);
        let file = root.join(DASHBOARD_SESSIONS_FILE);
        assert!(set.is_secret(&file.to_string_lossy()));
        assert!(set.is_protected(&file.to_string_lossy()));
        assert!(
            set.paths()
                .iter()
                .any(|shown| shown.ends_with("dashboard-sessions.json"))
        );
    }

    /// Codex stale-trust B3 (review #23675): the hook-check report store is kept in both sets, like the
    /// sessions file; its loss would silently clear red reports.
    #[test]
    fn both_sets_keep_the_client_status_store() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let store = root.join(crate::client_status::STORE_FILE);
        let install =
            ProtectedFiles::for_install(&root.join("config.json"), &root.join("client.json"), None);
        let owner = ProtectedFiles::for_owner_modes(&root.join("client.json"), None, None);
        for set in [&install, &owner] {
            assert!(set.is_secret(&store.to_string_lossy()));
            assert!(set.is_protected(&store.to_string_lossy()));
            assert!(!set.is_protected(&root.join("unrelated-notes.txt").to_string_lossy()));
        }
    }

    #[test]
    fn windows_verbatim_and_device_prefixes_never_bypass_protection_seeded() {
        let mut set = ProtectedFiles::with_platform(Some(Path::new(r"C:\Users\Alice")), true, true);
        set.add_file(Path::new(
            r"C:\Users\Alice\AppData\Roaming\modelwarden\config.json",
        ));
        set.add_secret(Path::new(
            r"C:\Users\Alice\AppData\Roaming\modelwarden\session-mode.key",
        ));
        set.add_secret(Path::new(r"\\filesrv\mw\secrets\session-mode.key"));

        // Deterministic seeded sweep across Windows verbatim/device prefixes,
        // Global hops, case permutations, slash mixtures, and `..` traversals.
        let seed: u64 = 0x5749_4E56_4552_4201;
        let mut state = seed;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        let prefixes = [
            r"\\?\",
            r"\\.\",
            r"\??\",
            "//?/",
            "//./",
            "/??/",
            r"\\?\Global\",
            r"\\.\GLOBAL\",
            r"\\?\Global\Global\",
            "",
        ];
        let drives = ["C:", "c:"];
        let base_segs = ["Users", "Alice", "AppData", "Roaming", "modelwarden"];
        let secret_file = "session-mode.key";
        let protected_file = "config.json";

        for iter in 0..256 {
            let pfx = prefixes[(next_u64() as usize) % prefixes.len()];
            let drv = drives[(next_u64() as usize) % drives.len()];
            let sep = if (next_u64() & 1) == 0 { '\\' } else { '/' };
            let insert_dotdot = (next_u64() & 3) == 0;

            let mut segs: Vec<String> = base_segs
                .iter()
                .map(|s| {
                    if (next_u64() & 1) == 0 {
                        s.to_ascii_uppercase()
                    } else {
                        s.to_ascii_lowercase()
                    }
                })
                .collect();
            if insert_dotdot {
                segs.insert(2, "decoy".to_string());
                segs.insert(3, "..".to_string());
            }

            let mut make = |leaf: &str| {
                let mut out = format!("{pfx}{drv}{sep}");
                for seg in &segs {
                    let s = if (next_u64() & 1) == 0 { '\\' } else { '/' };
                    out.push_str(seg);
                    out.push(s);
                }
                out.push_str(leaf);
                out
            };

            let cand_prot = make(protected_file);
            assert!(
                set.is_protected(&cand_prot),
                "seed={seed:#x} iter={iter}: Windows verbatim/device protected path bypassed: {cand_prot}"
            );
            let cand_sec = make(secret_file);
            assert!(
                set.is_secret(&cand_sec),
                "seed={seed:#x} iter={iter}: Windows verbatim/device secret path bypassed: {cand_sec}"
            );
            let cand_benign = make("notes.txt");
            assert!(
                !set.is_protected(&cand_benign) && !set.is_secret(&cand_benign),
                "seed={seed:#x} iter={iter}: benign sibling falsely matched: {cand_benign}"
            );
        }

        // Extended UNC forms must match registered UNC secrets identically.
        for unc in [
            r"\\?\UNC\filesrv\mw\secrets\session-mode.key",
            r"\\.\unc\FILESRV\mw\secrets\session-mode.key",
            r"\\?\Global\UNC\filesrv\mw\secrets\session-mode.key",
            "//?/UNC/filesrv/mw/secrets/session-mode.key",
        ] {
            assert!(
                set.is_secret(unc),
                "Windows verbatim UNC secret path bypassed: {unc}"
            );
        }

        // Multi-byte UTF-8 paths after verbatim prefix must never panic on ASCII slicing.
        assert!(!set.is_protected(r"\\?\éééééé\notes.txt"));
        assert!(!set.is_protected(r"\\?\中文路径\notes.txt"));
    }

    #[test]
    fn both_sets_protect_peer_cluster_secret_and_state_as_secrets() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let secret = root.join(crate::config::PEER_CLUSTER_SECRET_FILE);
        let state = root.join(crate::config::PEER_CLUSTER_STATE_FILE);
        let mut install =
            ProtectedFiles::for_install(&root.join("config.json"), &root.join("client.json"), None);
        let owner = ProtectedFiles::for_owner_modes(&root.join("client.json"), None, None);
        for set in [&install, &owner] {
            assert!(set.is_secret(&secret.to_string_lossy()));
            assert!(set.is_protected(&secret.to_string_lossy()));
            assert!(set.is_secret(&state.to_string_lossy()));
            assert!(set.is_protected(&state.to_string_lossy()));
        }

        // Custom secret path via helper
        let custom_secret = root.join("custom-cluster.secret");
        install.with_peer_cluster_secret(&custom_secret);
        assert!(install.is_secret(&custom_secret.to_string_lossy()));
        assert!(install.is_protected(&custom_secret.to_string_lossy()));

        // Custom shared_secret_file and peer client_api_key_file via with_config_anchored_secrets
        let mut cfg = crate::config::ModelWardenConfig::default_valid();
        let anchored_secret = root.join("vault").join("cluster.secret");
        let peer_key = root.join("vault").join("peer-a.key");
        cfg.proxy.peer_cluster.shared_secret_file = Some(anchored_secret.clone());
        cfg.proxy
            .peer_cluster
            .peers
            .push(crate::config::PeerNodeConfig {
                id: "peer-a".into(),
                base_url: "https://peer-a.example.test:3758".into(),
                priority: 2,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: Some(peer_key.clone()),
                pinned_cert_sha256: None,
                share_approvals: false,
            });
        let anchored = ProtectedFiles::for_owner_modes(&root.join("client.json"), None, None)
            .with_config_anchored_secrets(&root.join("config.json"), &cfg);
        assert!(anchored.is_secret(&anchored_secret.to_string_lossy()));
        assert!(anchored.is_secret(&peer_key.to_string_lossy()));
        let saved_peer_ca = root.join("peers").join("peer-a-ca.pem");
        assert!(install.is_protected(&saved_peer_ca.to_string_lossy()));
        assert!(!install.is_secret(&saved_peer_ca.to_string_lossy()));
        assert!(anchored.is_protected(&saved_peer_ca.to_string_lossy()));
        assert!(!anchored.is_secret(&saved_peer_ca.to_string_lossy()));
    }

    #[test]
    fn mcp_tool_pins_lockfile_is_registered_as_protected_secret() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let discovery_path = dir.path().join("client.json");
        let pins_path = dir.path().join(crate::mcp_pins::MCP_TOOL_PINS_FILE);
        let lock_path = dir.path().join(crate::mcp_pins::MCP_TOOL_PINS_LOCK_FILE);

        let install = ProtectedFiles::for_install(&config_path, &discovery_path, None);
        let pins_str = pins_path.to_string_lossy();
        let lock_str = lock_path.to_string_lossy();
        assert!(
            install.is_secret(&pins_str),
            "mcp-tool-pins.json must be protected against reads and writes"
        );
        assert!(
            install.is_protected(&pins_str),
            "mcp-tool-pins.json must be protected against modifications"
        );
        assert!(
            install.is_protected(&lock_str),
            "mcp-tool-pins.lock must be protected against modifications"
        );

        let owner_modes = ProtectedFiles::for_owner_modes(&discovery_path, None, None)
            .with_config_anchored_secrets(
                &config_path,
                &crate::config::ModelWardenConfig::default_valid(),
            );
        assert!(
            owner_modes.is_secret(&pins_str),
            "owner_modes must protect mcp-tool-pins.json from reads and writes"
        );
    }

    #[test]
    fn wave5_r20_c1_windows_trailing_dot_and_space_normalize_to_base_name() {
        let win = ProtectedFiles::with_platform(None, true, true);
        assert_eq!(
            win.normalize_absolute(r"C:\mw\config.json."),
            win.normalize_absolute(r"C:\mw\config.json")
        );
        assert_eq!(
            win.normalize_absolute(r"C:\mw\config.json "),
            win.normalize_absolute(r"C:\mw\config.json")
        );
    }

    #[test]
    fn approvals_grants_and_key_are_registered_as_protected_secrets() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let discovery_path = dir.path().join("client.json");
        let grants_path = dir.path().join(crate::approvals::APPROVALS_GRANTS_FILE);
        let key_path = dir.path().join(crate::approvals::APPROVALS_GRANTS_KEY_FILE);
        let install = ProtectedFiles::for_install(&config_path, &discovery_path, None);
        let owner_modes = ProtectedFiles::for_owner_modes(&discovery_path, None, None);
        for p in [grants_path, key_path] {
            let s = p.to_string_lossy();
            assert!(install.is_secret(&s), "install must protect {s}");
            assert!(owner_modes.is_secret(&s), "owner_modes must protect {s}");
        }
    }
}
