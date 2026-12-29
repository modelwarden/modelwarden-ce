//! Session modes (plan `session-modes.md` rev 4; owner 2026-10-13/14): one
//! Claude Code or Codex session in **Audit** mode (the proxy's own
//! `audit_only`, for that session only), **Heuristics only** (the proxy's own
//! `heuristics_only`: hard rules still block, the judge is off; owner
//! 2026-10-19) or **Offline** mode (its plugin skips ModelWarden as if it
//! were not installed), each until an expiry the owner chose. The owner
//! switches a mode from inside the session; the plugin reports it to the
//! hook gateway, which keeps this ledger.
//!
//! The ledger (`session-modes.json`, owner-only) sits beside `client.json`,
//! where the plugins already look, so an Offline check needs no network
//! call. Offline entries carry an Ed25519 signature by the key in
//! `session-mode.key` (owner-only, never sent anywhere);
//! `session-mode-policy.json` publishes only the verifying key. A same-user
//! process with free file access could still mint an entry with that key:
//! the signature makes a plain file write insufficient, and the protected-
//! file rule makes reading the key a judged tool call.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

/// The ledger of active modes, beside `client.json`.
pub const LEDGER_FILE: &str = "session-modes.json";
/// What the plugins need to check an Offline entry: whether signatures are
/// required and the verifying key.
pub const POLICY_FILE: &str = "session-mode-policy.json";
/// The signing key (32 bytes, owner-only).
pub const KEY_FILE: &str = "session-mode.key";
/// The private folder (0700, owned) that holds one local Offline note per
/// session while `offline_when_unreachable` is on (Coordinator #9004). The
/// plugin writes a note only if this folder already exists.
pub const LOCAL_DIR: &str = "session-mode-local";
/// Most notes scanned at one start. Read only by [`scan_local_notes`], which is
/// unix-only (the note folder is opened through the descriptor walk).
#[cfg(unix)]
const LOCAL_NOTE_MAX_FILES: usize = 64;
/// Largest note read (the plugin caps a note at 4 KiB). Unix-only, like
/// [`LOCAL_NOTE_MAX_FILES`].
#[cfg(unix)]
const LOCAL_NOTE_MAX_BYTES: u64 = 4_096;
/// The session-mode files in `dir` that a tool call must not change: the
/// ledger, the policy and the signing key (`modelwarden_protected_file`).
pub fn protected_files(dir: &std::path::Path) -> [std::path::PathBuf; 3] {
    [
        dir.join(LEDGER_FILE),
        dir.join(POLICY_FILE),
        dir.join(KEY_FILE),
    ]
}

/// Longest mode the owner can set (`1_000` years = `365_000` days). Keeping
/// `expires_at` within 1,000 years ensures 4-digit RFC 3339 timestamps and
/// JS safe integer milliseconds everywhere while allowing arbitrary timetables
/// and `forever` grants.
pub const MAX_DURATION_SECS: u64 = 31_536_000_000;
/// Shortest mode (1 min), so a typo cannot set an instant expiry by accident.
pub const MIN_DURATION_SECS: u64 = 60;
/// The duration when the owner gives none (2 h).
pub const DEFAULT_DURATION_SECS: u64 = 7_200;
/// Harness labels, as the hook gateway names its clients.
pub const HARNESSES: &[&str] = &[
    "claude-code",
    "codex",
    "opencode",
    "pi",
    "pi-bolt",
    "zcode",
    "antigravity",
    "vibe",
    "hermes",
];
/// Harnesses whose plugin can read Offline grants. The OpenCode, pi, pi-bolt,
/// ZCode, Antigravity, Vibe, and Hermes plugins declare `plugin_offline: 1`
/// when switching Offline, so an older plugin never shows "Offline" on the
/// dashboard while still checking every call.
pub const OFFLINE_HARNESSES: &[&str] = &[
    "claude-code",
    "codex",
    "opencode",
    "pi",
    "pi-bolt",
    "zcode",
    "antigravity",
    "vibe",
    "hermes",
];
/// Reserved internal key for timed runtime global modes (`mw global audit` /
/// `mw global heuristics-only`), filtered out of per-session `list()` views.
pub const GLOBAL_HARNESS: &str = "__global__";
/// Reserved internal session id paired with [`GLOBAL_HARNESS`].
pub const GLOBAL_SESSION_ID: &str = "__all__";
/// Active modes kept at once; a new one beyond this is refused.
pub const MAX_ACTIVE: usize = 64;

const MESSAGE_PREFIX: &str = "mw-session-mode-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Audit,
    Offline,
    /// The proxy's `heuristics_only` for this session: hard heuristic rules
    /// still block, the judge is not consulted (owner 2026-10-19). Enforced
    /// by the proxy like Audit, so it needs no signature.
    #[serde(rename = "heuristics_only")]
    HeuristicsOnly,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Audit => "audit",
            Mode::Offline => "offline",
            Mode::HeuristicsOnly => "heuristics_only",
        }
    }

    /// The mode a plugin names: its id, or the command spelling with a
    /// hyphen (`heuristics-only`).
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "audit" => Some(Mode::Audit),
            "offline" => Some(Mode::Offline),
            "heuristics_only" | "heuristics-only" => Some(Mode::HeuristicsOnly),
            _ => None,
        }
    }
}

/// One session's active mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeEntry {
    pub harness: String,
    pub session_id: String,
    pub mode: Mode,
    /// Seconds since the Unix epoch.
    pub started_at: u64,
    /// Seconds since the Unix epoch; the mode ends at this time.
    pub expires_at: u64,
    pub grant_id: String,
    /// Where the switch came from (`user_prompt_expansion` for a Claude
    /// Code command, `user_prompt_submit` for a Codex line).
    pub origin: String,
    /// Lowercase hex Ed25519 signature over [`signed_message`]; Offline
    /// entries only, when signing is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl ModeEntry {
    pub fn is_active(&self, now: u64) -> bool {
        now < self.expires_at
    }
}

/// The exact bytes an Offline entry's signature covers. The plugins rebuild
/// this text from the entry's fields and verify it with the policy's key.
pub fn signed_message(entry: &ModeEntry) -> String {
    format!(
        "{MESSAGE_PREFIX}\n{}\n{}\n{}\n{}\n{}",
        entry.harness,
        entry.session_id,
        entry.mode.as_str(),
        entry.expires_at,
        entry.grant_id
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetError {
    UnknownHarness,
    /// Offline for a harness outside [`OFFLINE_HARNESSES`].
    OfflineUnsupported,
    InvalidSessionId,
    InvalidDuration,
    AtCapacity,
    /// Offline needs a signature, and no signing key could be created or read.
    SigningUnavailable,
    Persist(String),
}

impl std::fmt::Display for SetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SetError::UnknownHarness => write!(f, "unknown harness"),
            SetError::OfflineUnsupported => {
                write!(
                    f,
                    "this harness's ModelWarden plugin has no Offline mode yet"
                )
            }
            SetError::InvalidSessionId => write!(f, "session id must be a plain token"),
            SetError::InvalidDuration => write!(
                f,
                "duration must be between {MIN_DURATION_SECS} and {MAX_DURATION_SECS} seconds"
            ),
            SetError::AtCapacity => write!(f, "too many sessions have a mode; end one first"),
            SetError::SigningUnavailable => {
                write!(f, "the Offline signing key is unavailable")
            }
            SetError::Persist(error) => write!(f, "the mode ledger could not be written: {error}"),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct LedgerFile {
    version: u32,
    entries: Vec<ModeEntry>,
}

/// This proxy process, exactly as `client.json` records it (review #8702 R3).
/// The policy carries the same pair so a plugin can refuse a note written for
/// another instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instance {
    pub pid: u32,
    pub started_at: String,
}

/// One note a session left while ModelWarden was unreachable, read at `open`
/// so the proxy can audit it before a new instance voids it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalNote {
    pub harness: String,
    pub session_id: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub kind: String,
}

#[derive(Serialize)]
struct PolicyFile<'a> {
    version: u32,
    signed: bool,
    /// Lowercase hex of the 32-byte Ed25519 verifying key.
    public_key: &'a str,
    max_duration_secs: u64,
    /// The derived switch (never the raw opt-in): true only while every rule
    /// of the design holds. Off by default.
    offline_when_unreachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    instance: Option<Instance>,
}

#[derive(Default)]
struct PolicyState {
    instance: Option<Instance>,
    offline_when_unreachable: bool,
}

/// The ledger. `Default` is an in-memory ledger without files or a key
/// (tests and clients without a local configuration directory): Audit works,
/// Offline is refused because no plugin could read it.
#[derive(Default)]
pub struct SessionModes {
    dir: Option<PathBuf>,
    signing: Option<SigningKey>,
    signed: bool,
    entries: Mutex<BTreeMap<(String, String), ModeEntry>>,
    /// Lock-free mirror of `policy.offline_when_unreachable`, updated only after
    /// `publish_policy_locked` succeeds.
    offline_when_unreachable: AtomicBool,
    /// Serializes `instance` and `offline_when_unreachable` transitions with
    /// atomic disk publication and rollback on failure.
    policy: Mutex<PolicyState>,
    /// Whether this start registered the local note folder as protected.
    protected_folder_registered: AtomicBool,
    /// Notes read (and deleted) at `open`; the proxy audits them.
    orphan_notes: Mutex<Vec<LocalNote>>,
}

impl SessionModes {
    /// The ledger in `dir` (the directory of `client.json`): reads the key
    /// (creating it on first use), loads unexpired entries (verifying Ed25519
    /// signatures on reloaded `Offline` entries when `signed == true`) and
    /// republishes the policy. A corrupt ledger is quarantined (preserving
    /// evidence) rather than silently overwritten; an unreadable/unsafe ledger
    /// is left untouched and starts empty in memory. `signed` is whether
    /// Offline entries must carry a signature (on by default).
    pub fn open(dir: &Path, signed: bool, now: u64) -> Self {
        let signing = signing_key(dir).ok();
        let verifying = signing.as_ref().map(SigningKey::verifying_key);
        let mut entries = BTreeMap::new();
        let ledger_path = dir.join(LEDGER_FILE);
        let mut should_persist = true;
        match crate::sensitive_file::read_sensitive_file_sync(&ledger_path, 1 << 20) {
            Ok(bytes) => match serde_json::from_slice::<LedgerFile>(bytes.as_slice()) {
                Ok(ledger) if ledger.version == 1 => {
                    for entry in ledger.entries {
                        if !entry.is_active(now) || !valid_key(&entry.harness, &entry.session_id) {
                            continue;
                        }
                        if entry.mode == Mode::Offline
                            && !OFFLINE_HARNESSES.contains(&entry.harness.as_str())
                        {
                            tracing::warn!(
                                harness = %entry.harness,
                                "rejecting reloaded Offline session mode for unsupported harness"
                            );
                            continue;
                        }
                        if has_newline(&entry.harness)
                            || has_newline(&entry.session_id)
                            || has_newline(&entry.grant_id)
                            || has_newline(&entry.origin)
                        {
                            tracing::warn!(
                                harness = %entry.harness,
                                "rejecting reloaded session mode containing newline in signed or origin field"
                            );
                            continue;
                        }
                        if signed && !verify_entry_signature(&entry, verifying.as_ref()) {
                            tracing::warn!(
                                harness = %entry.harness,
                                mode = %entry.mode.as_str(),
                                "rejecting reloaded session mode with invalid or missing Ed25519 signature"
                            );
                            continue;
                        }
                        entries.insert((entry.harness.clone(), entry.session_id.clone()), entry);
                    }
                }
                Ok(_) | Err(_) => {
                    let quarantine = dir.join(format!(
                        "{LEDGER_FILE}.corrupt-{now}-{}",
                        uuid::Uuid::new_v4()
                    ));
                    match crate::sensitive_file::quarantine_non_symlink_file_sync(
                        &ledger_path,
                        &quarantine,
                    ) {
                        Ok(true) => {
                            tracing::warn!(
                                "quarantined corrupt session-modes ledger before starting clean"
                            );
                        }
                        Ok(false) => {}
                        Err(error) => {
                            tracing::error!(
                                kind = ?error.kind(),
                                "could not quarantine corrupt session-modes ledger; refusing to overwrite evidence"
                            );
                            should_persist = false;
                        }
                    }
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(
                    kind = ?error.kind(),
                    "session-modes ledger could not be read safely; refusing to overwrite existing file"
                );
                should_persist = false;
            }
        }
        let modes = Self {
            dir: Some(dir.to_path_buf()),
            signing,
            signed,
            entries: Mutex::new(entries),
            offline_when_unreachable: AtomicBool::new(false),
            policy: Mutex::new(PolicyState::default()),
            protected_folder_registered: AtomicBool::new(false),
            orphan_notes: Mutex::new(Vec::new()),
        };
        // A new instance voids every older note (review #8983): read the ones
        // that still parse for the audit, then delete each regular file. Never
        // follow a link and never delete anything that is not a regular file.
        if let Ok(mut orphan_notes) = modes.orphan_notes.lock() {
            orphan_notes.extend(scan_local_notes(dir));
        }
        if let Ok(policy) = modes.policy.lock() {
            let _ = modes.publish_policy_locked(&policy);
        }
        if should_persist && let Ok(entries) = modes.entries.lock() {
            let _ = modes.persist(&entries);
        }
        modes
    }

    /// Set (or replace) the mode of one session for `duration_secs`.
    pub fn set(
        &self,
        harness: &str,
        session_id: &str,
        mode: Mode,
        duration_secs: u64,
        origin: &str,
        now: u64,
    ) -> Result<ModeEntry, SetError> {
        if !HARNESSES.contains(&harness) {
            return Err(SetError::UnknownHarness);
        }
        if mode == Mode::Offline && !OFFLINE_HARNESSES.contains(&harness) {
            return Err(SetError::OfflineUnsupported);
        }
        if !valid_session_id(session_id) {
            return Err(SetError::InvalidSessionId);
        }
        if !(MIN_DURATION_SECS..=MAX_DURATION_SECS).contains(&duration_secs) {
            return Err(SetError::InvalidDuration);
        }
        if mode == Mode::Offline && self.dir.is_none() {
            return Err(SetError::SigningUnavailable);
        }
        if origin.contains(['\n', '\r']) {
            return Err(SetError::InvalidSessionId);
        }
        let mut entry = ModeEntry {
            harness: harness.to_string(),
            session_id: session_id.to_string(),
            mode,
            started_at: now,
            expires_at: now.saturating_add(duration_secs),
            grant_id: uuid::Uuid::new_v4().to_string(),
            origin: origin.chars().take(64).collect(),
            signature: None,
        };
        // Sign ALL modes (`Audit`, `HeuristicsOnly`, `Offline`) when signing is
        // enabled so ledger-file writes cannot forge proxy-side modes (R18-C1).
        if self.signed {
            let Some(key) = self.signing.as_ref() else {
                return Err(SetError::SigningUnavailable);
            };
            entry.signature = Some(hex(&key.sign(signed_message(&entry).as_bytes()).to_bytes()));
        }
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| SetError::Persist("ledger lock poisoned".into()))?;
        entries.retain(|_, existing| existing.is_active(now));
        let key = (entry.harness.clone(), entry.session_id.clone());
        if !entries.contains_key(&key) && entries.len() >= MAX_ACTIVE {
            return Err(SetError::AtCapacity);
        }
        let previous = entries.insert(key.clone(), entry.clone());
        if let Err(error) = self.persist(&entries) {
            // Keep memory and file in step: undo the change.
            match previous {
                Some(previous) => entries.insert(key, previous),
                None => entries.remove(&key),
            };
            return Err(SetError::Persist(error.to_string()));
        }
        Ok(entry)
    }

    /// End one session's mode. Persists atomically and rolls back in-memory
    /// state if disk persistence fails so memory and disk never diverge.
    pub fn end(&self, harness: &str, session_id: &str, now: u64) -> io::Result<bool> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| io::Error::other("session-modes ledger lock poisoned"))?;
        let key = (harness.to_string(), session_id.to_string());
        let had_active = entries.get(&key).is_some_and(|entry| entry.is_active(now));
        let has_expired = entries.values().any(|existing| !existing.is_active(now));
        if !had_active && !has_expired {
            return Ok(false);
        }
        let previous = entries.clone();
        entries.retain(|_, existing| existing.is_active(now));
        let ended = entries.remove(&key).is_some();
        if ended && let Err(error) = self.persist(&entries) {
            *entries = previous;
            return Err(error);
        }
        Ok(ended)
    }

    /// End every mode. Persists atomically and rolls back in-memory state if
    /// disk persistence fails so memory and disk never diverge.
    pub fn end_all(&self, now: u64) -> io::Result<usize> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| io::Error::other("session-modes ledger lock poisoned"))?;
        let ended = entries
            .values()
            .filter(|existing| existing.is_active(now))
            .count();
        if entries.is_empty() {
            return Ok(0);
        }
        let previous = std::mem::take(&mut *entries);
        if let Err(error) = self.persist(&entries) {
            *entries = previous;
            return Err(error);
        }
        Ok(ended)
    }

    /// The session's active mode, if any.
    pub fn active(&self, harness: &str, session_id: &str, now: u64) -> Option<Mode> {
        let entries = self.entries.lock().ok()?;
        entries
            .get(&(harness.to_string(), session_id.to_string()))
            .filter(|entry| entry.is_active(now))
            .map(|entry| entry.mode)
    }

    /// Set (or replace) a timed runtime global mode (`Audit` or `HeuristicsOnly`)
    /// applying across all sessions without mutating `config.json`.
    pub fn set_global(
        &self,
        mode: Mode,
        duration_secs: u64,
        origin: &str,
        now: u64,
    ) -> Result<ModeEntry, SetError> {
        if mode == Mode::Offline {
            return Err(SetError::OfflineUnsupported);
        }
        if !(MIN_DURATION_SECS..=MAX_DURATION_SECS).contains(&duration_secs) {
            return Err(SetError::InvalidDuration);
        }
        if origin.contains(['\n', '\r']) {
            return Err(SetError::InvalidSessionId);
        }
        let mut entry = ModeEntry {
            harness: GLOBAL_HARNESS.to_string(),
            session_id: GLOBAL_SESSION_ID.to_string(),
            mode,
            started_at: now,
            expires_at: now.saturating_add(duration_secs),
            grant_id: uuid::Uuid::new_v4().to_string(),
            origin: origin.chars().take(64).collect(),
            signature: None,
        };
        if self.signed {
            let Some(key) = self.signing.as_ref() else {
                return Err(SetError::SigningUnavailable);
            };
            entry.signature = Some(hex(&key.sign(signed_message(&entry).as_bytes()).to_bytes()));
        }
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| SetError::Persist("ledger lock poisoned".into()))?;
        entries.retain(|_, existing| existing.is_active(now));
        let key = (entry.harness.clone(), entry.session_id.clone());
        let previous = entries.insert(key.clone(), entry.clone());
        if let Err(error) = self.persist(&entries) {
            match previous {
                Some(previous) => entries.insert(key, previous),
                None => entries.remove(&key),
            };
            return Err(SetError::Persist(error.to_string()));
        }
        Ok(entry)
    }

    /// The active timed runtime global mode, if any.
    pub fn global_active(&self, now: u64) -> Option<ModeEntry> {
        let entries = self.entries.lock().ok()?;
        entries
            .get(&(GLOBAL_HARNESS.to_string(), GLOBAL_SESSION_ID.to_string()))
            .filter(|entry| entry.is_active(now))
            .cloned()
    }

    /// End the timed runtime global mode, if active.
    pub fn end_global(&self, now: u64) -> io::Result<bool> {
        self.end(GLOBAL_HARNESS, GLOBAL_SESSION_ID, now)
    }

    /// Raw 32-byte Ed25519 signing seed used by loopback operator HMAC proof.
    pub fn signing_key_bytes(&self) -> Option<[u8; 32]> {
        self.signing.as_ref().map(SigningKey::to_bytes)
    }

    /// Every active per-session mode (excluding the internal global entry), soonest expiry first.
    pub fn list(&self, now: u64) -> Vec<ModeEntry> {
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        let mut active: Vec<ModeEntry> = entries
            .values()
            .filter(|entry| entry.is_active(now) && entry.harness != GLOBAL_HARNESS)
            .cloned()
            .collect();
        active.sort_by_key(|entry| entry.expires_at);
        active
    }

    /// Whether Offline entries are signed.
    pub fn signed(&self) -> bool {
        self.signed
    }

    /// Whether Offline can be set at all (a local directory and, when
    /// signing is on, a key).
    pub fn offline_available(&self) -> bool {
        self.dir.is_some() && (!self.signed || self.signing.is_some())
    }

    /// The ledger's directory, if it keeps files.
    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// The local note folder beside the ledger, if this ledger keeps files.
    pub fn local_dir(&self) -> Option<PathBuf> {
        self.dir.as_ref().map(|dir| dir.join(LOCAL_DIR))
    }

    /// This process's `{pid, started_at}`, when the proxy passed it in.
    pub fn instance(&self) -> Option<Instance> {
        self.policy
            .lock()
            .ok()
            .and_then(|state| state.instance.clone())
    }

    /// Record this process's identity (the same pair `client.json` carries)
    /// and republish the policy only when it changed. Rolls back in-memory
    /// state if disk persistence fails.
    pub fn set_instance(&self, instance: Instance) -> io::Result<()> {
        let mut state = self
            .policy
            .lock()
            .map_err(|_| io::Error::other("session-modes policy lock poisoned"))?;
        if state.instance.as_ref() == Some(&instance) {
            return Ok(());
        }
        let previous = state.instance.replace(instance);
        if let Err(error) = self.publish_policy_locked(&state) {
            state.instance = previous;
            return Err(error);
        }
        Ok(())
    }

    /// Whether the derived Offline-while-down switch is on.
    pub fn offline_when_unreachable(&self) -> bool {
        self.offline_when_unreachable.load(Ordering::SeqCst)
    }

    /// Publish the derived switch. Turning it on creates the private note
    /// folder; a link or non-directory there refuses the switch and publishes
    /// `false`. The policy is rewritten only when the value changes; rolls back
    /// in-memory state if disk persistence fails.
    pub fn set_offline_when_unreachable(&self, on: bool) -> io::Result<()> {
        let mut state = self
            .policy
            .lock()
            .map_err(|_| io::Error::other("session-modes policy lock poisoned"))?;
        if on && !self.ensure_local_dir() {
            if state.offline_when_unreachable {
                state.offline_when_unreachable = false;
                if let Err(error) = self.publish_policy_locked(&state) {
                    state.offline_when_unreachable = true;
                    return Err(error);
                }
                self.offline_when_unreachable.store(false, Ordering::SeqCst);
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "session-mode-local directory refused",
            ));
        }
        if state.offline_when_unreachable == on {
            return Ok(());
        }
        let previous = state.offline_when_unreachable;
        state.offline_when_unreachable = on;
        if let Err(error) = self.publish_policy_locked(&state) {
            state.offline_when_unreachable = previous;
            return Err(error);
        }
        self.offline_when_unreachable.store(on, Ordering::SeqCst);
        Ok(())
    }

    /// Whether this start registered the local note folder as protected.
    pub fn protected_folder_registered(&self) -> bool {
        self.protected_folder_registered.load(Ordering::SeqCst)
    }

    pub fn set_protected_folder_registered(&self, on: bool) {
        self.protected_folder_registered.store(on, Ordering::SeqCst);
    }

    /// Take the notes read at `open` (now deleted) for the audit.
    pub fn drain_orphan_notes(&self) -> Vec<LocalNote> {
        self.orphan_notes
            .lock()
            .map(|mut notes| std::mem::take(&mut *notes))
            .unwrap_or_default()
    }

    /// Create the private note folder, or validate an existing one. A symlink,
    /// a non-directory or a folder this user does not own privately is refused.
    fn ensure_local_dir(&self) -> bool {
        let Some(path) = self.local_dir() else {
            return false;
        };
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    tracing::warn!(kind = "symlink", "session-mode-local refused");
                    return false;
                }
                if !metadata.is_dir() {
                    tracing::warn!(kind = "not_directory", "session-mode-local refused");
                    return false;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(kind = ?error.kind(), "session-mode-local refused");
                return false;
            }
        }
        match crate::sensitive_file::create_private_directory(&path) {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(kind = ?error.kind(), "session-mode-local refused");
                false
            }
        }
    }

    fn persist(&self, entries: &BTreeMap<(String, String), ModeEntry>) -> io::Result<()> {
        let Some(dir) = self.dir.as_ref() else {
            return Ok(());
        };
        let ledger = LedgerFile {
            version: 1,
            entries: entries.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec_pretty(&ledger).map_err(io::Error::other)?;
        crate::sensitive_file::write_sensitive_file_sync(&dir.join(LEDGER_FILE), &bytes)
    }

    fn publish_policy_locked(&self, state: &PolicyState) -> io::Result<()> {
        let Some(dir) = self.dir.as_ref() else {
            return Ok(());
        };
        let public_key = self
            .signing
            .as_ref()
            .map(|key| hex(key.verifying_key().as_bytes()))
            .unwrap_or_default();
        let policy = PolicyFile {
            version: 1,
            signed: self.signed,
            public_key: &public_key,
            max_duration_secs: MAX_DURATION_SECS,
            offline_when_unreachable: state.offline_when_unreachable,
            instance: state.instance.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&policy).map_err(io::Error::other)?;
        crate::sensitive_file::write_sensitive_file_sync(&dir.join(POLICY_FILE), &bytes)
    }
}

// Called in tests right after the local note folder's handle is opened.
#[cfg(all(test, unix))]
thread_local! {
    static AFTER_FOLDER_OPEN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

/// Install the one-shot test hook that runs after the folder handle is opened.
#[cfg(all(test, unix))]
fn set_after_folder_open(hook: impl FnOnce() + 'static) {
    AFTER_FOLDER_OPEN.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(all(test, unix))]
fn run_after_folder_open() {
    let hook = AFTER_FOLDER_OPEN.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

/// Production no-op for [`scan_local_notes`] (the only caller, itself
/// `#[cfg(unix)]`): the hooked version above exists only so tests can observe
/// the moment the folder handle is open. So the split is three-way, and each
/// arm is reachable exactly where it is needed:
///
/// - `all(test, unix)` — the thread-local hook above.
/// - `all(unix, not(test))` — this empty function; required, or the unix
///   release build fails to find the caller's callee.
/// - not unix — neither: `scan_local_notes` does not exist, so a stub here would
///   only be dead code on Windows.
#[cfg(all(unix, not(test)))]
fn run_after_folder_open() {}

/// Whether `name` is exactly the plugin's note name: `claude-code-` + 32
/// lowercase hex + `.json` (`offlineNoteFile` in the Claude Code plugin).
#[cfg(unix)]
fn is_note_name(name: &[u8]) -> bool {
    const PREFIX: &[u8] = b"claude-code-";
    const SUFFIX: &[u8] = b".json";
    const HEX: usize = 32;
    name.len() == PREFIX.len() + HEX + SUFFIX.len()
        && name.starts_with(PREFIX)
        && name.ends_with(SUFFIX)
        && name[PREFIX.len()..PREFIX.len() + HEX]
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

/// Read and delete the local Offline notes of a previous instance. The folder
/// is opened through the protected-directory walk (every component without
/// following a link, then owner/mode/ACL/final-path validation) and each note
/// is opened relative to that pinned handle with `O_NOFOLLOW`, so a link at an
/// ancestor, the folder or the leaf (symbolic or a multiply-linked file) is
/// refused and left in place. At most
/// [`LOCAL_NOTE_MAX_FILES`] matching notes are touched, each read up to
/// [`LOCAL_NOTE_MAX_BYTES`]. Only the plugin's exact note names are considered;
/// every other entry is left alone and counted. A matching regular note that
/// does not parse is deleted without a note.
#[cfg(unix)]
fn scan_local_notes(dir: &Path) -> Vec<LocalNote> {
    use crate::sensitive_file::{
        open_private_child_file, open_private_directory_handle, private_directory_names,
        remove_private_child,
    };
    use std::io::Read as _;
    use std::os::unix::ffi::OsStrExt as _;

    let folder_path = dir.join(LOCAL_DIR);
    let folder = match open_private_directory_handle(&folder_path) {
        Ok(folder) => folder,
        Err(error) => {
            // Kind and a count only: never a path or note content.
            tracing::warn!(
                kind = ?error.kind(),
                count = 1usize,
                "session-mode-local folder refused"
            );
            return Vec::new();
        }
    };
    run_after_folder_open();

    // A private folder may hold other names; leave room to count them without
    // letting them consume the matching-note cap.
    let entries = match private_directory_names(&folder, LOCAL_NOTE_MAX_FILES.saturating_mul(8)) {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(
                kind = ?error.kind(),
                count = 1usize,
                "session-mode-local folder refused"
            );
            return Vec::new();
        }
    };

    let mut notes = Vec::new();
    let mut scanned = 0usize;
    let mut ignored = 0usize;
    let mut skipped = 0usize;
    let mut over_cap = 0usize;
    let mut remove_failed = 0usize;
    for name in entries {
        if !is_note_name(name.as_os_str().as_bytes()) {
            skipped += 1;
            continue;
        }
        if scanned >= LOCAL_NOTE_MAX_FILES {
            over_cap += 1;
            continue;
        }
        scanned += 1;
        // A link at the leaf fails here (ELOOP) and is left in place; so is a
        // non-private or non-regular file.
        let Ok(note_file) = open_private_child_file(&folder, name.as_os_str()) else {
            continue;
        };
        let mut bytes = Vec::new();
        let read = note_file
            .take(LOCAL_NOTE_MAX_BYTES + 1)
            .read_to_end(&mut bytes);
        let parsed = if read.is_ok() {
            parse_local_note(&bytes)
        } else {
            None
        };
        match parsed {
            Some(note) => notes.push(note),
            None => ignored += 1,
        }
        if remove_private_child(&folder, name.as_os_str()).is_err() {
            remove_failed += 1;
        }
    }

    if skipped > 0 {
        tracing::debug!(
            count = skipped,
            "skipped non-note session-mode-local entries"
        );
    }
    if ignored > 0 {
        // Count only: no note text reaches the log or the audit row.
        tracing::warn!(
            count = ignored,
            "ignored invalid session-mode-local note(s)"
        );
    }
    if over_cap > 0 {
        tracing::warn!(
            count = over_cap,
            "session-mode-local notes left past the cap"
        );
    }
    if remove_failed > 0 {
        tracing::warn!(
            count = remove_failed,
            "session-mode-local note(s) not removed"
        );
    }
    notes
}

/// Non-Unix has no folder-descriptor walk; the switch is false there by
/// derivation, so there is nothing to read or delete.
#[cfg(not(unix))]
fn scan_local_notes(_dir: &Path) -> Vec<LocalNote> {
    Vec::new()
}

/// Parse the fields the audit needs from one note's already-read bytes. The
/// caller opens the note without following a final link and only when this user
/// owns it privately.
#[cfg(unix)]
fn parse_local_note(bytes: &[u8]) -> Option<LocalNote> {
    if bytes.len() as u64 > LOCAL_NOTE_MAX_BYTES {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let harness = value.get("harness")?.as_str()?;
    let session_id = value.get("session_id")?.as_str()?;
    let created_at = value.get("created_at")?.as_u64()?;
    let expires_at = value.get("expires_at")?.as_u64()?;
    let kind = value.get("kind")?.as_str()?;
    // Only a validated note may put its text into an audit row.
    if harness != "claude-code"
        || !valid_session_id(session_id)
        || !matches!(kind, "refused" | "connect_timeout")
        || created_at > expires_at
    {
        return None;
    }
    Some(LocalNote {
        harness: harness.to_string(),
        session_id: session_id.to_string(),
        created_at,
        expires_at,
        kind: kind.to_string(),
    })
}

/// A Claude Code or Codex session id: 1 to 128 of `[A-Za-z0-9_-]`.
pub fn valid_session_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn valid_key(harness: &str, session_id: &str) -> bool {
    (harness == GLOBAL_HARNESS && session_id == GLOBAL_SESSION_ID)
        || (HARNESSES.contains(&harness) && valid_session_id(session_id))
}

/// The only way the derived switch becomes true (Coordinator #9004, Reviewer
/// #8702 R2): the operator opt-in, the protected-file rule on with a Block
/// action, this start's registration including the note folder, signing on,
/// no global audit-only, and a non-Windows host. Every input is explicit so the
/// table is testable; the caller passes `cfg!(windows)`.
pub fn derive_offline_when_unreachable(
    opt_in: bool,
    rule_enabled: bool,
    rule_blocks: bool,
    registered: bool,
    signed: bool,
    audit_only: bool,
    windows: bool,
) -> bool {
    opt_in && rule_enabled && rule_blocks && registered && signed && !audit_only && !windows
}

fn parse_signing_key_bytes(bytes: &[u8]) -> io::Result<SigningKey> {
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "session-mode signing key must contain 32 bytes",
        )
    })?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn has_newline(value: &str) -> bool {
    value.bytes().any(|b| matches!(b, b'\n' | b'\r'))
}

fn verify_entry_signature(entry: &ModeEntry, verifying: Option<&VerifyingKey>) -> bool {
    if has_newline(&entry.harness)
        || has_newline(&entry.session_id)
        || has_newline(&entry.grant_id)
        || has_newline(&entry.origin)
    {
        return false;
    }
    let Some(verifying) = verifying else {
        return false;
    };
    let Some(sig_hex) = entry.signature.as_deref() else {
        return false;
    };
    let Some(sig_bytes) = decode_hex_64(sig_hex) else {
        return false;
    };
    let signature = Signature::from_bytes(&sig_bytes);
    verifying
        .verify_strict(signed_message(entry).as_bytes(), &signature)
        .is_ok()
}

fn decode_hex_64(text: &str) -> Option<[u8; 64]> {
    if text.len() != 128 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = [0u8; 64];
    for (index, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[index * 2])?;
        let lo = hex_nibble(bytes[index * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// The signing key in `dir`, created atomically on first use (owner-only).
/// Uses a cross-process init lock and `create_protected_file_if_absent_sync`
/// (`hard_link` / exclusive create) so concurrent cold starts never overwrite
/// each other's Ed25519 key.
fn signing_key(dir: &Path) -> io::Result<SigningKey> {
    let path = dir.join(KEY_FILE);
    match crate::sensitive_file::read_sensitive_file_sync(&path, 32) {
        Ok(bytes) => return parse_signing_key_bytes(bytes.as_slice()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    crate::sensitive_file::create_private_directory_tree(dir)?;
    let _init_lock =
        crate::sensitive_file::lock_file_exclusive_sync(&dir.join(".session-mode.key.lock"))?;
    match crate::sensitive_file::read_sensitive_file_sync(&path, 32) {
        Ok(bytes) => return parse_signing_key_bytes(bytes.as_slice()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|error| io::Error::other(error.to_string()))?;
    match crate::sensitive_file::create_protected_file_if_absent_sync(&path, bytes.as_ref()) {
        Ok(crate::sensitive_file::ProtectedCreateOutcome::Created) => {
            Ok(SigningKey::from_bytes(&bytes))
        }
        Ok(crate::sensitive_file::ProtectedCreateOutcome::AlreadyExists) => {
            let existing = crate::sensitive_file::read_sensitive_file_sync(&path, 32)?;
            parse_signing_key_bytes(existing.as_slice())
        }
        Err(error) => Err(error.into_state_parts().1),
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(DIGITS[usize::from(byte >> 4)] as char);
        text.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    const NOW: u64 = 1_800_000_000;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    fn dir() -> tempfile::TempDir {
        crate::sensitive_file::private_test_tempdir().unwrap()
    }

    #[test]
    fn audit_is_active_until_expiry_and_ends_on_request() {
        let modes = SessionModes::default();
        let entry = modes
            .set(
                "claude-code",
                "s-1",
                Mode::Audit,
                600,
                "user_prompt_expansion",
                NOW,
            )
            .unwrap();
        assert_eq!(entry.expires_at, NOW + 600);
        assert!(entry.signature.is_none());
        assert_eq!(
            modes.active("claude-code", "s-1", NOW + 599),
            Some(Mode::Audit)
        );
        assert_eq!(modes.active("claude-code", "s-1", NOW + 600), None);
        assert_eq!(modes.active("codex", "s-1", NOW), None);
        assert!(modes.end("claude-code", "s-1", NOW).unwrap());
        assert!(!modes.end("claude-code", "s-1", NOW).unwrap());
        assert_eq!(modes.active("claude-code", "s-1", NOW), None);
    }

    #[test]
    fn a_new_mode_replaces_the_old_one() {
        let modes = SessionModes::default();
        modes
            .set("codex", "t", Mode::Audit, 600, "user_prompt_submit", NOW)
            .unwrap();
        modes
            .set("codex", "t", Mode::Audit, 3_600, "user_prompt_submit", NOW)
            .unwrap();
        let listed = modes.list(NOW);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].expires_at, NOW + 3_600);
    }

    #[test]
    fn bad_input_is_refused() {
        let modes = SessionModes::default();
        let set =
            |harness, session: &str, secs| modes.set(harness, session, Mode::Audit, secs, "x", NOW);
        assert_eq!(set("cursor", "s", 600), Err(SetError::UnknownHarness));
        assert_eq!(set("claude-code", "", 600), Err(SetError::InvalidSessionId));
        assert_eq!(
            set("claude-code", "a b", 600),
            Err(SetError::InvalidSessionId)
        );
        assert_eq!(
            set("claude-code", "../x", 600),
            Err(SetError::InvalidSessionId)
        );
        assert_eq!(set("claude-code", "s", 59), Err(SetError::InvalidDuration));
        assert_eq!(
            set("claude-code", "s", MAX_DURATION_SECS + 1),
            Err(SetError::InvalidDuration)
        );
    }

    #[test]
    fn offline_needs_a_local_ledger() {
        let modes = SessionModes::default();
        assert!(!modes.offline_available());
        assert_eq!(
            modes.set("claude-code", "s", Mode::Offline, 600, "x", NOW),
            Err(SetError::SigningUnavailable)
        );
    }

    #[test]
    fn offline_entries_are_signed_and_the_policy_publishes_only_the_verifying_key() {
        let dir = dir();
        let modes = SessionModes::open(dir.path(), true, NOW);
        assert!(modes.offline_available());
        let entry = modes
            .set(
                "claude-code",
                "s-2",
                Mode::Offline,
                600,
                "user_prompt_expansion",
                NOW,
            )
            .unwrap();
        let policy: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join(POLICY_FILE)).unwrap()).unwrap();
        assert_eq!(policy["signed"], true);
        let public: [u8; 32] = unhex(policy["public_key"].as_str().unwrap())
            .try_into()
            .unwrap();
        let key = VerifyingKey::from_bytes(&public).unwrap();
        let signature: [u8; 64] = unhex(entry.signature.as_deref().unwrap())
            .try_into()
            .unwrap();
        key.verify(
            signed_message(&entry).as_bytes(),
            &Signature::from_bytes(&signature),
        )
        .unwrap();
        // A changed field breaks the signature.
        let mut forged = entry.clone();
        forged.expires_at += 3_600;
        assert!(
            key.verify(
                signed_message(&forged).as_bytes(),
                &Signature::from_bytes(&signature)
            )
            .is_err()
        );
        // The private key never appears in the policy or the ledger.
        let secret = std::fs::read(dir.path().join(KEY_FILE)).unwrap();
        let secret_hex = hex(&secret);
        for file in [POLICY_FILE, LEDGER_FILE] {
            let text = std::fs::read_to_string(dir.path().join(file)).unwrap();
            assert!(!text.contains(&secret_hex), "{file} holds the private key");
        }
    }

    /// Owner 2026-10-19: Heuristics only, on every harness, unsigned like
    /// Audit; both spellings parse and the ledger keeps the snake_case id.
    #[test]
    fn heuristics_only_is_a_proxy_side_mode_on_every_harness() {
        assert_eq!(Mode::parse("heuristics_only"), Some(Mode::HeuristicsOnly));
        assert_eq!(Mode::parse("heuristics-only"), Some(Mode::HeuristicsOnly));
        assert_eq!(Mode::parse("heuristics"), None);
        assert_eq!(Mode::HeuristicsOnly.as_str(), "heuristics_only");
        assert_eq!(
            serde_json::to_string(&Mode::HeuristicsOnly).unwrap(),
            "\"heuristics_only\""
        );
        let dir = dir();
        let modes = SessionModes::open(dir.path(), true, NOW);
        for harness in ["claude-code", "codex", "opencode"] {
            let entry = modes
                .set(harness, "s1", Mode::HeuristicsOnly, 600, "x", NOW)
                .unwrap();
            assert!(
                entry.signature.is_some(),
                "{harness}: signed when signing is on (R18-C1)"
            );
            assert_eq!(modes.active(harness, "s1", NOW), Some(Mode::HeuristicsOnly));
        }
        let reopened = SessionModes::open(dir.path(), true, NOW);
        assert_eq!(
            reopened.active("codex", "s1", NOW),
            Some(Mode::HeuristicsOnly)
        );
    }

    #[test]
    fn opencode_pi_and_zcode_get_audit_and_signed_offline() {
        // The ledger takes all three; the hook gateway takes their Offline
        // only from a plugin that checks grants (`plugin_offline`).
        let dir = dir();
        let modes = SessionModes::open(dir.path(), true, NOW);
        for (harness, origin) in [
            ("opencode", "opencode_command"),
            ("pi", "pi_command"),
            ("zcode", "user_prompt_submit"),
        ] {
            modes
                .set(harness, "ses_1", Mode::Audit, 600, origin, NOW)
                .unwrap();
            assert_eq!(modes.active(harness, "ses_1", NOW), Some(Mode::Audit));
            let entry = modes
                .set(harness, "ses_1", Mode::Offline, 600, origin, NOW)
                .unwrap();
            assert!(entry.signature.is_some(), "{harness} Offline is signed");
            assert_eq!(modes.active(harness, "ses_1", NOW), Some(Mode::Offline));
            assert!(modes.end(harness, "ses_1", NOW).unwrap());
        }
        assert_eq!(
            modes.set("cursor", "s", Mode::Audit, 600, "user_prompt_submit", NOW),
            Err(SetError::UnknownHarness)
        );
    }

    #[test]
    fn the_ledger_survives_a_restart_and_drops_expired_entries() {
        let dir = dir();
        {
            let modes = SessionModes::open(dir.path(), true, NOW);
            modes
                .set("claude-code", "long", Mode::Audit, 3_600, "x", NOW)
                .unwrap();
            modes
                .set("claude-code", "short", Mode::Offline, 60, "x", NOW)
                .unwrap();
        }
        let reopened = SessionModes::open(dir.path(), true, NOW + 120);
        assert_eq!(
            reopened.active("claude-code", "long", NOW + 120),
            Some(Mode::Audit)
        );
        assert_eq!(reopened.active("claude-code", "short", NOW + 120), None);
        let text = std::fs::read_to_string(dir.path().join(LEDGER_FILE)).unwrap();
        assert!(!text.contains("\"short\""));
    }

    #[test]
    fn ending_writes_the_ledger_so_a_plugin_sees_it_at_once() {
        let dir = dir();
        let modes = SessionModes::open(dir.path(), true, NOW);
        modes
            .set(
                "codex",
                "s-3",
                Mode::Offline,
                600,
                "user_prompt_submit",
                NOW,
            )
            .unwrap();
        assert!(
            std::fs::read_to_string(dir.path().join(LEDGER_FILE))
                .unwrap()
                .contains("s-3")
        );
        assert!(modes.end("codex", "s-3", NOW).unwrap());
        assert!(
            !std::fs::read_to_string(dir.path().join(LEDGER_FILE))
                .unwrap()
                .contains("s-3")
        );
        modes.set("codex", "a", Mode::Audit, 600, "x", NOW).unwrap();
        modes.set("codex", "b", Mode::Audit, 600, "x", NOW).unwrap();
        assert_eq!(modes.end_all(NOW).unwrap(), 2);
        assert!(modes.list(NOW).is_empty());
    }

    #[test]
    fn unsigned_offline_when_signing_is_off() {
        let dir = dir();
        let modes = SessionModes::open(dir.path(), false, NOW);
        let entry = modes
            .set("claude-code", "s", Mode::Offline, 600, "x", NOW)
            .unwrap();
        assert!(entry.signature.is_none());
        let policy: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join(POLICY_FILE)).unwrap()).unwrap();
        assert_eq!(policy["signed"], false);
    }

    #[cfg(unix)]
    #[test]
    fn files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = dir();
        let modes = SessionModes::open(dir.path(), true, NOW);
        modes
            .set("claude-code", "s", Mode::Offline, 600, "x", NOW)
            .unwrap();
        for file in [KEY_FILE, LEDGER_FILE, POLICY_FILE] {
            let mode = std::fs::metadata(dir.path().join(file))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "{file} is readable by others");
        }
    }

    fn policy(dir: &Path) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(dir.join(POLICY_FILE)).unwrap()).unwrap()
    }

    fn instance() -> Instance {
        Instance {
            pid: 4_242,
            started_at: "2026-10-31T09:00:00Z".into(),
        }
    }

    fn note(harness: &str, session_id: &str, kind: &str) -> serde_json::Value {
        serde_json::json!({
            "version": 1,
            "harness": harness,
            "session_id": session_id,
            "mode": "offline",
            "created_at": NOW,
            "expires_at": NOW + 600,
            "policy_key": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "instance": {"pid": 4_242, "started_at": "2026-10-31T09:00:00Z"},
            "kind": kind,
        })
    }

    fn write_note(folder: &Path, name: &str, body: &serde_json::Value) -> PathBuf {
        let path = folder.join(name);
        crate::sensitive_file::write_sensitive_file_sync(&path, body.to_string().as_bytes())
            .unwrap();
        path
    }

    /// The plugin's exact note name for one small seed: 32 lowercase hex.
    /// Every caller is a `#[cfg(unix)]` test (the note scan is unix-only).
    #[cfg(unix)]
    fn note_name(seed: u8) -> String {
        format!("claude-code-{seed:032x}.json")
    }

    /// review #8702 R3: the policy carries the same `{pid, started_at}` pair
    /// `client.json` carries, the flag is off by default, and a republish keeps
    /// both when nothing changed.
    #[test]
    fn the_policy_carries_the_instance_and_the_derived_flag() {
        let dir = dir();
        let modes = SessionModes::open(dir.path(), true, NOW);
        assert!(!modes.offline_when_unreachable(), "off by default");
        let published = policy(dir.path());
        assert_eq!(published["offline_when_unreachable"], false);
        assert!(published.get("instance").is_none());

        modes.set_instance(instance()).unwrap();
        let published = policy(dir.path());
        assert_eq!(published["instance"]["pid"], 4_242u64);
        assert!(
            published["instance"]["pid"].is_u64(),
            "the pid stays a number"
        );
        assert_eq!(published["instance"]["started_at"], "2026-10-31T09:00:00Z");
        assert_eq!(published["offline_when_unreachable"], false);

        modes.set_offline_when_unreachable(true).unwrap();
        let published = policy(dir.path());
        assert_eq!(published["offline_when_unreachable"], true);
        assert_eq!(
            published["instance"],
            serde_json::json!({
                "pid": 4_242u64,
                "started_at": "2026-10-31T09:00:00Z",
            })
        );
        assert_eq!(modes.instance(), Some(instance()));

        // A second identical call does not rewrite the policy; turning it off
        // republishes `false` and keeps the instance.
        std::fs::write(dir.path().join(POLICY_FILE), b"sentinel").unwrap();
        modes.set_offline_when_unreachable(true).unwrap();
        assert_eq!(
            std::fs::read(dir.path().join(POLICY_FILE)).unwrap(),
            b"sentinel"
        );
        modes.set_offline_when_unreachable(false).unwrap();
        let published = policy(dir.path());
        assert_eq!(published["offline_when_unreachable"], false);
        assert_eq!(published["instance"]["pid"], 4_242u64);
        assert_eq!(published["instance"]["started_at"], "2026-10-31T09:00:00Z");
    }

    /// review #8983 point 2: the folder exists (0700, owned) only while the
    /// derived flag is true, and turning the flag off leaves it.
    #[cfg(unix)]
    #[test]
    fn the_note_folder_is_created_private_only_when_the_flag_is_true() {
        use std::os::unix::fs::PermissionsExt;
        let dir = dir();
        let folder = dir.path().join(LOCAL_DIR);
        let modes = SessionModes::open(dir.path(), true, NOW);
        assert!(!folder.exists(), "open alone never creates it");
        modes.set_offline_when_unreachable(false).unwrap();
        assert!(!folder.exists(), "off never creates it");
        modes.set_offline_when_unreachable(true).unwrap();
        assert!(folder.is_dir());
        assert_eq!(
            std::fs::metadata(&folder).unwrap().permissions().mode() & 0o777,
            0o700
        );
        modes.set_offline_when_unreachable(false).unwrap();
        assert!(folder.is_dir(), "turning off does not remove it");
    }

    /// A link or a non-directory at the folder path refuses the switch and
    /// leaves the policy saying `false`.
    #[cfg(unix)]
    #[test]
    fn a_linked_or_non_directory_note_folder_is_refused() {
        let dir = dir();
        let elsewhere = dir.path().join("elsewhere");
        crate::sensitive_file::create_private_directory(&elsewhere).unwrap();
        let folder = dir.path().join(LOCAL_DIR);
        std::os::unix::fs::symlink(&elsewhere, &folder).unwrap();

        let modes = SessionModes::open(dir.path(), true, NOW);
        assert!(modes.set_offline_when_unreachable(true).is_err());
        assert!(!modes.offline_when_unreachable());
        assert_eq!(policy(dir.path())["offline_when_unreachable"], false);

        std::fs::remove_file(&folder).unwrap();
        std::fs::write(&folder, b"not a directory").unwrap();
        assert!(modes.set_offline_when_unreachable(true).is_err());
        assert!(!modes.offline_when_unreachable());
        assert_eq!(policy(dir.path())["offline_when_unreachable"], false);
    }

    /// A new instance voids every older note: `open` reports the ones that
    /// parse, deletes every regular file, and never follows a link or deletes
    /// a directory.
    #[cfg(unix)]
    #[test]
    fn open_records_and_deletes_old_notes_and_skips_links_and_directories() {
        let dir = dir();
        let folder = dir.path().join(LOCAL_DIR);
        crate::sensitive_file::create_private_directory(&folder).unwrap();
        let valid = write_note(
            &folder,
            "claude-code-00000000000000000000000000000001.json",
            &note("claude-code", "s-old", "refused"),
        );
        let invalid = folder.join("claude-code-00000000000000000000000000000002.json");
        crate::sensitive_file::write_sensitive_file_sync(&invalid, b"not json").unwrap();
        let subdir = folder.join("subdir");
        crate::sensitive_file::create_private_directory(&subdir).unwrap();
        let target = dir.path().join("note-target.json");
        crate::sensitive_file::write_sensitive_file_sync(
            &target,
            note("claude-code", "s-link", "refused")
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        let link = folder.join("claude-code-00000000000000000000000000000003.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let modes = SessionModes::open(dir.path(), true, NOW);
        assert_eq!(
            modes.drain_orphan_notes(),
            vec![LocalNote {
                harness: "claude-code".into(),
                session_id: "s-old".into(),
                created_at: NOW,
                expires_at: NOW + 600,
                kind: "refused".into(),
            }]
        );
        assert!(!valid.exists(), "the reported note is deleted");
        assert!(!invalid.exists(), "an unparseable regular file is deleted");
        assert!(subdir.is_dir(), "a directory is left alone");
        assert!(link.exists(), "a link is not followed or deleted");
        assert!(target.exists(), "the link target is untouched");
        assert!(modes.drain_orphan_notes().is_empty());

        // With the flag false, a leftover note is inert because the policy
        // says false.
        write_note(
            &folder,
            "claude-code-00000000000000000000000000000004.json",
            &note("claude-code", "s-new", "connect_timeout"),
        );
        assert_eq!(policy(dir.path())["offline_when_unreachable"], false);
    }

    /// review #8983 point 2: with the switch off a leftover note is inert (the
    /// policy says false), the folder is not recreated or removed, and the note
    /// is untouched until the next `open`.
    #[test]
    fn a_leftover_note_is_inert_while_the_switch_is_off() {
        let root = dir();
        let modes = SessionModes::open(root.path(), true, NOW);
        modes.set_offline_when_unreachable(true).unwrap();
        let folder = root.path().join(LOCAL_DIR);
        let leftover = write_note(
            &folder,
            "claude-code-00000000000000000000000000000005.json",
            &note("claude-code", "s-left", "refused"),
        );
        let before = std::fs::read(&leftover).unwrap();

        modes.set_offline_when_unreachable(false).unwrap();
        assert_eq!(policy(root.path())["offline_when_unreachable"], false);
        assert!(folder.is_dir(), "the folder is left in place");
        assert_eq!(
            std::fs::read(&leftover).unwrap(),
            before,
            "the note is untouched while the switch is off"
        );
        // A later false call never creates or recreates the folder.
        let fresh = dir();
        let fresh_modes = SessionModes::open(fresh.path(), true, NOW);
        fresh_modes.set_offline_when_unreachable(false).unwrap();
        assert!(!fresh.path().join(LOCAL_DIR).exists());

        // The next instance voids it.
        let reopened = SessionModes::open(root.path(), true, NOW);
        assert_eq!(reopened.drain_orphan_notes().len(), 1);
        assert!(!leftover.exists());
    }

    /// A note is audited only when its text passed validation. An over-long
    /// harness, a bad session id and an unknown kind are deleted silently.
    #[test]
    fn invalid_orphan_notes_are_deleted_without_a_row() {
        let dir = dir();
        let folder = dir.path().join(LOCAL_DIR);
        crate::sensitive_file::create_private_directory(&folder).unwrap();
        let mut over_long = note("claude-code", "s-1", "refused");
        over_long["harness"] = serde_json::json!("x".repeat(300));
        let bad_session = note("claude-code", "bad session id", "refused");
        let bad_kind = note("claude-code", "s-3", "other");
        let paths = [
            write_note(
                &folder,
                "claude-code-00000000000000000000000000000006.json",
                &over_long,
            ),
            write_note(
                &folder,
                "claude-code-00000000000000000000000000000007.json",
                &bad_session,
            ),
            write_note(
                &folder,
                "claude-code-00000000000000000000000000000008.json",
                &bad_kind,
            ),
        ];

        let modes = SessionModes::open(dir.path(), true, NOW);
        assert!(modes.drain_orphan_notes().is_empty());
        for path in paths {
            assert!(!path.exists(), "{} is deleted", path.display());
        }
    }

    /// The derivation table: true only when every condition holds, and never
    /// on Windows.
    #[test]
    fn the_derivation_is_true_only_for_every_condition() {
        let all = |opt_in, rule_enabled, rule_blocks, registered, signed, audit_only, windows| {
            derive_offline_when_unreachable(
                opt_in,
                rule_enabled,
                rule_blocks,
                registered,
                signed,
                audit_only,
                windows,
            )
        };
        assert!(all(true, true, true, true, true, false, false));
        for index in 0..5 {
            let mut inputs = [true; 5];
            inputs[index] = false;
            assert!(
                !all(
                    inputs[0], inputs[1], inputs[2], inputs[3], inputs[4], false, false
                ),
                "condition {index} must be required"
            );
        }
        assert!(
            !all(true, true, true, true, true, false, true),
            "Windows stays off"
        );
        // A rule that is enabled but only flags (judge) is not a Block action.
        assert!(!all(true, true, false, true, true, false, false));
        // Global audit-only means no rule blocks.
        assert!(!all(true, true, true, true, true, true, false));
    }

    /// review #9454: a link at the folder path is refused by `O_NOFOLLOW`; the
    /// outside note and a plain file are never read or deleted.
    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_the_folder_deletes_nothing() {
        let root = dir();
        let outside = root.path().join("outside");
        crate::sensitive_file::create_private_directory(&outside).unwrap();
        let outside_note = write_note(
            &outside,
            &note_name(0x11),
            &note("claude-code", "s-out", "refused"),
        );
        let plain = outside.join("notes.txt");
        crate::sensitive_file::write_sensitive_file_sync(&plain, b"keep me").unwrap();
        let note_before = std::fs::read(&outside_note).unwrap();

        std::os::unix::fs::symlink(&outside, root.path().join(LOCAL_DIR)).unwrap();

        let modes = SessionModes::open(root.path(), true, NOW);
        assert!(modes.drain_orphan_notes().is_empty());
        assert_eq!(
            std::fs::read(&outside_note).unwrap(),
            note_before,
            "the outside note is byte-identical"
        );
        assert_eq!(std::fs::read(&plain).unwrap(), b"keep me");
    }

    /// review #9454: after the folder handle is opened, swapping the path for a
    /// link does not redirect the reads or deletes outside. The pinned handle
    /// still reads the real (renamed) folder's note; r2's removal revalidation
    /// then refuses the unlink because the path no longer names that handle.
    #[cfg(unix)]
    #[test]
    fn a_folder_swapped_for_a_link_after_open_deletes_nothing_outside() {
        let root = dir();
        let folder = root.path().join(LOCAL_DIR);
        crate::sensitive_file::create_private_directory(&folder).unwrap();
        let real_name = note_name(0x21);
        write_note(
            &folder,
            &real_name,
            &note("claude-code", "s-real", "refused"),
        );
        let outside = root.path().join("outside");
        crate::sensitive_file::create_private_directory(&outside).unwrap();
        let outside_note = write_note(
            &outside,
            &real_name,
            &note("claude-code", "s-outside", "refused"),
        );
        let outside_before = std::fs::read(&outside_note).unwrap();
        let renamed = root.path().join("renamed-local");

        let swap_folder = folder.clone();
        let swap_renamed = renamed.clone();
        let swap_outside = outside.clone();
        set_after_folder_open(move || {
            std::fs::rename(&swap_folder, &swap_renamed).unwrap();
            std::os::unix::fs::symlink(&swap_outside, &swap_folder).unwrap();
        });

        let modes = SessionModes::open(root.path(), true, NOW);
        assert_eq!(
            modes.drain_orphan_notes(),
            vec![LocalNote {
                harness: "claude-code".into(),
                session_id: "s-real".into(),
                created_at: NOW,
                expires_at: NOW + 600,
                kind: "refused".into(),
            }],
            "the real folder's note is the one processed"
        );
        assert!(renamed.is_dir(), "the hook really swapped the path");
        assert!(
            renamed.join(&real_name).exists(),
            "the pinned handle read the real note, but removal is refused once \
             the folder path no longer names that handle"
        );
        assert!(outside_note.exists());
        assert_eq!(
            std::fs::read(&outside_note).unwrap(),
            outside_before,
            "the outside note never changes"
        );
    }

    /// review #9454: only the plugin's exact note names are processable; every
    /// other entry is left alone.
    #[cfg(unix)]
    #[test]
    fn a_non_note_name_survives() {
        let root = dir();
        let folder = root.path().join(LOCAL_DIR);
        crate::sensitive_file::create_private_directory(&folder).unwrap();
        let valid = write_note(
            &folder,
            &note_name(0x31),
            &note("claude-code", "s-valid", "refused"),
        );
        let temp_name = format!("{}.tmp", note_name(0x32));
        let others: [(&str, &[u8]); 4] = [
            ("notes.txt", b"keep-1"),
            ("claude-code-ABC.json", b"keep-2"),
            (".hidden", b"keep-3"),
            (temp_name.as_str(), b"keep-4"),
        ];
        for (name, body) in others {
            crate::sensitive_file::write_sensitive_file_sync(&folder.join(name), body).unwrap();
        }

        let modes = SessionModes::open(root.path(), true, NOW);
        let notes = modes.drain_orphan_notes();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].session_id, "s-valid");
        assert!(!valid.exists(), "the valid note is processed and removed");
        for (name, _) in others {
            assert!(folder.join(name).exists(), "{name} survives");
        }
    }

    /// review #9454: a matching name that is a link is skipped with its target
    /// untouched, and the link itself is left in place.
    #[cfg(unix)]
    #[test]
    fn a_note_that_is_a_link_is_skipped_not_followed() {
        let root = dir();
        let folder = root.path().join(LOCAL_DIR);
        crate::sensitive_file::create_private_directory(&folder).unwrap();
        let target = root.path().join("outside-note.json");
        crate::sensitive_file::write_sensitive_file_sync(
            &target,
            note("claude-code", "s-link", "refused")
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        let target_before = std::fs::read(&target).unwrap();
        let link = folder.join(note_name(0x41));
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let modes = SessionModes::open(root.path(), true, NOW);
        assert!(modes.drain_orphan_notes().is_empty());
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link is left in place"
        );
        assert!(target.exists());
        assert_eq!(
            std::fs::read(&target).unwrap(),
            target_before,
            "the link target is never read or deleted"
        );
    }

    /// review #9476: a matching regular note with group/other permission bits is
    /// skipped and left in place; no byte of it is read into a note.
    #[cfg(unix)]
    #[test]
    fn a_non_private_note_is_skipped_and_left() {
        use std::os::unix::fs::PermissionsExt;

        let root = dir();
        let folder = root.path().join(LOCAL_DIR);
        crate::sensitive_file::create_private_directory(&folder).unwrap();
        let note_path = write_note(
            &folder,
            &note_name(0x71),
            &note("claude-code", "s-open-note", "refused"),
        );
        std::fs::set_permissions(&note_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let before = std::fs::read(&note_path).unwrap();

        let modes = SessionModes::open(root.path(), true, NOW);
        assert!(modes.drain_orphan_notes().is_empty());
        assert!(note_path.exists(), "the non-private note survives");
        assert_eq!(std::fs::read(&note_path).unwrap(), before);
    }

    /// review #9611: a hard link to a private file outside the folder is
    /// refused before its bytes are read; the link and the outside file stay.
    #[cfg(unix)]
    #[test]
    fn a_hard_link_to_an_outside_file_is_skipped() {
        use std::os::unix::fs::MetadataExt;

        let root = dir();
        let folder = root.path().join(LOCAL_DIR);
        crate::sensitive_file::create_private_directory(&folder).unwrap();
        let outside = root.path().join("outside-note.json");
        crate::sensitive_file::write_sensitive_file_sync(
            &outside,
            note("claude-code", "s-hard-link", "refused")
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        let outside_before = std::fs::read(&outside).unwrap();
        let link = folder.join(note_name(0x81));
        std::fs::hard_link(&outside, &link).unwrap();

        let modes = SessionModes::open(root.path(), true, NOW);
        assert!(modes.drain_orphan_notes().is_empty());
        assert_eq!(
            std::fs::read(&outside).unwrap(),
            outside_before,
            "the outside file is unchanged"
        );
        assert!(
            std::fs::symlink_metadata(&link).unwrap().is_file(),
            "the in-folder link still exists"
        );
        assert_eq!(std::fs::metadata(&outside).unwrap().nlink(), 2);
    }

    /// review #9629: a planted note can only ever produce a labelled orphan
    /// audit row. It never changes the live session's mode or the ledger.
    #[cfg(unix)]
    #[test]
    fn a_planted_note_changes_no_mode_or_decision() {
        let root = dir();
        let first = SessionModes::open(root.path(), true, NOW);
        first
            .set(
                "claude-code",
                "s-live",
                Mode::Audit,
                600,
                "user_prompt_expansion",
                NOW,
            )
            .unwrap();
        let folder = root.path().join(LOCAL_DIR);
        crate::sensitive_file::create_private_directory(&folder).unwrap();
        let note_path = write_note(
            &folder,
            &note_name(0x91),
            &note("claude-code", "s-live", "refused"),
        );
        let ledger_path = root.path().join(LEDGER_FILE);
        let ledger_before = std::fs::read(&ledger_path).unwrap();
        let active_before = first.active("claude-code", "s-live", NOW);
        let list_before = first.list(NOW);
        assert_eq!(active_before, Some(Mode::Audit));

        let reopened = SessionModes::open(root.path(), true, NOW);
        assert_eq!(
            reopened.drain_orphan_notes(),
            vec![LocalNote {
                harness: "claude-code".into(),
                session_id: "s-live".into(),
                created_at: NOW,
                expires_at: NOW + 600,
                kind: "refused".into(),
            }],
            "the note's only effect is the orphan note"
        );
        assert_eq!(
            reopened.active("claude-code", "s-live", NOW),
            active_before,
            "the live session's stored mode is unchanged"
        );
        assert_eq!(
            reopened.list(NOW),
            list_before,
            "no new mode or grant for any session"
        );
        assert_eq!(reopened.list(NOW).len(), 1);
        assert_eq!(
            std::fs::read(&ledger_path).unwrap(),
            ledger_before,
            "the ledger is byte-identical"
        );
        assert!(!note_path.exists(), "the scanned note was voided");
    }

    /// review #9476: a symlink at an ancestor of the ledger folder is refused by
    /// the component walk, so the reachable note is never read or deleted.
    #[cfg(unix)]
    #[test]
    fn an_ancestor_swapped_for_a_link_is_refused() {
        let root = dir();
        let real_parent = root.path().join("real-parent");
        crate::sensitive_file::create_private_directory(&real_parent).unwrap();
        let ledger = real_parent.join("ledger");
        crate::sensitive_file::create_private_directory(&ledger).unwrap();
        let folder = ledger.join(LOCAL_DIR);
        crate::sensitive_file::create_private_directory(&folder).unwrap();
        let note_path = write_note(
            &folder,
            &note_name(0x61),
            &note("claude-code", "s-ancestor", "refused"),
        );
        let before = std::fs::read(&note_path).unwrap();

        let link_parent = root.path().join("link-parent");
        std::os::unix::fs::symlink(&real_parent, &link_parent).unwrap();
        let linked_ledger = link_parent.join("ledger");

        assert!(scan_local_notes(&linked_ledger).is_empty());
        assert!(note_path.exists(), "the reachable note survives");
        assert_eq!(std::fs::read(&note_path).unwrap(), before);
    }

    /// review #9454: a folder with any group/other bit is refused whole.
    #[cfg(unix)]
    #[test]
    fn a_non_private_folder_is_not_scanned() {
        use std::os::unix::fs::PermissionsExt;

        let root = dir();
        let folder = root.path().join(LOCAL_DIR);
        crate::sensitive_file::create_private_directory(&folder).unwrap();
        let note_path = write_note(
            &folder,
            &note_name(0x51),
            &note("claude-code", "s-open", "refused"),
        );
        let before = std::fs::read(&note_path).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();

        let modes = SessionModes::open(root.path(), true, NOW);
        assert!(modes.drain_orphan_notes().is_empty());
        assert!(note_path.exists(), "the note survives");
        assert_eq!(std::fs::read(&note_path).unwrap(), before);
    }

    #[test]
    fn seeded_duration_property_enforces_valid_bounds_and_offline_roundtrip() {
        let mut seed: u64 = 0x5EED_7133_2026_1215;
        let mut next_u64 = || {
            seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        const NOW_TS: u64 = 1_800_000_000;
        const RFC3339_MAX_4_DIGIT_YEAR_SECS: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z
        const JS_MAX_SAFE_SECS: u64 = 9_007_199_254_740_991 / 1000;

        let dir = dir();
        let modes = SessionModes::open(dir.path(), true, NOW_TS);
        let policy: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join(POLICY_FILE)).unwrap()).unwrap();
        assert_eq!(
            policy["max_duration_secs"],
            serde_json::json!(MAX_DURATION_SECS)
        );

        // Explicit milestone boundary fixtures + 200 seeded samples across sub-min, multi-day/year, and overflow.
        let mut cases = vec![
            (0, false),
            (59, false),
            (MIN_DURATION_SECS, true),
            (48 * 3600, true),
            (7 * 86_400, true),
            (30 * 86_400, true),
            (365 * 86_400, true),
            (100 * 31_536_000, true),
            (MAX_DURATION_SECS, true),
            (MAX_DURATION_SECS + 1, false),
            (u64::MAX, false),
        ];
        for i in 0..200 {
            let secs = match i % 4 {
                0 => next_u64() % MIN_DURATION_SECS,
                1 => MIN_DURATION_SECS + (next_u64() % (MAX_DURATION_SECS - MIN_DURATION_SECS + 1)),
                2 => MAX_DURATION_SECS + 1 + (next_u64() % 1_000_000_000),
                _ => {
                    let span = 86_400..=(365 * 86_400 * 50);
                    span.start() + (next_u64() % (span.end() - span.start() + 1))
                }
            };
            let ok = (MIN_DURATION_SECS..=MAX_DURATION_SECS).contains(&secs);
            cases.push((secs, ok));
        }

        for (idx, (secs, expect_ok)) in cases.into_iter().enumerate() {
            let sid = format!("prop-{idx}");
            let res = modes.set("pi", &sid, Mode::Offline, secs, "pi_command", NOW_TS);
            if !expect_ok {
                assert_eq!(
                    res,
                    Err(SetError::InvalidDuration),
                    "seed={seed:#x} secs={secs}"
                );
                continue;
            }
            let entry = res.unwrap_or_else(|e| panic!("seed={seed:#x} secs={secs} failed: {e}"));
            assert_eq!(entry.expires_at, NOW_TS + secs, "secs={secs}");
            assert!(
                entry.expires_at <= RFC3339_MAX_4_DIGIT_YEAR_SECS,
                "secs={secs}"
            );
            assert!(entry.expires_at <= JS_MAX_SAFE_SECS, "secs={secs}");
            assert!(entry.is_active(NOW_TS + secs - 1));
            assert!(!entry.is_active(NOW_TS + secs));
            assert_eq!(modes.active("pi", &sid, NOW_TS), Some(Mode::Offline));
            assert!(modes.end("pi", &sid, NOW_TS).unwrap());
        }
    }

    #[test]
    fn wave5_r18_c1_c2_signs_all_modes_and_rejects_newlines() {
        let dir = dir();
        let modes = SessionModes::open(dir.path(), true, NOW);
        let audit = modes
            .set("claude-code", "s-audit", Mode::Audit, 600, "x", NOW)
            .unwrap();
        assert!(audit.signature.is_some());
        assert_eq!(
            modes.set("claude-code", "s-nl", Mode::Audit, 600, "a\nb", NOW),
            Err(SetError::InvalidSessionId)
        );
        // Unsigned reloaded Audit entry must be rejected when `signed == true`.
        let mut forged = audit.clone();
        forged.signature = None;
        let ledger = serde_json::json!({ "version": 1, "entries": [forged] });
        std::fs::write(
            dir.path().join(LEDGER_FILE),
            serde_json::to_vec(&ledger).unwrap(),
        )
        .unwrap();
        let reopened = SessionModes::open(dir.path(), true, NOW);
        assert_eq!(reopened.active("claude-code", "s-audit", NOW), None);
        // Signed entry with newline in `grant_id` must be rejected.
        let mut nl_entry = audit;
        nl_entry.grant_id = "bad\ngrant".into();
        assert!(!verify_entry_signature(&nl_entry, None));
    }

    #[test]
    fn global_timed_modes_roundtrip_persist_and_exclude_from_session_list() {
        let dir = dir();
        let modes = SessionModes::open(dir.path(), true, NOW);
        assert_eq!(
            modes.set_global(Mode::Offline, 600, "operator_cli", NOW),
            Err(SetError::OfflineUnsupported)
        );
        let entry = modes
            .set_global(Mode::Audit, 600, "operator_cli", NOW)
            .unwrap();
        assert!(entry.signature.is_some());
        assert_eq!(entry.harness, GLOBAL_HARNESS);
        assert_eq!(entry.session_id, GLOBAL_SESSION_ID);
        assert_eq!(modes.global_active(NOW).map(|e| e.mode), Some(Mode::Audit));
        assert!(
            modes.list(NOW).iter().all(|e| e.harness != GLOBAL_HARNESS),
            "per-session list must exclude internal global entry"
        );

        // Survives reopen from disk
        let reopened = SessionModes::open(dir.path(), true, NOW + 60);
        assert_eq!(
            reopened.global_active(NOW + 60).map(|e| e.mode),
            Some(Mode::Audit)
        );
        assert!(reopened.global_active(NOW + 601).is_none());
        assert!(reopened.end_global(NOW + 60).unwrap());
        assert!(reopened.global_active(NOW + 60).is_none());
    }
}
