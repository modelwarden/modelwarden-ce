//! Cross-harness concurrent file-edit lease guard (`file_leases`).
//!
//! Tracks short-lived advisory/enforced leases keyed by normalized target file
//! path so multiple concurrent agent sessions (across Claude Code, Codex,
//! OpenCode, pi, ZCode, MCP, or direct proxy clients) do not silently stomp on
//! each other's in-flight edits.
//!
//! Security & privacy invariants:
//! - Never stores file contents, tool arguments, or environment secret values.
//! - Normalizes paths safely (lexical `.` / `..` collapse, optional `cwd`
//!   anchoring, non-panicking ancestor canonicalization) and strips control chars.
//! - Strictly bounded in memory (`MAX_ACTIVE_LEASES`) via LRU eviction and
//!   TTL expiry.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::command_facts::{self, CommandFacts, Dialect};
use crate::file_effects::{FileEffect, file_effects};
use crate::session_ledger::{extract_patch_paths, extract_structured_paths};

/// Default file-edit lease TTL (seconds).
pub const DEFAULT_FILE_LEASE_TTL_SECS: u64 = 120;
/// Minimum allowed configured file-edit lease TTL (seconds).
pub const MIN_FILE_LEASE_TTL_SECS: u64 = 1;
/// Maximum allowed configured file-edit lease TTL (seconds, 24h).
pub const MAX_FILE_LEASE_TTL_SECS: u64 = 86_400;
/// Upper bound on active leases retained in memory.
pub const MAX_ACTIVE_LEASES: usize = 4096;

const MAX_SESSION_ID_CHARS: usize = 256;
const MAX_CLIENT_LABEL_CHARS: usize = 64;
const MAX_CONFLICT_MSG_PATHS: usize = 4;

fn default_ttl_secs() -> u64 {
    DEFAULT_FILE_LEASE_TTL_SECS
}

/// How the proxy responds when another active session holds a lease on a
/// file target being written, edited, patched, moved, or deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileLeaseMode {
    /// Disabled: no leases tracked and no conflict checks performed.
    Off,
    /// Record audit/telemetry and emit response warning headers without blocking.
    #[default]
    Warn,
    /// Escalate conflicting writes through interactive operator approval.
    Ask,
    /// Block conflicting writes immediately with an actionable message.
    Deny,
}

impl FileLeaseMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }
}

/// Configuration for the cross-harness concurrent file-edit lease guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileLeaseConfig {
    /// Conflict enforcement mode (`off`, `warn`, `ask`, `deny`).
    #[serde(default)]
    pub mode: FileLeaseMode,
    /// Lease TTL in seconds (bounded `1..=86400`, default `120`).
    #[serde(default = "default_ttl_secs")]
    pub ttl_secs: u64,
}

impl Default for FileLeaseConfig {
    fn default() -> Self {
        Self {
            mode: FileLeaseMode::default(),
            ttl_secs: DEFAULT_FILE_LEASE_TTL_SECS,
        }
    }
}

impl FileLeaseConfig {
    /// Validate bounds for persistence/startup configuration checks.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.ttl_secs < MIN_FILE_LEASE_TTL_SECS || self.ttl_secs > MAX_FILE_LEASE_TTL_SECS {
            errors.push(format!(
                "file_leases.ttl_secs must be between {MIN_FILE_LEASE_TTL_SECS} and {MAX_FILE_LEASE_TTL_SECS}"
            ));
        }
        errors
    }

    /// Configured TTL in milliseconds, safely clamped within allowed bounds.
    pub fn ttl_ms(&self) -> u64 {
        self.ttl_secs
            .clamp(MIN_FILE_LEASE_TTL_SECS, MAX_FILE_LEASE_TTL_SECS)
            .saturating_mul(1000)
    }
}

/// Active lease snapshot returned to inspection callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileLeaseRecord {
    pub path: String,
    pub session_id: String,
    pub holder_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    pub acquired_at_ms: u64,
    pub last_refreshed_at_ms: u64,
    pub expires_at_ms: u64,
    pub remaining_ttl_ms: u64,
}

/// Structured cross-session conflict detail (never contains file contents or secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileLeaseConflict {
    pub path: String,
    pub holder_session_id: String,
    pub holder_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_client: Option<String>,
    pub remaining_ttl_ms: u64,
    pub expires_at_ms: u64,
}

/// Result of attempting to acquire/refresh leases for a single tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileLeaseAcquireOutcome {
    Off,
    SkippedNoSession,
    NoPaths,
    Acquired {
        acquired: Vec<String>,
        refreshed: Vec<String>,
    },
    Conflict {
        conflicts: Vec<FileLeaseConflict>,
        acquired: Vec<String>,
        refreshed: Vec<String>,
    },
}

impl FileLeaseAcquireOutcome {
    pub fn conflicts(&self) -> &[FileLeaseConflict] {
        match self {
            Self::Conflict { conflicts, .. } => conflicts,
            _ => &[],
        }
    }
}

/// Input parameters for checking and acquiring leases for one tool call.
#[derive(Debug, Clone, Copy)]
pub struct AcquireLeaseRequest<'a> {
    pub session_id: &'a str,
    pub client: Option<&'a str>,
    pub cwd: Option<&'a str>,
    pub paths: &'a [String],
    pub mode: FileLeaseMode,
    pub ttl_ms: u64,
    pub now_epoch_ms: u64,
}

#[derive(Debug, Clone)]
struct FileLeaseEntry {
    path: String,
    session_id: String,
    holder_label: String,
    client: Option<String>,
    acquired_at_ms: u64,
    last_refreshed_at_ms: u64,
    expires_at_ms: u64,
    /// Monotonic deadline preventing wall-clock rollbacks from extending leases (R20-L-05).
    expires_at_mono: Option<std::time::Instant>,
    /// True when the lease covers descendants under `path` (e.g. `rm -r <dir>`, R20-L-04).
    recursive: bool,
    /// Cached Unix `(dev, ino)` captured at acquisition so hardlinks conflict even if unlinked (R20-L-03).
    #[cfg(unix)]
    file_id: Option<(u64, u64)>,
    lru_seq: u64,
}

impl FileLeaseEntry {
    fn is_expired(&self, now_epoch_ms: u64, mono_now: std::time::Instant) -> bool {
        self.expires_at_ms <= now_epoch_ms || self.expires_at_mono.is_some_and(|dl| mono_now >= dl)
    }

    fn to_record(&self, now_epoch_ms: u64) -> FileLeaseRecord {
        FileLeaseRecord {
            path: self.path.clone(),
            session_id: self.session_id.clone(),
            holder_label: self.holder_label.clone(),
            client: self.client.clone(),
            acquired_at_ms: self.acquired_at_ms,
            last_refreshed_at_ms: self.last_refreshed_at_ms,
            expires_at_ms: self.expires_at_ms,
            remaining_ttl_ms: self.expires_at_ms.saturating_sub(now_epoch_ms),
        }
    }
}

fn is_strict_path_ancestor(ancestor: &str, descendant: &str) -> bool {
    if ancestor == "/" {
        return descendant.starts_with('/') && descendant.len() > 1;
    }
    descendant.starts_with(ancestor) && descendant.as_bytes().get(ancestor.len()) == Some(&b'/')
}

fn paths_overlap(a: &str, a_recursive: bool, b: &str, b_recursive: bool) -> bool {
    a == b
        || (a_recursive && is_strict_path_ancestor(a, b))
        || (b_recursive && is_strict_path_ancestor(b, a))
}

#[derive(Debug)]
struct StoreInner {
    by_path: HashMap<String, FileLeaseEntry>,
    lru_order: BTreeMap<u64, String>,
    next_seq: u64,
    max_leases: usize,
}

impl StoreInner {
    fn new(max_leases: usize) -> Self {
        Self {
            by_path: HashMap::new(),
            lru_order: BTreeMap::new(),
            next_seq: 1,
            max_leases: max_leases.max(1),
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    fn remove_path_entry(&mut self, path: &str) -> bool {
        if let Some(removed) = self.by_path.remove(path) {
            self.lru_order.remove(&removed.lru_seq);
            true
        } else {
            false
        }
    }

    fn prune_expired(&mut self, now_epoch_ms: u64) -> usize {
        let mono_now = std::time::Instant::now();
        let expired: Vec<String> = self
            .by_path
            .iter()
            .filter(|(_, entry)| entry.is_expired(now_epoch_ms, mono_now))
            .map(|(path, _)| path.clone())
            .collect();
        let count = expired.len();
        for path in expired {
            self.remove_path_entry(&path);
        }
        count
    }

    /// Evict the oldest lease from the session currently holding the most
    /// active leases (preferring `requesting_session` on ties), so one noisy
    /// session cannot evict another session's active leases while staying
    /// bounded by `max_leases`.
    fn evict_one_for_session(&mut self, requesting_session: &str) -> bool {
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for entry in self.by_path.values() {
            *counts.entry(entry.session_id.as_str()).or_insert(0) += 1;
        }
        let Some(&max_count) = counts.values().max() else {
            return false;
        };
        let prefer_self = counts.get(requesting_session).copied() == Some(max_count);
        let target_path = if prefer_self {
            self.lru_order
                .iter()
                .find(|(_, path)| {
                    self.by_path
                        .get(*path)
                        .is_some_and(|e| e.session_id == requesting_session)
                })
                .map(|(_, path)| path.clone())
        } else {
            self.lru_order
                .iter()
                .find(|(_, path)| {
                    self.by_path
                        .get(*path)
                        .and_then(|e| counts.get(e.session_id.as_str()).copied())
                        == Some(max_count)
                })
                .map(|(_, path)| path.clone())
        };
        if let Some(path) = target_path {
            self.remove_path_entry(&path)
        } else {
            false
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert_same_session(
        &mut self,
        path: String,
        recursive: bool,
        session_id: &str,
        holder_label: &str,
        client: Option<&str>,
        ttl_ms: u64,
        now_epoch_ms: u64,
    ) -> bool {
        let ttl_ms = ttl_ms.max(1);
        let expires_at_ms = now_epoch_ms.saturating_add(ttl_ms);
        let expires_at_mono =
            std::time::Instant::now().checked_add(std::time::Duration::from_millis(ttl_ms));
        #[cfg(unix)]
        let file_id = Path::new(&path)
            .is_absolute()
            .then(|| unix_file_id(&path))
            .flatten();
        if let Some(existing) = self.by_path.get_mut(&path) {
            let old_seq = existing.lru_seq;
            self.lru_order.remove(&old_seq);
            let new_seq = self.alloc_seq();
            if let Some(existing) = self.by_path.get_mut(&path) {
                existing.last_refreshed_at_ms = now_epoch_ms;
                existing.expires_at_ms = expires_at_ms;
                existing.expires_at_mono = expires_at_mono;
                existing.recursive |= recursive;
                #[cfg(unix)]
                if existing.file_id.is_none() {
                    existing.file_id = file_id;
                }
                existing.lru_seq = new_seq;
                if let Some(c) = client {
                    existing.client = Some(c.to_string());
                }
            }
            self.lru_order.insert(new_seq, path);
            return false; // refreshed
        }

        while self.by_path.len() >= self.max_leases {
            if !self.evict_one_for_session(session_id) {
                break;
            }
        }
        let seq = self.alloc_seq();
        self.lru_order.insert(seq, path.clone());
        self.by_path.insert(
            path.clone(),
            FileLeaseEntry {
                path,
                session_id: session_id.to_string(),
                holder_label: holder_label.to_string(),
                client: client.map(str::to_string),
                acquired_at_ms: now_epoch_ms,
                last_refreshed_at_ms: now_epoch_ms,
                expires_at_ms,
                expires_at_mono,
                recursive,
                #[cfg(unix)]
                file_id,
                lru_seq: seq,
            },
        );
        true // newly acquired
    }
}

/// Thread-safe, bounded, TTL-expiring file-edit lease store.
#[derive(Debug)]
pub struct FileLeaseStore {
    inner: Mutex<StoreInner>,
}

impl Default for FileLeaseStore {
    fn default() -> Self {
        Self::new()
    }
}

impl FileLeaseStore {
    /// Construct a store bounded to [`MAX_ACTIVE_LEASES`].
    pub fn new() -> Self {
        Self::with_capacity(MAX_ACTIVE_LEASES)
    }

    /// Construct a store with a custom maximum active lease cap (clamped >= 1).
    pub fn with_capacity(max_leases: usize) -> Self {
        Self {
            inner: Mutex::new(StoreInner::new(max_leases)),
        }
    }

    /// Check conflicts without acquiring or refreshing any leases (dry-run).
    pub fn check_conflicts(&self, req: AcquireLeaseRequest<'_>) -> FileLeaseAcquireOutcome {
        self.evaluate_acquire(req, false)
    }

    /// Check conflicts and acquire/refresh leases for all normalized targets.
    ///
    /// - `Off`: immediate no-op without lock acquisition.
    /// - Empty/blank `session_id`: skipped safely (no cross-client anonymous lockouts).
    /// - Same `session_id` on an active path: refreshes TTL without conflict.
    /// - Different active `session_id`: records `FileLeaseConflict`. In `Ask`/`Deny`,
    ///   does not overwrite the holder or partially acquire non-conflicting paths so
    ///   blocked calls leave lease state clean; in `Warn`, preserves active conflicting
    ///   holders and acquires/refreshes remaining unheld/owned paths.
    pub fn acquire_or_check(&self, req: AcquireLeaseRequest<'_>) -> FileLeaseAcquireOutcome {
        self.evaluate_acquire_with_recursive(req, &[], true)
    }

    /// Additive recursive-aware variant of [`Self::acquire_or_check`] so
    /// recursive deletes (`rm -r <dir>`) conflict with active leases on
    /// descendant files and vice versa (R20-L-04).
    pub fn acquire_or_check_with_recursive(
        &self,
        req: AcquireLeaseRequest<'_>,
        recursive_paths: &[String],
    ) -> FileLeaseAcquireOutcome {
        self.evaluate_acquire_with_recursive(req, recursive_paths, true)
    }

    fn evaluate_acquire(
        &self,
        req: AcquireLeaseRequest<'_>,
        commit: bool,
    ) -> FileLeaseAcquireOutcome {
        self.evaluate_acquire_with_recursive(req, &[], commit)
    }

    fn evaluate_acquire_with_recursive(
        &self,
        req: AcquireLeaseRequest<'_>,
        recursive_paths: &[String],
        commit: bool,
    ) -> FileLeaseAcquireOutcome {
        if req.mode == FileLeaseMode::Off {
            return FileLeaseAcquireOutcome::Off;
        }
        let Some(clean_session) = sanitize_session_id(req.session_id) else {
            return FileLeaseAcquireOutcome::SkippedNoSession;
        };
        let normalized_paths = normalize_unique_paths(req.paths, req.cwd);
        if normalized_paths.is_empty() {
            return FileLeaseAcquireOutcome::NoPaths;
        }
        let recursive_set: BTreeSet<String> = normalize_unique_paths(recursive_paths, req.cwd)
            .into_iter()
            .collect();

        let holder_label = redact_session_label(&clean_session);
        let clean_client = sanitize_client_label(req.client);
        let mono_now = std::time::Instant::now();

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.prune_expired(req.now_epoch_ms);

        let mut conflicts = Vec::new();
        for path in &normalized_paths {
            let is_rec = recursive_set.contains(path);
            let mut matched_key: Option<String> = None;
            if inner.by_path.contains_key(path) {
                matched_key = Some(path.clone());
            } else {
                // Hardlink/inode alias check on Unix (R18-F2 / R20-L-03) and
                // recursive ancestor/descendant overlap check (R20-L-04).
                #[cfg(unix)]
                let cand_id = Path::new(path)
                    .is_absolute()
                    .then(|| unix_file_id(path))
                    .flatten();
                for (existing_path, existing) in &inner.by_path {
                    if existing.session_id == clean_session
                        || existing.is_expired(req.now_epoch_ms, mono_now)
                    {
                        continue;
                    }
                    if paths_overlap(path, is_rec, existing_path, existing.recursive) {
                        matched_key = Some(existing_path.clone());
                        break;
                    }
                    #[cfg(unix)]
                    if let Some(cid) = cand_id {
                        let existing_id = existing.file_id.or_else(|| {
                            Path::new(existing_path)
                                .is_absolute()
                                .then(|| unix_file_id(existing_path))
                                .flatten()
                        });
                        if existing_id == Some(cid) {
                            matched_key = Some(existing_path.clone());
                            break;
                        }
                    }
                }
            }
            if let Some(key) = matched_key
                && let Some(existing) = inner.by_path.get(&key)
                && existing.session_id != clean_session
                && !existing.is_expired(req.now_epoch_ms, mono_now)
            {
                conflicts.push(FileLeaseConflict {
                    path: path.clone(),
                    holder_session_id: existing.session_id.clone(),
                    holder_label: existing.holder_label.clone(),
                    holder_client: existing.client.clone(),
                    remaining_ttl_ms: existing.expires_at_ms.saturating_sub(req.now_epoch_ms),
                    expires_at_ms: existing.expires_at_ms,
                });
            }
        }

        if !commit
            || (!conflicts.is_empty()
                && matches!(req.mode, FileLeaseMode::Ask | FileLeaseMode::Deny))
        {
            if conflicts.is_empty() {
                return FileLeaseAcquireOutcome::Acquired {
                    acquired: Vec::new(),
                    refreshed: Vec::new(),
                };
            }
            return FileLeaseAcquireOutcome::Conflict {
                conflicts,
                acquired: Vec::new(),
                refreshed: Vec::new(),
            };
        }

        let mut acquired = Vec::new();
        let mut refreshed = Vec::new();
        for path in normalized_paths {
            let is_rec = recursive_set.contains(&path);
            let held_by_other = inner.by_path.iter().any(|(existing_path, existing)| {
                existing.session_id != clean_session
                    && !existing.is_expired(req.now_epoch_ms, mono_now)
                    && paths_overlap(&path, is_rec, existing_path, existing.recursive)
            });
            if held_by_other {
                continue;
            }
            if inner.upsert_same_session(
                path.clone(),
                is_rec,
                &clean_session,
                &holder_label,
                clean_client.as_deref(),
                req.ttl_ms,
                req.now_epoch_ms,
            ) {
                acquired.push(path);
            } else {
                refreshed.push(path);
            }
        }

        if conflicts.is_empty() {
            FileLeaseAcquireOutcome::Acquired {
                acquired,
                refreshed,
            }
        } else {
            FileLeaseAcquireOutcome::Conflict {
                conflicts,
                acquired,
                refreshed,
            }
        }
    }

    /// Release a single normalized path lease. When `session_id` is `Some`,
    /// only releases if currently held by that sanitized session.
    pub fn release_path(
        &self,
        session_id: Option<&str>,
        path: &str,
        cwd: Option<&str>,
        now_epoch_ms: u64,
    ) -> usize {
        let Some(norm_path) = normalize_lease_path(path, cwd) else {
            return 0;
        };
        let wanted_session = match session_id {
            Some(raw) => match sanitize_session_id(raw) {
                Some(clean) => Some(clean),
                None => return 0,
            },
            None => None,
        };
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.prune_expired(now_epoch_ms);
        let matches_owner = inner.by_path.get(&norm_path).is_some_and(|entry| {
            wanted_session
                .as_deref()
                .is_none_or(|wanted| entry.session_id == wanted)
        });
        if matches_owner && inner.remove_path_entry(&norm_path) {
            1
        } else {
            0
        }
    }

    /// Release all active leases currently held by `session_id`.
    pub fn release_session(&self, session_id: &str, now_epoch_ms: u64) -> usize {
        let Some(clean_session) = sanitize_session_id(session_id) else {
            return 0;
        };
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.prune_expired(now_epoch_ms);
        let to_remove: Vec<String> = inner
            .by_path
            .iter()
            .filter(|(_, entry)| entry.session_id == clean_session)
            .map(|(path, _)| path.clone())
            .collect();
        let count = to_remove.len();
        for path in to_remove {
            inner.remove_path_entry(&path);
        }
        count
    }

    /// Remove all leases expired at or before `now_epoch_ms`.
    pub fn prune_expired(&self, now_epoch_ms: u64) -> usize {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.prune_expired(now_epoch_ms)
    }

    /// Return a snapshot of all currently active (unexpired) leases, sorted
    /// deterministically by normalized path.
    pub fn active_leases(&self, now_epoch_ms: u64) -> Vec<FileLeaseRecord> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.prune_expired(now_epoch_ms);
        let mut out: Vec<FileLeaseRecord> = inner
            .by_path
            .values()
            .map(|entry| entry.to_record(now_epoch_ms))
            .collect();
        out.sort_by(|a, b| a.path.cmp(&b.path).then(a.session_id.cmp(&b.session_id)));
        out
    }

    /// Remove all tracked leases regardless of TTL.
    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.by_path.clear();
        inner.lru_order.clear();
    }
}

/// Current UNIX timestamp in milliseconds (monotonic fallback 0 only if clock < epoch).
pub fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Strip ASCII control characters and truncate a session identifier cleanly.
pub fn sanitize_session_id(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(MAX_SESSION_ID_CHARS)
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Produce a redacted human-readable session label without exposing secrets or tokens.
pub fn redact_session_label(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string();
    let redacted = crate::redaction::redact_text(&clean);
    let chars: Vec<char> = redacted.chars().collect();
    if chars.len() <= 24 {
        return redacted;
    }
    let head: String = chars[..10].iter().collect();
    let tail: String = chars[chars.len() - 6..].iter().collect();
    format!("{head}…{tail}")
}

fn sanitize_client_label(raw: Option<&str>) -> Option<String> {
    raw.and_then(|s| {
        let cleaned: String = s
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .chars()
            .take(MAX_CLIENT_LABEL_CHARS)
            .collect();
        (!cleaned.is_empty()).then_some(cleaned)
    })
}

/// Normalize a candidate file path for lease comparison without panicking.
///
/// Behavior:
/// - Strips ASCII control characters (`\0`, `\r`, `\n`, etc.).
/// - Rejects empty values, CLI flags (`-...`), URLs (`://`), and unexpanded shell expressions.
/// - Anchors relative paths against `cwd` when supplied.
/// - Performs lexical normalization (`.`, `..`, duplicate slashes, trailing slashes).
/// - Resolves symlinks safely via existing path or nearest existing ancestor directory when
///   `lexical.is_absolute()`; relative paths (absent or relative `cwd`) stay strictly lexical
///   and never resolve against the proxy's own working directory.
pub fn normalize_lease_path(raw: &str, cwd: Option<&str>) -> Option<String> {
    let clean_raw = clean_path_token(raw)?;
    if clean_raw.starts_with('-') || clean_raw.contains("://") || clean_raw.contains('`') {
        return None;
    }

    let candidate_buf = if Path::new(&clean_raw).is_absolute() || clean_raw.starts_with('/') {
        PathBuf::from(&clean_raw)
    } else if let Some(base_raw) = cwd.and_then(clean_path_token) {
        let mut combined = PathBuf::from(base_raw);
        combined.push(&clean_raw);
        combined
    } else {
        PathBuf::from(&clean_raw)
    };

    let lexical = lexical_normalize_path(&candidate_buf);
    let lexical_str = path_to_clean_string(&lexical)?;
    if lexical_str.is_empty() {
        return None;
    }

    let resolved = if lexical.is_absolute() {
        canonicalize_safe(&lexical).unwrap_or(lexical)
    } else {
        lexical
    };
    path_to_clean_string(&resolved)
}

fn clean_path_token(raw: &str) -> Option<String> {
    let filtered: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string();
    (!filtered.is_empty()).then_some(filtered)
}

fn normalize_unique_paths(raw_paths: &[String], cwd: Option<&str>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in raw_paths {
        if let Some(norm) = normalize_lease_path(raw, cwd)
            && seen.insert(norm.clone())
        {
            out.push(norm);
        }
    }
    out
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut is_abs = false;
    let mut normal_segments: Vec<std::ffi::OsString> = Vec::new();

    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => {
                out.push(prefix.as_os_str());
                is_abs = true;
            }
            Component::RootDir => {
                if !is_abs {
                    out.push(Component::RootDir.as_os_str());
                    is_abs = true;
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(last) = normal_segments.last() {
                    if last != ".." {
                        normal_segments.pop();
                    } else if !is_abs {
                        normal_segments.push(comp.as_os_str().to_os_string());
                    }
                } else if !is_abs {
                    normal_segments.push(comp.as_os_str().to_os_string());
                }
            }
            Component::Normal(seg) => {
                if !seg.is_empty() {
                    normal_segments.push(seg.to_os_string());
                }
            }
        }
    }

    if !is_abs && normal_segments.is_empty() {
        return PathBuf::from(".");
    }
    for seg in normal_segments {
        out.push(seg);
    }
    out
}

fn canonicalize_safe(lexical: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(lexical) {
        return Some(canon);
    }
    let mut cur = lexical.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    // Walk up bounded components to resolve symlinked parent directories.
    while let Some(name) = cur.file_name().map(|s| s.to_os_string()) {
        tail.push(name);
        if !cur.pop() {
            return None;
        }
        if !cur.as_os_str().is_empty()
            && let Ok(mut canon) = std::fs::canonicalize(&cur)
        {
            for seg in tail.into_iter().rev() {
                canon.push(seg);
            }
            return Some(canon);
        }
    }
    None
}

#[cfg(unix)]
fn unix_file_id(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    meta.file_type()
        .is_file()
        .then_some((meta.dev(), meta.ino()))
}

fn path_to_clean_string(path: &Path) -> Option<String> {
    let text = path.to_string_lossy();
    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        None
    } else if trimmed.len() > 1 && trimmed.ends_with('/') {
        let no_slash = trimmed.trim_end_matches('/').trim_end();
        if no_slash.is_empty() {
            Some("/".to_string())
        } else {
            Some(no_slash.to_string())
        }
    } else {
        Some(trimmed.to_string())
    }
}

/// Extract mutating target file paths from a tool call, reusing ModelWarden's
/// `extract_structured_paths`, `extract_patch_paths`, and `file_effects(&CommandFacts)`.
///
/// Pure read/search/web tools always return an empty vector.
pub fn extract_mutating_paths(tool_name: &str, arguments: &Value) -> Vec<String> {
    extract_mutating_paths_with_facts(tool_name, arguments, None)
}

/// Variant of [`extract_mutating_paths`] accepting precomputed [`CommandFacts`]
/// to avoid redundant shell parsing inside the proxy pipeline.
pub fn extract_mutating_paths_with_facts(
    tool_name: &str,
    arguments: &Value,
    precomputed_facts: Option<&CommandFacts>,
) -> Vec<String> {
    let lower = tool_name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return Vec::new();
    }

    // Claude / Anthropic view operation on text editors is strictly read-only.
    if (lower == "str_replace_editor" || lower == "str_replace_based_edit_tool")
        && arguments
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(|cmd| cmd.eq_ignore_ascii_case("view"))
    {
        return Vec::new();
    }

    // Builtin patch-split view markers override generic naming when present.
    let builtin_op = arguments
        .get("_builtin_operation")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    if matches!(
        builtin_op.as_deref(),
        Some("add_file" | "update_file" | "delete_file" | "move_file")
    ) {
        let mut raw = Vec::new();
        extract_structured_paths(arguments, &mut raw);
        return dedupe_raw_paths(raw);
    }

    if is_read_or_web_tool(&lower) {
        return Vec::new();
    }

    if is_shell_tool(&lower) {
        let Some(cmd) = extract_shell_command_text(arguments) else {
            return Vec::new();
        };
        let owned_facts;
        let facts = match precomputed_facts {
            Some(f) => f,
            None => {
                let dialect = if lower.contains("powershell") || lower == "pwsh" {
                    Dialect::PowerShell
                } else {
                    Dialect::PosixShell
                };
                owned_facts = command_facts::analyze(dialect, &cmd);
                &owned_facts
            }
        };
        let mut raw = Vec::new();
        for target in file_effects(facts) {
            if matches!(target.effect, FileEffect::MakeDirectory) {
                continue;
            }
            if !target.path.trim().is_empty() {
                raw.push(target.path);
            }
            if let (
                Some(dest),
                FileEffect::CopiedFrom { source } | FileEffect::MovedFrom { source },
            ) = (target.destination.as_ref(), &target.effect)
            {
                let dest_trimmed = dest.trim();
                if !dest_trimmed.is_empty() && !raw.iter().any(|p| p == dest_trimmed) {
                    if let Some(file_name) = Path::new(source.trim_end_matches('/')).file_name() {
                        let joined = Path::new(dest_trimmed).join(file_name);
                        raw.push(joined.to_string_lossy().into_owned());
                    } else {
                        raw.push(dest_trimmed.to_string());
                    }
                }
            }
        }
        extract_patch_paths(&cmd, &mut raw);
        return dedupe_raw_paths(raw);
    }

    if is_mutating_file_tool(&lower) {
        let mut raw = Vec::new();
        extract_structured_paths(arguments, &mut raw);
        return dedupe_raw_paths(raw);
    }

    Vec::new()
}

fn is_read_or_web_tool(lower: &str) -> bool {
    matches!(
        lower,
        "read"
            | "read_file"
            | "view_file"
            | "view_file_outline"
            | "view_code_item"
            | "list_dir"
            | "list_directory"
            | "glob"
            | "grep"
            | "grep_search"
            | "find_by_name"
            | "ls"
            | "cat"
            | "search_files"
            | "notebookread"
            | "read_resource"
            | "webfetch"
            | "web_fetch"
            | "websearch"
            | "web_search"
            | "search_web"
            | "fetch_url"
            | "read_url_content"
            | "http_request"
            | "web_search_call"
    ) || lower.contains("web_search")
        || lower.contains("webfetch")
}

fn is_shell_tool(lower: &str) -> bool {
    matches!(
        lower,
        "bash"
            | "execute_command"
            | "run_command"
            | "shell"
            | "shell_command"
            | "terminal"
            | "exec_command"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "sh"
            | "zsh"
    )
}

fn is_mutating_file_tool(lower: &str) -> bool {
    matches!(
        lower,
        "write"
            | "write_file"
            | "write_to_file"
            | "edit"
            | "edit_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "multiedit"
            | "apply_patch"
            | "apply_patch_call"
            | "create_file"
            | "delete_file"
            | "remove_file"
            | "unlink_file"
            | "move_file"
            | "rename_file"
            | "copy_file"
            | "patch_file"
            | "append_file"
            | "save_file"
            | "truncate_file"
            | "notebookedit"
            | "str_replace_editor"
            | "str_replace_based_edit_tool"
    )
}

fn extract_shell_command_text(arguments: &Value) -> Option<String> {
    if let Some(s) = arguments.as_str() {
        let trimmed = s.trim();
        return (!trimmed.is_empty()).then(|| trimmed.to_string());
    }
    let obj = arguments.as_object()?;
    for key in ["command", "cmd", "CommandLine", "script"] {
        if let Some(val) = obj.get(key).and_then(Value::as_str)
            && !val.trim().is_empty()
        {
            return Some(val.trim().to_string());
        }
    }
    None
}

fn dedupe_raw_paths(raw: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in raw {
        if let Some(clean) = clean_path_token(&item)
            && !clean.starts_with('-')
            && !clean.contains("://")
            && seen.insert(clean.clone())
        {
            out.push(clean);
        }
    }
    out
}

/// Format an actionable operator/agent conflict explanation without exposing secrets or file contents.
pub fn format_conflict_message(conflicts: &[FileLeaseConflict]) -> String {
    if conflicts.is_empty() {
        return String::new();
    }
    let mut parts = Vec::new();
    for c in conflicts.iter().take(MAX_CONFLICT_MSG_PATHS) {
        let client_part = c
            .holder_client
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| format!(" ({s})"))
            .unwrap_or_default();
        let rem_secs = c.remaining_ttl_ms.div_ceil(1000);
        parts.push(format!(
            "`{}` held by session `{}`{} for {}s",
            c.path, c.holder_label, client_part, rem_secs
        ));
    }
    let extra = conflicts.len().saturating_sub(MAX_CONFLICT_MSG_PATHS);
    let suffix = if extra > 0 {
        format!(" (+{extra} more)")
    } else {
        String::new()
    };
    format!(
        "Concurrent file-edit lease conflict: {}{}. Wait for the other session to finish or for the lease TTL to expire.",
        parts.join("; "),
        suffix
    )
}

/// Compact visible-ASCII response header summary (`x-modelwarden-file-lease-warning`).
pub fn format_warning_header(conflicts: &[FileLeaseConflict]) -> String {
    if conflicts.is_empty() {
        return String::new();
    }
    let first = &conflicts[0];
    let rem_secs = first.remaining_ttl_ms.div_ceil(1000);
    let raw = if conflicts.len() == 1 {
        format!(
            "path={} holder={} remaining_s={}",
            first.path, first.holder_label, rem_secs
        )
    } else {
        format!(
            "paths={} first_path={} holder={} remaining_s={}",
            conflicts.len(),
            first.path,
            first.holder_label,
            rem_secs
        )
    };
    raw.chars()
        .map(|c| if c.is_ascii_graphic() { c } else { ' ' })
        .take(384)
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn default_config_is_warn_120s_and_valid() {
        let cfg = FileLeaseConfig::default();
        assert_eq!(cfg.mode, FileLeaseMode::Warn);
        assert_eq!(cfg.ttl_secs, 120);
        assert!(cfg.validate().is_empty());

        let invalid_zero = FileLeaseConfig {
            mode: FileLeaseMode::Deny,
            ttl_secs: 0,
        };
        assert!(!invalid_zero.validate().is_empty());

        let invalid_huge = FileLeaseConfig {
            mode: FileLeaseMode::Ask,
            ttl_secs: MAX_FILE_LEASE_TTL_SECS + 1,
        };
        assert!(!invalid_huge.validate().is_empty());
    }

    #[test]
    fn normalize_lease_path_keeps_relative_paths_lexical_without_process_cwd() {
        let proc_cwd = std::env::current_dir()
            .expect("process cwd")
            .to_string_lossy()
            .into_owned();
        for (raw, cwd, expected) in [
            ("Cargo.toml", None, "Cargo.toml"),
            ("src", None, "src"),
            ("./src/../Cargo.toml", None, "Cargo.toml"),
            (
                "src/lib.rs",
                Some("relative_root"),
                "relative_root/src/lib.rs",
            ),
        ] {
            let norm = normalize_lease_path(raw, cwd).expect("relative path normalizes");
            assert_eq!(norm, expected, "raw={raw:?} cwd={cwd:?}");
            assert!(
                !norm.starts_with(&proc_cwd) && !Path::new(&norm).is_absolute(),
                "must never resolve {raw:?} against process CWD {proc_cwd:?}: got {norm:?}"
            );
        }

        // Absolute cwd with existing symlinked path still canonicalizes safely.
        #[cfg(unix)]
        {
            let tmp = tempfile::tempdir().expect("tempdir");
            let real_dir = tmp.path().join("real");
            let link_dir = tmp.path().join("link");
            std::fs::create_dir_all(&real_dir).unwrap();
            std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
            let norm = normalize_lease_path("file.rs", Some(link_dir.to_string_lossy().as_ref()))
                .expect("abs symlinked path normalizes");
            assert_eq!(
                norm,
                std::fs::canonicalize(&real_dir)
                    .unwrap()
                    .join("file.rs")
                    .to_string_lossy()
            );
        }
    }

    #[test]
    fn same_session_refreshes_and_different_session_conflicts_until_ttl_or_release() {
        let store = FileLeaseStore::new();
        let paths = vec!["src/main.rs".to_string()];

        // Acquire for session A at t=1000 with TTL=5000 (expires at 6000).
        let out1 = store.acquire_or_check(AcquireLeaseRequest {
            session_id: "ses-alpha",
            client: Some("claude-code"),
            cwd: Some("/workspace/repo"),
            paths: &paths,
            mode: FileLeaseMode::Deny,
            ttl_ms: 5000,
            now_epoch_ms: 1000,
        });
        assert_eq!(
            out1,
            FileLeaseAcquireOutcome::Acquired {
                acquired: vec!["/workspace/repo/src/main.rs".into()],
                refreshed: vec![],
            }
        );

        // Same session on normalized equivalent path refreshes without conflict.
        let same_equiv = vec!["./src//sub/../main.rs".to_string()];
        let out2 = store.acquire_or_check(AcquireLeaseRequest {
            session_id: "ses-alpha",
            client: Some("claude-code"),
            cwd: Some("/workspace/repo"),
            paths: &same_equiv,
            mode: FileLeaseMode::Deny,
            ttl_ms: 5000,
            now_epoch_ms: 3000,
        });
        assert_eq!(
            out2,
            FileLeaseAcquireOutcome::Acquired {
                acquired: vec![],
                refreshed: vec!["/workspace/repo/src/main.rs".into()],
            }
        );

        // Different session at t=4000 conflicts with remaining TTL 4000ms (expires at 8000).
        let out3 = store.acquire_or_check(AcquireLeaseRequest {
            session_id: "ses-beta",
            client: Some("codex"),
            cwd: Some("/workspace/repo"),
            paths: &paths,
            mode: FileLeaseMode::Deny,
            ttl_ms: 5000,
            now_epoch_ms: 4000,
        });
        let conflicts = out3.conflicts();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].holder_session_id, "ses-alpha");
        assert_eq!(conflicts[0].path, "/workspace/repo/src/main.rs");
        assert_eq!(conflicts[0].remaining_ttl_ms, 4000);

        // Explicit release_session clears it immediately.
        assert_eq!(store.release_session("ses-alpha", 4001), 1);
        assert!(store.active_leases(4001).is_empty());

        // Session B can acquire now.
        let out4 = store.acquire_or_check(AcquireLeaseRequest {
            session_id: "ses-beta",
            client: Some("codex"),
            cwd: Some("/workspace/repo"),
            paths: &paths,
            mode: FileLeaseMode::Deny,
            ttl_ms: 5000,
            now_epoch_ms: 4002,
        });
        assert_eq!(
            out4,
            FileLeaseAcquireOutcome::Acquired {
                acquired: vec!["/workspace/repo/src/main.rs".into()],
                refreshed: vec![],
            }
        );

        // At TTL boundary t=9002 (4002+5000), lease expires automatically.
        let out5 = store.acquire_or_check(AcquireLeaseRequest {
            session_id: "ses-alpha",
            client: Some("claude-code"),
            cwd: Some("/workspace/repo"),
            paths: &paths,
            mode: FileLeaseMode::Deny,
            ttl_ms: 5000,
            now_epoch_ms: 9002,
        });
        assert_eq!(
            out5,
            FileLeaseAcquireOutcome::Acquired {
                acquired: vec!["/workspace/repo/src/main.rs".into()],
                refreshed: vec![],
            }
        );
    }

    #[test]
    fn warn_mode_reports_conflict_and_preserves_holder_without_losing_unrelated_paths() {
        let store = FileLeaseStore::new();
        store.acquire_or_check(AcquireLeaseRequest {
            session_id: "ses-a",
            client: None,
            cwd: Some("/repo"),
            paths: &["a.rs".into()],
            mode: FileLeaseMode::Warn,
            ttl_ms: 10_000,
            now_epoch_ms: 100,
        });

        let out = store.acquire_or_check(AcquireLeaseRequest {
            session_id: "ses-b",
            client: Some("opencode"),
            cwd: Some("/repo"),
            paths: &["a.rs".into(), "b.rs".into()],
            mode: FileLeaseMode::Warn,
            ttl_ms: 10_000,
            now_epoch_ms: 200,
        });
        match out {
            FileLeaseAcquireOutcome::Conflict {
                conflicts,
                acquired,
                ..
            } => {
                assert_eq!(conflicts.len(), 1);
                assert_eq!(conflicts[0].path, "/repo/a.rs");
                assert_eq!(acquired, vec!["/repo/b.rs".to_string()]);
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
        let leases = store.active_leases(250);
        assert_eq!(leases.len(), 2);
        assert_eq!(
            leases
                .iter()
                .find(|l| l.path == "/repo/a.rs")
                .unwrap()
                .session_id,
            "ses-a"
        );
        assert_eq!(
            leases
                .iter()
                .find(|l| l.path == "/repo/b.rs")
                .unwrap()
                .session_id,
            "ses-b"
        );
    }

    #[test]
    fn extracts_mutating_paths_reusing_patch_structured_and_shell_file_effects_only() {
        assert!(extract_mutating_paths("read_file", &json!({"path": "/tmp/a.rs"})).is_empty());
        assert!(extract_mutating_paths("bash", &json!({"command": "cat /tmp/a.rs"})).is_empty());
        assert!(
            extract_mutating_paths(
                "str_replace_editor",
                &json!({"command": "view", "path": "/tmp/a.rs"})
            )
            .is_empty()
        );

        let write_paths = extract_mutating_paths(
            "write_file",
            &json!({"file_path": "/tmp/target.rs", "content": "SECRET_ENV=abc"}),
        );
        assert_eq!(write_paths, vec!["/tmp/target.rs".to_string()]);

        let patch_paths = extract_mutating_paths(
            "apply_patch",
            &json!(
                "*** Begin Patch\n*** Update File: src/lib.rs\n@@\n-a\n+b\n*** Add File: src/new.rs\n+hi\n*** End Patch"
            ),
        );
        assert_eq!(patch_paths, vec!["src/lib.rs", "src/new.rs"]);

        let shell_paths = extract_mutating_paths(
            "bash",
            &json!({"command": "echo hi > out.txt && sed -i 's/a/b/' src/edit.rs && mkdir -p build"}),
        );
        assert!(
            shell_paths.contains(&"out.txt".to_string()),
            "{shell_paths:?}"
        );
        assert!(
            shell_paths.contains(&"src/edit.rs".to_string()),
            "{shell_paths:?}"
        );
        assert!(
            !shell_paths.contains(&"build".to_string()),
            "{shell_paths:?}"
        );
    }

    #[test]
    fn secret_safety_never_leaks_tokens_or_control_chars_in_conflict_or_label() {
        let store = FileLeaseStore::new();
        let secret_session = "ses_bearer_sk-ant-api03-verysecretvalue1234567890\r\nX-Injected: 1";
        let out1 = store.acquire_or_check(AcquireLeaseRequest {
            session_id: secret_session,
            client: Some("claude\ncode"),
            cwd: Some("/tmp"),
            paths: &["foo\0bar.txt".into()],
            mode: FileLeaseMode::Deny,
            ttl_ms: 10_000,
            now_epoch_ms: 500,
        });
        assert!(matches!(out1, FileLeaseAcquireOutcome::Acquired { .. }));

        let out2 = store.acquire_or_check(AcquireLeaseRequest {
            session_id: "ses-clean",
            client: Some("codex"),
            cwd: Some("/tmp"),
            paths: &["foobar.txt".into()],
            mode: FileLeaseMode::Deny,
            ttl_ms: 10_000,
            now_epoch_ms: 600,
        });
        let conflicts = out2.conflicts();
        assert_eq!(conflicts.len(), 1);
        let msg = format_conflict_message(conflicts);
        let hdr = format_warning_header(conflicts);
        assert!(!msg.contains("verysecretvalue1234567890"), "{msg}");
        assert!(!hdr.contains('\r') && !hdr.contains('\n'), "{hdr}");
        assert!(!hdr.contains("verysecretvalue1234567890"), "{hdr}");
    }

    // --- Deterministic SplitMix64 property tests (Part C.1) ---

    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[test]
    fn seeded_property_file_lease_store_invariants() {
        let seed: u64 = 0x4649_4C45_4C45_4153;
        let mut rng = seed;
        let cases: usize = std::env::var("MW_PROP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(200);

        let sessions = ["ses-a", "ses-b", "ses-c", "ses-d"];
        let paths_pool = [
            "a.rs",
            "./a.rs",
            "sub/../a.rs",
            "dir//b.rs",
            "/repo/c.rs",
            "deep/nested/d.rs",
            "deep/./nested/../nested/d.rs",
            "e.txt",
            "f.json",
            "g.toml",
        ];

        for case in 0..cases {
            let cap = 2 + (splitmix64(&mut rng) as usize % 6);
            let store = FileLeaseStore::with_capacity(cap);
            // Reference oracle for core properties (modulo LRU capacity when full).
            let mut now_ms: u64 = 10_000;
            let ops = 32;

            for step in 0..ops {
                now_ms = now_ms.saturating_add((splitmix64(&mut rng) % 4_000) + 1);
                let op = splitmix64(&mut rng) % 6;
                let session = sessions[splitmix64(&mut rng) as usize % sessions.len()];
                let raw_path = paths_pool[splitmix64(&mut rng) as usize % paths_pool.len()];
                let ttl_ms = 2_000 + (splitmix64(&mut rng) % 8_000);
                let mode = match splitmix64(&mut rng) % 3 {
                    0 => FileLeaseMode::Warn,
                    1 => FileLeaseMode::Ask,
                    _ => FileLeaseMode::Deny,
                };

                match op {
                    0..=2 => {
                        let before = store.active_leases(now_ms);
                        let norm = normalize_lease_path(raw_path, Some("/repo"))
                            .expect("pool path normalizes");
                        let prior_owner = before
                            .iter()
                            .find(|l| l.path == norm)
                            .map(|l| l.session_id.clone());

                        let out = store.acquire_or_check(AcquireLeaseRequest {
                            session_id: session,
                            client: Some("prop"),
                            cwd: Some("/repo"),
                            paths: &[raw_path.to_string()],
                            mode,
                            ttl_ms,
                            now_epoch_ms: now_ms,
                        });

                        match (&prior_owner, &out) {
                            (Some(holder), FileLeaseAcquireOutcome::Conflict { conflicts, .. }) => {
                                assert_ne!(
                                    holder, session,
                                    "seed={seed:#x} case={case} step={step}: same session must never self-conflict"
                                );
                                assert_eq!(
                                    conflicts[0].holder_session_id, *holder,
                                    "seed={seed:#x} case={case} step={step}: mismatch holder"
                                );
                            }
                            (Some(holder), FileLeaseAcquireOutcome::Acquired { refreshed, .. }) => {
                                assert_eq!(
                                    holder, session,
                                    "seed={seed:#x} case={case} step={step}: different active session acquired without conflict"
                                );
                                assert_eq!(refreshed, &vec![norm.clone()]);
                            }
                            (None, FileLeaseAcquireOutcome::Acquired { acquired, .. }) => {
                                assert_eq!(acquired, &vec![norm.clone()]);
                            }
                            other => panic!(
                                "seed={seed:#x} case={case} step={step}: unexpected outcome {other:?} (prior={prior_owner:?})"
                            ),
                        }
                    }
                    3 => {
                        let before = store.active_leases(now_ms);
                        let _ = store.check_conflicts(AcquireLeaseRequest {
                            session_id: session,
                            client: Some("prop"),
                            cwd: Some("/repo"),
                            paths: &[raw_path.to_string()],
                            mode,
                            ttl_ms,
                            now_epoch_ms: now_ms,
                        });
                        let after = store.active_leases(now_ms);
                        assert_eq!(
                            after, before,
                            "seed={seed:#x} case={case} step={step}: check_conflicts mutated active leases"
                        );
                    }
                    4 => {
                        let _ = store.release_path(Some(session), raw_path, Some("/repo"), now_ms);
                    }
                    _ => {
                        let released = store.release_session(session, now_ms);
                        let after = store.active_leases(now_ms);
                        assert!(
                            after.iter().all(|l| l.session_id != session),
                            "seed={seed:#x} case={case} step={step}: release_session({session}) removed {released} but session still active"
                        );
                    }
                }

                let active = store.active_leases(now_ms);
                assert!(
                    active.len() <= cap,
                    "seed={seed:#x} case={case} step={step}: len={} > cap={cap}",
                    active.len()
                );
                for lease in &active {
                    assert!(
                        lease.expires_at_ms > now_ms && lease.remaining_ttl_ms > 0,
                        "seed={seed:#x} case={case} step={step}: expired lease returned in active_leases"
                    );
                }
            }

            // Fast-forward past max TTL -> prune_expired clears all remaining leases.
            store.prune_expired(now_ms + 1_000_000);
            assert!(
                store.active_leases(now_ms + 1_000_000).is_empty(),
                "seed={seed:#x} case={case}: all leases must expire after TTL"
            );
        }
    }

    #[test]
    fn noisy_session_eviction_does_not_evict_other_sessions_active_lease() {
        let store = FileLeaseStore::with_capacity(4);
        let victim = store.acquire_or_check(AcquireLeaseRequest {
            session_id: "ses-victim",
            client: None,
            cwd: Some("/repo"),
            paths: &["critical.rs".into()],
            mode: FileLeaseMode::Deny,
            ttl_ms: 60_000,
            now_epoch_ms: 1000,
        });
        assert!(matches!(victim, FileLeaseAcquireOutcome::Acquired { .. }));

        for i in 0..8 {
            store.acquire_or_check(AcquireLeaseRequest {
                session_id: "ses-noisy",
                client: None,
                cwd: Some("/repo"),
                paths: &[format!("noise-{i}.rs")],
                mode: FileLeaseMode::Deny,
                ttl_ms: 60_000,
                now_epoch_ms: 1010 + i as u64,
            });
        }
        let active = store.active_leases(1100);
        assert_eq!(active.len(), 4);
        assert!(
            active
                .iter()
                .any(|l| l.session_id == "ses-victim" && l.path == "/repo/critical.rs"),
            "noisy session must never evict another session's active lease: {active:?}"
        );
    }

    #[test]
    fn wildcard_and_dollar_paths_are_normalized_and_leased() {
        assert_eq!(
            normalize_lease_path("src/*.rs", Some("/repo")).as_deref(),
            Some("/repo/src/*.rs")
        );
        assert_eq!(
            normalize_lease_path("src/file?.rs", Some("/repo")).as_deref(),
            Some("/repo/src/file?.rs")
        );
        assert_eq!(
            normalize_lease_path("$HOME/config.json", Some("/repo")).as_deref(),
            Some("/repo/$HOME/config.json")
        );
        assert!(normalize_lease_path("`id`", Some("/repo")).is_none());
    }

    #[test]
    fn seeded_property_path_normalization_total_and_idempotent() {
        let seed: u64 = 0x5041_5448_4E4F_524D;
        let mut rng = seed;
        let tokens = [
            "/",
            ".",
            "..",
            "Cargo.toml",
            "src",
            "main.rs",
            "////",
            "\0",
            "\r",
            "\n",
            "\x07",
            " ",
            "-rf",
            "https://example.test",
            "$HOME",
            "a\\b",
            "~",
            "nested",
        ];

        for case in 0..400 {
            let parts = 1 + (splitmix64(&mut rng) as usize % 8);
            let mut raw = String::new();
            for i in 0..parts {
                if i > 0 && (splitmix64(&mut rng) & 1) == 0 {
                    raw.push('/');
                }
                raw.push_str(tokens[splitmix64(&mut rng) as usize % tokens.len()]);
            }
            let cwd = match splitmix64(&mut rng) % 3 {
                0 => Some("/workspace/app"),
                1 => Some("rel_workspace"),
                _ => None,
            };
            let norm = normalize_lease_path(&raw, cwd);
            if let Some(p) = &norm {
                assert!(
                    !p.chars().any(char::is_control),
                    "seed={seed:#x} case={case}: control char leaked into {p:?} from {raw:?}"
                );
                let clean_raw = clean_path_token(&raw).unwrap_or_default();
                let raw_is_abs = Path::new(&clean_raw).is_absolute() || clean_raw.starts_with('/');
                let cwd_is_abs = cwd.is_some_and(|c| Path::new(c).is_absolute());
                if !raw_is_abs && !cwd_is_abs {
                    assert!(
                        !Path::new(p).is_absolute() && !p.starts_with('/'),
                        "seed={seed:#x} case={case}: relative raw={raw:?} cwd={cwd:?} must never become absolute {p:?}"
                    );
                }
                let recheck_cwd = if cwd_is_abs { cwd } else { None };
                let norm2 = normalize_lease_path(p, recheck_cwd);
                assert_eq!(
                    norm2.as_ref(),
                    Some(p),
                    "seed={seed:#x} case={case}: normalize not idempotent: {p:?} -> {norm2:?}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn wave5_r18_f2_hardlinks_conflict_via_inode() {
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.txt");
        let path_b = dir.path().join("b.txt");
        std::fs::write(&path_a, "data").unwrap();
        std::fs::hard_link(&path_a, &path_b).unwrap();
        let registry = FileLeaseStore::new();
        let a_str = path_a.to_string_lossy().to_string();
        let b_str = path_b.to_string_lossy().to_string();
        let out1 = registry.acquire_or_check(AcquireLeaseRequest {
            session_id: "sess-a",
            client: Some("codex"),
            paths: &[a_str],
            cwd: None,
            mode: FileLeaseMode::Deny,
            ttl_ms: 60_000,
            now_epoch_ms: 1_000,
        });
        assert!(matches!(out1, FileLeaseAcquireOutcome::Acquired { .. }));
        let out2 = registry.acquire_or_check(AcquireLeaseRequest {
            session_id: "sess-b",
            client: Some("codex"),
            paths: &[b_str],
            cwd: None,
            mode: FileLeaseMode::Deny,
            ttl_ms: 60_000,
            now_epoch_ms: 1_001,
        });
        assert!(matches!(out2, FileLeaseAcquireOutcome::Conflict { .. }));
    }

    #[test]
    fn r20_l04_recursive_delete_conflicts_with_descendant_and_ancestor_leases() {
        let store = FileLeaseStore::new();
        let out1 = store.acquire_or_check(AcquireLeaseRequest {
            session_id: "sess-a",
            client: None,
            paths: &["/workspace/sub/file.txt".to_string()],
            cwd: None,
            mode: FileLeaseMode::Deny,
            ttl_ms: 60_000,
            now_epoch_ms: 1_000,
        });
        assert!(matches!(out1, FileLeaseAcquireOutcome::Acquired { .. }));

        // Non-recursive lease on parent does not conflict.
        let non_rec = store.acquire_or_check(AcquireLeaseRequest {
            session_id: "sess-b",
            client: None,
            paths: &["/workspace/sub".to_string()],
            cwd: None,
            mode: FileLeaseMode::Deny,
            ttl_ms: 60_000,
            now_epoch_ms: 1_001,
        });
        assert!(matches!(non_rec, FileLeaseAcquireOutcome::Acquired { .. }));

        // Recursive delete on parent conflicts with descendant file held by sess-a.
        let rec_conflict = store.acquire_or_check_with_recursive(
            AcquireLeaseRequest {
                session_id: "sess-c",
                client: None,
                paths: &["/workspace/sub".to_string()],
                cwd: None,
                mode: FileLeaseMode::Deny,
                ttl_ms: 60_000,
                now_epoch_ms: 1_002,
            },
            &["/workspace/sub".to_string()],
        );
        assert!(matches!(
            rec_conflict,
            FileLeaseAcquireOutcome::Conflict { .. }
        ));

        // Conversely, recursive lease held by sess-d blocks descendant writes by sess-e.
        let out_d = store.acquire_or_check_with_recursive(
            AcquireLeaseRequest {
                session_id: "sess-d",
                client: None,
                paths: &["/other/dir".to_string()],
                cwd: None,
                mode: FileLeaseMode::Deny,
                ttl_ms: 60_000,
                now_epoch_ms: 1_003,
            },
            &["/other/dir".to_string()],
        );
        assert!(matches!(out_d, FileLeaseAcquireOutcome::Acquired { .. }));
        let desc = store.acquire_or_check(AcquireLeaseRequest {
            session_id: "sess-e",
            client: None,
            paths: &["/other/dir/nested/a.rs".to_string()],
            cwd: None,
            mode: FileLeaseMode::Deny,
            ttl_ms: 60_000,
            now_epoch_ms: 1_004,
        });
        assert!(matches!(desc, FileLeaseAcquireOutcome::Conflict { .. }));
        // Sibling prefix (`/other/dir2`) must not false-conflict.
        let sibling = store.acquire_or_check(AcquireLeaseRequest {
            session_id: "sess-e",
            client: None,
            paths: &["/other/dir2/a.rs".to_string()],
            cwd: None,
            mode: FileLeaseMode::Deny,
            ttl_ms: 60_000,
            now_epoch_ms: 1_005,
        });
        assert!(matches!(sibling, FileLeaseAcquireOutcome::Acquired { .. }));
    }

    #[test]
    fn r20_l05_monotonic_deadline_expires_lease_even_without_wall_clock_advance() {
        let store = FileLeaseStore::new();
        let out1 = store.acquire_or_check(AcquireLeaseRequest {
            session_id: "sess-a",
            client: None,
            paths: &["/tmp/mono-lease.txt".to_string()],
            cwd: None,
            mode: FileLeaseMode::Deny,
            ttl_ms: 20,
            now_epoch_ms: 1_000,
        });
        assert!(matches!(out1, FileLeaseAcquireOutcome::Acquired { .. }));
        std::thread::sleep(std::time::Duration::from_millis(35));
        // Wall clock rolls backward, yet monotonic deadline still expires lease.
        let out2 = store.acquire_or_check(AcquireLeaseRequest {
            session_id: "sess-b",
            client: None,
            paths: &["/tmp/mono-lease.txt".to_string()],
            cwd: None,
            mode: FileLeaseMode::Deny,
            ttl_ms: 60_000,
            now_epoch_ms: 500,
        });
        assert!(matches!(out2, FileLeaseAcquireOutcome::Acquired { .. }));
    }
}
