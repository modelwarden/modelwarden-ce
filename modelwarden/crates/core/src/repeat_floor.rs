//! The repeat floor (`.internal/plans/judge-repeat-floor.md` r5): a call the
//! judge denied or asked about is never judged more leniently when the same
//! session sends exactly the same call again within the window. The judge
//! still runs; the floor only raises its result to a card. A fresh judge Deny
//! stays a Deny.
//!
//! One entry per `(scope, call digest)`: the strictest level the judge gave,
//! when, whether that session enforced it, and the audit event that recorded
//! it. The check and the record are one step under one lock (Metis m1), so
//! two identical calls racing in one scope can't both pass unfloored.
//!
//! Bounds (review #16467 (2); measured: the busiest real session held 34 live
//! entries in 24 h): a verdict that finds no free slot evicts the oldest
//! Ask-level entry (of its own scope, or of the store when the store is
//! full). A Deny-level entry is never evicted; when every candidate is a
//! Deny, the new verdict isn't kept. Either way the caller raises an alert.
//! Only the call being recorded is affected, and it is already Ask or Deny.
//!
//! In memory in phase 1; persistence with keyed digests is phase 2 (F1).

use crate::approvals::{ApprovalObserver, CallDigest};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};
use uuid::Uuid;

/// Persisted Tier-1 store for active `FloorLevel::Deny` entries.
pub const REPEAT_FLOOR_FILE: &str = "repeat-floor.json";

/// How long a judged Ask or Deny floors an identical repeat. Phase 2 makes it
/// a setting (`repeat_floor.window_hours`, 1 to 168).
pub const WINDOW_SECS: u64 = 24 * 3600;
/// Live entries one scope may hold.
pub const PER_SCOPE: usize = 256;
/// Live entries the store may hold.
pub const TOTAL: usize = 65_536;
/// An entry recorded where the floor didn't enforce (Audit, Warn) floors an
/// enforced repeat only this long (Metis M5, Oracle m5).
pub const NON_ENFORCED_CARRY_SECS: u64 = 3600;

/// The strictest level the judge gave an earlier identical call. Kept for
/// the audit and metrics only: both levels floor at Ask, and no logic may
/// branch on which one it is (Oracle m3).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum FloorLevel {
    Ask,
    Deny,
}

/// What the floor says about one call: an earlier identical call was judged
/// Ask or Deny, so this one must not pass without a card.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FloorMark {
    /// The audit event of the earlier verdict, when it was attached.
    pub earlier_event: Option<Uuid>,
    pub earlier_level: FloorLevel,
}

/// This call's judge outcome, as the floor records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    /// No judge verdict (a learned allocation, a capacity skip, the judge
    /// unavailable): existing entries apply, nothing is recorded.
    Unjudged,
    Allow,
    Ask,
    Deny,
}

/// What recording this call's verdict cost, for the alert and the counter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Pressure {
    /// A free slot, or nothing to record.
    #[default]
    None,
    /// No free slot: the oldest Ask-level entry was evicted to keep this one.
    EvictedAsk,
    /// No free slot and every candidate is a Deny: this verdict wasn't kept.
    NotRecorded,
}

impl Pressure {
    /// No slot had to be freed.
    pub fn is_quiet(&self) -> bool {
        *self == Self::None
    }
}

/// Which memory a call's floor used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FloorScope {
    /// An explicit session: the shared store, across responses.
    Session,
    /// A header-less request: its own response only (a stated limit, Reviewer
    /// #16467 (3)).
    Response,
}

/// What the floor did for one evaluated call, carried on its `Evaluation`
/// to its audit row and to the card it may get.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RepeatFloorOutcome {
    /// The scope and call digest the entry is keyed on. A card registers,
    /// and an approval clears, under exactly this key. Never serialized.
    #[serde(skip)]
    pub key: Option<(String, CallDigest)>,
    /// The earlier verdict that floors this call, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earlier: Option<FloorMark>,
    /// The floor raised this call's action (a judge Allow became a card).
    pub applied: bool,
    /// The session enforced the floor (not Audit, not Warn).
    pub enforced: bool,
    pub scope: FloorScope,
    /// This call's own verdict was kept.
    pub recorded: bool,
    #[serde(default, skip_serializing_if = "Pressure::is_quiet")]
    pub pressure: Pressure,
}

impl RepeatFloorOutcome {
    /// An Ask for this call is a floored card: an earlier identical call was
    /// judged Ask or Deny, so its card always expires to Deny and refuses a
    /// pending twin.
    pub fn floors_a_card(&self) -> bool {
        self.earlier.is_some()
    }
}

/// The result of [`RepeatFloor::observe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// Set when the call is floored.
    pub mark: Option<FloorMark>,
    /// This call's verdict was recorded: attach its audit event.
    pub recorded: bool,
    pub pressure: Pressure,
}

#[derive(Debug, Clone)]
struct Entry {
    level: FloorLevel,
    at_unix: u64,
    window_secs: u64,
    event: Option<Uuid>,
    enforced: bool,
    user_turn_epoch: Option<u64>,
}

#[derive(Default)]
struct Inner {
    by_key: HashMap<(String, CallDigest), Entry>,
    per_scope: HashMap<String, usize>,
    last_observed_unix: Option<u64>,
}

type Key = (String, CallDigest);

impl Inner {
    fn live(entry: &Entry, now_unix: u64, window_secs: u64) -> bool {
        now_unix.saturating_sub(entry.at_unix) < window_secs
    }

    fn remove(&mut self, key: &Key) {
        if self.by_key.remove(key).is_some()
            && let Some(count) = self.per_scope.get_mut(&key.0)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_scope.remove(&key.0);
            }
        }
    }

    fn insert(&mut self, key: Key, entry: Entry) {
        *self.per_scope.entry(key.0.clone()).or_insert(0) += 1;
        self.by_key.insert(key, entry);
    }

    /// Drops expired entries: of `scope` only, or of every scope.
    fn sweep(&mut self, scope: Option<&str>, now_unix: u64, window_secs: u64) {
        let expired: Vec<Key> = self
            .by_key
            .iter()
            .filter(|((owner, _), entry)| {
                scope.is_none_or(|scope| owner == scope)
                    && !Self::live(entry, now_unix, window_secs)
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            self.remove(&key);
        }
    }

    fn count(&self, scope: &str) -> usize {
        self.per_scope.get(scope).copied().unwrap_or(0)
    }

    /// The oldest Ask-level entry, of `scope` or of every scope, other than
    /// the ones already chosen.
    fn oldest_ask(&self, scope: Option<&str>, chosen: &[Key]) -> Option<Key> {
        self.by_key
            .iter()
            .filter(|(key, entry)| {
                entry.level == FloorLevel::Ask
                    && scope.is_none_or(|scope| key.0 == scope)
                    && !chosen.contains(key)
            })
            .min_by_key(|(_, entry)| entry.at_unix)
            .map(|(key, _)| key.clone())
    }
}

/// One floor store: the shared one for explicit sessions, or a header-less
/// response's own.
pub struct RepeatFloor {
    inner: Mutex<Inner>,
    per_scope: usize,
    total: usize,
    persist_path: Mutex<Option<PathBuf>>,
    persist_error_count: AtomicU64,
    last_persist_error: Mutex<Option<String>>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedFloorFile {
    version: u32,
    entries: Vec<PersistedFloorEntry>,
}

fn default_window_secs() -> u64 {
    WINDOW_SECS
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedFloorEntry {
    scope: String,
    digest_hex: String,
    level: FloorLevel,
    at_unix: u64,
    #[serde(default = "default_window_secs")]
    window_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event: Option<Uuid>,
    enforced: bool,
}

fn encode_digest_hex(digest: &CallDigest) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn decode_digest_hex(text: &str) -> Option<CallDigest> {
    if text.len() != 64 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = match bytes[idx * 2] {
            b'0'..=b'9' => bytes[idx * 2] - b'0',
            b'a'..=b'f' => bytes[idx * 2] - b'a' + 10,
            _ => return None,
        };
        let lo = match bytes[idx * 2 + 1] {
            b'0'..=b'9' => bytes[idx * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[idx * 2 + 1] - b'a' + 10,
            _ => return None,
        };
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn write_tier1_sync(path: &Path, bytes: &[u8]) -> io::Result<()> {
    crate::sensitive_file::write_sensitive_file_sync(path, bytes)
}

impl Default for RepeatFloor {
    fn default() -> Self {
        Self::with_bounds(PER_SCOPE, TOTAL)
    }
}

impl RepeatFloor {
    pub fn with_bounds(per_scope: usize, total: usize) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            per_scope: per_scope.max(1),
            total: total.max(1),
            persist_path: Mutex::new(None),
            persist_error_count: AtomicU64::new(0),
            last_persist_error: Mutex::new(None),
        }
    }

    /// Number of Tier-1 repeat-floor persistence errors observed.
    pub fn persistence_error_count(&self) -> u64 {
        self.persist_error_count.load(Ordering::Acquire)
    }

    /// Most recent Tier-1 repeat-floor persistence error, cleared on the next
    /// successful flush.
    pub fn last_persistence_error(&self) -> Option<String> {
        self.last_persist_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Open a Tier-1 persistent repeat floor in `dir`, loading any unexpired
    /// `FloorLevel::Deny` entries from `repeat-floor.json`. Corrupt files are
    /// quarantined (never silently overwritten).
    pub fn open(dir: &Path, now_unix: u64) -> io::Result<Self> {
        Self::open_with_bounds(dir, PER_SCOPE, TOTAL, now_unix)
    }

    pub fn open_with_bounds(
        dir: &Path,
        per_scope: usize,
        total: usize,
        now_unix: u64,
    ) -> io::Result<Self> {
        let floor = Self::with_bounds(per_scope, total);
        floor.enable_persistence(dir, now_unix)?;
        Ok(floor)
    }

    /// Attach Tier-1 persistence in `dir` and hydrate active `FloorLevel::Deny`
    /// entries from disk.
    pub fn enable_persistence(&self, dir: &Path, now_unix: u64) -> io::Result<()> {
        crate::sensitive_file::create_private_directory_tree(dir)?;
        let path = dir.join(REPEAT_FLOOR_FILE);
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.last_observed_unix = Some(
                inner
                    .last_observed_unix
                    .map_or(now_unix, |prev| prev.max(now_unix)),
            );
        }
        match crate::sensitive_file::read_sensitive_file_sync(&path, 8 * 1024 * 1024) {
            Ok(bytes) => match serde_json::from_slice::<PersistedFloorFile>(bytes.as_slice()) {
                Ok(file) if file.version == 1 => {
                    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    for row in file.entries {
                        if row.level != FloorLevel::Deny {
                            continue;
                        }
                        let Some(digest) = decode_digest_hex(&row.digest_hex) else {
                            continue;
                        };
                        let window_secs = if row.window_secs == 0 {
                            WINDOW_SECS
                        } else {
                            row.window_secs
                        };
                        let entry = Entry {
                            level: FloorLevel::Deny,
                            at_unix: row.at_unix,
                            window_secs,
                            event: row.event,
                            enforced: row.enforced,
                            user_turn_epoch: None,
                        };
                        if !Inner::live(&entry, now_unix, entry.window_secs) {
                            continue;
                        }
                        if inner.count(&row.scope) >= self.per_scope
                            || inner.by_key.len() >= self.total
                        {
                            continue;
                        }
                        let key = (row.scope, digest);
                        if !inner.by_key.contains_key(&key) {
                            inner.insert(key, entry);
                        }
                    }
                }
                Ok(_) | Err(_) => {
                    let quarantine = dir.join(format!(
                        "{REPEAT_FLOOR_FILE}.corrupt-{now_unix}-{}",
                        Uuid::new_v4()
                    ));
                    if let Err(error) =
                        crate::sensitive_file::quarantine_non_symlink_file_sync(&path, &quarantine)
                    {
                        self.persist_error_count.fetch_add(1, Ordering::AcqRel);
                        *self
                            .last_persist_error
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = Some(format!(
                            "failed to quarantine corrupt repeat-floor file: {error}"
                        ));
                        tracing::error!(kind = ?error.kind(), "failed to quarantine corrupt repeat-floor file");
                        return Err(error);
                    }
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        *self.persist_path.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
        Ok(())
    }

    fn persist_denies_locked(&self, inner: &Inner, now_unix: Option<u64>) {
        let path = self
            .persist_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(path) = path else {
            return;
        };
        let effective_now = now_unix.or(inner.last_observed_unix);
        let entries: Vec<PersistedFloorEntry> = inner
            .by_key
            .iter()
            .filter(|(_, entry)| {
                entry.level == FloorLevel::Deny
                    && effective_now.is_none_or(|now| Inner::live(entry, now, entry.window_secs))
            })
            .map(|((scope, digest), entry)| PersistedFloorEntry {
                scope: scope.clone(),
                digest_hex: encode_digest_hex(digest),
                level: entry.level,
                at_unix: entry.at_unix,
                window_secs: entry.window_secs,
                event: entry.event,
                enforced: entry.enforced,
            })
            .collect();
        let file = PersistedFloorFile {
            version: 1,
            entries,
        };
        match serde_json::to_vec(&file) {
            Ok(bytes) => match write_tier1_sync(&path, &bytes) {
                Ok(()) => {
                    *self
                        .last_persist_error
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = None;
                }
                Err(error) => {
                    self.persist_error_count.fetch_add(1, Ordering::AcqRel);
                    *self
                        .last_persist_error
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(error.to_string());
                    tracing::error!(kind = ?error.kind(), "failed to persist repeat-floor Deny store");
                }
            },
            Err(error) => {
                self.persist_error_count.fetch_add(1, Ordering::AcqRel);
                *self
                    .last_persist_error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(error.to_string());
                tracing::error!(%error, "failed to serialize repeat-floor Deny store");
            }
        }
    }

    /// One step under the store's lock:
    /// 1. the live entry for `(scope, digest)` that applies to this call
    ///    gives the mark. An entry recorded where the floor didn't enforce
    ///    applies to an `enforced` call only within
    ///    [`NON_ENFORCED_CARRY_SECS`];
    /// 2. a judged Ask or Deny is recorded, keeping the strictest level (an
    ///    Allow or an unjudged call records nothing). Without a free slot,
    ///    the oldest Ask-level entry makes room; a Deny never does.
    pub fn observe(
        &self,
        scope: &str,
        digest: CallDigest,
        judged: Judged,
        enforced: bool,
        window_secs: u64,
        now_unix: u64,
    ) -> Observed {
        self.observe_with_user_turn(scope, digest, judged, enforced, window_secs, now_unix, None)
    }

    /// Observe a call with optional conversation user-turn epoch (`BUG-019-16`).
    /// When a newer explicit user message arrived (`user_turn_epoch` changed
    /// since an `Ask` was recorded), the stale `Ask` floor is cleared so the
    /// judge can honor fresh explicit user authorization; a `Deny` stays locked.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_with_user_turn(
        &self,
        scope: &str,
        digest: CallDigest,
        judged: Judged,
        enforced: bool,
        window_secs: u64,
        now_unix: u64,
        user_turn_epoch: Option<u64>,
    ) -> Observed {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.last_observed_unix = Some(
            inner
                .last_observed_unix
                .map_or(now_unix, |prev| prev.max(now_unix)),
        );
        let key = (scope.to_string(), digest);
        let existing = inner
            .by_key
            .get(&key)
            .filter(|entry| Inner::live(entry, now_unix, window_secs))
            .cloned();
        if let Some(entry) = existing.as_ref()
            && entry.level == FloorLevel::Ask
            && let Some(epoch) = user_turn_epoch
            && entry.user_turn_epoch != Some(epoch)
        {
            // Newer explicit user message supersedes a previous `Ask` entry so
            // fresh user approval allows re-evaluation.
            inner.remove(&key);
        } else if existing.is_none() && inner.by_key.contains_key(&key) {
            inner.remove(&key);
        }
        let existing = inner
            .by_key
            .get(&key)
            .filter(|entry| Inner::live(entry, now_unix, window_secs))
            .cloned();
        let mark = existing.as_ref().and_then(|entry| {
            let carried = entry.enforced
                || !enforced
                || now_unix.saturating_sub(entry.at_unix) < NON_ENFORCED_CARRY_SECS;
            carried.then_some(FloorMark {
                earlier_event: entry.event,
                earlier_level: entry.level,
            })
        });
        let level = match judged {
            Judged::Unjudged | Judged::Allow => None,
            Judged::Ask => Some(FloorLevel::Ask),
            Judged::Deny => Some(FloorLevel::Deny),
        };
        let Some(level) = level else {
            return Observed {
                mark,
                recorded: false,
                pressure: Pressure::None,
            };
        };
        if let Some(entry) = inner.by_key.get_mut(&key) {
            entry.level = entry.level.max(level);
            entry.at_unix = now_unix;
            entry.window_secs = window_secs;
            entry.enforced |= enforced;
            entry.user_turn_epoch = user_turn_epoch;
            if entry.level == FloorLevel::Deny {
                self.persist_denies_locked(&inner, Some(now_unix));
            }
            return Observed {
                mark,
                recorded: true,
                pressure: Pressure::None,
            };
        }
        let pressure = self.make_room(&mut inner, scope, now_unix, window_secs);
        let recorded = pressure != Pressure::NotRecorded;
        if recorded {
            let entry = Entry {
                level,
                at_unix: now_unix,
                window_secs,
                event: None,
                enforced,
                user_turn_epoch,
            };
            inner.insert(key, entry);
            if level == FloorLevel::Deny {
                self.persist_denies_locked(&inner, Some(now_unix));
            }
        }
        Observed {
            mark,
            recorded,
            pressure,
        }
    }

    /// Frees a slot for a new entry of `scope`: expired entries first, then
    /// the oldest Ask-level entry (its scope's when the scope is full, the
    /// store's when the store is full). Never a Deny-level entry.
    fn make_room(
        &self,
        inner: &mut Inner,
        scope: &str,
        now_unix: u64,
        window_secs: u64,
    ) -> Pressure {
        if inner.count(scope) >= self.per_scope {
            inner.sweep(Some(scope), now_unix, window_secs);
        }
        if inner.by_key.len() >= self.total {
            inner.sweep(None, now_unix, window_secs);
        }
        // Every victim is chosen before any is evicted, so an Ask is never
        // forgotten for a verdict that is then not kept (Sonnet review 01,
        // F1). The scope's victim also frees a store slot.
        let mut victims: Vec<Key> = Vec::new();
        if inner.count(scope) >= self.per_scope {
            let Some(victim) = inner.oldest_ask(Some(scope), &victims) else {
                return Pressure::NotRecorded;
            };
            victims.push(victim);
        }
        if inner.by_key.len() - victims.len() >= self.total {
            let Some(victim) = inner.oldest_ask(None, &victims) else {
                return Pressure::NotRecorded;
            };
            victims.push(victim);
        }
        if victims.is_empty() {
            return Pressure::None;
        }
        for victim in &victims {
            inner.remove(victim);
        }
        Pressure::EvictedAsk
    }

    /// The audit event of the verdict [`Self::observe`] just recorded for
    /// this key (the row's id exists only once the row is built).
    pub fn attach_event(&self, scope: &str, digest: CallDigest, event_id: Uuid) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut persist = false;
        if let Some(entry) = inner.by_key.get_mut(&(scope.to_string(), digest)) {
            entry.event = Some(event_id);
            persist = entry.level == FloorLevel::Deny;
        }
        if persist {
            self.persist_denies_locked(&inner, None);
        }
    }

    /// Forgets this exact call in this scope (an operator surface approved
    /// it, or its operator-made Queue grant was consumed).
    pub fn clear(&self, scope: &str, digest: CallDigest) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let key = (scope.to_string(), digest);
        let was_deny = inner
            .by_key
            .get(&key)
            .is_some_and(|entry| entry.level == FloorLevel::Deny);
        inner.remove(&key);
        if was_deny {
            self.persist_denies_locked(&inner, None);
        }
    }

    /// Entries held, live or not yet swept.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .by_key
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl ApprovalObserver for RepeatFloor {
    fn operator_approved(&self, session_id: &str, call_digest: CallDigest) {
        self.clear(session_id, call_digest);
    }

    fn pre_approval_consumed(&self, session_id: &str, call_digest: CallDigest) {
        self.clear(session_id, call_digest);
    }
}

#[cfg(test)]
#[path = "repeat_floor_tests.rs"]
mod tests;
