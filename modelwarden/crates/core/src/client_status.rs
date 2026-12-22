//! Codex stale-trust B3 (`.internal/plans/codex-stale-trust.md` §5, "B3 wire contract v1"): what a
//! plugin's session watch reports about its hook checks, one entry per reporting instance (an MCP
//! process). Availability telemetry, not a security control (review #23486): anyone holding the client
//! key may raise any entry toward red, but only the instance holding the entry's secret may move it
//! toward green or end it. The raw instance id and the secret are never stored: entries are keyed by
//! the instance id's sha256 and keep the secret's sha256; rows and the dashboard show 8 hex of the id's
//! hash. The threat this survives is the agent itself (same user, can read the key and post): it can't
//! clear a real red without the in-process secret, and a flood of fake green instances can't evict one.
//! Every report is rate-limited, but a refused raise leaves a red "dropped" mark (review #23606); only
//! `current` entries are ever evicted, so reds and change-ambers leave only by the operator's acknowledgement.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const STORE_FILE: &str = "client-status.json";
pub const BUCKET_ENTRIES: usize = 64;
pub const TOTAL_ENTRIES: usize = 1024;
pub const INSTANCE_REPORTS_PER_MINUTE: usize = 6;
pub const BUCKET_REPORTS_PER_MINUTE: usize = 60;
pub const BUCKET_NEW_INSTANCES_PER_MINUTE: usize = 12;
pub const HOST_NEW_INSTANCES_PER_MINUTE: usize = 6;
/// A `current` entry silent this long reads amber "no longer reporting"; red stays red.
pub const SILENCE_SECS: u64 = 15 * 60;
/// Clears and repeats get at most one audit row per instance in this window; raises always get one.
pub const AUDIT_QUIET_SECS: u64 = 10 * 60;

/// The watch's states (modelwarden_codex.py `hook_watch_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchState {
    Current,
    Unconfirmed,
    Off,
    FailOpen,
    Inactive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    Green,
    Amber,
    Red,
}

impl WatchState {
    pub fn class(self) -> Option<Class> {
        match self {
            Self::Current => Some(Class::Green),
            Self::Unconfirmed => Some(Class::Amber),
            Self::Off | Self::FailOpen => Some(Class::Red),
            Self::Inactive => None,
        }
    }
}

/// One value per watch line; `ClosedAfterChange` is set by the store only, never accepted on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    None,
    OlderEnable,
    FilesChangedSinceEnable,
    ProxyUnchecked,
    VersionSkew,
    PackageDiffers,
    FilesUnreadable,
    StateRefused,
    /// Native Windows while no hook launcher is proven there; never current.
    HooksLauncherUnproven,
    RootRemoved,
    FilesChanged,
    StateDamaged,
    FailOpenOn,
    Undone,
    WatchStopped,
    ClosedAfterChange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    State,
    Heartbeat,
    Ended,
}

/// One report whose shape the proxy handler has already checked.
#[derive(Clone, Debug)]
pub struct Report {
    pub client: String,
    pub kind: Kind,
    pub instance: String,
    pub secret: String,
    pub state: WatchState,
    pub reason: Reason,
    pub plugin_version: String,
    pub mode: String,
    pub trust_kind: String,
    pub fail_open: bool,
    pub state_file: String,
    pub home: String,
    pub resolved_home: String,
    pub host: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub bucket: String,
    /// sha256 of the instance id (hex); the dashboard shows its first 8 characters.
    pub instance_hash: String,
    pub secret_hash: String,
    pub client: String,
    pub state: WatchState,
    pub reason: Reason,
    pub class: Class,
    pub plugin_version: String,
    pub mode: String,
    pub trust_kind: String,
    pub fail_open: bool,
    pub state_file: String,
    pub home_mismatch: bool,
    pub host: Option<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub changed_at: u64,
    pub last_audit: u64,
    /// Clearing reports refused for a wrong secret (each audited when it's the first, or quiet allows).
    #[serde(default)]
    pub mismatches: u32,
    /// Set whenever the entry is red, never cleared (review #23666): red, then amber `undone`, then a close
    /// must still leave the evidence.
    #[serde(default)]
    pub ever_red: bool,
}

/// Amber reasons that are themselves evidence of a change: an entry closing with one keeps it amber
/// `closed_after_change` instead of being removed (review #23666).
pub const CHANGE_REASONS: [Reason; 5] = [
    Reason::FilesChangedSinceEnable,
    Reason::VersionSkew,
    Reason::PackageDiffers,
    Reason::OlderEnable,
    Reason::Undone,
];

impl Entry {
    /// Whether a close (`ended`, or `inactive` with the secret) keeps this entry as evidence.
    pub fn keeps_evidence(&self) -> bool {
        self.ever_red
            || self.class == Class::Red
            || self.reason == Reason::ClosedAfterChange
            || CHANGE_REASONS.contains(&self.reason)
    }

    pub fn tag(&self) -> &str {
        &self.instance_hash[..8.min(self.instance_hash.len())]
    }

    /// The class the dashboard shows: a silent `current` entry reads amber; red stays red.
    pub fn shown_class(&self, now: u64) -> Class {
        if self.class == Class::Green && self.silent(now) {
            Class::Amber
        } else {
            self.class
        }
    }

    pub fn silent(&self, now: u64) -> bool {
        now.saturating_sub(self.last_seen) > SILENCE_SECS
    }
}

/// What a report did. `audit` says whether it earns an audit row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// `reason` is what the audit row names: the reason the store recorded (`closed_after_change` when a
    /// close keeps evidence), else the report's.
    Stored {
        tag: String,
        from: Option<Class>,
        to: Option<Class>,
        reason: Reason,
        audit: bool,
    },
    SecretMismatch {
        tag: String,
        audit: bool,
        count: u32,
    },
    /// Refused by a rate limit (not a raise).
    RateLimited,
    /// A raise refused by a rate limit or that could not be stored (every entry it could replace is red or
    /// amber): the store's red "a stale/off report was dropped" mark is set. `first` says the mark was clear
    /// before (the store saves and the handler audits only then, so a flood is one write and one row).
    Dropped { first: bool },
    /// A green report for a new instance while the store is full of entries it may not replace.
    Full,
}

#[derive(Serialize, Deserialize)]
struct StoreFile {
    version: u32,
    entries: Vec<Entry>,
    dropped_raise_at: Option<u64>,
}

#[derive(Default)]
struct Inner {
    entries: BTreeMap<(String, String), Entry>,
    dropped_raise_at: Option<u64>,
    instance_reports: BTreeMap<(String, String), VecDeque<u64>>,
    bucket_reports: BTreeMap<String, VecDeque<u64>>,
    bucket_new_instances: BTreeMap<String, VecDeque<u64>>,
    host_new_instances: BTreeMap<(String, String), VecDeque<u64>>,
}

pub struct ClientStatusStore {
    dir: Option<PathBuf>,
    inner: Mutex<Inner>,
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn sha256_hex(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn within_minute(window: &mut VecDeque<u64>, now: u64) -> usize {
    while window
        .front()
        .is_some_and(|at| now.saturating_sub(*at) >= 60)
    {
        window.pop_front();
    }
    window.len()
}

impl Default for ClientStatusStore {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl ClientStatusStore {
    /// An in-memory store (tests, or a proxy without a data folder).
    pub fn in_memory() -> Self {
        Self {
            dir: None,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// The store in `dir`. A missing file starts empty (a first run looks the same). A file that exists but
    /// is refused (owner, mode, link) or doesn't parse also starts empty, and sets the red "dropped" mark:
    /// reports were lost, maybe reds, so the operator is told (advisor; reviewer's threat line #23606).
    pub fn open(dir: &Path) -> Self {
        let mut inner = Inner::default();
        let read = crate::sensitive_file::read_sensitive_file_sync(&dir.join(STORE_FILE), 1 << 20);
        let parsed = read
            .as_ref()
            .ok()
            .and_then(|bytes| serde_json::from_slice::<StoreFile>(bytes.as_slice()).ok())
            .filter(|file| file.version == 1);
        let missing = matches!(&read, Err(error) if error.kind() == std::io::ErrorKind::NotFound);
        if parsed.is_none() && !missing {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0);
            inner.dropped_raise_at = Some(now);
            tracing::warn!(
                "client-status store unreadable or damaged; started empty with the dropped mark"
            );
        }
        if let Some(file) = parsed {
            for entry in file.entries.into_iter().take(TOTAL_ENTRIES) {
                let bucket_len = inner
                    .entries
                    .keys()
                    .filter(|(bucket, _)| *bucket == entry.bucket)
                    .count();
                if bucket_len < BUCKET_ENTRIES && entry.instance_hash.len() == 64 {
                    inner
                        .entries
                        .insert((entry.bucket.clone(), entry.instance_hash.clone()), entry);
                }
            }
            inner.dropped_raise_at = file.dropped_raise_at;
        }
        Self {
            dir: Some(dir.to_path_buf()),
            inner: Mutex::new(inner),
        }
    }

    pub fn report(&self, bucket: &str, report: &Report, now: u64) -> Outcome {
        let Ok(mut inner) = self.inner.lock() else {
            return Outcome::Full;
        };
        let instance_hash = sha256_hex(&report.instance);
        let tag = instance_hash[..8].to_string();
        let key = (bucket.to_string(), instance_hash.clone());
        let secret_hash = sha256_hex(&report.secret);
        let new_class = match report.kind {
            Kind::Ended => None,
            Kind::State | Kind::Heartbeat => report.state.class(),
        };
        let existing = inner.entries.get(&key).cloned();
        let raising = match (&existing, new_class) {
            (Some(entry), Some(class)) => class > entry.class,
            // A new amber is a raise too: refused, it leaves the mark (review #23666).
            (None, Some(class)) => class != Class::Green,
            _ => false,
        };
        if inner.rate_limited(&key, now) {
            if !raising {
                return Outcome::RateLimited;
            }
            // A refused raise must leave a mark (review #23606); the watch re-sends its state with the
            // next heartbeat, within 5 minutes.
            let outcome = inner.drop_raise(now);
            if outcome == (Outcome::Dropped { first: true }) {
                self.persist(&inner);
            }
            return outcome;
        }
        inner.note_report(&key, now);
        let outcome = match existing {
            Some(entry) => inner.update(key, entry, report, &secret_hash, new_class, now),
            None => inner.insert(key, report, &secret_hash, new_class, now),
        };
        if matches!(
            outcome,
            Outcome::Stored { .. }
                | Outcome::Dropped { first: true }
                | Outcome::SecretMismatch { .. }
        ) {
            self.persist(&inner);
        }
        match outcome {
            Outcome::Stored {
                from,
                to,
                reason,
                audit,
                ..
            } => Outcome::Stored {
                tag,
                from,
                to,
                reason,
                audit,
            },
            Outcome::SecretMismatch { audit, count, .. } => {
                Outcome::SecretMismatch { tag, audit, count }
            }
            other => other,
        }
    }

    /// The operator's acknowledgement: removes the entry (any class). Returns whether one was removed.
    /// The operator's acknowledgement (B4a): removes one entry, named by its bucket and full instance hash
    /// (a key holder picks instance ids, so tags may collide), and returns it so the audit row names what was
    /// cleared. An unknown pair changes nothing. A session still running reports again and is back at its next
    /// check.
    pub fn acknowledge(&self, bucket: &str, instance_hash: &str) -> Option<Entry> {
        let Ok(mut inner) = self.inner.lock() else {
            return None;
        };
        let removed = inner
            .entries
            .remove(&(bucket.to_string(), instance_hash.to_string()));
        if removed.is_some() {
            self.persist(&inner);
        }
        removed
    }

    /// Clears the "a report was dropped" mark; returns when it was set, or `None` when there was none.
    pub fn clear_dropped(&self) -> Option<u64> {
        let Ok(mut inner) = self.inner.lock() else {
            return None;
        };
        let was = inner.dropped_raise_at.take();
        if was.is_some() {
            self.persist(&inner);
        }
        was
    }

    /// Every entry, reddest first, then most recently changed.
    pub fn snapshot(&self, now: u64) -> (Vec<Entry>, Option<u64>) {
        let Ok(inner) = self.inner.lock() else {
            return (Vec::new(), None);
        };
        let mut entries: Vec<Entry> = inner.entries.values().cloned().collect();
        entries.sort_by(|a, b| {
            b.shown_class(now)
                .cmp(&a.shown_class(now))
                .then(b.changed_at.cmp(&a.changed_at))
        });
        (entries, inner.dropped_raise_at)
    }

    fn persist(&self, inner: &Inner) {
        let Some(dir) = self.dir.as_ref() else {
            return;
        };
        let file = StoreFile {
            version: 1,
            entries: inner.entries.values().cloned().collect(),
            dropped_raise_at: inner.dropped_raise_at,
        };
        if let Ok(bytes) = serde_json::to_vec(&file)
            && let Err(error) =
                crate::sensitive_file::write_sensitive_file_sync(&dir.join(STORE_FILE), &bytes)
        {
            tracing::warn!(kind = ?error.kind(), "client-status store not saved");
        }
    }
}

impl Inner {
    /// Reads the windows without creating any: only an admitted report (`note_report`) adds one, so a flood
    /// of refused ids can't grow the tables (review #24196).
    fn rate_limited(&mut self, key: &(String, String), now: u64) -> bool {
        if self
            .instance_reports
            .get_mut(key)
            .is_some_and(|window| within_minute(window, now) >= INSTANCE_REPORTS_PER_MINUTE)
        {
            return true;
        }
        self.bucket_reports
            .get_mut(&key.0)
            .is_some_and(|window| within_minute(window, now) >= BUCKET_REPORTS_PER_MINUTE)
    }

    fn note_report(&mut self, key: &(String, String), now: u64) {
        self.instance_reports
            .entry(key.clone())
            .or_default()
            .push_back(now);
        self.bucket_reports
            .entry(key.0.clone())
            .or_default()
            .push_back(now);
        // Bound the rate windows to live instances (a forged flood of ids can't grow them).
        if self.instance_reports.len() > TOTAL_ENTRIES * 2 {
            let entries = &self.entries;
            self.instance_reports.retain(|k, _| entries.contains_key(k));
        }
    }

    fn update(
        &mut self,
        key: (String, String),
        mut entry: Entry,
        report: &Report,
        secret_hash: &str,
        new_class: Option<Class>,
        now: u64,
    ) -> Outcome {
        let matches = constant_time_eq(&entry.secret_hash, secret_hash);
        let from = Some(entry.class);
        let quiet = now.saturating_sub(entry.last_audit) >= AUDIT_QUIET_SECS;
        if report.kind == Kind::Ended {
            if !matches {
                return self.mismatch(key, entry, now);
            }
            if entry.keeps_evidence() {
                // Only the next session's start check can earn green (review #23604); a red now or
                // earlier, or a change-reason amber, stays as evidence (review #23666).
                return self.close_after_change(key, entry, now);
            }
            self.entries.remove(&key);
            return Outcome::Stored {
                tag: String::new(),
                from,
                to: None,
                reason: report.reason,
                audit: false,
            };
        }
        let Some(class) = new_class else {
            if !matches {
                return self.mismatch(key, entry, now);
            }
            if entry.keeps_evidence() {
                // Hooks mode turned off after a change says no more about the change than a closed
                // session does, so the evidence stays amber (stricter than contract v1's removal).
                return self.close_after_change(key, entry, now);
            }
            self.entries.remove(&key);
            return Outcome::Stored {
                tag: String::new(),
                from,
                to: None,
                reason: report.reason,
                audit: quiet && entry.class != Class::Green,
            };
        };
        let raising = class > entry.class;
        if !raising && !matches {
            // A move toward green, and even a refresh that would keep a silent entry alive.
            return self.mismatch(key, entry, now);
        }
        if raising && !matches {
            // Class-only unauthenticated raise (P-3): keep fail-loud escalation
            // without letting a reporter lacking the instance secret overwrite
            // displayed metadata or refresh `last_seen`.
            let changed = class != entry.class || report.reason != entry.reason;
            entry.state = report.state;
            entry.reason = report.reason;
            entry.class = class;
            if class == Class::Red {
                entry.ever_red = true;
            }
            if changed {
                entry.changed_at = now;
            }
            entry.last_audit = now;
            entry.mismatches = entry.mismatches.saturating_add(1);
            self.entries.insert(key, entry);
            return Outcome::Stored {
                tag: String::new(),
                from,
                to: Some(class),
                reason: report.reason,
                audit: true,
            };
        }
        let changed = class != entry.class || report.reason != entry.reason;
        apply(&mut entry, report, class, now);
        if changed {
            entry.changed_at = now;
        }
        let audit = raising || (changed && quiet);
        if audit {
            entry.last_audit = now;
        }
        self.entries.insert(key, entry);
        Outcome::Stored {
            tag: String::new(),
            from,
            to: Some(class),
            reason: report.reason,
            audit,
        }
    }

    /// A red entry whose own instance ended or left hooks mode: amber `closed_after_change`, audited.
    fn close_after_change(&mut self, key: (String, String), mut entry: Entry, now: u64) -> Outcome {
        let from = Some(entry.class);
        entry.class = Class::Amber;
        entry.state = WatchState::Unconfirmed;
        entry.reason = Reason::ClosedAfterChange;
        entry.last_seen = now;
        entry.changed_at = now;
        entry.last_audit = now;
        self.entries.insert(key, entry);
        Outcome::Stored {
            tag: String::new(),
            from,
            to: Some(Class::Amber),
            reason: Reason::ClosedAfterChange,
            audit: true,
        }
    }

    /// Sets the dropped mark (keeping the first time until the operator clears it).
    fn drop_raise(&mut self, now: u64) -> Outcome {
        let first = self.dropped_raise_at.is_none();
        if first {
            self.dropped_raise_at = Some(now);
        }
        Outcome::Dropped { first }
    }

    /// A refused clearing report: the first on a red or amber entry is always audited (an agent holding
    /// the key could loop them), later ones at most once per quiet window, with the running count.
    fn mismatch(&mut self, key: (String, String), mut entry: Entry, now: u64) -> Outcome {
        entry.mismatches = entry.mismatches.saturating_add(1);
        let first_on_evidence = entry.mismatches == 1 && entry.class != Class::Green;
        let audit = first_on_evidence || now.saturating_sub(entry.last_audit) >= AUDIT_QUIET_SECS;
        if audit {
            entry.last_audit = now;
        }
        let count = entry.mismatches;
        self.entries.insert(key, entry);
        Outcome::SecretMismatch {
            tag: String::new(),
            audit,
            count,
        }
    }

    fn insert(
        &mut self,
        key: (String, String),
        report: &Report,
        secret_hash: &str,
        new_class: Option<Class>,
        now: u64,
    ) -> Outcome {
        let Some(class) = new_class else {
            return Outcome::Stored {
                tag: String::new(),
                from: None,
                to: None,
                reason: report.reason,
                audit: false,
            };
        };
        // New instances per bucket and per declared host (no peer address reaches the handler).
        let bucket_window = self.bucket_new_instances.entry(key.0.clone()).or_default();
        let mut limited = within_minute(bucket_window, now) >= BUCKET_NEW_INSTANCES_PER_MINUTE;
        let host_key = report.host.clone().map(|host| (key.0.clone(), host));
        if let Some(host_key) = &host_key {
            // Bounded before it can grow: hosts with nothing in the last minute are forgotten first, so a
            // flood of declared hosts against a full store can't grow the table (advisor nit).
            if self.host_new_instances.len() >= TOTAL_ENTRIES {
                self.host_new_instances
                    .retain(|_, window| within_minute(window, now) > 0);
            }
            let host_window = self.host_new_instances.entry(host_key.clone()).or_default();
            limited |= within_minute(host_window, now) >= HOST_NEW_INSTANCES_PER_MINUTE;
        }
        // A refused red or amber leaves the mark; a refused green is only a 429 (review #23666).
        if limited {
            if class != Class::Green {
                return self.drop_raise(now);
            }
            return Outcome::RateLimited;
        }
        let bucket_full =
            self.entries.keys().filter(|(b, _)| *b == key.0).count() >= BUCKET_ENTRIES;
        if (bucket_full || self.entries.len() >= TOTAL_ENTRIES)
            && !self.evict_current(bucket_full.then_some(key.0.as_str()))
        {
            if class != Class::Green {
                return self.drop_raise(now);
            }
            return Outcome::Full;
        }
        self.bucket_new_instances
            .entry(key.0.clone())
            .or_default()
            .push_back(now);
        if let Some(host_key) = host_key {
            self.host_new_instances
                .entry(host_key)
                .or_default()
                .push_back(now);
        }
        let mut entry = Entry {
            bucket: key.0.clone(),
            instance_hash: key.1.clone(),
            secret_hash: secret_hash.to_string(),
            client: String::new(),
            state: report.state,
            reason: report.reason,
            class,
            plugin_version: String::new(),
            mode: String::new(),
            trust_kind: String::new(),
            fail_open: false,
            state_file: String::new(),
            home_mismatch: false,
            host: None,
            first_seen: now,
            last_seen: now,
            changed_at: now,
            last_audit: 0,
            mismatches: 0,
            ever_red: false,
        };
        apply(&mut entry, report, class, now);
        // A healthy session start is not news; anything else is.
        let audit = class != Class::Green;
        if audit {
            entry.last_audit = now;
        }
        self.entries.insert(key, entry);
        Outcome::Stored {
            tag: String::new(),
            from: None,
            to: Some(class),
            reason: report.reason,
            audit,
        }
    }

    /// Frees one place: the least recently heard `current` entry, the only kind ever evicted. Reds and
    /// ambers (a change, or anything unconfirmed) leave only by the operator's acknowledgement.
    fn evict_current(&mut self, bucket: Option<&str>) -> bool {
        let victim = self
            .entries
            .iter()
            .filter(|((b, _), e)| e.class == Class::Green && bucket.is_none_or(|only| b == only))
            .min_by_key(|(_, e)| e.last_seen)
            .map(|(k, _)| k.clone());
        match victim {
            Some(key) => {
                self.entries.remove(&key);
                true
            }
            None => false,
        }
    }
}

fn apply(entry: &mut Entry, report: &Report, class: Class, now: u64) {
    entry.client = report.client.clone();
    entry.state = report.state;
    entry.reason = report.reason;
    entry.class = class;
    entry.plugin_version = report.plugin_version.clone();
    entry.mode = report.mode.clone();
    entry.trust_kind = report.trust_kind.clone();
    entry.fail_open = report.fail_open;
    entry.state_file = report.state_file.clone();
    entry.home_mismatch = report.home != report.resolved_home;
    entry.host = report.host.clone();
    entry.last_seen = now;
    if class == Class::Red {
        entry.ever_red = true;
    }
}

#[cfg(test)]
#[path = "client_status_tests.rs"]
mod tests;

#[cfg(test)]
mod p3_tests {
    use super::*;

    #[test]
    fn unauthenticated_raise_escalates_class_without_overwriting_metadata_or_liveness() {
        let store = ClientStatusStore::in_memory();
        let original = Report {
            client: "codex".into(),
            kind: Kind::State,
            instance: format!("{:032x}", 7),
            secret: format!("{:064x}", 11),
            state: WatchState::Current,
            reason: Reason::None,
            plugin_version: "0.4.22".into(),
            mode: "hooks".into(),
            trust_kind: "content".into(),
            fail_open: false,
            state_file: "ok".into(),
            home: "1111111111111111".into(),
            resolved_home: "1111111111111111".into(),
            host: Some("legit-host".into()),
        };
        assert!(matches!(
            store.report("key:1", &original, 100),
            Outcome::Stored {
                to: Some(Class::Green),
                ..
            }
        ));

        let forged_raise = Report {
            client: "spoofed".into(),
            secret: format!("{:064x}", 99),
            state: WatchState::Off,
            reason: Reason::FilesChanged,
            plugin_version: "9.9.9".into(),
            mode: "both".into(),
            trust_kind: "legacy".into(),
            fail_open: true,
            state_file: "invalid".into(),
            resolved_home: "2222222222222222".into(),
            host: Some("evil-host".into()),
            ..original.clone()
        };
        assert!(matches!(
            store.report("key:1", &forged_raise, 200),
            Outcome::Stored {
                from: Some(Class::Green),
                to: Some(Class::Red),
                reason: Reason::FilesChanged,
                audit: true,
                ..
            }
        ));

        let entry = store.snapshot(200).0.remove(0);
        assert_eq!(entry.class, Class::Red);
        assert_eq!(entry.reason, Reason::FilesChanged);
        assert!(entry.ever_red);
        assert_eq!(entry.changed_at, 200);
        assert_eq!(entry.last_seen, 100);
        assert_eq!(entry.mismatches, 1);
        assert_eq!(entry.client, "codex");
        assert_eq!(entry.plugin_version, "0.4.22");
        assert_eq!(entry.mode, "hooks");
        assert_eq!(entry.trust_kind, "content");
        assert!(!entry.fail_open);
        assert_eq!(entry.state_file, "ok");
        assert!(!entry.home_mismatch);
        assert_eq!(entry.host.as_deref(), Some("legit-host"));

        // Original secret still clears the entry.
        assert!(matches!(
            store.report("key:1", &original, 300),
            Outcome::Stored {
                from: Some(Class::Red),
                to: Some(Class::Green),
                ..
            }
        ));
    }

    #[test]
    fn constant_time_eq_checks_exact_equality() {
        assert!(constant_time_eq("abcd", "abcd"));
        assert!(!constant_time_eq("abcd", "abce"));
        assert!(!constant_time_eq("abcd", "abc"));
    }
}
