use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

use crate::observability::diagnostic_journal::DiagnosticJournal;
use crate::observability::trace::current_unix_ms;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum ErrorCategory {
    Panic,
    ConfigError,
    JudgeFailure,
    UpstreamError,
    InternalError,
    RateLimited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum ErrorSeverity {
    Fatal,
    Error,
    Warning,
    Info,
}

impl ErrorSeverity {
    pub fn is_error(self) -> bool {
        matches!(self, Self::Fatal | Self::Error)
    }

    pub fn log_level(self) -> &'static str {
        match self {
            Self::Fatal | Self::Error => "error",
            Self::Warning => "warn",
            Self::Info => "info",
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ErrorReport {
    pub id: Uuid,
    pub category: ErrorCategory,
    pub severity: ErrorSeverity,
    pub message: String,
    pub timestamp_ms: i64,
    pub stack: String,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
    /// Occurrences this entry stands for. [`ErrorStore`] folds a report that
    /// repeats a retained entry exactly (category, severity, fingerprint,
    /// message, stack and metadata) into that entry instead of storing it.
    /// 0, as in older snapshots, counts as 1.
    #[serde(default, skip_serializing_if = "single_occurrence")]
    pub occurrences: u64,
    /// The first folded occurrence; `timestamp_ms` is the latest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen_ms: Option<i64>,
}

fn single_occurrence(occurrences: &u64) -> bool {
    *occurrences <= 1
}

impl ErrorReport {
    pub fn new(
        category: ErrorCategory,
        severity: ErrorSeverity,
        message: String,
        stack: String,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            category,
            severity,
            message,
            timestamp_ms: current_unix_ms(),
            stack,
            fingerprint: None,
            metadata: None,
            occurrences: 1,
            first_seen_ms: None,
        }
    }

    pub fn occurrence_count(&self) -> u64 {
        self.occurrences.max(1)
    }

    pub fn first_seen(&self) -> i64 {
        self.first_seen_ms
            .map_or(self.timestamp_ms, |first| first.min(self.timestamp_ms))
    }

    /// Everything a reader sees is the same except the id and the times.
    fn repeats(&self, other: &Self) -> bool {
        self.category == other.category
            && self.severity == other.severity
            && self.fingerprint == other.fingerprint
            && self.message == other.message
            && self.stack == other.stack
            && self.metadata == other.metadata
    }

    pub fn with_fingerprint(mut self, fingerprint: impl Into<String>) -> Self {
        self.fingerprint = Some(fingerprint.into());
        self
    }

    pub fn with_metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = Some(metadata);
        self
    }

    /// Every local output applies today's redaction policy, including reports
    /// loaded from an older diagnostic snapshot.
    pub fn redacted(&self, keys: &[String]) -> Self {
        let mut copy = self.clone();
        copy.message = bounded_text(
            &crate::redaction::redact_text_with_keys(&copy.message, keys),
            8_192,
        );
        copy.stack = bounded_text(
            &crate::redaction::redact_text_with_keys(&copy.stack, keys),
            16_384,
        );
        copy.fingerprint = copy.fingerprint.map(|value| {
            bounded_text(
                &crate::redaction::redact_text_with_keys(&value, keys),
                1_024,
            )
        });
        copy.metadata = copy.metadata.map(|mut value| {
            // I052: reports written before 585c0ec2 carry the upstream's
            // origin. Every projection withholds it, history included.
            if let Some(object) = value.as_object_mut() {
                object.remove("endpoint_origin");
            }
            let value = crate::redaction::redact_json(&value, keys);
            if serde_json::to_vec(&value).map_or(true, |bytes| bytes.len() > 16_384) {
                serde_json::json!({"diagnostic_metadata_truncated": true})
            } else {
                value
            }
        });
        copy
    }
}

fn bounded_text(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{} [truncated]", &value[..end])
}

#[derive(Debug, Clone)]
struct GroupInfo {
    count: u64,
    first_seen_ms: i64,
    last_seen_ms: i64,
    representative_id: Uuid,
}

type GroupKey = (ErrorCategory, ErrorSeverity, u64, u64);

fn sha256_u64(input: &str) -> u64 {
    let digest = Sha256::digest(input.as_bytes());
    u64::from_le_bytes(digest[..8].try_into().expect("sha256 digest >= 8 bytes"))
}

fn group_key_for(report: &ErrorReport) -> GroupKey {
    if let Some(fingerprint) = report.fingerprint.as_deref() {
        return (report.category, report.severity, sha256_u64(fingerprint), 0);
    }
    let msg_fingerprint = sha256_u64(&report.message);
    (
        report.category,
        report.severity,
        msg_fingerprint,
        stable_stack_hash(&report.stack),
    )
}

type ReportObserver = std::sync::Arc<dyn Fn(&ErrorReport) + Send + Sync>;

/// Stack text produced while a report is being recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackCapture {
    /// Final stack text. The report is stored and journaled as usual.
    Ready(String),
    /// Placeholder text. The resolver later calls
    /// [`ErrorStore::resolve_pending_stack`] with the formatted stack for the
    /// same report id.
    Pending(String),
}

/// Captures stack traces for reports recorded by a runtime that symbolizes
/// them off the request path.
///
/// `capture` runs while the caller holds the store's mutex. It may walk
/// frames and enqueue work, but it must not symbolize, block, perform I/O or
/// re-enter the store.
pub trait StackResolver: Send + Sync {
    fn capture(&self, report_id: Uuid) -> StackCapture;
}

/// Journal state of a stored report whose stack is still being resolved.
struct PendingStack {
    /// The persistence policy allowed journaling when the report was stored.
    persist: bool,
    /// A checkpoint already journaled the placeholder version.
    journaled: std::sync::atomic::AtomicBool,
}

pub struct ErrorStore {
    inner: VecDeque<ErrorReport>,
    groups: HashMap<GroupKey, GroupInfo>,
    max_capacity: usize,
    journal: Option<DiagnosticJournal>,
    persistence_error: Option<String>,
    redact_keys: Vec<String>,
    historical_ids: HashSet<Uuid>,
    persistence_allowed: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
    history_allowed: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
    retention_days: Option<u32>,
    journal_path: Option<std::path::PathBuf>,
    prior_dropped_records: u64,
    observer: Option<ReportObserver>,
    stack_resolver: Option<std::sync::Arc<dyn StackResolver>>,
    pending_stacks: HashMap<Uuid, PendingStack>,
    /// Raised by every reconfiguration that replaces or closes the journal.
    journal_generation: u64,
    /// Per retained entry: the journal generation it was captured under, or
    /// `None` when it was captured while nothing was persisted. A repeat folds
    /// only into an entry of its own scope, so a fold never writes an entry to
    /// a journal it was not captured for (no backfill).
    capture_scopes: HashMap<Uuid, Option<u64>>,
}

/// How a pushed report may be stored.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Capture {
    /// An exact repeat of a retained entry of the same scope is counted on it.
    Repeatable,
    /// Always its own entry, whose id stays a key the caller can look up.
    Distinct,
    /// Its own entry, with a placeholder stack until it is resolved.
    PendingStack,
}

impl ErrorStore {
    pub fn new() -> Self {
        Self::with_capacity(500)
    }

    pub fn with_capacity(max_capacity: usize) -> Self {
        Self {
            inner: VecDeque::new(),
            groups: HashMap::new(),
            max_capacity,
            journal: None,
            persistence_error: None,
            redact_keys: Vec::new(),
            historical_ids: HashSet::new(),
            persistence_allowed: None,
            history_allowed: None,
            retention_days: None,
            journal_path: None,
            prior_dropped_records: 0,
            observer: None,
            stack_resolver: None,
            pending_stacks: HashMap::new(),
            journal_generation: 0,
            capture_scopes: HashMap::new(),
        }
    }

    /// Install the runtime's stack resolver. Projections do not copy it.
    pub fn set_stack_resolver(&mut self, resolver: std::sync::Arc<dyn StackResolver>) {
        self.stack_resolver = Some(resolver);
    }

    pub fn stack_resolver(&self) -> Option<std::sync::Arc<dyn StackResolver>> {
        self.stack_resolver.clone()
    }

    /// Store a report whose stack text is a placeholder until
    /// [`Self::resolve_pending_stack`] supplies the formatted stack. The
    /// observer still sees the report now. Journaling waits for the resolved
    /// stack, for eviction or for a persistence checkpoint, whichever is first.
    pub fn push_pending_stack(&mut self, report: ErrorReport) {
        self.push_report(report, Capture::PendingStack);
    }

    /// Replace a pending report's placeholder with its formatted stack. The
    /// text is redacted and bounded like any stored stack. A report without a
    /// fingerprint is regrouped, because its group key includes the stack.
    /// Returns false when the report is no longer pending, for example after
    /// eviction.
    pub fn resolve_pending_stack(&mut self, id: Uuid, stack: &str) -> bool {
        let Some(pending) = self.pending_stacks.remove(&id) else {
            return false;
        };
        let Some(index) = self.inner.iter().position(|report| report.id == id) else {
            return false;
        };
        let stack = bounded_text(
            &crate::redaction::redact_text_with_keys(stack, &self.redact_keys),
            16_384,
        );
        let old_key = group_key_for(&self.inner[index]);
        self.inner[index].stack = stack;
        let new_key = group_key_for(&self.inner[index]);
        if old_key != new_key {
            let timestamp = self.inner[index].timestamp_ms;
            let first_seen = self.inner[index].first_seen();
            let occurrences = self.inner[index].occurrence_count();
            self.leave_group(old_key, id, occurrences);
            let group = self.groups.entry(new_key).or_insert(GroupInfo {
                count: 0,
                first_seen_ms: first_seen,
                last_seen_ms: timestamp,
                representative_id: id,
            });
            group.count = group.count.saturating_add(occurrences);
            group.first_seen_ms = group.first_seen_ms.min(first_seen);
            group.last_seen_ms = group.last_seen_ms.max(timestamp);
            // Inline capture makes the oldest retained member the
            // representative; keep that when stacks resolve out of order.
            if self
                .inner
                .iter()
                .position(|report| report.id == group.representative_id)
                .is_none_or(|representative| index < representative)
            {
                group.representative_id = id;
            }
        }
        self.journal_pending(&pending, &self.inner[index]);
        true
    }

    /// Number of stored reports still waiting for a resolved stack.
    pub fn pending_stack_count(&self) -> usize {
        self.pending_stacks.len()
    }

    fn journal_pending(&self, pending: &PendingStack, report: &ErrorReport) {
        if pending.persist
            && !pending
                .journaled
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            self.journal_report(report);
        }
    }

    /// One journal record per entry id: a folded repeat rewrites the record
    /// of its entry instead of adding one that evicts older history.
    fn journal_report(&self, report: &ErrorReport) {
        if self.is_persistent()
            && let Some(journal) = &self.journal
        {
            journal.record_keyed(report.timestamp_ms, &report.id.to_string(), report);
        }
    }

    /// Remove one member, standing for `occurrences`, from a group after it
    /// left `inner` or changed key. The member must no longer match `key`.
    fn leave_group(&mut self, key: GroupKey, member: Uuid, occurrences: u64) {
        let Some(group) = self.groups.get_mut(&key) else {
            return;
        };
        group.count = group.count.saturating_sub(occurrences);
        if group.count == 0 {
            self.groups.remove(&key);
            return;
        }
        let remaining = self.inner.iter().filter(|r| group_key_for(r) == key);
        group.first_seen_ms = i64::MAX;
        group.last_seen_ms = i64::MIN;
        for report in remaining {
            if group.representative_id == member {
                group.representative_id = report.id;
            }
            group.first_seen_ms = group.first_seen_ms.min(report.first_seen());
            group.last_seen_ms = group.last_seen_ms.max(report.timestamp_ms);
        }
    }

    /// The scope a report captured now belongs to: the open journal's
    /// generation while captures are persisted, otherwise memory only.
    fn capture_scope(&self) -> Option<u64> {
        self.is_persistent().then_some(self.journal_generation)
    }

    /// The retained entry `report` repeats exactly, of the same history class
    /// and capture scope, and not waiting for its stack.
    fn repeat_of(&self, report: &ErrorReport, scope: Option<u64>) -> Option<usize> {
        let historical = self.historical_ids.contains(&report.id);
        self.inner.iter().rposition(|entry| {
            entry.repeats(report)
                && self.historical_ids.contains(&entry.id) == historical
                && self.capture_scopes.get(&entry.id) == Some(&scope)
                && !self.pending_stacks.contains_key(&entry.id)
        })
    }

    /// Count `report` on the entry at `index`, which keeps its id (links stay
    /// valid) and moves to the newest position. The observer still sees every
    /// live capture.
    fn fold_repeat(&mut self, index: usize, report: ErrorReport) {
        let Some(mut entry) = self.inner.remove(index) else {
            return;
        };
        let added = report.occurrence_count();
        entry.first_seen_ms = Some(entry.first_seen().min(report.first_seen()));
        entry.occurrences = entry.occurrence_count().saturating_add(added);
        entry.timestamp_ms = entry.timestamp_ms.max(report.timestamp_ms);
        if let Some(group) = self.groups.get_mut(&group_key_for(&entry)) {
            group.count = group.count.saturating_add(added);
            group.first_seen_ms = group.first_seen_ms.min(entry.first_seen());
            group.last_seen_ms = group.last_seen_ms.max(entry.timestamp_ms);
        }
        // A folded historical import leaves no id behind.
        let historical = self.historical_ids.remove(&report.id);
        if !historical {
            self.journal_report(&entry);
        }
        self.inner.push_back(entry);
        if !historical && let Some(observer) = &self.observer {
            observer(&report);
        }
    }

    /// Observe newly captured, redacted reports synchronously. The observer
    /// must not block, perform I/O, or re-enter this store. Historical imports
    /// and projected readbacks never emit observations. Observers are not
    /// copied to projections, and zero-capacity stores do not capture events.
    pub fn with_observer(
        mut self,
        observer: impl Fn(&ErrorReport) + Send + Sync + 'static,
    ) -> Self {
        self.observer = Some(std::sync::Arc::new(observer));
        self
    }

    pub fn persistent(
        log_dir: &std::path::Path,
        retention_days: u32,
        redact_keys: Vec<String>,
    ) -> Self {
        let mut store = Self::new();
        let _ = store.reconfigure_persistence(Some(log_dir), retention_days, redact_keys);
        store
    }

    /// Configuration-only disk work; call from a blocking worker. Enabling
    /// storage does not retroactively persist records captured while disabled.
    pub fn reconfigure_persistence(
        &mut self,
        log_dir: Option<&std::path::Path>,
        days: u32,
        keys: Vec<String>,
    ) -> std::io::Result<()> {
        self.set_redact_keys(keys);
        self.set_retention_days(days);
        let target = log_dir.map(|dir| dir.join("diagnostics/errors.jsonl"));
        if target == self.journal_path
            && self
                .journal
                .as_ref()
                .is_none_or(|journal| !journal.is_closed())
        {
            self.persistence_error = None;
            return Ok(());
        }
        // Entries captured before this point never fold with later captures.
        self.journal_generation = self.journal_generation.wrapping_add(1);
        if let Some(journal) = &self.journal
            && let Err(error) = journal.close()
        {
            self.persistence_error = Some(error.to_string());
            return Err(error);
        }
        self.prior_dropped_records = self.prior_dropped_records.saturating_add(
            self.journal
                .as_ref()
                .map_or(0, DiagnosticJournal::dropped_records),
        );
        self.journal = None;
        self.journal_path = None;
        let Some(path) = target else {
            self.persistence_error = None;
            return Ok(());
        };
        let opened = DiagnosticJournal::open_projected(
            path.clone(),
            self.max_capacity,
            days,
            self.redact_keys.clone(),
            std::sync::Arc::new(|value, keys| {
                let report = serde_json::from_value::<ErrorReport>(value.clone()).ok()?;
                serde_json::to_value(report.redacted(keys)).ok()
            }),
        );
        let (journal, records) = match opened {
            Ok(opened) => opened,
            Err(error) => {
                self.persistence_error = Some(error.to_string());
                return Err(error);
            }
        };
        let skip = records
            .len()
            .saturating_sub(self.max_capacity.saturating_sub(self.inner.len()));
        for record in records.into_iter().skip(skip) {
            if self.inner.len() >= self.max_capacity {
                break;
            }
            if let Ok(report) = serde_json::from_value::<ErrorReport>(record)
                && !self.inner.iter().any(|current| current.id == report.id)
            {
                self.historical_ids.insert(report.id);
                self.push(report);
            }
        }
        self.inner
            .make_contiguous()
            .sort_by_key(|record| record.timestamp_ms);
        self.journal = Some(journal);
        self.journal_path = Some(path);
        self.persistence_error = None;
        Ok(())
    }

    /// Update the configured redaction keys for future captures, the
    /// persistent journal, and all retained in-memory entries (recomputing
    /// group keys whenever redaction alters a report's message, fingerprint,
    /// or stack).
    pub fn set_redact_keys(&mut self, keys: Vec<String>) {
        if let Some(journal) = &self.journal {
            journal.set_redact_keys(keys.clone());
        }
        if self.redact_keys == keys {
            return;
        }
        self.redact_keys = keys;
        let mut moves = Vec::new();
        for (index, entry) in self.inner.iter_mut().enumerate() {
            let old_key = group_key_for(entry);
            let redacted = entry.redacted(&self.redact_keys);
            let new_key = group_key_for(&redacted);
            *entry = redacted;
            if old_key != new_key {
                moves.push((
                    index,
                    old_key,
                    new_key,
                    entry.id,
                    entry.occurrence_count(),
                    entry.first_seen(),
                    entry.timestamp_ms,
                ));
            }
        }
        for (index, old_key, new_key, id, occurrences, first_seen, timestamp) in moves {
            self.leave_group(old_key, id, occurrences);
            let group = self.groups.entry(new_key).or_insert(GroupInfo {
                count: 0,
                first_seen_ms: first_seen,
                last_seen_ms: timestamp,
                representative_id: id,
            });
            group.count = group.count.saturating_add(occurrences);
            group.first_seen_ms = group.first_seen_ms.min(first_seen);
            group.last_seen_ms = group.last_seen_ms.max(timestamp);
            if self
                .inner
                .iter()
                .position(|report| report.id == group.representative_id)
                .is_none_or(|representative| index < representative)
            {
                group.representative_id = id;
            }
        }
    }

    /// The configured keys this store's outputs mask, for a caller that writes
    /// the same text somewhere the store does not redact (a log line).
    pub fn redact_keys(&self) -> &[String] {
        &self.redact_keys
    }

    pub fn set_retention_days(&mut self, days: u32) {
        self.retention_days = Some(days);
        if let Some(journal) = &self.journal {
            journal.set_retention_days(days);
        }
    }

    fn is_current(&self, report: &ErrorReport) -> bool {
        self.retention_days.is_none_or(|days| {
            report.timestamp_ms
                >= current_unix_ms()
                    .saturating_sub(i64::from(days.max(1)).saturating_mul(86_400_000))
        })
    }

    /// Read current policy at capture time, including live license transitions.
    pub fn set_persistence_allowed(
        &mut self,
        allowed: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
    ) {
        self.persistence_allowed = Some(allowed);
    }

    pub fn set_history_allowed(&mut self, allowed: std::sync::Arc<dyn Fn() -> bool + Send + Sync>) {
        self.history_allowed = Some(allowed);
    }

    pub fn is_persistent(&self) -> bool {
        self.journal
            .as_ref()
            .is_some_and(|journal| !journal.is_closed())
            && self
                .persistence_allowed
                .as_ref()
                .is_none_or(|allowed| allowed())
    }

    pub fn projected(&self, keys: &[String], include_history: bool) -> Self {
        self.project(keys, include_history, false)
    }

    pub fn projected_errors(&self, keys: &[String], include_history: bool) -> Self {
        self.project(keys, include_history, true)
    }

    fn project(&self, keys: &[String], include_history: bool, errors_only: bool) -> Self {
        let include_history = include_history
            && self
                .history_allowed
                .as_ref()
                .is_none_or(|allowed| allowed());
        let mut projected = Self::with_capacity(self.max_capacity);
        projected.redact_keys = keys.to_vec();
        for report in &self.inner {
            if self.is_current(report)
                && (include_history || !self.historical_ids.contains(&report.id))
                && (!errors_only || report.severity.is_error())
            {
                // A projection copies entries as they are: two entries kept
                // apart here (history, scope, a pending stack) stay apart.
                projected.push_distinct(report.clone());
            }
        }
        projected
    }

    pub fn persistence_status(&self) -> serde_json::Value {
        serde_json::json!({
            "enabled": self.is_persistent(),
            "initialization_failed": self.persistence_error.is_some(),
            "write_failed": self.journal.as_ref().is_some_and(DiagnosticJournal::write_failed),
            "dropped_records": self.prior_dropped_records.saturating_add(self.journal.as_ref().map_or(0, DiagnosticJournal::dropped_records)),
            "capacity": self.max_capacity,
        })
    }

    /// Reports still waiting for a resolved stack are journaled first with
    /// their placeholder, so a shutdown checkpoint does not lose them.
    pub fn flush_persistence(&self) -> std::io::Result<()> {
        for (id, pending) in &self.pending_stacks {
            if let Some(report) = self.inner.iter().find(|report| report.id == *id) {
                self.journal_pending(pending, report);
            }
        }
        self.journal
            .as_ref()
            .map_or(Ok(()), DiagnosticJournal::flush)
    }

    /// Store a report. An exact repeat of a retained entry captured in the same
    /// scope (persisted to the same journal, or not persisted) is counted on
    /// that entry instead, so its own id is not kept: a caller that looks the
    /// report up by id afterwards uses [`Self::push_distinct`].
    pub fn push(&mut self, report: ErrorReport) {
        self.push_report(report, Capture::Repeatable);
    }

    /// Store a report as its own entry, never folded into another, so
    /// [`Self::get`] finds it by its id while it is retained (a delivery
    /// acknowledged by id, a projection). Later repeats may fold into it.
    pub fn push_distinct(&mut self, report: ErrorReport) {
        self.push_report(report, Capture::Distinct);
    }

    fn push_report(&mut self, report: ErrorReport, capture: Capture) {
        if self.max_capacity == 0 {
            return;
        }
        let report = report.redacted(&self.redact_keys);
        let scope = self.capture_scope();
        if capture == Capture::Repeatable
            && let Some(index) = self.repeat_of(&report, scope)
        {
            self.fold_repeat(index, report);
            return;
        }
        if capture == Capture::PendingStack {
            self.pending_stacks.insert(
                report.id,
                PendingStack {
                    persist: self.is_persistent(),
                    journaled: std::sync::atomic::AtomicBool::new(false),
                },
            );
        } else {
            self.journal_report(&report);
        }
        if self.inner.len() >= self.max_capacity {
            let removed = self.inner.pop_front();
            if let Some(removed) = removed {
                self.historical_ids.remove(&removed.id);
                self.capture_scopes.remove(&removed.id);
                self.leave_group(
                    group_key_for(&removed),
                    removed.id,
                    removed.occurrence_count(),
                );
                if let Some(pending) = self.pending_stacks.remove(&removed.id) {
                    self.journal_pending(&pending, &removed);
                }
            }
        }
        let timestamp = report.timestamp_ms;
        let first_seen = report.first_seen();
        let key = group_key_for(&report);
        let group = self.groups.entry(key).or_insert(GroupInfo {
            count: 0,
            first_seen_ms: first_seen,
            last_seen_ms: timestamp,
            representative_id: report.id,
        });
        group.count = group.count.saturating_add(report.occurrence_count());
        group.last_seen_ms = timestamp.max(group.last_seen_ms);
        group.first_seen_ms = first_seen.min(group.first_seen_ms);
        self.capture_scopes.insert(report.id, scope);
        self.inner.push_back(report);
        if let Some(observer) = &self.observer
            && let Some(report) = self.inner.back()
            && !self.historical_ids.contains(&report.id)
        {
            observer(report);
        }
    }

    pub fn get(&self, id: Uuid) -> Option<&ErrorReport> {
        self.inner.iter().find(|r| r.id == id)
    }

    pub fn group(&self, id: Uuid) -> Vec<&ErrorReport> {
        let target = match self.inner.iter().find(|r| r.id == id) {
            Some(r) => r,
            None => return Vec::new(),
        };
        let key = group_key_for(target);
        self.inner
            .iter()
            .filter(|r| group_key_for(r) == key)
            .collect()
    }

    pub fn grouped_list(&self, start: usize, limit: usize) -> Vec<GroupedErrorView> {
        let mut seen = Vec::new();
        let mut result = Vec::new();
        for report in self.inner.iter().rev() {
            let key = group_key_for(report);
            if !seen.contains(&key) {
                seen.push(key);
                if let Some(info) = self.groups.get(&key) {
                    result.push(GroupedErrorView {
                        id: info.representative_id,
                        category: report.category,
                        severity: report.severity,
                        message: report.message.clone(),
                        count: info.count,
                        first_seen_ms: info.first_seen_ms,
                        last_seen_ms: info.last_seen_ms,
                        sample_stack: report.stack.clone(),
                        timestamp_ms: report.timestamp_ms,
                        fingerprint: report.fingerprint.clone(),
                        metadata: report.metadata.clone(),
                    });
                }
            }
        }
        result.into_iter().skip(start).take(limit).collect()
    }

    pub fn group_info(&self, id: Uuid) -> Option<GroupedErrorView> {
        let report = self.inner.iter().find(|r| r.id == id)?;
        let key = group_key_for(report);
        let info = self.groups.get(&key)?;
        // Links retain the group's representative identity, while both list
        // and detail show the newest retained occurrence as their sample.
        let report = self.inner.iter().rev().find(|r| group_key_for(r) == key)?;
        Some(GroupedErrorView {
            id: info.representative_id,
            category: report.category,
            severity: report.severity,
            message: report.message.clone(),
            count: info.count,
            first_seen_ms: info.first_seen_ms,
            last_seen_ms: info.last_seen_ms,
            sample_stack: report.stack.clone(),
            timestamp_ms: report.timestamp_ms,
            fingerprint: report.fingerprint.clone(),
            metadata: report.metadata.clone(),
        })
    }

    pub fn all(&self, start: usize, limit: usize) -> Vec<&ErrorReport> {
        self.inner.iter().rev().skip(start).take(limit).collect()
    }

    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl Default for ErrorStore {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GroupedErrorView {
    pub id: Uuid,
    pub category: ErrorCategory,
    pub severity: ErrorSeverity,
    pub message: String,
    pub count: u64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub sample_stack: String,
    pub timestamp_ms: i64,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
}

fn stable_stack_hash(stack: &str) -> u64 {
    let normalized = normalize_stack(stack);
    sha256_u64(&normalized)
}

fn normalize_stack(stack: &str) -> String {
    let mut result = String::with_capacity(stack.len());
    for line in stack.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let simplified = simplify_stack_line(trimmed);
        if !simplified.is_empty() {
            if !result.is_empty() {
                result.push('\n');
            }
            result.push_str(&simplified);
        }
    }
    result
}

fn simplify_stack_line(line: &str) -> String {
    let line = line.strip_prefix("    ").unwrap_or(line);
    let line = line.strip_prefix('\t').unwrap_or(line);
    let without_addr = strip_address(line);
    let without_path = strip_file_line(&without_addr);
    without_path.trim().to_string()
}

fn strip_address(line: &str) -> String {
    if let Some(pos) = line.find("0x") {
        let before = &line[..pos];
        if let Some(end) = line[pos..].find(' ').or_else(|| line[pos..].find('\t')) {
            let after = &line[pos + end..];
            format!("{}{}", before.trim_end(), after)
        } else {
            before.trim_end().to_string()
        }
    } else {
        line.to_string()
    }
}

fn strip_file_line(line: &str) -> String {
    if let Some(pos) = line.find(" at ") {
        let before = &line[..pos];
        let after = &line[pos + 4..];
        let stripped = strip_path(after);
        format!("{} at {}", before.trim_end(), stripped)
    } else if let Some(pos) = line.find(" (") {
        let before = &line[..pos];
        before.trim_end().to_string()
    } else {
        line.to_string()
    }
}

fn strip_path(path: &str) -> String {
    if let Some(pos) = path.rfind('/') {
        let file_part = &path[pos + 1..];
        if let Some(col) = file_part.rfind(':') {
            let before_col = &file_part[..col];
            if let Some(col2) = before_col.rfind(':') {
                format!(".../{}", &file_part[..col2])
            } else {
                format!(".../{}", file_part)
            }
        } else {
            format!(".../{}", file_part)
        }
    } else {
        path.to_string()
    }
}

#[cfg(test)]
#[path = "error_monitoring_repeat_tests.rs"]
mod repeat_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observer_sees_redacted_live_captures_beyond_retention_but_not_projections() {
        let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = received.clone();
        let mut store = ErrorStore::with_capacity(1).with_observer(move |report| {
            captured.lock().unwrap().push(report.clone());
        });
        store.set_redact_keys(vec!["tenant".into()]);
        let mut ids = Vec::new();
        for _ in 0..2 {
            let report = ErrorReport::new(
                ErrorCategory::InternalError,
                ErrorSeverity::Error,
                "tenant=observer-secret-canary".into(),
                "tenant=observer-stack-canary".into(),
            )
            .with_metadata(serde_json::json!({"tenant":"observer-metadata-canary"}));
            ids.push(report.id);
            store.push(report);
        }
        assert_eq!(store.all(0, 10).len(), 1);
        let mut projection = store.projected(&[], true);
        projection.push(ErrorReport::new(
            ErrorCategory::InternalError,
            ErrorSeverity::Error,
            "projection only".into(),
            String::new(),
        ));
        let observed = received.lock().unwrap();
        assert_eq!(
            observed.iter().map(|report| report.id).collect::<Vec<_>>(),
            ids
        );
        let serialized = serde_json::to_string(&*observed).unwrap();
        assert!(
            !serialized.contains("observer-secret-canary")
                && !serialized.contains("observer-stack-canary")
                && !serialized.contains("observer-metadata-canary")
        );
    }

    #[test]
    fn observer_does_not_emit_historical_imports_or_zero_capacity_captures() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let report = ErrorReport::new(
            ErrorCategory::InternalError,
            ErrorSeverity::Error,
            "historical".into(),
            String::new(),
        );
        {
            let mut writer = ErrorStore::persistent(dir.path(), 7, vec![]);
            writer.push(report.clone());
            writer.flush_persistence().unwrap();
        }
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let mut store = ErrorStore::new().with_observer(move |_| {
            seen.fetch_add(1, Ordering::Relaxed);
        });
        store
            .reconfigure_persistence(Some(dir.path()), 7, vec![])
            .unwrap();
        assert!(store.get(report.id).is_some());
        assert_eq!(count.load(Ordering::Relaxed), 0);
        store.push(ErrorReport::new(
            ErrorCategory::InternalError,
            ErrorSeverity::Error,
            "live".into(),
            String::new(),
        ));
        assert_eq!(count.load(Ordering::Relaxed), 1);
        let seen = count.clone();
        let mut disabled = ErrorStore::with_capacity(0).with_observer(move |_| {
            seen.fetch_add(1, Ordering::Relaxed);
        });
        disabled.push(report);
        assert_eq!(count.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn replacing_last_occurrence_keeps_a_resolvable_group_id() {
        let mut store = ErrorStore::with_capacity(1);
        for _ in 0..2 {
            store.push(ErrorReport::new(
                ErrorCategory::InternalError,
                ErrorSeverity::Error,
                "same failure".into(),
                String::new(),
            ));
        }
        // Item 11: the repeat folds into the retained entry, so the count
        // keeps both occurrences instead of losing the evicted one.
        let group = &store.grouped_list(0, 10)[0];
        assert_eq!(group.count, 2);
        assert!(store.get(group.id).is_some());
        assert_eq!(store.group(group.id).len(), 1);
    }

    #[test]
    fn recovered_warning_never_hides_terminal_error_group() {
        let mut store = ErrorStore::new();
        for severity in [ErrorSeverity::Error, ErrorSeverity::Warning] {
            store.push(
                ErrorReport::new(
                    ErrorCategory::UpstreamError,
                    severity,
                    "same site".into(),
                    String::new(),
                )
                .with_fingerprint("same-boundary"),
            );
        }
        assert_eq!(store.group_count(), 2);
        let errors = store.projected_errors(&[], true);
        assert_eq!(errors.group_count(), 1);
        assert_eq!(errors.grouped_list(0, 10)[0].severity, ErrorSeverity::Error);
    }

    #[test]
    fn restart_history_redaction_and_live_downgrade_policy() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let old_id;
        {
            let mut store = ErrorStore::persistent(dir.path(), 7, vec![]);
            let report = ErrorReport::new(
                ErrorCategory::InternalError,
                ErrorSeverity::Error,
                "tenant_id=private-old".into(),
                String::new(),
            )
            .with_metadata(serde_json::json!({"tenant_id":"private-structured"}));
            old_id = report.id;
            store.push(report);
            store.flush_persistence().unwrap();
        }
        let keys = vec!["tenant".to_owned()];
        let mut store = ErrorStore::persistent(dir.path(), 7, keys.clone());
        let disk = std::fs::read_to_string(dir.path().join("diagnostics/errors.jsonl")).unwrap();
        assert!(!disk.contains("private-old"));
        assert!(!disk.contains("private-structured"));
        let paid = Arc::new(AtomicBool::new(true));
        let persistence = paid.clone();
        let history = paid.clone();
        store.set_persistence_allowed(Arc::new(move || persistence.load(Ordering::Relaxed)));
        store.set_history_allowed(Arc::new(move || history.load(Ordering::Relaxed)));
        assert!(store.projected_errors(&keys, true).get(old_id).is_some());
        paid.store(false, Ordering::Relaxed);
        let live = ErrorReport::new(
            ErrorCategory::InternalError,
            ErrorSeverity::Error,
            "new live failure".into(),
            String::new(),
        );
        let live_id = live.id;
        store.push(live);
        assert!(!store.is_persistent());
        let projected = store.projected_errors(&keys, true);
        assert!(projected.get(old_id).is_none());
        assert!(projected.get(live_id).is_some());
        store.flush_persistence().unwrap();
        assert!(
            !std::fs::read_to_string(dir.path().join("diagnostics/errors.jsonl"))
                .unwrap()
                .contains("new live failure")
        );
        paid.store(true, Ordering::Relaxed);
        assert!(store.projected_errors(&keys, true).get(old_id).is_some());
    }

    #[test]
    fn key_reload_scrubs_existing_projections_and_snapshot() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let mut store = ErrorStore::persistent(dir.path(), 7, vec![]);
        store.push(
            ErrorReport::new(
                ErrorCategory::InternalError,
                ErrorSeverity::Error,
                "customer=private-canary".into(),
                String::new(),
            )
            .with_metadata(serde_json::json!({"customer":"private-canary"})),
        );
        store.flush_persistence().unwrap();
        let keys = vec!["customer".into()];
        store.set_redact_keys(keys.clone());
        assert!(
            !serde_json::to_string(&store.projected(&keys, true).grouped_list(0, 10))
                .unwrap()
                .contains("private-canary")
        );
        store.flush_persistence().unwrap();
        assert!(
            !std::fs::read_to_string(dir.path().join("diagnostics/errors.jsonl"))
                .unwrap()
                .contains("private-canary")
        );
    }

    fn sample_report(id: u64, category: ErrorCategory, message: &str) -> ErrorReport {
        let now = current_unix_ms();
        ErrorReport {
            id: Uuid::from_u64_pair(0, id),
            category,
            severity: ErrorSeverity::Error,
            message: message.to_string(),
            timestamp_ms: now,
            stack: "backtrace".to_string(),
            fingerprint: None,
            metadata: None,
            occurrences: 1,
            first_seen_ms: None,
        }
    }

    #[test]
    fn test_create_and_get_report() {
        let mut store = ErrorStore::new();
        let report = sample_report(1, ErrorCategory::Panic, "test panic");
        let id = report.id;
        store.push(report);
        let retrieved = store.get(id);
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().id, id);
        assert_eq!(retrieved.unwrap().category, ErrorCategory::Panic);
    }

    #[test]
    fn test_list_reverse_chronological() {
        let mut store = ErrorStore::new();
        let r1 = sample_report(1, ErrorCategory::Panic, "first");
        let r2 = sample_report(2, ErrorCategory::ConfigError, "second");
        let r3 = sample_report(3, ErrorCategory::JudgeFailure, "third");
        store.push(r1);
        store.push(r2);
        store.push(r3);
        let list = store.all(0, 10);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].id, Uuid::from_u64_pair(0, 3));
        assert_eq!(list[1].id, Uuid::from_u64_pair(0, 2));
        assert_eq!(list[2].id, Uuid::from_u64_pair(0, 1));
    }

    #[test]
    fn test_capacity_eviction() {
        let mut store = ErrorStore::with_capacity(2);
        let r1 = sample_report(1, ErrorCategory::Panic, "first");
        let r2 = sample_report(2, ErrorCategory::ConfigError, "second");
        let r3 = sample_report(3, ErrorCategory::JudgeFailure, "third");
        let id1 = r1.id;
        store.push(r1);
        store.push(r2);
        store.push(r3);
        assert!(store.get(id1).is_none());
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn test_get_nonexistent_returns_none() {
        let store = ErrorStore::new();
        let result = store.get(Uuid::from_u64_pair(0, 999));
        assert!(result.is_none());
    }

    #[test]
    fn test_empty_store_returns_empty() {
        let store = ErrorStore::new();
        assert!(store.is_empty());
        let list = store.all(0, 10);
        assert!(list.is_empty());
    }

    #[test]
    fn test_grouping_same_category_message_stack_increments_count() {
        let mut store = ErrorStore::new();
        let r1 = sample_report(1, ErrorCategory::Panic, "same error");
        let r2 = sample_report(2, ErrorCategory::Panic, "same error");
        store.push(r1);
        store.push(r2);
        assert_eq!(store.group_count(), 1);
        // Item 11: an exact repeat is one entry, counted twice.
        assert_eq!(store.len(), 1);
        let stored = store.get(Uuid::from_u64_pair(0, 1)).unwrap();
        assert!(stored.timestamp_ms > 0);
        assert_eq!(stored.occurrence_count(), 2);
        let groups = store.grouped_list(0, 10);
        assert_eq!(groups[0].count, 2);
    }

    #[test]
    fn explicit_fingerprint_groups_variable_messages() {
        let mut store = ErrorStore::new();
        store.push(
            sample_report(1, ErrorCategory::UpstreamError, "session one failed")
                .with_fingerprint("upstream_stream:provider:model"),
        );
        store.push(
            sample_report(2, ErrorCategory::UpstreamError, "session two failed")
                .with_fingerprint("upstream_stream:provider:model"),
        );

        assert_eq!(store.group_count(), 1);
        assert_eq!(store.grouped_list(0, 10)[0].count, 2);
    }

    #[test]
    fn group_detail_keeps_identity_and_matches_latest_list_sample() {
        let mut store = ErrorStore::new();
        let mut first = sample_report(1, ErrorCategory::UpstreamError, "first failure")
            .with_fingerprint("one-boundary")
            .with_metadata(serde_json::json!({"attempt": 1}));
        first.stack = "first stack".into();
        first.timestamp_ms = 1000;
        let mut latest = sample_report(2, ErrorCategory::UpstreamError, "latest failure")
            .with_fingerprint("one-boundary")
            .with_metadata(serde_json::json!({"attempt": 2}));
        latest.stack = "latest stack".into();
        latest.timestamp_ms = 2000;
        store.push(first.clone());
        store.push(latest.clone());
        let listed = store.grouped_list(0, 10).pop().unwrap();
        assert_eq!(listed.id, first.id);
        for id in [first.id, latest.id] {
            let detail = store.group_info(id).unwrap();
            assert_eq!(detail.id, listed.id);
            assert_eq!(detail.message, listed.message);
            assert_eq!(detail.sample_stack, listed.sample_stack);
            assert_eq!(detail.metadata, listed.metadata);
            assert_eq!(detail.timestamp_ms, 2000);
            assert_eq!(detail.first_seen_ms, 1000);
            assert_eq!(detail.last_seen_ms, 2000);
            assert_eq!(detail.count, 2);
        }
        let occurrences = store.group(first.id);
        assert_eq!(occurrences[0].message, "first failure");
        assert_eq!(occurrences[1].message, "latest failure");
    }

    #[test]
    fn test_grouping_different_category_does_not_merge() {
        let mut store = ErrorStore::new();
        let r1 = sample_report(1, ErrorCategory::Panic, "same message");
        let r2 = sample_report(2, ErrorCategory::ConfigError, "same message");
        store.push(r1);
        store.push(r2);
        assert_eq!(store.group_count(), 2);
    }

    #[test]
    fn test_grouped_list_returns_unique_groups() {
        let mut store = ErrorStore::new();
        store.push(sample_report(1, ErrorCategory::Panic, "panic A"));
        store.push(sample_report(2, ErrorCategory::Panic, "panic A"));
        store.push(sample_report(3, ErrorCategory::ConfigError, "config B"));
        let groups = store.grouped_list(0, 10);
        assert_eq!(groups.len(), 2);
    }

    #[test]
    fn test_push_501_evicts_oldest() {
        let mut store = ErrorStore::with_capacity(500);
        for i in 1..=501 {
            store.push(sample_report(
                i,
                ErrorCategory::Panic,
                &format!("error {i}"),
            ));
        }
        assert_eq!(store.len(), 500);
        assert!(store.get(Uuid::from_u64_pair(0, 1)).is_none());
        assert!(store.get(Uuid::from_u64_pair(0, 501)).is_some());
    }

    #[test]
    fn test_serialization_roundtrip() {
        let report = ErrorReport::new(
            ErrorCategory::Panic,
            ErrorSeverity::Fatal,
            "test".into(),
            "stack".into(),
        );
        let json = serde_json::to_value(&report).unwrap();
        let deserialized: ErrorReport = serde_json::from_value(json).unwrap();
        assert_eq!(deserialized.message, "test");
        assert_eq!(deserialized.category, ErrorCategory::Panic);
        assert_eq!(deserialized.severity, ErrorSeverity::Fatal);
    }

    #[test]
    fn test_group_returns_all_occurrences() {
        let mut store = ErrorStore::new();
        let r1 = sample_report(1, ErrorCategory::UpstreamError, "upstream fail");
        let r1_id = r1.id;
        let r2 = sample_report(2, ErrorCategory::UpstreamError, "upstream fail");
        let r3 = sample_report(3, ErrorCategory::ConfigError, "config fail");
        store.push(r1);
        store.push(r2);
        store.push(r3);
        // Item 11: the exact repeat r2 is counted on r1's entry.
        let group = store.group(r1_id);
        assert_eq!(group.len(), 1);
        assert_eq!(group[0].occurrence_count(), 2);
    }

    #[test]
    fn test_stable_stack_hash_same_normalized() {
        let stack_a = "   0: foo::bar at /home/user/src/lib.rs:10:5\n   1: foo::baz at 0x12345678\n   2: core::ops at /rustc/abc/src/lib.rs:30:1";
        let stack_b = "   0: foo::bar at /home/other/src/lib.rs:10:5\n   1: foo::baz at 0x9ABCDEF0\n   2: core::ops at /rustc/xyz/src/lib.rs:30:1";
        assert_eq!(
            stable_stack_hash(stack_a),
            stable_stack_hash(stack_b),
            "stack hashes should match after normalization"
        );
    }

    #[test]
    fn test_different_stack_hashes_differ() {
        let stack_a = "   0: foo::bar at /home/user/src/lib.rs:10:5";
        let stack_b = "   0: foo::qux at /home/user/src/lib.rs:20:5";
        assert_ne!(
            stable_stack_hash(stack_a),
            stable_stack_hash(stack_b),
            "different stacks should produce different hashes"
        );
    }

    #[test]
    fn test_group_count_after_eviction() {
        let mut store = ErrorStore::with_capacity(3);
        store.push(sample_report(1, ErrorCategory::Panic, "error A"));
        store.push(sample_report(2, ErrorCategory::Panic, "error B"));
        store.push(sample_report(3, ErrorCategory::Panic, "error C"));
        assert_eq!(store.group_count(), 3);
        store.push(sample_report(4, ErrorCategory::Panic, "error D"));
        assert_eq!(store.group_count(), 3);
    }

    fn pending_report(message: &str) -> ErrorReport {
        ErrorReport::new(
            ErrorCategory::ConfigError,
            ErrorSeverity::Warning,
            message.into(),
            "stack trace pending".into(),
        )
    }

    #[test]
    fn resolved_stack_is_redacted_bounded_and_keeps_fingerprint_group() {
        let mut store = ErrorStore::new();
        store.set_redact_keys(vec!["tenant".into()]);
        let report = pending_report("fingerprinted").with_fingerprint("one-boundary");
        let id = report.id;
        store.push_pending_stack(report);
        assert_eq!(store.pending_stack_count(), 1);
        assert_eq!(store.get(id).unwrap().stack, "stack trace pending");
        let long = format!("tenant=stack-secret-canary\n{}", "x".repeat(20_000));
        assert!(store.resolve_pending_stack(id, &long));
        assert_eq!(store.pending_stack_count(), 0);
        let stack = &store.get(id).unwrap().stack;
        assert!(!stack.contains("stack-secret-canary"));
        assert!(stack.ends_with(" [truncated]"));
        assert!(stack.len() <= 16_384 + " [truncated]".len());
        assert_eq!(store.group_count(), 1);
        assert_eq!(store.grouped_list(0, 10)[0].count, 1);
        assert!(
            !store.resolve_pending_stack(id, "again"),
            "a report resolves once"
        );
    }

    #[test]
    fn resolved_stack_regroups_unfingerprinted_reports_like_inline_capture() {
        let stack_a = "   0: foo::bar at /home/user/src/lib.rs:10:5";
        let stack_b = "   0: foo::qux at /home/user/src/lib.rs:20:5";
        let mut inline = ErrorStore::new();
        let mut deferred = ErrorStore::new();
        let mut ids = Vec::new();
        for (index, stack) in [stack_a, stack_a, stack_b].into_iter().enumerate() {
            let mut report = pending_report("same warning");
            report.timestamp_ms = 1_000 + index as i64;
            let mut direct = report.clone();
            direct.stack = stack.into();
            inline.push(direct);
            ids.push((report.id, stack));
            deferred.push_pending_stack(report);
        }
        assert_eq!(deferred.group_count(), 1, "placeholders group together");
        // Resolve out of order to exercise representative and window updates.
        for (id, stack) in ids.iter().rev() {
            assert!(deferred.resolve_pending_stack(*id, stack));
        }
        let summary = |store: &ErrorStore| {
            let mut groups = store
                .grouped_list(0, 10)
                .into_iter()
                .map(|group| {
                    (
                        group.id,
                        group.sample_stack,
                        group.count,
                        group.first_seen_ms,
                        group.last_seen_ms,
                    )
                })
                .collect::<Vec<_>>();
            groups.sort();
            groups
        };
        assert_eq!(deferred.group_count(), inline.group_count());
        assert_eq!(summary(&deferred), summary(&inline));
        for group in deferred.grouped_list(0, 10) {
            assert!(deferred.get(group.id).is_some());
            assert_eq!(deferred.group(group.id).len() as u64, group.count);
        }
        let mut evicting = ErrorStore::with_capacity(3);
        for (id, stack) in &ids {
            let mut report = pending_report("same warning");
            report.id = *id;
            evicting.push_pending_stack(report);
            assert!(evicting.resolve_pending_stack(*id, stack));
        }
        for index in 0..3 {
            evicting.push(sample_report(
                100 + index,
                ErrorCategory::Panic,
                &format!("filler {index}"),
            ));
        }
        assert_eq!(
            evicting.group_count(),
            3,
            "evicted regrouped reports leave no stale group"
        );
    }

    #[test]
    fn evicted_pending_report_is_dropped_silently() {
        let mut store = ErrorStore::with_capacity(1);
        let report = pending_report("evicted");
        let id = report.id;
        store.push_pending_stack(report);
        store.push(sample_report(1, ErrorCategory::Panic, "newer"));
        assert_eq!(store.pending_stack_count(), 0);
        assert!(!store.resolve_pending_stack(id, "late stack"));
        assert!(store.get(id).is_none());
        assert_eq!(store.group_count(), 1);
    }

    #[test]
    fn a_historical_report_loses_the_upstream_endpoint_origin_on_load() {
        // I052: reports written before 585c0ec2 carried "endpoint_origin".
        // Reloading one withholds it, like a new report, so the Errors page
        // never shows where an upstream lives.
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("diagnostics/errors.jsonl");
        let mut old = sample_report(7, ErrorCategory::UpstreamError, "old stream failure");
        old.metadata = Some(serde_json::json!({
            "provider": "fixture-provider",
            "endpoint_origin": "http://10.0.0.5:8443",
        }));
        let id = old.id;
        {
            let (journal, _) = DiagnosticJournal::open(path.clone(), 50, 7).unwrap();
            journal.record(old.timestamp_ms, &old);
            journal.flush().unwrap();
        }
        let reloaded = ErrorStore::persistent(dir.path(), 7, vec![]);
        let metadata = reloaded.get(id).unwrap().metadata.clone().unwrap();
        assert_eq!(metadata["provider"], "fixture-provider");
        assert!(metadata.get("endpoint_origin").is_none(), "{metadata}");
        let everything = serde_json::to_string(&reloaded.all(0, 10)).unwrap();
        assert!(!everything.contains("10.0.0.5"), "{everything}");
        // A live report gets the same treatment.
        let mut live = sample_report(8, ErrorCategory::UpstreamError, "live");
        live.metadata =
            Some(serde_json::json!({"endpoint_origin": "https://internal.example.test:9443"}));
        let redacted = live.redacted(&[]);
        assert!(redacted.metadata.unwrap().get("endpoint_origin").is_none());
    }

    #[test]
    fn pending_stack_is_journaled_once_with_the_resolved_text() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let journal = dir.path().join("diagnostics/errors.jsonl");
        let mut store = ErrorStore::persistent(dir.path(), 7, vec![]);
        let resolved = pending_report("resolved later");
        let resolved_id = resolved.id;
        store.push_pending_stack(resolved);
        store.journal.as_ref().unwrap().flush().unwrap();
        assert!(
            !std::fs::read_to_string(&journal)
                .unwrap()
                .contains("resolved later"),
            "a pending report waits for its stack"
        );
        assert!(store.resolve_pending_stack(resolved_id, "resolved-stack-canary"));
        let checkpoint = pending_report("still pending at checkpoint");
        let checkpoint_id = checkpoint.id;
        store.push_pending_stack(checkpoint);
        store.flush_persistence().unwrap();
        store.flush_persistence().unwrap();
        assert!(store.resolve_pending_stack(checkpoint_id, "late-stack-canary"));
        store.flush_persistence().unwrap();
        let disk = std::fs::read_to_string(&journal).unwrap();
        assert_eq!(disk.matches("resolved later").count(), 1);
        assert!(disk.contains("resolved-stack-canary"));
        assert_eq!(disk.matches("still pending at checkpoint").count(), 1);
        assert!(!disk.contains("late-stack-canary"));
        drop(store);
        let reloaded = ErrorStore::persistent(dir.path(), 7, vec![]);
        assert_eq!(
            reloaded.get(resolved_id).unwrap().stack,
            "resolved-stack-canary"
        );
        assert_eq!(
            reloaded.get(checkpoint_id).unwrap().stack,
            "stack trace pending"
        );
    }

    #[test]
    fn test_len_with_merged_equals_individual_count() {
        let mut store = ErrorStore::new();
        store.push(sample_report(1, ErrorCategory::Panic, "dup"));
        store.push(sample_report(2, ErrorCategory::Panic, "dup"));
        store.push(sample_report(3, ErrorCategory::Panic, "dup"));
        // Item 11: three exact repeats are one entry standing for three.
        assert_eq!(store.len(), 1);
        assert_eq!(store.group_count(), 1);
        let groups = store.grouped_list(0, 10);
        assert_eq!(groups[0].count, 3);
    }

    #[test]
    fn r42_a1_set_redact_keys_re_redacts_retained_entries_and_updates_groups() {
        let mut store = ErrorStore::new();
        let report = sample_report(1, ErrorCategory::ConfigError, "secret_tok=supersecret123");
        let id = report.id;
        store.push_distinct(report);
        store.set_redact_keys(vec!["secret_tok".into()]);
        let stored = store.get(id).expect("retained report");
        assert!(
            !stored.message.contains("supersecret123"),
            "set_redact_keys must re-redact retained message: {}",
            stored.message
        );
        let groups = store.grouped_list(0, 10);
        assert_eq!(groups.len(), 1);
        assert!(!groups[0].message.contains("supersecret123"));
    }
}
