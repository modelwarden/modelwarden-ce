use std::collections::VecDeque;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use uuid::Uuid;

use crate::observability::current_unix_ms;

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
        }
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

fn group_key_for(report: &ErrorReport) -> GroupKey {
    let mut msg_hasher = std::collections::hash_map::DefaultHasher::new();
    if let Some(fingerprint) = report.fingerprint.as_deref() {
        fingerprint.hash(&mut msg_hasher);
        return (report.category, report.severity, msg_hasher.finish(), 0);
    }
    report.message.hash(&mut msg_hasher);
    let msg_fingerprint = msg_hasher.finish();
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

pub struct ErrorStore {
    inner: VecDeque<ErrorReport>,
    groups: HashMap<GroupKey, GroupInfo>,
    max_capacity: usize,
    redact_keys: Vec<String>,
    observer: Option<ReportObserver>,
    stack_resolver: Option<std::sync::Arc<dyn StackResolver>>,
    pending_stacks: HashSet<Uuid>,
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
            redact_keys: Vec::new(),
            observer: None,
            stack_resolver: None,
            pending_stacks: HashSet::new(),
        }
    }
    pub fn set_redact_keys(&mut self, keys: Vec<String>) {
        self.redact_keys = keys;
    }
    pub fn redact_keys(&self) -> &[String] {
        &self.redact_keys
    }
    pub fn projected(&self, keys: &[String], _include_history: bool) -> Self {
        self.project(keys, false)
    }
    pub fn projected_errors(&self, keys: &[String], _include_history: bool) -> Self {
        self.project(keys, true)
    }
    fn project(&self, keys: &[String], errors_only: bool) -> Self {
        let mut projected = Self::with_capacity(self.max_capacity);
        projected.redact_keys = keys.to_vec();
        for report in &self.inner {
            if !errors_only || report.severity.is_error() {
                projected.push(report.clone());
            }
        }
        projected
    }
    pub fn set_stack_resolver(&mut self, resolver: std::sync::Arc<dyn StackResolver>) {
        self.stack_resolver = Some(resolver);
    }

    pub fn stack_resolver(&self) -> Option<std::sync::Arc<dyn StackResolver>> {
        self.stack_resolver.clone()
    }

    pub fn push_pending_stack(&mut self, report: ErrorReport) {
        self.push_report(report, true);
    }

    pub fn resolve_pending_stack(&mut self, id: Uuid, stack: &str) -> bool {
        if !self.pending_stacks.remove(&id) {
            return false;
        }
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
            self.leave_group(old_key, id);
            let group = self.groups.entry(new_key).or_insert(GroupInfo {
                count: 0,
                first_seen_ms: timestamp,
                last_seen_ms: timestamp,
                representative_id: id,
            });
            group.count += 1;
            group.first_seen_ms = group.first_seen_ms.min(timestamp);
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
        true
    }

    pub fn pending_stack_count(&self) -> usize {
        self.pending_stacks.len()
    }

    fn leave_group(&mut self, key: GroupKey, member: Uuid) {
        let Some(group) = self.groups.get_mut(&key) else {
            return;
        };
        group.count = group.count.saturating_sub(1);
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
            group.first_seen_ms = group.first_seen_ms.min(report.timestamp_ms);
            group.last_seen_ms = group.last_seen_ms.max(report.timestamp_ms);
        }
    }

    pub fn with_observer(
        mut self,
        observer: impl Fn(&ErrorReport) + Send + Sync + 'static,
    ) -> Self {
        self.observer = Some(std::sync::Arc::new(observer));
        self
    }

    pub fn push(&mut self, report: ErrorReport) {
        self.push_report(report, false);
    }

    fn push_report(&mut self, report: ErrorReport, pending_stack: bool) {
        if self.max_capacity == 0 {
            return;
        }
        let report = report.redacted(&self.redact_keys);
        if pending_stack {
            self.pending_stacks.insert(report.id);
        }
        if self.inner.len() >= self.max_capacity {
            let removed = self.inner.pop_front();
            if let Some(removed) = removed {
                self.leave_group(group_key_for(&removed), removed.id);
                self.pending_stacks.remove(&removed.id);
            }
        }
        let timestamp = report.timestamp_ms;
        let key = group_key_for(&report);
        let group = self.groups.entry(key).or_insert(GroupInfo {
            count: 0,
            first_seen_ms: timestamp,
            last_seen_ms: timestamp,
            representative_id: report.id,
        });
        group.count += 1;
        group.last_seen_ms = timestamp.max(group.last_seen_ms);
        group.first_seen_ms = timestamp.min(group.first_seen_ms);
        self.inner.push_back(report);
        if let Some(observer) = &self.observer
            && let Some(report) = self.inner.back()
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
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    normalized.hash(&mut hasher);
    hasher.finish()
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
        let group = &store.grouped_list(0, 10)[0];
        assert_eq!(group.count, 1);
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
        assert_eq!(store.len(), 2);
        let stored = store.get(Uuid::from_u64_pair(0, 1)).unwrap();
        assert!(stored.timestamp_ms > 0);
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
        let group = store.group(r1_id);
        assert_eq!(group.len(), 2);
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
    fn test_len_with_merged_equals_individual_count() {
        let mut store = ErrorStore::new();
        store.push(sample_report(1, ErrorCategory::Panic, "dup"));
        store.push(sample_report(2, ErrorCategory::Panic, "dup"));
        store.push(sample_report(3, ErrorCategory::Panic, "dup"));
        assert_eq!(store.len(), 3);
        assert_eq!(store.group_count(), 1);
        let groups = store.grouped_list(0, 10);
        assert_eq!(groups[0].count, 3);
    }
}
