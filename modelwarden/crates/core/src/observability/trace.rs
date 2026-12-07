use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use super::diagnostic_journal::DiagnosticJournal;

const TRACE_CAPACITY: usize = 500;
const TRACE_JOURNAL_RELATIVE_PATH: &str = "diagnostics/traces.jsonl";
pub const MAX_TRACE_SPANS: usize = 64;
const MAX_PERSISTED_TEXT_CHARS: usize = 128;

fn boot_epoch_offset() -> i64 {
    static OFFSET: OnceLock<i64> = OnceLock::new();
    *OFFSET.get_or_init(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    })
}

fn boot_instant() -> &'static Instant {
    static INSTANT: OnceLock<Instant> = OnceLock::new();
    INSTANT.get_or_init(Instant::now)
}

pub fn current_unix_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(_) => {
            let fallback = boot_epoch_offset() + boot_instant().elapsed().as_millis() as i64;
            tracing::warn!(
                "SystemTime before UNIX_EPOCH; using monotonic clock fallback: {}",
                fallback
            );
            fallback
        }
    }
}

pub fn make_span(
    trace_id: Uuid,
    parent_span_id: Option<Uuid>,
    stage: TraceStage,
    started_at: i64,
    duration_ms: u64,
    status: SpanStatus,
) -> TraceSpan {
    TraceSpan {
        span_id: Uuid::new_v4(),
        trace_id,
        parent_span_id,
        stage,
        started_at,
        duration_ms,
        status,
    }
}

pub fn span_status_from_final_action(action: &str) -> SpanStatus {
    match crate::observability::store::classify_action(action) {
        crate::observability::store::ActionClass::Allowed => SpanStatus::Success,
        crate::observability::store::ActionClass::Denied => SpanStatus::Blocked,
        // Arbitration ran; the tool is withheld pending an operator decision.
        crate::observability::store::ActionClass::Asked => SpanStatus::Blocked,
        crate::observability::store::ActionClass::Error => SpanStatus::Error,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TraceStage {
    UpstreamRequest,
    /// Buffered output observation and usage accounting before safety starts.
    ResponsePreprocessing,
    /// Post-body safety evaluation; this does not measure upstream network I/O.
    SafetyPipeline,
    /// Streamed response lifetime, including inline safety and approval waits.
    ResponseStream,
    /// Buffered response bookkeeping after safety evaluation has completed.
    ResponseFinalization,
    HeuristicEval,
    JudgeEval,
    Arbitration,
    AuditRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SpanStatus {
    Success,
    Blocked,
    Error,
    Skipped,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TraceSpan {
    pub span_id: Uuid,
    pub trace_id: Uuid,
    pub parent_span_id: Option<Uuid>,
    pub stage: TraceStage,
    pub started_at: i64,
    pub duration_ms: u64,
    pub status: SpanStatus,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Trace {
    pub trace_id: Uuid,
    pub spans: Vec<TraceSpan>,
    pub started_at: i64,
    pub completed_at: Option<i64>,
    pub tool_call_count: u32,
    /// Wire format: e.g. "openai", "anthropic"
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub wire_format: String,
    /// Configured upstream provider entry name
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_provider_name: String,
    /// Model used upstream
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_model: String,
    /// Route key used for provider selection
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub route_model: String,
    /// How the served binding resolved the client's reasoning effort.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<super::ReasoningEffortResolution>,
    /// The output cap ModelWarden lowered so this request's prompt estimate
    /// plus the cap fits the binding's context window (Worker/Routing #6081).
    /// Absent on every request whose body was forwarded as prepared, so a
    /// trace without a fit keeps its stored form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_fit: Option<super::ContextFit>,
}

pub struct TraceStore {
    inner: VecDeque<Trace>,
    // `persisted_trace` bounds the stored waterfall to MAX_TRACE_SPANS, so
    // the typed Trace value cannot infer whether exactly 64 spans was the
    // original size. Keep that truth keyed by trace ID alongside the typed
    // records and hydrate it from the persisted marker.
    truncated_trace_ids: HashSet<Uuid>,
    max_capacity: usize,
    journal: Option<DiagnosticJournal>,
    persistence_error: Option<String>,
    redact_keys: Vec<String>,
    persistence_allowed: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    retention_days: Option<u32>,
    historical_ids: HashSet<Uuid>,
    history_allowed: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    journal_path: Option<std::path::PathBuf>,
    prior_dropped_records: u64,
}

impl TraceStore {
    pub fn new() -> Self {
        Self {
            inner: VecDeque::new(),
            truncated_trace_ids: HashSet::new(),
            max_capacity: TRACE_CAPACITY,
            journal: None,
            persistence_error: None,
            redact_keys: Vec::new(),
            persistence_allowed: None,
            retention_days: None,
            historical_ids: HashSet::new(),
            history_allowed: None,
            journal_path: None,
            prior_dropped_records: 0,
        }
    }

    pub fn with_capacity(max_capacity: usize) -> Self {
        Self {
            inner: VecDeque::new(),
            truncated_trace_ids: HashSet::new(),
            max_capacity,
            journal: None,
            persistence_error: None,
            redact_keys: Vec::new(),
            persistence_allowed: None,
            retention_days: None,
            historical_ids: HashSet::new(),
            history_allowed: None,
            journal_path: None,
            prior_dropped_records: 0,
        }
    }

    /// Construct a bounded trace store backed by the diagnostic journal.
    ///
    /// The journal is deliberately separate from audit JSONL: traces contain
    /// only timing, stage and already-safe routing metadata, so a corrupted or
    /// unavailable journal must never prevent the proxy from starting. In
    /// that case this returns an in-memory store with a visible persistence
    /// error for the dashboard status copy.
    pub fn persistent(log_dir: &Path, retention_days: u32) -> Self {
        Self::persistent_with_redact_keys(log_dir, retention_days, Vec::new())
    }

    /// Construct a persistent store with the initial configured sensitive
    /// fields. Call `set_redact_keys` when configuration changes at runtime.
    pub fn persistent_with_redact_keys(
        log_dir: &Path,
        retention_days: u32,
        redact_keys: Vec<String>,
    ) -> Self {
        let mut store = Self::new();
        let _ = store.reconfigure_persistence(Some(log_dir), retention_days, redact_keys);
        store
    }

    /// Configuration-only disk work. Invoke from a blocking worker, never a
    /// normal request capture path. Current memory survives destination changes.
    pub fn reconfigure_persistence(
        &mut self,
        log_dir: Option<&Path>,
        days: u32,
        keys: Vec<String>,
    ) -> std::io::Result<()> {
        self.set_redact_keys(keys);
        self.set_retention_days(days);
        let target = log_dir.map(|dir| dir.join(TRACE_JOURNAL_RELATIVE_PATH));
        if target == self.journal_path
            && self
                .journal
                .as_ref()
                .is_none_or(|journal| !journal.is_closed())
        {
            self.persistence_error = None;
            return Ok(());
        }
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
            Arc::new(project_trace_record),
        );
        let (journal, records) = match opened {
            Ok(opened) => opened,
            Err(error) => {
                self.persistence_error = Some(error.to_string());
                return Err(error);
            }
        };
        let current_ids: HashSet<_> = self.inner.iter().map(|trace| trace.trace_id).collect();
        let skip = records
            .len()
            .saturating_sub(self.max_capacity.saturating_sub(self.inner.len()));
        for record in records.into_iter().skip(skip) {
            let truncated = record
                .get("spans_truncated")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if let Ok(trace) = serde_json::from_value::<Trace>(record) {
                let id = trace.trace_id;
                if !current_ids.contains(&id)
                    && (self.inner.len() < self.max_capacity || self.historical_ids.contains(&id))
                    && self.insert(trace, false)
                {
                    self.historical_ids.insert(id);
                    self.set_spans_truncated(id, truncated);
                }
            }
        }
        self.inner
            .make_contiguous()
            .sort_by_key(|record| record.started_at);
        self.journal = Some(journal);
        self.journal_path = Some(path);
        self.persistence_error = None;
        Ok(())
    }

    pub fn set_retention_days(&mut self, days: u32) {
        self.retention_days = Some(days);
        if let Some(journal) = &self.journal {
            journal.set_retention_days(days);
        }
    }

    pub fn set_history_allowed(&mut self, allowed: Arc<dyn Fn() -> bool + Send + Sync>) {
        self.history_allowed = Some(allowed);
    }

    pub fn history_included(&self) -> bool {
        self.history_allowed
            .as_ref()
            .is_none_or(|allowed| allowed())
    }

    fn visible(&self, trace: &Trace) -> bool {
        let recent = self.retention_days.is_none_or(|days| {
            trace.completed_at.unwrap_or(trace.started_at)
                >= current_unix_ms()
                    .saturating_sub(i64::from(days.max(1)).saturating_mul(86_400_000))
        });
        recent && (self.history_included() || !self.historical_ids.contains(&trace.trace_id))
    }

    pub fn dropped_records(&self) -> u64 {
        self.prior_dropped_records.saturating_add(
            self.journal
                .as_ref()
                .map_or(0, DiagnosticJournal::dropped_records),
        )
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

    /// Apply the configured sensitive-field names to existing and future
    /// trace metadata, including queued journal snapshots.
    pub fn set_redact_keys(&mut self, keys: Vec<String>) {
        for trace in &mut self.inner {
            redact_trace_text_fields(trace, &keys);
        }
        if let Some(journal) = &self.journal {
            journal.set_redact_keys(keys.clone());
        }
        self.redact_keys = keys;
    }

    /// Read the current entitlement/configuration at capture time so a live
    /// downgrade stops new journal writes without dropping in-memory traces.
    pub fn set_persistence_allowed(&mut self, allowed: Arc<dyn Fn() -> bool + Send + Sync>) {
        self.persistence_allowed = Some(allowed);
    }

    /// Returns the boot-time persistence error, if the store had to fall back
    /// to memory. Runtime journal failures remain owned by the journal's
    /// bounded worker and are surfaced through its own diagnostics.
    pub fn persistence_error(&self) -> Option<&str> {
        self.persistence_error.as_deref()
    }

    pub fn retention_days(&self) -> Option<u32> {
        self.retention_days
    }

    /// Drain the journal in tests or controlled shutdown paths. Request paths
    /// use `push`, which only enqueues and never waits on disk I/O.
    pub fn flush_persistence(&mut self) -> std::io::Result<()> {
        match self.journal.as_ref() {
            Some(journal) => journal.flush(),
            None => Err(std::io::Error::other("trace persistence is disabled")),
        }
    }

    pub fn persistence_failed(&self) -> bool {
        self.persistence_error.is_some()
            || self
                .journal
                .as_ref()
                .is_some_and(DiagnosticJournal::write_failed)
    }

    pub fn push(&mut self, trace: Trace) {
        let mut trace = trace;
        redact_trace_text_fields(&mut trace, &self.redact_keys);
        let trace_id = trace.trace_id;
        let spans_truncated = trace.spans.len() > MAX_TRACE_SPANS;
        if self.insert(trace, true) {
            self.historical_ids.remove(&trace_id);
            self.set_spans_truncated(trace_id, spans_truncated);
        }
    }

    /// Final client encoding can fail after the upstream/safety stream closes.
    /// Correct only an existing response-stream root; evaluations keep their
    /// measured status and no unretained/evicted trace is manufactured.
    pub fn mark_response_stream_failed(&mut self, trace_id: Uuid, completed_at: i64) -> bool {
        let Some(trace) = self
            .inner
            .iter_mut()
            .find(|trace| trace.trace_id == trace_id)
        else {
            return false;
        };
        let Some(root) = trace.spans.first_mut().filter(|span| {
            span.stage == TraceStage::ResponseStream && span.parent_span_id.is_none()
        }) else {
            return false;
        };
        if root.status == SpanStatus::Error {
            return false;
        }
        root.status = SpanStatus::Error;
        let completed_at = completed_at.max(trace.completed_at.unwrap_or(trace.started_at));
        root.duration_ms = root
            .duration_ms
            .max(completed_at.saturating_sub(root.started_at).max(0) as u64);
        trace.completed_at = Some(completed_at);
        let snapshot = trace.clone();
        self.persist(&snapshot);
        true
    }

    /// Retain a client disconnect during buffered response bookkeeping without
    /// rewriting already completed safety spans or resurrecting an absent trace.
    pub fn mark_response_finalization_cancelled(
        &mut self,
        trace_id: Uuid,
        started_at: i64,
        completed_at: i64,
    ) -> bool {
        let Some(mut trace) = self.get(trace_id).cloned() else {
            return false;
        };
        if has_cancelled_finalization(&trace) {
            return false;
        }
        let span = make_span(
            trace_id,
            None,
            TraceStage::ResponseFinalization,
            started_at,
            completed_at.saturating_sub(started_at).max(0) as u64,
            SpanStatus::Skipped,
        );
        // Keep the outcome in the bounded disk/API projection even for a large
        // waterfall. Every existing safety span keeps its identity and timing.
        trace.spans.insert(trace.spans.len().min(1), span);
        trace.completed_at = Some(completed_at.max(trace.completed_at.unwrap_or(trace.started_at)));
        self.push(trace);
        true
    }

    fn insert(&mut self, trace: Trace, persist: bool) -> bool {
        if self.max_capacity == 0 {
            return false;
        }

        if let Some(existing) = self
            .inner
            .iter_mut()
            .find(|existing| existing.trace_id == trace.trace_id)
        {
            if is_newer_trace(&trace, existing) {
                *existing = trace.clone();
                if persist {
                    self.persist(&trace);
                }
                return true;
            }
            return false;
        }

        if self.inner.len() >= self.max_capacity {
            tracing::warn!(
                capacity = self.max_capacity,
                evicted_trace_id = ?self.inner[0].trace_id,
                "TraceStore capacity reached; evicting oldest trace"
            );
            let evicted = self.inner.pop_front();
            if let Some(evicted) = evicted {
                self.truncated_trace_ids.remove(&evicted.trace_id);
                self.historical_ids.remove(&evicted.trace_id);
            }
        }
        self.inner.push_back(trace);
        if persist {
            let trace = self.inner.back().cloned();
            if let Some(trace) = trace.as_ref() {
                self.persist(trace);
            }
        }
        true
    }

    fn set_spans_truncated(&mut self, trace_id: Uuid, spans_truncated: bool) {
        if spans_truncated {
            self.truncated_trace_ids.insert(trace_id);
        } else {
            self.truncated_trace_ids.remove(&trace_id);
        }
    }

    fn persist(&self, trace: &Trace) {
        let Some(journal) = self.journal.as_ref().filter(|_| self.is_persistent()) else {
            return;
        };
        let persisted = persisted_trace(trace, &self.redact_keys);
        journal.record(trace.completed_at.unwrap_or(trace.started_at), &persisted);
    }

    pub fn get(&self, trace_id: Uuid) -> Option<&Trace> {
        self.inner
            .iter()
            .find(|t| t.trace_id == trace_id && self.visible(t))
    }

    /// Whether the persisted waterfall was shortened to the span bound.
    /// Older records without the marker retain the length-based fallback.
    pub fn is_spans_truncated(&self, trace_id: Uuid) -> bool {
        self.truncated_trace_ids.contains(&trace_id)
            || self
                .get(trace_id)
                .is_some_and(|trace| trace.spans.len() > MAX_TRACE_SPANS)
    }

    pub fn list(&self, start: usize, limit: usize) -> Vec<&Trace> {
        self.inner
            .iter()
            .rev()
            .filter(|trace| self.visible(trace))
            .skip(start)
            .take(limit)
            .collect()
    }

    pub fn len(&self) -> usize {
        self.inner
            .iter()
            .filter(|trace| self.visible(trace))
            .count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn is_newer_trace(incoming: &Trace, existing: &Trace) -> bool {
    match (incoming.completed_at, existing.completed_at) {
        (Some(incoming_at), Some(existing_at)) => {
            incoming_at > existing_at
                || (incoming_at == existing_at
                    && ((incoming.spans.first().is_some_and(|span| {
                        span.stage == TraceStage::ResponseStream && span.status == SpanStatus::Error
                    }) && existing.spans.first().is_some_and(|span| {
                        span.stage == TraceStage::ResponseStream && span.status != SpanStatus::Error
                    })) || (has_cancelled_finalization(incoming)
                        && !has_cancelled_finalization(existing))))
        }
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => incoming.started_at > existing.started_at,
    }
}

fn has_cancelled_finalization(trace: &Trace) -> bool {
    trace.spans.iter().any(|span| {
        span.stage == TraceStage::ResponseFinalization && span.status == SpanStatus::Skipped
    })
}

/// Disk/API projections must not expose unbounded provider-configured text.
/// Trace records contain no request or response bodies, but provider/model
/// labels may still carry credential-shaped text in a hand-written config.
/// The truncation marker is stored alongside the trace header so an operator
/// can tell that the persisted waterfall is intentionally partial.
fn project_trace_record(value: &serde_json::Value, keys: &[String]) -> Option<serde_json::Value> {
    let trace = serde_json::from_value::<Trace>(value.clone()).ok()?;
    let truncated = value
        .get("spans_truncated")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let mut projected = persisted_trace(&trace, keys);
    if truncated {
        projected["spans_truncated"] = true.into();
    }
    Some(projected)
}

fn persisted_trace(trace: &Trace, redact_keys: &[String]) -> serde_json::Value {
    let mut trace = trace.clone();
    redact_trace_text_fields(&mut trace, redact_keys);
    let spans_truncated = trace.spans.len() > MAX_TRACE_SPANS;
    if trace.spans.len() > MAX_TRACE_SPANS {
        trace.spans.truncate(MAX_TRACE_SPANS);
    }
    let mut value = serde_json::to_value(trace).expect("Trace should serialize");
    if spans_truncated {
        value["spans_truncated"] = serde_json::Value::Bool(true);
    }
    value
}

fn redact_trace_text(value: &str) -> String {
    redact_trace_text_with_keys(value, &[])
}

fn redact_trace_text_with_keys(value: &str, keys: &[String]) -> String {
    let redacted = crate::redaction::redact_text_with_keys(value, keys);
    redacted.chars().take(MAX_PERSISTED_TEXT_CHARS).collect()
}

fn redact_trace_text_fields(trace: &mut Trace, keys: &[String]) {
    trace.wire_format = redact_trace_text_with_keys(&trace.wire_format, keys);
    trace.upstream_provider_name = redact_trace_text_with_keys(&trace.upstream_provider_name, keys);
    trace.upstream_model = redact_trace_text_with_keys(&trace.upstream_model, keys);
    trace.route_model = redact_trace_text_with_keys(&trace.route_model, keys);
}

/// Safe bounded projection for dashboard/API metadata. Trace APIs never
/// expose request bodies, but provider-configured labels still pass through
/// this helper before they leave the core store.
pub fn redact_trace_metadata(value: &str) -> String {
    redact_trace_text(value)
}

impl Default for TraceStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn approval_disposition_is_withheld_not_a_skipped_stage_or_error() {
        use super::{SpanStatus, span_status_from_final_action};
        assert_eq!(
            span_status_from_final_action("Ask(operator approval)"),
            SpanStatus::Blocked
        );
        assert_eq!(
            span_status_from_final_action("Deny(policy)"),
            SpanStatus::Blocked
        );
        assert_eq!(span_status_from_final_action("Allow"), SpanStatus::Success);
        assert_eq!(span_status_from_final_action("error"), SpanStatus::Error);
    }

    use super::*;

    fn sample_trace(id: u64) -> Trace {
        sample_trace_at(id, current_unix_ms())
    }

    fn sample_trace_at(id: u64, started_at: i64) -> Trace {
        Trace {
            reasoning_effort: None,
            context_fit: None,
            trace_id: Uuid::from_u64_pair(0, id),
            spans: vec![],
            started_at,
            completed_at: Some(started_at + 1),
            tool_call_count: id as u32,
            wire_format: String::new(),
            upstream_provider_name: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
        }
    }

    #[test]
    fn dropped_journal_records_remain_visible_after_disabling() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let mut store = TraceStore::persistent(dir.path(), 7);
        store
            .journal
            .as_ref()
            .unwrap()
            .record(current_unix_ms(), &"x".repeat(100_000));
        assert_eq!(store.dropped_records(), 1);
        store.reconfigure_persistence(None, 7, vec![]).unwrap();
        assert_eq!(store.dropped_records(), 1);
    }

    #[test]
    fn test_create_and_get_trace() {
        let mut store = TraceStore::new();
        let trace = sample_trace(1);
        let id = trace.trace_id;
        store.push(trace);

        let retrieved = store.get(id);
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().trace_id, id);
        assert_eq!(retrieved.unwrap().tool_call_count, 1);
    }

    #[test]
    fn test_list_traces_reverse_chronological() {
        let mut store = TraceStore::new();
        let t1 = sample_trace(1);
        let t2 = sample_trace(2);
        let t3 = sample_trace(3);
        store.push(t1);
        store.push(t2);
        store.push(t3);

        let list = store.list(0, 10);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].tool_call_count, 3);
        assert_eq!(list[1].tool_call_count, 2);
        assert_eq!(list[2].tool_call_count, 1);
    }

    #[test]
    fn test_push_beyond_capacity_evicts_oldest() {
        let mut store = TraceStore::with_capacity(2);
        let t1 = sample_trace(1);
        let t2 = sample_trace(2);
        let t3 = sample_trace(3);
        let id1 = t1.trace_id;
        let t2_id = t2.trace_id;
        let t3_id = t3.trace_id;
        store.push(t1);
        store.push(t2);
        store.push(t3);

        assert!(store.get(id1).is_none());
        assert!(store.get(t2_id).is_some());
        assert!(store.get(t3_id).is_some());
    }

    #[test]
    fn test_get_nonexistent_trace() {
        let store = TraceStore::new();
        let result = store.get(Uuid::from_u64_pair(0, 999));
        assert!(result.is_none());
    }

    #[test]
    fn test_empty_store_list() {
        let store = TraceStore::new();
        let list = store.list(0, 10);
        assert!(list.is_empty());
        assert!(store.is_empty());
    }

    #[test]
    fn test_push_501_traces_evicts_oldest() {
        let mut store = TraceStore::with_capacity(500);
        let first_id = Uuid::from_u64_pair(0, 1);
        let last_id = Uuid::from_u64_pair(0, 501);
        for i in 1..=501 {
            store.push(sample_trace(i));
        }
        assert_eq!(store.len(), 500);
        assert!(store.get(first_id).is_none());
        assert!(store.get(last_id).is_some());
    }

    #[test]
    fn list_supports_pages_beyond_first_hundred() {
        let mut store = TraceStore::with_capacity(500);
        for i in 1..=250 {
            store.push(sample_trace(i));
        }

        let page = store.list(100, 100);
        assert_eq!(store.len(), 250);
        assert_eq!(page.len(), 100);
        assert_eq!(page.first().unwrap().tool_call_count, 150);
        assert_eq!(page.last().unwrap().tool_call_count, 51);
    }

    #[test]
    fn test_trace_roundtrip_serialization() {
        let trace = Trace {
            reasoning_effort: None,
            context_fit: None,
            trace_id: Uuid::new_v4(),
            spans: vec![TraceSpan {
                span_id: Uuid::new_v4(),
                trace_id: Uuid::new_v4(),
                parent_span_id: None,
                stage: TraceStage::UpstreamRequest,
                started_at: 1000,
                duration_ms: 500,
                status: SpanStatus::Success,
            }],
            started_at: 1000,
            completed_at: Some(1500),
            tool_call_count: 1,
            wire_format: String::new(),
            upstream_provider_name: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
        };
        let json = serde_json::to_value(&trace).unwrap();
        let deserialized: Trace = serde_json::from_value(json).unwrap();
        assert_eq!(deserialized.tool_call_count, 1);
        assert_eq!(deserialized.spans.len(), 1);
        assert_eq!(deserialized.spans[0].stage, TraceStage::UpstreamRequest);
        assert_eq!(deserialized.spans[0].status, SpanStatus::Success);
    }

    #[test]
    fn persistent_store_restart_preserves_more_than_64_span_truncation() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let mut trace = sample_trace(9);
        trace.wire_format = "openai".into();
        trace.upstream_provider_name = "provider secret=should-not-persist".into();
        trace.upstream_model = "model".into();
        trace.route_model = "route".into();
        trace.spans = (0..(MAX_TRACE_SPANS + 1))
            .map(|index| {
                make_span(
                    trace.trace_id,
                    None,
                    TraceStage::HeuristicEval,
                    trace.started_at,
                    index as u64,
                    SpanStatus::Success,
                )
            })
            .collect();

        let trace_id = trace.trace_id;
        let mut store = TraceStore::persistent(directory.path(), 7);
        assert!(store.is_persistent());
        store.push(trace);
        store.flush_persistence().unwrap();
        let snapshot =
            std::fs::read_to_string(directory.path().join(TRACE_JOURNAL_RELATIVE_PATH)).unwrap();
        assert!(snapshot.contains("\"spans_truncated\":true"));
        drop(store);

        let rehydrated = TraceStore::persistent(directory.path(), 7);
        let loaded = rehydrated.get(trace_id).expect("trace should hydrate");
        assert_eq!(loaded.spans.len(), MAX_TRACE_SPANS);
        assert!(rehydrated.is_spans_truncated(trace_id));
        assert_eq!(loaded.upstream_provider_name, "provider secret=<redacted>");
        assert_eq!(loaded.route_model, "route");
    }

    #[test]
    fn persistent_store_upserts_newer_completion_for_duplicate_trace() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let started_at = current_unix_ms();
        let mut first = sample_trace_at(10, started_at);
        first.completed_at = Some(started_at + 1);
        let mut newer = first.clone();
        newer.completed_at = Some(started_at + 2);
        newer.tool_call_count = 99;

        let mut store = TraceStore::persistent(directory.path(), 7);
        store.push(first);
        store.push(newer);
        store.flush_persistence().unwrap();
        drop(store);

        let rehydrated = TraceStore::persistent(directory.path(), 7);
        assert_eq!(rehydrated.len(), 1);
        assert_eq!(
            rehydrated
                .get(Uuid::from_u64_pair(0, 10))
                .unwrap()
                .tool_call_count,
            99
        );
    }

    #[test]
    fn persistence_gate_controls_journal_writes_without_dropping_memory() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let allowed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let allowed_for_store = allowed.clone();
        let mut store = TraceStore::persistent(directory.path(), 7);
        store.set_persistence_allowed(Arc::new(move || {
            allowed_for_store.load(std::sync::atomic::Ordering::Relaxed)
        }));

        let blocked = sample_trace(13);
        let blocked_id = blocked.trace_id;
        store.push(blocked);
        assert!(!store.is_persistent());
        assert!(store.get(blocked_id).is_some());
        store.flush_persistence().unwrap();
        let snapshot =
            std::fs::read_to_string(directory.path().join(TRACE_JOURNAL_RELATIVE_PATH)).unwrap();
        assert!(!snapshot.contains(&blocked_id.to_string()));

        allowed.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(store.is_persistent());
        let persisted = sample_trace(14);
        let persisted_id = persisted.trace_id;
        store.push(persisted);
        store.flush_persistence().unwrap();
        let snapshot =
            std::fs::read_to_string(directory.path().join(TRACE_JOURNAL_RELATIVE_PATH)).unwrap();
        assert!(snapshot.contains(&persisted_id.to_string()));
    }

    #[test]
    fn configured_redact_keys_apply_to_capture_and_reopen() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let redact_keys = vec!["tenant_secret".to_string()];
        let mut store =
            TraceStore::persistent_with_redact_keys(directory.path(), 7, redact_keys.clone());
        let mut trace = sample_trace(15);
        trace.upstream_provider_name = "tenant_secret=synthetic-value".into();
        let trace_id = trace.trace_id;
        store.push(trace);
        assert_eq!(
            store.get(trace_id).unwrap().upstream_provider_name,
            "tenant_secret=<redacted>"
        );
        store.flush_persistence().unwrap();
        let snapshot =
            std::fs::read_to_string(directory.path().join(TRACE_JOURNAL_RELATIVE_PATH)).unwrap();
        assert!(!snapshot.contains("synthetic-value"));
        drop(store);

        let rehydrated = TraceStore::persistent_with_redact_keys(directory.path(), 7, redact_keys);
        assert_eq!(
            rehydrated.get(trace_id).unwrap().upstream_provider_name,
            "tenant_secret=<redacted>"
        );
    }

    #[test]
    fn persistent_store_retains_only_recent_records() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let old = current_unix_ms() - 2 * 86_400_000;
        let mut store = TraceStore::persistent(directory.path(), 1);
        store.push(sample_trace_at(11, old));
        store.flush_persistence().unwrap();
        drop(store);

        let rehydrated = TraceStore::persistent(directory.path(), 1);
        assert!(rehydrated.is_empty());
    }

    #[test]
    fn zero_capacity_store_does_not_panic_or_persist() {
        let mut store = TraceStore::with_capacity(0);
        store.push(sample_trace(12));
        assert!(store.is_empty());
        assert!(!store.is_persistent());
    }

    #[test]
    fn output_leakage_native_encoder_trace_failure_survives_same_tick_reload() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        for status in [
            SpanStatus::Success,
            SpanStatus::Skipped,
            SpanStatus::Blocked,
        ] {
            let mut trace = sample_trace(51);
            trace.trace_id = Uuid::new_v4();
            let id = trace.trace_id;
            let completed_at = trace.completed_at.unwrap();
            let root = make_span(
                id,
                None,
                TraceStage::ResponseStream,
                trace.started_at,
                1,
                status,
            );
            trace.spans = vec![
                root.clone(),
                make_span(
                    id,
                    Some(root.span_id),
                    TraceStage::HeuristicEval,
                    trace.started_at,
                    1,
                    SpanStatus::Blocked,
                ),
            ];
            let mut store = TraceStore::persistent(directory.path(), 7);
            store.push(trace.clone());
            assert!(store.mark_response_stream_failed(id, completed_at));
            assert_eq!(
                store.get(id).unwrap().completed_at,
                Some(completed_at),
                "never manufacture a later timestamp to force ordering"
            );
            assert_eq!(store.get(id).unwrap().spans[1].status, SpanStatus::Blocked);
            store.push(trace); // Stale same-tick success must not undo failure.
            assert_eq!(store.get(id).unwrap().spans[0].status, SpanStatus::Error);
            assert!(!store.mark_response_stream_failed(Uuid::new_v4(), completed_at));
            store.flush_persistence().unwrap();
            drop(store);
            let hydrated = TraceStore::persistent(directory.path(), 7);
            assert_eq!(hydrated.get(id).unwrap().spans[0].status, SpanStatus::Error);
            assert_eq!(
                hydrated.get(id).unwrap().spans[1].status,
                SpanStatus::Blocked
            );
        }
        let mut trace = sample_trace(52);
        let id = trace.trace_id;
        trace.spans = vec![make_span(
            id,
            None,
            TraceStage::SafetyPipeline,
            trace.started_at,
            1,
            SpanStatus::Success,
        )];
        let mut store = TraceStore::new();
        store.push(trace);
        assert!(!store.mark_response_stream_failed(id, current_unix_ms()));
        assert_eq!(store.get(id).unwrap().spans[0].status, SpanStatus::Success);
    }

    #[test]
    fn buffered_finalization_cancellation_preserves_safety_and_same_tick_history() {
        for count in [2, MAX_TRACE_SPANS] {
            let directory = crate::sensitive_file::private_test_tempdir().unwrap();
            let started_at = current_unix_ms();
            let mut original = sample_trace_at(61, started_at);
            let id = original.trace_id;
            original.completed_at = Some(started_at + 1);
            original.spans = (0..count)
                .map(|index| {
                    make_span(
                        id,
                        None,
                        if index == 0 {
                            TraceStage::SafetyPipeline
                        } else {
                            TraceStage::Arbitration
                        },
                        started_at,
                        1,
                        if index == 0 {
                            SpanStatus::Success
                        } else {
                            SpanStatus::Blocked
                        },
                    )
                })
                .collect();
            let mut store = TraceStore::persistent(directory.path(), 7);
            store.push(original.clone());
            assert!(store.mark_response_finalization_cancelled(id, started_at + 1, started_at + 1));
            assert!(!store.mark_response_finalization_cancelled(
                id,
                started_at + 1,
                started_at + 1
            ));
            let cancelled = store.get(id).unwrap();
            assert_eq!(cancelled.completed_at, original.completed_at);
            assert_eq!(cancelled.tool_call_count, original.tool_call_count);
            let preserved: Vec<_> = cancelled
                .spans
                .iter()
                .filter(|span| span.stage != TraceStage::ResponseFinalization)
                .collect();
            assert_eq!(
                serde_json::to_value(preserved).unwrap(),
                serde_json::to_value(&original.spans).unwrap()
            );
            assert_eq!(cancelled.spans[1].status, SpanStatus::Skipped);
            assert!(
                !original
                    .spans
                    .iter()
                    .any(|span| span.span_id == cancelled.spans[1].span_id)
            );
            store.push(original.clone()); // A stale same-tick completion cannot undo cancellation.
            assert!(has_cancelled_finalization(store.get(id).unwrap()));
            store.flush_persistence().unwrap();
            drop(store);
            let hydrated = TraceStore::persistent(directory.path(), 7);
            let trace = hydrated.get(id).unwrap();
            assert_eq!(trace.completed_at, original.completed_at);
            assert_eq!(
                serde_json::to_value(&trace.spans[0]).unwrap(),
                serde_json::to_value(&original.spans[0]).unwrap()
            );
            assert!(has_cancelled_finalization(trace));
            assert_eq!(trace.spans.len(), (count + 1).min(MAX_TRACE_SPANS));
            assert_eq!(hydrated.is_spans_truncated(id), count == MAX_TRACE_SPANS);
        }
        let mut absent = TraceStore::with_capacity(0);
        assert!(!absent.mark_response_finalization_cancelled(Uuid::new_v4(), 1, 1));
        assert!(absent.is_empty());
    }

    #[test]
    fn persistent_open_failure_falls_back_to_memory() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        std::fs::write(directory.path().join("diagnostics"), "not a directory").unwrap();
        let store = TraceStore::persistent(directory.path(), 7);
        assert!(!store.is_persistent());
        assert!(store.persistence_error().is_some());
        assert!(store.persistence_failed());
    }
}
