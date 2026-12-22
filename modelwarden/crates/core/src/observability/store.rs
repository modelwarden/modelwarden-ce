use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::DateTime;
use serde::{Deserialize, Serialize};

use crate::observability::pricing::{
    CacheTokens, CatalogPrices, CostCurrencyTotal, CostTrendsDay, CostTrendsResponse, ModelCostRow,
    PriceBasis, PriceSource, PricingTable, RequestCostRecord, round_cost,
};
use crate::observability::request_traffic::{
    ReplayedLedgerInsert, RequestTrafficLedger, RequestTrafficSnapshot, RoutedRequest,
};
use crate::observability::usage_attachment::UsageAttachment;
use crate::observability::usage_journal::{
    JournalKind, JournalPurpose, LlmErrorClass, LlmErrorEvent, RoutedEvent, StoredPrice,
    StoredPriceSource, UnpricedReason, UsageEvent,
};
use crate::types::AuditEvent;

// ── Types ──────────────────────────────────────────────────────────────────

/// Normalized classification of an audit event's `final_action` string.
///
/// Real audit values are capitalized and deny carries a reason suffix
/// (`"Allow"`, `"Deny (curl_pipe_bash)"`, `"Ask"`); classification is
/// case-insensitive prefix matching so metrics never count every event as
/// an error again (2026-08-26 false-alarm incident).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionClass {
    Allowed,
    Denied,
    Asked,
    /// Unrecognized, empty, or missing — counted as an error bucket to
    /// preserve the original "unclassified = error" intent.
    Error,
}

pub fn classify_action(final_action: &str) -> ActionClass {
    let action = final_action.trim();
    let lower = action.to_ascii_lowercase();
    if lower.starts_with("allow") {
        ActionClass::Allowed
    } else if lower.starts_with("deny") {
        ActionClass::Denied
    } else if lower.starts_with("ask") {
        ActionClass::Asked
    } else {
        ActionClass::Error
    }
}

impl ActionClass {
    /// Canonical mapping from [`crate::types::AuditOutcomeClassification`] so
    /// metrics stay aligned with Overview, Audit Log, Sessions, and Tracing.
    pub fn from_outcome(outcome: crate::types::AuditOutcomeClassification) -> Self {
        use crate::types::AuditOutcomeClassification;
        match outcome {
            AuditOutcomeClassification::Allowed => Self::Allowed,
            AuditOutcomeClassification::BlockedByPolicy => Self::Denied,
            AuditOutcomeClassification::Withheld | AuditOutcomeClassification::Asked => Self::Asked,
            AuditOutcomeClassification::Error => Self::Error,
        }
    }
}

/// Lightweight deserialization projection of [`AuditEvent`] for JSONL startup
/// replay. Skips large `tool_args_redacted` / `judge_reasoning` payloads
/// without heap allocation while validating all required fields.
#[derive(Debug, Clone, Deserialize)]
pub struct ReplayAuditRow {
    pub timestamp: String,
    #[serde(default)]
    pub event_id: uuid::Uuid,
    #[serde(rename = "session_id")]
    pub _session_id: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub model: String,
    pub tool_name: String,
    #[serde(rename = "tool_args_redacted")]
    pub _tool_args_redacted: serde::de::IgnoredAny,
    #[serde(rename = "heuristic_result")]
    pub _heuristic_result: String,
    pub final_action: String,
    #[serde(default)]
    pub enforced_outcome: Option<crate::types::EnforcedOutcome>,
    #[serde(rename = "risk_level")]
    pub _risk_level: String,
    pub latency_ms: u64,
    #[serde(default)]
    pub upstream_provider_name: String,
    #[serde(default)]
    pub upstream_model: String,
    #[serde(default)]
    pub route_model: String,
    #[serde(default)]
    pub route_canonical: String,
    #[serde(default)]
    pub decision_source: String,
}

#[derive(Debug, Clone, Hash, Eq, PartialEq, Serialize)]
pub struct ObservabilityDimensionKey {
    pub provider: String,
    pub model: String,
    pub tool_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservabilityMetricBucket {
    pub timestamp_minute: i64,
    pub total_calls: u64,
    pub allowed_calls: u64,
    pub denied_calls: u64,
    pub ask_calls: u64,
    pub error_calls: u64,
    pub total_latency_ms: u64,
    /// Forwarded client LLM requests whose upstream response was selected
    /// (row 44c). Bumped only by `record_routed_request`, never by a tool
    /// call.
    pub llm_requests: u64,
    /// Client LLM requests that failed (row 44c): every binding failed
    /// (shown on the last binding tried), or the binding that answered
    /// rejected the request with an HTTP 4xx (U6).
    pub llm_request_errors: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservabilityMetricSnapshot {
    pub window_start: i64,
    pub window_end: i64,
    pub total_calls: u64,
    pub total_allowed: u64,
    pub total_denied: u64,
    pub total_ask: u64,
    pub total_errors: u64,
    pub block_rate: f64,
    pub ask_rate: f64,
    pub allow_rate: f64,
    pub error_rate: f64,
    /// Mean decision latency of the window's calls (0 with no calls). The
    /// latency anomaly reads this (I061).
    pub avg_latency_ms: f64,
    pub by_provider: Vec<ProviderVolumeRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderVolumeRow {
    pub provider: String,
    pub total_calls: u64,
    pub total_allowed: u64,
    pub total_denied: u64,
    pub block_rate: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolVolumeRow {
    pub tool_name: String,
    pub total_calls: u64,
    pub total_allowed: u64,
    pub total_denied: u64,
    pub total_ask: u64,
    pub total_errors: u64,
    pub block_rate: f64,
    pub latency: ToolLatencyWindow,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolLatencyWindow {
    pub tool_name: String,
    pub window_start: i64,
    pub window_end: i64,
    pub sample_count: u64,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub p99_ms: u64,
    pub mean_ms: u64,
    pub min_ms: u64,
    pub max_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelVolumeRow {
    /// The route (the resolver's canonical key).
    pub model: String,
    /// The binding that served the calls.
    pub provider: String,
    /// The model the binding sent them to (row 44b); empty when the records
    /// do not say.
    pub upstream_model: String,
    pub total_calls: u64,
    pub total_allowed: u64,
    pub total_denied: u64,
    pub block_rate: f64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub reasoning_tokens: u64,
    /// True only when every request-purpose usage record contributing to this
    /// row supplied a cache-read counter; false on an empty row.
    pub cache_reads_known: bool,
    /// The cache-write counterpart of `cache_reads_known`.
    pub cache_writes_known: bool,
    /// Summed cache reads divided by summed normalized input over every
    /// contributing request record; null when the denominator is unknown,
    /// invalid or zero. Kept under this API key for the Models view.
    pub cache_hit_rate: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_cost_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_cost: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_cost_currency: Option<String>,
    /// Where the estimate's price came from (I042).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_cost_source: Option<PriceSource>,
    /// Records in the estimate priced at the binding's current model because
    /// they do not name the model that served them (row 44a/44b).
    #[serde(skip_serializing_if = "is_zero_count")]
    pub model_estimated_count: u64,
    /// Records in the estimate whose long-prompt tier is uncertain or
    /// unpriced (#4379).
    #[serde(skip_serializing_if = "is_zero_count")]
    pub long_prompt_estimated_count: u64,
    /// Calls and usage records that did not name the served model and were
    /// joined to this row, the only one of their binding and route in the
    /// window (row 44b).
    #[serde(skip_serializing_if = "is_zero_count")]
    pub legacy_merged_count: u64,
    /// Forwarded client LLM requests whose upstream response was selected
    /// (row 44c), on this row's binding after failover.
    pub llm_requests: u64,
    /// Client LLM requests where every binding failed, shown on the last
    /// binding tried (row 44c).
    pub llm_request_errors: u64,
    /// Request-purpose usage records in the selected window. Zero means the
    /// token/cache/cost values are unknown, not zero.
    pub usage_records: u64,
    /// When this observability store started collecting, epoch seconds: a
    /// selected window that starts before this has no data before it.
    pub usage_since: i64,
    /// True when the row exists only because every binding failed: its
    /// `upstream_model` is the last model attempted, not one that served.
    pub served_model_attempted: bool,
}

fn is_zero_count(value: &u64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TokenUsage {
    pub provider: String,
    pub model: String,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
    pub cache_creation_input_tokens: u32,
    pub cache_read_input_tokens: u32,
    /// Whether the provider supplied a cache-read counter, even when it is
    /// zero. `Some(false)` means the counter was absent, `None` is a record
    /// from before capture recorded the distinction. Numeric fields remain
    /// untouched for compatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_reported: Option<bool>,
    /// The cache-write counterpart of `cache_read_reported`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_reported: Option<bool>,
    /// The 1-hour part of `cache_creation_input_tokens` (Anthropic's
    /// `cache_creation.ephemeral_1h_input_tokens`); the rest are
    /// default-lifetime writes.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cache_creation_1h_input_tokens: u32,
    /// Whether the cache counts are part of `prompt_tokens` (OpenAI, Gemini)
    /// or beside it (Anthropic). `None` on records from before cache
    /// pricing, whose cache tokens stay unpriced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_tokens_in_prompt: Option<bool>,
    pub recorded_at: i64,
    /// New captures preserve whether both input and output were supplied.
    /// Older serialized records use numeric consistency checks instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_output_complete: Option<bool>,
    /// The model the proxy sent the request to on this binding (row 44):
    /// the binding's configured model, or the client's on a pass-through
    /// binding. Never the route alias, never a model the answer names.
    /// `None` on records from before it was captured; their catalog price
    /// then follows the binding's current model and is marked an estimate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_model: Option<String>,
    /// Optional thinking/reasoning sub-count (included inside `completion_tokens`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u32>,
    /// Canonical allow-listed client harness label (`claude-code`, `codex`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_harness: Option<String>,
    /// What the call was for: a client request, or a judge call (Reviewer
    /// #4441). Records from before it are requests.
    #[serde(default, skip_serializing_if = "UsagePurpose::is_request")]
    pub purpose: UsagePurpose,
    /// The price frozen at record time, or why there is none. Never serialized:
    /// a pre-B record deserializes as `Legacy` and is repriced at read.
    #[serde(skip)]
    pub record_price: RecordPrice,
}

impl TokenUsage {
    /// Whether the cache-read counter is usable as a supplied value: an
    /// explicit report, or a positive legacy count (legacy counts cannot
    /// distinguish a real zero from an absent counter).
    pub fn read_known(&self) -> bool {
        self.cache_read_reported
            .unwrap_or(self.cache_read_input_tokens > 0)
    }

    /// Whether the cache-write counter is usable as a supplied value.
    pub fn write_known(&self) -> bool {
        self.cache_write_reported
            .unwrap_or(self.cache_creation_input_tokens > 0)
    }
}

/// Where a `TokenUsage` record's price comes from.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum RecordPrice {
    /// A pre-B record (or one recorded without a journal): price at read.
    #[default]
    Legacy,
    /// The price frozen when the record was written; never reprice.
    Frozen(StoredPrice),
    /// Written with no usable price; permanently unpriced, never repriced.
    Unpriced(UnpricedReason),
}

/// What a usage record's call was for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UsagePurpose {
    #[default]
    Request,
    Judge,
}

impl UsagePurpose {
    pub fn is_request(&self) -> bool {
        *self == Self::Request
    }
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenUsageByModelRow {
    pub provider: String,
    pub model: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub cache_read_input_tokens: u64,
}

// ── Store ──────────────────────────────────────────────────────────────────

/// The Models table's row key (row 44b): the binding that served the call,
/// the route it was asked through (the resolver's canonical key) and the
/// model the binding sent it to. Calls and usage records use the same key,
/// so a row's calls, tokens and cost belong together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ModelRowKey {
    binding: String,
    route: String,
    served: String,
}

impl ModelRowKey {
    /// A call's row: the binding is the configured upstream entry that
    /// answered. Only events with no upstream (a hook client's `hook:*`, or
    /// `modelwarden` itself) use their own provider; any other event without
    /// an upstream name goes in the unnamed-binding row, never a row keyed by
    /// the parser's provider (review #5091). The route is the resolver's
    /// canonical key, else the route the client asked for, else the event's
    /// model. `None` when the event names no route.
    fn of_parts(
        raw_provider: &str,
        upstream_provider_name: &str,
        route_model: &str,
        model: &str,
        upstream_model: &str,
        canonical: Option<&str>,
    ) -> Option<Self> {
        let provider = raw_provider.trim();
        let upstream = first_named([upstream_provider_name]);
        let route = first_named([canonical.unwrap_or_default(), route_model, model])?;
        // A served model is named only by an upstream that answered: a
        // ModelWarden refusal before any upstream, or a hook client's call,
        // never gets one invented (Coordinator #5114).
        let (binding, served) = match upstream {
            Some(binding) => (binding, upstream_model.trim().to_string()),
            None if provider == "modelwarden" || provider.starts_with("hook:") => {
                (provider.to_string(), String::new())
            }
            None => (String::new(), upstream_model.trim().to_string()),
        };
        Some(Self {
            binding,
            route,
            served,
        })
    }

    /// A usage record's row, by the same parts (row 44a stores the served
    /// model; older records have none).
    fn of_usage(provider: &str, model: &str, served: Option<&str>) -> Self {
        Self {
            binding: provider.to_string(),
            route: model.to_string(),
            served: served.map(str::trim).unwrap_or_default().to_string(),
        }
    }
}

fn first_named<'a>(values: impl IntoIterator<Item = &'a str>) -> Option<String> {
    values
        .into_iter()
        .map(str::trim)
        .find(|value| !value.is_empty())
        .map(str::to_string)
}

/// Rows that do not name the served model (calls replayed from the audit
/// log, usage captured before row 44a) join the one row of their binding and
/// route that does, when there is exactly one; with none or several they
/// keep their own row, never spread across rows.
fn legacy_row_redirects<'a>(
    keys: impl Iterator<Item = &'a ModelRowKey>,
) -> HashMap<ModelRowKey, ModelRowKey> {
    let mut named: HashMap<(&str, &str), Vec<&ModelRowKey>> = HashMap::new();
    let mut legacy = Vec::new();
    for key in keys {
        if key.served.is_empty() {
            legacy.push(key);
        } else {
            named
                .entry((key.binding.as_str(), key.route.as_str()))
                .or_default()
                .push(key);
        }
    }
    legacy
        .into_iter()
        .filter_map(
            |key| match named.get(&(key.binding.as_str(), key.route.as_str())) {
                Some(targets) if targets.len() == 1 => Some((key.clone(), targets[0].clone())),
                _ => None,
            },
        )
        .collect()
}

#[derive(Debug, Clone, Copy)]
struct CallOutcome {
    allowed: bool,
    denied: bool,
    asked: bool,
    error: bool,
    latency_ms: u64,
}

/// Count one call in its minute bucket.
fn add_call(
    buckets: &mut Vec<ObservabilityMetricBucket>,
    timestamp_minute: i64,
    outcome: CallOutcome,
    max_buckets: usize,
) {
    if let Some(bucket) = buckets
        .iter_mut()
        .find(|b| b.timestamp_minute == timestamp_minute)
    {
        bucket.total_calls += 1;
        bucket.total_latency_ms += outcome.latency_ms;
        if outcome.allowed {
            bucket.allowed_calls += 1;
        }
        if outcome.denied {
            bucket.denied_calls += 1;
        }
        if outcome.asked {
            bucket.ask_calls += 1;
        }
        if outcome.error {
            bucket.error_calls += 1;
        }
    } else {
        let (allowed, denied, ask, error) = if outcome.allowed {
            (1u64, 0, 0, 0)
        } else if outcome.denied {
            (0, 1, 0, 0)
        } else if outcome.asked {
            (0, 0, 1, 0)
        } else {
            (0, 0, 0, 1)
        };
        buckets.push(ObservabilityMetricBucket {
            timestamp_minute,
            total_calls: 1,
            allowed_calls: allowed,
            denied_calls: denied,
            ask_calls: ask,
            error_calls: error,
            total_latency_ms: outcome.latency_ms,
            llm_requests: 0,
            llm_request_errors: 0,
        });
        if buckets.len() > max_buckets {
            buckets.remove(0);
        }
    }
}

/// Count one forwarded LLM request (or one all-bindings-failed request) in
/// its minute bucket without touching the tool-call counters.
///
/// The minute is inserted in time order, so the cap always drops the oldest
/// minute and a replayed older minute never evicts a live one. Returns `false`
/// only when the counted minute itself was the one dropped.
fn add_llm_counter(
    buckets: &mut Vec<ObservabilityMetricBucket>,
    timestamp_minute: i64,
    max_buckets: usize,
    request_error: bool,
) -> bool {
    let index = buckets.partition_point(|bucket| bucket.timestamp_minute < timestamp_minute);
    if index < buckets.len() && buckets[index].timestamp_minute == timestamp_minute {
        let bucket = &mut buckets[index];
        if request_error {
            bucket.llm_request_errors += 1;
        } else {
            bucket.llm_requests += 1;
        }
        return true;
    }
    buckets.insert(
        index,
        ObservabilityMetricBucket {
            timestamp_minute,
            total_calls: 0,
            allowed_calls: 0,
            denied_calls: 0,
            ask_calls: 0,
            error_calls: 0,
            total_latency_ms: 0,
            llm_requests: u64::from(!request_error),
            llm_request_errors: u64::from(request_error),
        },
    );
    if buckets.len() > max_buckets {
        // The oldest minute is dropped; it is the counted one only when the
        // counted minute was older than everything held.
        let dropped = buckets.remove(0);
        return dropped.timestamp_minute != timestamp_minute;
    }
    true
}

#[derive(Debug, Clone, Copy)]
struct CacheRateAccumulator {
    cache_read_tokens: u64,
    normalized_input_tokens: u64,
    has_records: bool,
    read_known: bool,
    write_known: bool,
    valid: bool,
}

impl Default for CacheRateAccumulator {
    fn default() -> Self {
        Self {
            cache_read_tokens: 0,
            normalized_input_tokens: 0,
            has_records: false,
            read_known: false,
            write_known: false,
            valid: true,
        }
    }
}

impl CacheRateAccumulator {
    fn add(&mut self, usage: &TokenUsage) {
        let read_known = usage.read_known();
        let write_known = usage.write_known();
        if self.has_records {
            self.read_known &= read_known;
            self.write_known &= write_known;
        } else {
            self.has_records = true;
            self.read_known = read_known;
            self.write_known = write_known;
        }
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(usage.cache_read_input_tokens as u64);

        if usage.input_output_complete == Some(false) {
            self.valid = false;
            return;
        }
        let Some(in_prompt) = usage.cache_tokens_in_prompt else {
            self.valid = false;
            return;
        };
        if !read_known {
            self.valid = false;
            return;
        }

        let prompt = usage.prompt_tokens as u64;
        let read = usage.cache_read_input_tokens as u64;
        let write = usage.cache_creation_input_tokens as u64;
        let input = if in_prompt {
            if read > prompt || (write_known && read.saturating_add(write) > prompt) {
                self.valid = false;
                return;
            }
            prompt
        } else {
            if !write_known {
                self.valid = false;
                return;
            }
            prompt.saturating_add(read).saturating_add(write)
        };
        self.normalized_input_tokens = self.normalized_input_tokens.saturating_add(input);
    }

    fn merge(&mut self, other: Self) {
        if !other.has_records {
            return;
        }
        if !self.has_records {
            *self = other;
            return;
        }
        self.has_records = true;
        self.read_known &= other.read_known;
        self.write_known &= other.write_known;
        self.valid &= other.valid;
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(other.cache_read_tokens);
        self.normalized_input_tokens = self
            .normalized_input_tokens
            .saturating_add(other.normalized_input_tokens);
    }

    fn hit_rate(&self) -> f64 {
        if !self.has_records || !self.valid || self.normalized_input_tokens == 0 {
            f64::NAN
        } else {
            self.cache_read_tokens as f64 / self.normalized_input_tokens as f64
        }
    }

    fn reads_known(&self) -> bool {
        self.has_records && self.read_known
    }

    fn writes_known(&self) -> bool {
        self.has_records && self.write_known
    }
}

fn empty_model_row(key: &ModelRowKey) -> ModelVolumeRow {
    ModelVolumeRow {
        model: key.route.clone(),
        provider: key.binding.clone(),
        upstream_model: key.served.clone(),
        total_calls: 0,
        total_allowed: 0,
        total_denied: 0,
        block_rate: 0.0,
        prompt_tokens: 0,
        completion_tokens: 0,
        total_tokens: 0,
        cache_creation_input_tokens: 0,
        cache_read_input_tokens: 0,
        reasoning_tokens: 0,
        cache_reads_known: false,
        cache_writes_known: false,
        cache_hit_rate: f64::NAN,
        estimated_cost_usd: None,
        estimated_cost: None,
        estimated_cost_currency: None,
        estimated_cost_source: None,
        model_estimated_count: 0,
        long_prompt_estimated_count: 0,
        legacy_merged_count: 0,
        llm_requests: 0,
        llm_request_errors: 0,
        usage_records: 0,
        usage_since: 0,
        served_model_attempted: false,
    }
}

/// One replayed failed client request, with its fixed class.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplayedLlmError {
    pub binding: String,
    pub route: String,
    pub model: String,
    /// Seconds since the Unix epoch.
    pub at: i64,
    pub class: LlmErrorClass,
}

/// One replay batch, newest first in `usage`.
#[derive(Debug, Clone, Default)]
pub struct UsageReplayBatch {
    pub usage: Vec<TokenUsage>,
    pub routed: Vec<RoutedRequest>,
    pub errors: Vec<ReplayedLlmError>,
}

/// What one replay batch actually did, counted under the same write guard.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsageReplayApplied {
    /// Usage rows the batch inserted.
    pub usage_applied: usize,
    /// Usage rows past the room the store had.
    pub usage_dropped_cap: usize,
    /// The oldest usage row this batch inserted, in seconds.
    pub oldest_applied_usage_at: Option<i64>,
    /// Routed records inside the 24 h window the full ledger skipped.
    pub ledger_full_skipped: usize,
    /// Routed and error records the key cap did not count.
    pub model_row_cap_skipped: usize,
    /// Counts whose minute fell off the old end of a full bucket list.
    pub bucket_cap_dropped: usize,
}

/// What one bucket helper did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BucketOutcome {
    /// The record was counted in its Models row.
    counted: bool,
    /// Its minute was the one dropped from a full bucket list.
    bucket_cap_dropped: bool,
}

/// One missing piece of replayed usage history.
#[derive(Debug, Clone, PartialEq)]
pub struct UsageHistoryGap {
    /// A fixed coverage word, never a path, value or record content.
    pub reason: &'static str,
    /// Seconds since the Unix epoch, when the gap is a point in time.
    pub at: Option<i64>,
    /// A capped day's drop count is only known to be at least this.
    pub dropped_at_least: Option<u64>,
}

/// What the usage-history replay restored, and what it could not.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct UsageHistoryCoverage {
    pub restoring: bool,
    /// The earliest retained `start` marker, in seconds since the Unix epoch.
    pub collection_since: Option<i64>,
    /// The oldest restored record, in seconds since the Unix epoch.
    pub oldest_record_at: Option<i64>,
    pub partial: bool,
    pub gaps: Vec<UsageHistoryGap>,
}

/// Per-minute compact HDR-style latency quantile sketch (`0..256ms` exact 1ms
/// buckets, logarithmic 1/32th-octave buckets above `256ms` up to `u64::MAX`).
#[derive(Debug, Clone)]
struct LatencyMinuteSketch {
    timestamp_minute: i64,
    count: u64,
    sum_ms: u128,
    min_ms: u64,
    max_ms: u64,
    buckets: BTreeMap<u16, u64>,
}

impl LatencyMinuteSketch {
    fn new(timestamp_minute: i64, latency_ms: u64) -> Self {
        let mut buckets = BTreeMap::new();
        buckets.insert(encode_latency_bucket(latency_ms), 1);
        Self {
            timestamp_minute,
            count: 1,
            sum_ms: u128::from(latency_ms),
            min_ms: latency_ms,
            max_ms: latency_ms,
            buckets,
        }
    }

    fn record(&mut self, latency_ms: u64) {
        self.count = self.count.saturating_add(1);
        self.sum_ms = self.sum_ms.saturating_add(u128::from(latency_ms));
        if latency_ms < self.min_ms {
            self.min_ms = latency_ms;
        }
        if latency_ms > self.max_ms {
            self.max_ms = latency_ms;
        }
        let bucket = encode_latency_bucket(latency_ms);
        let entry = self.buckets.entry(bucket).or_insert(0);
        *entry = entry.saturating_add(1);
    }
}

fn encode_latency_bucket(ms: u64) -> u16 {
    if ms < 256 {
        return ms as u16;
    }
    let msb = 63 - ms.leading_zeros();
    let sub = ((ms >> (msb - 5)) & 0x1F) as u16;
    256 + ((msb as u16 - 8) << 5) + sub
}

fn decode_latency_bucket(bucket: u16) -> u64 {
    if bucket < 256 {
        return u64::from(bucket);
    }
    let rel = bucket - 256;
    let msb = u32::from(rel >> 5) + 8;
    let sub = u64::from(rel & 0x1F);
    let base = (1_u64 << msb) | (sub << (msb - 5));
    let half_step = 1_u64 << (msb - 6);
    base.saturating_add(half_step)
}

fn add_latency_sample(
    sketches: &mut VecDeque<LatencyMinuteSketch>,
    timestamp_minute: i64,
    latency_ms: u64,
    max_buckets: usize,
) {
    if max_buckets == 0 {
        sketches.clear();
        return;
    }
    if let Some(back) = sketches.back_mut()
        && back.timestamp_minute == timestamp_minute
    {
        back.record(latency_ms);
        return;
    }
    if sketches
        .back()
        .is_none_or(|back| back.timestamp_minute < timestamp_minute)
    {
        sketches.push_back(LatencyMinuteSketch::new(timestamp_minute, latency_ms));
        while sketches.len() > max_buckets {
            sketches.pop_front();
        }
        return;
    }
    let pos = sketches
        .as_slices()
        .0
        .binary_search_by_key(&timestamp_minute, |s| s.timestamp_minute);
    match pos {
        Ok(idx) => sketches[idx].record(latency_ms),
        Err(_) => {
            if let Some(existing) = sketches
                .iter_mut()
                .find(|s| s.timestamp_minute == timestamp_minute)
            {
                existing.record(latency_ms);
                return;
            }
            let idx = sketches.partition_point(|s| s.timestamp_minute < timestamp_minute);
            sketches.insert(idx, LatencyMinuteSketch::new(timestamp_minute, latency_ms));
            while sketches.len() > max_buckets {
                sketches.pop_front();
            }
        }
    }
}

pub struct ObservabilityStore {
    metrics: HashMap<ObservabilityDimensionKey, Vec<ObservabilityMetricBucket>>,
    /// Calls per Models-table row (row 44b), bounded like `metrics`.
    model_calls: HashMap<ModelRowKey, Vec<ObservabilityMetricBucket>>,
    latency_samples: HashMap<String, VecDeque<LatencyMinuteSketch>>,
    last_latency_prune_cutoff: i64,
    token_usage: VecDeque<TokenUsage>,
    pub heatmap: [[u64; 24]; 7],
    max_buckets_per_key: usize,
    max_token_records: usize,
    max_distinct_keys: usize,
    bucket_ttl_minutes: i64,
    /// Events ingested since the last full bucket/latency prune pass.
    events_since_prune: u32,
    /// Monotonic timestamp of the last full bucket prune pass.
    last_prune_at: std::time::Instant,
    /// When this store started collecting, epoch seconds (row 44c).
    usage_since: i64,
    trace_suppressed_count: AtomicUsize,
    request_traffic: RequestTrafficLedger,
    /// What the startup replay of the retained audit day files restored. A
    /// bounded replay can be partial; the dashboard says so instead of showing
    /// a silently short history.
    replay_status: ReplayStatus,
    /// Generation of the newest replay pass that began. A pass applies its
    /// events and its final status only while this still equals its own, so a
    /// delayed pass cannot add events or overwrite a newer pass's status.
    replay_generation: u64,
    /// Non-nil `event_id`s already applied by `ingest_replay_batch` (bounded
    /// FIFO), preventing repeated replay invocations from double-counting
    /// buckets/metrics (R45-A2).
    replayed_event_ids: HashSet<uuid::Uuid>,
    replayed_event_order: VecDeque<uuid::Uuid>,
    /// The usage replay's own generation; independent of the audit pass.
    usage_replay_generation: u64,
    /// One usage replay pass per store: a later call applies nothing.
    usage_replay_started: bool,
    /// The running usage replay pass's facts: what it applied, what it dropped,
    /// whether a batch was refused, and what the capacity eviction removed.
    usage_replay_usage_applied: usize,
    usage_replay_usage_dropped_cap: usize,
    usage_replay_oldest_applied_usage_at: Option<i64>,
    usage_replay_refused: bool,
    usage_replay_usage_evicted: u64,
    /// Whether a usage replay pass is running now (its evictions are counted).
    usage_replay_running: bool,
    /// What the usage-history replay restored, and what it could not.
    usage_history: UsageHistoryCoverage,
    /// The journal (and its pricing snapshot) records are written through, when one is attached.
    usage: Option<Arc<UsageAttachment>>,
    /// Bounded prompt-cache prefix-break root-cause attribution tracker (<= 512 sessions, <= 2048 events).
    prefix_break_tracker: super::prefix_breaks::PrefixBreakTracker,
}

/// Fixed reasons a restart replay could not restore all retained history.
/// Every one is a `&'static str` so no path or value can reach the UI; the
/// only number beside them is a row count ([`ReplayStatus::rows`]).
pub const REPLAY_REASON_TAIL_WINDOW: &str = "tail_window";
pub const REPLAY_REASON_LINE_TOO_LONG: &str = "line_too_long";
pub const REPLAY_REASON_CORRUPT_LINE: &str = "corrupt_line";
pub const REPLAY_REASON_DECODE_BUDGET: &str = "decode_budget";
pub const REPLAY_REASON_EVENT_BUDGET: &str = "event_budget";
pub const REPLAY_REASON_DEADLINE: &str = "deadline";
pub const REPLAY_REASON_UNREADABLE_FILE: &str = "unreadable_file";
pub const REPLAY_REASON_FILE_SHRANK: &str = "file_shrank";
/// A usage row the store's capacity eviction removed while a pass was running.
pub const REASON_USAGE_EVICTED: &str = "usage_evicted";
/// More gaps than the coverage keeps.
pub const REASON_MORE_GAPS: &str = "more_gaps";
/// The most gap entries a coverage holds.
pub const MAX_COVERAGE_GAPS: usize = 64;

/// Add one gap to a coverage, keeping the entry cap: past it the count joins
/// the `more_gaps` entry.
fn add_gap_within_cap(gaps: &mut Vec<UsageHistoryGap>, gap: UsageHistoryGap) {
    if gaps.len() < MAX_COVERAGE_GAPS {
        gaps.push(gap);
        return;
    }
    match gaps
        .iter_mut()
        .find(|entry| entry.reason == REASON_MORE_GAPS)
    {
        Some(entry) => {
            let count = entry.dropped_at_least.unwrap_or(0) + gap.dropped_at_least.unwrap_or(0);
            entry.dropped_at_least = Some(count);
        }
        None => gaps.push(UsageHistoryGap {
            reason: REASON_MORE_GAPS,
            at: None,
            dropped_at_least: gap.dropped_at_least,
        }),
    }
}

/// What the startup replay managed to restore: complete, or partial with the
/// fixed reasons why. Ordinary `max_age` filtering is not partial: the age
/// window is the retention policy, not a limit of the replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayStatus {
    complete: bool,
    in_progress: bool,
    files_done: usize,
    files_total: usize,
    reasons: BTreeSet<&'static str>,
    /// Rows left out, for the two reasons that skip single rows
    /// (`line_too_long`, `corrupt_line`), summed over the pass's files. The
    /// other reasons stop a read, so how many rows they left out is not known
    /// and they have no count (#21654: the banner says how many and why).
    rows: BTreeMap<&'static str, u64>,
}

impl Default for ReplayStatus {
    /// Nothing has been marked partial: a store that never replayed anything
    /// (before the first pass, or with replay disabled) is not "partial".
    fn default() -> Self {
        Self::complete()
    }
}

impl ReplayStatus {
    /// A pass that restored everything it found.
    pub fn complete() -> Self {
        Self {
            complete: true,
            in_progress: false,
            files_done: 0,
            files_total: 0,
            reasons: BTreeSet::new(),
            rows: BTreeMap::new(),
        }
    }

    /// A pass that is actively restoring history from disk (`BUG-016-03`):
    /// distinct from both complete and timed-out/partial.
    pub fn in_progress(files_done: usize, files_total: usize) -> Self {
        Self {
            complete: false,
            in_progress: true,
            files_done,
            files_total,
            reasons: BTreeSet::new(),
            rows: BTreeMap::new(),
        }
    }

    /// A pass that stopped short for `reason`.
    pub fn partial(reason: &'static str) -> Self {
        let mut status = Self {
            complete: false,
            in_progress: false,
            files_done: 0,
            files_total: 0,
            reasons: BTreeSet::new(),
            rows: BTreeMap::new(),
        };
        status.note(reason);
        status
    }

    /// Record one more reason. Any reason makes the status partial.
    pub fn note(&mut self, reason: &'static str) {
        self.complete = false;
        self.in_progress = false;
        self.reasons.insert(reason);
    }

    /// Record `rows` more rows left out for `reason` (a row-skipping reason:
    /// `line_too_long` or `corrupt_line`). Zero rows records nothing; any
    /// other count also notes the reason.
    pub fn note_rows(&mut self, reason: &'static str, rows: u64) {
        if rows == 0 {
            return;
        }
        self.note(reason);
        let count = self.rows.entry(reason).or_insert(0);
        *count = count.saturating_add(rows);
    }

    /// Rows left out for `reason`, when that reason counts rows and any were.
    pub fn rows(&self, reason: &str) -> Option<u64> {
        self.rows.get(reason).copied()
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    pub fn is_in_progress(&self) -> bool {
        self.in_progress
    }

    pub fn is_partial(&self) -> bool {
        !self.complete && !self.in_progress
    }

    pub fn progress(&self) -> Option<(usize, usize)> {
        self.in_progress
            .then_some((self.files_done, self.files_total))
    }

    /// The fixed reasons, in stable order.
    pub fn reasons(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.reasons.iter().copied()
    }
}

impl Default for ObservabilityStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ObservabilityStore {
    pub fn new() -> Self {
        Self::new_with_config(43200, 100000, 1000, 43200)
    }

    pub fn new_with_config(
        max_buckets: usize,
        max_tokens: usize,
        max_keys: usize,
        ttl_minutes: i64,
    ) -> Self {
        Self {
            metrics: HashMap::new(),
            model_calls: HashMap::new(),
            latency_samples: HashMap::new(),
            last_latency_prune_cutoff: i64::MIN,
            token_usage: VecDeque::new(),
            heatmap: [[0u64; 24]; 7],
            max_buckets_per_key: max_buckets,
            max_token_records: max_tokens,
            max_distinct_keys: max_keys,
            bucket_ttl_minutes: ttl_minutes,
            events_since_prune: 0,
            last_prune_at: std::time::Instant::now(),
            usage_since: now_minute(),
            trace_suppressed_count: AtomicUsize::new(0),
            request_traffic: RequestTrafficLedger::new(),
            replay_status: ReplayStatus::default(),
            replay_generation: 0,
            replayed_event_ids: HashSet::new(),
            replayed_event_order: VecDeque::new(),
            usage_replay_generation: 0,
            usage_replay_started: false,
            usage_replay_usage_applied: 0,
            usage_replay_usage_dropped_cap: 0,
            usage_replay_oldest_applied_usage_at: None,
            usage_replay_refused: false,
            usage_replay_usage_evicted: 0,
            usage_replay_running: false,
            usage_history: UsageHistoryCoverage::default(),
            usage: None,
            prefix_break_tracker: super::prefix_breaks::PrefixBreakTracker::new(),
        }
    }

    /// Attach (or detach) the journal records are written through. Swapped whole; the store holds it by `Arc`.
    pub fn set_usage_attachment(&mut self, attachment: Option<Arc<UsageAttachment>>) {
        self.usage = attachment;
    }

    /// The journal currently attached, if any.
    pub fn usage_attachment(&self) -> Option<Arc<UsageAttachment>> {
        self.usage.clone()
    }

    /// What the startup replay restored (see [`ReplayStatus`]).
    pub fn replay_status(&self) -> &ReplayStatus {
        &self.replay_status
    }

    /// Replace the replay status; the replay pass sets it before and after.
    pub fn set_replay_status(&mut self, status: ReplayStatus) {
        self.replay_status = status;
    }

    /// Take the next replay generation. Every pass calls this at its start.
    pub fn begin_replay_pass(&mut self) -> u64 {
        self.replay_generation = self.replay_generation.saturating_add(1);
        self.replay_generation
    }

    /// Whether `generation` is still the newest pass (`false` once a later pass
    /// began: its events and status must be dropped).
    pub fn replay_generation_is(&self, generation: u64) -> bool {
        self.replay_generation == generation
    }

    /// Apply a pass's final status only if no later pass has begun.
    pub fn set_replay_status_for(&mut self, generation: u64, status: ReplayStatus) -> bool {
        if !self.replay_generation_is(generation) {
            return false;
        }
        self.replay_status = status;
        true
    }

    /// Begin the one usage-history replay pass this store allows. The first call
    /// marks the coverage restoring/partial and returns its generation; every
    /// later call returns `None` and changes nothing. Independent of the audit
    /// replay's generation.
    pub fn begin_usage_replay(&mut self) -> Option<u64> {
        if self.usage_replay_started {
            return None;
        }
        self.usage_replay_started = true;
        self.usage_replay_running = true;
        self.usage_replay_generation = self.usage_replay_generation.saturating_add(1);
        self.usage_history.restoring = true;
        self.usage_history.partial = true;
        Some(self.usage_replay_generation)
    }

    /// Mark the startup usage replay as pending without taking its generation.
    /// `replay_usage_journal` still calls [`Self::begin_usage_replay`] itself;
    /// this only publishes "restoring" while the snapshot is being handed to
    /// the spawned pass, and does nothing once a pass has started.
    pub fn mark_usage_replay_pending(&mut self) {
        if self.usage_replay_started {
            return;
        }
        self.usage_history.restoring = true;
        self.usage_history.partial = true;
    }

    /// Finalize a usage replay that never started because its startup snapshot
    /// could not be taken. Consumes the one pass and publishes a partial
    /// coverage with a fixed reason, so a snapshot failure can never look like
    /// a complete, empty history. A failure after a real pass began changes
    /// nothing: that pass owns the coverage.
    pub fn fail_pending_usage_replay(&mut self, reason: &'static str) -> bool {
        let Some(generation) = self.begin_usage_replay() else {
            return false;
        };
        let mut coverage = UsageHistoryCoverage {
            restoring: false,
            collection_since: None,
            oldest_record_at: None,
            partial: true,
            gaps: Vec::new(),
        };
        add_gap_within_cap(
            &mut coverage.gaps,
            UsageHistoryGap {
                reason,
                at: None,
                dropped_at_least: None,
            },
        );
        self.set_usage_history_for(generation, coverage)
    }

    /// Finalize a pending or in-flight usage-history replay that was
    /// cancelled, dropped, or panicked before storing its final coverage.
    /// Leaves already-finalized passes untouched.
    pub fn abort_incomplete_usage_replay(&mut self, reason: &'static str) -> bool {
        if !self.usage_replay_started {
            if !self.usage_history.restoring {
                return false;
            }
            self.fail_pending_usage_replay(reason)
        } else {
            if !self.usage_history.restoring && !self.usage_replay_running {
                return false;
            }
            let generation = self.usage_replay_generation;
            let mut coverage = UsageHistoryCoverage {
                restoring: false,
                collection_since: None,
                oldest_record_at: None,
                partial: true,
                gaps: Vec::new(),
            };
            add_gap_within_cap(
                &mut coverage.gaps,
                UsageHistoryGap {
                    reason,
                    at: None,
                    dropped_at_least: None,
                },
            );
            self.set_usage_history_for(generation, coverage)
        }
    }

    /// Whether `generation` is still the usage replay's generation.
    pub fn usage_replay_generation_is(&self, generation: u64) -> bool {
        self.usage_replay_generation == generation
    }

    /// What the usage-history replay restored, and what it could not.
    pub fn usage_history(&self) -> &UsageHistoryCoverage {
        &self.usage_history
    }

    /// Store a pass's final coverage only if its generation is still current.
    ///
    /// Under the same guard it reconciles the pass's "since" with the rows the
    /// store actually holds: a row that was dropped, refused or evicted since
    /// the pass applied it means the pass's claim no longer holds. Then it
    /// clears `restoring` and lowers `usage_since`.
    pub fn set_usage_history_for(
        &mut self,
        generation: u64,
        coverage: UsageHistoryCoverage,
    ) -> bool {
        if !self.usage_replay_generation_is(generation) {
            return false;
        }
        let mut coverage = coverage;
        coverage.restoring = false;

        // The oldest usage row the store holds now, live or replayed.
        let oldest_held = self.token_usage.iter().map(|usage| usage.recorded_at).min();
        let applied_total = self.usage_replay_usage_applied;
        let dropped_total = self.usage_replay_usage_dropped_cap;
        let evicted = self.usage_replay_usage_evicted;
        let refused = self.usage_replay_refused;
        let oldest_applied = self.usage_replay_oldest_applied_usage_at;
        // A secondary check: the oldest held row is newer than the oldest row
        // the pass applied, so one of them is gone.
        let timestamp_check = match (oldest_held, oldest_applied) {
            (Some(held), Some(applied)) => held > applied,
            _ => false,
        };

        if applied_total == 0 && (dropped_total > 0 || refused) {
            // Nothing was restored: no usage "since" claim at all.
            coverage.collection_since = None;
            coverage.partial = true;
        } else if dropped_total > 0 || evicted > 0 || refused || timestamp_check {
            // Something was dropped, evicted or refused, or the oldest held row
            // is newer than the oldest applied one: the pass's "since" would
            // overclaim, so the rows the store holds decide it.
            coverage.collection_since = oldest_held;
            coverage.partial = true;
            // A refusal alone adds no gap here: the pass reports it.
            let evicted_count = if evicted > 0 {
                evicted
            } else if timestamp_check {
                1
            } else {
                0
            };
            if evicted_count > 0 {
                add_gap_within_cap(
                    &mut coverage.gaps,
                    UsageHistoryGap {
                        reason: REASON_USAGE_EVICTED,
                        at: oldest_held,
                        dropped_at_least: Some(evicted_count),
                    },
                );
            }
        }

        if let Some(t) = coverage.collection_since {
            let minute = t / 60 * 60;
            if minute < self.usage_since {
                self.usage_since = minute;
            }
        }
        self.usage_history = coverage;
        self.usage_replay_running = false;
        true
    }

    /// Apply one replay batch for `generation`. Returns `None` when nothing was
    /// applied: a stale generation, or a batch with a `Legacy` usage row (a
    /// replayed row must be `Frozen` or `Unpriced`; a `Legacy` one would be
    /// repriced with today's table and can only come from a mapping bug).
    /// Never journals and never increments a tool-call counter.
    pub fn apply_usage_replay_batch(
        &mut self,
        generation: u64,
        batch: UsageReplayBatch,
        now: i64,
    ) -> Option<UsageReplayApplied> {
        if !self.usage_replay_generation_is(generation) {
            return None;
        }
        if batch
            .usage
            .iter()
            .any(|usage| matches!(usage.record_price, RecordPrice::Legacy))
        {
            self.usage_replay_refused = true;
            return None;
        }

        let mut applied = UsageReplayApplied::default();

        // Rows arrive newest first. Taking the newest `room` and pushing them
        // to the front in that order leaves the deque oldest-first, keeps live
        // rows, and makes the next FIFO eviction drop the oldest replayed row.
        let room = self
            .max_token_records
            .saturating_sub(self.token_usage.len());
        let sent = batch.usage.len();
        let take = room.min(sent);
        for usage in batch.usage.into_iter().take(take) {
            let recorded_at = usage.recorded_at;
            self.token_usage.push_front(usage);
            applied.usage_applied += 1;
            applied.oldest_applied_usage_at = Some(match applied.oldest_applied_usage_at {
                Some(current) => current.min(recorded_at),
                None => recorded_at,
            });
        }
        applied.usage_dropped_cap = sent - take;

        for routed in batch.routed {
            let outcome = self.apply_routed_bucket(&routed, true);
            if !outcome.counted {
                applied.model_row_cap_skipped += 1;
            }
            if outcome.bucket_cap_dropped {
                applied.bucket_cap_dropped += 1;
            }
            // The 24 h metadata ledger keeps only what its own window shows,
            // and never evicts a live record for a replayed one.
            if self.request_traffic.record_replayed(routed, now) == ReplayedLedgerInsert::Full {
                applied.ledger_full_skipped += 1;
            }
        }
        for error in batch.errors {
            let outcome = self.apply_llm_error_bucket(
                &error.binding,
                &error.route,
                &error.model,
                error.at,
                true,
            );
            if !outcome.counted {
                applied.model_row_cap_skipped += 1;
            }
            if outcome.bucket_cap_dropped {
                applied.bucket_cap_dropped += 1;
            }
        }

        // The pass's own facts, for the publication's reconciliation.
        self.usage_replay_usage_applied += applied.usage_applied;
        self.usage_replay_usage_dropped_cap += applied.usage_dropped_cap;
        self.usage_replay_oldest_applied_usage_at = match (
            self.usage_replay_oldest_applied_usage_at,
            applied.oldest_applied_usage_at,
        ) {
            (Some(current), Some(newest)) => Some(current.min(newest)),
            (current, newest) => current.or(newest),
        };
        Some(applied)
    }

    /// Ingest an audit event, live or replayed. A row written with its
    /// admitted canonical route (row 44b) lands where the live call did; an
    /// older row without one keeps its raw route. Today's config is never
    /// consulted, so a since-remapped alias cannot move history
    /// (Coordinator #5162).
    pub fn ingest_audit_event(&mut self, event: &AuditEvent) {
        let stored = event.route_canonical.trim();
        self.ingest_audit_event_with_canonical(event, (!stored.is_empty()).then_some(stored));
    }

    /// Ingest an event during bulk replay without running full-map pruning on
    /// every single row; caller MUST invoke [`Self::finish_batch_ingest`] or
    /// [`Self::prune_now`] once the batch completes (Antinomy #012 Bug 8).
    pub fn ingest_audit_event_unpruned(&mut self, event: &AuditEvent) {
        let stored = event.route_canonical.trim();
        let canonical_model = (!stored.is_empty()).then_some(stored);
        self.ingest_parts_inner(
            &event.timestamp,
            &event.provider,
            &event.model,
            &event.route_model,
            &event.upstream_provider_name,
            &event.upstream_model,
            &event.tool_name,
            &event.decision_source,
            &event.final_action,
            event.enforced_outcome,
            event.latency_ms,
            canonical_model,
            false,
        );
    }

    /// Complete a bulk replay batch by running a single terminal bucket and
    /// latency-sample prune.
    pub fn finish_batch_ingest(&mut self) {
        self.prune_now();
    }

    /// Batch-friendly variant of [`Self::ingest_audit_event`] that defers
    /// full bucket/latency pruning until the caller invokes [`Self::prune_now`]
    /// at batch completion.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ingest_replay_parts_deferred(
        &mut self,
        timestamp: &str,
        provider: &str,
        model: &str,
        route_model: &str,
        route_canonical: &str,
        upstream_provider_name: &str,
        upstream_model: &str,
        tool_name: &str,
        decision_source: &str,
        final_action: &str,
        enforced_outcome: Option<crate::types::EnforcedOutcome>,
        latency_ms: u64,
    ) {
        let stored = route_canonical.trim();
        let canonical_model = (!stored.is_empty()).then_some(stored);
        self.ingest_parts_inner(
            timestamp,
            provider,
            model,
            route_model,
            upstream_provider_name,
            upstream_model,
            tool_name,
            decision_source,
            final_action,
            enforced_outcome,
            latency_ms,
            canonical_model,
            false,
        );
    }

    fn record_replayed_event_id(&mut self, id: uuid::Uuid) -> bool {
        const MAX_REPLAY_DEDUP_IDS: usize = 200_000;
        if !self.replayed_event_ids.insert(id) {
            return false;
        }
        self.replayed_event_order.push_back(id);
        if self.replayed_event_order.len() > MAX_REPLAY_DEDUP_IDS
            && let Some(oldest) = self.replayed_event_order.pop_front()
        {
            self.replayed_event_ids.remove(&oldest);
        }
        true
    }

    /// Ingest a batch of lightweight replay rows under a single write lock,
    /// pruning once per batch instead of per line (`BUG-016-03`, $O(N)$ vs
    /// $O(N \cdot K)$). Returns `false` if a newer replay pass superseded
    /// `generation`. Non-nil `event_id`s already applied by a replay pass are
    /// skipped so repeated replays do not double-count metrics (`R45-A2`).
    pub fn ingest_replay_batch(&mut self, generation: u64, rows: &[ReplayAuditRow]) -> bool {
        if !self.replay_generation_is(generation) {
            return false;
        }
        let mut applied_any = false;
        for row in rows {
            if !row.event_id.is_nil() && !self.record_replayed_event_id(row.event_id) {
                continue;
            }
            applied_any = true;
            self.ingest_replay_parts_deferred(
                &row.timestamp,
                &row.provider,
                &row.model,
                &row.route_model,
                &row.route_canonical,
                &row.upstream_provider_name,
                &row.upstream_model,
                &row.tool_name,
                &row.decision_source,
                &row.final_action,
                row.enforced_outcome,
                row.latency_ms,
            );
        }
        if applied_any {
            self.prune_now();
        }
        true
    }

    /// Run bucket TTL and latency sample pruning immediately (used at the end
    /// of batched startup replay passes).
    pub fn prune_now(&mut self) {
        self.prune_buckets();
        self.prune_latency_samples();
        self.events_since_prune = 0;
        self.last_prune_at = std::time::Instant::now();
    }

    /// Ingest an audit event, preferring the resolver's canonical route key
    /// for model dimensions when one exists (exact/alias matches). `None`
    /// (glob matches, pre-resolution failures, JSONL replay) falls back to
    /// the raw requested model on the event.
    pub fn ingest_audit_event_with_canonical(
        &mut self,
        event: &AuditEvent,
        canonical_model: Option<&str>,
    ) {
        self.ingest_parts_inner(
            &event.timestamp,
            &event.provider,
            &event.model,
            &event.route_model,
            &event.upstream_provider_name,
            &event.upstream_model,
            &event.tool_name,
            &event.decision_source,
            &event.final_action,
            event.enforced_outcome,
            event.latency_ms,
            canonical_model,
            true,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_parts_inner(
        &mut self,
        timestamp: &str,
        raw_provider: &str,
        raw_model: &str,
        route_model: &str,
        upstream_provider_name: &str,
        upstream_model: &str,
        tool_name: &str,
        decision_source: &str,
        final_action: &str,
        enforced_outcome: Option<crate::types::EnforcedOutcome>,
        latency_ms: u64,
        canonical_model: Option<&str>,
        allow_throttled_prune: bool,
    ) {
        let timestamp_minute = match iso_to_minute_bucket(timestamp) {
            Some(ts) => ts,
            None => {
                tracing::warn!(
                    timestamp = %timestamp,
                    "observability failed to parse audit timestamp"
                );
                return;
            }
        };

        let action = final_action.trim();
        // Approval lifecycle rows (`approval_pending`, `approval_approved`,
        // `approval_denied`, …) follow the initial `Ask` evaluation row for
        // the same call; live `ApprovalsAuditSink` does not ingest them into
        // `ObservabilityStore`, so skipping them here keeps live and JSONL
        // replay counts identical without diluting rates or inventing errors.
        if decision_source == "approvals"
            || action
                .as_bytes()
                .get(..9)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"approval_"))
        {
            return;
        }

        let ttl_cutoff = now_minute().saturating_sub(self.bucket_ttl_minutes.saturating_mul(60));
        let bucket_alive = timestamp_minute > ttl_cutoff;

        if bucket_alive {
            let provider = if raw_provider.is_empty() {
                "*"
            } else {
                raw_provider
            };
            let model = canonical_model
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .unwrap_or(raw_model);
            let model = if model.is_empty() { "*" } else { model };
            let any = "*";
            let same_provider = provider == any;
            let same_model = model == any;

            let mut keys = Vec::with_capacity(6);
            keys.push(ObservabilityDimensionKey {
                provider: any.to_string(),
                model: any.to_string(),
                tool_name: any.to_string(),
            });
            if !same_provider {
                keys.push(ObservabilityDimensionKey {
                    provider: provider.to_string(),
                    model: any.to_string(),
                    tool_name: any.to_string(),
                });
            }
            if !same_model {
                keys.push(ObservabilityDimensionKey {
                    provider: any.to_string(),
                    model: model.to_string(),
                    tool_name: any.to_string(),
                });
            }
            keys.push(ObservabilityDimensionKey {
                provider: any.to_string(),
                model: any.to_string(),
                tool_name: tool_name.to_owned(),
            });
            if !same_provider && !same_model {
                keys.push(ObservabilityDimensionKey {
                    provider: provider.to_string(),
                    model: model.to_string(),
                    tool_name: any.to_string(),
                });
            }
            if !same_provider {
                keys.push(ObservabilityDimensionKey {
                    provider: provider.to_string(),
                    model: any.to_string(),
                    tool_name: tool_name.to_owned(),
                });
            }

            let classification = crate::types::classify_audit_outcome(
                final_action,
                decision_source,
                enforced_outcome,
            );
            let action_class = ActionClass::from_outcome(classification);
            let outcome = CallOutcome {
                allowed: matches!(action_class, ActionClass::Allowed),
                denied: matches!(action_class, ActionClass::Denied),
                asked: matches!(action_class, ActionClass::Asked),
                error: matches!(action_class, ActionClass::Error),
                latency_ms,
            };
            for key in keys {
                if self.metrics.len() >= self.max_distinct_keys && !self.metrics.contains_key(&key)
                {
                    if self.events_since_prune > 0 {
                        self.prune_buckets();
                        self.events_since_prune = 0;
                        self.last_prune_at = std::time::Instant::now();
                    }
                    if self.metrics.len() >= self.max_distinct_keys
                        && !self.metrics.contains_key(&key)
                    {
                        tracing::warn!(
                            max_distinct_keys = self.max_distinct_keys,
                            ?key,
                            "observability dimension key cap reached; skipping key"
                        );
                        continue;
                    }
                }
                let buckets = self.metrics.entry(key).or_default();
                add_call(buckets, timestamp_minute, outcome, self.max_buckets_per_key);
            }

            // The Models table counts calls by the key its usage records use
            // (row 44b); the dimensions above are unchanged.
            if let Some(row_key) = ModelRowKey::of_parts(
                raw_provider,
                upstream_provider_name,
                route_model,
                raw_model,
                upstream_model,
                canonical_model,
            ) {
                if self.model_calls.len() < self.max_distinct_keys
                    || self.model_calls.contains_key(&row_key)
                {
                    let buckets = self.model_calls.entry(row_key).or_default();
                    add_call(buckets, timestamp_minute, outcome, self.max_buckets_per_key);
                } else {
                    tracing::warn!(
                        max_distinct_keys = self.max_distinct_keys,
                        ?row_key,
                        "observability model row cap reached; skipping row"
                    );
                }
            }
        }

        if self.max_distinct_keys > 0 {
            let max_keys = self.max_distinct_keys;
            let key_present = self.latency_samples.contains_key(tool_name);
            if !key_present && self.latency_samples.len() >= max_keys {
                self.prune_latency_samples();
            }
            let can_insert_tool = key_present
                || self.latency_samples.len()
                    + usize::from(!self.latency_samples.contains_key("_other"))
                    < max_keys
                || (self.latency_samples.len() < max_keys && tool_name == "_other");
            let tool_latency_key = if can_insert_tool {
                tool_name.to_owned()
            } else {
                tracing::warn!(
                    max_distinct_keys = max_keys,
                    tool = %tool_name,
                    "observability latency key cap reached; aggregating into _other"
                );
                "_other".to_string()
            };
            let sketches = self.latency_samples.entry(tool_latency_key).or_default();
            add_latency_sample(
                sketches,
                timestamp_minute,
                latency_ms,
                self.max_buckets_per_key,
            );
        }

        crate::observability::heatmap::update_heatmap(&mut self.heatmap, timestamp);

        if allow_throttled_prune {
            self.maybe_prune();
        }
    }

    fn maybe_prune(&mut self) {
        const PRUNE_EVERY_N_EVENTS: u32 = 64;
        const PRUNE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
        self.events_since_prune = self.events_since_prune.saturating_add(1);
        if self.events_since_prune >= PRUNE_EVERY_N_EVENTS
            || self.last_prune_at.elapsed() >= PRUNE_INTERVAL
        {
            self.prune_now();
        }
    }

    pub fn record_token_usage(&mut self, mut usage: TokenUsage) {
        usage.client_harness =
            super::usage_journal::normalize_client_harness(usage.client_harness.as_deref());
        if self.token_usage.len() >= self.max_token_records {
            tracing::warn!(
                max_records = self.max_token_records,
                "ObservabilityStore token usage at capacity; evicting oldest record"
            );
            self.token_usage.pop_front();
            if self.usage_replay_running {
                // A row the pass applied is gone: the store counts it.
                self.usage_replay_usage_evicted += 1;
            }
        }
        self.token_usage.push_back(usage);
    }

    pub fn token_usage_iter(&self) -> impl Iterator<Item = &TokenUsage> {
        self.token_usage.iter()
    }

    /// Observe one completed proxied request turn for prompt-cache prefix-break
    /// attribution (bounded <= 512 sessions, <= 2,048 events; digests only).
    pub fn observe_prefix_turn(
        &mut self,
        session_id: &str,
        fingerprint: super::prefix_breaks::PromptPrefixFingerprint,
        usage: &TokenUsage,
        estimated_wasted_usd: f64,
    ) -> Option<super::prefix_breaks::PrefixBreakEvent> {
        self.prefix_break_tracker
            .observe_turn(session_id, fingerprint, usage, estimated_wasted_usd)
    }

    /// Summarize attributed prompt-cache prefix-break events within `[window_start, window_end]`.
    pub fn summarize_prefix_break_attribution(
        &self,
        window_start: i64,
        window_end: i64,
    ) -> super::prefix_breaks::PrefixBreakAttributionSummary {
        self.prefix_break_tracker
            .summarize_window(window_start, window_end)
    }

    /// Record one usage record, and journal it through the attached journal when there is one. `priced_with` is
    /// the attachment the caller priced against: a price from any other attachment is dropped and the record is
    /// journaled unpriced, so a stored price never belongs to a different journal's snapshot.
    pub fn record_token_usage_journaled(
        &mut self,
        usage: TokenUsage,
        priced_with: Option<Arc<UsageAttachment>>,
        price: Option<StoredPrice>,
    ) {
        self.record_token_usage_journaled_for_route(usage, None, priced_with, price);
    }

    /// Like [`Self::record_token_usage_journaled`], allowing glob/pass-through routes to
    /// journal under a configured pattern route key while retaining the exact model label in memory.
    pub fn record_token_usage_journaled_for_route(
        &mut self,
        usage: TokenUsage,
        journal_route: Option<&str>,
        priced_with: Option<Arc<UsageAttachment>>,
        price: Option<StoredPrice>,
    ) {
        let mut usage = usage;
        let at_ms = usage.recorded_at.saturating_mul(1000);
        let current = self.usage.clone();
        let Some(current) = current else {
            // No journal: today's behaviour, priced at read.
            self.record_token_usage(usage);
            return;
        };
        let mut event = UsageEvent {
            provider: usage.provider.clone(),
            route: journal_route.unwrap_or(&usage.model).to_string(),
            upstream_model: usage.upstream_model.clone(),
            purpose: match usage.purpose {
                UsagePurpose::Request => JournalPurpose::Request,
                UsagePurpose::Judge => JournalPurpose::Judge,
            },
            prompt_tokens: usage.prompt_tokens,
            completion_tokens: usage.completion_tokens,
            total_tokens: usage.total_tokens,
            cache_creation_input_tokens: usage.cache_creation_input_tokens,
            cache_creation_1h_input_tokens: usage.cache_creation_1h_input_tokens,
            cache_read_input_tokens: usage.cache_read_input_tokens,
            reasoning_tokens: usage.reasoning_tokens,
            client_harness: super::usage_journal::normalize_client_harness(
                usage.client_harness.as_deref(),
            ),
            cache_read_reported: usage.cache_read_reported,
            cache_write_reported: usage.cache_write_reported,
            cache_tokens_in_prompt: usage.cache_tokens_in_prompt,
            input_output_complete: usage.input_output_complete,
            price: None,
        };
        if let Some(priced_with) = priced_with
            && Arc::ptr_eq(&priced_with, &current)
            && let Some(price) = price
        {
            // Only a sanitized price is frozen; an invalid one (a non-finite or
            // negative cost, a bad currency) is unpriced and journals without
            // a price.
            match price.sanitized() {
                Some(price) => {
                    event.price = Some(price.clone());
                    usage.record_price = RecordPrice::Frozen(price);
                }
                None => {
                    event.price = None;
                    usage.record_price = RecordPrice::Unpriced(UnpricedReason::InvalidPrice);
                }
            }
        } else {
            // A journal is attached, but this record is journaled unpriced.
            usage.record_price = RecordPrice::Unpriced(UnpricedReason::NotPricedAtRecord);
        }
        self.record_token_usage(usage);
        current.journal.record(JournalKind::Usage(event), at_ms);
    }

    pub fn increment_trace_suppressed(&self) {
        self.trace_suppressed_count.fetch_add(1, Ordering::SeqCst);
    }

    pub fn trace_suppressed_count(&self) -> u64 {
        self.trace_suppressed_count.load(Ordering::SeqCst) as u64
    }

    /// Count one selected upstream response in its Models row. No ledger, no
    /// journal, no tool-call counter: shared by live and replayed records.
    ///
    /// `replay` is true for the replay path: it adds a new key only while
    /// room is left for live keys, and reports what it skipped instead of
    /// warning once per record.
    fn apply_routed_bucket(&mut self, request: &RoutedRequest, replay: bool) -> BucketOutcome {
        let key = ModelRowKey {
            binding: request.provider.clone(),
            route: request.route.clone(),
            served: request.model.clone(),
        };
        let known = self.model_calls.contains_key(&key);
        let allowed = if replay {
            known || self.model_calls.len() < self.replay_key_limit()
        } else {
            self.model_calls.len() < self.max_distinct_keys || known
        };
        if allowed {
            let buckets = self.model_calls.entry(key).or_default();
            let bucket_cap_dropped = !add_llm_counter(
                buckets,
                request.recorded_at / 60 * 60,
                self.max_buckets_per_key,
                false,
            );
            BucketOutcome {
                counted: true,
                bucket_cap_dropped,
            }
        } else {
            if !replay {
                tracing::warn!(
                    max_distinct_keys = self.max_distinct_keys,
                    ?key,
                    "observability model row cap reached; skipping request row"
                );
            }
            BucketOutcome {
                counted: false,
                bucket_cap_dropped: false,
            }
        }
    }

    /// Count one all-bindings-failed request in its Models row. No journal and
    /// no tool-call counter: shared by live and replayed records.
    fn apply_llm_error_bucket(
        &mut self,
        binding: &str,
        route: &str,
        attempted_model: &str,
        at: i64,
        replay: bool,
    ) -> BucketOutcome {
        let key = ModelRowKey {
            binding: binding.to_string(),
            route: route.to_string(),
            served: attempted_model.to_string(),
        };
        let known = self.model_calls.contains_key(&key);
        let allowed = if replay {
            known || self.model_calls.len() < self.replay_key_limit()
        } else {
            self.model_calls.len() < self.max_distinct_keys || known
        };
        if allowed {
            let buckets = self.model_calls.entry(key).or_default();
            let bucket_cap_dropped =
                !add_llm_counter(buckets, at / 60 * 60, self.max_buckets_per_key, true);
            BucketOutcome {
                counted: true,
                bucket_cap_dropped,
            }
        } else {
            if !replay {
                tracing::warn!(
                    max_distinct_keys = self.max_distinct_keys,
                    ?key,
                    "observability model row cap reached; skipping request-error row"
                );
            }
            BucketOutcome {
                counted: false,
                bucket_cap_dropped: false,
            }
        }
    }

    /// How many Models rows the replay may still add: the last tenth of the
    /// key budget stays free for live keys.
    fn replay_key_limit(&self) -> usize {
        self.max_distinct_keys
            .saturating_sub(self.max_distinct_keys / 10)
    }

    /// Record the selected upstream response for one native client request.
    /// This ledger is independent of audit/tracing and stores metadata only.
    /// It also bumps the Models row's `llm_requests` exactly once (row 44c);
    /// the three handler sites call this once per selected response.
    pub fn record_routed_request(&mut self, request: RoutedRequest) {
        self.record_routed_request_for_route(request, None);
    }

    pub fn record_routed_request_for_route(
        &mut self,
        request: RoutedRequest,
        journal_route: Option<&str>,
    ) {
        let _ = self.apply_routed_bucket(&request, false);
        self.maybe_prune();
        let recorded_at = request.recorded_at;
        let event = RoutedEvent {
            provider: request.provider.clone(),
            route: journal_route.unwrap_or(&request.route).to_string(),
            model: request.model.clone(),
        };
        self.request_traffic.record(request);
        if let Some(current) = self.usage.as_ref() {
            current
                .journal
                .record(JournalKind::Routed(event), recorded_at.saturating_mul(1000));
        }
    }

    /// Count one failed client LLM request (row 44c): every binding failed,
    /// or the answering binding rejected it with a 4xx (U6). Journal its
    /// fixed failure class.
    /// The row is the last binding tried, the canonical route and the model
    /// that binding would have served; it never increments `total_calls` or
    /// `llm_requests`.
    pub fn record_llm_request_error_classified(
        &mut self,
        binding: &str,
        route: &str,
        attempted_model: &str,
        at: i64,
        class: LlmErrorClass,
    ) {
        self.record_llm_request_error_classified_for_route(
            binding,
            route,
            None,
            attempted_model,
            at,
            class,
        );
    }

    pub fn record_llm_request_error_classified_for_route(
        &mut self,
        binding: &str,
        route: &str,
        journal_route: Option<&str>,
        attempted_model: &str,
        at: i64,
        class: LlmErrorClass,
    ) {
        let _ = self.apply_llm_error_bucket(binding, route, attempted_model, at, false);
        self.maybe_prune();
        if let Some(current) = self.usage.as_ref() {
            current.journal.record(
                JournalKind::LlmError(LlmErrorEvent {
                    binding: binding.to_string(),
                    route: journal_route.unwrap_or(route).to_string(),
                    model: attempted_model.to_string(),
                    class,
                }),
                at.saturating_mul(1000),
            );
        }
    }

    /// One client request the answering binding rejected with an HTTP 4xx
    /// (U6): counted as failed, never served, on that binding
    /// ([`Self::record_llm_request_error_classified`]), and still listed in
    /// the request traffic the Overview reads, so a session whose requests
    /// are rejected shows as active. Only the failure class is journaled:
    /// after a restart the failed count returns and the traffic entry does
    /// not.
    pub fn record_rejected_request(&mut self, request: RoutedRequest, class: LlmErrorClass) {
        self.record_rejected_request_for_route(request, None, class);
    }

    pub fn record_rejected_request_for_route(
        &mut self,
        request: RoutedRequest,
        journal_route: Option<&str>,
        class: LlmErrorClass,
    ) {
        self.record_llm_request_error_classified_for_route(
            &request.provider,
            &request.route,
            journal_route,
            &request.model,
            request.recorded_at,
            class,
        );
        self.request_traffic.record(request);
    }

    /// Count one failed client LLM request whose class was not established (`other`).
    pub fn record_llm_request_error(
        &mut self,
        binding: &str,
        route: &str,
        attempted_model: &str,
        at: i64,
    ) {
        self.record_llm_request_error_classified(
            binding,
            route,
            attempted_model,
            at,
            LlmErrorClass::Other,
        );
    }

    /// Return the bounded 24-hour request metadata projection. Records that
    /// are in the future relative to `now` are excluded from the projection.
    pub fn request_traffic_snapshot(&self, now: i64) -> RequestTrafficSnapshot {
        self.request_traffic.snapshot(now)
    }

    /// The distinct `(binding, upstream model)` pairs of the usage records in
    /// the window, for building exactly their catalog prices (row 44).
    pub fn usage_binding_models(&self, window_minutes: u64) -> HashSet<(String, String)> {
        let cutoff = window_cutoff(now_minute(), window_minutes);
        self.token_usage
            .iter()
            .filter(|usage| usage.recorded_at >= cutoff)
            .filter_map(|usage| {
                let model = usage.upstream_model.as_deref()?;
                Some((usage.provider.clone(), model.to_string()))
            })
            .collect()
    }

    pub fn get_token_usage_by_model(&self, window_minutes: u64) -> Vec<TokenUsageByModelRow> {
        self.get_token_usage_by_model_at(window_minutes, now_minute())
    }

    fn get_token_usage_by_model_at(
        &self,
        window_minutes: u64,
        now: i64,
    ) -> Vec<TokenUsageByModelRow> {
        let cutoff = window_cutoff(now, window_minutes);
        let mut by_model: HashMap<(String, String), TokenUsageByModelRow> = HashMap::new();

        for usage in &self.token_usage {
            if usage.recorded_at < cutoff {
                continue;
            }
            let entry = by_model
                .entry((usage.provider.clone(), usage.model.clone()))
                .or_insert(TokenUsageByModelRow {
                    provider: usage.provider.clone(),
                    model: usage.model.clone(),
                    prompt_tokens: 0,
                    completion_tokens: 0,
                    total_tokens: 0,
                    cache_creation_input_tokens: 0,
                    cache_read_input_tokens: 0,
                });
            entry.prompt_tokens += usage.prompt_tokens as u64;
            entry.completion_tokens += usage.completion_tokens as u64;
            entry.total_tokens += usage.total_tokens as u64;
            entry.cache_creation_input_tokens += usage.cache_creation_input_tokens as u64;
            entry.cache_read_input_tokens += usage.cache_read_input_tokens as u64;
        }

        let mut result: Vec<_> = by_model.into_values().collect();
        result.sort_by_key(|row| std::cmp::Reverse(row.total_tokens));
        result
    }

    pub fn get_overview(&self, window_minutes: u64) -> ObservabilityMetricSnapshot {
        let now = now_minute();
        let global_key = ObservabilityDimensionKey {
            provider: "*".to_string(),
            model: "*".to_string(),
            tool_name: "*".to_string(),
        };

        let buckets = self.get_minute_buckets_at(&global_key, window_minutes, now);
        let window_start = window_cutoff(now, window_minutes);
        let window_end = now;

        let mut total_calls = 0u64;
        let mut total_allowed = 0u64;
        let mut total_denied = 0u64;
        let mut total_ask = 0u64;
        let mut total_errors = 0u64;
        let mut total_latency_ms = 0u64;

        for bucket in &buckets {
            total_calls += bucket.total_calls;
            total_allowed += bucket.allowed_calls;
            total_denied += bucket.denied_calls;
            total_ask += bucket.ask_calls;
            total_errors += bucket.error_calls;
            total_latency_ms = total_latency_ms.saturating_add(bucket.total_latency_ms);
        }

        let block_rate = if total_calls > 0 {
            total_denied as f64 / total_calls as f64
        } else {
            0.0
        };
        let ask_rate = if total_calls > 0 {
            total_ask as f64 / total_calls as f64
        } else {
            0.0
        };
        let allow_rate = if total_calls > 0 {
            total_allowed as f64 / total_calls as f64
        } else {
            0.0
        };
        let error_rate = if total_calls > 0 {
            total_errors as f64 / total_calls as f64
        } else {
            0.0
        };
        let avg_latency_ms = if total_calls > 0 {
            total_latency_ms as f64 / total_calls as f64
        } else {
            0.0
        };

        let mut by_provider: HashMap<String, ProviderVolumeRow> = HashMap::new();
        for (key, buckets) in &self.metrics {
            if key.provider == "*" || key.model != "*" || key.tool_name != "*" {
                continue;
            }
            let provider_buckets = self.filter_buckets_by_window_at(buckets, window_minutes, now);
            if provider_buckets.is_empty() {
                continue;
            }
            let mut p_total = 0u64;
            let mut p_allowed = 0u64;
            let mut p_denied = 0u64;
            for b in &provider_buckets {
                p_total += b.total_calls;
                p_allowed += b.allowed_calls;
                p_denied += b.denied_calls;
            }
            let p_rate = if p_total > 0 {
                p_denied as f64 / p_total as f64
            } else {
                0.0
            };
            by_provider.insert(
                key.provider.clone(),
                ProviderVolumeRow {
                    provider: key.provider.clone(),
                    total_calls: p_total,
                    total_allowed: p_allowed,
                    total_denied: p_denied,
                    block_rate: p_rate,
                },
            );
        }

        let mut by_provider_vec: Vec<ProviderVolumeRow> = by_provider.into_values().collect();
        by_provider_vec.sort_by_key(|row| std::cmp::Reverse(row.total_calls));

        ObservabilityMetricSnapshot {
            window_start,
            window_end,
            total_calls,
            total_allowed,
            total_denied,
            total_ask,
            total_errors,
            block_rate,
            ask_rate,
            allow_rate,
            error_rate,
            avg_latency_ms,
            by_provider: by_provider_vec,
        }
    }

    pub fn get_model_list(&self, window_minutes: u64) -> Vec<ModelVolumeRow> {
        self.model_rows(window_minutes, now_minute(), None)
            .into_iter()
            .map(|(row, _)| row)
            .collect()
    }

    /// The Models table with each row's usage records priced as on the Costs
    /// view and grouped by the row's own key (row 44b), so a row's estimate
    /// uses the model that served it.
    pub fn get_model_list_with_costs(
        &self,
        window_minutes: u64,
        pricing: &PricingTable,
        catalog: &CatalogPrices,
    ) -> Vec<(ModelVolumeRow, Option<ModelCostRow>)> {
        self.model_rows(window_minutes, now_minute(), Some((pricing, catalog)))
    }

    /// One row per binding, route and served model. `total_calls` counts the
    /// tool calls ModelWarden evaluated (one audit event each), not requests:
    /// a plain-text answer adds tokens and no call, a response with two tool
    /// calls adds two, and a failover or retry counts only on the binding
    /// that answered. Usage is the client requests' own (`purpose: request`);
    /// a judge's usage is not mixed into these rows.
    fn model_rows(
        &self,
        window_minutes: u64,
        now: i64,
        pricing: Option<(&PricingTable, &CatalogPrices)>,
    ) -> Vec<(ModelVolumeRow, Option<ModelCostRow>)> {
        let mut rows: HashMap<ModelRowKey, ModelVolumeRow> = HashMap::new();
        let mut cache_rates: HashMap<ModelRowKey, CacheRateAccumulator> = HashMap::new();
        for (key, buckets) in &self.model_calls {
            let window = self.filter_buckets_by_window_at(buckets, window_minutes, now);
            if window.is_empty() {
                continue;
            }
            let row = rows
                .entry(key.clone())
                .or_insert_with(|| empty_model_row(key));
            for bucket in window {
                row.total_calls += bucket.total_calls;
                row.total_allowed += bucket.allowed_calls;
                row.total_denied += bucket.denied_calls;
                row.llm_requests += bucket.llm_requests;
                row.llm_request_errors += bucket.llm_request_errors;
            }
        }

        let cutoff = window_cutoff(now, window_minutes);
        let mut usage_rows: Vec<(ModelRowKey, Option<RequestCostRecord>)> = Vec::new();
        for usage in self
            .token_usage
            .iter()
            .filter(|u| u.recorded_at >= cutoff && u.purpose.is_request())
        {
            let key = ModelRowKey::of_usage(
                &usage.provider,
                &usage.model,
                usage.upstream_model.as_deref(),
            );
            let row = rows
                .entry(key.clone())
                .or_insert_with(|| empty_model_row(&key));
            row.prompt_tokens += usage.prompt_tokens as u64;
            row.completion_tokens += usage.completion_tokens as u64;
            row.total_tokens += usage.total_tokens as u64;
            row.cache_creation_input_tokens += usage.cache_creation_input_tokens as u64;
            row.cache_read_input_tokens += usage.cache_read_input_tokens as u64;
            row.reasoning_tokens += u64::from(usage.reasoning_tokens.unwrap_or(0));
            row.usage_records += 1;
            cache_rates.entry(key.clone()).or_default().add(usage);
            let cost = pricing.map(|(table, catalog)| cost_record(usage, table, catalog));
            usage_rows.push((key, cost));
        }

        // Within the selected window only: a legacy row joins its one named
        // row, and the merged records stay counted on it.
        let redirects = legacy_row_redirects(rows.keys());
        for (from, to) in &redirects {
            let Some(legacy) = rows.remove(from) else {
                continue;
            };
            let merged_usage = usage_rows.iter().filter(|(key, _)| key == from).count() as u64;
            if let Some(target) = rows.get_mut(to) {
                target.total_calls += legacy.total_calls;
                target.total_allowed += legacy.total_allowed;
                target.total_denied += legacy.total_denied;
                target.prompt_tokens += legacy.prompt_tokens;
                target.completion_tokens += legacy.completion_tokens;
                target.total_tokens += legacy.total_tokens;
                target.cache_creation_input_tokens += legacy.cache_creation_input_tokens;
                target.cache_read_input_tokens += legacy.cache_read_input_tokens;
                target.reasoning_tokens += legacy.reasoning_tokens;
                target.llm_requests += legacy.llm_requests;
                target.llm_request_errors += legacy.llm_request_errors;
                target.usage_records += legacy.usage_records;
                target.legacy_merged_count += legacy.total_calls + merged_usage;
            }
            if let Some(legacy_cache) = cache_rates.remove(from) {
                cache_rates
                    .entry(to.clone())
                    .or_default()
                    .merge(legacy_cache);
            }
        }

        let mut costs: HashMap<ModelRowKey, ModelCostRow> = HashMap::new();
        for (key, record) in &usage_rows {
            let Some(record) = record else {
                continue;
            };
            let key = redirects.get(key).unwrap_or(key);
            let entry = costs
                .entry(key.clone())
                .or_insert_with(|| empty_cost_row(record));
            add_cost_record(entry, record);
        }

        let mut result: Vec<(ModelVolumeRow, Option<ModelCostRow>)> = rows
            .into_iter()
            .map(|(key, mut row)| {
                row.block_rate = if row.total_calls > 0 {
                    row.total_denied as f64 / row.total_calls as f64
                } else {
                    0.0
                };
                // A row's cache fraction is the summed cache reads over the
                // summed normalized input of every contributing record, never
                // an average of per-record percentages. One record with an
                // unknown or invalid counter makes the whole fraction null.
                let cache = cache_rates.remove(&key).unwrap_or_default();
                row.cache_reads_known = cache.reads_known();
                row.cache_writes_known = cache.writes_known();
                row.cache_hit_rate = cache.hit_rate();
                row.usage_since = self.usage_since;
                row.served_model_attempted = row.total_calls == 0
                    && row.usage_records == 0
                    && row.llm_requests == 0
                    && row.llm_request_errors > 0;
                let cost = costs.remove(&key);
                (row, cost)
            })
            .collect();
        result.sort_by(|(a, _), (b, _)| {
            b.total_calls
                .cmp(&a.total_calls)
                .then_with(|| b.total_tokens.cmp(&a.total_tokens))
                .then_with(|| a.provider.cmp(&b.provider))
                .then_with(|| a.model.cmp(&b.model))
                .then_with(|| a.upstream_model.cmp(&b.upstream_model))
        });
        result
    }

    pub fn get_tool_list(&self, window_minutes: u64) -> Vec<ToolVolumeRow> {
        let now = now_minute();
        let mut by_tool: HashMap<String, ToolVolumeRow> = HashMap::new();

        for (key, buckets) in &self.metrics {
            if key.tool_name == "*" || key.model != "*" || key.provider != "*" {
                continue;
            }
            let tool_buckets = self.filter_buckets_by_window_at(buckets, window_minutes, now);
            if tool_buckets.is_empty() {
                continue;
            }
            let mut t_total = 0u64;
            let mut t_allowed = 0u64;
            let mut t_denied = 0u64;
            let mut t_ask = 0u64;
            let mut t_errors = 0u64;
            for b in &tool_buckets {
                t_total += b.total_calls;
                t_allowed += b.allowed_calls;
                t_denied += b.denied_calls;
                t_ask += b.ask_calls;
                t_errors += b.error_calls;
            }
            let t_rate = if t_total > 0 {
                t_denied as f64 / t_total as f64
            } else {
                0.0
            };
            by_tool.insert(
                key.tool_name.clone(),
                ToolVolumeRow {
                    tool_name: key.tool_name.clone(),
                    total_calls: t_total,
                    total_allowed: t_allowed,
                    total_denied: t_denied,
                    total_ask: t_ask,
                    total_errors: t_errors,
                    block_rate: t_rate,
                    latency: ToolLatencyWindow {
                        tool_name: key.tool_name.clone(),
                        window_start: window_cutoff(now, window_minutes),
                        window_end: now,
                        sample_count: 0,
                        p50_ms: 0,
                        p95_ms: 0,
                        p99_ms: 0,
                        mean_ms: 0,
                        min_ms: 0,
                        max_ms: 0,
                    },
                },
            );
        }

        let mut result: Vec<ToolVolumeRow> = by_tool.into_values().collect();
        for row in &mut result {
            if let Some(latency) = self.get_tool_latency_at(&row.tool_name, window_minutes, now) {
                row.latency = latency;
            }
        }
        result.sort_by_key(|row| std::cmp::Reverse(row.total_calls));
        result
    }

    pub fn get_tool_latency(
        &self,
        tool_name: &str,
        window_minutes: u64,
    ) -> Option<ToolLatencyWindow> {
        self.get_tool_latency_at(tool_name, window_minutes, now_minute())
    }

    pub fn latency_tool_key_count(&self) -> usize {
        self.latency_samples.len()
    }

    pub fn max_distinct_keys(&self) -> usize {
        self.max_distinct_keys
    }

    fn get_tool_latency_at(
        &self,
        tool_name: &str,
        window_minutes: u64,
        now: i64,
    ) -> Option<ToolLatencyWindow> {
        let sketches = self.latency_samples.get(tool_name)?;
        if window_minutes == 0 {
            return None;
        }
        let cutoff = window_cutoff(now, window_minutes);
        let mut sample_count = 0_u64;
        let mut sum_ms = 0_u128;
        let mut min_ms = u64::MAX;
        let mut max_ms = 0_u64;
        let mut merged_buckets: BTreeMap<u16, u64> = BTreeMap::new();

        for sketch in sketches.iter().filter(|s| s.timestamp_minute >= cutoff) {
            if sketch.count == 0 {
                continue;
            }
            sample_count = sample_count.saturating_add(sketch.count);
            sum_ms = sum_ms.saturating_add(sketch.sum_ms);
            min_ms = min_ms.min(sketch.min_ms);
            max_ms = max_ms.max(sketch.max_ms);
            for (&bucket, &cnt) in &sketch.buckets {
                let entry = merged_buckets.entry(bucket).or_insert(0);
                *entry = entry.saturating_add(cnt);
            }
        }

        if sample_count == 0 {
            return None;
        }

        let mean_ms = (sum_ms / u128::from(sample_count)) as u64;
        let p50 = sketch_percentile(&merged_buckets, sample_count, 50).clamp(min_ms, max_ms);
        let p95 = sketch_percentile(&merged_buckets, sample_count, 95).clamp(min_ms, max_ms);
        let p99 = sketch_percentile(&merged_buckets, sample_count, 99).clamp(min_ms, max_ms);

        Some(ToolLatencyWindow {
            tool_name: tool_name.to_string(),
            window_start: cutoff,
            window_end: now,
            sample_count,
            p50_ms: p50,
            p95_ms: p95,
            p99_ms: p99,
            mean_ms,
            min_ms,
            max_ms,
        })
    }

    pub fn get_drilldown(
        &self,
        dimension: &str,
        value: &str,
        window_minutes: u64,
    ) -> Vec<ObservabilityMetricBucket> {
        let now = now_minute();
        let matching_keys: Vec<&ObservabilityDimensionKey> = self
            .metrics
            .keys()
            .filter(|k| match dimension {
                "provider" => k.provider == value && k.model == "*" && k.tool_name == "*",
                "model" => k.model == value && k.tool_name == "*",
                "tool" => k.tool_name == value && k.model == "*" && k.provider == "*",
                _ => false,
            })
            .collect();

        let mut all_buckets: Vec<&ObservabilityMetricBucket> = Vec::new();
        for key in matching_keys {
            if let Some(buckets) = self.metrics.get(key) {
                all_buckets.extend(self.filter_buckets_by_window_at(buckets, window_minutes, now));
            }
        }

        all_buckets.sort_by_key(|b| b.timestamp_minute);

        let mut merged: Vec<ObservabilityMetricBucket> = Vec::new();
        for bucket in all_buckets {
            if let Some(last) = merged.last_mut()
                && last.timestamp_minute == bucket.timestamp_minute
            {
                last.total_calls += bucket.total_calls;
                last.allowed_calls += bucket.allowed_calls;
                last.denied_calls += bucket.denied_calls;
                last.ask_calls += bucket.ask_calls;
                last.error_calls += bucket.error_calls;
                last.total_latency_ms += bucket.total_latency_ms;
                continue;
            }
            merged.push(bucket.clone());
        }

        merged
    }

    fn get_minute_buckets_at(
        &self,
        key: &ObservabilityDimensionKey,
        window_minutes: u64,
        now: i64,
    ) -> Vec<&ObservabilityMetricBucket> {
        let Some(buckets) = self.metrics.get(key) else {
            return Vec::new();
        };
        self.filter_buckets_by_window_at(buckets, window_minutes, now)
    }

    fn filter_buckets_by_window_at<'a>(
        &self,
        buckets: &'a [ObservabilityMetricBucket],
        window_minutes: u64,
        now: i64,
    ) -> Vec<&'a ObservabilityMetricBucket> {
        if window_minutes == 0 {
            return Vec::new();
        }
        let cutoff = window_cutoff(now, window_minutes);
        let ttl_cutoff = now.saturating_sub(self.bucket_ttl_minutes.saturating_mul(60));
        buckets
            .iter()
            .filter(|b| b.timestamp_minute >= cutoff && b.timestamp_minute > ttl_cutoff)
            .collect()
    }

    fn prune_buckets(&mut self) {
        let cutoff = now_minute().saturating_sub(self.bucket_ttl_minutes.saturating_mul(60));
        let max_buckets = self.max_buckets_per_key;
        let keep = |buckets: &mut Vec<ObservabilityMetricBucket>| {
            buckets.retain(|b| b.timestamp_minute > cutoff);
            if buckets.len() > max_buckets {
                let excess = buckets.len() - max_buckets;
                buckets.drain(..excess);
            }
            !buckets.is_empty()
        };
        self.metrics.retain(|_, buckets| keep(buckets));
        self.model_calls.retain(|_, buckets| keep(buckets));
    }

    fn prune_latency_samples(&mut self) {
        let cutoff = now_minute().saturating_sub(self.bucket_ttl_minutes.saturating_mul(60));
        if self.bucket_ttl_minutes > 0 && cutoff <= self.last_latency_prune_cutoff {
            return;
        }
        self.last_latency_prune_cutoff = cutoff;
        let max_buckets = self.max_buckets_per_key;
        self.latency_samples.retain(|_, sketches| {
            while sketches
                .front()
                .is_some_and(|s| s.timestamp_minute <= cutoff)
            {
                sketches.pop_front();
            }
            while sketches.len() > max_buckets {
                sketches.pop_front();
            }
            !sketches.is_empty()
        });
    }

    pub fn latency_sample_key_count(&self) -> usize {
        self.latency_samples.len()
    }

    pub fn get_cost_records(
        &self,
        window_minutes: u64,
        pricing: &PricingTable,
    ) -> Vec<RequestCostRecord> {
        self.get_cost_records_with_catalog(window_minutes, pricing, &CatalogPrices::default())
    }

    /// Cost records priced by the pricing table, with catalog prices filling
    /// only what the table leaves unpriced (I042).
    pub fn get_cost_records_with_catalog(
        &self,
        window_minutes: u64,
        pricing: &PricingTable,
        catalog: &CatalogPrices,
    ) -> Vec<RequestCostRecord> {
        let now = now_minute();
        let cutoff = window_cutoff(now, window_minutes);
        self.token_usage
            .iter()
            .filter(|u| u.recorded_at >= cutoff)
            .map(|usage| cost_record(usage, pricing, catalog))
            .collect()
    }

    pub fn get_cost_by_model(
        &self,
        window_minutes: u64,
        pricing: &PricingTable,
    ) -> Vec<ModelCostRow> {
        self.get_cost_by_model_with_catalog(window_minutes, pricing, &CatalogPrices::default())
    }

    pub fn get_cost_by_model_with_catalog(
        &self,
        window_minutes: u64,
        pricing: &PricingTable,
        catalog: &CatalogPrices,
    ) -> Vec<ModelCostRow> {
        let records = self.get_cost_records_with_catalog(window_minutes, pricing, catalog);
        let mut result = aggregate_cost_models(&records);
        result.sort_unstable_by(|a, b| {
            b.total_tokens
                .cmp(&a.total_tokens)
                .then_with(|| a.provider.cmp(&b.provider))
                .then_with(|| a.model.cmp(&b.model))
        });
        result
    }

    pub fn get_cost_trends(
        &self,
        window_minutes: u64,
        pricing: &PricingTable,
    ) -> CostTrendsResponse {
        self.get_cost_trends_with_catalog(window_minutes, pricing, &CatalogPrices::default())
    }

    pub fn get_cost_trends_with_catalog(
        &self,
        window_minutes: u64,
        pricing: &PricingTable,
        catalog: &CatalogPrices,
    ) -> CostTrendsResponse {
        let now = now_minute();
        let window_start = window_cutoff(now, window_minutes);
        let records = self.get_cost_records_with_catalog(window_minutes, pricing, catalog);

        let mut by_date: HashMap<String, Vec<RequestCostRecord>> = HashMap::new();
        for rec in &records {
            let date = if let Some(dt) = chrono::DateTime::from_timestamp(rec.recorded_at, 0) {
                dt.format("%Y-%m-%d").to_string()
            } else {
                continue;
            };
            by_date.entry(date).or_default().push(rec.clone());
        }

        let captured_count = records.len() as u64;
        let priced_count = records
            .iter()
            .filter(|record| !record.unpriced && !record.incomplete_usage)
            .count() as u64;
        let unpriced_count = records.iter().filter(|record| record.unpriced).count() as u64;
        let incomplete_usage_count = records
            .iter()
            .filter(|record| record.incomplete_usage)
            .count() as u64;
        let catalog_priced_count = records
            .iter()
            .filter(|record| {
                !record.incomplete_usage && record.price_source == Some(PriceSource::Catalog)
            })
            .count() as u64;
        let cache_estimated_count = records
            .iter()
            .filter(|record| record.cache_estimated)
            .count() as u64;
        let cache_unpriced_count = records
            .iter()
            .filter(|record| record.cache_unpriced)
            .count() as u64;
        let model_estimated_count = records
            .iter()
            .filter(|record| record.model_estimated)
            .count() as u64;
        let long_prompt_estimated_count = records
            .iter()
            .filter(|record| record.long_prompt_estimated)
            .count() as u64;

        let mut trends: Vec<CostTrendsDay> = by_date
            .into_iter()
            .map(|(date, recs)| {
                let mut by_model_vec = aggregate_cost_models(&recs);
                by_model_vec.sort_unstable_by(|a, b| {
                    b.total_cost
                        .total_cmp(&a.total_cost)
                        .then_with(|| a.provider.cmp(&b.provider))
                        .then_with(|| a.model.cmp(&b.model))
                });
                let by_currency = aggregate_currency_totals(&recs);
                let (_, total_cost) = legacy_single_currency_total(&by_currency);
                CostTrendsDay {
                    date,
                    total_cost,
                    by_currency,
                    by_model: by_model_vec,
                }
            })
            .collect();
        trends.sort_by_key(|d| d.date.clone());

        let by_currency = aggregate_currency_totals(&records);
        let (currency, total_cost) = legacy_single_currency_total(&by_currency);

        CostTrendsResponse {
            window_start,
            window_end: now,
            currency,
            total_cost,
            by_currency,
            captured_count,
            priced_count,
            unpriced_count,
            incomplete_usage_count,
            catalog_priced_count,
            cache_estimated_count,
            cache_unpriced_count,
            model_estimated_count,
            long_prompt_estimated_count,
            trends,
        }
    }
}

/// One usage record priced as on the Costs view: the pricing table first,
/// catalog prices filling what it leaves unpriced (I042), at the record's own
/// upstream model (row 44a).
pub(crate) fn cost_record(
    usage: &TokenUsage,
    pricing: &PricingTable,
    catalog: &CatalogPrices,
) -> RequestCostRecord {
    let prompt_tokens = usage.prompt_tokens as u64;
    let completion_tokens = usage.completion_tokens as u64;
    let total_tokens = usage.total_tokens as u64;
    // New captures distinguish absent components from real zeroes.
    // Older records fall back to numeric consistency. Synthesized
    // totals still cannot legitimize an explicitly missing component.
    // Cache fields are recorded separately. Compare only the normalized
    // input/output and total values retained by capture.
    let incomplete_usage = usage.input_output_complete == Some(false)
        || (total_tokens > 0 && prompt_tokens.checked_add(completion_tokens) != Some(total_tokens));

    match &usage.record_price {
        RecordPrice::Frozen(price) => RequestCostRecord {
            provider: usage.provider.clone(),
            model: usage.model.clone(),
            recorded_at: usage.recorded_at,
            prompt_tokens,
            completion_tokens,
            total_tokens,
            prompt_cost: price.prompt_cost,
            completion_cost: price.completion_cost,
            cache_cost: price.cache_cost,
            total_cost: price.total_cost,
            unpriced: price.unpriced,
            // One shape for "no cost": an unpriced frozen price has no currency.
            currency: if price.unpriced {
                None
            } else {
                Some(price.currency.clone())
            },
            incomplete_usage: price.incomplete_usage,
            cache_estimated: price.cache_estimated,
            cache_unpriced: price.cache_unpriced,
            model_estimated: price.model_estimated,
            long_prompt_estimated: price.long_prompt_estimated,
            price_source: match price.source {
                StoredPriceSource::Configured => Some(PriceSource::Configured),
                StoredPriceSource::Catalog => Some(PriceSource::Catalog),
                StoredPriceSource::None => None,
            },
            price_basis: PriceBasis::Frozen,
        },
        RecordPrice::Unpriced(_) => RequestCostRecord {
            provider: usage.provider.clone(),
            model: usage.model.clone(),
            recorded_at: usage.recorded_at,
            prompt_tokens,
            completion_tokens,
            total_tokens,
            prompt_cost: 0.0,
            completion_cost: 0.0,
            cache_cost: 0.0,
            total_cost: 0.0,
            unpriced: true,
            currency: None,
            incomplete_usage,
            cache_estimated: false,
            cache_unpriced: false,
            model_estimated: false,
            long_prompt_estimated: false,
            price_source: None,
            price_basis: PriceBasis::Unpriced,
        },
        RecordPrice::Legacy => {
            let upstream_model = usage.upstream_model.as_deref();
            let price = pricing.lookup_for_record_at(
                catalog,
                &usage.provider,
                &usage.model,
                upstream_model,
                usage.recorded_at,
            );
            let cache = CacheTokens {
                in_prompt: usage.cache_tokens_in_prompt,
                write: usage.cache_creation_input_tokens as u64,
                write_1h: usage.cache_creation_1h_input_tokens as u64,
                read: usage.cache_read_input_tokens as u64,
            };
            let cost = if incomplete_usage {
                None
            } else {
                // The record's own upstream model decides its catalog
                // price and cache multiple; without it, the binding's
                // current model gives an estimate (row 44).
                Some(pricing.compute_cost_with_cache_at(
                    catalog,
                    &usage.provider,
                    &usage.model,
                    prompt_tokens,
                    completion_tokens,
                    cache,
                    upstream_model,
                    usage.recorded_at,
                ))
            };
            RequestCostRecord {
                provider: usage.provider.clone(),
                model: usage.model.clone(),
                recorded_at: usage.recorded_at,
                prompt_tokens,
                completion_tokens,
                total_tokens,
                prompt_cost: cost.as_ref().map_or(0.0, |value| value.prompt_cost),
                completion_cost: cost.as_ref().map_or(0.0, |value| value.completion_cost),
                cache_cost: cost.as_ref().map_or(0.0, |value| value.cache_cost),
                total_cost: cost.as_ref().map_or(0.0, |value| value.total_cost),
                unpriced: price.is_none(),
                currency: price.map(|(price, _, _)| price.currency.clone()),
                incomplete_usage,
                cache_estimated: cost
                    .as_ref()
                    .is_some_and(|value| !value.unpriced && value.cache_estimated),
                cache_unpriced: cost.as_ref().is_some_and(|value| !value.unpriced)
                    && cache.priceable().is_none()
                    && cache.any(),
                model_estimated: !incomplete_usage
                    && price.is_some_and(|(_, _, estimated)| estimated),
                long_prompt_estimated: cost
                    .as_ref()
                    .is_some_and(|value| !value.unpriced && value.long_prompt_estimated),
                price_source: price.map(|(_, source, _)| source),
                price_basis: PriceBasis::Legacy,
            }
        }
    }
}

fn aggregate_cost_models(records: &[RequestCostRecord]) -> Vec<ModelCostRow> {
    let mut by_model: HashMap<(String, String), ModelCostRow> = HashMap::new();
    for rec in records {
        let entry = by_model
            .entry((rec.provider.clone(), rec.model.clone()))
            .or_insert_with(|| empty_cost_row(rec));
        add_cost_record(entry, rec);
    }
    by_model.into_values().collect()
}

fn empty_cost_row(rec: &RequestCostRecord) -> ModelCostRow {
    ModelCostRow {
        provider: rec.provider.clone(),
        model: rec.model.clone(),
        prompt_tokens: 0,
        completion_tokens: 0,
        total_tokens: 0,
        prompt_cost: 0.0,
        completion_cost: 0.0,
        cache_cost: 0.0,
        total_cost: 0.0,
        unpriced: true,
        currency: rec.currency.clone(),
        captured_count: 0,
        priced_count: 0,
        unpriced_count: 0,
        incomplete_usage_count: 0,
        cache_estimated_count: 0,
        cache_unpriced_count: 0,
        model_estimated_count: 0,
        long_prompt_estimated_count: 0,
        price_source: None,
    }
}

fn add_cost_record(entry: &mut ModelCostRow, rec: &RequestCostRecord) {
    // A row's records share provider and model, so one price lookup, and so
    // one price source.
    entry.price_source = entry.price_source.or(rec.price_source);
    entry.prompt_tokens += rec.prompt_tokens;
    entry.completion_tokens += rec.completion_tokens;
    entry.total_tokens += rec.total_tokens;
    entry.prompt_cost = round_cost(entry.prompt_cost + rec.prompt_cost);
    entry.completion_cost = round_cost(entry.completion_cost + rec.completion_cost);
    entry.cache_cost = round_cost(entry.cache_cost + rec.cache_cost);
    entry.total_cost = round_cost(entry.total_cost + rec.total_cost);
    entry.captured_count += 1;
    if !rec.unpriced && !rec.incomplete_usage {
        entry.priced_count += 1;
    }
    if rec.unpriced {
        entry.unpriced_count += 1;
    } else {
        entry.unpriced = false;
    }
    if rec.incomplete_usage {
        entry.incomplete_usage_count += 1;
    }
    entry.cache_estimated_count += u64::from(rec.cache_estimated);
    entry.cache_unpriced_count += u64::from(rec.cache_unpriced);
    entry.model_estimated_count += u64::from(rec.model_estimated);
    entry.long_prompt_estimated_count += u64::from(rec.long_prompt_estimated);
}

fn aggregate_currency_totals(records: &[RequestCostRecord]) -> Vec<CostCurrencyTotal> {
    let mut totals = BTreeMap::<String, f64>::new();
    for record in records
        .iter()
        .filter(|record| !record.unpriced && !record.incomplete_usage)
    {
        let Some(currency) = record.currency.as_ref() else {
            continue;
        };
        let total = totals.entry(currency.clone()).or_default();
        *total = round_cost(*total + record.total_cost);
    }
    totals
        .into_iter()
        .map(|(currency, total_cost)| CostCurrencyTotal {
            currency,
            total_cost,
        })
        .collect()
}

fn legacy_single_currency_total(
    by_currency: &[CostCurrencyTotal],
) -> (Option<String>, Option<f64>) {
    match by_currency {
        [only] => (Some(only.currency.clone()), Some(only.total_cost)),
        _ => (None, None),
    }
}

// ── Helpers ────────────────────────────────────────────────────────────────

// Buckets and token timestamps store epoch seconds; public windows use minutes.
fn window_cutoff(now: i64, window_minutes: u64) -> i64 {
    now.saturating_sub(
        i64::try_from(window_minutes)
            .unwrap_or(i64::MAX)
            .saturating_mul(60),
    )
}

fn iso_to_minute_bucket(iso: &str) -> Option<i64> {
    let dt = DateTime::parse_from_rfc3339(iso).ok()?;
    Some(dt.timestamp() / 60 * 60)
}

fn now_minute() -> i64 {
    use chrono::Utc;
    Utc::now().timestamp() / 60 * 60
}

fn sketch_percentile(buckets: &BTreeMap<u16, u64>, total: u64, p: u64) -> u64 {
    if total == 0 || buckets.is_empty() {
        return 0;
    }
    let rank = ((total as f64) * (p as f64) / 100.0).ceil() as u64;
    let target = rank.max(1).min(total);
    let mut cumulative = 0_u64;
    for (&bucket, &count) in buckets {
        cumulative = cumulative.saturating_add(count);
        if cumulative >= target {
            return decode_latency_bucket(bucket);
        }
    }
    buckets
        .keys()
        .next_back()
        .copied()
        .map(decode_latency_bucket)
        .unwrap_or(0)
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observability::pricing::{ModelPrice, ModelPriceEntry};
    use crate::observability::usage_journal::{StoredPriceParts, StoredPriceSource};
    use crate::types::AuditEvent;
    use chrono::Utc;
    use uuid::Uuid;

    fn now_ts() -> String {
        Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
    }

    fn make_event(
        provider: &str,
        model: &str,
        tool_name: &str,
        action: &str,
        latency_ms: u64,
    ) -> AuditEvent {
        AuditEvent {
            allocation_id: None,
            allocation_displaced_flag_reason: None,
            allocation_observation_status: None,
            timestamp: now_ts(),
            event_id: Uuid::new_v4(),
            session_id: "test-session".to_string(),
            trace_id: None,
            provider: provider.to_string(),
            model: model.to_string(),
            tool_name: tool_name.to_string(),
            tool_args_redacted: serde_json::json!({}),
            heuristic_result: "none".to_string(),
            judge_result: None,
            chain_result: None,
            final_action: action.to_string(),
            risk_level: "low".to_string(),
            latency_ms,
            judge_reasoning: None,
            judge_concerns: None,
            judge_suggestions: None,
            wire_format: String::new(),
            upstream_provider_name: String::new(),
            upstream_provider_endpoint: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
            judge_provider_name: None,
            judge_model: None,
            judge_endpoint: None,
            judge_attempt_count: 0,
            self_consistency_attempt_count: 0,
            judge_latency_ms: None,
            judge_timeout_ms: None,
            judge_provider_count: None,
            decision_source: String::new(),
            judge_routing_reason: None,
            judge_skip_reason: None,
            ..Default::default()
        }
    }

    #[test]
    fn classify_action_handles_real_audit_values() {
        use ActionClass::*;
        assert_eq!(classify_action("Allow"), Allowed);
        assert_eq!(classify_action("Allow (low risk)"), Allowed);
        assert_eq!(classify_action("Deny (curl_pipe_bash)"), Denied);
        assert_eq!(classify_action("Ask"), Asked);
        // Legacy lowercase shapes still classify.
        assert_eq!(classify_action("allow"), Allowed);
        assert_eq!(classify_action("deny"), Denied);
        assert_eq!(classify_action("ask"), Asked);
        assert_eq!(classify_action("  ALLOW  "), Allowed);
        // Missing/garbage = error bucket (original intent preserved).
        assert_eq!(classify_action(""), Error);
        assert_eq!(classify_action("   "), Error);
        assert_eq!(classify_action("banana"), Error);
    }

    #[test]
    fn ingesting_capitalized_allow_no_longer_counts_as_error() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event(&make_event("prov", "model", "bash", "Allow", 10));
        store.ingest_audit_event(&make_event("prov", "model", "bash", "Deny (x)", 10));
        let overview = store.get_overview(60);
        assert_eq!(overview.total_calls, 2);
        assert_eq!(
            overview.error_rate, 0.0,
            "capitalized actions are NOT errors"
        );
        assert_eq!(overview.block_rate, 0.5);
    }

    #[test]
    fn overview_reports_the_mean_decision_latency() {
        let mut store = ObservabilityStore::new();
        assert_eq!(
            store.get_overview(60).avg_latency_ms,
            0.0,
            "no calls, no latency"
        );
        store.ingest_audit_event(&make_event("prov", "model", "bash", "Allow", 100));
        store.ingest_audit_event(&make_event("prov", "model", "bash", "Allow", 300));
        assert_eq!(store.get_overview(60).avg_latency_ms, 200.0);
    }

    #[test]
    fn ingest_single_event_produces_correct_counts() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "allow", 100));

        let overview = store.get_overview(1440);
        assert_eq!(overview.total_calls, 1);
        assert_eq!(overview.total_allowed, 1);
        assert_eq!(overview.total_denied, 0);
        assert_eq!(overview.block_rate, 0.0);
    }

    #[test]
    fn ingest_events_with_mixed_actions() {
        let mut store = ObservabilityStore::new();
        for _ in 0..6 {
            store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "allow", 10));
        }
        for _ in 0..3 {
            store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "deny", 10));
        }
        store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "ask", 10));

        let overview = store.get_overview(1440);
        assert_eq!(overview.total_calls, 10);
        assert_eq!(overview.total_allowed, 6);
        assert_eq!(overview.total_denied, 3);
        assert_eq!(overview.total_ask, 1);
        assert!((overview.block_rate - 0.3).abs() < 0.001);
        assert!((overview.ask_rate - 0.1).abs() < 0.001);
    }

    #[test]
    fn enforced_blocked_ask_counts_as_denied_not_asked() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "ask", 10));
        let mut refused = make_event("openai", "gpt-4", "bash", "Ask", 10);
        refused.enforced_outcome = Some(crate::types::EnforcedOutcome::BlockedApprovalsOff);
        store.ingest_audit_event(&refused);

        let overview = store.get_overview(1440);
        assert_eq!(overview.total_calls, 2);
        assert_eq!(overview.total_ask, 1);
        assert_eq!(overview.total_denied, 1);
        assert!((overview.ask_rate - 0.5).abs() < 1e-9);
        assert!((overview.block_rate - 0.5).abs() < 1e-9);
    }

    #[test]
    fn approval_lifecycle_rows_do_not_double_count_or_pollute_ask_rate() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "Ask", 10));
        store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "Allow", 10));
        store.ingest_audit_event(&make_event(
            "openai",
            "gpt-4",
            "bash",
            "Deny (rm_rf_root)",
            10,
        ));
        // Lifecycle rows emitted by ApprovalsAuditSink for the Ask call above
        // (and replayed from audit JSONL on restart) must not double-count or
        // turn into error_calls.
        for (action, source) in [
            ("approval_pending", "approvals"),
            ("approval_approved", "approvals"),
            ("approval_denied", "approvals"),
            ("approval_pending", ""),
            ("Approval_Expired", ""),
        ] {
            let mut row = make_event("openai", "gpt-4", "bash", action, 0);
            row.decision_source = source.to_string();
            store.ingest_audit_event(&row);
        }

        let overview = store.get_overview(1440);
        assert_eq!(overview.total_calls, 3);
        assert_eq!(overview.total_ask, 1);
        assert_eq!(overview.total_allowed, 1);
        assert_eq!(overview.total_denied, 1);
        assert_eq!(overview.total_errors, 0);
        assert!((overview.ask_rate - (1.0 / 3.0)).abs() < 1e-9);
        assert!((overview.block_rate - (1.0 / 3.0)).abs() < 1e-9);
        assert!((overview.allow_rate - (1.0 / 3.0)).abs() < 1e-9);
        assert_eq!(overview.error_rate, 0.0);
    }

    #[test]
    fn seeded_overview_rates_partition_total_calls_and_ignore_approval_lifecycle() {
        for seed in 1u64..=128 {
            let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut next_u64 = || {
                state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            };

            let mut store = ObservabilityStore::new();
            let count = (next_u64() % 25) as usize;
            let mut expected_allow = 0u64;
            let mut expected_deny = 0u64;
            let mut expected_ask = 0u64;
            let mut expected_err = 0u64;

            for _ in 0..count {
                match next_u64() % 7 {
                    0 => {
                        store.ingest_audit_event(&make_event("p", "m", "t", "Allow", 5));
                        expected_allow += 1;
                    }
                    1 => {
                        store.ingest_audit_event(&make_event("p", "m", "t", "Deny (rule)", 5));
                        expected_deny += 1;
                    }
                    2 => {
                        store.ingest_audit_event(&make_event("p", "m", "t", "Ask", 5));
                        expected_ask += 1;
                    }
                    3 => {
                        store.ingest_audit_event(&make_event(
                            "p",
                            "m",
                            "t",
                            "Ask: needs review",
                            5,
                        ));
                        expected_ask += 1;
                    }
                    4 => {
                        let mut refused = make_event("p", "m", "t", "Ask", 5);
                        refused.enforced_outcome =
                            Some(crate::types::EnforcedOutcome::BlockedApprovalsOff);
                        store.ingest_audit_event(&refused);
                        expected_deny += 1;
                    }
                    5 => {
                        store.ingest_audit_event(&make_event("p", "m", "t", "error", 5));
                        expected_err += 1;
                    }
                    _ => {
                        let mut lifecycle = make_event("p", "m", "t", "approval_pending", 0);
                        lifecycle.decision_source = "approvals".into();
                        store.ingest_audit_event(&lifecycle);
                    }
                }
            }

            let ov = store.get_overview(1440);
            let total = expected_allow + expected_deny + expected_ask + expected_err;
            assert_eq!(ov.total_calls, total, "seed={seed}");
            assert_eq!(ov.total_allowed, expected_allow, "seed={seed}");
            assert_eq!(ov.total_denied, expected_deny, "seed={seed}");
            assert_eq!(ov.total_ask, expected_ask, "seed={seed}");
            assert_eq!(ov.total_errors, expected_err, "seed={seed}");
            if total == 0 {
                assert_eq!(ov.ask_rate, 0.0, "seed={seed}");
                assert_eq!(ov.block_rate, 0.0, "seed={seed}");
            } else {
                assert!(
                    (ov.ask_rate - expected_ask as f64 / total as f64).abs() < 1e-12,
                    "seed={seed}"
                );
                let sum = ov.allow_rate + ov.block_rate + ov.ask_rate + ov.error_rate;
                assert!((sum - 1.0).abs() < 1e-12, "seed={seed} sum={sum}");
            }
        }
    }

    #[test]
    fn get_overview_returns_by_provider() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "allow", 10));
        store.ingest_audit_event(&make_event("anthropic", "claude", "bash", "deny", 10));

        let overview = store.get_overview(1440);
        assert_eq!(overview.by_provider.len(), 2);
        let openai_row = overview
            .by_provider
            .iter()
            .find(|r| r.provider == "openai")
            .unwrap();
        assert_eq!(openai_row.total_calls, 1);
        assert_eq!(openai_row.total_allowed, 1);
    }

    #[test]
    fn get_model_list_returns_grouped_counts() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "allow", 10));
        store.ingest_audit_event(&make_event("openai", "gpt-4", "read_file", "allow", 10));
        store.ingest_audit_event(&make_event("anthropic", "claude", "bash", "deny", 10));

        let models = store.get_model_list(1440);
        assert_eq!(models.len(), 2);
        let gpt4 = models.iter().find(|m| m.model == "gpt-4").unwrap();
        assert_eq!(gpt4.total_calls, 2);
    }

    /// review #6178 pin 5: a Codex hook patch's rows carry `hook:codex` in the
    /// provider and the model, and the client in `upstream_provider_name`, so
    /// every view is one Models row under the hook, never a second row keyed
    /// by the views' `openai_responses` wire provider (Coordinator #6014).
    #[test]
    fn hook_patch_rows_are_one_model_row_under_the_hook_entry_point() {
        let mut store = ObservabilityStore::new();
        for tool_name in ["apply_patch", "write_file", "edit"] {
            let mut event = make_event("hook:codex", "hook:codex", tool_name, "Allow", 5);
            event.wire_format = "hook".to_string();
            event.upstream_provider_name = "codex".to_string();
            store.ingest_audit_event(&event);
        }

        let models = store.get_model_list(1440);
        assert_eq!(models.len(), 1, "{models:?}");
        let row = &models[0];
        assert_eq!(
            (row.provider.as_str(), row.model.as_str()),
            ("codex", "hook:codex")
        );
        assert_eq!(row.upstream_model, "");
        assert_eq!((row.total_calls, row.total_allowed), (3, 3));
    }

    /// A call recorded without the binding that answered it (an older or
    /// replayed event) sits in the unnamed-binding row, never a row keyed by
    /// the parser's provider, and does not take the usage of a named binding
    /// (row 44b, review #5091).
    #[test]
    fn get_model_list_keeps_provider_dimension_for_token_usage() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event(&make_event("openai", "gpt-4o", "bash", "allow", 10));
        store.record_token_usage(TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: "mock-provider".to_string(),
            model: "gpt-4o".to_string(),
            prompt_tokens: 50,
            completion_tokens: 30,
            total_tokens: 80,
            recorded_at: now_minute(),
            ..Default::default()
        });

        let models = store.get_model_list(1440);
        assert_eq!(models.len(), 2);
        let mock_provider = models
            .iter()
            .find(|m| m.provider == "mock-provider" && m.model == "gpt-4o")
            .unwrap();
        assert_eq!(mock_provider.total_calls, 0);
        assert_eq!(mock_provider.total_tokens, 80);

        assert!(
            models.iter().all(|m| m.provider != "openai"),
            "no parser-provider row: {models:?}"
        );
        let unnamed = models
            .iter()
            .find(|m| m.provider.is_empty() && m.model == "gpt-4o")
            .unwrap();
        assert_eq!(unnamed.total_calls, 1);
        assert_eq!(unnamed.total_tokens, 0);
    }

    /// A proxied call as the pipeline records it: the parser's provider and
    /// the upstream model on the event, the binding, route and served model
    /// in their own fields.
    fn routed_event(binding: &str, route: &str, served: &str, action: &str) -> AuditEvent {
        let mut event = make_event("anthropic", served, "bash", action, 5);
        event.upstream_provider_name = binding.to_string();
        event.route_model = route.to_string();
        event.upstream_model = served.to_string();
        event
    }

    fn served_usage(binding: &str, route: &str, served: Option<&str>, tokens: u32) -> TokenUsage {
        TokenUsage {
            provider: binding.to_string(),
            model: route.to_string(),
            upstream_model: served.map(str::to_string),
            prompt_tokens: tokens,
            completion_tokens: tokens,
            total_tokens: tokens * 2,
            input_output_complete: Some(true),
            recorded_at: now_minute(),
            ..Default::default()
        }
    }

    fn per_1k(input: f64, output: f64) -> ModelPrice {
        ModelPrice {
            input_per_1k_tokens: input,
            output_per_1k_tokens: output,
            currency: "USD".to_string(),
            cache: None,
            tiers: Vec::new(),
        }
    }

    fn row<'a>(models: &'a [ModelVolumeRow], binding: &str, served: &str) -> &'a ModelVolumeRow {
        models
            .iter()
            .find(|m| m.provider == binding && m.upstream_model == served)
            .unwrap_or_else(|| panic!("no row {binding}/{served}: {models:?}"))
    }

    /// Row 44b: one route's calls, tokens and cost are one row, keyed by the
    /// binding, the canonical route and the served model, not split by the
    /// parser's provider ("anthropic") on the call side.
    #[test]
    fn one_route_is_one_model_row_with_calls_tokens_and_cost() {
        let mut store = ObservabilityStore::new();
        let canonical = Some("haiku");
        store.ingest_audit_event_with_canonical(
            &routed_event("haiku", "fast", "claude-haiku-5-5", "allow"),
            canonical,
        );
        store.ingest_audit_event_with_canonical(
            &routed_event("haiku", "fast", "claude-haiku-5-5", "Deny (rule)"),
            canonical,
        );
        store.record_token_usage(served_usage(
            "haiku",
            "haiku",
            Some("claude-haiku-5-5"),
            1000,
        ));

        let models = store.get_model_list(1440);
        assert_eq!(models.len(), 1, "{models:?}");
        let haiku = &models[0];
        assert_eq!(
            (haiku.provider.as_str(), haiku.model.as_str()),
            ("haiku", "haiku")
        );
        assert_eq!(haiku.upstream_model, "claude-haiku-5-5");
        assert_eq!((haiku.total_calls, haiku.total_denied), (2, 1));
        assert_eq!(haiku.total_tokens, 2000);
        assert!((haiku.block_rate - 0.5).abs() < 1e-9);

        let catalog = CatalogPrices {
            by_binding_model: HashMap::from([(
                ("haiku".to_string(), "claude-haiku-5-5".to_string()),
                per_1k(0.0001, 0.0005),
            )]),
            ..Default::default()
        };
        let priced = store.get_model_list_with_costs(1440, &empty_table(), &catalog);
        assert_eq!(priced.len(), 1);
        let cost = priced[0].1.as_ref().expect("the row's records are priced");
        assert_eq!((cost.captured_count, cost.priced_count), (1, 1));
        assert!((cost.total_cost - 0.0006).abs() < 1e-9, "{cost:?}");
    }

    fn empty_table() -> PricingTable {
        PricingTable {
            default_unknown_model_price: None,
            models: Vec::new(),
        }
    }

    /// Two bindings on one route are two rows; a binding whose model changed
    /// is two rows, each priced at the model that served it.
    #[test]
    fn rows_split_by_binding_and_by_served_model() {
        let mut store = ObservabilityStore::new();
        let canonical = Some("fast");
        for (binding, served) in [
            ("haiku", "claude-haiku-5-5"),
            ("haiku", "claude-opus-5-5"),
            ("backup", "claude-haiku-5-5"),
        ] {
            store.ingest_audit_event_with_canonical(
                &routed_event(binding, "fast", served, "allow"),
                canonical,
            );
            store.record_token_usage(served_usage(binding, "fast", Some(served), 1000));
        }
        let catalog = CatalogPrices {
            by_binding_model: HashMap::from([
                (
                    ("haiku".to_string(), "claude-haiku-5-5".to_string()),
                    per_1k(0.0001, 0.0005),
                ),
                (
                    ("haiku".to_string(), "claude-opus-5-5".to_string()),
                    per_1k(0.004, 0.02),
                ),
                (
                    ("backup".to_string(), "claude-haiku-5-5".to_string()),
                    per_1k(0.0001, 0.0005),
                ),
            ]),
            ..Default::default()
        };
        let priced = store.get_model_list_with_costs(1440, &empty_table(), &catalog);
        assert_eq!(priced.len(), 3, "{priced:?}");
        let models: Vec<ModelVolumeRow> = priced.iter().map(|(m, _)| m.clone()).collect();
        for (binding, served) in [
            ("haiku", "claude-haiku-5-5"),
            ("haiku", "claude-opus-5-5"),
            ("backup", "claude-haiku-5-5"),
        ] {
            let found = row(&models, binding, served);
            assert_eq!((found.total_calls, found.total_tokens), (1, 2000));
        }
        let cost_of = |binding: &str, served: &str| {
            priced
                .iter()
                .find(|(m, _)| m.provider == binding && m.upstream_model == served)
                .and_then(|(_, cost)| cost.as_ref())
                .map(|cost| cost.total_cost)
        };
        assert!((cost_of("haiku", "claude-haiku-5-5").unwrap() - 0.0006).abs() < 1e-9);
        assert!((cost_of("haiku", "claude-opus-5-5").unwrap() - 0.024).abs() < 1e-9);
    }

    /// Hook clients and ModelWarden's own events name no binding: they keep
    /// rows of their own, by the event's provider.
    #[test]
    fn hook_and_modelwarden_events_keep_their_own_rows() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event(&make_event("hook:vibe", "devstral", "bash", "allow", 1));
        store.ingest_audit_event(&make_event("modelwarden", "haiku", "bash", "Deny (x)", 1));
        store.ingest_audit_event_with_canonical(
            &routed_event("haiku", "haiku", "claude-haiku-5-5", "allow"),
            Some("haiku"),
        );
        let models = store.get_model_list(1440);
        assert_eq!(models.len(), 3, "{models:?}");
        assert_eq!(row(&models, "hook:vibe", "").model, "devstral");
        assert_eq!(row(&models, "modelwarden", "").total_denied, 1);
        assert_eq!(row(&models, "haiku", "claude-haiku-5-5").total_calls, 1);
    }

    /// Records that do not name the served model join the one row of their
    /// binding and route that does; with two candidates they keep their own
    /// row, never split across both.
    #[test]
    fn legacy_records_join_a_single_matching_row_only() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event_with_canonical(
            &routed_event("haiku", "fast", "claude-haiku-5-5", "allow"),
            Some("fast"),
        );
        store.record_token_usage(served_usage("haiku", "fast", None, 500));
        let catalog = CatalogPrices {
            by_provider: HashMap::from([("haiku".to_string(), per_1k(0.0001, 0.0005))]),
            ..Default::default()
        };
        let priced = store.get_model_list_with_costs(1440, &empty_table(), &catalog);
        assert_eq!(priced.len(), 1, "{priced:?}");
        assert_eq!(priced[0].0.upstream_model, "claude-haiku-5-5");
        assert_eq!(
            (priced[0].0.total_calls, priced[0].0.total_tokens),
            (1, 1000)
        );
        assert_eq!(priced[0].0.legacy_merged_count, 1);
        let cost = priced[0].1.as_ref().unwrap();
        assert_eq!(cost.model_estimated_count, 1);

        // A second served model on the same binding and route: the legacy
        // record no longer has a single home and keeps its own row.
        store.ingest_audit_event_with_canonical(
            &routed_event("haiku", "fast", "claude-opus-5-5", "allow"),
            Some("fast"),
        );
        let models = store.get_model_list(1440);
        assert_eq!(models.len(), 3, "{models:?}");
        assert_eq!(row(&models, "haiku", "").total_tokens, 1000);
        assert_eq!(row(&models, "haiku", "claude-haiku-5-5").total_tokens, 0);
        assert_eq!(row(&models, "haiku", "claude-opus-5-5").total_tokens, 0);
    }

    /// The calls unit (Coordinator #5114): a call is one tool call ModelWarden
    /// evaluated, not a request. A plain-text answer adds its tokens and no
    /// call; a response with two tool calls adds two calls and one usage
    /// record, so neither side is counted twice.
    #[test]
    fn calls_count_evaluated_tool_calls_not_requests() {
        let mut store = ObservabilityStore::new();
        store.record_token_usage(served_usage(
            "haiku",
            "haiku",
            Some("claude-haiku-5-5"),
            100,
        ));
        for _ in 0..2 {
            store.ingest_audit_event_with_canonical(
                &routed_event("haiku", "haiku", "claude-haiku-5-5", "allow"),
                Some("haiku"),
            );
        }
        store.record_token_usage(served_usage(
            "haiku",
            "haiku",
            Some("claude-haiku-5-5"),
            300,
        ));
        let models = store.get_model_list(1440);
        assert_eq!(models.len(), 1, "{models:?}");
        assert_eq!(models[0].total_calls, 2);
        assert_eq!(models[0].total_tokens, 800);
    }

    /// A judge's usage (F4) never mixes into a client route's row, even with
    /// the same binding, route and served model.
    #[test]
    fn judge_usage_stays_out_of_model_rows() {
        let mut store = ObservabilityStore::new();
        store.record_token_usage(served_usage(
            "haiku",
            "haiku",
            Some("claude-haiku-5-5"),
            100,
        ));
        let mut judge = served_usage("haiku", "haiku", Some("claude-haiku-5-5"), 5_000);
        judge.purpose = UsagePurpose::Judge;
        store.record_token_usage(judge);
        let models = store.get_model_list(1440);
        assert_eq!(models.len(), 1, "{models:?}");
        assert_eq!(models[0].total_tokens, 200);
    }

    /// A refusal ModelWarden made before any upstream answered names no
    /// served model even if the event carries one; a refusal of an answer
    /// (output leakage) counts as denied on the binding that answered.
    #[test]
    fn a_refusal_without_an_upstream_names_no_served_model() {
        let mut store = ObservabilityStore::new();
        let mut early = make_event("modelwarden", "haiku", "bash", "Deny (dlp)", 1);
        early.upstream_model = "claude-haiku-5-5".to_string();
        store.ingest_audit_event(&early);
        let mut leak = routed_event("haiku", "haiku", "claude-haiku-5-5", "Deny (leak)");
        leak.provider = "modelwarden".to_string();
        store.ingest_audit_event_with_canonical(&leak, Some("haiku"));
        let models = store.get_model_list(1440);
        assert_eq!(models.len(), 2, "{models:?}");
        assert_eq!(row(&models, "modelwarden", "").total_denied, 1);
        assert_eq!(row(&models, "haiku", "claude-haiku-5-5").total_denied, 1);
    }

    /// The route is the resolver's canonical key, not the alias the client
    /// asked for; a replayed event without one keeps the asked route.
    #[test]
    fn the_route_is_canonical_when_the_resolver_knows_it() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event_with_canonical(
            &routed_event("haiku", "explore", "claude-haiku-5-5", "allow"),
            Some("surveyor"),
        );
        store.ingest_audit_event(&routed_event(
            "haiku",
            "explore",
            "claude-opus-5-5",
            "allow",
        ));
        let models = store.get_model_list(1440);
        assert_eq!(row(&models, "haiku", "claude-haiku-5-5").model, "surveyor");
        assert_eq!(row(&models, "haiku", "claude-opus-5-5").model, "explore");
    }

    /// Row 44b (Coordinator #5162): a stored row with its admitted canonical
    /// route replays onto that route; an older row without one keeps its raw
    /// route as its own row. The replay path reads no config, so an alias
    /// remapped since cannot move history.
    #[test]
    fn replay_uses_the_stored_canonical_route_and_never_remaps_old_rows() {
        let mut store = ObservabilityStore::new();
        let mut stamped = routed_event("haiku", "explore", "claude-haiku-5-5", "allow");
        stamped.route_canonical = "surveyor".to_string();
        store.ingest_audit_event(&stamped);
        store.ingest_audit_event(&routed_event(
            "haiku",
            "explore",
            "claude-haiku-5-5",
            "allow",
        ));
        let models = store.get_model_list(1440);
        assert_eq!(models.len(), 2, "{models:?}");
        assert!(
            models
                .iter()
                .any(|m| m.model == "surveyor" && m.total_calls == 1)
        );
        assert!(
            models
                .iter()
                .any(|m| m.model == "explore" && m.total_calls == 1)
        );
    }

    /// The legacy join is decided per query window (review #5091): a window
    /// holding one served model merges the legacy record into it; a window
    /// holding two keeps it apart.
    #[test]
    fn the_legacy_join_is_decided_per_window() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event_with_canonical(
            &routed_event("haiku", "fast", "claude-haiku-5-5", "allow"),
            Some("fast"),
        );
        let mut older = routed_event("haiku", "fast", "claude-opus-5-5", "allow");
        older.timestamp = (Utc::now() - chrono::Duration::hours(3))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        store.ingest_audit_event_with_canonical(&older, Some("fast"));
        store.record_token_usage(served_usage("haiku", "fast", None, 500));

        let last_hour = store.get_model_list(60);
        assert_eq!(last_hour.len(), 1, "{last_hour:?}");
        assert_eq!(
            row(&last_hour, "haiku", "claude-haiku-5-5").total_tokens,
            1000
        );
        assert_eq!(
            row(&last_hour, "haiku", "claude-haiku-5-5").legacy_merged_count,
            1
        );

        let last_day = store.get_model_list(1440);
        assert_eq!(last_day.len(), 3, "{last_day:?}");
        assert_eq!(row(&last_day, "haiku", "").total_tokens, 1000);
    }

    /// A response-path event that lost its upstream name never opens a row
    /// keyed by the parser's provider beside the binding's row.
    #[test]
    fn a_response_event_without_its_binding_is_not_a_parser_provider_row() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event_with_canonical(
            &routed_event("haiku", "haiku", "claude-haiku-5-5", "allow"),
            Some("haiku"),
        );
        let mut lost = routed_event("", "haiku", "claude-haiku-5-5", "allow");
        lost.upstream_provider_name.clear();
        store.ingest_audit_event_with_canonical(&lost, Some("haiku"));
        let models = store.get_model_list(1440);
        assert!(
            models.iter().all(|m| m.provider != "anthropic"),
            "{models:?}"
        );
        assert_eq!(row(&models, "", "claude-haiku-5-5").total_calls, 1);
        assert_eq!(row(&models, "haiku", "claude-haiku-5-5").total_calls, 1);
    }

    #[test]
    fn get_tool_list_returns_latency_percentiles() {
        let mut store = ObservabilityStore::new();
        for i in 0..100 {
            store.ingest_audit_event(&make_event(
                "openai",
                "gpt-4",
                "bash",
                "allow",
                (i * 10) as u64,
            ));
        }

        let tools = store.get_tool_list(1440);
        assert_eq!(tools.len(), 1);
        let bash_tool = &tools[0];
        assert_eq!(bash_tool.total_calls, 100);
        assert!(bash_tool.latency.mean_ms > 0);
        assert!(bash_tool.latency.max_ms > bash_tool.latency.min_ms);
    }

    #[test]
    fn get_drilldown_returns_time_buckets() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "allow", 10));
        store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "allow", 10));
        store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "allow", 10));

        let drilldown = store.get_drilldown("tool", "bash", 1440);
        assert!(!drilldown.is_empty());
    }

    #[test]
    fn get_overview_window_filter() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "allow", 10));

        let overview = store.get_overview(0);
        assert_eq!(overview.total_calls, 0);
    }

    #[test]
    fn minute_windows_include_older_events_tokens_latency_and_costs() {
        let now = now_minute();
        let mut store = ObservabilityStore::new();
        for (age, latency) in [(180, 20), (600, 80)] {
            let mut event = make_event("openai", "gpt-4o", "bash", "allow", latency);
            event.timestamp = chrono::DateTime::from_timestamp(now - age, 0)
                .unwrap()
                .to_rfc3339();
            store.ingest_audit_event(&event);
            store.record_token_usage(TokenUsage {
                upstream_model: None,
                purpose: Default::default(),
                provider: "openai".into(),
                model: "gpt-4o".into(),
                prompt_tokens: 1000,
                total_tokens: 1000,
                recorded_at: now - age,
                ..Default::default()
            });
        }
        let overview = store.get_overview(5);
        assert_eq!(overview.total_calls, 1);
        assert_eq!(overview.window_end - overview.window_start, 300);
        assert_eq!(store.get_overview(15).total_calls, 2);
        assert_eq!(store.get_model_list(5)[0].total_calls, 1);
        assert_eq!(store.get_tool_list(5)[0].total_calls, 1);
        assert_eq!(store.get_tool_latency("bash", 5).unwrap().max_ms, 20);
        assert_eq!(store.get_token_usage_by_model(5)[0].total_tokens, 1000);
        assert_eq!(store.get_cost_records(5, &cost_test_pricing()).len(), 1);
        assert_eq!(store.get_cost_records(15, &cost_test_pricing()).len(), 2);
        assert_eq!(store.get_overview(u64::MAX).total_calls, 2);
    }

    #[test]
    fn bucket_ttl_uses_minutes_and_keeps_recent_history() {
        let now = now_minute();
        let mut store = ObservabilityStore::new_with_config(100, 100, 100, 10);
        for age in [180, 1200] {
            let mut event = make_event("fixture", "model", "bash", "allow", 10);
            event.timestamp = chrono::DateTime::from_timestamp(now - age, 0)
                .unwrap()
                .to_rfc3339();
            store.ingest_audit_event(&event);
        }
        assert_eq!(store.get_overview(30).total_calls, 1);
    }

    #[test]
    fn prune_removes_old_buckets() {
        let mut store = ObservabilityStore::new_with_config(100, 100, 100, 0);
        store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "allow", 10));

        let overview = store.get_overview(1440);
        assert_eq!(overview.total_calls, 0);
    }

    #[test]
    fn prune_latency_caps_at_max() {
        let mut store = ObservabilityStore::new_with_config(12, 100, 5, 43200);
        for i in 0..11000 {
            store.ingest_audit_event(&make_event(
                "openai",
                "gpt-4",
                "bash",
                "allow",
                (i % 100) as u64,
            ));
        }

        let sketches = store.latency_samples.get("bash").unwrap();
        assert!(sketches.len() <= 12);
        let summary = store.get_tool_latency("bash", 5).unwrap();
        assert_eq!(summary.sample_count, 11_000);

        for i in 0..50 {
            store.ingest_audit_event(&make_event(
                "openai",
                "gpt-4",
                &format!("dynamic-tool-{i}"),
                "allow",
                10,
            ));
        }
        assert!(store.latency_samples.len() <= 5);
        assert!(store.latency_samples.contains_key("_other"));
    }

    #[test]
    fn dimension_key_cap() {
        let mut store = ObservabilityStore::new_with_config(100, 100, 5, 43200);
        for i in 0..10 {
            store.ingest_audit_event(&make_event(
                &format!("provider-{i}"),
                "gpt-4",
                "bash",
                "allow",
                10,
            ));
        }

        assert!(store.metrics.len() <= 5 + 5);
    }

    #[test]
    fn empty_store_returns_zeros() {
        let store = ObservabilityStore::new();
        let overview = store.get_overview(1440);
        assert_eq!(overview.total_calls, 0);
        assert_eq!(overview.block_rate, 0.0);
    }

    #[test]
    fn record_token_usage_and_query() {
        let mut store = ObservabilityStore::new();
        store.record_token_usage(TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: "openai".to_string(),
            model: "gpt-4".to_string(),
            prompt_tokens: 10,
            completion_tokens: 5,
            total_tokens: 15,
            recorded_at: now_minute(),
            ..Default::default()
        });
        store.record_token_usage(TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: "openai".to_string(),
            model: "gpt-4".to_string(),
            prompt_tokens: 20,
            completion_tokens: 10,
            total_tokens: 30,
            recorded_at: now_minute(),
            ..Default::default()
        });

        let by_model = store.get_token_usage_by_model(1440);
        assert!(!by_model.is_empty());
        let gpt4 = by_model.iter().find(|m| m.model == "gpt-4").unwrap();
        assert_eq!(gpt4.prompt_tokens, 30);
        assert_eq!(gpt4.completion_tokens, 15);
        assert_eq!(gpt4.total_tokens, 45);
    }

    /// Cache tokens reach the cost rows: priced beside the prompt on a binding
    /// Anthropic serves (at its documented multiples, an estimate while the
    /// record names no upstream model of its own), at the input rate
    /// elsewhere (an estimate), and left unpriced (and counted as such) for a
    /// record that does not say how they were counted or that reports more
    /// than any context holds.
    #[test]
    fn cost_rows_price_cache_tokens_and_count_estimates_and_unpriced_ones() {
        let mut store = ObservabilityStore::new();
        let usage = |provider: &str, in_prompt: Option<bool>, read: u32| TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: provider.to_string(),
            model: "route-model".to_string(),
            prompt_tokens: 100,
            completion_tokens: 10,
            total_tokens: 110,
            cache_creation_input_tokens: 1000,
            cache_creation_1h_input_tokens: 400,
            cache_read_input_tokens: read,
            cache_tokens_in_prompt: in_prompt,
            recorded_at: now_minute(),
            ..Default::default()
        };
        store.record_token_usage(usage("claude", Some(false), 2000));
        store.record_token_usage(usage("claude", None, 2000));
        store.record_token_usage(usage("claude", Some(false), u32::MAX));
        store.record_token_usage(usage("gateway", Some(false), 2000));
        let price = ModelPrice {
            input_per_1k_tokens: 1.0,
            output_per_1k_tokens: 2.0,
            currency: "USD".to_string(),
            cache: None,
            tiers: Vec::new(),
        };
        let catalog = CatalogPrices {
            by_provider: std::collections::HashMap::from([
                ("claude".to_string(), price.clone()),
                ("gateway".to_string(), price),
            ]),
            anthropic_bindings: std::collections::HashMap::from([(
                "claude".to_string(),
                Some("claude-haiku-5-5".to_string()),
            )]),
            by_binding_model: Default::default(),
            long_prompt_unpriced: Default::default(),
        };
        let table = PricingTable {
            default_unknown_model_price: None,
            models: vec![],
        };
        let trends = store.get_cost_trends_with_catalog(1440, &table, &catalog);
        assert_eq!(trends.priced_count, 4);
        assert_eq!(
            trends.cache_unpriced_count, 2,
            "the legacy and the absurd record"
        );
        assert_eq!(
            trends.cache_estimated_count, 2,
            "the gateway record, and the claude record without its own upstream model"
        );
        let rows: Vec<_> = trends
            .trends
            .iter()
            .flat_map(|day| day.by_model.iter())
            .collect();
        let row = |provider: &str| *rows.iter().find(|row| row.provider == provider).unwrap();
        let claude = row("claude");
        // One priced cache (600 x 1.25 + 400 x 2 + 2000 x 0.1, per 1k of 1.0)
        // and three prompt+completion costs of 0.1 + 0.02.
        assert_eq!(claude.cache_cost, 1.75);
        assert_eq!(claude.total_cost, round_cost(1.75 + 3.0 * 0.12));
        assert_eq!(claude.cache_unpriced_count, 2);
        assert_eq!(claude.cache_estimated_count, 1);
        let gateway = row("gateway");
        assert_eq!(gateway.cache_cost, 3.0);
        assert_eq!(gateway.cache_estimated_count, 1);
    }

    /// Row 44: a record is priced at the model it was sent to, not at the
    /// binding's current model. A record from before that capture uses the
    /// binding's current model and is counted as an estimate; a record whose
    /// own model has no catalog price stays unpriced instead of borrowing
    /// another model's price; a configured price ignores the model.
    #[test]
    fn a_record_is_priced_at_the_model_it_was_sent_to() {
        use crate::observability::pricing::{ModelPrice, ModelPriceEntry};
        let mut store = ObservabilityStore::new();
        let usage = |provider: &str, upstream: Option<&str>| TokenUsage {
            provider: provider.to_string(),
            model: "fast".to_string(),
            upstream_model: upstream.map(str::to_string),
            prompt_tokens: 1000,
            completion_tokens: 1000,
            total_tokens: 2000,
            input_output_complete: Some(true),
            recorded_at: now_minute(),
            ..Default::default()
        };
        // The binding `haiku` served Haiku, then was edited to serve Opus.
        store.record_token_usage(usage("haiku", Some("claude-haiku-5-5")));
        store.record_token_usage(usage("haiku", Some("claude-opus-5-5")));
        store.record_token_usage(usage("haiku", None));
        store.record_token_usage(usage("haiku", Some("unlisted-model")));
        store.record_token_usage(usage("configured", Some("anything")));
        let price = |input: f64, output: f64| ModelPrice {
            input_per_1k_tokens: input,
            output_per_1k_tokens: output,
            currency: "USD".to_string(),
            cache: None,
            tiers: Vec::new(),
        };
        let catalog = CatalogPrices {
            by_provider: HashMap::from([("haiku".to_string(), price(4.0, 20.0))]),
            anthropic_bindings: Default::default(),
            by_binding_model: HashMap::from([
                (
                    ("haiku".to_string(), "claude-haiku-5-5".to_string()),
                    price(0.1, 0.5),
                ),
                (
                    ("haiku".to_string(), "claude-opus-5-5".to_string()),
                    price(4.0, 20.0),
                ),
            ]),
            long_prompt_unpriced: Default::default(),
        };
        let table = PricingTable {
            default_unknown_model_price: None,
            models: vec![ModelPriceEntry {
                provider: "configured".to_string(),
                model: "fast".to_string(),
                effective_from: None,
                price: price(1.0, 1.0),
            }],
        };
        assert_eq!(
            store.usage_binding_models(1440),
            HashSet::from([
                ("haiku".to_string(), "claude-haiku-5-5".to_string()),
                ("haiku".to_string(), "claude-opus-5-5".to_string()),
                ("haiku".to_string(), "unlisted-model".to_string()),
                ("configured".to_string(), "anything".to_string()),
            ])
        );
        let records = store.get_cost_records_with_catalog(1440, &table, &catalog);
        let seen: Vec<_> = records
            .iter()
            .map(|record| {
                (
                    record.total_cost,
                    record.unpriced,
                    record.model_estimated,
                    record.price_source,
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (0.6, false, false, Some(PriceSource::Catalog)),
                (24.0, false, false, Some(PriceSource::Catalog)),
                (24.0, false, true, Some(PriceSource::Catalog)),
                (0.0, true, false, None),
                (2.0, false, false, Some(PriceSource::Configured)),
            ]
        );
        let trends = store.get_cost_trends_with_catalog(1440, &table, &catalog);
        assert_eq!(trends.model_estimated_count, 1);
        let haiku = trends
            .trends
            .iter()
            .flat_map(|day| day.by_model.iter())
            .find(|row| row.provider == "haiku")
            .unwrap();
        assert_eq!(haiku.model_estimated_count, 1);
    }

    /// Records from before row 44 load as requests without a model, and a
    /// request record serializes exactly as before; a judge record keeps both.
    #[test]
    fn usage_records_from_before_row_44_load_as_requests_without_a_model() {
        let old: TokenUsage = serde_json::from_str(
            r#"{"provider":"p","model":"m","prompt_tokens":1,"completion_tokens":1,
                "total_tokens":2,"cache_creation_input_tokens":0,
                "cache_read_input_tokens":0,"recorded_at":1}"#,
        )
        .expect("an old record loads");
        assert_eq!(old.upstream_model, None);
        assert_eq!(old.purpose, UsagePurpose::Request);
        let json = serde_json::to_value(&old).unwrap();
        assert!(json.get("purpose").is_none() && json.get("upstream_model").is_none());
        let judge = TokenUsage {
            purpose: UsagePurpose::Judge,
            upstream_model: Some("gemini-3.8-flash".to_string()),
            ..old
        };
        let json = serde_json::to_value(&judge).unwrap();
        assert_eq!(
            (json["purpose"].as_str(), json["upstream_model"].as_str()),
            (Some("judge"), Some("gemini-3.8-flash"))
        );
        let back: TokenUsage = serde_json::from_value(json).unwrap();
        assert_eq!(back.purpose, UsagePurpose::Judge);
    }

    /// I042: catalog prices fill unpriced usage; configured prices keep their
    /// source; the totals count catalog-priced records as priced.
    #[test]
    fn cost_trends_fill_unpriced_usage_from_the_catalog() {
        let mut store = ObservabilityStore::new();
        for provider in ["configured-binding", "catalog-binding", "unknown-binding"] {
            store.record_token_usage(TokenUsage {
                upstream_model: None,
                purpose: Default::default(),
                provider: provider.to_string(),
                model: "route-model".to_string(),
                prompt_tokens: 1000,
                completion_tokens: 1000,
                total_tokens: 2000,
                recorded_at: now_minute(),
                ..Default::default()
            });
        }
        // Incomplete usage is never priced, catalog or not.
        store.record_token_usage(TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: "catalog-binding".to_string(),
            model: "route-model".to_string(),
            prompt_tokens: 1000,
            total_tokens: 1000,
            recorded_at: now_minute(),
            input_output_complete: Some(false),
            ..Default::default()
        });
        let table = PricingTable {
            default_unknown_model_price: None,
            models: vec![ModelPriceEntry {
                provider: "configured-binding".to_string(),
                model: "*".to_string(),
                effective_from: None,
                price: ModelPrice {
                    input_per_1k_tokens: 0.002,
                    output_per_1k_tokens: 0.004,
                    currency: "EUR".to_string(),
                    cache: None,
                    tiers: Vec::new(),
                },
            }],
        };
        let catalog = CatalogPrices {
            by_provider: std::collections::HashMap::from([(
                "catalog-binding".to_string(),
                ModelPrice {
                    input_per_1k_tokens: 0.001,
                    output_per_1k_tokens: 0.003,
                    currency: "USD".to_string(),
                    cache: None,
                    tiers: Vec::new(),
                },
            )]),
            anthropic_bindings: Default::default(),
            by_binding_model: Default::default(),
            long_prompt_unpriced: Default::default(),
        };
        let trends = store.get_cost_trends_with_catalog(1440, &table, &catalog);
        assert_eq!(trends.captured_count, 4);
        assert_eq!(trends.priced_count, 2);
        assert_eq!(trends.unpriced_count, 1);
        assert_eq!(trends.incomplete_usage_count, 1);
        assert_eq!(trends.catalog_priced_count, 1);
        let rows: Vec<_> = trends
            .trends
            .iter()
            .flat_map(|day| day.by_model.iter())
            .collect();
        let source = |provider: &str| {
            rows.iter()
                .find(|row| row.provider == provider)
                .unwrap()
                .price_source
        };
        assert_eq!(source("configured-binding"), Some(PriceSource::Configured));
        assert_eq!(source("catalog-binding"), Some(PriceSource::Catalog));
        assert_eq!(source("unknown-binding"), None);
        let catalog_row = rows
            .iter()
            .find(|row| row.provider == "catalog-binding")
            .unwrap();
        assert_eq!(catalog_row.currency.as_deref(), Some("USD"));
        assert_eq!(catalog_row.total_cost, round_cost(0.001 + 0.003));
        assert_eq!(
            (catalog_row.captured_count, catalog_row.priced_count),
            (2, 1)
        );
        // Without the catalog the same usage stays unpriced.
        let plain = store.get_cost_trends(1440, &table);
        assert_eq!(plain.unpriced_count, 3);
        assert_eq!(plain.catalog_priced_count, 0);
        let json = serde_json::to_value(&trends).unwrap();
        assert!(json.to_string().contains("\"price_source\":\"catalog\""));
    }

    #[test]
    fn ingest_event_with_empty_provider_model() {
        let mut store = ObservabilityStore::new();
        let event = AuditEvent {
            allocation_id: None,
            allocation_displaced_flag_reason: None,
            allocation_observation_status: None,
            timestamp: now_ts(),
            event_id: Uuid::new_v4(),
            session_id: "test".to_string(),
            trace_id: None,
            provider: String::new(),
            model: String::new(),
            tool_name: "bash".to_string(),
            tool_args_redacted: serde_json::json!({}),
            heuristic_result: "none".to_string(),
            judge_result: None,
            chain_result: None,
            final_action: "allow".to_string(),
            risk_level: "low".to_string(),
            latency_ms: 0,
            judge_reasoning: None,
            judge_concerns: None,
            judge_suggestions: None,
            wire_format: String::new(),
            upstream_provider_name: String::new(),
            upstream_provider_endpoint: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
            judge_provider_name: None,
            judge_model: None,
            judge_endpoint: None,
            judge_attempt_count: 0,
            self_consistency_attempt_count: 0,
            judge_latency_ms: None,
            judge_timeout_ms: None,
            judge_provider_count: None,
            decision_source: String::new(),
            judge_routing_reason: None,
            judge_skip_reason: None,
            ..Default::default()
        };
        store.ingest_audit_event(&event);
        let overview = store.get_overview(1440);
        assert_eq!(overview.total_calls, 1);
    }

    #[test]
    fn ingest_with_error_action_mapped_correctly() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event(&make_event("openai", "gpt-4", "bash", "error", 10));

        let overview = store.get_overview(1440);
        assert_eq!(overview.total_errors, 1);
        assert_eq!(overview.total_allowed, 0);
        assert_eq!(overview.total_denied, 0);
    }

    #[test]
    fn get_tool_latency_percentiles_accuracy() {
        let mut store = ObservabilityStore::new();
        for i in 0..100 {
            store.ingest_audit_event(&make_event(
                "openai",
                "gpt-4",
                "bash",
                "allow",
                (i + 1) as u64,
            ));
        }

        let latency = store.get_tool_latency("bash", 1440).unwrap();
        assert_eq!(latency.sample_count, 100);
        assert_eq!(latency.min_ms, 1);
        assert_eq!(latency.max_ms, 100);
        assert!(latency.p50_ms >= 49 && latency.p50_ms <= 51);
        assert!(latency.p95_ms >= 94 && latency.p95_ms <= 96);
        assert!(latency.p99_ms >= 98 && latency.p99_ms <= 100);
    }

    // --- Cost computation tests ---

    fn cost_test_pricing() -> PricingTable {
        PricingTable {
            default_unknown_model_price: Some(ModelPrice {
                input_per_1k_tokens: 0.01,
                output_per_1k_tokens: 0.03,
                currency: "USD".to_string(),
                cache: None,
                tiers: Vec::new(),
            }),
            models: vec![
                ModelPriceEntry {
                    provider: "openai".to_string(),
                    model: "gpt-4o".to_string(),
                    effective_from: None,
                    price: ModelPrice {
                        input_per_1k_tokens: 0.0025,
                        output_per_1k_tokens: 0.01,
                        currency: "USD".to_string(),
                        cache: None,
                        tiers: Vec::new(),
                    },
                },
                ModelPriceEntry {
                    provider: "openai".to_string(),
                    model: "gpt-4o-mini".to_string(),
                    effective_from: None,
                    price: ModelPrice {
                        input_per_1k_tokens: 0.00015,
                        output_per_1k_tokens: 0.0006,
                        currency: "USD".to_string(),
                        cache: None,
                        tiers: Vec::new(),
                    },
                },
                ModelPriceEntry {
                    provider: "anthropic".to_string(),
                    model: "claude-sonnet-4".to_string(),
                    effective_from: None,
                    price: ModelPrice {
                        input_per_1k_tokens: 0.003,
                        output_per_1k_tokens: 0.015,
                        currency: "USD".to_string(),
                        cache: None,
                        tiers: Vec::new(),
                    },
                },
            ],
        }
    }

    #[test]
    fn get_cost_by_model_known_tokens() {
        let mut store = ObservabilityStore::new();
        let now = now_minute();
        let pricing = cost_test_pricing();

        store.record_token_usage(TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: "openai".to_string(),
            model: "gpt-4o".to_string(),
            prompt_tokens: 5000,
            completion_tokens: 1000,
            total_tokens: 6000,
            recorded_at: now,
            ..Default::default()
        });
        store.record_token_usage(TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: "openai".to_string(),
            model: "gpt-4o-mini".to_string(),
            prompt_tokens: 10000,
            completion_tokens: 2000,
            total_tokens: 12000,
            recorded_at: now,
            ..Default::default()
        });
        store.record_token_usage(TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: "anthropic".to_string(),
            model: "claude-sonnet-4".to_string(),
            prompt_tokens: 3000,
            completion_tokens: 500,
            total_tokens: 3500,
            recorded_at: now,
            ..Default::default()
        });

        let cost_rows = store.get_cost_by_model(1440, &pricing);
        assert_eq!(cost_rows.len(), 3);

        let gpt4o = cost_rows.iter().find(|r| r.model == "gpt-4o").unwrap();
        assert!((gpt4o.prompt_cost - 0.0125).abs() < 1e-10);
        assert!((gpt4o.completion_cost - 0.01).abs() < 1e-10);
        assert!((gpt4o.total_cost - 0.0225).abs() < 1e-10);

        let gpt4omini = cost_rows.iter().find(|r| r.model == "gpt-4o-mini").unwrap();
        assert!((gpt4omini.prompt_cost - 0.0015).abs() < 1e-10);
        assert!((gpt4omini.completion_cost - 0.0012).abs() < 1e-10);
        assert!((gpt4omini.total_cost - 0.0027).abs() < 1e-10);

        let claude = cost_rows
            .iter()
            .find(|r| r.model == "claude-sonnet-4")
            .unwrap();
        assert!((claude.prompt_cost - 0.009).abs() < 1e-10);
        assert!((claude.completion_cost - 0.0075).abs() < 1e-10);
        assert!((claude.total_cost - 0.0165).abs() < 1e-10);
    }

    #[test]
    fn get_cost_records_known_tokens() {
        let mut store = ObservabilityStore::new();
        let now = now_minute();
        let pricing = cost_test_pricing();

        store.record_token_usage(TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: "openai".to_string(),
            model: "gpt-4o".to_string(),
            prompt_tokens: 5000,
            completion_tokens: 1000,
            total_tokens: 6000,
            recorded_at: now,
            ..Default::default()
        });

        let records = store.get_cost_records(1440, &pricing);
        assert_eq!(records.len(), 1);
        assert!((records[0].prompt_cost - 0.0125).abs() < 1e-10);
        assert!((records[0].completion_cost - 0.01).abs() < 1e-10);
        assert!((records[0].total_cost - 0.0225).abs() < 1e-10);
        assert_eq!(records[0].currency.as_deref(), Some("USD"));
        assert!(!records[0].incomplete_usage);
    }

    #[test]
    fn get_cost_trends_known_tokens() {
        let mut store = ObservabilityStore::new();
        let now = now_minute();
        let pricing = cost_test_pricing();

        store.record_token_usage(TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: "openai".to_string(),
            model: "gpt-4o".to_string(),
            prompt_tokens: 5000,
            completion_tokens: 1000,
            total_tokens: 6000,
            recorded_at: now,
            ..Default::default()
        });
        store.record_token_usage(TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: "openai".to_string(),
            model: "gpt-4o-mini".to_string(),
            prompt_tokens: 10000,
            completion_tokens: 2000,
            total_tokens: 12000,
            recorded_at: now,
            ..Default::default()
        });
        store.record_token_usage(TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: "anthropic".to_string(),
            model: "claude-sonnet-4".to_string(),
            prompt_tokens: 3000,
            completion_tokens: 500,
            total_tokens: 3500,
            recorded_at: now,
            ..Default::default()
        });

        let trends = store.get_cost_trends(1440, &pricing);
        assert!(!trends.trends.is_empty());
        let expected_total = 0.0225 + 0.0027 + 0.0165;
        assert!((trends.total_cost.unwrap() - expected_total).abs() < 1e-10);
        assert_eq!(trends.currency.as_deref(), Some("USD"));
        assert_eq!(trends.captured_count, 3);
        assert_eq!(trends.priced_count, 3);
        assert_eq!(trends.unpriced_count, 0);
        assert_eq!(trends.incomplete_usage_count, 0);
    }

    #[test]
    fn get_cost_by_model_empty_store() {
        let store = ObservabilityStore::new();
        let pricing = cost_test_pricing();
        let rows = store.get_cost_by_model(1440, &pricing);
        assert!(rows.is_empty());
    }

    #[test]
    fn get_cost_trends_empty_store() {
        let store = ObservabilityStore::new();
        let pricing = cost_test_pricing();
        let trends = store.get_cost_trends(1440, &pricing);
        assert!(trends.trends.is_empty());
        assert_eq!(trends.total_cost, None);
        assert_eq!(trends.currency, None);
        assert!(trends.by_currency.is_empty());
        assert_eq!(trends.captured_count, 0);
    }

    #[test]
    fn get_cost_by_model_window_filter() {
        let mut store = ObservabilityStore::new();
        let old = now_minute() - 10000;
        let pricing = cost_test_pricing();

        store.record_token_usage(TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: "openai".to_string(),
            model: "gpt-4o".to_string(),
            prompt_tokens: 100,
            completion_tokens: 50,
            total_tokens: 150,
            recorded_at: old,
            ..Default::default()
        });

        let rows = store.get_cost_by_model(60, &pricing);
        assert!(rows.is_empty(), "old records should be excluded");
    }

    #[test]
    fn get_cost_by_model_unpriced() {
        let mut store = ObservabilityStore::new();
        let now = now_minute();
        let pricing = PricingTable {
            default_unknown_model_price: None,
            models: vec![],
        };

        store.record_token_usage(TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: "unknown".to_string(),
            model: "test-model".to_string(),
            prompt_tokens: 1000,
            completion_tokens: 500,
            total_tokens: 1500,
            recorded_at: now,
            ..Default::default()
        });

        let rows = store.get_cost_by_model(1440, &pricing);
        assert_eq!(rows.len(), 1);
        assert!((rows[0].total_cost - 0.0).abs() < 1e-10);
        assert!(rows[0].unpriced);
        assert_eq!(rows[0].captured_count, 1);
        assert_eq!(rows[0].priced_count, 0);
        assert_eq!(rows[0].unpriced_count, 1);
        assert_eq!(rows[0].incomplete_usage_count, 0);
        assert_eq!(rows[0].currency, None);
    }

    #[test]
    fn equal_cost_model_rows_have_stable_identity_order() {
        let mut store = ObservabilityStore::new();
        let pricing = PricingTable {
            default_unknown_model_price: None,
            models: vec![],
        };
        for (provider, model) in [("zeta", "same"), ("alpha", "zulu"), ("alpha", "able")] {
            store.record_token_usage(TokenUsage {
                upstream_model: None,
                purpose: Default::default(),
                provider: provider.into(),
                model: model.into(),
                prompt_tokens: 10,
                completion_tokens: 5,
                total_tokens: 15,
                recorded_at: now_minute(),
                ..Default::default()
            });
        }

        let expected = vec![
            ("alpha".to_string(), "able".to_string()),
            ("alpha".to_string(), "zulu".to_string()),
            ("zeta".to_string(), "same".to_string()),
        ];
        let rows = store.get_cost_by_model(60, &pricing);
        assert_eq!(
            rows.iter()
                .map(|row| (row.provider.clone(), row.model.clone()))
                .collect::<Vec<_>>(),
            expected
        );
        let trends = store.get_cost_trends(60, &pricing);
        assert_eq!(
            trends.trends[0]
                .by_model
                .iter()
                .map(|row| (row.provider.clone(), row.model.clone()))
                .collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn cost_trends_separate_currencies_and_report_overlapping_coverage() {
        let mut store = ObservabilityStore::new();
        let now = now_minute();
        let pricing = PricingTable {
            default_unknown_model_price: None,
            models: vec![
                ModelPriceEntry {
                    provider: "usd-provider".into(),
                    model: "known".into(),
                    effective_from: None,
                    price: ModelPrice {
                        input_per_1k_tokens: 1.0,
                        output_per_1k_tokens: 2.0,
                        currency: "USD".into(),
                        cache: None,
                        tiers: Vec::new(),
                    },
                },
                ModelPriceEntry {
                    provider: "eur-provider".into(),
                    model: "known".into(),
                    effective_from: None,
                    price: ModelPrice {
                        input_per_1k_tokens: 3.0,
                        output_per_1k_tokens: 4.0,
                        currency: "EUR".into(),
                        cache: None,
                        tiers: Vec::new(),
                    },
                },
            ],
        };
        let mut add = |provider: &str, model: &str, prompt, completion, total| {
            store.record_token_usage(TokenUsage {
                upstream_model: None,
                purpose: Default::default(),
                provider: provider.into(),
                model: model.into(),
                prompt_tokens: prompt,
                completion_tokens: completion,
                total_tokens: total,
                recorded_at: now,
                ..Default::default()
            });
        };
        add("usd-provider", "known", 1_000, 500, 1_500);
        add("eur-provider", "known", 1_000, 500, 1_500);
        add("unknown", "model", 1_000, 500, 1_500);
        add("usd-provider", "known", 0, 0, 1_000);
        add("unknown", "model", 0, 0, 1_000);

        let trends = store.get_cost_trends(60, &pricing);
        assert_eq!(trends.captured_count, 5);
        assert_eq!(trends.priced_count, 2);
        assert_eq!(trends.unpriced_count, 2);
        assert_eq!(trends.incomplete_usage_count, 2);
        assert_eq!(trends.currency, None);
        assert_eq!(trends.total_cost, None);
        assert_eq!(
            trends.by_currency,
            vec![
                CostCurrencyTotal {
                    currency: "EUR".into(),
                    total_cost: 5.0,
                },
                CostCurrencyTotal {
                    currency: "USD".into(),
                    total_cost: 2.0,
                },
            ]
        );
        let day = trends.trends.first().unwrap();
        assert_eq!(day.total_cost, None);
        assert_eq!(day.by_currency, trends.by_currency);

        let usd = day
            .by_model
            .iter()
            .find(|row| row.provider == "usd-provider")
            .unwrap();
        assert_eq!(usd.currency.as_deref(), Some("USD"));
        assert_eq!(usd.captured_count, 2);
        assert_eq!(usd.priced_count, 1);
        assert_eq!(usd.unpriced_count, 0);
        assert_eq!(usd.incomplete_usage_count, 1);
        assert_eq!(usd.total_cost, 2.0);

        let unknown = day
            .by_model
            .iter()
            .find(|row| row.provider == "unknown")
            .unwrap();
        assert_eq!(unknown.captured_count, 2);
        assert_eq!(unknown.priced_count, 0);
        assert_eq!(unknown.unpriced_count, 2);
        assert_eq!(unknown.incomplete_usage_count, 1);
        assert!(unknown.unpriced);
    }

    #[test]
    fn token_usage_presence_metadata_preserves_legacy_serialization() {
        let legacy = serde_json::json!({
            "provider":"openai", "model":"gpt-4o", "prompt_tokens":0,
            "completion_tokens":60, "total_tokens":60, "recorded_at":123,
            "cache_creation_input_tokens":0, "cache_read_input_tokens":0
        });
        let decoded: TokenUsage = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(decoded.input_output_complete, None);
        assert_eq!(decoded.cache_read_reported, None);
        assert_eq!(decoded.cache_write_reported, None);
        assert_eq!(serde_json::to_value(&decoded).unwrap(), legacy);
        let flagged = TokenUsage {
            cache_read_reported: Some(true),
            cache_write_reported: Some(false),
            ..decoded.clone()
        };
        let flagged_json = serde_json::to_value(&flagged).unwrap();
        assert_eq!(flagged_json["cache_read_reported"], true);
        assert_eq!(flagged_json["cache_write_reported"], false);
        let flagged_back: TokenUsage = serde_json::from_value(flagged_json).unwrap();
        assert_eq!(flagged_back.cache_read_reported, Some(true));
        assert_eq!(flagged_back.cache_write_reported, Some(false));
        let explicit = TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            input_output_complete: Some(false),
            ..decoded
        };
        let serialized = serde_json::to_value(&explicit).unwrap();
        assert_eq!(serialized["input_output_complete"], false);
        let roundtrip: TokenUsage = serde_json::from_value(serialized).unwrap();
        assert_eq!(roundtrip.input_output_complete, Some(false));
    }

    #[test]
    fn cost_presence_distinguishes_missing_input_from_true_zero() {
        for (presence, computable) in [(Some(false), false), (Some(true), true), (None, true)] {
            let mut store = ObservabilityStore::new();
            store.record_token_usage(TokenUsage {
                upstream_model: None,
                purpose: Default::default(),
                provider: "openai".into(),
                model: "gpt-4o".into(),
                prompt_tokens: 0,
                completion_tokens: 60,
                total_tokens: 60,
                recorded_at: now_minute(),
                input_output_complete: presence,
                ..Default::default()
            });
            let trends = store.get_cost_trends(60, &cost_test_pricing());
            assert_eq!(trends.captured_count, 1);
            assert_eq!(trends.priced_count, u64::from(computable));
            assert_eq!(trends.incomplete_usage_count, u64::from(!computable));
            if computable {
                assert!((trends.total_cost.unwrap() - 0.0006).abs() < 1e-10);
            } else {
                assert_eq!(trends.total_cost, None);
            }
        }
    }

    #[test]
    fn explicit_component_presence_does_not_override_inconsistent_total() {
        for presence in [None, Some(true), Some(false)] {
            let mut store = ObservabilityStore::new();
            store.record_token_usage(TokenUsage {
                upstream_model: None,
                purpose: Default::default(),
                provider: "openai".into(),
                model: "gpt-4o".into(),
                prompt_tokens: 100,
                completion_tokens: 60,
                total_tokens: 200,
                recorded_at: now_minute(),
                input_output_complete: presence,
                ..Default::default()
            });
            let trends = store.get_cost_trends(60, &cost_test_pricing());
            assert_eq!(trends.captured_count, 1);
            assert_eq!(trends.priced_count, 0);
            assert_eq!(trends.incomplete_usage_count, 1);
            assert_eq!(trends.total_cost, None);
        }
    }

    #[test]
    fn zero_price_is_still_a_computable_single_currency_total() {
        let mut store = ObservabilityStore::new();
        let pricing = PricingTable {
            default_unknown_model_price: Some(ModelPrice {
                input_per_1k_tokens: 0.0,
                output_per_1k_tokens: 0.0,
                currency: "USD".into(),
                cache: None,
                tiers: Vec::new(),
            }),
            models: vec![],
        };
        store.record_token_usage(TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: "known-free".into(),
            model: "model".into(),
            prompt_tokens: 10,
            completion_tokens: 5,
            total_tokens: 15,
            recorded_at: now_minute(),
            ..Default::default()
        });

        let trends = store.get_cost_trends(60, &pricing);
        assert_eq!(trends.currency.as_deref(), Some("USD"));
        assert_eq!(trends.total_cost, Some(0.0));
        assert_eq!(trends.priced_count, 1);
        assert_eq!(trends.by_currency[0].total_cost, 0.0);
    }

    #[allow(clippy::too_many_arguments)]
    fn cache_usage(
        provider: &str,
        model: &str,
        prompt: u32,
        completion: u32,
        read: u32,
        write: u32,
        in_prompt: Option<bool>,
        read_reported: Option<bool>,
        write_reported: Option<bool>,
    ) -> TokenUsage {
        TokenUsage {
            upstream_model: None,
            purpose: Default::default(),
            provider: provider.to_string(),
            model: model.to_string(),
            prompt_tokens: prompt,
            completion_tokens: completion,
            total_tokens: prompt.saturating_add(completion),
            cache_creation_input_tokens: write,
            cache_read_input_tokens: read,
            cache_read_reported: read_reported,
            cache_write_reported: write_reported,
            cache_tokens_in_prompt: in_prompt,
            recorded_at: now_minute(),
            input_output_complete: Some(true),
            ..Default::default()
        }
    }

    #[test]
    fn cache_hit_rate_matches_the_inclusive_anthropic_screenshot() {
        let mut store = ObservabilityStore::new();
        store.record_token_usage(cache_usage(
            "anthropic",
            "claude-sonnet",
            13_951,
            0,
            6_452_608,
            0,
            Some(false),
            Some(true),
            Some(true),
        ));

        let rows = store.get_model_list(1440);
        let row = rows
            .iter()
            .find(|row| row.model == "claude-sonnet")
            .unwrap();
        assert_eq!(row.cache_read_input_tokens, 6_452_608);
        assert_eq!(row.cache_creation_input_tokens, 0);
        assert!(row.cache_reads_known);
        assert!(row.cache_writes_known);
        let expected = 6_452_608.0 / 6_466_559.0;
        assert!(
            (row.cache_hit_rate - expected).abs() < 1e-12,
            "expected {expected}, got {}",
            row.cache_hit_rate
        );
    }

    #[test]
    fn cache_hit_rate_distinguishes_an_explicit_zero_from_a_missing_counter() {
        let mut store = ObservabilityStore::new();
        store.record_token_usage(cache_usage(
            "openai",
            "explicit-zero",
            1_000,
            0,
            0,
            0,
            Some(true),
            Some(true),
            Some(true),
        ));
        store.record_token_usage(cache_usage(
            "openai",
            "missing-read",
            1_000,
            0,
            0,
            0,
            Some(true),
            Some(false),
            Some(false),
        ));

        let rows = store.get_model_list(1440);
        let zero = rows
            .iter()
            .find(|row| row.model == "explicit-zero")
            .unwrap();
        assert_eq!(zero.cache_hit_rate, 0.0);
        assert!(zero.cache_reads_known && zero.cache_writes_known);
        let missing = rows.iter().find(|row| row.model == "missing-read").unwrap();
        assert!(missing.cache_hit_rate.is_nan());
        assert!(!missing.cache_reads_known && !missing.cache_writes_known);
    }

    #[test]
    fn cache_hit_rate_unknown_legacy_format_is_null_but_positive_counts_are_known() {
        let mut store = ObservabilityStore::new();
        store.record_token_usage(cache_usage(
            "anthropic",
            "legacy-unknown-format",
            100,
            0,
            50,
            10,
            None,
            None,
            None,
        ));

        let rows = store.get_model_list(1440);
        let row = rows
            .iter()
            .find(|row| row.model == "legacy-unknown-format")
            .unwrap();
        assert!(row.cache_hit_rate.is_nan());
        assert!(row.cache_reads_known, "a positive legacy count is known");
        assert!(row.cache_writes_known, "a positive legacy count is known");
    }

    #[test]
    fn cache_hit_rate_weights_mixed_cache_formats_by_normalized_input() {
        let mut store = ObservabilityStore::new();
        store.record_token_usage(cache_usage(
            "openai",
            "mixed",
            100,
            0,
            10,
            0,
            Some(true),
            Some(true),
            Some(true),
        ));
        store.record_token_usage(cache_usage(
            "anthropic",
            "mixed",
            100,
            0,
            80,
            20,
            Some(false),
            Some(true),
            Some(true),
        ));

        let rows = store.get_model_list(1440);
        let openai = rows.iter().find(|row| row.provider == "openai").unwrap();
        let anthropic = rows.iter().find(|row| row.provider == "anthropic").unwrap();
        assert!((openai.cache_hit_rate - 0.1).abs() < 1e-12);
        assert!((anthropic.cache_hit_rate - 0.4).abs() < 1e-12);
        assert!(openai.cache_reads_known && openai.cache_writes_known);
        assert!(anthropic.cache_reads_known && anthropic.cache_writes_known);

        // A row that mixes the two shapes is not an average of the two rows.
        let mut merged = ObservabilityStore::new();
        merged.record_token_usage(cache_usage(
            "gateway",
            "one-row",
            100,
            0,
            10,
            0,
            Some(true),
            Some(true),
            Some(true),
        ));
        merged.record_token_usage(cache_usage(
            "gateway",
            "one-row",
            100,
            0,
            80,
            20,
            Some(false),
            Some(true),
            Some(true),
        ));
        let row = merged
            .get_model_list(1440)
            .into_iter()
            .find(|row| row.model == "one-row")
            .unwrap();
        let weighted = 90.0 / 300.0;
        assert_eq!(row.prompt_tokens, 200);
        assert_eq!(row.cache_read_input_tokens, 90);
        assert_eq!(row.cache_creation_input_tokens, 20);
        assert!(
            (row.cache_hit_rate - weighted).abs() < 1e-12,
            "weighted {weighted}, got {}",
            row.cache_hit_rate
        );
        assert!((row.cache_hit_rate - 0.25).abs() > 1e-6);
        assert!(row.cache_reads_known && row.cache_writes_known);
    }

    #[test]
    fn cache_hit_rate_zero_input_or_missing_write_counter_is_null() {
        let mut store = ObservabilityStore::new();
        store.record_token_usage(cache_usage(
            "openai",
            "zero-input",
            0,
            0,
            0,
            0,
            Some(true),
            Some(true),
            Some(true),
        ));
        store.record_token_usage(cache_usage(
            "anthropic",
            "missing-write",
            100,
            0,
            50,
            100,
            Some(false),
            Some(true),
            Some(false),
        ));
        let mut legacy_compatible = cache_usage(
            "openai",
            "legacy-compatible",
            1_000,
            0,
            0,
            0,
            Some(true),
            Some(true),
            Some(true),
        );
        legacy_compatible.input_output_complete = None;
        store.record_token_usage(legacy_compatible);

        let rows = store.get_model_list(1440);
        let zero = rows.iter().find(|row| row.model == "zero-input").unwrap();
        assert!(zero.cache_hit_rate.is_nan());
        assert!(zero.cache_reads_known && zero.cache_writes_known);
        let missing = rows
            .iter()
            .find(|row| row.model == "missing-write")
            .unwrap();
        assert!(missing.cache_hit_rate.is_nan());
        assert!(missing.cache_reads_known);
        assert!(!missing.cache_writes_known);
        let legacy_compatible = rows
            .iter()
            .find(|row| row.model == "legacy-compatible")
            .unwrap();
        assert_eq!(legacy_compatible.cache_hit_rate, 0.0);
        assert!(legacy_compatible.cache_reads_known);
    }

    #[test]
    fn cache_hit_rate_rejects_overreported_cache_and_partial_coverage() {
        let mut store = ObservabilityStore::new();
        store.record_token_usage(cache_usage(
            "openai",
            "read-over-prompt",
            100,
            0,
            120,
            0,
            Some(true),
            Some(true),
            Some(true),
        ));
        store.record_token_usage(cache_usage(
            "openai",
            "read-plus-write-over-prompt",
            100,
            0,
            70,
            40,
            Some(true),
            Some(true),
            Some(true),
        ));
        store.record_token_usage(cache_usage(
            "openai",
            "partial-coverage",
            100,
            0,
            20,
            0,
            Some(true),
            Some(true),
            Some(true),
        ));
        store.record_token_usage(cache_usage(
            "openai",
            "partial-coverage",
            100,
            0,
            20,
            0,
            Some(true),
            Some(false),
            Some(true),
        ));
        let mut incomplete = cache_usage(
            "openai",
            "incomplete-input",
            100,
            0,
            20,
            0,
            Some(true),
            Some(true),
            Some(true),
        );
        incomplete.input_output_complete = Some(false);
        store.record_token_usage(incomplete);

        let rows = store.get_model_list(1440);
        assert!(
            rows.iter()
                .find(|row| row.model == "read-over-prompt")
                .unwrap()
                .cache_hit_rate
                .is_nan()
        );
        assert!(
            rows.iter()
                .find(|row| row.model == "read-plus-write-over-prompt")
                .unwrap()
                .cache_hit_rate
                .is_nan()
        );
        let partial = rows
            .iter()
            .find(|row| row.model == "partial-coverage")
            .unwrap();
        assert!(partial.cache_hit_rate.is_nan(), "no partial denominator");
        assert!(!partial.cache_reads_known);
        assert!(partial.cache_writes_known);
        assert!(
            rows.iter()
                .find(|row| row.model == "incomplete-input")
                .unwrap()
                .cache_hit_rate
                .is_nan(),
            "an incomplete input makes the fraction unknown"
        );
    }

    #[test]
    fn cache_hit_rate_redirects_window_and_purpose_carry_the_accumulator() {
        let mut store = ObservabilityStore::new();
        let now = now_minute();
        store.record_routed_request(routed("binding", "route", "served", now));

        let mut legacy = cache_usage(
            "binding",
            "route",
            100,
            0,
            20,
            0,
            Some(true),
            Some(true),
            Some(true),
        );
        legacy.upstream_model = None;
        store.record_token_usage(legacy);

        let mut judge = cache_usage(
            "binding",
            "route",
            1_000,
            0,
            900,
            0,
            Some(true),
            Some(true),
            Some(true),
        );
        judge.upstream_model = Some("served".to_string());
        judge.purpose = UsagePurpose::Judge;
        store.record_token_usage(judge);

        let mut old = cache_usage(
            "binding",
            "route",
            100,
            0,
            500,
            0,
            Some(true),
            Some(true),
            Some(true),
        );
        old.upstream_model = None;
        old.recorded_at = now - 10_000;
        store.record_token_usage(old);

        let rows = store.get_model_list(60);
        assert_eq!(rows.len(), 1, "the legacy row joins its one named row");
        let row = &rows[0];
        assert_eq!(row.upstream_model, "served");
        assert_eq!(row.usage_records, 1);
        assert_eq!(row.legacy_merged_count, 1);
        assert!((row.cache_hit_rate - 0.2).abs() < 1e-12);
        assert!(row.cache_reads_known && row.cache_writes_known);
    }

    #[test]
    fn cache_known_flags_are_false_without_request_usage() {
        let mut store = ObservabilityStore::new();
        store.record_routed_request(routed("binding", "route", "served", now_minute()));
        let row = store.get_model_list(1440).pop().unwrap();
        assert_eq!(row.usage_records, 0);
        assert!(!row.cache_reads_known);
        assert!(!row.cache_writes_known);
        assert!(row.cache_hit_rate.is_nan());
    }

    #[test]
    fn ingest_with_canonical_records_dimensions_under_target_name() {
        let mut store = ObservabilityStore::new();
        // A proxied call names the binding that answered it (row 44b).
        let mut event = make_event("openai", "alias-requested", "bash", "allow", 10);
        event.upstream_provider_name = "openai".to_string();
        store.ingest_audit_event_with_canonical(&event, Some("canonical-target"));

        let models = store.get_model_list(1440);
        assert!(
            models.iter().all(|m| m.model != "alias-requested"),
            "raw alias name must not appear in model dimensions"
        );
        let canonical = models
            .iter()
            .find(|m| m.model == "canonical-target")
            .expect("canonical target dimension missing");
        assert_eq!(canonical.total_calls, 1);
        assert_eq!(canonical.provider, "openai");
    }

    #[test]
    fn ingest_without_canonical_falls_back_to_raw_model() {
        let mut store = ObservabilityStore::new();
        let event = make_event("openai", "glob-routed-name", "bash", "allow", 10);
        store.ingest_audit_event_with_canonical(&event, None);

        let models = store.get_model_list(1440);
        let raw = models
            .iter()
            .find(|m| m.model == "glob-routed-name")
            .expect("raw model dimension missing for glob-routed request");
        assert_eq!(raw.total_calls, 1);
    }

    #[test]
    fn ingest_with_empty_canonical_falls_back_to_raw_model() {
        let mut store = ObservabilityStore::new();
        let event = make_event("openai", "requested-model", "bash", "deny", 10);
        store.ingest_audit_event_with_canonical(&event, Some("   "));

        let models = store.get_model_list(1440);
        assert!(
            models.iter().any(|m| m.model == "requested-model"),
            "blank canonical must fall back to the raw requested model"
        );
    }

    /// Guardrail (plan Oracle P3): the AuditEvent wire schema is frozen —
    /// hash-chained forensic JSONL depends on byte-stable serialization.
    /// Normalization happens downstream of ingestion only.
    #[test]
    fn audit_event_serialized_schema_snapshot_is_stable() {
        let event = AuditEvent {
            allocation_id: None,
            allocation_displaced_flag_reason: None,
            allocation_observation_status: None,
            timestamp: "2026-08-22T12:00:00Z".to_string(),
            event_id: Uuid::nil(),
            session_id: "session-a".to_string(),
            trace_id: Some(Uuid::nil()),
            provider: "openai".to_string(),
            model: "raw-requested-alias".to_string(),
            tool_name: "bash".to_string(),
            tool_args_redacted: serde_json::json!({"command": "ls"}),
            heuristic_result: "none".to_string(),
            judge_result: None,
            chain_result: None,
            final_action: "allow".to_string(),
            risk_level: "low".to_string(),
            latency_ms: 12,
            judge_reasoning: None,
            judge_concerns: None,
            judge_suggestions: None,
            wire_format: "openai/chat".to_string(),
            upstream_provider_name: "openai-primary".to_string(),
            upstream_provider_endpoint: "https://api.example.test".to_string(),
            upstream_model: "gpt-configured".to_string(),
            route_model: "raw-requested-alias".to_string(),
            judge_provider_name: None,
            judge_model: None,
            judge_endpoint: None,
            judge_attempt_count: 0,
            self_consistency_attempt_count: 0,
            judge_latency_ms: None,
            judge_timeout_ms: None,
            judge_provider_count: None,
            decision_source: String::new(),
            judge_routing_reason: None,
            judge_skip_reason: None,
            ..Default::default()
        };

        let serialized = serde_json::to_string(&event).unwrap();

        // Byte-exact snapshot: field set, order, and values must never drift
        // as a side effect of observability normalization work.
        let expected = r#"{"timestamp":"2026-08-22T12:00:00Z","event_id":"00000000-0000-0000-0000-000000000000","session_id":"session-a","trace_id":"00000000-0000-0000-0000-000000000000","provider":"openai","model":"raw-requested-alias","tool_name":"bash","tool_args_redacted":{"command":"ls"},"heuristic_result":"none","final_action":"allow","risk_level":"low","latency_ms":12,"wire_format":"openai/chat","upstream_provider_name":"openai-primary","upstream_provider_endpoint":"https://api.example.test","upstream_model":"gpt-configured","route_model":"raw-requested-alias","judge_attempt_count":0,"self_consistency_attempt_count":0}"#;

        assert_eq!(serialized, expected);
    }

    #[test]
    fn audit_event_legacy_json_defaults_call_id_and_new_ids_append_to_wire_schema() {
        let legacy = r#"{"timestamp":"2026-08-22T12:00:00Z","event_id":"00000000-0000-0000-0000-000000000000","session_id":"legacy-session","tool_name":"bash","tool_args_redacted":{},"heuristic_result":"none","final_action":"allow","risk_level":"low","latency_ms":0}"#;
        let mut event: AuditEvent = serde_json::from_str(legacy).unwrap();

        assert_eq!(event.call_id, None);
        let serialized_without_call_id = serde_json::to_string(&event).unwrap();
        assert!(!serialized_without_call_id.contains("\"call_id\""));

        event.call_id = Some("call_C1_opaque_tool_identity".to_string());
        let serialized = serde_json::to_string(&event).unwrap();
        assert_eq!(
            serialized,
            format!(
                "{},\"call_id\":\"call_C1_opaque_tool_identity\"}}",
                serialized_without_call_id.strip_suffix('}').unwrap()
            )
        );
    }

    /// The snapshot above plus `call_id`: every row written before user04.
    const PRE_USER04_ROW: &str = r#"{"timestamp":"2026-08-22T12:00:00Z","event_id":"00000000-0000-0000-0000-000000000000","session_id":"session-a","trace_id":"00000000-0000-0000-0000-000000000000","provider":"openai","model":"raw-requested-alias","tool_name":"bash","tool_args_redacted":{"command":"ls"},"heuristic_result":"none","final_action":"allow","risk_level":"low","latency_ms":12,"wire_format":"openai/chat","upstream_provider_name":"openai-primary","upstream_provider_endpoint":"https://api.example.test","upstream_model":"gpt-configured","route_model":"raw-requested-alias","judge_attempt_count":0,"self_consistency_attempt_count":0,"call_id":"call_user04_tool"}"#;

    /// user04: a row without a terminal identity keeps its exact bytes, and
    /// an explicit null reads back as absent.
    #[test]
    fn audit_event_without_client_identity_serializes_byte_identically() {
        let event: AuditEvent = serde_json::from_str(PRE_USER04_ROW).unwrap();
        assert_eq!(serde_json::to_string(&event).unwrap(), PRE_USER04_ROW);

        let with_null = format!(
            "{},\"client_identity\":null}}",
            PRE_USER04_ROW.strip_suffix('}').unwrap()
        );
        let event: AuditEvent = serde_json::from_str(&with_null).unwrap();
        assert_eq!(serde_json::to_string(&event).unwrap(), PRE_USER04_ROW);
        assert!(
            !serde_json::to_string(&AuditEvent::default())
                .unwrap()
                .contains("client_identity")
        );
    }

    /// user04: the identity is one optional key appended after `call_id`; an
    /// older row gains nothing, and a stamped row round-trips byte for byte.
    #[test]
    fn client_identity_appends_to_the_wire_schema_after_call_id() {
        let identity = r#"{"client":"claude-code","cwd":"/var/tmp/mw-u04/alpha","cwd_source":"reported","agent_type":"plugin:Explore","host":"laptop-b","source":"hook","adjusted":[{"field":"cwd","kind":"cleaned"}]}"#;
        let stamped = format!(
            "{},\"client_identity\":{identity}}}",
            PRE_USER04_ROW.strip_suffix('}').unwrap()
        );
        let event: AuditEvent = serde_json::from_str(&stamped).unwrap();
        let serialized = serde_json::to_string(&event).unwrap();
        assert_eq!(serialized, stamped);
        assert!(
            serialized.find("\"call_id\"").unwrap()
                < serialized.find("\"client_identity\"").unwrap()
        );
        let back: AuditEvent = serde_json::from_str(&serialized).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), stamped);
    }
    fn routed(provider: &str, route: &str, served: &str, at: i64) -> RoutedRequest {
        RoutedRequest {
            recorded_at: at,
            route: route.to_string(),
            model: served.to_string(),
            provider: provider.to_string(),
            session_id: None,
        }
    }

    /// U6: a request its answering binding rejected with a 4xx counts as
    /// failed, never served, and stays in the traffic ledger the Overview
    /// reads, so its session shows as active.
    #[test]
    fn a_rejected_request_counts_as_failed_and_stays_in_the_traffic_ledger() {
        let mut store = ObservabilityStore::new();
        let now = now_minute();
        let mut request = routed("binding", "route", "served", now);
        request.session_id = Some("session-a".to_string());
        store.record_rejected_request(request, LlmErrorClass::Http4xx);
        let rows = store.get_model_list(1440);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].provider, "binding");
        assert_eq!(rows[0].upstream_model, "served");
        assert_eq!(rows[0].llm_requests, 0);
        assert_eq!(rows[0].llm_request_errors, 1);
        let ledger = store.request_traffic_snapshot(now);
        assert_eq!(ledger.requests.len(), 1, "{:?}", ledger.requests);
        assert_eq!(ledger.requests[0].session_id.as_deref(), Some("session-a"));
    }

    /// Row 44c: one selected upstream response is exactly one request on its
    /// own binding/route/served-model bucket, and it is not a tool call.
    #[test]
    fn routed_request_counts_once_on_its_model_row() {
        let mut store = ObservabilityStore::new();
        store.record_routed_request(routed("binding", "route", "served", now_minute()));
        let rows = store.get_model_list(1440);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].provider, "binding");
        assert_eq!(rows[0].model, "route");
        assert_eq!(rows[0].upstream_model, "served");
        assert_eq!(rows[0].llm_requests, 1);
        assert_eq!(rows[0].llm_request_errors, 0);
        assert_eq!(rows[0].total_calls, 0);
        assert_eq!(rows[0].usage_records, 0);
        assert!(!rows[0].served_model_attempted);
        assert_eq!(store.model_calls.len(), 1);
    }

    /// Row 44c: an all-bindings-failed request lands on the last attempted
    /// binding, bumps only the error counter, and is marked attempted.
    #[test]
    fn llm_request_error_counts_only_its_own_counter_and_flags_attempted() {
        let mut store = ObservabilityStore::new();
        store.record_llm_request_error("last", "route", "attempted-model", now_minute());
        let rows = store.get_model_list(1440);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].provider, "last");
        assert_eq!(rows[0].upstream_model, "attempted-model");
        assert_eq!(rows[0].llm_requests, 0);
        assert_eq!(rows[0].llm_request_errors, 1);
        assert_eq!(rows[0].total_calls, 0);
        assert_eq!(rows[0].usage_records, 0);
        assert!(rows[0].served_model_attempted);
    }

    /// Row 44c: the store's collection start is exposed on every row so the
    /// view can mark a window that begins before it.
    #[test]
    fn usage_since_is_the_store_collection_start_on_every_row() {
        let mut store = ObservabilityStore::new();
        let since = store.usage_since;
        assert!(since > 0);
        store.record_routed_request(routed("binding", "route", "served", now_minute()));
        let rows = store.get_model_list(1440);
        assert_eq!(rows[0].usage_since, since);
        // A window that starts later than the fields say is still disclosed.
        store.usage_since = since + 3600;
        let rows = store.get_model_list(1440);
        assert_eq!(rows[0].usage_since, since + 3600);
    }

    /// Row 44c: the request counter honours the same per-store row cap as
    /// audit-derived tool calls.
    #[test]
    fn request_counter_respects_the_model_row_cap() {
        let mut store = ObservabilityStore::new_with_config(100, 100, 1, 43200);
        store.record_routed_request(routed("first", "route", "served", now_minute()));
        store.record_routed_request(routed("second", "route", "served", now_minute()));
        let rows = store.get_model_list(1440);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].provider, "first");
        assert_eq!(rows[0].llm_requests, 1);
        assert_eq!(store.model_calls.len(), 1);
    }

    /// Row 44c: a usage record is counted for the token-unknown rule even
    /// when it carries no tokens; a request row without usage stays at zero.
    #[test]
    fn usage_records_counts_only_request_purpose_records() {
        let mut store = ObservabilityStore::new();
        let mut request = served_usage("binding", "route", Some("served"), 10);
        request.prompt_tokens = 0;
        request.completion_tokens = 0;
        request.total_tokens = 0;
        store.record_token_usage(request);
        let mut judge = served_usage("binding", "route", Some("served"), 10);
        judge.purpose = UsagePurpose::Judge;
        store.record_token_usage(judge);
        let rows = store.get_model_list(1440);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].usage_records, 1);
    }

    // --- B4a: frozen, unpriced and legacy price bases ---

    fn empty_pricing() -> PricingTable {
        PricingTable {
            default_unknown_model_price: None,
            models: Vec::new(),
        }
    }

    fn frozen_for_test() -> StoredPrice {
        StoredPrice::from_parts(StoredPriceParts {
            prompt_cost: 1.0,
            completion_cost: 2.0,
            cache_cost: 3.0,
            total_cost: 6.0,
            currency: "EUR".to_string(),
            source: StoredPriceSource::Configured,
            catalog_fetched_at: None,
            unpriced: false,
            model_estimated: true,
            cache_estimated: true,
            cache_unpriced: true,
            long_prompt_estimated: true,
            incomplete_usage: true,
        })
        .unwrap()
    }

    #[test]
    fn a_frozen_price_is_used_and_the_table_is_never_consulted() {
        let mut usage = served_usage("openai", "gpt-4o", Some("gpt-4o"), 1000);
        usage.record_price = RecordPrice::Frozen(frozen_for_test());

        // An empty table/catalog would leave a Legacy record unpriced.
        let record = cost_record(&usage, &empty_pricing(), &CatalogPrices::default());
        assert_eq!(record.prompt_cost, 1.0);
        assert_eq!(record.completion_cost, 2.0);
        assert_eq!(record.cache_cost, 3.0);
        assert_eq!(record.total_cost, 6.0);
        assert_eq!(record.currency.as_deref(), Some("EUR"));
        assert_eq!(record.price_source, Some(PriceSource::Configured));
        assert_eq!(record.price_basis, PriceBasis::Frozen);
        assert!(!record.unpriced);
        assert!(record.model_estimated);
        assert!(record.cache_estimated);
        assert!(record.cache_unpriced);
        assert!(record.long_prompt_estimated);
        assert!(record.incomplete_usage);
        assert_eq!(record.prompt_tokens, 1000);
    }

    #[test]
    fn null_is_permanently_unpriced() {
        let mut usage = served_usage("openai", "gpt-4o", Some("gpt-4o"), 1000);
        usage.record_price = RecordPrice::Unpriced(UnpricedReason::InvalidPrice);

        // The table would price this model; an Unpriced record must ignore it.
        let record = cost_record(&usage, &cost_test_pricing(), &CatalogPrices::default());
        assert!(record.unpriced);
        assert_eq!(record.prompt_cost, 0.0);
        assert_eq!(record.completion_cost, 0.0);
        assert_eq!(record.cache_cost, 0.0);
        assert_eq!(record.total_cost, 0.0);
        assert_eq!(record.currency, None);
        assert_eq!(record.price_source, None);
        assert_eq!(record.price_basis, PriceBasis::Unpriced);
        assert!(!record.model_estimated);
        assert!(!record.cache_estimated);
        assert!(!record.cache_unpriced);
        assert!(!record.long_prompt_estimated);
        assert!(!record.incomplete_usage);
    }

    #[test]
    fn a_legacy_record_is_priced_at_read_as_before() {
        let usage = served_usage("openai", "gpt-4o", Some("gpt-4o"), 1000);
        let record = cost_record(&usage, &cost_test_pricing(), &CatalogPrices::default());
        assert_eq!(record.price_basis, PriceBasis::Legacy);
        assert!(!record.unpriced);
        assert_eq!(record.currency.as_deref(), Some("USD"));
        assert!(record.total_cost > 0.0);
    }

    // --- B4a: one usage replay pass, guarded batches, caps, coverage ---

    fn replay_usage(provider: &str, route: &str, at: i64) -> TokenUsage {
        let mut usage = served_usage(provider, route, None, 10);
        usage.recorded_at = at;
        // A replayed row is never Legacy: the store would reprice it.
        usage.record_price = RecordPrice::Unpriced(UnpricedReason::NotPricedAtRecord);
        usage
    }

    // --- B4a r4: the apply reports what it did ---

    fn frozen_row(provider: &str, route: &str, at: i64) -> TokenUsage {
        let mut usage = replay_usage(provider, route, at);
        usage.record_price = RecordPrice::Frozen(frozen_for_test());
        usage
    }

    fn legacy_row(provider: &str, route: &str, at: i64) -> TokenUsage {
        let mut usage = replay_usage(provider, route, at);
        usage.record_price = RecordPrice::Legacy;
        usage
    }

    fn routed_at(route: &str, at: i64) -> RoutedRequest {
        RoutedRequest {
            recorded_at: at,
            route: route.to_string(),
            model: "served".to_string(),
            provider: "alpha".to_string(),
            session_id: None,
        }
    }

    fn coverage_gap(coverage: &UsageHistoryCoverage, reason: &str) -> Option<u64> {
        coverage
            .gaps
            .iter()
            .find(|gap| gap.reason == reason)
            .and_then(|gap| gap.dropped_at_least)
    }

    #[test]
    fn a_replay_batch_with_a_legacy_usage_row_applies_nothing() {
        let mut store = ObservabilityStore::new();
        let generation = store.begin_usage_replay().unwrap();
        let batch = UsageReplayBatch {
            usage: vec![
                frozen_row("alpha", "route", 1_000),
                legacy_row("alpha", "route", 2_000),
            ],
            routed: vec![routed_at("route", 3_000)],
            errors: vec![ReplayedLlmError {
                binding: "alpha".to_string(),
                route: "route".to_string(),
                model: "served".to_string(),
                at: 4_000,
                class: LlmErrorClass::Timeout,
            }],
        };
        assert!(
            store
                .apply_usage_replay_batch(generation, batch, 5_000)
                .is_none(),
            "a Legacy row refuses the batch"
        );
        assert!(store.token_usage.is_empty(), "no usage row is applied");
        assert!(store.model_calls.is_empty(), "no bucket is counted");
        assert!(store.request_traffic_snapshot(5_000).requests.is_empty());

        // A later valid batch with the same generation still applies.
        let valid = UsageReplayBatch {
            usage: vec![frozen_row("alpha", "route", 1_000)],
            ..Default::default()
        };
        assert!(
            store
                .apply_usage_replay_batch(generation, valid, 5_000)
                .is_some()
        );
        assert_eq!(store.token_usage.len(), 1);
    }

    #[test]
    fn a_live_record_with_an_invalid_price_is_unpriced_and_never_shows_an_invalid_cost() {
        use crate::observability::usage_journal::{AllowedNames, JournalPolicy, UsageJournal};

        let cases = [
            ("a NaN cost", f64::NAN, "USD"),
            ("a negative cost", -1.0, "USD"),
            ("a bad currency", 0.5, "usd"),
        ];
        for (label, total_cost, currency) in cases {
            let temp = crate::sensitive_file::private_test_tempdir().unwrap();
            let dir = temp.path().join("logs");
            let journal = Arc::new(
                UsageJournal::open_with_allowed_names(
                    dir.clone(),
                    JournalPolicy::default(),
                    "test-build",
                    AllowedNames::default(),
                )
                .unwrap(),
            );
            let pricing = Arc::new(crate::observability::pricing_catalog::RecordPricing::new(
                crate::config::ModelWardenConfig::default_valid(),
                crate::models_dev::Catalog::empty(),
            ));
            let attachment = Arc::new(UsageAttachment::new(journal.clone(), pricing));
            let invalid = StoredPrice {
                prompt_cost: total_cost,
                completion_cost: 0.0,
                cache_cost: 0.0,
                total_cost,
                currency: currency.to_string(),
                source: StoredPriceSource::None,
                catalog_fetched_at: None,
                unpriced: false,
                model_estimated: false,
                cache_estimated: false,
                cache_unpriced: false,
                long_prompt_estimated: false,
                incomplete_usage: false,
            };
            let usage = served_usage("alpha", "route", None, 10);
            let mut store = ObservabilityStore::new();
            store.set_usage_attachment(Some(attachment.clone()));
            store.record_token_usage_journaled(usage, Some(attachment), Some(invalid));

            assert!(
                matches!(
                    store.token_usage[0].record_price,
                    RecordPrice::Unpriced(UnpricedReason::InvalidPrice)
                ),
                "{label}: the live record is unpriced"
            );
            let records = store.get_cost_records(
                43_200,
                &crate::observability::pricing_catalog::empty_pricing_table(),
            );
            assert_eq!(records.len(), 1);
            assert!(records[0].unpriced, "{label}");
            assert_eq!(records[0].total_cost, 0.0, "{label}: no invalid cost");
            assert!(records[0].total_cost.is_finite(), "{label}");
            assert_eq!(records[0].currency, None, "{label}: no currency");

            journal.flush().unwrap();
            let line = journal_line_kinds(&dir);
            assert_eq!(line.len(), 2, "{label}: a start and the usage line");
            let usage_line = &line[1];
            assert!(
                usage_line.get("price").is_none() || usage_line["price"].is_null(),
                "{label}: the journal line has no price"
            );
        }
    }

    fn journal_line_kinds(dir: &std::path::Path) -> Vec<serde_json::Value> {
        let mut lines = Vec::new();
        let Ok(entries) = std::fs::read_dir(dir) else {
            return lines;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !(name.starts_with("usage-") && name.ends_with(".jsonl")) {
                continue;
            }
            let text = std::fs::read_to_string(entry.path()).unwrap();
            for line in text.lines().filter(|line| !line.trim().is_empty()) {
                lines.push(serde_json::from_str(line).unwrap());
            }
        }
        lines
    }

    #[test]
    fn replayed_older_minutes_never_evict_live_buckets() {
        let mut store = ObservabilityStore::new_with_config(1, 100, 100, 43_200);
        let now = now_minute();
        store.record_routed_request(routed_at("route", now));
        let generation = store.begin_usage_replay().unwrap();
        // An older minute: the bucket list is full, so the counted minute is the
        // one dropped and the live minute stays.
        let applied = store
            .apply_usage_replay_batch(
                generation,
                UsageReplayBatch {
                    routed: vec![routed_at("route", now - 600)],
                    ..Default::default()
                },
                now,
            )
            .unwrap();
        assert_eq!(applied.bucket_cap_dropped, 1);
        let rows = store.get_model_list(43_200);
        assert_eq!(
            rows.iter().map(|row| row.llm_requests).sum::<u64>(),
            1,
            "the live bucket survives"
        );
    }

    #[test]
    fn a_full_replay_leaves_room_for_a_new_live_key() {
        let mut store = ObservabilityStore::new_with_config(43_200, 100, 10, 43_200);
        let now = now_minute();
        let generation = store.begin_usage_replay().unwrap();
        let mut routed = Vec::new();
        for index in 0..12 {
            routed.push(routed_at(&format!("route-{index}"), now));
        }
        let applied = store
            .apply_usage_replay_batch(
                generation,
                UsageReplayBatch {
                    routed,
                    ..Default::default()
                },
                now,
            )
            .unwrap();
        assert!(
            applied.model_row_cap_skipped > 0,
            "the key cap skipped rows"
        );

        // A live key still fits: the replay kept the last tenth free.
        store.record_routed_request(routed_at("live-route", now));
        let rows = store.get_model_list(43_200);
        assert!(
            rows.iter()
                .any(|row| row.model == "live-route" && row.llm_requests == 1),
            "the new live key is counted: {rows:?}"
        );
    }

    #[test]
    fn the_reported_usage_drop_equals_the_rows_missing() {
        let mut store = ObservabilityStore::new_with_config(43_200, 2, 100, 43_200);
        let generation = store.begin_usage_replay().unwrap();
        let first = store
            .apply_usage_replay_batch(
                generation,
                UsageReplayBatch {
                    usage: vec![
                        frozen_row("alpha", "route", 2_000),
                        frozen_row("alpha", "route", 1_000),
                    ],
                    ..Default::default()
                },
                10_000,
            )
            .unwrap();
        assert_eq!(first.usage_applied, 2);
        assert_eq!(first.usage_dropped_cap, 0);
        assert_eq!(first.oldest_applied_usage_at, Some(1_000));

        // Two live rows evict the two replayed ones.
        store.record_token_usage(replay_usage("live", "live", 9_000));
        store.record_token_usage(replay_usage("live", "live", 9_100));

        let second = store
            .apply_usage_replay_batch(
                generation,
                UsageReplayBatch {
                    usage: vec![
                        frozen_row("alpha", "route", 4_000),
                        frozen_row("alpha", "route", 3_000),
                    ],
                    ..Default::default()
                },
                10_000,
            )
            .unwrap();
        assert_eq!(second.usage_applied, 0);
        assert_eq!(second.usage_dropped_cap, 2, "both rows were dropped");
        assert_eq!(second.oldest_applied_usage_at, None);
    }

    #[test]
    fn live_rows_evicting_replayed_rows_between_chunks_move_since_to_the_oldest_held_row() {
        let mut store = ObservabilityStore::new_with_config(43_200, 2, 100, 43_200);
        let generation = store.begin_usage_replay().unwrap();
        store
            .apply_usage_replay_batch(
                generation,
                UsageReplayBatch {
                    usage: vec![
                        frozen_row("alpha", "route", 1_000),
                        frozen_row("alpha", "route", 2_000),
                    ],
                    ..Default::default()
                },
                10_000,
            )
            .unwrap();
        // Live rows evict the replayed ones; the second chunk has no room.
        store.record_token_usage(replay_usage("live", "live", 8_000));
        store.record_token_usage(replay_usage("live", "live", 9_000));
        let second = store
            .apply_usage_replay_batch(
                generation,
                UsageReplayBatch {
                    usage: vec![frozen_row("alpha", "route", 3_000)],
                    ..Default::default()
                },
                10_000,
            )
            .unwrap();
        assert_eq!(second.usage_dropped_cap, 1);

        assert!(store.set_usage_history_for(
            generation,
            UsageHistoryCoverage {
                restoring: false,
                collection_since: Some(500),
                oldest_record_at: Some(1_000),
                partial: false,
                gaps: Vec::new(),
            }
        ));
        let coverage = store.usage_history();
        assert_eq!(
            coverage.collection_since,
            Some(8_000),
            "since is the oldest row the store still holds"
        );
        assert!(coverage.partial, "{:?}", coverage.gaps);
    }

    #[test]
    fn a_chunk_that_fits_exactly_then_live_eviction_before_publication_is_partial() {
        let mut store = ObservabilityStore::new_with_config(43_200, 2, 100, 43_200);
        let generation = store.begin_usage_replay().unwrap();
        let applied = store
            .apply_usage_replay_batch(
                generation,
                UsageReplayBatch {
                    usage: vec![
                        frozen_row("alpha", "route", 1_000),
                        frozen_row("alpha", "route", 2_000),
                    ],
                    ..Default::default()
                },
                10_000,
            )
            .unwrap();
        assert_eq!(applied.usage_dropped_cap, 0);

        // One live row evicts one replayed row before the publication.
        store.record_token_usage(replay_usage("live", "live", 9_000));

        assert!(store.set_usage_history_for(
            generation,
            UsageHistoryCoverage {
                restoring: false,
                collection_since: Some(500),
                oldest_record_at: Some(1_000),
                partial: false,
                gaps: Vec::new(),
            }
        ));
        let coverage = store.usage_history();
        assert!(coverage.partial, "{:?}", coverage.gaps);
        assert_eq!(
            coverage.collection_since,
            Some(1_000),
            "since is the oldest row the store still holds"
        );
        assert_eq!(coverage_gap(coverage, REASON_USAGE_EVICTED), Some(1));
    }

    #[test]
    fn an_eviction_of_one_of_two_rows_with_the_same_time_is_still_partial() {
        let mut store = ObservabilityStore::new_with_config(43_200, 2, 100, 43_200);
        let generation = store.begin_usage_replay().unwrap();
        store
            .apply_usage_replay_batch(
                generation,
                UsageReplayBatch {
                    usage: vec![
                        frozen_row("alpha", "route", 1_000),
                        frozen_row("alpha", "route", 1_000),
                    ],
                    ..Default::default()
                },
                10_000,
            )
            .unwrap();
        // One live row evicts exactly one of the two equal-time rows, so the
        // oldest held time does not change.
        store.record_token_usage(replay_usage("live", "live", 9_000));

        assert!(store.set_usage_history_for(
            generation,
            UsageHistoryCoverage {
                restoring: false,
                collection_since: Some(500),
                oldest_record_at: Some(1_000),
                partial: false,
                gaps: Vec::new(),
            }
        ));
        let coverage = store.usage_history();
        assert!(coverage.partial, "{:?}", coverage.gaps);
        assert_eq!(coverage.collection_since, Some(1_000));
        assert_eq!(coverage_gap(coverage, REASON_USAGE_EVICTED), Some(1));
    }

    #[test]
    fn a_refusal_with_nothing_applied_claims_no_since() {
        let mut store = ObservabilityStore::new();
        let generation = store.begin_usage_replay().unwrap();
        let refused = store.apply_usage_replay_batch(
            generation,
            UsageReplayBatch {
                usage: vec![legacy_row("alpha", "route", 1_000)],
                ..Default::default()
            },
            10_000,
        );
        assert!(refused.is_none());

        assert!(store.set_usage_history_for(
            generation,
            UsageHistoryCoverage {
                restoring: false,
                collection_since: Some(500),
                oldest_record_at: None,
                partial: false,
                gaps: Vec::new(),
            }
        ));
        let coverage = store.usage_history();
        assert_eq!(coverage.collection_since, None, "no usage was restored");
        assert!(coverage.partial, "{:?}", coverage.gaps);
    }

    #[test]
    fn a_refusal_after_rows_were_applied_moves_since_to_the_oldest_held_row() {
        let mut store = ObservabilityStore::new();
        let generation = store.begin_usage_replay().unwrap();
        // One valid row is applied.
        let applied = store
            .apply_usage_replay_batch(
                generation,
                UsageReplayBatch {
                    usage: vec![frozen_row("alpha", "route", 1_000)],
                    ..Default::default()
                },
                10_000,
            )
            .unwrap();
        assert_eq!(applied.usage_applied, 1);
        // Then a batch with a Legacy row is refused.
        let refused = store.apply_usage_replay_batch(
            generation,
            UsageReplayBatch {
                usage: vec![legacy_row("alpha", "route", 2_000)],
                ..Default::default()
            },
            10_000,
        );
        assert!(refused.is_none());

        // The pass publishes a "since" older than every applied row: the
        // refusal keeps the older days out, so the store's rows decide.
        assert!(store.set_usage_history_for(
            generation,
            UsageHistoryCoverage {
                restoring: false,
                collection_since: Some(500),
                oldest_record_at: Some(1_000),
                partial: false,
                gaps: Vec::new(),
            }
        ));
        let coverage = store.usage_history();
        assert_eq!(
            coverage.collection_since,
            Some(1_000),
            "since is the oldest row the store holds"
        );
        assert!(coverage.partial, "{:?}", coverage.gaps);
        assert_eq!(
            coverage_gap(coverage, REASON_USAGE_EVICTED),
            None,
            "a refusal alone adds no eviction gap"
        );
    }

    #[test]
    fn evictions_outside_a_pass_are_not_counted() {
        let mut store = ObservabilityStore::new_with_config(43_200, 1, 100, 43_200);
        // An eviction before the pass starts is not the pass's business.
        store.record_token_usage(replay_usage("live", "live", 1_000));
        store.record_token_usage(replay_usage("live", "live", 2_000));
        let generation = store.begin_usage_replay().unwrap();
        store
            .apply_usage_replay_batch(
                generation,
                UsageReplayBatch {
                    routed: vec![routed_at("route", 3_000)],
                    ..Default::default()
                },
                10_000,
            )
            .unwrap();
        assert!(store.set_usage_history_for(
            generation,
            UsageHistoryCoverage {
                restoring: false,
                collection_since: Some(500),
                oldest_record_at: Some(3_000),
                partial: false,
                gaps: Vec::new(),
            }
        ));
        let coverage = store.usage_history().clone();
        assert_eq!(coverage_gap(&coverage, REASON_USAGE_EVICTED), None);
        assert!(!coverage.partial, "{:?}", coverage.gaps);

        // An eviction after the publication is not counted either.
        store.record_token_usage(replay_usage("live", "live", 4_000));
        assert_eq!(store.usage_history(), &coverage);
    }

    #[test]
    fn zero_usage_rows_applied_after_a_drop_claims_no_since() {
        let mut store = ObservabilityStore::new_with_config(43_200, 0, 100, 43_200);
        let usage_since = store.usage_since;
        let generation = store.begin_usage_replay().unwrap();
        let applied = store
            .apply_usage_replay_batch(
                generation,
                UsageReplayBatch {
                    usage: vec![frozen_row("alpha", "route", 1_000)],
                    ..Default::default()
                },
                10_000,
            )
            .unwrap();
        assert_eq!(applied.usage_applied, 0);
        assert_eq!(applied.usage_dropped_cap, 1);

        assert!(store.set_usage_history_for(
            generation,
            UsageHistoryCoverage {
                restoring: false,
                collection_since: Some(500),
                oldest_record_at: None,
                partial: false,
                gaps: Vec::new(),
            }
        ));
        let coverage = store.usage_history();
        assert_eq!(coverage.collection_since, None);
        assert!(coverage.partial, "{:?}", coverage.gaps);
        assert_eq!(store.usage_since, usage_since, "today's since stays");
    }

    #[test]
    fn a_journal_without_usage_rows_keeps_the_start_and_is_not_partial_for_it() {
        let mut store = ObservabilityStore::new();
        let generation = store.begin_usage_replay().unwrap();
        store
            .apply_usage_replay_batch(
                generation,
                UsageReplayBatch {
                    routed: vec![routed_at("route", 3_000)],
                    ..Default::default()
                },
                10_000,
            )
            .unwrap();
        assert!(store.set_usage_history_for(
            generation,
            UsageHistoryCoverage {
                restoring: false,
                collection_since: Some(500),
                oldest_record_at: Some(3_000),
                partial: false,
                gaps: Vec::new(),
            }
        ));
        let coverage = store.usage_history();
        assert_eq!(coverage.collection_since, Some(500));
        assert!(!coverage.partial, "{:?}", coverage.gaps);
    }

    #[test]
    fn a_frozen_unpriced_record_has_no_currency() {
        let mut store = ObservabilityStore::new();
        let mut usage = replay_usage("alpha", "route", now_minute());
        usage.record_price = RecordPrice::Frozen(StoredPrice {
            prompt_cost: 0.0,
            completion_cost: 0.0,
            cache_cost: 0.0,
            total_cost: 0.0,
            currency: "USD".to_string(),
            source: StoredPriceSource::None,
            catalog_fetched_at: None,
            unpriced: true,
            model_estimated: false,
            cache_estimated: false,
            cache_unpriced: false,
            long_prompt_estimated: false,
            incomplete_usage: false,
        });
        store.record_token_usage(usage);
        let records = store.get_cost_records(
            43_200,
            &crate::observability::pricing_catalog::empty_pricing_table(),
        );
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].price_basis, PriceBasis::Frozen);
        assert!(records[0].unpriced);
        assert_eq!(records[0].currency, None, "one shape for no cost");
        assert_eq!(records[0].total_cost, 0.0);
    }

    #[test]
    fn only_the_first_usage_replay_runs() {
        let mut store = ObservabilityStore::new();
        let generation = store.begin_usage_replay().expect("the first pass");
        assert!(store.begin_usage_replay().is_none());
        let mut batch = UsageReplayBatch::default();
        batch
            .usage
            .push(replay_usage("replay", "one", 1_700_000_000));
        assert!(
            store
                .apply_usage_replay_batch(generation, batch, 1_700_000_100)
                .is_some()
        );
        assert_eq!(store.token_usage.len(), 1);
        assert!(store.begin_usage_replay().is_none());
        assert_eq!(store.token_usage.len(), 1, "nothing is applied twice");
    }

    #[test]
    fn a_pending_recovery_is_finalized_by_the_one_real_pass() {
        let mut store = ObservabilityStore::new();
        store.mark_usage_replay_pending();
        assert!(store.usage_history().restoring);
        assert!(store.usage_history().partial);

        let generation = store.begin_usage_replay().expect("the real pass begins");
        assert!(
            store.begin_usage_replay().is_none(),
            "only one pass ever runs"
        );
        assert!(store.set_usage_history_for(
            generation,
            UsageHistoryCoverage {
                restoring: true,
                collection_since: Some(1_000),
                oldest_record_at: Some(2_000),
                partial: false,
                gaps: Vec::new(),
            }
        ));
        let coverage = store.usage_history();
        assert!(!coverage.restoring, "the real pass clears restoring");
        assert!(!coverage.partial, "a complete pass is not partial");
        assert_eq!(coverage.collection_since, Some(1_000));
        assert_eq!(coverage.oldest_record_at, Some(2_000));
    }

    #[test]
    fn a_failed_snapshot_publishes_a_redacted_partial_and_consumes_the_pass() {
        let mut store = ObservabilityStore::new();
        store.mark_usage_replay_pending();
        assert!(store.fail_pending_usage_replay("usage_snapshot_unreadable"));

        let coverage = store.usage_history();
        assert!(
            !coverage.restoring,
            "a failed snapshot is not still restoring"
        );
        assert!(coverage.partial, "a failed snapshot never looks complete");
        assert_eq!(coverage.collection_since, None);
        assert_eq!(coverage.oldest_record_at, None);
        assert_eq!(coverage.gaps.len(), 1);
        assert_eq!(coverage.gaps[0].reason, "usage_snapshot_unreadable");
        assert_eq!(coverage.gaps[0].at, None);

        assert!(
            store.begin_usage_replay().is_none(),
            "a failed snapshot consumes the one pass"
        );
        assert!(
            !store.fail_pending_usage_replay("usage_snapshot_config_unavailable"),
            "a later failure cannot overwrite the finalized coverage"
        );
        assert_eq!(
            store.usage_history().gaps[0].reason,
            "usage_snapshot_unreadable"
        );
    }

    #[test]
    fn a_config_failure_from_a_clean_store_is_also_partial() {
        let mut store = ObservabilityStore::new();
        assert!(store.fail_pending_usage_replay("usage_snapshot_config_unavailable"));
        let coverage = store.usage_history();
        assert!(!coverage.restoring);
        assert!(coverage.partial);
        assert_eq!(coverage.gaps[0].reason, "usage_snapshot_config_unavailable");
    }

    #[test]
    fn abort_incomplete_usage_replay_handles_pending_running_and_finalized() {
        // Clean store (nothing pending/running): no-op.
        let mut clean = ObservabilityStore::new();
        assert!(!clean.abort_incomplete_usage_replay("usage_replay_aborted"));
        assert!(!clean.usage_history().restoring);
        assert!(!clean.usage_history().partial);

        // Pending (before begin_usage_replay): consumes pass and marks partial.
        let mut pending = ObservabilityStore::new();
        pending.mark_usage_replay_pending();
        assert!(pending.abort_incomplete_usage_replay("usage_replay_aborted"));
        assert!(!pending.usage_history().restoring);
        assert!(pending.usage_history().partial);
        assert_eq!(
            pending.usage_history().gaps[0].reason,
            "usage_replay_aborted"
        );
        assert!(pending.begin_usage_replay().is_none());

        // In-flight (after begin_usage_replay): clears restoring + running and marks partial.
        let mut running = ObservabilityStore::new();
        let generation = running.begin_usage_replay().unwrap();
        assert!(running.usage_replay_running);
        assert!(running.abort_incomplete_usage_replay("usage_replay_aborted"));
        assert!(!running.usage_replay_running);
        assert!(!running.usage_history().restoring);
        assert!(running.usage_history().partial);
        assert_eq!(
            running.usage_history().gaps[0].reason,
            "usage_replay_aborted"
        );
        assert!(running.usage_replay_generation_is(generation));
        // Second abort after finalization is a no-op.
        assert!(!running.abort_incomplete_usage_replay("usage_snapshot_unreadable"));
        assert_eq!(
            running.usage_history().gaps[0].reason,
            "usage_replay_aborted"
        );

        // Complete pass is never overwritten by abort.
        let mut complete = ObservabilityStore::new();
        let complete_gen = complete.begin_usage_replay().unwrap();
        assert!(complete.set_usage_history_for(
            complete_gen,
            UsageHistoryCoverage {
                restoring: false,
                collection_since: Some(1_000),
                oldest_record_at: Some(2_000),
                partial: false,
                gaps: Vec::new(),
            }
        ));
        assert!(!complete.abort_incomplete_usage_replay("usage_replay_aborted"));
        assert!(!complete.usage_history().partial);
        assert_eq!(complete.usage_history().collection_since, Some(1_000));
    }

    #[test]
    fn a_superseded_or_unknown_generation_applies_nothing() {
        let mut store = ObservabilityStore::new();
        let generation = store.begin_usage_replay().unwrap();
        let now = now_minute();
        let usage_since = store.usage_since;
        let history = store.usage_history().clone();

        let mut batch = UsageReplayBatch::default();
        batch.usage.push(replay_usage("replay", "one", now - 10));
        batch.routed.push(RoutedRequest {
            recorded_at: now - 10,
            route: "route".to_string(),
            model: "model".to_string(),
            provider: "binding".to_string(),
            session_id: None,
        });
        batch.errors.push(ReplayedLlmError {
            binding: "binding".to_string(),
            route: "route".to_string(),
            model: "model".to_string(),
            at: now - 10,
            class: LlmErrorClass::Timeout,
        });

        assert!(
            store
                .apply_usage_replay_batch(generation + 1, batch, now)
                .is_none()
        );
        assert!(store.token_usage.is_empty());
        assert!(store.model_calls.is_empty());
        assert!(store.request_traffic_snapshot(now).requests.is_empty());
        assert_eq!(store.usage_history(), &history);
        assert_eq!(store.usage_since, usage_since);

        let coverage = UsageHistoryCoverage {
            restoring: false,
            collection_since: Some(usage_since - 3_600),
            oldest_record_at: None,
            partial: false,
            gaps: Vec::new(),
        };
        assert!(!store.set_usage_history_for(generation + 1, coverage));
        assert_eq!(store.usage_history(), &history);
        assert_eq!(store.usage_since, usage_since);
    }

    #[test]
    fn replayed_rows_never_evict_live_rows() {
        let mut store = ObservabilityStore::new_with_config(43_200, 3, 1_000, 43_200);
        store.record_token_usage(replay_usage("live", "live-route", 10_000));
        let generation = store.begin_usage_replay().unwrap();

        let mut batch = UsageReplayBatch::default();
        for at in [3_000, 2_000, 1_000] {
            batch.usage.push(replay_usage("replay", "route", at));
        }
        assert!(
            store
                .apply_usage_replay_batch(generation, batch, 10_000)
                .is_some()
        );

        assert_eq!(store.token_usage.len(), 3);
        let ats: Vec<i64> = store.token_usage.iter().map(|u| u.recorded_at).collect();
        assert_eq!(ats, vec![2_000, 3_000, 10_000]);
        assert!(store.token_usage.iter().any(|u| u.model == "live-route"));
        assert!(
            !store.token_usage.iter().any(|u| u.recorded_at == 1_000),
            "only the newest room rows of the batch are applied"
        );
    }

    #[test]
    fn live_rows_after_a_capped_replay_evict_the_oldest_replayed_rows_first() {
        let mut store = ObservabilityStore::new_with_config(43_200, 2, 1_000, 43_200);
        let generation = store.begin_usage_replay().unwrap();
        let mut batch = UsageReplayBatch::default();
        for at in [200, 100] {
            batch.usage.push(replay_usage("replay", "route", at));
        }
        assert!(
            store
                .apply_usage_replay_batch(generation, batch, 300)
                .is_some()
        );
        assert_eq!(
            store
                .token_usage
                .iter()
                .map(|u| u.recorded_at)
                .collect::<Vec<_>>(),
            vec![100, 200]
        );

        store.record_token_usage(replay_usage("live", "live-route", 300));
        assert_eq!(
            store
                .token_usage
                .iter()
                .map(|u| u.recorded_at)
                .collect::<Vec<_>>(),
            vec![200, 300],
            "the oldest replayed row is evicted first"
        );
        assert!(store.token_usage.iter().any(|u| u.model == "live-route"));
    }

    #[test]
    fn a_replayed_routed_record_older_than_a_day_counts_but_stays_out_of_the_ledger() {
        let mut store = ObservabilityStore::new();
        let generation = store.begin_usage_replay().unwrap();
        let now = now_minute();
        let recent = RoutedRequest {
            recorded_at: now - 60,
            route: "r-recent".to_string(),
            model: "model".to_string(),
            provider: "binding".to_string(),
            session_id: None,
        };
        let old = RoutedRequest {
            recorded_at: now - 86_401,
            route: "r-old".to_string(),
            model: "model".to_string(),
            provider: "binding".to_string(),
            session_id: None,
        };
        let batch = UsageReplayBatch {
            routed: vec![recent, old],
            ..Default::default()
        };
        assert!(
            store
                .apply_usage_replay_batch(generation, batch, now)
                .is_some()
        );

        let counted: u64 = store
            .get_model_list(43_200)
            .iter()
            .map(|row| row.llm_requests)
            .sum();
        assert_eq!(counted, 2, "both get their 30-day request bucket");
        let ledger = store.request_traffic_snapshot(now);
        assert_eq!(ledger.requests.len(), 1);
        assert_eq!(ledger.requests[0].route, "r-recent");
    }

    #[test]
    fn coverage_is_restoring_until_the_final_guarded_set_and_lowers_usage_since_only_then() {
        let mut store = ObservabilityStore::new();
        let before = store.usage_since;
        let generation = store.begin_usage_replay().unwrap();
        assert!(store.usage_history().restoring);
        assert!(store.usage_history().partial);
        assert_eq!(store.usage_since, before);

        let coverage = UsageHistoryCoverage {
            // The store clears it: only the store knows the pass is done.
            restoring: true,
            collection_since: Some(before - 3_600),
            oldest_record_at: Some(before - 10),
            partial: false,
            gaps: vec![UsageHistoryGap {
                reason: "deadline",
                at: None,
                dropped_at_least: None,
            }],
        };
        assert!(!store.set_usage_history_for(generation + 1, coverage.clone()));
        assert!(store.usage_history().restoring);
        assert_eq!(store.usage_since, before, "a refused set changes nothing");

        assert!(store.set_usage_history_for(generation, coverage));
        assert!(!store.usage_history().restoring);
        assert_eq!(store.usage_history().collection_since, Some(before - 3_600));
        assert_eq!(store.usage_history().gaps.len(), 1);
        assert_eq!(store.usage_since, (before - 3_600) / 60 * 60);

        let raised = UsageHistoryCoverage {
            collection_since: Some(before + 3_600),
            ..Default::default()
        };
        assert!(store.set_usage_history_for(generation, raised));
        assert_eq!(
            store.usage_since,
            (before - 3_600) / 60 * 60,
            "usage_since is only ever lowered"
        );
    }

    #[test]
    fn model_rows_accumulate_reasoning_tokens_and_cost_record_uses_historical_pricing() {
        let mut store = ObservabilityStore::new();
        let now = now_minute();
        store.record_token_usage(TokenUsage {
            provider: "openai".into(),
            model: "gpt-5".into(),
            upstream_model: Some("gpt-5".into()),
            prompt_tokens: 1000,
            completion_tokens: 400,
            total_tokens: 1400,
            reasoning_tokens: Some(150),
            client_harness: Some("Claude Code".into()),
            recorded_at: now - 120,
            input_output_complete: Some(true),
            ..Default::default()
        });
        // Legacy row without upstream_model merges into the named row above.
        store.record_token_usage(TokenUsage {
            provider: "openai".into(),
            model: "gpt-5".into(),
            upstream_model: None,
            prompt_tokens: 500,
            completion_tokens: 100,
            total_tokens: 600,
            reasoning_tokens: Some(25),
            client_harness: Some("EvilRaw/1.0".into()),
            recorded_at: now - 60,
            input_output_complete: Some(true),
            ..Default::default()
        });

        let rows = store.get_model_list(60);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].reasoning_tokens, 175);

        let stored: Vec<_> = store.token_usage_iter().collect();
        assert_eq!(stored[0].client_harness.as_deref(), Some("claude-code"));
        assert_eq!(stored[1].client_harness.as_deref(), Some("<unlisted>"));

        let t_cutoff = crate::observability::pricing::parse_effective_from_unix(
            &chrono::DateTime::from_timestamp(now - 90, 0)
                .unwrap()
                .to_rfc3339(),
        )
        .unwrap();
        assert_eq!(t_cutoff, now - 90);
        let pricing = PricingTable {
            default_unknown_model_price: None,
            models: vec![
                ModelPriceEntry {
                    provider: "openai".into(),
                    model: "gpt-5".into(),
                    effective_from: None,
                    price: ModelPrice {
                        input_per_1k_tokens: 1.0,
                        output_per_1k_tokens: 2.0,
                        currency: "USD".into(),
                        cache: None,
                        tiers: vec![],
                    },
                },
                ModelPriceEntry {
                    provider: "openai".into(),
                    model: "gpt-5".into(),
                    effective_from: Some(
                        chrono::DateTime::from_timestamp(now - 90, 0)
                            .unwrap()
                            .to_rfc3339(),
                    ),
                    price: ModelPrice {
                        input_per_1k_tokens: 4.0,
                        output_per_1k_tokens: 8.0,
                        currency: "USD".into(),
                        cache: None,
                        tiers: vec![],
                    },
                },
            ],
        };
        let costs = store.get_cost_records(60, &pricing);
        assert_eq!(costs.len(), 2);
        // First record (now - 120): baseline 1.0/1k in + 2.0/1k out = 1.0 + 0.8 = 1.8
        assert!((costs[0].total_cost - 1.8).abs() < 1e-6);
        // Second record (now - 60): post-cutoff 4.0/1k in + 8.0/1k out = 2.0 + 0.8 = 2.8
        assert!((costs[1].total_cost - 2.8).abs() < 1e-6);
    }

    #[test]
    fn r45_a2_ingest_replay_batch_deduplicates_non_nil_event_ids() {
        let mut store = ObservabilityStore::new();
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let make_row = |event_id: uuid::Uuid| {
            serde_json::from_value::<ReplayAuditRow>(serde_json::json!({
                "timestamp": now,
                "event_id": event_id,
                "session_id": "s1",
                "provider": "openai",
                "model": "m1",
                "tool_name": "bash",
                "tool_args_redacted": {},
                "heuristic_result": "none",
                "final_action": "Allow",
                "risk_level": "low",
                "latency_ms": 10
            }))
            .expect("valid replay row")
        };

        let id1 = uuid::Uuid::new_v4();
        let id2 = uuid::Uuid::new_v4();
        let gen1 = store.begin_replay_pass();
        assert!(store.ingest_replay_batch(gen1, &[make_row(id1)]));
        // Replaying the same event id in the same pass or a new pass must not double-count.
        assert!(store.ingest_replay_batch(gen1, &[make_row(id1)]));
        let gen2 = store.begin_replay_pass();
        assert!(store.ingest_replay_batch(gen2, &[make_row(id1), make_row(id2)]));
        // Legacy rows without event_id (Uuid::nil) remain accepted.
        assert!(store.ingest_replay_batch(gen2, &[make_row(uuid::Uuid::nil())]));

        let models = store.get_model_list(1440);
        let m1 = models.iter().find(|m| m.model == "m1").expect("m1 bucket");
        assert_eq!(m1.total_calls, 3, "expected id1 once + id2 + nil row");
    }
}
