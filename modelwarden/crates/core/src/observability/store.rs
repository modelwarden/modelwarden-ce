//! Baseline in-memory request/tool counts, P50/P95 latency and heatmap.
use crate::observability::request_traffic::{
    RequestTrafficLedger, RequestTrafficSnapshot, RoutedRequest,
};
use crate::types::AuditEvent;
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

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
    /// Client LLM requests where every binding failed (row 44c), shown on
    /// the last binding tried.
    pub llm_request_errors: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObservabilityMetricSnapshot {
    pub window_start: i64,
    pub window_end: i64,
    pub total_calls: u64,
    pub total_allowed: u64,
    pub total_denied: u64,
    pub total_ask: u64,
    pub total_errors: u64,
    pub block_rate: f64,
    pub allow_rate: f64,
    pub error_rate: f64,
    /// Mean decision latency of the window's calls (0 with no calls). The
    /// latency anomaly reads this.
    pub avg_latency_ms: f64,
    pub by_provider: Vec<ProviderVolumeRow>,
}

#[derive(Debug, Clone, Serialize)]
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
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelVolumeRow {
    pub model: String,
    pub provider: String,
    pub upstream_model: String,
    pub total_calls: u64,
    pub total_allowed: u64,
    pub total_denied: u64,
    pub block_rate: f64,
    #[serde(skip_serializing_if = "is_zero_count")]
    pub legacy_merged_count: u64,
    pub llm_requests: u64,
    pub llm_request_errors: u64,
    /// The named model was attempted, but no upstream response was selected.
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
    /// or beside it (Anthropic). `None` means the wire format did not
    /// establish whether these counts overlap.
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
    /// `None` when the transport did not capture the served model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_model: Option<String>,
    /// What the call was for: a client request, or a judge call (Verifier
    /// ). Records from before it are requests.
    #[serde(default, skip_serializing_if = "UsagePurpose::is_request")]
    pub purpose: UsagePurpose,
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

/// The Models table's row key (row 44b): the binding that served the call,
/// the route it was asked through (the resolver's canonical key) and the
/// model the binding sent it to. Tool calls and routed requests use the
/// same identity without retaining token or cache counters.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ModelRowKey {
    binding: String,
    route: String,
    served: String,
}

impl ModelRowKey {
    /// A call's row: the binding is the configured upstream entry that
    /// answered. Only events with no upstream (a hook client's `hook:*`, or
    /// `modelwarden` itself) use their own provider; any other event without an
    /// upstream name goes in the unnamed-binding row, never a row keyed by the
    /// parser's provider. The route is the resolver's canonical key, else the
    /// route the client asked for, else the event's model. `None` when the
    /// event names no route.
    fn of_event(event: &AuditEvent, canonical: Option<&str>) -> Option<Self> {
        let provider = event.provider.trim();
        let upstream = first_named([event.upstream_provider_name.as_str()]);
        let route = first_named([
            canonical.unwrap_or_default(),
            &event.route_model,
            &event.model,
        ])?;
        // A served model is named only by an upstream that answered: a
        // ModelWarden refusal before any upstream, or a hook client's call,
        // never gets one invented.
        let (binding, served) = match upstream {
            Some(binding) => (binding, event.upstream_model.trim().to_string()),
            None if provider == "modelwarden" || provider.starts_with("hook:") => {
                (provider.to_string(), String::new())
            }
            None => (String::new(), event.upstream_model.trim().to_string()),
        };
        Some(Self {
            binding,
            route,
            served,
        })
    }
}

fn first_named<'a>(values: impl IntoIterator<Item = &'a str>) -> Option<String> {
    values
        .into_iter()
        .map(str::trim)
        .find(|value| !value.is_empty())
        .map(str::to_string)
}

/// Calls that do not name the served model join the one row of their binding and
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

fn empty_model_row(key: &ModelRowKey) -> ModelVolumeRow {
    ModelVolumeRow {
        model: key.route.clone(),
        provider: key.binding.clone(),
        upstream_model: key.served.clone(),
        total_calls: 0,
        total_allowed: 0,
        total_denied: 0,
        block_rate: 0.0,
        legacy_merged_count: 0,
        llm_requests: 0,
        llm_request_errors: 0,
        served_model_attempted: false,
    }
}

pub struct ObservabilityStore {
    metrics: HashMap<ObservabilityDimensionKey, Vec<ObservabilityMetricBucket>>,
    model_calls: HashMap<ModelRowKey, Vec<ObservabilityMetricBucket>>,
    latency_samples: HashMap<String, Vec<(i64, u64)>>,
    pub heatmap: [[u64; 24]; 7],
    max_buckets_per_key: usize,
    max_distinct_keys: usize,
    bucket_ttl_minutes: i64,
    request_traffic: RequestTrafficLedger,
}
impl Default for ObservabilityStore {
    fn default() -> Self {
        Self::new()
    }
}
impl ObservabilityStore {
    pub fn new() -> Self {
        Self::new_with_config(43200, 1000, 43200)
    }
    pub fn new_with_config(max_buckets: usize, max_keys: usize, ttl_minutes: i64) -> Self {
        Self {
            metrics: HashMap::new(),
            model_calls: HashMap::new(),
            latency_samples: HashMap::new(),
            heatmap: [[0; 24]; 7],
            max_buckets_per_key: max_buckets.max(1),
            max_distinct_keys: max_keys.max(1),
            bucket_ttl_minutes: ttl_minutes,
            request_traffic: RequestTrafficLedger::new(),
        }
    }
    pub fn record_routed_request(&mut self, request: RoutedRequest) {
        self.record_request_bucket(
            &request.provider,
            &request.route,
            &request.model,
            request.recorded_at,
            false,
        );
        self.request_traffic.record(request);
        self.prune_buckets();
    }
    pub fn record_llm_request_error(
        &mut self,
        binding: &str,
        route: &str,
        attempted_model: &str,
        at: i64,
    ) {
        self.record_request_bucket(binding, route, attempted_model, at, true);
        self.prune_buckets();
    }
    fn record_request_bucket(
        &mut self,
        binding: &str,
        route: &str,
        model: &str,
        at: i64,
        failed: bool,
    ) {
        let key = ModelRowKey {
            binding: binding.into(),
            route: route.into(),
            served: model.into(),
        };
        if self.model_calls.len() >= self.max_distinct_keys && !self.model_calls.contains_key(&key)
        {
            return;
        }
        add_llm_counter(
            self.model_calls.entry(key).or_default(),
            at / 60 * 60,
            self.max_buckets_per_key,
            failed,
        );
    }
    pub fn request_traffic_snapshot(&self, now: i64) -> RequestTrafficSnapshot {
        self.request_traffic.snapshot(now)
    }
    pub fn ingest_audit_event(&mut self, event: &AuditEvent) {
        let stored = event.route_canonical.trim();
        self.ingest_audit_event_with_canonical(event, (!stored.is_empty()).then_some(stored));
    }

    pub fn ingest_audit_event_with_canonical(
        &mut self,
        event: &AuditEvent,
        canonical_model: Option<&str>,
    ) {
        let timestamp_minute = match iso_to_minute_bucket(&event.timestamp) {
            Some(ts) => ts,
            None => {
                tracing::warn!(
                    timestamp = %event.timestamp,
                    "observability failed to parse audit timestamp"
                );
                return;
            }
        };

        let provider = if event.provider.is_empty() {
            "*"
        } else {
            &event.provider
        };
        let model = canonical_model
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .unwrap_or(&event.model);
        let model = if model.is_empty() { "*" } else { model };
        let action = event.final_action.as_str();

        let tool = &event.tool_name;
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
            tool_name: tool.clone(),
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
                tool_name: tool.clone(),
            });
        }

        let action_class = match classify_action(action) {
            // Enforcement refused this Ask (approval flow off): count the
            // outcome, as the dashboard's Blocked filter does.
            ActionClass::Asked if event.was_blocked() => ActionClass::Denied,
            class => class,
        };
        let action_allowed = matches!(action_class, ActionClass::Allowed);
        let action_denied = matches!(action_class, ActionClass::Denied);
        let action_asked = matches!(action_class, ActionClass::Asked);
        let action_error = matches!(action_class, ActionClass::Error);
        let latency_ms = event.latency_ms;

        let outcome = CallOutcome {
            allowed: action_allowed,
            denied: action_denied,
            asked: action_asked,
            error: action_error,
            latency_ms,
        };
        for key in keys {
            if self.metrics.len() >= self.max_distinct_keys && !self.metrics.contains_key(&key) {
                tracing::warn!(
                    max_distinct_keys = self.max_distinct_keys,
                    ?key,
                    "observability dimension key cap reached; skipping key"
                );
                continue;
            }
            let buckets = self.metrics.entry(key).or_default();
            add_call(buckets, timestamp_minute, outcome, self.max_buckets_per_key);
        }

        // The Models table counts calls by the key its usage records use
        // (row 44b); the dimensions above are unchanged.
        if let Some(row_key) = ModelRowKey::of_event(event, canonical_model) {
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

        let tool_latency_key = event.tool_name.clone();
        let samples = self.latency_samples.entry(tool_latency_key).or_default();
        samples.push((timestamp_minute, latency_ms));

        crate::observability::heatmap::update_heatmap(&mut self.heatmap, &event.timestamp);

        self.prune_buckets();
        self.prune_latency_samples();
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
            allow_rate,
            error_rate,
            avg_latency_ms,
            by_provider: by_provider_vec,
        }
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

    fn get_tool_latency_at(
        &self,
        tool_name: &str,
        window_minutes: u64,
        now: i64,
    ) -> Option<ToolLatencyWindow> {
        let samples = self.latency_samples.get(tool_name)?;
        let cutoff = window_cutoff(now, window_minutes);
        let filtered: Vec<(i64, u64)> = samples
            .iter()
            .copied()
            .filter(|(ts, _)| *ts >= cutoff)
            .collect();

        if filtered.is_empty() {
            return None;
        }

        let sample_count = filtered.len() as u64;
        let mut latencies: Vec<u64> = filtered.iter().map(|(_, l)| *l).collect();
        latencies.sort_unstable();

        let p50 = percentile(&latencies, 50);
        let p95 = percentile(&latencies, 95);

        Some(ToolLatencyWindow {
            tool_name: tool_name.to_string(),
            window_start: window_cutoff(now, window_minutes),
            window_end: now,
            sample_count,
            p50_ms: p50,
            p95_ms: p95,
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
        buckets
            .iter()
            .filter(|b| b.timestamp_minute >= cutoff)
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
        const MAX_SAMPLES_PER_TOOL: usize = 10_000;
        self.latency_samples.retain(|_, samples| {
            if samples.len() > MAX_SAMPLES_PER_TOOL {
                samples.sort_by_key(|(ts, _)| *ts);
                let excess = samples.len() - MAX_SAMPLES_PER_TOOL;
                samples.drain(..excess);
            }
            true
        });
    }

    pub fn get_model_list(&self, window_minutes: u64) -> Vec<ModelVolumeRow> {
        self.model_rows(window_minutes, now_minute())
    }

    fn model_rows(&self, window_minutes: u64, now: i64) -> Vec<ModelVolumeRow> {
        let mut rows: HashMap<ModelRowKey, ModelVolumeRow> = HashMap::new();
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
        let redirects = legacy_row_redirects(rows.keys());
        for (from, to) in &redirects {
            let Some(legacy) = rows.remove(from) else {
                continue;
            };
            if let Some(target) = rows.get_mut(to) {
                target.total_calls += legacy.total_calls;
                target.total_allowed += legacy.total_allowed;
                target.total_denied += legacy.total_denied;
                target.llm_requests += legacy.llm_requests;
                target.llm_request_errors += legacy.llm_request_errors;
                target.legacy_merged_count += legacy.total_calls;
            }
        }
        let mut result: Vec<ModelVolumeRow> = rows
            .into_values()
            .map(|mut row| {
                row.block_rate = if row.total_calls > 0 {
                    row.total_denied as f64 / row.total_calls as f64
                } else {
                    0.0
                };
                row.served_model_attempted =
                    row.total_calls == 0 && row.llm_requests == 0 && row.llm_request_errors > 0;
                row
            })
            .collect();
        result.sort_by(|a, b| {
            b.total_calls
                .cmp(&a.total_calls)
                .then_with(|| b.llm_requests.cmp(&a.llm_requests))
                .then_with(|| a.provider.cmp(&b.provider))
                .then_with(|| a.model.cmp(&b.model))
                .then_with(|| a.upstream_model.cmp(&b.upstream_model))
        });
        result
    }
}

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

fn percentile(sorted: &[u64], p: u64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64) * (p as f64) / 100.0).ceil() as usize;
    let idx = idx.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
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

    /// A Codex hook patch's rows carry `hook:codex` in the provider and the
    /// model, and the client in `upstream_provider_name`, so every view is one
    /// Models row under the hook, never a second row keyed by the views'
    /// `openai_responses` wire provider.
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

    #[test]
    fn get_model_list_keeps_provider_dimension_for_basic_request_counts() {
        let mut store = ObservabilityStore::new();
        store.ingest_audit_event(&make_event("openai", "gpt-4o", "bash", "allow", 10));
        store.record_routed_request(RoutedRequest {
            provider: "mock-provider".into(),
            route: "gpt-4o".into(),
            model: "served-model".into(),
            recorded_at: now_minute(),
            session_id: None,
        });
        let models = store.get_model_list(1440);
        assert_eq!(models.len(), 2);
        let forwarded = models
            .iter()
            .find(|row| row.provider == "mock-provider")
            .unwrap();
        assert_eq!(forwarded.llm_requests, 1);
        assert_eq!(forwarded.total_calls, 0);
        assert_eq!(forwarded.upstream_model, "served-model");
        assert!(models.iter().all(|row| row.provider != "openai"));
        assert_eq!(
            models
                .iter()
                .find(|row| row.provider.is_empty())
                .unwrap()
                .total_calls,
            1
        );
    }

    #[test]
    fn basic_tool_latency_keeps_p50_and_p95() {
        let mut store = ObservabilityStore::new();
        for latency in 1..=100 {
            store.ingest_audit_event(&make_event(
                "hook:test",
                "fixture",
                "bash",
                "allow",
                latency,
            ));
        }
        let latency = store.get_tool_latency("bash", 60).unwrap();
        assert_eq!(latency.sample_count, 100);
        assert_eq!(latency.p50_ms, 50);
        assert_eq!(latency.p95_ms, 95);
    }
}
