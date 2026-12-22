use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use mw_core::observability::{ObservabilityStore, TokenUsage};
use mw_core::types::ProviderFormat;
use serde_json::Value;
use tokio::sync::RwLock;

use crate::stream_sse::parse_sse;

/// Attribution captured at request routing time. Streaming usage is recorded
/// only after an authoritative successful terminal event, so this owned value
/// can safely outlive the request handler.
#[derive(Clone)]
pub(crate) struct TokenUsageAttribution {
    store: Option<Arc<RwLock<ObservabilityStore>>>,
    provider: String,
    model: String,
    upstream_model: Option<String>,
    journal_route: Option<String>,
    client_harness: Option<String>,
    session_id: Option<String>,
    prefix_fingerprint: Option<mw_core::observability::PromptPrefixFingerprint>,
}

impl TokenUsageAttribution {
    /// `provider` is the binding name, `model` the route the record is shown
    /// under, and `upstream_model` the model the request was sent to on that
    /// binding (`forward::upstream_request_model`), which prices it (row 44).
    pub(crate) fn new(
        store: Option<Arc<RwLock<ObservabilityStore>>>,
        provider: impl Into<String>,
        model: impl Into<String>,
        upstream_model: impl Into<String>,
    ) -> Self {
        let upstream_model = upstream_model.into();
        Self {
            store,
            provider: provider.into(),
            model: model.into(),
            upstream_model: (!upstream_model.trim().is_empty()).then_some(upstream_model),
            journal_route: None,
            client_harness: None,
            session_id: None,
            prefix_fingerprint: None,
        }
    }

    /// Override only the route key written to the persistent journal (so glob
    /// routes record their configured pattern key instead of `<unlisted>`).
    pub(crate) fn with_journal_route(mut self, journal_route: Option<String>) -> Self {
        self.journal_route = journal_route;
        self
    }

    pub(crate) fn with_client_harness(mut self, client_harness: Option<String>) -> Self {
        self.client_harness =
            mw_core::observability::normalize_client_harness(client_harness.as_deref());
        self
    }

    pub(crate) fn with_session_id(mut self, session_id: Option<String>) -> Self {
        self.session_id = session_id.and_then(|raw| {
            let trimmed = raw.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        });
        self
    }

    pub(crate) fn with_prefix_fingerprint(
        mut self,
        prefix_fingerprint: Option<mw_core::observability::PromptPrefixFingerprint>,
    ) -> Self {
        self.prefix_fingerprint = prefix_fingerprint;
        self
    }
}

/// Record soft mid-context saturation telemetry for an explicit proxied session
/// into `SessionLedgerStore` across buffered, native streaming, and bridged
/// streaming response paths.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_session_context_usage(
    ledger: Option<&Arc<mw_core::session_ledger::SessionLedgerStore>>,
    session_is_explicit: bool,
    client_identity: Option<&mw_core::client_identity::ClientIdentity>,
    provider_name: &str,
    session_id: &str,
    estimated_tokens: Option<u64>,
    context_window: Option<u64>,
    mid_context_saturation_pct: u8,
) {
    if !session_is_explicit {
        return;
    }
    let Some(ledger) = ledger else {
        return;
    };
    let Some(tokens) = estimated_tokens.filter(|t| *t > 0) else {
        return;
    };
    let client_label = client_identity
        .map(|id| id.client.as_str())
        .filter(|s| !s.is_empty() && *s != "unknown")
        .unwrap_or(provider_name);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    ledger.record_context_usage(
        client_label,
        session_id,
        None,
        tokens,
        context_window.unwrap_or(0),
        mid_context_saturation_pct,
        now_unix,
    );
}

/// A validated, once-only usage write that may outlive its response body.
pub(crate) struct OwnedTokenUsageWrite {
    store: Arc<RwLock<ObservabilityStore>>,
    row: TokenUsage,
    journal_route: Option<String>,
    session_id: Option<String>,
    prefix_fingerprint: Option<mw_core::observability::PromptPrefixFingerprint>,
}

impl OwnedTokenUsageWrite {
    pub(crate) async fn record(mut self) {
        self.row.recorded_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
            .unwrap_or(0);
        // The read lock only clones the `Arc`; the price is computed outside every store lock,
        // using `self.row.recorded_at` for historical pricing resolution.
        let attached = self.store.read().await.usage_attachment();
        let price = attached
            .as_ref()
            .and_then(|attachment| attachment.pricing.price(&self.row));
        let is_judge = self.row.purpose != mw_core::observability::UsagePurpose::Request;
        let estimated_wasted_usd = if self.prefix_fingerprint.is_some() {
            if self.row.cache_creation_input_tokens > 0 {
                let mut write_only = self.row.clone();
                write_only.prompt_tokens = 0;
                write_only.completion_tokens = 0;
                write_only.total_tokens = self.row.cache_creation_input_tokens;
                write_only.cache_read_input_tokens = 0;
                write_only.cache_tokens_in_prompt = Some(false);
                let write_price = attached
                    .as_ref()
                    .and_then(|attachment| attachment.pricing.price(&write_only));
                write_price
                    .as_ref()
                    .filter(|p| !p.unpriced && p.currency.eq_ignore_ascii_case("USD"))
                    .map(|p| p.cache_cost)
                    .or_else(|| {
                        price
                            .as_ref()
                            .filter(|p| {
                                !p.unpriced
                                    && p.currency.eq_ignore_ascii_case("USD")
                                    && self.row.cache_read_input_tokens == 0
                            })
                            .map(|p| p.cache_cost)
                    })
                    .unwrap_or(0.0)
            } else {
                price
                    .as_ref()
                    .filter(|p| !p.unpriced && p.currency.eq_ignore_ascii_case("USD"))
                    .map(|p| p.prompt_cost)
                    .unwrap_or(0.0)
            }
        } else {
            0.0
        };
        let mut store = self.store.write().await;
        if let Some(mut fp) = self.prefix_fingerprint.take()
            && !is_judge
            && let Some(sid) = self.session_id.as_deref()
        {
            fp.turn_unix = self.row.recorded_at;
            store.observe_prefix_turn(sid, fp, &self.row, estimated_wasted_usd);
        }
        store.record_token_usage_journaled_for_route(
            self.row,
            self.journal_route.as_deref(),
            attached,
            price,
        );
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct UsageCounters {
    input: Option<u32>,
    output: Option<u32>,
    total: Option<u32>,
    reasoning: Option<u32>,
    cache_creation_input: Option<u32>,
    cache_read_input: Option<u32>,
    /// The 1-hour part of `cache_creation_input` (Anthropic).
    cache_creation_1h_input: Option<u32>,
    /// Whether the cache counts are inside the input count (OpenAI, Gemini)
    /// or beside it (Anthropic); `None` until a usage object names them.
    cache_in_prompt: Option<bool>,
}

/// A protocol-authoritative terminal disposition observed in a complete
/// native SSE frame. This is deliberately separate from usage validity:
/// malformed counters must disable accounting without hiding a later explicit
/// provider failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeStreamDisposition {
    Completed,
    Failed(NativeStreamFailure),
    Incomplete(NativeStreamIncompleteReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeStreamFailureKind {
    ChatError,
    AnthropicError,
    ResponsesError,
    ResponsesFailed,
    ResponsesCancelled,
}

impl NativeStreamFailureKind {
    pub(crate) fn classification(self) -> &'static str {
        match self {
            Self::ChatError => "chat_error",
            Self::AnthropicError => "anthropic_error",
            Self::ResponsesError => "responses_error",
            Self::ResponsesFailed => "responses_failed",
            Self::ResponsesCancelled => "responses_cancelled",
        }
    }
}

/// A classified in-band failure. `context_overflow` is the only fact kept
/// about the failing frame's request semantics; the upstream payload itself is
/// never retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NativeStreamFailure {
    pub(crate) kind: NativeStreamFailureKind,
    pub(crate) context_overflow: bool,
}

impl NativeStreamFailure {
    fn classified(kind: NativeStreamFailureKind, data: &str) -> Self {
        Self {
            kind,
            context_overflow: crate::forward::body_matches_context_overflow(data.as_bytes()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeStreamIncompleteReason {
    MaxTokens,
    MaxOutputTokens,
    ContentFilter,
    Other,
}

fn incomplete_reason(value: &Value) -> NativeStreamIncompleteReason {
    let reason = value
        .pointer("/response/incomplete_details/reason")
        .or_else(|| value.pointer("/incomplete_details/reason"))
        .and_then(Value::as_str);
    match reason {
        Some("max_tokens") => NativeStreamIncompleteReason::MaxTokens,
        Some("max_output_tokens") => NativeStreamIncompleteReason::MaxOutputTokens,
        Some("content_filter") => NativeStreamIncompleteReason::ContentFilter,
        _ => NativeStreamIncompleteReason::Other,
    }
}

fn explicit_error(value: &Value) -> bool {
    value.get("error").is_some_and(|error| !error.is_null())
        || value
            .pointer("/response/error")
            .is_some_and(|error| !error.is_null())
}

pub(crate) fn classify_terminal(
    format: ProviderFormat,
    event: Option<&str>,
    data: &str,
    value: Option<&Value>,
) -> Option<NativeStreamDisposition> {
    match format {
        ProviderFormat::OpenAI | ProviderFormat::Ollama => {
            if event == Some("error") {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::ChatError, data),
                ));
            }
            if data == "[DONE]" {
                return Some(NativeStreamDisposition::Completed);
            }
            let value = value?;
            (explicit_error(value) || value.get("type").and_then(Value::as_str) == Some("error"))
                .then_some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::ChatError, data),
                ))
        }
        ProviderFormat::Anthropic => {
            if event == Some("error") {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::AnthropicError, data),
                ));
            }
            let value = value?;
            if explicit_error(value) {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::AnthropicError, data),
                ));
            }
            // JSON data.type is strictly authoritative; sse.event is fallback only.
            let event_type = value.get("type").and_then(Value::as_str).or(event);
            match event_type {
                Some("error") => Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::AnthropicError, data),
                )),
                Some("message_stop") => Some(NativeStreamDisposition::Completed),
                _ => None,
            }
        }
        ProviderFormat::OpenAIResponses => {
            if event == Some("error") {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::ResponsesError, data),
                ));
            }
            if event == Some("response.failed") {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::ResponsesFailed, data),
                ));
            }
            if event == Some("response.cancelled") {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(
                        NativeStreamFailureKind::ResponsesCancelled,
                        data,
                    ),
                ));
            }
            if event == Some("response.incomplete") && value.is_none() {
                return Some(NativeStreamDisposition::Incomplete(
                    NativeStreamIncompleteReason::Other,
                ));
            }
            let value = value?;
            // JSON data.type is strictly authoritative; sse.event is fallback only.
            let event_type = value.get("type").and_then(Value::as_str).or(event);
            // Explicit error evidence wins over an incomplete status/reason in
            // the same envelope. Never infer an operational error from an
            // unknown future incomplete reason alone.
            if event_type == Some("error")
                || value.get("type").and_then(Value::as_str) == Some("error")
            {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::ResponsesError, data),
                ));
            }
            if event_type == Some("response.failed")
                || value.pointer("/response/status").and_then(Value::as_str) == Some("failed")
                || explicit_error(value)
            {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(NativeStreamFailureKind::ResponsesFailed, data),
                ));
            }
            if event_type == Some("response.cancelled")
                || value.pointer("/response/status").and_then(Value::as_str) == Some("cancelled")
            {
                return Some(NativeStreamDisposition::Failed(
                    NativeStreamFailure::classified(
                        NativeStreamFailureKind::ResponsesCancelled,
                        data,
                    ),
                ));
            }
            if event_type == Some("response.incomplete")
                || value.pointer("/response/status").and_then(Value::as_str) == Some("incomplete")
            {
                return Some(NativeStreamDisposition::Incomplete(incomplete_reason(
                    value,
                )));
            }
            if event_type == Some("response.completed") {
                return Some(
                    if value.pointer("/response/status").and_then(Value::as_str)
                        == Some("completed")
                    {
                        NativeStreamDisposition::Completed
                    } else {
                        NativeStreamDisposition::Incomplete(NativeStreamIncompleteReason::Other)
                    },
                );
            }
            None
        }
        _ => None,
    }
}

/// The bytes an oversized event's skipping keeps to find its blank line: the
/// longest blank line (CRLF CRLF) and the byte that decides a final lone CR,
/// as [`crate::stream_sse::event_end_after_push`] reads them.
const DISCARD_TAIL: usize = 6;

/// Bounded streaming accumulator. It retains counters and at most one
/// incomplete SSE frame; response or replay bytes are never retained here.
#[derive(Debug, Clone, Default)]
pub(crate) struct StreamTokenUsage {
    counters: UsageCounters,
    incomplete_event: Vec<u8>,
    discarding_oversized_event: bool,
    discard_tail: [u8; DISCARD_TAIL],
    discard_tail_len: usize,
    invalid: bool,
    terminal_seen: bool,
    terminal_success: bool,
    terminal_disposition: Option<NativeStreamDisposition>,
    failure_reported: bool,
    committed: bool,
}

impl StreamTokenUsage {
    pub(crate) fn invalidate(&mut self) {
        self.invalid = true;
        self.incomplete_event.clear();
    }

    /// One byte of an oversized event being skipped: the skipping ends at the
    /// event's blank line, found by the framer's own rule (every form the SSE
    /// specification gives, Batch A). A byte that decided a lone CR is the next
    /// event's first, so it is kept.
    fn observe_discard_byte(&mut self, byte: u8) -> bool {
        if self.discard_tail_len < self.discard_tail.len() {
            self.discard_tail[self.discard_tail_len] = byte;
            self.discard_tail_len += 1;
        } else {
            self.discard_tail.copy_within(1.., 0);
            self.discard_tail[DISCARD_TAIL - 1] = byte;
        }
        let tail = &self.discard_tail[..self.discard_tail_len];
        let Some(end) = crate::stream_sse::event_end_after_push(tail) else {
            return false;
        };
        let next = tail[end..].to_vec();
        self.discarding_oversized_event = false;
        self.discard_tail_len = 0;
        self.incomplete_event.extend_from_slice(&next);
        true
    }

    pub(crate) fn terminal_disposition(&self) -> Option<NativeStreamDisposition> {
        self.terminal_disposition
    }

    pub(crate) fn take_unreported_failure(&mut self) -> Option<NativeStreamFailure> {
        let NativeStreamDisposition::Failed(failure) = self.terminal_disposition? else {
            return None;
        };
        if self.failure_reported {
            return None;
        }
        self.failure_reported = true;
        Some(failure)
    }

    pub(crate) fn from_json_body(body: &[u8]) -> Self {
        let mut capture = Self::default();
        let Ok(value) = serde_json::from_slice::<Value>(body) else {
            capture.invalid = true;
            return capture;
        };
        if body_is_error(&value) {
            capture.invalid = true;
        } else {
            capture.merge_json_usage(&value);
        }
        capture.terminal_seen = true;
        capture.terminal_success = true;
        capture
    }

    pub(crate) fn from_judge_response(value: &Value) -> Self {
        let mut capture = Self::default();
        if body_is_error(value) {
            capture.invalid = true;
        } else {
            capture.merge_json_usage(value);
        }
        capture.terminal_seen = true;
        capture.terminal_success = true;
        capture
    }

    fn merge_json_usage(&mut self, value: &Value) {
        if let Some(usage) = value
            .get("usage")
            .or_else(|| value.pointer("/response/usage"))
        {
            self.merge_usage(usage);
            return;
        }
        if let Some(meta) = value.get("usageMetadata").and_then(Value::as_object) {
            let input = meta
                .get("promptTokenCount")
                .and_then(|v| parse_counter(v).ok());
            let candidates = meta
                .get("candidatesTokenCount")
                .and_then(|v| parse_counter(v).ok());
            let thoughts = meta
                .get("thoughtsTokenCount")
                .and_then(|v| parse_counter(v).ok());
            let output = match (candidates, thoughts) {
                (Some(c), Some(t)) => Some(c.saturating_add(t)),
                (Some(c), None) => Some(c),
                (None, Some(t)) => Some(t),
                (None, None) => None,
            };
            let total = meta
                .get("totalTokenCount")
                .and_then(|v| parse_counter(v).ok());
            let cached = meta
                .get("cachedContentTokenCount")
                .and_then(|v| parse_counter(v).ok());
            merge_counter_max(&mut self.counters.input, input);
            merge_counter_max(&mut self.counters.output, output);
            merge_counter_max(&mut self.counters.total, total);
            merge_counter_max(&mut self.counters.reasoning, thoughts);
            merge_counter_max(&mut self.counters.cache_read_input, cached);
            merge_counter(&mut self.counters.cache_in_prompt, cached.map(|_| true));
        }
    }

    pub(crate) fn cache_creation_input_tokens(&self) -> Option<u32> {
        if self.invalid {
            None
        } else {
            self.counters
                .cache_creation_input
                .filter(|value| *value > 0)
        }
    }

    pub(crate) fn cache_read_input_tokens(&self) -> Option<u32> {
        if self.invalid {
            None
        } else {
            self.counters.cache_read_input.filter(|value| *value > 0)
        }
    }

    pub(crate) fn parsed_usage_counts(
        &self,
    ) -> Option<(u64, u64, mw_core::observability::pricing::CacheTokens)> {
        if self.invalid {
            return None;
        }
        let has_any = self.counters.input.is_some()
            || self.counters.output.is_some()
            || self.counters.total.is_some();
        if !has_any {
            return None;
        }
        let prompt = u64::from(self.counters.input.unwrap_or(0));
        let completion = u64::from(self.counters.output.unwrap_or(0));
        let cache = mw_core::observability::pricing::CacheTokens {
            read: u64::from(self.counters.cache_read_input.unwrap_or(0)),
            write: u64::from(self.counters.cache_creation_input.unwrap_or(0)),
            write_1h: u64::from(self.counters.cache_creation_1h_input.unwrap_or(0)),
            in_prompt: self.counters.cache_in_prompt,
        };
        Some((prompt, completion, cache))
    }

    /// Estimated active context-window token occupancy observed in this
    /// response (prompt tokens including Anthropic cache buckets when separate,
    /// falling back to total tokens).
    pub(crate) fn estimated_context_tokens(&self) -> Option<u64> {
        if self.invalid {
            return None;
        }
        let mut prompt = u64::from(self.counters.input.unwrap_or(0));
        if self.counters.cache_in_prompt == Some(false) {
            prompt = prompt
                .saturating_add(u64::from(self.counters.cache_creation_input.unwrap_or(0)))
                .saturating_add(u64::from(self.counters.cache_read_input.unwrap_or(0)));
        }
        if prompt > 0 {
            Some(prompt)
        } else {
            self.counters
                .total
                .map(u64::from)
                .filter(|&value| value > 0)
        }
    }

    /// Observe one complete upstream SSE event. Once a terminal marker is
    /// accepted, later bytes are ignored so duplicate terminals or junk cannot
    /// overwrite the authoritative counters.
    pub(crate) fn observe_sse_event(&mut self, format: ProviderFormat, raw_event: &[u8]) {
        if self.terminal_seen {
            return;
        }
        let Some(sse) = parse_sse(raw_event) else {
            if std::str::from_utf8(raw_event).is_err() {
                self.invalid = true;
            }
            return;
        };
        let data = sse.data.trim();
        let parsed = serde_json::from_str::<Value>(data).ok();
        if !self.invalid
            && format == ProviderFormat::OpenAIResponses
            && parsed.as_ref().is_some_and(|value| {
                let event_type = sse
                    .event
                    .as_deref()
                    .or_else(|| value.get("type").and_then(Value::as_str));
                matches!(
                    event_type,
                    Some("response.completed" | "response.incomplete")
                ) && !explicit_error(value)
            })
            && let Some(usage) = parsed
                .as_ref()
                .and_then(|value| value.pointer("/response/usage"))
        {
            self.merge_usage(usage);
        }
        if let Some(disposition) =
            classify_terminal(format.clone(), sse.event.as_deref(), data, parsed.as_ref())
        {
            self.terminal_seen = true;
            self.terminal_success = matches!(
                disposition,
                NativeStreamDisposition::Completed | NativeStreamDisposition::Incomplete(_)
            );
            self.terminal_disposition = Some(disposition);
            if !self.terminal_success {
                self.invalid = true;
            }
            return;
        }

        // Usage parsing may already be invalid, but complete-frame terminal
        // classification above must continue so an explicit later error is
        // still visible to the operational diagnostics path.
        if self.invalid {
            return;
        }

        match format {
            ProviderFormat::OpenAI | ProviderFormat::Ollama => {
                let Some(value) = parsed else {
                    self.invalid = true;
                    return;
                };
                if let Some(usage) = value.get("usage") {
                    self.merge_usage(usage);
                }
            }
            ProviderFormat::Anthropic => {
                let Some(value) = parsed else {
                    self.invalid = true;
                    return;
                };
                let event_type = sse
                    .event
                    .as_deref()
                    .or_else(|| value.get("type").and_then(Value::as_str));
                match event_type {
                    Some("message_start") => {
                        if let Some(usage) = value.pointer("/message/usage") {
                            self.merge_usage(usage);
                        }
                    }
                    Some("message_delta") => {
                        if let Some(usage) = value.get("usage") {
                            self.merge_usage(usage);
                        }
                    }
                    _ => {}
                }
            }
            ProviderFormat::OpenAIResponses => {
                let Some(value) = parsed else {
                    self.invalid = true;
                    return;
                };
                if let Some(usage) = value.pointer("/response/usage") {
                    self.merge_usage(usage);
                }
            }
            _ => {}
        }
    }

    /// Observe arbitrary transport chunking without changing the forwarded
    /// bytes. An overlarge incomplete frame disables usage capture for this
    /// stream but never turns observability into a response failure.
    pub(crate) fn observe_sse_chunk(
        &mut self,
        format: ProviderFormat,
        chunk: &[u8],
        max_incomplete_event_bytes: usize,
    ) {
        if self.terminal_seen || self.committed {
            return;
        }
        // Copy at most one bounded frame at a time. This avoids retaining an
        // arbitrarily large transport chunk and avoids repeatedly draining a
        // large Vec from the front when one chunk contains many frames.
        let reserve = chunk.len().min(
            max_incomplete_event_bytes
                .saturating_add(1)
                .saturating_sub(self.incomplete_event.len()),
        );
        if self.incomplete_event.try_reserve(reserve).is_err() {
            self.invalidate();
            return;
        }
        for byte in chunk {
            if self.discarding_oversized_event {
                self.observe_discard_byte(*byte);
                continue;
            }
            self.incomplete_event.push(*byte);
            if self.incomplete_event.len() > max_incomplete_event_bytes {
                self.invalid = true;
                self.discarding_oversized_event = true;
                self.discard_tail_len = 0;
                let tail_start = self.incomplete_event.len().saturating_sub(DISCARD_TAIL);
                let tail = self.incomplete_event[tail_start..].to_vec();
                self.incomplete_event.clear();
                for byte in tail {
                    self.observe_discard_byte(byte);
                }
                continue;
            }

            // The framer's own rule, one byte at a time: every blank-line form,
            // and a lone CR decided by the byte after it, which opens the next
            // event (Batch A; LF LF and CRLF CRLF alone missed every other form).
            if let Some(end) = crate::stream_sse::event_end_after_push(&self.incomplete_event) {
                let next = self.incomplete_event.split_off(end);
                let event = std::mem::replace(&mut self.incomplete_event, next);
                self.observe_sse_event(format.clone(), &event);
                if self.terminal_seen {
                    return;
                }
            }
        }
    }

    /// The stream has ended: what the chunk framer still holds is closed input,
    /// so an event whose blank line ends in a lone CR is complete now; on live
    /// input it waited for a byte that never came (Batch A).
    pub(crate) fn observe_sse_end(&mut self, format: ProviderFormat) {
        if self.terminal_seen || self.committed || self.discarding_oversized_event {
            return;
        }
        if crate::stream_sse::is_one_complete_sse_event(&self.incomplete_event) {
            let event = std::mem::take(&mut self.incomplete_event);
            self.observe_sse_event(format, &event);
        }
    }

    pub(crate) fn observe_sse_event_bounded(
        &mut self,
        format: ProviderFormat,
        raw_event: &[u8],
        max_event_bytes: usize,
    ) {
        if self.terminal_seen || self.committed {
            return;
        }
        if raw_event.len() > max_event_bytes {
            self.invalidate();
            return;
        }
        self.observe_sse_event(format, raw_event);
    }

    pub(crate) async fn record_success_once(&mut self, attribution: &TokenUsageAttribution) {
        if let Some(write) = self.prepare_success_write(attribution) {
            write.record().await;
        }
    }

    pub(crate) async fn record_judge_once(&mut self, attribution: &TokenUsageAttribution) {
        if let Some(write) =
            self.prepare_usage_write(attribution, mw_core::observability::UsagePurpose::Judge)
        {
            write.record().await;
        }
    }

    /// Claim accounting synchronously, retaining the parser's terminal state
    /// and committed latch even if the caller drops the asynchronous write.
    pub(crate) fn prepare_success_write(
        &mut self,
        attribution: &TokenUsageAttribution,
    ) -> Option<OwnedTokenUsageWrite> {
        self.prepare_usage_write(attribution, mw_core::observability::UsagePurpose::Request)
    }

    pub(crate) fn prepare_usage_write(
        &mut self,
        attribution: &TokenUsageAttribution,
        purpose: mw_core::observability::UsagePurpose,
    ) -> Option<OwnedTokenUsageWrite> {
        if self.committed {
            return None;
        }
        self.committed = true;
        if self.invalid || !self.terminal_success {
            return None;
        }
        let store = attribution.store.as_ref()?;
        let prompt_tokens = self.counters.input.unwrap_or(0);
        let completion_tokens = self.counters.output.unwrap_or(0);
        let computed_total = prompt_tokens.saturating_add(completion_tokens);
        let total_tokens = self.counters.total.unwrap_or(0).max(computed_total);
        if total_tokens == 0 {
            return None;
        }
        let reasoning_tokens = self.counters.reasoning.map(|r| r.min(completion_tokens));
        Some(OwnedTokenUsageWrite {
            store: store.clone(),
            row: TokenUsage {
                provider: attribution.provider.clone(),
                model: attribution.model.clone(),
                upstream_model: attribution.upstream_model.clone(),
                reasoning_tokens,
                client_harness: if purpose == mw_core::observability::UsagePurpose::Request {
                    Some(
                        attribution
                            .client_harness
                            .clone()
                            .unwrap_or_else(|| "proxy".to_string()),
                    )
                } else {
                    None
                },
                purpose,
                prompt_tokens,
                completion_tokens,
                total_tokens,
                cache_creation_input_tokens: self.counters.cache_creation_input.unwrap_or(0),
                cache_read_input_tokens: self.counters.cache_read_input.unwrap_or(0),
                cache_creation_1h_input_tokens: self.counters.cache_creation_1h_input.unwrap_or(0),
                cache_tokens_in_prompt: self.counters.cache_in_prompt,
                // Presence, not value: an explicitly supplied zero is a
                // reported cache field, a missing one is not. The numbers
                // themselves, their pricing and the counters are unchanged.
                cache_read_reported: Some(self.counters.cache_read_input.is_some()),
                cache_write_reported: Some(self.counters.cache_creation_input.is_some()),
                input_output_complete: Some(
                    self.counters.input.is_some() && self.counters.output.is_some(),
                ),
                recorded_at: 0,
                record_price: Default::default(),
            },
            journal_route: attribution.journal_route.clone(),
            session_id: attribution.session_id.clone(),
            prefix_fingerprint: if purpose == mw_core::observability::UsagePurpose::Request {
                attribution.prefix_fingerprint.clone()
            } else {
                None
            },
        })
    }

    fn merge_usage(&mut self, usage: &Value) {
        // Streaming Chat commonly sends `usage: null` on intermediate chunks.
        if usage.is_null() {
            return;
        }
        match parse_usage(usage) {
            Ok(parsed) => {
                // B-1: accumulate token counters monotonically so a late
                // poisoned chunk (e.g. `prompt_tokens: 1`) cannot erase an
                // earlier higher usage report.
                merge_counter_max(&mut self.counters.input, parsed.input);
                merge_counter_max(&mut self.counters.output, parsed.output);
                merge_counter_max(&mut self.counters.total, parsed.total);
                merge_counter_max(&mut self.counters.reasoning, parsed.reasoning);
                merge_counter_max(
                    &mut self.counters.cache_creation_input,
                    parsed.cache_creation_input,
                );
                merge_counter_max(&mut self.counters.cache_read_input, parsed.cache_read_input);
                merge_counter_max(
                    &mut self.counters.cache_creation_1h_input,
                    parsed.cache_creation_1h_input,
                );
                merge_counter(&mut self.counters.cache_in_prompt, parsed.cache_in_prompt);
            }
            Err(()) => self.invalid = true,
        }
    }
}

fn merge_counter_max(current: &mut Option<u32>, update: Option<u32>) {
    if let Some(new_val) = update {
        *current = Some(current.map_or(new_val, |prev| prev.max(new_val)));
    }
}

fn merge_counter<T>(current: &mut Option<T>, update: Option<T>) {
    if update.is_some() {
        *current = update;
    }
}

fn parse_usage(usage: &Value) -> Result<UsageCounters, ()> {
    let Some(object) = usage.as_object() else {
        return Err(());
    };
    let direct_cache_read = parse_alias(object, &["cache_read_input_tokens"])?;
    let nested_cache_read = parse_nested_alias(
        object,
        &["prompt_tokens_details", "input_tokens_details"],
        "cached_tokens",
    )?;
    let cache_creation_input = parse_alias(object, &["cache_creation_input_tokens"])?;
    let nested_reasoning = parse_nested_alias(
        object,
        &["completion_tokens_details", "output_tokens_details"],
        "reasoning_tokens",
    )?;
    let nested_thinking = parse_nested_alias(
        object,
        &["completion_tokens_details", "output_tokens_details"],
        "thinking_tokens",
    )?;
    let direct_reasoning = parse_alias(object, &["reasoning_tokens", "thinking_tokens"])?;
    let reasoning = merge_equal(nested_reasoning, direct_reasoning.or(nested_thinking))?;
    // Cached tokens named inside the input details are part of the input
    // count; Anthropic's own keys count them beside it. Both present (a
    // gateway in front of Claude) counts as inside, so no token is priced twice.
    let cache_in_prompt = if nested_cache_read.is_some() {
        Some(true)
    } else if direct_cache_read.is_some() || cache_creation_input.is_some() {
        Some(false)
    } else {
        None
    };
    Ok(UsageCounters {
        input: parse_alias(object, &["prompt_tokens", "input_tokens"])?,
        output: parse_alias(object, &["completion_tokens", "output_tokens"])?,
        total: parse_alias(object, &["total_tokens"])?,
        reasoning,
        cache_creation_input,
        cache_read_input: merge_equal(direct_cache_read, nested_cache_read)?,
        cache_creation_1h_input: anthropic_1h_cache_write(object),
        cache_in_prompt,
    })
}

/// Anthropic's `cache_creation.ephemeral_1h_input_tokens`. Read leniently: the
/// breakdown only splits a write total that is already counted, so a
/// malformed one is ignored rather than invalidating the usage.
fn anthropic_1h_cache_write(object: &serde_json::Map<String, Value>) -> Option<u32> {
    object
        .get("cache_creation")?
        .get("ephemeral_1h_input_tokens")
        .and_then(|value| parse_counter(value).ok())
}

fn parse_nested_alias(
    object: &serde_json::Map<String, Value>,
    parents: &[&str],
    key: &str,
) -> Result<Option<u32>, ()> {
    let mut parsed = None;
    for parent in parents {
        let Some(value) = object.get(*parent) else {
            continue;
        };
        if value.is_null() {
            continue;
        }
        let nested = value.as_object().ok_or(())?;
        let Some(value) = nested.get(key) else {
            continue;
        };
        parsed = merge_equal(parsed, Some(parse_counter(value)?))?;
    }
    Ok(parsed)
}

fn merge_equal(left: Option<u32>, right: Option<u32>) -> Result<Option<u32>, ()> {
    match (left, right) {
        (Some(left), Some(right)) if left != right => Err(()),
        (Some(value), _) | (_, Some(value)) => Ok(Some(value)),
        (None, None) => Ok(None),
    }
}

fn parse_alias(object: &serde_json::Map<String, Value>, keys: &[&str]) -> Result<Option<u32>, ()> {
    let mut parsed = None;
    for key in keys {
        let Some(value) = object.get(*key) else {
            continue;
        };
        let value = parse_counter(value)?;
        if parsed.is_some_and(|existing| existing != value) {
            return Err(());
        }
        parsed = Some(value);
    }
    Ok(parsed)
}

fn parse_counter(value: &Value) -> Result<u32, ()> {
    value
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .ok_or(())
}

fn body_is_error(value: &Value) -> bool {
    explicit_error(value)
        || matches!(
            value.get("type").and_then(Value::as_str),
            Some("error" | "response.failed" | "response.cancelled")
        )
        || matches!(
            value
                .get("status")
                .or_else(|| value.pointer("/response/status"))
                .and_then(Value::as_str),
            Some("failed" | "cancelled")
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(name: Option<&str>, data: &str) -> Vec<u8> {
        let event = name
            .map(|name| format!("event: {name}\n"))
            .unwrap_or_default();
        format!("{event}data: {data}\n\n").into_bytes()
    }

    /// Batch A (review #26709): the pass-through capture's usage is the same
    /// whatever blank-line form ends the events and wherever the transport splits
    /// them. Each stream (usage and a terminal, or a failure, per format), with an
    /// oversized event first to be skipped or without, is fed in random chunks
    /// (seeded: `MW_SWEEP_SEED`, `MW_SWEEP_CASES`) and must leave the counters,
    /// the disposition and the validity the LF stream leaves.
    #[test]
    fn sweep_usage_is_the_same_under_every_blank_line_form_and_split() {
        const BLANKS: [&str; 8] = [
            "\n\n", "\n\r\n", "\n\r", "\r\n\n", "\r\n\r\n", "\r\n\r", "\r\r\n", "\r\r",
        ];
        let streams: [(&str, ProviderFormat, &[&str]); 7] = [
            (
                "openai usage",
                ProviderFormat::OpenAI,
                &[
                    r#"data: {"choices":[{"index":0,"delta":{"content":"hi"}}]}"#,
                    r#"data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}"#,
                    "data: [DONE]",
                ],
            ),
            // The terminal alone, so right after an oversized event: every byte of it
            // counts (a lone CR's deciding byte is its first). After an oversized
            // event the capture is invalid and keeps no counters, so the terminal is
            // what shows a lost byte.
            (
                "openai terminal first",
                ProviderFormat::OpenAI,
                &["data: [DONE]"],
            ),
            (
                "openai failure",
                ProviderFormat::OpenAI,
                &[
                    r#"data: {"choices":[{"index":0,"delta":{"content":"hi"}}]}"#,
                    "event: error\ndata: {\"error\":{\"message\":\"private\"}}",
                ],
            ),
            (
                "anthropic usage",
                ProviderFormat::Anthropic,
                &[
                    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":11,\"output_tokens\":1}}}",
                    "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":7}}",
                    "event: message_stop\ndata: {\"type\":\"message_stop\"}",
                ],
            ),
            (
                "anthropic failure",
                ProviderFormat::Anthropic,
                &[
                    "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"x\"}}",
                ],
            ),
            (
                "responses usage",
                ProviderFormat::OpenAIResponses,
                &[
                    "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":11,\"output_tokens\":7,\"total_tokens\":18}}}",
                ],
            ),
            (
                "responses failure",
                ProviderFormat::OpenAIResponses,
                &[
                    "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"error\":{\"code\":\"server_error\",\"message\":\"x\"}}}",
                ],
            ),
        ];
        let setting = |name: &str, default: u64| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(default)
        };
        let seed = setting("MW_SWEEP_SEED", 26391);
        let cases = setting("MW_SWEEP_CASES", 12);
        let mut state = seed;
        let mut below = |n: usize| {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            ((z ^ (z >> 31)) % n as u64) as usize
        };
        let render = |events: &[&str], blank: &str| -> Vec<u8> {
            let line_end = if blank.starts_with("\r\n") {
                "\r\n"
            } else {
                &blank[..1]
            };
            events
                .iter()
                .map(|event| format!("{}{blank}", event.replace('\n', line_end)))
                .collect::<String>()
                .into_bytes()
        };
        let observed = |format: &ProviderFormat, chunks: &[&[u8]], limit: usize| {
            let mut capture = StreamTokenUsage::default();
            for chunk in chunks {
                capture.observe_sse_chunk(format.clone(), chunk, limit);
            }
            // The upstream ends, as the pass-through stream's EOF tells the capture.
            capture.observe_sse_end(format.clone());
            (
                capture.counters.clone(),
                capture.terminal_disposition,
                capture.invalid,
                capture.terminal_seen,
                capture.terminal_success,
            )
        };
        let mut wrong = Vec::new();
        for (name, format, events) in streams {
            let limit_fit = events.iter().map(|event| event.len() + 8).max().unwrap();
            let padding = format!("data: {{\"padding\":\"{}\"}}", "x".repeat(2 * limit_fit));
            for oversized in [false, true] {
                let mut all: Vec<&str> = Vec::new();
                if oversized {
                    all.push(&padding);
                }
                all.extend_from_slice(events);
                let limit = if oversized { limit_fit } else { 1 << 20 };
                let lf = render(&all, "\n\n");
                let baseline = observed(&format, &[&lf], limit);
                assert!(
                    baseline.1.is_some(),
                    "{name}: the LF stream reached no terminal: {baseline:?}"
                );
                // A failure leaves the capture invalid too, so only this direction holds.
                assert!(
                    baseline.2 || !oversized,
                    "{name}: the LF stream's oversized event left the capture valid"
                );
                for blank in BLANKS {
                    let stream = render(&all, blank);
                    for case in 0..cases {
                        let mut chunks: Vec<&[u8]> = Vec::new();
                        let mut at = 0;
                        while at < stream.len() {
                            let size = if case == 0 {
                                stream.len()
                            } else {
                                (1 + below(8)).min(stream.len() - at)
                            };
                            chunks.push(&stream[at..at + size]);
                            at += size;
                        }
                        let seen = observed(&format, &chunks, limit);
                        if seen != baseline {
                            let sizes: Vec<usize> =
                                chunks.iter().map(|chunk| chunk.len()).collect();
                            wrong.push(format!(
                                "seed={seed} {name} oversized={oversized} {blank:?} case={case} sizes={sizes:?}\n  LF   {baseline:?}\n  this {seen:?}"
                            ));
                            break;
                        }
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "{} differ:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
    }

    #[test]
    fn malformed_usage_does_not_hide_later_explicit_failure() {
        let mut capture = StreamTokenUsage::default();
        capture.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(None, r#"{"usage":{"prompt_tokens":-1}}"#),
        );
        capture.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(
                Some("error"),
                r#"{"error":{"message":"must never reach diagnostics"}}"#,
            ),
        );

        assert_eq!(
            capture.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: false,
            }))
        );
        assert_eq!(
            capture.take_unreported_failure(),
            Some(NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: false,
            })
        );
        assert_eq!(capture.take_unreported_failure(), None);
    }

    #[test]
    fn openrouter_in_band_context_overflow_is_flagged() {
        let data = r#"{"id":"gen-1","object":"chat.completion.chunk","created":1,"model":"m","provider":"P","error":{"code":400,"message":"This endpoint's maximum context length is 128000 tokens. However, you requested about 140000 tokens.","metadata":{"error_type":"context_length_exceeded"}},"choices":[{"index":0,"delta":{"content":""},"finish_reason":"error"}]}"#;
        let mut capture = StreamTokenUsage::default();
        capture.observe_sse_event(ProviderFormat::OpenAI, &event(None, data));
        assert_eq!(
            capture.take_unreported_failure(),
            Some(NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: true,
            })
        );
    }

    #[test]
    fn rate_limit_in_band_failure_is_not_context_overflow() {
        let mut capture = StreamTokenUsage::default();
        capture.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(
                None,
                r#"{"error":{"code":429,"message":"Rate limit exceeded","metadata":{"error_type":"rate_limit_exceeded"}}}"#,
            ),
        );
        assert_eq!(
            capture.take_unreported_failure(),
            Some(NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: false,
            })
        );
    }

    #[test]
    fn anthropic_overloaded_in_band_failure_is_not_context_overflow() {
        let mut capture = StreamTokenUsage::default();
        capture.observe_sse_event(
            ProviderFormat::Anthropic,
            &event(
                Some("error"),
                r#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#,
            ),
        );
        assert_eq!(
            capture.take_unreported_failure(),
            Some(NativeStreamFailure {
                kind: NativeStreamFailureKind::AnthropicError,
                context_overflow: false,
            })
        );
    }

    #[test]
    fn oversized_frame_discard_still_finds_later_error_same_chunk() {
        let mut capture = StreamTokenUsage::default();
        let mut chunk = format!("data: {{\"padding\":\"{}\"}}\n\n", "x".repeat(80)).into_bytes();
        let error = event(Some("error"), r#"{"error":{"message":"private"}}"#);
        let limit = 64;
        assert!(chunk.len() > limit);
        assert!(error.len() <= limit);
        chunk.extend(error);

        capture.observe_sse_chunk(ProviderFormat::OpenAI, &chunk, limit);
        assert!(capture.invalid);
        assert_eq!(
            capture.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: false,
            }))
        );
    }

    #[test]
    fn oversized_frame_discard_tracks_split_delimiter_before_error() {
        let mut capture = StreamTokenUsage::default();
        let first = format!("data: {{\"padding\":\"{}\"}}\n", "x".repeat(80));
        let error = event(Some("error"), r#"{"error":{"message":"private"}}"#);
        let limit = 64;
        assert!(first.len() > limit);
        assert!(error.len() <= limit);
        capture.observe_sse_chunk(ProviderFormat::OpenAI, first.as_bytes(), limit);
        assert_eq!(capture.terminal_disposition(), None);

        let mut second = b"\n".to_vec();
        second.extend(error);
        capture.observe_sse_chunk(ProviderFormat::OpenAI, &second, limit);
        assert!(capture.invalid);
        assert_eq!(
            capture.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: false,
            }))
        );
    }

    #[test]
    fn responses_incomplete_is_non_operational_without_explicit_error() {
        for (reason, expected) in [
            ("max_tokens", NativeStreamIncompleteReason::MaxTokens),
            (
                "max_output_tokens",
                NativeStreamIncompleteReason::MaxOutputTokens,
            ),
            (
                "content_filter",
                NativeStreamIncompleteReason::ContentFilter,
            ),
            ("future_reason", NativeStreamIncompleteReason::Other),
        ] {
            let mut capture = StreamTokenUsage::default();
            capture.observe_sse_event(
                ProviderFormat::OpenAIResponses,
                &event(
                    Some("response.incomplete"),
                    &serde_json::json!({
                        "type": "response.incomplete",
                        "response": {
                            "status": "incomplete",
                            "incomplete_details": {"reason": reason}
                        }
                    })
                    .to_string(),
                ),
            );
            assert_eq!(
                capture.terminal_disposition(),
                Some(NativeStreamDisposition::Incomplete(expected))
            );
            assert_eq!(capture.take_unreported_failure(), None);
        }
    }

    #[test]
    fn responses_explicit_error_precedes_nested_incomplete_status() {
        let mut capture = StreamTokenUsage::default();
        capture.observe_sse_event(
            ProviderFormat::OpenAIResponses,
            &event(
                Some("response.incomplete"),
                r#"{"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"max_tokens"},"error":{"code":"server_error","message":"private"}}}"#,
            ),
        );
        assert_eq!(
            capture.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(NativeStreamFailure {
                kind: NativeStreamFailureKind::ResponsesFailed,
                context_overflow: false,
            }))
        );
    }

    #[test]
    fn chat_finish_reason_is_not_an_authoritative_stream_terminal() {
        let mut capture = StreamTokenUsage::default();
        capture.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(None, r#"{"choices":[{"finish_reason":"stop"}]}"#),
        );
        assert_eq!(capture.terminal_disposition(), None);
        capture.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        assert_eq!(
            capture.terminal_disposition(),
            Some(NativeStreamDisposition::Completed)
        );
    }

    async fn rows(
        capture: &mut StreamTokenUsage,
    ) -> Vec<mw_core::observability::TokenUsageByModelRow> {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        capture
            .record_success_once(&TokenUsageAttribution::new(
                Some(store.clone()),
                "provider",
                "route",
                "upstream-model",
            ))
            .await;
        store.read().await.get_token_usage_by_model(60)
    }

    /// Row 44: the stored record names the model the request was sent to,
    /// apart from the route it is shown under; an empty model is not one.
    #[tokio::test]
    async fn a_usage_record_names_the_model_it_was_sent_to() {
        for (sent, expected) in [("claude-haiku-5-5", Some("claude-haiku-5-5")), ("  ", None)] {
            let store = Arc::new(RwLock::new(ObservabilityStore::new()));
            let mut capture = StreamTokenUsage::default();
            capture.observe_sse_event(
                ProviderFormat::OpenAI,
                &event(
                    None,
                    r#"{"choices":[{"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}"#,
                ),
            );
            capture.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
            capture
                .record_success_once(&TokenUsageAttribution::new(
                    Some(store.clone()),
                    "haiku",
                    "fast",
                    sent,
                ))
                .await;
            let pairs = store.read().await.usage_binding_models(60);
            let expected: std::collections::HashSet<(String, String)> = expected
                .map(|model| ("haiku".to_string(), model.to_string()))
                .into_iter()
                .collect();
            assert_eq!(pairs, expected, "sent {sent:?}");
            let rows = store.read().await.get_token_usage_by_model(60);
            assert_eq!(
                (rows[0].provider.as_str(), rows[0].model.as_str()),
                ("haiku", "fast")
            );
        }
    }

    #[tokio::test]
    async fn chat_accepts_usage_after_finish_before_done_once() {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let attribution =
            TokenUsageAttribution::new(Some(store.clone()), "provider", "route", "upstream-model");
        let mut capture = StreamTokenUsage::default();
        capture.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(None, r#"{"choices":[{"finish_reason":"stop"}]}"#),
        );
        capture.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(
                None,
                r#"{"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}"#,
            ),
        );
        capture.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        capture.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(None, r#"{"usage":{"total_tokens":999}}"#),
        );
        capture.record_success_once(&attribution).await;
        capture.record_success_once(&attribution).await;
        let captured = store.read().await.get_token_usage_by_model(60);
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].prompt_tokens, 11);
        assert_eq!(captured[0].completion_tokens, 7);
        assert_eq!(captured[0].total_tokens, 18);
        assert_eq!(captured[0].cache_read_input_tokens, 0);
    }

    /// The record a capture would store, with the cache fields the per-model
    /// rows do not carry.
    fn raw_row(capture: &mut StreamTokenUsage) -> TokenUsage {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        capture
            .prepare_success_write(&TokenUsageAttribution::new(
                Some(store),
                "provider",
                "route",
                "upstream-model",
            ))
            .expect("a complete, successful usage")
            .row
    }

    #[test]
    fn openai_shaped_cached_tokens_are_counted_inside_the_prompt() {
        let mut chat = StreamTokenUsage::default();
        chat.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(
                None,
                r#"{"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18,"prompt_tokens_details":{"cached_tokens":5}}}"#,
            ),
        );
        chat.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        let row = raw_row(&mut chat);
        assert_eq!(row.cache_read_input_tokens, 5);
        assert_eq!(row.cache_tokens_in_prompt, Some(true));

        // A gateway in front of Claude that sends both shapes counts as
        // inside, so no cached token is priced twice.
        let mut both = StreamTokenUsage::default();
        both.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(
                None,
                r#"{"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18,"cache_read_input_tokens":5,"prompt_tokens_details":{"cached_tokens":5}}}"#,
            ),
        );
        both.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        assert_eq!(raw_row(&mut both).cache_tokens_in_prompt, Some(true));
    }

    #[tokio::test]
    async fn chat_and_responses_capture_nested_cached_tokens() {
        let mut chat = StreamTokenUsage::default();
        chat.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(
                None,
                r#"{"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18,"prompt_tokens_details":{"cached_tokens":5}}}"#,
            ),
        );
        chat.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        let chat_rows = rows(&mut chat).await;
        assert_eq!(chat_rows[0].cache_read_input_tokens, 5);

        let mut responses = StreamTokenUsage::default();
        responses.observe_sse_event(
            ProviderFormat::OpenAIResponses,
            &event(
                Some("response.completed"),
                r#"{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":13,"output_tokens":2,"total_tokens":15,"input_tokens_details":{"cached_tokens":9}}}}"#,
            ),
        );
        let responses_rows = rows(&mut responses).await;
        assert_eq!(responses_rows[0].cache_read_input_tokens, 9);
    }

    #[test]
    fn anthropic_cache_counts_sit_beside_the_input_with_their_1h_part() {
        let start = |usage: &str| {
            event(
                Some("message_start"),
                &format!(r#"{{"type":"message_start","message":{{"usage":{usage}}}}}"#),
            )
        };
        let finish = |capture: &mut StreamTokenUsage| {
            capture.observe_sse_event(
                ProviderFormat::Anthropic,
                &event(
                    Some("message_delta"),
                    r#"{"type":"message_delta","usage":{"output_tokens":6}}"#,
                ),
            );
            capture.observe_sse_event(
                ProviderFormat::Anthropic,
                &event(Some("message_stop"), r#"{"type":"message_stop"}"#),
            );
        };

        let mut split = StreamTokenUsage::default();
        split.observe_sse_event(
            ProviderFormat::Anthropic,
            &start(
                r#"{"input_tokens":20,"cache_creation_input_tokens":8,"cache_read_input_tokens":4,"cache_creation":{"ephemeral_5m_input_tokens":5,"ephemeral_1h_input_tokens":3}}"#,
            ),
        );
        finish(&mut split);
        let split = [raw_row(&mut split)];
        assert_eq!(split[0].cache_creation_input_tokens, 8);
        assert_eq!(split[0].cache_creation_1h_input_tokens, 3);
        assert_eq!(split[0].cache_tokens_in_prompt, Some(false));

        // The breakdown only splits a total already counted: a malformed one
        // is ignored and the usage stays valid.
        let mut malformed = StreamTokenUsage::default();
        malformed.observe_sse_event(
            ProviderFormat::Anthropic,
            &start(
                r#"{"input_tokens":20,"cache_creation_input_tokens":8,"cache_creation":{"ephemeral_1h_input_tokens":"three"}}"#,
            ),
        );
        finish(&mut malformed);
        let malformed = [raw_row(&mut malformed)];
        assert_eq!(malformed[0].cache_creation_input_tokens, 8);
        assert_eq!(malformed[0].cache_creation_1h_input_tokens, 0);

        // No cache keys at all: nothing says how they were counted.
        let mut plain = StreamTokenUsage::default();
        plain.observe_sse_event(ProviderFormat::Anthropic, &start(r#"{"input_tokens":20}"#));
        finish(&mut plain);
        assert_eq!(raw_row(&mut plain).cache_tokens_in_prompt, None);
    }

    /// Absent cache fields and an explicit zero are different facts even
    /// though both leave the token numbers at zero. The flags record which
    /// one the stream showed; counters and inside-prompt semantics stay as
    /// they were.
    #[test]
    fn cache_presence_flags_distinguish_absent_from_explicit_zero() {
        let start = |usage: &str| {
            event(
                Some("message_start"),
                &format!(r#"{{"type":"message_start","message":{{"usage":{usage}}}}}"#),
            )
        };
        let finish = |capture: &mut StreamTokenUsage| {
            capture.observe_sse_event(
                ProviderFormat::Anthropic,
                &event(
                    Some("message_delta"),
                    r#"{"type":"message_delta","usage":{"output_tokens":6}}"#,
                ),
            );
            capture.observe_sse_event(
                ProviderFormat::Anthropic,
                &event(Some("message_stop"), r#"{"type":"message_stop"}"#),
            );
        };

        let mut absent = StreamTokenUsage::default();
        absent.observe_sse_event(ProviderFormat::Anthropic, &start(r#"{"input_tokens":20}"#));
        finish(&mut absent);
        let absent = raw_row(&mut absent);
        assert_eq!(absent.cache_read_reported, Some(false));
        assert_eq!(absent.cache_write_reported, Some(false));
        assert_eq!(
            (
                absent.prompt_tokens,
                absent.completion_tokens,
                absent.total_tokens,
                absent.cache_read_input_tokens,
                absent.cache_creation_input_tokens,
                absent.cache_tokens_in_prompt,
            ),
            (20, 6, 26, 0, 0, None)
        );

        let mut zero = StreamTokenUsage::default();
        zero.observe_sse_event(
            ProviderFormat::Anthropic,
            &start(
                r#"{"input_tokens":20,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}"#,
            ),
        );
        finish(&mut zero);
        let zero = raw_row(&mut zero);
        assert_eq!(zero.cache_read_reported, Some(true));
        assert_eq!(zero.cache_write_reported, Some(true));
        assert_eq!(zero.cache_read_input_tokens, 0);
        assert_eq!(zero.cache_creation_input_tokens, 0);
        assert_eq!(zero.cache_tokens_in_prompt, Some(false));
        assert_eq!(zero.total_tokens, 26);
    }

    /// A nested read with no write alias alongside it reports only the read.
    #[test]
    fn streaming_nested_read_without_a_write_reports_only_the_read() {
        let mut chat = StreamTokenUsage::default();
        chat.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(
                None,
                r#"{"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18,"prompt_tokens_details":{"cached_tokens":5}}}"#,
            ),
        );
        chat.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        let row = raw_row(&mut chat);
        assert_eq!(row.cache_read_reported, Some(true));
        assert_eq!(row.cache_write_reported, Some(false));
        assert_eq!(row.cache_read_input_tokens, 5);
        assert_eq!(row.cache_creation_input_tokens, 0);
        assert_eq!(row.total_tokens, 18);
        assert_eq!(row.cache_tokens_in_prompt, Some(true));
    }

    /// Buffered bodies go through the same capture, so the flags describe
    /// what the body supplied rather than what the numbers happen to be.
    #[test]
    fn buffered_body_capture_preserves_cache_presence() {
        let row = raw_row(&mut StreamTokenUsage::from_json_body(
            br#"{"usage":{"input_tokens":20,"output_tokens":6}}"#,
        ));
        assert_eq!(
            (row.cache_read_reported, row.cache_write_reported),
            (Some(false), Some(false))
        );
        assert_eq!(row.total_tokens, 26);
        assert_eq!(row.cache_read_input_tokens, 0);

        let row = raw_row(&mut StreamTokenUsage::from_json_body(
            br#"{"usage":{"input_tokens":20,"output_tokens":6,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}}"#,
        ));
        assert_eq!(
            (row.cache_read_reported, row.cache_write_reported),
            (Some(true), Some(true))
        );
        assert_eq!(row.total_tokens, 26);

        let row = raw_row(&mut StreamTokenUsage::from_json_body(
            br#"{"usage":{"input_tokens":11,"output_tokens":7,"total_tokens":18,"input_tokens_details":{"cached_tokens":5}}}"#,
        ));
        assert_eq!(
            (row.cache_read_reported, row.cache_write_reported),
            (Some(true), Some(false))
        );
        assert_eq!(row.cache_read_input_tokens, 5);
        assert_eq!(row.cache_tokens_in_prompt, Some(true));
    }

    #[tokio::test]
    async fn null_usage_is_ignored_but_error_and_malformed_frames_invalidate_capture() {
        let usage = event(
            None,
            r#"{"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2}}"#,
        );

        let mut null_usage = StreamTokenUsage::default();
        null_usage.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(None, r#"{"choices":[{"delta":{}}],"usage":null}"#),
        );
        null_usage.observe_sse_event(ProviderFormat::OpenAI, &usage);
        null_usage.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        assert_eq!(rows(&mut null_usage).await[0].total_tokens, 5);

        let mut explicit_error = StreamTokenUsage::default();
        explicit_error.observe_sse_event(ProviderFormat::OpenAI, &usage);
        explicit_error.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(Some("error"), r#"{"error":{"message":"failed"}}"#),
        );
        explicit_error.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        assert!(rows(&mut explicit_error).await.is_empty());

        let mut malformed = StreamTokenUsage::default();
        malformed.observe_sse_event(ProviderFormat::OpenAI, &usage);
        malformed.observe_sse_event(ProviderFormat::OpenAI, &event(None, "{not-json"));
        malformed.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        assert!(rows(&mut malformed).await.is_empty());

        let mut invalid_utf8 = StreamTokenUsage::default();
        invalid_utf8.observe_sse_event(ProviderFormat::OpenAI, b"data: \xff\n\n");
        invalid_utf8.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        assert!(rows(&mut invalid_utf8).await.is_empty());
    }

    #[tokio::test]
    async fn anthropic_merges_split_usage_and_cache_counters() {
        let mut capture = StreamTokenUsage::default();
        capture.observe_sse_event(
            ProviderFormat::Anthropic,
            &event(
                Some("message_start"),
                r#"{"type":"message_start","message":{"usage":{"input_tokens":20,"cache_creation_input_tokens":8,"cache_read_input_tokens":4}}}"#,
            ),
        );
        capture.observe_sse_event(
            ProviderFormat::Anthropic,
            &event(
                Some("message_delta"),
                r#"{"type":"message_delta","usage":{"output_tokens":6}}"#,
            ),
        );
        capture.observe_sse_event(
            ProviderFormat::Anthropic,
            &event(Some("message_stop"), r#"{"type":"message_stop"}"#),
        );
        let rows = rows(&mut capture).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].total_tokens, 26);
        assert_eq!(rows[0].cache_creation_input_tokens, 8);
        assert_eq!(rows[0].cache_read_input_tokens, 4);
    }

    #[tokio::test]
    async fn responses_requires_completed_status_and_complete_valid_counters() {
        let mut incomplete = StreamTokenUsage::default();
        incomplete.observe_sse_event(
            ProviderFormat::OpenAIResponses,
            &event(
                Some("response.incomplete"),
                r#"{"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":3,"output_tokens":2,"total_tokens":5}}}"#,
            ),
        );
        let incomplete_rows = rows(&mut incomplete).await;
        assert_eq!(incomplete_rows.len(), 1);
        assert_eq!(incomplete_rows[0].prompt_tokens, 3);
        assert_eq!(incomplete_rows[0].completion_tokens, 2);
        assert_eq!(incomplete_rows[0].total_tokens, 5);

        let mut invalid = StreamTokenUsage::default();
        invalid.observe_sse_event(
            ProviderFormat::OpenAIResponses,
            &event(
                Some("response.completed"),
                r#"{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":"3","output_tokens":2,"total_tokens":5}}}"#,
            ),
        );
        assert!(rows(&mut invalid).await.is_empty());

        let mut negative = StreamTokenUsage::default();
        negative.observe_sse_event(
            ProviderFormat::OpenAIResponses,
            &event(
                Some("response.completed"),
                r#"{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":-1,"output_tokens":2,"total_tokens":1}}}"#,
            ),
        );
        assert!(rows(&mut negative).await.is_empty());
    }

    #[tokio::test]
    async fn one_byte_chunks_capture_only_after_terminal() {
        let bytes = event(
            None,
            r#"{"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2}}"#,
        );
        let done = event(None, "[DONE]");
        let mut capture = StreamTokenUsage::default();
        for byte in bytes.iter().chain(done.iter()) {
            capture.observe_sse_chunk(ProviderFormat::OpenAI, &[*byte], 1024);
        }
        let rows = rows(&mut capture).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].total_tokens, 5);
    }

    #[tokio::test]
    async fn bounded_chunk_parser_handles_many_frames_and_rejects_huge_complete_frame() {
        let mut burst = Vec::new();
        for _ in 0..512 {
            burst.extend_from_slice(b": keepalive\n\n");
        }
        burst.extend_from_slice(&event(
            None,
            r#"{"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2}}"#,
        ));
        burst.extend_from_slice(&event(None, "[DONE]"));
        let mut capture = StreamTokenUsage::default();
        capture.observe_sse_chunk(ProviderFormat::OpenAI, &burst, 256);
        assert_eq!(rows(&mut capture).await[0].total_tokens, 5);

        let mut oversized = StreamTokenUsage::default();
        let huge = event(
            None,
            &format!(
                r#"{{"choices":[],"padding":"{}","usage":{{"prompt_tokens":3,"completion_tokens":2}}}}"#,
                "x".repeat(1024)
            ),
        );
        oversized.observe_sse_chunk(ProviderFormat::OpenAI, &huge, 128);
        oversized.observe_sse_chunk(ProviderFormat::OpenAI, &event(None, "[DONE]"), 128);
        assert!(oversized.invalid);
        assert!(oversized.incomplete_event.is_empty());
        assert!(rows(&mut oversized).await.is_empty());
    }

    #[tokio::test]
    async fn missing_terminal_invalid_or_truncated_usage_records_nothing() {
        let mut missing = StreamTokenUsage::default();
        missing.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(
                None,
                r#"{"usage":{"prompt_tokens":3,"completion_tokens":2}}"#,
            ),
        );
        assert!(rows(&mut missing).await.is_empty());

        let mut truncated = StreamTokenUsage::default();
        truncated.observe_sse_chunk(ProviderFormat::OpenAI, b"data: {xxxxxxxx", 4);
        truncated.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        assert!(rows(&mut truncated).await.is_empty());
    }

    #[tokio::test]
    async fn usage_counters_are_monotonic_and_ignore_poisoned_zero_total() {
        let mut capture = StreamTokenUsage::default();
        capture.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(
                None,
                r#"{"usage":{"prompt_tokens":1000,"completion_tokens":200,"total_tokens":1200}}"#,
            ),
        );
        // Late poisoned chunk attempts to shrink prompt/completion/total.
        capture.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(
                None,
                r#"{"usage":{"prompt_tokens":1,"completion_tokens":0,"total_tokens":0}}"#,
            ),
        );
        capture.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        let recorded = rows(&mut capture).await;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].prompt_tokens, 1000);
        assert_eq!(recorded[0].completion_tokens, 200);
        assert_eq!(recorded[0].total_tokens, 1200);

        // Explicit `total_tokens: 0` with non-zero prompt/completion is computed.
        let mut zero_total = StreamTokenUsage::default();
        zero_total.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(
                None,
                r#"{"usage":{"prompt_tokens":40,"completion_tokens":10,"total_tokens":0}}"#,
            ),
        );
        zero_total.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        let computed = rows(&mut zero_total).await;
        assert_eq!(computed.len(), 1);
        assert_eq!(computed[0].total_tokens, 50);
    }

    /// A catalogue with one priced model for the journaling tests.
    fn journal_catalog_with(
        provider: &str,
        model: &str,
        input: f64,
        output: f64,
    ) -> mw_core::models_dev::Catalog {
        let mut catalog = mw_core::models_dev::Catalog::empty();
        catalog.fetched_at = "2026-10-17T00:00:00Z".into();
        let mut entry = mw_core::models_dev::ProviderEntry::default();
        entry.models.insert(
            model.into(),
            mw_core::models_dev::ModelEntry {
                cost: Some(mw_core::models_dev::CostEntry {
                    input,
                    output,
                    cache_read: None,
                    cache_write: None,
                    tiers: Default::default(),
                    tiers_unusable_above: None,
                }),
                ..Default::default()
            },
        );
        catalog.providers.insert(provider.into(), entry);
        catalog
    }

    fn journal_config_with_binding(
        name: &str,
        endpoint: &str,
        model: &str,
        override_id: Option<&str>,
    ) -> mw_core::config::ModelWardenConfig {
        let mut config = mw_core::config::ModelWardenConfig::default_valid();
        config.route.insert(
            "costs".into(),
            vec![mw_core::config::ProviderConfig {
                name: name.into(),
                endpoint: endpoint.into(),
                model: model.into(),
                models_dev_provider: override_id.map(str::to_string),
                ..mw_core::config::ProviderConfig::default()
            }],
        );
        config
    }

    fn journal_for(
        dir: &std::path::Path,
    ) -> Arc<mw_core::observability::usage_journal::UsageJournal> {
        use mw_core::observability::usage_journal::{AllowedNames, JournalPolicy, UsageJournal};
        Arc::new(
            UsageJournal::open_with_allowed_names(
                dir.to_path_buf(),
                JournalPolicy::default(),
                "test-build",
                AllowedNames {
                    bindings: ["alpha".to_string()].into(),
                    routes: ["route".to_string()].into(),
                    models: ["upstream-model".to_string()].into(),
                },
            )
            .unwrap(),
        )
    }

    fn journal_pricing() -> Arc<mw_core::observability::pricing_catalog::RecordPricing> {
        Arc::new(mw_core::observability::pricing_catalog::RecordPricing::new(
            journal_config_with_binding(
                "alpha",
                "https://gateway.example.test/v1",
                "route",
                Some("deepseek"),
            ),
            journal_catalog_with("deepseek", "upstream-model", 0.27, 1.1),
        ))
    }

    fn journal_lines(dir: &std::path::Path) -> Vec<serde_json::Value> {
        let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                let name = path.file_name()?.to_str()?.to_owned();
                (name.starts_with("usage-") && name.ends_with(".jsonl")).then_some(path)
            })
            .collect();
        assert_eq!(files.len(), 1, "exactly one day file in {}", dir.display());
        std::fs::read_to_string(files.remove(0))
            .unwrap()
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// Record 11 prompt + 7 completion tokens for the journal tests' binding, route and model.
    async fn journal_usage(store: &Arc<RwLock<ObservabilityStore>>) {
        let mut capture = StreamTokenUsage::default();
        capture.observe_sse_event(
            ProviderFormat::OpenAI,
            &event(
                None,
                r#"{"choices":[{"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}"#,
            ),
        );
        capture.observe_sse_event(ProviderFormat::OpenAI, &event(None, "[DONE]"));
        capture
            .record_success_once(&TokenUsageAttribution::new(
                Some(store.clone()),
                "alpha",
                "route",
                "upstream-model",
            ))
            .await;
    }

    /// The record the store holds after `journal_usage`, as the producer built it.
    fn journal_expected_row() -> TokenUsage {
        TokenUsage {
            provider: "alpha".into(),
            model: "route".into(),
            prompt_tokens: 11,
            completion_tokens: 7,
            total_tokens: 18,
            reasoning_tokens: None,
            client_harness: None,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            cache_creation_1h_input_tokens: 0,
            cache_tokens_in_prompt: None,
            // Legacy construction: this row only prices, and the flags are
            // metadata that pricing ignores.
            cache_read_reported: None,
            cache_write_reported: None,
            recorded_at: 0,
            input_output_complete: Some(true),
            upstream_model: Some("upstream-model".into()),
            purpose: mw_core::observability::UsagePurpose::Request,
            record_price: Default::default(),
        }
    }

    #[tokio::test]
    async fn a_recorded_usage_is_journaled_with_its_record_time_price() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let dir = temp.path().join("logs");
        let journal = journal_for(&dir);
        let pricing = journal_pricing();
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        store.write().await.set_usage_attachment(Some(Arc::new(
            mw_core::observability::usage_attachment::UsageAttachment::new(
                journal.clone(),
                pricing.clone(),
            ),
        )));
        journal_usage(&store).await;
        journal.flush().unwrap();
        let lines = journal_lines(&dir);
        let usage_lines: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|line| line["kind"] == "usage")
            .collect();
        assert_eq!(usage_lines.len(), 1, "one usage line");
        let expected = pricing
            .price(&journal_expected_row())
            .expect("the record is priced");
        assert_eq!(
            usage_lines[0]["price"]["total_cost"].as_f64(),
            Some(expected.total_cost)
        );
        let recorded = store.read().await.get_token_usage_by_model(60);
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            (
                recorded[0].provider.as_str(),
                recorded[0].model.as_str(),
                recorded[0].total_tokens
            ),
            ("alpha", "route", 18)
        );
    }

    #[tokio::test]
    async fn no_journal_line_without_an_attachment() {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        journal_usage(&store).await;
        let recorded = store.read().await.get_token_usage_by_model(60);
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].total_tokens, 18);
    }

    #[tokio::test]
    async fn seeded_property_accounting_invariants_across_protocols_and_store_pricing() {
        let seed: u64 = std::env::var("MW_SWEEP_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x018_0004_AC07);
        let cases: usize = std::env::var("MW_SWEEP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(100);
        let mut s = seed;
        let mut next_u64 = || -> u64 {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        let pricing = journal_pricing();
        for case in 0..cases {
            let input_t = ((next_u64() % 10_000) + 1) as u32;
            let cached_t = ((next_u64() % input_t as u64) + 1) as u32;
            let cache_write_t = ((next_u64() % 2_000) + 1) as u32;
            let output_t = ((next_u64() % 4_000) + 1) as u32;
            let tool_prompt_t = ((next_u64() % 1_500) + 1) as u32;

            // 1) OpenAI Responses `response.incomplete` (max_output_tokens) preserves full usage + cost.
            let inc_event = format!(
                "event: response.incomplete\ndata: {}\n\n",
                serde_json::json!({
                    "type": "response.incomplete",
                    "response": {
                        "id": "resp-inc",
                        "status": "incomplete",
                        "incomplete_details": {"reason": "max_output_tokens"},
                        "usage": {
                            "input_tokens": input_t + cached_t,
                            "input_tokens_details": {"cached_tokens": cached_t},
                            "output_tokens": output_t
                        }
                    }
                })
            );
            let mut cap = StreamTokenUsage::default();
            cap.observe_sse_event(ProviderFormat::OpenAIResponses, inc_event.as_bytes());
            assert!(
                matches!(
                    cap.terminal_disposition(),
                    Some(NativeStreamDisposition::Incomplete(
                        NativeStreamIncompleteReason::MaxOutputTokens
                    ))
                ),
                "seed={seed:#x} case={case}: incomplete reason not preserved"
            );
            let store_inc = Arc::new(RwLock::new(ObservabilityStore::new()));
            let tmp_inc = mw_core::sensitive_file::private_test_tempdir().unwrap();
            let dir_inc = tmp_inc.path().join("inc");
            let journal_inc = journal_for(&dir_inc);
            let attachment_inc = Arc::new(
                mw_core::observability::usage_attachment::UsageAttachment::new(
                    journal_inc.clone(),
                    pricing.clone(),
                ),
            );
            store_inc
                .write()
                .await
                .set_usage_attachment(Some(attachment_inc));
            let attr = TokenUsageAttribution::new(
                Some(store_inc.clone()),
                "alpha",
                "route",
                "upstream-model",
            );
            cap.record_success_once(&attr).await;
            journal_inc.flush().unwrap();
            let rec_inc = store_inc.read().await.get_token_usage_by_model(60);
            assert_eq!(
                rec_inc.len(),
                1,
                "seed={seed:#x} case={case}: response.incomplete usage dropped!"
            );
            assert_eq!(rec_inc[0].completion_tokens, u64::from(output_t));
            assert_eq!(rec_inc[0].cache_read_input_tokens, u64::from(cached_t));
            let inc_usage_lines: Vec<serde_json::Value> = journal_lines(&dir_inc)
                .into_iter()
                .filter(|line| line["kind"] == "usage")
                .collect();
            assert_eq!(inc_usage_lines.len(), 1);
            assert!(
                inc_usage_lines[0]["price"]["total_cost"]
                    .as_f64()
                    .is_some_and(|cost| cost > 0.0),
                "seed={seed:#x} case={case}: response.incomplete cost missing: {:?}",
                inc_usage_lines[0]
            );

            // 2) Gemini `toolUsePromptTokenCount` normalized via native Gemini normalizer
            // must preserve prompt_tokens and NEVER freeze $0.00 with unpriced=false.
            let gemini_raw = serde_json::json!({
                "candidates": [{"content": {"parts": [{"text": "ok"}]}, "finishReason": "STOP"}],
                "usageMetadata": {
                    "promptTokenCount": 0,
                    "toolUsePromptTokenCount": tool_prompt_t,
                    "candidatesTokenCount": output_t
                }
            });
            let gemini_normalized = crate::native_gemini::Normalizer::new("gemini-2.5-pro")
                .convert(gemini_raw, false)
                .expect("native Gemini response normalizes");
            let mut gem_cap =
                StreamTokenUsage::from_json_body(&serde_json::to_vec(&gemini_normalized).unwrap());
            let store_gem = Arc::new(RwLock::new(ObservabilityStore::new()));
            let tmp_gem = mw_core::sensitive_file::private_test_tempdir().unwrap();
            let dir_gem = tmp_gem.path().join("gem");
            let journal_gem = journal_for(&dir_gem);
            store_gem.write().await.set_usage_attachment(Some(Arc::new(
                mw_core::observability::usage_attachment::UsageAttachment::new(
                    journal_gem.clone(),
                    pricing.clone(),
                ),
            )));
            gem_cap
                .record_success_once(&TokenUsageAttribution::new(
                    Some(store_gem.clone()),
                    "alpha",
                    "route",
                    "upstream-model",
                ))
                .await;
            journal_gem.flush().unwrap();
            let rec_gem = store_gem.read().await.get_token_usage_by_model(60);
            assert_eq!(rec_gem.len(), 1);
            assert!(
                rec_gem[0].prompt_tokens >= u64::from(tool_prompt_t),
                "seed={seed:#x} case={case}: toolUsePromptTokenCount lost: {:?}",
                rec_gem[0]
            );
            let gem_usage_lines: Vec<serde_json::Value> = journal_lines(&dir_gem)
                .into_iter()
                .filter(|line| line["kind"] == "usage")
                .collect();
            assert_eq!(gem_usage_lines.len(), 1);
            assert!(
                gem_usage_lines[0]["price"]["total_cost"]
                    .as_f64()
                    .is_some_and(|cost| cost > 0.0),
                "seed={seed:#x} case={case}: Gemini toolUsePrompt frozen at $0.00! {:?}",
                gem_usage_lines[0]["price"]
            );

            // Also verify incomplete usage (total > 0 without prompt/completion breakdown)
            // never freezes `$0.00` as if priced cleanly.
            let mut incomplete_row = journal_expected_row();
            incomplete_row.prompt_tokens = 0;
            incomplete_row.completion_tokens = 0;
            incomplete_row.total_tokens = tool_prompt_t;
            incomplete_row.input_output_complete = Some(false);
            assert!(
                pricing.price(&incomplete_row).is_none(),
                "seed={seed:#x} case={case}: incomplete zero-split usage must stay unpriced instead of freezing $0.00"
            );

            // 3) Hybrid gateway `cached_tokens` + `cache_creation_input_tokens` bills cache write cleanly.
            let hybrid_body = serde_json::json!({
                "id": "chatcmpl-hybrid",
                "usage": {
                    "prompt_tokens": input_t + cached_t,
                    "completion_tokens": output_t,
                    "total_tokens": input_t + cached_t + output_t,
                    "prompt_tokens_details": {"cached_tokens": 0},
                    "cache_creation_input_tokens": cache_write_t
                }
            });
            let mut hyb_cap =
                StreamTokenUsage::from_json_body(&serde_json::to_vec(&hybrid_body).unwrap());
            let store_hyb = Arc::new(RwLock::new(ObservabilityStore::new()));
            let tmp_hyb = mw_core::sensitive_file::private_test_tempdir().unwrap();
            let dir_hyb = tmp_hyb.path().join("hyb");
            let journal_hyb = journal_for(&dir_hyb);
            store_hyb.write().await.set_usage_attachment(Some(Arc::new(
                mw_core::observability::usage_attachment::UsageAttachment::new(
                    journal_hyb.clone(),
                    pricing.clone(),
                ),
            )));
            hyb_cap
                .record_success_once(&TokenUsageAttribution::new(
                    Some(store_hyb.clone()),
                    "alpha",
                    "route",
                    "upstream-model",
                ))
                .await;
            journal_hyb.flush().unwrap();
            let rec_hyb = store_hyb.read().await.get_token_usage_by_model(60);
            assert_eq!(rec_hyb.len(), 1);
            assert_eq!(
                rec_hyb[0].cache_creation_input_tokens,
                u64::from(cache_write_t)
            );
            let hyb_usage_lines: Vec<serde_json::Value> = journal_lines(&dir_hyb)
                .into_iter()
                .filter(|line| line["kind"] == "usage")
                .collect();
            assert_eq!(hyb_usage_lines.len(), 1);
            assert!(
                hyb_usage_lines[0]["price"]["cache_cost"]
                    .as_f64()
                    .is_some_and(|cost| cost > 0.0),
                "seed={seed:#x} case={case}: hybrid cache write billed at $0.00! {:?}",
                hyb_usage_lines[0]["price"]
            );
        }
    }

    #[tokio::test]
    async fn extracts_reasoning_tokens_across_wire_formats_and_allowlists_harness() {
        let chat = serde_json::to_vec(&serde_json::json!({
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 50,
                "total_tokens": 150,
                "completion_tokens_details": { "reasoning_tokens": 30 }
            }
        }))
        .unwrap();
        let responses = serde_json::to_vec(&serde_json::json!({
            "usage": {
                "input_tokens": 100,
                "output_tokens": 60,
                "total_tokens": 160,
                "output_tokens_details": { "reasoning_tokens": 25 }
            }
        }))
        .unwrap();
        let anthropic = serde_json::to_vec(&serde_json::json!({
            "usage": {
                "input_tokens": 100,
                "output_tokens": 40,
                "thinking_tokens": 18
            }
        }))
        .unwrap();
        let gemini = serde_json::to_vec(&serde_json::json!({
            "usageMetadata": {
                "promptTokenCount": 100,
                "candidatesTokenCount": 40,
                "totalTokenCount": 140,
                "thoughtsTokenCount": 22
            }
        }))
        .unwrap();

        for (bytes, expected_reasoning) in [
            (chat, 30u32),
            (responses, 25u32),
            (anthropic, 18u32),
            (gemini, 22u32),
        ] {
            let mut cap = StreamTokenUsage::from_json_body(&bytes);
            let store = Arc::new(RwLock::new(ObservabilityStore::new()));
            let attr =
                TokenUsageAttribution::new(Some(store.clone()), "provider-a", "route-a", "model-a")
                    .with_client_harness(mw_core::observability::normalize_client_harness(Some(
                        "Claude Code",
                    )));
            cap.record_success_once(&attr).await;
            let s = store.read().await;
            let row = s.token_usage_iter().next().unwrap();
            assert_eq!(row.reasoning_tokens, Some(expected_reasoning));
            assert_eq!(row.client_harness.as_deref(), Some("claude-code"));
        }

        // Unlisted / attacker-controlled harness strings must collapse to `<unlisted>`.
        assert_eq!(
            mw_core::observability::normalize_client_harness(Some("evil\n\tcustom-agent"))
                .as_deref(),
            Some("<unlisted>")
        );
    }

    #[test]
    fn contradictory_terminal_frames_with_error_fail_usage_accounting() {
        let mut anthropic = StreamTokenUsage::default();
        anthropic.observe_sse_chunk(
            ProviderFormat::Anthropic,
            b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":11,\"output_tokens\":2}}}\n\n",
            8192,
        );
        anthropic.observe_sse_chunk(
            ProviderFormat::Anthropic,
            b"event: message_stop\ndata: {\"type\":\"message_stop\",\"error\":{\"message\":\"synthetic failure\"}}\n\n",
            8192,
        );
        assert!(matches!(
            anthropic.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(_))
        ));
        let attr = TokenUsageAttribution::new(None, "alpha", "route", "route");
        assert!(anthropic.prepare_success_write(&attr).is_none());

        let mut openai = StreamTokenUsage::default();
        openai.observe_sse_chunk(
            ProviderFormat::OpenAI,
            b"data: {\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":3,\"total_tokens\":8}}\n\n",
            8192,
        );
        openai.observe_sse_chunk(
            ProviderFormat::OpenAI,
            b"event: error\ndata: [DONE]\n\n",
            8192,
        );
        assert!(matches!(
            openai.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(_))
        ));
        assert!(openai.prepare_success_write(&attr).is_none());

        let mut responses = StreamTokenUsage::default();
        responses.observe_sse_chunk(
            ProviderFormat::OpenAIResponses,
            b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"error\":{\"message\":\"synthetic failure\"}}}\n\n",
            8192,
        );
        assert!(matches!(
            responses.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(_))
        ));
        assert!(responses.prepare_success_write(&attr).is_none());
    }
}
