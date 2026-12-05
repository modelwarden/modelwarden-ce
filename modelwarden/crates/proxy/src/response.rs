use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures::StreamExt;
use mw_core::observability::error_monitoring::{
    ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore,
};
use mw_core::{
    audit::InMemoryAuditStore,
    config::{ModelWardenConfig, WrapperRuntimeConfig},
    observability::ObservabilityStore,
    observability::current_unix_ms,
    rate_limit::RateLimitDecision,
    types::{Evaluation, FinalAction, ProviderFormat},
};
use serde_json::{Map, Value, json};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::bridge_streaming::{BridgeStreamingContext, bridge_streaming_body};
use crate::forward::{ForwardedBody, ForwardedResponse, upstream_request_model};
use crate::judge_concurrency::JudgeConcurrencyLimiter;
use crate::pipeline::trace_timing::StreamStatus as SpanStatus;
use crate::stream_sse::{drain_complete_sse_events, parse_sse};
use crate::streaming::StreamPipeline;
use crate::token_usage::{
    NativeStreamDisposition, NativeStreamFailure, NativeStreamFailureKind, NativeStreamMonitor,
};
use crate::wrapper_client::{LoopbackWrapper, WrapperClient, WrapperConfig};

mod allocation_failure;
#[cfg(test)]
mod allocation_tests;
mod buffered_format;
#[cfg(test)]
mod identity_tests;
#[cfg(test)]
mod inspection_boundary_tests;
#[cfg(test)]
mod salvaged_call_tests;
mod stream_failure;

const BRIDGE_ERROR_RETRY_AFTER_SECS: u64 = 5;

/// Seconds advertised in `Retry-After` when every candidate provider of a
/// resolved route was excluded purely by time-window schedules. Exported for
/// reuse/tests (time-window routing Task 4).
pub const TIME_EXCLUSION_RETRY_AFTER_SECS: u64 = 30;

/// Seconds advertised in `Retry-After` when every candidate binding of a
/// resolved route was gated pre-flight by the context-aware failover gate.
/// Static like the time-exclusion horizon: the estimate
/// is per request, so the client's natural retry cadence governs.
pub const CONTEXT_EXCLUSION_RETRY_AFTER_SECS: u64 = 30;

// ── Protocol-aware error bodies ──
//
// Pre-stream failures must be classifiable by client retry logic (OpenCode,
// Claude Code, AI SDKs, official OpenAI SDKs, ...). Every failure response is
// therefore emitted in the canonical error envelope of the wire protocol the
// client is speaking: OpenAI error JSON for ChatCompletions/Responses,
// Anthropic error JSON for Messages. See `docs/plans/universal-retryable-error-responses.md`.

fn openai_error_body(message: &str, error_type: &str, code: &str) -> String {
    serde_json::to_string(&json!({
        "error": {
            "message": message,
            "type": error_type,
            "code": code,
        }
    }))
    .unwrap_or_else(|_| {
        "{\"error\":{\"message\":\"internal serialization failure\",\"type\":\"server_error\",\"code\":\"server_error\"}}"
            .to_string()
    })
}

fn anthropic_error_body(message: &str, error_type: &str) -> String {
    serde_json::to_string(&json!({
        "type": "error",
        "error": {
            "type": error_type,
            "message": message,
        }
    }))
    .unwrap_or_else(|_| {
        "{\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"internal serialization failure\"}}"
            .to_string()
    })
}

/// Wire-format-appropriate failure body for a client-facing protocol.
pub(crate) fn wire_error_body(
    message: &str,
    openai_type: &str,
    openai_code: &str,
    anthropic_type: &str,
    target_protocol: crate::protocol_bridge::WireProtocol,
) -> String {
    match target_protocol {
        crate::protocol_bridge::WireProtocol::Messages => {
            anthropic_error_body(message, anthropic_type)
        }
        crate::protocol_bridge::WireProtocol::ChatCompletions
        | crate::protocol_bridge::WireProtocol::Responses => {
            openai_error_body(message, openai_type, openai_code)
        }
    }
}

pub(crate) fn allocation_unavailable_response(
    failure: crate::allocations_runtime::AllocationFailure,
    target_protocol: crate::protocol_bridge::WireProtocol,
    error_store: Option<&Arc<std::sync::Mutex<ErrorStore>>>,
    session_id: &str,
    trace_id: Uuid,
) -> Response {
    failure.report(error_store, session_id, trace_id);
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [("content-type", "application/json"), ("retry-after", "1")],
        wire_error_body(
            crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE,
            "server_error",
            "allocation_runtime_unavailable",
            "overloaded_error",
            target_protocol,
        ),
    )
        .into_response()
}

// ── DLP policy block response ──

/// HTTP 400 emitted BEFORE any upstream call when request-side DLP matched a
/// Block-action category. Uses the canonical wire error envelope of the
/// protocol the client speaks with `type=invalid_request_error` /
/// `code=dlp_policy`, and — unlike the availability cells — carries NO
/// `Retry-After`: the failure is a policy decision, not a retriable outage.
pub(crate) fn dlp_block_response(
    categories: &[&str],
    target_protocol: crate::protocol_bridge::WireProtocol,
) -> Response {
    let message = format!(
        "ModelWarden DLP blocked the request: {} content detected. Remove the sensitive content and retry.",
        categories.join(", ")
    );
    let body = wire_error_body(
        &message,
        "invalid_request_error",
        "dlp_policy",
        "invalid_request_error",
        target_protocol,
    );
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::BAD_REQUEST;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

// ── Time-exclusion responses ──

/// HTTP 503 emitted BEFORE any streaming starts when a resolved route has no
/// eligible provider because time-window schedules excluded its candidates.
///
/// Message format (deliberately deterministic; rule kinds are not carried in the
/// resolution result, so no kind enumeration) — embedded verbatim in the JSON
/// `message` field:
/// `No provider available for route '<canonical-or-requested>': <restriction> excluded by time windows`
/// where `<restriction>` is `all candidates`, or `image-capable candidates`
/// when the image-routing partition was emptied by the exclusions.
pub(crate) fn time_exclusion_response(
    route_display: &str,
    image_restricted: bool,
    target_protocol: crate::protocol_bridge::WireProtocol,
) -> Response {
    let restriction = if image_restricted {
        "image-capable candidates"
    } else {
        "all candidates"
    };
    let message = format!(
        "No provider available for route '{route_display}': {restriction} excluded by time windows"
    );
    let body = wire_error_body(
        &message,
        "server_error",
        "service_unavailable",
        "overloaded_error",
        target_protocol,
    );
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    // Static digits mirror TIME_EXCLUSION_RETRY_AFTER_SECS; kept in sync by
    // `time_exclusion_retry_after_header_matches_const`.
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("30"));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

// ── Rate-limit responses ──

/// HTTP 503 emitted BEFORE any streaming starts when the context-aware
/// pre-flight gate found every binding of the resolved route unable to
/// satisfy a proven output-token reserve. Approximate input accounting never
/// reaches this branch. Mirrors `time_exclusion_response` (same status, same
/// static `Retry-After`, canonical envelope).
pub(crate) fn context_exclusion_response(
    route_display: &str,
    target_protocol: crate::protocol_bridge::WireProtocol,
) -> Response {
    let message = format!(
        "No provider available for route '{route_display}': every candidate context window is smaller than the required output reserve"
    );
    let body = wire_error_body(
        &message,
        "server_error",
        "service_unavailable",
        "overloaded_error",
        target_protocol,
    );
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    // Static digits mirror CONTEXT_EXCLUSION_RETRY_AFTER_SECS; kept in
    // sync by `context_exclusion_retry_after_header_matches_const`.
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("30"));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

pub(crate) fn rate_limit_response(
    decision: RateLimitDecision,
    target_protocol: crate::protocol_bridge::WireProtocol,
) -> Response {
    let retry_after = retry_after_seconds(decision.retry_after);
    let body = wire_error_body(
        "Rate limit exceeded",
        "rate_limit_exceeded",
        "rate_limit_exceeded",
        "rate_limit_error",
        target_protocol,
    );
    Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(header::RETRY_AFTER, retry_after.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .expect("rate limit response should build")
}

fn session_denial_dropped_body() -> Vec<u8> {
    serde_json::json!({
        "error": {
            "code": "session_denial_limit_exceeded",
            "message": "Session terminated due to excessive consecutive policy violations."
        }
    })
    .to_string()
    .into_bytes()
}

pub(crate) fn session_denial_dropped_response() -> Response {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(session_denial_dropped_body()))
        .expect("session dropped response should build")
}

/// Upper bound on client-facing `Retry-After` values produced by internal
/// helpers. The upstream-Retry-After clamp
/// (`upstream_retry_after_cap_secs`) is a separate mechanism for *honored
/// upstream hints*; this caps what WE advertise so a misconfigured limiter
/// cannot park a harness for hours. Never emits retry-after-ms (harness
/// contract, universal-retryable-error-responses plan).
const RETRY_AFTER_CAP_SECS: u64 = 120;

/// Kill-switch denial envelope: converts the
/// four plaintext `[Proxy blocked]` 503s into the canonical wire error shape
/// (chat/messages/responses protocols; OpenAI + Anthropic envelopes), so
/// harness error classifiers can recognize the failure.
pub(crate) fn kill_switch_response(
    target_protocol: crate::protocol_bridge::WireProtocol,
) -> Response {
    let body = wire_error_body(
        "ModelWarden kill switch is active. All requests are denied until the kill switch is lifted.",
        "server_error",
        "modelwarden_kill_switch",
        "api_error",
        target_protocol,
    );
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .expect("kill switch response should build")
}

fn retry_after_seconds(retry_after: Option<Duration>) -> u64 {
    retry_after
        .map(|duration| (duration.as_secs_f64().ceil().max(1.0) as u64).min(RETRY_AFTER_CAP_SECS))
        .unwrap_or(1)
}

// ── Upstream failure response ──

/// HTTP 503 emitted when no provider could serve the request (route empty or
/// every provider failed). Status + JSON envelope make the failure retryable
/// by harness clients; `Retry-After` advertises the provider-health cooldown.
pub(crate) fn upstream_failure_response(
    message: String,
    retry_after_secs: u64,
    target_protocol: crate::protocol_bridge::WireProtocol,
) -> Response {
    // Common transport producers sanitize before storing diagnostics. Retain
    // this wire guard for other error producers that can supply a URL.
    let body = wire_error_body(
        &redact_endpoints(&message),
        "server_error",
        "provider_unavailable",
        "overloaded_error",
        target_protocol,
    );
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(header::RETRY_AFTER, retry_after_secs.max(1).to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .expect("upstream failure response should build")
}

// ── Image-routing failure rendering (Task 5 / D5) ──

/// Render an exhausted-attempt chain deterministically:
/// `provider: error` items joined by `" | "` (greppable, no timestamps).
/// Endpoint/URL-shaped substrings inside upstream error text are redacted
/// so the proxy never leaks internal endpoints through client-facing bodies
/// even if exposed beyond loopback.
pub(crate) fn image_route_attempt_chain(attempts: &[crate::image_routing::ImageAttempt]) -> String {
    attempts
        .iter()
        .map(|attempt| format!("{}: {}", attempt.provider, redact_endpoints(&attempt.error)))
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Replace every `http(s)://…` occurrence (case-insensitive, including
/// `(`-wrapped reqwest tokens like `(http://host/v1)` ) up to the next URL
/// terminator with a fixed placeholder; delimiters survive verbatim.
fn redact_endpoints(text: &str) -> String {
    const REDACTED: &str = "[redacted-endpoint]";
    const TERMINATORS: [char; 15] = [
        ' ', '\t', '\n', '\r', ')', ']', '"', '\'', ',', ';', '<', '>', '{', '}', '`',
    ];

    let lower = text.to_ascii_lowercase();
    let mut redacted = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = find_scheme(&lower[cursor..]) {
        let start = cursor + rel;
        let end_rel = text[start..]
            .find(TERMINATORS)
            .unwrap_or(text.len() - start);
        redacted.push_str(&text[cursor..start]);
        redacted.push_str(REDACTED);
        cursor = start + end_rel;
    }
    redacted.push_str(&text[cursor..]);
    redacted
}

/// Byte-offset of the earliest `http://` or `https://` occurrence.
fn find_scheme(lowercased: &str) -> Option<usize> {
    match (lowercased.find("http://"), lowercased.find("https://")) {
        (Some(http), Some(https)) => Some(http.min(https)),
        (some_http, some_https) => some_http.or(some_https),
    }
}

/// D5 client-facing message for an exhausted current-image route:
///
/// `No provider for model {model} supports image input: [{stage}] [image-routing:bypass] chain`
///
/// The leading sentence is a STABLE alert-consumer contract and must remain
/// byte-identical; everything after the colon is enrichment. The bypass marker
/// is appended only when the plan came from the single cooldown-bypass retry.
pub(crate) fn image_route_exhausted_message(
    model: &str,
    stage_marker: &str,
    attempts: &[crate::image_routing::ImageAttempt],
    bypass_engaged: bool,
) -> String {
    let mut message =
        format!("No provider for model {model} supports image input: [{stage_marker}]");
    if bypass_engaged {
        message.push_str(&format!(" [{}]", crate::image_routing::IMAGE_STAGE_BYPASS));
    }
    let chain = image_route_attempt_chain(attempts);
    if !chain.is_empty() {
        message.push(' ');
        message.push_str(&chain);
    }
    message
}

/// Stage-tagged all-providers-failed message. The deterministic
/// `All providers failed:` lead phrase is preserved so envelope-classifying
/// consumers keep working; per-provider enumeration enriches it when present.
/// `stage_marker == None` (image-free `All` exhaustion) keeps the legacy
/// untagged message byte-for-byte.
pub(crate) fn image_route_all_failed_message(
    stage_marker: Option<&str>,
    terminal_error: &str,
    attempts: &[crate::image_routing::ImageAttempt],
) -> String {
    let Some(stage_marker) = stage_marker else {
        // Image-free exhaustion: legacy message, byte-for-byte unchanged.
        return format!("All providers failed: {terminal_error}");
    };
    // The terminal error comes from the upstream error chain and may embed
    // internal endpoints — redacted everywhere it is rendered client-side.
    let terminal_error = &redact_endpoints(terminal_error);
    if attempts.is_empty() {
        return format!("[{stage_marker}] All providers failed: {terminal_error}");
    }
    format!(
        "[{stage_marker}] All providers failed: {} | last: {terminal_error}",
        image_route_attempt_chain(attempts)
    )
}

/// Message for a SUPPRESSED bypass engagement (follow-up throttle): the route
/// is starved and the probe was viable, but the per-window budget was already
/// consumed — zero upstream contacts are made. Truthful envelope text: names
/// the starvation, marks the throttle, never claims a provider rejection that
/// did not happen.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn image_route_throttled_message(model: &str) -> String {
    format!(
        "No provider for model {model} supports image input: \
         [image-routing:bypass-throttled] retry budget exhausted; \
         upstream cooldown window still active"
    )
}

// ── Wrapper helpers ──

pub(crate) fn runtime_wrapper(
    runtime: WrapperRuntimeConfig,
    blocked_prefixes: Vec<String>,
) -> Arc<dyn WrapperClient + Send + Sync> {
    Arc::new(LoopbackWrapper::with_config(wrapper_config(
        &runtime.workspace_root,
        blocked_prefixes,
    )))
}

fn wrapper_config(workspace_root: &str, blocked_prefixes: Vec<String>) -> WrapperConfig {
    let config = WrapperConfig::for_workspace(workspace_root);
    if blocked_prefixes.is_empty() {
        config
    } else {
        config.with_blocked_prefixes(blocked_prefixes)
    }
}

pub(crate) fn current_unix_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

struct TransparentStreamState {
    upstream: UpstreamByteStream,
    finished: bool,
    usage: Option<TransparentStreamMonitor>,
}

struct TransparentStreamMonitor {
    format: mw_core::types::ProviderFormat,
    accumulator: NativeStreamMonitor,
    max_incomplete_event_bytes: usize,
    diagnostics: NativeStreamDiagnosticContext,
    native_terminal_closes_source: bool,
}

#[derive(Clone)]
struct NativeStreamDiagnosticContext {
    provider_model: String,
    route_model: String,
    session_id: String,
    started_at: std::time::Instant,
    bytes_received: usize,
}

impl TransparentStreamMonitor {
    fn native_source_is_complete(&self) -> bool {
        self.native_terminal_closes_source
            && matches!(
                self.accumulator.terminal_disposition(),
                Some(NativeStreamDisposition::Completed)
            )
    }

    fn observe(&mut self, chunk: &[u8]) -> Option<NativeStreamFailure> {
        self.diagnostics.bytes_received =
            self.diagnostics.bytes_received.saturating_add(chunk.len());
        self.accumulator.observe_sse_chunk(
            self.format.clone(),
            chunk,
            self.max_incomplete_event_bytes,
        );
        self.accumulator.take_unreported_failure()
    }

    /// The upstream ended: the monitor reads what it still holds as closed
    /// input, so a last event whose blank line ends in a lone CR still counts.
    fn observe_end(&mut self) -> Option<NativeStreamFailure> {
        self.accumulator.observe_sse_end(self.format.clone());
        self.accumulator.take_unreported_failure()
    }

    fn failed(&self) -> bool {
        matches!(
            self.accumulator.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(_))
        )
    }
}

pub(crate) fn spawn_detached(future: impl Future<Output = ()> + Send + 'static) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(future);
    } else {
        std::thread::spawn(move || {
            if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                runtime.block_on(future);
            }
        });
    }
}

// ── Provider response processing ──

/// These adapters emit Chat's terminal sentinel only after native completion
/// has been validated. Finalize records before clients may stop polling there.
fn native_terminal_closes_source(entry: &mw_core::types::ProviderEntry) -> bool {
    crate::native_ollama::is_native(entry) || crate::native_gemini::is_native(entry)
}

fn audit_response_format(
    entry: &mw_core::types::ProviderEntry,
    parser_format: &ProviderFormat,
) -> ProviderFormat {
    if crate::native_ollama::is_native(entry) {
        // The native adapter normalizes NDJSON before the safety parser.
        ProviderFormat::Ollama
    } else if crate::native_gemini::is_native(entry) {
        ProviderFormat::Gemini
    } else {
        parser_format.clone()
    }
}

pub(crate) struct ProviderResponseContext<'a> {
    pub(crate) allocation_view: Option<crate::allocations_runtime::AllocationRequestView>,
    /// Parser selected by forwarding and declared buffered-envelope validation.
    pub(crate) parser_format: ProviderFormat,
    pub(crate) leakage: Option<crate::output_leakage::runtime::LeakageObserver>,
    pub(crate) response: ForwardedResponse,
    pub(crate) entry: &'a mw_core::types::ProviderEntry,
    pub(crate) config: &'a ModelWardenConfig,
    pub(crate) request_body: Option<&'a serde_json::Value>,
    /// Request-side DLP flag/redact notice (None when no DLP activity). The
    /// buffered path appends it as a second assistant notice; streaming and
    /// bridge paths merge it into the single take()-once notice slot.
    pub(crate) dlp_notice: Option<String>,
    /// Matched canonical route key from handler-side route resolution
    /// (`Some` for exact-key/alias matches, `None` for glob matches).
    pub(crate) route_canonical: Option<String>,
    pub(crate) session_id: String,
    pub(crate) trace_id: Uuid,
    /// The pipeline template admitted with this request's config.
    pub(crate) pipeline: Arc<crate::pipeline::template::PipelineTemplate>,
    pub(crate) behavioral_detector: Option<crate::pipeline::SharedBehavioralDetector>,
    pub(crate) wrapper: Arc<dyn WrapperClient + Send + Sync>,
    pub(crate) judge_concurrency: JudgeConcurrencyLimiter,
    pub(crate) audit_store: Arc<InMemoryAuditStore>,
    pub(crate) observability_store: Option<Arc<RwLock<ObservabilityStore>>>,
    pub(crate) error_store:
        Option<Arc<std::sync::Mutex<mw_core::observability::error_monitoring::ErrorStore>>>,
    pub(crate) total_blocks: Option<Arc<AtomicU64>>,
    pub(crate) provider_credentials:
        Option<Arc<mw_core::provider_credentials::PreparedProviderCredentials>>,
    pub(crate) logging_snapshot: Option<Arc<mw_core::logging_runtime::PreparedLogging>>,
    /// Shared kill switch for streamed Judge calls.
    pub(crate) capacity_kill_switch: Option<Arc<mw_core::kill_switch::KillSwitchState>>,
    pub(crate) session_denial_tracker: Option<Arc<mw_core::SessionDenialTracker>>,
    pub(crate) session_is_explicit: bool,
    /// Agent working directory for judge file reads (header or request).
    pub(crate) judge_client_root: Option<crate::judge_files::JudgeClientRoot>,
    /// The request's terminal identity: display only, stamped on
    /// its audit rows. Never a judge input; never changes the judge root.
    pub(crate) client_identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
    /// The session/global mode that shaped this request's enforcement: display
    /// only, stamped on its audit rows.
    pub(crate) enforcement_mode: Option<crate::hook_gateway::session_modes::EnforcementMode>,
}

pub(crate) async fn provider_response(mut context: ProviderResponseContext<'_>) -> Response {
    let client_protocol = match context.parser_format {
        ProviderFormat::Anthropic => crate::protocol_bridge::WireProtocol::Messages,
        ProviderFormat::OpenAIResponses => crate::protocol_bridge::WireProtocol::Responses,
        _ => crate::protocol_bridge::WireProtocol::ChatCompletions,
    };
    if let Some(error) = buffered_format::prepare(&mut context, client_protocol) {
        return error;
    }
    let ProviderResponseContext {
        allocation_view,
        parser_format,
        leakage,
        behavioral_detector,
        response,
        entry,
        config,
        request_body,
        dlp_notice,
        route_canonical,
        session_id,
        trace_id,
        pipeline,
        wrapper,
        judge_concurrency,
        audit_store,
        observability_store,
        error_store,
        total_blocks,
        provider_credentials,
        logging_snapshot,
        capacity_kill_switch,
        session_denial_tracker,
        session_is_explicit,
        judge_client_root,
        client_identity,
        enforcement_mode,
    } = context;
    let ForwardedResponse {
        status,
        headers,
        body,
        prefix_bytes,
    } = response;
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let body = match body {
        ForwardedBody::Bytes(body) => {
            record_context_validation(&error_store, status, &body, &entry.name, trace_id);
            let buffered_result = provider_buffered_body(BufferedProviderResponse {
                allocation_view,
                parser_format: parser_format.clone(),
                leakage,
                behavioral_detector,
                body,
                entry,
                config,
                request_body,
                dlp_notice: dlp_notice.clone(),
                route_canonical: route_canonical.clone(),
                session_id: &session_id,
                trace_id,
                pipeline,
                wrapper,
                observability_store: observability_store.clone(),
                total_blocks,
                provider_credentials,
                logging_snapshot,
                session_denial_tracker: session_denial_tracker.clone(),
                session_is_explicit,
                judge_client_root,
                client_identity,
                enforcement_mode,
                status,
            })
            .await;
            let (body_bytes, limit_exceeded) = match buffered_result {
                Ok(result) => result,
                Err(failure) => {
                    return allocation_failure::buffered_response(
                        allocation_failure::BufferedFailureContext {
                            failure,
                            protocol: client_protocol,
                            session_id: &session_id,
                            trace_id,
                            error_store: &error_store,
                        },
                    )
                    .await;
                }
            };
            if limit_exceeded && config.loop_prevention.drop_connection_on_denial_limit {
                return session_denial_dropped_response();
            }
            Body::from(body_bytes)
        }
        ForwardedBody::Stream(upstream) => provider_streaming_body(StreamingProviderResponse {
            allocation_view,
            parser_format,
            leakage,
            behavioral_detector,
            upstream,
            prefix_bytes,
            entry,
            config,
            request_body,
            dlp_notice: dlp_notice.clone(),
            route_canonical,
            session_id,
            trace_id,
            error_store,
            judge_concurrency: judge_concurrency.clone(),
            audit_store,
            status,
            observability_store: observability_store.clone(),
            total_blocks,
            provider_credentials,
            logging_snapshot,
            capacity_kill_switch,
            session_denial_tracker,
            session_is_explicit,
            judge_client_root,
            client_identity,
            enforcement_mode,
            pipeline,
        }),
    };
    let mut response = Response::builder()
        .status(status)
        .body(body)
        .expect("response with byte body should build");

    for (name, value) in headers.iter() {
        if crate::forward::is_hop_by_hop_header(name) || name.as_str().starts_with("x-modelwarden-")
        {
            continue;
        }
        response.headers_mut().insert(name.clone(), value.clone());
    }

    response
}

pub(crate) const MAX_BRIDGED_STREAM_BYTES: usize = 50 * 1024 * 1024;

enum BridgedStreamOutcome {
    Completed {
        body: Vec<u8>,
        buffered_stream: bool,
    },
    ReadError(String),
    CapExceeded(String),
    InBandError {
        failure: NativeStreamFailureKind,
        bytes_received: usize,
    },
}

/// Incrementally collect a bridged upstream stream, detecting SSE terminal
/// events to stop early without waiting for EOF.
///
/// Uses a `pending` SSE buffer for incremental frame parsing and a `collected`
/// output buffer. The absolute `timeout_secs` deadline is enforced by the
/// caller via `tokio::time::timeout` around this function; this function does
/// not reset the timer per chunk.
///
/// Terminal rules (only complete parsed frames):
/// - Responses: completed/done and non-operational incomplete terminal events
/// - Messages: `event:` name or parsed data JSON `type` = `message_stop`
/// - Chat: parsed data trimmed exactly `[DONE]`
///
/// On terminal: append through the terminal frame, ignore later data.
/// On an in-band operational failure: return a fixed classification, not its payload.
/// On EOF: classify the pending suffix, then return collected non-error bytes.
/// On read error: return `ReadError` with `upstream stream read failed` message.
/// On cap: return `CapExceeded` before append.
async fn collect_bridged_stream(
    upstream: reqwest::Response,
    prefix_bytes: Option<Vec<u8>>,
    source_protocol: crate::protocol_bridge::WireProtocol,
    parser_format: &ProviderFormat,
    max_bytes: usize,
    mut leakage: Option<&mut crate::output_leakage::runtime::LeakageObserver>,
) -> BridgedStreamOutcome {
    use futures::StreamExt as _;

    let upstream_declared_sse = crate::forward::is_sse_response(upstream.headers());
    let inspect_errors = upstream.status().is_success();
    let mut bytes_received = 0usize;

    let mut collected: Vec<u8> = Vec::new();
    let mut pending: Vec<u8> = Vec::new();

    // Process prefix bytes: cap-check before any append, then drain frames.
    if let Some(ref prefix) = prefix_bytes {
        let total = collected.len().checked_add(prefix.len());
        match total {
            Some(t) if t <= max_bytes => {}
            _ => {
                return BridgedStreamOutcome::CapExceeded(format!(
                    "bridged stream size exceeds {} limit",
                    max_bytes
                ));
            }
        }
        bytes_received = prefix.len();
        pending.extend_from_slice(prefix);
        let frames = drain_complete_sse_events(&mut pending);
        for frame in &frames {
            let disposition = stream_failure::classify_frame(frame, source_protocol, parser_format);
            if inspect_errors && let Some(NativeStreamDisposition::Failed(failure)) = disposition {
                return BridgedStreamOutcome::InBandError {
                    failure: failure.kind,
                    bytes_received,
                };
            }
            if let Some(observer) = leakage.as_mut() {
                observer.observe_sse(frame).await;
            }
            if is_terminal_sse_event(frame, source_protocol)
                || matches!(
                    disposition,
                    Some(
                        NativeStreamDisposition::Completed | NativeStreamDisposition::Incomplete(_)
                    )
                )
            {
                collected.extend_from_slice(frame);
                pending.clear();
                let buffered_stream = !upstream_declared_sse
                    && serde_json::from_slice::<Value>(&collected).is_err()
                    && String::from_utf8_lossy(&collected).contains("data:");
                return BridgedStreamOutcome::Completed {
                    body: collected,
                    buffered_stream,
                };
            }
            collected.extend_from_slice(frame);
        }
    }

    let mut stream = upstream.bytes_stream();
    loop {
        match stream.next().await {
            Some(Ok(chunk)) => {
                let total = collected
                    .len()
                    .checked_add(pending.len())
                    .and_then(|s| s.checked_add(chunk.len()));
                match total {
                    Some(t) if t <= max_bytes => {}
                    _ => {
                        return BridgedStreamOutcome::CapExceeded(format!(
                            "bridged stream size exceeds {} limit",
                            max_bytes
                        ));
                    }
                }

                bytes_received = bytes_received.saturating_add(chunk.len());
                pending.extend_from_slice(&chunk);
                let frames = drain_complete_sse_events(&mut pending);
                for frame in &frames {
                    let disposition =
                        stream_failure::classify_frame(frame, source_protocol, parser_format);
                    if inspect_errors
                        && let Some(NativeStreamDisposition::Failed(failure)) = disposition
                    {
                        return BridgedStreamOutcome::InBandError {
                            failure: failure.kind,
                            bytes_received,
                        };
                    }
                    if let Some(observer) = leakage.as_mut() {
                        observer.observe_sse(frame).await;
                    }
                    if is_terminal_sse_event(frame, source_protocol)
                        || matches!(
                            disposition,
                            Some(
                                NativeStreamDisposition::Completed
                                    | NativeStreamDisposition::Incomplete(_)
                            )
                        )
                    {
                        collected.extend_from_slice(frame);
                        pending.clear();
                        let buffered_stream = !upstream_declared_sse
                            && serde_json::from_slice::<Value>(&collected).is_err()
                            && String::from_utf8_lossy(&collected).contains("data:");
                        return BridgedStreamOutcome::Completed {
                            body: collected,
                            buffered_stream,
                        };
                    }
                    collected.extend_from_slice(frame);
                }
            }
            Some(Err(error)) => {
                return BridgedStreamOutcome::ReadError(format!(
                    "upstream stream read failed: {}",
                    crate::forward::reqwest_error_chain(error)
                ));
            }
            None => {
                // EOF may carry a final SSE frame without a blank-line delimiter.
                if inspect_errors
                    && let Some(NativeStreamDisposition::Failed(failure)) =
                        stream_failure::classify_frame(&pending, source_protocol, parser_format)
                {
                    return BridgedStreamOutcome::InBandError {
                        failure: failure.kind,
                        bytes_received,
                    };
                }
                if let Some(observer) = leakage.as_mut() {
                    observer.observe_sse(&pending).await;
                }
                collected.extend_from_slice(&pending);
                let buffered_stream = !upstream_declared_sse
                    && serde_json::from_slice::<Value>(&collected).is_err()
                    && String::from_utf8_lossy(&collected).contains("data:");
                return BridgedStreamOutcome::Completed {
                    body: collected,
                    buffered_stream,
                };
            }
        }
    }
}

/// Check if a complete SSE event frame is a terminal event for the given
/// protocol.
fn is_terminal_sse_event(raw_event: &[u8], protocol: crate::protocol_bridge::WireProtocol) -> bool {
    let Some(sse) = parse_sse(raw_event) else {
        return false;
    };
    match protocol {
        crate::protocol_bridge::WireProtocol::Responses => {
            if let Some(ref event) = sse.event
                && (event == "response.completed" || event == "response.done")
            {
                return true;
            }
            let data = sse.data.trim();
            if !data.is_empty()
                && data != "[DONE]"
                && let Ok(value) = serde_json::from_str::<Value>(data)
                && let Some(ty) = value.get("type").and_then(Value::as_str)
                && (ty == "response.completed" || ty == "response.done")
            {
                return true;
            }
            false
        }
        crate::protocol_bridge::WireProtocol::Messages => {
            if let Some(ref event) = sse.event
                && event == "message_stop"
            {
                return true;
            }
            let data = sse.data.trim();
            if !data.is_empty()
                && data != "[DONE]"
                && let Ok(value) = serde_json::from_str::<Value>(data)
                && let Some(ty) = value.get("type").and_then(Value::as_str)
                && ty == "message_stop"
            {
                return true;
            }
            false
        }
        crate::protocol_bridge::WireProtocol::ChatCompletions => sse.data.trim() == "[DONE]",
    }
}

pub(crate) async fn provider_response_bridged(
    context: ProviderResponseContext<'_>,
    source_protocol: crate::protocol_bridge::WireProtocol,
    target_protocol: crate::protocol_bridge::WireProtocol,
    requested_model: &str,
    stream_response: bool,
) -> Response {
    provider_response_bridged_with_request(
        context,
        source_protocol,
        target_protocol,
        requested_model,
        stream_response,
        None,
        false,
    )
    .await
}

/// `allow_streaming_bridge` is true only for an HTTP Responses client. It comes
/// from the handler's route, never from the request, so a WebSocket client
/// keeps the buffered bridge.
pub(crate) async fn provider_response_bridged_with_request(
    mut context: ProviderResponseContext<'_>,
    source_protocol: crate::protocol_bridge::WireProtocol,
    target_protocol: crate::protocol_bridge::WireProtocol,
    requested_model: &str,
    stream_response: bool,
    client_request_body: Option<&Value>,
    allow_streaming_bridge: bool,
) -> Response {
    context.parser_format = source_protocol.response_parser_format(context.entry);
    if let Some(error) = buffered_format::prepare(&mut context, target_protocol) {
        return error;
    }
    if native_terminal_closes_source(context.entry)
        && source_protocol == crate::protocol_bridge::WireProtocol::ChatCompletions
        && stream_response
        && (200..300).contains(&context.response.status)
        && matches!(&context.response.body, ForwardedBody::Stream(_))
    {
        let limit = context.config.streaming.max_incomplete_event_bytes;
        let errors = context.error_store.clone();
        let trace_id = context.trace_id;
        let source_format = context.entry.format.clone();
        let response = provider_response(context).await;
        if source_format == ProviderFormat::Ollama {
            return crate::native_ollama::client_stream::encode(
                response,
                target_protocol,
                requested_model,
                limit,
                errors,
                trace_id,
            );
        }
        return crate::native_ollama::client_stream::encode_with_source(
            response,
            target_protocol,
            requested_model,
            limit,
            errors,
            trace_id,
            source_format,
        );
    }
    if matches!(&context.response.body, ForwardedBody::Stream(_))
        && should_stream_responses_bridge(
            allow_streaming_bridge,
            stream_response,
            StatusCode::from_u16(context.response.status).unwrap_or(StatusCode::BAD_GATEWAY),
            source_protocol,
            target_protocol,
            context.entry,
            &context.parser_format,
        )
    {
        // The native Chat pipeline keeps every safety decision (evaluation,
        // holds, audit, trace, usage, replay). The encoder only re-frames its
        // safety-processed output as Responses events.
        let encoder_context = crate::bridge_responses_encoder::EncoderContext {
            requested_model: requested_model.to_string(),
            contiguous_tools: context.config.enabled,
            max_incomplete_event_bytes: context.config.streaming.max_incomplete_event_bytes,
            error_store: context.error_store.clone(),
            trace_id: context.trace_id,
            session_id: context.session_id.clone(),
            provider_name: context.entry.name.clone(),
            provider_model: upstream_request_model(context.entry, requested_model).to_string(),
            route_model: requested_model.to_string(),
            tool_names: crate::protocol_bridge::ResponsesToolNames::from_request(
                client_request_body,
            ),
        };
        let (mut parts, body) = provider_response(context).await.into_parts();
        // The body is re-encoded: upstream length, type and encoding no
        // longer describe it.
        let upstream_headers = std::mem::take(&mut parts.headers);
        let mut response = Response::from_parts(parts, body);
        copy_bridged_headers(&upstream_headers, &mut response, true);
        return crate::bridge_responses_encoder::encode(response, encoder_context);
    }
    let ProviderResponseContext {
        allocation_view,
        parser_format,
        mut leakage,
        behavioral_detector,
        response,
        entry,
        config,
        request_body,
        dlp_notice,
        route_canonical,
        session_id,
        trace_id,
        pipeline,
        wrapper,
        judge_concurrency,
        audit_store,
        observability_store,
        error_store,
        total_blocks,
        provider_credentials,
        logging_snapshot,
        capacity_kill_switch,
        session_denial_tracker,
        session_is_explicit,
        judge_client_root,
        client_identity,
        enforcement_mode,
    } = context;
    let ForwardedResponse {
        status,
        headers,
        body,
        prefix_bytes,
    } = response;
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let bridge_started_at = current_unix_ms();
    let outcome = match body {
        ForwardedBody::Bytes(body) => {
            let buffered_stream = serde_json::from_slice::<Value>(&body).is_err()
                && String::from_utf8_lossy(&body).contains("data:");
            if status.is_success()
                && buffered_stream
                && let Some(failure) =
                    stream_failure::first_failure(&body, source_protocol, &parser_format)
            {
                BridgedStreamOutcome::InBandError {
                    failure,
                    bytes_received: body.len(),
                }
            } else {
                BridgedStreamOutcome::Completed {
                    body,
                    buffered_stream,
                }
            }
        }
        ForwardedBody::Stream(upstream) => {
            if should_stream_bridge(stream_response, status, source_protocol, target_protocol) {
                let bridge_context = BridgeStreamingContext {
                    allocation_view,
                    leakage,
                    behavioral_detector,
                    upstream,
                    prefix_bytes,
                    entry,
                    config,
                    request_body,
                    route_canonical,
                    dlp_notice: dlp_notice.clone(),
                    session_id,
                    trace_id,
                    judge_concurrency,
                    audit_store,
                    status,
                    observability_store,
                    error_store,
                    total_blocks,
                    provider_credentials,
                    logging_snapshot,
                    // Remediation M3: the bridge Ask arm gets the kill-switch
                    // gate (deny-fold) exactly like the native path.
                    capacity_kill_switch,
                    // Match native streaming assembly: a missing mirror is
                    // fail-closed once an approvals runtime is attached.
                    session_denial_tracker,
                    session_is_explicit,
                    judge_client_root,
                    client_identity,
                    enforcement_mode,
                    // S9b: the bridge evaluates on the admitted template.
                    pipeline,
                };
                let body = bridge_streaming_body(bridge_context);
                let mut response = Response::builder()
                    .status(status)
                    .body(body)
                    .expect("bridge streaming response should build");
                copy_bridged_headers(&headers, &mut response, true);
                return response;
            }
            let timeout_secs = config.upstream_timeouts.buffered_body_timeout_secs;
            let outcome = tokio::time::timeout(
                Duration::from_secs(timeout_secs),
                collect_bridged_stream(
                    upstream,
                    prefix_bytes,
                    source_protocol,
                    &parser_format,
                    MAX_BRIDGED_STREAM_BYTES,
                    if status.is_success() {
                        leakage.as_mut()
                    } else {
                        None
                    },
                ),
            )
            .await;
            // A received terminal outcome belongs to the normal/error path;
            // only cancellation while awaiting the collector owns a 499 record.
            match outcome {
                Err(_) => {
                    let message = format!("upstream buffered stream timeout after {timeout_secs}s");
                    record_bridge_report(
                        &error_store,
                        ErrorSeverity::Error,
                        "buffered_stream_timeout",
                        format!("Protocol bridge failed for {}: {message}", entry.name),
                        trace_id,
                    );
                    return bridge_error_response(message, target_protocol);
                }
                Ok(outcome) => outcome,
            }
        }
    };
    let (raw_body, buffered_stream) = match outcome {
        BridgedStreamOutcome::Completed {
            body,
            buffered_stream,
        } => (body, buffered_stream),
        BridgedStreamOutcome::ReadError(message) => {
            record_bridge_report(
                &error_store,
                ErrorSeverity::Error,
                "stream_read",
                format!("Protocol bridge failed for {}: {message}", entry.name),
                trace_id,
            );
            return bridge_error_response(message, target_protocol);
        }
        BridgedStreamOutcome::CapExceeded(message) => {
            record_bridge_report(
                &error_store,
                ErrorSeverity::Error,
                "stream_size_limit",
                format!("Protocol bridge failed for {}: {message}", entry.name),
                trace_id,
            );
            return bridge_error_response(message, target_protocol);
        }
        BridgedStreamOutcome::InBandError {
            failure,
            bytes_received,
        } => {
            return stream_failure::response(stream_failure::FailureContext {
                failure,
                bytes_received,
                source: source_protocol,
                target: target_protocol,
                entry,
                config,
                request_body,
                requested_model,
                route_canonical,
                session_id: &session_id,
                trace_id,
                started_at: bridge_started_at,
                error_store: &error_store,
            })
            .await;
        }
    };
    let collapsed = match crate::protocol_bridge::collapse_stream(source_protocol, &raw_body) {
        Ok(body) => body,
        Err(error) => {
            record_bridge_report(
                &error_store,
                ErrorSeverity::Error,
                "stream_collapse",
                format!(
                    "Protocol bridge failed to collapse {} response for {}: {error}",
                    source_protocol.label(),
                    entry.name
                ),
                trace_id,
            );
            return bridge_error_response(
                format!("upstream stream conversion failed: {error}"),
                target_protocol,
            );
        }
    };
    if buffered_stream {
        record_bridge_report(
            &error_store,
            ErrorSeverity::Warning,
            "buffered_stream_fallback",
            format!(
                "{} bridge received buffered {} SSE for {}; converted before returning to {} client",
                bridge_direction(source_protocol, target_protocol),
                source_protocol.label(),
                entry.name,
                target_protocol.label()
            ),
            trace_id,
        );
    }

    if !status.is_success() {
        if !record_context_validation(&error_store, status, &collapsed, &entry.name, trace_id) {
            let message = crate::forward::upstream_error_message(status.as_u16(), &collapsed);
            let severity = if matches!(status.as_u16(), 400 | 404 | 409 | 422) {
                ErrorSeverity::Warning
            } else {
                ErrorSeverity::Error
            };
            let classification = if severity == ErrorSeverity::Warning {
                "upstream_validation"
            } else {
                "upstream_terminal"
            };
            record_bridge_report(
                &error_store,
                severity,
                classification,
                format!(
                    "{} bridge upstream error for {}: {message}",
                    bridge_direction(source_protocol, target_protocol),
                    entry.name
                ),
                trace_id,
            );
        }
        let mut response = Response::builder()
            .status(status)
            .body(Body::from(collapsed))
            .expect("protocol bridge error response should build");
        copy_bridged_headers(&headers, &mut response, false);
        return response;
    }
    let buffered_result = provider_buffered_body(BufferedProviderResponse {
        allocation_view,
        parser_format,
        leakage,
        behavioral_detector,
        body: collapsed,
        entry,
        config,
        request_body,
        dlp_notice: dlp_notice.clone(),
        route_canonical: route_canonical.clone(),
        session_id: &session_id,
        trace_id,
        pipeline,
        wrapper,
        observability_store: observability_store.clone(),
        total_blocks,
        provider_credentials,
        logging_snapshot,
        session_denial_tracker,
        session_is_explicit,
        judge_client_root,
        client_identity,
        enforcement_mode,
        status,
    })
    .await;
    let (processed, limit_exceeded) = match buffered_result {
        Ok(result) => result,
        Err(failure) => {
            return allocation_failure::buffered_response(
                allocation_failure::BufferedFailureContext {
                    failure,
                    protocol: target_protocol,
                    session_id: &session_id,
                    trace_id,
                    error_store: &error_store,
                },
            )
            .await;
        }
    };
    if limit_exceeded && config.loop_prevention.drop_connection_on_denial_limit {
        return session_denial_dropped_response();
    }
    let source_value = match serde_json::from_slice::<Value>(&processed) {
        Ok(value) => value,
        Err(error) => {
            record_bridge_report(
                &error_store,
                ErrorSeverity::Error,
                "processed_response_json",
                format!(
                    "Protocol bridge received invalid {} JSON from {} after safety processing: {error}",
                    source_protocol.label(),
                    entry.name
                ),
                trace_id,
            );
            return bridge_error_response(
                format!("processed upstream response was not valid JSON: {error}"),
                target_protocol,
            );
        }
    };
    let converted = if client_request_body.is_some() {
        crate::protocol_bridge::convert_response_with_request(
            source_protocol,
            target_protocol,
            source_value,
            requested_model,
            client_request_body,
        )
    } else {
        crate::protocol_bridge::convert_response(
            source_protocol,
            target_protocol,
            source_value,
            requested_model,
        )
    };
    let target_value = match converted {
        Ok(value) => value,
        Err(error) => {
            record_bridge_report(
                &error_store,
                ErrorSeverity::Error,
                "response_conversion",
                format!(
                    "Protocol bridge failed to convert {} to {} for {}: {error}",
                    source_protocol.label(),
                    target_protocol.label(),
                    entry.name
                ),
                trace_id,
            );
            return bridge_error_response(
                format!("response conversion failed: {error}"),
                target_protocol,
            );
        }
    };
    let final_body = if stream_response {
        match crate::protocol_bridge::encode_stream(target_protocol, &target_value) {
            Ok(body) => body,
            Err(error) => {
                record_bridge_report(
                    &error_store,
                    ErrorSeverity::Error,
                    "stream_encoding",
                    format!("Protocol bridge stream encoding failed: {error}"),
                    trace_id,
                );
                return bridge_error_response(
                    format!("stream encoding failed: {error}"),
                    target_protocol,
                );
            }
        }
    } else {
        match serde_json::to_vec(&target_value) {
            Ok(body) => body,
            Err(error) => {
                record_bridge_report(
                    &error_store,
                    ErrorSeverity::Error,
                    "response_encoding",
                    format!("Protocol bridge response encoding failed: {error}"),
                    trace_id,
                );
                return bridge_error_response(
                    format!("response encoding failed: {error}"),
                    target_protocol,
                );
            }
        }
    };

    let mut response = Response::builder()
        .status(status)
        .body(Body::from(final_body))
        .expect("protocol bridge response should build");
    copy_bridged_headers(&headers, &mut response, stream_response);
    response
}

fn bridge_direction(
    source: crate::protocol_bridge::WireProtocol,
    target: crate::protocol_bridge::WireProtocol,
) -> String {
    fn short(protocol: crate::protocol_bridge::WireProtocol) -> &'static str {
        match protocol {
            crate::protocol_bridge::WireProtocol::ChatCompletions => "Chat",
            crate::protocol_bridge::WireProtocol::Responses => "Responses",
            crate::protocol_bridge::WireProtocol::Messages => "Messages",
        }
    }
    format!("{}-to-{}", short(source), short(target))
}

fn should_stream_bridge(
    stream_response: bool,
    status: StatusCode,
    source: crate::protocol_bridge::WireProtocol,
    target: crate::protocol_bridge::WireProtocol,
) -> bool {
    stream_response
        && status.is_success()
        && source == crate::protocol_bridge::WireProtocol::Responses
        && target == crate::protocol_bridge::WireProtocol::ChatCompletions
}

/// Chat Completions upstream to an HTTP Responses client: stream through the
/// native Chat pipeline, then re-encode (`bridge_responses_encoder`), tools
/// and approval holds included. Native Ollama/Gemini sources finalize before
/// their terminal and keep their own encoder; MCP endpoints keep the
/// buffered bridge.
fn should_stream_responses_bridge(
    allow_streaming_bridge: bool,
    stream_response: bool,
    status: StatusCode,
    source: crate::protocol_bridge::WireProtocol,
    target: crate::protocol_bridge::WireProtocol,
    entry: &mw_core::types::ProviderEntry,
    parser_format: &ProviderFormat,
) -> bool {
    allow_streaming_bridge
        && stream_response
        && status.is_success()
        && source == crate::protocol_bridge::WireProtocol::ChatCompletions
        && target == crate::protocol_bridge::WireProtocol::Responses
        && *parser_format == ProviderFormat::OpenAI
        && !native_terminal_closes_source(entry)
}

#[cfg(test)]
mod responses_bridge_predicate_tests {
    use super::*;
    use crate::protocol_bridge::WireProtocol;
    use mw_core::types::ProviderEntry;

    #[derive(Clone, Copy)]
    struct Case<'a> {
        allow: bool,
        stream: bool,
        status: u16,
        source: WireProtocol,
        target: WireProtocol,
        entry: &'a ProviderEntry,
        parser: &'a ProviderFormat,
    }

    fn check(case: Case<'_>) -> bool {
        should_stream_responses_bridge(
            case.allow,
            case.stream,
            StatusCode::from_u16(case.status).unwrap(),
            case.source,
            case.target,
            case.entry,
            case.parser,
        )
    }

    fn entry(format: ProviderFormat, endpoint: &str) -> ProviderEntry {
        ProviderEntry {
            name: "predicate-upstream".into(),
            endpoint: endpoint.into(),
            format,
            priority: 1,
            ..Default::default()
        }
    }

    #[test]
    fn should_stream_responses_bridge_predicate_matrix() {
        let chat = entry(ProviderFormat::OpenAI, "http://127.0.0.1:9/v1");
        let ollama_compat = entry(ProviderFormat::Ollama, "http://127.0.0.1:9/v1");
        let ollama_native = entry(ProviderFormat::Ollama, "http://127.0.0.1:9/api/chat");
        let gemini_native = entry(
            ProviderFormat::Gemini,
            "https://generativelanguage.googleapis.com/v1beta",
        );
        let openai = ProviderFormat::OpenAI;
        let mcp = ProviderFormat::Mcp;
        let base = Case {
            allow: true,
            stream: true,
            status: 200,
            source: WireProtocol::ChatCompletions,
            target: WireProtocol::Responses,
            entry: &chat,
            parser: &openai,
        };
        assert!(check(base), "HTTP Responses client on a Chat upstream");

        // `allow` is false for WebSocket clients.
        for (allow, stream, expected) in [(false, true, false), (true, false, false)] {
            let mut case = base;
            case.allow = allow;
            case.stream = stream;
            assert_eq!(check(case), expected, "allow {allow}, stream {stream}");
        }
        for (status, expected) in [(299, true), (301, false), (429, false), (500, false)] {
            let mut case = base;
            case.status = status;
            assert_eq!(check(case), expected, "status {status}");
        }
        for (source, target) in [
            (WireProtocol::Responses, WireProtocol::ChatCompletions),
            (WireProtocol::Responses, WireProtocol::Responses),
            (WireProtocol::ChatCompletions, WireProtocol::ChatCompletions),
            (WireProtocol::ChatCompletions, WireProtocol::Messages),
            (WireProtocol::Messages, WireProtocol::Responses),
        ] {
            let mut case = base;
            case.source = source;
            case.target = target;
            assert!(!check(case), "{source:?} to {target:?}");
        }
        for (name, entry, parser, expected) in [
            ("ollama compat gateway", &ollama_compat, &openai, true),
            ("native ollama", &ollama_native, &openai, false),
            ("native gemini", &gemini_native, &openai, false),
            ("mcp endpoint", &chat, &mcp, false),
        ] {
            let mut case = base;
            case.entry = entry;
            case.parser = parser;
            assert_eq!(check(case), expected, "{name}");
        }
    }
}

fn copy_bridged_headers(headers: &HeaderMap, response: &mut Response, stream_response: bool) {
    for (name, value) in headers.iter() {
        if crate::forward::is_hop_by_hop_header(name)
            || name.as_str().starts_with("x-modelwarden-")
            || *name == header::CONTENT_LENGTH
            || *name == header::CONTENT_TYPE
            || *name == header::CONTENT_ENCODING
        {
            continue;
        }
        response.headers_mut().insert(name.clone(), value.clone());
    }
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(if stream_response {
            "text/event-stream"
        } else {
            "application/json"
        }),
    );
}

/// A final context-limit rejection is request validation, even when no fallback
/// remains. Keep its intentional wire response intact and report it once for
/// both direct and bridged clients. Consumed retries are recorded by the route
/// handler before they reach this boundary.
fn record_context_validation(
    error_store: &Option<Arc<std::sync::Mutex<ErrorStore>>>,
    status: StatusCode,
    body: &[u8],
    provider: &str,
    trace_id: Uuid,
) -> bool {
    if status != StatusCode::BAD_REQUEST || !crate::forward::body_matches_context_overflow(body) {
        return false;
    }
    if let Some(error_store) = error_store {
        let message = crate::forward::upstream_error_message(status.as_u16(), body);
        crate::error_capture::push_with_request_stack(
            &mut error_store.lock().unwrap_or_else(|e| e.into_inner()),
            ErrorReport::new(
                ErrorCategory::UpstreamError,
                ErrorSeverity::Warning,
                format!("Upstream request validation for {provider}: {message}"),
                String::new(),
            )
            .with_fingerprint(format!("upstream_validation:context_overflow:{provider}"))
            .with_metadata(serde_json::json!({
                "classification": "context_overflow",
                "upstream_status": status.as_u16(),
                "provider": provider,
                "trace_id": trace_id,
                "terminal": false,
            })),
        );
    }
    true
}

fn record_bridge_report(
    error_store: &Option<
        Arc<std::sync::Mutex<mw_core::observability::error_monitoring::ErrorStore>>,
    >,
    severity: ErrorSeverity,
    classification: &'static str,
    message: String,
    trace_id: Uuid,
) {
    if let Some(error_store) = error_store {
        let mut store = error_store.lock().unwrap_or_else(|e| e.into_inner());
        crate::error_capture::push_with_request_stack(
            &mut store,
            ErrorReport::new(
                ErrorCategory::UpstreamError,
                severity,
                message,
                String::new(),
            )
            .with_fingerprint(format!("protocol_bridge:{classification}"))
            .with_metadata(serde_json::json!({
                "classification": classification,
                "trace_id": trace_id,
                "terminal": severity == ErrorSeverity::Error,
            })),
        );
    }
}

/// HTTP 503 emitted when the protocol bridge itself fails (buffering,
/// conversion, encoding) before any bytes reach the client. The body uses the
/// client-facing protocol's canonical error envelope so harness retry logic
/// can classify it; `target_protocol` is the existing `provider_response_bridged`
/// parameter — no bridging behavior changes here.
fn bridge_error_response(
    message: String,
    target_protocol: crate::protocol_bridge::WireProtocol,
) -> Response {
    // P1: same wire-redaction contract as upstream_failure_response.
    let body = wire_error_body(
        &redact_endpoints(&message),
        "server_error",
        "bridge_unavailable",
        "api_error",
        target_protocol,
    );
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::RETRY_AFTER,
            BRIDGE_ERROR_RETRY_AFTER_SECS.to_string(),
        )
        .body(Body::from(body))
        .expect("bridge error response should build")
}

pub(crate) fn responses_sse_to_final_body(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut buffer = body.to_vec();
    let mut events = drain_complete_sse_events(&mut buffer);
    if !buffer.is_empty() {
        events.push(buffer);
    }

    let mut accumulator = ResponsesSseAccumulator::default();
    let mut saw_sse = false;
    for raw_event in events {
        let Some(sse) = parse_sse(&raw_event) else {
            continue;
        };
        saw_sse = true;
        let data = sse.data.trim();
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        let value = serde_json::from_str::<Value>(data)
            .map_err(|error| format!("invalid Responses SSE JSON: {error}"))?;
        let event_type = sse
            .event
            .as_deref()
            .or_else(|| value.get("type").and_then(Value::as_str));
        accumulator.apply(event_type, &value);
        if accumulator.final_response.is_some() {
            break;
        }
    }

    if !saw_sse {
        return Ok(body.to_vec());
    }
    accumulator.finish()
}

#[derive(Default)]
struct ResponsesSseAccumulator {
    final_response: Option<Value>,
    output: BTreeMap<usize, Value>,
}

impl ResponsesSseAccumulator {
    fn apply(&mut self, event_type: Option<&str>, value: &Value) {
        match event_type {
            Some("response.completed" | "response.done" | "response.incomplete") => {
                if let Some(response) = value.get("response") {
                    self.final_response = Some(response.clone());
                }
            }
            Some("response.output_item.added") | Some("response.output_item.done") => {
                if let Some(item) = value.get("item") {
                    self.output
                        .insert(responses_output_index(value), item.clone());
                }
            }
            Some("response.output_text.delta") => {
                self.append_text_delta(value);
            }
            Some("response.output_text.done") => {
                self.set_text_done(value);
            }
            Some("response.function_call_arguments.delta") => {
                self.append_arguments_delta(value);
            }
            Some("response.function_call_arguments.done") => {
                self.set_arguments_done(value);
            }
            Some("response.custom_tool_call_input.delta") => {
                self.append_custom_input_delta(value);
            }
            Some("response.custom_tool_call_input.done") => {
                self.set_custom_input_done(value);
            }
            _ => {}
        }
    }

    fn append_text_delta(&mut self, value: &Value) {
        let delta = value.get("delta").and_then(Value::as_str).unwrap_or("");
        if delta.is_empty() {
            return;
        }
        let output_index = responses_output_index(value);
        let content_index = value
            .get("content_index")
            .and_then(Value::as_u64)
            .map(|index| index as usize)
            .unwrap_or(0);
        let item = self
            .output
            .entry(output_index)
            .or_insert_with(responses_message_item);
        let content = ensure_message_content(item);
        ensure_output_text_block(content, content_index);
        if let Some(Value::String(text)) = content
            .get_mut(content_index)
            .and_then(Value::as_object_mut)
            .and_then(|block| block.get_mut("text"))
        {
            text.push_str(delta);
        }
    }

    fn set_text_done(&mut self, value: &Value) {
        let Some(text) = value.get("text").and_then(Value::as_str) else {
            return;
        };
        let output_index = responses_output_index(value);
        let content_index = value
            .get("content_index")
            .and_then(Value::as_u64)
            .map(|index| index as usize)
            .unwrap_or(0);
        let item = self
            .output
            .entry(output_index)
            .or_insert_with(responses_message_item);
        let content = ensure_message_content(item);
        ensure_output_text_block(content, content_index);
        if let Some(block) = content
            .get_mut(content_index)
            .and_then(Value::as_object_mut)
        {
            block.insert("text".into(), json!(text));
        }
    }

    fn append_arguments_delta(&mut self, value: &Value) {
        let delta = value.get("delta").and_then(Value::as_str).unwrap_or("");
        if delta.is_empty() {
            return;
        }
        let item = self
            .output
            .entry(responses_output_index(value))
            .or_insert_with(responses_function_item);
        if let Some(Value::String(arguments)) = item
            .as_object_mut()
            .and_then(|object| object.get_mut("arguments"))
        {
            arguments.push_str(delta);
        }
    }

    fn set_arguments_done(&mut self, value: &Value) {
        let arguments = value.get("arguments").cloned().unwrap_or_else(|| json!(""));
        let item = self
            .output
            .entry(responses_output_index(value))
            .or_insert_with(responses_function_item);
        if let Some(object) = item.as_object_mut() {
            object.insert("arguments".into(), arguments);
        }
    }

    fn append_custom_input_delta(&mut self, value: &Value) {
        let delta = value.get("delta").and_then(Value::as_str).unwrap_or("");
        if delta.is_empty() {
            return;
        }
        let item = self
            .output
            .entry(responses_output_index(value))
            .or_insert_with(responses_custom_item);
        ensure_custom_item_identity(item, value);
        let Some(object) = item.as_object_mut() else {
            return;
        };
        let input = object.entry("input").or_insert_with(|| json!(""));
        if let Value::String(raw) = input {
            raw.push_str(delta);
        } else {
            // Custom tool input is freeform text. Do not JSON-parse or
            // stringify an object that arrived in a malformed snapshot.
            *input = Value::String(delta.to_owned());
        }
    }

    fn set_custom_input_done(&mut self, value: &Value) {
        let input = value
            .get("input")
            .or_else(|| value.get("arguments"))
            .cloned()
            .unwrap_or_else(|| json!(""));
        let item = self
            .output
            .entry(responses_output_index(value))
            .or_insert_with(responses_custom_item);
        ensure_custom_item_identity(item, value);
        if let Some(object) = item.as_object_mut() {
            // The done payload is the complete input and replaces all
            // previously accumulated deltas. Preserve valid raw strings as
            // strings rather than parsing them as function arguments.
            object.insert("input".into(), input);
        }
    }

    fn finish(self) -> Result<Vec<u8>, String> {
        let mut response = self.final_response.unwrap_or_else(|| {
            json!({
                "id": "resp-modelwarden-bridge",
                "object": "response",
                "created_at": current_unix_time(),
                "status": "completed"
            })
        });
        let output = self.output.into_values().collect::<Vec<_>>();
        if !output.is_empty()
            && response
                .get("output")
                .and_then(Value::as_array)
                .is_none_or(|existing| existing.is_empty())
            && let Some(object) = response.as_object_mut()
        {
            object.insert("output".into(), Value::Array(output));
        }
        if response
            .get("created_at")
            .or_else(|| response.get("created"))
            .is_none()
            && let Some(object) = response.as_object_mut()
        {
            object.insert("created_at".into(), json!(current_unix_time()));
        }
        serde_json::to_vec(&response)
            .map_err(|error| format!("failed to encode Responses SSE final body: {error}"))
    }
}

fn responses_output_index(value: &Value) -> usize {
    value
        .get("output_index")
        .or_else(|| value.get("index"))
        .and_then(Value::as_u64)
        .map(|index| index as usize)
        .unwrap_or(0)
}

fn responses_message_item() -> Value {
    json!({
        "type": "message",
        "role": "assistant",
        "content": []
    })
}

fn responses_function_item() -> Value {
    json!({
        "type": "function_call",
        "call_id": "",
        "name": "",
        "arguments": ""
    })
}

fn responses_custom_item() -> Value {
    json!({
        "type": "custom_tool_call",
        "id": "",
        "call_id": "",
        "name": "",
        "input": ""
    })
}

fn ensure_custom_item_identity(item: &mut Value, event: &Value) {
    if item.get("type").and_then(Value::as_str) != Some("custom_tool_call") {
        *item = responses_custom_item();
    }
    let Some(item_id) = event.get("item_id").cloned() else {
        return;
    };
    let Some(object) = item.as_object_mut() else {
        return;
    };
    let missing_id = object
        .get("id")
        .is_none_or(|value| value.as_str().is_none_or(|id| id.is_empty()));
    if missing_id {
        object.insert("id".into(), item_id);
    }
}

fn ensure_message_content(item: &mut Value) -> &mut Vec<Value> {
    if item.get("type").and_then(Value::as_str) != Some("message") {
        *item = responses_message_item();
    }
    let object = item.as_object_mut().expect("message item is object");
    let content = object.entry("content").or_insert_with(|| json!([]));
    if !content.is_array() {
        *content = json!([]);
    }
    content.as_array_mut().expect("message content is array")
}

fn ensure_output_text_block(content: &mut Vec<Value>, index: usize) {
    while content.len() <= index {
        content.push(json!({
            "type": "output_text",
            "text": ""
        }));
    }
    let needs_replacement = content
        .get(index)
        .and_then(Value::as_object)
        .and_then(|object| object.get("text"))
        .is_none();
    if needs_replacement {
        content[index] = json!({
            "type": "output_text",
            "text": ""
        });
    }
}

struct BufferedProviderResponse<'a> {
    pub(crate) allocation_view: Option<crate::allocations_runtime::AllocationRequestView>,
    parser_format: ProviderFormat,
    pub(crate) leakage: Option<crate::output_leakage::runtime::LeakageObserver>,
    body: Vec<u8>,
    entry: &'a mw_core::types::ProviderEntry,
    config: &'a ModelWardenConfig,
    request_body: Option<&'a serde_json::Value>,
    dlp_notice: Option<String>,
    route_canonical: Option<String>,
    session_id: &'a str,
    trace_id: Uuid,
    pipeline: Arc<crate::pipeline::template::PipelineTemplate>,
    behavioral_detector: Option<crate::pipeline::SharedBehavioralDetector>,
    wrapper: Arc<dyn WrapperClient + Send + Sync>,
    status: StatusCode,
    observability_store: Option<Arc<RwLock<ObservabilityStore>>>,
    total_blocks: Option<Arc<AtomicU64>>,
    provider_credentials: Option<Arc<mw_core::provider_credentials::PreparedProviderCredentials>>,
    logging_snapshot: Option<Arc<mw_core::logging_runtime::PreparedLogging>>,
    pub(crate) session_denial_tracker: Option<Arc<mw_core::SessionDenialTracker>>,
    pub(crate) session_is_explicit: bool,
    /// Agent working directory for judge file reads (header or request).
    pub(crate) judge_client_root: Option<crate::judge_files::JudgeClientRoot>,
    /// The request's terminal identity, display only.
    pub(crate) client_identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
    /// The session/global mode that shaped this request's enforcement, display
    /// only.
    pub(crate) enforcement_mode: Option<crate::hook_gateway::session_modes::EnforcementMode>,
}

async fn provider_buffered_body(
    context: BufferedProviderResponse<'_>,
) -> Result<(Vec<u8>, bool), allocation_failure::BufferedFailure> {
    let BufferedProviderResponse {
        allocation_view,
        parser_format,
        mut leakage,
        behavioral_detector,
        body,
        entry,
        config,
        request_body,
        dlp_notice,
        route_canonical,
        session_id,
        trace_id,
        pipeline,
        wrapper,
        status,
        observability_store: _observability_store,
        total_blocks,
        provider_credentials,
        logging_snapshot,
        session_denial_tracker,
        session_is_explicit,
        judge_client_root,
        client_identity,
        enforcement_mode,
    } = context;

    Ok(if config.enabled && status.is_success() {
        // Inspect leakage before the same admitted safety pipeline. Its
        // allocation/credential scopes retain their cancellation behavior.
        if let Some(observer) = leakage.as_mut()
            && let Ok(value) = serde_json::from_slice::<Value>(&body)
        {
            observer.observe_json(&value, false).await;
        }

        let progress = Arc::new(std::sync::Mutex::new(
            crate::pipeline::trace_timing::CancellationProgress::default(),
        ));
        let (mut body, evaluations, _builtin_items) = apply_pipeline(
            body,
            entry,
            &parser_format,
            config,
            request_body,
            route_canonical.clone(),
            session_id,
            session_is_explicit,
            judge_client_root.clone(),
            client_identity.clone(),
            enforcement_mode,
            trace_id,
            pipeline,
            wrapper,
            total_blocks,
            provider_credentials,
            logging_snapshot,
            behavioral_detector,
            allocation_view,
            progress,
        )
        .await?;

        let mut limit_exceeded = false;
        if let Some(tracker) = session_denial_tracker.as_ref() {
            // A private turn ID deduplicates the denial batch independently
            // of the selected-response audit/error correlation ID.
            let denial_turn_id = Uuid::new_v4().to_string();
            let scope_key = if session_is_explicit {
                session_id.to_string()
            } else {
                denial_turn_id.clone()
            };
            let threshold = config.loop_prevention.max_denials_per_session;
            // Decide once for the complete batch: an earlier allowed tool must
            // not clear a preceding turn's strike if this turn also denies.
            // Capacity, kill-switch and deadline outcomes neither strike nor
            // reset the streak.
            let counted = || {
                evaluations
                    .iter()
                    .filter(|eval| !eval.is_denial_strike_neutral())
            };
            if counted().any(|eval| matches!(eval.final_action, FinalAction::Deny(_))) {
                limit_exceeded = tracker
                    .record_denial(
                        &scope_key,
                        Some(&denial_turn_id),
                        threshold,
                        session_is_explicit,
                    )
                    .is_limit_exceeded();
            } else if counted().any(|eval| matches!(eval.final_action, FinalAction::Allow)) {
                tracker.record_success(&scope_key, Some(&denial_turn_id));
            }
        }

        let policy_dropped =
            limit_exceeded && config.loop_prevention.drop_connection_on_denial_limit;
        if policy_dropped {
            // Capture the actual buffered response returned by the caller.
            body = session_denial_dropped_body();
        }
        // Only the request-side DLP notice is appended here.
        (
            append_response_notice(body, parser_format.clone(), dlp_notice.as_deref()),
            limit_exceeded,
        )
    } else {
        (body, false)
    })
}

fn usage_token_value(usage: &serde_json::Value, keys: &[&str]) -> Option<u32> {
    keys.iter()
        .find_map(|key| usage.get(*key).and_then(|value| value.as_u64()))
        .and_then(|value| u32::try_from(value).ok())
}

pub(crate) fn responses_chat_finish_reason(value: &Value, emitted_tool: bool) -> &'static str {
    if emitted_tool {
        "tool_calls"
    } else if value.get("status").and_then(Value::as_str) == Some("incomplete") {
        if value
            .pointer("/incomplete_details/reason")
            .and_then(Value::as_str)
            == Some("content_filter")
        {
            "content_filter"
        } else {
            "length"
        }
    } else {
        "stop"
    }
}

pub(crate) fn responses_value_to_chat_completion(value: &Value, requested_model: &str) -> Value {
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("chatcmpl-modelwarden");
    let model = value
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or(requested_model);
    let created = value
        .get("created_at")
        .or_else(|| value.get("created"))
        .and_then(Value::as_i64)
        .unwrap_or_else(current_unix_time);
    let (content, tool_calls) = responses_output_to_chat_message_parts(value);
    let finish_reason = responses_chat_finish_reason(value, !tool_calls.is_empty());

    let mut message = Map::new();
    message.insert("role".into(), json!("assistant"));
    if content.is_empty() && !tool_calls.is_empty() {
        message.insert("content".into(), Value::Null);
    } else {
        message.insert("content".into(), json!(content));
    }
    if !tool_calls.is_empty() {
        message.insert("tool_calls".into(), Value::Array(tool_calls));
    }

    let mut chat = json!({
        "id": id,
        "object": "chat.completion",
        "created": created,
        "model": model,
        "choices": [{
            "index": 0,
            "message": Value::Object(message),
            "finish_reason": finish_reason
        }]
    });
    if let Some(usage) = responses_usage_to_chat_usage(value.get("usage")) {
        chat.as_object_mut()
            .expect("chat completion is object")
            .insert("usage".into(), usage);
    }
    chat
}

fn responses_output_to_chat_message_parts(value: &Value) -> (String, Vec<Value>) {
    let Some(output) = value.get("output").and_then(Value::as_array) else {
        return (String::new(), Vec::new());
    };
    let mut text_parts = Vec::new();
    let mut tool_calls = Vec::new();
    for (index, item) in output.iter().enumerate() {
        match item.get("type").and_then(Value::as_str) {
            Some("message") => collect_responses_message_text(item, &mut text_parts),
            Some("function_call") => {
                let id = item
                    .get("call_id")
                    .or_else(|| item.get("id"))
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| format!("call_{index}"));
                let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                let arguments = responses_arguments_as_string(item.get("arguments"));
                tool_calls.push(json!({
                    "id": id,
                    "type": "function",
                    "function": {
                        "name": name,
                        "arguments": arguments
                    }
                }));
            }
            _ => {}
        }
    }
    (text_parts.join("\n"), tool_calls)
}

fn collect_responses_message_text(item: &Value, text_parts: &mut Vec<String>) {
    let Some(content) = item.get("content").and_then(Value::as_array) else {
        return;
    };
    for block in content {
        if matches!(
            block.get("type").and_then(Value::as_str),
            Some("output_text" | "text")
        ) && let Some(text) = block.get("text").and_then(Value::as_str)
        {
            text_parts.push(text.to_string());
        }
    }
}

fn responses_arguments_as_string(arguments: Option<&Value>) -> String {
    match arguments {
        Some(Value::String(raw)) => raw.clone(),
        Some(value) => serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string()),
        None => "{}".to_string(),
    }
}

pub(crate) fn responses_usage_to_chat_usage(usage: Option<&Value>) -> Option<Value> {
    let usage = usage?;
    let prompt_tokens = usage_token_value(usage, &["prompt_tokens", "input_tokens"]).unwrap_or(0);
    let completion_tokens =
        usage_token_value(usage, &["completion_tokens", "output_tokens"]).unwrap_or(0);
    let total_tokens = usage_token_value(usage, &["total_tokens"])
        .or_else(|| prompt_tokens.checked_add(completion_tokens))
        .unwrap_or(0);
    let mut mapped = json!({
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens
    });
    // Responses keeps the cached part inside `input_tokens` and names it in
    // `input_tokens_details`; Chat keeps it there too and names it in
    // `prompt_tokens_details`. Carry an integer count across instead of
    // dropping it, clamped to the prompt so a client never sees a cached part
    // larger than the whole prompt.
    if let Some(cached) = usage
        .pointer("/input_tokens_details/cached_tokens")
        .and_then(Value::as_u64)
    {
        mapped["prompt_tokens_details"] =
            json!({"cached_tokens": cached.min(u64::from(prompt_tokens))});
    }
    Some(mapped)
}

struct StreamingProviderResponse<'a> {
    pub(crate) allocation_view: Option<crate::allocations_runtime::AllocationRequestView>,
    parser_format: ProviderFormat,
    pub(crate) leakage: Option<crate::output_leakage::runtime::LeakageObserver>,
    behavioral_detector: Option<crate::pipeline::SharedBehavioralDetector>,
    upstream: reqwest::Response,
    /// Bytes already consumed from `upstream` during SSE first-event
    /// validation (see `forward::validate_sse_first_event`). MUST be
    /// emitted as the first chunk before the remaining `upstream` body
    /// so downstream consumers see the complete stream. `None` for
    /// non-SSE responses and SSE responses whose first event arrived
    /// without read-ahead buffering.
    prefix_bytes: Option<Vec<u8>>,
    entry: &'a mw_core::types::ProviderEntry,
    config: &'a ModelWardenConfig,
    request_body: Option<&'a serde_json::Value>,
    dlp_notice: Option<String>,
    route_canonical: Option<String>,
    session_id: String,
    trace_id: Uuid,
    judge_concurrency: JudgeConcurrencyLimiter,
    error_store:
        Option<Arc<std::sync::Mutex<mw_core::observability::error_monitoring::ErrorStore>>>,
    audit_store: Arc<InMemoryAuditStore>,
    status: StatusCode,
    observability_store: Option<Arc<RwLock<ObservabilityStore>>>,
    total_blocks: Option<Arc<AtomicU64>>,
    provider_credentials: Option<Arc<mw_core::provider_credentials::PreparedProviderCredentials>>,
    logging_snapshot: Option<Arc<mw_core::logging_runtime::PreparedLogging>>,
    /// Shared kill switch for streamed Judge calls.
    capacity_kill_switch: Option<Arc<mw_core::kill_switch::KillSwitchState>>,
    pub(crate) session_denial_tracker: Option<Arc<mw_core::SessionDenialTracker>>,
    pub(crate) session_is_explicit: bool,
    /// Agent working directory for judge file reads (header or request).
    pub(crate) judge_client_root: Option<crate::judge_files::JudgeClientRoot>,
    /// The request's terminal identity, display only.
    pub(crate) client_identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
    /// The session/global mode that shaped this request's enforcement, display
    /// only.
    pub(crate) enforcement_mode: Option<crate::hook_gateway::session_modes::EnforcementMode>,
    /// The endpoint the client called, for its danger-tier ceiling (14.8).
    /// The pipeline template admitted with this request's config.
    pipeline: Arc<crate::pipeline::template::PipelineTemplate>,
}

/// A pass-through stream's in-band failure, as its monitor saw it.
fn record_capture_failure(
    error_store: &Option<Arc<std::sync::Mutex<ErrorStore>>>,
    failure: NativeStreamFailure,
    provider: &str,
    trace_id: Uuid,
    diagnostics: &NativeStreamDiagnosticContext,
) {
    record_native_stream_failure(
        error_store,
        failure,
        provider,
        &diagnostics.provider_model,
        &diagnostics.route_model,
        &diagnostics.session_id,
        trace_id,
        diagnostics
            .started_at
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64,
        diagnostics.bytes_received,
    );
}

#[allow(clippy::too_many_arguments)]
fn record_native_stream_failure(
    error_store: &Option<Arc<std::sync::Mutex<ErrorStore>>>,
    failure: NativeStreamFailure,
    provider_name: &str,
    provider_model: &str,
    route_model: &str,
    session_id: &str,
    trace_id: Uuid,
    elapsed_ms: u64,
    bytes_received: usize,
) {
    let Some(error_store) = error_store else {
        return;
    };
    let mut store = error_store
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    // An in-band context overflow is request validation, not binding health:
    // record it exactly like the buffered 400 path (Warning, non-terminal).
    // Only the classification bit crosses from the frame; no upstream text.
    if failure.context_overflow {
        crate::error_capture::push_with_request_stack(
            &mut store,
            ErrorReport::new(
                ErrorCategory::UpstreamError,
                ErrorSeverity::Warning,
                format!(
                    "Provider '{provider_name}' ({provider_model}) returned an in-band context limit failure"
                ),
                String::new(),
            )
            .with_fingerprint(format!(
                "upstream_validation:context_overflow:{provider_name}"
            ))
            .with_metadata(json!({
                "classification": "context_overflow",
                "provider": provider_name,
                "provider_model": provider_model,
                "route_model": route_model,
                "session_id": session_id,
                "trace_id": trace_id,
                "upstream_http_status": 200,
                "terminal": false,
                "elapsed_ms": elapsed_ms,
                "bytes_received": bytes_received,
            })),
        );
        return;
    }
    let classification = failure.kind.classification();
    crate::error_capture::push_with_request_stack(
        &mut store,
        ErrorReport::new(
            ErrorCategory::UpstreamError,
            ErrorSeverity::Error,
            format!(
                "Provider '{provider_name}' ({provider_model}) returned an in-band stream failure"
            ),
            String::new(),
        )
        .with_fingerprint(format!(
            "upstream_stream_terminal:{classification}:{provider_name}:{provider_model}"
        ))
        .with_metadata(json!({
            "provider": provider_name,
            "provider_model": provider_model,
            "route_model": route_model,
            "session_id": session_id,
            "trace_id": trace_id,
            "classification": classification,
            "upstream_http_status": 200,
            "elapsed_ms": elapsed_ms,
            "bytes_received": bytes_received,
        })),
    );
}

fn provider_streaming_body(context: StreamingProviderResponse<'_>) -> Body {
    let StreamingProviderResponse {
        allocation_view,
        parser_format,
        leakage,
        behavioral_detector,
        upstream,
        prefix_bytes,
        entry,
        config,
        request_body,
        dlp_notice,
        route_canonical,
        session_id,
        trace_id,
        judge_concurrency,
        error_store,
        audit_store,
        status,
        observability_store,
        total_blocks,
        provider_credentials,
        logging_snapshot,
        capacity_kill_switch,
        session_denial_tracker,
        session_is_explicit,
        judge_client_root,
        client_identity,
        enforcement_mode,
        pipeline: template,
    } = context;

    if !config.enabled || !status.is_success() {
        return transparent_stream_body(
            upstream,
            prefix_bytes,
            error_store,
            trace_id,
            &entry.name,
            &observability_store,
            Duration::from_secs(config.upstream_timeouts.stream_idle_timeout_secs),
        );
    }
    let stream_config = config.clone();
    let stream_request_body = request_body.cloned();
    let mut pending_notice = dlp_notice.clone();
    let trace_id_str = trace_id.to_string();
    let error_store_clone = error_store.clone();
    let session_id_clone = session_id.clone();
    let provider_name = entry.name.clone();
    let route_model = request_model(request_body)
        .unwrap_or(&entry.model)
        .to_string();
    let provider_model = upstream_request_model(entry, &route_model).to_owned();
    let audit_format = audit_response_format(entry, &parser_format);
    let stream_started_at_ms = mw_core::observability::current_unix_ms();
    let mut pipeline = StreamPipeline::new(
        parser_format.clone(),
        session_id.clone(),
        trace_id_str,
        config.loop_prevention.max_consecutive,
    )
    // S9b: first, since it replaces the safety pipeline. The stream
    // evaluates on a request pipeline from the template admitted with
    // `config` (its heuristic engine, tool-chain detector, circuit breaker
    // and judge budget, shared with this session's other responses, hooks
    // and buffered bodies) and the request's behavioral snapshot; each
    // finalized item takes the session gate.
    .with_pipeline_template(&template, behavioral_detector, config, session_is_explicit)
    .with_request_body_tools(request_body)
    .with_allocation_view(allocation_view)
    .with_allocation_session(session_is_explicit)
    .with_judge_client_root(judge_client_root.clone())
    .with_client_identity(client_identity.clone())
    .with_enforcement_mode(enforcement_mode)
    .with_audit_store(audit_store)
    .with_judge_concurrency(judge_concurrency)
    .with_error_store(error_store)
    .with_total_blocks(total_blocks)
    .with_stream_started_at(stream_started_at_ms)
    .with_enabled(config.enabled)
    .with_streaming_config(config.streaming.clone())
    .with_output_leakage(leakage)
    .with_behavioral_scope(if session_is_explicit {
        session_id.clone()
    } else {
        // A private grouping key isolates unrelated headerless requests.
        Uuid::new_v4().to_string()
    })
    .with_conversation_scope(!session_is_explicit)
    .with_provider_credentials(provider_credentials)
    .with_logging_snapshot(logging_snapshot)
    .with_upstream_context(
        &entry.format,
        &entry.name,
        &entry.endpoint,
        &provider_model,
        &route_model,
        route_canonical.as_deref(),
    )
    .with_reasoning_effort(crate::forward::reasoning_effort_resolution(
        entry,
        request_body,
    ))
    .with_audit_wire_format(&audit_format)
    .with_capacity_kill_switch(capacity_kill_switch.clone());
    if parser_format == ProviderFormat::OpenAIResponses {
        // Queue before the first provider byte, including empty prewarm
        // completions. A bare delta after processing a terminal is invalid
        // for native Responses clients and is absent from their history.
        pipeline = pipeline.with_responses_admission_notice(pending_notice.take());
    }
    if let Some(obs) = observability_store {
        pipeline = pipeline.with_observability_store(obs);
    }
    if let Some(tracker) = session_denial_tracker {
        let scope_key = if session_is_explicit {
            session_id.clone()
        } else {
            trace_id.to_string()
        };
        pipeline = pipeline.with_session_denial_tracker(
            tracker,
            scope_key,
            session_is_explicit,
            config.loop_prevention.max_denials_per_session,
        );
    }
    let upstream_stream = upstream_stream_with_prefix(upstream, prefix_bytes);
    let stream_started_at = std::time::Instant::now();
    let native_source = native_terminal_closes_source(entry);
    let stream = futures::stream::unfold(
        (
            upstream_stream,
            stream_config,
            stream_request_body,
            pipeline,
            pending_notice,
            stream_started_at,
            false,
            None::<String>,
        ),
        move |(
            mut upstream,
            config,
            request_body,
            mut pipeline,
            mut pending_notice,
            stream_started_at,
            finished,
            mut pending_error,
        )| {
            let es = error_store_clone.clone();
            let sid = session_id_clone.clone();
            let pn = provider_name.clone();
            let pm = provider_model.clone();
            let rm = route_model.clone();
            async move {
                if let Some(message) = pending_error.take() {
                    return Some((
                        Err(std::io::Error::other(message)),
                        (
                            upstream,
                            config,
                            request_body,
                            pipeline,
                            pending_notice,
                            stream_started_at,
                            true,
                            None,
                        ),
                    ));
                }
                if finished {
                    return None;
                }

                // Approvals hold pump (remediation C1): while a hold parks
                // the stream, upstream is NOT read (conversation held
                // both-sides); each iteration yields one keep-alive ping or
                // — once the decision lands — the release/block delta.
                // Pings are excluded from replay bytes (notice kept).

                loop {
                    let next = tokio::time::timeout(
                        Duration::from_secs(config.upstream_timeouts.stream_idle_timeout_secs),
                        upstream.next(),
                    )
                    .await;
                    match next {
                        Ok(Some(Ok(chunk))) => {
                            let mut safe = pipeline
                                .process_chunk_with_context(&chunk, &config, request_body.as_ref())
                                .await;
                            if let Some(failure) = pipeline.take_unreported_native_failure() {
                                record_native_stream_failure(
                                    &es,
                                    failure,
                                    &pn,
                                    &pm,
                                    &rm,
                                    &sid,
                                    trace_id,
                                    stream_started_at
                                        .elapsed()
                                        .as_millis()
                                        .min(u64::MAX as u128)
                                        as u64,
                                    pipeline.received_bytes().saturating_add(safe.len()),
                                );
                                // The client has already received HTTP 200 and
                                // the provider's own error frame remains on the
                                // wire. Replay uses the established effective
                                // terminal status convention for body failures.
                            }
                            // Approvals keep-alive pings reach the CLIENT but
                            // are EXCLUDED from replay bytes (,
                            // notice KEPT).
                            if pipeline.is_terminated_for_denials()
                                && config.loop_prevention.drop_connection_on_denial_limit
                                && !pipeline.is_terminated_for_limit()
                                && pipeline.allocation_failure().is_none()
                                && !matches!(
                                    pipeline.native_stream_disposition(),
                                    Some(NativeStreamDisposition::Failed(_))
                                )
                            {
                                drop(upstream);
                                upstream = Box::pin(futures::stream::empty());
                                pending_notice = None;
                                pipeline
                                    .finish_with_context(
                                        &config,
                                        request_body.as_ref(),
                                        SpanStatus::Blocked,
                                    )
                                    .await;
                                return Some((
                                    Err(std::io::Error::other(
                                        "session_consecutive_denial_limit_exceeded",
                                    )),
                                    (
                                        upstream,
                                        config,
                                        request_body,
                                        pipeline,
                                        pending_notice,
                                        stream_started_at,
                                        true,
                                        None,
                                    ),
                                ));
                            }
                            if pipeline.is_terminated_for_limit()
                                || pipeline.allocation_failure().is_some()
                            {
                                if let Some(failure) = pipeline.allocation_failure() {
                                    failure.report(es.as_ref(), &sid, trace_id);
                                }
                                let message = if pipeline.allocation_failure().is_some() {
                                    crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE
                                } else {
                                    pipeline
                                        .limit_termination_reason()
                                        .unwrap_or("stream_tool_buffer_limit_exceeded")
                                }
                                .to_string();

                                // The pipeline has already recorded the single structured
                                // InternalError and cleared all pending tool bytes. Stop polling
                                // the provider immediately, then finalize observability exactly
                                // once before surfacing a body error to the client.
                                drop(upstream);
                                upstream = Box::pin(futures::stream::empty());
                                pending_notice = None;
                                pipeline
                                    .finish_with_context(
                                        &config,
                                        request_body.as_ref(),
                                        SpanStatus::Error,
                                    )
                                    .await;

                                if safe.is_empty() {
                                    return Some((
                                        Err(std::io::Error::other(message)),
                                        (
                                            upstream,
                                            config,
                                            request_body,
                                            pipeline,
                                            pending_notice,
                                            stream_started_at,
                                            true,
                                            None,
                                        ),
                                    ));
                                }
                                return Some((
                                    Ok::<Vec<u8>, std::io::Error>(std::mem::take(&mut safe)),
                                    (
                                        upstream,
                                        config,
                                        request_body,
                                        pipeline,
                                        pending_notice,
                                        stream_started_at,
                                        false,
                                        Some(message),
                                    ),
                                ));
                            }
                            if let Some(notice) = pending_notice.take() {
                                let notice = pipeline.synthesize_notice_delta(&notice);
                                if native_source {
                                    let mut frames = std::mem::take(&mut safe);
                                    let mut inserted = false;
                                    for frame in drain_complete_sse_events(&mut frames) {
                                        if !inserted && is_terminal_sse_event(&frame, crate::protocol_bridge::WireProtocol::ChatCompletions) {
                                            safe.extend_from_slice(&notice);
                                            inserted = true;
                                        }
                                        safe.extend(frame);
                                    }
                                    safe.extend(frames);
                                    if !inserted {
                                        safe.extend(notice);
                                    }
                                } else {
                                    safe.extend(notice);
                                }
                            }
                            // The native adapter's done frame also ends its
                            // source. Finalize before exposing the client
                            // terminal event: SDKs may stop polling there.
                            let native_complete = native_source
                                && matches!(
                                    pipeline.native_stream_disposition(),
                                    Some(NativeStreamDisposition::Completed)
                                );
                            if native_complete {
                                safe.extend(
                                    pipeline
                                        .finish_with_context(
                                            &config,
                                            request_body.as_ref(),
                                            SpanStatus::Success,
                                        )
                                        .await,
                                );
                            }
                            if safe.is_empty() {
                                continue;
                            }
                            return Some((
                                Ok::<Vec<u8>, std::io::Error>(safe),
                                (
                                    upstream,
                                    config,
                                    request_body,
                                    pipeline,
                                    pending_notice,
                                    stream_started_at,
                                    native_complete,
                                    pending_error,
                                ),
                            ));
                        }
                        Ok(Some(Err(error))) => {
                            let error = crate::forward::reqwest_error_chain(error);
                            if !pipeline.is_terminated_for_limit()
                                && pipeline.allocation_failure().is_none()
                                && !matches!(
                                    pipeline.native_stream_disposition(),
                                    Some(NativeStreamDisposition::Failed(_))
                                )
                                && let Some(s) = &es
                            {
                                let mut store = s.lock().unwrap_or_else(|e| e.into_inner());
                                crate::error_capture::push_with_request_stack(
                                    &mut store,
                                    ErrorReport::new(
                                        ErrorCategory::UpstreamError,
                                        ErrorSeverity::Error,
                                        format!(
                                            "Provider '{pn}' ({pm}) stream read failed: {error}",
                                        ),
                                        String::new(),
                                    )
                                    .with_fingerprint(format!(
                                        "upstream_stream_read:{pn}:{pm}"
                                    ))
                                    .with_metadata(json!({
                                        "provider": pn,
                                        "provider_model": pm,
                                        "route_model": rm,
                                        "session_id": sid.clone(),
                                        "trace_id": trace_id,
                                        "classification": "stream_read_error",
                                        "elapsed_ms": stream_started_at.elapsed().as_millis().min(u64::MAX as u128) as u64,
                                        "bytes_received": pipeline.received_bytes(),
                                    })),
                                );
                            }
                            // Finalize pipeline to record TraceStore entry before error return.
                            // Discard synthesized bytes — they were never sent to the client
                            // and would be incorrect to include in replay.
                            pipeline
                                .finish_with_context(
                                    &config,
                                    request_body.as_ref(),
                                    SpanStatus::Error,
                                )
                                .await;
                            return Some((
                                Err(std::io::Error::other(format!(
                                    "upstream stream read failed: {error}"
                                ))),
                                (
                                    upstream,
                                    config,
                                    request_body,
                                    pipeline,
                                    pending_notice,
                                    stream_started_at,
                                    true,
                                    pending_error,
                                ),
                            ));
                        }
                        Ok(None) => {
                            let final_status = if matches!(
                                pipeline.native_stream_disposition(),
                                Some(NativeStreamDisposition::Failed(_))
                            ) {
                                SpanStatus::Error
                            } else {
                                SpanStatus::Success
                            };
                            let mut safe = pipeline
                                .finish_with_context(&config, request_body.as_ref(), final_status)
                                .await;
                            // The last event can complete only at the end (its blank
                            // line ends in a lone CR): a native failure there is
                            // reported as the same failure seen mid-stream.
                            let final_status = match pipeline.take_unreported_native_failure() {
                                Some(failure) => {
                                    record_native_stream_failure(
                                        &es,
                                        failure,
                                        &pn,
                                        &pm,
                                        &rm,
                                        &sid,
                                        trace_id,
                                        stream_started_at
                                            .elapsed()
                                            .as_millis()
                                            .min(u64::MAX as u128)
                                            as u64,
                                        pipeline.received_bytes().saturating_add(safe.len()),
                                    );
                                    SpanStatus::Error
                                }
                                None => final_status,
                            };
                            if pipeline.is_terminated_for_limit()
                                || pipeline.allocation_failure().is_some()
                            {
                                if let Some(failure) = pipeline.allocation_failure() {
                                    failure.report(es.as_ref(), &sid, trace_id);
                                }
                                let message = if pipeline.allocation_failure().is_some() {
                                    crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE
                                } else {
                                    pipeline
                                        .limit_termination_reason()
                                        .unwrap_or("stream_tool_buffer_limit_exceeded")
                                }
                                .to_string();

                                // EOF salvage can encounter an allocation or buffer failure.
                                // finish_with_context has already finalized its Error trace;
                                // retain the failed body/replay outcome before emitting bytes.
                                drop(upstream);
                                upstream = Box::pin(futures::stream::empty());
                                pending_notice = None;

                                if safe.is_empty() {
                                    return Some((
                                        Err(std::io::Error::other(message)),
                                        (
                                            upstream,
                                            config,
                                            request_body,
                                            pipeline,
                                            pending_notice,
                                            stream_started_at,
                                            true,
                                            None,
                                        ),
                                    ));
                                }
                                return Some((
                                    Ok::<Vec<u8>, std::io::Error>(std::mem::take(&mut safe)),
                                    (
                                        upstream,
                                        config,
                                        request_body,
                                        pipeline,
                                        pending_notice,
                                        stream_started_at,
                                        false,
                                        Some(message),
                                    ),
                                ));
                            }
                            // EOF can finalize a previously incomplete tool and
                            // reach the policy ceiling for the first time.
                            if pipeline.is_terminated_for_denials()
                                && config.loop_prevention.drop_connection_on_denial_limit
                                && !pipeline.is_terminated_for_limit()
                                && pipeline.allocation_failure().is_none()
                                && final_status != SpanStatus::Error
                            {
                                return Some((
                                    Err(std::io::Error::other(
                                        "session_consecutive_denial_limit_exceeded",
                                    )),
                                    (
                                        upstream,
                                        config,
                                        request_body,
                                        pipeline,
                                        None,
                                        stream_started_at,
                                        true,
                                        None,
                                    ),
                                ));
                            }
                            if let Some(notice) = pending_notice.take() {
                                safe.extend(pipeline.synthesize_notice_delta(&notice));
                            }

                            if safe.is_empty() {
                                return None;
                            }
                            return Some((
                                Ok(safe),
                                (
                                    upstream,
                                    config,
                                    request_body,
                                    pipeline,
                                    pending_notice,
                                    stream_started_at,
                                    true,
                                    pending_error,
                                ),
                            ));
                        }
                        Err(_) => {
                            if !pipeline.is_terminated_for_limit()
                                && pipeline.allocation_failure().is_none()
                                && !matches!(
                                    pipeline.native_stream_disposition(),
                                    Some(NativeStreamDisposition::Failed(_))
                                )
                                && let Some(s) = &es
                            {
                                let timeout_secs =
                                    config.upstream_timeouts.stream_idle_timeout_secs;
                                let mut store = s.lock().unwrap_or_else(|e| e.into_inner());
                                crate::error_capture::push_with_request_stack(
                                    &mut store,
                                    ErrorReport::new(
                                        ErrorCategory::UpstreamError,
                                        ErrorSeverity::Error,
                                        format!(
                                            "Provider '{pn}' ({pm}) stream idle timeout after {timeout_secs}s",
                                        ),
                                        String::new(),
                                    )
                                    .with_fingerprint(format!(
                                        "upstream_stream_idle_timeout:{pn}:{pm}"
                                    ))
                                    .with_metadata(json!({
                                        "provider": pn,
                                        "provider_model": pm,
                                        "route_model": rm,
                                        "session_id": sid.clone(),
                                        "trace_id": trace_id,
                                        "classification": "stream_idle_timeout",
                                        "timeout_secs": timeout_secs,
                                        "elapsed_ms": stream_started_at.elapsed().as_millis().min(u64::MAX as u128) as u64,
                                        "bytes_received": pipeline.received_bytes(),
                                    })),
                                );
                            }
                            pipeline
                                .finish_with_context(
                                    &config,
                                    request_body.as_ref(),
                                    SpanStatus::Error,
                                )
                                .await;
                            let timeout_secs = config.upstream_timeouts.stream_idle_timeout_secs;
                            return Some((
                                Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    format!("upstream stream idle timeout after {timeout_secs}s"),
                                )),
                                (
                                    upstream,
                                    config,
                                    request_body,
                                    pipeline,
                                    pending_notice,
                                    stream_started_at,
                                    true,
                                    pending_error,
                                ),
                            ));
                        }
                    }
                }
            }
        },
    );

    Body::from_stream(stream)
}

type UpstreamByteStream = std::pin::Pin<
    Box<dyn futures::Stream<Item = Result<axum::body::Bytes, reqwest::Error>> + Send>,
>;

/// Re-inject bytes consumed by SSE first-event validation exactly once before
/// yielding the unread upstream body. Every streaming path must use this
/// helper, including transparent responses.
fn upstream_stream_with_prefix(
    upstream: reqwest::Response,
    prefix_bytes: Option<Vec<u8>>,
) -> UpstreamByteStream {
    let upstream_stream = upstream.bytes_stream();
    match prefix_bytes {
        Some(prefix) if !prefix.is_empty() => {
            let prefix = axum::body::Bytes::from(prefix);
            Box::pin(futures::stream::once(async move { Ok(prefix) }).chain(upstream_stream))
        }
        _ => Box::pin(upstream_stream),
    }
}

/// Wraps an upstream response body into a transparent pass-through stream.
/// Captures bytes_stream read errors as `UpstreamError` in the optional error_store.
/// The basic wrapper records transport errors with the request UUID.
#[allow(clippy::too_many_arguments)]
fn transparent_stream_body(
    upstream: reqwest::Response,
    prefix_bytes: Option<Vec<u8>>,
    error_store: Option<Arc<std::sync::Mutex<ErrorStore>>>,
    trace_id: Uuid,
    provider_name: &str,
    observability_store: &Option<Arc<RwLock<ObservabilityStore>>>,
    stream_idle_timeout: Duration,
) -> Body {
    transparent_stream_body_with_diagnostics(
        upstream,
        prefix_bytes,
        error_store,
        trace_id,
        provider_name,
        observability_store,
        stream_idle_timeout,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn transparent_stream_body_with_diagnostics(
    upstream: reqwest::Response,
    prefix_bytes: Option<Vec<u8>>,
    error_store: Option<Arc<std::sync::Mutex<ErrorStore>>>,
    trace_id: Uuid,
    provider_name: &str,
    _observability_store: &Option<Arc<RwLock<ObservabilityStore>>>,
    stream_idle_timeout: Duration,
    usage: Option<TransparentStreamMonitor>,
) -> Body {
    let provider = provider_name.to_string();
    Body::from_stream(futures::stream::unfold(
        TransparentStreamState {
            upstream: upstream_stream_with_prefix(upstream, prefix_bytes),
            finished: false,
            usage,
        },
        move |mut state| {
            let error_store = error_store.clone();
            let provider = provider.clone();
            async move {
                if state.finished {
                    return None;
                }
                match tokio::time::timeout(stream_idle_timeout, state.upstream.next()).await {
                    Ok(Some(Ok(chunk))) => {
                        let observed = state.usage.as_mut().and_then(|usage| {
                            usage
                                .observe(&chunk)
                                .map(|failure| (failure, usage.diagnostics.clone()))
                        });
                        if let Some((failure, diagnostics)) = observed {
                            record_capture_failure(
                                &error_store,
                                failure,
                                &provider,
                                trace_id,
                                &diagnostics,
                            );
                        }
                        if let Some(usage) = state.usage.as_mut()
                            && usage.native_source_is_complete()
                        {
                            state.finished = true;
                        }
                        Some((Ok::<_, std::io::Error>(chunk), state))
                    }
                    Ok(Some(Err(error))) => {
                        let error = crate::forward::reqwest_error_chain(error);
                        let native_failed = state
                            .usage
                            .as_ref()
                            .is_some_and(TransparentStreamMonitor::failed);
                        if let Some(usage) = state.usage.as_mut() {
                            usage.accumulator.invalidate();
                        }
                        if !native_failed && let Some(es) = &error_store {
                            let mut store = es.lock().unwrap_or_else(|e| e.into_inner());
                            crate::error_capture::push_with_request_stack(
                                &mut store,
                                ErrorReport::new(
                                    ErrorCategory::UpstreamError,
                                    ErrorSeverity::Error,
                                    format!(
                                        "Transparent stream read failed for {provider}: {error}"
                                    ),
                                    String::new(),
                                )
                                .with_fingerprint(format!("transparent_stream_read:{provider}"))
                                .with_metadata(json!({
                                    "provider": provider,
                                    "trace_id": trace_id,
                                    "classification": "stream_read_error",
                                })),
                            );
                        }
                        state.finished = true;
                        Some((
                            Err(std::io::Error::other(format!(
                                "upstream stream read failed: {error}"
                            ))),
                            state,
                        ))
                    }
                    Ok(None) => {
                        let ended = state.usage.as_mut().and_then(|usage| {
                            usage
                                .observe_end()
                                .map(|failure| (failure, usage.diagnostics.clone()))
                        });
                        if let Some((failure, diagnostics)) = ended {
                            record_capture_failure(
                                &error_store,
                                failure,
                                &provider,
                                trace_id,
                                &diagnostics,
                            );
                        }
                        None
                    }
                    Err(_) => {
                        let native_failed = state
                            .usage
                            .as_ref()
                            .is_some_and(TransparentStreamMonitor::failed);
                        if let Some(usage) = state.usage.as_mut() {
                            usage.accumulator.invalidate();
                        }
                        if !native_failed && let Some(es) = &error_store {
                            let mut store = es.lock().unwrap_or_else(|e| e.into_inner());
                            crate::error_capture::push_with_request_stack(
                                &mut store,
                                ErrorReport::new(
                                    ErrorCategory::UpstreamError,
                                    ErrorSeverity::Error,
                                    format!(
                                        "Transparent stream idle timeout for {provider} after {}s",
                                        stream_idle_timeout.as_secs()
                                    ),
                                    String::new(),
                                )
                                .with_fingerprint(format!(
                                    "transparent_stream_idle_timeout:{provider}"
                                ))
                                .with_metadata(json!({
                                    "provider": provider,
                                    "trace_id": trace_id,
                                    "classification": "stream_idle_timeout",
                                    "timeout_secs": stream_idle_timeout.as_secs(),
                                })),
                            );
                        }
                        state.finished = true;
                        Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                format!(
                                    "upstream stream idle timeout after {}s",
                                    stream_idle_timeout.as_secs()
                                ),
                            )),
                            state,
                        ))
                    }
                }
            }
        },
    ))
}

#[allow(clippy::too_many_arguments)]
async fn apply_pipeline(
    body: Vec<u8>,
    entry: &mw_core::types::ProviderEntry,
    parser_format: &ProviderFormat,
    config: &ModelWardenConfig,
    request_body: Option<&serde_json::Value>,
    route_canonical: Option<String>,
    session_id: &str,
    session_is_explicit: bool,
    judge_client_root: Option<crate::judge_files::JudgeClientRoot>,
    client_identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
    enforcement_mode: Option<crate::hook_gateway::session_modes::EnforcementMode>,
    trace_id: Uuid,
    pipeline: Arc<crate::pipeline::template::PipelineTemplate>,
    wrapper: Arc<dyn WrapperClient + Send + Sync>,
    total_blocks: Option<Arc<AtomicU64>>,
    provider_credentials: Option<Arc<mw_core::provider_credentials::PreparedProviderCredentials>>,
    logging_snapshot: Option<Arc<mw_core::logging_runtime::PreparedLogging>>,
    behavioral_detector: Option<crate::pipeline::SharedBehavioralDetector>,
    allocation_view: Option<crate::allocations_runtime::AllocationRequestView>,
    cancellation_progress: crate::pipeline::trace_timing::SharedCancellationProgress,
) -> Result<(Vec<u8>, Vec<Evaluation>, BuiltinItems), allocation_failure::BufferedFailure> {
    let Ok(mut body_value) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return Ok((body, Vec::new(), BuiltinItems::new()));
    };
    let mut body = body;
    let mut legacy_call = None;
    // The Gemini parser evaluates `candidates[0]` only; the Chat parser
    // evaluates no candidate. Calls anywhere else are withheld.
    let gemini_first_evaluated = *parser_format == ProviderFormat::Gemini;
    if (gemini_first_evaluated || *parser_format == ProviderFormat::OpenAI)
        && crate::stream_events::remove_unevaluated_gemini_tool_shapes(
            &mut body_value,
            gemini_first_evaluated,
            true,
        )
    {
        tracing::warn!(
            session_id = %session_id,
            format = ?parser_format,
            "removed Gemini functionCall parts outside the evaluated candidate from an upstream response; they were not evaluated"
        );
        if let Ok(sanitized) = serde_json::to_vec(&body_value) {
            body = sanitized;
        }
    }
    if *parser_format == ProviderFormat::OpenAI {
        // Only `choices[0].message.tool_calls` is evaluated and disarmed.
        // Tool data anywhere else is withheld; a legacy `function_call` is
        // evaluated as a tool call and returned in its own shape.
        if crate::stream_events::remove_unevaluated_chat_tool_shapes(&mut body_value, false) {
            tracing::warn!(
                session_id = %session_id,
                "removed Chat tool data outside choices[0].message from an upstream response; it was not evaluated"
            );
            if let Ok(sanitized) = serde_json::to_vec(&body_value) {
                body = sanitized;
            }
        }
        legacy_call = lift_legacy_function_call(&mut body_value);
    }
    // Built-in items are collected before the empty-call early return: a
    // present item is never passed through unevaluated (MAJOR-5). Their views
    // are also in `parsed.tool_calls`, so this is a second, independent guard.
    let builtin_records = if *parser_format == ProviderFormat::OpenAIResponses {
        crate::builtin_items::collect_records(&body_value)
    } else {
        Vec::new()
    };
    let parsed =
        crate::intercept::parse_provider_response(parser_format.clone(), body_value.clone());
    // Master's shortcut, unchanged: a response with no calls is handed back
    // without the per-session gate lock, the Judge slot, or the allocation
    // and credential scopes or any evaluator. With no calls there is no
    // per-tool evaluation; the original response bytes are returned.
    if parsed.tool_calls.is_empty() && builtin_records.is_empty() {
        return Ok((body, Vec::new(), BuiltinItems::new()));
    }
    let builtin_items = builtin_records
        .iter()
        .map(|record| (record.key(), record.clone()))
        .collect::<BuiltinItems>();
    let builtin_directives = builtin_records
        .into_iter()
        .map(crate::pipeline::BuiltinDirective::for_record)
        .collect::<crate::pipeline::BuiltinDirectives>();

    let trace_id_str = trace_id.to_string();
    let permit = match allocation_view.as_ref() {
        Some(view) => Some(view.begin_evaluation().await.map_err(|error| {
            allocation_failure::BufferedFailure {
                cause: crate::allocations_runtime::AllocationFailure::Admission(error),
            }
        })?),
        None => None,
    };
    // One body is one request unit of its session: an explicit session
    // on its id, a headerless request on its fallback id. Taken after the
    // allocation permit (lock order) and released when this function returns,
    // before the approvals step.
    let _session_unit = pipeline.session_gates().gate(session_id).lock_owned().await;
    // This body's pipeline from the admitted template: shared breaker, chain
    // and judge-budget history; it waits for the shared Judge slot for at
    // most `judge.timeout_ms`.
    let mut locked_pipeline = pipeline.request_pipeline(
        behavioral_detector.clone(),
        crate::pipeline::capacity::CapacityPolicy::non_hook(config),
    );
    let mut allocation_scope = locked_pipeline.scope_allocations(
        allocation_view.as_ref().map(|view| view.snapshot()),
        permit,
        session_is_explicit,
    );
    let mut pipeline_guard =
        allocation_scope.scope_credentials(provider_credentials, logging_snapshot);
    pipeline_guard.observe_cancellation(cancellation_progress);
    pipeline_guard.set_shared_behavioral_detector(behavioral_detector);
    pipeline_guard.set_behavioral_scope(Some(if session_is_explicit {
        session_id.to_string()
    } else {
        Uuid::new_v4().to_string()
    }));
    // Header-less: chains and the circuit breaker see this conversation only
    // (contract); the scope ends with this request's evaluation.
    if !session_is_explicit {
        pipeline_guard.begin_conversation_scope();
    }
    // Restored by the credential scope when this request's evaluation ends.
    if let Some(root) = judge_client_root {
        pipeline_guard.set_judge_client_root(root);
    }
    // Display only: stamped on this body's audit rows; the
    // request pipeline started without one and drops it with the scope.
    pipeline_guard.set_client_identity(client_identity);
    pipeline_guard.set_enforcement_mode(enforcement_mode);
    let route_model = request_model(request_body).unwrap_or(&entry.model);
    let upstream_model = upstream_request_model(entry, route_model);
    pipeline_guard.set_upstream_context(
        &entry.format,
        &entry.name,
        &entry.endpoint,
        upstream_model,
        route_model,
        route_canonical.as_deref(),
    );
    pipeline_guard.set_reasoning_effort(crate::forward::reasoning_effort_resolution(
        entry,
        request_body,
    ));
    pipeline_guard.set_audit_wire_format(&audit_response_format(entry, parser_format));
    // The directives (prechecks, grouped outcomes, deferred audit rows) live
    // for this evaluation only; the scope restores the shared pipeline.
    let mut builtin_scope = pipeline_guard.scope_builtin_items(builtin_directives);
    let mut result = builtin_scope
        .process_response_with_wrapper(
            &trace_id_str,
            session_id,
            parsed,
            config,
            request_body,
            wrapper.as_ref(),
        )
        .await;
    drop(builtin_scope);
    if let Some(lifted) = legacy_call.as_ref() {
        lower_legacy_function_call(&mut result.body, lifted);
    }
    drop(pipeline_guard);
    let failure = allocation_scope.allocation_failure();
    drop(allocation_scope);
    drop(locked_pipeline);
    if failure.is_some() {
        return Err(allocation_failure::BufferedFailure {
            cause: crate::allocations_runtime::AllocationFailure::Observation,
        });
    }

    if let Some(counter) = total_blocks {
        let deny_count = result
            .evaluations
            .iter()
            .filter(|e| matches!(e.final_action, mw_core::types::FinalAction::Deny(_)))
            .count() as u64;
        if deny_count > 0 {
            counter.fetch_add(deny_count, Ordering::Relaxed);
        }
    }

    Ok((
        serde_json::to_vec(&result.body).unwrap_or(body),
        result.evaluations,
        builtin_items,
    ))
}

/// A buffered body's built-in items by wire key `(index, call_id)`, handed to
/// the approvals step.
type BuiltinItems = std::collections::HashMap<(usize, String), crate::builtin_items::BuiltinRecord>;

/// A buffered Chat legacy `function_call`, moved into `tool_calls` under an
/// unguessable ID so the ordinary tool-call path evaluates and disarms it.
struct LiftedLegacyFunctionCall {
    call_id: String,
    /// `message.tool_calls` before the lift (`None` when absent).
    original_tool_calls: Option<serde_json::Value>,
    finish_reason: Option<serde_json::Value>,
}

fn lift_legacy_function_call(body: &mut serde_json::Value) -> Option<LiftedLegacyFunctionCall> {
    let choice = body
        .get_mut("choices")?
        .as_array_mut()?
        .first_mut()?
        .as_object_mut()?;
    let finish_reason = choice.get("finish_reason").cloned();
    let message = choice.get_mut("message")?.as_object_mut()?;
    if !message
        .get("function_call")
        .is_some_and(serde_json::Value::is_object)
    {
        return None;
    }
    let function = message.remove("function_call")?;
    let call_id = format!("call_mw_legacy_{}", Uuid::new_v4().simple());
    let original_tool_calls = message.get("tool_calls").cloned();
    let entry = serde_json::json!({"id": call_id, "type": "function", "function": function});
    match message
        .get_mut("tool_calls")
        .and_then(serde_json::Value::as_array_mut)
    {
        Some(calls) => calls.push(entry),
        None => {
            message.insert("tool_calls".into(), serde_json::json!([entry]));
        }
    }
    Some(LiftedLegacyFunctionCall {
        call_id,
        original_tool_calls,
        finish_reason,
    })
}

/// Return the evaluated (possibly disarmed) lifted call to `function_call`.
/// A call the pipeline removed stays removed.
fn lower_legacy_function_call(body: &mut serde_json::Value, lifted: &LiftedLegacyFunctionCall) {
    let Some(choice) = body
        .pointer_mut("/choices/0")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    let Some(message) = choice
        .get_mut("message")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    let mut function = None;
    if let Some(calls) = message
        .get_mut("tool_calls")
        .and_then(serde_json::Value::as_array_mut)
        && let Some(position) = calls.iter().position(|call| {
            call.get("id").and_then(serde_json::Value::as_str) == Some(lifted.call_id.as_str())
        })
    {
        function = calls.remove(position).get("function").cloned();
    }
    let lifted_only = message
        .get("tool_calls")
        .and_then(serde_json::Value::as_array)
        .is_some_and(Vec::is_empty);
    if lifted_only {
        match &lifted.original_tool_calls {
            // Never restore original calls: the pipeline removed them.
            None => {
                message.remove("tool_calls");
            }
            Some(serde_json::Value::Array(calls)) if !calls.is_empty() => {
                message.remove("tool_calls");
            }
            Some(original) => {
                message.insert("tool_calls".into(), original.clone());
            }
        }
    }
    let Some(function) = function else {
        return;
    };
    message.insert("function_call".into(), function);
    if let Some(finish_reason) = lifted.finish_reason.clone() {
        choice.insert("finish_reason".into(), finish_reason);
    }
}

pub(crate) fn request_model(request_body: Option<&serde_json::Value>) -> Option<&str> {
    request_body
        .and_then(|body| body.get("model"))
        .and_then(|model| model.as_str())
        .filter(|model| !model.trim().is_empty())
}

// ── Response notice appending ──

fn append_response_notice(
    body: Vec<u8>,
    format: mw_core::types::ProviderFormat,
    notice: Option<&str>,
) -> Vec<u8> {
    let Some(notice) = notice else {
        return body;
    };
    let Ok(body_value) = serde_json::from_slice::<Value>(&body) else {
        return body;
    };
    let body_value = append_assistant_notice(body_value, format, notice);
    serde_json::to_vec(&body_value).unwrap_or(body)
}

fn append_assistant_notice(
    body: Value,
    format: mw_core::types::ProviderFormat,
    notice: &str,
) -> Value {
    match format {
        mw_core::types::ProviderFormat::OpenAI => append_openai_notice(body, notice),
        mw_core::types::ProviderFormat::OpenAIResponses => {
            append_openai_responses_notice(body, notice)
        }
        mw_core::types::ProviderFormat::Anthropic => {
            append_array_text_notice(body, "/content", true, notice)
        }
        mw_core::types::ProviderFormat::Gemini => {
            append_array_text_notice(body, "/candidates/0/content/parts", false, notice)
        }
        mw_core::types::ProviderFormat::Bedrock => {
            if body.pointer("/output/message/content").is_some() {
                append_array_text_notice(body, "/output/message/content", false, notice)
            } else {
                append_array_text_notice(body, "/content", false, notice)
            }
        }
        mw_core::types::ProviderFormat::Ollama => append_ollama_notice(body, notice),
        mw_core::types::ProviderFormat::Mcp => {
            if body.get("content").is_some() {
                append_array_text_notice(body, "/content", true, notice)
            } else {
                append_array_text_notice(body, "/tool_calls", true, notice)
            }
        }
    }
}

fn append_openai_notice(mut body: Value, notice: &str) -> Value {
    if let Some(message) = body
        .pointer_mut("/choices/0/message")
        .and_then(Value::as_object_mut)
    {
        append_string_field(message, "content", notice);
    }
    body
}

fn append_openai_responses_notice(mut body: Value, notice: &str) -> Value {
    if let Some(output) = body.get_mut("output").and_then(Value::as_array_mut) {
        output.push(json!({
            "type": "message",
            "role": "assistant",
            "content": [{
                "type": "output_text",
                "text": notice
            }]
        }));
    }
    body
}

fn append_ollama_notice(mut body: Value, notice: &str) -> Value {
    if let Some(message) = body.pointer_mut("/message").and_then(Value::as_object_mut) {
        append_string_field(message, "content", notice);
    }
    body
}

fn append_array_text_notice(mut body: Value, pointer: &str, typed: bool, notice: &str) -> Value {
    if let Some(blocks) = body.pointer_mut(pointer).and_then(Value::as_array_mut) {
        if blocks.iter().any(|block| {
            block
                .get("text")
                .and_then(Value::as_str)
                .is_some_and(|text| text.contains(notice))
        }) {
            return body;
        }
        if typed {
            blocks.push(json!({"type": "text", "text": notice}));
        } else {
            blocks.push(json!({"text": notice}));
        }
    }
    body
}

fn append_string_field(object: &mut Map<String, Value>, key: &str, notice: &str) {
    match object.get_mut(key) {
        Some(Value::String(existing)) => append_line_if_missing(existing, notice),
        Some(Value::Null) | None => {
            object.insert(key.into(), json!(notice));
        }
        Some(_) => {
            object.insert(key.into(), json!(notice));
        }
    }
}

fn append_line_if_missing(existing: &mut String, notice: &str) {
    if existing.contains(notice) {
        return;
    }
    if !existing.is_empty() {
        existing.push('\n');
    }
    existing.push_str(notice);
}

// ── Session identification ──

const MAX_NATIVE_SESSION_ID_BYTES: usize = 256;

#[derive(Debug, Clone)]
pub(crate) struct SessionScope {
    pub(crate) session_id: String,
    pub(crate) is_explicit: bool,
    /// Agent working directory for judge file reads: the
    /// `x-modelwarden-cwd` header, else the directory the client states in
    /// its system prompt (see `judge_files::client_root_from_request`).
    pub(crate) judge_client_root: Option<crate::judge_files::JudgeClientRoot>,
    /// Where an explicit session id came from (user04 identity source).
    pub(crate) session_source: mw_core::client_identity::IdentitySource,
    /// The terminal identity of this request: display only, built
    /// next to (never from) the judge root. See [`routed_client_identity`].
    pub(crate) client_identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
}

/// Display-only request headers a routed client may send for its terminal
/// identity. The judge never reads them, and they never touch
/// `x-modelwarden-cwd` or the judge's file root (M-3).
pub(crate) const CLIENT_LABEL_HEADER: &str = "x-modelwarden-client";
pub(crate) const CLIENT_VERSION_HEADER: &str = "x-modelwarden-client-version";
pub(crate) const CLIENT_DISPLAY_CWD_HEADER: &str = "x-modelwarden-client-cwd";
pub(crate) const CLIENT_HOST_HEADER: &str = "x-modelwarden-host";
/// The terminal's name, UTF-8 percent-encoded, and the wire label of its
/// source (user04 terminal names).
pub(crate) const CLIENT_TERMINAL_NAME_HEADER: &str = "x-modelwarden-terminal-name";
pub(crate) const CLIENT_TERMINAL_NAME_SOURCE_HEADER: &str = "x-modelwarden-terminal-name-source";

/// The terminal identity of a routed request. It exists only for
/// an explicit session id of at most 256 bytes; otherwise the row shows
/// "unknown". The client label, display working directory and host come
/// from the display-only headers; with no display cwd header, the directory
/// the client states in its instructions is shown, marked `instructions`.
/// Every value passes through the one sanitizer. `x-modelwarden-cwd` is never
/// read here, and the judge root is built separately.
pub(crate) fn routed_client_identity(
    headers: &HeaderMap,
    body: &serde_json::Value,
    scope: &SessionScope,
) -> Option<mw_core::client_identity::ClientIdentity> {
    use mw_core::client_identity::{ClientIdentity, CwdSource};
    if !scope.is_explicit || scope.session_id.len() > MAX_NATIVE_SESSION_ID_BYTES {
        return None;
    }
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    let client = header(CLIENT_LABEL_HEADER)
        .filter(|label| crate::hook_gateway::is_client_label(label))
        .unwrap_or("unknown");
    let mut identity = ClientIdentity::new(client, scope.session_source);
    match header(CLIENT_DISPLAY_CWD_HEADER) {
        Some(cwd) => identity.set_cwd(cwd, CwdSource::Reported),
        None => {
            if let Some(stated) = crate::judge_files::stated_client_directory(body) {
                let source = if crate::judge_files::stated_directory_is_mapped(&stated) {
                    CwdSource::InstructionsMapped
                } else {
                    CwdSource::Instructions
                };
                identity.set_cwd(&stated, source);
            }
        }
    }
    if let Some(version) = header(CLIENT_VERSION_HEADER) {
        identity.set_client_version(version);
    }
    if let Some(host) = header(CLIENT_HOST_HEADER) {
        identity.set_host(host);
    }
    if let Some(name) =
        header(CLIENT_TERMINAL_NAME_HEADER).and_then(mw_core::client_identity::percent_decoded)
    {
        identity.set_terminal_name(&name, header(CLIENT_TERMINAL_NAME_SOURCE_HEADER));
    }
    Some(identity)
}

/// Mistral Vibe sends no session header, but every provider request it makes
/// carries `x-affinity`: its session family's root id (Vibe 3.0.4
/// `_runtime_config.py` `request_headers`: `root_session_id or session_id`).
/// A subagent therefore shares its root's key (one task tree: one chain and
/// breaker history); two roots never share one. Read after the session
/// headers and before `client_metadata`.
pub(crate) const AFFINITY_SESSION_HEADER: &str = "x-affinity";

pub(crate) fn valid_native_session_id(value: &serde_json::Value) -> Option<&str> {
    valid_native_session_str(value.as_str()?)
}

fn valid_native_session_str(value: &str) -> Option<&str> {
    if value.is_empty()
        || !value.is_ascii()
        || value.len() > MAX_NATIVE_SESSION_ID_BYTES
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return None;
    }
    Some(value)
}

pub(crate) fn session_scope_from_headers(
    headers: &HeaderMap,
    model: &str,
    body: &serde_json::Value,
) -> SessionScope {
    let header_cwd = headers
        .get(crate::judge_files::CLIENT_CWD_HEADER)
        .and_then(|value| value.to_str().ok());
    let judge_client_root = crate::judge_files::client_root_from_request_reported(header_cwd, body);
    let mut scope = session_identity_from_headers(headers, model, body);
    scope.judge_client_root = judge_client_root;
    scope.client_identity = routed_client_identity(headers, body, &scope).map(Arc::new);
    scope
}

fn session_identity_from_headers(
    headers: &HeaderMap,
    model: &str,
    body: &serde_json::Value,
) -> SessionScope {
    for name in ["x-modelwarden-session", "x-session-id"] {
        if let Some(session_id) = headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
        {
            return SessionScope {
                session_id: session_id.to_owned(),
                is_explicit: true,
                judge_client_root: None,
                client_identity: None,
                session_source: mw_core::client_identity::IdentitySource::SessionHeader,
            };
        }
    }

    if let Some(session_id) = headers
        .get(AFFINITY_SESSION_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(valid_native_session_str)
    {
        return SessionScope {
            session_id: session_id.to_owned(),
            is_explicit: true,
            judge_client_root: None,
            client_identity: None,
            session_source: mw_core::client_identity::IdentitySource::AffinityHeader,
        };
    }

    if let Some(client_metadata) = body.get("client_metadata")
        && let Some(session_id) = client_metadata
            .get("session_id")
            .and_then(valid_native_session_id)
            .or_else(|| {
                client_metadata
                    .get("thread_id")
                    .and_then(valid_native_session_id)
            })
    {
        return SessionScope {
            session_id: session_id.to_owned(),
            is_explicit: true,
            judge_client_root: None,
            client_identity: None,
            session_source: mw_core::client_identity::IdentitySource::ClientMetadata,
        };
    }

    let request_id = body
        .get("id")
        .or_else(|| body.get("request_id"))
        .and_then(serde_json::Value::as_str);

    let session_id = match request_id {
        Some(request_id) => format!("{model}:{request_id}"),
        None => format!("model:{model}"),
    };

    SessionScope {
        session_id,
        is_explicit: false,
        judge_client_root: None,
        client_identity: None,
        session_source: mw_core::client_identity::IdentitySource::Unknown,
    }
}

pub(crate) fn session_id_from_headers(
    headers: &HeaderMap,
    model: &str,
    body: &serde_json::Value,
) -> String {
    session_scope_from_headers(headers, model, body).session_id
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Responses-to-Chat usage mapping keeps the cached part of
    /// `input_tokens` instead of dropping it.
    #[test]
    fn responses_usage_to_chat_usage_keeps_cached_tokens() {
        let mapped = responses_usage_to_chat_usage(Some(&json!({
            "input_tokens": 1100,
            "output_tokens": 50,
            "total_tokens": 1150,
            "input_tokens_details": {"cached_tokens": 800}
        })))
        .unwrap();
        assert_eq!(
            mapped,
            json!({
                "prompt_tokens": 1100,
                "completion_tokens": 50,
                "total_tokens": 1150,
                "prompt_tokens_details": {"cached_tokens": 800}
            })
        );

        // No cached detail: the map is exactly the three fields it always had.
        let mapped = responses_usage_to_chat_usage(Some(&json!({
            "input_tokens": 20, "output_tokens": 5, "total_tokens": 25
        })))
        .unwrap();
        assert_eq!(
            mapped,
            json!({"prompt_tokens": 20, "completion_tokens": 5, "total_tokens": 25})
        );

        // The cached count is clamped to the prompt, and a non-integer one is
        // dropped rather than copied through.
        let mapped = responses_usage_to_chat_usage(Some(&json!({
            "input_tokens": 100, "output_tokens": 5, "total_tokens": 105,
            "input_tokens_details": {"cached_tokens": 150}
        })))
        .unwrap();
        assert_eq!(mapped["prompt_tokens"], 100);
        assert_eq!(
            mapped["prompt_tokens_details"]["cached_tokens"], 100,
            "cached above the prompt clamps to the prompt: {mapped}"
        );

        let mapped = responses_usage_to_chat_usage(Some(&json!({
            "input_tokens": 100, "output_tokens": 5, "total_tokens": 105,
            "input_tokens_details": {"cached_tokens": "x"}
        })))
        .unwrap();
        assert!(
            mapped.get("prompt_tokens_details").is_none(),
            "a non-integer cached count must not reach the client: {mapped}"
        );
        assert_eq!(
            mapped,
            json!({"prompt_tokens": 100, "completion_tokens": 5, "total_tokens": 105})
        );
    }

    #[test]
    fn time_exclusion_retry_after_header_matches_const() {
        let response = time_exclusion_response(
            "demo",
            false,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
        );
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some(TIME_EXCLUSION_RETRY_AFTER_SECS.to_string()).as_deref(),
        );
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/json"),
        );
    }

    #[test]
    fn context_exclusion_retry_after_header_matches_const() {
        let response = context_exclusion_response(
            "demo",
            crate::protocol_bridge::WireProtocol::ChatCompletions,
        );
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some(CONTEXT_EXCLUSION_RETRY_AFTER_SECS.to_string()).as_deref(),
        );
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/json"),
        );
    }

    #[test]
    fn context_exclusion_body_is_protocol_aware_json() {
        let openai = context_exclusion_response(
            "demo",
            crate::protocol_bridge::WireProtocol::ChatCompletions,
        );
        let body = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(axum::body::to_bytes(openai.into_body(), 4096))
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).expect("body must be JSON");
        assert_eq!(
            json["error"]["message"],
            "No provider available for route 'demo': every candidate context window is smaller than the required output reserve"
        );
        assert_eq!(json["error"]["type"], "server_error");
        assert_eq!(json["error"]["code"], "service_unavailable");

        let anthropic =
            context_exclusion_response("demo", crate::protocol_bridge::WireProtocol::Messages);
        let body = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(axum::body::to_bytes(anthropic.into_body(), 4096))
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).expect("body must be JSON");
        assert_eq!(json["type"], "error");
        assert_eq!(
            json["error"]["message"],
            "No provider available for route 'demo': every candidate context window is smaller than the required output reserve"
        );
        assert_eq!(json["error"]["type"], "overloaded_error");
    }

    #[test]
    fn time_exclusion_body_is_protocol_aware_json() {
        let openai = time_exclusion_response(
            "demo",
            false,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
        );
        let body = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(axum::body::to_bytes(openai.into_body(), 4096))
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).expect("body must be JSON");
        assert_eq!(
            json["error"]["message"],
            "No provider available for route 'demo': all candidates excluded by time windows"
        );
        assert_eq!(json["error"]["type"], "server_error");
        assert_eq!(json["error"]["code"], "service_unavailable");

        let anthropic =
            time_exclusion_response("demo", true, crate::protocol_bridge::WireProtocol::Messages);
        let body = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(axum::body::to_bytes(anthropic.into_body(), 4096))
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).expect("body must be JSON");
        assert_eq!(json["type"], "error");
        assert_eq!(
            json["error"]["message"],
            "No provider available for route 'demo': image-capable candidates excluded by time windows"
        );
        assert_eq!(json["error"]["type"], "overloaded_error");
    }

    use futures::StreamExt;
    use mw_core::config::ModelWardenConfig;
    use mw_core::types::ProviderEntry;
    use mw_core::types::ProviderFormat;
    use std::sync::Mutex as StdMutex;
    use tokio::io::AsyncWriteExt;

    /// Helper: spawn a tiny HTTP server that sends a chunked streaming response then drops.
    const RAW_FIXTURE_MAX_REQUEST_HEADERS: usize = 16 * 1024;

    // These raw fixtures serve bodyless GETs. Consume their complete request
    // headers before writing: closing with unread request bytes can abort the
    // transport on native Windows before the intended response is observed.
    pub(super) async fn read_fixture_request_headers(
        stream: &mut (impl tokio::io::AsyncRead + Unpin),
    ) -> std::io::Result<()> {
        use tokio::io::AsyncReadExt;

        tokio::time::timeout(Duration::from_secs(5), async {
            let mut suffix = [0_u8; 4];
            for _ in 0..RAW_FIXTURE_MAX_REQUEST_HEADERS {
                suffix.rotate_left(1);
                suffix[3] = stream.read_u8().await?;
                if suffix == *b"\r\n\r\n" {
                    return Ok(());
                }
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "raw SSE fixture request headers exceed 16 KiB",
            ))
        })
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "raw SSE fixture request header deadline",
            )
        })?
    }

    #[tokio::test]
    async fn raw_sse_fixture_request_headers_handle_fragments_without_overreading() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut writer, mut reader) = tokio::io::duplex(8);
        let send = tokio::spawn(async move {
            let mut request = b"GET / HTTP/1.1\r\nHost: fixture\r\nX-Pad: ".to_vec();
            request.extend(vec![b'x'; 4096]);
            request.extend_from_slice(b"\r\n\r\nBODY");
            for fragment in request.chunks(7) {
                writer.write_all(fragment).await.unwrap();
            }
        });
        read_fixture_request_headers(&mut reader).await.unwrap();
        let mut trailing = [0; 4];
        reader.read_exact(&mut trailing).await.unwrap();
        assert_eq!(
            &trailing, b"BODY",
            "header reader must stop at the delimiter"
        );
        send.await.unwrap();
    }

    #[tokio::test]
    async fn raw_sse_fixture_request_headers_enforce_size_and_eof_bounds() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut exact = vec![b'x'; RAW_FIXTURE_MAX_REQUEST_HEADERS - 4];
        exact.extend_from_slice(b"\r\n\r\n");
        let (mut writer, mut reader) = tokio::io::duplex(exact.len());
        writer.write_all(&exact).await.unwrap();
        drop(writer);
        read_fixture_request_headers(&mut reader).await.unwrap();

        for (request, expected_kind) in [
            (
                b"GET / HTTP/1.1\r\nHost: fixture\r\n".to_vec(),
                std::io::ErrorKind::UnexpectedEof,
            ),
            (
                vec![b'x'; RAW_FIXTURE_MAX_REQUEST_HEADERS + 1],
                std::io::ErrorKind::InvalidData,
            ),
        ] {
            let (mut writer, mut reader) = tokio::io::duplex(request.len());
            writer.write_all(&request).await.unwrap();
            drop(writer);
            let error = read_fixture_request_headers(&mut reader).await.unwrap_err();
            assert_eq!(error.kind(), expected_kind);
            if expected_kind == std::io::ErrorKind::InvalidData {
                assert_eq!(reader.read_u8().await.unwrap(), b'x');
            }
        }
    }

    async fn spawn_broken_stream_server() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                read_fixture_request_headers(&mut stream)
                    .await
                    .expect("raw SSE fixture request headers");
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                    )
                    .await
                    .ok();
                stream.write_all(b"5\r\ndata: hello\n\n\r\n").await.ok();
                stream.flush().await.ok();
                // Drop the connection abruptly — client gets a broken stream on next read
            }
        });
        addr
    }

    async fn spawn_success_stream_fixture(
        chunks: Vec<axum::body::Bytes>,
    ) -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<std::io::Result<()>>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let finished = Arc::new(tokio::sync::Notify::new());
        let requested = finished.clone();
        // Consume the request and let HTTP frame the finite response. Closing
        // a raw socket with unread request bytes can reset a valid response.
        let router = axum::Router::new().route(
            "/",
            axum::routing::get(move |request_body: axum::body::Bytes| {
                let chunks = chunks.clone();
                let requested = requested.clone();
                async move {
                    assert!(
                        request_body.is_empty(),
                        "stream fixture expects a bodyless GET"
                    );
                    requested.notify_one();
                    axum::http::Response::builder()
                        .header(axum::http::header::CONTENT_TYPE, "text/event-stream")
                        .header(axum::http::header::CONNECTION, "close")
                        .body(Body::from_stream(futures::stream::iter(
                            chunks.into_iter().map(Ok::<_, std::convert::Infallible>),
                        )))
                        .unwrap()
                }
            }),
        );
        let task = tokio::spawn(async move {
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                axum::serve(listener, router)
                    .with_graceful_shutdown(async move { finished.notified().await })
                    .into_future(),
            )
            .await
            .map_err(|_| std::io::Error::other("stream fixture shutdown timed out"))?
        });
        (addr, task)
    }

    async fn spawn_stream_server(body: &'static [u8]) -> std::net::SocketAddr {
        spawn_success_stream_fixture(vec![axum::body::Bytes::from_static(body)])
            .await
            .0
    }

    #[tokio::test]
    async fn success_stream_fixture_preserves_fragments_and_finishes() {
        let expected = "data: a fragmented response 🌍\n\n".repeat(128);
        let chunks = expected
            .as_bytes()
            .chunks(7)
            .map(axum::body::Bytes::copy_from_slice)
            .collect();
        let (addr, server) = spawn_success_stream_fixture(chunks).await;
        let body = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            reqwest::Client::new()
                .get(format!("http://{addr}"))
                .header("x-fixture-request", "r".repeat(4096))
                .send()
                .await
                .expect("fixture response")
                .bytes()
                .await
                .expect("complete fixture body")
        })
        .await
        .expect("fixture body deadline");
        assert_eq!(body.as_ref(), expected.as_bytes());
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("fixture shutdown deadline")
            .expect("fixture task must not panic")
            .expect("fixture transport must complete");
    }

    async fn spawn_stream_then_broken_server(body: &'static [u8]) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                read_fixture_request_headers(&mut stream)
                    .await
                    .expect("raw SSE fixture request headers");
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                    )
                    .await
                    .ok();
                let header = format!("{:x}\r\n", body.len());
                stream.write_all(header.as_bytes()).await.ok();
                stream.write_all(body).await.ok();
                stream.write_all(b"\r\nzz\r\nbroken\r\n").await.ok();
                stream.flush().await.ok();
            }
        });
        addr
    }

    #[tokio::test]
    async fn test_transparent_stream_body_captures_upstream_error() {
        let addr = spawn_broken_stream_server().await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let error_store: Arc<StdMutex<ErrorStore>> = Arc::new(StdMutex::new(ErrorStore::new()));
        let client = reqwest::Client::new();
        let response = client.get(format!("http://{addr}")).send().await.unwrap();
        let trace_id = Uuid::new_v4();

        let body = transparent_stream_body(
            response,
            None,
            Some(error_store.clone()),
            trace_id,
            "test-provider",
            &None,
            Duration::from_secs(30),
        );

        let mut stream = body.into_data_stream();
        while let Some(_item) = stream.next().await {}

        let guard = error_store.lock().unwrap();
        assert!(
            !guard.is_empty(),
            "ErrorStore should capture transparent stream upstream error"
        );
        let errors = guard.all(0, 10);
        assert_eq!(errors[0].category, ErrorCategory::UpstreamError);
        assert_eq!(
            errors[0].metadata.as_ref().unwrap()["trace_id"],
            json!(trace_id),
            "transport errors without usage diagnostics retain the request UUID"
        );
        assert!(
            errors[0].message.contains("test-provider"),
            "Error message should contain provider name: {}",
            errors[0].message
        );
        assert!(
            errors[0]
                .message
                .to_ascii_lowercase()
                .contains("transparent stream read failed"),
            "Error should mention transparent stream: {}",
            errors[0].message
        );
    }

    #[tokio::test]
    async fn transparent_stream_without_diagnostics_keeps_native_error_transparent() {
        static ERROR: &[u8] =
            b"event: error\ndata: {\"error\":{\"message\":\"private-upstream-marker\"}}\n\n";
        let addr = spawn_stream_server(ERROR).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let error_store = Arc::new(StdMutex::new(ErrorStore::new()));
        let bytes = axum::body::to_bytes(
            transparent_stream_body(
                upstream,
                None,
                Some(error_store.clone()),
                Uuid::nil(),
                "transparent-provider",
                &None,
                Duration::from_secs(30),
            ),
            4096,
        )
        .await
        .unwrap();

        assert_eq!(bytes.as_ref(), ERROR);
        assert!(error_store.lock().unwrap().is_empty());
    }

    fn transparent_stream_monitor() -> TransparentStreamMonitor {
        TransparentStreamMonitor {
            format: ProviderFormat::OpenAI,
            accumulator: NativeStreamMonitor::default(),
            max_incomplete_event_bytes: 4096,
            native_terminal_closes_source: false,
            diagnostics: NativeStreamDiagnosticContext {
                provider_model: "bypass-model".into(),
                route_model: "canonical-alias".into(),
                session_id: "bypass-session".into(),
                started_at: std::time::Instant::now(),
                bytes_received: 0,
            },
        }
    }

    #[tokio::test]
    async fn transparent_bypass_preserves_raw_usage_bytes() {
        static BODY: &[u8] = b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":7,\"total_tokens\":18}}\n\ndata: [DONE]\n\n";
        let addr = spawn_stream_server(BODY).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let body = transparent_stream_body_with_diagnostics(
            upstream,
            None,
            None,
            Uuid::new_v4(),
            "bypass-provider",
            &None,
            Duration::from_secs(30),
            Some(transparent_stream_monitor()),
        );
        assert_eq!(
            axum::body::to_bytes(body, 4096).await.unwrap().as_ref(),
            BODY
        );
    }

    #[tokio::test]
    async fn transparent_bypass_error_and_cancellation_keep_distinct_outcomes() {
        static BODY: &[u8] = b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n";
        let error_addr = spawn_stream_then_broken_server(BODY).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{error_addr}"))
            .send()
            .await
            .unwrap();
        let errors = Arc::new(StdMutex::new(ErrorStore::new()));
        let request_id = Uuid::new_v4();
        let body = transparent_stream_body_with_diagnostics(
            upstream,
            None,
            Some(errors.clone()),
            request_id,
            "bypass-provider",
            &None,
            Duration::from_secs(30),
            Some(transparent_stream_monitor()),
        );
        let mut stream = body.into_data_stream();
        let mut failed = false;
        while let Some(chunk) = stream.next().await {
            failed |= chunk.is_err();
        }
        assert!(failed);
        assert_eq!(errors.lock().unwrap().len(), 1);
        let cancel_addr = spawn_stream_server(BODY).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{cancel_addr}"))
            .send()
            .await
            .unwrap();
        let errors = Arc::new(StdMutex::new(ErrorStore::new()));
        let body = transparent_stream_body_with_diagnostics(
            upstream,
            None,
            Some(errors.clone()),
            Uuid::new_v4(),
            "bypass-provider",
            &None,
            Duration::from_secs(30),
            Some(transparent_stream_monitor()),
        );
        let mut stream = body.into_data_stream();
        assert!(stream.next().await.is_some());
        drop(stream);
        tokio::task::yield_now().await;
        assert!(errors.lock().unwrap().is_empty());
    }

    const ADMISSION_PREWARM: &[u8] = b"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp-admission-prewarm\",\"status\":\"in_progress\",\"output\":[]}}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-admission-prewarm\",\"status\":\"completed\",\"output\":[],\"vendor\":\"preserved\"}}\n\n";

    async fn collect_admission_provider_stream(
        format: ProviderFormat,
        body: &'static [u8],
        split: Option<usize>,
        dlp_notice: Option<&str>,
    ) -> Vec<u8> {
        let (prefix, suffix) = match split {
            Some(index) => (Some(body[..index].to_vec()), &body[index..]),
            None => (None, body),
        };
        let addr = spawn_stream_server(suffix).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
        config.audit.enabled = false;
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "admission-notice-provider".into(),
            endpoint: format!("http://{addr}"),
            api_key: String::new(),
            auth: None,
            format: format.clone(),
            priority: 1,
            model: "admission-notice-model".into(),
            chatgpt_subscription: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
        };
        let errors = Arc::new(StdMutex::new(ErrorStore::new()));
        let context = StreamingProviderResponse {
            allocation_view: None,
            parser_format: format,
            behavioral_detector: None,
            leakage: None,
            upstream,
            prefix_bytes: prefix,
            entry: &entry,
            config: &config,
            request_body: None,
            dlp_notice: dlp_notice.map(str::to_owned),
            route_canonical: None,
            session_id: "admission-notice-session".into(),
            trace_id: Uuid::new_v4(),
            error_store: Some(errors.clone()),
            audit_store: Arc::new(InMemoryAuditStore::new(10)),
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            provider_credentials: None,
            logging_snapshot: None,
            capacity_kill_switch: None,
            session_denial_tracker: None,
            session_is_explicit: true,
            judge_client_root: None,
            client_identity: None,
            enforcement_mode: None,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };
        let output = tokio::time::timeout(
            Duration::from_secs(2),
            axum::body::to_bytes(provider_streaming_body(context), 1024 * 1024),
        )
        .await
        .expect("bounded admission stream")
        .unwrap()
        .to_vec();
        assert!(errors.lock().unwrap().is_empty());
        output
    }

    fn assert_admission_prewarm_lifecycle(mut output: Vec<u8>, text: &str) {
        let events = drain_complete_sse_events(&mut output)
            .iter()
            .map(|frame| serde_json::from_str::<Value>(&parse_sse(frame).unwrap().data).unwrap())
            .collect::<Vec<_>>();
        assert!(output.is_empty());
        assert_eq!(
            events
                .iter()
                .map(|event| event["type"].as_str().unwrap())
                .collect::<Vec<_>>(),
            vec![
                "response.created",
                "response.output_item.added",
                "response.content_part.added",
                "response.output_text.delta",
                "response.output_text.done",
                "response.content_part.done",
                "response.output_item.done",
                "response.completed",
            ]
        );
        assert_eq!(events[0]["response"]["output"], json!([]));
        let notice = &events[6]["item"];
        let id = notice["id"].as_str().unwrap();
        assert!(id.starts_with("msg_mw_notice_"));
        assert_ne!(id, "mw_notice");
        assert_eq!(notice["type"], "message");
        assert_eq!(notice["role"], "assistant");
        assert_eq!(notice["status"], "completed");
        assert_eq!(
            notice["content"],
            json!([{"type":"output_text","text":text,"annotations":[]}])
        );
        assert_eq!(events[1]["item"]["id"], id);
        assert_eq!(events[1]["item"]["status"], "in_progress");
        assert_eq!(events[1]["item"]["content"], json!([]));
        for event in &events[1..7] {
            assert_eq!(event["output_index"], 0);
        }
        for event in &events[2..6] {
            assert_eq!(event["item_id"], id);
            assert_eq!(event["content_index"], 0);
        }
        assert_eq!(events[2]["part"]["text"], "");
        assert_eq!(events[3]["delta"], text);
        assert_eq!(events[4]["text"], text);
        assert_eq!(events[5]["part"], notice["content"][0]);
        assert_eq!(events[7]["response"]["id"], "resp-admission-prewarm");
        assert_eq!(events[7]["response"]["status"], "completed");
        assert_eq!(events[7]["response"]["vendor"], "preserved");
        assert_eq!(events[7]["response"]["output"], json!([notice]));
    }

    const ADMISSION_DLP: &str = "[ModelWarden] inert DLP admission notice";

    #[tokio::test]
    async fn responses_admission_notice_empty_prewarm_complete_lifecycle() {
        let output = collect_admission_provider_stream(
            ProviderFormat::OpenAIResponses,
            ADMISSION_PREWARM,
            None,
            Some(ADMISSION_DLP),
        )
        .await;
        assert_admission_prewarm_lifecycle(output, ADMISSION_DLP);
    }

    #[tokio::test]
    async fn responses_admission_without_dlp_notice_keeps_empty_output() {
        let mut output = collect_admission_provider_stream(
            ProviderFormat::OpenAIResponses,
            ADMISSION_PREWARM,
            None,
            None,
        )
        .await;
        let events = drain_complete_sse_events(&mut output)
            .iter()
            .map(|frame| serde_json::from_str::<Value>(&parse_sse(frame).unwrap().data).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            events
                .iter()
                .map(|event| event["type"].as_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["response.created", "response.completed"]
        );
        assert_eq!(events[1]["response"]["output"], json!([]));
    }

    #[tokio::test]
    async fn responses_admission_notice_chunked_prewarm_complete_lifecycle() {
        // Prefix replay is a separate parser chunk even if the socket
        // coalesces its writes. Split inside a frame, not at an SSE boundary.
        let split = ADMISSION_PREWARM.len() / 2;
        let output = collect_admission_provider_stream(
            ProviderFormat::OpenAIResponses,
            ADMISSION_PREWARM,
            Some(split),
            Some(ADMISSION_DLP),
        )
        .await;
        assert_admission_prewarm_lifecycle(output, ADMISSION_DLP);
    }

    #[tokio::test]
    async fn responses_admission_notice_carries_only_the_dlp_text() {
        let output = collect_admission_provider_stream(
            ProviderFormat::OpenAIResponses,
            ADMISSION_PREWARM,
            None,
            Some(ADMISSION_DLP),
        )
        .await;
        let text = String::from_utf8_lossy(&output).into_owned();
        assert!(text.contains(ADMISSION_DLP));
        assert_admission_prewarm_lifecycle(output, ADMISSION_DLP);
    }

    #[tokio::test]
    async fn responses_admission_notice_nonresponses_keeps_existing_delta() {
        const CHAT: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"unchanged text\"},\"finish_reason\":null}]}\n\n";
        let output = collect_admission_provider_stream(
            ProviderFormat::OpenAI,
            CHAT,
            None,
            Some(ADMISSION_DLP),
        )
        .await;
        let notice = format!(
            "data: {}\n\n",
            json!({"choices":[{
                "index":0,"delta":{"content":ADMISSION_DLP},
                "finish_reason":null
            }]})
        );
        assert_eq!(output, [CHAT, notice.as_bytes()].concat());
    }

    async fn collect_transparent_provider_stream(
        config: ModelWardenConfig,
        status: StatusCode,
        prefix: &'static [u8],
        upstream_body: &'static [u8],
    ) -> Vec<u8> {
        let addr = spawn_stream_server(upstream_body).await;
        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "prefix-provider".into(),
            endpoint: format!("http://{addr}"),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "prefix-model".into(),
            chatgpt_subscription: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
        };
        let context = StreamingProviderResponse {
            allocation_view: None,
            parser_format: crate::native_ollama::response_format(&entry),
            behavioral_detector: None,
            leakage: None,
            upstream,
            prefix_bytes: Some(prefix.to_vec()),
            entry: &entry,
            config: &config,
            request_body: None,
            dlp_notice: None,
            route_canonical: None,
            session_id: "prefix-session".into(),
            trace_id: Uuid::new_v4(),
            error_store: None,
            audit_store: Arc::new(InMemoryAuditStore::new(10)),
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status,
            observability_store: None,
            total_blocks: None,
            provider_credentials: None,
            logging_snapshot: None,
            capacity_kill_switch: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            enforcement_mode: None,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        axum::body::to_bytes(provider_streaming_body(context), 1024 * 1024)
            .await
            .unwrap()
            .to_vec()
    }

    #[tokio::test]
    async fn transparent_provider_stream_paths_reinject_prefix_exactly_once() {
        static PREFIX: &[u8] = b"data: prefix\n\n";
        static SUFFIX: &[u8] = b"data: suffix\n\n";
        let expected = [PREFIX, SUFFIX].concat();

        let mut disabled_config = ModelWardenConfig::default_valid();
        disabled_config.enabled = false;
        let disabled =
            collect_transparent_provider_stream(disabled_config, StatusCode::OK, PREFIX, SUFFIX)
                .await;
        assert_eq!(disabled, expected, "disabled path must preserve the prefix");

        let non_success = collect_transparent_provider_stream(
            ModelWardenConfig::default_valid(),
            StatusCode::BAD_GATEWAY,
            PREFIX,
            SUFFIX,
        )
        .await;
        assert_eq!(
            non_success, expected,
            "non-success path must preserve the prefix"
        );

        let addr = spawn_stream_server(SUFFIX).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let monitored = transparent_stream_body_with_diagnostics(
            upstream,
            Some(PREFIX.to_vec()),
            None,
            Uuid::new_v4(),
            "prefix-provider",
            &None,
            Duration::from_secs(2),
            Some(transparent_stream_monitor()),
        );
        let monitored = axum::body::to_bytes(monitored, 1024 * 1024).await.unwrap();
        assert_eq!(
            monitored.as_ref(),
            expected.as_slice(),
            "diagnostic path must preserve the prefix"
        );
    }

    // ── Bridged SSE terminal-event tests ──

    /// Spawn a mock upstream that sends SSE data then keeps the connection open
    /// indefinitely (never sends EOF). Uses chunked transfer encoding without
    /// the terminating `0\r\n\r\n` chunk so the client never sees EOF.
    /// Returns the socket address.
    async fn spawn_open_stream_server(body: Vec<u8>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                read_fixture_request_headers(&mut stream)
                    .await
                    .expect("raw SSE fixture request headers");
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                    )
                    .await
                    .ok();
                let chunk_header = format!("{:x}\r\n", body.len());
                stream.write_all(chunk_header.as_bytes()).await.ok();
                stream.write_all(&body).await.ok();
                stream.write_all(b"\r\n").await.ok();
                stream.flush().await.ok();
                // Keep the connection open — never send `0\r\n\r\n`.
                tokio::time::sleep(std::time::Duration::from_secs(300)).await;
            }
        });
        addr
    }

    /// Spawn a mock upstream that sends SSE data across multiple chunks with
    /// delays between them, then keeps the connection open.
    async fn spawn_open_multi_chunk_server(
        chunks: Vec<Vec<u8>>,
        delay_ms: u64,
    ) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                read_fixture_request_headers(&mut stream)
                    .await
                    .expect("raw SSE fixture request headers");
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                    )
                    .await
                    .ok();
                for chunk in chunks {
                    let chunk_header = format!("{:x}\r\n", chunk.len());
                    stream.write_all(chunk_header.as_bytes()).await.ok();
                    stream.write_all(&chunk).await.ok();
                    stream.write_all(b"\r\n").await.ok();
                    stream.flush().await.ok();
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                }
                tokio::time::sleep(std::time::Duration::from_secs(300)).await;
            }
        });
        addr
    }

    /// Spawn a mock upstream that sends SSE data then closes the connection
    /// normally (sends EOF via Content-Length).
    async fn spawn_eof_stream_server(body: Vec<u8>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                read_fixture_request_headers(&mut stream)
                    .await
                    .expect("raw SSE fixture request headers");
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                stream.write_all(header.as_bytes()).await.ok();
                stream.write_all(&body).await.ok();
                stream.flush().await.ok();
                // Drop the stream to send EOF.
            }
        });
        addr
    }

    /// Spawn a mock upstream that sends data then an HTTP-level read error
    /// (broken chunked encoding).
    async fn spawn_error_stream_server(body: Vec<u8>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                read_fixture_request_headers(&mut stream)
                    .await
                    .expect("raw SSE fixture request headers");
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                    )
                    .await
                    .ok();
                let chunk_header = format!("{:x}\r\n", body.len());
                stream.write_all(chunk_header.as_bytes()).await.ok();
                stream.write_all(&body).await.ok();
                stream.write_all(b"\r\nzz\r\nbroken\r\n").await.ok();
                stream.flush().await.ok();
            }
        });
        addr
    }

    /// Build a minimal config with a short buffered_body_timeout_secs for
    /// testing.
    fn short_timeout_config() -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = false;
        config.upstream_timeouts.buffered_body_timeout_secs = 3;
        config
    }

    /// Build a ProviderResponseContext suitable for bridged response tests.
    fn make_bridge_context<'a>(
        upstream: reqwest::Response,
        prefix_bytes: Option<Vec<u8>>,
        config: &'a ModelWardenConfig,
        entry: &'a ProviderEntry,
    ) -> ProviderResponseContext<'a> {
        let response = ForwardedResponse {
            status: 200,
            headers: axum::http::HeaderMap::new(),
            body: ForwardedBody::Stream(upstream),
            prefix_bytes,
        };
        let pipeline = crate::pipeline::template::template_for_test(config, Default::default());
        let wrapper: Arc<dyn WrapperClient + Send + Sync> = Arc::new(LoopbackWrapper::with_config(
            WrapperConfig::for_workspace(""),
        ));
        ProviderResponseContext {
            allocation_view: None,
            parser_format: crate::native_ollama::response_format(entry),
            behavioral_detector: None,
            leakage: None,
            response,
            entry,
            config,
            request_body: None,
            dlp_notice: None,
            route_canonical: None,
            session_id: "test-bridge".to_string(),
            trace_id: Uuid::nil(),
            pipeline,
            wrapper,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            audit_store: Arc::new(InMemoryAuditStore::new(100)),
            observability_store: None,
            error_store: None,
            total_blocks: None,
            provider_credentials: None,
            logging_snapshot: None,
            capacity_kill_switch: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            enforcement_mode: None,
        }
    }

    fn make_bridge_context_with_error_store<'a>(
        upstream: reqwest::Response,
        prefix_bytes: Option<Vec<u8>>,
        config: &'a ModelWardenConfig,
        entry: &'a ProviderEntry,
        error_store: Arc<StdMutex<ErrorStore>>,
    ) -> ProviderResponseContext<'a> {
        let mut context = make_bridge_context(upstream, prefix_bytes, config, entry);
        context.error_store = Some(error_store);
        context
    }

    fn make_bridge_entry(addr: &str) -> ProviderEntry {
        ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "test-bridge-provider".into(),
            endpoint: format!("http://{addr}"),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAIResponses,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
        }
    }

    #[tokio::test]
    async fn bridged_stream_stops_at_terminal_event_without_waiting_for_eof() {
        let sse = b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-1\",\"object\":\"response\",\"status\":\"completed\",\"output\":[]}}\n\n"
            .to_vec();
        let addr = spawn_open_stream_server(sse).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let config = short_timeout_config();
        let entry = make_bridge_entry(&addr.to_string());
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            false,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::OK,
            "bridged stream with terminal event should succeed without waiting for EOF"
        );
    }

    #[tokio::test]
    async fn bridged_stream_stops_at_response_done_data_type() {
        let sse = b"data: {\"type\":\"response.done\",\"response\":{\"id\":\"resp-2\",\"object\":\"response\",\"status\":\"completed\",\"output\":[]}}\n\n"
            .to_vec();
        let addr = spawn_open_stream_server(sse).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let config = short_timeout_config();
        let entry = make_bridge_entry(&addr.to_string());
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            false,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bridged_stream_stops_at_messages_message_stop_event() {
        let sse = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg-1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-3\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":0}}}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi\"}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":2}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
            .to_vec();
        let addr = spawn_open_stream_server(sse).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let mut config = short_timeout_config();
        config.enabled = false;
        let mut entry = make_bridge_entry(&addr.to_string());
        entry.format = ProviderFormat::Anthropic;
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Messages,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "claude-3",
            false,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bridged_stream_stops_at_chat_done_marker() {
        let sse = b"data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"gpt\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hi\"},\"finish_reason\":null}]}\n\ndata: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"gpt\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
            .to_vec();
        let addr = spawn_open_stream_server(sse).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let mut config = short_timeout_config();
        config.enabled = false;
        let mut entry = make_bridge_entry(&addr.to_string());
        entry.format = ProviderFormat::OpenAI;
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            crate::protocol_bridge::WireProtocol::Responses,
            "gpt",
            false,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bridged_stream_stops_when_terminal_in_prefix_bytes() {
        let prefix = b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-3\",\"object\":\"response\",\"status\":\"completed\",\"output\":[]}}\n\n"
            .to_vec();
        // Send non-terminal data after prefix to keep the stream open.
        let extra =
            b"data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp-extra\"}}\n\n"
                .to_vec();
        let addr = spawn_open_stream_server(extra).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let config = short_timeout_config();
        let entry = make_bridge_entry(&addr.to_string());
        let context = make_bridge_context(upstream, Some(prefix), &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            false,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bridged_stream_done_inside_json_string_does_not_terminate() {
        // The string "[DONE]" appears inside a JSON value, not as a standalone
        // data line. The stream should NOT terminate early and should hit the
        // timeout since the connection stays open.
        let sse = b"data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"gpt\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"the text [DONE] is here\"},\"finish_reason\":null}]}\n\n"
            .to_vec();
        let addr = spawn_open_stream_server(sse).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let mut config = short_timeout_config();
        config.enabled = false;
        config.upstream_timeouts.buffered_body_timeout_secs = 2;
        let mut entry = make_bridge_entry(&addr.to_string());
        entry.format = ProviderFormat::OpenAI;
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            crate::protocol_bridge::WireProtocol::Responses,
            "gpt",
            false,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "embedded [DONE] inside JSON string should not terminate; should hit timeout"
        );
    }

    #[tokio::test]
    async fn bridged_stream_partial_terminal_frame_does_not_terminate() {
        // Send a partial (incomplete) SSE event — no double-newline delimiter.
        // The stream should NOT terminate early and should hit the timeout.
        let sse = b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-4\",\"object\":\"response\",\"stat"
            .to_vec();
        let addr = spawn_open_stream_server(sse).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let mut config = short_timeout_config();
        config.upstream_timeouts.buffered_body_timeout_secs = 2;
        let entry = make_bridge_entry(&addr.to_string());
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            false,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "partial/incomplete terminal frame should not terminate; should hit timeout"
        );
    }

    #[tokio::test]
    async fn bridged_stream_no_terminal_reaches_absolute_timeout() {
        let sse = b"data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"gpt\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hi\"},\"finish_reason\":null}]}\n\n"
            .to_vec();
        let addr = spawn_open_stream_server(sse).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let mut config = short_timeout_config();
        config.enabled = false;
        config.upstream_timeouts.buffered_body_timeout_secs = 2;
        let mut entry = make_bridge_entry(&addr.to_string());
        entry.format = ProviderFormat::OpenAI;
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            crate::protocol_bridge::WireProtocol::Responses,
            "gpt",
            false,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "no terminal event + open stream should hit absolute timeout"
        );
        let body_bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body_text = String::from_utf8_lossy(&body_bytes);
        assert!(
            body_text.contains("timeout"),
            "timeout response should mention timeout: {}",
            body_text
        );
    }

    #[tokio::test]
    async fn bridged_stream_eof_without_terminal_preserves_prior_behavior() {
        // Stream ends normally (EOF) without a terminal event — the collected
        // bytes should be passed through for collapse, preserving prior behavior.
        let sse = b"data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"gpt\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hi\"},\"finish_reason\":\"stop\"}]}\n\n"
            .to_vec();
        let addr = spawn_eof_stream_server(sse).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let mut config = short_timeout_config();
        config.enabled = false;
        let mut entry = make_bridge_entry(&addr.to_string());
        entry.format = ProviderFormat::OpenAI;
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            crate::protocol_bridge::WireProtocol::Responses,
            "gpt",
            false,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::OK,
            "EOF without terminal should still produce a response via collapse"
        );
    }

    #[tokio::test]
    async fn bridged_stream_upstream_read_error_fails() {
        let sse = b"data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"gpt\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hi\"},\"finish_reason\":null}]}\n\n"
            .to_vec();
        let addr = spawn_error_stream_server(sse).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let mut config = short_timeout_config();
        config.enabled = false;
        let mut entry = make_bridge_entry(&addr.to_string());
        entry.format = ProviderFormat::OpenAI;
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            crate::protocol_bridge::WireProtocol::Responses,
            "gpt",
            false,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream read error should produce 503"
        );
        let body_bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body_text = String::from_utf8_lossy(&body_bytes);
        assert!(
            body_text.contains("stream read failed"),
            "error response should mention stream read failed: {}",
            body_text
        );
    }

    #[tokio::test]
    async fn bridged_stream_ignores_data_after_terminal_in_same_chunk() {
        // Terminal event followed by extra data in the same chunk.
        let sse = b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-5\",\"object\":\"response\",\"status\":\"completed\",\"output\":[]}}\n\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp-6\"}}\n\n"
            .to_vec();
        let addr = spawn_open_stream_server(sse).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let config = short_timeout_config();
        let entry = make_bridge_entry(&addr.to_string());
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            false,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bridged_stream_ignores_data_after_terminal_in_later_chunk() {
        // Terminal event in first chunk, extra data in a later chunk.
        let chunk1 = b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-7\",\"object\":\"response\",\"status\":\"completed\",\"output\":[]}}\n\n"
            .to_vec();
        let chunk2 =
            b"data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp-8\"}}\n\n".to_vec();
        let addr = spawn_open_multi_chunk_server(vec![chunk1, chunk2], 50).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let config = short_timeout_config();
        let entry = make_bridge_entry(&addr.to_string());
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            false,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bridged_stream_error_detected_in_prefix_chunk_and_eof_suffix() {
        use crate::protocol_bridge::WireProtocol;
        let cases = [
            (
                WireProtocol::Responses,
                "response.failed",
                NativeStreamFailureKind::ResponsesFailed,
            ),
            (
                WireProtocol::ChatCompletions,
                "error",
                NativeStreamFailureKind::ChatError,
            ),
            (
                WireProtocol::Messages,
                "error",
                NativeStreamFailureKind::AnthropicError,
            ),
        ];
        for (protocol, event, expected) in cases {
            for location in ["prefix", "chunk", "eof-suffix"] {
                let frame = format!(
                    "event: {event}\ndata: {{\"type\":\"{event}\",\"error\":{{\"message\":\"PRIVATE_UPSTREAM_PAYLOAD\"}}}}\n\n"
                );
                let frame = frame.into_bytes();
                let (address, prefix) = match location {
                    "prefix" => (
                        spawn_open_stream_server(Vec::new()).await,
                        Some(frame.clone()),
                    ),
                    "chunk" => (spawn_open_stream_server(frame.clone()).await, None),
                    _ => (
                        spawn_eof_stream_server(frame[..frame.len() - 2].to_vec()).await,
                        None,
                    ),
                };
                let upstream = reqwest::Client::new()
                    .get(format!("http://{address}"))
                    .send()
                    .await
                    .unwrap();
                let result = tokio::time::timeout(
                    Duration::from_secs(2),
                    collect_bridged_stream(
                        upstream,
                        prefix,
                        protocol,
                        &protocol.provider_format(),
                        16 * 1024,
                        None,
                    ),
                )
                .await
                .expect("an upstream terminal error must not wait for open-stream EOF");
                match result {
                    BridgedStreamOutcome::InBandError {
                        failure,
                        bytes_received,
                    } => {
                        assert_eq!(failure, expected, "{protocol:?} {location}");
                        assert!(bytes_received > 0);
                    }
                    _ => panic!("{protocol:?} {location}: operational SSE error was not detected"),
                }
            }
        }
    }

    #[tokio::test]
    async fn bridged_stream_error_in_buffered_sse_is_not_a_completion() {
        let frame =
            b"event: error\ndata: {\"type\":\"error\",\"message\":\"PRIVATE_BUFFERED_ERROR\"}\n\n"
                .to_vec();
        let address = spawn_eof_stream_server(Vec::new()).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{address}"))
            .send()
            .await
            .unwrap();
        let mut config = short_timeout_config();
        config.enabled = false;
        let entry = make_bridge_entry(&address.to_string());
        let mut context = make_bridge_context(upstream, None, &config, &entry);
        context.response.body = ForwardedBody::Bytes(frame);
        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "buffered-error-route",
            false,
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["error"]["code"], "bridge_unavailable");
        assert!(
            value["error"]["message"]
                .as_str()
                .unwrap()
                .contains("in-band stream failure")
        );
        assert!(!String::from_utf8_lossy(&bytes).contains("PRIVATE_BUFFERED_ERROR"));
    }

    #[test]
    fn bridged_stream_error_after_successful_terminal_is_ignored() {
        use crate::protocol_bridge::WireProtocol;
        let success = "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[]}}\n\n";
        let error =
            "event: error\ndata: {\"type\":\"error\",\"message\":\"PRIVATE_LATE_ERROR\"}\n\n";
        assert_eq!(
            stream_failure::first_failure(
                format!("{success}{error}").as_bytes(),
                WireProtocol::Responses,
                &ProviderFormat::OpenAIResponses,
            ),
            None
        );
        assert_eq!(
            stream_failure::first_failure(
                format!("{error}{success}").as_bytes(),
                WireProtocol::Responses,
                &ProviderFormat::OpenAIResponses,
            ),
            Some(NativeStreamFailureKind::ResponsesError)
        );
    }

    #[tokio::test]
    async fn bridged_stream_error_respects_selected_mcp_parser() {
        let frame = b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32601,\"message\":\"MCP_TOOL_PAYLOAD\"}}\n\n".to_vec();
        for parser in [ProviderFormat::Mcp, ProviderFormat::OpenAI] {
            let address = spawn_eof_stream_server(frame.clone()).await;
            let upstream = reqwest::Client::new()
                .get(format!("http://{address}"))
                .send()
                .await
                .unwrap();
            let outcome = collect_bridged_stream(
                upstream,
                None,
                crate::protocol_bridge::WireProtocol::ChatCompletions,
                &parser,
                16 * 1024,
                None,
            )
            .await;
            match (parser, outcome) {
                (ProviderFormat::Mcp, BridgedStreamOutcome::Completed { body, .. }) => {
                    assert_eq!(body, frame)
                }
                (
                    ProviderFormat::OpenAI,
                    BridgedStreamOutcome::InBandError {
                        failure: NativeStreamFailureKind::ChatError,
                        ..
                    },
                ) => {}
                _ => panic!("the selected parser must own native error-envelope interpretation"),
            }
        }
    }

    #[tokio::test]
    async fn bridged_stream_body_cap_fails_before_append() {
        // Use a small injected limit so the boundary behavior is deterministic
        // without transferring and parsing a 50 MiB debug-test fixture. The
        // production call supplies MAX_BRIDGED_STREAM_BYTES.
        let body = vec![b'x'; 1025];
        let addr = spawn_open_stream_server(body).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            collect_bridged_stream(
                upstream,
                None,
                crate::protocol_bridge::WireProtocol::ChatCompletions,
                &ProviderFormat::OpenAI,
                1024,
                None,
            ),
        )
        .await
        .expect("cap check should complete before timeout");

        let BridgedStreamOutcome::CapExceeded(message) = outcome else {
            panic!("stream exceeding cap should return CapExceeded");
        };
        assert!(
            message.contains("1024"),
            "cap error should identify the enforced limit: {message}"
        );
        assert_eq!(
            MAX_BRIDGED_STREAM_BYTES,
            50 * 1024 * 1024,
            "production bridge cap must remain 50 MiB"
        );
    }

    #[tokio::test]
    async fn bridged_stream_absolute_timeout_not_reset_per_chunk() {
        // Nonterminal heartbeat frames arrive every 500ms — more frequently
        // than the 3s timeout. The current per-chunk timeout resets on each
        // chunk, so the stream never times out. An absolute timeout should
        // fire after 3s total regardless of how fast chunks arrive.
        let heartbeat = b"data: {\"id\":\"hb\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"gpt\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\".\"},\"finish_reason\":null}]}\n\n"
            .to_vec();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                read_fixture_request_headers(&mut stream)
                    .await
                    .expect("raw SSE fixture request headers");
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                    )
                    .await
                    .ok();
                // Send heartbeat frames every 500ms for up to 10s.
                for _ in 0..20 {
                    let chunk_header = format!("{:x}\r\n", heartbeat.len());
                    stream.write_all(chunk_header.as_bytes()).await.ok();
                    stream.write_all(&heartbeat).await.ok();
                    stream.write_all(b"\r\n").await.ok();
                    stream.flush().await.ok();
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let mut config = short_timeout_config();
        config.enabled = false;
        config.upstream_timeouts.buffered_body_timeout_secs = 3;
        let mut entry = make_bridge_entry(&addr.to_string());
        entry.format = ProviderFormat::OpenAI;
        let context = make_bridge_context(upstream, None, &config, &entry);

        let start = std::time::Instant::now();
        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            crate::protocol_bridge::WireProtocol::Responses,
            "gpt",
            false,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "frequent heartbeats should still hit absolute timeout"
        );
        let body_bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body_text = String::from_utf8_lossy(&body_bytes);
        assert!(
            body_text.contains("timeout"),
            "should mention timeout: {}",
            body_text
        );
        assert!(
            start.elapsed().as_secs() < 10,
            "should time out near 3s, not wait for all heartbeats; took {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn bridged_stream_oversized_prefix_returns_cap_error() {
        // Prefix >50 MiB with no/streamed chunks should return a cap error
        // before any parsing or append.
        let prefix = vec![b'x'; 50 * 1024 * 1024 + 1];
        let addr = spawn_eof_stream_server(b"".to_vec()).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let mut config = short_timeout_config();
        config.enabled = false;
        config.upstream_timeouts.buffered_body_timeout_secs = 600;
        let mut entry = make_bridge_entry(&addr.to_string());
        entry.format = ProviderFormat::OpenAI;
        let error_store: Arc<StdMutex<ErrorStore>> = Arc::new(StdMutex::new(ErrorStore::new()));
        let context = make_bridge_context_with_error_store(
            upstream,
            Some(prefix),
            &config,
            &entry,
            error_store.clone(),
        );

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            crate::protocol_bridge::WireProtocol::Responses,
            "gpt",
            false,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "oversized prefix should fail with 503 cap error"
        );
        let body_bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body_text = String::from_utf8_lossy(&body_bytes);
        assert!(
            body_text.contains("exceeds") || body_text.contains("limit"),
            "cap error should mention exceeds/limit: {}",
            body_text
        );
        let guard = error_store.lock().unwrap();
        let count = guard.len();
        assert_eq!(
            count, 1,
            "cap overflow should produce exactly 1 error-store report, got {count}"
        );
    }

    #[tokio::test]
    async fn bridged_stream_terminal_split_across_chunks() {
        // Terminal event split across two chunks: first chunk has partial
        // event data, second chunk completes it with the closing `\n\n`.
        let part1 = b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-split\",\"object\":\"response\",\"status\":\"completed\",\"output\":[]}}\n"
            .to_vec();
        let part2 = b"\n".to_vec();
        let addr = spawn_open_multi_chunk_server(vec![part1, part2], 50).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let config = short_timeout_config();
        let entry = make_bridge_entry(&addr.to_string());
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            false,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::OK,
            "terminal split across chunks should still be detected"
        );
    }

    #[tokio::test]
    async fn bridged_stream_escaped_json_type_still_terminates() {
        // JSON with escaped dot: `response\u002ecompleted` should parse to
        // `response.completed` and be detected as terminal via parsed `type`.
        let sse = b"data: {\"type\":\"response\\u002ecompleted\",\"response\":{\"id\":\"resp-esc\",\"object\":\"response\",\"status\":\"completed\",\"output\":[]}}\n\n"
            .to_vec();
        let addr = spawn_open_stream_server(sse).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let config = short_timeout_config();
        let entry = make_bridge_entry(&addr.to_string());
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            false,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::OK,
            "escaped JSON type should be detected as terminal via parsed type"
        );
    }

    #[tokio::test]
    async fn upstream_failure_response_sets_retry_after_and_preserves_body() {
        let response = upstream_failure_response(
            "All providers failed: upstream error".to_string(),
            17,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
        );
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.headers().get(header::RETRY_AFTER).unwrap(),
            "17",
            "Retry-After header must be present with the provided seconds"
        );
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json",
            "Content-Type must be application/json"
        );
        let body_bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body_bytes)
            .expect("body must parse as canonical OpenAI error JSON");
        assert_eq!(
            json["error"]["message"], "All providers failed: upstream error",
            "message must be preserved verbatim in the JSON envelope"
        );
        assert_eq!(json["error"]["type"], "server_error");
        assert_eq!(json["error"]["code"], "provider_unavailable");
    }

    #[tokio::test]
    async fn upstream_failure_response_redacts_urls_on_wire_only_p1() {
        // P1: URL in the error cause is internal detail — wire redacted.
        // Error-store text keeps URLs (store pushes happen at handler sites,
        // independent of wire shaping).
        let response = upstream_failure_response(
            "All providers failed: request failed: error sending request for url (https://api.secret-endpoint.example/v1/chat/completions): connection refused".to_string(),
            17,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
        );
        let body_bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        let msg = json["error"]["message"].as_str().unwrap();
        assert!(
            msg.contains("[redacted-endpoint]"),
            "wire message must redact endpoint URLs, got: {msg}"
        );
        assert!(!msg.contains("api.secret-endpoint.example"), "no host leak");
        assert!(msg.starts_with("All providers failed:"));
    }

    #[tokio::test]
    async fn rate_limit_retry_after_capped_at_120_p4() {
        // P4: unbounded limiter values clamp to RETRY_AFTER_CAP_SECS.
        let response = rate_limit_response(
            RateLimitDecision {
                allowed: false,
                retry_after: Some(std::time::Duration::from_secs(5_000)),
            },
            crate::protocol_bridge::WireProtocol::ChatCompletions,
        );
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response.headers().get(header::RETRY_AFTER).unwrap(),
            "120",
            "limiter Retry-After must clamp to the 120s cap"
        );
        let response = rate_limit_response(
            RateLimitDecision {
                allowed: false,
                retry_after: Some(std::time::Duration::from_secs(17)),
            },
            crate::protocol_bridge::WireProtocol::ChatCompletions,
        );
        assert_eq!(
            response.headers().get(header::RETRY_AFTER).unwrap(),
            "17",
            "sub-cap values pass through"
        );
    }

    #[tokio::test]
    async fn time_exclusion_static_30_unaffected_by_cap_p4() {
        // The time-exclusion static "30" path doesn't go through
        // retry_after_seconds — the cap must not disturb it.
        let response = time_exclusion_response(
            "route-x",
            false,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
        );
        assert_eq!(response.headers().get(header::RETRY_AFTER).unwrap(), "30");
    }

    #[tokio::test]
    async fn upstream_failure_response_never_emits_zero_retry_after() {
        let response = upstream_failure_response(
            "No available providers".to_string(),
            0,
            crate::protocol_bridge::WireProtocol::Messages,
        );
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let retry_after = response
            .headers()
            .get(header::RETRY_AFTER)
            .expect("Retry-After header must be present");
        assert_ne!(retry_after, "0", "Retry-After must never be zero");
        assert_eq!(
            retry_after, "1",
            "Retry-After of 0 secs must be clamped to 1"
        );
    }
    #[test]
    fn bridge_error_response_includes_retry_after_header() {
        let response = bridge_error_response(
            "test message".into(),
            crate::protocol_bridge::WireProtocol::ChatCompletions,
        );
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let body = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(axum::body::to_bytes(response.into_body(), 1024))
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"]["message"], "test message");
        assert_eq!(json["error"]["type"], "server_error");
        assert_eq!(json["error"]["code"], "bridge_unavailable");
    }

    #[test]
    fn bridge_error_response_anthropic_client_gets_anthropic_envelope() {
        let response = bridge_error_response(
            "test message".into(),
            crate::protocol_bridge::WireProtocol::Messages,
        );
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(axum::body::to_bytes(response.into_body(), 1024))
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["type"], "error");
        assert_eq!(json["error"]["message"], "test message");
        assert_eq!(json["error"]["type"], "api_error");
    }

    #[test]
    fn rate_limit_response_unchanged_by_bridge_retry() {
        let decision = mw_core::rate_limit::RateLimitDecision {
            allowed: false,
            retry_after: None,
        };
        let response = rate_limit_response(
            decision,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
        );
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let ra = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok());
        assert_ne!(ra, Some("5"));
    }

    #[test]
    fn rate_limit_body_is_protocol_aware_json() {
        let openai = rate_limit_response(
            mw_core::rate_limit::RateLimitDecision {
                allowed: false,
                retry_after: None,
            },
            crate::protocol_bridge::WireProtocol::Responses,
        );
        assert_eq!(
            openai
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json"),
            "rate-limit body must declare application/json explicitly"
        );
        let json: serde_json::Value = serde_json::from_slice(
            &tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(axum::body::to_bytes(openai.into_body(), 1024))
                .unwrap(),
        )
        .expect("body must parse as canonical OpenAI error JSON");
        assert_eq!(json["error"]["message"], "Rate limit exceeded");
        assert_eq!(json["error"]["type"], "rate_limit_exceeded");
        assert_eq!(json["error"]["code"], "rate_limit_exceeded");

        let anthropic = rate_limit_response(
            mw_core::rate_limit::RateLimitDecision {
                allowed: false,
                retry_after: None,
            },
            crate::protocol_bridge::WireProtocol::Messages,
        );
        let json: serde_json::Value = serde_json::from_slice(
            &tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(axum::body::to_bytes(anthropic.into_body(), 1024))
                .unwrap(),
        )
        .expect("body must parse as canonical Anthropic error JSON");
        assert_eq!(json["type"], "error");
        assert_eq!(
            json["error"]["type"], "rate_limit_error",
            "Anthropic 429s use rate_limit_error, never overloaded_error"
        );
        assert_eq!(json["error"]["message"], "Rate limit exceeded");
    }

    #[test]
    fn error_body_builders_emit_exact_key_sets_and_roundtrip_non_ascii() {
        let openai = openai_error_body(
            "méssage ✓ \"quoted\"",
            "server_error",
            "provider_unavailable",
        );
        let json: serde_json::Value =
            serde_json::from_str(&openai).expect("openai body must be valid JSON");
        let obj = json.as_object().expect("openai envelope is an object");
        assert_eq!(obj.len(), 1, "exactly one top-level key: error");
        let inner = obj["error"].as_object().expect("error is an object");
        assert_eq!(inner.len(), 3, "error has exactly message/type/code");
        assert_eq!(inner["message"], "méssage ✓ \"quoted\"");

        let anthropic = anthropic_error_body("méssage ✓ \"quoted\"", "overloaded_error");
        let json: serde_json::Value =
            serde_json::from_str(&anthropic).expect("anthropic body must be valid JSON");
        let obj = json.as_object().expect("anthropic envelope is an object");
        assert_eq!(obj.len(), 2, "exactly two top-level keys: type/error");
        let inner = obj["error"].as_object().expect("error is an object");
        assert_eq!(inner.len(), 2, "error has exactly type/message");
        assert_eq!(inner["message"], "méssage ✓ \"quoted\"");
    }

    fn bridge_routing_config(overrides: Value) -> ModelWardenConfig {
        let mut base = json!({
            "version": "bridge-routing-test",
            "enabled": true,
            "heuristics_only": true,
            "route": {},
            "judge": {"provider_chain": []},
            "audit": {
                "log_dir": "/tmp/modelwarden-bridge-routing-test",
                "retention_days": 7
            }
        });
        let base_obj = base.as_object_mut().expect("base config is object");
        for (key, value) in overrides.as_object().expect("overrides are object") {
            base_obj.insert(key.clone(), value.clone());
        }
        serde_json::from_value(base).expect("test config should deserialize")
    }

    fn bridge_routing_entry() -> ProviderEntry {
        ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "responses-provider".into(),
            endpoint: "http://test.local/v1".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAIResponses,
            priority: 0,
            model: "test-model".into(),
            chatgpt_subscription: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
        }
    }

    async fn bridge_routing_spawn_sse(body: &'static [u8]) -> std::net::SocketAddr {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                read_fixture_request_headers(&mut stream)
                    .await
                    .expect("raw SSE fixture request headers");
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                stream.write_all(header.as_bytes()).await.ok();
                stream.write_all(body).await.ok();
                stream.flush().await.ok();
            }
        });
        addr
    }

    async fn bridge_routing_spawn_status_sse(
        status: u16,
        body: &'static [u8],
    ) -> std::net::SocketAddr {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let status_line = if status == 200 {
            "HTTP/1.1 200 OK".to_string()
        } else {
            format!("HTTP/1.1 {status} Error")
        };
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                read_fixture_request_headers(&mut stream)
                    .await
                    .expect("raw SSE fixture request headers");
                let header = format!(
                    "{status_line}\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                stream.write_all(header.as_bytes()).await.ok();
                stream.write_all(body).await.ok();
                stream.flush().await.ok();
            }
        });
        addr
    }

    fn sse_resp_text_delta(text: &str) -> Vec<u8> {
        format!(
            "event: response.output_text.delta\ndata: {}\n\n",
            json!({"type":"response.output_text.delta","delta":text,"output_index":0,"content_index":0})
        )
        .into_bytes()
    }

    fn sse_resp_completed() -> Vec<u8> {
        format!(
            "event: response.completed\ndata: {}\n\n",
            json!({"type":"response.completed","response":{"status":"completed"}})
        )
        .into_bytes()
    }

    fn sse_resp_done() -> Vec<u8> {
        b"data: [DONE]\n\n".to_vec()
    }

    fn build_bridge_routing_body(parts: &[&[u8]]) -> Vec<u8> {
        let mut buf = Vec::new();
        for p in parts {
            buf.extend_from_slice(p);
        }
        buf
    }

    fn leak_static(data: Vec<u8>) -> &'static [u8] {
        Box::leak(data.into_boxed_slice())
    }

    async fn bridge_routing_make_context<'a>(
        upstream: reqwest::Response,
        entry: &'a ProviderEntry,
        config: &'a ModelWardenConfig,
        request_body: Option<&'a Value>,
    ) -> ProviderResponseContext<'a> {
        let pipeline = crate::pipeline::template::template_for_test(config, Default::default());
        let wrapper: Arc<dyn WrapperClient + Send + Sync> = Arc::new(LoopbackWrapper::with_config(
            WrapperConfig::for_workspace("/tmp"),
        ));
        ProviderResponseContext {
            allocation_view: None,
            parser_format: crate::native_ollama::response_format(entry),
            behavioral_detector: None,
            leakage: None,
            response: ForwardedResponse {
                status: upstream.status().as_u16(),
                headers: upstream.headers().clone(),
                body: ForwardedBody::Stream(upstream),
                prefix_bytes: None,
            },
            entry,
            config,
            request_body,
            dlp_notice: None,
            route_canonical: None,
            session_id: "bridge-routing-session".into(),
            trace_id: Uuid::new_v4(),
            pipeline,
            wrapper,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            audit_store: Arc::new(InMemoryAuditStore::new(100)),
            observability_store: None,
            error_store: None,
            total_blocks: None,
            provider_credentials: None,
            logging_snapshot: None,
            capacity_kill_switch: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            enforcement_mode: None,
        }
    }

    async fn bridge_routing_make_bytes_context<'a>(
        body: Vec<u8>,
        status: u16,
        entry: &'a ProviderEntry,
        config: &'a ModelWardenConfig,
        request_body: Option<&'a Value>,
    ) -> ProviderResponseContext<'a> {
        let pipeline = crate::pipeline::template::template_for_test(config, Default::default());
        let wrapper: Arc<dyn WrapperClient + Send + Sync> = Arc::new(LoopbackWrapper::with_config(
            WrapperConfig::for_workspace("/tmp"),
        ));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        ProviderResponseContext {
            allocation_view: None,
            parser_format: crate::native_ollama::response_format(entry),
            behavioral_detector: None,
            leakage: None,
            response: ForwardedResponse {
                status,
                headers,
                body: ForwardedBody::Bytes(body),
                prefix_bytes: None,
            },
            entry,
            config,
            request_body,
            dlp_notice: None,
            route_canonical: None,
            session_id: "bridge-routing-session".into(),
            trace_id: Uuid::new_v4(),
            pipeline,
            wrapper,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            audit_store: Arc::new(InMemoryAuditStore::new(100)),
            observability_store: None,
            error_store: None,
            total_blocks: None,
            provider_credentials: None,
            logging_snapshot: None,
            capacity_kill_switch: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            enforcement_mode: None,
        }
    }

    async fn collect_response_body(response: Response) -> Vec<u8> {
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body should collect");
        bytes.to_vec()
    }

    #[tokio::test]
    async fn bridge_routing_streaming_responses_to_chat_returns_sse_content_type() {
        let body = build_bridge_routing_body(&[
            &sse_resp_text_delta("Hello"),
            &sse_resp_completed(),
            &sse_resp_done(),
        ]);
        let addr = bridge_routing_spawn_sse(leak_static(body)).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let config = bridge_routing_config(json!({}));
        let entry = bridge_routing_entry();
        let request_body =
            json!({"model":"test-model","messages":[{"role":"user","content":"hi"}],"stream":true});

        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context =
            bridge_routing_make_context(upstream, &entry, &config, Some(&request_body)).await;

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            true,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/event-stream"),
            "streaming Responses→Chat should have SSE content type"
        );

        let body = collect_response_body(response).await;
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("Hello"),
            "streaming bridge should contain converted text: {text}"
        );
        assert!(
            text.contains("[DONE]"),
            "streaming bridge should contain [DONE]: {text}"
        );
        assert!(
            !text.contains("response.output_text.delta"),
            "streaming bridge should not contain raw Responses frame: {text}"
        );
    }

    #[tokio::test]
    async fn bridge_routing_nonstream_responses_to_chat_stream_returns_buffered_json() {
        let body = build_bridge_routing_body(&[
            &sse_resp_text_delta("Hello"),
            &sse_resp_completed(),
            &sse_resp_done(),
        ]);
        let addr = bridge_routing_spawn_sse(leak_static(body)).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let config = bridge_routing_config(json!({}));
        let entry = bridge_routing_entry();
        let request_body =
            json!({"model":"test-model","messages":[{"role":"user","content":"hi"}]});

        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context =
            bridge_routing_make_context(upstream, &entry, &config, Some(&request_body)).await;

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            false,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json"),
            "non-stream Responses→Chat Stream should have JSON content type"
        );

        let body = collect_response_body(response).await;
        let value: Value = serde_json::from_slice(&body).expect("should be valid JSON");
        assert_eq!(value["object"], "chat.completion");
        assert_eq!(value["choices"][0]["message"]["content"], "Hello");
    }

    #[tokio::test]
    async fn bridge_routing_streaming_non_responses_pair_remains_buffered() {
        let chat_sse = format!(
            "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
            json!({"id":"chatcmpl-1","object":"chat.completion.chunk","model":"test-model","choices":[{"index":0,"delta":{"content":"Hello"},"finish_reason":null}]}),
            json!({"id":"chatcmpl-1","object":"chat.completion.chunk","model":"test-model","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]})
        )
        .into_bytes();
        let addr = bridge_routing_spawn_sse(leak_static(chat_sse)).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let config = bridge_routing_config(json!({}));
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "chat-provider".into(),
            endpoint: "http://test.local/v1".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 0,
            model: "test-model".into(),
            chatgpt_subscription: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
        };
        let request_body =
            json!({"model":"test-model","messages":[{"role":"user","content":"hi"}],"stream":true});

        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context =
            bridge_routing_make_context(upstream, &entry, &config, Some(&request_body)).await;

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            crate::protocol_bridge::WireProtocol::Responses,
            "test-model",
            true,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let ct = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        assert_eq!(
            ct,
            Some("text/event-stream"),
            "Chat→Responses stream=true should have SSE content type (buffered then encoded)"
        );

        let body = collect_response_body(response).await;
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("response.completed"),
            "Chat→Responses stream should contain response.completed (buffered then re-encoded): {text}"
        );
    }

    #[tokio::test]
    async fn bridge_routing_non_success_responses_to_chat_stream_preserves_error_status() {
        let error_body = b"data: {\"type\":\"error\",\"message\":\"upstream failed\"}\n\n".to_vec();
        let addr = bridge_routing_spawn_status_sse(500, leak_static(error_body)).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let config = bridge_routing_config(json!({}));
        let entry = bridge_routing_entry();
        let request_body =
            json!({"model":"test-model","messages":[{"role":"user","content":"hi"}],"stream":true});

        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context =
            bridge_routing_make_context(upstream, &entry, &config, Some(&request_body)).await;

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            true,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "non-success should not enter incremental bridge"
        );
    }

    #[tokio::test]
    async fn bridged_client_validation_is_warning_not_error() {
        let config = bridge_routing_config(json!({}));
        let entry = bridge_routing_entry();
        let error_store = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let mut context = bridge_routing_make_bytes_context(
            br#"{"error":{"message":"invalid request"}}"#.to_vec(),
            400,
            &entry,
            &config,
            None,
        )
        .await;
        context.error_store = Some(error_store.clone());

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            false,
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let store = error_store.lock().unwrap();
        let reports = store.all(0, 10);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].severity, ErrorSeverity::Warning);
        assert_eq!(
            reports[0].fingerprint.as_deref(),
            Some("protocol_bridge:upstream_validation")
        );
        assert!(reports.iter().all(|report| !report.severity.is_error()));
    }

    #[tokio::test]
    async fn bridge_routing_bytes_responses_to_chat_stream_remains_buffered() {
        let body_bytes = serde_json::to_vec(&json!({
            "id": "resp-1",
            "object": "response",
            "status": "completed",
            "output": [{
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "Hello bytes"}]
            }]
        }))
        .unwrap();

        let config = bridge_routing_config(json!({}));
        let entry = bridge_routing_entry();
        let request_body =
            json!({"model":"test-model","messages":[{"role":"user","content":"hi"}],"stream":true});

        let context = bridge_routing_make_bytes_context(
            body_bytes,
            200,
            &entry,
            &config,
            Some(&request_body),
        )
        .await;

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            true,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/event-stream"),
            "Bytes path with stream=true should encode as SSE"
        );

        let body = collect_response_body(response).await;
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("Hello bytes"),
            "Bytes path should contain converted text: {text}"
        );
        assert!(
            !text.contains("\"object\":\"response\""),
            "Bytes path should not contain raw Responses object: {text}"
        );
    }

    #[tokio::test]
    async fn bridge_routing_prefix_bytes_passed_once_not_duplicated() {
        let prefix = sse_resp_text_delta("Prefix");
        let rest = build_bridge_routing_body(&[&sse_resp_completed(), &sse_resp_done()]);
        let full = build_bridge_routing_body(&[&prefix, &rest]);
        let addr = bridge_routing_spawn_sse(leak_static(full)).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let config = bridge_routing_config(json!({}));
        let entry = bridge_routing_entry();
        let request_body =
            json!({"model":"test-model","messages":[{"role":"user","content":"hi"}],"stream":true});

        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();

        let pipeline = crate::pipeline::template::template_for_test(&config, Default::default());
        let wrapper: Arc<dyn WrapperClient + Send + Sync> = Arc::new(LoopbackWrapper::with_config(
            WrapperConfig::for_workspace("/tmp"),
        ));
        let context = ProviderResponseContext {
            allocation_view: None,
            parser_format: crate::native_ollama::response_format(&entry),
            behavioral_detector: None,
            leakage: None,
            response: ForwardedResponse {
                status: 200,
                headers: upstream.headers().clone(),
                body: ForwardedBody::Stream(upstream),
                prefix_bytes: None,
            },
            entry: &entry,
            config: &config,
            request_body: Some(&request_body),
            dlp_notice: None,
            route_canonical: None,
            session_id: "bridge-routing-session".into(),
            trace_id: Uuid::new_v4(),
            pipeline,
            wrapper,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            audit_store: Arc::new(InMemoryAuditStore::new(100)),
            observability_store: None,
            error_store: None,
            total_blocks: None,
            provider_credentials: None,
            logging_snapshot: None,
            capacity_kill_switch: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            enforcement_mode: None,
        };

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            true,
        )
        .await;

        let body = collect_response_body(response).await;
        let text = String::from_utf8_lossy(&body);
        let count = text.matches("Prefix").count();
        assert_eq!(
            count, 1,
            "prefix text should appear exactly once in incremental output, got {count}: {text}"
        );
    }

    #[tokio::test]
    async fn bridge_routing_tiny_buffered_timeout_does_not_kill_incremental_route() {
        let body = build_bridge_routing_body(&[
            &sse_resp_text_delta("Hello"),
            &sse_resp_completed(),
            &sse_resp_done(),
        ]);
        let addr = bridge_routing_spawn_sse(leak_static(body)).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let config = bridge_routing_config(json!({
            "upstream_timeouts": {
                "buffered_body_timeout_secs": 0,
                "stream_idle_timeout_secs": 60,
                "sse_first_event_timeout_secs": 10,
                "provider_health_cooldown_secs": 60
            }
        }));
        let entry = bridge_routing_entry();
        let request_body =
            json!({"model":"test-model","messages":[{"role":"user","content":"hi"}],"stream":true});

        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context =
            bridge_routing_make_context(upstream, &entry, &config, Some(&request_body)).await;

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            true,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/event-stream"),
            "tiny buffered timeout should not kill the eligible incremental route"
        );
        let body = collect_response_body(response).await;
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("Hello"),
            "incremental route should emit text: {text}"
        );
    }

    #[tokio::test]
    async fn bridge_routing_tiny_buffered_timeout_kills_ineligible_buffered_route() {
        let body = build_bridge_routing_body(&[
            &sse_resp_text_delta("Hello"),
            &sse_resp_completed(),
            &sse_resp_done(),
        ]);
        let body_static = leak_static(body);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            if let Ok((mut stream, _)) = listener.accept().await {
                read_fixture_request_headers(&mut stream)
                    .await
                    .expect("raw SSE fixture request headers");
                let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                stream.write_all(header.as_bytes()).await.ok();
                stream.flush().await.ok();
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                let chunk_header = format!("{:x}\r\n", body_static.len());
                stream.write_all(chunk_header.as_bytes()).await.ok();
                stream.write_all(body_static).await.ok();
                stream.write_all(b"\r\n0\r\n\r\n").await.ok();
                stream.flush().await.ok();
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let config = bridge_routing_config(json!({
            "upstream_timeouts": {
                "buffered_body_timeout_secs": 0,
                "stream_idle_timeout_secs": 60,
                "sse_first_event_timeout_secs": 10,
                "provider_health_cooldown_secs": 60
            }
        }));
        let entry = bridge_routing_entry();
        let request_body =
            json!({"model":"test-model","messages":[{"role":"user","content":"hi"}]});

        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let context =
            bridge_routing_make_context(upstream, &entry, &config, Some(&request_body)).await;

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            false,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "tiny buffered timeout should kill the ineligible buffered route"
        );
    }

    #[test]
    fn bridge_routing_should_stream_bridge_predicate_matrix() {
        use crate::protocol_bridge::WireProtocol;
        let cases: Vec<(bool, u16, WireProtocol, WireProtocol, bool)> = vec![
            (
                true,
                200,
                WireProtocol::Responses,
                WireProtocol::ChatCompletions,
                true,
            ),
            (
                true,
                200,
                WireProtocol::Responses,
                WireProtocol::Responses,
                false,
            ),
            (
                true,
                200,
                WireProtocol::Responses,
                WireProtocol::Messages,
                false,
            ),
            (
                true,
                200,
                WireProtocol::ChatCompletions,
                WireProtocol::ChatCompletions,
                false,
            ),
            (
                true,
                200,
                WireProtocol::Messages,
                WireProtocol::ChatCompletions,
                false,
            ),
            (
                true,
                500,
                WireProtocol::Responses,
                WireProtocol::ChatCompletions,
                false,
            ),
            (
                true,
                404,
                WireProtocol::Responses,
                WireProtocol::ChatCompletions,
                false,
            ),
            (
                true,
                301,
                WireProtocol::Responses,
                WireProtocol::ChatCompletions,
                false,
            ),
            (
                false,
                200,
                WireProtocol::Responses,
                WireProtocol::ChatCompletions,
                false,
            ),
            (
                true,
                299,
                WireProtocol::Responses,
                WireProtocol::ChatCompletions,
                true,
            ),
            (
                true,
                200,
                WireProtocol::ChatCompletions,
                WireProtocol::Responses,
                false,
            ),
            (
                true,
                200,
                WireProtocol::Messages,
                WireProtocol::Responses,
                false,
            ),
        ];
        for (stream, status_code, source, target, expected) in cases {
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY);
            let result = should_stream_bridge(stream, status, source, target);
            assert_eq!(
                result, expected,
                "should_stream_bridge({stream}, {status_code}, {source:?}, {target:?}) = {result}, expected {expected}"
            );
        }
    }

    #[test]
    fn native_context_overflow_records_warning_like_buffered_validation() {
        let error_store = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        record_native_stream_failure(
            &Some(error_store.clone()),
            NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: true,
            },
            "openrouter",
            "openai/gpt-4o",
            "openai/gpt-4o",
            "session-1",
            Uuid::nil(),
            42,
            1234,
        );

        let store = error_store.lock().unwrap();
        let reports = store.all(0, 10);
        assert_eq!(reports.len(), 1);
        let report = &reports[0];
        assert_eq!(report.severity, ErrorSeverity::Warning);
        assert_eq!(
            report.fingerprint.as_deref(),
            Some("upstream_validation:context_overflow:openrouter")
        );
        let metadata = report.metadata.as_ref().expect("metadata");
        assert_eq!(metadata["classification"], "context_overflow");
        assert_eq!(metadata["provider"], "openrouter");
        assert_eq!(metadata["provider_model"], "openai/gpt-4o");
        assert_eq!(metadata["route_model"], "openai/gpt-4o");
        assert_eq!(metadata["session_id"], "session-1");
        assert_eq!(metadata["trace_id"], Uuid::nil().to_string());
        assert_eq!(metadata["upstream_http_status"], 200);
        assert_eq!(metadata["terminal"], false);
        assert_eq!(metadata["elapsed_ms"], 42);
        assert!(!report.message.contains("maximum context"));
    }

    #[test]
    fn native_non_context_failure_keeps_terminal_error() {
        let error_store = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        record_native_stream_failure(
            &Some(error_store.clone()),
            NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: false,
            },
            "openrouter",
            "openai/gpt-4o",
            "openai/gpt-4o",
            "session-1",
            Uuid::nil(),
            42,
            1234,
        );

        let store = error_store.lock().unwrap();
        let reports = store.all(0, 10);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].severity, ErrorSeverity::Error);
        assert_eq!(
            reports[0].fingerprint.as_deref(),
            Some("upstream_stream_terminal:chat_error:openrouter:openai/gpt-4o")
        );
    }

    /// A pass-through stream whose last event's blank line ends in a lone CR
    /// records its in-band failure at EOF just as its LF form does.
    #[tokio::test]
    async fn transparent_last_event_ending_in_a_lone_cr_counts_at_eof() {
        const FAILURE: &str = r#"data: {"error":{"message":"private-upstream-marker"}}"#;
        for blank in ["\n\n", "\n\r", "\r\n\r", "\r\r"] {
            let line_end = if blank.starts_with("\r\n") {
                "\r\n"
            } else {
                &blank[..1]
            };
            let failure_body = format!("event: error{line_end}{FAILURE}{blank}");
            let chunk = axum::body::Bytes::from(failure_body.as_bytes().to_vec());
            let addr = spawn_success_stream_fixture(vec![chunk]).await.0;
            let upstream = reqwest::Client::new()
                .get(format!("http://{addr}"))
                .send()
                .await
                .unwrap();
            let error_store = Arc::new(StdMutex::new(ErrorStore::new()));
            let body = transparent_stream_body_with_diagnostics(
                upstream,
                None,
                Some(error_store.clone()),
                Uuid::new_v4(),
                "transparent-provider",
                &None,
                Duration::from_secs(30),
                Some(transparent_stream_monitor()),
            );
            let bytes = axum::body::to_bytes(body, 4096).await.unwrap();
            assert_eq!(bytes.as_ref(), failure_body.as_bytes(), "{blank:?}: bytes");
            let error_guard = error_store.lock().unwrap();
            let errors = error_guard.all(0, 10);
            assert_eq!(errors.len(), 1, "{blank:?}: failures recorded");
            assert_eq!(errors[0].category, ErrorCategory::UpstreamError);
            assert!(!errors[0].message.contains("private-upstream-marker"));
        }
    }

    /// A pipelined stream whose last event is a native failure ending in a lone
    /// CR reports it at EOF as its LF form does.
    #[tokio::test]
    async fn pipelined_last_event_ending_in_a_lone_cr_reports_its_failure_at_eof() {
        const CONTENT: &str = r#"data: {"choices":[{"index":0,"delta":{"content":"hi"}}]}"#;
        const FAILURE: &str = r#"data: {"error":{"message":"private-upstream-marker"}}"#;
        let config = ModelWardenConfig::default_valid();
        let request_body = serde_json::json!({"model": "test-model", "messages": []});
        let mut reported = Vec::new();
        for blank in ["\n\n", "\n\r", "\r\n\r", "\r\r"] {
            let line_end = if blank.starts_with("\r\n") {
                "\r\n"
            } else {
                &blank[..1]
            };
            let body = format!("{CONTENT}{blank}event: error{line_end}{FAILURE}{blank}");
            let chunk = axum::body::Bytes::from(body.into_bytes());
            let addr = spawn_success_stream_fixture(vec![chunk]).await.0;
            let upstream = reqwest::Client::new()
                .get(format!("http://{addr}"))
                .send()
                .await
                .unwrap();
            let entry = ProviderEntry {
                auth_style: None,
                transport_inferred: false,
                api_keys: Vec::new(),
                context_window: None,
                context_window_source: None,
                name: "test-provider".into(),
                endpoint: format!("http://{addr}"),
                api_key: String::new(),
                auth: None,
                format: ProviderFormat::OpenAI,
                priority: 1,
                model: "test-model".into(),
                chatgpt_subscription: false,
                account_ref: None,
                time_schedule: None,
                thinking_profile: None,
                transparent_forward: false,
                thinking_wire: None,
                output_limit: None,
                native_thinking_budgets: false,
                thinking_rounding: Default::default(),
            };
            let error_store = Arc::new(StdMutex::new(ErrorStore::new()));
            let context = StreamingProviderResponse {
                allocation_view: None,
                parser_format: crate::native_ollama::response_format(&entry),
                behavioral_detector: None,
                leakage: None,
                dlp_notice: None,
                upstream,
                prefix_bytes: None,
                entry: &entry,
                config: &config,
                request_body: Some(&request_body),
                route_canonical: None,
                session_id: "lone-cr-failure-session".into(),
                trace_id: Uuid::from_u64_pair(0, 9),
                error_store: Some(error_store.clone()),
                audit_store: Arc::new(InMemoryAuditStore::new(100)),
                judge_concurrency: JudgeConcurrencyLimiter::default(),
                status: StatusCode::OK,
                observability_store: None,
                total_blocks: None,
                provider_credentials: None,
                logging_snapshot: None,
                capacity_kill_switch: None,
                session_denial_tracker: None,
                session_is_explicit: false,
                judge_client_root: None,
                client_identity: None,
                enforcement_mode: None,
                pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
            };
            let mut stream = provider_streaming_body(context).into_data_stream();
            while stream.next().await.is_some() {}
            let error_guard = error_store.lock().unwrap();
            let errors = error_guard.all(0, 10);
            let upstream_errors = errors
                .iter()
                .filter(|error| error.category == ErrorCategory::UpstreamError)
                .count();
            assert!(
                errors
                    .iter()
                    .all(|error| !error.message.contains("private-upstream-marker"))
            );
            reported.push((blank, errors.len(), upstream_errors));
        }
        let lf = reported[0];
        assert_eq!((lf.1, lf.2), (1, 1), "the LF stream's failure report");
        for (blank, all, upstream) in &reported {
            assert_eq!(
                (*all, *upstream),
                (lf.1, lf.2),
                "{blank:?}: failures reported"
            );
        }
    }
}

#[cfg(test)]
mod image_redaction_tests {
    use super::*;
    use crate::image_routing::ImageAttempt;

    #[test]
    fn redacts_bare_parenthesized_and_case_variant_urls() {
        let input = "error sending request for url (https://Secret.internal/v1/chat) after 30s";
        let output = redact_endpoints(input);
        assert!(output.contains("[redacted-endpoint]"), "{output}");
        assert!(!output.contains("Secret.internal"), "{output}");
        assert!(!output.contains("https://"), "{output}");

        let bare = "connection refused for HTTP://127.0.0.1:9/x";
        let output = redact_endpoints(bare);
        assert_eq!(output, "connection refused for [redacted-endpoint]");
    }

    #[test]
    fn redaction_preserves_surrounding_text_and_delimiters() {
        let output = redact_endpoints("two urls: http://a.b/c and (HTTP://D.E/f), done");
        assert!(output.starts_with("two urls: "));
        assert!(output.ends_with(", done"));
        assert_eq!(
            output.matches("[redacted-endpoint]").count(),
            2,
            "both endpoints redacted independently: {output}"
        );
    }

    #[test]
    fn redaction_covers_angle_brace_backtick_and_brace_wrapped_urls() {
        // Markdown autolink trailing `>`, backtick code span, brace wrap.
        let output = redact_endpoints("see <http://a.b/x> plus `http://b.c/y` and {http://c.d/z}");
        assert_eq!(
            output.matches("[redacted-endpoint]").count(),
            3,
            "all three new delimiter shapes must redact: {output}"
        );
        assert!(!output.contains("http://"), "{output}");
        assert!(
            output.contains('<') && output.contains('>'),
            "delimiters survive"
        );
        assert!(output.contains('`') && output.contains('{') && output.contains('}'));
    }

    #[test]
    fn throttled_message_preserves_prefix_and_marks_throttle() {
        let message = image_route_throttled_message("image-test");
        assert!(
            message.starts_with("No provider for model image-test supports image input"),
            "alert-contract prefix violated: {message}"
        );
        assert!(message.contains("[image-routing:bypass-throttled]"));
        assert!(message.contains("retry budget exhausted"));
    }

    #[test]
    fn attempt_chain_renders_redacted_items() {
        let attempts = vec![ImageAttempt {
            provider: "capable".into(),
            model: "served".into(),
            error: "upstream at http://10.0.0.5:443 refused".into(),
            status: 0,
        }];
        let chain = image_route_attempt_chain(&attempts);
        assert!(chain.starts_with("capable: "));
        assert!(chain.contains("[redacted-endpoint]"));
        assert!(!chain.contains("10.0.0.5"));
    }

    #[test]
    fn all_failed_message_redacts_terminal_error_tail() {
        let attempts = vec![ImageAttempt {
            provider: "cap-a".into(),
            model: "served".into(),
            error: "boom".into(),
            status: 0,
        }];
        let rendered = image_route_all_failed_message(
            Some(crate::image_routing::IMAGE_STAGE_HISTORICAL),
            "reqwest error for url (http://hidden.host:8080/v1/chat/completions)",
            &attempts,
        );
        assert!(rendered.starts_with("[image-routing:historical] All providers failed:"));
        assert!(rendered.contains("cap-a: boom | last: "));
        assert!(rendered.contains("[redacted-endpoint]"));
        assert!(!rendered.contains("hidden.host"), "{rendered}");
    }
}

#[cfg(test)]
mod legacy_function_call_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_function_call_lift_and_lower_round_trip_in_its_own_shape() {
        let original = json!({"choices":[{"index":0,"message":{"role":"assistant","content":null,
            "function_call":{"name":"bash","arguments":"{\"command\":\"pwd\"}"}},"finish_reason":"function_call"}]});
        let mut body = original.clone();
        let lifted = lift_legacy_function_call(&mut body).expect("legacy call is lifted");
        assert!(lifted.call_id.starts_with("call_mw_legacy_"));
        assert!(body.pointer("/choices/0/message/function_call").is_none());
        assert_eq!(
            body.pointer("/choices/0/message/tool_calls/0/id"),
            Some(&json!(lifted.call_id))
        );
        let parsed =
            crate::intercept::parse_provider_response(ProviderFormat::OpenAI, body.clone());
        assert_eq!(parsed.tool_calls.len(), 1);
        assert_eq!(parsed.tool_calls[0].name, "bash");
        assert_eq!(parsed.tool_calls[0].arguments, json!({"command": "pwd"}));

        lower_legacy_function_call(&mut body, &lifted);
        assert_eq!(body, original);
    }

    #[test]
    fn legacy_function_call_lower_never_restores_removed_calls() {
        let mut body = json!({"choices":[{"index":0,"message":{"content":null,
            "tool_calls":[{"id":"call-other","type":"function","function":{"name":"bash","arguments":"{}"}}],
            "function_call":{"name":"bash","arguments":"{}"}},"finish_reason":"tool_calls"}]});
        let lifted = lift_legacy_function_call(&mut body).expect("legacy call is lifted");
        // The pipeline removed the original call and kept the lifted one.
        body["choices"][0]["message"]["tool_calls"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        lower_legacy_function_call(&mut body, &lifted);
        assert!(
            body.pointer("/choices/0/message/tool_calls").is_none(),
            "{body}"
        );
        assert_eq!(
            body.pointer("/choices/0/message/function_call/name"),
            Some(&json!("bash"))
        );

        // The pipeline removed the lifted call: it stays removed.
        let mut body = json!({"choices":[{"index":0,"message":{"content":null,
            "function_call":{"name":"bash","arguments":"{}"}},"finish_reason":"function_call"}]});
        let lifted = lift_legacy_function_call(&mut body).expect("legacy call is lifted");
        body["choices"][0]["message"]
            .as_object_mut()
            .unwrap()
            .remove("tool_calls");
        body["choices"][0]["finish_reason"] = json!("stop");
        lower_legacy_function_call(&mut body, &lifted);
        assert!(
            body.pointer("/choices/0/message/function_call").is_none(),
            "{body}"
        );
        assert!(
            body.pointer("/choices/0/message/tool_calls").is_none(),
            "{body}"
        );
        assert_eq!(
            body.pointer("/choices/0/finish_reason"),
            Some(&json!("stop"))
        );
    }

    #[test]
    fn legacy_function_call_lift_ignores_ordinary_bodies() {
        for mut body in [
            json!({"choices":[{"message":{"tool_calls":[{"id":"a"}]}}]}),
            json!({"choices":[{"message":{"function_call":null}}]}),
            json!({"choices":[]}),
            json!({"output":[]}),
        ] {
            let before = body.clone();
            assert!(lift_legacy_function_call(&mut body).is_none());
            assert_eq!(body, before);
        }
    }
}
