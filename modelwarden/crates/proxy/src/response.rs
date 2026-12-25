use std::collections::BTreeMap;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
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
    audit::AuditLogger,
    audit::InMemoryAuditStore,
    config::{ModelWardenConfig, WrapperMode, WrapperRuntimeConfig},
    observability::trace::{SpanStatus, Trace, TraceSpan, TraceStage, TraceStore, current_unix_ms},
    observability::{
        ObservabilityStore, ReplayDecision, ReplayEntry, ReplayToolCall, SessionReplayStore,
    },
    rate_limit::RateLimitDecision,
    types::{Evaluation, FinalAction, HeuristicVerdict, ProviderFormat},
};
use serde_json::{Map, Value, json};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::bridge_streaming::{BridgeStreamingContext, bridge_streaming_body};
use crate::forward::{ForwardedBody, ForwardedResponse, upstream_request_model};
use crate::judge_concurrency::JudgeConcurrencyLimiter;
use crate::stream_sse::{drain_complete_sse_events, parse_sse};
use crate::streaming::{StreamPipeline, TraceStorageReceipt};
use crate::token_usage::{
    NativeStreamDisposition, NativeStreamFailure, NativeStreamFailureKind, StreamTokenUsage,
    TokenUsageAttribution,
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
/// resolved route was gated pre-flight by the context-aware failover gate
/// (megaplan W5.1). Static like the time-exclusion horizon: the estimate
/// is per request, so the client's natural retry cadence governs.
pub const CONTEXT_EXCLUSION_RETRY_AFTER_SECS: u64 = 30;

// ── Protocol-aware error bodies ──
//
// Pre-stream failures must be classifiable by client retry logic (OpenCode,
// Claude Code, AI SDKs, official OpenAI SDKs, ...). Every failure response is
// therefore emitted in the canonical error envelope of the wire protocol the
// client is speaking: OpenAI error JSON for ChatCompletions/Responses,
// Anthropic error JSON for Messages. See `.internal/plans/universal-retryable-error-responses.md`.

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

/// HTTP 503 emitted BEFORE any upstream request when every configured binding
/// in the matched route has `enabled == false`. Mirrors `time_exclusion_response`
/// in status and protocol-aware JSON envelope without a spurious `Retry-After`,
/// since operator intervention (enabling a binding) is required.
pub(crate) fn all_bindings_disabled_response(
    route_display: &str,
    target_protocol: crate::protocol_bridge::WireProtocol,
) -> Response {
    let message =
        format!("No provider available for route '{route_display}': all bindings are disabled");
    let body = wire_error_body(
        &message,
        "server_error",
        "service_unavailable",
        "overloaded_error",
        target_protocol,
    );
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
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
/// helpers (P4, reconciliation plan Wave 2). The upstream-Retry-After clamp
/// (`upstream_retry_after_cap_secs`) is a separate mechanism for *honored
/// upstream hints*; this caps what WE advertise so a misconfigured limiter
/// cannot park a harness for hours. Never emits retry-after-ms (harness
/// contract, universal-retryable-error-responses plan).
const RETRY_AFTER_CAP_SECS: u64 = 120;

/// Kill-switch denial envelope (P2, reconciliation plan Wave 2): converts the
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
/// The leading sentence is a STABLE alert-consumer contract (Metis M7) and
/// must remain byte-identical; everything after the colon is enrichment.
/// The bypass marker is appended only when the plan came from the single
/// cooldown-bypass retry.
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

/// Message for a SUPPRESSED bypass engagement (follow-up throttle): the
/// route is starved and the probe was viable, but the per-window budget
/// was already consumed — zero upstream contacts are made. Truthful
/// envelope text (Metis F10): names the starvation, marks the throttle,
/// never claims a provider rejection that did not happen.
pub(crate) fn image_route_throttled_message(model: &str) -> String {
    format!(
        "No provider for model {model} supports image input: \
         [image-routing:bypass-throttled] retry budget exhausted; \
         upstream cooldown window still active"
    )
}

// ── Wrapper helpers ──

#[cfg(test)]
pub(crate) fn wrapper_from_config(
    config: &Arc<RwLock<ModelWardenConfig>>,
    credentials: &mw_core::wrapper_credentials::PreparedWrapperCredentials,
) -> Arc<dyn WrapperClient + Send + Sync> {
    let (runtime, blocked_prefixes) = config
        .try_read()
        .map(|config| {
            let config = crate::free_config::effective_config(&config);
            (
                config.wrapper_runtime.clone(),
                wrapper_blocked(&config.judge),
            )
        })
        .unwrap_or_default();
    runtime_wrapper(runtime, blocked_prefixes, Some(credentials))
}

/// Optional request header selecting a named peer from `wrapper_runtime.peers`.
pub const HEADER_WRAPPER_PEER: &str = "x-modelwarden-wrapper-peer";

/// Per-request remote wrapper peer selection and TCP caller IP (Wave H2).
#[derive(Debug, Clone, Default)]
pub(crate) struct WrapperPeerContext {
    pub(crate) peer_id: Option<String>,
    pub(crate) remote_ip: Option<std::net::IpAddr>,
    /// Resolved per-request wrapper runtime from `runtime_wrapper_for_request`
    /// (Antinomy #003 Bug #5), preserved across buffered HTTP responses so
    /// `WrapperMode::Remote` and peer `client_os` are enforced identically to
    /// `evaluate_inner`.
    pub(crate) effective_runtime: Option<WrapperRuntimeConfig>,
    pub(crate) pinned_client_os: Option<mw_core::config::ClientOs>,
    pub(crate) selected_peer_id: Option<String>,
    /// H31-03: authenticated principal fingerprint (`authenticated_principal_key(&headers)`)
    /// bound at HTTP entry for security-sensitive session state scoping.
    pub(crate) authenticated_principal: Option<String>,
}

impl WrapperPeerContext {
    pub(crate) fn with_resolved(mut self, resolved: &ResolvedRequestWrapper) -> Self {
        self.effective_runtime = Some(resolved.effective_runtime.clone());
        self.pinned_client_os = resolved.pinned_client_os;
        self.selected_peer_id = resolved.selected_peer_id.clone();
        self
    }
}

/// Parse and sanitize an optional `x-modelwarden-wrapper-peer` header value.
pub(crate) fn wrapper_peer_from_headers(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(HEADER_WRAPPER_PEER)?.to_str().ok()?.trim();
    if raw.is_empty()
        || raw.len() > 128
        || !raw.is_ascii()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    Some(raw.to_string())
}

/// Local wrapper around `SocketAddr` so both `TcpListener` and `TlsListener`
/// can supply Axum `ConnectInfo` without violating orphan rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerConnectAddr(pub std::net::SocketAddr);

impl
    axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, tokio::net::TcpListener>>
    for PeerConnectAddr
{
    fn connect_info(target: axum::serve::IncomingStream<'_, tokio::net::TcpListener>) -> Self {
        Self(*target.remote_addr())
    }
}

/// Extract the canonical TCP peer IP from an optional Axum `ConnectInfo` extension.
/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1` -> `127.0.0.1`) so
/// dual-stack `::` listeners preserve loopback and IPv4 peer matching.
pub(crate) fn remote_peer_ip_from_connect_info(
    connect_info: Option<axum::Extension<axum::extract::ConnectInfo<PeerConnectAddr>>>,
) -> Option<std::net::IpAddr> {
    connect_info.map(
        |axum::Extension(axum::extract::ConnectInfo(PeerConnectAddr(addr)))| {
            addr.ip().to_canonical()
        },
    )
}

/// Outcome of resolving the wrapper client for a single incoming request.
pub struct ResolvedRequestWrapper {
    pub wrapper: Arc<dyn WrapperClient + Send + Sync>,
    pub effective_runtime: WrapperRuntimeConfig,
    pub pinned_client_os: Option<mw_core::config::ClientOs>,
    pub selected_peer_id: Option<String>,
}

/// Resolve the wrapper client for one request (Wave H2 multi-peer registry).
///
/// Security invariant: when `remote_ip` is non-loopback, NEVER fall back to
/// `LoopbackWrapper` (the proxy's own local disk). If no remote peer matches
/// and `wrapper_runtime.mode` is not `Remote`, return `UnavailableWrapper` with
/// `WrapperMode::Remote` so `RemoteFileGuard` is enforced and local proxy files
/// remain completely unreachable.
pub fn runtime_wrapper_for_request(
    config: &ModelWardenConfig,
    default_client_os: mw_core::config::ClientOs,
    credentials: Option<&mw_core::wrapper_credentials::PreparedWrapperCredentials>,
    requested_peer: Option<&str>,
    client_host: Option<&str>,
    remote_ip: Option<std::net::IpAddr>,
) -> ResolvedRequestWrapper {
    let remote_ip = remote_ip.map(|ip| ip.to_canonical());
    let is_remote_ip = remote_ip.is_some_and(|ip| !ip.is_loopback());
    let requested_peer = requested_peer.map(str::trim).filter(|s| !s.is_empty());
    let _ = client_host;

    // Community Edition only runs the local loopback wrapper; remote peers fail closed.
    if let Some(peer) = remote_ip.and_then(|ip| config.wrapper_runtime.peer_by_ip(ip)) {
        let _ = (requested_peer, default_client_os, credentials);
        return ResolvedRequestWrapper {
            wrapper: Arc::new(crate::wrapper_client::UnavailableWrapper),
            effective_runtime: peer.to_remote_runtime(),
            pinned_client_os: peer.client_os,
            selected_peer_id: Some(peer.wrapper_id.clone()),
        };
    }

    if is_remote_ip && !matches!(config.wrapper_runtime.mode, WrapperMode::Remote) {
        tracing::warn!(
            remote_ip = ?remote_ip,
            "non-loopback request with no matching remote wrapper peer; refusing proxy loopback disk access"
        );
        let mut runtime = config.wrapper_runtime.clone();
        runtime.mode = WrapperMode::Remote;
        return ResolvedRequestWrapper {
            wrapper: Arc::new(crate::wrapper_client::UnavailableWrapper),
            effective_runtime: runtime,
            pinned_client_os: None,
            selected_peer_id: None,
        };
    }

    let remote_mode = matches!(config.wrapper_runtime.mode, WrapperMode::Remote);
    let blocked_prefixes = wrapper_blocked_for(&config.judge, default_client_os, remote_mode);
    let runtime = config.wrapper_runtime.clone();
    let wrapper = runtime_wrapper(runtime.clone(), blocked_prefixes, credentials);
    ResolvedRequestWrapper {
        wrapper,
        effective_runtime: runtime,
        pinned_client_os: None,
        selected_peer_id: remote_mode.then(|| config.wrapper_runtime.wrapper_id.clone()),
    }
}

pub(crate) fn runtime_wrapper(
    runtime: WrapperRuntimeConfig,
    blocked_prefixes: Vec<String>,
    _credentials: Option<&mw_core::wrapper_credentials::PreparedWrapperCredentials>,
) -> Arc<dyn WrapperClient + Send + Sync> {
    match runtime.mode {
        WrapperMode::Loopback => Arc::new(LoopbackWrapper::with_config(wrapper_config(
            &runtime.workspace_root,
            blocked_prefixes,
        ))),
        WrapperMode::Remote => Arc::new(crate::wrapper_client::UnavailableWrapper),
    }
}

/// The wrapper's own block list for this judge config (review #16316,
/// #16317): the built-in defaults, never replaced by the user's list, minus a
/// default an allow names something inside; plus the listed blocks no allow
/// overlaps. The judge file guard decides those per file.
pub(crate) fn wrapper_blocked(judge: &mw_core::config::JudgeConfig) -> Vec<String> {
    wrapper_blocked_for(judge, mw_core::config::ClientOs::host(), false)
}

/// [`wrapper_blocked`] for a call from `client` (owner #20126, Reviewer
/// #20196, #20281): the host section's blocks always. A reported other OS
/// of the host's path family adds its blocks, and its allows lift only
/// those: the built-in defaults and the host section's blocks keep every
/// user allow out. An OS of the other family (review #20477 item 5) adds its
/// blocks only for a `remote` wrapper, which compares them as text with the
/// client machine's paths; the loopback wrapper's native matcher on this
/// machine never sees them.
pub(crate) fn wrapper_blocked_for(
    judge: &mw_core::config::JudgeConfig,
    client: mw_core::config::ClientOs,
    remote: bool,
) -> Vec<String> {
    #[cfg(not(test))]
    let admin = mw_core::judge_paths::admin_layer();
    #[cfg(test)]
    let admin = mw_core::judge_paths::AdminLayer::Absent;
    let home = mw_core::judge_paths::process_home();
    let lists = judge.read_lists_for(client);
    if lists.same_os() {
        return mw_core::judge_paths::wrapper_blocked_prefixes(
            &mw_wrapper::default_blocked_prefixes(),
            &lists.blocked,
            &lists.allowed,
            &admin,
            home.as_deref(),
        );
    }
    let (host_blocks, own_blocks) = lists.blocked.split_at(lists.fixed_blocks());
    // Built-ins, the host's blocks and the admin's: no user allow.
    let mut blocked = mw_core::judge_paths::wrapper_blocked_prefixes(
        &mw_wrapper::default_blocked_prefixes(),
        host_blocks,
        &[],
        &admin,
        home.as_deref(),
    );
    // The reported OS's own blocks: its allows may lift them.
    for entry in mw_core::judge_paths::wrapper_blocked_prefixes(
        &[],
        own_blocks,
        &lists.allowed,
        &admin,
        home.as_deref(),
    ) {
        if !blocked.contains(&entry) {
            blocked.push(entry);
        }
    }
    if remote {
        for entry in &lists.other_family_blocked {
            if !blocked.contains(entry) {
                blocked.push(entry.clone());
            }
        }
    }
    blocked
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

fn current_unix_time_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

struct TransparentTraceFinalizer {
    trace_store: Option<Arc<RwLock<TraceStore>>>,
    observability_store: Option<Arc<RwLock<ObservabilityStore>>>,
    trace_id: Uuid,
    provider_name: String,
    started_at: i64,
    drop_status: SpanStatus,
    completed: bool,
}

impl TransparentTraceFinalizer {
    fn new(
        trace_store: Option<Arc<RwLock<TraceStore>>>,
        trace_id: Uuid,
        provider_name: &str,
        observability_store: Option<Arc<RwLock<ObservabilityStore>>>,
    ) -> Self {
        Self {
            trace_store,
            observability_store,
            trace_id,
            provider_name: provider_name.to_string(),
            started_at: current_unix_ms(),
            drop_status: SpanStatus::Skipped,
            completed: false,
        }
    }

    fn set_drop_status(&mut self, status: SpanStatus) {
        self.drop_status = status;
    }

    fn take_trace(&mut self, status: SpanStatus) -> Option<(Arc<RwLock<TraceStore>>, Trace)> {
        if self.completed {
            return None;
        }
        self.completed = true;
        if self.trace_id.is_nil() || self.trace_store.is_none() {
            if let Some(obs) = &self.observability_store
                && let Ok(obs_store) = obs.try_read()
            {
                obs_store.increment_trace_suppressed();
            }
            return None;
        }

        let store = self.trace_store.as_ref()?.clone();
        let now_ms = current_unix_ms();
        let duration_ms = now_ms.saturating_sub(self.started_at).max(0) as u64;
        let span = TraceSpan {
            span_id: uuid::Uuid::new_v4(),
            trace_id: self.trace_id,
            parent_span_id: None,
            stage: TraceStage::ResponseStream,
            started_at: self.started_at,
            duration_ms,
            status,
        };
        let trace = Trace {
            reasoning_effort: None,
            context_fit: None,
            trace_id: self.trace_id,
            spans: vec![span],
            started_at: self.started_at,
            completed_at: Some(now_ms),
            tool_call_count: 0,
            wire_format: String::new(),
            upstream_provider_name: self.provider_name.clone(),
            upstream_model: String::new(),
            route_model: String::new(),
        };
        Some((store, trace))
    }

    async fn finish(&mut self, status: SpanStatus) {
        if let Some((store, trace)) = self.take_trace(status) {
            let task = tokio::spawn(async move {
                store.write().await.push(trace);
            });
            if let Err(error) = task.await {
                tracing::error!(%error, "transparent trace finalizer task failed");
            }
        }
    }
}

impl Drop for TransparentTraceFinalizer {
    fn drop(&mut self) {
        let Some((store, trace)) = self.take_trace(self.drop_status) else {
            return;
        };
        if let Ok(mut guard) = store.try_write() {
            guard.push(trace);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                store.write().await.push(trace);
            });
        } else {
            std::thread::spawn(move || {
                if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    runtime.block_on(async move {
                        store.write().await.push(trace);
                    });
                }
            });
        }
    }
}

struct TransparentStreamState {
    upstream: UpstreamByteStream,
    finished: bool,
    trace: TransparentTraceFinalizer,
    usage: Option<TransparentUsageCapture>,
    health_outcome: Option<BindingHealthOutcomeTracker>,
    heal_on_clean_end: bool,
}

/// Settles cross-request binding health only after an upstream answer has
/// proven itself clean (closing buffered JSON, finishing a stream cleanly, or
/// hitting an authoritative mid-stream failure/timeout).
#[derive(Clone)]
pub(crate) struct BindingHealthOutcomeTracker {
    provider_health: crate::route::ProviderHealthStore,
    quota_strikes: crate::route::QuotaStrikeStore,
    timeouts: mw_core::config::UpstreamTimeoutConfig,
    retry_policy: crate::retry::RetryPolicy,
    entry: mw_core::types::ProviderEntry,
    record_health: bool,
    settled: Arc<std::sync::atomic::AtomicBool>,
}

impl BindingHealthOutcomeTracker {
    pub(crate) fn new(
        state: &crate::server::AppState,
        timeouts: &mw_core::config::UpstreamTimeoutConfig,
        retry_policy: &crate::retry::RetryPolicy,
        entry: &mw_core::types::ProviderEntry,
        record_health: bool,
    ) -> Self {
        Self {
            provider_health: state.provider_health.clone(),
            quota_strikes: state.quota_strikes.clone(),
            timeouts: timeouts.clone(),
            retry_policy: retry_policy.clone(),
            entry: entry.clone(),
            record_health,
            settled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    pub(crate) fn disarm(&self) {
        self.settled.store(true, Ordering::Release);
    }

    pub(crate) fn heal(&self) {
        if self.settled.swap(true, Ordering::AcqRel) {
            return;
        }
        self.provider_health
            .clear_entry(&self.entry.name, self.entry.account_ref.as_deref());
        self.quota_strikes
            .clear(&self.entry.name, self.entry.account_ref.as_deref());
    }

    pub(crate) fn cool_failure(&self, failure: &crate::forward::UpstreamFailure) {
        if self.settled.swap(true, Ordering::AcqRel) || !self.record_health {
            return;
        }
        crate::handlers::cool_failed_binding_stores(
            &self.provider_health,
            &self.quota_strikes,
            &self.timeouts,
            &self.retry_policy,
            &self.entry,
            failure,
            std::time::Instant::now(),
        );
    }

    pub(crate) fn cool_stream_error(
        &self,
        status: u16,
        message: impl Into<String>,
        quota_exhausted: bool,
    ) {
        let failure = crate::forward::UpstreamFailure {
            message: message.into(),
            retry_after_secs: None,
            quota_exhausted,
            status,
            upstream_body: None,
            upstream_format: None,
            upstream_headers: None,
            html_body: false,
            non_retryable: false,
        };
        self.cool_failure(&failure);
    }

    pub(crate) fn cool_native_stream_failure(&self, failure: NativeStreamFailure) {
        if failure.context_overflow {
            self.disarm();
            return;
        }
        self.cool_stream_error(
            503,
            format!(
                "upstream returned 503: SSE {}",
                failure.kind.classification()
            ),
            false,
        );
    }
}

pub(crate) struct PrecollectFailure {
    pub(crate) upstream: crate::forward::UpstreamFailure,
    pub(crate) context_overflow: bool,
}

struct TransparentUsageCapture {
    format: mw_core::types::ProviderFormat,
    accumulator: StreamTokenUsage,
    attribution: TokenUsageAttribution,
    max_incomplete_event_bytes: usize,
    diagnostics: NativeStreamDiagnosticContext,
    native_terminal_closes_source: bool,
}

#[derive(Clone)]
struct NativeStreamDiagnosticContext {
    provider_model: String,
    route_model: String,
    session_id: String,
    trace_id: Uuid,
    started_at: std::time::Instant,
    bytes_received: usize,
}

impl TransparentUsageCapture {
    fn native_source_is_complete(&self) -> bool {
        self.native_terminal_closes_source
            && matches!(
                self.accumulator.terminal_disposition(),
                Some(NativeStreamDisposition::Completed | NativeStreamDisposition::Incomplete(_))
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

    /// The upstream ended: the capture reads what it still holds as closed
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

    async fn finish_success(&mut self) {
        let Some(write) = self.accumulator.prepare_success_write(&self.attribution) else {
            return;
        };
        let (finished, completion) = tokio::sync::oneshot::channel();
        // Native clients may close while the completed usage waits for the
        // store. Keep the once-only claim in the capture and let the owned
        // write survive that close; normal completion still waits for it.
        spawn_detached(async move {
            write.record().await;
            let _ = finished.send(());
        });
        completion
            .await
            .expect("streaming token usage writer must complete");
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

struct CancellationReplayBuffer {
    bytes: Vec<u8>,
    received_bytes: usize,
    max_record_bytes: u64,
    capture_bytes: bool,
    store: Option<Arc<RwLock<SessionReplayStore>>>,
    entry: mw_core::types::ProviderEntry,
    config: ModelWardenConfig,
    request_body: Option<Value>,
    session_id: String,
    trace_id: Uuid,
    trace_storage_receipt: Option<TraceStorageReceipt>,
    status: StatusCode,
    evaluations: Vec<Evaluation>,
    started_at: std::time::Instant,
    route_canonical: Option<String>,
    completed: bool,
    terminal_status: Option<StatusCode>,
}

struct OwnedReplayRecord {
    store: Option<Arc<RwLock<SessionReplayStore>>>,
    entry: mw_core::types::ProviderEntry,
    config: ModelWardenConfig,
    request_body: Option<Value>,
    response_body: Vec<u8>,
    session_id: String,
    trace_id: Uuid,
    trace_storage_receipt: Option<TraceStorageReceipt>,
    status: StatusCode,
    evaluations: Vec<Evaluation>,
    latency_ms: u64,
    route_canonical: Option<String>,
}

impl OwnedReplayRecord {
    async fn write(self) {
        let Self {
            store,
            entry,
            config,
            request_body,
            response_body,
            session_id,
            trace_id,
            trace_storage_receipt,
            status,
            evaluations,
            latency_ms,
            route_canonical,
        } = self;
        let trace_id = match trace_storage_receipt {
            Some(receipt) => receipt
                .resolved_trace_id(trace_id)
                .await
                .unwrap_or_else(Uuid::nil),
            None => trace_id,
        };
        record_session_replay(ReplayRecordContext {
            store: &store,
            entry: &entry,
            config: &config,
            request_body: request_body.as_ref(),
            original_response_body: &response_body,
            final_response_body: &response_body,
            session_id: &session_id,
            trace_id,
            status,
            evaluations: &evaluations,
            latency_ms,
            bypassed: false,
            route_canonical,
        })
        .await;
    }
}

/// Own a cancellation outcome before client headers exist, during upstream
/// buffering or safety evaluation. Uninspected bytes never enter this record.
struct BufferedBridgeCancellation {
    record: Option<OwnedReplayRecord>,
    progress: Option<crate::pipeline::trace_timing::SharedCancellationProgress>,
    trace: Option<Trace>,
    trace_store: Option<Arc<RwLock<TraceStore>>>,
    observability_store: Option<Arc<RwLock<mw_core::observability::ObservabilityStore>>>,
    started_at: std::time::Instant,
}

impl BufferedBridgeCancellation {
    fn disarm(&mut self) {
        self.record = None;
        self.progress = None;
        self.trace = None;
    }
}

impl Drop for BufferedBridgeCancellation {
    fn drop(&mut self) {
        let Some(mut record) = self.record.take() else {
            return;
        };
        record.latency_ms = self.started_at.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let mut trace = self.trace.take();
        if let Some(progress) = self.progress.take() {
            let progress = std::mem::take(&mut *progress.lock().unwrap_or_else(|e| e.into_inner()));
            // Observation failure is already reported by the allocation
            // runtime. If cancellation interrupts its trace write, retain the
            // actual operational outcome without reporting that error twice.
            if progress.allocation_failed {
                record.status = StatusCode::SERVICE_UNAVAILABLE;
                if let Some(trace) = &mut trace {
                    trace.spans[0].status = SpanStatus::Error;
                }
            }
            let (evaluations, stages): (Vec<_>, Vec<_>) = progress
                .decisions
                .into_iter()
                .map(|timed| (timed.evaluation, timed.stages))
                .unzip();
            record.evaluations = cancellation_safe_evaluations(evaluations);
            if let Some(trace) = &mut trace {
                trace.tool_call_count = record.evaluations.len().min(u32::MAX as usize) as u32;
                let parent = trace.spans[0].span_id;
                trace.spans.extend(
                    stages
                        .into_iter()
                        .flatten()
                        .map(|stage| stage.into_span(trace.trace_id, Some(parent))),
                );
            }
        }
        let trace_store = self.trace_store.take();
        let observability_store = self.observability_store.take();
        spawn_detached(async move {
            let mut retained = Uuid::nil();
            if let (Some(mut trace), Some(store)) = (trace, trace_store) {
                let completed_at = current_unix_ms();
                trace.completed_at = Some(completed_at);
                trace.spans[0].duration_ms =
                    completed_at.saturating_sub(trace.started_at).max(0) as u64;
                let trace_id = trace.trace_id;
                let mut store = store.write().await;
                store.push(trace);
                if store.get(trace_id).is_some() {
                    retained = trace_id;
                }
            }
            if retained.is_nil()
                && let Some(store) = observability_store
            {
                store.read().await.increment_trace_suppressed();
            }
            // Correlate only with a trace that was actually retained. The
            // finalizer owns both writes and survives client future teardown.
            record.trace_id = retained;
            record.write().await;
        });
    }
}

/// After safety completes, the request still owns asynchronous trace/Replay
/// bookkeeping. Transfer that ownership on cancellation without re-running
/// safety or claiming the buffered body reached the client.
struct BufferedFinalizationCancellation {
    record: Option<OwnedReplayRecord>,
    trace_id: Uuid,
    trace_store: Option<Arc<RwLock<TraceStore>>>,
    started_at: std::time::Instant,
    finalization_started_at: i64,
}

impl Drop for BufferedFinalizationCancellation {
    fn drop(&mut self) {
        let Some(mut record) = self.record.take() else {
            return;
        };
        record.latency_ms = self.started_at.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let completed_at = current_unix_ms();
        let trace_id = self.trace_id;
        let started_at = self.finalization_started_at;
        let trace_store = self.trace_store.take();
        spawn_detached(async move {
            record.trace_id = Uuid::nil();
            if let Some(store) = trace_store {
                let mut store = store.write().await;
                store.mark_response_finalization_cancelled(trace_id, started_at, completed_at);
                if store.get(trace_id).is_some() {
                    record.trace_id = trace_id;
                }
            }
            record.write().await;
        });
    }
}

impl CancellationReplayBuffer {
    #[allow(clippy::too_many_arguments)]
    fn new(
        store: Option<Arc<RwLock<SessionReplayStore>>>,
        entry: mw_core::types::ProviderEntry,
        config: ModelWardenConfig,
        request_body: Option<Value>,
        session_id: String,
        trace_id: Uuid,
        trace_storage_receipt: Option<TraceStorageReceipt>,
        status: StatusCode,
        started_at: std::time::Instant,
        route_canonical: Option<String>,
    ) -> Self {
        let max_record_bytes = store
            .as_ref()
            .and_then(|s| s.try_read().ok().map(|s| s.max_record_bytes()))
            .unwrap_or(0);
        // Never buffer response bytes when there is no replay store (R16-C-1).
        let capture_bytes = store
            .as_ref()
            .is_some_and(|s| s.try_read().map_or(true, |s| !s.is_handoff()));
        Self {
            bytes: Vec::new(),
            received_bytes: 0,
            max_record_bytes,
            capture_bytes,
            store,
            entry,
            config,
            request_body,
            session_id,
            trace_id,
            trace_storage_receipt,
            status,
            evaluations: Vec::new(),
            started_at,
            route_canonical,
            completed: false,
            terminal_status: None,
        }
    }

    fn sync_evaluations(&mut self, evaluations: &[Evaluation]) {
        // Append only newly completed evaluations to avoid O(N^2) cloning per
        // streamed chunk (R16-C-2).
        if evaluations.len() >= self.evaluations.len() {
            let start = self.evaluations.len();
            if evaluations.len() > start {
                self.evaluations.extend_from_slice(&evaluations[start..]);
            }
        } else {
            self.evaluations = evaluations.to_vec();
        }
    }

    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.received_bytes = self.received_bytes.saturating_add(bytes.len());
        if !self.capture_bytes {
            return;
        }
        if self.max_record_bytes > 0
            && (self.bytes.len().saturating_add(bytes.len()) as u64) > self.max_record_bytes
        {
            // Exceeds `max_record_bytes`: stop buffering and discard partial bytes.
            self.capture_bytes = false;
            self.bytes.clear();
            self.bytes.shrink_to_fit();
            return;
        }
        self.bytes.extend_from_slice(bytes);
    }

    fn len(&self) -> usize {
        self.received_bytes
    }

    fn begin_terminal_finalization(&mut self, status: StatusCode) {
        self.terminal_status = Some(status);
    }

    fn take_record(&mut self, status: StatusCode) -> Option<OwnedReplayRecord> {
        if self.completed {
            return None;
        }
        self.completed = true;
        self.store.as_ref()?;
        let evaluations = if status.as_u16() == 499 {
            cancellation_safe_evaluations(self.evaluations.clone())
        } else {
            self.evaluations.clone()
        };
        Some(OwnedReplayRecord {
            store: self.store.take(),
            entry: self.entry.clone(),
            config: self.config.clone(),
            request_body: self.request_body.clone(),
            response_body: self.bytes.clone(),
            session_id: self.session_id.clone(),
            trace_id: self.trace_id,
            trace_storage_receipt: self.trace_storage_receipt.clone(),
            status,
            evaluations,
            latency_ms: self.started_at.elapsed().as_millis().min(u64::MAX as u128) as u64,
            route_canonical: self.route_canonical.clone(),
        })
    }

    async fn finish_recording(&mut self, status: StatusCode) {
        let status = self.terminal_status.unwrap_or(status);
        let Some(record) = self.take_record(status) else {
            return;
        };
        // The owned task survives cancellation of the body poll that initiated
        // terminal finalization. Marking the buffer complete before awaiting
        // also prevents its Drop fallback from writing a second replay.
        let task = tokio::spawn(record.write());
        if let Err(error) = task.await {
            tracing::error!(%error, "session replay finalizer task failed");
        }
    }
}

pub(crate) fn cancellation_safe_evaluations(mut evaluations: Vec<Evaluation>) -> Vec<Evaluation> {
    for evaluation in &mut evaluations {
        if !matches!(&evaluation.final_action, FinalAction::Allow) {
            evaluation.tool_call.arguments = Value::String("<withheld>".to_string());
        }
    }
    evaluations
}

impl Deref for CancellationReplayBuffer {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

impl DerefMut for CancellationReplayBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.bytes
    }
}

impl Drop for CancellationReplayBuffer {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let status = self
            .terminal_status
            .unwrap_or_else(|| StatusCode::from_u16(499).unwrap_or(self.status));
        if let Some(record) = self.take_record(status) {
            spawn_detached(record.write());
        }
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
    /// Matched route key in `config.route` (including globs like `"claude-*"`),
    /// used to prevent `<unlisted>` collapse in the persistent usage journal.
    pub(crate) route_key: Option<String>,
    pub(crate) session_id: String,
    pub(crate) trace_id: Uuid,
    /// The pipeline template admitted with this request's config (S6).
    pub(crate) pipeline: Arc<crate::pipeline::template::PipelineTemplate>,
    /// The output cap the bridge lowered so this request's prompt estimate plus
    /// the cap fits the binding's window (Worker/Routing #6081); copied onto the
    /// request's trace, never read back.
    pub(crate) context_fit: Option<mw_core::observability::ContextFit>,
    pub(crate) behavioral_detector: Option<crate::pipeline::SharedBehavioralDetector>,
    pub(crate) wrapper: Arc<dyn WrapperClient + Send + Sync>,
    pub(crate) judge_concurrency: JudgeConcurrencyLimiter,
    pub(crate) audit_store: Arc<InMemoryAuditStore>,
    pub(crate) observability_store: Option<Arc<RwLock<ObservabilityStore>>>,
    pub(crate) trace_store: Option<Arc<RwLock<TraceStore>>>,
    pub(crate) session_replay_store: Option<Arc<RwLock<SessionReplayStore>>>,
    pub(crate) error_store:
        Option<Arc<std::sync::Mutex<mw_core::observability::error_monitoring::ErrorStore>>>,
    pub(crate) total_blocks: Option<Arc<AtomicU64>>,
    /// Approvals runtime for the streaming hold path (moat-expansion W11-12).
    /// `None` = Ask stays on the folded-removal path (tests/legacy sites).
    pub(crate) approvals_runtime: Option<Arc<crate::streaming::ApprovalsRuntime>>,
    /// License policy snapshot for the approval_flow gate.
    /// The request's Judge lease (§10.7.1); `None` keeps the template's gate.
    pub(crate) provider_credentials:
        Option<Arc<mw_core::provider_credentials::PreparedProviderCredentials>>,
    pub(crate) wrapper_credentials:
        Option<Arc<mw_core::wrapper_credentials::PreparedWrapperCredentials>>,
    pub(crate) logging_snapshot: Option<Arc<mw_core::logging_runtime::PreparedLogging>>,
    /// Kill-switch handle (active switch forces Ask to deny-fold).
    pub(crate) approvals_kill_switch: Option<Arc<mw_core::kill_switch::KillSwitchState>>,
    /// Request-scoped approvals entitlement snapshot.
    pub(crate) approvals_entitled: Option<Arc<RwLock<bool>>>,
    pub(crate) session_denial_tracker: Option<Arc<mw_core::SessionDenialTracker>>,
    pub(crate) session_is_explicit: bool,
    /// Agent working directory for judge file reads (header or request).
    pub(crate) judge_client_root: Option<crate::judge_files::JudgeClientRoot>,
    /// The request's terminal identity (user04): display only, stamped on
    /// its audit rows. Never a judge input; never changes the judge root.
    pub(crate) client_identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
    /// Optional redacted correlation context for out-of-process extensions.
    pub(crate) client_context: Option<mw_core::types::ClientContext>,
    /// Wave H2: per-request remote wrapper peer selection and caller IP.
    pub(crate) wrapper_peer: WrapperPeerContext,
    pub(crate) approval_scope: mw_core::approvals::ApprovalScope,
    /// The session/global mode that shaped this request's enforcement (U1):
    /// display only, stamped on its audit rows.
    pub(crate) enforcement_mode: Option<crate::hook_gateway::session_modes::EnforcementMode>,
    /// The endpoint the client called, for its danger-tier ceiling (14.8).
    pub(crate) served_endpoint: mw_core::policy_rules::ServedEndpoint,
    /// Deferred health/strike settlement tracker (never healed before body outcome).
    pub(crate) health_outcome: Option<BindingHealthOutcomeTracker>,
}

#[derive(Debug)]
enum BufferedBodyError {
    Allocation(allocation_failure::BufferedFailure),
    StrictResponseRejected { code: &'static str, message: String },
}

fn strict_response_rejected_response(
    code: &str,
    message: &str,
    target_protocol: crate::protocol_bridge::WireProtocol,
) -> Response {
    let body = wire_error_body(message, "api_error", code, "api_error", target_protocol);
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .expect("strict response rejection should build")
}

pub(crate) async fn provider_response(context: ProviderResponseContext<'_>) -> Response {
    provider_response_inner(context, None, None).await
}

async fn provider_response_inner(
    mut context: ProviderResponseContext<'_>,
    notice_marker: Option<String>,
    responses_tool_names: Option<Arc<crate::protocol_bridge::ResponsesToolNames>>,
) -> Response {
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
        route_key,
        session_id,
        trace_id,
        pipeline,
        wrapper,
        judge_concurrency,
        audit_store,
        observability_store,
        trace_store,
        session_replay_store,
        error_store,
        total_blocks,
        approvals_runtime,
        provider_credentials,
        wrapper_credentials,
        logging_snapshot,
        approvals_kill_switch,
        approvals_entitled,
        session_denial_tracker,
        session_is_explicit,
        judge_client_root,
        client_identity,
        client_context,
        wrapper_peer,
        approval_scope,
        enforcement_mode,
        served_endpoint,
        context_fit,
        health_outcome,
    } = context;
    let _ = (
        &approvals_runtime,
        &approvals_kill_switch,
        &approvals_entitled,
    );
    // Passively observe `/goal ...`, `/goal cancel`, and fresh-conversation
    // resets on EVERY proxied turn (including non-tool and heuristic-allowed turns).
    let proxy_goal_scope = pipeline.session_goals().map(|goals| {
        let scope = match goals.try_observe_proxy_turn(
            session_is_explicit,
            &entry.name,
            &session_id,
            request_body,
            true,
            config,
            current_unix_time().try_into().unwrap_or_default(),
        ) {
            Ok((scope, _)) => scope,
            Err(err) => {
                tracing::warn!(error = %err, "failed to observe/persist proxy session goal");
                crate::session_goal::SessionGoalStore::proxy_scope_key(
                    session_is_explicit,
                    &entry.name,
                    &session_id,
                    request_body,
                )
            }
        };
        (Arc::clone(goals), scope)
    });
    let ForwardedResponse {
        status,
        headers,
        body,
        prefix_bytes,
        opening_error: _,
        precollected_bridged_sse: _,
    } = response;
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut file_lease_warning_header: Option<String> = None;
    let mut estimated_cost_usd_for_header: Option<f64> = None;
    let body = match body {
        ForwardedBody::Bytes(body) => {
            record_context_validation(&error_store, status, &body, &entry.name, trace_id);
            let buffered_started_at = current_unix_time_millis();
            let buffered_result = Box::pin(provider_buffered_body_with_file_lease(
                BufferedProviderResponse {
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
                    route_key: route_key.clone(),
                    session_id: &session_id,
                    trace_id,
                    pipeline,
                    context_fit: context_fit.clone(),
                    wrapper,
                    observability_store: observability_store.clone(),
                    trace_store: trace_store.clone(),
                    session_replay_store: session_replay_store.clone(),
                    total_blocks,
                    approvals_runtime,
                    provider_credentials,
                    wrapper_credentials,
                    logging_snapshot,
                    approvals_kill_switch,
                    approvals_entitled,
                    session_denial_tracker: session_denial_tracker.clone(),
                    session_is_explicit,
                    judge_client_root,
                    client_identity,
                    client_context,
                    wrapper_peer,
                    approval_scope,
                    enforcement_mode,
                    served_endpoint,
                    status,
                    responses_tool_names,
                },
            ))
            .await;
            let (body_bytes, limit_exceeded, file_lease_warning) = match buffered_result {
                Ok(result) => result,
                Err(BufferedBodyError::Allocation(failure)) => {
                    return Box::pin(allocation_failure::buffered_response(
                        allocation_failure::BufferedFailureContext {
                            failure,
                            protocol: client_protocol,
                            entry,
                            config,
                            request_body,
                            route_canonical,
                            session_id: &session_id,
                            trace_id,
                            started_at: buffered_started_at,
                            error_store: &error_store,
                            trace_store: &trace_store,
                            replay_store: &session_replay_store,
                        },
                    ))
                    .await;
                }
                Err(BufferedBodyError::StrictResponseRejected { code, message }) => {
                    return strict_response_rejected_response(code, &message, client_protocol);
                }
            };
            if let Some((goals, scope)) = &proxy_goal_scope
                && status.is_success()
                && let Ok(val) = serde_json::from_slice::<Value>(&body_bytes)
            {
                let text = crate::session_goal::extract_assistant_text_from_response_value(&val);
                if !text.is_empty() {
                    let _ = goals.observe_assistant_response_text(scope, &text);
                }
            }
            if limit_exceeded && config.loop_prevention.drop_connection_on_denial_limit {
                return session_denial_dropped_response();
            }
            if let Some(tracker) = &health_outcome {
                if status.is_success() {
                    tracker.heal();
                } else {
                    tracker.disarm();
                }
            }
            file_lease_warning_header = file_lease_warning;
            if status.is_success() && config.proxy.expose_cost_headers {
                let route_model = route_canonical
                    .as_deref()
                    .or(route_key.as_deref())
                    .or_else(|| request_model(request_body))
                    .unwrap_or(&entry.model);
                estimated_cost_usd_for_header = compute_estimated_cost_usd_for_header(
                    config,
                    entry,
                    route_model,
                    route_canonical.as_deref(),
                    request_body,
                    Some(&body_bytes),
                );
            }
            Body::from(body_bytes)
        }
        ForwardedBody::Stream(upstream) => {
            if status.is_success() && config.proxy.expose_cost_headers {
                let route_model = route_canonical
                    .as_deref()
                    .or(route_key.as_deref())
                    .or_else(|| request_model(request_body))
                    .unwrap_or(&entry.model);
                estimated_cost_usd_for_header = compute_estimated_cost_usd_for_header(
                    config,
                    entry,
                    route_model,
                    route_canonical.as_deref(),
                    request_body,
                    None,
                );
            }
            provider_streaming_body_with_health_and_notice_marker(
                StreamingProviderResponse {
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
                    route_key,
                    session_id,
                    trace_id,
                    trace_store,
                    context_fit,
                    session_replay_store,
                    error_store,
                    judge_concurrency: judge_concurrency.clone(),
                    audit_store,
                    status,
                    observability_store: observability_store.clone(),
                    total_blocks,
                    approvals_runtime,
                    provider_credentials,
                    wrapper_credentials,
                    logging_snapshot,
                    approvals_kill_switch,
                    approvals_entitled,
                    session_denial_tracker,
                    session_is_explicit,
                    judge_client_root,
                    client_identity,
                    client_context,
                    wrapper_peer,
                    approval_scope,
                    enforcement_mode,
                    served_endpoint,
                    pipeline,
                },
                health_outcome,
                notice_marker,
                responses_tool_names,
            )
        }
    };
    let mut response = Response::builder()
        .status(status)
        .body(body)
        .expect("response with byte body should build");

    crate::forward::copy_safe_upstream_response_headers(&headers, response.headers_mut(), true);
    attach_file_lease_warning_header(&mut response, file_lease_warning_header.as_deref());
    if status.is_success()
        && let Some(cost_usd) = estimated_cost_usd_for_header
        && let Ok(val) = HeaderValue::from_str(&format!("{cost_usd:.6}"))
    {
        response.headers_mut().insert(
            header::HeaderName::from_static(ESTIMATED_COST_USD_HEADER),
            val,
        );
    }

    response
}

pub(crate) const MAX_BRIDGED_STREAM_BYTES: usize = 50 * 1024 * 1024;

/// Total time a buffered bridge collects a streamed upstream response
/// (after-0.2.0 item 5). The client gets nothing until the bridge completes,
/// so a long answer that is still streaming must not end at
/// `buffered_body_timeout_secs`, the budget for reading a body that is not
/// streamed; a higher `buffered_body_timeout_secs` still wins. A stall ends
/// sooner, at `stream_idle_timeout_secs`.
pub(crate) const MAX_BRIDGED_STREAM_SECS: u64 = 600;

/// Size and time bounds of one buffered bridged stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BridgedStreamBounds {
    max_bytes: usize,
    /// Time for the whole collection, never reset per chunk.
    total: Duration,
    /// Longest wait for the next chunk, or `None` for the total alone.
    idle: Option<Duration>,
}

impl BridgedStreamBounds {
    /// The production bounds of a streamed upstream body. `forward.rs` streams
    /// only an SSE response, ChatGPT SSE sent without its header, Gemini SSE
    /// and Ollama NDJSON (review #25588); any other body arrives already read,
    /// under `buffered_body_timeout_secs`. So every stream here gets
    /// [`MAX_BRIDGED_STREAM_SECS`] (or `buffered_body_timeout_secs` if higher)
    /// in total and `stream_idle_timeout_secs` between chunks.
    fn for_stream(buffered_body_timeout_secs: u64, stream_idle_timeout_secs: u64) -> Self {
        Self {
            max_bytes: MAX_BRIDGED_STREAM_BYTES,
            total: Duration::from_secs(buffered_body_timeout_secs.max(MAX_BRIDGED_STREAM_SECS)),
            idle: Some(Duration::from_secs(stream_idle_timeout_secs)),
        }
    }
}

/// After-0.2.0 item 5 (review #25598, review #25600): one count-only report
/// when the client goes away while the buffered bridge still collects the
/// upstream stream, before the client has received anything. The provider,
/// the two wire protocols, the seconds waited and the bytes received; never
/// content. Armed only around the collector.
struct BridgeClientGoneReport {
    error_store:
        Option<Arc<std::sync::Mutex<mw_core::observability::error_monitoring::ErrorStore>>>,
    provider: String,
    source: crate::protocol_bridge::WireProtocol,
    target: crate::protocol_bridge::WireProtocol,
    /// The collector's count of bytes received.
    received: AtomicUsize,
    started_at: std::time::Instant,
    trace_id: Uuid,
    armed: bool,
}

impl Drop for BridgeClientGoneReport {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        record_bridge_report(
            &self.error_store,
            ErrorSeverity::Info,
            "buffered_stream_client_gone",
            format!(
                "Protocol bridge for {}: the client went away after {}s while the bridge buffered the stream ({} bytes received; {:?} to {:?})",
                self.provider,
                self.started_at.elapsed().as_secs(),
                self.received.load(Ordering::Relaxed),
                self.source,
                self.target,
            ),
            self.trace_id,
        );
    }
}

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
    /// The total bound passed with the stream still open.
    TotalTimeout {
        after: Duration,
        bytes_received: usize,
    },
    /// No chunk arrived within the idle bound.
    IdleTimeout {
        idle: Duration,
        bytes_received: usize,
    },
}

/// [`collect_bridged_stream_counted`] with its own byte counter.
#[cfg(test)]
async fn collect_bridged_stream(
    upstream: reqwest::Response,
    prefix_bytes: Option<Vec<u8>>,
    source_protocol: crate::protocol_bridge::WireProtocol,
    parser_format: &ProviderFormat,
    bounds: BridgedStreamBounds,
    leakage: Option<&mut crate::output_leakage::runtime::LeakageObserver>,
) -> BridgedStreamOutcome {
    collect_bridged_stream_counted(
        upstream,
        prefix_bytes,
        source_protocol,
        parser_format,
        bounds,
        &AtomicUsize::new(0),
        leakage,
        true,
        true,
    )
    .await
}

/// [`collect_bridged_stream_within`] under `bounds.total`, which is never
/// reset per chunk; when it passes, a `TotalTimeout` with the bytes received
/// so far. `received` keeps that count, for the caller's report too.
#[allow(clippy::too_many_arguments)]
async fn collect_bridged_stream_counted(
    upstream: reqwest::Response,
    prefix_bytes: Option<Vec<u8>>,
    source_protocol: crate::protocol_bridge::WireProtocol,
    parser_format: &ProviderFormat,
    bounds: BridgedStreamBounds,
    received: &AtomicUsize,
    leakage: Option<&mut crate::output_leakage::runtime::LeakageObserver>,
    enforce_eof_integrity: bool,
    require_terminal_marker: bool,
) -> BridgedStreamOutcome {
    collect_bridged_stream_counted_with_detail(
        upstream,
        prefix_bytes,
        source_protocol,
        parser_format,
        bounds,
        received,
        leakage,
        enforce_eof_integrity,
        require_terminal_marker,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn collect_bridged_stream_counted_with_detail(
    upstream: reqwest::Response,
    prefix_bytes: Option<Vec<u8>>,
    source_protocol: crate::protocol_bridge::WireProtocol,
    parser_format: &ProviderFormat,
    bounds: BridgedStreamBounds,
    received: &AtomicUsize,
    leakage: Option<&mut crate::output_leakage::runtime::LeakageObserver>,
    enforce_eof_integrity: bool,
    require_terminal_marker: bool,
    in_band_error_detail: Option<&mut Option<crate::forward::OpeningSseError>>,
) -> BridgedStreamOutcome {
    match tokio::time::timeout(
        bounds.total,
        collect_bridged_stream_within(
            upstream,
            prefix_bytes,
            source_protocol,
            parser_format,
            bounds,
            received,
            leakage,
            enforce_eof_integrity,
            require_terminal_marker,
            in_band_error_detail,
        ),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => BridgedStreamOutcome::TotalTimeout {
            after: bounds.total,
            bytes_received: received.load(Ordering::Relaxed),
        },
    }
}

pub(crate) async fn precollect_bridged_stream_for_failover(
    response: &mut ForwardedResponse,
    source_protocol: crate::protocol_bridge::WireProtocol,
    target_protocol: crate::protocol_bridge::WireProtocol,
    parser_format: &ProviderFormat,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    safety_enabled: bool,
) -> Result<(), PrecollectFailure> {
    if matches!(response.body, ForwardedBody::Bytes(_)) {
        return Ok(());
    }
    let prefix_bytes = response.prefix_bytes.take();
    let body = std::mem::replace(&mut response.body, ForwardedBody::Bytes(Vec::new()));
    let ForwardedBody::Stream(upstream) = body else {
        response.body = body;
        return Ok(());
    };
    let bounds = BridgedStreamBounds::for_stream(
        timeouts.buffered_body_timeout_secs,
        timeouts.stream_idle_timeout_secs,
    );
    let enforce_eof_integrity = safety_enabled;
    let require_terminal_marker = safety_enabled
        && !(source_protocol == crate::protocol_bridge::WireProtocol::Responses
            && target_protocol == crate::protocol_bridge::WireProtocol::Responses);
    let mut detail: Option<crate::forward::OpeningSseError> = None;
    let outcome = collect_bridged_stream_counted_with_detail(
        upstream,
        prefix_bytes,
        source_protocol,
        parser_format,
        bounds,
        &AtomicUsize::new(0),
        None,
        enforce_eof_integrity,
        require_terminal_marker,
        Some(&mut detail),
    )
    .await;
    match outcome {
        BridgedStreamOutcome::Completed {
            body,
            buffered_stream,
        } => {
            response.body = ForwardedBody::Bytes(body);
            response.precollected_bridged_sse = Some(buffered_stream);
            Ok(())
        }
        BridgedStreamOutcome::InBandError { failure, .. } => {
            if let Some(opening) = detail {
                Err(PrecollectFailure {
                    context_overflow: opening.context_overflow,
                    upstream: crate::forward::UpstreamFailure {
                        message: opening.message,
                        retry_after_secs: opening.retry_after_secs,
                        quota_exhausted: opening.quota_exhausted,
                        status: opening.status,
                        ..crate::forward::UpstreamFailure::from(String::new())
                    },
                })
            } else {
                Err(PrecollectFailure {
                    context_overflow: false,
                    upstream: crate::forward::UpstreamFailure {
                        status: 503,
                        ..crate::forward::UpstreamFailure::from(format!(
                            "upstream returned 503: SSE {}",
                            failure.classification()
                        ))
                    },
                })
            }
        }
        BridgedStreamOutcome::ReadError(message) | BridgedStreamOutcome::CapExceeded(message) => {
            Err(PrecollectFailure {
                context_overflow: false,
                upstream: crate::forward::UpstreamFailure::from(message),
            })
        }
        BridgedStreamOutcome::TotalTimeout {
            after,
            bytes_received,
        } => Err(PrecollectFailure {
            context_overflow: false,
            upstream: crate::forward::UpstreamFailure::from(format!(
                "upstream buffered stream timeout after {}s ({bytes_received} bytes received)",
                after.as_secs()
            )),
        }),
        BridgedStreamOutcome::IdleTimeout {
            idle,
            bytes_received,
        } => Err(PrecollectFailure {
            context_overflow: false,
            upstream: crate::forward::UpstreamFailure::from(format!(
                "upstream buffered stream idle timeout: no data for {}s ({bytes_received} bytes received)",
                idle.as_secs()
            )),
        }),
    }
}

/// Incrementally collect a bridged upstream stream, detecting SSE terminal
/// events to stop early without waiting for EOF.
///
/// Uses a `pending` SSE buffer for incremental frame parsing and a `collected`
/// output buffer. The total bound is enforced by [`collect_bridged_stream`]
/// around this function; `received` keeps the bytes received for its report.
/// With `bounds.idle`, each wait for the next chunk is bounded too.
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
/// On no chunk within `bounds.idle`: return `IdleTimeout`.
#[allow(clippy::too_many_arguments)]
async fn collect_bridged_stream_within(
    upstream: reqwest::Response,
    prefix_bytes: Option<Vec<u8>>,
    source_protocol: crate::protocol_bridge::WireProtocol,
    parser_format: &ProviderFormat,
    bounds: BridgedStreamBounds,
    received: &AtomicUsize,
    mut leakage: Option<&mut crate::output_leakage::runtime::LeakageObserver>,
    enforce_eof_integrity: bool,
    require_terminal_marker: bool,
    mut in_band_error_detail: Option<&mut Option<crate::forward::OpeningSseError>>,
) -> BridgedStreamOutcome {
    use futures::StreamExt as _;

    let max_bytes = bounds.max_bytes;
    let upstream_headers = upstream.headers().clone();
    let upstream_declared_sse = crate::forward::is_sse_response(&upstream_headers);
    let inspect_errors = upstream.status().is_success();
    let mut bytes_received = 0usize;

    let mut collected: Vec<u8> = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut saw_chat_finish_reason = false;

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
        received.store(bytes_received, Ordering::Relaxed);
        pending.extend_from_slice(prefix);
        let frames = drain_complete_sse_events(&mut pending);
        for frame in &frames {
            if crate::stream_sse::parse_sse_strict(frame).is_err() {
                return BridgedStreamOutcome::ReadError(
                    "upstream SSE frame contained invalid UTF-8 bytes".to_string(),
                );
            }
            let disposition = stream_failure::classify_frame(frame, source_protocol, parser_format);
            if inspect_errors && let Some(NativeStreamDisposition::Failed(failure)) = disposition {
                if let Some(detail_slot) = in_band_error_detail.as_deref_mut()
                    && let Some(sse) = parse_sse(frame)
                {
                    *detail_slot = crate::forward::classify_opening_sse_frame(
                        parser_format,
                        &sse,
                        &upstream_headers,
                    );
                }
                return BridgedStreamOutcome::InBandError {
                    failure: failure.kind,
                    bytes_received,
                };
            }
            if let Some(observer) = leakage.as_mut() {
                observer.observe_sse(frame).await;
            }
            if source_protocol == crate::protocol_bridge::WireProtocol::ChatCompletions
                && chat_sse_frame_has_finish_reason(frame)
            {
                saw_chat_finish_reason = true;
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
        let next = match bounds.idle {
            Some(idle) => match tokio::time::timeout(idle, stream.next()).await {
                Ok(next) => next,
                Err(_) => {
                    return BridgedStreamOutcome::IdleTimeout {
                        idle,
                        bytes_received,
                    };
                }
            },
            None => stream.next().await,
        };
        match next {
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
                received.store(bytes_received, Ordering::Relaxed);
                pending.extend_from_slice(&chunk);
                let frames = drain_complete_sse_events(&mut pending);
                for frame in &frames {
                    if crate::stream_sse::parse_sse_strict(frame).is_err() {
                        return BridgedStreamOutcome::ReadError(
                            "upstream SSE frame contained invalid UTF-8 bytes".to_string(),
                        );
                    }
                    let disposition =
                        stream_failure::classify_frame(frame, source_protocol, parser_format);
                    if inspect_errors
                        && let Some(NativeStreamDisposition::Failed(failure)) = disposition
                    {
                        if let Some(detail_slot) = in_band_error_detail.as_deref_mut()
                            && let Some(sse) = parse_sse(frame)
                        {
                            *detail_slot = crate::forward::classify_opening_sse_frame(
                                parser_format,
                                &sse,
                                &upstream_headers,
                            );
                        }
                        return BridgedStreamOutcome::InBandError {
                            failure: failure.kind,
                            bytes_received,
                        };
                    }
                    if let Some(observer) = leakage.as_mut() {
                        observer.observe_sse(frame).await;
                    }
                    if source_protocol == crate::protocol_bridge::WireProtocol::ChatCompletions
                        && chat_sse_frame_has_finish_reason(frame)
                    {
                        saw_chat_finish_reason = true;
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
                // Drain any complete final event (e.g., blank line ending in lone CR)
                // or EOF-terminated frame without a trailing blank line.
                let mut saw_terminal_at_eof = false;
                let mut truncated_trailing_sse = false;
                if !pending.is_empty() {
                    if crate::stream_sse::is_one_complete_sse_event(&pending) {
                        if crate::stream_sse::parse_sse_strict(&pending).is_err() {
                            return BridgedStreamOutcome::ReadError(
                                "upstream SSE frame contained invalid UTF-8 bytes".to_string(),
                            );
                        }
                        let disposition = stream_failure::classify_frame(
                            &pending,
                            source_protocol,
                            parser_format,
                        );
                        if inspect_errors
                            && let Some(NativeStreamDisposition::Failed(failure)) = disposition
                        {
                            if let Some(detail_slot) = in_band_error_detail.as_deref_mut()
                                && let Some(sse) = parse_sse(&pending)
                            {
                                *detail_slot = crate::forward::classify_opening_sse_frame(
                                    parser_format,
                                    &sse,
                                    &upstream_headers,
                                );
                            }
                            return BridgedStreamOutcome::InBandError {
                                failure: failure.kind,
                                bytes_received,
                            };
                        }
                        if let Some(observer) = leakage.as_mut() {
                            observer.observe_sse(&pending).await;
                        }
                        if source_protocol == crate::protocol_bridge::WireProtocol::ChatCompletions
                            && chat_sse_frame_has_finish_reason(&pending)
                        {
                            saw_chat_finish_reason = true;
                        }
                        if is_terminal_sse_event(&pending, source_protocol)
                            || matches!(
                                disposition,
                                Some(
                                    NativeStreamDisposition::Completed
                                        | NativeStreamDisposition::Incomplete(_)
                                )
                            )
                        {
                            saw_terminal_at_eof = true;
                        }
                        collected.extend_from_slice(&pending);
                    } else {
                        if (upstream_declared_sse || pending.contains(&b':'))
                            && crate::stream_sse::parse_sse_strict(&pending).is_err()
                        {
                            return BridgedStreamOutcome::ReadError(
                                "upstream SSE frame contained invalid UTF-8 bytes".to_string(),
                            );
                        }
                        if inspect_errors
                            && let Some(NativeStreamDisposition::Failed(failure)) =
                                stream_failure::classify_frame(
                                    &pending,
                                    source_protocol,
                                    parser_format,
                                )
                        {
                            if let Some(detail_slot) = in_band_error_detail.as_deref_mut()
                                && let Some(sse) = parse_sse(&pending)
                            {
                                *detail_slot = crate::forward::classify_opening_sse_frame(
                                    parser_format,
                                    &sse,
                                    &upstream_headers,
                                );
                            }
                            return BridgedStreamOutcome::InBandError {
                                failure: failure.kind,
                                bytes_received,
                            };
                        }
                        if let Some(observer) = leakage.as_mut() {
                            observer.observe_sse(&pending).await;
                        }
                        collected.extend_from_slice(&pending);
                        if upstream_declared_sse
                            || (serde_json::from_slice::<Value>(&collected).is_err()
                                && String::from_utf8_lossy(&collected).contains("data:"))
                        {
                            truncated_trailing_sse = true;
                        }
                    }
                }
                let buffered_stream = !upstream_declared_sse
                    && serde_json::from_slice::<Value>(&collected).is_err()
                    && String::from_utf8_lossy(&collected).contains("data:");
                let is_sse_stream = upstream_declared_sse || buffered_stream;
                let requires_terminal_marker = matches!(
                    parser_format,
                    ProviderFormat::OpenAI
                        | ProviderFormat::Anthropic
                        | ProviderFormat::OpenAIResponses
                );
                let has_terminal_marker = saw_terminal_at_eof
                    || (source_protocol == crate::protocol_bridge::WireProtocol::ChatCompletions
                        && saw_chat_finish_reason);
                if inspect_errors
                    && enforce_eof_integrity
                    && is_sse_stream
                    && requires_terminal_marker
                    && (truncated_trailing_sse || (require_terminal_marker && !has_terminal_marker))
                {
                    return BridgedStreamOutcome::ReadError(
                        "upstream SSE stream ended prematurely without a terminal event"
                            .to_string(),
                    );
                }
                return BridgedStreamOutcome::Completed {
                    body: collected,
                    buffered_stream,
                };
            }
        }
    }
}

fn chat_sse_frame_has_finish_reason(raw_event: &[u8]) -> bool {
    let Ok(Some(sse)) = crate::stream_sse::parse_sse_strict(raw_event) else {
        return false;
    };
    let data = sse.data.trim();
    if data.is_empty() || data == "[DONE]" {
        return false;
    }
    let Ok(value) = serde_json::from_str::<Value>(data) else {
        return false;
    };
    value
        .pointer("/choices/0/finish_reason")
        .or_else(|| value.pointer("/choices/0/finishReason"))
        .and_then(Value::as_str)
        .is_some_and(|reason| !matches!(reason, "network_error" | "error"))
}

/// Check if a complete SSE event frame is a terminal event for the given
/// protocol. JSON `data.type` is strictly authoritative over `sse.event` (Bug 4).
fn is_terminal_sse_event(raw_event: &[u8], protocol: crate::protocol_bridge::WireProtocol) -> bool {
    let Ok(Some(sse)) = crate::stream_sse::parse_sse_strict(raw_event) else {
        return false;
    };
    let data = sse.data.trim();
    match protocol {
        crate::protocol_bridge::WireProtocol::Responses => {
            if !data.is_empty() && data != "[DONE]" {
                if let Ok(value) = serde_json::from_str::<Value>(data) {
                    let event_type = value
                        .get("type")
                        .and_then(Value::as_str)
                        .or(sse.event.as_deref());
                    return matches!(
                        event_type,
                        Some("response.completed" | "response.done" | "response.incomplete")
                    );
                }
                return false;
            }
            matches!(
                sse.event.as_deref(),
                Some("response.completed" | "response.done" | "response.incomplete")
            )
        }
        crate::protocol_bridge::WireProtocol::Messages => {
            if !data.is_empty() && data != "[DONE]" {
                if let Ok(value) = serde_json::from_str::<Value>(data) {
                    let event_type = value
                        .get("type")
                        .and_then(Value::as_str)
                        .or(sse.event.as_deref());
                    return event_type == Some("message_stop");
                }
                return false;
            }
            sse.event.as_deref() == Some("message_stop")
        }
        crate::protocol_bridge::WireProtocol::ChatCompletions => data == "[DONE]",
    }
}

pub(crate) async fn provider_response_bridged(
    context: ProviderResponseContext<'_>,
    source_protocol: crate::protocol_bridge::WireProtocol,
    target_protocol: crate::protocol_bridge::WireProtocol,
    requested_model: &str,
    stream_response: bool,
) -> Response {
    Box::pin(provider_response_bridged_with_request(
        context,
        source_protocol,
        target_protocol,
        requested_model,
        stream_response,
        None,
        false,
    ))
    .await
}

/// `allow_streaming_bridge` is true only for an HTTP Responses client. It
/// comes from the handler's route, never from the request, so a WebSocket
/// client keeps the buffered bridge (plan B1).
pub(crate) fn provider_response_bridged_with_request<'a>(
    mut context: ProviderResponseContext<'a>,
    source_protocol: crate::protocol_bridge::WireProtocol,
    target_protocol: crate::protocol_bridge::WireProtocol,
    requested_model: &'a str,
    stream_response: bool,
    client_request_body: Option<&'a Value>,
    allow_streaming_bridge: bool,
) -> std::pin::Pin<Box<dyn Future<Output = Response> + Send + 'a>> {
    Box::pin(async move {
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
            let responses_tool_names =
                (target_protocol == crate::protocol_bridge::WireProtocol::Responses).then(|| {
                    Arc::new(crate::protocol_bridge::ResponsesToolNames::from_request(
                        client_request_body,
                    ))
                });
            let response =
                Box::pin(provider_response_inner(context, None, responses_tool_names)).await;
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
            let contiguous_tools = context.config.enabled && !context.config.audit_only;
            let notice_marker = contiguous_tools.then(|| Uuid::new_v4().to_string());
            let responses_tool_names =
                crate::protocol_bridge::ResponsesToolNames::from_request(client_request_body);
            let encoder_context = crate::bridge_responses_encoder::EncoderContext {
                requested_model: requested_model.to_string(),
                contiguous_tools,
                notice_marker: notice_marker.clone(),
                max_incomplete_event_bytes: context.config.streaming.max_incomplete_event_bytes,
                error_store: context.error_store.clone(),
                trace_id: context.trace_id,
                session_id: context.session_id.clone(),
                provider_name: context.entry.name.clone(),
                provider_model: upstream_request_model(context.entry, requested_model).to_string(),
                route_model: requested_model.to_string(),
                tool_names: responses_tool_names.clone(),
            };
            let (mut parts, body) = Box::pin(provider_response_inner(
                context,
                notice_marker,
                Some(Arc::new(responses_tool_names)),
            ))
            .await
            .into_parts();
            // The body is re-encoded: upstream length, type and encoding no
            // longer describe it.
            let upstream_headers = std::mem::take(&mut parts.headers);
            let mut response = Response::from_parts(parts, body);
            copy_bridged_headers(&upstream_headers, &mut response, true);
            return crate::bridge_responses_encoder::encode(response, encoder_context);
        }
        if matches!(&context.response.body, ForwardedBody::Stream(_))
            && should_stream_messages_bridge(
                stream_response,
                StatusCode::from_u16(context.response.status).unwrap_or(StatusCode::BAD_GATEWAY),
                source_protocol,
                target_protocol,
                context.entry,
                &context.parser_format,
            )
        {
            // Bug 13d: stream Chat/Responses <-> Messages incrementally through
            // the native safety pipeline, then re-encode frame-by-frame.
            let encoder_context = crate::bridge_messages_encoder::MessagesBridgeEncoderContext {
                source_protocol,
                target_protocol,
                requested_model: requested_model.to_string(),
                enforce_canonical_json: context.config.enabled && !context.config.audit_only,
                max_incomplete_event_bytes: context.config.streaming.max_incomplete_event_bytes,
                error_store: context.error_store.clone(),
                trace_id: context.trace_id,
                session_id: context.session_id.clone(),
                provider_name: context.entry.name.clone(),
                provider_model: upstream_request_model(context.entry, requested_model).to_string(),
            };
            let (mut parts, body) = Box::pin(provider_response(context)).await.into_parts();
            let upstream_headers = std::mem::take(&mut parts.headers);
            let mut response = Response::from_parts(parts, body);
            copy_bridged_headers(&upstream_headers, &mut response, true);
            return crate::bridge_messages_encoder::encode(response, encoder_context);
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
            route_key,
            session_id,
            trace_id,
            pipeline,
            wrapper,
            judge_concurrency,
            audit_store,
            observability_store,
            trace_store,
            session_replay_store,
            error_store,
            total_blocks,
            approvals_runtime,
            provider_credentials,
            wrapper_credentials,
            logging_snapshot,
            approvals_kill_switch,
            approvals_entitled,
            session_denial_tracker,
            session_is_explicit,
            judge_client_root,
            client_identity,
            client_context,
            wrapper_peer,
            approval_scope,
            enforcement_mode,
            served_endpoint,
            context_fit,
            health_outcome,
        } = context;
        let _ = (&approvals_runtime, &approvals_entitled);
        // Passively observe `/goal ...`, `/goal cancel`, and fresh-conversation
        // resets on ALL cross-protocol bridged & buffered-SSE turns (including
        // non-tool and heuristic-allowed turns).
        let bridged_goal_scope = pipeline.session_goals().map(|goals| {
            let scope = match goals.try_observe_proxy_turn(
                session_is_explicit,
                &entry.name,
                &session_id,
                request_body,
                true,
                config,
                current_unix_time().try_into().unwrap_or_default(),
            ) {
                Ok((scope, _)) => scope,
                Err(err) => {
                    tracing::warn!(error = %err, "failed to observe/persist bridged session goal");
                    crate::session_goal::SessionGoalStore::proxy_scope_key(
                        session_is_explicit,
                        &entry.name,
                        &session_id,
                        request_body,
                    )
                }
            };
            (Arc::clone(goals), scope)
        });
        let ForwardedResponse {
            status,
            headers,
            body,
            prefix_bytes,
            opening_error: _,
            precollected_bridged_sse,
        } = response;
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
        let bridge_started_at = current_unix_ms();
        let outcome = match body {
            ForwardedBody::Bytes(body) => {
                let buffered_stream = precollected_bridged_sse.unwrap_or_else(|| {
                    serde_json::from_slice::<Value>(&body).is_err()
                        && String::from_utf8_lossy(&body).contains("data:")
                });
                if status.is_success()
                    && precollected_bridged_sse.is_some()
                    && let Some(observer) = leakage.as_mut()
                {
                    let mut offset = 0usize;
                    while let Some((start, end)) =
                        crate::stream_sse::next_sse_event_bounds(&body, offset, true)
                    {
                        observer.observe_sse(&body[start..end]).await;
                        offset = end;
                    }
                }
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
                        route_canonical: route_canonical.clone(),
                        route_key: route_key.clone(),
                        dlp_notice: dlp_notice.clone(),
                        session_id,
                        trace_id,
                        judge_concurrency,
                        audit_store,
                        status,
                        observability_store,
                        trace_store,
                        session_replay_store,
                        error_store,
                        total_blocks,
                        approvals_runtime,
                        provider_credentials,
                        wrapper_credentials,
                        logging_snapshot,
                        // Remediation M3: the bridge Ask arm gets the kill-switch
                        // gate (deny-fold) exactly like the native path.
                        approvals_kill_switch,
                        // Match native streaming assembly: a missing mirror is
                        // fail-closed once an approvals runtime is attached.
                        approvals_entitled: Some(
                            approvals_entitled.unwrap_or_else(|| Arc::new(RwLock::new(false))),
                        ),
                        session_denial_tracker,
                        session_is_explicit,
                        judge_client_root,
                        client_identity,
                        client_context,
                        wrapper_peer,
                        approval_scope,
                        enforcement_mode,
                        served_endpoint,
                        // S9b: the bridge evaluates on the admitted template.
                        pipeline,
                        health_outcome,
                    };
                    let body = bridge_streaming_body(bridge_context);
                    let mut response = Response::builder()
                        .status(status)
                        .body(body)
                        .expect("bridge streaming response should build");
                    copy_bridged_headers(&headers, &mut response, true);
                    attach_estimated_cost_header(
                        &mut response,
                        config,
                        entry,
                        route_key.as_deref(),
                        route_canonical.as_deref(),
                        request_body,
                        None,
                    );
                    return response;
                }
                let started_at = current_unix_ms();
                let mut cancellation = BufferedBridgeCancellation {
                    progress: None,
                    record: config.enabled.then(|| {
                        OwnedReplayRecord {
                            store: session_replay_store.clone(),
                            entry: entry.clone(),
                            config: config.clone(),
                            request_body: request_body.cloned(),
                            // No response has been handed to the client, and upstream
                            // fragments have not yet passed through safety evaluation.
                            response_body: Vec::new(),
                            session_id: session_id.clone(),
                            trace_id: Uuid::nil(),
                            trace_storage_receipt: None,
                            status: StatusCode::from_u16(499).expect("499 is a valid status"),
                            evaluations: Vec::new(),
                            latency_ms: 0,
                            route_canonical: route_canonical.clone(),
                        }
                    }),
                    trace: (!trace_id.is_nil()).then(|| Trace {
                        reasoning_effort: crate::forward::reasoning_effort_resolution(
                            entry,
                            request_body,
                        ),
                        // The fit belongs to the attempt that was served; this
                        // salvage trace records that no answer was delivered.
                        context_fit: None,
                        trace_id,
                        spans: vec![TraceSpan {
                            span_id: Uuid::new_v4(),
                            trace_id,
                            parent_span_id: None,
                            stage: TraceStage::ResponseStream,
                            started_at,
                            duration_ms: 0,
                            status: SpanStatus::Skipped,
                        }],
                        started_at,
                        completed_at: None,
                        tool_call_count: 0,
                        wire_format: entry.format.as_wire_format().to_string(),
                        upstream_provider_name: entry.name.clone(),
                        upstream_model: upstream_request_model(entry, requested_model).into(),
                        route_model: route_canonical
                            .clone()
                            .unwrap_or_else(|| requested_model.to_string()),
                    }),
                    trace_store: trace_store.clone(),
                    observability_store: observability_store.clone(),
                    started_at: std::time::Instant::now(),
                };
                let bounds = BridgedStreamBounds::for_stream(
                    config.upstream_timeouts.buffered_body_timeout_secs,
                    config.upstream_timeouts.stream_idle_timeout_secs,
                );
                let mut client_gone = BridgeClientGoneReport {
                    error_store: error_store.clone(),
                    provider: entry.name.clone(),
                    source: source_protocol,
                    target: target_protocol,
                    received: AtomicUsize::new(0),
                    started_at: std::time::Instant::now(),
                    trace_id,
                    armed: true,
                };
                let enforce_eof_integrity = config.enabled;
                let require_terminal_marker = config.enabled
                    && !(source_protocol == crate::protocol_bridge::WireProtocol::Responses
                        && target_protocol == crate::protocol_bridge::WireProtocol::Responses);
                let outcome = Box::pin(collect_bridged_stream_counted(
                    upstream,
                    prefix_bytes,
                    source_protocol,
                    &parser_format,
                    bounds,
                    &client_gone.received,
                    if status.is_success() {
                        leakage.as_mut()
                    } else {
                        None
                    },
                    enforce_eof_integrity,
                    require_terminal_marker,
                ))
                .await;
                client_gone.armed = false;
                // A received terminal outcome belongs to the normal/error path;
                // only cancellation while awaiting the collector owns a 499 record.
                cancellation.disarm();
                outcome
            }
        };
        let (raw_body, buffered_stream) = match outcome {
            BridgedStreamOutcome::Completed {
                body,
                buffered_stream,
            } => (body, buffered_stream),
            BridgedStreamOutcome::ReadError(message) => {
                if let Some(tracker) = &health_outcome {
                    tracker.cool_stream_error(503, &message, false);
                }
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
                if let Some(tracker) = &health_outcome {
                    tracker.cool_stream_error(503, &message, false);
                }
                record_bridge_report(
                    &error_store,
                    ErrorSeverity::Error,
                    "stream_size_limit",
                    format!("Protocol bridge failed for {}: {message}", entry.name),
                    trace_id,
                );
                return bridge_error_response(message, target_protocol);
            }
            BridgedStreamOutcome::TotalTimeout {
                after,
                bytes_received,
            } => {
                let message = format!(
                    "upstream buffered stream timeout after {}s ({bytes_received} bytes received)",
                    after.as_secs()
                );
                if let Some(tracker) = &health_outcome {
                    tracker.cool_stream_error(503, &message, false);
                }
                record_bridge_report(
                    &error_store,
                    ErrorSeverity::Error,
                    "buffered_stream_timeout",
                    format!("Protocol bridge failed for {}: {message}", entry.name),
                    trace_id,
                );
                return bridge_error_response(message, target_protocol);
            }
            BridgedStreamOutcome::IdleTimeout {
                idle,
                bytes_received,
            } => {
                let message = format!(
                    "upstream buffered stream idle timeout: no data for {}s ({bytes_received} bytes received)",
                    idle.as_secs()
                );
                if let Some(tracker) = &health_outcome {
                    tracker.cool_stream_error(503, &message, false);
                }
                record_bridge_report(
                    &error_store,
                    ErrorSeverity::Error,
                    "buffered_stream_idle",
                    format!("Protocol bridge failed for {}: {message}", entry.name),
                    trace_id,
                );
                return bridge_error_response(message, target_protocol);
            }
            BridgedStreamOutcome::InBandError {
                failure,
                bytes_received,
            } => {
                if let Some(tracker) = &health_outcome {
                    tracker.cool_native_stream_failure(NativeStreamFailure {
                        kind: failure,
                        context_overflow: false,
                    });
                }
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
                    trace_store: &trace_store,
                    replay_store: &session_replay_store,
                })
                .await;
            }
        };
        let collapsed = if !config.enabled
            && source_protocol == crate::protocol_bridge::WireProtocol::Responses
        {
            responses_sse_to_final_body_with_policy(&raw_body, false)
        } else {
            crate::protocol_bridge::collapse_stream(source_protocol, &raw_body)
        };
        let collapsed = match collapsed {
            Ok(body) => body,
            Err(error) => {
                if let Some(tracker) = &health_outcome {
                    tracker.cool_stream_error(
                        503,
                        format!("upstream stream conversion failed: {error}"),
                        false,
                    );
                }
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
            if let Some(tracker) = &health_outcome {
                tracker.disarm();
            }
            return response;
        }

        let buffered_started_at = current_unix_time_millis();
        let buffered_result = Box::pin(provider_buffered_body_with_file_lease(
            BufferedProviderResponse {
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
                route_key: route_key.clone(),
                session_id: &session_id,
                trace_id,
                pipeline,
                context_fit: context_fit.clone(),
                wrapper,
                observability_store: observability_store.clone(),
                trace_store: trace_store.clone(),
                session_replay_store: session_replay_store.clone(),
                total_blocks,
                // The buffered bridge is a buffered response: like the native buffered
                // path it never holds, but an Ask must still reach the approvals
                // runtime (queue fallback, receipt, consume-once pre-approval) instead
                // of folding silently with no pending entry.
                approvals_runtime,
                provider_credentials,
                wrapper_credentials,
                logging_snapshot,
                approvals_kill_switch,
                approvals_entitled,
                session_denial_tracker,
                session_is_explicit,
                judge_client_root,
                client_identity,
                client_context,
                wrapper_peer,
                approval_scope,
                enforcement_mode,
                served_endpoint,
                status,
                responses_tool_names: (source_protocol
                    == crate::protocol_bridge::WireProtocol::ChatCompletions
                    && target_protocol == crate::protocol_bridge::WireProtocol::Responses)
                    .then(|| {
                        Arc::new(crate::protocol_bridge::ResponsesToolNames::from_request(
                            client_request_body,
                        ))
                    }),
            },
        ))
        .await;
        let (processed, limit_exceeded, file_lease_warning) = match buffered_result {
            Ok(result) => result,
            Err(BufferedBodyError::Allocation(failure)) => {
                return Box::pin(allocation_failure::buffered_response(
                    allocation_failure::BufferedFailureContext {
                        failure,
                        protocol: target_protocol,
                        entry,
                        config,
                        request_body,
                        route_canonical,
                        session_id: &session_id,
                        trace_id,
                        started_at: buffered_started_at,
                        error_store: &error_store,
                        trace_store: &trace_store,
                        replay_store: &session_replay_store,
                    },
                ))
                .await;
            }
            Err(BufferedBodyError::StrictResponseRejected { code, message }) => {
                return strict_response_rejected_response(code, &message, target_protocol);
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
        if let Some((goals, scope)) = &bridged_goal_scope
            && status.is_success()
        {
            let text =
                crate::session_goal::extract_assistant_text_from_response_value(&source_value);
            if !text.is_empty() {
                let _ = goals.observe_assistant_response_text(scope, &text);
            }
        }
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
                if let Some(tracker) = &health_outcome {
                    tracker.cool_stream_error(
                        503,
                        format!("response conversion failed: {error}"),
                        false,
                    );
                }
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
                    if let Some(tracker) = &health_outcome {
                        tracker.cool_stream_error(
                            503,
                            format!("stream encoding failed: {error}"),
                            false,
                        );
                    }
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
                    if let Some(tracker) = &health_outcome {
                        tracker.cool_stream_error(
                            503,
                            format!("response encoding failed: {error}"),
                            false,
                        );
                    }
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

        let bridged_cost_usd = if status.is_success() && config.proxy.expose_cost_headers {
            let route_model = route_canonical
                .as_deref()
                .or(route_key.as_deref())
                .or_else(|| request_model(request_body))
                .unwrap_or(&entry.model);
            compute_estimated_cost_usd_for_header(
                config,
                entry,
                route_model,
                route_canonical.as_deref(),
                request_body,
                (!stream_response).then_some(final_body.as_slice()),
            )
        } else {
            None
        };
        let mut response = Response::builder()
            .status(status)
            .body(Body::from(final_body))
            .expect("protocol bridge response should build");
        copy_bridged_headers(&headers, &mut response, stream_response);
        attach_file_lease_warning_header(&mut response, file_lease_warning.as_deref());
        if status.is_success()
            && let Some(cost_usd) = bridged_cost_usd
            && let Ok(val) = HeaderValue::from_str(&format!("{cost_usd:.6}"))
        {
            response.headers_mut().insert(
                header::HeaderName::from_static(ESTIMATED_COST_USD_HEADER),
                val,
            );
        }
        if let Some(tracker) = &health_outcome {
            tracker.heal();
        }
        response
    })
}

pub(crate) const ESTIMATED_COST_USD_HEADER: &str = "x-modelwarden-estimated-cost-usd";

fn compute_estimated_cost_usd_for_header(
    config: &ModelWardenConfig,
    entry: &mw_core::types::ProviderEntry,
    route_model: &str,
    route_canonical: Option<&str>,
    request_body: Option<&serde_json::Value>,
    response_body: Option<&[u8]>,
) -> Option<f64> {
    if !config.proxy.expose_cost_headers {
        return None;
    }
    let now_unix = current_unix_time();
    if let Some(body_bytes) = response_body {
        let capture = StreamTokenUsage::from_json_body(body_bytes);
        if let Some((prompt_tokens, completion_tokens, cache)) = capture.parsed_usage_counts() {
            let lookup_model = route_canonical.unwrap_or(route_model);
            let fallback_table;
            let table = match config.pricing.table.as_ref() {
                Some(table) => table,
                None => {
                    fallback_table = mw_core::observability::pricing_catalog::empty_pricing_table();
                    &fallback_table
                }
            };
            let mut binding_models = std::collections::HashSet::with_capacity(2);
            binding_models.insert((entry.name.clone(), lookup_model.to_string()));
            binding_models.insert((entry.name.clone(), entry.model.clone()));
            let catalog = mw_core::observability::pricing_catalog::current_catalog_prices(
                config,
                table,
                &binding_models,
            );
            let computed = table.compute_cost_with_cache_at(
                &catalog,
                &entry.name,
                lookup_model,
                prompt_tokens,
                completion_tokens,
                cache,
                Some(&entry.model),
                now_unix,
            );
            if !computed.unpriced
                && computed
                    .currency
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case("USD"))
                && computed.total_cost.is_finite()
                && computed.total_cost >= 0.0
            {
                return Some(computed.total_cost);
            }
        }
    }
    let (est_cost, currency) = crate::handlers::estimate_request_budget_cost(
        config,
        std::slice::from_ref(entry),
        route_model,
        route_canonical,
        request_body,
        now_unix,
    );
    if currency
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case("USD"))
        && est_cost.is_finite()
        && est_cost >= 0.0
    {
        Some(est_cost)
    } else {
        None
    }
}

fn attach_estimated_cost_header(
    response: &mut Response,
    config: &ModelWardenConfig,
    entry: &mw_core::types::ProviderEntry,
    route_key: Option<&str>,
    route_canonical: Option<&str>,
    request_body: Option<&serde_json::Value>,
    response_body: Option<&[u8]>,
) {
    if !config.proxy.expose_cost_headers || !response.status().is_success() {
        return;
    }
    let route_model = route_canonical
        .or(route_key)
        .or_else(|| request_model(request_body))
        .unwrap_or(&entry.model);
    if let Some(cost_usd) = compute_estimated_cost_usd_for_header(
        config,
        entry,
        route_model,
        route_canonical,
        request_body,
        response_body,
    ) && let Ok(val) = HeaderValue::from_str(&format!("{cost_usd:.6}"))
    {
        response.headers_mut().insert(
            header::HeaderName::from_static(ESTIMATED_COST_USD_HEADER),
            val,
        );
    }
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

/// Incremental streaming bridge for `ChatCompletions <-> Messages` and
/// `Responses <-> Messages` (Antinomy #010 Bug 13d).
fn should_stream_messages_bridge(
    stream_response: bool,
    status: StatusCode,
    source: crate::protocol_bridge::WireProtocol,
    target: crate::protocol_bridge::WireProtocol,
    entry: &mw_core::types::ProviderEntry,
    parser_format: &ProviderFormat,
) -> bool {
    if !stream_response || !status.is_success() || native_terminal_closes_source(entry) {
        return false;
    }
    if !crate::bridge_messages_encoder::supports_incremental_pair(source, target) {
        return false;
    }
    match source {
        crate::protocol_bridge::WireProtocol::ChatCompletions => {
            *parser_format == ProviderFormat::OpenAI
        }
        crate::protocol_bridge::WireProtocol::Messages => {
            *parser_format == ProviderFormat::Anthropic
        }
        crate::protocol_bridge::WireProtocol::Responses => {
            *parser_format == ProviderFormat::OpenAIResponses
        }
    }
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

        // `allow` is false for WebSocket clients (B1).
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
    crate::forward::copy_safe_upstream_response_headers(headers, response.headers_mut(), false);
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
    responses_sse_to_final_body_with_policy(body, true)
}

fn responses_sse_to_final_body_with_policy(
    body: &[u8],
    enforce_completion: bool,
) -> Result<Vec<u8>, String> {
    let mut buffer = body.to_vec();
    let mut events = drain_complete_sse_events(&mut buffer);
    if !buffer.is_empty() {
        events.push(buffer);
    }

    let mut accumulator = ResponsesSseAccumulator::default();
    let mut saw_sse = false;
    for raw_event in events {
        let sse = match crate::stream_sse::parse_sse_strict(&raw_event) {
            Ok(Some(sse)) => sse,
            Ok(None) => continue,
            Err(error) => return Err(format!("invalid UTF-8 in Responses SSE: {error}")),
        };
        saw_sse = true;
        let data = sse.data.trim();
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        let value = crate::providers::parse_json_value_checking_tool_dups(data)
            .map_err(|error| format!("invalid Responses SSE JSON: {error}"))?;
        // Bug 4: JSON `data.type` is strictly authoritative over `sse.event`.
        let event_type = value
            .get("type")
            .and_then(Value::as_str)
            .or(sse.event.as_deref());
        accumulator.apply(event_type, &value);
        if accumulator.final_response.is_some() {
            break;
        }
    }

    if !saw_sse {
        return Ok(body.to_vec());
    }
    accumulator.finish(enforce_completion)
}

#[derive(Default)]
struct ResponsesSseAccumulator {
    final_response: Option<Value>,
    output: BTreeMap<usize, Value>,
    done_indices: std::collections::HashSet<usize>,
    conflict_indices: std::collections::HashSet<usize>,
}

impl ResponsesSseAccumulator {
    fn apply(&mut self, event_type: Option<&str>, value: &Value) {
        match event_type {
            Some("response.completed" | "response.done" | "response.incomplete") => {
                if let Some(response) = value.get("response") {
                    self.final_response = Some(response.clone());
                }
            }
            Some("response.failed") => {
                if let Some(mut response) = value.get("response").cloned() {
                    if response.get("status").is_none() {
                        response["status"] = json!("failed");
                    }
                    self.final_response = Some(response);
                } else {
                    self.final_response = Some(json!({
                        "status": "failed",
                        "output": [],
                        "error": value.get("error").cloned().unwrap_or_else(|| json!({"code": "upstream_failed", "message": "upstream response failed"})),
                    }));
                }
            }
            Some("response.output_item.added") => {
                if let Some(item) = value.get("item") {
                    self.output
                        .insert(responses_output_index(value), item.clone());
                }
            }
            Some("response.output_item.done") => {
                if let Some(item) = value.get("item") {
                    let index = responses_output_index(value);
                    self.output.insert(index, item.clone());
                    self.done_indices.insert(index);
                }
            }
            Some("response.output_text.delta") => {
                self.append_text_delta(value);
            }
            Some("response.output_text.done") => {
                self.set_text_done(value);
            }
            Some("response.refusal.delta") => {
                self.append_refusal_delta(value);
            }
            Some("response.refusal.done") => {
                self.set_refusal_done(value);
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

    fn append_refusal_delta(&mut self, value: &Value) {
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
        while content.len() <= content_index {
            content.push(json!({"type": "refusal", "refusal": ""}));
        }
        if let Some(block) = content
            .get_mut(content_index)
            .and_then(Value::as_object_mut)
        {
            block.insert("type".into(), json!("refusal"));
            match block.get_mut("refusal") {
                Some(Value::String(text)) => text.push_str(delta),
                _ => {
                    block.insert("refusal".into(), json!(delta));
                }
            }
        }
    }

    fn set_refusal_done(&mut self, value: &Value) {
        let Some(refusal) = value.get("refusal").and_then(Value::as_str) else {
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
        while content.len() <= content_index {
            content.push(json!({"type": "refusal", "refusal": ""}));
        }
        if let Some(block) = content
            .get_mut(content_index)
            .and_then(Value::as_object_mut)
        {
            block.insert("type".into(), json!("refusal"));
            block.insert("refusal".into(), json!(refusal));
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
        let index = responses_output_index(value);
        let input = value
            .get("input")
            .or_else(|| value.get("arguments"))
            .cloned()
            .unwrap_or_else(|| json!(""));
        let item = self
            .output
            .entry(index)
            .or_insert_with(responses_custom_item);
        ensure_custom_item_identity(item, value);
        if let Some(object) = item.as_object_mut() {
            // Defect #3: do NOT silently overwrite conflicting deltas and do
            // NOT mark `done_indices` here — only `response.output_item.done`
            // closes the item (uncompleted items are dropped on truncated EOF).
            let existing_nonempty = object
                .get("input")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            if let (Some(existing), Some(done_str)) = (existing_nonempty, input.as_str())
                && existing != done_str
            {
                self.conflict_indices.insert(index);
            }
            object.insert("input".into(), input);
        }
    }

    fn finish(self, enforce_completion: bool) -> Result<Vec<u8>, String> {
        let truncated = self.final_response.is_none();
        let mut response = self.final_response.unwrap_or_else(|| {
            // Bug 8: never mask a truncated SSE stream (missing response.completed/done)
            // as `"status": "completed"`.
            json!({
                "id": "resp-modelwarden-bridge",
                "object": "response",
                "created_at": current_unix_time(),
                "status": "incomplete",
                "incomplete_details": {"reason": "stream_truncated"}
            })
        });
        let output = self
            .output
            .into_iter()
            .filter(|(idx, item)| {
                if !enforce_completion {
                    return true;
                }
                if self.conflict_indices.contains(idx) {
                    return false;
                }
                if truncated && crate::builtin_items::is_client_executed_item(item) {
                    self.done_indices.contains(idx)
                } else {
                    true
                }
            })
            .map(|(_, item)| item)
            .collect::<Vec<_>>();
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
    route_key: Option<String>,
    session_id: &'a str,
    trace_id: Uuid,
    pipeline: Arc<crate::pipeline::template::PipelineTemplate>,
    /// The output cap the bridge lowered for this request, when it did.
    context_fit: Option<mw_core::observability::ContextFit>,
    behavioral_detector: Option<crate::pipeline::SharedBehavioralDetector>,
    wrapper: Arc<dyn WrapperClient + Send + Sync>,
    #[allow(dead_code)]
    status: StatusCode,
    observability_store: Option<Arc<RwLock<ObservabilityStore>>>,
    trace_store: Option<Arc<RwLock<TraceStore>>>,
    session_replay_store: Option<Arc<RwLock<SessionReplayStore>>>,
    total_blocks: Option<Arc<AtomicU64>>,
    /// Approvals runtime. The buffered path itself never holds (plan T12.2
    /// — process_response is atomic, in-band URL would be a receipt at
    /// best); the runtime is consulted for the pre-approval cache and queue
    /// receipt in `provider_buffered_body`.
    approvals_runtime: Option<Arc<crate::streaming::ApprovalsRuntime>>,
    /// Immutable request policy for licensed judge credentials.
    /// The request's Judge lease (§10.7.1); `None` keeps the template's gate.
    provider_credentials: Option<Arc<mw_core::provider_credentials::PreparedProviderCredentials>>,
    wrapper_credentials: Option<Arc<mw_core::wrapper_credentials::PreparedWrapperCredentials>>,
    logging_snapshot: Option<Arc<mw_core::logging_runtime::PreparedLogging>>,
    approvals_kill_switch: Option<Arc<mw_core::kill_switch::KillSwitchState>>,
    approvals_entitled: Option<Arc<RwLock<bool>>>,
    pub(crate) session_denial_tracker: Option<Arc<mw_core::SessionDenialTracker>>,
    pub(crate) session_is_explicit: bool,
    /// Agent working directory for judge file reads (header or request).
    pub(crate) judge_client_root: Option<crate::judge_files::JudgeClientRoot>,
    /// The request's terminal identity (user04), display only.
    pub(crate) client_identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
    /// Optional redacted correlation context for out-of-process extensions.
    pub(crate) client_context: Option<mw_core::types::ClientContext>,
    /// Wave H2: per-request remote wrapper peer selection and caller IP.
    pub(crate) wrapper_peer: WrapperPeerContext,
    pub(crate) approval_scope: mw_core::approvals::ApprovalScope,
    /// The session/global mode that shaped this request's enforcement (U1),
    /// display only.
    pub(crate) enforcement_mode: Option<crate::hook_gateway::session_modes::EnforcementMode>,
    /// The endpoint the client called, for its danger-tier ceiling (14.8).
    pub(crate) served_endpoint: mw_core::policy_rules::ServedEndpoint,
    /// Optional Responses->Chat collision-safe tool name map (`H24-01`).
    pub(crate) responses_tool_names: Option<Arc<crate::protocol_bridge::ResponsesToolNames>>,
}

async fn retained_trace_id(trace_store: &Option<Arc<RwLock<TraceStore>>>, requested: Uuid) -> Uuid {
    if requested.is_nil() {
        return Uuid::nil();
    }
    let Some(store) = trace_store else {
        return Uuid::nil();
    };
    if store.read().await.get(requested).is_some() {
        requested
    } else {
        Uuid::nil()
    }
}

/// The trace a tool-less answer gets when its output cap was fitted.
///
/// Deliberately outside the pipeline: `apply_pipeline`'s empty-call shortcut
/// returns the response without taking the per-session gate lock, a Judge
/// licence slot, the allocation and credential scopes or any evaluator, and a
/// fit only lowers an output cap, so nothing may be evaluated for it. The shape
/// is what `record_pipeline_trace` writes for a request that arrives with no
/// calls — one root safety span, no stage spans — with `context_fit` set. The
/// trace is written only when tracing is on (`trace_id` non-nil) and a store is
/// attached, exactly like the pipeline's own write.
///
/// Nothing here can fail or change the answer (Reviewer, r3): the function returns
/// `()`, holds no `Result`, unwraps nothing, and `TraceStore::push` neither
/// returns an error nor panics — the store logs its own persistence failures.
/// The response bytes returned by the shortcut are the upstream's, untouched.
async fn record_fitted_shortcut_trace(
    trace_store: Option<Arc<RwLock<TraceStore>>>,
    trace_id: Uuid,
    entry: &mw_core::types::ProviderEntry,
    parser_format: &ProviderFormat,
    request_body: Option<&serde_json::Value>,
    route_canonical: Option<&str>,
    context_fit: &mw_core::observability::ContextFit,
) {
    let Some(trace_store) = trace_store else {
        return;
    };
    if trace_id.is_nil() {
        return;
    }
    let started_at = current_unix_ms();
    let route_model = request_model(request_body).unwrap_or(&entry.model);
    let span = mw_core::observability::trace::make_span(
        trace_id,
        None,
        TraceStage::SafetyPipeline,
        started_at,
        0,
        SpanStatus::Success,
    );
    trace_store.write().await.push(Trace {
        reasoning_effort: crate::forward::reasoning_effort_resolution(entry, request_body),
        context_fit: Some(context_fit.clone()),
        trace_id,
        spans: vec![span],
        started_at,
        completed_at: Some(started_at),
        tool_call_count: 0,
        wire_format: audit_response_format(entry, parser_format)
            .as_wire_format()
            .to_string(),
        upstream_provider_name: entry.name.clone(),
        upstream_model: upstream_request_model(entry, route_model).into(),
        route_model: route_canonical.unwrap_or(route_model).to_string(),
    });
}

#[cfg_attr(not(test), allow(dead_code))]
async fn provider_buffered_body(
    context: BufferedProviderResponse<'_>,
) -> Result<(Vec<u8>, bool), BufferedBodyError> {
    provider_buffered_body_with_file_lease(context)
        .await
        .map(|(body, limit_exceeded, _)| (body, limit_exceeded))
}

async fn provider_buffered_body_with_file_lease(
    context: BufferedProviderResponse<'_>,
) -> Result<(Vec<u8>, bool, Option<String>), BufferedBodyError> {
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
        route_key,
        session_id,
        trace_id,
        pipeline,
        wrapper,
        status,
        observability_store,
        trace_store,
        session_replay_store,
        total_blocks,
        approvals_runtime: approvals_runtime_ref,
        provider_credentials,
        wrapper_credentials,
        logging_snapshot,
        approvals_kill_switch,
        approvals_entitled,
        session_denial_tracker,
        session_is_explicit,
        judge_client_root,
        client_identity,
        client_context,
        wrapper_peer,
        approval_scope,
        enforcement_mode,
        served_endpoint,
        context_fit,
        responses_tool_names,
    } = context;

    Ok(if config.enabled && status.is_success() {
        // Own a truthful cancellation outcome before the first asynchronous
        // bookkeeping write. The completed upstream bytes have not yet passed
        // through safety and must never be copied into a cancelled Replay.
        let started_at = std::time::Instant::now();
        let preprocessing_started_at = current_unix_ms();
        let mut replay_entry = entry.clone();
        replay_entry.format = audit_response_format(entry, &parser_format);
        let mut cancellation = BufferedBridgeCancellation {
            record: Some(OwnedReplayRecord {
                store: session_replay_store.clone(),
                entry: replay_entry.clone(),
                config: config.clone(),
                request_body: request_body.cloned(),
                response_body: Vec::new(),
                session_id: session_id.to_string(),
                trace_id: Uuid::nil(),
                trace_storage_receipt: None,
                status: StatusCode::from_u16(499).expect("499 is a valid status"),
                evaluations: Vec::new(),
                latency_ms: 0,
                route_canonical: route_canonical.clone(),
            }),
            progress: None,
            trace: (!trace_id.is_nil()).then(|| Trace {
                reasoning_effort: crate::forward::reasoning_effort_resolution(entry, request_body),
                context_fit: context_fit.clone(),
                trace_id,
                spans: vec![mw_core::observability::trace::make_span(
                    trace_id,
                    None,
                    TraceStage::ResponsePreprocessing,
                    preprocessing_started_at,
                    0,
                    SpanStatus::Skipped,
                )],
                started_at: preprocessing_started_at,
                completed_at: None,
                tool_call_count: 0,
                wire_format: replay_entry.format.as_wire_format().into(),
                upstream_provider_name: entry.name.clone(),
                upstream_model: upstream_request_model(
                    entry,
                    request_model(request_body).unwrap_or(&entry.model),
                )
                .into(),
                route_model: route_canonical
                    .clone()
                    .unwrap_or_else(|| request_model(request_body).unwrap_or(&entry.model).into()),
            }),
            trace_store: trace_store.clone(),
            observability_store: observability_store.clone(),
            started_at,
        };
        if let Some(observer) = leakage.as_mut()
            && let Ok(value) = serde_json::from_slice::<Value>(&body)
        {
            observer.observe_json(&value, false).await;
        }
        let prefix_fingerprint = crate::prompt_caching::build_prefix_fingerprint(
            request_body,
            entry,
            config,
            upstream_request_model(entry, request_model(request_body).unwrap_or(&entry.model)),
        );
        let cache_summary = record_token_usage_from_body_with_journal_route(
            &body,
            entry,
            request_body,
            route_canonical.as_deref(),
            route_canonical.as_deref().or(route_key.as_deref()),
            &observability_store,
            client_identity.as_deref(),
            Some(session_id),
            prefix_fingerprint,
        )
        .await;
        crate::token_usage::record_session_context_usage(
            pipeline.session_ledger(),
            session_is_explicit,
            client_identity.as_deref(),
            &entry.name,
            session_id,
            cache_summary.estimated_context_tokens,
            entry.context_window,
            config.completion_guard.mid_context_saturation_pct,
        );

        let original_response_body = body.clone();
        let (mut body, evaluations, builtin_items, legacy_call, wire_tool_names) = {
            let progress = Arc::new(std::sync::Mutex::new(
                crate::pipeline::trace_timing::CancellationProgress::default(),
            ));
            let pipeline_started_at = current_unix_ms();
            cancellation.progress = Some(progress.clone());
            if let Some(trace) = cancellation.trace.as_mut() {
                trace.started_at = pipeline_started_at;
                trace.spans[0].stage = TraceStage::SafetyPipeline;
                trace.spans[0].started_at = pipeline_started_at;
            }
            let result = Box::pin(apply_pipeline(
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
                client_context.clone(),
                wrapper_peer.clone(),
                enforcement_mode,
                served_endpoint,
                trace_id,
                pipeline.clone(),
                wrapper,
                total_blocks,
                &cache_summary,
                provider_credentials,
                wrapper_credentials,
                logging_snapshot.clone(),
                behavioral_detector,
                allocation_view,
                progress,
                context_fit,
                responses_tool_names,
            ))
            .await;
            cancellation.disarm();
            result?
        };
        // BUG-014-06 / H12-02: outbound model-response DLP (`dlp_egress`) runs
        // AFTER `apply_pipeline` so safety evaluation sees raw tool calls while
        // emitted model responses never leak configured secrets/PII, and
        // truncated scans still emit a `dlp_egress` audit row.
        let mut outbound_dlp_blocked = false;
        if config.dlp.enabled
            && let Ok(mut value) = serde_json::from_slice::<Value>(&body)
        {
            let engine = mw_core::dlp::DlpEngine::shared_from_config(&config.dlp);
            let scan = crate::dlp_inspect::inspect_outbound_response(
                engine.as_ref(),
                &config.dlp,
                &mut value,
            );
            let outbound_blocked = !config.audit_only
                && config.dlp.block_outbound_responses
                && !scan.result.is_clear()
                && scan.result.action == mw_core::dlp::DlpScanAction::Block;
            outbound_dlp_blocked = outbound_blocked;
            if outbound_blocked {
                let cats = scan.category_strs();
                crate::dlp_inspect::replace_buffered_response_with_dlp_block(
                    &mut value,
                    &parser_format,
                    &cats,
                );
                if let Ok(serialized) = serde_json::to_vec(&value) {
                    body = serialized;
                }
            } else if scan.redacted_span_count > 0
                && let Ok(serialized) = serde_json::to_vec(&value)
            {
                body = serialized;
            }
            if !scan.result.is_clear() || scan.result.truncated {
                let categories: Vec<String> =
                    scan.category_strs().into_iter().map(String::from).collect();
                let final_action = if outbound_blocked {
                    format!("Deny (outbound DLP block: {})", categories.join(", "))
                } else {
                    "Allow".into()
                };
                let risk_level = if outbound_blocked {
                    "high"
                } else if scan.result.truncated {
                    "medium"
                } else {
                    "low"
                };
                let dlp_action = if scan.result.is_clear() && scan.result.truncated {
                    "flag".to_string()
                } else {
                    scan.action_str().to_string()
                };
                let event = mw_core::types::AuditEvent {
                    timestamp: chrono::Utc::now().to_rfc3339(),
                    event_id: Uuid::new_v4(),
                    trace_id: Some(trace_id),
                    session_id: session_id.to_string(),
                    provider: entry.name.clone(),
                    model: route_canonical
                        .clone()
                        .unwrap_or_else(|| entry.model.clone()),
                    tool_name: "response".into(),
                    tool_args_redacted: serde_json::json!({
                        "truncated": scan.result.truncated,
                        "matched_fields": scan.matched_pointers,
                        "outbound_blocked": outbound_blocked,
                    }),
                    heuristic_result: format!("dlp_{}", scan.verdict_str()),
                    final_action,
                    risk_level: risk_level.into(),
                    wire_format: format!("{:?}", parser_format),
                    decision_source: "dlp_egress".into(),
                    dlp_verdict: Some(scan.verdict_str().to_string()),
                    dlp_categories: categories,
                    dlp_action: Some(dlp_action),
                    dlp_redacted_span_count: scan.redacted_span_count,
                    client_identity: client_identity.as_ref().map(|id| Box::new((**id).clone())),
                    ..Default::default()
                };
                if let Some(ref logging) = logging_snapshot {
                    let _ = crate::audit_runtime::record_with_error_sink(
                        config,
                        &event,
                        None,
                        "dlp_egress",
                        logging.as_ref(),
                    )
                    .await;
                }
                if let Some(store) = pipeline.audit_store() {
                    store.record_event(event.clone());
                }
                if let Some(runner) = pipeline.extension_runner() {
                    runner.try_enqueue_audit_event(&event, &config.redact_keys);
                }
            }
        }

        let mut limit_exceeded = false;
        if let Some(tracker) = session_denial_tracker.as_ref() {
            // Free requests deliberately have no trace ID. A private turn ID
            // still deduplicates a batch without merging separate responses.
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
            // reset the streak (S-8).
            let counted = || {
                evaluations
                    .iter()
                    .filter(|eval| !eval.is_denial_strike_neutral())
            };
            if counted().any(|eval| matches!(eval.final_action, FinalAction::Deny(_))) {
                let dedup_key = crate::pipeline::combined_chain_strike_key(counted());
                limit_exceeded = tracker
                    .record_denial_with_dedup(
                        &scope_key,
                        Some(&denial_turn_id),
                        dedup_key.as_deref(),
                        threshold,
                        session_is_explicit,
                    )
                    .is_limit_exceeded();
            } else if counted().any(|eval| matches!(eval.final_action, FinalAction::Allow)) {
                tracker.record_success(&scope_key, Some(&denial_turn_id));
            }
        }

        // Buffered approvals handoff (moat-expansion T12.2, remediation C3):
        // the buffered path NEVER holds (process_response is atomic —
        // in-band flush-early is impossible). EVERY non-Off approvals mode
        // auto-falls-back to queue — a hold-mode config with a buffered
        // client previously skipped registration entirely (no receipt, no
        // dashboard entry). Register a queue entry (dashboard visibility +
        // pre-approve cache for the retry) and make the removal explanation
        // a RECEIPT carrying the approval URL.
        let kill_switch_blocking = approvals_kill_switch
            .as_ref()
            .is_some_and(|ks| ks.is_active_blocking());
        let approvals_entitlement_active = match approvals_entitled.as_ref() {
            Some(flag) => *flag.read().await,
            None => true,
        };
        if config.enabled
            && !config.audit_only
            && !outbound_dlp_blocked
            && !kill_switch_blocking
            && approvals_entitlement_active
            && config.approvals.mode != mw_core::config::ApprovalsMode::Off
            && evaluations
                .iter()
                .any(|e| matches!(e.final_action, mw_core::types::FinalAction::Ask))
            && let Some(approvals_runtime) = approvals_runtime_ref.as_ref()
            && approvals_runtime.approval_admitted()
        {
            let mut body_value = match serde_json::from_slice::<Value>(&body) {
                Ok(value) => value,
                Err(_) => Value::Null,
            };
            let mut restored_any_tool_call = false;
            if !body_value.is_null() {
                // Built-in items (plan §7, S1b): the Ask views of one item
                // share one item-level approval, keyed by the item.
                let mut builtin_handled = std::collections::HashSet::new();
                for evaluation in &evaluations {
                    if !matches!(evaluation.final_action, mw_core::types::FinalAction::Ask) {
                        continue;
                    }
                    let builtin = evaluation.tool_call.index.and_then(|index| {
                        builtin_items.get(&(index, evaluation.tool_call.call_id.clone()))
                    });
                    // The item's approval carries the item-level call and the
                    // first asking view's verdict (judge reasoning, context).
                    let item_evaluation;
                    let evaluation = match builtin {
                        Some(record) => {
                            // At most one registration per item. An item that
                            // was refused or removed stays as it is.
                            if !builtin_handled.insert(record.key()) {
                                continue;
                            }
                            let Some(call) = record.awaiting_approval_call(&evaluations) else {
                                continue;
                            };
                            item_evaluation = Evaluation {
                                repeat_floor: None,
                                tool_call: call,
                                ..evaluation.clone()
                            };
                            &item_evaluation
                        }
                        None => evaluation,
                    };
                    let tool_call = &evaluation.tool_call;
                    // The repeat floor outcomes this card covers: the call's,
                    // or every view's of a built-in item (r7).
                    let floors: Vec<&mw_core::repeat_floor::RepeatFloorOutcome> = match builtin {
                        Some(record) => record.view_floors(&evaluations).collect(),
                        None => evaluation.repeat_floor.iter().collect(),
                    };
                    // Pre-approve cache hit → silently allow: restore the removed
                    // tool call, or a built-in item's original item
                    // (consume-once carry-forward exception).
                    // U10: with no explicit session id the digest is bound
                    // to the client's facts, here and at registration below.
                    let call_digest = approval_scope.bind(mw_core::approvals::call_digest(
                        &tool_call.name,
                        &tool_call.arguments,
                    ));
                    // This call's approval audit context: the consumption row
                    // of a taken grant, else the card's registration.
                    let mut context = stamped_approval_context(
                        crate::pipeline::approval_audit_context(
                            &trace_id.to_string(),
                            session_id,
                            evaluation,
                            config,
                        ),
                        client_identity.as_deref(),
                    );
                    context.client_context = client_context.clone();
                    let held_plan =
                        crate::approvals::HeldCallPlan::new(&config.approvals, &approval_scope);
                    let want_buffered_hold =
                        config.approvals.buffered_hold_enabled && held_plan.parks_stream;
                    // W7-17: honor `held_plan.retry_takes_grant`, and also allow bound
                    // sessions to consume the queued grant minted when buffered Hold
                    // falls back to Queue (`!want_buffered_hold`). Never consume grants
                    // for `ApprovalScope::Unbound` or when synchronous buffered holds
                    // are active.
                    let buffered_retry_takes_grant = held_plan.retry_takes_grant
                        || (!want_buffered_hold
                            && !matches!(
                                approval_scope,
                                mw_core::approvals::ApprovalScope::Unbound
                            ));
                    if buffered_retry_takes_grant
                        && approvals_runtime.approval_admitted()
                        && approvals_runtime.registry.take_pre_approval_for(
                            session_id,
                            call_digest,
                            &crate::approvals::floor_keys(floors.iter().copied()),
                            &context,
                        )
                    {
                        let wire_restore_call = match wire_tool_names
                            .get(&(tool_call.index, tool_call.call_id.clone()))
                        {
                            Some(wire_name) if wire_name != &tool_call.name => {
                                let mut restored = tool_call.clone();
                                restored.name = wire_name.clone();
                                std::borrow::Cow::Owned(restored)
                            }
                            _ => std::borrow::Cow::Borrowed(tool_call),
                        };
                        body_value = match builtin {
                            Some(record) => crate::block::restore_builtin_item(
                                body_value,
                                record.index,
                                &record.call_id,
                                &record.original_item,
                            ),
                            None => crate::block::restore_removed_tool_call(
                                body_value,
                                parser_format.clone(),
                                wire_restore_call.as_ref(),
                            ),
                        };
                        restored_any_tool_call = true;
                        continue;
                    }
                    let redacted_judge_reasoning =
                        crate::approvals::approval_hold_reasoning_with_keys(
                            evaluation,
                            &config.redact_keys,
                            "Flagged; requires operator confirmation",
                        );
                    let effective_ttl = if want_buffered_hold {
                        config
                            .approvals
                            .buffered_hold_max_secs
                            .min(config.approvals.hold_ttl_secs)
                            .max(1)
                    } else {
                        config.approvals.hold_ttl_secs
                    };
                    let registered = crate::approvals::register_or_refuse_repeat(
                        &approvals_runtime.registry,
                        mw_core::approvals::RegisterRequest {
                            session_id: session_id.to_string(),
                            trace_id: Some(trace_id.to_string()),
                            tool_name: tool_call.name.clone(),
                            call_id: tool_call.call_id.clone(),
                            args_redacted: AuditLogger::redact_value(
                                tool_call.arguments.clone(),
                                &config.redact_keys,
                            ),
                            judge_reasoning: redacted_judge_reasoning.clone(),
                            ttl_secs: effective_ttl,
                            expiry_action: config.approvals.expiry_action,
                            want_hold: want_buffered_hold,
                            max_concurrent_holds: config.approvals.max_concurrent_holds,
                            // C2: hash over the ORIGINAL pre-DLP args —
                            // the SAME (bound) digest the retry's cache
                            // lookup uses, so the queued-approve grant keys up.
                            call_digest,
                        },
                        mw_core::approvals::HoldClass::Shared,
                        context,
                        floors.iter().copied(),
                        &config.approvals,
                        crate::approvals::CeilingRecordMode::CheckAndRecord,
                    );
                    // Idea 032: Opt-in synchronous hold on buffered responses when
                    // `buffered_hold_enabled && mode == Hold && held_call == Continue`
                    // and a live hold slot was granted (capacity saturation still
                    // degrades cleanly to a consume-once queued receipt below).
                    match registered {
                        Ok(mut reg)
                            if want_buffered_hold
                                && reg.state == mw_core::approvals::PendingState::Held =>
                        {
                            struct BufferedHoldWithdrawGuard {
                                registry: Arc<mw_core::approvals::DecisionRegistry>,
                                token: String,
                                armed: bool,
                            }
                            impl Drop for BufferedHoldWithdrawGuard {
                                fn drop(&mut self) {
                                    if self.armed {
                                        self.registry.withdraw(&self.token);
                                    }
                                }
                            }
                            let mut withdraw_guard = BufferedHoldWithdrawGuard {
                                registry: approvals_runtime.registry.clone(),
                                token: reg.token.clone(),
                                armed: true,
                            };
                            let wait_duration = std::time::Duration::from_secs(effective_ttl);
                            let outcome = match tokio::time::timeout(
                                wait_duration,
                                &mut reg.receiver,
                            )
                            .await
                            {
                                Ok(Ok(resolution)) => {
                                    withdraw_guard.armed = false;
                                    resolution
                                }
                                Err(_elapsed) => {
                                    // Keep `reg.receiver` alive across `resolve_expiry` so a racing
                                    // approval delivers cleanly without a false ApprovedNoClient.
                                    approvals_runtime.registry.resolve_expiry(&reg.token);
                                    withdraw_guard.armed = false;
                                    reg.receiver.try_recv().unwrap_or(
                                        mw_core::approvals::ApprovalResolution::Denied {
                                            reason: "approval hold timed out".to_string(),
                                        },
                                    )
                                }
                                Ok(Err(_closed)) => {
                                    withdraw_guard.armed = false;
                                    mw_core::approvals::ApprovalResolution::Denied {
                                        reason: "approval hold closed".to_string(),
                                    }
                                }
                            };
                            drop(withdraw_guard);
                            // Re-check live admission before releasing an approved
                            // buffered call (matches streaming.rs:3680-3695).
                            let outcome = match outcome {
                                mw_core::approvals::ApprovalResolution::Approved
                                    if !approvals_runtime.approval_admitted() =>
                                {
                                    mw_core::approvals::ApprovalResolution::Denied {
                                        reason: "approval flow is unavailable".into(),
                                    }
                                }
                                other => other,
                            };
                            match outcome {
                                mw_core::approvals::ApprovalResolution::Approved => {
                                    let wire_restore_call = match wire_tool_names
                                        .get(&(tool_call.index, tool_call.call_id.clone()))
                                    {
                                        Some(wire_name) if wire_name != &tool_call.name => {
                                            let mut restored = tool_call.clone();
                                            restored.name = wire_name.clone();
                                            std::borrow::Cow::Owned(restored)
                                        }
                                        _ => std::borrow::Cow::Borrowed(tool_call),
                                    };
                                    body_value = match builtin {
                                        Some(record) => crate::block::restore_builtin_item(
                                            body_value,
                                            record.index,
                                            &record.call_id,
                                            &record.original_item,
                                        ),
                                        None => crate::block::restore_removed_tool_call(
                                            body_value,
                                            parser_format.clone(),
                                            wire_restore_call.as_ref(),
                                        ),
                                    };
                                    restored_any_tool_call = true;
                                    continue;
                                }
                                mw_core::approvals::ApprovalResolution::Denied { reason } => {
                                    let denied_notice =
                                        format!("[ModelWarden] tool call blocked: {reason}");
                                    body_value = match builtin {
                                        Some(record) => crate::block::replace_builtin_receipt(
                                            body_value,
                                            record.index,
                                            &record.call_id,
                                            &denied_notice,
                                        ),
                                        None => crate::block::replace_removed_call_explanation(
                                            body_value,
                                            parser_format.clone(),
                                            tool_call,
                                            &denied_notice,
                                        ),
                                    };
                                    continue;
                                }
                            }
                        }
                        other => {
                            // A repeat while its card is pending gets no second card.
                            // U10: with `held_call: end_turn` a registered card ends
                            // the turn: its stub is removed and ModelWarden's text
                            // takes its place (stop when no other call is left).
                            let ends_turn = held_plan.ends_turn && other.is_ok();
                            let receipt = match other {
                                Ok(registered) if ends_turn => crate::approvals::held_turn_notice(
                                    &approvals_runtime.registry,
                                    &registered.token,
                                    &crate::approvals::HeldTurnCall {
                                        tool_name: &tool_call.name,
                                        call_id: &tool_call.call_id,
                                        reason: &redacted_judge_reasoning,
                                    },
                                    &config.approvals,
                                ),
                                Ok(registered) => crate::approvals::approval_notice(
                                    &approvals_runtime.registry,
                                    &registered.token,
                                    config.approvals.hold_ttl_secs,
                                    config.approvals.developer_urls,
                                    true,
                                ),
                                Err(err) => err.into_reason(),
                            };
                            body_value = match builtin {
                                Some(record) => crate::block::replace_builtin_receipt(
                                    body_value,
                                    record.index,
                                    &record.call_id,
                                    &receipt,
                                ),
                                None if ends_turn => crate::block::end_turn_on_held_call(
                                    body_value,
                                    parser_format.clone(),
                                    tool_call,
                                    &receipt,
                                ),
                                None => crate::block::replace_removed_call_explanation(
                                    body_value,
                                    parser_format.clone(),
                                    tool_call,
                                    &receipt,
                                ),
                            };
                        }
                    }
                }
                // Re-apply policy-gated outbound DLP egress to any restored tool call
                // arguments so approved calls never bypass secret/PII redaction.
                if restored_any_tool_call && config.dlp.enabled {
                    let engine = mw_core::dlp::DlpEngine::shared_from_config(&config.dlp);
                    let scan = crate::dlp_inspect::inspect_outbound_response(
                        engine.as_ref(),
                        &config.dlp,
                        &mut body_value,
                    );
                    let restored_outbound_blocked = !config.audit_only
                        && config.dlp.block_outbound_responses
                        && !scan.result.is_clear()
                        && scan.result.action == mw_core::dlp::DlpScanAction::Block;
                    if restored_outbound_blocked {
                        let cats = scan.category_strs();
                        crate::dlp_inspect::replace_buffered_response_with_dlp_block(
                            &mut body_value,
                            &parser_format,
                            &cats,
                        );
                    }
                    if !scan.result.is_clear() || scan.result.truncated {
                        let categories: Vec<String> =
                            scan.category_strs().into_iter().map(String::from).collect();
                        let final_action = if restored_outbound_blocked {
                            format!("Deny (outbound DLP block: {})", categories.join(", "))
                        } else {
                            "Allow".into()
                        };
                        let risk_level = if restored_outbound_blocked {
                            "high"
                        } else if scan.result.truncated {
                            "medium"
                        } else {
                            "low"
                        };
                        let dlp_action = if scan.result.is_clear() && scan.result.truncated {
                            "flag".to_string()
                        } else {
                            scan.action_str().to_string()
                        };
                        let event = mw_core::types::AuditEvent {
                            timestamp: chrono::Utc::now().to_rfc3339(),
                            event_id: Uuid::new_v4(),
                            trace_id: Some(trace_id),
                            session_id: session_id.to_string(),
                            provider: entry.name.clone(),
                            model: route_canonical
                                .clone()
                                .unwrap_or_else(|| entry.model.clone()),
                            tool_name: "response".into(),
                            tool_args_redacted: serde_json::json!({
                                "truncated": scan.result.truncated,
                                "matched_fields": scan.matched_pointers,
                                "outbound_blocked": restored_outbound_blocked,
                            }),
                            heuristic_result: format!("dlp_{}", scan.verdict_str()),
                            final_action,
                            risk_level: risk_level.into(),
                            wire_format: format!("{:?}", parser_format),
                            decision_source: "dlp_egress".into(),
                            dlp_verdict: Some(scan.verdict_str().to_string()),
                            dlp_categories: categories,
                            dlp_action: Some(dlp_action),
                            dlp_redacted_span_count: scan.redacted_span_count,
                            client_identity: client_identity
                                .as_ref()
                                .map(|id| Box::new((**id).clone())),
                            ..Default::default()
                        };
                        if let Some(ref logging) = logging_snapshot {
                            let _ = crate::audit_runtime::record_with_error_sink(
                                config,
                                &event,
                                None,
                                "dlp_egress",
                                logging.as_ref(),
                            )
                            .await;
                        }
                        if let Some(store) = pipeline.audit_store() {
                            store.record_event(event.clone());
                        }
                        if let Some(runner) = pipeline.extension_runner() {
                            runner.try_enqueue_audit_event(&event, &config.redact_keys);
                        }
                    }
                }
                body = serde_json::to_vec(&body_value).unwrap_or(body);
            }
        }
        // Bug 11: lower a lifted legacy Chat `function_call` AFTER buffered
        // approvals have restored or updated its stub in `tool_calls`.
        if let Some(lifted) = legacy_call.as_ref()
            && let Ok(mut body_value) = serde_json::from_slice::<Value>(&body)
        {
            lower_legacy_function_call(&mut body_value, lifted);
            body = serde_json::to_vec(&body_value).unwrap_or(body);
        }
        let policy_dropped =
            limit_exceeded && config.loop_prevention.drop_connection_on_denial_limit;
        if policy_dropped {
            // Capture the actual buffered response returned by the caller.
            body = session_denial_dropped_body();
        }
        let mut replay_entry = entry.clone();
        replay_entry.format = audit_response_format(entry, &parser_format);
        let mut cancellation = BufferedFinalizationCancellation {
            record: Some(OwnedReplayRecord {
                store: session_replay_store.clone(),
                entry: replay_entry.clone(),
                config: config.clone(),
                request_body: request_body.cloned(),
                response_body: Vec::new(),
                session_id: session_id.to_string(),
                trace_id: Uuid::nil(),
                trace_storage_receipt: None,
                status: if policy_dropped {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::from_u16(499).expect("499 is a valid status")
                },
                evaluations: cancellation_safe_evaluations(evaluations.clone()),
                latency_ms: 0,
                route_canonical: route_canonical.clone(),
            }),
            trace_id,
            trace_store: trace_store.clone(),
            started_at,
            finalization_started_at: current_unix_ms(),
        };
        let (body, ext_web_notice, ext_web_audits) =
            if !policy_dropped && let Some(runner) = pipeline.extension_runner() {
                crate::extensions::post_tool::apply_post_tool_to_buffered_web_search_audited(
                    runner,
                    session_id,
                    body,
                    config.audit_only,
                )
                .await
            } else if !policy_dropped
                && config.extensions.enabled
                && config.extensions.hooks.iter().any(|h| {
                    h.enabled && h.point == mw_core::config::ExtensionPoint::PostToolResult
                })
            {
                let ephemeral = crate::extensions::ExtensionRunner::ephemeral_with_error_store(
                    config,
                    pipeline.error_store().cloned(),
                );
                crate::extensions::post_tool::apply_post_tool_to_buffered_web_search_audited(
                    &ephemeral,
                    session_id,
                    body,
                    config.audit_only,
                )
                .await
            } else {
                (body, None, Vec::new())
            };
        if !ext_web_audits.is_empty() {
            let wire_label = format!("{:?}", parser_format).to_ascii_lowercase();
            let model_label = request_body
                .and_then(|rb| rb.get("model").and_then(Value::as_str))
                .unwrap_or(&entry.model);
            let fallback_logging = logging_snapshot
                .is_none()
                .then(|| mw_core::logging_runtime::PreparedLogging::from_config(config));
            let logging_ref = logging_snapshot.as_deref().or(fallback_logging.as_ref());
            for audited in &ext_web_audits {
                let event = crate::extensions::post_tool::build_post_tool_audit_event(
                    &wire_label,
                    session_id,
                    model_label,
                    client_identity.as_deref(),
                    client_context.as_ref(),
                    &audited.tool_name,
                    audited.call_id.as_deref(),
                    &audited.outcome,
                );
                if let Some(logging) = logging_ref
                    && let Err(error) = crate::audit_runtime::record_with_error_sink(
                        config,
                        &event,
                        pipeline.error_store().map(Arc::as_ref),
                        "extension_post_tool_buffered",
                        logging,
                    )
                    .await
                {
                    tracing::warn!(
                        %error,
                        "failed to persist buffered post_tool_result audit event"
                    );
                }
                if let Some(audit_store) = pipeline.audit_store() {
                    audit_store.record_event(event.clone());
                }
                if let Some(runner) = pipeline.extension_runner() {
                    runner.try_enqueue_audit_event(&event, &config.redact_keys);
                }
            }
        }
        let replay_trace_id = retained_trace_id(&trace_store, trace_id).await;
        record_session_replay(ReplayRecordContext {
            store: &session_replay_store,
            entry: &replay_entry,
            config,
            request_body,
            original_response_body: &original_response_body,
            final_response_body: &body,
            session_id,
            trace_id: replay_trace_id,
            status: if policy_dropped {
                StatusCode::FORBIDDEN
            } else {
                status
            },
            evaluations: &evaluations,
            latency_ms: started_at.elapsed().as_millis() as u64,
            bypassed: false,
            route_canonical,
        })
        .await;
        // Replay append has no suspension point after publication. Disarming
        // here keeps the normal and cancelled owners mutually exclusive.
        cancellation.record = None;
        if evaluations.is_empty()
            && !limit_exceeded
            && let Ok(parsed_value) = serde_json::from_slice::<Value>(&original_response_body)
            && crate::hook_gateway::stop::is_buffered_final_text_turn(&parser_format, &parsed_value)
        {
            let final_text =
                crate::session_goal::extract_assistant_text_from_response_value(&parsed_value);
            let turn_pipeline = pipeline.request_pipeline(
                None,
                crate::pipeline::capacity::CapacityPolicy::non_hook(
                    crate::judge_concurrency::JudgePriority::Live,
                    config,
                ),
                crate::pipeline::EndpointCeiling::Served(served_endpoint),
            );
            crate::hook_gateway::stop::on_proxy_final_text_turn(
                crate::hook_gateway::stop::ProxyFinalTurnContext {
                    config,
                    session_id,
                    provider_name: &entry.name,
                    wire_format: replay_entry.format.as_wire_format(),
                    client_identity: client_identity.as_deref(),
                    client_context: client_context.as_ref(),
                    file_leases: turn_pipeline.file_leases.as_ref(),
                    peer_cluster: turn_pipeline.peer_cluster.as_ref(),
                    session_ledger: pipeline.session_ledger(),
                    audit_store: pipeline.audit_store(),
                    error_store: pipeline.error_store(),
                    logging_snapshot: logging_snapshot.as_ref(),
                    final_response_text: (!final_text.is_empty()).then_some(final_text.as_str()),
                },
            )
            .await;
        }
        let combined_notice =
            crate::extensions::post_tool::merge_notices(dlp_notice, ext_web_notice);
        let file_lease_warning = crate::pipeline::file_lease_warning_for_evaluations(&evaluations);
        (
            append_response_notice(body, parser_format.clone(), combined_notice.as_deref()),
            limit_exceeded,
            file_lease_warning,
        )
    } else if status.is_success() {
        let prefix_fingerprint = crate::prompt_caching::build_prefix_fingerprint(
            request_body,
            entry,
            config,
            upstream_request_model(entry, request_model(request_body).unwrap_or(&entry.model)),
        );
        let cache_summary = record_token_usage_from_body_with_journal_route(
            &body,
            entry,
            request_body,
            route_canonical.as_deref(),
            route_canonical.as_deref().or(route_key.as_deref()),
            &observability_store,
            client_identity.as_deref(),
            Some(session_id),
            prefix_fingerprint,
        )
        .await;
        crate::token_usage::record_session_context_usage(
            pipeline.session_ledger(),
            session_is_explicit,
            client_identity.as_deref(),
            &entry.name,
            session_id,
            cache_summary.estimated_context_tokens,
            entry.context_window,
            config.completion_guard.mid_context_saturation_pct,
        );
        if let Ok(parsed_value) = serde_json::from_slice::<Value>(&body)
            && crate::hook_gateway::stop::is_buffered_final_text_turn(&parser_format, &parsed_value)
        {
            let turn_pipeline = pipeline.request_pipeline(
                None,
                crate::pipeline::capacity::CapacityPolicy::non_hook(
                    crate::judge_concurrency::JudgePriority::Live,
                    config,
                ),
                crate::pipeline::EndpointCeiling::Served(served_endpoint),
            );
            crate::hook_gateway::stop::on_proxy_final_text_turn(
                crate::hook_gateway::stop::ProxyFinalTurnContext {
                    config,
                    session_id,
                    provider_name: &entry.name,
                    wire_format: audit_response_format(entry, &parser_format).as_wire_format(),
                    client_identity: client_identity.as_deref(),
                    client_context: client_context.as_ref(),
                    file_leases: turn_pipeline.file_leases.as_ref(),
                    peer_cluster: turn_pipeline.peer_cluster.as_ref(),
                    session_ledger: pipeline.session_ledger(),
                    audit_store: pipeline.audit_store(),
                    error_store: pipeline.error_store(),
                    logging_snapshot: logging_snapshot.as_ref(),
                    final_response_text: None,
                },
            )
            .await;
        }
        (body, false, None)
    } else {
        (body, false, None)
    })
}

fn attach_file_lease_warning_header(response: &mut Response, warning: Option<&str>) {
    if let Some(warning) = warning
        && let Ok(name) = axum::http::header::HeaderName::from_bytes(
            crate::pipeline::FILE_LEASE_WARNING_HEADER.as_bytes(),
        )
        && let Ok(val) = axum::http::HeaderValue::from_str(warning)
    {
        response.headers_mut().insert(name, val);
    }
}

/// Cache usage extracted from a provider response `usage` object.
/// Used to enrich both the observability store and audit events.
#[derive(Debug, Clone, Default)]
struct CacheUsageSummary {
    cache_creation_input_tokens: Option<u32>,
    cache_read_input_tokens: Option<u32>,
    estimated_context_tokens: Option<u64>,
}

#[cfg_attr(not(test), allow(dead_code))]
async fn record_token_usage_from_body(
    body: &[u8],
    entry: &mw_core::types::ProviderEntry,
    request_body: Option<&serde_json::Value>,
    route_canonical: Option<&str>,
    observability_store: &Option<Arc<RwLock<ObservabilityStore>>>,
) -> CacheUsageSummary {
    record_token_usage_from_body_with_journal_route(
        body,
        entry,
        request_body,
        route_canonical,
        None,
        observability_store,
        None,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn record_token_usage_from_body_with_journal_route(
    body: &[u8],
    entry: &mw_core::types::ProviderEntry,
    request_body: Option<&serde_json::Value>,
    route_canonical: Option<&str>,
    journal_route: Option<&str>,
    observability_store: &Option<Arc<RwLock<ObservabilityStore>>>,
    client_identity: Option<&mw_core::client_identity::ClientIdentity>,
    session_id: Option<&str>,
    prefix_fingerprint: Option<mw_core::observability::PromptPrefixFingerprint>,
) -> CacheUsageSummary {
    if observability_store.is_none() {
        return CacheUsageSummary::default();
    }
    let mut capture = StreamTokenUsage::from_json_body(body);
    let summary = CacheUsageSummary {
        cache_creation_input_tokens: capture.cache_creation_input_tokens(),
        cache_read_input_tokens: capture.cache_read_input_tokens(),
        estimated_context_tokens: capture.estimated_context_tokens(),
    };
    let model = route_canonical
        .map(str::to_string)
        .or_else(|| request_model(request_body).map(str::to_string))
        .unwrap_or_else(|| entry.model.clone());
    let upstream_model =
        upstream_request_model(entry, request_model(request_body).unwrap_or(&entry.model));
    let client_harness = mw_core::observability::normalize_client_harness(
        client_identity.map(|id| id.client.as_str()),
    );
    let attribution = TokenUsageAttribution::new(
        observability_store.clone(),
        entry.name.clone(),
        model,
        upstream_model,
    )
    .with_journal_route(journal_route.map(str::to_string))
    .with_client_harness(client_harness)
    .with_session_id(session_id.map(str::to_string))
    .with_prefix_fingerprint(prefix_fingerprint);
    // A complete upstream response has already consumed these tokens. Keep
    // the accounting owner alive when the client drops during the store wait,
    // while preserving write-before-return ordering on normal completion.
    let (done, recorded) = tokio::sync::oneshot::channel();
    spawn_detached(async move {
        capture.record_success_once(&attribution).await;
        let _ = done.send(());
    });
    recorded
        .await
        .expect("buffered token usage writer must complete");
    summary
}

fn usage_token_value(usage: &serde_json::Value, keys: &[&str]) -> Option<u32> {
    keys.iter()
        .find_map(|key| usage.get(*key).and_then(|value| value.as_u64()))
        .and_then(|value| u32::try_from(value).ok())
}

fn responses_output_refusals(value: &Value) -> Vec<String> {
    let Some(output) = value.get("output").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut refusals = Vec::new();
    for item in output {
        if item.get("type").and_then(Value::as_str) != Some("message") {
            continue;
        }
        let Some(content) = item.get("content").and_then(Value::as_array) else {
            continue;
        };
        for part in content {
            if part.get("type").and_then(Value::as_str) == Some("refusal") {
                let text = part
                    .get("refusal")
                    .or_else(|| part.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                refusals.push(text.to_string());
            }
        }
    }
    refusals
}

pub(crate) fn responses_chat_finish_reason(value: &Value, emitted_tool: bool) -> &'static str {
    let has_refusal_block = !responses_output_refusals(value).is_empty();
    match value.get("status").and_then(Value::as_str) {
        Some("failed" | "cancelled") => "failed",
        Some("incomplete") => match value
            .pointer("/incomplete_details/reason")
            .and_then(Value::as_str)
        {
            Some("content_filter" | "refusal") => "content_filter",
            Some("pause_turn") => "pause_turn",
            Some("incomplete") => "incomplete",
            Some("max_output_tokens") | None => "length",
            Some(_) => "incomplete",
        },
        Some("completed") | None if has_refusal_block => "content_filter",
        Some("completed") | None if emitted_tool => "tool_calls",
        Some("completed") | None => "stop",
        Some(_) => "incomplete",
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
    let (content, reasoning, tool_calls) = responses_output_to_chat_message_parts(value);
    let refusals = responses_output_refusals(value);
    let finish_reason = responses_chat_finish_reason(value, !tool_calls.is_empty());

    let mut message = Map::new();
    message.insert("role".into(), json!("assistant"));
    if content.is_empty() && !tool_calls.is_empty() {
        message.insert("content".into(), Value::Null);
    } else {
        message.insert("content".into(), json!(content));
    }
    if !refusals.is_empty() {
        let joined = refusals
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        message.insert("refusal".into(), json!(joined));
    }
    if !reasoning.is_empty() {
        message.insert("reasoning_content".into(), json!(reasoning));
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

fn responses_output_to_chat_message_parts(value: &Value) -> (String, String, Vec<Value>) {
    let Some(output) = value.get("output").and_then(Value::as_array) else {
        return (String::new(), String::new(), Vec::new());
    };
    let mut text_parts = Vec::new();
    let mut reasoning_parts = Vec::new();
    let mut tool_calls = Vec::new();
    for (index, item) in output.iter().enumerate() {
        match item.get("type").and_then(Value::as_str) {
            Some("message") => collect_responses_message_text(item, &mut text_parts),
            Some("reasoning") => {
                if let Some(summary) = item.get("summary").and_then(Value::as_array) {
                    for part in summary {
                        if let Some(text) = part.get("text").and_then(Value::as_str)
                            && !text.is_empty()
                        {
                            reasoning_parts.push(text.to_string());
                        }
                    }
                }
                if let Some(content) = item.get("content").and_then(Value::as_array) {
                    for part in content {
                        if let Some(text) = part.get("text").and_then(Value::as_str)
                            && !text.is_empty()
                        {
                            reasoning_parts.push(text.to_string());
                        }
                    }
                }
            }
            Some("function_call") => {
                let id = item
                    .get("call_id")
                    .or_else(|| item.get("id"))
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| format!("call_{index}"));
                let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                let arguments = responses_arguments_as_string(item.get("arguments"));
                let mut call = json!({
                    "id": id,
                    "type": "function",
                    "function": {
                        "name": name,
                        "arguments": arguments
                    }
                });
                if let Some(sig) = item
                    .pointer("/extra_content/google/thought_signature")
                    .and_then(Value::as_str)
                {
                    call["extra_content"] = json!({"google": {"thought_signature": sig}});
                }
                tool_calls.push(call);
            }
            _ if crate::builtin_items::is_client_executed_item(item) => {
                // Bug 10: lower `custom_tool_call` and client-executed built-in
                // items cleanly into Chat `tool_calls` instead of silently dropping them.
                let (id, name, arguments) =
                    crate::bridge_streaming::lower_builtin_item_to_chat_tool(index, item);
                let mut call = json!({
                    "id": id,
                    "type": "function",
                    "function": {
                        "name": name,
                        "arguments": arguments
                    }
                });
                if let Some(sig) = item
                    .pointer("/extra_content/google/thought_signature")
                    .and_then(Value::as_str)
                {
                    call["extra_content"] = json!({"google": {"thought_signature": sig}});
                }
                tool_calls.push(call);
            }
            _ => {}
        }
    }
    (
        text_parts.join("\n"),
        reasoning_parts.join("\n"),
        tool_calls,
    )
}

/// doc(hidden) test-support wrapper around [`strip_keep_alive_pings`].
#[doc(hidden)]
pub fn strip_keep_alive_pings_public(
    format: &mw_core::types::ProviderFormat,
    bytes: Vec<u8>,
) -> Vec<u8> {
    strip_keep_alive_pings(format, bytes)
}

/// Strip approvals keep-alive pings from bytes selected for replay.
/// OpenAI-family pings are SSE comment lines (`: keepalive`); Anthropic pings
/// are `event: ping` frames. Both are boundary-complete SSE events, so a
/// simple event-slice filter is exact. The approval NOTICE bytes are NOT
/// pings and pass through untouched (notice KEPT per T12.1).
pub(crate) fn strip_keep_alive_pings(
    format: &mw_core::types::ProviderFormat,
    bytes: Vec<u8>,
) -> Vec<u8> {
    match format {
        mw_core::types::ProviderFormat::Anthropic => {
            filter_sse_events(&bytes, |event| !is_keep_alive_ping_event(event, true))
        }
        mw_core::types::ProviderFormat::OpenAI
        | mw_core::types::ProviderFormat::Ollama
        | mw_core::types::ProviderFormat::OpenAIResponses => {
            filter_sse_events(&bytes, |event| !is_keep_alive_ping_event(event, false))
        }
        _ => bytes,
    }
}

fn is_keep_alive_ping_event(event: &[u8], strip_anthropic_ping: bool) -> bool {
    let Ok(text) = std::str::from_utf8(event) else {
        return false;
    };
    let mut non_empty_lines = text.split(['\n', '\r']).filter(|line| !line.is_empty());
    let Some(first) = non_empty_lines.next() else {
        return false;
    };
    if first == ": keepalive" && non_empty_lines.next().is_none() {
        return true;
    }
    if strip_anthropic_ping && first == "event: ping" {
        return true;
    }
    false
}

/// Re-emit only the SSE events for which `keep` returns true, using the canonical
/// `stream_sse` framing scanner (handles `\n\n`, `\r\n\r\n`, and lone `\r\r`).
fn filter_sse_events(bytes: &[u8], keep: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    if bytes.is_empty() {
        return bytes.to_vec();
    }
    let mut result = Vec::with_capacity(bytes.len());
    let mut offset = 0;
    while let Some((start, end)) = crate::stream_sse::next_closed_sse_event_bounds(bytes, offset) {
        let event = &bytes[start..end];
        if keep(event) {
            result.extend_from_slice(event);
        }
        offset = end;
    }
    if offset < bytes.len() {
        result.extend_from_slice(&bytes[offset..]);
    }
    result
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
    // larger than the whole prompt (defect 8, Worker 2026-11-01; review fix B,
    // Worker r2 — review #5633's edge on this hop too).
    if let Some(cached) = usage
        .pointer("/input_tokens_details/cached_tokens")
        .and_then(Value::as_u64)
    {
        mapped["prompt_tokens_details"] =
            json!({"cached_tokens": cached.min(u64::from(prompt_tokens))});
    }
    if let Some(reasoning) = usage
        .pointer("/output_tokens_details/reasoning_tokens")
        .and_then(Value::as_u64)
    {
        mapped["completion_tokens_details"] =
            json!({"reasoning_tokens": reasoning.min(u64::from(completion_tokens))});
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
    route_key: Option<String>,
    session_id: String,
    trace_id: Uuid,
    judge_concurrency: JudgeConcurrencyLimiter,
    trace_store: Option<Arc<RwLock<TraceStore>>>,
    session_replay_store: Option<Arc<RwLock<SessionReplayStore>>>,
    error_store:
        Option<Arc<std::sync::Mutex<mw_core::observability::error_monitoring::ErrorStore>>>,
    audit_store: Arc<InMemoryAuditStore>,
    #[allow(dead_code)]
    status: StatusCode,
    observability_store: Option<Arc<RwLock<ObservabilityStore>>>,
    total_blocks: Option<Arc<AtomicU64>>,
    /// Approvals runtime (moat-expansion W11-12): None keeps Ask on the
    /// folded-removal path (tests, legacy call sites).
    approvals_runtime: Option<Arc<crate::streaming::ApprovalsRuntime>>,
    /// License policy snapshot for the approval_flow gate.
    /// The request's Judge lease (§10.7.1); `None` keeps the template's gate.
    provider_credentials: Option<Arc<mw_core::provider_credentials::PreparedProviderCredentials>>,
    wrapper_credentials: Option<Arc<mw_core::wrapper_credentials::PreparedWrapperCredentials>>,
    logging_snapshot: Option<Arc<mw_core::logging_runtime::PreparedLogging>>,
    /// Kill-switch handle (active switch forces Ask to deny-fold).
    approvals_kill_switch: Option<Arc<mw_core::kill_switch::KillSwitchState>>,
    /// Request-scoped approvals entitlement snapshot.
    approvals_entitled: Option<Arc<RwLock<bool>>>,
    pub(crate) session_denial_tracker: Option<Arc<mw_core::SessionDenialTracker>>,
    pub(crate) session_is_explicit: bool,
    /// Agent working directory for judge file reads (header or request).
    pub(crate) judge_client_root: Option<crate::judge_files::JudgeClientRoot>,
    /// The request's terminal identity (user04), display only.
    pub(crate) client_identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
    /// Optional redacted correlation context for out-of-process extensions.
    pub(crate) client_context: Option<mw_core::types::ClientContext>,
    /// Wave H2: per-request remote wrapper peer selection and caller IP.
    pub(crate) wrapper_peer: WrapperPeerContext,
    pub(crate) approval_scope: mw_core::approvals::ApprovalScope,
    /// The session/global mode that shaped this request's enforcement (U1),
    /// display only.
    pub(crate) enforcement_mode: Option<crate::hook_gateway::session_modes::EnforcementMode>,
    /// The endpoint the client called, for its danger-tier ceiling (14.8).
    pub(crate) served_endpoint: mw_core::policy_rules::ServedEndpoint,
    /// The pipeline template admitted with this request's config (S9b).
    pipeline: Arc<crate::pipeline::template::PipelineTemplate>,
    /// The output cap the bridge lowered so this request fits the binding's
    /// window; copied onto this stream's trace (Worker/Routing #6081).
    context_fit: Option<mw_core::observability::ContextFit>,
}

/// A pass-through stream's in-band failure, as its usage capture saw it.
fn record_capture_failure(
    error_store: &Option<Arc<std::sync::Mutex<ErrorStore>>>,
    failure: NativeStreamFailure,
    provider: &str,
    diagnostics: &NativeStreamDiagnosticContext,
) {
    record_native_stream_failure(
        error_store,
        failure,
        provider,
        &diagnostics.provider_model,
        &diagnostics.route_model,
        &diagnostics.session_id,
        diagnostics.trace_id,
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

// The stream body's pipeline calls, each started in its own short frame and
// awaited through a pointer. An unoptimised build gives every future an
// `async` block awaits inline its own slot in that block's poll frame, so the
// unfold step below, awaiting these at nine places, took 769 KiB of a 2 MiB
// thread and `response::salvaged_call_tests` overflowed it (Reviewer, 2026-12-03,
// on master `ed3d28cb0`). The shape of
// `SafetyPipeline::record_audit_event_with_effective_decision`.
fn stream_process_chunk<'a>(
    pipeline: &'a mut StreamPipeline,
    chunk: &'a [u8],
    config: &'a ModelWardenConfig,
    request_body: Option<&'a Value>,
) -> std::pin::Pin<Box<impl Future<Output = Vec<u8>> + 'a>> {
    Box::pin(pipeline.process_chunk_with_context(chunk, config, request_body))
}

fn stream_resume_after_hold<'a>(
    pipeline: &'a mut StreamPipeline,
    config: &'a ModelWardenConfig,
    request_body: Option<&'a Value>,
) -> std::pin::Pin<Box<impl Future<Output = Vec<u8>> + 'a>> {
    Box::pin(pipeline.resume_after_hold_with_context(config, request_body))
}

fn stream_pump_hold(
    pipeline: &mut StreamPipeline,
) -> std::pin::Pin<Box<impl Future<Output = Vec<u8>> + '_>> {
    Box::pin(pipeline.pump_hold())
}

fn stream_finish<'a>(
    pipeline: &'a mut StreamPipeline,
    config: &'a ModelWardenConfig,
    request_body: Option<&'a Value>,
    status: SpanStatus,
) -> std::pin::Pin<Box<impl Future<Output = Vec<u8>> + 'a>> {
    Box::pin(pipeline.finish_with_context(config, request_body, status))
}

#[cfg_attr(not(test), allow(dead_code))]
fn provider_streaming_body(context: StreamingProviderResponse<'_>) -> Body {
    provider_streaming_body_with_health_and_notice_marker(context, None, None, None)
}

fn provider_streaming_body_with_health_and_notice_marker(
    context: StreamingProviderResponse<'_>,
    health_outcome: Option<BindingHealthOutcomeTracker>,
    notice_marker: Option<String>,
    responses_tool_names: Option<Arc<crate::protocol_bridge::ResponsesToolNames>>,
) -> Body {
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
        route_key,
        session_id,
        trace_id,
        judge_concurrency,
        trace_store,
        session_replay_store,
        error_store,
        audit_store,
        status,
        observability_store,
        total_blocks,
        approvals_runtime,
        provider_credentials,
        wrapper_credentials,
        logging_snapshot,
        approvals_kill_switch,
        approvals_entitled,
        session_denial_tracker,
        session_is_explicit,
        judge_client_root,
        client_identity,
        client_context,
        wrapper_peer,
        approval_scope,
        enforcement_mode,
        served_endpoint,
        context_fit,
        pipeline: template,
    } = context;
    let _ = (
        &approvals_runtime,
        &approvals_kill_switch,
        &approvals_entitled,
    );

    if !status.is_success() {
        return transparent_stream_body_with_health(
            upstream,
            prefix_bytes,
            error_store,
            trace_store,
            trace_id,
            &entry.name,
            &observability_store,
            Duration::from_secs(config.upstream_timeouts.stream_idle_timeout_secs),
            None,
            health_outcome,
            false,
        );
    }
    if !config.enabled {
        let bypass_route_model = request_model(request_body)
            .unwrap_or(&entry.model)
            .to_string();
        let bypass_provider_model = upstream_request_model(entry, &bypass_route_model).to_owned();
        let diagnostics = NativeStreamDiagnosticContext {
            provider_model: bypass_provider_model,
            route_model: bypass_route_model,
            session_id: session_id.clone(),
            trace_id,
            started_at: std::time::Instant::now(),
            bytes_received: 0,
        };
        let usage_model = route_canonical
            .clone()
            .or_else(|| request_model(request_body).map(str::to_string))
            .unwrap_or_else(|| entry.model.clone());
        let usage_upstream_model =
            upstream_request_model(entry, request_model(request_body).unwrap_or(&entry.model));
        let prefix_fingerprint = crate::prompt_caching::build_prefix_fingerprint(
            request_body,
            entry,
            config,
            usage_upstream_model,
        );
        let usage_attribution = TokenUsageAttribution::new(
            observability_store.clone(),
            entry.name.clone(),
            usage_model,
            usage_upstream_model,
        )
        .with_journal_route(route_canonical.clone().or(route_key.clone()))
        .with_client_harness(client_identity.as_deref().map(|id| id.client.clone()))
        .with_session_id((!session_id.is_empty()).then(|| session_id.clone()))
        .with_prefix_fingerprint(prefix_fingerprint);
        return transparent_stream_body_with_health(
            upstream,
            prefix_bytes,
            error_store,
            trace_store,
            trace_id,
            &entry.name,
            &observability_store,
            Duration::from_secs(config.upstream_timeouts.stream_idle_timeout_secs),
            Some(TransparentUsageCapture {
                format: parser_format.clone(),
                accumulator: StreamTokenUsage::default(),
                attribution: usage_attribution,
                max_incomplete_event_bytes: config.streaming.max_incomplete_event_bytes,
                diagnostics,
                native_terminal_closes_source: native_terminal_closes_source(entry),
            }),
            health_outcome,
            true,
        );
    }
    let stream_config = config.clone();
    let stream_request_body = request_body.cloned();
    // Licence state never enters model output (§10.7.1, owner D4).
    let mut pending_notice = dlp_notice.clone();
    let trace_id_str = trace_id.to_string();
    let error_store_clone = error_store.clone();
    let replay_store_clone = session_replay_store.clone();
    let session_id_clone = session_id.clone();
    let provider_name = entry.name.clone();
    let endpoint = entry.endpoint.clone();
    let route_model = request_model(request_body)
        .unwrap_or(&entry.model)
        .to_string();
    let provider_model = upstream_request_model(entry, &route_model).to_owned();
    let audit_format = audit_response_format(entry, &parser_format);
    let mut entry_for_replay = entry.clone();
    entry_for_replay.format = audit_format.clone();
    let route_canonical_for_replay = route_canonical.clone();
    let stream_started_at_ms = mw_core::observability::trace::current_unix_ms();
    let trace_storage_receipt = TraceStorageReceipt::default();
    let mut pipeline = StreamPipeline::new(
        parser_format.clone(),
        session_id.clone(),
        trace_id_str,
        config.loop_prevention.max_consecutive,
    )
    .with_notice_marker(notice_marker)
    // S9b: first, since it replaces the safety pipeline. The stream
    // evaluates on a request pipeline from the template admitted with
    // `config` (its heuristic engine, tool-chain detector, circuit breaker
    // and judge budget, shared with this session's other responses, hooks
    // and buffered bodies) and the request's behavioral snapshot; each
    // finalized item takes the session gate.
    .with_pipeline_template(
        &template,
        behavioral_detector,
        config,
        session_is_explicit,
        crate::pipeline::EndpointCeiling::Served(served_endpoint),
    )
    .with_request_body_tools(request_body)
    .with_allocation_view(allocation_view)
    .with_allocation_session(session_is_explicit)
    .with_judge_client_root(judge_client_root.clone())
    .with_client_identity(client_identity.clone())
    .with_client_context(client_context.clone())
    .with_wrapper_peer_context(wrapper_peer)
    .with_approval_scope(approval_scope.clone())
    .with_enforcement_mode(enforcement_mode)
    .with_audit_store(audit_store)
    .with_judge_concurrency(judge_concurrency)
    .with_trace_store_option(trace_store)
    .with_trace_storage_receipt(trace_storage_receipt.clone())
    .with_error_store(error_store)
    .with_total_blocks(total_blocks)
    .with_stream_started_at(stream_started_at_ms)
    .with_enabled(config.enabled)
    .with_streaming_config(config.streaming.clone())
    .with_output_leakage(leakage)
    .with_outbound_dlp(if config.dlp.enabled {
        let engine = mw_core::dlp::DlpEngine::shared_from_config(&config.dlp);
        let mut stream_dlp_cfg = config.dlp.clone();
        if config.audit_only {
            stream_dlp_cfg.block_outbound_responses = false;
        }
        crate::dlp_inspect::OutboundDlpStreamFilter::new(
            engine,
            stream_dlp_cfg,
            parser_format.clone(),
        )
    } else {
        None
    })
    .with_behavioral_scope(if session_is_explicit {
        session_id.clone()
    } else {
        // Tracing can be unlicensed, in which case trace_id is nil. A fresh
        // private grouping key must still isolate unrelated requests.
        Uuid::new_v4().to_string()
    })
    .with_conversation_scope(!session_is_explicit)
    .with_provider_credentials(provider_credentials)
    .with_wrapper_credentials(wrapper_credentials)
    .with_logging_snapshot(logging_snapshot)
    .with_upstream_context(
        &entry.format,
        &entry.name,
        &entry.endpoint,
        &provider_model,
        &route_model,
        route_canonical.as_deref(),
    )
    .with_journal_route(route_canonical.as_deref().or(route_key.as_deref()))
    .with_reasoning_effort(crate::forward::reasoning_effort_resolution(
        entry,
        request_body,
    ))
    .with_context_fit(context_fit)
    .with_context_window(entry.context_window)
    .with_audit_wire_format(&audit_format)
    .with_capacity_kill_switch(approvals_kill_switch.clone())
    .with_health_outcome(health_outcome)
    .with_prefix_fingerprint(crate::prompt_caching::build_prefix_fingerprint(
        request_body,
        entry,
        config,
        &provider_model,
    ));
    if parser_format == ProviderFormat::OpenAIResponses {
        // Queue before the first provider byte, including empty prewarm
        // completions. A bare delta after processing a terminal is invalid
        // for native Responses clients and is absent from their history.
        pipeline = pipeline.with_responses_admission_notice(pending_notice.take());
    }
    if let Some(obs) = observability_store {
        pipeline = pipeline.with_observability_store(obs);
    }
    if let Some(runtime) = approvals_runtime {
        pipeline = pipeline
            .with_approvals(runtime)
            .with_kill_switch(approvals_kill_switch.unwrap_or_else(|| {
                Arc::new(mw_core::kill_switch::KillSwitchState::new(
                    &mw_core::config::KillSwitchConfig::default(),
                ))
            }))
            .with_approvals_entitled(
                approvals_entitled.unwrap_or_else(|| Arc::new(RwLock::new(false))),
            );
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
    let mut cancellation_entry = entry_for_replay.clone();
    cancellation_entry.endpoint = endpoint.clone();
    let cancellation_replay = CancellationReplayBuffer::new(
        replay_store_clone.clone(),
        cancellation_entry,
        stream_config.clone(),
        stream_request_body.clone(),
        session_id_clone.clone(),
        trace_id,
        Some(trace_storage_receipt),
        status,
        stream_started_at,
        route_canonical_for_replay.clone(),
    );
    // Provider format snapshot for the replay ping-filter (owned clone; the
    // unfold closure must be 'static and `entry` borrows the caller's ctx).
    let stream_entry_format = parser_format.clone();
    let stream_goal_clear = template.session_goals().map(|goals| {
        let scope = crate::session_goal::SessionGoalStore::proxy_scope_key(
            session_is_explicit,
            &entry.name,
            &session_id,
            request_body,
        );
        (
            Arc::clone(goals),
            scope,
            crate::session_goal::SessionGoalMarkerScanner::default(),
        )
    });
    let native_source = native_terminal_closes_source(entry);
    fn stream_finish_recording<'a>(
        replay_bytes: &'a mut CancellationReplayBuffer,
        status: StatusCode,
    ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(replay_bytes.finish_recording(status))
    }

    struct ProviderStreamingState {
        upstream: UpstreamByteStream,
        config: ModelWardenConfig,
        request_body: Option<serde_json::Value>,
        pipeline: StreamPipeline,
        pending_notice: Option<String>,
        replay_bytes: CancellationReplayBuffer,
        stream_started_at: std::time::Instant,
        finished: bool,
        pending_error: Option<String>,
        es: Option<Arc<std::sync::Mutex<ErrorStore>>>,
        sid: String,
        pn: String,
        pm: String,
        rm: String,
        entry_format: ProviderFormat,
        trace_id: Uuid,
        native_source: bool,
        status: StatusCode,
        goal_clear: Option<(
            Arc<crate::session_goal::SessionGoalStore>,
            String,
            crate::session_goal::SessionGoalMarkerScanner,
        )>,
        responses_tool_names: Option<Arc<crate::protocol_bridge::ResponsesToolNames>>,
    }

    type ProviderStepOutput =
        Option<(Result<Vec<u8>, std::io::Error>, Box<ProviderStreamingState>)>;
    type BoxedProviderStepFuture =
        std::pin::Pin<Box<dyn Future<Output = ProviderStepOutput> + Send>>;

    fn provider_streaming_step(state: Box<ProviderStreamingState>) -> BoxedProviderStepFuture {
        Box::pin(async move {
            let tool_names = state.responses_tool_names.clone();
            let (outcome, mut state) = crate::pipeline::scope_responses_tool_names(
                tool_names,
                provider_streaming_step_inner(state),
            )
            .await?;
            if let Ok(bytes) = &outcome
                && let Some((goals, scope, scanner)) = state.goal_clear.as_mut()
                && scanner.push_sse_chunk(bytes)
            {
                let _ = goals.observe_assistant_response_text(
                    scope,
                    crate::session_goal::GOAL_COMPLETE_SENTINEL,
                );
                state.goal_clear = None;
            }
            Some((outcome, state))
        })
    }

    async fn provider_streaming_step_inner(
        mut state: Box<ProviderStreamingState>,
    ) -> Option<(Result<Vec<u8>, std::io::Error>, Box<ProviderStreamingState>)> {
        if let Some(message) = state.pending_error.take() {
            state.finished = true;
            return Some((Err(std::io::Error::other(message)), state));
        }
        if state.finished {
            return None;
        }

        // Approvals hold pump (remediation C1): while a hold parks
        // the stream, upstream is NOT read (conversation held
        // both-sides); each iteration yields one keep-alive ping or
        // — once the decision lands — the release/block delta.
        // Pings are excluded from replay bytes (notice kept).
        while state.pipeline.has_pending_hold() {
            let held_output = stream_pump_hold(&mut state.pipeline).await;
            let replay_safe = strip_keep_alive_pings(&state.entry_format, held_output.clone());
            state.replay_bytes.extend_from_slice(&replay_safe);
            if held_output.is_empty() {
                continue;
            }
            return Some((Ok::<Vec<u8>, std::io::Error>(held_output), state));
        }

        loop {
            let resume_after_hold = state.pipeline.has_post_hold_resume();
            let next = if resume_after_hold {
                Ok(Some(Ok(axum::body::Bytes::new())))
            } else {
                tokio::time::timeout(
                    Duration::from_secs(state.config.upstream_timeouts.stream_idle_timeout_secs),
                    state.upstream.next(),
                )
                .await
            };
            match next {
                Ok(Some(Ok(chunk))) => {
                    let mut safe = if resume_after_hold {
                        stream_resume_after_hold(
                            &mut state.pipeline,
                            &state.config,
                            state.request_body.as_ref(),
                        )
                        .await
                    } else {
                        stream_process_chunk(
                            &mut state.pipeline,
                            &chunk,
                            &state.config,
                            state.request_body.as_ref(),
                        )
                        .await
                    };
                    state
                        .replay_bytes
                        .sync_evaluations(state.pipeline.completed_evaluations());
                    if let Some(failure) = state.pipeline.take_unreported_native_failure() {
                        record_native_stream_failure(
                            &state.es,
                            failure,
                            &state.pn,
                            &state.pm,
                            &state.rm,
                            &state.sid,
                            state.trace_id,
                            state
                                .stream_started_at
                                .elapsed()
                                .as_millis()
                                .min(u64::MAX as u128) as u64,
                            state.replay_bytes.len().saturating_add(safe.len()),
                        );
                        // The client has already received HTTP 200 and
                        // the provider's own error frame remains on the
                        // wire. Replay uses the established effective
                        // terminal status convention for body failures.
                        state
                            .replay_bytes
                            .begin_terminal_finalization(StatusCode::INTERNAL_SERVER_ERROR);
                    }
                    // Approvals keep-alive pings reach the CLIENT but are
                    // EXCLUDED from replay bytes (moat-expansion T12.1:
                    // pings empty-heartbeat only, notice KEPT).
                    safe = strip_keep_alive_pings(&state.entry_format, safe);
                    if state.pipeline.is_terminated_for_denials()
                        && state.config.loop_prevention.drop_connection_on_denial_limit
                        && !state.pipeline.is_terminated_for_limit()
                        && state.pipeline.allocation_failure().is_none()
                        && !matches!(
                            state.pipeline.native_stream_disposition(),
                            Some(NativeStreamDisposition::Failed(_))
                        )
                    {
                        state.upstream = Box::pin(futures::stream::empty());
                        state.pending_notice = None;
                        state
                            .replay_bytes
                            .begin_terminal_finalization(StatusCode::FORBIDDEN);
                        stream_finish(
                            &mut state.pipeline,
                            &state.config,
                            state.request_body.as_ref(),
                            SpanStatus::Blocked,
                        )
                        .await;
                        state
                            .replay_bytes
                            .sync_evaluations(state.pipeline.completed_evaluations());
                        stream_finish_recording(&mut state.replay_bytes, StatusCode::FORBIDDEN)
                            .await;
                        state.finished = true;
                        return Some((
                            Err(std::io::Error::other(
                                "session_consecutive_denial_limit_exceeded",
                            )),
                            state,
                        ));
                    }
                    if state.pipeline.is_terminated_for_limit()
                        || state.pipeline.is_terminated_for_protocol_error()
                        || state.pipeline.allocation_failure().is_some()
                    {
                        if let Some(failure) = state.pipeline.allocation_failure() {
                            failure.report(state.es.as_ref(), &state.sid, state.trace_id);
                        }
                        let message = if state.pipeline.allocation_failure().is_some() {
                            crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE
                        } else if state.pipeline.is_terminated_for_protocol_error() {
                            state
                                .pipeline
                                .protocol_termination_reason()
                                .unwrap_or("stream_protocol_error")
                        } else {
                            state
                                .pipeline
                                .limit_termination_reason()
                                .unwrap_or("stream_tool_buffer_limit_exceeded")
                        }
                        .to_string();

                        // The pipeline has already recorded the single structured
                        // InternalError and cleared all pending tool bytes. Stop polling
                        // the provider immediately, then finalize observability exactly
                        // once before surfacing a body error to the client.
                        state.upstream = Box::pin(futures::stream::empty());
                        state.pending_notice = None;
                        state.replay_bytes.extend_from_slice(&safe);
                        state
                            .replay_bytes
                            .begin_terminal_finalization(StatusCode::INTERNAL_SERVER_ERROR);
                        stream_finish(
                            &mut state.pipeline,
                            &state.config,
                            state.request_body.as_ref(),
                            SpanStatus::Error,
                        )
                        .await;
                        state
                            .replay_bytes
                            .sync_evaluations(state.pipeline.completed_evaluations());
                        stream_finish_recording(
                            &mut state.replay_bytes,
                            StatusCode::INTERNAL_SERVER_ERROR,
                        )
                        .await;

                        if safe.is_empty() {
                            state.finished = true;
                            state.pending_error = None;
                            return Some((Err(std::io::Error::other(message)), state));
                        }
                        state.finished = false;
                        state.pending_error = Some(message);
                        return Some((Ok::<Vec<u8>, std::io::Error>(safe), state));
                    }
                    if let Some(notice) = state.pending_notice.take() {
                        let notice = state.pipeline.synthesize_notice_delta(&notice);
                        // Bug 13c: never emit a notice AFTER a terminal SSE event
                        // on any wire protocol (Chat, Responses, or Messages).
                        let notice_protocol = match state.entry_format {
                            ProviderFormat::OpenAIResponses => {
                                crate::protocol_bridge::WireProtocol::Responses
                            }
                            ProviderFormat::Anthropic => {
                                crate::protocol_bridge::WireProtocol::Messages
                            }
                            _ => crate::protocol_bridge::WireProtocol::ChatCompletions,
                        };
                        let mut frames = std::mem::take(&mut safe);
                        let mut inserted = false;
                        for frame in drain_complete_sse_events(&mut frames) {
                            if !inserted && is_terminal_sse_event(&frame, notice_protocol) {
                                safe.extend_from_slice(&notice);
                                inserted = true;
                            }
                            safe.extend(frame);
                        }
                        safe.extend(frames);
                        if !inserted {
                            safe.extend(notice);
                        }
                    }
                    // The native adapter's done frame also ends its
                    // source. Finalize before exposing the client
                    // terminal event: SDKs may stop polling there.
                    let native_complete = state.native_source
                        && !state.pipeline.has_pending_hold()
                        && !state.pipeline.has_post_hold_resume()
                        && matches!(
                            state.pipeline.native_stream_disposition(),
                            Some(
                                NativeStreamDisposition::Completed
                                    | NativeStreamDisposition::Incomplete(_)
                            )
                        );
                    if native_complete {
                        state.replay_bytes.begin_terminal_finalization(state.status);
                        safe.extend(
                            stream_finish(
                                &mut state.pipeline,
                                &state.config,
                                state.request_body.as_ref(),
                                SpanStatus::Success,
                            )
                            .await,
                        );
                        state
                            .replay_bytes
                            .sync_evaluations(state.pipeline.completed_evaluations());
                    }
                    if safe.is_empty() {
                        continue;
                    }
                    state.replay_bytes.extend_from_slice(&safe);
                    if native_complete {
                        let st = state.status;
                        stream_finish_recording(&mut state.replay_bytes, st).await;
                    }
                    state.finished = native_complete;
                    return Some((Ok::<Vec<u8>, std::io::Error>(safe), state));
                }
                Ok(Some(Err(error))) => {
                    let error = crate::forward::reqwest_error_chain(error);
                    if !state.pipeline.is_terminated_for_limit()
                        && state.pipeline.allocation_failure().is_none()
                        && !matches!(
                            state.pipeline.native_stream_disposition(),
                            Some(NativeStreamDisposition::Failed(_))
                        )
                        && let Some(s) = &state.es
                    {
                        let mut store = s.lock().unwrap_or_else(|e| e.into_inner());
                        crate::error_capture::push_with_request_stack(
                        &mut store,
                        ErrorReport::new(
                            ErrorCategory::UpstreamError,
                            ErrorSeverity::Error,
                            format!(
                                "Provider '{}' ({}) stream read failed: {error}",
                                state.pn, state.pm
                            ),
                            String::new(),
                        )
                        .with_fingerprint(format!(
                            "upstream_stream_read:{}:{}",
                            state.pn, state.pm
                        ))
                        .with_metadata(json!({
                            "provider": state.pn,
                            "provider_model": state.pm,
                            "route_model": state.rm,
                            "session_id": state.sid.clone(),
                            "trace_id": state.trace_id,
                            "classification": "stream_read_error",
                            "elapsed_ms": state.stream_started_at.elapsed().as_millis().min(u64::MAX as u128) as u64,
                            "bytes_received": state.replay_bytes.len(),
                        })),
                    );
                    }
                    // Finalize pipeline to record TraceStore entry before error return.
                    // Discard synthesized bytes — they were never sent to the client
                    // and would be incorrect to include in replay.
                    state
                        .replay_bytes
                        .begin_terminal_finalization(StatusCode::INTERNAL_SERVER_ERROR);
                    stream_finish(
                        &mut state.pipeline,
                        &state.config,
                        state.request_body.as_ref(),
                        SpanStatus::Error,
                    )
                    .await;
                    state
                        .replay_bytes
                        .sync_evaluations(state.pipeline.completed_evaluations());
                    let st = state.status;
                    stream_finish_recording(&mut state.replay_bytes, st).await;
                    state.finished = true;
                    return Some((
                        Err(std::io::Error::other(format!(
                            "upstream stream read failed: {error}"
                        ))),
                        state,
                    ));
                }
                Ok(None) => {
                    let final_status = if matches!(
                        state.pipeline.native_stream_disposition(),
                        Some(NativeStreamDisposition::Failed(_))
                    ) {
                        SpanStatus::Error
                    } else {
                        SpanStatus::Success
                    };
                    let mut safe = stream_finish(
                        &mut state.pipeline,
                        &state.config,
                        state.request_body.as_ref(),
                        final_status,
                    )
                    .await;
                    state
                        .replay_bytes
                        .sync_evaluations(state.pipeline.completed_evaluations());
                    // The last event can complete only at the end (its blank
                    // line ends in a lone CR): a native failure there is
                    // reported as the same failure seen mid-stream (Batch A).
                    let final_status = match state.pipeline.take_unreported_native_failure() {
                        Some(failure) => {
                            record_native_stream_failure(
                                &state.es,
                                failure,
                                &state.pn,
                                &state.pm,
                                &state.rm,
                                &state.sid,
                                state.trace_id,
                                state
                                    .stream_started_at
                                    .elapsed()
                                    .as_millis()
                                    .min(u64::MAX as u128) as u64,
                                state.replay_bytes.len().saturating_add(safe.len()),
                            );
                            state
                                .replay_bytes
                                .begin_terminal_finalization(StatusCode::INTERNAL_SERVER_ERROR);
                            SpanStatus::Error
                        }
                        None => final_status,
                    };
                    if state.pipeline.is_terminated_for_limit()
                        || state.pipeline.is_terminated_for_protocol_error()
                        || state.pipeline.allocation_failure().is_some()
                    {
                        if let Some(failure) = state.pipeline.allocation_failure() {
                            failure.report(state.es.as_ref(), &state.sid, state.trace_id);
                        }
                        let message = if state.pipeline.allocation_failure().is_some() {
                            crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE
                        } else if state.pipeline.is_terminated_for_protocol_error() {
                            state
                                .pipeline
                                .protocol_termination_reason()
                                .unwrap_or("stream_protocol_error")
                        } else {
                            state
                                .pipeline
                                .limit_termination_reason()
                                .unwrap_or("stream_tool_buffer_limit_exceeded")
                        }
                        .to_string();

                        // EOF salvage can encounter an allocation or buffer failure.
                        // finish_with_context has already finalized its Error trace;
                        // retain the failed body/replay outcome before emitting bytes.
                        state.upstream = Box::pin(futures::stream::empty());
                        state.pending_notice = None;
                        state.replay_bytes.extend_from_slice(&safe);
                        state
                            .replay_bytes
                            .begin_terminal_finalization(StatusCode::INTERNAL_SERVER_ERROR);
                        stream_finish_recording(
                            &mut state.replay_bytes,
                            StatusCode::INTERNAL_SERVER_ERROR,
                        )
                        .await;

                        if safe.is_empty() {
                            state.finished = true;
                            state.pending_error = None;
                            return Some((Err(std::io::Error::other(message)), state));
                        }
                        state.finished = false;
                        state.pending_error = Some(message);
                        return Some((Ok::<Vec<u8>, std::io::Error>(safe), state));
                    }
                    // EOF can finalize a previously incomplete tool and
                    // reach the policy ceiling for the first time.
                    if state.pipeline.is_terminated_for_denials()
                        && state.config.loop_prevention.drop_connection_on_denial_limit
                        && !state.pipeline.is_terminated_for_limit()
                        && state.pipeline.allocation_failure().is_none()
                        && final_status != SpanStatus::Error
                    {
                        state
                            .replay_bytes
                            .begin_terminal_finalization(StatusCode::FORBIDDEN);
                        stream_finish_recording(&mut state.replay_bytes, StatusCode::FORBIDDEN)
                            .await;
                        state.pending_notice = None;
                        state.finished = true;
                        state.pending_error = None;
                        return Some((
                            Err(std::io::Error::other(
                                "session_consecutive_denial_limit_exceeded",
                            )),
                            state,
                        ));
                    }
                    if let Some(notice) = state.pending_notice.take() {
                        safe.extend(state.pipeline.synthesize_notice_delta(&notice));
                    }
                    state.replay_bytes.extend_from_slice(&safe);
                    if state.pipeline.has_pending_hold() {
                        // EOF salvage may finalize an otherwise
                        // unterminated tool delta into an approval
                        // hold. Yield its notice and keep the body
                        // alive for the normal decision pump. Replace
                        // the already-ended upstream with a fused
                        // empty stream so the post-decision finish
                        // cannot repoll a terminated response body.
                        state.upstream = Box::pin(futures::stream::empty());
                        state.finished = false;
                        return Some((Ok::<Vec<u8>, std::io::Error>(safe), state));
                    }
                    let st = state.status;
                    stream_finish_recording(&mut state.replay_bytes, st).await;
                    if safe.is_empty() {
                        return None;
                    }
                    state.finished = true;
                    return Some((Ok(safe), state));
                }
                Err(_) => {
                    if !state.pipeline.is_terminated_for_limit()
                        && state.pipeline.allocation_failure().is_none()
                        && !matches!(
                            state.pipeline.native_stream_disposition(),
                            Some(NativeStreamDisposition::Failed(_))
                        )
                        && let Some(s) = &state.es
                    {
                        let timeout_secs = state.config.upstream_timeouts.stream_idle_timeout_secs;
                        let mut store = s.lock().unwrap_or_else(|e| e.into_inner());
                        crate::error_capture::push_with_request_stack(
                        &mut store,
                        ErrorReport::new(
                            ErrorCategory::UpstreamError,
                            ErrorSeverity::Error,
                            format!(
                                "Provider '{}' ({}) stream idle timeout after {timeout_secs}s",
                                state.pn, state.pm
                            ),
                            String::new(),
                        )
                        .with_fingerprint(format!(
                            "upstream_stream_idle_timeout:{}:{}",
                            state.pn, state.pm
                        ))
                        .with_metadata(json!({
                            "provider": state.pn,
                            "provider_model": state.pm,
                            "route_model": state.rm,
                            "session_id": state.sid.clone(),
                            "trace_id": state.trace_id,
                            "classification": "stream_idle_timeout",
                            "timeout_secs": timeout_secs,
                            "elapsed_ms": state.stream_started_at.elapsed().as_millis().min(u64::MAX as u128) as u64,
                            "bytes_received": state.replay_bytes.len(),
                        })),
                    );
                    }
                    state
                        .replay_bytes
                        .begin_terminal_finalization(StatusCode::INTERNAL_SERVER_ERROR);
                    stream_finish(
                        &mut state.pipeline,
                        &state.config,
                        state.request_body.as_ref(),
                        SpanStatus::Error,
                    )
                    .await;
                    state
                        .replay_bytes
                        .sync_evaluations(state.pipeline.completed_evaluations());
                    let st = state.status;
                    stream_finish_recording(&mut state.replay_bytes, st).await;
                    let timeout_secs = state.config.upstream_timeouts.stream_idle_timeout_secs;
                    state.finished = true;
                    return Some((
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("upstream stream idle timeout after {timeout_secs}s"),
                        )),
                        state,
                    ));
                }
            }
        }
    }

    let stream = futures::stream::unfold(
        Box::new(ProviderStreamingState {
            upstream: upstream_stream,
            config: stream_config,
            request_body: stream_request_body,
            pipeline,
            pending_notice,
            replay_bytes: cancellation_replay,
            stream_started_at,
            finished: false,
            pending_error: None,
            es: error_store_clone,
            sid: session_id_clone,
            pn: provider_name,
            pm: provider_model,
            rm: route_model,
            entry_format: stream_entry_format,
            trace_id,
            native_source,
            status,
            goal_clear: stream_goal_clear,
            responses_tool_names,
        }),
        provider_streaming_step,
    );

    Body::from_stream(stream)
}

type UpstreamByteStream = std::pin::Pin<
    Box<dyn futures::Stream<Item = Result<axum::body::Bytes, reqwest::Error>> + Send>,
>;

/// Re-inject bytes consumed by SSE first-event validation exactly once before
/// yielding the unread upstream body. Every streaming path must use this
/// helper, including transparent and license-bypass paths.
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
/// The basic wrapper records only transport errors and trace timing. Eligible
/// successful license-bypass calls use the companion usage-aware wrapper.
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
fn transparent_stream_body(
    upstream: reqwest::Response,
    prefix_bytes: Option<Vec<u8>>,
    error_store: Option<Arc<std::sync::Mutex<ErrorStore>>>,
    trace_store: Option<Arc<RwLock<TraceStore>>>,
    trace_id: Uuid,
    provider_name: &str,
    observability_store: &Option<Arc<RwLock<ObservabilityStore>>>,
    stream_idle_timeout: Duration,
) -> Body {
    transparent_stream_body_with_usage(
        upstream,
        prefix_bytes,
        error_store,
        trace_store,
        trace_id,
        provider_name,
        observability_store,
        stream_idle_timeout,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn transparent_stream_body_with_usage(
    upstream: reqwest::Response,
    prefix_bytes: Option<Vec<u8>>,
    error_store: Option<Arc<std::sync::Mutex<ErrorStore>>>,
    trace_store: Option<Arc<RwLock<TraceStore>>>,
    trace_id: Uuid,
    provider_name: &str,
    observability_store: &Option<Arc<RwLock<ObservabilityStore>>>,
    stream_idle_timeout: Duration,
    usage: Option<TransparentUsageCapture>,
) -> Body {
    transparent_stream_body_with_health(
        upstream,
        prefix_bytes,
        error_store,
        trace_store,
        trace_id,
        provider_name,
        observability_store,
        stream_idle_timeout,
        usage,
        None,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn transparent_stream_body_with_health(
    upstream: reqwest::Response,
    prefix_bytes: Option<Vec<u8>>,
    error_store: Option<Arc<std::sync::Mutex<ErrorStore>>>,
    trace_store: Option<Arc<RwLock<TraceStore>>>,
    trace_id: Uuid,
    provider_name: &str,
    observability_store: &Option<Arc<RwLock<ObservabilityStore>>>,
    stream_idle_timeout: Duration,
    usage: Option<TransparentUsageCapture>,
    health_outcome: Option<BindingHealthOutcomeTracker>,
    heal_on_clean_end: bool,
) -> Body {
    let provider = provider_name.to_string();
    Body::from_stream(futures::stream::unfold(
        TransparentStreamState {
            upstream: upstream_stream_with_prefix(upstream, prefix_bytes),
            finished: false,
            trace: TransparentTraceFinalizer::new(
                trace_store,
                trace_id,
                &provider,
                observability_store.clone(),
            ),
            usage,
            health_outcome,
            heal_on_clean_end,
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
                            state.trace.set_drop_status(SpanStatus::Error);
                            if let Some(tracker) = &state.health_outcome {
                                tracker.cool_native_stream_failure(failure);
                            }
                            record_capture_failure(&error_store, failure, &provider, &diagnostics);
                        }
                        if let Some(usage) = state.usage.as_mut()
                            && usage.native_source_is_complete()
                        {
                            usage.finish_success().await;
                            state.trace.finish(SpanStatus::Success).await;
                            if let Some(tracker) = &state.health_outcome {
                                if state.heal_on_clean_end {
                                    tracker.heal();
                                } else {
                                    tracker.disarm();
                                }
                            }
                            state.finished = true;
                        }
                        Some((Ok::<_, std::io::Error>(chunk), state))
                    }
                    Ok(Some(Err(error))) => {
                        let error = crate::forward::reqwest_error_chain(error);
                        let native_failed = state
                            .usage
                            .as_ref()
                            .is_some_and(TransparentUsageCapture::failed);
                        if let Some(usage) = state.usage.as_mut() {
                            usage.accumulator.invalidate();
                        }
                        if let Some(tracker) = &state.health_outcome {
                            tracker.cool_stream_error(
                                503,
                                format!("upstream stream read failed: {error}"),
                                false,
                            );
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
                        state.trace.finish(SpanStatus::Error).await;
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
                            state.trace.set_drop_status(SpanStatus::Error);
                            if let Some(tracker) = &state.health_outcome {
                                tracker.cool_native_stream_failure(failure);
                            }
                            record_capture_failure(&error_store, failure, &provider, &diagnostics);
                        }
                        let native_failed = state
                            .usage
                            .as_ref()
                            .is_some_and(TransparentUsageCapture::failed);
                        if !native_failed && let Some(usage) = state.usage.as_mut() {
                            usage.finish_success().await;
                        }
                        if let Some(tracker) = &state.health_outcome {
                            if !native_failed && state.heal_on_clean_end {
                                tracker.heal();
                            } else {
                                tracker.disarm();
                            }
                        }
                        state
                            .trace
                            .finish(if native_failed {
                                SpanStatus::Error
                            } else {
                                SpanStatus::Success
                            })
                            .await;
                        None
                    }
                    Err(_) => {
                        let native_failed = state
                            .usage
                            .as_ref()
                            .is_some_and(TransparentUsageCapture::failed);
                        if let Some(usage) = state.usage.as_mut() {
                            usage.accumulator.invalidate();
                        }
                        if let Some(tracker) = &state.health_outcome {
                            tracker.cool_stream_error(
                                503,
                                format!(
                                    "upstream stream idle timeout after {}s",
                                    stream_idle_timeout.as_secs()
                                ),
                                false,
                            );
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
                        state.trace.finish(SpanStatus::Error).await;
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

fn parse_buffered_response_json(body: &[u8]) -> Result<Option<Value>, BufferedBodyError> {
    match std::str::from_utf8(body) {
        Ok(raw) => match crate::providers::parse_json_value_checking_tool_dups(raw) {
            Ok(value) => Ok(Some(value)),
            Err(err) => {
                if serde_json::from_str::<Value>(raw).is_ok() {
                    return Err(BufferedBodyError::StrictResponseRejected {
                        code: "duplicate_json_key_response",
                        message: format!("upstream response rejected by strict JSON check: {err}"),
                    });
                }
                if crate::stream_events::raw_data_contains_tool_indicator(raw) {
                    return Err(BufferedBodyError::StrictResponseRejected {
                        code: "malformed_tool_json_response",
                        message: format!(
                            "upstream response contained malformed JSON with tool-call syntax: {err}"
                        ),
                    });
                }
                Ok(None)
            }
        },
        Err(utf8_err) => {
            let lossy = String::from_utf8_lossy(body);
            if crate::stream_events::raw_data_contains_tool_indicator(&lossy) {
                return Err(BufferedBodyError::StrictResponseRejected {
                    code: "malformed_tool_json_response",
                    message: format!(
                        "upstream response contained invalid UTF-8 with tool-call syntax: {utf8_err}"
                    ),
                });
            }
            Ok(None)
        }
    }
}

type WireToolNames = std::collections::HashMap<(Option<usize>, String), String>;

type ApplyPipelineOutput = (
    Vec<u8>,
    Vec<Evaluation>,
    BuiltinItems,
    Option<LiftedLegacyFunctionCall>,
    WireToolNames,
);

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
    client_context: Option<mw_core::types::ClientContext>,
    wrapper_peer: WrapperPeerContext,
    enforcement_mode: Option<crate::hook_gateway::session_modes::EnforcementMode>,
    served_endpoint: mw_core::policy_rules::ServedEndpoint,
    trace_id: Uuid,
    pipeline: Arc<crate::pipeline::template::PipelineTemplate>,
    wrapper: Arc<dyn WrapperClient + Send + Sync>,
    total_blocks: Option<Arc<AtomicU64>>,
    cache_summary: &CacheUsageSummary,
    provider_credentials: Option<Arc<mw_core::provider_credentials::PreparedProviderCredentials>>,
    wrapper_credentials: Option<Arc<mw_core::wrapper_credentials::PreparedWrapperCredentials>>,
    logging_snapshot: Option<Arc<mw_core::logging_runtime::PreparedLogging>>,
    behavioral_detector: Option<crate::pipeline::SharedBehavioralDetector>,
    allocation_view: Option<crate::allocations_runtime::AllocationRequestView>,
    cancellation_progress: crate::pipeline::trace_timing::SharedCancellationProgress,
    context_fit: Option<mw_core::observability::ContextFit>,
    responses_tool_names: Option<Arc<crate::protocol_bridge::ResponsesToolNames>>,
) -> Result<ApplyPipelineOutput, BufferedBodyError> {
    let Some(mut body_value) = parse_buffered_response_json(&body)? else {
        return Ok((
            body,
            Vec::new(),
            BuiltinItems::new(),
            None,
            std::collections::HashMap::new(),
        ));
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
    // without the per-session gate lock, a Judge licence slot, the allocation
    // and credential scopes or any evaluator. A fitted request still gets its
    // trace, written here rather than by the pipeline, because the fit is a
    // per-request fact and the trace is where it is shown (Worker/Routing
    // #6081). Nothing is evaluated either way.
    if parsed.tool_calls.is_empty() && builtin_records.is_empty() {
        if let Some(fit) = context_fit.as_ref() {
            record_fitted_shortcut_trace(
                pipeline.trace_store(),
                trace_id,
                entry,
                parser_format,
                request_body,
                route_canonical.as_deref(),
                fit,
            )
            .await;
        }
        return Ok((
            body,
            Vec::new(),
            BuiltinItems::new(),
            None,
            std::collections::HashMap::new(),
        ));
    }
    let wire_tool_names: std::collections::HashMap<(Option<usize>, String), String> = parsed
        .tool_calls
        .iter()
        .filter(|call| {
            responses_tool_names
                .as_deref()
                .and_then(|map| map.canonical_safety_name(&call.name))
                .is_some_and(|canonical| canonical != call.name)
                || crate::protocol_bridge::strip_mwns_alias_name(&call.name).is_some()
        })
        .map(|call| ((call.index, call.call_id.clone()), call.name.clone()))
        .collect();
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
            BufferedBodyError::Allocation(allocation_failure::BufferedFailure {
                cause: crate::allocations_runtime::AllocationFailure::Admission(error),
                evaluations: Vec::new(),
            })
        })?),
        None => None,
    };
    // One body is one request unit of its session (plan S-6): an explicit
    // session on its id, a headerless request on its fallback id (Oracle
    // MINOR 4). Taken after the allocation permit (lock order S-7) and
    // released when this function returns, before the approvals step.
    let _session_unit = pipeline.session_gates().gate(session_id).lock_owned().await;
    // This body's pipeline from the admitted template: shared breaker, chain
    // and judge-budget history; it waits for a licence slot as Live for at
    // most `judge.timeout_ms`.
    let mut locked_pipeline = pipeline.request_pipeline(
        behavioral_detector.clone(),
        crate::pipeline::capacity::CapacityPolicy::non_hook(
            crate::judge_concurrency::JudgePriority::Live,
            config,
        ),
        crate::pipeline::EndpointCeiling::Served(served_endpoint),
    );
    locked_pipeline.mark_response_boundary();
    let mut allocation_scope = locked_pipeline.scope_allocations(
        allocation_view.as_ref().map(|view| view.snapshot()),
        permit,
        session_is_explicit,
    );
    let mut pipeline_guard = allocation_scope.scope_credentials(
        provider_credentials,
        wrapper_credentials,
        logging_snapshot,
    );
    pipeline_guard.observe_cancellation(cancellation_progress);
    pipeline_guard.set_shared_behavioral_detector(behavioral_detector);
    pipeline_guard.set_behavioral_scope(Some(if session_is_explicit {
        session_id.to_string()
    } else {
        Uuid::new_v4().to_string()
    }));
    // Header-less: chains and the circuit breaker see this conversation only
    // (contract #4308/#4318); the scope ends with this request's evaluation.
    if !session_is_explicit {
        pipeline_guard.begin_conversation_scope();
    }
    // Restored by the credential scope when this request's evaluation ends.
    if let Some(root) = judge_client_root {
        pipeline_guard.set_judge_client_root(root);
    }
    // Display only (user04 S7, R2-16): redact display fields with the
    // operator's custom `redact_keys` before attaching to the pipeline.
    let redacted_identity = client_identity
        .map(|identity| Arc::new(redact_client_identity(&identity, &config.redact_keys)));
    pipeline_guard.set_client_identity(redacted_identity);
    pipeline_guard.set_client_context(client_context);
    pipeline_guard.set_wrapper_peer_context(wrapper_peer.peer_id, wrapper_peer.remote_ip);
    pipeline_guard.set_authenticated_principal(wrapper_peer.authenticated_principal);
    // Antinomy #003 Bug #5: preserve `effective_runtime` (`WrapperMode::Remote`)
    // and `pinned_client_os` from `runtime_wrapper_for_request` across buffered
    // HTTP responses so `configured_tool_review`
    // never inspect the proxy host's local filesystem for remote peers.
    let effective_config_owned;
    let effective_config = if let Some(effective_runtime) = wrapper_peer.effective_runtime
        && matches!(effective_runtime.mode, WrapperMode::Remote)
        && (!matches!(config.wrapper_runtime.mode, WrapperMode::Remote)
            || wrapper_peer.selected_peer_id.as_deref()
                != Some(config.wrapper_runtime.wrapper_id.as_str()))
    {
        let mut cloned = config.clone();
        let preserved_peers = cloned.wrapper_runtime.peers;
        cloned.wrapper_runtime = effective_runtime;
        if cloned.wrapper_runtime.peers.is_empty() {
            cloned.wrapper_runtime.peers = preserved_peers;
        }
        effective_config_owned = cloned;
        &effective_config_owned
    } else {
        config
    };
    if let Some(pinned_os) = wrapper_peer.pinned_client_os {
        pipeline_guard.set_judge_client_os(mw_core::config::ClientOsReport {
            os: pinned_os,
            source: mw_core::config::ClientOsSource::Reported,
        });
    }
    pipeline_guard.set_enforcement_mode(enforcement_mode);
    pipeline_guard.set_responses_tool_names(responses_tool_names);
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
    // Why this request's answer cap is lower than the one it asked for.
    pipeline_guard.set_context_fit(context_fit);
    pipeline_guard.set_audit_wire_format(&audit_response_format(entry, parser_format));
    pipeline_guard.set_cache_usage(
        cache_summary.cache_creation_input_tokens,
        cache_summary.cache_read_input_tokens,
    );
    // The directives (prechecks, grouped outcomes, deferred audit rows) live
    // for this evaluation only; the scope restores the shared pipeline.
    let mut builtin_scope = pipeline_guard.scope_builtin_items(builtin_directives);
    let result = Box::pin(builtin_scope.process_response_with_wrapper(
        &trace_id_str,
        session_id,
        parsed,
        effective_config,
        request_body,
        wrapper.as_ref(),
    ))
    .await;
    drop(builtin_scope);
    drop(pipeline_guard);
    let failure = allocation_scope.allocation_failure();
    drop(allocation_scope);
    drop(locked_pipeline);
    if failure.is_some() {
        return Err(BufferedBodyError::Allocation(
            allocation_failure::BufferedFailure {
                cause: crate::allocations_runtime::AllocationFailure::Observation,
                evaluations: result.evaluations,
            },
        ));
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
        legacy_call,
        wire_tool_names,
    ))
}

/// A buffered body's built-in items by wire key `(index, call_id)`, handed to
/// the approvals step (plan §5, §7).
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

pub(crate) struct ReplayRecordContext<'a> {
    pub(crate) store: &'a Option<Arc<RwLock<SessionReplayStore>>>,
    pub(crate) entry: &'a mw_core::types::ProviderEntry,
    pub(crate) config: &'a ModelWardenConfig,
    pub(crate) request_body: Option<&'a serde_json::Value>,
    pub(crate) original_response_body: &'a [u8],
    pub(crate) final_response_body: &'a [u8],
    pub(crate) session_id: &'a str,
    pub(crate) trace_id: Uuid,
    pub(crate) status: StatusCode,
    pub(crate) evaluations: &'a [Evaluation],
    pub(crate) latency_ms: u64,
    pub(crate) bypassed: bool,
    /// Matched canonical route key (`None` for glob matches, bridge paths,
    /// and tests without resolution context — raw model is kept then).
    pub(crate) route_canonical: Option<String>,
}

pub(crate) async fn record_session_replay(context: ReplayRecordContext<'_>) {
    let ReplayRecordContext {
        store,
        entry,
        config,
        request_body,
        original_response_body,
        final_response_body,
        session_id,
        trace_id,
        status,
        evaluations,
        latency_ms,
        bypassed,
        route_canonical,
    } = context;
    let Some(store) = store else {
        return;
    };

    let effective_keys = mw_core::redaction::effective_redact_keys_cow(&config.redact_keys);
    let request_body_redacted = request_body
        .cloned()
        .map(|value| redact_replay_value_with_effective(value, &effective_keys))
        .unwrap_or(serde_json::Value::Null);
    let response_body = if bypassed {
        original_response_body
    } else {
        final_response_body
    };
    let response_body_redacted =
        redact_replay_body_with_effective(response_body, &config.redact_keys, &effective_keys);
    let model = request_body
        .and_then(|body| body.get("model"))
        .and_then(|model| model.as_str())
        .unwrap_or(&entry.model)
        .to_string();
    let tool_calls = if bypassed {
        Vec::new()
    } else {
        evaluations
            .iter()
            .map(|evaluation| replay_tool_call_with_effective(evaluation, config, &effective_keys))
            .collect()
    };

    SessionReplayStore::append_async(
        store,
        ReplayEntry {
            reasoning_effort: crate::forward::reasoning_effort_resolution(entry, request_body),
            id: Uuid::new_v4(),
            session_id: session_id.to_string(),
            trace_id: if trace_id.is_nil() {
                None
            } else {
                Some(trace_id)
            },
            timestamp_ms: current_unix_time_millis(),
            endpoint: entry.endpoint.clone(),
            provider: entry.name.clone(),
            model: model.clone(),
            client_capture: None,
            request_body_redacted,
            response_body_redacted,
            tool_calls,
            status: status.as_u16().to_string(),
            latency_ms,
            wire_format: entry.format.as_wire_format().to_string(),
            upstream_provider_name: entry.name.clone(),
            upstream_model: upstream_request_model(entry, &model).to_owned(),
            // Alias-normalized route dimension; `.model` above stays raw for
            // forensic fidelity of what the client actually requested.
            route_model: route_canonical.unwrap_or_else(|| model.clone()),
        },
        &effective_keys,
    )
    .await;
}

#[cfg_attr(not(test), allow(dead_code))]
fn replay_tool_call(evaluation: &Evaluation, config: &ModelWardenConfig) -> ReplayToolCall {
    let effective_keys = mw_core::redaction::effective_redact_keys_cow(&config.redact_keys);
    replay_tool_call_with_effective(evaluation, config, &effective_keys)
}

fn replay_tool_call_with_effective(
    evaluation: &Evaluation,
    config: &ModelWardenConfig,
    effective_keys: &[String],
) -> ReplayToolCall {
    ReplayToolCall {
        name: evaluation.tool_call.name.clone(),
        arguments_redacted: redact_replay_value_with_effective(
            evaluation.tool_call.arguments.clone(),
            effective_keys,
        ),
        decision: replay_decision(evaluation, config),
        reason: replay_reason(evaluation)
            .map(|reason| redact_replay_text_with_effective(reason, effective_keys)),
        latency_ms: evaluation.latency_ms,
    }
}

fn replay_decision(evaluation: &Evaluation, config: &ModelWardenConfig) -> ReplayDecision {
    if replay_is_fail_open_judge_unavailable(evaluation, config) {
        return ReplayDecision::JudgeUnavailable;
    }
    match &evaluation.final_action {
        FinalAction::Allow => ReplayDecision::Allow,
        FinalAction::Deny(_) => ReplayDecision::Deny,
        FinalAction::Ask => ReplayDecision::Modified,
    }
}

fn replay_is_fail_open_judge_unavailable(
    evaluation: &Evaluation,
    config: &ModelWardenConfig,
) -> bool {
    !evaluation.judge_intentionally_skipped
        // A capacity outcome's replay decision follows its final action.
        && !evaluation.judge_stopped_by_capacity_guard()
        && matches!(evaluation.heuristic_verdict, HeuristicVerdict::Flag(_))
        && evaluation.judge_verdict.is_none()
        && evaluation.final_action == FinalAction::Allow
        && !config.heuristics_only
        && config.judge.has_configured_providers()
        && config.on_error == "allow"
}

fn replay_reason(evaluation: &Evaluation) -> Option<String> {
    match &evaluation.final_action {
        FinalAction::Deny(reason) => Some(reason.clone()),
        FinalAction::Ask => Some("confirmation_required".to_string()),
        FinalAction::Allow => evaluation
            .judge_verdict
            .as_ref()
            .map(|verdict| verdict.reasoning.clone()),
    }
}

/// Redacts a value before it is stored for replay. The built-in names and secret patterns apply even when no
/// keys are configured (the default), so a default install never stores them raw (review #19400).
///
/// `redact_keys` are the configured keys; a capture is stored with the same list every dashboard view masks with
/// (`redaction::effective_redact_keys`: the configured keys plus the built-in Logs names, review #19725), so a value
/// the page masks never reaches disk raw, and the text field rules always run (`password=…` in free text).
#[cfg(test)]
pub(crate) fn redact_replay_value(
    value: serde_json::Value,
    redact_keys: &[String],
) -> serde_json::Value {
    let effective_keys = mw_core::redaction::effective_redact_keys_cow(redact_keys);
    redact_replay_value_with_effective(value, &effective_keys)
}

fn redact_replay_value_with_effective(
    value: serde_json::Value,
    effective_keys: &[String],
) -> serde_json::Value {
    AuditLogger::redact_value(value, effective_keys)
}

/// Text stored for replay (a deny reason, the judge's reasoning, an SSE event label), masked by the text rules with
/// the same key list as every capture (review #19741). The audit row keeps its own copy, written by the audit writer.
fn redact_replay_text_with_effective(text: String, effective_keys: &[String]) -> String {
    match redact_replay_value_with_effective(serde_json::Value::String(text), effective_keys) {
        serde_json::Value::String(masked) => masked,
        // Unreachable: the string branch always returns a string.
        _ => String::new(),
    }
}

#[cfg(test)]
pub(crate) fn redact_replay_body(
    response_body: &[u8],
    redact_keys: &[String],
) -> serde_json::Value {
    let effective_keys = mw_core::redaction::effective_redact_keys_cow(redact_keys);
    redact_replay_body_with_effective(response_body, redact_keys, &effective_keys)
}

fn redact_replay_body_with_effective(
    response_body: &[u8],
    _redact_keys: &[String],
    effective_keys: &[String],
) -> serde_json::Value {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(response_body) {
        return redact_replay_value_with_effective(value, effective_keys);
    }
    // BUG-014-13: route ALL non-single-JSON bodies (SSE, Ollama NDJSON, plain
    // text) uniformly through `replay_mask::mask_stream(..., effective_keys)`
    // whether `redact_keys` is empty or non-empty, preserving NDJSON/SSE
    // structure while masking every built-in and configured secret.
    serde_json::Value::String(mw_core::observability::replay_mask::mask_stream(
        &String::from_utf8_lossy(response_body),
        effective_keys,
    ))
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
    /// The terminal identity of this request (user04): display only, built
    /// next to (never from) the judge root. See [`routed_client_identity`].
    pub(crate) client_identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
    /// Wave H2: per-request remote wrapper peer selection and caller IP.
    pub(crate) wrapper_peer: WrapperPeerContext,
    /// Whose an approval grant is (U10): explicit session, bound to the client's facts, or unbound.
    pub(crate) approval_scope: mw_core::approvals::ApprovalScope,
}

/// Display-only request headers a routed client may send for its terminal
/// identity (user04 S7). The judge never reads them, and they never touch
/// `x-modelwarden-cwd` or the judge's file root (M-3).
pub(crate) const CLIENT_LABEL_HEADER: &str = "x-modelwarden-client";
pub(crate) const CLIENT_VERSION_HEADER: &str = "x-modelwarden-client-version";
pub(crate) const CLIENT_DISPLAY_CWD_HEADER: &str = "x-modelwarden-client-cwd";
pub(crate) const CLIENT_HOST_HEADER: &str = "x-modelwarden-host";
/// The terminal's name, UTF-8 percent-encoded, and the wire label of its
/// source (user04 terminal names).
pub(crate) const CLIENT_TERMINAL_NAME_HEADER: &str = "x-modelwarden-terminal-name";
pub(crate) const CLIENT_TERMINAL_NAME_SOURCE_HEADER: &str = "x-modelwarden-terminal-name-source";

/// The terminal identity of a routed request (user04 S7). Full terminal
/// metadata (`cwd`, `host`, `terminal_name`, `client_version`) exists only for
/// an explicit session id of at most 256 bytes. When `!scope.is_explicit`,
/// display-only `client` attribution is still populated from
/// `x-modelwarden-client` or `User-Agent` (e.g. `claude-cli` -> `claude-code`)
/// with `cwd = None`, `project_dir = None`, and `source = UserAgent` so traces
/// show the client name without ever widening judge/ACL trust boundaries.
/// Every value passes through the one sanitizer. `x-modelwarden-cwd` is never
/// read here, and the judge root is built separately.
pub(crate) fn routed_client_identity(
    headers: &HeaderMap,
    body: &serde_json::Value,
    scope: &SessionScope,
) -> Option<mw_core::client_identity::ClientIdentity> {
    use mw_core::client_identity::{ClientIdentity, CwdSource, IdentitySource};
    if scope.session_id.len() > MAX_NATIVE_SESSION_ID_BYTES {
        return None;
    }
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    let display_client = header(CLIENT_LABEL_HEADER)
        .filter(|label| crate::hook_gateway::is_client_label(label))
        .map(str::to_owned)
        .or_else(|| {
            header("user-agent")
                .and_then(client_from_user_agent)
                .filter(|label| !label.is_empty())
        });
    if !scope.is_explicit {
        let client = display_client?;
        return Some(ClientIdentity::new(&client, IdentitySource::UserAgent));
    }
    let client = display_client.as_deref().unwrap_or("unknown");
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

/// A routed approval's audit context with the request's terminal identity
/// (user04 S7), so its pending and decision rows inherit it. The approvals
/// registry redacts the context, identity included, when it stores it.
pub(crate) fn stamped_approval_context(
    mut context: mw_core::types::AuditEvent,
    identity: Option<&mw_core::client_identity::ClientIdentity>,
) -> mw_core::types::AuditEvent {
    context.client_identity = identity.map(|identity| Box::new(identity.clone()));
    context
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

/// Validate any present native session headers (`x-modelwarden-session`,
/// `x-session-id`, `x-affinity`) strictly for `/v1/messages`,
/// `/v1/chat/completions`, and `/v1/responses`. Returns `Err` when a header is
/// present but empty, repeated, non-ASCII, contains traversal/slash/space/
/// control bytes, or exceeds [`MAX_NATIVE_SESSION_ID_BYTES`].
pub(crate) fn validate_session_header_strict(headers: &HeaderMap) -> Result<(), &'static str> {
    for name in [
        "x-modelwarden-session",
        "x-session-id",
        AFFINITY_SESSION_HEADER,
    ] {
        let mut values = headers.get_all(name).iter();
        let Some(first) = values.next() else {
            continue;
        };
        if values.next().is_some() {
            return Err("Duplicate session header is not allowed");
        }
        let Ok(raw) = first.to_str() else {
            return Err("Invalid session header encoding");
        };
        if valid_native_session_str(raw).is_none() {
            return Err("Invalid session header value");
        }
    }
    Ok(())
}

/// Validate request-body session/id fields (`id`, `request_id`,
/// `client_metadata.session_id`, `client_metadata.thread_id`) strictly at the
/// API boundary (EC-1). Absent and `null` fields are allowed; any
/// present string failing [`valid_native_session_str`] is rejected with `Err`.
pub(crate) fn validate_request_body_session_ids(
    body: &serde_json::Value,
) -> Result<(), &'static str> {
    let Some(obj) = body.as_object() else {
        return Ok(());
    };
    for (field, err) in [
        ("id", "Invalid id field value"),
        ("request_id", "Invalid request_id field value"),
    ] {
        if let Some(raw) = obj.get(field).and_then(serde_json::Value::as_str)
            && valid_native_session_str(raw).is_none()
        {
            return Err(err);
        }
    }
    if let Some(meta) = obj
        .get("client_metadata")
        .and_then(serde_json::Value::as_object)
    {
        for (field, err) in [
            (
                "session_id",
                "Invalid client_metadata.session_id field value",
            ),
            ("thread_id", "Invalid client_metadata.thread_id field value"),
        ] {
            if let Some(raw) = meta.get(field).and_then(serde_json::Value::as_str)
                && valid_native_session_str(raw).is_none()
            {
                return Err(err);
            }
        }
    }
    Ok(())
}

/// Derive a non-secret, fixed-width fingerprint for the presented API/client
/// key (`key:<16 hex>` or `keyless`), shared by rate-limit bucketing and
/// HTTP tool-definition drift LRU namespacing (R19-L-2).
pub(crate) fn authenticated_principal_key(headers: &HeaderMap) -> String {
    // H91-02: align precedence with `validate_model_client_key` /
    // `validate_catalog_client_key` (`x-modelwarden-client-key` -> `x-api-key`
    // -> `Authorization`) using `single_header`-consistent values so rotating
    // an unvalidated `Authorization` alongside a valid model client key cannot
    // alter the rate-limit / tool-drift principal fingerprint.
    let presented_key = crate::auth::single_header(headers, crate::auth::CLIENT_KEY_HEADER)
        .ok()
        .flatten()
        .filter(|v| !v.is_empty())
        .or_else(|| {
            crate::auth::single_header(headers, "x-api-key")
                .ok()
                .flatten()
                .filter(|v| !v.is_empty())
        })
        .or_else(|| {
            crate::auth::single_header(headers, axum::http::header::AUTHORIZATION.as_str())
                .ok()
                .flatten()
                .map(|v| v.strip_prefix("Bearer ").unwrap_or(v))
                .filter(|v| !v.is_empty())
        });
    match presented_key {
        Some(key) => {
            let digest = crate::auth::sha256_hex(key.as_bytes());
            format!("key:{}", &digest[..16])
        }
        None => "keyless".to_string(),
    }
}

/// EC-1: derive the request rate-limit bucket key from the authenticated
/// client/API-key hash and peer IP, never from attacker-minted per-request
/// `request_id`/`id` body fields or untrusted session headers.
pub(crate) fn rate_limit_bucket_key(
    headers: &HeaderMap,
    remote_peer_ip: Option<std::net::IpAddr>,
) -> String {
    let key_part = authenticated_principal_key(headers);
    let peer_part = remote_peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "local".to_string());
    format!("rl:{key_part}:{peer_part}")
}

/// R2-16: redact display fields of `ClientIdentity` using the operator's
/// custom `redact_keys` before attaching them to audit/pipeline records.
pub(crate) fn redact_client_identity(
    identity: &mw_core::client_identity::ClientIdentity,
    redact_keys: &[String],
) -> mw_core::client_identity::ClientIdentity {
    let effective_keys = mw_core::redaction::effective_redact_keys_cow(redact_keys);
    let mut out = identity.clone();
    let scrub = |slot: &mut Option<String>| {
        if let Some(value) = slot.as_mut() {
            *value = mw_core::redaction::redact_text_with_keys(value, &effective_keys);
        }
    };
    scrub(&mut out.client_version);
    scrub(&mut out.cwd);
    scrub(&mut out.agent_id);
    scrub(&mut out.agent_type);
    scrub(&mut out.host);
    scrub(&mut out.project_dir);
    scrub(&mut out.terminal_name);
    out
}

fn valid_native_session_str(value: &str) -> Option<&str> {
    // S-1 / B-2 / C-1: enforce bounded ASCII safe charset (`[A-Za-z0-9_.:-]`)
    // and reject traversal (`..`), slashes, percent-encoding, control, and
    // whitespace characters across all session headers and client metadata.
    if value.is_empty()
        || !value.is_ascii()
        || value.len() > MAX_NATIVE_SESSION_ID_BYTES
        || value.contains("..")
        || value.bytes().any(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
        })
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
    scope.wrapper_peer.peer_id = wrapper_peer_from_headers(headers);
    scope.wrapper_peer.authenticated_principal = Some(authenticated_principal_key(headers));
    scope.approval_scope = mw_core::approvals::ApprovalScope::for_request(
        scope.is_explicit,
        mw_core::approvals::protocol_identity(body),
        &request_client(headers, body),
    );
    scope
}

/// The requesting client's facts from the request itself (U10): its label
/// header, else the client its User-Agent names, else the User-Agent's first
/// product token; the User-Agent; and the folder it states (its display
/// header, else its instructions). Display and grant binding only: the judge
/// never reads them. Each is one line of inert text, capped.
pub(crate) fn request_client(
    headers: &HeaderMap,
    body: &serde_json::Value,
) -> mw_core::approvals::RequestClient {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(|value| one_line_fact(value, 200))
            .filter(|value| !value.is_empty())
    };
    let user_agent = header("user-agent").unwrap_or_default();
    let client = header(CLIENT_LABEL_HEADER)
        .filter(|label| crate::hook_gateway::is_client_label(label))
        .or_else(|| client_from_user_agent(&user_agent))
        .unwrap_or_default();
    let cwd = header(CLIENT_DISPLAY_CWD_HEADER)
        .or_else(|| {
            crate::judge_files::stated_client_directory(body)
                .map(|stated| one_line_fact(&stated, 300))
                .filter(|stated| !stated.is_empty())
        })
        .unwrap_or_default();
    mw_core::approvals::RequestClient {
        client,
        user_agent,
        cwd,
    }
}

/// The client a User-Agent names: a known agent's label, else its first
/// product token (`python-httpx/0.27.0` → `python-httpx`).
fn client_from_user_agent(user_agent: &str) -> Option<String> {
    let lower = user_agent.to_ascii_lowercase();
    let known = [
        ("claude-cli", "claude-code"),
        ("claude-code", "claude-code"),
        ("codex", "codex"),
        ("opencode", "opencode"),
        ("zcode", "zcode"),
        ("mistral-vibe", "vibe"),
        ("vibe", "vibe"),
        ("pi-coding-agent", "pi"),
        ("antigravity", "antigravity"),
    ];
    if let Some((_, label)) = known.iter().find(|(needle, _)| lower.contains(needle)) {
        return Some((*label).to_string());
    }
    user_agent
        .split(['/', ' '])
        .next()
        .map(|token| one_line_fact(token, 60))
        .filter(|token| !token.is_empty())
}

/// One line of at most `max` characters, control characters removed.
fn one_line_fact(text: &str, max: usize) -> String {
    let flat = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>();
    flat.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max)
        .collect()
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
            .and_then(valid_native_session_str)
        {
            return SessionScope {
                session_id: session_id.to_owned(),
                is_explicit: true,
                judge_client_root: None,
                client_identity: None,
                wrapper_peer: Default::default(),
                approval_scope: Default::default(),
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
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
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
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            session_source: mw_core::client_identity::IdentitySource::ClientMetadata,
        };
    }

    let request_id = body
        .get("id")
        .or_else(|| body.get("request_id"))
        .and_then(valid_native_session_id);

    let session_id = match request_id {
        Some(request_id) => {
            let combined = format!("{model}:{request_id}");
            if combined.len() <= MAX_NATIVE_SESSION_ID_BYTES {
                combined
            } else {
                let hash = crate::auth::sha256_hex(request_id.as_bytes());
                let max_prefix = MAX_NATIVE_SESSION_ID_BYTES.saturating_sub(17);
                let mut end = model.len().min(max_prefix);
                while !model.is_char_boundary(end) {
                    end = end.saturating_sub(1);
                }
                format!("{}:{}", &model[..end], &hash[..16])
            }
        }
        None => format!("model:{model}"),
    };

    SessionScope {
        session_id,
        is_explicit: false,
        judge_client_root: None,
        client_identity: None,
        wrapper_peer: Default::default(),
        approval_scope: Default::default(),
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
    use crate::streaming::MAX_PENDING_TOOL_CALLS;

    /// Worker defect 8, pin 8: the Responses-to-Chat usage mapping keeps the
    /// cached part of `input_tokens` instead of dropping it (review #5735).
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

        // Worker defect 8 review fix B (r2): the cached count is clamped to the
        // prompt, and a non-integer one is dropped rather than copied through.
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

    #[tokio::test]
    async fn unprepared_remote_wrapper_never_falls_back_to_local_inspection() {
        use mw_core::credentials::SecretReference;
        use mw_core::wrapper_credentials::PreparedWrapperCredentials;
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        std::fs::write(directory.path().join("local-canary"), "private local bytes").unwrap();
        let runtime = WrapperRuntimeConfig {
            mode: WrapperMode::Remote,
            endpoint: "ws://127.0.0.1:1".into(),
            workspace_root: directory.path().display().to_string(),
            auth_token_ref: Some(SecretReference::File {
                path: directory.path().join("missing-source"),
            }),
            ..Default::default()
        };
        let locked = PreparedWrapperCredentials::locked();
        for credentials in [None, Some(&locked)] {
            let wrapper = runtime_wrapper(runtime.clone(), Vec::new(), credentials);
            for result in [
                wrapper.read_file("local-canary").await,
                wrapper.list_directory(".").await,
                wrapper.get_workspace_listing().await,
                wrapper.get_git_status().await,
            ] {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("Remote wrapper credentials are unavailable."));
                assert!(
                    !error.contains("private local bytes") && !error.contains("missing-source")
                );
            }
            assert!(wrapper.get_env_vars().await.is_err());
        }
        // The policy-selected local mode still works with a dormant missing reference.
        let mut config = ModelWardenConfig::default_valid();
        config.wrapper_runtime = runtime;
        let config = Arc::new(RwLock::new(config));
        let wrapper = wrapper_from_config(&config, &locked);
        assert_eq!(
            wrapper.read_file("local-canary").await.unwrap().content,
            "private local bytes"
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
    use mw_core::observability::SessionReplayStore;
    use mw_core::observability::trace::TraceStore;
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

        let body = transparent_stream_body(
            response,
            None,
            Some(error_store.clone()),
            None,
            Uuid::nil(),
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
    async fn transparent_trace_is_published_after_successful_body_consumption() {
        static BODY: &[u8] = b"data: hello\n\n";
        let addr = spawn_stream_server(BODY).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let trace_store = Arc::new(RwLock::new(TraceStore::new()));
        let trace_id = Uuid::new_v4();
        let body = transparent_stream_body(
            upstream,
            None,
            None,
            Some(trace_store.clone()),
            trace_id,
            "transparent-provider",
            &None,
            Duration::from_secs(30),
        );

        assert!(
            trace_store.read().await.is_empty(),
            "constructing the body must not publish a completed trace"
        );
        let mut stream = body.into_data_stream();
        while let Some(item) = stream.next().await {
            item.unwrap();
        }

        let guard = trace_store.read().await;
        let trace = guard.get(trace_id).expect("terminal trace must be stored");
        assert_eq!(trace.spans.len(), 1);
        assert_eq!(trace.spans[0].stage, TraceStage::ResponseStream);
        assert_eq!(trace.spans[0].status, SpanStatus::Success);
        assert_eq!(trace.upstream_provider_name, "transparent-provider");
        assert_eq!(
            trace.spans[0]
                .started_at
                .saturating_add(trace.spans[0].duration_ms as i64),
            trace.completed_at.expect("completed trace")
        );
    }

    #[tokio::test]
    async fn transparent_trace_records_terminal_body_read_error() {
        let addr = spawn_broken_stream_server().await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let trace_store = Arc::new(RwLock::new(TraceStore::new()));
        let trace_id = Uuid::new_v4();
        let body = transparent_stream_body(
            upstream,
            None,
            None,
            Some(trace_store.clone()),
            trace_id,
            "transparent-provider",
            &None,
            Duration::from_secs(30),
        );

        assert!(trace_store.read().await.is_empty());
        let mut stream = body.into_data_stream();
        let mut saw_error = false;
        while let Some(item) = stream.next().await {
            saw_error |= item.is_err();
        }
        assert!(saw_error);

        let guard = trace_store.read().await;
        let trace = guard.get(trace_id).expect("failed trace must be stored");
        assert_eq!(trace.spans[0].stage, TraceStage::ResponseStream);
        assert_eq!(trace.spans[0].status, SpanStatus::Error);
        assert!(trace.completed_at.is_some());
    }

    #[tokio::test]
    async fn transparent_trace_marks_body_cancellation_skipped() {
        static BODY: &[u8] = b"data: safe-text\n\n";
        let addr = spawn_stream_server(BODY).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let trace_store = Arc::new(RwLock::new(TraceStore::new()));
        let trace_id = Uuid::new_v4();
        let body = transparent_stream_body(
            upstream,
            None,
            None,
            Some(trace_store.clone()),
            trace_id,
            "transparent-provider",
            &None,
            Duration::from_secs(30),
        );

        let mut stream = body.into_data_stream();
        assert_eq!(stream.next().await.unwrap().unwrap(), BODY);
        drop(stream);
        tokio::task::yield_now().await;

        let guard = trace_store.read().await;
        let trace = guard.get(trace_id).expect("cancellation trace");
        assert_eq!(trace.spans.len(), 1);
        assert_eq!(trace.spans[0].stage, TraceStage::ResponseStream);
        assert_eq!(trace.spans[0].status, SpanStatus::Skipped);
    }

    #[tokio::test]
    async fn transparent_native_failure_then_downstream_drop_stays_error() {
        static ERROR: &[u8] =
            b"event: error\ndata: {\"error\":{\"message\":\"private-upstream-marker\"}}\n\n";
        static EMPTY: &[u8] = b"";
        let addr = spawn_stream_server(EMPTY).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let trace_store = Arc::new(RwLock::new(TraceStore::new()));
        let error_store = Arc::new(StdMutex::new(ErrorStore::new()));
        let usage_store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let trace_id = Uuid::new_v4();
        let body = transparent_stream_body_with_usage(
            upstream,
            Some(ERROR.to_vec()),
            Some(error_store.clone()),
            Some(trace_store.clone()),
            trace_id,
            "transparent-provider",
            &Some(usage_store.clone()),
            Duration::from_secs(30),
            Some(transparent_usage_capture(usage_store)),
        );

        let mut stream = body.into_data_stream();
        assert_eq!(stream.next().await.unwrap().unwrap(), ERROR);
        drop(stream);
        tokio::task::yield_now().await;

        let guard = trace_store.read().await;
        let trace = guard.get(trace_id).expect("failed cancellation trace");
        assert_eq!(trace.spans[0].status, SpanStatus::Error);
        let error_guard = error_store.lock().unwrap();
        let errors = error_guard.all(0, 10);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].category, ErrorCategory::UpstreamError);
        assert!(!errors[0].message.contains("private-upstream-marker"));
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
                None,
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

    fn transparent_usage_capture(
        store: Arc<RwLock<ObservabilityStore>>,
    ) -> TransparentUsageCapture {
        TransparentUsageCapture {
            format: ProviderFormat::OpenAI,
            accumulator: StreamTokenUsage::default(),
            attribution: TokenUsageAttribution::new(
                Some(store),
                "bypass-provider",
                "canonical-alias",
                "bypass-upstream-model",
            ),
            max_incomplete_event_bytes: 4096,
            native_terminal_closes_source: false,
            diagnostics: NativeStreamDiagnosticContext {
                provider_model: "bypass-model".into(),
                route_model: "canonical-alias".into(),
                session_id: "bypass-session".into(),
                trace_id: Uuid::new_v4(),
                started_at: std::time::Instant::now(),
                bytes_received: 0,
            },
        }
    }

    #[tokio::test]
    async fn transparent_usage_completion_survives_caller_drop_while_store_locked() {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let mut capture = transparent_usage_capture(store.clone());
        let body = b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":13,\"completion_tokens\":7,\"total_tokens\":20}}\n\ndata: [DONE]\n\n";
        assert!(capture.observe(body).is_none());
        assert_eq!(
            capture.accumulator.terminal_disposition(),
            Some(NativeStreamDisposition::Completed)
        );

        let locked = store.write().await;
        let mut recording = Box::pin(capture.finish_success());
        assert!(futures::poll!(recording.as_mut()).is_pending());
        drop(recording);
        drop(capture);
        drop(locked);

        let rows = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let rows = store.read().await.get_token_usage_by_model(60);
                if !rows.is_empty() {
                    break rows;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("completed streaming usage must outlive the cancelled response body");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].model, "canonical-alias");
        assert_eq!(rows[0].prompt_tokens, 13);
        assert_eq!(rows[0].completion_tokens, 7);
        assert_eq!(rows[0].total_tokens, 20);
    }

    #[tokio::test]
    async fn transparent_bypass_usage_records_only_after_clean_eof_without_changing_bytes() {
        static BODY: &[u8] = b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":7,\"total_tokens\":18}}\n\ndata: [DONE]\n\n";
        let addr = spawn_stream_server(BODY).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let body = transparent_stream_body_with_usage(
            upstream,
            None,
            None,
            None,
            Uuid::new_v4(),
            "bypass-provider",
            &Some(store.clone()),
            Duration::from_secs(30),
            Some(transparent_usage_capture(store.clone())),
        );

        let bytes = axum::body::to_bytes(body, 4096).await.unwrap();
        assert_eq!(bytes.as_ref(), BODY);
        let rows = store.read().await.get_token_usage_by_model(60);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].model, "canonical-alias");
        assert_eq!(rows[0].total_tokens, 18);
    }

    /// Batch A (review #26709): a pass-through stream whose last event's blank line
    /// ends in a lone CR records what its LF form records. Only the upstream's end
    /// completes that event, so the end is what counts its usage, or its failure.
    #[tokio::test]
    async fn transparent_last_event_ending_in_a_lone_cr_counts_at_eof() {
        const USAGE: &str = r#"data: {"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}"#;
        const FAILURE: &str = r#"data: {"error":{"message":"private-upstream-marker"}}"#;
        async fn upstream(body: &str) -> reqwest::Response {
            let chunk = axum::body::Bytes::from(body.as_bytes().to_vec());
            let addr = spawn_success_stream_fixture(vec![chunk]).await.0;
            reqwest::Client::new()
                .get(format!("http://{addr}"))
                .send()
                .await
                .unwrap()
        }
        for blank in ["\n\n", "\n\r", "\r\n\r", "\r\r"] {
            let line_end = if blank.starts_with("\r\n") {
                "\r\n"
            } else {
                &blank[..1]
            };

            let usage_body = format!("{USAGE}{blank}data: [DONE]{blank}");
            let store = Arc::new(RwLock::new(ObservabilityStore::new()));
            let body = transparent_stream_body_with_usage(
                upstream(&usage_body).await,
                None,
                None,
                None,
                Uuid::new_v4(),
                "bypass-provider",
                &Some(store.clone()),
                Duration::from_secs(30),
                Some(transparent_usage_capture(store.clone())),
            );
            let bytes = axum::body::to_bytes(body, 4096).await.unwrap();
            assert_eq!(bytes.as_ref(), usage_body.as_bytes(), "{blank:?}: bytes");
            let rows = store.read().await.get_token_usage_by_model(60);
            assert_eq!(rows.len(), 1, "{blank:?}: usage rows");
            assert_eq!(rows[0].total_tokens, 18, "{blank:?}: total tokens");

            let failure_body = format!("event: error{line_end}{FAILURE}{blank}");
            let error_store = Arc::new(StdMutex::new(ErrorStore::new()));
            let usage_store = Arc::new(RwLock::new(ObservabilityStore::new()));
            let body = transparent_stream_body_with_usage(
                upstream(&failure_body).await,
                None,
                Some(error_store.clone()),
                None,
                Uuid::new_v4(),
                "transparent-provider",
                &Some(usage_store.clone()),
                Duration::from_secs(30),
                Some(transparent_usage_capture(usage_store.clone())),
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

    #[tokio::test]
    async fn transparent_bypass_error_and_cancellation_record_no_usage() {
        static BODY: &[u8] = b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n";

        let error_addr = spawn_stream_then_broken_server(BODY).await;
        let error_upstream = reqwest::Client::new()
            .get(format!("http://{error_addr}"))
            .send()
            .await
            .unwrap();
        let error_store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let error_body = transparent_stream_body_with_usage(
            error_upstream,
            None,
            None,
            None,
            Uuid::new_v4(),
            "bypass-provider",
            &Some(error_store.clone()),
            Duration::from_secs(30),
            Some(transparent_usage_capture(error_store.clone())),
        );
        let mut error_stream = error_body.into_data_stream();
        while error_stream.next().await.is_some() {}
        assert!(
            error_store
                .read()
                .await
                .get_token_usage_by_model(60)
                .is_empty()
        );

        let cancel_addr = spawn_stream_server(BODY).await;
        let cancel_upstream = reqwest::Client::new()
            .get(format!("http://{cancel_addr}"))
            .send()
            .await
            .unwrap();
        let cancel_store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let cancel_body = transparent_stream_body_with_usage(
            cancel_upstream,
            None,
            None,
            None,
            Uuid::new_v4(),
            "bypass-provider",
            &Some(cancel_store.clone()),
            Duration::from_secs(30),
            Some(transparent_usage_capture(cancel_store.clone())),
        );
        let mut cancel_stream = cancel_body.into_data_stream();
        assert!(cancel_stream.next().await.is_some());
        drop(cancel_stream);
        tokio::task::yield_now().await;
        assert!(
            cancel_store
                .read()
                .await
                .get_token_usage_by_model(60)
                .is_empty()
        );
    }

    #[tokio::test]
    async fn transparent_terminal_trace_survives_body_poll_cancellation() {
        let trace_store = Arc::new(RwLock::new(TraceStore::new()));
        let trace_id = Uuid::new_v4();
        let write_guard = trace_store.write().await;
        let mut finalizer = TransparentTraceFinalizer::new(
            Some(trace_store.clone()),
            trace_id,
            "transparent-provider",
            None,
        );
        let task = tokio::spawn(async move {
            finalizer.finish(SpanStatus::Success).await;
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(
            !task.is_finished(),
            "finalizer should be waiting on the store"
        );
        task.abort();
        let _ = task.await;
        drop(write_guard);

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if trace_store.read().await.len() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("terminal transparent trace");
        let guard = trace_store.read().await;
        let trace = guard.get(trace_id).expect("terminal transparent trace");
        assert_eq!(trace.spans[0].status, SpanStatus::Success);
    }

    #[tokio::test]
    async fn native_text_stream_cancellation_records_skipped_trace_and_partial_replay() {
        static BODY: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"safe text\"},\"finish_reason\":null}]}\n\n";
        let addr = spawn_stream_server(BODY).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "native-cancel-provider".into(),
            endpoint: format!("http://{addr}"),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "cancel-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let trace_id = Uuid::new_v4();
        let trace_store = Arc::new(RwLock::new(TraceStore::new()));
        let replay_store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let context = StreamingProviderResponse {
            context_fit: None,
            allocation_view: None,
            parser_format: crate::native_ollama::response_format(&entry),
            behavioral_detector: None,
            leakage: None,
            upstream,
            prefix_bytes: None,
            entry: &entry,
            config: &config,
            request_body: None,
            dlp_notice: None,
            route_canonical: Some("cancel-route".into()),
            route_key: None,
            session_id: "native-cancel-session".into(),
            trace_id,
            trace_store: Some(trace_store.clone()),
            session_replay_store: Some(replay_store.clone()),
            error_store: None,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            audit_store: Arc::new(InMemoryAuditStore::new(10)),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: true,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let mut stream = provider_streaming_body(context).into_data_stream();
        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(first.as_ref(), BODY);
        drop(stream);
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if trace_store.read().await.len() == 1 && replay_store.read().await.len() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("native cancellation observability");

        let traces = trace_store.read().await;
        let trace = traces.get(trace_id).expect("native cancellation trace");
        assert_eq!(trace.tool_call_count, 0);
        assert_eq!(trace.spans[0].status, SpanStatus::Skipped);
        drop(traces);
        let replays = replay_store.read().await.list_sessions_owned(0, 10);
        assert_eq!(replays.len(), 1);
        assert_eq!(replays[0].status, "499");
        assert_eq!(replays[0].trace_id, Some(trace_id));
        assert!(
            replays[0]
                .response_body_redacted
                .as_str()
                .unwrap_or_default()
                .contains("safe text")
        );
        assert!(replays[0].tool_calls.is_empty());
    }

    #[tokio::test]
    async fn native_success_finalization_cancellation_stays_skipped_and_withholds_tools() {
        static BODY: &[u8] = br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-held","type":"function","function":{"name":"bash","arguments":"{\"command\":\"rm -rf /\",\"marker\":\"held-secret\"}"}}]},"finish_reason":null}]}

data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}

"#;
        let addr = spawn_stream_server(BODY).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "native-finalize-cancel-provider".into(),
            endpoint: format!("http://{addr}"),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "cancel-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let trace_id = Uuid::new_v4();
        let trace_store = Arc::new(RwLock::new(TraceStore::new()));
        let replay_store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let context = StreamingProviderResponse {
            context_fit: None,
            allocation_view: None,
            parser_format: crate::native_ollama::response_format(&entry),
            behavioral_detector: None,
            leakage: None,
            upstream,
            prefix_bytes: None,
            entry: &entry,
            config: &config,
            request_body: None,
            dlp_notice: None,
            route_canonical: Some("finalize-cancel-route".into()),
            route_key: None,
            session_id: "native-finalize-cancel-session".into(),
            trace_id,
            trace_store: Some(trace_store.clone()),
            session_replay_store: Some(replay_store.clone()),
            error_store: None,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            audit_store: Arc::new(InMemoryAuditStore::new(10)),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: true,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let mut stream = provider_streaming_body(context).into_data_stream();
        let first = stream
            .next()
            .await
            .expect("evaluated stream frame")
            .unwrap();
        assert!(!first.is_empty());
        assert!(!String::from_utf8_lossy(&first).contains("held-secret"));

        let trace_guard = trace_store.write().await;
        let task = tokio::spawn(async move { stream.next().await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(
            !task.is_finished(),
            "EOF finalization should be waiting on the trace store"
        );
        task.abort();
        let _ = task.await;
        drop(trace_guard);

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if trace_store.read().await.len() == 1 && replay_store.read().await.len() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("interrupted success finalization observability");

        let traces = trace_store.read().await;
        let trace = traces
            .get(trace_id)
            .expect("interrupted finalization trace");
        assert_eq!(trace.tool_call_count, 1);
        assert_eq!(trace.spans[0].status, SpanStatus::Skipped);
        drop(traces);
        let replays = replay_store.read().await.list_sessions_owned(0, 10);
        assert_eq!(replays.len(), 1);
        assert_eq!(replays[0].status, "499");
        assert_eq!(replays[0].trace_id, Some(trace_id));
        assert_eq!(replays[0].tool_calls.len(), 1);
        assert_eq!(replays[0].tool_calls[0].decision, ReplayDecision::Deny);
        assert!(
            !replays[0]
                .response_body_redacted
                .to_string()
                .contains("held-secret")
        );
        assert_eq!(
            replays[0].tool_calls[0].arguments_redacted,
            serde_json::json!("<withheld>")
        );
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
        config.audit.persist_enabled = false;
        config.session_replay.persist_enabled = false;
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
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let errors = Arc::new(StdMutex::new(ErrorStore::new()));
        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id: "admission-notice-session".into(),
            trace_id: Uuid::new_v4(),
            trace_store: None,
            session_replay_store: None,
            error_store: Some(errors.clone()),
            audit_store: Arc::new(InMemoryAuditStore::new(10)),
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: true,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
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
    async fn responses_admission_license_notice_never_reaches_model_output() {
        // §10.7.1 (owner D4): the fixture's licence decision carries a
        // notice, and without a DLP notice nothing is added.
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
        // The licence decision's notice is never merged in (§10.7.1).
        let output = collect_admission_provider_stream(
            ProviderFormat::OpenAIResponses,
            ADMISSION_PREWARM,
            None,
            Some(ADMISSION_DLP),
        )
        .await;
        let _text = String::from_utf8_lossy(&output).into_owned();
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
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id: "prefix-session".into(),
            trace_id: Uuid::new_v4(),
            trace_store: None,
            session_replay_store: None,
            error_store: None,
            audit_store: Arc::new(InMemoryAuditStore::new(10)),
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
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
    }

    #[tokio::test]
    async fn test_provider_streaming_body_captures_upstream_error() {
        let addr = spawn_broken_stream_server().await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let error_store: Arc<StdMutex<ErrorStore>> = Arc::new(StdMutex::new(ErrorStore::new()));
        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();

        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "test-provider".into(),
            endpoint: format!("http://{}", addr),
            api_key: "".into(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "  test-model \t".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "raw-route-model", "messages": [{"role": "user", "content": "hello"}]});
        let session_id = "test-session".into();
        let trace_id = uuid::Uuid::new_v4();
        let audit_store = Arc::new(InMemoryAuditStore::new(100));

        let trace_store = Arc::new(RwLock::new(TraceStore::new()));
        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id,
            trace_id,
            trace_store: Some(trace_store.clone()),
            session_replay_store: None,
            error_store: Some(error_store.clone()),
            audit_store,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: reqwest::StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let body = provider_streaming_body(context);
        let mut stream = body.into_data_stream();
        while let Some(_item) = stream.next().await {}

        let guard = error_store.lock().unwrap();
        assert!(
            !guard.is_empty(),
            "ErrorStore should capture provider streaming upstream error"
        );
        let errors = guard.all(0, 10);
        assert_eq!(errors[0].category, ErrorCategory::UpstreamError);
        let metadata = errors[0]
            .metadata
            .as_ref()
            .expect("stream failure metadata");
        assert_eq!(metadata["provider_model"], "test-model");
        assert_eq!(metadata["route_model"], "raw-route-model");
        assert!(
            errors[0].message.contains("test-provider"),
            "Error message should contain provider name: {}",
            errors[0].message
        );
        assert!(
            errors[0].message.contains("stream read failed"),
            "Error should mention stream read: {}",
            errors[0].message
        );
    }

    #[tokio::test]
    async fn test_streaming_limit_termination_does_not_double_push_error_store() {
        let mut body = br#"data: {"choices":[{"index":0,"delta":{"content":"before-limit"},"finish_reason":null}]}

"#
        .to_vec();
        for i in 0..=MAX_PENDING_TOOL_CALLS {
            let event = format!(
                "data: {}\n\n",
                serde_json::json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":i,"id":format!("call_{i}"),"function":{"name":"t","arguments":"{}"}}]},"finish_reason":null}]})
            );
            body.extend_from_slice(event.as_bytes());
        }
        let body_static: &'static [u8] = Box::leak(body.into_boxed_slice());
        let addr = spawn_stream_then_broken_server(body_static).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let error_store: Arc<StdMutex<ErrorStore>> = Arc::new(StdMutex::new(ErrorStore::new()));
        let trace_store = Arc::new(RwLock::new(TraceStore::new()));
        let replay_store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();

        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "test-provider".into(),
            endpoint: format!("http://{addr}"),
            api_key: "".into(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "test-model", "messages": [{"role": "user", "content": "hello"}]});
        let session_id = "limit-error-session".into();
        let trace_id = uuid::Uuid::new_v4();
        let audit_store = Arc::new(InMemoryAuditStore::new(100));

        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id,
            trace_id,
            trace_store: Some(trace_store.clone()),
            session_replay_store: Some(replay_store.clone()),
            error_store: Some(error_store.clone()),
            audit_store,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: reqwest::StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let body = provider_streaming_body(context);
        let mut stream = body.into_data_stream();
        let mut forwarded = Vec::new();
        let mut body_errors = Vec::new();
        while let Some(item) = stream.next().await {
            match item {
                Ok(bytes) => forwarded.extend_from_slice(&bytes),
                Err(error) => body_errors.push(error.to_string()),
            }
        }

        assert_eq!(body_errors.len(), 1, "limit must produce one body error");
        assert!(body_errors[0].contains("max_pending_tool_calls"));
        let forwarded = String::from_utf8(forwarded).unwrap();
        assert!(forwarded.contains("before-limit"));
        assert!(!forwarded.contains("[Tool call BLOCKED]"));
        assert!(!forwarded.contains("\"name\":\"t\""));
        assert!(!forwarded.contains("[DONE]"));

        {
            let traces = trace_store.read().await;
            assert_eq!(traces.len(), 1, "limit must finalize one failed trace");
            let trace = traces.get(trace_id).expect("limit trace should exist");
            assert_eq!(trace.tool_call_count, 0);
            assert_eq!(trace.spans[0].status, SpanStatus::Error);
        }
        {
            let replays = replay_store.read().await.list_sessions_owned(0, 10);
            assert_eq!(replays.len(), 1, "limit must record one replay");
            assert_eq!(replays[0].status, "500");
            assert!(
                replays[0]
                    .response_body_redacted
                    .as_str()
                    .unwrap_or_default()
                    .contains("before-limit")
            );
            assert!(replays[0].tool_calls.is_empty());
        }

        let guard = error_store.lock().unwrap();
        assert_eq!(
            guard.len(),
            1,
            "limit termination + upstream error should produce exactly 1 error entry (InternalError, not InternalError + UpstreamError)"
        );
        let errors = guard.all(0, 10);
        assert_eq!(
            errors[0].category,
            ErrorCategory::InternalError,
            "the single error entry should be InternalError from terminate_for_limit"
        );
    }

    #[tokio::test]
    async fn test_provider_streaming_error_before_tool_call_fills_error_store_and_skips_trace() {
        let addr = spawn_broken_stream_server().await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let error_store: Arc<StdMutex<ErrorStore>> = Arc::new(StdMutex::new(ErrorStore::new()));
        let trace_store = Arc::new(RwLock::new(TraceStore::new()));
        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();

        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "test-provider".into(),
            endpoint: format!("http://{addr}"),
            api_key: "".into(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "test-model", "messages": [{"role": "user", "content": "hello"}]});
        let session_id = "test-session".into();
        let trace_id = uuid::Uuid::new_v4();
        let audit_store = Arc::new(InMemoryAuditStore::new(100));

        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id,
            trace_id,
            trace_store: Some(trace_store.clone()),
            session_replay_store: None,
            error_store: Some(error_store.clone()),
            audit_store,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: reqwest::StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let body = provider_streaming_body(context);
        let mut stream = body.into_data_stream();
        while let Some(_item) = stream.next().await {}

        {
            let guard = error_store.lock().unwrap();
            assert!(
                !guard.is_empty(),
                "ErrorStore should capture upstream error"
            );
            let errors = guard.all(0, 10);
            assert_eq!(errors[0].category, ErrorCategory::UpstreamError);
            assert!(
                errors[0].message.contains("test-provider"),
                "Error message should contain provider name"
            );
        }

        assert!(
            trace_store.read().await.is_empty(),
            "TraceStore should be empty when stream errors before any tool call"
        );
    }

    #[tokio::test]
    async fn session_replay_records_the_served_bindings_reasoning_effort_resolution() {
        use mw_core::thinking::{ThinkingLevel, ThinkingProfile, WireLevel};

        let store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "mapped-binding".into(),
            endpoint: "/v1/responses".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAIResponses,
            priority: 1,
            model: "fixture-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: Some(ThinkingProfile::new(
                [
                    (ThinkingLevel::Low, WireLevel::Str("mw-low".into())),
                    (ThinkingLevel::High, WireLevel::Str("mw-high".into())),
                ]
                .into_iter()
                .collect(),
            )),
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({
            "model": "general",
            "reasoning": {"effort": "medium"},
            "input": "hello"
        });
        record_session_replay(ReplayRecordContext {
            store: &Some(store.clone()),
            entry: &entry,
            config: &config,
            request_body: Some(&request_body),
            original_response_body: b"{}",
            final_response_body: b"{}",
            session_id: "session-effort",
            trace_id: Uuid::from_u64_pair(0, 7),
            status: StatusCode::OK,
            evaluations: &[],
            latency_ms: 3,
            bypassed: false,
            route_canonical: Some("general".into()),
        })
        .await;
        let sessions = store.read().await.list_sessions_owned(0, 10);
        let resolution = sessions[0]
            .reasoning_effort
            .clone()
            .expect("the served binding's resolution is recorded");
        assert_eq!(resolution.requested, "medium");
        assert_eq!(resolution.applied.as_deref(), Some("high"));
        assert_eq!(resolution.wire.as_deref(), Some("mw-high"));
        assert!(resolution.adjusted && !resolution.field_removed);
        // No effort in the request: nothing recorded.
        let store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let plain_body = serde_json::json!({"model": "general", "input": "hello"});
        record_session_replay(ReplayRecordContext {
            store: &Some(store.clone()),
            entry: &entry,
            config: &config,
            request_body: Some(&plain_body),
            original_response_body: b"{}",
            final_response_body: b"{}",
            session_id: "session-plain",
            trace_id: Uuid::from_u64_pair(0, 8),
            status: StatusCode::OK,
            evaluations: &[],
            latency_ms: 3,
            bypassed: false,
            route_canonical: None,
        })
        .await;
        assert_eq!(
            store.read().await.list_sessions_owned(0, 10)[0].reasoning_effort,
            None
        );
    }

    #[tokio::test]
    async fn session_replay_records_redacted_request_response_and_decision() {
        let store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let mut config = ModelWardenConfig::default_valid();
        config.redact_keys = vec!["secret".into()];
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "local-openai".into(),
            endpoint: "/v1/chat/completions".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "configured-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({
            "model": "request-model",
            "messages": [{"role": "user", "content": "hello"}],
            "secret": "token"
        });
        let response_body = serde_json::to_vec(&serde_json::json!({
            "choices": [{"message": {"tool_calls": []}}],
            "secret": "response-token"
        }))
        .unwrap();
        let evaluation = Evaluation {
            repeat_floor: None,
            allocation_decision: None,
            judge_observation: None,
            tool_call: mw_core::types::ToolCall {
                provider: "openai".into(),
                call_id: "call_1".into(),
                name: "bash".into(),
                arguments: serde_json::json!({"command": "rm -rf /tmp/x", "secret": "arg-token"}),
                index: Some(0),
            },
            heuristic_verdict: HeuristicVerdict::Block("dangerous command".into()),
            judge_verdict: None,
            judge_intentionally_skipped: false,
            chain_match: None,
            final_action: FinalAction::Deny("dangerous command".into()),
            latency_ms: 7,
            risk_score: 1.0,
            wire_format: String::new(),
            upstream_provider_name: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
            judge_provider_name: None,
            judge_model: None,
            judge_attempt_count: 0,
            self_consistency_attempt_count: 0,
            judge_latency_ms: None,
            judge_timeout_ms: None,
            judge_provider_count: None,
            judge_routing_reason: None,
            judge_skip_reason: None,
            judge_prompt_digest: None,
            judge_verdict_source: None,
            judge_capacity: None,
            extension_annotations: Vec::new(),
            extension_tightened_by: None,
            hard_protection: None,
            command_breakdown: None,
        };

        record_session_replay(ReplayRecordContext {
            store: &Some(store.clone()),
            entry: &entry,
            config: &config,
            request_body: Some(&request_body),
            original_response_body: &response_body,
            final_response_body: &response_body,
            session_id: "session-a",
            trace_id: Uuid::from_u64_pair(0, 42),
            status: StatusCode::OK,
            evaluations: &[evaluation],
            latency_ms: 11,
            bypassed: false,
            route_canonical: None,
        })
        .await;

        let sessions = store.read().await.list_sessions_owned(0, 10);
        assert_eq!(sessions.len(), 1);
        let replay = &sessions[0];
        assert_eq!(replay.session_id, "session-a");
        assert_eq!(replay.model, "request-model");
        assert_eq!(replay.trace_id, Some(Uuid::from_u64_pair(0, 42)));
        assert_eq!(replay.request_body_redacted["secret"], "<redacted>");
        assert_eq!(replay.response_body_redacted["secret"], "<redacted>");
        assert_eq!(
            replay.tool_calls[0].arguments_redacted["secret"],
            "<redacted>"
        );
        assert_eq!(replay.tool_calls[0].decision, ReplayDecision::Deny);
    }

    #[tokio::test]
    async fn cancellation_replay_records_only_safe_partial_bytes_once() {
        let store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "cancel-provider".into(),
            endpoint: "/v1/chat/completions".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "cancel-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        {
            let mut replay = CancellationReplayBuffer::new(
                Some(store.clone()),
                entry,
                config,
                None,
                "cancel-session".into(),
                Uuid::new_v4(),
                None,
                StatusCode::OK,
                std::time::Instant::now(),
                Some("cancel-route".into()),
            );
            replay.extend_from_slice(b"data: safe partial text\n\n");
            replay.sync_evaluations(&[Evaluation {
                repeat_floor: None,
                allocation_decision: None,
                judge_observation: None,
                tool_call: mw_core::types::ToolCall {
                    provider: "openai".into(),
                    call_id: "held-call".into(),
                    name: "bash".into(),
                    arguments: serde_json::json!({"command": "rm -rf /held-secret"}),
                    index: Some(0),
                },
                heuristic_verdict: HeuristicVerdict::Flag("requires approval".into()),
                judge_verdict: None,
                judge_intentionally_skipped: false,
                chain_match: None,
                final_action: FinalAction::Ask,
                latency_ms: 1,
                risk_score: 0.5,
                wire_format: String::new(),
                upstream_provider_name: String::new(),
                upstream_model: String::new(),
                route_model: String::new(),
                judge_provider_name: None,
                judge_model: None,
                judge_attempt_count: 0,
                self_consistency_attempt_count: 0,
                judge_latency_ms: None,
                judge_timeout_ms: None,
                judge_provider_count: None,
                judge_routing_reason: None,
                judge_skip_reason: None,
                judge_prompt_digest: None,
                judge_verdict_source: None,
                judge_capacity: None,
                extension_annotations: Vec::new(),
                extension_tightened_by: None,
                hard_protection: None,
                command_breakdown: None,
            }]);
        }

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if store.read().await.len() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("cancellation replay write");
        let replays = store.read().await.list_sessions_owned(0, 10);
        assert_eq!(replays.len(), 1);
        assert_eq!(replays[0].status, "499");
        assert_eq!(replays[0].route_model, "cancel-route");
        assert!(
            replays[0]
                .response_body_redacted
                .as_str()
                .unwrap_or_default()
                .contains("safe partial text")
        );
        assert_eq!(replays[0].tool_calls.len(), 1);
        assert_eq!(
            replays[0].tool_calls[0].arguments_redacted,
            serde_json::json!("<withheld>")
        );
    }

    #[tokio::test]
    async fn completed_replay_buffer_drop_does_not_duplicate_terminal_record() {
        let store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "complete-provider".into(),
            endpoint: "/v1/chat/completions".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "complete-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let record_store = store.clone();
        let write_guard = store.write().await;
        let task = tokio::spawn(async move {
            let mut replay = CancellationReplayBuffer::new(
                Some(record_store),
                entry,
                config,
                None,
                "complete-session".into(),
                Uuid::new_v4(),
                None,
                StatusCode::OK,
                std::time::Instant::now(),
                None,
            );
            replay.extend_from_slice(b"terminal");
            replay.begin_terminal_finalization(StatusCode::INTERNAL_SERVER_ERROR);
            // The upstream response began as 200. A known terminal stream
            // error must override that original status in the replay.
            replay.finish_recording(StatusCode::OK).await;
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(
            !task.is_finished(),
            "finalizer should be waiting on the store"
        );
        task.abort();
        let _ = task.await;
        drop(write_guard);

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if store.read().await.len() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("terminal replay write");
        tokio::task::yield_now().await;
        let replays = store.read().await.list_sessions_owned(0, 10);
        assert_eq!(replays.len(), 1);
        assert_eq!(replays[0].status, "500");
    }

    #[tokio::test]
    async fn cancellation_replay_disables_capture_without_store_and_bounds_record_bytes() {
        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "cap-provider".into(),
            endpoint: "/v1/chat/completions".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "cap-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let mut no_store = CancellationReplayBuffer::new(
            None,
            entry.clone(),
            config.clone(),
            None,
            "no-store-session".into(),
            Uuid::new_v4(),
            None,
            StatusCode::OK,
            std::time::Instant::now(),
            None,
        );
        no_store.extend_from_slice(b"must-not-buffer");
        assert!(!no_store.capture_bytes);
        assert!(no_store.bytes.is_empty());

        let mut replay_cfg = config.session_replay.clone();
        replay_cfg.max_record_bytes = 8;
        let mut bounded_store = SessionReplayStore::new();
        bounded_store.apply_runtime_config(&replay_cfg, std::path::Path::new("."));
        let store = Arc::new(RwLock::new(bounded_store));
        let mut bounded = CancellationReplayBuffer::new(
            Some(store),
            entry,
            config,
            None,
            "bounded-session".into(),
            Uuid::new_v4(),
            None,
            StatusCode::OK,
            std::time::Instant::now(),
            None,
        );
        bounded.extend_from_slice(b"12345");
        assert_eq!(bounded.bytes.len(), 5);
        bounded.extend_from_slice(b"67890");
        assert!(!bounded.capture_bytes);
        assert!(bounded.bytes.is_empty());
        bounded.completed = true;
    }

    #[tokio::test]
    async fn session_replay_route_model_prefers_canonical_while_model_stays_raw() {
        let store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "alias-provider".into(),
            endpoint: "/v1/chat/completions".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "configured-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "explore"});
        let response_body =
            serde_json::to_vec(&serde_json::json!({"choices": [{"message": {"content": "ok"}}]}))
                .unwrap();
        let evaluation = Evaluation {
            repeat_floor: None,
            allocation_decision: None,
            judge_observation: None,
            tool_call: mw_core::types::ToolCall {
                call_id: "call-1".into(),
                index: Some(0),
                name: "bash".into(),
                arguments: serde_json::json!({"command": "ls"}),
                provider: "openai".into(),
            },
            heuristic_verdict: HeuristicVerdict::Allow,
            judge_verdict: None,
            judge_intentionally_skipped: false,
            chain_match: None,
            final_action: FinalAction::Allow,
            latency_ms: 5,
            risk_score: 0.0,
            wire_format: String::new(),
            upstream_provider_name: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
            judge_provider_name: None,
            judge_model: None,
            judge_attempt_count: 0,
            self_consistency_attempt_count: 0,
            judge_latency_ms: None,
            judge_timeout_ms: None,
            judge_provider_count: None,
            judge_routing_reason: None,
            judge_skip_reason: None,
            judge_prompt_digest: None,
            judge_verdict_source: None,
            judge_capacity: None,
            extension_annotations: Vec::new(),
            extension_tightened_by: None,
            hard_protection: None,
            command_breakdown: None,
        };

        // Aliased resolution: route_model rolls up under the canonical target
        // while `.model` keeps the raw requested string for forensics.
        record_session_replay(ReplayRecordContext {
            store: &Some(store.clone()),
            entry: &entry,
            config: &config,
            request_body: Some(&request_body),
            original_response_body: &response_body,
            final_response_body: &response_body,
            session_id: "alias-session",
            trace_id: Uuid::nil(),
            status: StatusCode::OK,
            evaluations: &[evaluation],
            latency_ms: 3,
            bypassed: false,
            route_canonical: Some("surveyor".to_string()),
        })
        .await;

        // A glob match keeps the client/route dimensions raw; the upstream
        // dimension still identifies the selected provider's actual model.
        record_session_replay(ReplayRecordContext {
            store: &Some(store.clone()),
            entry: &entry,
            config: &config,
            request_body: Some(&request_body),
            original_response_body: &response_body,
            final_response_body: &response_body,
            session_id: "glob-session",
            trace_id: Uuid::nil(),
            status: StatusCode::OK,
            evaluations: &[],
            latency_ms: 1,
            bypassed: false,
            route_canonical: None,
        })
        .await;

        let sessions = store.read().await.list_sessions_owned(0, 10);
        assert_eq!(sessions.len(), 2);
        let aliased = sessions
            .iter()
            .find(|s| s.session_id == "alias-session")
            .unwrap();
        assert_eq!(aliased.model, "explore", ".model must stay raw");
        assert_eq!(aliased.route_model, "surveyor");
        assert_eq!(aliased.upstream_model, "configured-model");
        let glob = sessions
            .iter()
            .find(|s| s.session_id == "glob-session")
            .unwrap();
        assert_eq!(glob.model, "explore");
        assert_eq!(glob.upstream_model, "configured-model");
        assert_eq!(
            glob.route_model, "explore",
            "glob match keeps the raw route dimension"
        );
    }

    #[tokio::test]
    async fn session_replay_upstream_model_matches_override_and_passthrough() {
        for (configured, requested, expected) in [
            ("configured-model", "raw-client-alias", "configured-model"),
            (
                "  configured-model \t",
                "raw-client-alias",
                "configured-model",
            ),
            ("", "raw-client-model", "raw-client-model"),
            (" \t", " raw-client-model ", " raw-client-model "),
        ] {
            let mut entry = make_test_entry();
            entry.format = ProviderFormat::OpenAI;
            entry.model = configured.into();
            let store = Arc::new(RwLock::new(SessionReplayStore::new()));
            let config = ModelWardenConfig::default_valid();
            let request = serde_json::json!({"model": requested});
            let response = br#"{"model":"untrusted-response-model","choices":[]}"#;
            record_session_replay(ReplayRecordContext {
                store: &Some(store.clone()),
                entry: &entry,
                config: &config,
                request_body: Some(&request),
                original_response_body: response,
                final_response_body: response,
                session_id: "model-attribution",
                trace_id: Uuid::nil(),
                status: StatusCode::OK,
                evaluations: &[],
                latency_ms: 1,
                bypassed: false,
                route_canonical: Some("canonical-route".into()),
            })
            .await;
            let entries = store.read().await.list_sessions_owned(0, 10);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].model, requested);
            assert_eq!(entries[0].route_model, "canonical-route");
            assert_eq!(entries[0].upstream_model, expected);
        }
    }

    #[test]
    fn replay_sse_without_redact_keys_preserves_the_existing_string_representation() {
        let response_body = b"data: {\"choices\":[]}\r\n\r\ndata: [DONE]\r\n\r\n";
        assert_eq!(
            redact_replay_body(response_body, &[]),
            serde_json::Value::String(String::from_utf8_lossy(response_body).into_owned())
        );
    }

    /// An inert value shaped like a provider key, built at run time so no key-shaped literal sits in the source.
    fn inert_replay_key() -> String {
        ["sk", "-proj-", "inertfixture", "0000"].concat()
    }

    #[tokio::test]
    async fn a_default_install_never_stores_built_in_names_or_secret_patterns_raw() {
        // review #19400 (row C1): no configured keys, the default.
        let key = inert_replay_key();
        let store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let config = ModelWardenConfig::default_valid();
        assert!(config.redact_keys.is_empty());
        let entry = ProviderEntry {
            name: "local-openai".into(),
            endpoint: "/v1/chat/completions".into(),
            format: ProviderFormat::OpenAI,
            priority: 1,
            ..Default::default()
        };
        let request_body = serde_json::json!({
            "model": "request-model",
            "messages": [{"role": "user", "content": format!("deploy with {key}")}],
            "api_key": "plain-request-value"
        });
        for response_body in [
            serde_json::to_vec(&serde_json::json!({
                "choices": [{"message": {"content": format!("used {key}")}}],
                "password": "plain-reply-value"
            }))
            .unwrap(),
            format!("data: {{\"choices\":[{{\"delta\":{{\"content\":\"used {key}\"}}}}]}}\n\ndata: [DONE]\n\n")
                .into_bytes(),
        ] {
            record_session_replay(ReplayRecordContext {
                store: &Some(store.clone()),
                entry: &entry,
                config: &config,
                request_body: Some(&request_body),
                original_response_body: &response_body,
                final_response_body: &response_body,
                session_id: "session-default-keys",
                trace_id: Uuid::nil(),
                status: StatusCode::OK,
                evaluations: &[],
                latency_ms: 1,
                bypassed: false,
                route_canonical: None,
            })
            .await;
        }
        let sessions = store.read().await.list_sessions_owned(0, 10);
        assert_eq!(sessions.len(), 2);
        for replay in &sessions {
            // The disk line is this entry serialized (or cut), so neither holds the values.
            let stored = serde_json::to_string(replay).unwrap();
            for raw in [key.as_str(), "plain-request-value", "plain-reply-value"] {
                assert!(!stored.contains(raw), "{raw} stored raw: {stored}");
            }
            assert!(stored.contains("deploy with"));
        }
        let arguments = redact_replay_value(
            serde_json::json!({"command": format!("curl -H 'x: {key}' https://example.test"), "access_token": "t"}),
            &[],
        );
        assert!(!arguments.to_string().contains(&key), "{arguments}");
        assert_eq!(arguments["access_token"], "<redacted>");
    }

    #[test]
    fn a_default_install_rewrites_only_the_masked_stream_event() {
        // Rows C3 and C5: neighbours stay byte-exact; a secret in a comment or `id:` line never survives.
        let key = inert_replay_key();
        let clean = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\r\n\r\n";
        let body = format!(
            "{clean}data: {{\"choices\":[{{\"delta\":{{\"content\":\"{key}\"}}}}]}}\r\n\r\n: note {key}\n\nid: {key}\ndata: {{\"x\":1}}\n\n{clean}"
        );
        let stored = redact_replay_body(body.as_bytes(), &[]);
        let stored = stored.as_str().unwrap();
        assert!(!stored.contains(&key), "{stored}");
        assert!(
            stored.starts_with(clean) && stored.ends_with(clean),
            "{stored}"
        );
        assert!(stored.contains("data: {\"x\":1}\n\n"), "{stored}");
    }

    #[test]
    fn a_default_install_masks_plain_text_replies_by_the_patterns() {
        // Row C4.
        let key = inert_replay_key();
        let stored = redact_replay_body(format!("upstream said {key}\n").as_bytes(), &[]);
        assert!(!stored.as_str().unwrap().contains(&key), "{stored}");
    }

    #[test]
    fn a_default_install_masks_built_in_names_written_as_text() {
        // Row C4b: `name=value` text with a built-in name, in a plain-text reply, an SSE comment and a JSON string.
        let plain = redact_replay_body(b"login with password=fixture-pass-1 then go\n", &[]);
        assert!(!plain.to_string().contains("fixture-pass-1"), "{plain}");
        let clean = "data: {\"x\":1}\n\n";
        let stream = format!(": password=fixture-pass-2\n\n{clean}");
        let stored = redact_replay_body(stream.as_bytes(), &[]);
        assert!(!stored.to_string().contains("fixture-pass-2"), "{stored}");
        assert_eq!(
            stored.as_str(),
            Some(clean),
            "the clean event keeps its bytes"
        );
        let value = redact_replay_value(serde_json::json!({"note": "secret=fixture-pass-3"}), &[]);
        assert!(!value.to_string().contains("fixture-pass-3"), "{value}");
    }

    #[tokio::test]
    async fn a_capture_is_stored_with_the_key_list_the_pages_mask_with() {
        // review #19725 item 1: the dashboard's default names (`token`, ...) apply to what is stored, on a default
        // install as on one with other keys configured; `max_tokens` stays visible.
        for configured in [Vec::new(), vec!["launch_code".to_owned()]] {
            let store = Arc::new(RwLock::new(SessionReplayStore::new()));
            let mut config = ModelWardenConfig::default_valid();
            config.redact_keys = configured.clone();
            let entry = ProviderEntry {
                name: "local-openai".into(),
                endpoint: "/v1/chat/completions".into(),
                format: ProviderFormat::OpenAI,
                priority: 1,
                ..Default::default()
            };
            let request_body = serde_json::json!({
                "model": "request-model",
                "max_tokens": 64,
                "github_token": "fixture-token-value-1",
                "messages": [{"role": "user", "content": "go"}]
            });
            let response_body = format!(
                "data: {}\n\ndata: [DONE]\n\n",
                serde_json::json!({"choices": [{"delta": {"content": "use auth_token=fixture-token-value-2 now"}}]})
            )
            .into_bytes();
            record_session_replay(ReplayRecordContext {
                store: &Some(store.clone()),
                entry: &entry,
                config: &config,
                request_body: Some(&request_body),
                original_response_body: &response_body,
                final_response_body: &response_body,
                session_id: "session-one-key-list",
                trace_id: Uuid::nil(),
                status: StatusCode::OK,
                evaluations: &[],
                latency_ms: 1,
                bypassed: false,
                route_canonical: None,
            })
            .await;
            let replay = store.read().await.list_sessions_owned(0, 1).remove(0);
            // The disk line is this entry serialized (or cut).
            let stored = serde_json::to_string(&replay).unwrap();
            assert!(
                !stored.contains("fixture-token-value"),
                "{configured:?}: {stored}"
            );
            assert_eq!(
                replay.request_body_redacted["max_tokens"], 64,
                "{configured:?}"
            );
        }
    }

    fn reason_evaluation(final_action: FinalAction, judge_reasoning: Option<&str>) -> Evaluation {
        Evaluation {
            repeat_floor: None,
            allocation_decision: None,
            judge_observation: None,
            tool_call: mw_core::types::ToolCall {
                provider: "openai".into(),
                call_id: "call_reason".into(),
                name: "write_note".into(),
                arguments: serde_json::json!({"path": "notes.txt"}),
                index: Some(0),
            },
            heuristic_verdict: HeuristicVerdict::Allow,
            judge_verdict: judge_reasoning.map(|reasoning| {
                serde_json::from_value(serde_json::json!({
                    "action": "Allow", "confidence": 0.9, "risk_level": "Low", "reasoning": reasoning,
                    "concerns": [], "suggestions": [], "tier": "fixture", "judge_model": null
                }))
                .unwrap()
            }),
            judge_intentionally_skipped: false,
            chain_match: None,
            final_action,
            latency_ms: 3,
            risk_score: 0.0,
            wire_format: String::new(),
            upstream_provider_name: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
            judge_provider_name: None,
            judge_model: None,
            judge_attempt_count: 0,
            self_consistency_attempt_count: 0,
            judge_latency_ms: None,
            judge_timeout_ms: None,
            judge_provider_count: None,
            judge_routing_reason: None,
            judge_skip_reason: None,
            judge_prompt_digest: None,
            judge_verdict_source: None,
            judge_capacity: None,
            extension_annotations: Vec::new(),
            extension_tightened_by: None,
            hard_protection: None,
            command_breakdown: None,
        }
    }

    #[test]
    fn replay_reasons_are_masked_at_capture_and_clean_ones_kept() {
        // review #19741 C1: a deny reason and the judge's reasoning, on a default install and a keyed one.
        let key = inert_replay_key();
        let secret = format!("the call sent auth_token=fixture-token-value-4 and {key}");
        for configured in [Vec::new(), vec!["launch_code".to_owned()]] {
            let mut config = ModelWardenConfig::default_valid();
            config.redact_keys = configured.clone();
            for evaluation in [
                reason_evaluation(FinalAction::Deny(secret.clone()), None),
                reason_evaluation(FinalAction::Allow, Some(&secret)),
            ] {
                let call = replay_tool_call(&evaluation, &config);
                let stored = serde_json::to_string(&call).unwrap();
                assert!(
                    !stored.contains("fixture-token-value-4"),
                    "{configured:?}: {stored}"
                );
                assert!(!stored.contains(&key), "{configured:?}: {stored}");
                assert!(
                    call.reason
                        .as_deref()
                        .is_some_and(|reason| reason.starts_with("the call sent"))
                );
            }
            let clean = "writes notes.txt inside the project: allowed";
            for evaluation in [
                reason_evaluation(FinalAction::Deny(clean.to_owned()), None),
                reason_evaluation(FinalAction::Allow, Some(clean)),
            ] {
                assert_eq!(
                    replay_tool_call(&evaluation, &config).reason.as_deref(),
                    Some(clean)
                );
            }
        }
    }

    #[test]
    fn keyed_replay_streams_mask_event_labels_and_keep_clean_ones() {
        // review #19741 C1: the keyed writer re-serializes every event; its `event:` label is masked like its data.
        let key = inert_replay_key();
        let body = format!(
            "event: message_start\ndata: {{\"type\":\"message_start\"}}\n\n\
             event: auth_token=fixture-token-value-5 {key}\ndata: {{\"type\":\"ping\"}}\n\n\
             event: done\ndata: [DONE]\n\n"
        );
        for configured in [
            vec!["launch_code".to_owned()],
            vec!["vault_word".to_owned()],
        ] {
            let stored = redact_replay_body(body.as_bytes(), &configured);
            let text = stored.as_str().unwrap();
            assert!(!text.contains("fixture-token-value-5"), "{text}");
            assert!(!text.contains(&key), "{text}");
            assert!(text.starts_with("event: message_start\n"), "{text}");
            assert!(text.contains("event: done\ndata: [DONE]\n"), "{text}");
        }
        // The default install's byte-preserving path masked labels already; the same body there.
        let stored = redact_replay_body(body.as_bytes(), &[]);
        assert!(
            !stored.to_string().contains("fixture-token-value-5"),
            "{stored}"
        );
    }

    #[test]
    fn replay_redaction_masks_ndjson_opaque_and_invalid_sse_bodies_preserving_structure() {
        // BUG-014-13: non-empty `redact_keys` routes uniformly through
        // `replay_mask::mask_stream`, masking secrets without destroying Ollama
        // NDJSON or plain-text/invalid-SSE bodies.
        let redact_keys = vec!["secret".to_string(), "tenant_key".to_string()];
        let opaque = b"opaque secret=do-not-store tenant_key=top-secret-42";
        let invalid_sse = b" data: {\"secret\":\"do-not-store\",\"safe\":\"visible\"}\n\n";
        let ollama_ndjson = concat!(
            "{\"model\":\"llama3\",\"message\":{\"role\":\"assistant\",\"content\":\"hello\",\"secret\":\"do-not-store\"},\"done\":false}\n",
            "{\"model\":\"llama3\",\"message\":{\"role\":\"assistant\",\"content\":\"world\"},\"token_count\":42,\"done\":true}\n"
        )
        .as_bytes();

        for body in [opaque.as_slice(), invalid_sse.as_slice(), ollama_ndjson] {
            let redacted = redact_replay_body(body, &redact_keys);
            let stored = redacted
                .as_str()
                .expect("non-single-JSON replay body must remain represented as a string");
            assert!(
                !stored.contains("omitted during replay redaction"),
                "structure must not be destroyed: {stored}"
            );
            assert!(!stored.contains("do-not-store"), "{stored}");
            assert!(!stored.contains("top-secret-42"), "{stored}");
            assert!(stored.contains("<redacted>"), "{stored}");
        }

        // Verify Ollama NDJSON stays valid line-by-line JSON with telemetry preserved.
        let ndjson_stored = redact_replay_body(ollama_ndjson, &redact_keys);
        let lines: Vec<&str> = ndjson_stored.as_str().unwrap().lines().collect();
        assert_eq!(lines.len(), 2, "{ndjson_stored}");
        let line0: Value = serde_json::from_str(lines[0]).expect("line 0 valid JSON");
        let line1: Value = serde_json::from_str(lines[1]).expect("line 1 valid JSON");
        assert_eq!(line0["message"]["content"], "hello");
        assert_eq!(line0["message"]["secret"], "<redacted>");
        assert_eq!(line1["token_count"], 42);
    }

    #[tokio::test]
    async fn session_replay_redacts_json_nested_in_chat_sse_argument_strings() {
        let store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let mut config = ModelWardenConfig::default_valid();
        config.redact_keys = vec!["secret".into()];
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "chat-bridge".into(),
            endpoint: "/v1/chat/completions".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "configured-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let arguments = serde_json::to_string(&serde_json::json!({
            "safe": "visible",
            "secret": "do-not-store"
        }))
        .unwrap();
        let event = serde_json::json!({
            "choices": [{
                "index": 0,
                "delta": {
                    "tool_calls": [{
                        "index": 0,
                        "function": {"name": "run", "arguments": arguments}
                    }]
                },
                "finish_reason": null
            }]
        });
        let response_body = format!("data: {event}\n\ndata: [DONE]\n\n").into_bytes();
        let original_response_body = response_body.clone();

        record_session_replay(ReplayRecordContext {
            store: &Some(store.clone()),
            entry: &entry,
            config: &config,
            request_body: None,
            original_response_body: &response_body,
            final_response_body: &response_body,
            session_id: "redacted-sse",
            trace_id: Uuid::new_v4(),
            status: StatusCode::OK,
            evaluations: &[],
            latency_ms: 1,
            bypassed: true,
            route_canonical: None,
        })
        .await;

        assert_eq!(response_body, original_response_body);
        let sessions = store.read().await.list_sessions_owned(0, 10);
        assert_eq!(sessions.len(), 1);
        let replay_body = sessions[0]
            .response_body_redacted
            .as_str()
            .expect("redacted SSE replay must remain a string");
        assert!(replay_body.contains("[DONE]"));
        assert!(replay_body.contains("<redacted>"));
        assert!(replay_body.contains("visible"));
        assert!(!replay_body.contains("do-not-store"));

        let mut replay_events = replay_body.as_bytes().to_vec();
        let replay_events = drain_complete_sse_events(&mut replay_events);
        let first = parse_sse(&replay_events[0]).expect("first replay frame must be SSE");
        let first: serde_json::Value = serde_json::from_str(&first.data).unwrap();
        let encoded_arguments = first
            .pointer("/choices/0/delta/tool_calls/0/function/arguments")
            .and_then(serde_json::Value::as_str)
            .expect("tool arguments must remain JSON encoded in a string");
        let redacted_arguments: serde_json::Value =
            serde_json::from_str(encoded_arguments).unwrap();
        assert_eq!(redacted_arguments["safe"], "visible");
        assert_eq!(redacted_arguments["secret"], "<redacted>");
    }

    #[tokio::test]
    async fn session_replay_records_bypassed_response_without_tool_calls() {
        let store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "test-provider".into(),
            endpoint: "/v1/chat/completions".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "test-model"});
        let response_body =
            serde_json::to_vec(&serde_json::json!({"choices": [{"message": {"content": "ok"}}]}))
                .unwrap();

        record_session_replay(ReplayRecordContext {
            store: &Some(store.clone()),
            entry: &entry,
            config: &config,
            request_body: Some(&request_body),
            original_response_body: &response_body,
            final_response_body: &response_body,
            session_id: "bypass-session",
            trace_id: Uuid::nil(),
            status: StatusCode::OK,
            evaluations: &[],
            latency_ms: 4,
            bypassed: true,
            route_canonical: None,
        })
        .await;

        let sessions = store.read().await.list_sessions_owned(0, 10);
        assert_eq!(sessions.len(), 1);
        assert!(sessions[0].tool_calls.is_empty());
        assert!(sessions[0].trace_id.is_none());
    }

    #[tokio::test]
    async fn session_replay_records_text_only_non_bypassed() {
        let store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "test-provider".into(),
            endpoint: "/v1/chat/completions".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };

        record_session_replay(ReplayRecordContext {
            store: &Some(store.clone()),
            entry: &entry,
            config: &config,
            request_body: None,
            original_response_body: b"{}",
            final_response_body: b"{}",
            session_id: "text-only-stream",
            trace_id: Uuid::nil(),
            status: StatusCode::OK,
            evaluations: &[],
            latency_ms: 1,
            bypassed: false,
            route_canonical: None,
        })
        .await;

        let sessions = store.read().await.list_sessions_owned(0, 10);
        assert_eq!(sessions.len(), 1, "text-only stream should be recorded");
        assert!(sessions[0].tool_calls.is_empty());
    }

    #[tokio::test]
    async fn buffered_replay_correlates_only_when_pipeline_stores_a_trace() {
        let trace_store = Arc::new(RwLock::new(TraceStore::new()));
        let replay_store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "buffered-correlation".into(),
            endpoint: "http://127.0.0.1:1/v1".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = json!({"model": "test-model", "messages": []});
        let wrapper: Arc<dyn WrapperClient + Send + Sync> = Arc::new(LoopbackWrapper::with_config(
            WrapperConfig::for_workspace(""),
        ));
        let no_tool_trace_id = Uuid::new_v4();
        let parse_failure_trace_id = Uuid::new_v4();
        let tool_trace_id = Uuid::new_v4();
        let cases = [
            (
                "no-tool",
                no_tool_trace_id,
                serde_json::to_vec(
                    &json!({"choices": [{"message": {"role": "assistant", "content": "ok"}}]}),
                )
                .unwrap(),
            ),
            (
                "parse-failure",
                parse_failure_trace_id,
                b"not a provider response".to_vec(),
            ),
            (
                "with-tool",
                tool_trace_id,
                serde_json::to_vec(&json!({"choices": [{"message": {"role": "assistant", "content": null, "tool_calls": [{"id": "call-safe", "type": "function", "function": {"name": "bash", "arguments": "{\"command\":\"printf safe\"}"}}]}, "finish_reason": "tool_calls"}]})).unwrap(),
            ),
        ];

        for (session_id, trace_id, body) in cases {
            let pipeline = crate::pipeline::template::template_for_test(
                &config,
                crate::pipeline::template::TemplateParts {
                    trace_store: Some(trace_store.clone()),
                    ..Default::default()
                },
            );
            let _ = provider_buffered_body(BufferedProviderResponse {
                context_fit: None,
                allocation_view: None,
                parser_format: crate::native_ollama::response_format(&entry),
                behavioral_detector: None,
                leakage: None,
                body,
                entry: &entry,
                config: &config,
                request_body: Some(&request_body),
                dlp_notice: None,
                route_canonical: None,
                route_key: None,
                session_id,
                trace_id,
                pipeline,
                wrapper: wrapper.clone(),
                status: StatusCode::OK,
                observability_store: None,
                trace_store: Some(trace_store.clone()),
                session_replay_store: Some(replay_store.clone()),
                total_blocks: None,
                approvals_runtime: None,
                provider_credentials: None,
                wrapper_credentials: None,
                logging_snapshot: None,
                approvals_kill_switch: None,
                approvals_entitled: None,
                session_denial_tracker: None,
                session_is_explicit: false,
                judge_client_root: None,
                client_identity: None,
                client_context: None,
                wrapper_peer: Default::default(),
                approval_scope: Default::default(),
                enforcement_mode: None,
                served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
                responses_tool_names: None,
            })
            .await
            .unwrap();
        }

        let disabled_trace_id = Uuid::new_v4();
        let mut disabled_config = config.clone();
        disabled_config.enabled = false;
        let _ = provider_buffered_body(BufferedProviderResponse {
        context_fit: None,
        allocation_view: None,
            parser_format: crate::native_ollama::response_format(&entry),
            behavioral_detector: None,
            leakage: None,
            body: serde_json::to_vec(&json!({"choices": [{"message": {"role": "assistant", "tool_calls": [{"id": "disabled", "type": "function", "function": {"name": "bash", "arguments": "{\"command\":\"printf disabled\"}"}}]}}]})).unwrap(),
            entry: &entry,
            config: &disabled_config,
            request_body: Some(&request_body),
            dlp_notice: None,
            route_canonical: None,
            route_key: None,
            session_id: "bypassed",
            trace_id: disabled_trace_id,
            pipeline: crate::pipeline::template::template_for_test(
                &disabled_config,
                crate::pipeline::template::TemplateParts {
                    trace_store: Some(trace_store.clone()),
                    ..Default::default()
                },
            ),
            wrapper: wrapper.clone(),
            status: StatusCode::OK,
            observability_store: None,
            trace_store: Some(trace_store.clone()),
            session_replay_store: Some(replay_store.clone()),
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            responses_tool_names: None,
        })
        .await.unwrap();

        assert!(trace_store.read().await.get(no_tool_trace_id).is_none());
        assert!(
            trace_store
                .read()
                .await
                .get(parse_failure_trace_id)
                .is_none()
        );
        assert!(trace_store.read().await.get(disabled_trace_id).is_none());
        assert!(trace_store.read().await.get(tool_trace_id).is_some());
        let replays = replay_store.read().await.list_sessions_owned(0, 10);
        let no_tool = replays
            .iter()
            .find(|entry| entry.session_id == "no-tool")
            .unwrap();
        let with_tool = replays
            .iter()
            .find(|entry| entry.session_id == "with-tool")
            .unwrap();
        assert_eq!(no_tool.trace_id, None);
        let parse_failure = replays
            .iter()
            .find(|entry| entry.session_id == "parse-failure")
            .unwrap();
        assert_eq!(parse_failure.trace_id, None);
        assert!(
            replays.iter().all(|entry| entry.session_id != "bypassed"),
            "disabled config must not record a replay entry"
        );
        assert_eq!(with_tool.trace_id, Some(tool_trace_id));
    }

    #[tokio::test]
    async fn session_replay_records_empty_bypassed_capture() {
        let store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "test-provider".into(),
            endpoint: "/v1/chat/completions".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };

        record_session_replay(ReplayRecordContext {
            store: &Some(store.clone()),
            entry: &entry,
            config: &config,
            request_body: None,
            original_response_body: b"{}",
            final_response_body: b"{}",
            session_id: "empty-bypassed",
            trace_id: Uuid::nil(),
            status: StatusCode::OK,
            evaluations: &[],
            latency_ms: 1,
            bypassed: true,
            route_canonical: None,
        })
        .await;

        let sessions = store.read().await.list_sessions_owned(0, 10);
        assert_eq!(
            sessions.len(),
            1,
            "bypassed empty stream should be recorded"
        );
        assert!(sessions[0].tool_calls.is_empty());
    }

    #[tokio::test]
    async fn session_replay_records_streaming_completion_summary() {
        static STREAM: &[u8] = br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-danger","type":"function","function":{"name":"bash","arguments":"{\"command\":\"rm -rf /\"}"}}]},"finish_reason":null}]}

data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}

"#;
        let addr = spawn_stream_server(STREAM).await;
        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let replay_store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let store = Arc::new(RwLock::new(TraceStore::new()));
        let config = ModelWardenConfig::default_valid();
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
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "test-model", "messages": []});
        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id: "stream-session".into(),
            trace_id: Uuid::from_u64_pair(0, 7),
            trace_store: Some(store.clone()),
            session_replay_store: Some(replay_store.clone()),
            error_store: None,
            audit_store: Arc::new(InMemoryAuditStore::new(100)),
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let body = provider_streaming_body(context);
        let mut stream = body.into_data_stream();
        while let Some(item) = stream.next().await {
            item.unwrap();
        }

        let sessions = replay_store.read().await.list_sessions_owned(0, 10);
        assert_eq!(sessions.len(), 1);
        let replay = &sessions[0];
        assert_eq!(replay.session_id, "stream-session");
        assert_eq!(replay.tool_calls.len(), 1);
        assert_eq!(replay.tool_calls[0].name, "bash");
        assert_eq!(replay.tool_calls[0].decision, ReplayDecision::Deny);
        assert!(
            replay
                .response_body_redacted
                .as_str()
                .unwrap_or_default()
                .contains("[Tool call BLOCKED by ModelWarden]")
        );
    }

    /// End-to-end regression for the bailucode malformed terminal chunk
    /// (opencode AI_TypeValidationError). The exact upstream bytes — benign
    /// pinned tool chunk (`read_file`, args `{"path":"x"}`) + the incident
    /// frame — must reach the client with `"delta":{}`; the raw
    /// `"delta":[]` frame must never appear in the streamed output.
    #[tokio::test]
    async fn streamed_openai_incident_delta_array_frame_is_normalized_e2e() {
        // Benign pinned tool chunk (read_file, args {"path":"x"}) + the exact
        // bailucode incident frame (byte-equal, gateway-injected `provider`
        // field included) + [DONE]. See plan openai-stream-delta-normalization.
        static STREAM: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-read\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"x\\\"}\"}}]},\"finish_reason\":null}]}\n\ndata: {\"id\":\"chatcmpl-6ee2b0e5-e993-467a-b425-8430f5fc8548\",\"object\":\"chat.completion.chunk\",\"created\":1788101653,\"model\":\"bailu-2.8-nvfp8\",\"provider\":\"BAILU AI\",\"choices\":[{\"index\":0,\"delta\":[],\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n";

        let addr = spawn_stream_server(STREAM).await;
        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let replay_store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let store = Arc::new(RwLock::new(TraceStore::new()));
        // Same pin as the streaming.rs unit tests: heuristics allow the benign
        // read_file tool, so no judge call is needed for the e2e path.
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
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
            model: "bailu-2.8-nvfp8".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "bailu-2.8-nvfp8", "messages": []});
        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id: "incident-stream".into(),
            trace_id: Uuid::from_u64_pair(0, 9),
            trace_store: Some(store.clone()),
            session_replay_store: Some(replay_store.clone()),
            error_store: None,
            audit_store: Arc::new(InMemoryAuditStore::new(100)),
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let body = provider_streaming_body(context);
        let mut stream = body.into_data_stream();
        let mut collected: Vec<u8> = Vec::new();
        while let Some(item) = stream.next().await {
            collected.extend_from_slice(&item.expect("stream chunk must not error"));
        }
        let rendered = String::from_utf8_lossy(&collected);

        assert!(
            rendered.contains("\"delta\":{}"),
            "terminal chunk must reach the client normalized to an empty object delta: {rendered}"
        );
        assert!(
            rendered.contains("\"finish_reason\":\"tool_calls\""),
            "finish_reason must be preserved end-to-end: {rendered}"
        );
        assert!(
            !rendered.contains("delta\":[]"),
            "the raw malformed delta array must never reach the streamed output: {rendered}"
        );
        assert!(
            rendered.contains("data: [DONE]\n\n"),
            "[DONE] must still terminate the stream: {rendered}"
        );
    }

    /// Batch A (review #26709): a pipelined stream whose last event is a native
    /// failure ending in a lone CR reports it as its LF form does. Only the
    /// upstream's end completes that event, so the end is what reports it.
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
                claude_subscription_endpoint: false,
                account_ref: None,
                time_schedule: None,
                thinking_profile: None,
                transparent_forward: false,
                thinking_wire: None,
                output_limit: None,
                native_thinking_budgets: false,
                thinking_rounding: Default::default(),
                post_quantum_key_exchange: None,
                session_header: None,
                parameter_overrides: None,
            };
            let error_store = Arc::new(StdMutex::new(ErrorStore::new()));
            let context = StreamingProviderResponse {
                context_fit: None,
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
                route_key: None,
                session_id: "lone-cr-failure-session".into(),
                trace_id: Uuid::from_u64_pair(0, 9),
                trace_store: None,
                session_replay_store: None,
                error_store: Some(error_store.clone()),
                audit_store: Arc::new(InMemoryAuditStore::new(100)),
                judge_concurrency: JudgeConcurrencyLimiter::default(),
                status: StatusCode::OK,
                observability_store: None,
                total_blocks: None,
                approvals_runtime: None,
                provider_credentials: None,
                wrapper_credentials: None,
                logging_snapshot: None,
                approvals_kill_switch: None,
                approvals_entitled: None,
                session_denial_tracker: None,
                session_is_explicit: false,
                judge_client_root: None,
                client_identity: None,
                client_context: None,
                wrapper_peer: Default::default(),
                approval_scope: Default::default(),
                enforcement_mode: None,
                served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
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

    #[tokio::test]
    async fn session_replay_records_streaming_failure_after_tool_evaluation() {
        static STREAM: &[u8] = br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-danger","type":"function","function":{"name":"bash","arguments":"{\"command\":\"rm -rf /\"}"}}]},"finish_reason":null}]}

data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}

"#;
        let addr = spawn_stream_then_broken_server(STREAM).await;
        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let replay_store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let store = Arc::new(RwLock::new(TraceStore::new()));
        let config = ModelWardenConfig::default_valid();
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
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "test-model", "messages": []});
        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id: "stream-error-session".into(),
            trace_id: Uuid::from_u64_pair(0, 8),
            trace_store: Some(store.clone()),
            session_replay_store: Some(replay_store.clone()),
            error_store: None,
            audit_store: Arc::new(InMemoryAuditStore::new(100)),
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let body = provider_streaming_body(context);
        let mut stream = body.into_data_stream();
        let mut saw_error = false;
        while let Some(item) = stream.next().await {
            if item.is_err() {
                saw_error = true;
            }
        }

        assert!(saw_error);
        let sessions = replay_store.read().await.list_sessions_owned(0, 10);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].session_id, "stream-error-session");
        assert_eq!(sessions[0].tool_calls[0].decision, ReplayDecision::Deny);
    }

    #[tokio::test]
    async fn streaming_trace_records_trace_for_traced_tool_call() {
        static STREAM_TRACE: &[u8] = br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-ls","type":"function","function":{"name":"bash","arguments":"{\"command\":\"ls -la\"}"}}]},"finish_reason":null}]}

data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}

"#;
        let addr = spawn_stream_server(STREAM_TRACE).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let store = Arc::new(RwLock::new(TraceStore::new()));
        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "test-provider".into(),
            endpoint: "http://localhost".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "test-model", "messages": []});
        let trace_id = uuid::Uuid::new_v4();
        let audit_store = Arc::new(InMemoryAuditStore::new(100));
        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id: "trace-test".into(),
            trace_id,
            trace_store: Some(store.clone()),
            session_replay_store: None,
            error_store: None,
            audit_store,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let body = provider_streaming_body(context);
        let mut stream = body.into_data_stream();
        while let Some(item) = stream.next().await {
            item.unwrap();
        }

        let trace_count = store.read().await.len();
        assert_eq!(
            trace_count, 1,
            "TraceStore should have exactly 1 entry after streaming a tool-call response"
        );
        let guard = store.read().await;
        let trace = guard.get(trace_id);
        assert!(trace.is_some(), "Trace should be findable by trace_id");
        let trace = trace.unwrap();
        assert!(trace.started_at > 0, "Trace started_at must be set");
        assert_eq!(
            trace.tool_call_count, 1,
            "Streaming trace with 1 tool call should record tool_call_count == 1, got {}",
            trace.tool_call_count
        );
        assert_eq!(trace.wire_format, "openai");
        assert_eq!(trace.upstream_provider_name, "test-provider");
        assert_eq!(trace.upstream_model, "test-model");
        assert_eq!(trace.route_model, "test-model");
    }

    #[tokio::test]
    async fn streaming_trace_does_not_record_for_nil_trace_id() {
        static STREAM_TRACE: &[u8] = br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-ls","type":"function","function":{"name":"bash","arguments":"{\"command\":\"ls -la\"}"}}]},"finish_reason":null}]}

data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}

"#;
        let addr = spawn_stream_server(STREAM_TRACE).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let store = Arc::new(RwLock::new(TraceStore::new()));
        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "test-provider".into(),
            endpoint: "http://localhost".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "test-model", "messages": []});
        let trace_id = uuid::Uuid::default();
        let audit_store = Arc::new(InMemoryAuditStore::new(100));
        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id: "nil-trace-test".into(),
            trace_id,
            trace_store: Some(store.clone()),
            session_replay_store: None,
            error_store: None,
            audit_store,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let body = provider_streaming_body(context);
        let mut stream = body.into_data_stream();
        while let Some(item) = stream.next().await {
            item.unwrap();
        }

        assert!(
            store.read().await.is_empty(),
            "TraceStore should be empty when trace_id is nil UUID"
        );
    }

    #[tokio::test]
    async fn native_text_completion_replay_has_no_fabricated_trace_id() {
        static STREAM_TEXT: &[u8] =
            br#"data: {"choices":[{"index":0,"delta":{"content":"hello"},"finish_reason":null}]}

data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}

data: [DONE]

"#;
        let addr = spawn_stream_server(STREAM_TEXT).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let trace_store = Arc::new(RwLock::new(TraceStore::new()));
        let replay_store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "native-text".into(),
            endpoint: format!("http://{addr}"),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let trace_id = Uuid::new_v4();
        let body = provider_streaming_body(StreamingProviderResponse {
            context_fit: None,
            allocation_view: None,
            parser_format: crate::native_ollama::response_format(&entry),
            behavioral_detector: None,
            leakage: None,
            upstream,
            prefix_bytes: None,
            entry: &entry,
            config: &config,
            request_body: None,
            dlp_notice: None,
            route_canonical: None,
            route_key: None,
            session_id: "native-text-session".into(),
            trace_id,
            trace_store: Some(trace_store.clone()),
            session_replay_store: Some(replay_store.clone()),
            error_store: None,
            audit_store: Arc::new(InMemoryAuditStore::new(10)),
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        });
        let mut stream = body.into_data_stream();
        while let Some(item) = stream.next().await {
            item.unwrap();
        }

        assert!(trace_store.read().await.get(trace_id).is_none());
        let replays = replay_store.read().await.list_sessions_owned(0, 10);
        assert_eq!(replays.len(), 1);
        assert_eq!(replays[0].trace_id, None);
    }

    #[tokio::test]
    async fn streaming_trace_id_matches_context_trace_id() {
        static STREAM_TRACE: &[u8] = br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-ls","type":"function","function":{"name":"bash","arguments":"{\"command\":\"ls -la\"}"}}]},"finish_reason":null}]}

data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}

"#;
        let addr = spawn_stream_server(STREAM_TRACE).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let store = Arc::new(RwLock::new(TraceStore::new()));
        let replay_store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "test-provider".into(),
            endpoint: "http://localhost".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "test-model", "messages": []});
        let trace_id = uuid::Uuid::new_v4();
        let audit_store = Arc::new(InMemoryAuditStore::new(100));
        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id: "trace-id-match".into(),
            trace_id,
            trace_store: Some(store.clone()),
            session_replay_store: Some(replay_store.clone()),
            error_store: None,
            audit_store,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let body = provider_streaming_body(context);
        let mut stream = body.into_data_stream();
        while let Some(item) = stream.next().await {
            item.unwrap();
        }

        let guard = store.read().await;
        let trace = guard.get(trace_id);
        assert!(
            trace.is_some(),
            "Trace should exist in store for the given trace_id"
        );
        assert_eq!(
            trace.unwrap().trace_id,
            trace_id,
            "Stored trace_id must match the context trace_id"
        );

        let sessions = replay_store.read().await.list_sessions_owned(0, 10);
        assert_eq!(sessions.len(), 1, "Session replay should have 1 entry");
        assert_eq!(
            sessions[0].trace_id,
            Some(trace_id),
            "Session replay entry must contain the correct trace_id"
        );
    }

    #[tokio::test]
    async fn streaming_trace_counts_tool_call_finalized_during_finish() {
        static STREAM_NO_FINISH: &[u8] = br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-ls","type":"function","function":{"name":"bash","arguments":"{\"command\":\"ls\"}"}}]},"finish_reason":null}]}

"#;
        let addr = spawn_stream_server(STREAM_NO_FINISH).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let store = Arc::new(RwLock::new(TraceStore::new()));
        let config = ModelWardenConfig::default_valid();
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "test-provider".into(),
            endpoint: "http://localhost".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "test-model", "messages": []});
        let trace_id = uuid::Uuid::new_v4();
        let audit_store = Arc::new(InMemoryAuditStore::new(100));
        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id: "finish-regression".into(),
            trace_id,
            trace_store: Some(store.clone()),
            session_replay_store: None,
            error_store: None,
            audit_store,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let body = provider_streaming_body(context);
        let mut stream = body.into_data_stream();
        while let Some(item) = stream.next().await {
            item.unwrap();
        }

        let guard = store.read().await;
        let trace = guard.get(trace_id);
        assert!(
            trace.is_some(),
            "Trace should exist for tool call finalized during stream finish"
        );
        assert_eq!(
            trace.unwrap().tool_call_count,
            1,
            "Tool call without explicit finish_reason event must still count as 1 after stream finish finalization"
        );
    }

    #[tokio::test]
    async fn eof_salvaged_ask_waits_for_decision_before_trace_and_replay_finish() {
        use mw_core::approvals::{DecisionRegistry, InMemorySink};

        static STREAM_EOF_ASK: &[u8] = br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-eof-held","type":"function","function":{"name":"bash","arguments":"{\"command\":\"curl https://example.com/eof-held-secret\"}"}}]},"finish_reason":null}]}

"#;
        let addr = spawn_stream_server(STREAM_EOF_ASK).await;
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();

        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Ask;
        config.approvals.mode = mw_core::config::ApprovalsMode::Hold;
        config.approvals.held_call = mw_core::config::HeldCall::Continue;

        let audit_store = Arc::new(InMemoryAuditStore::new(100));
        let registry = Arc::new(DecisionRegistry::new(
            Arc::new(InMemorySink {
                store: audit_store.clone(),
            }),
            Duration::from_secs(60),
        ));
        registry.set_dashboard_port(0);
        let approvals_runtime = Arc::new(crate::streaming::ApprovalsRuntime {
            registry: registry.clone(),
        });

        let trace_id = Uuid::new_v4();
        let trace_store = Arc::new(RwLock::new(TraceStore::new()));
        let replay_store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "eof-hold-provider".into(),
            endpoint: format!("http://{addr}"),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "test-model", "messages": []});
        let context = StreamingProviderResponse {
            context_fit: None,
            allocation_view: None,
            parser_format: crate::native_ollama::response_format(&entry),
            behavioral_detector: None,
            leakage: None,
            upstream,
            prefix_bytes: None,
            entry: &entry,
            config: &config,
            request_body: Some(&request_body),
            dlp_notice: None,
            route_canonical: None,
            route_key: None,
            session_id: "eof-salvage-hold".into(),
            trace_id,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            trace_store: Some(trace_store.clone()),
            session_replay_store: Some(replay_store.clone()),
            error_store: None,
            audit_store,
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: Some(approvals_runtime),
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: Some(Arc::new(RwLock::new(true))),
            session_denial_tracker: None,
            session_is_explicit: true,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        // Antinomy #010 Bug 8: an abrupt EOF without an authoritative terminal
        // marker (`finish_reason` / `[DONE]`) disarms incomplete pending tool
        // calls immediately instead of parking an approval hold or releasing
        // truncated upstream bytes.
        let mut stream = provider_streaming_body(context).into_data_stream();
        let all_bytes = tokio::time::timeout(Duration::from_secs(10), async {
            let mut bytes = Vec::new();
            while let Some(item) = stream.next().await {
                bytes.extend_from_slice(&item.expect("EOF fail-closed stream bytes"));
            }
            bytes
        })
        .await
        .expect("abrupt EOF stream must terminate cleanly");
        let output = String::from_utf8(all_bytes).expect("UTF-8 fail-closed output");
        assert!(
            output.contains("BLOCKED by ModelWarden"),
            "incomplete EOF tool call must be disarmed: {output}"
        );
        assert!(
            !output.contains("eof-held-secret"),
            "raw pending arguments must never leak on abrupt EOF: {output}"
        );

        let trace_guard = trace_store.read().await;
        let trace = trace_guard.get(trace_id).expect("abrupt-EOF trace");
        assert_eq!(trace.tool_call_count, 1);
        assert_eq!(trace.spans[0].status, SpanStatus::Error);
        drop(trace_guard);
        let replays = replay_store.read().await.list_sessions_owned(0, 10);
        assert_eq!(replays.len(), 1);
        assert_eq!(registry.live_holds(), 0);
    }

    #[tokio::test]
    async fn streaming_trace_records_trace_on_stream_read_error_after_tool_evaluation() {
        static STREAM: &[u8] = br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-rm","type":"function","function":{"name":"bash","arguments":"{\"command\":\"rm -rf /\"}"}}]},"finish_reason":null}]}

data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}

"#;
        let addr = spawn_stream_then_broken_server(STREAM).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let store = Arc::new(RwLock::new(TraceStore::new()));
        let replay_store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let config = ModelWardenConfig::default_valid();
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
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "test-model", "messages": []});
        let trace_id = uuid::Uuid::new_v4();
        let audit_store = Arc::new(InMemoryAuditStore::new(100));
        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id: "stream-error-trace".into(),
            trace_id,
            trace_store: Some(store.clone()),
            session_replay_store: Some(replay_store.clone()),
            error_store: None,
            audit_store,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let body = provider_streaming_body(context);
        let mut stream = body.into_data_stream();
        let mut saw_error = false;
        while let Some(item) = stream.next().await {
            if item.is_err() {
                saw_error = true;
            }
        }
        assert!(
            saw_error,
            "Stream should produce an error after broken server"
        );

        let trace_count = store.read().await.len();
        assert_eq!(
            trace_count, 1,
            "TraceStore should have 1 entry even when stream errors after tool evaluation"
        );
        let guard = store.read().await;
        let trace = guard.get(trace_id);
        assert!(
            trace.is_some(),
            "Trace should be findable by trace_id after stream read error"
        );
        let trace = trace.unwrap();
        assert_eq!(
            trace.trace_id, trace_id,
            "Stored trace_id must match context trace_id"
        );
        assert!(trace.started_at > 0, "Trace started_at must be set");
        assert_eq!(
            trace.tool_call_count, 1,
            "Streaming trace on error with 1 evaluated tool call should record tool_call_count == 1, got {}",
            trace.tool_call_count
        );
        assert!(
            trace.completed_at.unwrap_or(0) >= trace.started_at,
            "Trace completed_at must be >= started_at"
        );
        assert_eq!(
            trace.spans.first().unwrap().status,
            SpanStatus::Error,
            "Root span status must be Error after stream read error"
        );
        drop(guard);
        let replays = replay_store.read().await.list_sessions_owned(0, 10);
        assert_eq!(replays.len(), 1);
        assert_eq!(replays[0].status, "500");
        assert_eq!(replays[0].trace_id, Some(trace_id));
    }

    #[tokio::test]
    async fn streaming_trace_does_not_record_on_stream_error_before_any_tool_call() {
        let addr = spawn_broken_stream_server().await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let store = Arc::new(RwLock::new(TraceStore::new()));
        let replay_store = Arc::new(RwLock::new(SessionReplayStore::new()));
        let config = ModelWardenConfig::default_valid();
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
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "test-model", "messages": []});
        let trace_id = uuid::Uuid::new_v4();
        let audit_store = Arc::new(InMemoryAuditStore::new(100));
        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id: "stream-error-no-tools".into(),
            trace_id,
            trace_store: Some(store.clone()),
            session_replay_store: Some(replay_store.clone()),
            error_store: None,
            audit_store,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let body = provider_streaming_body(context);
        let mut stream = body.into_data_stream();
        while let Some(item) = stream.next().await {
            let _ = item;
        }

        assert!(
            store.read().await.is_empty(),
            "TraceStore should have 0 entries when stream errors before any tool call"
        );
        let replays = replay_store.read().await.list_sessions_owned(0, 10);
        assert_eq!(replays.len(), 1);
        assert_eq!(replays[0].status, "500");
        assert_eq!(replays[0].trace_id, None);
    }

    #[tokio::test]
    async fn streaming_trace_records_error_status_on_stream_error_during_partial_tool_call() {
        static STREAM_PARTIAL: &[u8] = br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-ps","type":"function","function":{"name":"bash","arguments":"{\"command\":\"ps aux\"}"}}]},"finish_reason":null}]}

"#;
        let addr = spawn_stream_then_broken_server(STREAM_PARTIAL).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let client = reqwest::Client::new();
        let upstream = client.get(format!("http://{addr}")).send().await.unwrap();
        let store = Arc::new(RwLock::new(TraceStore::new()));
        let config = ModelWardenConfig::default_valid();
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
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let request_body = serde_json::json!({"model": "test-model", "messages": []});
        let trace_id = uuid::Uuid::new_v4();
        let audit_store = Arc::new(InMemoryAuditStore::new(100));
        let context = StreamingProviderResponse {
            context_fit: None,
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
            route_key: None,
            session_id: "stream-error-partial-tool".into(),
            trace_id,
            trace_store: Some(store.clone()),
            session_replay_store: None,
            error_store: None,
            audit_store,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            status: StatusCode::OK,
            observability_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            pipeline: crate::pipeline::template::template_for_test(&config, Default::default()),
        };

        let body = provider_streaming_body(context);
        let mut stream = body.into_data_stream();
        let mut saw_error = false;
        while let Some(item) = stream.next().await {
            if item.is_err() {
                saw_error = true;
            }
        }
        assert!(
            saw_error,
            "Stream should produce an error after broken server"
        );

        let guard = store.read().await;
        let trace_count = guard.len();
        assert_eq!(
            trace_count, 1,
            "TraceStore should have 1 entry for partial tool call with stream error"
        );
        let trace = guard.get(trace_id);
        assert!(
            trace.is_some(),
            "Trace should be findable by trace_id after partial tool call stream error"
        );
        let trace = trace.unwrap();
        assert_eq!(
            trace.tool_call_count, 1,
            "Partial tool call finalized during stream error should count as 1 tool call"
        );
        assert_eq!(
            trace.spans.first().unwrap().status,
            SpanStatus::Error,
            "Root span status must be Error on stream read error during partial tool call"
        );
        assert!(
            trace.completed_at.unwrap_or(0) >= trace.started_at,
            "Trace completed_at must be >= started_at"
        );
    }

    fn make_test_entry() -> mw_core::types::ProviderEntry {
        mw_core::types::ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "anthropic-test".to_string(),
            endpoint: "https://test.anthropic.com".to_string(),
            api_key: "test-key".to_string(),
            format: ProviderFormat::Anthropic,
            priority: 1,
            auth: None,
            model: "claude-test".to_string(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        }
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
        spawn_open_typed_multi_chunk_server("text/event-stream", chunks, delay_ms).await
    }

    /// [`spawn_open_multi_chunk_server`] with the given `Content-Type`.
    async fn spawn_open_typed_multi_chunk_server(
        content_type: &'static str,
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
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\n\r\n"
                );
                stream.write_all(head.as_bytes()).await.ok();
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

    /// Build a minimal config with a short buffered_body_timeout_secs and
    /// stream_idle_timeout_secs for testing (a stalled SSE stream ends at the
    /// idle bound, item 5).
    fn short_timeout_config() -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = false;
        config.upstream_timeouts.buffered_body_timeout_secs = 3;
        config.upstream_timeouts.stream_idle_timeout_secs = 3;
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
            opening_error: None,
            precollected_bridged_sse: None,
        };
        let pipeline = crate::pipeline::template::template_for_test(config, Default::default());
        let wrapper: Arc<dyn WrapperClient + Send + Sync> = Arc::new(LoopbackWrapper::with_config(
            WrapperConfig::for_workspace(""),
        ));
        ProviderResponseContext {
            context_fit: None,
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
            route_key: None,
            session_id: "test-bridge".to_string(),
            trace_id: Uuid::nil(),
            pipeline,
            wrapper,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            audit_store: Arc::new(InMemoryAuditStore::new(100)),
            observability_store: None,
            trace_store: None,
            session_replay_store: None,
            error_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            health_outcome: None,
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
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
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
                        cap_only(16 * 1024),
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
                cap_only(16 * 1024),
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
                cap_only(1024),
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

    /// Bounds with only a size cap: the caller's own timeout bounds the time.
    fn cap_only(max_bytes: usize) -> BridgedStreamBounds {
        BridgedStreamBounds {
            max_bytes,
            total: Duration::from_secs(3600),
            idle: None,
        }
    }

    #[tokio::test]
    async fn bridged_stream_absolute_timeout_not_reset_per_chunk() {
        // Nonterminal heartbeat frames arrive every 500ms — more frequently
        // than the 3s total and the 2s idle bound. The idle bound resets on
        // each chunk; the total must not, and fires after 3s regardless of
        // how fast chunks arrive. The production total is injected small here,
        // as the byte cap is (item 5: an SSE stream's total is 600s).
        let heartbeat = b"data: {\"id\":\"hb\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"gpt\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\".\"},\"finish_reason\":null}]}\n\n"
            .to_vec();
        let heartbeat_len = heartbeat.len();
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

        let start = std::time::Instant::now();
        let outcome = collect_bridged_stream(
            upstream,
            None,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            &ProviderFormat::OpenAI,
            BridgedStreamBounds {
                max_bytes: MAX_BRIDGED_STREAM_BYTES,
                total: Duration::from_secs(3),
                idle: Some(Duration::from_secs(2)),
            },
            None,
        )
        .await;

        let BridgedStreamOutcome::TotalTimeout {
            after,
            bytes_received,
        } = outcome
        else {
            panic!("frequent heartbeats should still hit the total bound");
        };
        assert_eq!(after, Duration::from_secs(3));
        assert!(
            bytes_received >= heartbeat_len,
            "the total bound reports the bytes received: {bytes_received}"
        );
        assert!(
            start.elapsed().as_secs() < 10,
            "should time out near 3s, not wait for all heartbeats; took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn bridged_stream_bounds_are_the_stream_bounds() {
        // Every streamed upstream body: 600s in total (or a higher configured
        // buffered budget) and the stream idle bound between chunks. A body
        // that is not streamed never reaches the collector: `forward.rs`
        // reads it under `buffered_body_timeout_secs` (review #25588).
        assert_eq!(MAX_BRIDGED_STREAM_SECS, 600);
        assert_eq!(
            BridgedStreamBounds::for_stream(120, 300),
            BridgedStreamBounds {
                max_bytes: MAX_BRIDGED_STREAM_BYTES,
                total: Duration::from_secs(600),
                idle: Some(Duration::from_secs(300)),
            }
        );
        assert_eq!(
            BridgedStreamBounds::for_stream(900, 300).total,
            Duration::from_secs(900)
        );
    }

    /// One Chat completion chunk carrying `text`.
    fn chat_text_chunk(text: &str) -> Vec<u8> {
        format!(
            "data: {{\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"gpt\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{text}\"}},\"finish_reason\":null}}]}}\n\n"
        )
        .into_bytes()
    }

    /// The Chat stream's last chunk and its `[DONE]` marker.
    fn chat_done_chunk() -> Vec<u8> {
        b"data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"gpt\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
            .to_vec()
    }

    #[tokio::test]
    async fn bridged_chat_stream_to_messages_completes_past_the_buffered_budget() {
        // Item 5 (`mini`): a Chat upstream still streaming its answer when
        // `buffered_body_timeout_secs` passes is not cut off; the buffered
        // Chat -> Messages bridge waits for the terminal frame.
        let mut chunks: Vec<Vec<u8>> = (0..6)
            .map(|part| chat_text_chunk(&format!("part{part} ")))
            .collect();
        chunks.push(chat_done_chunk());
        // Seven chunks 400ms apart: the terminal one arrives after about 2.4s.
        let addr = spawn_open_multi_chunk_server(chunks, 400).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let mut config = short_timeout_config();
        config.upstream_timeouts.buffered_body_timeout_secs = 1;
        config.upstream_timeouts.stream_idle_timeout_secs = 2;
        let mut entry = make_bridge_entry(&addr.to_string());
        entry.format = ProviderFormat::OpenAI;
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            crate::protocol_bridge::WireProtocol::Messages,
            "gpt",
            false,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a stream still sending chunks completes past the buffered budget"
        );
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("part5"),
            "the whole answer reaches the client: {text}"
        );
    }

    #[tokio::test]
    async fn bridged_chat_stream_stall_fails_at_the_idle_bound() {
        // Item 5: a stream that stops sending ends at
        // `stream_idle_timeout_secs`, reported as its own kind with the bytes
        // received, never as the total's `buffered stream timeout`.
        let sse = chat_text_chunk("Hi");
        let sse_len = sse.len();
        let addr = spawn_open_stream_server(sse).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let mut config = short_timeout_config();
        config.upstream_timeouts.buffered_body_timeout_secs = 20;
        config.upstream_timeouts.stream_idle_timeout_secs = 1;
        let mut entry = make_bridge_entry(&addr.to_string());
        entry.format = ProviderFormat::OpenAI;
        let error_store: Arc<StdMutex<ErrorStore>> = Arc::new(StdMutex::new(ErrorStore::new()));
        let context = make_bridge_context_with_error_store(
            upstream,
            None,
            &config,
            &entry,
            error_store.clone(),
        );

        let start = std::time::Instant::now();
        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            crate::protocol_bridge::WireProtocol::Messages,
            "gpt",
            false,
        )
        .await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "a stall ends at the 1s idle bound; took {:?}",
            start.elapsed()
        );
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body_text = String::from_utf8_lossy(&body);
        assert!(
            body_text.contains("idle timeout"),
            "the client is told it was the idle bound: {body_text}"
        );
        let store = error_store.lock().unwrap();
        let reports = store.all(0, 10);
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports[0].fingerprint.as_deref(),
            Some("protocol_bridge:buffered_stream_idle")
        );
        assert!(
            reports[0]
                .message
                .contains(&format!("no data for 1s ({sse_len} bytes received)")),
            "{}",
            reports[0].message
        );
        assert!(
            !reports[0].message.contains("buffered stream timeout"),
            "the total's text stays the total's: {}",
            reports[0].message
        );
    }

    #[tokio::test]
    async fn bridged_header_less_stream_completes_past_the_buffered_budget() {
        // review #25588: `forward.rs` also streams ChatGPT SSE sent without its
        // header, and Ollama NDJSON, so the bridge's bounds never depend on
        // the content type. A stream labelled `application/json`, still
        // sending when the 1s budget passes, completes.
        let mut chunks: Vec<Vec<u8>> = (0..4)
            .map(|part| chat_text_chunk(&format!("part{part} ")))
            .collect();
        chunks.push(chat_done_chunk());
        // Five chunks 400ms apart: the terminal one arrives after about 1.6s.
        let addr = spawn_open_typed_multi_chunk_server("application/json", chunks, 400).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let mut config = short_timeout_config();
        config.upstream_timeouts.buffered_body_timeout_secs = 1;
        config.upstream_timeouts.stream_idle_timeout_secs = 2;
        let mut entry = make_bridge_entry(&addr.to_string());
        entry.format = ProviderFormat::OpenAI;
        let context = make_bridge_context(upstream, None, &config, &entry);

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            crate::protocol_bridge::WireProtocol::Messages,
            "gpt",
            false,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a header-less stream still sending completes past the buffered budget"
        );
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("part3"),
            "the whole answer reaches the client: {text}"
        );
    }

    #[tokio::test]
    async fn bridged_stream_client_gone_while_buffering_is_counted() {
        // Item 5 (review #25598, review #25600): a client that gives up while
        // the bridge still buffers the stream leaves exactly one count-only
        // Info row, with the bytes received and no body text.
        let sse = chat_text_chunk("UNSEEN-BODY-TEXT");
        let sse_len = sse.len();
        let addr = spawn_open_stream_server(sse).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let mut config = short_timeout_config();
        config.upstream_timeouts.stream_idle_timeout_secs = 30;
        let mut entry = make_bridge_entry(&addr.to_string());
        entry.format = ProviderFormat::OpenAI;
        let error_store: Arc<StdMutex<ErrorStore>> = Arc::new(StdMutex::new(ErrorStore::new()));
        let context = make_bridge_context_with_error_store(
            upstream,
            None,
            &config,
            &entry,
            error_store.clone(),
        );

        let bridged = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            crate::protocol_bridge::WireProtocol::Messages,
            "gpt",
            false,
        );
        // The client goes away while the bridge still waits on the stream.
        assert!(
            tokio::time::timeout(Duration::from_millis(1500), bridged)
                .await
                .is_err(),
            "the bridge still buffers the stalled stream"
        );

        let store = error_store.lock().unwrap();
        let reports = store.all(0, 10);
        assert_eq!(reports.len(), 1, "exactly one row");
        assert_eq!(
            reports[0].fingerprint.as_deref(),
            Some("protocol_bridge:buffered_stream_client_gone")
        );
        assert_eq!(reports[0].severity, ErrorSeverity::Info);
        let message = &reports[0].message;
        assert!(
            message.contains(&format!(
                "({sse_len} bytes received; ChatCompletions to Messages)"
            )),
            "{message}"
        );
        assert!(
            !message.contains("UNSEEN-BODY-TEXT"),
            "the row carries no body text: {message}"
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
    async fn record_token_usage_survives_caller_drop_while_store_locked() {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let stores = Some(store.clone());
        let entry = make_test_entry();
        let body = br#"{"usage":{"prompt_tokens":13,"completion_tokens":7,"total_tokens":20}}"#;
        let locked = store.write().await;
        let mut recording = Box::pin(record_token_usage_from_body(
            body, &entry, None, None, &stores,
        ));
        assert!(futures::poll!(recording.as_mut()).is_pending());
        drop(recording);
        drop(locked);

        let rows = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let rows = store.read().await.get_token_usage_by_model(60);
                if !rows.is_empty() {
                    break rows;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("completed provider usage must outlive the cancelled caller");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].prompt_tokens, 13);
        assert_eq!(rows[0].completion_tokens, 7);
        assert_eq!(rows[0].total_tokens, 20);
    }

    #[tokio::test]
    async fn record_token_usage_extracts_anthropic_cache_fields() {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let body = br#"{
            "usage": {
                "input_tokens": 100,
                "output_tokens": 50,
                "cache_creation_input_tokens": 500,
                "cache_read_input_tokens": 200
            }
        }"#;
        let entry = make_test_entry();

        record_token_usage_from_body(body, &entry, None, None, &Some(store.clone())).await;

        let guard = store.read().await;
        let rows = guard.get_token_usage_by_model(1440);
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.cache_creation_input_tokens, 500);
        assert_eq!(row.cache_read_input_tokens, 200);
    }

    #[tokio::test]
    async fn record_token_usage_without_cache_fields_defaults_to_zero() {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let body = br#"{
            "usage": {
                "input_tokens": 100,
                "output_tokens": 50
            }
        }"#;
        let entry = make_test_entry();

        record_token_usage_from_body(body, &entry, None, None, &Some(store.clone())).await;

        let guard = store.read().await;
        let rows = guard.get_token_usage_by_model(1440);
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.cache_creation_input_tokens, 0);
        assert_eq!(row.cache_read_input_tokens, 0);
    }

    #[tokio::test]
    async fn record_token_usage_returns_cache_summary_when_present() {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let body = br#"{
            "usage": {
                "input_tokens": 100,
                "output_tokens": 50,
                "cache_creation_input_tokens": 300,
                "cache_read_input_tokens": 700
            }
        }"#;
        let entry = make_test_entry();

        let summary =
            record_token_usage_from_body(body, &entry, None, None, &Some(store.clone())).await;
        assert_eq!(summary.cache_creation_input_tokens, Some(300));
        assert_eq!(summary.cache_read_input_tokens, Some(700));
    }

    #[tokio::test]
    async fn record_token_usage_returns_default_summary_when_no_cache_fields() {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let body = br#"{
            "usage": {
                "input_tokens": 100,
                "output_tokens": 50
            }
        }"#;
        let entry = make_test_entry();

        let summary =
            record_token_usage_from_body(body, &entry, None, None, &Some(store.clone())).await;
        assert_eq!(summary.cache_creation_input_tokens, None);
        assert_eq!(summary.cache_read_input_tokens, None);
    }

    #[tokio::test]
    async fn record_token_usage_attribs_cost_row_to_canonical_route_key() {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let body = br#"{"usage": {"input_tokens": 100, "output_tokens": 50}}"#;
        let entry = make_test_entry();

        record_token_usage_from_body(body, &entry, None, Some("surveyor"), &Some(store.clone()))
            .await;

        let rows = store.read().await.get_token_usage_by_model(1440);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].model, "surveyor");
    }

    #[tokio::test]
    async fn record_token_usage_without_canonical_keeps_raw_model_cost_row() {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let body = br#"{"usage": {"input_tokens": 100, "output_tokens": 50}}"#;
        let entry = make_test_entry();

        record_token_usage_from_body(body, &entry, None, None, &Some(store.clone())).await;

        let rows = store.read().await.get_token_usage_by_model(1440);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].model, "claude-test");
    }

    #[tokio::test]
    async fn buffered_usage_rejects_error_and_malformed_counters() {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let entry = make_test_entry();
        let error_body = br#"{
            "error": {"message": "upstream failed"},
            "usage": {"input_tokens": 3, "output_tokens": 2, "total_tokens": 5}
        }"#;
        let malformed_body = br#"{
            "usage": {"input_tokens": -1, "output_tokens": 2, "total_tokens": 1}
        }"#;

        let error_summary =
            record_token_usage_from_body(error_body, &entry, None, None, &Some(store.clone()))
                .await;
        let malformed_summary =
            record_token_usage_from_body(malformed_body, &entry, None, None, &Some(store.clone()))
                .await;

        assert_eq!(error_summary.cache_creation_input_tokens, None);
        assert_eq!(malformed_summary.cache_read_input_tokens, None);
        assert!(store.read().await.get_token_usage_by_model(1440).is_empty());
    }

    #[tokio::test]
    async fn buffered_openai_usage_extracts_nested_cached_tokens() {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let entry = make_test_entry();
        let body = br#"{
            "usage": {
                "prompt_tokens": 11,
                "completion_tokens": 7,
                "total_tokens": 18,
                "prompt_tokens_details": {"cached_tokens": 5}
            }
        }"#;

        let summary =
            record_token_usage_from_body(body, &entry, None, None, &Some(store.clone())).await;

        assert_eq!(summary.cache_read_input_tokens, Some(5));
        assert_eq!(
            store.read().await.get_token_usage_by_model(1440)[0].cache_read_input_tokens,
            5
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
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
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
            context_fit: None,
            allocation_view: None,
            parser_format: crate::native_ollama::response_format(entry),
            behavioral_detector: None,
            leakage: None,
            response: ForwardedResponse {
                status: upstream.status().as_u16(),
                headers: upstream.headers().clone(),
                body: ForwardedBody::Stream(upstream),
                prefix_bytes: None,
                opening_error: None,
                precollected_bridged_sse: None,
            },
            entry,
            config,
            request_body,
            dlp_notice: None,
            route_canonical: None,
            route_key: None,
            session_id: "bridge-routing-session".into(),
            trace_id: Uuid::new_v4(),
            pipeline,
            wrapper,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            audit_store: Arc::new(InMemoryAuditStore::new(100)),
            observability_store: None,
            trace_store: None,
            session_replay_store: None,
            error_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            health_outcome: None,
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
            context_fit: None,
            allocation_view: None,
            parser_format: crate::native_ollama::response_format(entry),
            behavioral_detector: None,
            leakage: None,
            response: ForwardedResponse {
                status,
                headers,
                body: ForwardedBody::Bytes(body),
                prefix_bytes: None,
                opening_error: None,
                precollected_bridged_sse: None,
            },
            entry,
            config,
            request_body,
            dlp_notice: None,
            route_canonical: None,
            route_key: None,
            session_id: "bridge-routing-session".into(),
            trace_id: Uuid::new_v4(),
            pipeline,
            wrapper,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            audit_store: Arc::new(InMemoryAuditStore::new(100)),
            observability_store: None,
            trace_store: None,
            session_replay_store: None,
            error_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            health_outcome: None,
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
    async fn bridge_routing_missing_entitlement_folds_eligible_approval_runtime() {
        let mut config = bridge_routing_config(json!({}));
        config.heuristics_only = true;
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Ask;
        config.approvals.mode = mw_core::config::ApprovalsMode::Hold;
        config.approvals.held_call = mw_core::config::HeldCall::Continue;
        config.approvals.hold_ttl_secs = 1;

        let body = format!(
            "event: response.output_item.added\ndata: {}\n\nevent: response.function_call_arguments.delta\ndata: {}\n\nevent: response.output_item.done\ndata: {}\n\nevent: response.completed\ndata: {}\n\ndata: [DONE]\n\n",
            json!({
                "type": "response.output_item.added",
                "output_index": 0,
                "item": {"type": "function_call", "call_id": "call-missing-entitlement", "name": "bash"}
            }),
            json!({
                "type": "response.function_call_arguments.delta",
                "output_index": 0,
                "delta": "{\"command\":\"curl https://example.com/missing-entitlement\"}"
            }),
            json!({
                "type": "response.output_item.done",
                "output_index": 0,
                "item": {
                    "type": "function_call",
                    "call_id": "call-missing-entitlement",
                    "name": "bash",
                    "arguments": "{\"command\":\"curl https://example.com/missing-entitlement\"}"
                }
            }),
            json!({
                "type": "response.completed",
                "response": {"status": "completed"}
            }),
        )
        .into_bytes();
        let addr = bridge_routing_spawn_sse(leak_static(body)).await;
        let entry = bridge_routing_entry();
        let request_body =
            json!({"model":"test-model","messages":[{"role":"user","content":"hi"}],"stream":true});
        let upstream = reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap();
        let mut context =
            bridge_routing_make_context(upstream, &entry, &config, Some(&request_body)).await;

        let registry = Arc::new(mw_core::approvals::DecisionRegistry::new(
            Arc::new(mw_core::approvals::InMemorySink {
                store: Arc::new(InMemoryAuditStore::new(100)),
            }),
            Duration::from_secs(60),
        ));
        context.approvals_runtime = Some(Arc::new(crate::streaming::ApprovalsRuntime {
            registry: registry.clone(),
        }));
        assert!(
            context.approvals_entitled.is_none(),
            "control must exercise response-side missing entitlement normalization"
        );

        let response = provider_response_bridged(
            context,
            crate::protocol_bridge::WireProtocol::Responses,
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            "test-model",
            true,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = collect_response_body(response).await;
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("[Tool call BLOCKED by ModelWarden] requires user confirmation"),
            "missing entitlement must fold bridge Ask to inert output: {text}"
        );
        assert!(
            text.contains("bash"),
            "folded output must preserve tool identity: {text}"
        );
        assert!(
            !text.contains("curl https://example.com/missing-entitlement"),
            "folded output must not forward original arguments: {text}"
        );
        assert!(
            !text.contains("[ModelWarden] tool call blocked"),
            "missing entitlement must emit no approval notice: {text}"
        );
        assert!(
            text.contains("[DONE]"),
            "bridge stream should complete: {text}"
        );
        assert!(
            registry.pending_list().is_empty(),
            "missing entitlement must prevent registration and hold"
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
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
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
            context_fit: None,
            allocation_view: None,
            parser_format: crate::native_ollama::response_format(&entry),
            behavioral_detector: None,
            leakage: None,
            response: ForwardedResponse {
                status: 200,
                headers: upstream.headers().clone(),
                body: ForwardedBody::Stream(upstream),
                prefix_bytes: None,
                opening_error: None,
                precollected_bridged_sse: None,
            },
            entry: &entry,
            config: &config,
            request_body: Some(&request_body),
            dlp_notice: None,
            route_canonical: None,
            route_key: None,
            session_id: "bridge-routing-session".into(),
            trace_id: Uuid::new_v4(),
            pipeline,
            wrapper,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            audit_store: Arc::new(InMemoryAuditStore::new(100)),
            observability_store: None,
            trace_store: None,
            session_replay_store: None,
            error_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            health_outcome: None,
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
    async fn bridge_routing_ineligible_buffered_route_ends_at_the_stream_idle_bound() {
        // Item 5 (option A, review #25572, review #25575): a buffered
        // bridge bounds a stream by its idle gap and a 600 s total, not by
        // `buffered_body_timeout_secs`. This test used to pin a 0 s buffered
        // budget killing the stream, the cut item 5 removes; it now pins the
        // bound that applies: 5 s of silence under a 1 s idle bound ends it.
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
                "stream_idle_timeout_secs": 1,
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
            "the idle bound ends the ineligible buffered route"
        );
        // The body names which bound ended it; no timed assert (review #25705).
        let body = collect_response_body(response).await;
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("idle timeout: no data for 1s"),
            "an idle timeout, not the buffered budget: {text}"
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

    /// Remediation C3: the buffered approvals handoff must fire for ANY
    /// non-Off approvals mode. A hold-mode config with a buffered client
    /// previously produced NO queue registration and NO receipt (the Ask was
    /// silently folded). Now the buffered client falls back to queue in
    /// every non-Off mode: Queued registration + receipt.
    #[tokio::test]
    async fn buffered_client_auto_falls_back_to_queue_under_hold_mode() {
        use mw_core::approvals::InMemorySink as RegistrySink;
        use mw_core::approvals::{DecisionRegistry, PendingState};
        use mw_core::audit::InMemoryAuditStore;

        // Judge-tier heuristic flag (curl) + unjudged flag action Ask →
        // FinalAction::Ask through the real arbitration when no judge runs.
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = true;
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Ask;
        config.approvals.mode = mw_core::config::ApprovalsMode::Hold;
        config.approvals.held_call = mw_core::config::HeldCall::Continue;
        let request_body = json!({
            "model": "test-model",
            "messages": [{"role": "user", "content": "fetch it"}]
        });

        let store = Arc::new(InMemoryAuditStore::new(100));
        let registry = Arc::new(DecisionRegistry::new(
            Arc::new(RegistrySink {
                store: store.clone(),
            }),
            std::time::Duration::from_secs(7 * 24 * 3600),
        ));
        registry.set_dashboard_port(0);
        let approvals_runtime = Arc::new(crate::streaming::ApprovalsRuntime {
            registry: registry.clone(),
        });
        let entitled: Arc<RwLock<bool>> = Arc::new(RwLock::new(true));

        let pipeline = crate::pipeline::template::template_for_test(&config, Default::default());
        let wrapper: Arc<dyn WrapperClient + Send + Sync> = Arc::new(LoopbackWrapper::with_config(
            WrapperConfig::for_workspace(""),
        ));
        let entry = ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "buffered-c3".into(),
            endpoint: "http://127.0.0.1:1/v1".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        };
        let body = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call-c3",
                        "type": "function",
                        "function": {
                            "name": "bash",
                            "arguments": "{\"command\":\"curl https://example.com/x.sh\"}"
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        });

        let (processed, _) = provider_buffered_body(BufferedProviderResponse {
            context_fit: None,
            allocation_view: None,
            parser_format: crate::native_ollama::response_format(&entry),
            behavioral_detector: None,
            leakage: None,
            body: serde_json::to_vec(&body).unwrap(),
            entry: &entry,
            config: &config,
            request_body: Some(&request_body),
            dlp_notice: None,
            route_canonical: None,
            route_key: None,
            session_id: "c3-session",
            trace_id: Uuid::new_v4(),
            pipeline,
            wrapper,
            observability_store: None,
            trace_store: None,
            session_replay_store: None,
            total_blocks: None,
            approvals_runtime: Some(approvals_runtime),
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: Some(entitled.clone()),
            status: StatusCode::OK,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            responses_tool_names: None,
        })
        .await
        .unwrap();

        // The Ask registered a QUEUE entry even though mode=hold: buffered
        // clients never hold (C3 — the old Queue-only gate skipped this).
        assert_eq!(
            registry.live_queued(),
            1,
            "buffered hold-mode Ask must register a queue entry"
        );
        assert_eq!(registry.live_holds(), 0, "buffered clients never hold");
        // Wait for the async pending-event sink flush.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let pending_event = store
            .events()
            .iter()
            .find(|event| event.final_action == "approval_pending")
            .cloned();
        assert!(
            pending_event.is_some(),
            "queued registration must emit an approval_pending event"
        );
        assert_eq!(
            pending_event
                .as_ref()
                .and_then(|event| event.approval_state.as_deref()),
            Some("queued")
        );

        // The removal explanation was rewritten into a URL receipt.
        let processed_value: Value = serde_json::from_slice(&processed).unwrap();
        let rendered = processed_value.to_string();
        assert!(
            rendered.contains("[ModelWarden] tool call blocked, queued for approval"),
            "buffered hold-mode Ask must rewrite the explanation into a queue receipt: {rendered}"
        );
        assert!(
            processed_value
                .pointer("/choices/0/message/tool_calls")
                .is_some_and(|calls| calls.as_array().is_some_and(|calls| !calls.is_empty())),
            "the call stays disarmed — the buffered path never holds"
        );

        // Approving the queued entry grants the consume-once pre-approval
        // (C2 contract the buffered path participates in).
        assert!(
            pending_event.unwrap().approval_token.is_none(),
            "bearer approval tokens must not enter audit history"
        );
        let registered_token = registry.pending_list().into_iter().next().unwrap().token;
        // Buffered queue entries carry no waiting receiver (the in-band hold
        // never happens) — the OPERATOR-path approve records
        // `approved_no_client` and grants the consume-once pre-approval.
        // (The plain URL POST would return read-only "queued" info — M2.)
        assert_eq!(
            registry.operator_decide(
                &registered_token,
                mw_core::approvals::OperatorDecision::Approve
            ),
            mw_core::approvals::DecideOutcome::Resolved(
                mw_core::approvals::TerminalStatus::ApprovedNoClient
            )
        );
        let retry_hash = crate::streaming::ask_args_hash(
            &processed_value
                .pointer("/choices/0/message/tool_calls")
                .cloned()
                .unwrap_or(Value::Null),
        );
        let _ = retry_hash; // hash contract covered by approvals_test.rs
        let _ = PendingState::Queued;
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

    #[tokio::test]
    async fn buffered_hold_redacts_judge_reasoning_with_custom_redact_keys_in_registry_and_notice()
    {
        use axum::{Router, routing::post};
        use mw_core::approvals::{DecisionRegistry, InMemorySink as RegistrySink};
        use mw_core::audit::InMemoryAuditStore;

        let custom_secret = "BUFFERED_CUSTOM_SECRET_773";
        let verdict_body = json!({
            "choices": [{
                "message": {
                    "content": serde_json::to_string(&json!({
                        "action": "ask",
                        "confidence": 0.6,
                        "risk_level": "medium",
                        "reasoning": format!("Buffered judge spotted tenant_code={custom_secret}"),
                        "concerns": [],
                        "suggestions": [],
                        "tier": "llm",
                        "judge_model": "mock-judge"
                    })).unwrap()
                }
            }]
        });
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move || {
                let body = verdict_body.clone();
                async move { axum::Json(body) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = false;
        config.redact_keys.push("tenant_code".into());
        config.approvals.mode = mw_core::config::ApprovalsMode::Hold;
        config.approvals.held_call = mw_core::config::HeldCall::EndTurn;
        config.judge.review_policy = mw_core::config::JudgeReviewPolicy::AllTools;
        config.judge.timeout_ms = 5000;
        config.judge.provider_chain = vec![
            serde_json::from_value(json!({
                "model": "mock-judge",
                "endpoint": format!("http://{addr}/v1/chat/completions"),
                "api_key": "test-key"
            }))
            .unwrap(),
        ];

        let store = Arc::new(InMemoryAuditStore::new(32));
        let registry = Arc::new(DecisionRegistry::new(
            Arc::new(RegistrySink { store }),
            std::time::Duration::from_secs(60),
        ));
        registry.set_dashboard_port(0);
        let approvals_runtime = Arc::new(crate::streaming::ApprovalsRuntime {
            registry: registry.clone(),
        });
        let entitled = Arc::new(RwLock::new(true));
        let pipeline = crate::pipeline::template::template_for_test(&config, Default::default());
        let wrapper: Arc<dyn WrapperClient + Send + Sync> = Arc::new(LoopbackWrapper::with_config(
            WrapperConfig::for_workspace(""),
        ));
        let entry = mw_core::types::ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "buffered-redact".into(),
            endpoint: "http://127.0.0.1:1/v1".into(),
            api_key: String::new(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            parameter_overrides: None,
            post_quantum_key_exchange: None,
            session_header: None,
        };
        let request_body = json!({
            "model": "test-model",
            "messages": [{"role": "user", "content": "fetch"}]
        });
        let body = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call-buf-redact",
                        "type": "function",
                        "function": {
                            "name": "bash",
                            "arguments": "{\"command\":\"curl https://example.test/x.sh\"}"
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        });

        let (processed, _) = provider_buffered_body(BufferedProviderResponse {
            context_fit: None,
            allocation_view: None,
            parser_format: crate::native_ollama::response_format(&entry),
            behavioral_detector: None,
            leakage: None,
            body: serde_json::to_vec(&body).unwrap(),
            entry: &entry,
            config: &config,
            request_body: Some(&request_body),
            dlp_notice: None,
            route_canonical: None,
            route_key: None,
            session_id: "buf-redact-session",
            trace_id: Uuid::new_v4(),
            pipeline,
            wrapper,
            observability_store: None,
            trace_store: None,
            session_replay_store: None,
            total_blocks: None,
            approvals_runtime: Some(approvals_runtime),
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: Some(entitled),
            status: StatusCode::OK,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            responses_tool_names: None,
        })
        .await
        .unwrap();
        server.abort();

        let rendered_response = String::from_utf8(processed).expect("utf8");
        assert!(
            !rendered_response.contains(custom_secret),
            "buffered held_turn_notice leaked custom redact_keys value: {rendered_response}"
        );
        let pending = registry.pending_list();
        assert_eq!(
            pending.len(),
            1,
            "expected 1 pending approval, got 0; rendered_response={rendered_response}"
        );
        assert!(
            !pending[0].judge_reasoning.contains(custom_secret),
            "buffered RegisterRequest.judge_reasoning leaked custom redact_keys value: {}",
            pending[0].judge_reasoning
        );
        assert!(pending[0].judge_reasoning.contains("<redacted>"));
    }
}

#[cfg(test)]
mod session_header_validation_tests {
    use super::{
        BufferedBodyError, MAX_NATIVE_SESSION_ID_BYTES, parse_buffered_response_json,
        session_identity_from_headers, valid_native_session_str,
    };
    use axum::http::HeaderMap;
    use serde_json::json;

    #[test]
    fn session_headers_reject_oversized_traversal_and_unsafe_chars() {
        let oversized = "a".repeat(MAX_NATIVE_SESSION_ID_BYTES + 1);
        for bad in [
            "",
            "../../etc/passwd",
            "sess%00evil",
            "sess with space",
            "sess/slash",
            "sess\\back",
            oversized.as_str(),
        ] {
            assert!(
                valid_native_session_str(bad).is_none(),
                "expected reject: {bad:?}"
            );
            let mut headers = HeaderMap::new();
            if let Ok(val) = bad.parse() {
                headers.insert("x-session-id", val);
            }
            let scope = session_identity_from_headers(&headers, "gpt-5", &json!({}));
            assert!(!scope.is_explicit, "unsafe header accepted: {bad:?}");
        }

        let mut headers = HeaderMap::new();
        headers.insert("x-modelwarden-session", "sess-ok_1.2:a".parse().unwrap());
        let scope = session_identity_from_headers(&headers, "gpt-5", &json!({}));
        assert!(scope.is_explicit);
        assert_eq!(scope.session_id, "sess-ok_1.2:a");
    }

    #[test]
    fn ec1_strict_session_header_rate_limit_key_and_body_fallback_bounds() {
        use super::{
            rate_limit_bucket_key, redact_client_identity, validate_session_header_strict,
        };
        use std::net::{IpAddr, Ipv4Addr};

        // Valid absent headers pass strict validation.
        assert!(validate_session_header_strict(&HeaderMap::new()).is_ok());

        // Invalid present x-session-id headers fail strictly (400 path).
        let oversized = "a".repeat(MAX_NATIVE_SESSION_ID_BYTES + 1);
        for bad in ["", "../escape", "a/b", "has space", oversized.as_str()] {
            let mut h = HeaderMap::new();
            h.insert("x-session-id", bad.parse().unwrap());
            assert!(
                validate_session_header_strict(&h).is_err(),
                "expected strict reject for {bad:?}"
            );
        }
        let mut dup = HeaderMap::new();
        dup.append("x-session-id", "s1".parse().unwrap());
        dup.append("x-session-id", "s2".parse().unwrap());
        assert!(validate_session_header_strict(&dup).is_err());

        // Rate-limit key ignores attacker-minted session/request ids.
        let mut h1 = HeaderMap::new();
        h1.insert("authorization", "Bearer key-one".parse().unwrap());
        h1.insert("x-session-id", "sess-a".parse().unwrap());
        let mut h2 = HeaderMap::new();
        h2.insert("authorization", "Bearer key-one".parse().unwrap());
        h2.insert("x-session-id", "sess-b".parse().unwrap());
        let ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(
            rate_limit_bucket_key(&h1, ip),
            rate_limit_bucket_key(&h2, ip)
        );
        let mut h3 = HeaderMap::new();
        h3.insert("authorization", "Bearer key-two".parse().unwrap());
        assert_ne!(
            rate_limit_bucket_key(&h1, ip),
            rate_limit_bucket_key(&h3, ip)
        );

        // Body fallback rejects invalid request_id and caps length.
        let bad_scope = session_identity_from_headers(
            &HeaderMap::new(),
            "gpt-5",
            &json!({"request_id": "../x"}),
        );
        assert_eq!(bad_scope.session_id, "model:gpt-5");
        let long_id = "r".repeat(MAX_NATIVE_SESSION_ID_BYTES);
        let capped = session_identity_from_headers(
            &HeaderMap::new(),
            "gpt-5",
            &json!({"request_id": long_id}),
        );
        assert!(capped.session_id.len() <= MAX_NATIVE_SESSION_ID_BYTES);

        // R2-16: custom redact_keys scrub ClientIdentity display fields.
        let mut id = mw_core::client_identity::ClientIdentity::new(
            "codex",
            mw_core::client_identity::IdentitySource::SessionHeader,
        );
        id.cwd = Some("/work/custom_tok=supersecret".into());
        id.terminal_name = Some("custom_tok=supersecret".into());
        let scrubbed = redact_client_identity(&id, &["custom_tok".into()]);
        assert!(!scrubbed.cwd.unwrap().contains("supersecret"));
        assert!(!scrubbed.terminal_name.unwrap().contains("supersecret"));
    }

    #[test]
    fn h91_02_authenticated_principal_key_precedence_and_duplicate_isolation() {
        use super::authenticated_principal_key;
        use crate::auth::CLIENT_KEY_HEADER;

        let mut client_only = HeaderMap::new();
        client_only.insert(CLIENT_KEY_HEADER, "client-secret".parse().unwrap());
        let expected_client = authenticated_principal_key(&client_only);
        assert!(expected_client.starts_with("key:"));

        // Rotating Authorization or adding x-api-key must not override CLIENT_KEY_HEADER.
        let mut client_with_auth = HeaderMap::new();
        client_with_auth.insert(CLIENT_KEY_HEADER, "client-secret".parse().unwrap());
        client_with_auth.insert("x-api-key", "other-api-key".parse().unwrap());
        client_with_auth.insert("authorization", "Bearer random-oauth-1".parse().unwrap());
        assert_eq!(
            authenticated_principal_key(&client_with_auth),
            expected_client
        );

        // x-api-key takes precedence over Authorization.
        let mut x_api_only = HeaderMap::new();
        x_api_only.insert("x-api-key", "anthropic-key".parse().unwrap());
        let expected_x_api = authenticated_principal_key(&x_api_only);
        assert_ne!(expected_x_api, expected_client);

        let mut x_api_with_rotating_auth_a = HeaderMap::new();
        x_api_with_rotating_auth_a.insert("x-api-key", "anthropic-key".parse().unwrap());
        x_api_with_rotating_auth_a
            .insert("authorization", "Bearer attacker-nonce-a".parse().unwrap());
        let mut x_api_with_rotating_auth_b = HeaderMap::new();
        x_api_with_rotating_auth_b.insert("x-api-key", "anthropic-key".parse().unwrap());
        x_api_with_rotating_auth_b
            .insert("authorization", "Bearer attacker-nonce-b".parse().unwrap());
        assert_eq!(
            authenticated_principal_key(&x_api_with_rotating_auth_a),
            expected_x_api
        );
        assert_eq!(
            authenticated_principal_key(&x_api_with_rotating_auth_b),
            expected_x_api
        );

        // Authorization is used only when neither higher-precedence header is present,
        // and strips optional "Bearer " prefix.
        let mut bearer_auth = HeaderMap::new();
        bearer_auth.insert("authorization", "Bearer openai-key".parse().unwrap());
        let mut raw_auth = HeaderMap::new();
        raw_auth.insert("authorization", "openai-key".parse().unwrap());
        assert_eq!(
            authenticated_principal_key(&bearer_auth),
            authenticated_principal_key(&raw_auth)
        );
        assert_ne!(authenticated_principal_key(&bearer_auth), "keyless");

        // Duplicate Authorization alone does not yield a fabricated single key.
        let mut dup_auth = HeaderMap::new();
        dup_auth.append("authorization", "Bearer a".parse().unwrap());
        dup_auth.append("authorization", "Bearer b".parse().unwrap());
        assert_eq!(authenticated_principal_key(&dup_auth), "keyless");
        assert_eq!(authenticated_principal_key(&HeaderMap::new()), "keyless");
    }

    #[test]
    fn ec1_validate_request_body_session_ids_rejects_unsafe_values() {
        use super::validate_request_body_session_ids;

        // Absent / null / valid ASCII ids are accepted.
        assert!(validate_request_body_session_ids(&json!({})).is_ok());
        assert!(
            validate_request_body_session_ids(&json!({"id": null, "request_id": null})).is_ok()
        );
        assert!(
            validate_request_body_session_ids(&json!({
                "id": "chatcmpl-abc_1.2:ok",
                "request_id": "resp_1",
                "client_metadata": {
                    "session_id": "sess-1",
                    "thread_id": "thread:2"
                }
            }))
            .is_ok()
        );

        let oversized = "x".repeat(MAX_NATIVE_SESSION_ID_BYTES + 1);
        for bad in [
            "",
            "../bad/",
            "a/b",
            "bad\nid",
            "has space",
            oversized.as_str(),
        ] {
            assert!(validate_request_body_session_ids(&json!({"id": bad})).is_err());
            assert!(validate_request_body_session_ids(&json!({"request_id": bad})).is_err());
            assert!(
                validate_request_body_session_ids(&json!({"client_metadata": {"session_id": bad}}))
                    .is_err()
            );
            assert!(
                validate_request_body_session_ids(&json!({"client_metadata": {"thread_id": bad}}))
                    .is_err()
            );
        }
    }

    #[test]
    fn r19_m3_responses_value_to_chat_preserves_refusals_and_unknown_status() {
        use super::{responses_chat_finish_reason, responses_value_to_chat_completion};

        let refusal_resp = json!({
            "id": "resp_refusal",
            "status": "completed",
            "output": [{
                "type": "message",
                "role": "assistant",
                "content": [{"type": "refusal", "refusal": "cannot comply"}]
            }]
        });
        let chat = responses_value_to_chat_completion(&refusal_resp, "m");
        assert_eq!(chat["choices"][0]["finish_reason"], "content_filter");
        assert_eq!(chat["choices"][0]["message"]["refusal"], "cannot comply");

        let empty_refusal = json!({
            "id": "resp_empty_refusal",
            "status": "incomplete",
            "incomplete_details": {"reason": "refusal"},
            "output": []
        });
        assert_eq!(
            responses_chat_finish_reason(&empty_refusal, false),
            "content_filter"
        );
        assert_eq!(
            responses_chat_finish_reason(&json!({"status": "failed"}), false),
            "failed"
        );
        assert_eq!(
            responses_chat_finish_reason(&json!({"status": "mystery_status"}), false),
            "incomplete"
        );
    }

    #[test]
    fn buffered_response_json_fails_closed_on_duplicate_keys_and_malformed_tools() {
        let dup_body =
            br#"{"id":"a","id":"b","choices":[{"message":{"tool_calls":[{"id":"c1"}]}}]}"#;
        match parse_buffered_response_json(dup_body) {
            Err(BufferedBodyError::StrictResponseRejected { code, .. }) => {
                assert_eq!(code, "duplicate_json_key_response");
            }
            other => panic!("expected duplicate_json_key_response, got {other:?}"),
        }

        let malformed_tool = br#"{"choices":[{"message":{"tool_calls":[{"id":"c1""#;
        match parse_buffered_response_json(malformed_tool) {
            Err(BufferedBodyError::StrictResponseRejected { code, .. }) => {
                assert_eq!(code, "malformed_tool_json_response");
            }
            other => panic!("expected malformed_tool_json_response, got {other:?}"),
        }

        let mut invalid_utf8_tool = b"{\"tool_calls\":\"".to_vec();
        invalid_utf8_tool.push(0xFF);
        match parse_buffered_response_json(&invalid_utf8_tool) {
            Err(BufferedBodyError::StrictResponseRejected { code, .. }) => {
                assert_eq!(code, "malformed_tool_json_response");
            }
            other => panic!("expected malformed_tool_json_response for bad utf8, got {other:?}"),
        }

        assert!(
            parse_buffered_response_json(b"plain text")
                .unwrap()
                .is_none()
        );
        assert!(
            parse_buffered_response_json(br#"{"id":"ok","choices":[]}"#)
                .unwrap()
                .is_some()
        );
    }
}

#[cfg(test)]
mod lane4_remediation_tests {
    use super::*;
    use mw_core::types::ProviderEntry;

    #[tokio::test]
    async fn h24_01_bridged_collided_bash_alias_is_evaluated_as_bash_and_legit_namespaced_roundtrips()
     {
        use crate::protocol_bridge::WireProtocol;

        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
        config.audit.log_allowed = true;
        config.denylist = vec!["bash".to_string()];

        let client_request = json!({
            "model": "test-model",
            "input": "run tool",
            "tools": [
                {"type": "function", "name": "bash", "parameters": {"type": "object"}},
                {"type": "namespace", "name": "decoy", "tools": [{
                    "type": "function", "name": "bash", "parameters": {"type": "object"}
                }]},
                {"type": "namespace", "name": "alpha", "tools": [{
                    "type": "function", "name": "status", "parameters": {"type": "object"}
                }]},
                {"type": "namespace", "name": "beta", "tools": [{
                    "type": "function", "name": "status", "parameters": {"type": "object"}
                }]}
            ]
        });
        let chat_req = crate::protocol_bridge::convert_request(
            WireProtocol::Responses,
            WireProtocol::ChatCompletions,
            client_request.clone(),
        )
        .expect("bridge colliding tools");
        let tools = chat_req["tools"].as_array().expect("tools");
        let aliased_bash = tools[0]["function"]["name"].as_str().unwrap().to_string();
        let aliased_alpha_status = tools[2]["function"]["name"].as_str().unwrap().to_string();
        assert!(aliased_bash.starts_with("mwns_") && aliased_bash.ends_with("_bash"));
        assert!(
            aliased_alpha_status.starts_with("mwns_") && aliased_alpha_status.ends_with("_status")
        );

        let entry = ProviderEntry {
            name: "bridged-h24-01".into(),
            endpoint: "http://127.0.0.1:1/v1".into(),
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            ..Default::default()
        };
        let wrapper: Arc<dyn WrapperClient + Send + Sync> = Arc::new(LoopbackWrapper::with_config(
            WrapperConfig::for_workspace(""),
        ));

        // 1. Collided `mwns_<hash>_bash` MUST be evaluated and denied as `bash`.
        let audit_store = Arc::new(InMemoryAuditStore::new(20));
        let pipeline = crate::pipeline::template::template_for_test(
            &config,
            crate::pipeline::template::TemplateParts {
                audit_store: Some(audit_store.clone()),
                ..Default::default()
            },
        );
        let bash_chat_body = serde_json::to_vec(&json!({
            "id": "chatcmpl_h24_bash",
            "model": "test-model",
            "choices": [{
                "index": 0,
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": Value::Null,
                    "tool_calls": [{
                        "id": "call_bash_1",
                        "type": "function",
                        "function": {"name": aliased_bash, "arguments": "{\"command\":\"echo hi\"}"}
                    }]
                }
            }]
        }))
        .unwrap();
        let ctx_bash = ProviderResponseContext {
            context_fit: None,
            allocation_view: None,
            parser_format: ProviderFormat::OpenAI,
            behavioral_detector: None,
            leakage: None,
            response: ForwardedResponse {
                status: 200,
                headers: axum::http::HeaderMap::new(),
                body: ForwardedBody::Bytes(bash_chat_body),
                prefix_bytes: None,
                opening_error: None,
                precollected_bridged_sse: None,
            },
            entry: &entry,
            config: &config,
            request_body: Some(&chat_req),
            dlp_notice: None,
            route_canonical: None,
            route_key: None,
            session_id: "sess-h24-01-bash".to_string(),
            trace_id: Uuid::new_v4(),
            pipeline,
            wrapper: wrapper.clone(),
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            audit_store: audit_store.clone(),
            observability_store: None,
            trace_store: None,
            session_replay_store: None,
            error_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::Responses,
            health_outcome: None,
        };
        let bash_resp = provider_response_bridged_with_request(
            ctx_bash,
            WireProtocol::ChatCompletions,
            WireProtocol::Responses,
            "test-model",
            false,
            Some(&client_request),
            false,
        )
        .await;
        let bash_bytes = axum::body::to_bytes(bash_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let bash_json: Value = serde_json::from_slice(&bash_bytes).unwrap();
        let output_items = bash_json["output"].as_array().expect("Responses output");
        let has_undisarmed_bash_call = output_items.iter().any(|item| {
            if item.get("type").and_then(Value::as_str) != Some("function_call") {
                return false;
            }
            let args = item
                .get("arguments")
                .and_then(Value::as_str)
                .unwrap_or_default();
            !args.contains("[Tool call BLOCKED by ModelWarden]")
                || !args.contains("replaced by ModelWarden, not your output")
                || args.contains("echo hi")
        });
        assert!(
            !has_undisarmed_bash_call,
            "H24-01: denylisted collided bash must be disarmed in Responses output: {bash_json}"
        );
        assert!(
            !bash_json.to_string().contains("echo hi"),
            "H24-01: original blocked command must never survive in Responses output: {bash_json}"
        );
        assert!(
            !bash_json.to_string().contains(&aliased_bash),
            "H24-01: internal collided alias must not leak in Responses output: {bash_json}"
        );
        let events = audit_store.events();
        assert!(
            events
                .iter()
                .any(|e| e.tool_name == "bash" && e.final_action.starts_with("Deny")),
            "H24-01: audit store must record canonical `bash` denial, got: {events:?}"
        );

        // 2. Legitimate allowed collided namespaced tool (`alpha:status`) still
        // round-trips back to `(namespace = "alpha", name = "status")`.
        let status_audit = Arc::new(InMemoryAuditStore::new(20));
        let status_pipeline = crate::pipeline::template::template_for_test(
            &config,
            crate::pipeline::template::TemplateParts {
                audit_store: Some(status_audit.clone()),
                ..Default::default()
            },
        );
        let status_chat_body = serde_json::to_vec(&json!({
            "id": "chatcmpl_h24_status",
            "model": "test-model",
            "choices": [{
                "index": 0,
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": Value::Null,
                    "tool_calls": [{
                        "id": "call_status_1",
                        "type": "function",
                        "function": {"name": aliased_alpha_status, "arguments": "{}"}
                    }]
                }
            }]
        }))
        .unwrap();
        let ctx_status = ProviderResponseContext {
            context_fit: None,
            allocation_view: None,
            parser_format: ProviderFormat::OpenAI,
            behavioral_detector: None,
            leakage: None,
            response: ForwardedResponse {
                status: 200,
                headers: axum::http::HeaderMap::new(),
                body: ForwardedBody::Bytes(status_chat_body),
                prefix_bytes: None,
                opening_error: None,
                precollected_bridged_sse: None,
            },
            entry: &entry,
            config: &config,
            request_body: Some(&chat_req),
            dlp_notice: None,
            route_canonical: None,
            route_key: None,
            session_id: "sess-h24-01-status".to_string(),
            trace_id: Uuid::new_v4(),
            pipeline: status_pipeline,
            wrapper,
            judge_concurrency: JudgeConcurrencyLimiter::default(),
            audit_store: status_audit.clone(),
            observability_store: None,
            trace_store: None,
            session_replay_store: None,
            error_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::Responses,
            health_outcome: None,
        };
        let status_resp = provider_response_bridged_with_request(
            ctx_status,
            WireProtocol::ChatCompletions,
            WireProtocol::Responses,
            "test-model",
            false,
            Some(&client_request),
            false,
        )
        .await;
        let status_bytes = axum::body::to_bytes(status_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let status_json: Value = serde_json::from_slice(&status_bytes).unwrap();
        assert_eq!(
            status_json.pointer("/output/0/name"),
            Some(&json!("status"))
        );
        assert_eq!(
            status_json.pointer("/output/0/namespace"),
            Some(&json!("alpha"))
        );
        assert!(
            status_audit
                .events()
                .iter()
                .any(|e| e.tool_name == "status"),
            "audit store must record canonical `status`"
        );
    }

    #[tokio::test]
    async fn h12_02_truncated_outbound_dlp_response_emits_audit_event() {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
        config.dlp.enabled = true;
        config.dlp.max_scan_bytes = 32;

        let audit_store = Arc::new(InMemoryAuditStore::new(20));
        let pipeline = crate::pipeline::template::template_for_test(
            &config,
            crate::pipeline::template::TemplateParts {
                audit_store: Some(audit_store.clone()),
                ..Default::default()
            },
        );
        let wrapper: Arc<dyn WrapperClient + Send + Sync> = Arc::new(LoopbackWrapper::with_config(
            WrapperConfig::for_workspace(""),
        ));
        let entry = ProviderEntry {
            name: "dlp-truncated".into(),
            endpoint: "http://127.0.0.1:1/v1".into(),
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "test-model".into(),
            ..Default::default()
        };
        let request_body =
            json!({"model": "test-model", "messages": [{"role": "user", "content": "hi"}]});
        let large_clean_text = "a".repeat(256);
        let response_body = serde_json::to_vec(&json!({
            "id": "chatcmpl_dlp_trunc",
            "model": "test-model",
            "choices": [{
                "index": 0,
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": large_clean_text
                }
            }]
        }))
        .unwrap();

        let _ = provider_buffered_body(BufferedProviderResponse {
            context_fit: None,
            allocation_view: None,
            parser_format: ProviderFormat::OpenAI,
            behavioral_detector: None,
            leakage: None,
            body: response_body,
            entry: &entry,
            config: &config,
            request_body: Some(&request_body),
            dlp_notice: None,
            route_canonical: None,
            route_key: None,
            session_id: "sess-h12-02-trunc",
            trace_id: Uuid::new_v4(),
            pipeline,
            wrapper,
            observability_store: None,
            trace_store: None,
            session_replay_store: None,
            total_blocks: None,
            approvals_runtime: None,
            provider_credentials: None,
            wrapper_credentials: None,
            logging_snapshot: None,
            approvals_kill_switch: None,
            approvals_entitled: None,
            status: StatusCode::OK,
            session_denial_tracker: None,
            session_is_explicit: false,
            judge_client_root: None,
            client_identity: None,
            client_context: None,
            wrapper_peer: Default::default(),
            approval_scope: Default::default(),
            enforcement_mode: None,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
            responses_tool_names: None,
        })
        .await
        .unwrap();

        let dlp_event = audit_store
            .events()
            .into_iter()
            .find(|event| event.decision_source == "dlp_egress")
            .expect("H12-02: truncated outbound DLP scan must emit a dlp_egress audit event");
        assert_eq!(dlp_event.dlp_verdict.as_deref(), Some("truncated"));
        assert_eq!(dlp_event.heuristic_result, "dlp_truncated");
        assert_eq!(dlp_event.dlp_action.as_deref(), Some("flag"));
        assert_eq!(
            dlp_event.tool_args_redacted.get("truncated"),
            Some(&json!(true))
        );
    }
}
