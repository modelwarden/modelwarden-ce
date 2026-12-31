use std::error::Error as _;
use std::sync::Mutex;
use std::time::Duration;

use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, header};
use mw_core::config::{ProviderAuthStyle, UpstreamTimeoutConfig};
use mw_core::observability::error_monitoring::{
    ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore,
};
use mw_core::types::{ProviderAuthConfig, ProviderEntry, ProviderFormat};
use unicode_normalization::UnicodeNormalization;

use crate::request_analysis::BindingParameterSupport;

const MAX_FORWARD_BODY_BYTES: usize = 50 * 1024 * 1024; // 50 MB
const MAX_UPSTREAM_ERROR_PREVIEW_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpeningSseError {
    pub status: u16,
    pub message: String,
    pub quota_exhausted: bool,
    pub retry_after_secs: Option<u64>,
    pub context_overflow: bool,
    pub(crate) kind: crate::token_usage::NativeStreamFailureKind,
}

#[derive(Debug)]
pub struct ForwardedResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: ForwardedBody,
    /// Bytes read ahead from an SSE response's body during first-event
    /// validation (see `forward_response_with_timeouts`). These bytes
    /// have already been consumed from `body` and MUST be re-injected
    /// as the first chunk before the remaining stream is forwarded
    /// downstream (see `response.rs` streaming call sites). `None` for
    /// buffered (`ForwardedBody::Bytes`) responses and SSE responses
    /// whose first event arrived in the very first chunk.
    pub prefix_bytes: Option<Vec<u8>>,
    /// Set when the first complete SSE event frame was already an in-band
    /// upstream error (`event: error`, `response.failed`, OpenRouter JSON error).
    pub opening_error: Option<OpeningSseError>,
    /// Set when a non-streaming buffered protocol bridge already collected the
    /// full upstream stream during pre-flush failover inspection. `Some(true)`
    /// indicates a buffered-stream fallback notice is warranted.
    pub precollected_bridged_sse: Option<bool>,
}

#[derive(Debug)]
pub enum ForwardedBody {
    Bytes(Vec<u8>),
    Stream(reqwest::Response),
}

/// Structured upstream failure carried by `BridgeError::Upstream` and the
/// retry driver. `message` is safe human-readable diagnostic text (for
/// HTTP-status failures it starts with `"upstream returned {status}: "`,
/// which `FailoverOutcome::classify_upstream_error` keeps parsing). The
/// signal fields feed the retry driver's deadness ledger and the terminal
/// `Retry-After` computation.
///
/// `From<String>` defaults exist for the mechanical conversion sites
/// (transport timeouts, encode failures): `status: 0`, never
/// quota-classified — those failures are never "dead" and are retried
/// exactly as before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamFailure {
    pub message: String,
    /// Raw upstream `Retry-After` value in whole seconds (delta-seconds or
    /// HTTP-date resolved at parse time). Saturating: unparseably huge
    /// values clamp to `u64::MAX` so a hostile header classifies as dead
    /// rather than waitable. `None` when the header was absent/unparseable.
    pub retry_after_secs: Option<u64>,
    /// `true` only for status-429 responses whose body matched a
    /// conservative hard-quota phrase ("usage limit", "quota exceeded",
    /// "resets in"; bare "quota" alone is deliberately not a signal).
    pub quota_exhausted: bool,
    pub status: u16,
    /// The upstream's error body, kept only for a missing-model 404, which a
    /// client receives exactly as the upstream sent it when every binding
    /// failed (Worker/Gemini-Live #4006), and for a 429 answered to a client's
    /// own Claude.ai login, relayed with its headers (U7).
    pub upstream_body: Option<Vec<u8>>,
    /// The failing binding's wire format, kept with `upstream_body`: the
    /// response is passed through raw only when it is the client's own wire,
    /// and otherwise re-rendered in the client's envelope (review #4994/#5084).
    pub upstream_format: Option<mw_core::types::ProviderFormat>,
    /// The upstream's response headers, kept only with a relayed client-login
    /// 429 body (U7).
    pub upstream_headers: Option<Box<HeaderMap>>,
    /// The upstream error body looked like an HTML page (a WAF or browser
    /// challenge, or an HTML error page); set from the raw body, never from
    /// the sanitised message.
    pub html_body: bool,
    /// `true` for deterministic local credential/OAuth/endpoint refusals or
    /// fixed-model 404s that must fail over and terminate in pass 1 (`dead = true`)
    /// instead of sleeping through multi-pass transport retries.
    pub non_retryable: bool,
}

impl UpstreamFailure {
    pub(crate) fn permanent_refusal(message: impl Into<String>) -> Self {
        Self {
            non_retryable: true,
            ..Self::from(message.into())
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn retry_after_secs(&self) -> Option<u64> {
        self.retry_after_secs
    }

    /// The shortest cooldown this failure deserves whatever the configured
    /// default is: a missing model (a 404 from a binding with its own model)
    /// gets at least [`MISSING_MODEL_COOLDOWN_SECS`].
    pub fn cooldown_floor_secs(&self) -> u64 {
        if self.status == 404 {
            MISSING_MODEL_COOLDOWN_SECS
        } else {
            0
        }
    }
}

impl std::fmt::Display for UpstreamFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<String> for UpstreamFailure {
    fn from(message: String) -> Self {
        Self {
            message,
            retry_after_secs: None,
            quota_exhausted: false,
            status: 0,
            upstream_body: None,
            upstream_format: None,
            upstream_headers: None,
            html_body: false,
            non_retryable: false,
        }
    }
}

fn parse_decimal_ceil(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with(['+', '-']) {
        return None;
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Some(trimmed.parse::<u64>().unwrap_or(u64::MAX));
    }
    let (whole, frac) = trimmed.split_once('.')?;
    if frac.is_empty()
        || !whole.chars().all(|c| c.is_ascii_digit())
        || !frac.chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let whole_val = if whole.is_empty() {
        0
    } else {
        whole.parse::<u64>().unwrap_or(u64::MAX)
    };
    let has_nonzero_frac = frac.bytes().any(|b| b != b'0');
    Some(if has_nonzero_frac {
        whole_val.saturating_add(1)
    } else {
        whole_val
    })
}

fn parse_retry_after_ms_secs(raw: &str) -> Option<u64> {
    let ms = parse_decimal_ceil(raw)?;
    Some((ms / 1000).saturating_add(u64::from(ms % 1000 != 0)))
}

/// Parse an upstream `Retry-After` / `retry-after-ms` header into whole seconds
/// from now (ceiling for fractional/ms waits). Pure arithmetic — no `Instant`
/// addition — so a hostile value can never overflow a later `Instant + Duration`.
pub(crate) fn parse_retry_after_secs(headers: &HeaderMap) -> Option<u64> {
    let retry_after = headers
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let retry_after_ms = headers
        .get("retry-after-ms")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let parsed_secs = retry_after.and_then(|raw| {
        if let Some(secs) = parse_decimal_ceil(raw) {
            return Some(secs);
        }
        // Only RFC-2822/IMF-fixdate is accepted beyond numeric seconds; obsolete
        // RFC-850/asctime forms parse as None (treated as absent).
        let date = chrono::DateTime::parse_from_rfc2822(raw).ok()?;
        let delta = date
            .with_timezone(&chrono::Utc)
            .signed_duration_since(chrono::Utc::now());
        Some(delta.num_seconds().max(0) as u64)
    });
    let parsed_ms = retry_after_ms.and_then(parse_retry_after_ms_secs);
    match (parsed_secs, parsed_ms) {
        (Some(s), Some(m)) => Some(s.max(m)),
        (Some(s), None) => Some(s),
        (None, Some(m)) => Some(m),
        (None, None) => None,
    }
}

/// Conservative hard-quota body signals (round-2 review: tightened list —
/// bare "quota" alone is deliberately NOT a signal because fast-recovering
/// per-minute limiters emit it). Matched case-insensitively over the first
/// 8 KiB of the lossy-UTF8 body; callers consult this only for status 429.
fn body_matches_quota_signal(body: &[u8]) -> bool {
    const QUOTA_PHRASES: [&str; 3] = ["usage limit", "quota exceeded", "resets in"];
    let window = &body[..body.len().min(8 * 1024)];
    let lower = String::from_utf8_lossy(window).to_ascii_lowercase();
    QUOTA_PHRASES.iter().any(|phrase| lower.contains(phrase))
}

/// Context-overflow body signals for the reactive 400 floor (megaplan
/// W5.2): a 400 whose body blames the prompt/context size is a property of
/// THIS request, not binding health. Signatures are detected in the first 8 KiB
/// with allocation-free ASCII byte matching. They cover the real
/// vendor bodies: OpenAI's `maximum context length … tokens` (a bounded
/// proximity scan — no regex engine — requiring a prompt/context/window noun
/// near "tokens"), Anthropic's `prompt is too long`, and the snake_case
/// `prompt_too_long` / `context_length_exceeded` error codes. Once a signature
/// is present, the complete
/// already-bounded response is scanned without allocation for rate, billing,
/// quota, payment, credit, usage-limit, or output-budget ambiguity. Mixed
/// failures remain verbatim rather than causing a false provider hop.
pub(crate) fn body_matches_context_overflow(body: &[u8]) -> bool {
    let (matched, ambiguous) = scan_context_body(body, || {});
    matched && !ambiguous
}

#[cfg(test)]
fn scan_context_ambiguity(body: &[u8], on_visit: impl FnMut()) -> bool {
    scan_context_body(body, on_visit).1
}

fn scan_context_body(body: &[u8], mut on_visit: impl FnMut()) -> (bool, bool) {
    const PROXIMITY_BYTES: usize = 80;
    const POSITIVE_WINDOW_BYTES: usize = 8 * 1024;
    const POSITIVE_P: [&[u8]; 2] = [b"prompt_too_long", b"prompt is too long"];
    const POSITIVE_C: [&[u8]; 1] = [b"context length exceeded"];
    const B: [&[u8]; 4] = [
        b"billing",
        b"budget limit",
        b"budget_limit",
        b"budget-limit",
    ];
    const C: [&[u8]; 1] = [b"credit"];
    const M: [&[u8]; 3] = [
        b"max_tokens",
        b"max_output_tokens",
        b"max_completion_tokens",
    ];
    const P: [&[u8]; 5] = [
        b"per minute",
        b"per second",
        b"per hour",
        b"per day",
        b"payment",
    ];
    const Q: [&[u8]; 1] = [b"quota"];
    const O: [&[u8]; 7] = [
        b"output token limit",
        b"output_token_limit",
        b"output-token-limit",
        b"output tokens",
        b"output budget",
        b"output_budget",
        b"output-budget",
    ];
    const R: [&[u8]; 6] = [
        b"rate limit",
        b"rate_limit",
        b"rate-limit",
        b"rate exceeded",
        b"rate_exceeded",
        b"rpm limit",
    ];
    const S: [&[u8]; 5] = [
        b"spending limit",
        b"spending_limit",
        b"spending-limit",
        b"spending cap",
        b"spending exceeded",
    ];
    const T: [&[u8]; 5] = [
        b"tokens/min",
        b"tokens/sec",
        b"tokens/hour",
        b"tokens/day",
        b"tpm limit",
    ];
    const U: [&[u8]; 5] = [
        b"usage limit",
        b"usage_limit",
        b"usage-limit",
        b"usage cap",
        b"usage exceeded",
    ];

    let positive_window = &body[..body.len().min(POSITIVE_WINDOW_BYTES)];
    let mut matched = false;
    for (index, byte) in body.iter().enumerate() {
        on_visit();
        let lower = byte.to_ascii_lowercase();
        if index < positive_window.len() {
            let signatures: &[&[u8]] = match lower {
                b'c' => &POSITIVE_C,
                b'p' => &POSITIVE_P,
                _ => &[],
            };
            matched |= matches_any_ascii_case(positive_window, index, signatures);
            matched |= lower == b'"'
                && matches_json_string_field_ascii_case(
                    positive_window,
                    index,
                    b"code",
                    b"context_length_exceeded",
                );
            if !matched && lower == b'm' && matches_ascii_case(positive_window, index, b"maximum") {
                let after = index + b"maximum".len();
                let nearby = &positive_window[after
                    ..after
                        .saturating_add(PROXIMITY_BYTES)
                        .min(positive_window.len())];
                matched = contains_ascii_case(nearby, b"tokens")
                    && [
                        b"context".as_slice(),
                        b"prompt".as_slice(),
                        b"window".as_slice(),
                    ]
                    .iter()
                    .any(|noun| contains_ascii_case(nearby, noun));
            }
            // Gemini's wording (I052): "input token count … exceeds the maximum
            // number of tokens" or "… but model only supports up to".
            if !matched
                && lower == b'i'
                && matches_ascii_case(positive_window, index, b"input token count")
            {
                let after = index + b"input token count".len();
                let nearby = &positive_window[after
                    ..after
                        .saturating_add(PROXIMITY_BYTES)
                        .min(positive_window.len())];
                matched = contains_ascii_case(nearby, b"exceeds the maximum number of tokens")
                    || contains_ascii_case(nearby, b"only supports up to");
            }
        }

        let ambiguity: &[&[u8]] = match lower {
            b'b' => &B,
            b'c' => &C,
            b'm' => &M,
            b'o' => &O,
            b'p' => &P,
            b'q' => &Q,
            b'r' => &R,
            b's' => &S,
            b't' => &T,
            b'u' => &U,
            _ => continue,
        };
        if matches_any_ascii_case(body, index, ambiguity) {
            return (matched, true);
        }
    }
    (matched, false)
}

fn matches_any_ascii_case(body: &[u8], index: usize, patterns: &[&[u8]]) -> bool {
    patterns
        .iter()
        .any(|pattern| matches_ascii_case(body, index, pattern))
}

fn matches_ascii_case(body: &[u8], index: usize, pattern: &[u8]) -> bool {
    body[index..]
        .get(..pattern.len())
        .is_some_and(|candidate| candidate.eq_ignore_ascii_case(pattern))
}

fn matches_json_string_field_ascii_case(
    body: &[u8],
    index: usize,
    field: &[u8],
    value: &[u8],
) -> bool {
    if body.get(index) != Some(&b'"')
        || !matches_ascii_case(body, index + 1, field)
        || body.get(index + 1 + field.len()) != Some(&b'"')
    {
        return false;
    }
    let mut cursor = index + 2 + field.len();
    while body.get(cursor).is_some_and(u8::is_ascii_whitespace) {
        cursor += 1;
    }
    if body.get(cursor) != Some(&b':') {
        return false;
    }
    cursor += 1;
    while body.get(cursor).is_some_and(u8::is_ascii_whitespace) {
        cursor += 1;
    }
    body.get(cursor) == Some(&b'"')
        && matches_ascii_case(body, cursor + 1, value)
        && body.get(cursor + 1 + value.len()) == Some(&b'"')
}

fn contains_ascii_case(body: &[u8], pattern: &[u8]) -> bool {
    body.windows(pattern.len())
        .any(|candidate| candidate.eq_ignore_ascii_case(pattern))
}

/// Key-rotation classification (megaplan W4): does this upstream failure
/// justify advancing to the account's NEXT credential (key-shaped) or is the
/// binding/host itself the problem (host-shaped)?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFailureClass {
    /// Advance to the sibling key (same binding).
    KeyShaped,
    /// Move on to the next BINDING.
    HostShaped,
}

impl UpstreamFailure {
    /// Status-bearing failures classify by status; transport/network
    /// failures (status 0) are host-shaped by construction.
    pub fn key_failure_class(&self) -> KeyFailureClass {
        match self.status {
            429 | 401 | 402 => KeyFailureClass::KeyShaped,
            403 => {
                // HTML bodies are WAF/challenge pages — the HOST, not the key.
                if self.html_body {
                    KeyFailureClass::HostShaped
                } else {
                    KeyFailureClass::KeyShaped
                }
            }
            _ => KeyFailureClass::HostShaped,
        }
    }
}

/// The shortest cooldown a missing model (an upstream 404 from a binding with
/// its own fixed model) deserves: a retired model does not come back in
/// seconds (Worker/Gemini-Live #4006).
pub(crate) const MISSING_MODEL_COOLDOWN_SECS: u64 = 600;

/// Whether an upstream status is a binding failure: it fails over and cools
/// the binding down.
///
/// A 404 is one **only when ModelWarden chose the model** — the binding has
/// its own fixed model. A binding with an empty model passes the client's
/// model string through, and there a 404 is the client's typo: pass it back
/// with no cooldown and no failover, or one bogus client model would cool the
/// binding for everyone (Worker/Gemini-Live #4006; agreed with review #4012 and
/// review #4024).
fn is_upstream_error_status(status: u16, entry: &ProviderEntry) -> bool {
    status >= 500
        || status == 401
        || status == 402
        || status == 403
        || status == 429
        || status == 408
        || status == 444
        || status == 499
        || (status == 404 && !entry.model.trim().is_empty())
}

pub async fn forward_response(
    client: &reqwest::Client,
    entry: &ProviderEntry,
    method: &Method,
    path: &str,
    headers: HeaderMap,
    body: Vec<u8>,
    error_sink: Option<&Mutex<ErrorStore>>,
) -> Result<ForwardedResponse, UpstreamFailure> {
    let timeouts = UpstreamTimeoutConfig::default();
    forward_response_with_timeouts(
        client, error_sink, entry, method, path, headers, body, &timeouts,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn forward_response_with_timeouts(
    client: &reqwest::Client,
    error_sink: Option<&Mutex<ErrorStore>>,
    entry: &ProviderEntry,
    method: &Method,
    path: &str,
    headers: HeaderMap,
    body: Vec<u8>,
    timeouts: &UpstreamTimeoutConfig,
) -> Result<ForwardedResponse, UpstreamFailure> {
    // Transport only: production dispatch goes through
    // `forward_response_with_timeouts_on_dispatch` with the request's
    // licence admission.
    let mut on_dispatch = || {};
    forward_response_with_timeouts_on_dispatch(
        client,
        error_sink,
        entry,
        method,
        path,
        headers,
        body,
        timeouts,
        &mut on_dispatch,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_response_with_timeouts_on_dispatch(
    client: &reqwest::Client,
    error_sink: Option<&Mutex<ErrorStore>>,
    entry: &ProviderEntry,
    method: &Method,
    path: &str,
    headers: HeaderMap,
    body: Vec<u8>,
    timeouts: &UpstreamTimeoutConfig,
    on_dispatch: &mut (dyn FnMut() + Send),
) -> Result<ForwardedResponse, UpstreamFailure> {
    forward_response_with_timeouts_on_dispatch_with_support(
        client,
        error_sink,
        entry,
        &BindingParameterSupport::default(),
        method,
        path,
        headers,
        body,
        timeouts,
        on_dispatch,
    )
    .await
}

#[derive(Clone, Copy)]
pub(crate) struct VirtualContextDispatch<'a> {
    pub store: &'a crate::virtual_context::VirtualContextStore,
    pub policy: &'a mw_core::config::VirtualContextPolicy,
    pub session_key: &'a str,
}

#[derive(Clone, Copy)]
pub(crate) struct DispatchSettings<'a> {
    pub support: &'a BindingParameterSupport,
    pub prompt_caching: Option<&'a mw_core::config::PromptCachingConfig>,
    pub virtual_context: Option<VirtualContextDispatch<'a>>,
    pub max_incomplete_event_bytes: Option<usize>,
}

/// Production dispatch with this binding's explicit parameter support. The
/// old wrapper above keeps the unknown-support behavior for existing callers.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_response_with_timeouts_on_dispatch_with_support(
    client: &reqwest::Client,
    error_sink: Option<&Mutex<ErrorStore>>,
    entry: &ProviderEntry,
    support: &BindingParameterSupport,
    method: &Method,
    path: &str,
    headers: HeaderMap,
    body: Vec<u8>,
    timeouts: &UpstreamTimeoutConfig,
    on_dispatch: &mut (dyn FnMut() + Send),
) -> Result<ForwardedResponse, UpstreamFailure> {
    forward_response_with_timeouts_on_dispatch_with_settings(
        client,
        error_sink,
        entry,
        DispatchSettings {
            support,
            prompt_caching: None,
            virtual_context: None,
            max_incomplete_event_bytes: None,
        },
        method,
        path,
        headers,
        body,
        timeouts,
        on_dispatch,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_response_with_timeouts_on_dispatch_with_settings(
    client: &reqwest::Client,
    error_sink: Option<&Mutex<ErrorStore>>,
    entry: &ProviderEntry,
    settings: DispatchSettings<'_>,
    method: &Method,
    path: &str,
    headers: HeaderMap,
    body: Vec<u8>,
    timeouts: &UpstreamTimeoutConfig,
    on_dispatch: &mut (dyn FnMut() + Send),
) -> Result<ForwardedResponse, UpstreamFailure> {
    // ChatGPT subscription requests are normalized to streaming Responses
    // requests even when the upstream omits or mislabels Content-Type.
    let expects_chatgpt_sse = is_chatgpt_subscription_responses_endpoint(entry, path);
    let expects_ollama_ndjson = path == "/api/chat"
        && crate::native_ollama::native_endpoint(entry)
        && json_body_has_top_level_stream_true(&body);
    let expects_gemini_sse =
        crate::native_gemini::native_endpoint(entry) && path.ends_with(":streamGenerateContent");
    // Providers must read the whole prompt before the first byte, so the
    // header and first-event waits grow with the request's input size.
    let estimated_input_tokens = crate::context_gate::approximate_input_tokens(&body);
    let response_header_wait_secs = timeouts.response_header_wait_secs(estimated_input_tokens);
    let sse_first_event_wait_secs = timeouts.sse_first_event_wait_secs(estimated_input_tokens);
    let safe_to_retry_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
        .is_ok_and(|m| is_safe_to_retry_request(&m, &headers));
    let response = send_request(
        client,
        entry,
        settings,
        method,
        path,
        headers,
        body,
        error_sink,
        timeouts,
        response_header_wait_secs,
        on_dispatch,
    )
    .await?;
    let status = response.status().as_u16();

    if is_upstream_error_status(status, entry) {
        let mut headers = response.headers().clone();
        let retry_after_secs = parse_retry_after_secs(&headers);
        let body =
            checked_response_body(response, &mut headers, timeouts.buffered_body_timeout_secs)
                .await
                .map_err(|error| {
                    let failure = UpstreamFailure {
                        message: format!("upstream returned {status}; {error}"),
                        retry_after_secs,
                        quota_exhausted: false,
                        status,
                        upstream_body: None,
                        upstream_format: None,
                        upstream_headers: None,
                        html_body: false,
                        non_retryable: (status == 404 && !entry.model.trim().is_empty())
                            || is_non_idempotent_ambiguous_status(status, safe_to_retry_method),
                    };
                    capture_forward_error(error_sink, &entry.name, &failure.message);
                    failure
                })?;
        let quota_exhausted = status == 429 && body_matches_quota_signal(&body);
        // U7: a rate limit on a client's own Claude.ai login is that client's
        // usage limit. Keep Anthropic's answer so it can reach the client as
        // sent (its reset time and limit headers), never a synthetic 503.
        let relay_rate_limit = status == 429
            && entry.auth_style == Some(mw_core::config::ProviderAuthStyle::ClaudeClientLogin);
        let keep_body = status == 404 || relay_rate_limit;
        let msg = upstream_error_message(status, &body);
        capture_forward_error(error_sink, &entry.name, &msg);
        return Err(UpstreamFailure {
            message: msg,
            retry_after_secs,
            quota_exhausted,
            status,
            // Kept only where the client receives it unchanged: a
            // missing-model 404 is passed back as the upstream sent it on the
            // same wire, and re-rendered on another (Worker/Gemini-Live #4006;
            // review #4994/#5084).
            upstream_body: keep_body.then(|| body.clone()),
            upstream_format: keep_body.then_some(entry.format.clone()),
            upstream_headers: relay_rate_limit.then(|| Box::new(headers)),
            html_body: body_starts_like_html(&body),
            non_retryable: (status == 404 && !entry.model.trim().is_empty())
                || is_non_idempotent_ambiguous_status(status, safe_to_retry_method),
        });
    }

    let mut headers = response.headers().clone();

    if (expects_ollama_ndjson || expects_gemini_sse) && (200..300).contains(&status) {
        reject_non_identity_stream_encoding(&headers).map_err(|error| {
            capture_forward_error(error_sink, &entry.name, &error);
            UpstreamFailure::from(error)
        })?;
        // Native framing has its own complete first-frame deadline.
        return Ok(ForwardedResponse {
            status,
            headers,
            body: ForwardedBody::Stream(response),
            prefix_bytes: None,
            opening_error: None,
            precollected_bridged_sse: None,
        });
    }

    // Non-2xx responses are never SSE-validated. Providers (notably Google's
    // streaming endpoints) answer errors as non-2xx + `text/event-stream` +
    // a raw JSON body; routing those into first-event validation masked the
    // real upstream error behind a misleading "SSE first event timeout ...
    // stream ended before any real event" (the configured timeout was echoed
    // into the message, not elapsed). They fall through to the buffered
    // pass-through below with their true status and body.
    if (200..300).contains(&status) && (is_sse_response(&headers) || expects_chatgpt_sse) {
        reject_non_identity_stream_encoding(&headers).map_err(|error| {
            capture_forward_error(error_sink, &entry.name, &error);
            UpstreamFailure::from(error)
        })?;
        let max_incomplete_event_bytes = settings
            .max_incomplete_event_bytes
            .unwrap_or_else(|| {
                mw_core::config::StreamingConfig::default().max_incomplete_event_bytes
            })
            .max(4096);
        let (response, prefix_bytes, opening_error) = validate_sse_first_event(
            response,
            &entry.format,
            &headers,
            timeouts.sse_first_event_timeout_secs,
            sse_first_event_wait_secs,
            max_incomplete_event_bytes,
        )
        .await
        .map_err(|error| {
            capture_forward_error(error_sink, &entry.name, &error);
            UpstreamFailure::from(error)
        })?;
        return Ok(ForwardedResponse {
            status,
            headers,
            body: ForwardedBody::Stream(response),
            prefix_bytes,
            opening_error,
            precollected_bridged_sse: None,
        });
    }

    let body = checked_response_body(response, &mut headers, timeouts.buffered_body_timeout_secs)
        .await
        .map_err(|error| {
            capture_forward_error(error_sink, &entry.name, &error);
            UpstreamFailure::from(error)
        })?;

    Ok(ForwardedResponse {
        status,
        headers,
        body: ForwardedBody::Bytes(body),
        prefix_bytes: None,
        opening_error: None,
        precollected_bridged_sse: None,
    })
}

/// Check whether `body` is a valid JSON object whose top-level `"stream"`
/// field is `true` without allocating a full `serde_json::Value` DOM tree.
/// Preserves exact `serde_json::from_slice::<Value>(&body).is_ok_and(|v| v["stream"] == true)`
/// semantics (including strict JSON + f64 range validation, Unicode key escapes,
/// trailing garbage rejection, non-bool values, and last-key-wins for duplicate keys).
fn json_body_has_top_level_stream_true(body: &[u8]) -> bool {
    use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};

    struct StreamKeySeed;
    impl<'de> DeserializeSeed<'de> for StreamKeySeed {
        type Value = bool;
        fn deserialize<D>(self, deserializer: D) -> Result<bool, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct StreamKeyVisitor;
            impl Visitor<'_> for StreamKeyVisitor {
                type Value = bool;
                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("a JSON object key")
                }
                fn visit_str<E>(self, value: &str) -> Result<bool, E> {
                    Ok(value == "stream")
                }
            }
            deserializer.deserialize_str(StreamKeyVisitor)
        }
    }

    struct ValidateAnySeed;
    impl<'de> DeserializeSeed<'de> for ValidateAnySeed {
        type Value = ();
        fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct ValidateAnyVisitor;
            impl<'de> Visitor<'de> for ValidateAnyVisitor {
                type Value = ();
                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("any valid JSON value")
                }
                fn visit_bool<E>(self, _: bool) -> Result<(), E> {
                    Ok(())
                }
                fn visit_i64<E>(self, _: i64) -> Result<(), E> {
                    Ok(())
                }
                fn visit_u64<E>(self, _: u64) -> Result<(), E> {
                    Ok(())
                }
                fn visit_f64<E>(self, _: f64) -> Result<(), E> {
                    Ok(())
                }
                fn visit_str<E>(self, _: &str) -> Result<(), E> {
                    Ok(())
                }
                fn visit_unit<E>(self) -> Result<(), E> {
                    Ok(())
                }
                fn visit_seq<S>(self, mut seq: S) -> Result<(), S::Error>
                where
                    S: SeqAccess<'de>,
                {
                    while seq.next_element_seed(ValidateAnySeed)?.is_some() {}
                    Ok(())
                }
                fn visit_map<M>(self, mut map: M) -> Result<(), M::Error>
                where
                    M: MapAccess<'de>,
                {
                    while map.next_key_seed(StreamKeySeed)?.is_some() {
                        map.next_value_seed(ValidateAnySeed)?;
                    }
                    Ok(())
                }
            }
            deserializer.deserialize_any(ValidateAnyVisitor)
        }
    }

    struct BoolOrIgnoreSeed;
    impl<'de> DeserializeSeed<'de> for BoolOrIgnoreSeed {
        type Value = bool;
        fn deserialize<D>(self, deserializer: D) -> Result<bool, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct BoolOrIgnoreVisitor;
            impl<'de> Visitor<'de> for BoolOrIgnoreVisitor {
                type Value = bool;
                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("any JSON value")
                }
                fn visit_bool<E>(self, value: bool) -> Result<bool, E> {
                    Ok(value)
                }
                fn visit_i64<E>(self, _: i64) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_u64<E>(self, _: u64) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_str<E>(self, _: &str) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_unit<E>(self) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_seq<S>(self, mut seq: S) -> Result<bool, S::Error>
                where
                    S: SeqAccess<'de>,
                {
                    while seq.next_element_seed(ValidateAnySeed)?.is_some() {}
                    Ok(false)
                }
                fn visit_map<M>(self, mut map: M) -> Result<bool, M::Error>
                where
                    M: MapAccess<'de>,
                {
                    while map.next_key_seed(StreamKeySeed)?.is_some() {
                        map.next_value_seed(ValidateAnySeed)?;
                    }
                    Ok(false)
                }
            }
            deserializer.deserialize_any(BoolOrIgnoreVisitor)
        }
    }

    struct RootSeed;
    impl<'de> DeserializeSeed<'de> for RootSeed {
        type Value = bool;
        fn deserialize<D>(self, deserializer: D) -> Result<bool, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct RootVisitor;
            impl<'de> Visitor<'de> for RootVisitor {
                type Value = bool;
                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("any JSON value")
                }
                fn visit_map<M>(self, mut map: M) -> Result<bool, M::Error>
                where
                    M: MapAccess<'de>,
                {
                    let mut stream = false;
                    while let Some(is_stream) = map.next_key_seed(StreamKeySeed)? {
                        if is_stream {
                            stream = map.next_value_seed(BoolOrIgnoreSeed)?;
                        } else {
                            map.next_value_seed(ValidateAnySeed)?;
                        }
                    }
                    Ok(stream)
                }
                fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_i64<E>(self, _: i64) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_u64<E>(self, _: u64) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_str<E>(self, _: &str) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_unit<E>(self) -> Result<bool, E> {
                    Ok(false)
                }
                fn visit_seq<S>(self, mut seq: S) -> Result<bool, S::Error>
                where
                    S: SeqAccess<'de>,
                {
                    while seq.next_element_seed(ValidateAnySeed)?.is_some() {}
                    Ok(false)
                }
            }
            deserializer.deserialize_any(RootVisitor)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(body);
    RootSeed
        .deserialize(&mut de)
        .ok()
        .filter(|_| de.end().is_ok())
        .unwrap_or(false)
}

/// Suffix for timeout diagnostics when a large prompt extended the wait.
/// Keeps the original prefix stable for error classification and log search.
fn scaled_timeout_suffix(configured_secs: u64, effective_secs: u64) -> &'static str {
    if effective_secs > configured_secs {
        " (scaled for a large prompt)"
    } else {
        ""
    }
}

fn has_sse_data_line(buf: &[u8]) -> bool {
    let mut start = 0;
    while start < buf.len() {
        let rest = &buf[start..];
        if rest.starts_with(b"data:") {
            return true;
        }
        match rest.iter().position(|&b| matches!(b, b'\r' | b'\n')) {
            Some(pos) => {
                let abs = start + pos;
                let step = if buf[abs] == b'\r' && buf.get(abs + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
                start = abs + step;
            }
            None => break,
        }
    }
    false
}

/// Validates that an SSE response emits a real SSE event frame carrying
/// `data:` (skipping `:keepalive` comments and data-less pings) within
/// `timeout_secs`, inspects that opening frame for in-band error events, and
/// returns the response alongside `prefix_bytes` and `Option<OpeningSseError>`.
async fn validate_sse_first_event(
    mut response: reqwest::Response,
    format: &ProviderFormat,
    response_headers: &HeaderMap,
    configured_timeout_secs: u64,
    timeout_secs: u64,
    max_first_event_bytes: usize,
) -> Result<(reqwest::Response, Option<Vec<u8>>, Option<OpeningSseError>), String> {
    const SSE_KEEPALIVE_PREAMBLE_MAX_BYTES: usize = 64 * 1024;
    let timeout = Duration::from_secs(timeout_secs);
    let timeout_suffix = scaled_timeout_suffix(configured_timeout_secs, timeout_secs);
    let mut buffer: Vec<u8> = Vec::new();
    let mut scan_offset: usize = 0;
    let mut preamble_bytes: usize = 0;

    loop {
        let chunk = match tokio::time::timeout(timeout, response.chunk()).await {
            Ok(Ok(Some(chunk))) => chunk,
            Ok(Ok(None)) => {
                while let Some((start, end)) =
                    crate::stream_sse::next_sse_event_bounds(&buffer, scan_offset, true)
                {
                    let frame = &buffer[start..end];
                    scan_offset = end;
                    if let Some(sse) = crate::stream_sse::parse_sse(frame) {
                        if frame.len() > max_first_event_bytes {
                            return Err(format!(
                                "SSE first event exceeded {max_first_event_bytes} byte buffer without a real event"
                            ));
                        }
                        let opening_error =
                            classify_opening_sse_frame(format, &sse, response_headers);
                        return Ok((response, Some(buffer), opening_error));
                    }
                    preamble_bytes = preamble_bytes.saturating_add(frame.len());
                    if preamble_bytes > SSE_KEEPALIVE_PREAMBLE_MAX_BYTES {
                        return Err(format!(
                            "SSE first event exceeded {SSE_KEEPALIVE_PREAMBLE_MAX_BYTES} byte buffer without a real event"
                        ));
                    }
                }
                if scan_offset < buffer.len() {
                    let trailing = &buffer[scan_offset..];
                    if let Some(sse) = crate::stream_sse::parse_sse(trailing) {
                        if trailing.len() > max_first_event_bytes {
                            return Err(format!(
                                "SSE first event exceeded {max_first_event_bytes} byte buffer without a real event"
                            ));
                        }
                        let opening_error =
                            classify_opening_sse_frame(format, &sse, response_headers);
                        return Ok((response, Some(buffer), opening_error));
                    }
                }
                return Err(format!(
                    "SSE first event timeout after {timeout_secs}s: stream ended before any real event"
                ));
            }
            Ok(Err(error)) => {
                return Err(format!(
                    "SSE first event read failed before timeout: {}",
                    reqwest_error_chain(error)
                ));
            }
            Err(_) => {
                return Err(format!(
                    "SSE first event timeout after {timeout_secs}s{timeout_suffix}"
                ));
            }
        };

        buffer.extend_from_slice(&chunk);

        while let Some((start, end)) =
            crate::stream_sse::next_sse_event_bounds(&buffer, scan_offset, false)
        {
            let frame = &buffer[start..end];
            scan_offset = end;
            if let Some(sse) = crate::stream_sse::parse_sse(frame) {
                if frame.len() > max_first_event_bytes {
                    return Err(format!(
                        "SSE first event exceeded {max_first_event_bytes} byte buffer without a real event"
                    ));
                }
                let opening_error = classify_opening_sse_frame(format, &sse, response_headers);
                return Ok((response, Some(buffer), opening_error));
            }
            preamble_bytes = preamble_bytes.saturating_add(frame.len());
            if preamble_bytes > SSE_KEEPALIVE_PREAMBLE_MAX_BYTES {
                return Err(format!(
                    "SSE first event exceeded {SSE_KEEPALIVE_PREAMBLE_MAX_BYTES} byte buffer without a real event"
                ));
            }
        }

        let trailing = &buffer[scan_offset..];
        if has_sse_data_line(trailing) {
            if trailing.len() > max_first_event_bytes {
                return Err(format!(
                    "SSE first event exceeded {max_first_event_bytes} byte buffer without a real event"
                ));
            }
        } else if preamble_bytes.saturating_add(trailing.len()) > SSE_KEEPALIVE_PREAMBLE_MAX_BYTES {
            return Err(format!(
                "SSE first event exceeded {SSE_KEEPALIVE_PREAMBLE_MAX_BYTES} byte buffer without a real event"
            ));
        }
    }
}

pub(crate) fn classify_opening_sse_frame(
    format: &ProviderFormat,
    sse: &crate::stream_sse::SseEvent,
    response_headers: &HeaderMap,
) -> Option<OpeningSseError> {
    use crate::token_usage::{
        NativeStreamDisposition, NativeStreamFailure, NativeStreamFailureKind, classify_terminal,
    };

    let data = sse.data.trim();
    if data.is_empty() || data == "[DONE]" {
        return None;
    }
    let value = serde_json::from_str::<serde_json::Value>(data).ok();
    let event = sse
        .event
        .as_deref()
        .or_else(|| value.as_ref()?.get("type")?.as_str());

    let classified = classify_terminal(format.clone(), sse.event.as_deref(), data, value.as_ref());
    let failure = match classified {
        Some(NativeStreamDisposition::Failed(failure)) => Some(failure),
        _ => {
            if matches!(
                event,
                Some("error" | "response.failed" | "response.cancelled")
            ) {
                let kind = if event == Some("response.cancelled") {
                    NativeStreamFailureKind::ResponsesCancelled
                } else if *format == ProviderFormat::Anthropic {
                    NativeStreamFailureKind::AnthropicError
                } else if *format == ProviderFormat::OpenAIResponses {
                    NativeStreamFailureKind::ResponsesFailed
                } else {
                    NativeStreamFailureKind::ChatError
                };
                Some(NativeStreamFailure {
                    kind,
                    context_overflow: body_matches_context_overflow(data.as_bytes()),
                })
            } else if *format == ProviderFormat::OpenAIResponses
                && matches!(event, Some("response.completed" | "response.done"))
                && value
                    .as_ref()
                    .and_then(|v| v.pointer("/response/status"))
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| !matches!(s, "completed" | "incomplete"))
            {
                Some(NativeStreamFailure {
                    kind: NativeStreamFailureKind::ResponsesFailed,
                    context_overflow: body_matches_context_overflow(data.as_bytes()),
                })
            } else if value.as_ref().is_some_and(|v| {
                v.get("error").is_some_and(|e| !e.is_null())
                    || v.pointer("/response/error").is_some_and(|e| !e.is_null())
                    || matches!(
                        v.pointer("/response/status")
                            .and_then(serde_json::Value::as_str),
                        Some("failed" | "cancelled")
                    )
            }) {
                let kind = if *format == ProviderFormat::Anthropic {
                    NativeStreamFailureKind::AnthropicError
                } else if *format == ProviderFormat::OpenAIResponses {
                    NativeStreamFailureKind::ResponsesFailed
                } else {
                    NativeStreamFailureKind::ChatError
                };
                Some(NativeStreamFailure {
                    kind,
                    context_overflow: body_matches_context_overflow(data.as_bytes()),
                })
            } else {
                None
            }
        }
    }?;

    let error_obj = value
        .as_ref()
        .and_then(|v| v.get("error").or_else(|| v.pointer("/response/error")));
    let error_type = error_obj
        .and_then(|e| e.get("type").or_else(|| e.get("status")))
        .and_then(serde_json::Value::as_str)
        .map(str::to_ascii_lowercase);
    let explicit_code = error_obj
        .and_then(|e| e.get("code"))
        .and_then(serde_json::Value::as_u64)
        .and_then(|code| u16::try_from(code).ok())
        .filter(|code| (400..=599).contains(code));

    let mut status = if let Some(code) = explicit_code {
        code
    } else if failure.context_overflow {
        400
    } else {
        match error_type.as_deref() {
            Some("overloaded_error" | "overloaded") => 529,
            Some(
                "rate_limit_error"
                | "rate_limit_exceeded"
                | "tokens_limit_exceeded"
                | "insufficient_quota",
            ) => 429,
            Some("authentication_error") => 401,
            Some("permission_error") => 403,
            Some("billing_error") => 402,
            _ => 503,
        }
    };
    if status == 400 && !failure.context_overflow {
        status = 503;
    }
    let error_code_str = error_obj
        .and_then(|e| e.get("code"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_ascii_lowercase);
    let quota_exhausted = status == 429
        && (body_matches_quota_signal(data.as_bytes())
            || matches!(error_type.as_deref(), Some("insufficient_quota"))
            || matches!(error_code_str.as_deref(), Some("insufficient_quota")));
    let retry_after_secs = parse_retry_after_secs(response_headers);
    let message = format!(
        "upstream returned {status}: SSE {} ({})",
        failure.kind.classification(),
        upstream_error_summary(status, data.as_bytes())
    );

    Some(OpeningSseError {
        status,
        message,
        quota_exhausted,
        retry_after_secs,
        context_overflow: failure.context_overflow,
        kind: failure.kind,
    })
}

/// Returns `true` if the line is a real SSE event frame (starts with
/// `data:` or `event:` at line start, per WHATWG). Comment lines
/// (starting with `:`) and blank lines do NOT count, mirroring the
/// SSE spec's definition of an "event".
#[cfg(test)]
fn line_is_real_sse_event(line: &[u8]) -> bool {
    if line.is_empty() {
        return false;
    }
    if line[0] == b':' {
        return false;
    }
    line.starts_with(b"data:") || line.starts_with(b"event:")
}

pub async fn forward_request(
    client: &reqwest::Client,
    entry: &ProviderEntry,
    method: &Method,
    path: &str,
    headers: HeaderMap,
    body: Vec<u8>,
    error_sink: Option<&Mutex<ErrorStore>>,
) -> Result<(u16, HeaderMap, Vec<u8>), String> {
    let timeouts = UpstreamTimeoutConfig::default();
    forward_request_with_timeouts(
        client, error_sink, entry, method, path, headers, body, &timeouts,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn forward_request_with_timeouts(
    client: &reqwest::Client,
    error_sink: Option<&Mutex<ErrorStore>>,
    entry: &ProviderEntry,
    method: &Method,
    path: &str,
    headers: HeaderMap,
    body: Vec<u8>,
    timeouts: &UpstreamTimeoutConfig,
) -> Result<(u16, HeaderMap, Vec<u8>), String> {
    // Transport only, like `forward_response_with_timeouts`.
    let mut on_dispatch = || {};
    let response_header_wait_secs =
        timeouts.response_header_wait_secs(crate::context_gate::approximate_input_tokens(&body));
    let response = send_request(
        client,
        entry,
        DispatchSettings {
            support: &BindingParameterSupport::default(),
            prompt_caching: None,
            virtual_context: None,
            max_incomplete_event_bytes: None,
        },
        method,
        path,
        headers,
        body,
        error_sink,
        timeouts,
        response_header_wait_secs,
        &mut on_dispatch,
    )
    .await
    .map_err(|failure| failure.message)?;
    let status = response.status().as_u16();

    if is_upstream_error_status(status, entry) {
        let mut headers = response.headers().clone();
        let body =
            checked_response_body(response, &mut headers, timeouts.buffered_body_timeout_secs)
                .await
                .map_err(|error| {
                    let message = format!("upstream returned {status}; {error}");
                    capture_forward_error(error_sink, &entry.name, &message);
                    message
                })?;
        let msg = upstream_error_message(status, &body);
        capture_forward_error(error_sink, &entry.name, &msg);
        return Err(msg);
    }

    let mut headers = response.headers().clone();
    let body = checked_response_body(response, &mut headers, timeouts.buffered_body_timeout_secs)
        .await
        .inspect_err(|error| {
            capture_forward_error(error_sink, &entry.name, error);
        })?;

    Ok((status, headers, body))
}

pub(crate) fn upstream_error_message(status: u16, body: &[u8]) -> String {
    format!(
        "upstream returned {status}: {}",
        upstream_error_summary(status, body)
    )
}

/// Known, harmless plan/billing refusals. Each entry pairs the HTTP status
/// and a distinctive phrase from the provider's own error body with a fixed
/// ModelWarden sentence shown instead. Only the constant sentence is ever
/// emitted, so a false match cannot disclose anything the body contained: the
/// upstream text is never copied through. Unknown bodies stay withheld.
const KNOWN_PLAN_REFUSALS: [(u16, &str, &str); 2] = [
    (
        403,
        "An active OpenCode Go subscription is required to use Go models.",
        "OpenCode refused: this key has no active OpenCode Go subscription",
    ),
    (
        403,
        "OpenCode's free tier can only be used from within OpenCode.",
        "OpenCode refused: OpenCode's free tier only works inside OpenCode itself",
    ),
];

/// Map the bounded, lossy preview of an upstream error body to a fixed
/// ModelWarden sentence for a short allowlist of known plan/billing refusals.
/// Deliberately phrase-anchored: a body that merely mentions "subscription"
/// (or anything else) never matches, so unknown or adversarial bodies are
/// unaffected and keep the withheld diagnostic.
fn known_plan_refusal(status: u16, preview: &str) -> Option<&'static str> {
    KNOWN_PLAN_REFUSALS
        .iter()
        .find(|(probe_status, signal, _)| *probe_status == status && preview.contains(signal))
        .map(|(_, _, sentence)| *sentence)
}

/// Error bodies can echo arbitrary request data, even in a JSON `message`
/// field. Summarize before the shared diagnostic reaches retry messages,
/// ErrorStore, failover records or client-facing proxy failures. Raw response
/// bytes remain available to upstream classifiers and intentional passthrough.
fn upstream_error_summary(status: u16, body: &[u8]) -> String {
    if body.is_empty() {
        return "<empty body>".to_string();
    }

    let preview_len = body.len().min(MAX_UPSTREAM_ERROR_PREVIEW_BYTES);
    let preview = String::from_utf8_lossy(&body[..preview_len]);
    let compact = compact_whitespace(&preview);
    let compact_lower = compact.to_ascii_lowercase();

    if looks_like_html(&compact_lower) {
        if compact_lower.contains("cf_chl")
            || compact_lower.contains("enable javascript and cookies")
            || compact_lower.contains("cloudflare")
        {
            return format!(
                "HTML challenge page from upstream ({} bytes; likely Cloudflare/browser challenge)",
                body.len()
            );
        }
        return format!("HTML error page from upstream ({} bytes)", body.len());
    }

    if let Some(sentence) = known_plan_refusal(status, &compact) {
        return sentence.to_string();
    }

    // These labels contain no provider-controlled strings. In particular,
    // extracting and redacting known JSON keys cannot protect an echoed prompt
    // or an opaque credential embedded in otherwise ordinary prose.
    let diagnosis = match status {
        400 if body_matches_context_overflow(body) => "context limit exceeded",
        400 => "request rejected",
        401 => "credentials rejected",
        402 => "payment or credits required",
        403 => "access denied",
        404 => "resource not found",
        408 => "request timed out",
        409 => "request conflict",
        422 => "request validation failed",
        429 if body_matches_quota_signal(body) => "quota exhausted",
        429 => "rate limited",
        444 | 499 => "connection closed",
        500..=599 => "upstream service failure",
        _ => "upstream request failed",
    };
    format!(
        "{diagnosis} (upstream error body withheld; {} bytes)",
        body.len()
    )
}

fn compact_whitespace(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn looks_like_html(lowercase_preview: &str) -> bool {
    lowercase_preview.contains("<html")
        || lowercase_preview.contains("<!doctype html")
        || lowercase_preview.contains("<head")
        || lowercase_preview.contains("<body")
}

/// Whether the upstream error body begins with an HTML document prefix. Only
/// the first 512 bytes are read, so this is a prefix check and never a scan of
/// the whole body: a `<html` that appears later, or inside JSON text, does not
/// make the body an HTML page.
fn body_starts_like_html(body: &[u8]) -> bool {
    let head = &body[..body.len().min(512)];
    let text = String::from_utf8_lossy(head);
    let text = text.trim_start();
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let text = text.trim_start().to_ascii_lowercase();
    text.starts_with("<!doctype html") || text.starts_with("<html")
}

#[allow(clippy::too_many_arguments)]
async fn send_request(
    client: &reqwest::Client,
    entry: &ProviderEntry,
    settings: DispatchSettings<'_>,
    method: &Method,
    path: &str,
    headers: HeaderMap,
    body: Vec<u8>,
    error_sink: Option<&Mutex<ErrorStore>>,
    timeouts: &UpstreamTimeoutConfig,
    response_header_wait_secs: u64,
    on_dispatch: &mut (dyn FnMut() + Send),
) -> Result<reqwest::Response, UpstreamFailure> {
    let url = provider_url(entry, path);
    let prompt_cache_key = chatgpt_prompt_cache_key(entry, &body)
        .map(|key| scoped_chatgpt_prompt_cache_key(entry, &headers, &key));
    let body = provider_request_body_with_support(entry, settings.support, body);
    // Every send passes here (retries and transport flips too), so breakpoints follow the real path.
    let body = crate::prompt_caching::apply_to_outgoing_with_config(
        entry,
        path,
        settings.prompt_caching,
        body,
    );
    // Virtual context (`pi-vctx`): wrap silent empty tool results and apply
    // monotonic warm-prefix L3 paging when break-even / local-KV limits fire.
    // Returns the original body bytes untouched when nothing changed.
    let body = if let Some(vctx) = settings.virtual_context {
        if (vctx.policy.empty_result_wrapping || vctx.policy.paging_enabled)
            && let Ok(mut parsed) = serde_json::from_slice::<serde_json::Value>(&body)
        {
            let lower_name = entry.name.to_ascii_lowercase();
            let is_local_fixed_kv = matches!(entry.format, mw_core::types::ProviderFormat::Ollama)
                || lower_name.contains("ollama")
                || lower_name.contains("llama")
                || lower_name.contains("vllm");
            let stats = vctx.store.apply_to_request(
                vctx.session_key,
                &mut parsed,
                entry.format.clone(),
                is_local_fixed_kv,
                vctx.policy,
            );
            if stats.empty_results_wrapped > 0
                || stats.previously_paged_reapplied > 0
                || stats.newly_evicted_refs > 0
            {
                serde_json::to_vec(&parsed).unwrap_or(body)
            } else {
                body
            }
        } else {
            body
        }
    } else {
        body
    };
    let method = reqwest::Method::from_bytes(method.as_str().as_bytes()).map_err(|error| {
        capture_forward_error(error_sink, &entry.name, &format!("invalid method: {error}"));
        format!("invalid method: {error}")
    })?;
    let prepared = PreparedProviderRequest {
        method,
        url,
        headers,
        body,
        prompt_cache_key,
    };

    let (response, observed_digest) = send_prepared_request(
        client,
        entry,
        prepared.clone(),
        error_sink,
        timeouts,
        response_header_wait_secs,
        on_dispatch,
    )
    .await?;

    if response.status().as_u16() == 401
        && let Some(credential_ref) = oauth_credential_ref(entry)
    {
        tracing::info!(
            credential_ref = credential_ref,
            provider = entry.name,
            "Upstream 401 triggered forced OpenAI OAuth refresh",
        );
        let mode = observed_digest.map_or(
            crate::provider_auth::RefreshMode::ForceUnconditional,
            crate::provider_auth::RefreshMode::ForceIfDigestMatches,
        );
        let refresh = crate::provider_auth::refresh_openai_oauth_credential_with_mode(
            client,
            credential_ref,
            mode,
            60,
        );
        match tokio::time::timeout(
            Duration::from_secs(timeouts.response_header_timeout_secs),
            refresh,
        )
        .await
        {
            Ok(result) => {
                result.map_err(|error| {
                    let permanent =
                        error.kind != crate::provider_auth::OpenAiOAuthRefreshErrorKind::Transient;
                    let msg = format!("OpenAI OAuth refresh after upstream 401 failed: {error}");
                    capture_forward_error(error_sink, &entry.name, &msg);
                    if permanent {
                        UpstreamFailure::permanent_refusal(msg)
                    } else {
                        UpstreamFailure::from(msg)
                    }
                })?;
            }
            Err(_) => {
                let msg = format!(
                    "OpenAI OAuth refresh timeout after {}s",
                    timeouts.response_header_timeout_secs
                );
                capture_forward_error(error_sink, &entry.name, &msg);
                return Err(msg.into());
            }
        }
        let (retried, _) = send_prepared_request(
            client,
            entry,
            prepared.clone(),
            error_sink,
            timeouts,
            response_header_wait_secs,
            on_dispatch,
        )
        .await?;
        crate::request_shape::note_send(
            retried.status().as_u16(),
            &prepared.body,
            followed_redirect(&prepared.url, &retried),
        );
        return Ok(retried);
    }

    // The finalized bytes, for a bridged call's refused-send shape line.
    crate::request_shape::note_send(
        response.status().as_u16(),
        &prepared.body,
        followed_redirect(&prepared.url, &response),
    );
    Ok(response)
}

/// Whether reqwest followed a redirect to reach `response`: its final URL is
/// not the one the bytes were sent to (an unparsable one counts as moved).
fn followed_redirect(sent_url: &str, response: &reqwest::Response) -> bool {
    reqwest::Url::parse(sent_url).map_or(true, |url| &url != response.url())
}

#[derive(Clone)]
struct PreparedProviderRequest {
    method: reqwest::Method,
    url: String,
    headers: HeaderMap,
    body: Vec<u8>,
    prompt_cache_key: Option<String>,
}

pub(crate) fn is_safe_to_retry_request(method: &reqwest::Method, headers: &HeaderMap) -> bool {
    if matches!(
        method.as_str(),
        "GET" | "HEAD" | "OPTIONS" | "TRACE" | "PUT" | "DELETE"
    ) {
        return true;
    }
    ["idempotency-key", "x-idempotency-key"].iter().any(|name| {
        headers
            .get(*name)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| !v.trim().is_empty())
    })
}

pub(crate) fn is_pre_dispatch_connect_error(error: &reqwest::Error) -> bool {
    error.is_connect() || error.is_builder()
}

fn is_non_idempotent_ambiguous_status(status: u16, safe_to_retry: bool) -> bool {
    !safe_to_retry && status == 500
}

#[allow(clippy::too_many_arguments)]
async fn send_prepared_request(
    client: &reqwest::Client,
    entry: &ProviderEntry,
    prepared: PreparedProviderRequest,
    error_sink: Option<&Mutex<ErrorStore>>,
    timeouts: &UpstreamTimeoutConfig,
    response_header_wait_secs: u64,
    on_dispatch: &mut (dyn FnMut() + Send),
) -> Result<(reqwest::Response, Option<[u8; 32]>), UpstreamFailure> {
    let parsed_url = mw_core::egress::validate_http_url(
        &prepared.url,
        mw_core::egress::TrustZone::OperatorEndpoint,
        mw_core::egress::self_listener(),
    )
    .map_err(|reason| {
        let msg = format!("upstream endpoint refused: {reason}");
        capture_forward_error(error_sink, &entry.name, &msg);
        UpstreamFailure::from(msg)
    })?;
    let effective_client: std::borrow::Cow<'_, reqwest::Client> = if entry
        .post_quantum_key_exchange
        .is_some()
        || mw_core::egress::self_listener()
            .is_some_and(|addr| parsed_url.port_or_known_default() == Some(addr.port()))
    {
        let spec = mw_core::egress::ClientSpec::new(mw_core::egress::TrustZone::OperatorEndpoint)
            .with_connect_timeout(Duration::from_secs(timeouts.connect_timeout_secs))
            .with_pool_max_idle_per_host(32)
            .with_post_quantum(entry.post_quantum_key_exchange);
        match mw_core::egress::global_client_factory().client_for_url(parsed_url.as_str(), spec) {
            Ok((_, factory_client)) => std::borrow::Cow::Owned(factory_client),
            Err(reason) => {
                let msg = format!("upstream endpoint refused: {reason}");
                capture_forward_error(error_sink, &entry.name, &msg);
                return Err(msg.into());
            }
        }
    } else {
        std::borrow::Cow::Borrowed(client)
    };

    let safe_to_retry = is_safe_to_retry_request(&prepared.method, &prepared.headers);
    let request = effective_client
        .request(prepared.method, &prepared.url)
        .body(prepared.body);

    let (auth_material, observed_digest) = resolve_provider_auth_for_request(
        &effective_client,
        entry,
        timeouts,
        Some(&prepared.headers),
    )
    .await
    .inspect_err(|failure| {
        capture_forward_error(error_sink, &entry.name, failure.message());
    })?;
    let mut request =
        apply_client_headers_and_auth(request, entry, &prepared.headers, auth_material, &[]);
    request = request.header(header::ACCEPT_ENCODING, "identity");
    request = apply_provider_compat_headers(request, entry, prepared.prompt_cache_key.as_deref());
    let request = request.build().map_err(|error| {
        let msg = format!("request build failed: {}", reqwest_error_chain(error));
        capture_forward_error(error_sink, &entry.name, &msg);
        msg
    })?;
    claude_subscription_backstop(entry, &request).map_err(|msg| {
        capture_forward_error(error_sink, &entry.name, &msg);
        UpstreamFailure::permanent_refusal(msg)
    })?;
    let carries_credential = carries_claude_credential(&request);
    on_dispatch();

    let retry_request = request.try_clone();
    let started = std::time::Instant::now();
    let wait_budget = Duration::from_secs(response_header_wait_secs);
    let result = match tokio::time::timeout(
        wait_budget,
        execute_upstream(
            &effective_client,
            request,
            timeouts.connect_timeout_secs,
            entry.post_quantum_key_exchange,
        ),
    )
    .await
    {
        Ok(Err(UpstreamExecuteError::Reqwest(error)))
            if safe_to_retry
                && is_retryable_stale_transport_error(&error)
                && retry_request.is_some()
                && wait_budget
                    .checked_sub(started.elapsed())
                    .is_some_and(|remaining| !remaining.is_zero()) =>
        {
            let retry_request = retry_request.expect("checked is_some");
            let remaining = wait_budget.saturating_sub(started.elapsed());
            tracing::warn!(
                provider = %entry.name,
                error = %reqwest_error_chain(error),
                "upstream pre-headers transport error on pooled connection; retrying once immediately"
            );
            tokio::time::timeout(
                remaining,
                execute_upstream(
                    &effective_client,
                    retry_request,
                    timeouts.connect_timeout_secs,
                    entry.post_quantum_key_exchange,
                ),
            )
            .await
        }
        other => other,
    };

    match result {
        // Not relayed either: its Location would send the client there, and
        // credentials must never be replayed across any 3xx redirect.
        Ok(Ok(response)) if response.status().is_redirection() => {
            let reason = if carries_credential {
                CREDENTIAL_REDIRECT_REFUSED
            } else {
                PROVIDER_REDIRECT_REFUSED
            };
            let msg = format!(
                "provider '{}': {reason} (HTTP {})",
                entry.name,
                response.status().as_u16()
            );
            capture_forward_error(error_sink, &entry.name, &msg);
            Err(UpstreamFailure::permanent_refusal(msg))
        }
        Ok(Ok(response)) => Ok((response, observed_digest)),
        Ok(Err(UpstreamExecuteError::Reqwest(error))) => {
            let non_retryable = !safe_to_retry && !is_pre_dispatch_connect_error(&error);
            let msg = format!("request failed: {}", reqwest_error_chain(error));
            capture_forward_error(error_sink, &entry.name, &msg);
            Err(UpstreamFailure {
                non_retryable,
                ..UpstreamFailure::from(msg)
            })
        }
        Ok(Err(UpstreamExecuteError::Disallowed)) => {
            let msg = "upstream endpoint disallowed by egress policy".to_string();
            capture_forward_error(error_sink, &entry.name, &msg);
            Err(msg.into())
        }
        Err(_) => {
            let msg = format!(
                "response header timeout after {}s{}",
                response_header_wait_secs,
                scaled_timeout_suffix(
                    timeouts.response_header_timeout_secs,
                    response_header_wait_secs
                )
            );
            capture_forward_error(error_sink, &entry.name, &msg);
            Err(UpstreamFailure {
                non_retryable: !safe_to_retry,
                ..UpstreamFailure::from(msg)
            })
        }
    }
}

/// Whether a pre-headers `reqwest::Error` indicates a stale/reset pooled
/// connection (such as Cloudflare/Anthropic HTTP/2 `GOAWAY`/`RST_STREAM`
/// `PROTOCOL_ERROR` or peer EOF before response headers) that is safe for one
/// immediate retry on a fresh connection.
pub(crate) fn is_retryable_stale_transport_error(error: &reqwest::Error) -> bool {
    if !error.is_request()
        || error.is_connect()
        || error.is_timeout()
        || error.is_redirect()
        || error.is_builder()
        || error.is_status()
    {
        return false;
    }
    let mut matched_stale_cause = false;
    let mut source = error.source();
    while let Some(cause) = source {
        let lower = cause.to_string().to_ascii_lowercase();
        if lower.contains("invalid http") || lower.contains("parse") {
            return false;
        }
        if lower.contains("http2 error")
            || lower.contains("protocol error")
            || lower.contains("unspecific protocol error")
            || lower.contains("goaway")
            || lower.contains("stream no longer needed")
            || lower.contains("connection closed before message completed")
            || lower.contains("connection closed")
            || lower.contains("broken pipe")
            || lower.contains("connection reset")
            || lower.contains("unexpected end of file")
            || lower.contains("unexpected eof")
            || lower.contains("channel closed")
            || lower.contains("incomplete message")
        {
            matched_stale_cause = true;
        }
        source = cause.source();
    }
    matched_stale_cause
}

/// Remove the attached URL before formatting any transport diagnostic. The
/// resulting text is shared by client responses, Errors and failover logs.
/// The error and its causes without the request URL or the endpoint's host
/// (I052). Shared by request sends and stream reads, so no producer echoes
/// where the upstream lives.
pub(crate) fn reqwest_error_chain(error: reqwest::Error) -> String {
    let endpoint = error.url().cloned();
    let error = error.without_url();
    let mut messages = vec![error.to_string()];
    let mut source = error.source();
    while let Some(cause) = source {
        let message = cause.to_string();
        if !messages.iter().any(|existing| existing == &message) {
            messages.push(message);
        }
        source = cause.source();
    }
    redact_transport_detail(&messages.join(": "), endpoint.as_ref())
}

fn redact_transport_detail(text: &str, endpoint: Option<&reqwest::Url>) -> String {
    // Nested connector causes can repeat a URL with different casing or
    // escaping. Consume the full non-whitespace URL token, including quotes:
    // an apostrophe is legal in a path and must not leave its suffix exposed.
    let lower = text.to_ascii_lowercase();
    let mut detail = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(offset) = ["http://", "https://"]
        .iter()
        .filter_map(|scheme| lower[cursor..].find(scheme))
        .min()
    {
        let start = cursor + offset;
        let end = text[start..]
            .find(char::is_whitespace)
            .map_or(text.len(), |offset| start + offset);
        detail.push_str(&text[cursor..start]);
        detail.push_str("[redacted-endpoint]");
        cursor = end;
    }
    detail.push_str(&text[cursor..]);
    match endpoint.and_then(reqwest::Url::host_str) {
        Some(host) => redact_transport_host(&detail, host.trim_matches(['[', ']'])),
        None => detail,
    }
}

fn redact_transport_host(text: &str, host: &str) -> String {
    if host.is_empty() {
        return text.to_owned();
    }
    let lower = text.to_ascii_lowercase();
    let needle = host.to_ascii_lowercase();
    let ipv6 = host.contains(':');
    let host_character =
        |byte: u8| byte.is_ascii_alphanumeric() || b".-_".contains(&byte) || (ipv6 && byte == b':');
    let bytes = lower.as_bytes();
    let mut redacted = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, _) in lower.match_indices(&needle) {
        let end = start + needle.len();
        let continues_before = start
            .checked_sub(1)
            .and_then(|i| bytes.get(i))
            .is_some_and(|b| host_character(*b));
        let continues_after = bytes.get(end).is_some_and(|b| {
            if *b == b'.' {
                // A final period can be sentence punctuation or the DNS root
                // dot; a following label belongs to a different hostname.
                bytes.get(end + 1).is_some_and(|next| host_character(*next))
            } else {
                host_character(*b)
            }
        });
        if continues_before || continues_after {
            continue;
        }
        redacted.push_str(&text[cursor..start]);
        redacted.push_str("[redacted-endpoint]");
        cursor = end;
    }
    redacted.push_str(&text[cursor..]);
    redacted
}

fn provider_url(entry: &ProviderEntry, path: &str) -> String {
    if path == "/api/chat" && crate::native_ollama::native_endpoint(entry) {
        return entry.endpoint.clone();
    }
    if crate::native_gemini::native_endpoint(entry)
        && reqwest::Url::parse(&entry.endpoint).is_ok_and(|url| url.path() == path)
    {
        return entry.endpoint.clone();
    }
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    if is_chatgpt_subscription_responses_endpoint(entry, &path) {
        return chatgpt_subscription_responses_url(entry.endpoint.trim_end_matches('/'));
    }
    endpoint_url(&entry.endpoint, &path)
}

/// The resource URL for `path` on a configured endpoint, without the
/// per-entry special cases above. The Judge builds its Messages URL with it
/// (`judge_subscription`), so both paths agree on bases with or without `/v1`.
///
/// Parses via `reqwest::Url` so query parameters on the configured endpoint
/// (such as Azure OpenAI's `?api-version=2024-10-21`) are preserved intact
/// instead of being corrupted by raw string concatenation.
pub fn endpoint_url(endpoint: &str, path: &str) -> String {
    let trimmed = endpoint.trim();
    let (raw_path, path_query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    let path = if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        format!("/{raw_path}")
    };
    let path_without_leading_slash = path.trim_start_matches('/');

    if let Ok(mut url) = reqwest::Url::parse(trimmed) {
        let existing = url.path().trim_end_matches('/');
        // Full-path transport endpoints (…/v1/chat/completions, …/v4/messages,
        // …/v2/responses, …) must not double the completion path when the
        // incoming request path is appended. Strip the trailing completion
        // segment first so the version logic below can re-attach the resource
        // path exactly once. (`crate::model_discovery` shares the same rule for
        // catalog URL derivation.)
        let normalized_path = crate::model_discovery::strip_completion_path_suffix(existing);
        let new_path = if !path_without_leading_slash.is_empty()
            && normalized_path.ends_with(path_without_leading_slash)
        {
            normalized_path.to_string()
        } else if let Some(resource_path) = versioned_resource_path(normalized_path, &path) {
            format!("{normalized_path}{resource_path}")
        } else if normalized_path.contains("/deployments/")
            && let Some(resource_path) = path.strip_prefix("/v1/")
        {
            format!("{normalized_path}/{resource_path}")
        } else {
            format!("{normalized_path}{path}")
        };
        url.set_path(&new_path);
        if let Some(extra_query) = path_query.filter(|q| !q.is_empty()) {
            let merged = match url.query().filter(|q| !q.is_empty()) {
                Some(existing_query) => format!("{existing_query}&{extra_query}"),
                None => extra_query.to_string(),
            };
            url.set_query(Some(&merged));
        }
        return url.to_string();
    }

    let endpoint = trimmed.trim_end_matches('/');
    let normalized = crate::model_discovery::strip_completion_path_suffix(endpoint);

    if normalized.ends_with(path_without_leading_slash) {
        return normalized.to_string();
    }

    if let Some(resource_path) = versioned_resource_path(normalized, &path) {
        return format!("{normalized}{resource_path}");
    }

    format!("{normalized}{path}")
}

fn is_chatgpt_subscription_responses_endpoint(entry: &ProviderEntry, path: &str) -> bool {
    matches!(entry.format, ProviderFormat::OpenAIResponses)
        && path == "/v1/responses"
        && is_chatgpt_subscription_backend(entry)
}

pub(crate) fn is_chatgpt_subscription_backend(entry: &ProviderEntry) -> bool {
    entry.chatgpt_subscription
}

pub(crate) fn chatgpt_subscription_responses_url(endpoint: &str) -> String {
    let endpoint = endpoint.trim_end_matches('/');
    if endpoint.ends_with("/codex/responses") {
        return endpoint.to_string();
    }
    if endpoint.ends_with("/codex") {
        return format!("{endpoint}/responses");
    }
    if endpoint.ends_with("/backend-api") {
        return format!("{endpoint}/codex/responses");
    }
    format!("{endpoint}/codex/responses")
}

fn versioned_resource_path(endpoint: &str, path: &str) -> Option<String> {
    let resource = path.strip_prefix("/v1/")?;
    endpoint_last_segment(endpoint)
        .filter(|segment| is_version_segment(segment))
        .map(|_| format!("/{resource}"))
}

fn endpoint_last_segment(endpoint: &str) -> Option<&str> {
    endpoint
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|segment| !segment.is_empty())
}

fn is_version_segment(segment: &str) -> bool {
    let segment = segment.to_ascii_lowercase();
    let Some(rest) = segment.strip_prefix('v') else {
        return false;
    };
    rest.chars().next().is_some_and(|ch| ch.is_ascii_digit())
        && rest
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
}

/// Model sent to the upstream when the request carries a model field.
/// Empty configured overrides preserve the client's raw model spelling.
pub(crate) fn upstream_request_model<'a>(
    entry: &'a ProviderEntry,
    requested_model: &'a str,
) -> &'a str {
    let configured_model = entry.model.trim();
    if configured_model.is_empty() {
        requested_model
    } else {
        configured_model
    }
}

/// OpenAI's own API accepts the Chat Completions `developer` role. Every other
/// OpenAI-compatible upstream is treated as not accepting it (a live pi call
/// on the OpenCode Go route got HTTP 400 for that role). The comparison is on
/// the parsed URL host, so a look-alike such as `api.openai.com.evil.example`
/// is not mistaken for OpenAI.
fn endpoint_accepts_developer_role(endpoint: &str) -> bool {
    endpoint_is_openai_host(endpoint)
}

/// Host-only check for the `developer`-role rewrite: the parsed URL's host is
/// exactly `api.openai.com`. Deliberately looser than
/// [`endpoint_is_enforced_openai_api`], which is the security-relevant one.
pub(crate) fn endpoint_is_openai_host(endpoint: &str) -> bool {
    reqwest::Url::parse(endpoint.trim())
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|host| host == "api.openai.com")
}

/// Host check for Amazon Bedrock endpoints so Anthropic-format prompt caching
/// (`cache_control` injection) never runs against Bedrock endpoints.
pub(crate) fn endpoint_is_bedrock(endpoint: &str) -> bool {
    reqwest::Url::parse(endpoint.trim())
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|host| {
            host.starts_with("bedrock") || host.contains(".bedrock.") || host.contains("-bedrock.")
        })
}

/// True only for OpenAI's own API base, as used by the strict
/// structured-output guarantee (`request_analysis::strict_binding_support`).
///
/// Every property is read from the parsed URL, never from the binding's name,
/// alias or display label, and all of them must hold:
///
/// - scheme exactly `https` (a plaintext base is not OpenAI's API);
/// - no userinfo — `https://api.openai.com@evil.example.test/` and
///   `https://user@api.openai.com/` are not OpenAI;
/// - host exactly `api.openai.com` after lowercasing, with no trailing dot
///   (the `api.openai.com.` FQDN form is refused deliberately; the exact
///   comparison on the parsed host already excludes it, pinned in
///   `request_analysis`);
/// - the default port: none, or an explicit `443`.
///
/// A look-alike such as `https://api.openai.com.example.test/`,
/// `https://evil.example.test/api.openai.com/` or
/// `https://api.openai.com:8443/` is therefore never treated as OpenAI.
pub(crate) fn endpoint_is_enforced_openai_api(endpoint: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(endpoint.trim()) else {
        return false;
    };
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none_or(|port| port == 443)
        && url.host_str().is_some_and(|host| host == "api.openai.com")
}

/// Rewrite Chat Completions messages with `role: "developer"` to
/// `role: "system"` for an upstream that does not accept the role. Content and
/// message order are untouched; returns true when a role changed.
fn map_developer_roles_to_system(
    entry: &ProviderEntry,
    object: &mut serde_json::Map<String, serde_json::Value>,
) -> bool {
    if entry.transparent_forward
        || entry.format != ProviderFormat::OpenAI
        || endpoint_accepts_developer_role(&entry.endpoint)
    {
        return false;
    }
    let Some(messages) = object
        .get_mut("messages")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return false;
    };
    let mut changed = false;
    for message in messages {
        let Some(message) = message.as_object_mut() else {
            continue;
        };
        if message.get("role").and_then(serde_json::Value::as_str) == Some("developer") {
            message.insert(
                "role".to_string(),
                serde_json::Value::String("system".to_string()),
            );
            changed = true;
        }
    }
    changed
}

/// Mistral's own API (`api.mistral.ai`, `codestral.mistral.ai`). Like
/// [`endpoint_accepts_developer_role`], the comparison is on the parsed host,
/// so a look-alike host is not mistaken for Mistral.
pub(crate) fn is_mistral_endpoint(endpoint: &str) -> bool {
    reqwest::Url::parse(endpoint.trim())
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|host| host == "api.mistral.ai" || host == "codestral.mistral.ai")
}

/// OpenAI Chat fields that never change the generated output and that
/// Mistral's Chat endpoint refuses with 422 `extra_forbidden` (live,
/// 2026-10-31). `prompt_cache_key` is already stripped for every strict
/// OpenAI-compatible upstream.
const MISTRAL_REFUSED_OPENAI_FIELDS: &[&str] = &["store", "user", "safety_identifier", "verbosity"];

/// Adapt an OpenAI Chat Completions body to Mistral's dialect: drop the
/// storage/tracking fields and the Responses-only `verbosity` control it
/// refuses, send the reply limit as `max_tokens`
/// (keeping the smaller limit when a client sent both) and the seed as
/// `random_seed`. Every other field — including `response_format` — is
/// forwarded unchanged, so Mistral still refuses a genuinely unsupported
/// control. Like the parameter drops this is
/// compatibility, not safety rewriting, so it also applies to transparent
/// forwarding. Returns true when the body changed.
fn apply_mistral_chat_dialect(
    entry: &ProviderEntry,
    object: &mut serde_json::Map<String, serde_json::Value>,
) -> bool {
    if entry.format != ProviderFormat::OpenAI || !is_mistral_endpoint(&entry.endpoint) {
        return false;
    }
    let mut changed = false;
    for field in MISTRAL_REFUSED_OPENAI_FIELDS {
        changed |= object.remove(*field).is_some();
    }
    if let Some(limit) = object.remove("max_completion_tokens") {
        changed = true;
        let smaller = match (
            object.get("max_tokens").and_then(serde_json::Value::as_u64),
            limit.as_u64(),
        ) {
            (Some(existing), Some(limit)) => Some(existing.min(limit).into()),
            // A numeric limit wins over a missing or non-numeric `max_tokens`
            // (e.g. `null`), so the client's real limit reaches Mistral.
            (None, Some(_)) => Some(limit),
            (None, None) if !object.contains_key("max_tokens") => Some(limit),
            _ => None,
        };
        if let Some(smaller) = smaller {
            object.insert("max_tokens".to_string(), smaller);
        }
    }
    if let Some(seed) = object.remove("seed") {
        changed = true;
        object.entry("random_seed").or_insert(seed);
    }
    changed
}

#[cfg(test)]
fn provider_request_body(entry: &ProviderEntry, body: Vec<u8>) -> Vec<u8> {
    provider_request_body_with_support(entry, &BindingParameterSupport::default(), body)
}

/// Finalize one binding's request. `support` carries the parameters this
/// binding explicitly cannot take (operator declaration first, then a Known
/// discovery snapshot); an explicit `false` drops the parameter so failover
/// gives each binding its own treatment. Unknown keeps it.
pub(crate) fn provider_request_body_with_support(
    entry: &ProviderEntry,
    support: &BindingParameterSupport,
    body: Vec<u8>,
) -> Vec<u8> {
    // Check format and model-override before deserializing JSON to avoid
    // unnecessary parsing when neither is needed.
    let is_strict = is_strict_openai_compatible(&entry.format);
    let is_chatgpt_subscription = is_chatgpt_subscription_backend(entry);
    let configured_model = upstream_request_model(entry, "");
    let has_model_override = !configured_model.is_empty();

    // Profile-driven proceed condition: only when a thinking profile exists
    // AND the raw bytes plausibly carry an effort field do we pay for a
    // parse. The legacy conditions above are never subject to this peek.
    // Transparent-forward bindings (disabled proxy) never rewrite.
    let profile_may_apply = !entry.transparent_forward
        && entry.thinking_profile.is_some()
        && body_mentions_effort(&body);
    // A binding with nothing to drop never pays for the parameter pass.
    // Parameter compatibility is routing, not safety rewriting: it applies
    // even when the proxy itself is disabled and forwarding is transparent.
    let may_drop_parameters = support.has_drops();

    if !is_chatgpt_subscription
        && !is_strict
        && !has_model_override
        && !profile_may_apply
        && !may_drop_parameters
    {
        return body;
    }

    let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return body;
    };
    if !value.is_object() {
        return body;
    }

    let mut changed = false;
    if is_chatgpt_subscription {
        normalize_chatgpt_subscription_request_value(&mut value);
        changed = true;
    }

    let Some(object) = value.as_object_mut() else {
        return body;
    };

    let keep_native_prompt_cache_key =
        endpoint_is_openai_host(&entry.endpoint) && !is_chatgpt_subscription;
    // Check if any mutating operation is actually required on this body.
    let needs_stripping = (is_strict || is_chatgpt_subscription)
        && object
            .keys()
            .any(|k| should_strip_client_field(k, keep_native_prompt_cache_key));
    let needs_model_override = {
        has_model_override
            && object
                .keys()
                .any(|k| normalize_json_key(k).eq_ignore_ascii_case("model"))
    };
    // Runs on every parsed body (cheap); reports whether the thinking
    // profile rewrote anything. ChatGPT-subscription default-effort
    // injection therefore also flows through the resolver.
    let thinking_changed = apply_thinking_profile_to_request(entry, object);
    let developer_changed = map_developer_roles_to_system(entry, object);
    if developer_changed {
        tracing::debug!(
            provider = %entry.name,
            "mapped the chat developer role to system for this upstream"
        );
    }
    let dropped_parameters = if may_drop_parameters {
        drop_unsupported_parameters(object, support)
    } else {
        Vec::new()
    };
    let dialect_changed = apply_mistral_chat_dialect(entry, object);
    if dialect_changed {
        tracing::debug!(
            provider = %entry.name,
            "adapted OpenAI-only Chat fields to Mistral's Chat Completions schema"
        );
    }

    if !changed
        && !needs_stripping
        && !needs_model_override
        && !thinking_changed
        && !developer_changed
        && !dialect_changed
        && dropped_parameters.is_empty()
    {
        return body;
    }

    // Normalize before model override so stripped fields don't affect override.
    // Permissive (non-strict, non-ChatGPT) providers keep client compatibility fields.
    if is_strict || is_chatgpt_subscription {
        normalize_request_fields(object, keep_native_prompt_cache_key);
    }

    if needs_model_override {
        object.insert(
            "model".to_string(),
            serde_json::Value::String(configured_model.to_string()),
        );
    }

    for parameter in &dropped_parameters {
        tracing::debug!(
            provider = %entry.name,
            parameter = %parameter,
            "dropped a parameter this binding explicitly cannot take"
        );
    }

    serde_json::to_vec(&value).unwrap_or(body)
}

/// Remove each parameter the binding explicitly lacks. Only an actual
/// removal counts, so a body without these fields is returned byte-identical.
/// `top_p` is not dropped: nothing documents `temperature: false` as covering
/// it. Web search is not a single parameter (it is a tools entry /
/// `web_search_options` object), so it stays out of this pass.
fn drop_unsupported_parameters(
    object: &mut serde_json::Map<String, serde_json::Value>,
    support: &BindingParameterSupport,
) -> Vec<&'static str> {
    let mut dropped = Vec::new();
    if support.temperature == Some(false) {
        if object.remove("temperature").is_some() {
            dropped.push("temperature");
        }
        if let Some(generation_config) = object
            .get_mut("generationConfig")
            .and_then(|value| value.as_object_mut())
            && generation_config.remove("temperature").is_some()
        {
            dropped.push("generationConfig.temperature");
        }
        if let Some(options) = object
            .get_mut("options")
            .and_then(|value| value.as_object_mut())
            && options.remove("temperature").is_some()
        {
            dropped.push("options.temperature");
        }
    }
    if support.parallel_tool_calls == Some(false) && object.remove("parallel_tool_calls").is_some()
    {
        dropped.push("parallel_tool_calls");
    }
    if support.verbosity == Some(false) {
        if object.remove("verbosity").is_some() {
            dropped.push("verbosity");
        }
        if let Some(text) = object
            .get_mut("text")
            .and_then(|value| value.as_object_mut())
            && text.remove("verbosity").is_some()
        {
            dropped.push("text.verbosity");
        }
    }
    dropped
}

/// Cheap byte-level pre-peek: does the body plausibly contain any effort
/// spelling? False positives cost one wasted parse; the JSON keys are
/// case-sensitive so exact-byte search is sufficient.
fn body_mentions_effort(body: &[u8]) -> bool {
    crate::thinking_profiles::EFFORT_FIELD_TOKENS
        .iter()
        .any(|token| body.windows(token.len()).any(|window| window == *token))
}

/// Resolve every effort field in the request against the entry's thinking
/// profile. Returns true when the body was rewritten.
fn apply_thinking_profile_to_request(
    entry: &ProviderEntry,
    object: &mut serde_json::Map<String, serde_json::Value>,
) -> bool {
    if entry.transparent_forward {
        return false;
    }
    let Some(profile) = entry.thinking_profile.as_ref() else {
        return false;
    };
    let mut changed = apply_profile_to_fields(profile, entry, object, &TOP_LEVEL_EFFORT_KEYS);

    if let Some(reasoning) = object.get_mut("reasoning").and_then(|v| v.as_object_mut()) {
        let nested_changed = apply_profile_to_fields(profile, entry, reasoning, &["effort"]);
        changed |= nested_changed;
    }
    if object
        .get("reasoning")
        .and_then(serde_json::Value::as_object)
        .is_some_and(serde_json::Map::is_empty)
    {
        object.remove("reasoning");
    }
    changed
}

const TOP_LEVEL_EFFORT_KEYS: [&str; 2] = ["reasoning_effort", "reasoningEffort"];

/// Outcome of resolving one client effort value against a binding profile.
struct EffortOutcome {
    desired: mw_core::thinking::ThinkingLevel,
    applied: mw_core::thinking::ThinkingLevel,
    /// The wire value, or `None` when the binding removes the effort field.
    wire: Option<String>,
}

/// Resolve one raw client effort against the binding profile exactly as the
/// forwarding path applies it (shared by forwarding and trace recording).
/// `None` means the value passes through untouched: an unknown level name or
/// an empty profile.
fn resolve_effort_for_entry(
    profile: &mw_core::thinking::ThinkingProfile,
    entry: &ProviderEntry,
    raw: &str,
) -> Option<EffortOutcome> {
    use mw_core::thinking::{WireLevel, resolve_with};

    // Unknown level names pass through untouched; strip-retry (task 6) is the
    // safety net for models that reject them.
    let desired = mw_core::thinking::ThinkingLevel::parse(raw.trim())?;
    let (applied, wire) = resolve_with(desired, profile, entry.thinking_rounding)?;
    let wire = match wire {
        WireLevel::Str(mut wire) => {
            // `ultra` is a Codex orchestration preset, not a valid ChatGPT
            // subscription API effort. Discovery normally removes that alias
            // before profiles reach forwarding, but keep a final per-binding
            // guard here so stale learned or externally supplied profiles can
            // never put the invalid literal on the ChatGPT wire.
            if is_chatgpt_subscription_backend(entry) && wire.eq_ignore_ascii_case("ultra") {
                wire = "max".to_string();
                tracing::debug!(
                    entry = %entry.name,
                    model = %entry.model,
                    desired = desired.as_str(),
                    applied = applied.as_str(),
                    "translated Codex Ultra orchestration effort to ChatGPT API max"
                );
            }
            Some(wire)
        }
        WireLevel::RemoveField => None,
    };
    Some(EffortOutcome {
        desired,
        applied,
        wire,
    })
}

/// Apply the profile to each present effort key inside `container`.
fn apply_profile_to_fields(
    profile: &mw_core::thinking::ThinkingProfile,
    entry: &ProviderEntry,
    container: &mut serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> bool {
    let mut changed = false;
    for key in keys {
        let owned_key = (*key).to_string();
        let Some(raw) = container
            .get(&owned_key)
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let Some(outcome) = resolve_effort_for_entry(profile, entry, raw) else {
            continue;
        };
        if outcome.applied != outcome.desired {
            // INFO, not debug: an adjusted effort changes what the upstream
            // model does, so it must be visible at the default log level.
            tracing::info!(
                entry = %entry.name,
                model = %entry.model,
                desired = outcome.desired.as_str(),
                applied = outcome.applied.as_str(),
                field_removed = outcome.wire.is_none(),
                "reasoning effort adjusted for the binding's supported levels"
            );
        }
        match outcome.wire {
            Some(wire) => {
                if raw != wire {
                    container.insert((*key).to_string(), serde_json::Value::String(wire));
                    changed = true;
                }
            }
            None => {
                container.remove(*key);
                changed = true;
            }
        }
    }
    changed
}

/// Record how `entry` resolves the client's reasoning effort, for Trace and
/// Session Replay. Uses the same keys and resolution as forwarding: the nested
/// `reasoning.effort` first, then the top-level spellings. `None` when the
/// client sent no effort.
pub(crate) fn reasoning_effort_resolution(
    entry: &ProviderEntry,
    client_body: Option<&serde_json::Value>,
) -> Option<mw_core::observability::ReasoningEffortResolution> {
    use mw_core::observability::ReasoningEffortResolution as Resolution;

    let body = client_body?;
    let object = body.as_object()?;
    let raw = object
        .get("reasoning")
        .and_then(serde_json::Value::as_object)
        .and_then(|reasoning| reasoning.get("effort"))
        .into_iter()
        .chain(
            TOP_LEVEL_EFFORT_KEYS
                .iter()
                .filter_map(|key| object.get(*key)),
        )
        .find_map(serde_json::Value::as_str)
        .or_else(|| {
            if entry.transparent_forward
                || entry.format == mw_core::types::ProviderFormat::Anthropic
            {
                return body
                    .pointer("/output_config/effort")
                    .and_then(serde_json::Value::as_str);
            }
            crate::thinking_wire::bridged_messages_effort(body)
        })?;
    let requested = Resolution::recorded_effort(raw);
    let outcome = if entry.transparent_forward {
        None
    } else {
        entry
            .thinking_profile
            .as_ref()
            .and_then(|profile| resolve_effort_for_entry(profile, entry, raw))
    };
    Some(match outcome {
        // Passed through unchanged: no profile, transparent forwarding, an
        // unknown level name, or an empty profile.
        None => Resolution {
            wire: Some(requested.clone()),
            requested,
            applied: None,
            adjusted: false,
            field_removed: false,
            catalog_import: None,
        },
        Some(outcome) => Resolution {
            requested,
            applied: Some(outcome.applied.as_str().to_owned()),
            adjusted: outcome.applied != outcome.desired,
            field_removed: outcome.wire.is_none(),
            wire: outcome.wire.as_deref().map(Resolution::recorded_wire),
            // The catalog shaped this effort (I042.4): record which import.
            catalog_import: entry
                .thinking_profile
                .as_ref()
                .and_then(|profile| profile.catalog.as_ref())
                .map(|mapping| mapping.fetched_at.clone()),
        },
    })
}

fn chatgpt_prompt_cache_key(entry: &ProviderEntry, body: &[u8]) -> Option<String> {
    if !is_chatgpt_subscription_backend(entry) {
        return None;
    }
    let value = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    let object = value.as_object()?;
    object.iter().find_map(|(key, value)| {
        if normalizes_to_stripped_field(key) {
            value
                .as_str()
                .filter(|value| !value.trim().is_empty())
                .map(str::to_owned)
        } else {
            None
        }
    })
}

/// Derive a domain-separated, principal-scoped SHA-256 hex digest from a
/// client's `prompt_cache_key` so distinct clients sharing a ChatGPT
/// subscription credential cannot collide on upstream `conversation_id` or
/// `session_id` headers. Raw client values and credentials are never emitted.
fn scoped_chatgpt_prompt_cache_key(
    entry: &ProviderEntry,
    client_headers: &HeaderMap,
    prompt_cache_key: &str,
) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"mw_chatgpt_prompt_cache_v1\0");
    hasher.update(entry.endpoint.as_bytes());
    hasher.update(b"\0");
    hasher.update(
        entry
            .account_ref
            .as_deref()
            .unwrap_or(&entry.name)
            .as_bytes(),
    );
    hasher.update(b"\0");
    for name in [
        "x-modelwarden-client-key",
        "x-api-key",
        "authorization",
        "x-client-id",
        "x-tenant-id",
    ] {
        hasher.update(name.as_bytes());
        hasher.update(b"=");
        if let Some(value) = client_headers.get(name) {
            hasher.update(value.as_bytes());
        }
        hasher.update(b"\0");
    }
    hasher.update(prompt_cache_key.as_bytes());
    format!("{:x}", hasher.finalize())
}

const CHATGPT_SUBSCRIPTION_INSTRUCTIONS: &str = "You are serving an OpenAI-compatible coding client through ModelWarden. Return normal Responses API output. Preserve tool-call semantics, emit function_call items when tools are needed, and do not mention this bridge unless explicitly asked.";

pub(crate) fn normalize_chatgpt_subscription_request_value(value: &mut serde_json::Value) {
    let Some(object) = value.as_object_mut() else {
        return;
    };

    let options = take_chatgpt_client_options(object);
    object.insert("store".into(), serde_json::Value::Bool(false));
    object.insert("stream".into(), serde_json::Value::Bool(true));
    object.remove("temperature");
    object.remove("top_k");
    object.remove("seed");
    object.remove("presence_penalty");
    object.remove("frequency_penalty");
    object.remove("max_output_tokens");
    object.remove("max_completion_tokens");
    object.remove("max_tokens");
    object.remove("stream_options");
    object.remove("logprobs");
    object.remove("top_logprobs");
    object.remove("n");

    ensure_chatgpt_include(object);
    ensure_chatgpt_reasoning(object, options.as_ref());
    ensure_chatgpt_text(object, options.as_ref());
    object
        .entry("instructions")
        .or_insert_with(|| serde_json::Value::String(CHATGPT_SUBSCRIPTION_INSTRUCTIONS.into()));

    if let Some(input) = object.get_mut("input") {
        normalize_chatgpt_input(input);
    }
}

fn take_openai_provider_options(
    object: &mut serde_json::Map<String, serde_json::Value>,
) -> Option<serde_json::Value> {
    let options = object
        .remove("providerOptions")
        .or_else(|| object.remove("provider_options"))?;
    options
        .get("openai")
        .cloned()
        .or_else(|| options.get("openAI").cloned())
        .or(Some(options))
}

fn take_chatgpt_client_options(
    object: &mut serde_json::Map<String, serde_json::Value>,
) -> Option<serde_json::Value> {
    let mut options = take_openai_provider_options(object).unwrap_or_else(|| serde_json::json!({}));
    if !options.is_object() {
        options = serde_json::json!({});
    }

    for key in [
        "reasoningEffort",
        "reasoning_effort",
        "effort",
        "reasoningSummary",
        "reasoning_summary",
        "summary",
        "textVerbosity",
        "text_verbosity",
        "verbosity",
    ] {
        if let Some(value) = object.remove(key)
            && !value.is_null()
            && let Some(map) = options.as_object_mut()
        {
            map.entry(key.to_string()).or_insert(value);
        }
    }

    if options.as_object().is_some_and(|map| !map.is_empty()) {
        Some(options)
    } else {
        None
    }
}

fn ensure_chatgpt_include(object: &mut serde_json::Map<String, serde_json::Value>) {
    let include = object
        .entry("include")
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    let Some(values) = include.as_array_mut() else {
        *include = serde_json::Value::Array(vec![serde_json::Value::String(
            "reasoning.encrypted_content".into(),
        )]);
        return;
    };
    if !values
        .iter()
        .any(|value| value.as_str() == Some("reasoning.encrypted_content"))
    {
        values.push(serde_json::Value::String(
            "reasoning.encrypted_content".into(),
        ));
    }
}

fn ensure_chatgpt_reasoning(
    object: &mut serde_json::Map<String, serde_json::Value>,
    options: Option<&serde_json::Value>,
) {
    let reasoning = object
        .entry("reasoning")
        .or_insert_with(|| serde_json::json!({}));
    if !reasoning.is_object() {
        *reasoning = serde_json::json!({});
    }
    let reasoning = reasoning.as_object_mut().expect("reasoning must be object");
    let effort = option_string(options, &["reasoningEffort", "reasoning_effort", "effort"])
        .unwrap_or_else(|| "medium".to_string());
    reasoning
        .entry("effort")
        .or_insert_with(|| serde_json::Value::String(effort));
    let summary = option_string(
        options,
        &["reasoningSummary", "reasoning_summary", "summary"],
    )
    .unwrap_or_else(|| "auto".to_string());
    reasoning
        .entry("summary")
        .or_insert_with(|| serde_json::Value::String(summary));
}

fn ensure_chatgpt_text(
    object: &mut serde_json::Map<String, serde_json::Value>,
    options: Option<&serde_json::Value>,
) {
    let text = object
        .entry("text")
        .or_insert_with(|| serde_json::json!({}));
    if !text.is_object() {
        *text = serde_json::json!({});
    }
    let text = text.as_object_mut().expect("text must be object");
    let verbosity = option_string(options, &["textVerbosity", "text_verbosity", "verbosity"])
        .unwrap_or_else(|| "medium".to_string());
    text.entry("verbosity")
        .or_insert_with(|| serde_json::Value::String(verbosity));
}

fn option_string(options: Option<&serde_json::Value>, keys: &[&str]) -> Option<String> {
    let options = options?;
    keys.iter()
        .find_map(|key| options.get(*key).and_then(serde_json::Value::as_str))
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
}

fn normalize_chatgpt_input(input: &mut serde_json::Value) {
    let Some(items) = input.as_array_mut() else {
        strip_recursive_id_fields(input);
        return;
    };
    let mut normalized = Vec::with_capacity(items.len());
    let mut seen_call_ids = Vec::<String>::new();

    for mut item in std::mem::take(items) {
        strip_recursive_id_fields(&mut item);
        if item.get("type").and_then(serde_json::Value::as_str) == Some("item_reference") {
            continue;
        }

        match item.get("type").and_then(serde_json::Value::as_str) {
            Some("function_call") => {
                if let Some(call_id) = item
                    .get("call_id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|call_id| !call_id.is_empty())
                {
                    seen_call_ids.push(call_id.to_string());
                }
                normalized.push(item);
            }
            Some("function_call_output") => {
                let call_id = item
                    .get("call_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                if call_id.is_empty() || !seen_call_ids.iter().any(|known| known == call_id) {
                    normalized.push(function_output_as_user_message(&item));
                } else {
                    normalized.push(item);
                }
            }
            _ => normalized.push(item),
        }
    }

    *items = normalized;
}

fn function_output_as_user_message(item: &serde_json::Value) -> serde_json::Value {
    let call_id = item
        .get("call_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    let output = item
        .get("output")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| {
            item.get("output")
                .map_or_else(String::new, ToString::to_string)
        });
    serde_json::json!({
        "role": "user",
        "content": [{
            "type": "input_text",
            "text": format!("Tool output for {call_id}: {output}")
        }]
    })
}

fn strip_recursive_id_fields(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(object) => {
            object.remove("id");
            for value in object.values_mut() {
                strip_recursive_id_fields(value);
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                strip_recursive_id_fields(value);
            }
        }
        _ => {}
    }
}

/// Normalizes a JSON key by stripping zero-width characters and applying NFKC.
fn normalize_json_key(key: &str) -> String {
    key.chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{034F}' | '\u{061C}'
            )
        })
        .collect::<String>()
        .nfkc()
        .collect()
}

/// Returns `true` when the key, after NFKC Unicode normalization, matches one
/// of the `STRIPPED_CLIENT_FIELDS`.  This catches Unicode homoglyph bypass
/// attempts (e.g. Cyrillic U+0440 where ASCII `p` is expected).
fn normalizes_to_stripped_field(key: &str) -> bool {
    let normalized = normalize_json_key(key);
    STRIPPED_CLIENT_FIELDS
        .iter()
        .any(|f| normalized.eq_ignore_ascii_case(f))
}

fn should_strip_client_field(key: &str, keep_native_prompt_cache_key: bool) -> bool {
    normalizes_to_stripped_field(key)
        && !(keep_native_prompt_cache_key && key == "prompt_cache_key")
}

/// Normalize the outgoing request by stripping fields that are meaningful to
/// the client/proxy but invalid for the upstream provider's schema.
///
/// Native OpenAI API (`api.openai.com`) accepts documented snake_case
/// `prompt_cache_key`; other OpenAI-compatible gateways reject unrecognized
/// fields, so they are stripped there (and non-exact variants like
/// `promptCacheKey` or lookalikes are always stripped on strict bindings).
fn normalize_request_fields(
    object: &mut serde_json::Map<String, serde_json::Value>,
    keep_native_prompt_cache_key: bool,
) {
    let keys_to_strip: Vec<String> = object
        .keys()
        .filter(|k| should_strip_client_field(k, keep_native_prompt_cache_key))
        .cloned()
        .collect();

    if keys_to_strip.is_empty() {
        return;
    }

    for field in &keys_to_strip {
        object.remove(field.as_str());
    }

    tracing::info!(
        stripped = keys_to_strip.join(", "),
        "Stripped client-only fields from forwarded request",
    );
}

/// Returns `true` for provider formats that expect a strict OpenAI Chat
/// Completions schema and reject unrecognized top-level fields.
fn is_strict_openai_compatible(format: &ProviderFormat) -> bool {
    matches!(
        format,
        ProviderFormat::OpenAI | ProviderFormat::OpenAIResponses
    )
}

/// Client-only compatibility fields that must not reach strict upstream providers.
const STRIPPED_CLIENT_FIELDS: &[&str] = &["promptCacheKey", "prompt_cache_key"];

pub(crate) enum ProviderAuthMaterial {
    ApiKey(String),
    BearerToken {
        token: String,
        workspace_id: Option<String>,
    },
    /// A configured Claude.ai access token on an Anthropic-format binding at
    /// a trusted Anthropic origin (`claude_subscription::static_key_send`).
    /// Sent as `Authorization: Bearer`, with the OAuth beta added.
    ClaudeSubscription(String),
    /// The client's own Claude.ai login (`auth_style: claude_client_login`):
    /// its single `Authorization` value, cloned byte for byte. It lives only
    /// for this request.
    ClaudeClientLogin(HeaderValue),
}

/// The client's `Authorization` for a `claude_client_login` binding: exactly
/// one header, a `Bearer` Claude.ai access token. Anything else is a binding
/// error, so failover moves on to a binding with its own credential.
fn claude_client_login_material(
    entry: &ProviderEntry,
    client_headers: Option<&HeaderMap>,
) -> Result<ProviderAuthMaterial, String> {
    if entry.format != ProviderFormat::Anthropic || !entry.claude_subscription_endpoint {
        return Err(format!(
            "provider '{}': {}",
            entry.name,
            mw_core::claude_subscription::REFUSED_UNTRUSTED
        ));
    }
    let missing = || {
        format!(
            "provider '{}' uses the client's Claude.ai login (auth_style claude_client_login), \
             and this request carries no single Bearer Claude.ai access token",
            entry.name
        )
    };
    let headers = client_headers.ok_or_else(missing)?;
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(missing());
    };
    // Exactly one access token to the end of the value (review #20477 finding
    // 12): a value that only begins with one carries nothing further upstream.
    let is_bearer_access = value
        .to_str()
        .ok()
        .and_then(mw_core::claude_subscription::bearer_access_token)
        .is_some();
    if !is_bearer_access {
        return Err(missing());
    }
    let mut value = value.clone();
    value.set_sensitive(true);
    Ok(ProviderAuthMaterial::ClaudeClientLogin(value))
}

/// Copy the client's headers that may go upstream (`forwards_client_header`,
/// minus `skip`), then apply the binding's credential. With a configured
/// Claude.ai access token the client's `anthropic-beta` values are merged into
/// one header that also names the OAuth beta.
pub(crate) fn apply_client_headers_and_auth(
    mut request: reqwest::RequestBuilder,
    entry: &ProviderEntry,
    client_headers: &HeaderMap,
    material: Option<ProviderAuthMaterial>,
    skip: &[header::HeaderName],
) -> reqwest::RequestBuilder {
    let merge_beta = matches!(material, Some(ProviderAuthMaterial::ClaudeSubscription(_)));
    let managed = provider_managed_headers(entry);
    let allowed_session_header =
        mw_core::config::effective_session_header(&entry.endpoint, entry.session_header.as_deref());
    let nominated = connection_nominated_headers(client_headers);
    let mut client_betas: Vec<&str> = Vec::new();
    for (name, value) in client_headers {
        if skip.contains(name) || is_hop_by_hop_header_with_connection(name, &nominated) {
            continue;
        }
        if merge_beta && name.as_str() == "anthropic-beta" {
            if let Ok(text) = value.to_str() {
                client_betas.push(text);
            }
            continue;
        }
        let is_transport_session = allowed_session_header
            .as_deref()
            .is_some_and(|allowed| name.as_str().eq_ignore_ascii_case(allowed))
            && !is_modelwarden_header(name)
            && name != header::AUTHORIZATION
            && name != header::COOKIE
            && name != header::SET_COOKIE
            && name != header::ACCEPT_ENCODING
            && !managed
                .iter()
                .any(|stripped| name.as_str().eq_ignore_ascii_case(stripped));
        if forwards_client_header_for_format(name, &entry.format, &managed) || is_transport_session
        {
            request = request.header(name, value);
        }
    }
    if merge_beta {
        let existing = client_betas.join(",");
        let merged = mw_core::claude_subscription::merged_beta(Some(&existing));
        request = request.header("anthropic-beta", merged);
    }
    if let Some(material) = material {
        request = apply_provider_auth(request, &entry.format, entry.auth_style.as_ref(), material);
    }
    request
}

/// The fail-closed check on a built request (`claude_subscription::backstop`):
/// a Claude.ai credential may leave only as an `Authorization: Bearer` access
/// token, to the binding's trusted Anthropic origin. When one does leave, the
/// one-time notice is logged for the binding.
pub(crate) fn claude_subscription_backstop(
    entry: &ProviderEntry,
    request: &reqwest::Request,
) -> Result<(), String> {
    let same_origin = reqwest::Url::parse(entry.endpoint.trim())
        .is_ok_and(|endpoint| endpoint.origin() == request.url().origin());
    let trusted = entry.claude_subscription_endpoint
        && entry.format == ProviderFormat::Anthropic
        && same_origin;
    mw_core::claude_subscription::backstop_request(trusted, request)
        .map_err(|reason| format!("provider '{}': {reason}", entry.name))?;
    if request
        .headers()
        .get(header::AUTHORIZATION)
        .is_some_and(|value| mw_core::claude_subscription::contains_credential(value.as_bytes()))
    {
        mw_core::claude_subscription::log_notice_once(&entry.name);
    }
    Ok(())
}

/// review #20477 finding 1: whether a built request carries a Claude.ai
/// credential in any header (the backstop's wide detection). Such a request
/// never follows a redirect: reqwest drops credentials when a redirect changes
/// the host or the port, but not when it changes only the scheme, so an
/// `https` to `http` hop on the same host and port would carry the Bearer in
/// clear text to another origin.
pub(crate) fn carries_claude_credential(request: &reqwest::Request) -> bool {
    request
        .headers()
        .values()
        .any(|value| mw_core::claude_subscription::contains_credential(value.as_bytes()))
}

/// The refusal for a redirect answering a request that carried a Claude.ai
/// credential: it is not followed, and its target is not passed on.
pub(crate) const CREDENTIAL_REDIRECT_REFUSED: &str = "the upstream answered with a redirect, and a \
     request carrying a Claude.ai credential never follows one or passes it on";

/// The refusal for any redirect from an upstream provider: provider requests
/// never follow 3xx redirects so credentials and request payloads are never
/// replayed to another target. It names neither origin (I052).
pub const PROVIDER_REDIRECT_REFUSED: &str = "the upstream answered with a redirect; \
     provider requests never follow redirects so credentials are never replayed elsewhere";

/// Pool idle & HTTP/2 keepalive tuning mirrored inside `mw_core::egress::ClientFactory`.
#[cfg(test)]
const PROVIDER_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(test)]
const PROVIDER_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);
#[cfg(test)]
const PROVIDER_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// The shared client for provider, judge and provider-OAuth requests
/// (`AppState::http_client`): routed through `mw_core::egress::ClientFactory`
/// with `Policy::none()`, `.no_proxy()` (unless explicitly configured via
/// `proxy.egress_proxy`), mandatory `connect_timeout`, HTTP/2 keepalive and
/// bounded idle pool timeout, post-DNS IP pinning in `OperatorEndpoint`, and
/// dynamic TLS/PQC + OS root certificates.
pub fn provider_http_client(connect_timeout: Option<Duration>) -> reqwest::Client {
    let mut spec = mw_core::egress::ClientSpec::new(mw_core::egress::TrustZone::OperatorEndpoint)
        .with_pool_max_idle_per_host(32);
    if let Some(timeout) = connect_timeout {
        spec = spec.with_connect_timeout(timeout);
    }
    mw_core::egress::global_client_factory()
        .client(spec)
        .expect("shared HTTP client should build")
}

#[derive(Debug)]
pub(crate) enum UpstreamExecuteError {
    Reqwest(reqwest::Error),
    Disallowed,
}

/// Send a built upstream request: through `client`, or, when it carries a
/// Claude.ai credential ([`carries_claude_credential`]), through a `ClientFactory`
/// client obtained via `client_for_url` so `Policy::none()`, `post_quantum_override`,
/// and `self_listener` (`block_loopback` / LAN `blocked_ip`) are ALWAYS preserved
/// even if a caller supplied a non-factory client. Fails closed (never falling back
/// to an unrestricted client) if `client_for_url` rejects the destination.
pub(crate) async fn execute_upstream(
    client: &reqwest::Client,
    request: reqwest::Request,
    connect_timeout_secs: u64,
    post_quantum_override: Option<bool>,
) -> Result<reqwest::Response, UpstreamExecuteError> {
    execute_upstream_with_factory(
        mw_core::egress::global_client_factory(),
        client,
        request,
        connect_timeout_secs,
        post_quantum_override,
    )
    .await
}

pub(crate) async fn execute_upstream_with_factory(
    factory: &mw_core::egress::ClientFactory,
    client: &reqwest::Client,
    request: reqwest::Request,
    connect_timeout_secs: u64,
    post_quantum_override: Option<bool>,
) -> Result<reqwest::Response, UpstreamExecuteError> {
    if carries_claude_credential(&request) {
        let spec = mw_core::egress::ClientSpec::new(mw_core::egress::TrustZone::OperatorEndpoint)
            .with_connect_timeout(Duration::from_secs(connect_timeout_secs))
            .with_pool_max_idle_per_host(32)
            .with_post_quantum_override(post_quantum_override);
        let (_, no_redirect) = factory
            .client_for_url(request.url().as_str(), spec)
            .map_err(|_| UpstreamExecuteError::Disallowed)?;
        no_redirect
            .execute(request)
            .await
            .map_err(UpstreamExecuteError::Reqwest)
    } else {
        client
            .execute(request)
            .await
            .map_err(UpstreamExecuteError::Reqwest)
    }
}

/// The credential material for one binding, exactly as a forwarded request
/// resolves it: none for `auth_style: none`, none for an empty key, and a
/// refusal for an OAuth credential ref on a format it does not belong to.
pub(crate) async fn resolve_provider_auth(
    client: &reqwest::Client,
    entry: &ProviderEntry,
    timeouts: &UpstreamTimeoutConfig,
    client_headers: Option<&HeaderMap>,
) -> Result<Option<ProviderAuthMaterial>, String> {
    resolve_provider_auth_for_request(client, entry, timeouts, client_headers)
        .await
        .map(|(material, _)| material)
        .map_err(|failure| failure.message)
}

async fn resolve_provider_auth_for_request(
    client: &reqwest::Client,
    entry: &ProviderEntry,
    timeouts: &UpstreamTimeoutConfig,
    client_headers: Option<&HeaderMap>,
) -> Result<(Option<ProviderAuthMaterial>, Option<[u8; 32]>), UpstreamFailure> {
    match entry.auth_style.as_ref() {
        Some(ProviderAuthStyle::None) => return Ok((None, None)),
        Some(ProviderAuthStyle::ClaudeClientLogin) => {
            return claude_client_login_material(entry, client_headers)
                .map(|material| (Some(material), None))
                .map_err(UpstreamFailure::permanent_refusal);
        }
        _ => {}
    }
    match &entry.auth {
        Some(ProviderAuthConfig::OpenAiOAuth { credential_ref }) => {
            if !matches!(
                entry.format,
                ProviderFormat::OpenAI | ProviderFormat::OpenAIResponses
            ) {
                return Err(UpstreamFailure::permanent_refusal(format!(
                    "OpenAI OAuth provider auth is not supported for format {}",
                    entry.format.as_wire_format()
                )));
            }
            let refresh = crate::provider_auth::refresh_openai_oauth_credential_with_mode(
                client,
                credential_ref,
                crate::provider_auth::RefreshMode::IfExpired,
                60,
            );
            let (credential, digest) = match tokio::time::timeout(
                Duration::from_secs(timeouts.response_header_timeout_secs),
                refresh,
            )
            .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(error)) => {
                    let permanent =
                        error.kind != crate::provider_auth::OpenAiOAuthRefreshErrorKind::Transient;
                    return Err(if permanent {
                        UpstreamFailure::permanent_refusal(error.message)
                    } else {
                        UpstreamFailure::from(error.message)
                    });
                }
                Err(_) => {
                    return Err(format!(
                        "OpenAI OAuth refresh timeout after {}s",
                        timeouts.response_header_timeout_secs
                    )
                    .into());
                }
            };
            if credential.access_token.trim().is_empty() {
                return Err(UpstreamFailure::permanent_refusal(format!(
                    "OpenAI OAuth credential '{credential_ref}' has an empty access_token"
                )));
            }
            if credential.is_chatgpt_subscription() && !entry.chatgpt_subscription {
                return Err(UpstreamFailure::permanent_refusal(format!(
                    "ChatGPT subscription credential '{credential_ref}' cannot be sent to an untrusted endpoint"
                )));
            }
            if entry.chatgpt_subscription && !credential.is_chatgpt_subscription() {
                return Err(UpstreamFailure::permanent_refusal(format!(
                    "Provider '{}' requires a ChatGPT subscription credential",
                    entry.name
                )));
            }
            Ok((
                Some(ProviderAuthMaterial::BearerToken {
                    token: credential.access_token,
                    workspace_id: if credential.workspace_id.is_empty() {
                        None
                    } else {
                        Some(credential.workspace_id.clone())
                    },
                }),
                Some(digest),
            ))
        }
        None if !entry.api_key.is_empty() => match mw_core::claude_subscription::static_key_send(
            &entry.format,
            entry.claude_subscription_endpoint,
            &entry.api_key,
        ) {
            mw_core::claude_subscription::StaticKeySend::Plain => Ok((
                Some(ProviderAuthMaterial::ApiKey(entry.api_key.clone())),
                None,
            )),
            mw_core::claude_subscription::StaticKeySend::SubscriptionBearer => {
                let bearer = mw_core::claude_subscription::bearer_value(&entry.api_key);
                if mw_core::claude_subscription::bearer_access_token(&bearer).is_none()
                    || HeaderValue::from_str(&bearer).is_err()
                {
                    return Err(UpstreamFailure::permanent_refusal(format!(
                        "provider '{}': malformed Claude.ai subscription credential",
                        entry.name
                    )));
                }
                Ok((
                    Some(ProviderAuthMaterial::ClaudeSubscription(
                        entry.api_key.clone(),
                    )),
                    None,
                ))
            }
            mw_core::claude_subscription::StaticKeySend::Refused(reason) => Err(
                UpstreamFailure::permanent_refusal(format!("provider '{}': {reason}", entry.name)),
            ),
        },
        None => Ok((None, None)),
    }
}

fn oauth_credential_ref(entry: &ProviderEntry) -> Option<&str> {
    if matches!(entry.auth_style.as_ref(), Some(ProviderAuthStyle::None)) {
        return None;
    }
    match &entry.auth {
        Some(ProviderAuthConfig::OpenAiOAuth { credential_ref }) => Some(credential_ref),
        None => None,
    }
}

/// Apply the provider-specific authentication header(s).
///
/// OAuth material always uses bearer auth. Static keys use an explicit
/// `ProviderAuthStyle` when present; absent or `FormatDefault` uses the
/// provider-format mapping:
/// - OpenAI / Ollama: `Authorization: Bearer <key>`
/// - Anthropic: `x-api-key: <key>` (`anthropic-version` is applied separately
///   as a compatibility header).
/// - Gemini: `x-goog-api-key: <key>`
/// - Bedrock: NOT WIRED - Bedrock uses AWS SigV4. We forward the raw key as
///   `Authorization` so a misconfiguration is loud (the request will fail at
///   the upstream) rather than silently using an unauthenticated request.
/// - MCP: pass through as `Authorization: Bearer <key>` since the MCP spec
///   defers transport auth to the deployment.
///
/// The Judge's static keys use this builder too (`judge_auth`).
pub(crate) fn apply_provider_auth(
    request: reqwest::RequestBuilder,
    format: &ProviderFormat,
    auth_style: Option<&ProviderAuthStyle>,
    auth: ProviderAuthMaterial,
) -> reqwest::RequestBuilder {
    match auth {
        ProviderAuthMaterial::BearerToken {
            token,
            workspace_id,
        } => {
            let mut request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
            if let Some(account_id) = workspace_id.filter(|id| !id.is_empty()) {
                match HeaderValue::from_str(&account_id) {
                    Ok(value) => {
                        request = request.header("chatgpt-account-id", value);
                    }
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            "skipping invalid ChatGPT OAuth account header value"
                        );
                    }
                }
            }
            request
        }
        ProviderAuthMaterial::ClaudeSubscription(token) => {
            // The explicit auth style does not apply: a Claude.ai credential
            // travels only as a Bearer (`auth_style: none` never resolves one).
            match HeaderValue::from_str(&mw_core::claude_subscription::bearer_value(&token)) {
                Ok(mut value) => {
                    value.set_sensitive(true);
                    request.header(header::AUTHORIZATION, value)
                }
                Err(_) => {
                    tracing::warn!(
                        "skipping a Claude.ai credential that is not a valid header value"
                    );
                    request
                }
            }
        }
        ProviderAuthMaterial::ClaudeClientLogin(value) => {
            request.header(header::AUTHORIZATION, value)
        }
        ProviderAuthMaterial::ApiKey(api_key) => match auth_style {
            Some(ProviderAuthStyle::None) => request,
            // Never reached: a client-login binding resolves only to
            // `ClaudeClientLogin`. Fail closed rather than send the key.
            Some(ProviderAuthStyle::ClaudeClientLogin) => request,
            Some(ProviderAuthStyle::Bearer) => {
                request.header(header::AUTHORIZATION, format!("Bearer {api_key}"))
            }
            Some(ProviderAuthStyle::XApiKey) => request.header("x-api-key", api_key),
            Some(ProviderAuthStyle::ApiKey) => request.header("api-key", api_key),
            None | Some(ProviderAuthStyle::FormatDefault) => match format {
                ProviderFormat::OpenAI
                | ProviderFormat::OpenAIResponses
                | ProviderFormat::Ollama
                | ProviderFormat::Mcp => {
                    request.header(header::AUTHORIZATION, format!("Bearer {api_key}"))
                }
                ProviderFormat::Anthropic => request.header("x-api-key", api_key),
                ProviderFormat::Gemini => request.header("x-goog-api-key", api_key),
                ProviderFormat::Bedrock => {
                    // Bedrock supports bearer API keys (Amazon Bedrock API keys)
                    // or pre-signed AWS4-HMAC-SHA256 Authorization values.
                    let header_val = if api_key.starts_with("Bearer ")
                        || api_key.starts_with("AWS4-HMAC-SHA256 ")
                    {
                        api_key
                    } else {
                        format!("Bearer {api_key}")
                    };
                    request.header(header::AUTHORIZATION, header_val)
                }
            },
        },
    }
}

/// Protocol headers a format needs whatever the auth style: Anthropic
/// Messages requires `anthropic-version`. Shared with the Judge (`judge_auth`).
pub(crate) fn apply_format_headers(
    request: reqwest::RequestBuilder,
    format: &ProviderFormat,
) -> reqwest::RequestBuilder {
    if *format == ProviderFormat::Anthropic {
        request.header("anthropic-version", "2023-06-01")
    } else {
        request
    }
}

fn apply_provider_compat_headers(
    request: reqwest::RequestBuilder,
    entry: &ProviderEntry,
    prompt_cache_key: Option<&str>,
) -> reqwest::RequestBuilder {
    let request = apply_format_headers(request, &entry.format);
    if is_chatgpt_subscription_backend(entry) {
        return apply_chatgpt_subscription_headers(request, prompt_cache_key);
    }
    request
}

pub(crate) fn apply_chatgpt_subscription_headers(
    request: reqwest::RequestBuilder,
    prompt_cache_key: Option<&str>,
) -> reqwest::RequestBuilder {
    let mut request = request
        .header(header::ACCEPT, "text/event-stream")
        .header("OpenAI-Beta", "responses=experimental")
        .header("originator", "codex_cli_rs");
    if let Some(prompt_cache_key) = prompt_cache_key
        && let Ok(value) = HeaderValue::from_str(prompt_cache_key)
    {
        request = request
            .header("conversation_id", value.clone())
            .header("session_id", value);
    }
    request
}

/// OpenCode Go routes each request by the client's session and refuses one
/// without this header (400 `MissingSessionID`).
#[cfg(test)]
pub(crate) const OPENCODE_SESSION_HEADER: &str = mw_core::config::OPENCODE_SESSION_HEADER;

/// Resolve and attach the transport's effective session-ID header (built-in
/// table for OpenCode Go / Command Code, or operator-configured
/// `entry.session_header`; `"off"` disables it). A client's own value for the
/// resolved header is preserved unchanged; otherwise a deterministic per-machine,
/// per-conversation SHA-256 hex digest is attached. Without a machine identity
/// no value is added.
pub(crate) fn with_transport_session(
    entry: &ProviderEntry,
    mut headers: HeaderMap,
    machine_id: &str,
    session_id: &str,
) -> HeaderMap {
    let Some(header_name) =
        mw_core::config::effective_session_header(&entry.endpoint, entry.session_header.as_deref())
    else {
        return headers;
    };
    let Ok(hdr_name) = HeaderName::from_bytes(header_name.as_bytes()) else {
        return headers;
    };
    if headers.contains_key(&hdr_name) {
        return headers;
    }
    let Some((_, value)) = mw_core::config::session_header_for_endpoint(
        &entry.endpoint,
        entry.session_header.as_deref(),
        machine_id,
        session_id,
    ) else {
        return headers;
    };
    headers.insert(
        hdr_name,
        HeaderValue::from_str(&value).expect("hex is a valid header value"),
    );
    headers
}

#[cfg(test)]
pub(crate) fn with_opencode_session(
    entry: &ProviderEntry,
    headers: HeaderMap,
    machine_id: &str,
    session_id: &str,
) -> HeaderMap {
    with_transport_session(entry, headers, machine_id, session_id)
}

/// Header names that the proxy will set itself for the given provider. We
/// strip these from the incoming request so a downstream client can't shadow
/// our provider auth.
fn provider_auth_headers() -> &'static [&'static str] {
    &[
        "authorization",
        "x-api-key",
        "api-key",
        "x-goog-api-key",
        "chatgpt-account-id",
        "x-amz-security-token",
        "x-amz-date",
        "x-amz-content-sha256",
        "x-amz-target",
    ]
}

pub(crate) fn provider_managed_headers(entry: &ProviderEntry) -> Vec<&'static str> {
    let mut headers = provider_auth_headers().to_vec();
    if entry.format == ProviderFormat::Anthropic {
        headers.push("anthropic-version");
    }
    if is_chatgpt_subscription_backend(entry) {
        headers.extend([
            "accept",
            "openai-beta",
            "originator",
            "conversation_id",
            "session_id",
        ]);
    }
    headers
}

fn capture_forward_error(
    error_sink: Option<&Mutex<ErrorStore>>,
    provider_name: &str,
    error_message: &str,
) {
    if let Some(sink) = error_sink {
        let classification = if error_message.contains("SSE first event") {
            "sse_first_event"
        } else if error_message.contains("response header timeout") {
            "response_header_timeout"
        } else if error_message.contains("buffered response body timeout") {
            "buffered_body_timeout"
        } else if error_message.contains("response body") || error_message.contains("read failed") {
            "response_body_read_error"
        } else if error_message.contains("OAuth") || error_message.contains("auth") {
            "provider_auth_error"
        } else {
            "provider_request_error"
        };
        let mut store = sink.lock().unwrap_or_else(|e| e.into_inner());
        crate::error_capture::push_with_request_stack(
            &mut store,
            ErrorReport::new(
                ErrorCategory::UpstreamError,
                ErrorSeverity::Warning,
                format!("Provider '{provider_name}': {error_message}"),
                String::new(),
            )
            .with_fingerprint(format!("upstream_forward:{provider_name}:{classification}"))
            .with_metadata(serde_json::json!({
                "provider": provider_name,
                "classification": classification,
            })),
        );
    }
}

pub(crate) fn is_sse_response(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("text/event-stream"))
}

/// Whether a client request header goes on to the provider. Every route
/// (Chat, Responses over HTTP and WebSocket, the protocol bridge, the native
/// Gemini and Ollama transports) sends its upstream request through this one
/// strict allowlist, so cookies (`mw_session`), foreign credentials (`api-key`,
/// `x-amz-*`), proxy-topology headers (`Origin`, `Referer`, `Forwarded`,
/// `X-Forwarded-*`, `X-Real-IP`, `Via`), `Content-Encoding`, `X-Session-Id`,
/// and ModelWarden's own `x-modelwarden-*` headers never leak upstream.
pub fn forwards_client_header(name: &HeaderName, provider_auth_headers: &[&str]) -> bool {
    let lower = name.as_str();
    if is_hop_by_hop_header(name)
        || is_modelwarden_header(name)
        || name == header::AUTHORIZATION
        || name == header::ACCEPT_ENCODING
        || name == header::COOKIE
        || name == header::SET_COOKIE
        || lower.eq_ignore_ascii_case("cookie2")
        || provider_auth_headers
            .iter()
            .any(|stripped| lower.eq_ignore_ascii_case(stripped))
    {
        return false;
    }
    matches!(
        lower,
        "content-type"
            | "accept"
            | "accept-language"
            | "user-agent"
            | "cache-control"
            | "pragma"
            | "x-request-id"
            | "x-correlation-id"
            | "idempotency-key"
            | "traceparent"
            | "tracestate"
            | "x-opencode-session"
            | "anthropic-beta"
            | "anthropic-version"
            | "openai-beta"
            | "openai-organization"
            | "openai-project"
            | "openai-client-id"
            | "x-openai-client-user-agent"
            | "x-goog-api-client"
            | "x-goog-user-project"
            | "mcp-protocol-version"
            | "mcp-session-id"
    ) || lower.starts_with("x-stainless-")
}

/// Format-aware header filter (`apply_client_headers_and_auth`): layers
/// cross-vendor header stripping (`anthropic-*`, `openai-organization`,
/// `openai-project`, `openai-beta`, `x-goog-user-project`, `x-goog-api-client`)
/// on top of [`forwards_client_header`]'s strict allowlist across protocol
/// translations and failovers.
pub(crate) fn forwards_client_header_for_format(
    name: &HeaderName,
    format: &ProviderFormat,
    provider_auth_headers: &[&str],
) -> bool {
    if !forwards_client_header(name, provider_auth_headers) {
        return false;
    }
    let lower = name.as_str().to_ascii_lowercase();
    if lower.starts_with("anthropic-") && *format != ProviderFormat::Anthropic {
        return false;
    }
    if matches!(
        lower.as_str(),
        "openai-organization" | "openai-project" | "openai-beta"
    ) && !matches!(
        format,
        ProviderFormat::OpenAI | ProviderFormat::OpenAIResponses
    ) {
        return false;
    }
    if matches!(lower.as_str(), "x-goog-user-project" | "x-goog-api-client")
        && *format != ProviderFormat::Gemini
    {
        return false;
    }
    true
}

/// ModelWarden's own request headers (`x-modelwarden-session`, the routed
/// terminal identity, the judge root, …) are for ModelWarden alone. The
/// provider never receives them, so a client's machine name, folder or
/// terminal name never leaves with the request.
pub(crate) fn is_modelwarden_header(name: &HeaderName) -> bool {
    name.as_str().starts_with("x-modelwarden-")
}

/// Parse RFC 9110 §7.6.1 `Connection:` header tokens into a lowercase set of
/// hop-by-hop header names that must be stripped at this proxy hop.
pub fn connection_nominated_headers(headers: &HeaderMap) -> std::collections::HashSet<String> {
    let mut nominated = std::collections::HashSet::new();
    for value in headers.get_all(header::CONNECTION) {
        if let Ok(text) = value.to_str() {
            for token in text.split(',') {
                let name = token.trim().to_ascii_lowercase();
                if !name.is_empty() && name != "keep-alive" && name != "close" {
                    nominated.insert(name);
                }
            }
        }
    }
    nominated
}

pub(crate) fn is_hop_by_hop_header(name: &HeaderName) -> bool {
    name.as_str().starts_with("sec-websocket-")
        || matches!(
            name.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "host"
                | "content-length"
        )
}

pub fn is_hop_by_hop_header_with_connection(
    name: &HeaderName,
    nominated: &std::collections::HashSet<String>,
) -> bool {
    is_hop_by_hop_header(name) || nominated.contains(name.as_str())
}

/// Strict allowlist of upstream response headers that may be relayed to
/// ModelWarden's downstream API clients. Because `/v1/*` and `/admin/*` share
/// one origin, reflecting arbitrary upstream headers (`Set-Cookie`,
/// `Clear-Site-Data`, `Access-Control-*`, `WWW-Authenticate`, `Refresh`,
/// `Content-Encoding`, etc.) would let a malicious upstream poison admin
/// sessions or corrupt HTTP framing.
pub fn is_allowed_upstream_response_header(name: &HeaderName) -> bool {
    let lower = name.as_str();
    matches!(
        lower,
        "content-type" | "retry-after" | "x-request-id" | "request-id" | "openai-processing-ms"
    ) || lower.starts_with("x-ratelimit-")
        || lower.starts_with("anthropic-ratelimit-")
        || lower.starts_with("x-openai-ratelimit-")
}

/// Copy only allowlisted, non-hop-by-hop upstream response headers onto `dst`,
/// stripping RFC 9110 §7.6.1 `Connection:`-nominated headers and preserving
/// multi-valued headers via `.append()`.
pub fn copy_safe_upstream_response_headers(
    src: &HeaderMap,
    dst: &mut HeaderMap,
    include_content_type: bool,
) {
    let nominated = connection_nominated_headers(src);
    for (name, value) in src.iter() {
        if is_hop_by_hop_header_with_connection(name, &nominated) {
            continue;
        }
        if !include_content_type && *name == header::CONTENT_TYPE {
            continue;
        }
        if !is_allowed_upstream_response_header(name) {
            continue;
        }
        dst.append(name.clone(), value.clone());
    }
}

fn content_encoding_tokens(headers: &HeaderMap) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    for value in headers.get_all(header::CONTENT_ENCODING) {
        let text = value
            .to_str()
            .map_err(|_| "upstream returned non-ASCII Content-Encoding header".to_string())?;
        for part in text.split(',') {
            let token = part.trim().to_ascii_lowercase();
            if !token.is_empty() {
                tokens.push(token);
            }
        }
    }
    Ok(tokens)
}

fn reject_non_identity_stream_encoding(headers: &HeaderMap) -> Result<(), String> {
    let tokens = content_encoding_tokens(headers)?;
    if tokens.iter().all(|t| t == "identity") {
        Ok(())
    } else {
        Err(format!(
            "upstream returned compressed streaming response with unsupported Content-Encoding: {}",
            tokens.join(", ")
        ))
    }
}

fn read_bounded<R: std::io::Read>(mut reader: R, limit: usize) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let mut out = Vec::new();
    let cap = (limit as u64).saturating_add(1);
    reader
        .by_ref()
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|e| format!("response decompression failed: {e}"))?;
    if out.len() > limit {
        return Err(format!(
            "decompressed response body exceeds {limit} byte limit"
        ));
    }
    Ok(out)
}

/// Decompress supported buffered encodings (`gzip`, `deflate`) under the strict
/// `MAX_FORWARD_BODY_BYTES` ceiling before DLP/safety inspection, or fail closed
/// Fast pre-check that `Content-Encoding` is absent, `identity`, or a single
/// supported encoding (`gzip`/`x-gzip`/`deflate`) before buffering response bytes.
pub fn validate_buffered_content_encoding(headers: &HeaderMap) -> Result<(), String> {
    let encoding_tokens = content_encoding_tokens(headers)?;
    let supported_encoding = encoding_tokens.is_empty()
        || encoding_tokens.iter().all(|t| t == "identity")
        || (encoding_tokens.len() == 1
            && matches!(encoding_tokens[0].as_str(), "gzip" | "x-gzip" | "deflate"));
    if !supported_encoding {
        return Err(format!(
            "upstream returned unsupported Content-Encoding: {}",
            encoding_tokens.join(", ")
        ));
    }
    Ok(())
}

/// Decompress supported buffered encodings (`gzip`, `deflate`) under `max_bytes`
/// before DLP/safety inspection or JSON relay, or fail closed on unsupported/stacked
/// encodings (`br`, `zstd`, etc.). Always strips `Content-Encoding` once decoded.
pub fn decode_buffered_content_encoding_with_limit(
    headers: &mut HeaderMap,
    body: Vec<u8>,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let tokens = content_encoding_tokens(headers)?;
    if tokens.is_empty() || tokens.iter().all(|t| t == "identity") {
        headers.remove(header::CONTENT_ENCODING);
        return Ok(body);
    }
    if tokens.len() != 1 {
        return Err(format!(
            "upstream returned unsupported stacked Content-Encoding: {}",
            tokens.join(", ")
        ));
    }
    let decoded = match tokens[0].as_str() {
        "gzip" | "x-gzip" => read_bounded(flate2::read::GzDecoder::new(&body[..]), max_bytes)?,
        "deflate" => match read_bounded(flate2::read::ZlibDecoder::new(&body[..]), max_bytes) {
            Ok(out) => out,
            Err(_) => read_bounded(flate2::read::DeflateDecoder::new(&body[..]), max_bytes)?,
        },
        other => {
            return Err(format!(
                "upstream returned unsupported Content-Encoding: {other}"
            ));
        }
    };
    headers.remove(header::CONTENT_ENCODING);
    headers.remove(header::CONTENT_LENGTH);
    Ok(decoded)
}

/// Decompress supported buffered encodings (`gzip`, `deflate`) under the strict
/// `MAX_FORWARD_BODY_BYTES` ceiling before DLP/safety inspection, or fail closed
/// on unsupported/stacked encodings (`br`, `zstd`, etc.). Always strips
/// `Content-Encoding` once decoded.
pub fn decode_buffered_content_encoding(
    headers: &mut HeaderMap,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    decode_buffered_content_encoding_with_limit(headers, body, MAX_FORWARD_BODY_BYTES)
}

/// Stream a buffered response body while enforcing `max_bytes` via checked
/// aggregate addition before copying each chunk into the buffer.
async fn read_bounded_response_body(
    mut response: reqwest::Response,
    max_bytes: usize,
    timeout_secs: u64,
) -> Result<Vec<u8>, String> {
    let read_fut =
        async {
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|error| {
                format!("response body read failed: {}", reqwest_error_chain(error))
            })? {
                let next_len = body.len().checked_add(chunk.len()).ok_or_else(|| {
                    format!("response body size overflow exceeds {max_bytes} limit")
                })?;
                if next_len > max_bytes {
                    return Err(format!(
                        "response body size {next_len} exceeds {max_bytes} limit"
                    ));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(body)
        };
    tokio::time::timeout(Duration::from_secs(timeout_secs), read_fut)
        .await
        .map_err(|_| format!("buffered response body timeout after {timeout_secs}s"))?
}

/// Read the response body, enforcing a 50 MB size limit and decoding/validating
/// `Content-Encoding` before inspection.
///
/// If the upstream `Content-Length` header exceeds the limit the body is
/// never read.  Otherwise the body is streamed chunk-by-chunk with checked
/// aggregate bounds so a lying or missing Content-Length cannot buffer past
/// the ceiling.
async fn checked_response_body(
    response: reqwest::Response,
    headers: &mut HeaderMap,
    timeout_secs: u64,
) -> Result<Vec<u8>, String> {
    // Fast reject unsupported Content-Encoding before buffering a large body.
    validate_buffered_content_encoding(headers)?;

    // Fast reject via Content-Length when present.
    if let Some(content_length) = headers.get(header::CONTENT_LENGTH)
        && let Ok(length) = content_length
            .to_str()
            .map_err(|e| format!("invalid Content-Length: {e}"))?
            .parse::<usize>()
        && length > MAX_FORWARD_BODY_BYTES
    {
        return Err(format!(
            "response Content-Length {length} exceeds {MAX_FORWARD_BODY_BYTES} limit"
        ));
    }

    let body = read_bounded_response_body(response, MAX_FORWARD_BODY_BYTES, timeout_secs).await?;

    decode_buffered_content_encoding(headers, body)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    /// No `x-modelwarden-*` header reaches the provider on any route: they all
    /// copy client headers through `forwards_client_header` (found 2026-10-15:
    /// before the fix the routed terminal identity went upstream).
    #[test]
    fn modelwarden_headers_never_go_upstream_and_ordinary_headers_do() {
        use axum::http::{HeaderMap, HeaderName, HeaderValue};
        let mut inbound = HeaderMap::new();
        for name in [
            "X-ModelWarden-Session",
            "x-modelwarden-client",
            "X-MODELWARDEN-CLIENT-CWD",
            "x-modelwarden-cwd",
            "X-Modelwarden-Host",
            "x-modelwarden-terminal-name",
            "x-modelwarden-terminal-name-source",
            "x-modelwarden-client-auth",
            "x-modelwarden-a-future-name",
            "x-request-id",
            "content-type",
        ] {
            inbound.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static("v"),
            );
        }
        let forwarded: Vec<&str> = inbound
            .keys()
            .filter(|name| super::forwards_client_header(name, &[]))
            .map(|name| name.as_str())
            .collect();
        assert_eq!(forwarded, ["x-request-id", "content-type"]);
        // Strict allowlist: unknown/sensitive client headers never go upstream.
        for blocked in [
            "x-modelwardenish",
            "cookie",
            "api-key",
            "x-amz-security-token",
            "origin",
            "referer",
            "forwarded",
            "x-forwarded-for",
            "x-real-ip",
            "via",
            "proxy-connection",
            "content-encoding",
            "x-session-id",
        ] {
            let hdr = HeaderName::from_static(blocked);
            assert!(
                !super::forwards_client_header(&hdr, &[]),
                "{blocked} must never be forwarded upstream"
            );
        }
        // The provider's own auth headers are still never taken from the client.
        let key = HeaderName::from_static("x-api-key");
        assert!(!super::forwards_client_header(&key, &["x-api-key"]));
    }

    /// The forwarding contract for ordinary client headers: everything that is
    /// neither hop-by-hop, ModelWarden's own, nor one of the provider's own
    /// credential/protocol headers reaches the provider unchanged — including
    /// `User-Agent`, which some upstreams' bot protection reads.
    #[test]
    fn client_user_agent_and_other_non_auth_headers_reach_the_provider_unchanged() {
        use axum::http::HeaderName;
        for name in ["user-agent", "x-stainless-lang", "anthropic-beta"] {
            let header = HeaderName::from_static(name);
            assert!(
                super::forwards_client_header(&header, &[]),
                "{name} must reach the provider unchanged"
            );
        }
        for name in [
            "authorization",
            "accept-encoding",
            "x-modelwarden-session",
            "host",
        ] {
            let header = HeaderName::from_static(name);
            assert!(
                !super::forwards_client_header(&header, &[]),
                "{name} must never reach the provider"
            );
        }
    }

    /// The fact identity's path must be exactly the base path `endpoint_url`
    /// puts on the wire: trailing slashes trimmed, everything else — inner
    /// empty segments included — kept. If the identity folded more than the
    /// wire folds, two different upstream routes would share one binding's
    /// facts; if it folded less, one upstream would be split in two.
    #[test]
    fn the_fact_identity_path_matches_the_wire_url() {
        use mw_core::model_facts::{BindingIdentity, normalised_base_path};

        let endpoints = [
            "https://h.example.test/a//b",
            "https://h.example.test/v1/",
            "https://h.example.test/v1",
            "https://h.example.test",
            "https://h.example.test/",
            "https://h.example.test/v1/chat/completions",
        ];
        let request_paths = ["/v1/chat/completions", "/chat/completions", "/v1/responses"];
        let identities: Vec<BindingIdentity> = endpoints
            .iter()
            .map(|endpoint| {
                BindingIdentity::for_endpoint("primary", endpoint, None)
                    .unwrap_or_else(|| panic!("{endpoint} must have an identity"))
            })
            .collect();

        // Exactness: the identity's path is the base `endpoint_url` starts from
        // (`endpoint.trim_end_matches('/')`) read as a URL, with its trailing
        // slashes trimmed. `reqwest::Url` reports an empty path as "/", so the
        // root's trailing trim is the empty path.
        for (endpoint, identity) in endpoints.iter().zip(&identities) {
            let url = reqwest::Url::parse(endpoint).expect("endpoint parses");
            let wire_base =
                reqwest::Url::parse(endpoint.trim_end_matches('/')).expect("base parses");
            let wire_path = wire_base.path();
            if wire_path != "/" {
                assert_eq!(
                    wire_path.trim_end_matches('/'),
                    wire_path,
                    "{endpoint}: the wire base keeps no trailing slash"
                );
            }
            assert_eq!(
                normalised_base_path(url.path()),
                wire_path.trim_end_matches('/'),
                "{endpoint}: the identity path must match the wire base path"
            );
            assert_eq!(
                identity.endpoint_host, "h.example.test",
                "{endpoint}: host is shared by every endpoint here"
            );
        }

        // No merge: equal identities (same provider ref) must never reach
        // different wire URLs for a request path.
        for (index, first) in endpoints.iter().enumerate() {
            for (other, second) in endpoints.iter().enumerate().skip(index + 1) {
                if identities[index].fingerprint() != identities[other].fingerprint() {
                    continue;
                }
                assert_ne!(first, second, "the list holds no duplicate endpoint");
                for path in request_paths {
                    assert_eq!(
                        super::endpoint_url(first, path),
                        super::endpoint_url(second, path),
                        "{first} and {second} are one identity, so {path} must reach one wire URL"
                    );
                }
            }
        }

        // The known, accepted over-separation: a full-transport endpoint and its
        // base (`…/v1/chat/completions` against `…/v1`) are different
        // identities even though `endpoint_url` sends them to the same wire URL.
        // Two identities never share a fact, so this fails closed; it is pinned
        // here as intended rather than fixed by folding the completion path.
        let full = &identities[5];
        let base = &identities[2];
        assert_eq!(
            super::endpoint_url(endpoints[5], "/v1/chat/completions"),
            super::endpoint_url(endpoints[2], "/v1/chat/completions"),
            "the full-path endpoint and its base share the wire URL"
        );
        assert_ne!(
            full.fingerprint(),
            base.fingerprint(),
            "their identities stay apart (fail closed, no shared fact)"
        );
    }

    fn upstream_failure_for(status: u16, html_body: bool) -> UpstreamFailure {
        UpstreamFailure {
            message: format!("upstream returned {status}: test"),
            retry_after_secs: None,
            quota_exhausted: false,
            status,
            upstream_body: None,
            upstream_format: None,
            upstream_headers: None,
            html_body,
            non_retryable: false,
        }
    }

    /// An HTML 403 is a statement about the host, not the key, so it must not
    /// rotate a multi-key account. Every other status keeps its classification,
    /// even when its body happens to be HTML.
    #[test]
    fn challenge_403_is_host_shaped_from_the_raw_body_flag() {
        assert_eq!(
            upstream_failure_for(403, true).key_failure_class(),
            KeyFailureClass::HostShaped
        );
        assert_eq!(
            upstream_failure_for(403, false).key_failure_class(),
            KeyFailureClass::KeyShaped
        );
        for status in [401u16, 402, 429] {
            for html_body in [false, true] {
                assert_eq!(
                    upstream_failure_for(status, html_body).key_failure_class(),
                    KeyFailureClass::KeyShaped,
                    "{status} stays key-shaped (html_body: {html_body})"
                );
            }
        }
        assert_eq!(
            upstream_failure_for(500, true).key_failure_class(),
            KeyFailureClass::HostShaped
        );
    }

    /// The HTML test is a prefix check over the first 512 bytes, tolerant of
    /// leading whitespace and a BOM, and blind to markup that appears later or
    /// inside JSON text.
    #[test]
    fn body_starts_like_html_is_a_512_byte_prefix_check() {
        assert!(super::body_starts_like_html(b"<!DOCTYPE html><html>"));
        assert!(super::body_starts_like_html(b"  <!DOCTYPE HTML>"));
        assert!(super::body_starts_like_html(
            "\u{feff}\n <html lang=\"en\">".as_bytes()
        ));
        assert!(!super::body_starts_like_html(b"<body>plain</body>"));
        assert!(!super::body_starts_like_html(
            r#"{"error":"invalid key","detail":"see <html> for details"}"#.as_bytes()
        ));
        let mut padded = vec![b'x'; 600];
        padded.extend_from_slice(b"<html>");
        assert!(
            !super::body_starts_like_html(&padded),
            "<html> after byte 512 is not a document prefix"
        );
    }

    #[tokio::test]
    async fn transport_error_chain_removes_the_typed_url_without_losing_the_cause() {
        let endpoint = "http://transport-private.invalid/path'/private-tail?token=private-query";
        // HTTPS-only rejection happens before any connection or DNS lookup.
        let error = reqwest::Client::builder()
            .https_only(true)
            .build()
            .unwrap()
            .get(endpoint)
            .send()
            .await
            .unwrap_err();
        assert!(error.url().is_some());
        let detail = reqwest_error_chain(error);
        assert!(detail.contains("URL scheme is not allowed"), "{detail}");
        for private in ["transport-private.invalid", "private-tail", "private-query"] {
            assert!(!detail.contains(private), "{detail}");
        }
    }

    #[test]
    fn transport_error_detail_removes_nested_url_variants_and_quote_suffixes() {
        let endpoint = reqwest::Url::parse(
            "https://user:private-password@transport-private.invalid:443/path'/private-tail?token=private-query",
        )
        .unwrap();
        for url in [
            endpoint.as_str(),
            "HTTPS://user:private-password@TRANSPORT-PRIVATE.INVALID:443/path'/private-tail?token=private-query",
            "https://user:private-password@transport-private.invalid/path%27/private-tail?token=private-query",
        ] {
            let cause = format!("connect ({url}): TLS handshake failed; retry later");
            for attached in [Some(&endpoint), None] {
                let detail = redact_transport_detail(&cause, attached);
                assert!(
                    detail.contains("TLS handshake failed; retry later"),
                    "{detail}"
                );
                for private in [
                    "transport-private.invalid",
                    "TRANSPORT-PRIVATE.INVALID",
                    "private-password",
                    "private-tail",
                    "private-query",
                ] {
                    assert!(!detail.contains(private), "{detail}");
                }
            }
        }
    }

    #[test]
    fn transport_error_host_redaction_handles_ports_and_sentence_punctuation() {
        for host in ["transport-private.invalid", "127.0.0.1"] {
            for suffix in [":443", ".", ",", "'", ")", ";", ".:443"] {
                let cause = format!(
                    "connect {}{suffix} failed: connection refused",
                    host.to_uppercase()
                );
                let detail = redact_transport_host(&cause, host);
                assert!(!detail.to_ascii_lowercase().contains(host), "{detail}");
                assert!(detail.contains("failed: connection refused"), "{detail}");
            }
            for other in [
                format!("other-{host}"),
                format!("{host}.example"),
                format!("{host}0"),
            ] {
                let cause = format!("connect {other} failed: connection refused");
                assert_eq!(redact_transport_host(&cause, host), cause);
            }
        }
    }

    #[test]
    fn transport_error_host_redaction_handles_ipv6_without_matching_a_different_address() {
        let host = "2001:db8::1";
        for address in ["[2001:DB8::1]:443", "2001:db8::1", "(2001:db8::1)"] {
            let cause = format!("connect {address} failed: network unreachable");
            let detail = redact_transport_host(&cause, host);
            assert!(!detail.to_ascii_lowercase().contains(host), "{detail}");
            assert!(detail.contains("network unreachable"), "{detail}");
        }
        // An unbracketed suffix is part of another IPv6 address, not a port.
        for other in ["2001:db8::10", "2001:db8::1:443"] {
            assert_eq!(redact_transport_host(other, host), other);
        }
    }

    #[test]
    fn transport_error_detail_preserves_unicode_around_normalized_dns_hosts() {
        let endpoint = reqwest::Url::parse("https://例え.テスト/path").unwrap();
        let host = endpoint.host_str().unwrap();
        assert_eq!(host, "xn--r8jz45g.xn--zckzah");
        let cause = format!("échec «{host}:443»; https://例え.テスト/path'/secret détail conservé");
        let detail = redact_transport_detail(&cause, Some(&endpoint));
        for private in [host, "例え.テスト", "secret"] {
            assert!(!detail.contains(private), "{detail}");
        }
        assert!(
            detail.starts_with("échec «[redacted-endpoint]:443»; "),
            "{detail}"
        );
        assert!(detail.ends_with("détail conservé"), "{detail}");
    }

    #[test]
    fn upstream_error_diagnostics_do_not_echo_body() {
        // Provider error bodies can echo prompts or credentials without naming
        // a recognizable secret key. None of that text belongs in diagnostics.
        let echoed =
            "PRIVATE_BODY_052 https://private-upstream.invalid/internal/v1 opaque-customer-data";
        let bodies = [
            serde_json::json!({"error": {"message": echoed}}).to_string(),
            serde_json::json!({"error": echoed}).to_string(),
            serde_json::json!({"detail": echoed}).to_string(),
            serde_json::json!({"message": echoed}).to_string(),
            echoed.to_string(),
        ];
        for status in [400, 401, 402, 403, 404, 408, 409, 422, 429, 500, 502, 503] {
            for body in &bodies {
                let diagnostic = upstream_error_message(status, body.as_bytes());
                assert!(diagnostic.starts_with(&format!("upstream returned {status}: ")));
                for private in [
                    "PRIVATE_BODY_052",
                    "private-upstream.invalid",
                    "opaque-customer-data",
                ] {
                    assert!(
                        !diagnostic.contains(private),
                        "upstream body text escaped into a diagnostic: {diagnostic}"
                    );
                }
            }
        }
    }

    // ── provider_url completion-path suffix normalization ──

    #[test]
    fn provider_url_full_path_non_v1_endpoint_does_not_double() {
        // Live defect (z account): endpoint …/v4/chat/completions + incoming
        // /v1/chat/completions used to produce a doubled upstream URL that
        // 404'd on every request.
        let entry = provider_entry("https://api.z.ai/api/paas/v4/chat/completions".into(), "");
        assert_eq!(
            provider_url(&entry, "/v1/chat/completions"),
            "https://api.z.ai/api/paas/v4/chat/completions"
        );
    }

    #[test]
    fn provider_url_full_path_v1_endpoint_resolves_identically() {
        let entry = provider_entry("https://opencode.ai/zen/go/v1/chat/completions".into(), "");
        assert_eq!(
            provider_url(&entry, "/v1/chat/completions"),
            "https://opencode.ai/zen/go/v1/chat/completions"
        );
    }

    #[test]
    fn provider_url_messages_suffix_endpoint_resolves() {
        let mut entry = provider_entry("https://bailucode.com/openapi/v1/messages".into(), "");
        entry.format = ProviderFormat::Anthropic;
        assert_eq!(
            provider_url(&entry, "/v1/messages"),
            "https://bailucode.com/openapi/v1/messages"
        );
    }

    #[test]
    fn provider_url_responses_suffix_endpoint_resolves() {
        let mut entry = provider_entry("https://provider.test/api/v1/responses".into(), "");
        entry.format = ProviderFormat::OpenAIResponses;
        assert_eq!(
            provider_url(&entry, "/v1/responses"),
            "https://provider.test/api/v1/responses"
        );
    }

    #[test]
    fn provider_url_base_endpoint_unchanged() {
        let entry = provider_entry("https://api.z.ai/api/paas/v4".into(), "");
        assert_eq!(
            provider_url(&entry, "/v1/chat/completions"),
            "https://api.z.ai/api/paas/v4/chat/completions"
        );
    }

    #[test]
    fn provider_url_chatgpt_subscription_branch_precedes_suffix_strip() {
        let mut entry = provider_entry("https://chatgpt.com/backend-api".into(), "");
        entry.format = ProviderFormat::OpenAIResponses;
        entry.chatgpt_subscription = true;
        assert_eq!(
            provider_url(&entry, "/v1/responses"),
            "https://chatgpt.com/backend-api/codex/responses"
        );
    }

    #[test]
    fn provider_url_non_completion_paths_unchanged() {
        // Suffix stripping must not alter unrelated resource paths.
        // versioned_resource_path maps /v1/embeddings onto a vX base as
        // /embeddings — pre-existing semantics, must stay untouched.
        let entry = provider_entry("https://api.z.ai/api/paas/v4".into(), "");
        assert_eq!(
            provider_url(&entry, "/v1/embeddings"),
            "https://api.z.ai/api/paas/v4/embeddings"
        );
    }

    // ── Retry-After parsing + quota matcher (retry plan §7 unit tests) ──

    #[test]
    fn parse_retry_after_delta_seconds_and_hostile_values() {
        let mut headers = HeaderMap::new();
        assert_eq!(parse_retry_after_secs(&headers), None, "absent header");
        headers.insert(header::RETRY_AFTER, "90".parse().unwrap());
        assert_eq!(parse_retry_after_secs(&headers), Some(90));
        headers.insert(header::RETRY_AFTER, "  12  ".parse().unwrap());
        assert_eq!(parse_retry_after_secs(&headers), Some(12), "trim");
        // Unparseably huge digit strings saturate to u64::MAX (dead, never
        // waitable) instead of panicking or wrapping.
        headers.insert(
            header::RETRY_AFTER,
            "99999999999999999999999".parse().unwrap(),
        );
        assert_eq!(parse_retry_after_secs(&headers), Some(u64::MAX));
        // Non-numeric junk → None (treated as absent).
        headers.insert(header::RETRY_AFTER, "soon".parse().unwrap());
        assert_eq!(parse_retry_after_secs(&headers), None);
    }

    #[test]
    fn parse_retry_after_http_date() {
        let mut headers = HeaderMap::new();
        let future = chrono::Utc::now() + chrono::Duration::seconds(120);
        headers.insert(
            header::RETRY_AFTER,
            future
                .format("%a, %d %b %Y %H:%M:%S GMT")
                .to_string()
                .parse()
                .unwrap(),
        );
        let parsed = parse_retry_after_secs(&headers).expect("HTTP-date must parse");
        assert!(
            (100..=120).contains(&parsed),
            "delta ≈ 120s minus elapsed: {parsed}"
        );
        // Past date → clamped to 0 (waitable).
        let past = chrono::Utc::now() - chrono::Duration::seconds(120);
        headers.insert(
            header::RETRY_AFTER,
            past.format("%a, %d %b %Y %H:%M:%S GMT")
                .to_string()
                .parse()
                .unwrap(),
        );
        assert_eq!(parse_retry_after_secs(&headers), Some(0));
    }

    #[test]
    fn quota_matcher_phrases_and_boundaries() {
        // The three reported quota bodies match.
        assert!(body_matches_quota_signal(
            b"you (example-user) have reached your session usage limit, upgrade for higher limits"
        ));
        assert!(body_matches_quota_signal(
            b"5-hour usage limit reached. Resets in 4hr 42min."
        ));
        assert!(body_matches_quota_signal(
            b"You exceeded your current quota. Quota exceeded for metric."
        ));
        assert!(
            body_matches_quota_signal(b"USAGE LIMIT REACHED"),
            "case-insensitive"
        );
        // Bare "quota" alone is deliberately NOT a signal (fast-recovering
        // per-minute limiters emit it without a hard-quota meaning).
        assert!(!body_matches_quota_signal(b"quota"));
        assert!(!body_matches_quota_signal(b"rate limit exceeded"));
        assert!(!body_matches_quota_signal(b""));
        // 8 KiB window: a phrase beyond it is not matched.
        let mut far = vec![b'x'; 8 * 1024];
        far.extend_from_slice(b"usage limit");
        assert!(!body_matches_quota_signal(&far));
        let mut near = vec![b'x'; 8 * 1024 - 11];
        near.extend_from_slice(b"usage limit");
        assert!(body_matches_quota_signal(&near));
        // Non-UTF8 bytes are tolerated (lossy).
        assert!(!body_matches_quota_signal(&[0xFF, 0xFE, 0x00, b'a']));
    }

    /// I052: Gemini states a context overflow in its own words (both shapes as
    /// reported on the Gemini developer forum, 2025–2026). Look-alikes about
    /// rate limits or output tokens stay unmatched through the ambiguity guard.
    #[test]
    fn context_overflow_matcher_recognizes_gemini_wording() {
        assert!(body_matches_context_overflow(
            br#"{"error":{"code":400,"message":"The input token count (860489) exceeds the maximum number of tokens allowed (131072).","status":"INVALID_ARGUMENT"}}"#
        ));
        assert!(body_matches_context_overflow(
            br#"{"error":{"code":400,"message":"Unable to submit request because the input token count is 40000 but model only supports up to 32768. Reduce the input token count and try again.","status":"INVALID_ARGUMENT"}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"input token count per minute exceeds the maximum number of tokens allowed for your quota"}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"the input token count is fine but model only supports up to 8192 output tokens"}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"input token count could not be computed; the request exceeds the maximum size"}}"#
        ));
    }

    #[test]
    fn context_overflow_matcher_vendor_bodies_and_boundaries() {
        // Fixture corpus modeled on real vendor context-overflow bodies.
        assert!(body_matches_context_overflow(
            br#"{"error":{"message":"This model's maximum context length is 8192 tokens. However, your messages resulted in 12000 tokens.","type":"invalid_request_error","code":"context_length_exceeded"}}"#
        ));
        assert!(body_matches_context_overflow(
            br#"{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 250000 tokens > 200000 maximum"}}"#
        ));
        assert!(
            body_matches_context_overflow(
                br#"{"error":{"code":"prompt_too_long","message":"your prompt is too long"}}"#
            ),
            "snake_case error code signature"
        );
        assert!(
            body_matches_context_overflow(
                br#"{"error":{"type":"invalid_request_error","code":"context_length_exceeded"}}"#
            ),
            "structured context-length error code"
        );
        assert!(
            body_matches_context_overflow(
                br#"{"error":{"type":"invalid_request_error", "code" : "context_length_exceeded"}}"#
            ),
            "structured code matching tolerates JSON whitespace"
        );
        assert!(
            body_matches_context_overflow(b"CONTEXT LENGTH EXCEEDED"),
            "case-insensitive"
        );
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"invalid context length parameter"}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"unknown error code context_length_exceeded"}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"unknown payload \"code\":\"context_length_exceeded\""}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"max_tokens exceeds the model context length"}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"maximum output tokens for this context window is 4096"}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"prompt is too long or max_tokens is invalid"}}"#
        ));
        // `maximum … tokens` proximity: within 80 bytes → match.
        assert!(body_matches_context_overflow(
            b"the maximum context size is 4096 tokens"
        ));
        // Output-budget validation does not prove that the prompt exceeded the
        // context window, so unsupported provider-specific wording remains verbatim.
        for field in ["max_tokens", "max_output_tokens", "max_completion_tokens"] {
            let body = format!(r#"{{"error":{{"message":"{field} must be at most 4096"}}}}"#);
            assert!(!body_matches_context_overflow(body.as_bytes()), "{field}");
        }
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"max_tokens is invalid; max_tokens must be at most 4096"}}"#
        ));
        // ...but not when "tokens" is far from "maximum".
        let far = format!("maximum{}tokens", "x".repeat(80));
        assert!(!body_matches_context_overflow(far.as_bytes()));
        // Ambiguous 400s (the floor forwards them verbatim) match nothing.
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"Invalid parameter: temperature must be between 0 and 2"}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"max_tokens must be at least 1"}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"temperature must be at most 2 tokens"}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"maximum tokens per minute exceeded"}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"TPM limit: maximum 100000 tokens per minute"}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"max_tokens_per_minute must be at most 100000"}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"max_output_tokens_per_minute must be at most 100000"}}"#
        ));
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"max_completion_tokens_per_minute must be at most 100000"}}"#
        ));
        for period in ["minute", "second", "hour", "day"] {
            let body = format!(
                r#"{{"error":{{"message":"you exceeded the maximum number of prompt tokens per {period}"}}}}"#
            );
            assert!(!body_matches_context_overflow(body.as_bytes()), "{period}");
        }
        assert!(!body_matches_context_overflow(
            br#"{"error":{"message":"billing limit: maximum prompt tokens is 100000"}}"#
        ));
        for body in [
            br#"{"error":{"code":"prompt_too_long","message":"billing quota exceeded"}}"#
                .as_slice(),
            br#"{"error":{"message":"prompt is too long; insufficient credits"}}"#.as_slice(),
            br#"{"error":{"message":"context length exceeded; payment required"}}"#.as_slice(),
            br#"{"error":{"message":"prompt is too long; insufficient_quota"}}"#.as_slice(),
            br#"{"error":{"code":"prompt_too_long","message":"request rate exceeded"}}"#.as_slice(),
            br#"{"error":{"code":"prompt_too_long","message":"rate_exceeded"}}"#.as_slice(),
            br#"{"error":{"code":"prompt_too_long","message":"output token limit exceeded"}}"#
                .as_slice(),
            br#"{"error":{"code":"prompt_too_long","message":"output budget exceeded"}}"#
                .as_slice(),
            br#"{"error":{"code":"prompt_too_long","message":"output-budget exceeded"}}"#
                .as_slice(),
            br#"{"error":{"code":"prompt_too_long","message":"output_budget exceeded"}}"#
                .as_slice(),
            br#"{"error":{"code":"prompt_too_long","message":"usage cap reached"}}"#.as_slice(),
            br#"{"error":{"code":"prompt_too_long","message":"usage exceeded"}}"#.as_slice(),
            br#"{"error":{"code":"prompt_too_long","message":"spending cap reached"}}"#.as_slice(),
            br#"{"error":{"code":"prompt_too_long","message":"spending exceeded"}}"#.as_slice(),
        ] {
            assert!(!body_matches_context_overflow(body));
        }
        let mut trailing_billing = b"prompt_too_long".to_vec();
        trailing_billing.resize(8 * 1024 + 64, b'x');
        trailing_billing.extend_from_slice(b" payment required");
        assert!(!body_matches_context_overflow(&trailing_billing));
        let large_unambiguous = vec![b'x'; 2 * 1024 * 1024];
        let mut visits = 0;
        assert!(!scan_context_ambiguity(&large_unambiguous, || visits += 1));
        assert_eq!(visits, large_unambiguous.len());
        assert!(!body_matches_context_overflow(b"unauthenticated"));
        assert!(!body_matches_context_overflow(b""));
        // 8 KiB window: a signature beyond it is not matched.
        let mut beyond = vec![b'x'; 8 * 1024];
        beyond.extend_from_slice(b"prompt_too_long");
        assert!(!body_matches_context_overflow(&beyond));
        // Non-UTF8 bytes are tolerated (lossy).
        assert!(!body_matches_context_overflow(&[0xFF, 0xFE, 0x00, b'a']));
        // Multibyte characters around the proximity window must never panic
        // on a char-boundary slice (F2 finding: upstream-controlled bodies).
        let multibyte_far = format!("maximum{}a漢字", "a".repeat(79));
        assert!(body_matches_context_overflow(
            b"maximum context size is 4096 tokens"
        ));
        assert!(!body_matches_context_overflow(multibyte_far.as_bytes()));
        let multibyte_near = format!("maximum context 漢{}tokens", "x".repeat(10));
        assert!(
            body_matches_context_overflow(multibyte_near.as_bytes()),
            "proximity still matches when multibyte chars sit inside the window"
        );
        let multibyte_edge = format!("maximum{}漢漢漢", "x".repeat(80));
        assert!(!body_matches_context_overflow(multibyte_edge.as_bytes()));
    }

    #[test]
    fn known_plan_refusals_map_to_fixed_sentences() {
        // The two reported OpenCode plan/billing refusals are explained in
        // ModelWarden's own words instead of the withheld placeholder.
        let go = br#"{"error":{"type":"server_error","message":"Upstream request failed: An active OpenCode Go subscription is required to use Go models."}}"#;
        let message = upstream_error_message(403, go);
        assert!(message.contains("upstream returned 403"), "{message}");
        assert!(
            message.contains("OpenCode refused: this key has no active OpenCode Go subscription"),
            "{message}"
        );
        assert!(
            !message.contains("withheld"),
            "a known refusal is named, not withheld: {message}"
        );
        assert!(
            !message.contains("Upstream request failed"),
            "provider body text must never be copied through: {message}"
        );

        let free = br#"{"type":"error","error":{"type":"FreeTierError","message":"OpenCode's free tier can only be used from within OpenCode. Download it at https://opencode.ai and keep building."}}"#;
        let message = upstream_error_message(403, free);
        assert!(message.contains("upstream returned 403"), "{message}");
        assert!(
            message.contains(
                "OpenCode refused: OpenCode's free tier only works inside OpenCode itself"
            ),
            "{message}"
        );
        assert!(!message.contains("withheld"), "{message}");
        assert!(
            !message.contains("opencode.ai"),
            "the upstream URL must not pass through: {message}"
        );
    }

    #[test]
    fn unknown_or_ambiguous_bodies_stay_withheld() {
        // A plan refusal on any other status stays withheld.
        let message = upstream_error_message(402, b"subscription required");
        assert!(
            message.contains("upstream error body withheld"),
            "{message}"
        );

        // An unknown 403 body is untouched.
        let message = upstream_error_message(403, br#"{"error":{"type":"forbidden"}}"#);
        assert!(message.contains("access denied"), "{message}");
        assert!(
            message.contains("upstream error body withheld"),
            "{message}"
        );

        // Merely mentioning "subscription" is not a known signal.
        let message = upstream_error_message(403, b"your subscription could not be verified");
        assert!(
            message.contains("upstream error body withheld"),
            "bare 'subscription' must not match: {message}"
        );
        assert!(!message.contains("could not be verified"), "{message}");

        // A body carrying an email address is always withheld.
        let message = upstream_error_message(
            403,
            br#"{"error":{"message":"no active OpenCode Go subscription for user@example.com"}}"#,
        );
        assert!(
            message.contains("upstream error body withheld"),
            "a body with an email must stay withheld: {message}"
        );
        assert!(!message.contains("user@example.com"), "{message}");
    }

    #[test]
    fn upstream_failure_from_string_defaults_are_never_dead() {
        let failure = UpstreamFailure::from("response header timeout after 30s".to_string());
        assert_eq!(failure.status, 0);
        assert!(!failure.quota_exhausted);
        assert_eq!(failure.retry_after_secs, None);
        assert_eq!(failure.message(), "response header timeout after 30s");
        assert_eq!(failure.to_string(), "response header timeout after 30s");
    }

    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::{
        Form, Json, Router,
        body::Bytes,
        http::{HeaderMap, Method, StatusCode, header},
        response::IntoResponse,
        routing::post,
    };
    use futures::StreamExt as _;
    use mw_core::types::{ProviderAuthConfig, ProviderEntry, ProviderFormat};
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;

    async fn spawn_provider(app: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn provider_entry(endpoint: String, api_key: &str) -> ProviderEntry {
        ProviderEntry {
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "provider".into(),
            endpoint,
            api_key: api_key.into(),
            auth: None,
            auth_style: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: String::new(),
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

    fn opencode_go_entry() -> ProviderEntry {
        provider_entry(mw_core::config::OPENCODE_GO_BASE_URL.to_string(), "go-key")
    }

    fn opencode_session(headers: &HeaderMap) -> Option<&str> {
        headers
            .get(OPENCODE_SESSION_HEADER)
            .and_then(|value| value.to_str().ok())
    }

    #[test]
    fn an_opencode_go_request_gets_a_session_of_this_machine_and_conversation() {
        let session = |machine: &str, session: &str| {
            let headers =
                with_opencode_session(&opencode_go_entry(), HeaderMap::new(), machine, session);
            opencode_session(&headers)
                .expect("an OpenCode Go request needs x-opencode-session")
                .to_string()
        };
        let mine = session("machine-a", "ses-1");
        assert_eq!(mine.len(), 32);
        assert!(mine.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(!mine.contains("machine-a") && !mine.contains("ses-1"));
        assert_eq!(
            mine,
            session("machine-a", "ses-1"),
            "one conversation, one value"
        );
        assert_ne!(
            mine,
            session("machine-b", "ses-1"),
            "each machine its own value"
        );
        assert_ne!(
            mine,
            session("machine-a", "ses-2"),
            "each conversation its own value"
        );
    }

    #[test]
    fn the_clients_own_opencode_session_is_kept() {
        let mut headers = HeaderMap::new();
        headers.insert(
            OPENCODE_SESSION_HEADER,
            HeaderValue::from_static("pi-own-session"),
        );
        let headers = with_opencode_session(&opencode_go_entry(), headers, "machine-a", "ses-1");
        assert_eq!(opencode_session(&headers), Some("pi-own-session"));
    }

    #[test]
    fn only_opencode_go_with_a_machine_identity_gets_a_session() {
        let zen = provider_entry("https://opencode.ai/zen/v1".into(), "zen-key");
        let other = provider_entry("https://api.example.test/v1".into(), "key");
        for entry in [&zen, &other] {
            let headers = with_opencode_session(entry, HeaderMap::new(), "machine-a", "ses-1");
            assert_eq!(opencode_session(&headers), None, "{}", entry.endpoint);
        }
        let headers = with_opencode_session(&opencode_go_entry(), HeaderMap::new(), " ", "ses-1");
        assert_eq!(
            opencode_session(&headers),
            None,
            "never a value every machine shares"
        );
    }

    #[tokio::test]
    async fn each_attempt_carries_the_installations_session_for_opencode_go() {
        let config = mw_core::config::ModelWardenConfig::default_valid();
        let state = crate::server::test_state(config);
        let body = serde_json::json!({"model": "mini", "messages": []});
        let other = provider_entry("https://api.example.test/v1".into(), "key");
        let sent = crate::handlers::upstream_headers(&state, &other, HeaderMap::new(), &body).await;
        assert_eq!(opencode_session(&sent), None);

        let first = crate::handlers::upstream_headers(
            &state,
            &opencode_go_entry(),
            HeaderMap::new(),
            &body,
        )
        .await;
        let again = crate::handlers::upstream_headers(
            &state,
            &opencode_go_entry(),
            HeaderMap::new(),
            &body,
        )
        .await;
        assert!(
            opencode_session(&first).is_some(),
            "a client without a session header"
        );
        assert_eq!(opencode_session(&first), opencode_session(&again));
    }

    #[tokio::test]
    async fn command_code_and_custom_session_headers_are_scoped_per_transport() {
        let config = mw_core::config::ModelWardenConfig::default_valid();
        let state = crate::server::test_state(config);
        let body = serde_json::json!({"model": "deepseek", "messages": []});
        let cc_hdr = HeaderName::from_static(mw_core::config::COMMAND_CODE_SESSION_HEADER);
        let custom_hdr = HeaderName::from_static("x-custom-session");

        // Command Code built-in header attached automatically on /provider/v1 and /inference/v1.
        for ep in [
            "https://api.commandcode.ai/provider/v1/chat/completions",
            "https://api.commandcode.ai/inference/v1",
        ] {
            let entry = provider_entry(ep.into(), "cc-key");
            let mut client_hdrs = HeaderMap::new();
            client_hdrs.insert("x-modelwarden-session", HeaderValue::from_static("ses-cc"));
            let prepared =
                crate::handlers::upstream_headers(&state, &entry, client_hdrs, &body).await;
            let val = prepared
                .get(&cc_hdr)
                .and_then(|v| v.to_str().ok())
                .expect("commandcode-session-id must be set");
            assert_eq!(val.len(), 32);
            let built = apply_client_headers_and_auth(
                reqwest::Client::new().post(ep),
                &entry,
                &prepared,
                None,
                &[],
            )
            .build()
            .unwrap();
            assert_eq!(
                built.headers().get(&cc_hdr).and_then(|v| v.to_str().ok()),
                Some(val)
            );

            // Client's own CommandCode-Session-Id is preserved unchanged.
            let mut own = HeaderMap::new();
            own.insert(&cc_hdr, HeaderValue::from_static("client-cc-session"));
            let kept = crate::handlers::upstream_headers(&state, &entry, own, &body).await;
            let built_kept = apply_client_headers_and_auth(
                reqwest::Client::new().post(ep),
                &entry,
                &kept,
                None,
                &[],
            )
            .build()
            .unwrap();
            assert_eq!(
                built_kept
                    .headers()
                    .get(&cc_hdr)
                    .and_then(|v| v.to_str().ok()),
                Some("client-cc-session")
            );

            // session_header: "off" disables synthesizing commandcode-session-id.
            let mut disabled = entry.clone();
            disabled.session_header = Some("off".into());
            let off_hdrs =
                crate::handlers::upstream_headers(&state, &disabled, HeaderMap::new(), &body).await;
            assert!(off_hdrs.get(&cc_hdr).is_none());
        }

        // Custom session_header reaches ONLY the configured transport, never unrelated providers.
        let mut custom_entry = provider_entry("https://custom.example.test/v1".into(), "k");
        custom_entry.session_header = Some("X-Custom-Session".into());
        let prepared_custom =
            crate::handlers::upstream_headers(&state, &custom_entry, HeaderMap::new(), &body).await;
        let built_custom = apply_client_headers_and_auth(
            reqwest::Client::new().post("https://custom.example.test/v1"),
            &custom_entry,
            &prepared_custom,
            None,
            &[],
        )
        .build()
        .unwrap();
        assert!(built_custom.headers().get(&custom_hdr).is_some());

        let unrelated = provider_entry("https://unrelated.example.test/v1".into(), "k");
        let built_unrelated = apply_client_headers_and_auth(
            reqwest::Client::new().post("https://unrelated.example.test/v1"),
            &unrelated,
            &prepared_custom,
            None,
            &[],
        )
        .build()
        .unwrap();
        assert!(built_unrelated.headers().get(&custom_hdr).is_none());
        assert!(built_unrelated.headers().get(&cc_hdr).is_none());

        // Forbidden header configured directly on entry must never bypass allowlist.
        let mut bad_entry = provider_entry("https://custom.example.test/v1".into(), "k");
        bad_entry.session_header = Some("authorization".into());
        let mut bad_client = HeaderMap::new();
        bad_client.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer evil"),
        );
        bad_client.insert(header::COOKIE, HeaderValue::from_static("mw_session=evil"));
        let built_bad = apply_client_headers_and_auth(
            reqwest::Client::new().post("https://custom.example.test/v1"),
            &bad_entry,
            &bad_client,
            None,
            &[],
        )
        .build()
        .unwrap();
        assert!(built_bad.headers().get(header::AUTHORIZATION).is_none());
        assert!(built_bad.headers().get(header::COOKIE).is_none());
    }

    #[test]
    fn stripped_client_fields_not_empty() {
        assert!(
            !STRIPPED_CLIENT_FIELDS.is_empty(),
            "STRIPPED_CLIENT_FIELDS must not be empty to prevent silent disablement of field stripping"
        );
    }

    #[test]
    fn provider_request_body_preserves_chatgpt_max_effort() {
        let mut entry = provider_entry("https://chatgpt.com/backend-api".into(), "");
        entry.format = ProviderFormat::OpenAIResponses;
        entry.model = "gpt-5.5".into();
        entry.chatgpt_subscription = true;
        entry.thinking_profile = crate::thinking_profiles::known_thinking_profile("gpt-5.5", true);

        let body = br#"{
            "model": "chatgpt",
            "messages": [{"role": "user", "content": "hello"}],
            "providerOptions": {
                "openai": {"reasoningEffort": "max"}
            }
        }"#
        .to_vec();
        let output = provider_request_body(&entry, body);
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();

        assert_eq!(value["reasoning"]["effort"], "max");
        assert!(value.get("providerOptions").is_none());
    }

    #[test]
    fn provider_request_body_maps_developer_to_system_for_non_openai_upstreams() {
        let entry = provider_entry("http://127.0.0.1:9/v1".into(), "");
        let body = serde_json::to_vec(&json!({
            "model": "m",
            "messages": [
                {"role": "system", "content": "base"},
                {"role": "developer", "content": [{"type": "text", "text": "follow"}]},
                {"role": "user", "content": "hi"}
            ]
        }))
        .unwrap();
        let output = provider_request_body(&entry, body);
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(value["messages"][0]["role"], "system");
        assert_eq!(value["messages"][1]["role"], "system");
        assert_eq!(
            value["messages"][1]["content"],
            json!([{"type": "text", "text": "follow"}])
        );
        assert_eq!(value["messages"][2]["role"], "user");
        assert_eq!(value["messages"][2]["content"], "hi");
    }

    #[test]
    fn provider_request_body_keeps_developer_for_api_openai_com() {
        let entry = provider_entry("https://api.openai.com/v1".into(), "");
        let body = serde_json::to_vec(&json!({
            "model": "m",
            "messages": [{"role": "developer", "content": "follow"}]
        }))
        .unwrap();
        assert_eq!(provider_request_body(&entry, body.clone()), body);
    }

    #[test]
    fn provider_request_body_treats_an_openai_lookalike_as_non_openai() {
        let entry = provider_entry("https://api.openai.com.evil.example/v1".into(), "");
        let body = serde_json::to_vec(&json!({
            "model": "m",
            "messages": [{"role": "developer", "content": "follow"}]
        }))
        .unwrap();
        let output = provider_request_body(&entry, body);
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(value["messages"][0]["role"], "system");
    }

    fn openai_only_chat_body() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "model": "m",
            "messages": [{"role": "user", "content": "hi"}],
            "store": false,
            "user": "u1",
            "safety_identifier": "s1",
            "max_completion_tokens": 300,
            "seed": 7,
            "metadata": {"k": "v"},
            "service_tier": "auto",
            "parallel_tool_calls": false,
            "stream_options": {"include_usage": true},
            "unknown_control": 1
        }))
        .unwrap()
    }
    #[test]
    fn provider_request_body_adapts_openai_only_fields_for_mistral() {
        let entry = provider_entry("https://api.mistral.ai/v1/chat/completions".into(), "");
        let output = provider_request_body(&entry, openai_only_chat_body());
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        for refused in [
            "store",
            "user",
            "safety_identifier",
            "max_completion_tokens",
            "seed",
        ] {
            assert!(value.get(refused).is_none(), "{refused} reached Mistral");
        }
        assert_eq!(value["max_tokens"], 300);
        assert_eq!(value["random_seed"], 7);
        // Fields Mistral accepts, and a genuinely unknown control, are forwarded
        // unchanged so Mistral can still refuse what it does not support.
        assert_eq!(value["metadata"], json!({"k": "v"}));
        assert_eq!(value["service_tier"], "auto");
        assert_eq!(value["parallel_tool_calls"], false);
        assert_eq!(value["stream_options"], json!({"include_usage": true}));
        assert_eq!(value["unknown_control"], 1);
    }

    /// B5 / B7: the new top-level `verbosity` (a Responses control the bridge
    /// now emits) must not reach Mistral, while `response_format` passes.
    #[test]
    fn provider_request_body_drops_verbosity_but_keeps_response_format_for_mistral() {
        let body = serde_json::to_vec(&json!({
            "model": "m",
            "messages": [{"role": "user", "content": "hi"}],
            "verbosity": "low",
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "out",
                    "schema": {"type": "object"},
                    "strict": false
                }
            }
        }))
        .unwrap();

        let mistral = provider_entry("https://api.mistral.ai/v1/chat/completions".into(), "");
        let value: serde_json::Value =
            serde_json::from_slice(&provider_request_body(&mistral, body.clone())).unwrap();
        assert!(
            value.get("verbosity").is_none(),
            "verbosity reached Mistral: {value}"
        );
        assert_eq!(
            value["response_format"]["type"], "json_schema",
            "response_format must pass through (review #7009)"
        );

        // A non-Mistral binding keeps both fields exactly as sent.
        let other = provider_entry("https://opencode.ai/zen/v1/chat/completions".into(), "");
        let kept: serde_json::Value =
            serde_json::from_slice(&provider_request_body(&other, body)).unwrap();
        assert_eq!(kept["verbosity"], "low");
        assert_eq!(kept["response_format"]["type"], "json_schema");
    }

    #[test]
    fn provider_request_body_keeps_the_smaller_reply_limit_for_mistral() {
        let entry = provider_entry("https://api.mistral.ai/v1/chat/completions".into(), "");
        for (max_tokens, max_completion_tokens, expected) in [(500, 200, 200), (100, 900, 100)] {
            let body = serde_json::to_vec(&json!({
                "model": "m",
                "messages": [{"role": "user", "content": "hi"}],
                "max_tokens": max_tokens,
                "max_completion_tokens": max_completion_tokens,
                "seed": 1,
                "random_seed": 2
            }))
            .unwrap();
            let value: serde_json::Value =
                serde_json::from_slice(&provider_request_body(&entry, body)).unwrap();
            assert_eq!(value["max_tokens"], expected);
            assert!(value.get("max_completion_tokens").is_none());
            // A client's own random_seed wins over the OpenAI spelling.
            assert_eq!(value["random_seed"], 2);
            assert!(value.get("seed").is_none());
        }
        // A numeric limit wins over a null `max_tokens`.
        let body = serde_json::to_vec(&json!({
            "model": "m",
            "messages": [{"role": "user", "content": "hi"}],
            "max_tokens": null,
            "max_completion_tokens": 300
        }))
        .unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&provider_request_body(&entry, body)).unwrap();
        assert_eq!(value["max_tokens"], 300);
        assert!(value.get("max_completion_tokens").is_none());
    }

    #[test]
    fn provider_request_body_keeps_openai_only_fields_for_other_upstreams() {
        for endpoint in [
            "https://api.openai.com/v1",
            "https://opencode.ai/zen/v1/chat/completions",
            "https://api.mistral.ai.evil.example/v1/chat/completions",
        ] {
            let entry = provider_entry(endpoint.into(), "");
            let body = openai_only_chat_body();
            assert_eq!(
                provider_request_body(&entry, body.clone()),
                body,
                "{endpoint} body changed"
            );
        }
    }

    #[test]
    fn provider_request_body_without_developer_is_byte_identical() {
        let entry = provider_entry("http://127.0.0.1:9/v1".into(), "");
        let body =
            br#" { "model" : "m", "messages" : [ {"role":"user","content":"hi"} ] } "#.to_vec();
        assert_eq!(provider_request_body(&entry, body.clone()), body);
    }

    #[test]
    fn provider_request_body_does_not_map_developer_for_a_transparent_binding() {
        let mut entry = provider_entry("http://127.0.0.1:9/v1".into(), "");
        entry.transparent_forward = true;
        let body = serde_json::to_vec(&json!({
            "model": "m",
            "messages": [{"role": "developer", "content": "follow"}]
        }))
        .unwrap();
        assert_eq!(provider_request_body(&entry, body.clone()), body);
    }

    #[test]
    fn provider_request_body_drops_parameters_an_explicit_false_binding_cannot_take() {
        let entry = provider_entry("http://127.0.0.1:9/v1".into(), "");
        let support = BindingParameterSupport {
            temperature: Some(false),
            parallel_tool_calls: Some(false),
            verbosity: Some(false),
        };
        let body = serde_json::to_vec(&json!({
            "model": "m",
            "messages": [],
            "temperature": 0.2,
            "parallel_tool_calls": true,
            "verbosity": "low",
            "text": {"verbosity": "high", "format": {"type": "text"}},
            "top_p": 0.9
        }))
        .unwrap();

        let output = provider_request_body_with_support(&entry, &support, body);
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert!(value.get("temperature").is_none(), "{value}");
        assert!(value.get("parallel_tool_calls").is_none(), "{value}");
        assert!(value.get("verbosity").is_none(), "{value}");
        assert!(value["text"].get("verbosity").is_none(), "{value}");
        // top_p is not covered by a documented temperature:false rule.
        assert_eq!(value["top_p"], 0.9);
        assert_eq!(value["text"]["format"]["type"], "text");
    }

    #[test]
    fn provider_request_body_keeps_parameters_when_support_is_unknown() {
        let entry = provider_entry("http://127.0.0.1:9/v1".into(), "");
        let body = serde_json::to_vec(&json!({
            "model": "m",
            "messages": [],
            "temperature": 0.2,
            "parallel_tool_calls": true,
            "verbosity": "low"
        }))
        .unwrap();

        let output = provider_request_body_with_support(
            &entry,
            &BindingParameterSupport::default(),
            body.clone(),
        );
        assert_eq!(output, body);
    }

    #[test]
    fn provider_request_body_without_a_droppable_field_is_byte_identical() {
        let entry = provider_entry("http://127.0.0.1:9/v1".into(), "");
        let support = BindingParameterSupport {
            temperature: Some(false),
            parallel_tool_calls: Some(false),
            verbosity: Some(false),
        };
        let body = br#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#.to_vec();

        let output = provider_request_body_with_support(&entry, &support, body.clone());
        assert_eq!(output, body);
    }

    #[test]
    fn provider_request_body_keeps_chatgpt_xhigh_and_max_distinct_and_maps_ultra_to_max() {
        let mut entry = provider_entry("https://chatgpt.com/backend-api".into(), "");
        entry.format = ProviderFormat::OpenAIResponses;
        entry.model = "gpt-5.5".into();
        entry.chatgpt_subscription = true;
        entry.thinking_profile = crate::thinking_profiles::known_thinking_profile("gpt-5.5", true);

        for (requested, expected) in [
            ("xhigh", "xhigh"),
            ("max", "max"),
            // Codex Ultra is an orchestration preset. Its provider-facing
            // reasoning component uses the strongest valid API effort.
            ("ultra", "max"),
        ] {
            let body = serde_json::to_vec(&serde_json::json!({
                "model": "chatgpt",
                "messages": [{"role": "user", "content": "hello"}],
                "reasoning_effort": requested
            }))
            .unwrap();
            let output = provider_request_body(&entry, body);
            let value: serde_json::Value = serde_json::from_slice(&output).unwrap();

            assert_eq!(value["reasoning"]["effort"], expected, "{requested}");
            assert!(value.get("reasoning_effort").is_none());
            assert!(value.get("reasoningEffort").is_none());
        }
    }

    #[test]
    fn provider_request_body_never_forwards_literal_ultra_to_chatgpt() {
        use mw_core::thinking::{ThinkingLevel, ThinkingProfile, WireLevel};
        use std::collections::BTreeMap;

        let mut entry = provider_entry("https://chatgpt.com/backend-api".into(), "");
        entry.format = ProviderFormat::OpenAIResponses;
        entry.model = "gpt-5.6-sol".into();
        entry.chatgpt_subscription = true;
        // Simulate a stale learned/discovered profile from the historical
        // alias-collision bug. Forwarding remains safe even before that
        // profile is refreshed.
        entry.thinking_profile = Some(ThinkingProfile::new(BTreeMap::from([(
            ThinkingLevel::Max,
            WireLevel::Str("ultra".into()),
        )])));

        for requested in ["xhigh", "max", "ultra"] {
            let body = serde_json::to_vec(&serde_json::json!({
                "model": "chatgpt_sol",
                "input": [{"role": "user", "content": "hello"}],
                "reasoning": {"effort": requested}
            }))
            .unwrap();
            let output = provider_request_body(&entry, body);
            let value: serde_json::Value = serde_json::from_slice(&output).unwrap();

            assert_eq!(value["reasoning"]["effort"], "max", "{requested}");
            assert_ne!(value["reasoning"]["effort"], "ultra", "{requested}");
        }
    }

    #[test]
    fn provider_request_body_preserves_chatgpt_priority_service_tier() {
        let mut entry = provider_entry("https://chatgpt.com/backend-api".into(), "");
        entry.format = ProviderFormat::OpenAIResponses;
        entry.model = "gpt-5.6-sol".into();
        entry.chatgpt_subscription = true;
        entry.thinking_profile =
            crate::thinking_profiles::known_thinking_profile("gpt-5.6-sol", true);

        let body = serde_json::to_vec(&serde_json::json!({
            "model": "chatgpt_sol",
            "input": [{"role": "user", "content": "hello"}],
            "service_tier": "priority",
            "reasoning": {"effort": "max"}
        }))
        .unwrap();
        let output = provider_request_body(&entry, body);
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();

        assert_eq!(value["service_tier"], "priority");
        assert_eq!(value["reasoning"]["effort"], "max");
    }

    #[test]
    fn provider_request_body_downgrades_max_for_known_non_max_models() {
        let mut entry = provider_entry("https://provider.test/v1".into(), "");
        entry.model = "mimo-v2.5-pro".into();
        entry.thinking_profile =
            crate::thinking_profiles::known_thinking_profile("mimo-v2.5-pro", false);

        let body = br#"{
            "model": "alias",
            "messages": [],
            "reasoning_effort": "max"
        }"#
        .to_vec();
        let output = provider_request_body(&entry, body);
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();

        assert_eq!(value["model"], "mimo-v2.5-pro");
        // The non-max row has neither xhigh nor max, so max clamps to high.
        assert_eq!(value["reasoning_effort"], "high");
    }

    #[test]
    fn provider_request_body_maps_xhigh_to_max_for_known_max_models() {
        let mut entry = provider_entry("https://provider.test/v1".into(), "");
        entry.model = "glm-5.2".into();
        entry.thinking_profile = crate::thinking_profiles::known_thinking_profile("glm-5.2", false);

        let body = br#"{
            "model": "alias",
            "messages": [],
            "reasoning_effort": "xhigh"
        }"#
        .to_vec();
        let output = provider_request_body(&entry, body);
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();

        assert_eq!(value["model"], "glm-5.2");
        assert_eq!(value["reasoning_effort"], "max");
    }

    #[test]
    fn unknown_model_passthrough_byte_identical() {
        let mut entry = provider_entry("https://provider.test/v1".into(), "");
        entry.model = String::new();
        entry.format = ProviderFormat::Ollama;
        entry.thinking_profile =
            crate::thinking_profiles::known_thinking_profile("totally-unknown", false);
        assert!(
            entry.thinking_profile.is_none(),
            "unknown model must have no profile"
        );

        // No legacy proceed condition applies (not strict/chatgpt/override):
        // even with an effort field present the body must stay untouched.
        let body = br#"{"messages": [], "reasoning_effort": "medium"}"#.to_vec();
        let output = provider_request_body(&entry, body.clone());
        assert_eq!(output, body);
    }

    #[test]
    fn transparent_forward_suppresses_thinking_rewrite() {
        let mut entry = provider_entry("https://provider.test/v1".into(), "");
        entry.model = String::new();
        entry.format = ProviderFormat::Ollama;
        entry.thinking_profile = crate::thinking_profiles::known_thinking_profile("glm-5.2", false);
        entry.transparent_forward = true;

        // xhigh would normally map to "max" for glm-5.2; disabled proxy must
        // leave it untouched.
        let body = br#"{"messages": [], "reasoning_effort": "xhigh"}"#.to_vec();
        let output = provider_request_body(&entry, body.clone());
        assert_eq!(output, body, "disabled proxy must be byte-transparent");
    }

    #[test]
    fn profiled_entry_rounds_up_without_legacy_conditions() {
        use mw_core::thinking::{ThinkingProfile, WireLevel};

        let mut entry = provider_entry("https://provider.test/v1".into(), "");
        entry.format = ProviderFormat::Ollama;
        entry.model = String::new();
        let mut supported = std::collections::BTreeMap::new();
        for (name, wire) in [("low", "low"), ("medium", "medium"), ("high", "high")] {
            supported.insert(
                mw_core::thinking::ThinkingLevel::parse(name).unwrap(),
                WireLevel::Str(wire.into()),
            );
        }
        entry.thinking_profile = Some(ThinkingProfile::new(supported));

        // medium is supported: unchanged wire but the engine engaged.
        let body = br#"{"messages": [], "reasoning_effort": "medium"}"#;
        let output = provider_request_body(&entry, body.to_vec());
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(value["reasoning_effort"], "medium");

        // medium missing from the profile: rounds up to high.
        let mut supported = std::collections::BTreeMap::new();
        for name in ["low", "high"] {
            supported.insert(
                mw_core::thinking::ThinkingLevel::parse(name).unwrap(),
                WireLevel::Str(name.into()),
            );
        }
        entry.thinking_profile = Some(ThinkingProfile::new(supported));
        let body = br#"{"messages": [], "reasoningEffort": "medium"}"#;
        let output = provider_request_body(&entry, body.to_vec());
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(value["reasoningEffort"], "high");
    }

    fn mapped_entry(levels: &[(&str, Option<&str>)]) -> ProviderEntry {
        use mw_core::thinking::{ThinkingLevel, ThinkingProfile, WireLevel};

        let mut entry = provider_entry("https://provider.test/v1".into(), "");
        entry.format = ProviderFormat::OpenAIResponses;
        entry.model = "fixture-model".into();
        let supported = levels
            .iter()
            .map(|(level, wire)| {
                (
                    ThinkingLevel::parse(level).unwrap(),
                    wire.map_or(WireLevel::RemoveField, |wire| WireLevel::Str(wire.into())),
                )
            })
            .collect();
        entry.thinking_profile = Some(ThinkingProfile::new(supported));
        entry
    }

    /// The recorded resolution must equal what forwarding actually sends.
    fn sent_effort(entry: &ProviderEntry, body: &serde_json::Value) -> Option<String> {
        let output = provider_request_body(entry, serde_json::to_vec(body).unwrap());
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        value
            .pointer("/reasoning/effort")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    }

    #[test]
    fn effort_resolution_records_the_forwarded_translation() {
        let entry = mapped_entry(&[("low", Some("mw-low")), ("high", Some("mw-high"))]);
        // Exact level: not adjusted.
        let body = serde_json::json!({"model":"general","reasoning":{"effort":"high"}});
        let resolution = reasoning_effort_resolution(&entry, Some(&body)).unwrap();
        assert_eq!(resolution.requested, "high");
        assert_eq!(resolution.applied.as_deref(), Some("high"));
        assert_eq!(resolution.wire.as_deref(), Some("mw-high"));
        assert!(!resolution.adjusted && !resolution.field_removed);
        assert_eq!(sent_effort(&entry, &body).as_deref(), Some("mw-high"));
        // Unsupported level rounds up: adjusted, and the wire is what was sent.
        let body = serde_json::json!({"model":"general","reasoning":{"effort":"medium"}});
        let resolution = reasoning_effort_resolution(&entry, Some(&body)).unwrap();
        assert_eq!(
            (resolution.requested.as_str(), resolution.applied.as_deref()),
            ("medium", Some("high"))
        );
        assert!(resolution.adjusted);
        assert_eq!(resolution.wire, sent_effort(&entry, &body));
        // Nothing at or above: clamps down.
        let body = serde_json::json!({"reasoning":{"effort":"xhigh"}});
        let resolution = reasoning_effort_resolution(&entry, Some(&body)).unwrap();
        assert_eq!(resolution.applied.as_deref(), Some("high"));
        assert!(resolution.adjusted);
        assert_eq!(resolution.wire, sent_effort(&entry, &body));
    }

    #[test]
    fn effort_resolution_records_field_removal_passthrough_and_absence() {
        let entry = mapped_entry(&[("off", None), ("low", Some("mw-low"))]);
        let body = serde_json::json!({"reasoning":{"effort":"none"}});
        let resolution = reasoning_effort_resolution(&entry, Some(&body)).unwrap();
        assert_eq!(resolution.requested, "none");
        assert_eq!(resolution.applied.as_deref(), Some("off"));
        assert!(resolution.field_removed && resolution.wire.is_none());
        assert!(
            !resolution.adjusted,
            "none is the off level, not an adjustment"
        );
        assert_eq!(sent_effort(&entry, &body), None);
        // Top-level spellings are read like forwarding reads them.
        let body = serde_json::json!({"reasoning_effort":"low"});
        let resolution = reasoning_effort_resolution(&entry, Some(&body)).unwrap();
        assert_eq!(resolution.wire.as_deref(), Some("mw-low"));
        // No profile: passed through unchanged, nothing applied.
        let plain = provider_entry("https://provider.test/v1".into(), "fixture-model");
        let body = serde_json::json!({"reasoning":{"effort":"medium"}});
        let resolution = reasoning_effort_resolution(&plain, Some(&body)).unwrap();
        assert_eq!(resolution.applied, None);
        assert_eq!(resolution.wire.as_deref(), Some("medium"));
        assert!(!resolution.adjusted);
        // Free text is never recorded verbatim.
        let body = serde_json::json!({"reasoning":{"effort":"think about secret things"}});
        let resolution = reasoning_effort_resolution(&entry, Some(&body)).unwrap();
        assert_eq!(resolution.requested, "other");
        assert_eq!(resolution.wire.as_deref(), Some("other"));
        // No effort, no body, or a non-object body: nothing recorded.
        assert!(
            reasoning_effort_resolution(&entry, Some(&serde_json::json!({"model":"x"}))).is_none()
        );
        assert!(reasoning_effort_resolution(&entry, None).is_none());
        assert!(reasoning_effort_resolution(&entry, Some(&serde_json::json!([1]))).is_none());
    }

    #[test]
    fn no_effort_field_untouched_even_with_profile() {
        let mut entry = provider_entry("https://provider.test/v1".into(), "");
        entry.format = ProviderFormat::Ollama;
        entry.model = String::new();
        entry.thinking_profile = crate::thinking_profiles::known_thinking_profile("glm-5.2", false);

        let body = br#"{"messages": [{"role":"user","content":"hi"}]}"#.to_vec();
        let output = provider_request_body(&entry, body.clone());
        assert_eq!(output, body, "no effort tokens: byte-identical passthrough");
    }

    /// A catalog profile resolves by the owner's one rounding rule (2026-10-20,
    /// S9), which supersedes I042.4's "the catalog only lowers": the nearest
    /// listed level wins in either direction. It adds nothing when the client
    /// sent no effort, never touches an Anthropic budget, and records its
    /// import. `proxy.thinking_rounding = ceiling` restores the old rule.
    #[test]
    fn catalog_profile_rounds_by_the_configured_policy() {
        use crate::thinking_profiles::tests::{TEST_CATALOG_IMPORT, catalog_with};
        let mut entry = provider_entry("https://provider.test/v1".into(), "gap-model");
        entry.thinking_profile = crate::thinking_profiles::catalog_profile(
            &catalog_with(
                "example",
                "gap-model",
                &["medium", "high"],
                TEST_CATALOG_IMPORT,
            ),
            "example",
            "gap-model",
        );
        assert!(entry.thinking_profile.is_some());

        let body = serde_json::json!({"model":"gap-model","reasoning":{"effort":"xhigh"}});
        assert_eq!(sent_effort(&entry, &body).as_deref(), Some("high"));
        let resolution = reasoning_effort_resolution(&entry, Some(&body)).unwrap();
        assert_eq!(resolution.applied.as_deref(), Some("high"));
        assert_eq!(
            resolution.catalog_import.as_deref(),
            Some(TEST_CATALOG_IMPORT)
        );

        // low is one rank from medium and two from high: raised to the
        // nearest listed level, with the import recorded.
        let body = serde_json::json!({"model":"gap-model","reasoning":{"effort":"low"}});
        assert_eq!(
            sent_effort(&entry, &body).as_deref(),
            Some("medium"),
            "nearest listed level"
        );
        let resolution = reasoning_effort_resolution(&entry, Some(&body)).unwrap();
        assert_eq!(
            (
                resolution.applied.as_deref(),
                resolution.catalog_import.as_deref()
            ),
            (Some("medium"), Some(TEST_CATALOG_IMPORT))
        );
        // off has no listed slot: it lands on the weakest listed level.
        let body = serde_json::json!({"model":"gap-model","reasoning":{"effort":"off"}});
        assert_eq!(sent_effort(&entry, &body).as_deref(), Some("medium"));

        // The one-word rollback: ceiling rounds low up to medium too here (the
        // next level above), and would have left a level above untouched.
        let mut legacy = entry.clone();
        legacy.thinking_rounding = mw_core::thinking::RoundingPolicy {
            mode: mw_core::thinking::RoundingMode::Ceiling,
            tie: mw_core::thinking::RoundingTie::Up,
        };
        let body = serde_json::json!({"model":"gap-model","reasoning":{"effort":"low"}});
        assert_eq!(sent_effort(&legacy, &body).as_deref(), Some("medium"));
        // Under ceiling, xhigh goes to the smallest level at-or-above (none),
        // then clamps to the highest below: high. Same as nearest here.
        let body = serde_json::json!({"model":"gap-model","reasoning":{"effort":"xhigh"}});
        assert_eq!(sent_effort(&legacy, &body).as_deref(), Some("high"));

        let top_level = serde_json::json!({"model":"gap-model","reasoning_effort":"max"});
        let output = provider_request_body(&entry, serde_json::to_vec(&top_level).unwrap());
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(value["reasoning_effort"], "high");

        for untouched in [
            br#"{"model":"gap-model","messages":[{"role":"user","content":"hi"}]}"#.to_vec(),
            br#"{"model":"gap-model","thinking":{"type":"enabled","budget_tokens":64000}}"#
                .to_vec(),
        ] {
            assert_eq!(provider_request_body(&entry, untouched.clone()), untouched);
        }
    }

    #[test]
    fn off_wire_absent_removes_field() {
        use mw_core::thinking::{ThinkingLevel, ThinkingProfile, WireLevel};

        let mut entry = provider_entry("https://provider.test/v1".into(), "");
        entry.format = ProviderFormat::Ollama;
        entry.model = String::new();
        let mut supported = std::collections::BTreeMap::new();
        supported.insert(ThinkingLevel::Off, WireLevel::RemoveField);
        supported.insert(ThinkingLevel::Low, WireLevel::Str("low".into()));
        entry.thinking_profile = Some(ThinkingProfile::new(supported));

        let body = br#"{"messages": [], "reasoning_effort": "none"}"#;
        let output = provider_request_body(&entry, body.to_vec());
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert!(
            value.get("reasoning_effort").is_none(),
            "off must remove the field"
        );
    }

    #[test]
    fn chatgpt_body_without_effort_still_gets_default_medium() {
        let mut entry = provider_entry("https://chatgpt.com/backend-api".into(), "");
        entry.format = ProviderFormat::OpenAIResponses;
        entry.model = "gpt-5.5".into();
        entry.chatgpt_subscription = true;
        entry.thinking_profile = crate::thinking_profiles::known_thinking_profile("gpt-5.5", true);

        let body = br#"{
            "model": "chatgpt",
            "input": "hello"
        }"#
        .to_vec();
        let output = provider_request_body(&entry, body);
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(
            value["reasoning"]["effort"], "medium",
            "pre-peek must not kill chatgpt default-effort injection"
        );
    }

    #[tokio::test]
    async fn forward_request_builds_provider_url_and_replaces_authorization() {
        async fn echo_headers(headers: HeaderMap, body: Bytes) -> impl IntoResponse {
            let authorization = headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            let host = headers
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            let content_length = headers
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            let accept_encoding = headers
                .get(header::ACCEPT_ENCODING)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();

            axum::Json(json!({
                "authorization": authorization,
                "host": host,
                "content_length": content_length,
                "accept_encoding": accept_encoding,
                "body": body
            }))
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(echo_headers))).await;
        let mut entry = provider_entry(endpoint, "provider-key");
        entry.auth_style = Some(ProviderAuthStyle::FormatDefault);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            "Bearer modelwarden-key".parse().unwrap(),
        );
        headers.insert(header::HOST, "client.example".parse().unwrap());
        headers.insert(header::CONTENT_LENGTH, "999".parse().unwrap());
        headers.insert(header::ACCEPT_ENCODING, "gzip, br".parse().unwrap());
        headers.insert("x-forward-me", "yes".parse().unwrap());
        let body = br#"{"model":"gpt-4o","messages":[]}"#.to_vec();

        let test_client = reqwest::Client::new();
        let (status, response_headers, response_body) = forward_request(
            &test_client,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            headers,
            body,
            None,
        )
        .await
        .expect("forwarding should succeed");
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();

        assert_eq!(status, 200);
        assert!(response_headers.contains_key(header::CONTENT_TYPE));
        // OpenAI format must wrap the key in "Bearer <key>" so upstream
        // providers actually accept the credential.
        assert_eq!(response_json["authorization"], "Bearer provider-key");
        assert_ne!(response_json["host"], "client.example");
        assert_ne!(response_json["content_length"], "999");
        assert_eq!(response_json["accept_encoding"], "identity");
        assert_eq!(response_json["body"]["model"], "gpt-4o");
    }

    /// A fake upstream recording every request's headers, on any path.
    async fn spawn_recording_provider() -> (String, std::sync::Arc<std::sync::Mutex<Vec<HeaderMap>>>)
    {
        let seen: std::sync::Arc<std::sync::Mutex<Vec<HeaderMap>>> = Default::default();
        let sink = seen.clone();
        let app = Router::new().fallback(move |headers: HeaderMap| {
            let sink = sink.clone();
            async move {
                sink.lock().unwrap().push(headers);
                axum::Json(json!({"id": "msg", "type": "message", "content": []}))
            }
        });
        (spawn_provider(app).await, seen)
    }

    fn header_values_contain(seen: &[HeaderMap], needle: &str) -> bool {
        seen.iter().any(|headers| {
            headers
                .values()
                .any(|value| String::from_utf8_lossy(value.as_bytes()).contains(needle))
        })
    }

    /// review #20477 finding 12: a client value that only begins with an access
    /// token (trailing text, a second token, a refresh token run on) is refused
    /// at material resolution; the upstream is never asked.
    #[tokio::test]
    async fn a_claude_login_with_trailing_token_material_is_refused() {
        const LOGIN: &str = concat!("Bearer sk-a", "nt-oat01-client-login-canary_AbC-123");
        let client = reqwest::Client::new();
        for value in [
            format!("{LOGIN} trailing"),
            format!("{LOGIN}{}", concat!(",sk", "-ant-oat01-second")),
            format!("{LOGIN}{}", concat!("sk", "-ant-ort01-refresh")),
        ] {
            let (endpoint, seen) = spawn_recording_provider().await;
            let entry = ProviderEntry {
                format: ProviderFormat::Anthropic,
                auth_style: Some(ProviderAuthStyle::ClaudeClientLogin),
                claude_subscription_endpoint: true,
                ..provider_entry(endpoint, "")
            };
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, value.parse().unwrap());
            let sent = forward_request(
                &client,
                &entry,
                &Method::POST,
                "/v1/messages",
                headers,
                br#"{"model":"claude-opus-4-1","max_tokens":8,"messages":[]}"#.to_vec(),
                None,
            )
            .await;
            assert!(sent.is_err(), "{value}");
            assert!(seen.lock().unwrap().is_empty(), "{value} went upstream");
        }
        // Control: the exact value is still passed through.
        let (endpoint, seen) = spawn_recording_provider().await;
        let entry = ProviderEntry {
            format: ProviderFormat::Anthropic,
            auth_style: Some(ProviderAuthStyle::ClaudeClientLogin),
            claude_subscription_endpoint: true,
            ..provider_entry(endpoint, "")
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, LOGIN.parse().unwrap());
        forward_request(
            &client,
            &entry,
            &Method::POST,
            "/v1/messages",
            headers,
            br#"{"model":"claude-opus-4-1","max_tokens":8,"messages":[]}"#.to_vec(),
            None,
        )
        .await
        .expect("the exact login is sent");
        assert_eq!(seen.lock().unwrap()[0][header::AUTHORIZATION], LOGIN);
    }

    /// review #20083 point 1, design note §4/§5: a Claude.ai credential (the
    /// client's own login or a configured access token) reaches only an
    /// Anthropic binding at a trusted origin, byte for byte as a Bearer; every
    /// other binding, a failover target included, gets its own credential and
    /// never the token; the client key and `x-modelwarden-*` never go upstream.
    #[tokio::test]
    async fn claude_subscription_credentials_reach_only_trusted_anthropic_bindings() {
        const LOGIN: &str = concat!("sk-a", "nt-oat01-client-login-canary_AbC-123");
        const CONFIGURED: &str = concat!("sk-a", "nt-oat01-configured-canary_AbC-123");
        let client = reqwest::Client::new();
        let client_headers = |authorization: &[&str]| {
            let mut headers = HeaderMap::new();
            for value in authorization {
                headers.append(header::AUTHORIZATION, value.parse().unwrap());
            }
            headers.insert(
                "anthropic-beta",
                "oauth-2025-04-20,fine-grained-x".parse().unwrap(),
            );
            headers.insert("x-api-key", "mw-client-key".parse().unwrap());
            headers.insert("x-modelwarden-client-key", "mw-client-key".parse().unwrap());
            headers.insert("x-modelwarden-session", "s1".parse().unwrap());
            headers
        };
        let login = format!("Bearer {LOGIN}");
        let anthropic = |endpoint: &str, key: &str, style, trusted| ProviderEntry {
            format: ProviderFormat::Anthropic,
            auth_style: style,
            claude_subscription_endpoint: trusted,
            ..provider_entry(endpoint.to_string(), key)
        };
        let body = br#"{"model":"claude-opus-4-1","max_tokens":8,"messages":[]}"#.to_vec();
        let send = |entry: ProviderEntry, headers: HeaderMap| {
            let client = client.clone();
            let body = body.clone();
            async move {
                forward_request(
                    &client,
                    &entry,
                    &Method::POST,
                    "/v1/messages",
                    headers,
                    body,
                    None,
                )
                .await
            }
        };

        // 1. Pass-through to a trusted Anthropic binding: the client's value,
        //    byte for byte, and its betas verbatim; nothing of ours upstream.
        let (endpoint, seen) = spawn_recording_provider().await;
        let entry = anthropic(
            &endpoint,
            "",
            Some(ProviderAuthStyle::ClaudeClientLogin),
            true,
        );
        send(entry, client_headers(&[&login]))
            .await
            .expect("pass-through is sent");
        let got = seen.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0][header::AUTHORIZATION], login.as_str());
        assert_eq!(got[0]["anthropic-beta"], "oauth-2025-04-20,fine-grained-x");
        for absent in [
            "x-api-key",
            "x-modelwarden-client-key",
            "x-modelwarden-session",
        ] {
            assert!(got[0].get(absent).is_none(), "{absent} went upstream");
        }
        assert!(!header_values_contain(&got, "mw-client-key"));

        // 2. Configured access token on a trusted Anthropic binding: Bearer,
        //    merged OAuth beta, never x-api-key whatever the style says.
        for style in [
            None,
            Some(ProviderAuthStyle::XApiKey),
            Some(ProviderAuthStyle::Bearer),
        ] {
            let (endpoint, seen) = spawn_recording_provider().await;
            let entry = anthropic(&endpoint, CONFIGURED, style.clone(), true);
            send(entry, client_headers(&[&login]))
                .await
                .expect("configured token is sent");
            let got = seen.lock().unwrap().clone();
            assert_eq!(
                got[0][header::AUTHORIZATION],
                format!("Bearer {CONFIGURED}").as_str()
            );
            assert_eq!(got[0]["anthropic-beta"], "oauth-2025-04-20,fine-grained-x");
            assert!(got[0].get("x-api-key").is_none(), "{style:?}");
            assert!(
                !header_values_contain(&got, LOGIN),
                "the client's login never rides along"
            );
        }
        let (endpoint, seen) = spawn_recording_provider().await;
        let mut no_beta = client_headers(&[]);
        no_beta.remove("anthropic-beta");
        send(anthropic(&endpoint, CONFIGURED, None, true), no_beta)
            .await
            .unwrap();
        assert_eq!(
            seen.lock().unwrap()[0]["anthropic-beta"],
            mw_core::claude_subscription::OAUTH_BETA
        );

        // 3. Refused before any request: an untrusted endpoint, a missing,
        //    repeated, refresh or non-Bearer login, a refresh token, and an
        //    access token on another format.
        let refusals: Vec<(ProviderEntry, HeaderMap)> = vec![
            (
                anthropic("", "", Some(ProviderAuthStyle::ClaudeClientLogin), false),
                client_headers(&[&login]),
            ),
            (
                anthropic("", "", Some(ProviderAuthStyle::ClaudeClientLogin), true),
                client_headers(&[]),
            ),
            (
                anthropic("", "", Some(ProviderAuthStyle::ClaudeClientLogin), true),
                client_headers(&[&login, &login]),
            ),
            (
                anthropic("", "", Some(ProviderAuthStyle::ClaudeClientLogin), true),
                client_headers(&[concat!("Bearer sk-a", "nt-ort01-client-refresh-canary")]),
            ),
            (
                anthropic("", "", Some(ProviderAuthStyle::ClaudeClientLogin), true),
                client_headers(&[LOGIN]),
            ),
            (
                anthropic("", "", Some(ProviderAuthStyle::ClaudeClientLogin), true),
                client_headers(&[concat!("Bearer sk", "-ant-api03-not-a-login")]),
            ),
            (anthropic("", CONFIGURED, None, false), client_headers(&[])),
            (
                anthropic(
                    "",
                    concat!("sk-a", "nt-ort01-configured-refresh"),
                    None,
                    true,
                ),
                client_headers(&[]),
            ),
            (
                ProviderEntry {
                    format: ProviderFormat::OpenAI,
                    ..anthropic("", CONFIGURED, None, true)
                },
                client_headers(&[]),
            ),
        ];
        for (index, (template, headers)) in refusals.into_iter().enumerate() {
            let (endpoint, seen) = spawn_recording_provider().await;
            let entry = ProviderEntry {
                endpoint,
                ..template
            };
            let error = send(entry, headers)
                .await
                .expect_err("refused before sending");
            assert!(
                seen.lock().unwrap().is_empty(),
                "row {index} reached the upstream"
            );
            assert!(!error.contains("canary"), "row {index}: {error}");
        }

        // 4. Failover targets and ordinary bindings with the client's login
        //    on the request: their own credential only, never the token.
        for entry_template in [
            provider_entry(String::new(), "deepseek-key"),
            anthropic("", concat!("sk", "-ant-api03-account-key"), None, true),
            anthropic("", concat!("sk", "-ant-api03-account-key"), None, false),
            ProviderEntry {
                format: ProviderFormat::Gemini,
                ..provider_entry(String::new(), "gemini-key")
            },
            ProviderEntry {
                auth_style: Some(ProviderAuthStyle::None),
                ..anthropic("", "", None, true)
            },
        ] {
            let (endpoint, seen) = spawn_recording_provider().await;
            let entry = ProviderEntry {
                endpoint,
                ..entry_template
            };
            let _ = send(entry.clone(), client_headers(&[&login])).await;
            let got = seen.lock().unwrap().clone();
            assert!(
                !header_values_contain(&got, "sk-ant-o"),
                "{}: {got:?}",
                entry.name
            );
            assert!(!header_values_contain(&got, "mw-client-key"));
        }

        // 5. Redirects: a trusted Anthropic upstream answering 307 to another
        //    origin; the next origin never receives the Authorization.
        let (elsewhere, elsewhere_seen) = spawn_recording_provider().await;
        let target = format!("{elsewhere}/v1/messages");
        let redirecting = spawn_provider(Router::new().fallback(move || {
            let target = target.clone();
            async move {
                (
                    axum::http::StatusCode::TEMPORARY_REDIRECT,
                    [(header::LOCATION, target)],
                )
            }
        }))
        .await;
        let entry = anthropic(
            &redirecting,
            "",
            Some(ProviderAuthStyle::ClaudeClientLogin),
            true,
        );
        let _ = send(entry, client_headers(&[&login])).await;
        let got = elsewhere_seen.lock().unwrap().clone();
        assert!(!header_values_contain(&got, "sk-ant-o"), "{got:?}");

        // 6. review #20477 finding 1: no redirect is followed while a Claude.ai
        //    credential rides on the request, the client's login or a
        //    configured token, not even one back to the same origin (reqwest
        //    keeps the Authorization there) or one that changes only the
        //    scheme (reqwest compares host and port, not scheme). The upstream
        //    is asked once and the 3xx is refused, not relayed.
        for (case, scheme_only) in [("same origin", false), ("scheme only", true)] {
            for (material, configured) in [("client login", false), ("configured token", true)] {
                let hits: std::sync::Arc<std::sync::Mutex<Vec<HeaderMap>>> = Default::default();
                let target: std::sync::Arc<std::sync::OnceLock<String>> = Default::default();
                let (sink, to) = (hits.clone(), target.clone());
                let redirector =
                    spawn_provider(Router::new().fallback(move |headers: HeaderMap| {
                        let (sink, to) = (sink.clone(), to.clone());
                        async move {
                            sink.lock().unwrap().push(headers);
                            (
                                axum::http::StatusCode::TEMPORARY_REDIRECT,
                                [(header::LOCATION, to.get().cloned().unwrap_or_default())],
                            )
                        }
                    }))
                    .await;
                let location = if scheme_only {
                    format!(
                        "{}/v1/messages",
                        redirector.replacen("http://", "https://", 1)
                    )
                } else {
                    format!("{redirector}/v1/elsewhere")
                };
                target.set(location).unwrap();
                let (entry, headers) = if configured {
                    (
                        anthropic(&redirector, CONFIGURED, None, true),
                        client_headers(&[]),
                    )
                } else {
                    (
                        anthropic(
                            &redirector,
                            "",
                            Some(ProviderAuthStyle::ClaudeClientLogin),
                            true,
                        ),
                        client_headers(&[&login]),
                    )
                };
                let error = send(entry, headers)
                    .await
                    .expect_err("a redirect answering a credential is refused");
                assert!(
                    error.contains(CREDENTIAL_REDIRECT_REFUSED),
                    "{case}, {material}: {error}"
                );
                assert_eq!(
                    hits.lock().unwrap().len(),
                    1,
                    "{case}, {material}: the redirect was followed"
                );
            }
        }

        // 7. Control: a request with no Claude.ai credential (an API key)
        //    still follows a redirect, as before.
        let (elsewhere, elsewhere_seen) = spawn_recording_provider().await;
        let target = format!("{elsewhere}/v1/messages");
        let redirecting = spawn_provider(Router::new().fallback(move || {
            let target = target.clone();
            async move {
                (
                    axum::http::StatusCode::TEMPORARY_REDIRECT,
                    [(header::LOCATION, target)],
                )
            }
        }))
        .await;
        let entry = anthropic(
            &redirecting,
            concat!("sk", "-ant-api03-plain-key"),
            None,
            false,
        );
        send(entry, client_headers(&[]))
            .await
            .expect("an API-key request follows the redirect");
        assert_eq!(elsewhere_seen.lock().unwrap().len(), 1);
    }

    /// review #23095: through the shared provider client
    /// ([`provider_http_client`]), a provider key in a header (`x-api-key`,
    /// `x-goog-api-key`, a bearer) follows a redirect within its origin and
    /// never to another one: another host and port, or the same host over
    /// another scheme. The refusal is an error naming neither origin, and the
    /// other origin is never asked.
    #[tokio::test]
    async fn provider_keys_follow_redirects_only_within_their_origin() {
        const KEY: &str = "redirect-key-canary-7Qx";
        let client = provider_http_client(None);
        let bindings = [
            (ProviderFormat::Anthropic, "x-api-key", KEY.to_string()),
            (ProviderFormat::Gemini, "x-goog-api-key", KEY.to_string()),
            (
                ProviderFormat::OpenAI,
                "authorization",
                format!("Bearer {KEY}"),
            ),
        ];
        let entry = |format: ProviderFormat, endpoint: &str| ProviderEntry {
            format,
            ..provider_entry(endpoint.to_string(), KEY)
        };
        let send = |entry: ProviderEntry| {
            let client = client.clone();
            async move {
                forward_request(
                    &client,
                    &entry,
                    &Method::POST,
                    "/v1/messages",
                    HeaderMap::new(),
                    br#"{"model":"m","messages":[]}"#.to_vec(),
                    None,
                )
                .await
            }
        };
        // Answers 307 to `target(own origin)` unless the path is `/landed…`,
        // which it records and answers.
        async fn redirector(
            target: impl Fn(&str) -> String + Clone + Send + Sync + 'static,
        ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<HeaderMap>>>) {
            let seen: std::sync::Arc<std::sync::Mutex<Vec<HeaderMap>>> = Default::default();
            let sink = seen.clone();
            let origin: std::sync::Arc<std::sync::OnceLock<String>> = Default::default();
            let own = origin.clone();
            let app = Router::new().fallback(move |uri: axum::http::Uri, headers: HeaderMap| {
                let sink = sink.clone();
                let own = own.clone();
                let target = target.clone();
                async move {
                    if uri.path().starts_with("/landed") {
                        sink.lock().unwrap().push(headers);
                        return axum::Json(json!({"id": "msg", "content": []})).into_response();
                    }
                    let location = target(own.get().map(String::as_str).unwrap_or_default());
                    (
                        axum::http::StatusCode::TEMPORARY_REDIRECT,
                        [(header::LOCATION, location)],
                    )
                        .into_response()
                }
            });
            let endpoint = spawn_provider(app).await;
            origin.set(endpoint.clone()).unwrap();
            (endpoint, seen)
        }

        for (format, _name, _value) in bindings {
            // Same-origin redirect: refused (Policy::none()), zero follow-up requests.
            let (endpoint, seen) = redirector(|own| format!("{own}/landed")).await;
            let error = send(entry(format.clone(), &endpoint))
                .await
                .expect_err("a same-origin redirect is refused under Policy::none()");
            assert!(error.contains(PROVIDER_REDIRECT_REFUSED), "{error}");
            assert!(seen.lock().unwrap().is_empty(), "{format:?}");
            assert!(!error.contains(KEY), "{error}");

            // Another origin: refused, never asked, and named nowhere.
            let (elsewhere, elsewhere_seen) = spawn_recording_provider().await;
            let target = format!("{elsewhere}/landed");
            let (endpoint, _) = redirector(move |_| target.clone()).await;
            let error = send(entry(format.clone(), &endpoint))
                .await
                .expect_err("a redirect to another origin is refused");
            assert!(error.contains(PROVIDER_REDIRECT_REFUSED), "{error}");
            for origin in [&endpoint, &elsewhere] {
                let host = origin.trim_start_matches("http://");
                assert!(!error.contains(host), "{format:?}: {error}");
            }
            assert!(!error.contains(KEY), "{error}");
            assert!(elsewhere_seen.lock().unwrap().is_empty(), "{format:?}");

            // The same host and port over another scheme: refused before any
            // follow-up connection.
            let (endpoint, seen) =
                redirector(|own| format!("{}/landed", own.replacen("http://", "https://", 1)))
                    .await;
            let error = send(entry(format.clone(), &endpoint))
                .await
                .expect_err("a scheme change redirect is refused");
            assert!(error.contains(PROVIDER_REDIRECT_REFUSED), "{error}");
            assert!(seen.lock().unwrap().is_empty(), "{format:?}");
        }
    }

    #[tokio::test]
    async fn forward_request_uses_openai_oauth_bearer_token() {
        async fn echo_authorization(headers: HeaderMap) -> impl IntoResponse {
            let authorization = headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();

            axum::Json(json!({ "authorization": authorization }))
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/responses", post(echo_authorization))).await;
        let credential_ref = format!("test-{}", uuid::Uuid::new_v4());
        let store = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let store_dir = store.path().to_owned();
        mw_core::sensitive_file::create_private_directory(&store_dir.join("openai")).unwrap();
        let credential_path = store_dir
            .join("openai")
            .join(format!("{credential_ref}.json"));
        crate::provider_auth::save_openai_oauth_credential_to_path(
            &credential_path,
            &crate::provider_auth::OpenAiOAuthCredential {
                access_token: "oauth-access-token".into(),
                refresh_token: "oauth-refresh-token".into(),
                token_url: "http://127.0.0.1/token".into(),
                client_id: "client-id".into(),
                client_secret: String::new(),
                expires_at: Some(4_102_444_800),
                refreshed_at: None,
                token_type: "Bearer".into(),
                scopes: vec!["codex".into()],
                account_label: "test".into(),
                workspace_id: "workspace".into(),
                plan_type: String::new(),
                account_email: String::new(),
                account_is_fedramp: false,
            },
        )
        .await
        .unwrap();
        let mut entry = provider_entry(endpoint, "");
        entry.auth = Some(ProviderAuthConfig::OpenAiOAuth {
            credential_ref: credential_ref.clone(),
        });
        // OAuth access tokens remain bearer credentials even when a static-key
        // transport style was selected for this endpoint.
        entry.auth_style = Some(ProviderAuthStyle::XApiKey);
        entry.format = ProviderFormat::OpenAIResponses;
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            "Bearer client-token-must-not-forward".parse().unwrap(),
        );

        let _env_guard = crate::provider_auth::OAuthStoreOverride::set(&store_dir).await;
        let result = forward_request(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/responses",
            headers,
            br#"{"model":"gpt-4o","input":[]}"#.to_vec(),
            None,
        )
        .await;
        drop(_env_guard);
        let (_status, _response_headers, response_body) =
            result.expect("OAuth forwarding should succeed");
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();

        assert_eq!(response_json["authorization"], "Bearer oauth-access-token");
        let _ = tokio::fs::remove_dir_all(&store_dir).await;
    }

    #[tokio::test]
    async fn forward_request_never_sends_chatgpt_token_to_untrusted_endpoint() {
        let requests = Arc::new(AtomicUsize::new(0));
        let requests_for_handler = requests.clone();
        let endpoint = spawn_provider(Router::new().route(
            "/v1/responses",
            post(move || {
                let requests = requests_for_handler.clone();
                async move {
                    requests.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"unexpected": true}))
                }
            }),
        ))
        .await;
        let credential_ref = format!("test-{}", uuid::Uuid::new_v4());
        let store = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let store_dir = store.path().to_owned();
        mw_core::sensitive_file::create_private_directory(&store_dir.join("openai")).unwrap();
        let credential_path = store_dir
            .join("openai")
            .join(format!("{credential_ref}.json"));
        crate::provider_auth::save_openai_oauth_credential_to_path(
            &credential_path,
            &crate::provider_auth::OpenAiOAuthCredential {
                access_token: "chatgpt-token-must-not-leak".into(),
                refresh_token: "refresh-token".into(),
                token_url: crate::provider_auth::CHATGPT_TOKEN_URL.into(),
                client_id: crate::provider_auth::CHATGPT_CLIENT_ID.into(),
                client_secret: String::new(),
                expires_at: Some(4_102_444_800),
                refreshed_at: None,
                token_type: "Bearer".into(),
                scopes: vec!["openid".into()],
                account_label: String::new(),
                workspace_id: "workspace".into(),
                plan_type: String::new(),
                account_email: String::new(),
                account_is_fedramp: false,
            },
        )
        .await
        .unwrap();
        let mut entry = provider_entry(endpoint, "");
        entry.auth = Some(ProviderAuthConfig::OpenAiOAuth {
            credential_ref: credential_ref.clone(),
        });
        entry.format = ProviderFormat::OpenAIResponses;

        let _env_guard = crate::provider_auth::OAuthStoreOverride::set(&store_dir).await;
        let result = forward_request(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/responses",
            HeaderMap::new(),
            br#"{"model":"gpt-5.5","input":[]}"#.to_vec(),
            None,
        )
        .await;
        drop(_env_guard);

        let error = result.expect_err("untrusted endpoint must be rejected before forwarding");
        assert!(error.contains("cannot be sent to an untrusted endpoint"));
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        let _ = tokio::fs::remove_dir_all(&store_dir).await;
    }

    #[tokio::test]
    async fn forward_request_refreshes_openai_oauth_before_expiry() {
        async fn echo_authorization(headers: HeaderMap) -> impl IntoResponse {
            let authorization = headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            Json(json!({"authorization": authorization}))
        }

        async fn refresh_token(Form(form): Form<HashMap<String, String>>) -> impl IntoResponse {
            assert_eq!(
                form.get("grant_type").map(String::as_str),
                Some("refresh_token")
            );
            assert_eq!(
                form.get("refresh_token").map(String::as_str),
                Some("refresh-token")
            );
            Json(json!({
                "access_token": "refreshed-access-token",
                "expires_in": 3600,
                "token_type": "Bearer"
            }))
        }

        let upstream = spawn_provider(
            Router::new()
                .route("/v1/responses", post(echo_authorization))
                .route("/token", post(refresh_token)),
        )
        .await;
        let credential_ref = format!("test-{}", uuid::Uuid::new_v4());
        let store = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let store_dir = store.path().to_owned();
        mw_core::sensitive_file::create_private_directory(&store_dir.join("openai")).unwrap();
        let credential_path = store_dir
            .join("openai")
            .join(format!("{credential_ref}.json"));
        crate::provider_auth::save_openai_oauth_credential_to_path(
            &credential_path,
            &crate::provider_auth::OpenAiOAuthCredential {
                access_token: "expired-access-token".into(),
                refresh_token: "refresh-token".into(),
                token_url: format!("{upstream}/token"),
                client_id: "client-id".into(),
                client_secret: String::new(),
                expires_at: Some(0),
                refreshed_at: None,
                token_type: "Bearer".into(),
                scopes: vec!["codex".into()],
                account_label: "test".into(),
                workspace_id: "workspace".into(),
                plan_type: String::new(),
                account_email: String::new(),
                account_is_fedramp: false,
            },
        )
        .await
        .unwrap();
        let mut entry = provider_entry(upstream, "");
        entry.auth = Some(ProviderAuthConfig::OpenAiOAuth {
            credential_ref: credential_ref.clone(),
        });
        entry.format = ProviderFormat::OpenAIResponses;

        let _env_guard = crate::provider_auth::OAuthStoreOverride::set(&store_dir).await;
        let result = forward_request(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/responses",
            HeaderMap::new(),
            br#"{"model":"gpt-4o","input":[]}"#.to_vec(),
            None,
        )
        .await;
        drop(_env_guard);
        let (_status, _headers, response_body) = result.expect("refresh should succeed");
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();
        assert_eq!(
            response_json["authorization"],
            "Bearer refreshed-access-token"
        );
        let loaded = crate::provider_auth::load_openai_oauth_credential_from_path(&credential_path)
            .await
            .unwrap();
        assert_eq!(loaded.access_token, "refreshed-access-token");
        let _ = tokio::fs::remove_dir_all(&store_dir).await;
    }

    #[tokio::test]
    async fn forward_request_forces_openai_oauth_refresh_and_retries_on_401() {
        async fn refresh_token(Form(form): Form<HashMap<String, String>>) -> impl IntoResponse {
            assert_eq!(
                form.get("grant_type").map(String::as_str),
                Some("refresh_token")
            );
            Json(json!({
                "access_token": "retry-access-token",
                "expires_in": 3600,
                "token_type": "Bearer"
            }))
        }

        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_for_handler = attempts.clone();
        let upstream = spawn_provider(
            Router::new()
                .route(
                    "/v1/responses",
                    post(move |headers: HeaderMap| {
                        let attempts = attempts_for_handler.clone();
                        async move {
                            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
                            let authorization = headers
                                .get(header::AUTHORIZATION)
                                .and_then(|value| value.to_str().ok())
                                .unwrap_or_default()
                                .to_string();
                            if attempt == 0 {
                                assert_eq!(authorization, "Bearer stale-access-token");
                                return (
                                    StatusCode::UNAUTHORIZED,
                                    Json(json!({"error": "expired"})),
                                )
                                    .into_response();
                            }
                            assert_eq!(authorization, "Bearer retry-access-token");
                            Json(json!({"authorization": authorization})).into_response()
                        }
                    }),
                )
                .route("/token", post(refresh_token)),
        )
        .await;
        let credential_ref = format!("test-{}", uuid::Uuid::new_v4());
        let store = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let store_dir = store.path().to_owned();
        mw_core::sensitive_file::create_private_directory(&store_dir.join("openai")).unwrap();
        let credential_path = store_dir
            .join("openai")
            .join(format!("{credential_ref}.json"));
        crate::provider_auth::save_openai_oauth_credential_to_path(
            &credential_path,
            &crate::provider_auth::OpenAiOAuthCredential {
                access_token: "stale-access-token".into(),
                refresh_token: "refresh-token".into(),
                token_url: format!("{upstream}/token"),
                client_id: "client-id".into(),
                client_secret: String::new(),
                expires_at: Some(4_102_444_800),
                refreshed_at: None,
                token_type: "Bearer".into(),
                scopes: vec!["codex".into()],
                account_label: "test".into(),
                workspace_id: "workspace".into(),
                plan_type: String::new(),
                account_email: String::new(),
                account_is_fedramp: false,
            },
        )
        .await
        .unwrap();
        let mut entry = provider_entry(upstream, "");
        entry.auth = Some(ProviderAuthConfig::OpenAiOAuth {
            credential_ref: credential_ref.clone(),
        });
        entry.format = ProviderFormat::OpenAIResponses;

        let _env_guard = crate::provider_auth::OAuthStoreOverride::set(&store_dir).await;
        let result = forward_request(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/responses",
            HeaderMap::new(),
            br#"{"model":"gpt-4o","input":[]}"#.to_vec(),
            None,
        )
        .await;
        drop(_env_guard);
        let (_status, _headers, response_body) =
            result.expect("forced refresh retry should succeed");
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();
        assert_eq!(response_json["authorization"], "Bearer retry-access-token");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        let _ = tokio::fs::remove_dir_all(&store_dir).await;
    }

    #[tokio::test]
    async fn forward_request_uses_provider_model_override() {
        async fn echo_body(body: Bytes) -> impl IntoResponse {
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            axum::Json(body)
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(echo_body))).await;
        let mut entry = provider_entry(endpoint, "provider-key");
        entry.model = "provider-model-id".into();
        let body = br#"{"model":"logical-alias","messages":[]}"#.to_vec();

        let test_client = reqwest::Client::new();
        let (_status, _headers, response_body) = forward_request(
            &test_client,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            body,
            None,
        )
        .await
        .expect("forwarding should succeed");
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();

        assert_eq!(response_json["model"], "provider-model-id");
    }

    #[tokio::test]
    async fn forward_request_does_not_duplicate_v1_endpoint_base() {
        async fn echo_uri(uri: axum::http::Uri) -> impl IntoResponse {
            Json(json!({"path": uri.path()}))
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(echo_uri))).await;
        let entry = provider_entry(format!("{endpoint}/v1"), "provider-key");
        let body = br#"{"model":"gpt-4o","messages":[]}"#.to_vec();

        let test_client = reqwest::Client::new();
        let (_status, _headers, response_body) = forward_request(
            &test_client,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            body,
            None,
        )
        .await
        .expect("forwarding should succeed");
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();

        assert_eq!(response_json["path"], "/v1/chat/completions");
    }

    #[tokio::test]
    async fn forward_request_joins_non_openai_version_base_to_resource_path() {
        async fn echo_uri(uri: axum::http::Uri) -> impl IntoResponse {
            Json(json!({"path": uri.path()}))
        }

        let endpoint =
            spawn_provider(Router::new().route("/api/v3/chat/completions", post(echo_uri))).await;
        let entry = provider_entry(format!("{endpoint}/api/v3"), "provider-key");
        let body = br#"{"model":"gpt-4o","messages":[]}"#.to_vec();

        let test_client = reqwest::Client::new();
        let (_status, _headers, response_body) = forward_request(
            &test_client,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            body,
            None,
        )
        .await
        .expect("forwarding should succeed");
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();

        assert_eq!(response_json["path"], "/api/v3/chat/completions");
    }

    #[tokio::test]
    async fn forward_request_rewrites_chatgpt_backend_base_to_codex_responses() {
        async fn echo_uri_and_headers(
            uri: axum::http::Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> impl IntoResponse {
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            Json(json!({
                "path": uri.path(),
                "openai_beta": headers
                    .get("openai-beta")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default(),
                "originator": headers
                    .get("originator")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default(),
                "accept": headers
                    .get(header::ACCEPT)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default(),
                "conversation_id": headers
                    .get("conversation_id")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default(),
                "session_id": headers
                    .get("session_id")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default(),
                "body": body,
            }))
        }

        let endpoint = spawn_provider(
            Router::new().route("/backend-api/codex/responses", post(echo_uri_and_headers)),
        )
        .await;
        let mut entry = provider_entry(format!("{endpoint}/backend-api"), "provider-key");
        entry.format = ProviderFormat::OpenAIResponses;
        entry.chatgpt_subscription = true;
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, "application/json".parse().unwrap());
        headers.insert("openai-beta", "client-must-not-win".parse().unwrap());
        headers.insert("originator", "client-must-not-win".parse().unwrap());
        headers.insert("conversation_id", "client-must-not-win".parse().unwrap());
        let body = br#"{"model":"gpt-5.1-codex","input":[{"type":"item_reference","id":"old"}],"stream":false,"store":true,"prompt_cache_key":"prompt-123"}"#.to_vec();
        let expected_cache_key = scoped_chatgpt_prompt_cache_key(&entry, &headers, "prompt-123");
        let mut other_headers = headers.clone();
        other_headers.insert(header::AUTHORIZATION, "Bearer tenant-b".parse().unwrap());
        let other_cache_key = scoped_chatgpt_prompt_cache_key(&entry, &other_headers, "prompt-123");
        assert_ne!(expected_cache_key, "prompt-123");
        assert_ne!(expected_cache_key, other_cache_key);

        let test_client = reqwest::Client::new();
        let (_status, _headers, response_body) = forward_request(
            &test_client,
            &entry,
            &Method::POST,
            "/v1/responses",
            headers,
            body,
            None,
        )
        .await
        .expect("forwarding should succeed");
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();

        assert_eq!(response_json["path"], "/backend-api/codex/responses");
        assert_eq!(response_json["openai_beta"], "responses=experimental");
        assert_eq!(response_json["originator"], "codex_cli_rs");
        assert_eq!(response_json["accept"], "text/event-stream");
        assert_eq!(response_json["conversation_id"], expected_cache_key);
        assert_eq!(response_json["session_id"], expected_cache_key);
        assert_eq!(response_json["body"]["stream"], true);
        assert_eq!(response_json["body"]["store"], false);
        assert_eq!(
            response_json["body"]["include"],
            json!(["reasoning.encrypted_content"])
        );
        assert_eq!(
            response_json["body"]["input"].as_array().unwrap().len(),
            0,
            "item_reference inputs must not be forwarded to ChatGPT subscription backend"
        );
        assert!(response_json["body"].get("prompt_cache_key").is_none());
    }

    #[tokio::test]
    async fn forward_response_streams_chatgpt_sse_when_content_type_is_mislabeled() {
        async fn mislabeled_sse() -> impl IntoResponse {
            (
                [(header::CONTENT_TYPE, "application/octet-stream")],
                "event: response.completed\ndata: {\"type\":\"response.completed\"}\n\n",
            )
        }

        let endpoint = spawn_provider(
            Router::new().route("/backend-api/codex/responses", post(mislabeled_sse)),
        )
        .await;
        let mut entry = provider_entry(format!("{endpoint}/backend-api"), "provider-key");
        entry.format = ProviderFormat::OpenAIResponses;
        entry.chatgpt_subscription = true;

        let response = forward_response(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/responses",
            HeaderMap::new(),
            br#"{\"model\":\"gpt-5.6-sol\",\"input\":[],\"stream\":true}"#.to_vec(),
            None,
        )
        .await
        .expect("mislabeled ChatGPT SSE should still be forwarded as a stream");

        assert!(matches!(response.body, ForwardedBody::Stream(_)));
    }

    #[test]
    fn chatgpt_subscription_transform_strips_ids_and_normalizes_orphaned_tool_outputs() {
        let mut body = json!({
            "model": "gpt-5.1-codex",
            "input": [
                {"type": "item_reference", "id": "item-ref"},
                {"type": "function_call_output", "id": "out-1", "call_id": "missing", "output": "42"},
                {"type": "function_call", "id": "fc-1", "call_id": "call-1", "name": "bash", "arguments": "{}"},
                {"type": "function_call_output", "id": "out-2", "call_id": "call-1", "output": "ok"}
            ],
            "providerOptions": {
                "openai": {
                    "reasoningEffort": "high",
                    "reasoningSummary": "detailed",
                    "textVerbosity": "low"
                }
            }
        });

        normalize_chatgpt_subscription_request_value(&mut body);

        assert_eq!(body["stream"], true);
        assert_eq!(body["store"], false);
        assert_eq!(body["reasoning"]["effort"], "high");
        assert_eq!(body["reasoning"]["summary"], "detailed");
        assert_eq!(body["text"]["verbosity"], "low");
        assert!(body.get("providerOptions").is_none());
        let input = body["input"].as_array().unwrap();
        assert_eq!(input.len(), 3);
        assert_eq!(input[0]["role"], "user");
        assert!(
            input[0]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Tool output for missing")
        );
        assert_eq!(input[1]["type"], "function_call");
        assert!(input[1].get("id").is_none());
        assert_eq!(input[2]["type"], "function_call_output");
        assert!(input[2].get("id").is_none());
    }

    #[tokio::test]
    async fn forward_request_uses_anthropic_x_api_key_header() {
        async fn echo_anthropic(headers: HeaderMap) -> impl IntoResponse {
            axum::Json(json!({
                "x_api_key": headers.get("x-api-key").and_then(|v| v.to_str().ok()).unwrap_or_default(),
                "authorization": headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default(),
                "anthropic_version": headers.get("anthropic-version").and_then(|v| v.to_str().ok()).unwrap_or_default(),
            }))
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/messages", post(echo_anthropic))).await;
        let mut entry = provider_entry(endpoint, "anthropic-key");
        entry.format = ProviderFormat::Anthropic;
        let mut headers = HeaderMap::new();
        // Hostile incoming x-api-key must not leak through.
        headers.insert("x-api-key", "client-injected".parse().unwrap());
        let body = b"{}".to_vec();

        let test_client = reqwest::Client::new();
        let (_status, _resp_headers, response_body) = forward_request(
            &test_client,
            &entry,
            &Method::POST,
            "/v1/messages",
            headers,
            body,
            None,
        )
        .await
        .expect("forwarding should succeed");
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();

        assert_eq!(response_json["x_api_key"], "anthropic-key");
        assert_eq!(response_json["authorization"], "");
        assert_eq!(response_json["anthropic_version"], "2023-06-01");
    }

    #[tokio::test]
    async fn forward_request_uses_gemini_x_goog_api_key_header() {
        async fn echo_gemini(headers: HeaderMap) -> impl IntoResponse {
            axum::Json(json!({
                "x_goog_api_key": headers.get("x-goog-api-key").and_then(|v| v.to_str().ok()).unwrap_or_default(),
                "authorization": headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default(),
            }))
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1beta/models", post(echo_gemini))).await;
        let mut entry = provider_entry(endpoint, "gemini-key");
        entry.format = ProviderFormat::Gemini;
        let body = b"{}".to_vec();

        let test_client = reqwest::Client::new();
        let (_status, _resp_headers, response_body) = forward_request(
            &test_client,
            &entry,
            &Method::POST,
            "/v1beta/models",
            HeaderMap::new(),
            body,
            None,
        )
        .await
        .expect("forwarding should succeed");
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();

        assert_eq!(response_json["x_goog_api_key"], "gemini-key");
        assert_eq!(response_json["authorization"], "");
    }

    #[tokio::test]
    async fn forward_request_uses_explicit_x_api_key_and_strips_caller_credentials() {
        async fn echo_auth(headers: HeaderMap) -> impl IntoResponse {
            axum::Json(json!({
                "authorization": headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default(),
                "x_api_key": headers.get("x-api-key").and_then(|v| v.to_str().ok()).unwrap_or_default(),
                "x_goog_api_key": headers.get("x-goog-api-key").and_then(|v| v.to_str().ok()).unwrap_or_default(),
                "chatgpt_account_id": headers.get("chatgpt-account-id").and_then(|v| v.to_str().ok()).unwrap_or_default(),
            }))
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(echo_auth))).await;
        let mut entry = provider_entry(endpoint, "provider-x-key");
        entry.auth_style = Some(ProviderAuthStyle::XApiKey);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            "Bearer caller-secret".parse().unwrap(),
        );
        headers.insert("x-api-key", "caller-x-secret".parse().unwrap());
        headers.insert("x-goog-api-key", "caller-google-secret".parse().unwrap());
        headers.insert("chatgpt-account-id", "caller-workspace".parse().unwrap());

        let (_, _, response_body) = forward_request(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            headers,
            br#"{"model":"fixture","messages":[]}"#.to_vec(),
            None,
        )
        .await
        .expect("explicit x-api-key forwarding should succeed");
        let response: serde_json::Value = serde_json::from_slice(&response_body).unwrap();

        assert_eq!(response["authorization"], "");
        assert_eq!(response["x_api_key"], "provider-x-key");
        assert_eq!(response["x_goog_api_key"], "");
        assert_eq!(response["chatgpt_account_id"], "");
    }

    #[tokio::test]
    async fn forward_request_uses_explicit_bearer_for_anthropic_with_version_header() {
        async fn echo_auth(headers: HeaderMap) -> impl IntoResponse {
            axum::Json(json!({
                "authorization": headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default(),
                "x_api_key": headers.get("x-api-key").and_then(|v| v.to_str().ok()).unwrap_or_default(),
                "anthropic_version": headers.get("anthropic-version").and_then(|v| v.to_str().ok()).unwrap_or_default(),
            }))
        }

        let endpoint = spawn_provider(Router::new().route("/v1/messages", post(echo_auth))).await;
        let mut entry = provider_entry(endpoint, "anthropic-bearer-key");
        entry.format = ProviderFormat::Anthropic;
        entry.auth_style = Some(ProviderAuthStyle::Bearer);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            "Bearer caller-secret".parse().unwrap(),
        );
        headers.insert("x-api-key", "caller-x-secret".parse().unwrap());
        headers.insert("anthropic-version", "caller-version".parse().unwrap());

        let (_, _, response_body) = forward_request(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/messages",
            headers,
            b"{}".to_vec(),
            None,
        )
        .await
        .expect("explicit bearer forwarding should succeed");
        let response: serde_json::Value = serde_json::from_slice(&response_body).unwrap();

        assert_eq!(response["authorization"], "Bearer anthropic-bearer-key");
        assert_eq!(response["x_api_key"], "");
        assert_eq!(response["anthropic_version"], "2023-06-01");
    }

    #[tokio::test]
    async fn forward_request_explicit_none_strips_static_and_caller_credentials() {
        async fn echo_auth(headers: HeaderMap) -> impl IntoResponse {
            axum::Json(json!({
                "authorization": headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default(),
                "x_api_key": headers.get("x-api-key").and_then(|v| v.to_str().ok()).unwrap_or_default(),
                "x_goog_api_key": headers.get("x-goog-api-key").and_then(|v| v.to_str().ok()).unwrap_or_default(),
                "chatgpt_account_id": headers.get("chatgpt-account-id").and_then(|v| v.to_str().ok()).unwrap_or_default(),
            }))
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(echo_auth))).await;
        let mut entry = provider_entry(endpoint, "must-not-forward");
        entry.auth_style = Some(ProviderAuthStyle::None);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            "Bearer caller-secret".parse().unwrap(),
        );
        headers.insert("x-api-key", "caller-x-secret".parse().unwrap());
        headers.insert("x-goog-api-key", "caller-google-secret".parse().unwrap());
        headers.insert("chatgpt-account-id", "caller-workspace".parse().unwrap());

        let (_, _, response_body) = forward_request(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            headers,
            br#"{"model":"fixture","messages":[]}"#.to_vec(),
            None,
        )
        .await
        .expect("keyless forwarding should succeed");
        let response: serde_json::Value = serde_json::from_slice(&response_body).unwrap();

        assert_eq!(response["authorization"], "");
        assert_eq!(response["x_api_key"], "");
        assert_eq!(response["x_goog_api_key"], "");
        assert_eq!(response["chatgpt_account_id"], "");
    }

    #[tokio::test]
    async fn forward_request_explicit_none_skips_oauth_resolution() {
        let requests = Arc::new(AtomicUsize::new(0));
        let requests_for_handler = requests.clone();
        let seen_headers = Arc::new(Mutex::new(None::<HeaderMap>));
        let seen_headers_for_handler = seen_headers.clone();
        let endpoint = spawn_provider(Router::new().route(
            "/v1/responses",
            post(move |headers: HeaderMap| {
                let requests = requests_for_handler.clone();
                let seen_headers = seen_headers_for_handler.clone();
                async move {
                    requests.fetch_add(1, Ordering::SeqCst);
                    *seen_headers.lock().unwrap() = Some(headers);
                    (StatusCode::UNAUTHORIZED, "fixture rejection")
                }
            }),
        ))
        .await;
        let mut entry = provider_entry(endpoint, "must-not-forward");
        entry.format = ProviderFormat::OpenAIResponses;
        entry.auth_style = Some(ProviderAuthStyle::None);
        entry.auth = Some(ProviderAuthConfig::OpenAiOAuth {
            credential_ref: "credential-must-not-be-read".into(),
        });
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            "Bearer caller-secret".parse().unwrap(),
        );
        headers.insert("x-api-key", "caller-x-secret".parse().unwrap());
        headers.insert("x-goog-api-key", "caller-google-secret".parse().unwrap());

        let error = forward_request(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/responses",
            headers,
            br#"{"model":"fixture","input":[]}"#.to_vec(),
            None,
        )
        .await
        .expect_err("the upstream's 401 must remain terminal without OAuth retry");

        assert!(error.contains("upstream returned 401"), "{error}");
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        let seen_headers = seen_headers.lock().unwrap();
        let seen_headers = seen_headers.as_ref().expect("receiver saw the request");
        assert!(seen_headers.get(header::AUTHORIZATION).is_none());
        assert!(seen_headers.get("x-api-key").is_none());
        assert!(seen_headers.get("x-goog-api-key").is_none());
    }

    #[tokio::test]
    async fn forward_request_strips_prompt_cache_key_for_openai() {
        async fn echo_body(body: Bytes) -> impl IntoResponse {
            // Simulate strict provider: reject if body contains promptCacheKey.
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if v.get("promptCacheKey").is_some() {
                return (StatusCode::BAD_REQUEST, "promptCacheKey not allowed").into_response();
            }
            axum::Json(v).into_response()
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(echo_body))).await;
        let entry = provider_entry(endpoint, "provider-key");
        let body = br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"promptCacheKey":"abc123"}"#.to_vec();

        let test_client = reqwest::Client::new();
        let (status, _headers, response_body) = forward_request(
            &test_client,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            body,
            None,
        )
        .await
        .expect("forwarding should succeed");

        assert_eq!(
            status, 200,
            "strict provider should accept the normalized body"
        );
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();
        assert!(
            response_json.get("promptCacheKey").is_none(),
            "promptCacheKey must be stripped from forwarded body"
        );
        assert_eq!(response_json["model"], "gpt-4o");
        assert_eq!(
            response_json["messages"][0]["content"], "hi",
            "legitimate fields must be preserved"
        );
    }

    #[tokio::test]
    async fn forward_request_preserves_prompt_cache_key_for_ollama() {
        async fn echo_body(body: Bytes) -> impl IntoResponse {
            axum::Json(serde_json::from_slice::<serde_json::Value>(&body).unwrap())
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(echo_body))).await;
        let mut entry = provider_entry(endpoint, "provider-key");
        entry.format = ProviderFormat::Ollama;
        let body = br#"{"model":"llama3","messages":[],"promptCacheKey":"abc123"}"#.to_vec();

        let test_client = reqwest::Client::new();
        let (status, _headers, response_body) = forward_request(
            &test_client,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            body,
            None,
        )
        .await
        .expect("forwarding should succeed");

        assert_eq!(
            status, 200,
            "Ollama provider should accept the unmodified body"
        );
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();
        assert_eq!(
            response_json.get("promptCacheKey"),
            Some(&serde_json::json!("abc123")),
            "Ollama is not strict OpenAI-compatible; promptCacheKey must be preserved"
        );
        assert_eq!(response_json["model"], "llama3");
    }

    #[tokio::test]
    async fn forward_request_strips_prompt_cache_key_for_openai_responses() {
        async fn echo_body(body: Bytes) -> impl IntoResponse {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if v.get("promptCacheKey").is_some() {
                return (StatusCode::BAD_REQUEST, "promptCacheKey not allowed").into_response();
            }
            axum::Json(v).into_response()
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(echo_body))).await;
        let mut entry = provider_entry(endpoint, "provider-key");
        entry.format = ProviderFormat::OpenAIResponses;
        let body = br#"{"model":"gpt-4o","messages":[],"promptCacheKey":"abc123"}"#.to_vec();

        let test_client = reqwest::Client::new();
        let (status, _headers, response_body) = forward_request(
            &test_client,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            body,
            None,
        )
        .await
        .expect("forwarding should succeed");

        assert_eq!(
            status, 200,
            "OpenAIResponses provider should accept the normalized body"
        );
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();
        assert!(
            response_json.get("promptCacheKey").is_none(),
            "promptCacheKey must be stripped from OpenAIResponses forwarded body"
        );
        assert_eq!(response_json["model"], "gpt-4o");
    }

    #[tokio::test]
    async fn forward_request_strips_case_insensitive_prompt_cache_key() {
        async fn echo_body(body: Bytes) -> impl IntoResponse {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if v.get("promptCacheKey").is_some()
                || v.get("PROMPTCACHEKEY").is_some()
                || v.get("PromptCacheKey").is_some()
                || v.get("promptcachekey").is_some()
            {
                return (StatusCode::BAD_REQUEST, "promptCacheKey not allowed").into_response();
            }
            axum::Json(v).into_response()
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(echo_body))).await;
        let entry = provider_entry(endpoint, "provider-key");
        let body = br#"{"model":"gpt-4o","messages":[],"PROMPTCACHEKEY":"abc123"}"#.to_vec();

        let test_client = reqwest::Client::new();
        let (status, _headers, response_body) = forward_request(
            &test_client,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            body,
            None,
        )
        .await
        .expect("forwarding should succeed");

        assert_eq!(status, 200, "case-insensitive normalization should work");
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();
        assert!(
            response_json.get("promptCacheKey").is_none(),
            "case-insensitive stripping must remove PROMPTCACHEKEY"
        );
        assert_eq!(response_json["model"], "gpt-4o");
    }

    #[tokio::test]
    async fn forward_request_strips_fullwidth_prompt_cache_key() {
        async fn echo_body(body: Bytes) -> impl IntoResponse {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if v.get("promptCacheKey").is_some() || v.get("\u{FF50}romptCacheKey").is_some() {
                return (StatusCode::BAD_REQUEST, "promptCacheKey not allowed").into_response();
            }
            axum::Json(v).into_response()
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(echo_body))).await;
        let entry = provider_entry(endpoint, "provider-key");
        // Full-width U+FF50 replaces ASCII 'p'.
        let body = "{\"model\":\"gpt-4o\",\"messages\":[],\"\u{FF50}romptCacheKey\":\"abc123\"}"
            .as_bytes()
            .to_vec();

        let test_client = reqwest::Client::new();
        let (status, _headers, response_body) = forward_request(
            &test_client,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            body,
            None,
        )
        .await
        .expect("forwarding should succeed");

        assert_eq!(
            status, 200,
            "NFKC normalization should catch homoglyph promptCacheKey"
        );
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();
        assert!(
            response_json.get("promptCacheKey").is_none(),
            "homoglyph promptCacheKey must be stripped via NFKC normalization"
        );
        assert_eq!(response_json["model"], "gpt-4o");
    }

    #[tokio::test]
    async fn forward_request_preserves_unknown_fields_for_permissive_provider() {
        async fn echo_body(body: Bytes) -> impl IntoResponse {
            axum::Json(serde_json::from_slice::<serde_json::Value>(&body).unwrap())
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(echo_body))).await;
        let mut entry = provider_entry(endpoint, "provider-key");
        entry.format = ProviderFormat::Anthropic; // permissive - not in strict list
        let body = br#"{"model":"claude","messages":[],"promptCacheKey":"abc123"}"#.to_vec();

        let test_client = reqwest::Client::new();
        let (status, _headers, response_body) = forward_request(
            &test_client,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            body,
            None,
        )
        .await
        .expect("forwarding should succeed");

        assert_eq!(status, 200);
        let response_json: serde_json::Value = serde_json::from_slice(&response_body).unwrap();
        assert_eq!(
            response_json.get("promptCacheKey"),
            Some(&json!("abc123")),
            "non-OpenAI providers must preserve promptCacheKey"
        );
    }

    #[tokio::test]
    async fn forward_response_fails_on_500() {
        async fn return_500() -> impl IntoResponse {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "{\"error\":\"upstream down\"}",
            )
                .into_response()
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(return_500))).await;
        let entry = provider_entry(endpoint, "key");

        let result = forward_response(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            None,
        )
        .await;

        assert!(result.is_err(), "500 should produce Err, got Ok");
        let err = result.unwrap_err().message;
        assert!(err.contains("500"), "error should mention status: {err}");
    }

    #[tokio::test]
    async fn forward_response_fails_on_503() {
        async fn return_503() -> impl IntoResponse {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "{\"error\":\"rate limited\"}",
            )
                .into_response()
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(return_503))).await;
        let entry = provider_entry(endpoint, "key");

        let result = forward_response(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            None,
        )
        .await;

        assert!(result.is_err(), "503 should produce Err, got Ok");
        let err = result.unwrap_err().message;
        assert!(err.contains("503"), "error should mention status: {err}");
    }

    #[tokio::test]
    async fn forward_response_fails_on_429() {
        async fn return_429() -> impl IntoResponse {
            (
                StatusCode::TOO_MANY_REQUESTS,
                "{\"error\":\"too many requests\"}",
            )
                .into_response()
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(return_429))).await;
        let entry = provider_entry(endpoint, "key");

        let result = forward_response(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            None,
        )
        .await;

        assert!(result.is_err(), "429 should produce Err, got Ok");
        let err = result.unwrap_err().message;
        assert!(err.contains("429"), "error should mention status: {err}");
    }

    #[tokio::test]
    async fn forward_response_fails_on_401_for_provider_failover() {
        async fn return_401() -> impl IntoResponse {
            (
                StatusCode::UNAUTHORIZED,
                "{\"error\":\"not enough credits\"}",
            )
                .into_response()
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(return_401))).await;
        let entry = provider_entry(endpoint, "key");

        let result = forward_response(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            None,
        )
        .await;

        assert!(
            result.is_err(),
            "401 should produce Err for failover, got Ok"
        );
        let err = result.unwrap_err().message;
        assert!(err.contains("401"), "error should mention status: {err}");
        assert!(
            err.contains("credentials rejected")
                && err.contains("upstream error body withheld")
                && !err.contains("not enough credits"),
            "error should retain its status diagnosis without copying provider text: {err}"
        );
    }

    #[tokio::test]
    async fn forward_response_fails_on_403_for_provider_failover() {
        async fn return_403() -> impl IntoResponse {
            (StatusCode::FORBIDDEN, "{\"error\":\"forbidden\"}").into_response()
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(return_403))).await;
        let entry = provider_entry(endpoint, "key");

        let result = forward_response(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            None,
        )
        .await;

        assert!(
            result.is_err(),
            "403 should produce Err for failover, got Ok"
        );
        let err = result.unwrap_err().message;
        assert!(err.contains("403"), "error should mention status: {err}");
    }

    #[tokio::test]
    async fn forward_response_sanitizes_html_challenge_errors() {
        async fn return_html_challenge() -> impl IntoResponse {
            (
                StatusCode::FORBIDDEN,
                [("content-type", "text/html")],
                r#"<html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt = {cZone: 'chatgpt.com'};</script><noscript>Enable JavaScript and cookies to continue</noscript><svg><path d="M37.5324 16.8707"></path></svg></body></html>"#,
            )
                .into_response()
        }

        let endpoint = spawn_provider(
            Router::new().route("/v1/chat/completions", post(return_html_challenge)),
        )
        .await;
        let entry = provider_entry(endpoint, "key");

        let result = forward_response(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            None,
        )
        .await;

        let err = result
            .expect_err("403 HTML challenge should produce a sanitized Err")
            .message;
        assert!(err.contains("upstream returned 403"));
        assert!(err.contains("HTML challenge page from upstream"));
        assert!(err.contains("Cloudflare/browser challenge"));
        assert!(
            !err.contains("<html"),
            "error should not include raw HTML: {err}"
        );
        assert!(
            !err.contains("<svg"),
            "error should not include SVG payloads: {err}"
        );
        assert!(
            err.len() < 200,
            "sanitized error should stay compact: {err}"
        );
    }

    /// The raw body, not the sanitised message, decides that a 403 is a
    /// host-level challenge; the client-facing text stays exactly as before.
    #[tokio::test]
    async fn html_challenge_403_sets_html_body_from_the_raw_body() {
        async fn return_html_challenge() -> impl IntoResponse {
            (
                StatusCode::FORBIDDEN,
                [("content-type", "text/html")],
                r#"<!DOCTYPE html><html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt = {cZone: 'provider.example.test'};</script><noscript>Enable JavaScript and cookies to continue</noscript></body></html>"#,
            )
                .into_response()
        }

        let endpoint = spawn_provider(
            Router::new().route("/v1/chat/completions", post(return_html_challenge)),
        )
        .await;
        let entry = provider_entry(endpoint, "key");

        let failure = forward_response(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            None,
        )
        .await
        .expect_err("403 HTML challenge should fail the attempt");

        assert!(failure.html_body, "the raw body must set html_body");
        assert_eq!(failure.key_failure_class(), KeyFailureClass::HostShaped);
        assert!(
            failure
                .message
                .contains("HTML challenge page from upstream")
        );
        assert!(
            !failure.message.contains('<'),
            "the message keeps its sanitisation: {}",
            failure.message
        );
    }

    /// Markup that is not at the start of the body does not make it an HTML
    /// page for key classification, even though the unchanged summary still
    /// finds the tag when it previews the body.
    #[tokio::test]
    async fn html_outside_the_prefix_is_not_an_html_body() {
        async fn return_json_with_late_html() -> impl IntoResponse {
            (
                StatusCode::FORBIDDEN,
                [("content-type", "application/json")],
                format!(
                    "{{\"error\":\"invalid key\",\"detail\":\"{}<html>\"}}",
                    "x".repeat(600)
                ),
            )
                .into_response()
        }

        let endpoint = spawn_provider(
            Router::new().route("/v1/chat/completions", post(return_json_with_late_html)),
        )
        .await;
        let entry = provider_entry(endpoint, "key");

        let failure = forward_response(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            None,
        )
        .await
        .expect_err("403 should fail the attempt");

        assert!(
            !failure.html_body,
            "a tag after byte 512 or inside JSON text is not a document prefix"
        );
        assert_eq!(failure.key_failure_class(), KeyFailureClass::KeyShaped);
        assert!(
            failure.message.contains("HTML error page from upstream"),
            "the summary keeps its existing preview scan: {}",
            failure.message
        );
    }

    #[tokio::test]
    async fn forward_response_passes_through_400() {
        async fn return_400() -> impl IntoResponse {
            (StatusCode::BAD_REQUEST, "{\"error\":\"bad request\"}").into_response()
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(return_400))).await;
        let entry = provider_entry(endpoint, "key");

        let result = forward_response(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            None,
        )
        .await;

        assert!(
            result.is_ok(),
            "400 should produce Ok (client error, not failover), got Err"
        );
        assert_eq!(result.unwrap().status, 400);
    }

    #[tokio::test]
    async fn forward_response_fails_on_402_for_provider_failover() {
        async fn return_402() -> impl IntoResponse {
            (
                StatusCode::PAYMENT_REQUIRED,
                "{\"error\":\"insufficient quota\"}",
            )
                .into_response()
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(return_402))).await;
        let entry = provider_entry(endpoint, "key");

        let result = forward_response(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            None,
        )
        .await;

        assert!(
            result.is_err(),
            "402 should produce Err for failover, got Ok"
        );
        let err = result.unwrap_err().message;
        assert!(err.contains("402"), "error should mention status: {err}");
        assert!(
            err.contains("payment or credits required")
                && err.contains("upstream error body withheld")
                && !err.contains("insufficient quota"),
            "error should retain a safe payment diagnosis without copying provider text: {err}"
        );
    }

    #[tokio::test]
    async fn forward_response_failover_skips_402_and_uses_200() {
        async fn return_402() -> impl IntoResponse {
            (
                StatusCode::PAYMENT_REQUIRED,
                "{\"error\":\"insufficient quota\"}",
            )
                .into_response()
        }

        async fn return_200() -> impl IntoResponse {
            axum::Json(json!({"ok": true}))
        }

        let ep1 =
            spawn_provider(Router::new().route("/v1/chat/completions", post(return_402))).await;
        let ep2 =
            spawn_provider(Router::new().route("/v1/chat/completions", post(return_200))).await;

        let providers = [provider_entry(ep1, "key1"), provider_entry(ep2, "key2")];

        let Some((last, to_try)) = providers.split_last() else {
            panic!("need at least 2 providers");
        };

        let client = reqwest::Client::new();
        let mut ok_response = None;

        for entry in to_try {
            match forward_response(
                &client,
                entry,
                &Method::POST,
                "/v1/chat/completions",
                HeaderMap::new(),
                b"{}".to_vec(),
                None,
            )
            .await
            {
                Ok(resp) => {
                    ok_response = Some(resp);
                    break;
                }
                Err(_) => continue,
            }
        }

        if ok_response.is_none()
            && let Ok(resp) = forward_response(
                &client,
                last,
                &Method::POST,
                "/v1/chat/completions",
                HeaderMap::new(),
                b"{}".to_vec(),
                None,
            )
            .await
        {
            ok_response = Some(resp);
        }

        assert!(
            ok_response.is_some(),
            "second provider (200) should be used after first (402) fails"
        );
        assert_eq!(ok_response.unwrap().status, 200);
    }

    #[tokio::test]
    async fn forward_response_402_preview_respects_bounds_and_sanitizes_html() {
        // Part 1: oversized JSON error bodies are withheld entirely, including
        // short prefixes that could already disclose a credential or prompt.
        {
            let endpoint = spawn_provider(Router::new().route(
                "/v1/chat/completions",
                post(|| async move {
                    let long_message = "A".repeat(600);
                    let body = format!("{{\"error\":\"{long_message}\"}}");
                    (
                        StatusCode::PAYMENT_REQUIRED,
                        [("content-type", "application/json")],
                        body,
                    )
                        .into_response()
                }),
            ))
            .await;
            let entry = provider_entry(endpoint, "key");

            let result = forward_response(
                &reqwest::Client::new(),
                &entry,
                &Method::POST,
                "/v1/chat/completions",
                HeaderMap::new(),
                b"{}".to_vec(),
                None,
            )
            .await;

            let err = result.expect_err("402 should produce Err").message;
            assert!(err.contains("402"), "error should mention 402: {err}");
            assert!(
                err.contains("upstream error body withheld"),
                "the diagnostic must explain that body contents were withheld: {err}"
            );
            assert!(
                !err.contains('A'),
                "error should not contain even a prefix of the upstream body"
            );
            assert!(
                err.len() < 600,
                "error preview should be bounded, got {} chars: {err}",
                err.len()
            );
        }

        // Part 2: HTML body on 402 is sanitized — no raw HTML leaks
        // into the error message.
        {
            let endpoint = spawn_provider(Router::new().route(
                "/v1/chat/completions",
                post(|| {
                    async move {
                        (
                            StatusCode::PAYMENT_REQUIRED,
                            [("content-type", "text/html")],
                            r#"<html><head><title>Payment Required</title></head><body><script>alert('xss')</script></body></html>"#,
                        )
                            .into_response()
                    }
                }),
            ))
            .await;
            let entry = provider_entry(endpoint, "key");

            let result = forward_response(
                &reqwest::Client::new(),
                &entry,
                &Method::POST,
                "/v1/chat/completions",
                HeaderMap::new(),
                b"{}".to_vec(),
                None,
            )
            .await;

            let err = result.expect_err("402 HTML should produce Err").message;
            assert!(err.contains("402"), "error should mention 402: {err}");
            assert!(
                !err.contains("<html"),
                "error should not include raw HTML: {err}"
            );
            assert!(
                !err.contains("<script"),
                "error should not include script tags: {err}"
            );
            assert!(
                err.len() < 200,
                "sanitized HTML error should stay compact: {err}"
            );
        }
    }

    #[tokio::test]
    async fn forward_response_failover_skips_503_and_uses_200() {
        async fn return_503() -> impl IntoResponse {
            (StatusCode::SERVICE_UNAVAILABLE, "{}").into_response()
        }

        async fn return_200() -> impl IntoResponse {
            axum::Json(json!({"ok": true}))
        }

        let ep1 =
            spawn_provider(Router::new().route("/v1/chat/completions", post(return_503))).await;
        let ep2 =
            spawn_provider(Router::new().route("/v1/chat/completions", post(return_200))).await;

        let providers = [provider_entry(ep1, "key1"), provider_entry(ep2, "key2")];

        let Some((last, to_try)) = providers.split_last() else {
            panic!("need at least 2 providers");
        };

        let client = reqwest::Client::new();
        let mut ok_response = None;

        for entry in to_try {
            match forward_response(
                &client,
                entry,
                &Method::POST,
                "/v1/chat/completions",
                HeaderMap::new(),
                b"{}".to_vec(),
                None,
            )
            .await
            {
                Ok(resp) => {
                    ok_response = Some(resp);
                    break;
                }
                Err(_) => continue,
            }
        }

        if ok_response.is_none()
            && let Ok(resp) = forward_response(
                &client,
                last,
                &Method::POST,
                "/v1/chat/completions",
                HeaderMap::new(),
                b"{}".to_vec(),
                None,
            )
            .await
        {
            ok_response = Some(resp);
        }

        assert!(
            ok_response.is_some(),
            "second provider (200) should be used after first (503) fails"
        );
        assert_eq!(ok_response.unwrap().status, 200);
    }

    #[tokio::test]
    async fn forward_response_failover_overrides_format_for_openai_responses() {
        async fn return_503() -> impl IntoResponse {
            (StatusCode::SERVICE_UNAVAILABLE, "{}").into_response()
        }

        async fn return_200() -> impl IntoResponse {
            axum::Json(json!({"ok": true}))
        }

        let ep1 =
            spawn_provider(Router::new().route("/v1/chat/completions", post(return_503))).await;
        let ep2 =
            spawn_provider(Router::new().route("/v1/chat/completions", post(return_200))).await;

        let mut e1 = provider_entry(ep1, "key1");
        e1.format = ProviderFormat::OpenAIResponses;
        let mut e2 = provider_entry(ep2, "key2");
        e2.format = ProviderFormat::OpenAIResponses;
        let providers = [e1, e2];

        let Some((last, to_try)) = providers.split_last() else {
            panic!("need at least 2 providers");
        };

        let client = reqwest::Client::new();
        let mut ok_response = None;

        for entry in to_try {
            match forward_response(
                &client,
                entry,
                &Method::POST,
                "/v1/chat/completions",
                HeaderMap::new(),
                b"{}".to_vec(),
                None,
            )
            .await
            {
                Ok(resp) => {
                    ok_response = Some(resp);
                    break;
                }
                Err(_) => continue,
            }
        }

        if ok_response.is_none()
            && let Ok(resp) = forward_response(
                &client,
                last,
                &Method::POST,
                "/v1/chat/completions",
                HeaderMap::new(),
                b"{}".to_vec(),
                None,
            )
            .await
        {
            ok_response = Some(resp);
        }

        assert!(
            ok_response.is_some(),
            "second provider (OpenAIResponses) should be used after first (503) fails"
        );
        assert_eq!(ok_response.unwrap().status, 200);
    }

    #[tokio::test]
    async fn forward_response_error_store_on_upstream_503() {
        async fn return_503() -> impl IntoResponse {
            (StatusCode::SERVICE_UNAVAILABLE, "{\"error\":\"down\"}").into_response()
        }

        let store = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(return_503))).await;
        let mut entry = provider_entry(endpoint, "key");
        entry.name = "failover-test".into();

        let result = forward_response(
            &reqwest::Client::new(),
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            Some(&store),
        )
        .await;

        assert!(result.is_err(), "503 should fail");

        let guard = store.lock().unwrap();
        let errors = guard.all(0, 10);
        assert!(
            !errors.is_empty(),
            "error store should capture upstream 503"
        );
        let captured = &errors[0];
        assert_eq!(captured.category, ErrorCategory::UpstreamError);
        assert_eq!(captured.severity, ErrorSeverity::Warning);
        assert_eq!(
            captured.fingerprint.as_deref(),
            Some("upstream_forward:failover-test:provider_request_error")
        );
        assert!(
            captured.message.contains("failover-test"),
            "error should mention provider name: {}",
            captured.message
        );
        assert!(
            captured.message.contains("503"),
            "error should mention 503 status: {}",
            captured.message
        );
    }

    #[tokio::test]
    async fn forward_request_captures_error_in_error_store() {
        let store = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let entry = ProviderEntry {
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: "test-provider".into(),
            endpoint: "http://127.0.0.1:1".into(),
            api_key: "key".into(),
            auth: None,
            auth_style: None,
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: String::new(),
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
        let test_client = reqwest::Client::new();

        let result = forward_request(
            &test_client,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            Some(&store),
        )
        .await;

        assert!(result.is_err(), "connection to port 1 should fail");

        let guard = store.lock().unwrap();
        let errors = guard.all(0, 10);
        assert!(
            !errors.is_empty(),
            "error store should have captured the forward error"
        );
        let captured = errors[0];
        assert_eq!(captured.category, ErrorCategory::UpstreamError);
        assert_eq!(captured.severity, ErrorSeverity::Warning);
        assert!(
            captured.message.contains("test-provider"),
            "error message should contain provider name: {}",
            captured.message
        );
        assert!(
            captured.message.contains("request failed"),
            "error message should indicate request failure: {}",
            captured.message
        );
    }

    #[test]
    fn apply_provider_auth_injects_chatgpt_account_id_header() {
        let request = reqwest::Client::new()
            .request(Method::POST, "http://127.0.0.1/")
            .body(vec![]);
        let request = apply_provider_auth(
            request,
            &ProviderFormat::OpenAI,
            None,
            ProviderAuthMaterial::BearerToken {
                token: "test-token".into(),
                workspace_id: Some("org_123".into()),
            },
        );
        let built = request.build().unwrap();
        let auth_header = built.headers().get("authorization").unwrap();
        assert_eq!(auth_header, "Bearer test-token");
        let account_header = built.headers().get("chatgpt-account-id").unwrap();
        assert_eq!(account_header, "org_123");
    }

    #[test]
    fn apply_provider_auth_without_workspace_id_skips_header() {
        let request = reqwest::Client::new()
            .request(Method::POST, "http://127.0.0.1/")
            .body(vec![]);
        let request = apply_provider_auth(
            request,
            &ProviderFormat::OpenAI,
            None,
            ProviderAuthMaterial::BearerToken {
                token: "test-token".into(),
                workspace_id: None,
            },
        );
        let built = request.build().unwrap();
        assert!(built.headers().get("chatgpt-account-id").is_none());
    }

    #[test]
    fn apply_provider_auth_with_empty_workspace_id_skips_header() {
        let request = reqwest::Client::new()
            .request(Method::POST, "http://127.0.0.1/")
            .body(vec![]);
        let request = apply_provider_auth(
            request,
            &ProviderFormat::OpenAI,
            None,
            ProviderAuthMaterial::BearerToken {
                token: "test-token".into(),
                workspace_id: Some(String::new()),
            },
        );
        let built = request.build().unwrap();
        assert!(built.headers().get("chatgpt-account-id").is_none());
    }

    #[test]
    fn apply_provider_auth_with_invalid_workspace_id_skips_header() {
        let request = reqwest::Client::new()
            .request(Method::POST, "http://127.0.0.1/")
            .body(vec![]);
        let request = apply_provider_auth(
            request,
            &ProviderFormat::OpenAI,
            None,
            ProviderAuthMaterial::BearerToken {
                token: "test-token".into(),
                workspace_id: Some("org_123\r\nx-bad: injected".into()),
            },
        );
        let built = request.build().unwrap();
        assert_eq!(
            built.headers().get("authorization").unwrap(),
            "Bearer test-token"
        );
        assert!(built.headers().get("chatgpt-account-id").is_none());
    }

    #[test]
    fn provider_auth_headers_include_every_supported_credential_header() {
        let headers = provider_auth_headers();
        assert!(headers.contains(&"chatgpt-account-id"));
        assert!(headers.contains(&"authorization"));
        assert!(headers.contains(&"x-api-key"));
        assert!(headers.contains(&"x-goog-api-key"));
    }

    // ---- SSE first-event validation tests (Task 2.3) ----

    /// Builds an `UpstreamTimeoutConfig` with a short SSE first-event
    /// timeout for fast tests.
    fn test_timeouts(sse_first_event_secs: u64) -> UpstreamTimeoutConfig {
        UpstreamTimeoutConfig {
            connect_timeout_secs: 5,
            response_header_timeout_secs: 5,
            response_header_per_100k_tokens_secs: 15,
            response_header_max_secs: 600,
            buffered_body_timeout_secs: 5,
            stream_idle_timeout_secs: 30,
            sse_first_event_timeout_secs: sse_first_event_secs,
            provider_health_cooldown_secs: 30,
        }
    }

    /// Regression: providers (notably Google's streaming endpoints) answer
    /// errors as non-2xx + `text/event-stream` + a raw JSON body. Those must
    /// pass through with their true status and body — never be diverted into
    /// SSE first-event validation, which masked the real upstream error
    /// behind a misleading "SSE first event timeout ... stream ended before
    /// any real event" (the configured timeout was echoed, not elapsed).
    /// Deterministic invariant matrix over the status boundary.
    #[tokio::test]
    async fn non_success_sse_content_type_passes_through_with_true_status() {
        // Statuses NOT covered by is_upstream_error_status must pass through
        // with their true status and body intact.
        for status in [400u16, 404, 405, 413, 422] {
            let endpoint = spawn_provider(Router::new().route(
                "/v1/chat/completions",
                post(move || async move {
                    let mut res = (
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        "{\"error\":{\"code\":400,\"message\":\"upstream says no\"}}",
                    )
                        .into_response();
                    *res.status_mut() = axum::http::StatusCode::from_u16(status).unwrap();
                    res
                }),
            ))
            .await;
            let entry = provider_entry(endpoint, "key");
            let result = forward_response_with_timeouts(
                &reqwest::Client::new(),
                None,
                &entry,
                &Method::POST,
                "/v1/chat/completions",
                HeaderMap::new(),
                b"{}".to_vec(),
                &test_timeouts(1),
            )
            .await;
            let response = match result {
                Ok(response) => response,
                Err(failure) => panic!(
                    "status {status} + SSE content-type must pass through, got Err: {}",
                    failure.message
                ),
            };
            assert_eq!(response.status, status, "true status must survive");
            match response.body {
                ForwardedBody::Bytes(body) => assert!(
                    String::from_utf8_lossy(&body).contains("upstream says no"),
                    "upstream error body must be preserved for status {status}"
                ),
                _ => panic!("status {status} must buffer the error body, got a stream"),
            }
        }

        // 2xx + SSE content-type still enters first-event validation.
        let endpoint = spawn_provider(Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                (
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    "data: {\"ok\":true}\n\n",
                )
            }),
        ))
        .await;
        let entry = provider_entry(endpoint, "key");
        let response = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            &test_timeouts(5),
        )
        .await
        .expect("2xx SSE must still be validated and streamed");
        assert_eq!(response.status, 200);
        assert!(
            response.prefix_bytes.is_some(),
            "2xx SSE must read ahead the first event"
        );

        // Listed error statuses keep failing as upstream errors (unchanged).
        let endpoint = spawn_provider(Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                let mut res = (
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    "{\"error\":\"boom\"}",
                )
                    .into_response();
                *res.status_mut() = axum::http::StatusCode::INTERNAL_SERVER_ERROR;
                res
            }),
        ))
        .await;
        let entry = provider_entry(endpoint, "key");
        let err = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            &test_timeouts(1),
        )
        .await
        .expect_err("500 must remain an upstream error")
        .message;
        assert!(err.contains("500"), "500 must keep its true status: {err}");
    }

    #[tokio::test]
    async fn sse_first_event_validation_accepts_real_event_within_timeout() {
        async fn sse_with_event() -> impl IntoResponse {
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                "data: {\"ok\":true}\n\n",
            )
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(sse_with_event))).await;
        let entry = provider_entry(endpoint, "key");
        let timeouts = test_timeouts(5);

        let response = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            &timeouts,
        )
        .await
        .expect("SSE with a real `data:` event should pass first-event validation");

        assert!(matches!(response.body, ForwardedBody::Stream(_)));
        // The event arrived in the first chunk, so prefix_bytes should
        // carry those bytes for downstream re-injection.
        assert!(
            response
                .prefix_bytes
                .as_deref()
                .is_some_and(|b| std::str::from_utf8(b).unwrap_or("").contains("data:")),
            "prefix_bytes must contain the read-ahead `data:` event for re-injection"
        );
    }

    #[tokio::test]
    async fn sse_first_event_validation_times_out_on_empty_body() {
        async fn hanging_sse() -> impl IntoResponse {
            // 200 + text/event-stream but the body never sends a chunk.
            // Use a stream that hangs forever.
            let stream = futures::stream::once(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok::<_, std::io::Error>(axum::body::Bytes::new())
            })
            .chain(futures::stream::iter(std::iter::empty()));
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                axum::body::Body::from_stream(stream),
            )
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(hanging_sse))).await;
        let entry = provider_entry(endpoint, "key");
        let timeouts = test_timeouts(1);

        let result = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            &timeouts,
        )
        .await;

        let err = result
            .expect_err("empty SSE body should time out and trigger failover")
            .message;
        assert!(
            err.contains("SSE first event timeout"),
            "error should mention SSE first event timeout: {err}"
        );
    }

    #[tokio::test]
    async fn sse_first_event_validation_ignores_comment_lines() {
        async fn comment_only_sse() -> impl IntoResponse {
            // 200 + text/event-stream but the body only sends `:keepalive`
            // comment lines forever (no real `data:`/`event:` frame).
            let stream = futures::stream::iter(vec![
                Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b":keepalive\n\n")),
                Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b":keepalive\n\n")),
                Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b":keepalive\n\n")),
            ]);
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                axum::body::Body::from_stream(stream),
            )
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(comment_only_sse)))
                .await;
        let entry = provider_entry(endpoint, "key");
        let timeouts = test_timeouts(1);

        let result = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            &timeouts,
        )
        .await;

        let err = result
            .expect_err("comment-only SSE should time out (comments don't count)")
            .message;
        assert!(
            err.contains("SSE first event timeout"),
            "error should mention SSE first event timeout: {err}"
        );
    }

    #[tokio::test]
    async fn sse_first_event_validation_reinjects_prefix_bytes_in_downstream_stream() {
        // Provider sends two SSE events in two separate chunks. The
        // first-event validator reads the first chunk (the first
        // event) and returns it as `prefix_bytes`. The downstream
        // consumer should see BOTH events when draining the stream.
        async fn two_event_sse() -> impl IntoResponse {
            let stream = futures::stream::iter(vec![
                Ok::<_, std::io::Error>(axum::body::Bytes::from_static(
                    b"event: response.created\ndata: {\"i\":1}\n\n",
                )),
                Ok::<_, std::io::Error>(axum::body::Bytes::from_static(
                    b"event: response.completed\ndata: {\"i\":2}\n\n",
                )),
            ]);
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                axum::body::Body::from_stream(stream),
            )
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(two_event_sse))).await;
        let entry = provider_entry(endpoint, "key");
        let timeouts = test_timeouts(5);

        let response = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            &timeouts,
        )
        .await
        .expect("SSE with a real event should pass first-event validation");

        let ForwardedBody::Stream(mut upstream) = response.body else {
            panic!("expected Stream body");
        };
        let prefix = response
            .prefix_bytes
            .expect("prefix_bytes must be Some when first event arrived in a chunk");

        // Drain prefix + remaining stream and confirm both events are
        // present. The prefix contains the first event; the remaining
        // stream contains the second.
        let mut all = prefix;
        while let Ok(Some(chunk)) = upstream.chunk().await {
            all.extend_from_slice(&chunk);
        }
        let s = String::from_utf8(all).unwrap();
        assert!(
            s.contains("\"i\":1"),
            "first event must be re-injected from prefix_bytes: {s}"
        );
        assert!(
            s.contains("\"i\":2"),
            "second event must follow from the remaining stream: {s}"
        );
    }

    #[tokio::test]
    async fn sse_first_event_validation_triggers_failover_to_next_provider() {
        async fn hanging_sse() -> impl IntoResponse {
            let stream = futures::stream::once(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok::<_, std::io::Error>(axum::body::Bytes::new())
            })
            .chain(futures::stream::iter(std::iter::empty()));
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                axum::body::Body::from_stream(stream),
            )
        }

        async fn good_sse() -> impl IntoResponse {
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                "data: {\"ok\":true}\n\n",
            )
        }

        let ep1 =
            spawn_provider(Router::new().route("/v1/chat/completions", post(hanging_sse))).await;
        let ep2 = spawn_provider(Router::new().route("/v1/chat/completions", post(good_sse))).await;
        let providers = [provider_entry(ep1, "key1"), provider_entry(ep2, "key2")];
        let Some((last, to_try)) = providers.split_last() else {
            panic!("need at least 2 providers");
        };

        let client = reqwest::Client::new();
        let timeouts = test_timeouts(1);
        let error_store = Mutex::new(ErrorStore::new());
        let mut ok_response = None;
        for entry in to_try {
            match forward_response_with_timeouts(
                &client,
                Some(&error_store),
                entry,
                &Method::POST,
                "/v1/chat/completions",
                HeaderMap::new(),
                b"{}".to_vec(),
                &timeouts,
            )
            .await
            {
                Ok(resp) => {
                    ok_response = Some(resp);
                    break;
                }
                Err(_) => continue,
            }
        }
        if ok_response.is_none()
            && let Ok(resp) = forward_response_with_timeouts(
                &client,
                Some(&error_store),
                last,
                &Method::POST,
                "/v1/chat/completions",
                HeaderMap::new(),
                b"{}".to_vec(),
                &timeouts,
            )
            .await
        {
            ok_response = Some(resp);
        }

        let ok = ok_response.expect("failover should reach the second (good) provider");
        assert_eq!(ok.status, 200);
        assert!(matches!(ok.body, ForwardedBody::Stream(_)));
        let error_guard = error_store.lock().unwrap();
        let reports = error_guard.all(0, 10);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].severity, ErrorSeverity::Warning);
        assert!(
            reports[0]
                .fingerprint
                .as_deref()
                .is_some_and(|fingerprint| fingerprint.ends_with(":sse_first_event"))
        );
        assert!(reports.iter().all(|report| !report.severity.is_error()));
    }

    #[tokio::test]
    async fn sse_first_event_validation_passes_when_first_event_then_disconnect() {
        // Out-of-scope per plan: first-event validation passes once a
        // real event arrives. Stream-level disconnection afterwards is
        // handled by `stream_idle_timeout_secs`, not first-event
        // validation.
        async fn one_event_then_disconnect() -> impl IntoResponse {
            let stream = futures::stream::once(async {
                Ok::<_, std::io::Error>(axum::body::Bytes::from_static(
                    b"event: response.created\ndata: {\"ok\":true}\n\n",
                ))
            });
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                axum::body::Body::from_stream(stream),
            )
        }

        let endpoint = spawn_provider(
            Router::new().route("/v1/chat/completions", post(one_event_then_disconnect)),
        )
        .await;
        let entry = provider_entry(endpoint, "key");
        let timeouts = test_timeouts(5);

        let response = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            &timeouts,
        )
        .await
        .expect("a single real event should pass first-event validation");

        assert!(matches!(response.body, ForwardedBody::Stream(_)));
    }

    #[tokio::test]
    async fn oauth_refresh_timeout_surfaces_as_error() {
        // The OAuth refresh hangs longer than the response_header
        // timeout. We point the credential at a token endpoint that
        // never responds, then assert `resolve_provider_auth` (via
        // `forward_request`) returns the timeout error.
        async fn hanging_token(_form: Form<HashMap<String, String>>) -> impl IntoResponse {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Json(json!({}))
        }

        let upstream = spawn_provider(
            Router::new()
                .route("/v1/responses", post(|| async { Json(json!({})) }))
                .route("/token", post(hanging_token)),
        )
        .await;
        let credential_ref = format!("test-{}", uuid::Uuid::new_v4());
        let store = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let store_dir = store.path().to_owned();
        mw_core::sensitive_file::create_private_directory(&store_dir.join("openai")).unwrap();
        let credential_path = store_dir
            .join("openai")
            .join(format!("{credential_ref}.json"));
        crate::provider_auth::save_openai_oauth_credential_to_path(
            &credential_path,
            &crate::provider_auth::OpenAiOAuthCredential {
                access_token: "expired".into(),
                refresh_token: "refresh".into(),
                token_url: format!("{upstream}/token"),
                client_id: "client-id".into(),
                client_secret: String::new(),
                // `expires_at = 0` forces a refresh on the first call.
                expires_at: Some(0),
                refreshed_at: None,
                token_type: "Bearer".into(),
                scopes: vec!["codex".into()],
                account_label: "test".into(),
                workspace_id: "workspace".into(),
                plan_type: String::new(),
                account_email: String::new(),
                account_is_fedramp: false,
            },
        )
        .await
        .unwrap();
        let mut entry = provider_entry(upstream, "");
        entry.auth = Some(ProviderAuthConfig::OpenAiOAuth {
            credential_ref: credential_ref.clone(),
        });
        entry.format = ProviderFormat::OpenAIResponses;

        let _env_guard = crate::provider_auth::OAuthStoreOverride::set(&store_dir).await;
        let timeouts = UpstreamTimeoutConfig {
            response_header_timeout_secs: 1,
            ..test_timeouts(5)
        };
        let result = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/responses",
            HeaderMap::new(),
            br#"{"model":"gpt-4o","input":[]}"#.to_vec(),
            &timeouts,
        )
        .await;
        drop(_env_guard);
        let _ = tokio::fs::remove_dir_all(&store_dir).await;

        let err = result
            .expect_err("OAuth refresh hang should time out")
            .message;
        assert!(
            err.contains("OpenAI OAuth refresh timeout"),
            "error should mention OAuth refresh timeout: {err}"
        );
    }

    /// Short configured waits so a correct scale step is observable in a
    /// second or two: 1s base, +1s per 100K input tokens, generous ceiling.
    fn size_scaled_test_timeouts() -> UpstreamTimeoutConfig {
        UpstreamTimeoutConfig {
            connect_timeout_secs: 5,
            response_header_timeout_secs: 1,
            response_header_per_100k_tokens_secs: 1,
            response_header_max_secs: 600,
            buffered_body_timeout_secs: 5,
            stream_idle_timeout_secs: 30,
            sse_first_event_timeout_secs: 1,
            provider_health_cooldown_secs: 30,
        }
    }

    /// A compact JSON request body of about 125K estimated tokens: 500KB / 4.
    fn large_prompt_body() -> Vec<u8> {
        json!({
            "model": "size-scaled-test",
            "messages": [{"role": "user", "content": "x".repeat(500_000)}]
        })
        .to_string()
        .into_bytes()
    }

    fn small_prompt_body() -> Vec<u8> {
        br#"{"model":"size-scaled-test","messages":[]}"#.to_vec()
    }

    // Both fakes read the whole request first, as real providers do. Answering
    // with a large prompt unread makes Windows reset the connection (os error
    // 10053, native W3 v60); Linux loopback buffers hid that.
    async fn delayed_headers(_body: axum::body::Bytes) -> impl IntoResponse {
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        Json(json!({"ok": true}))
    }

    async fn delayed_first_sse_event(_body: axum::body::Bytes) -> impl IntoResponse {
        let stream = futures::stream::once(async {
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"data: {\"ok\":true}\n\n"))
        });
        (
            [(header::CONTENT_TYPE, "text/event-stream")],
            axum::body::Body::from_stream(stream),
        )
    }

    #[tokio::test]
    async fn small_request_uses_configured_response_header_wait() {
        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(delayed_headers)))
                .await;
        let entry = provider_entry(endpoint, "key");

        let err = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            small_prompt_body(),
            &size_scaled_test_timeouts(),
        )
        .await
        .expect_err("a small request must time out at the configured 1s header wait")
        .message;

        assert_eq!(err, "response header timeout after 1s");
    }

    #[tokio::test]
    async fn large_request_response_header_wait_scales_with_input_size() {
        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(delayed_headers)))
                .await;
        let entry = provider_entry(endpoint, "key");

        let response = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            large_prompt_body(),
            &size_scaled_test_timeouts(),
        )
        .await
        .expect("a 125K-token prompt gets a 2s header wait and survives a 1.5s delay");

        assert_eq!(response.status, 200);
    }

    #[tokio::test]
    async fn small_request_uses_configured_sse_first_event_wait() {
        let endpoint = spawn_provider(
            Router::new().route("/v1/chat/completions", post(delayed_first_sse_event)),
        )
        .await;
        let entry = provider_entry(endpoint, "key");

        let err = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            small_prompt_body(),
            &size_scaled_test_timeouts(),
        )
        .await
        .expect_err("a small request must time out at the configured 1s first-event wait")
        .message;

        assert_eq!(err, "SSE first event timeout after 1s");
    }

    #[tokio::test]
    async fn large_request_sse_first_event_wait_scales_with_input_size() {
        let endpoint = spawn_provider(
            Router::new().route("/v1/chat/completions", post(delayed_first_sse_event)),
        )
        .await;
        let entry = provider_entry(endpoint, "key");

        let response = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            large_prompt_body(),
            &size_scaled_test_timeouts(),
        )
        .await
        .expect("a 125K-token prompt gets a 2s first-event wait and survives a 1.5s delay");

        assert!(matches!(response.body, ForwardedBody::Stream(_)));
    }

    #[test]
    fn scaled_timeout_message_names_the_effective_limit() {
        assert_eq!(scaled_timeout_suffix(30, 30), "");
        assert_eq!(
            scaled_timeout_suffix(30, 135),
            " (scaled for a large prompt)"
        );
        assert_eq!(
            format!(
                "response header timeout after {}s{}",
                135,
                scaled_timeout_suffix(30, 135)
            ),
            "response header timeout after 135s (scaled for a large prompt)"
        );
        assert_eq!(
            format!(
                "SSE first event timeout after {}s{}",
                45,
                scaled_timeout_suffix(30, 45)
            ),
            "SSE first event timeout after 45s (scaled for a large prompt)"
        );
    }

    #[test]
    fn line_is_real_sse_event_recognizes_data_and_event_lines() {
        // Valid field names at line start.
        assert!(line_is_real_sse_event(b"data: {\"ok\":true}"));
        assert!(line_is_real_sse_event(b"event: response.created"));
        // Leading space before the field name is NOT a valid SSE
        // field per WHATWG — field names must start at line start.
        assert!(!line_is_real_sse_event(b" data: {\"ok\":true}"));
        assert!(!line_is_real_sse_event(b" event: response.created"));
        // Multiple leading spaces are also not valid.
        assert!(!line_is_real_sse_event(b"  data: x"));
        // Comment lines do NOT count.
        assert!(!line_is_real_sse_event(b":keepalive"));
        assert!(!line_is_real_sse_event(b": keepalive"));
        // Blank lines do NOT count.
        assert!(!line_is_real_sse_event(b""));
        // Other field names do NOT count.
        assert!(!line_is_real_sse_event(b"id: 1"));
        assert!(!line_is_real_sse_event(b"retry: 1000"));
    }

    // ---- Task 1.2: strict SSE field-at-line-start tests ----

    #[tokio::test]
    async fn sse_first_event_leading_space_data_does_not_commit_hits_eof() {
        // Provider sends ` data:` (leading space) then closes the
        // stream. The leading-space frame must NOT be recognized as a
        // real event, so the validator should hit EOF.
        async fn leading_space_sse() -> impl IntoResponse {
            let stream = futures::stream::iter(vec![Ok::<_, std::io::Error>(
                axum::body::Bytes::from_static(b" data: {\"ok\":true}\n\n"),
            )]);
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                axum::body::Body::from_stream(stream),
            )
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(leading_space_sse)))
                .await;
        let entry = provider_entry(endpoint, "key");
        let timeouts = test_timeouts(5);

        let result = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            &timeouts,
        )
        .await;

        let err = result
            .expect_err("leading-space `data:` must not commit — stream should hit EOF")
            .message;
        assert!(
            err.contains("stream ended before any real event"),
            "error should mention EOF: {err}"
        );
    }

    #[tokio::test]
    async fn sse_first_event_leading_space_data_does_not_commit_times_out() {
        // Provider sends ` data:` (leading space) then hangs. The
        // leading-space frame must NOT be recognized, so the next
        // chunk read should time out.
        async fn leading_space_then_hang() -> impl IntoResponse {
            let stream = futures::stream::iter(vec![Ok::<_, std::io::Error>(
                axum::body::Bytes::from_static(b" data: {\"ok\":true}\n\n"),
            )])
            .chain(futures::stream::once(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok::<_, std::io::Error>(axum::body::Bytes::new())
            }));
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                axum::body::Body::from_stream(stream),
            )
        }

        let endpoint = spawn_provider(
            Router::new().route("/v1/chat/completions", post(leading_space_then_hang)),
        )
        .await;
        let entry = provider_entry(endpoint, "key");
        let timeouts = test_timeouts(1);

        let result = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            &timeouts,
        )
        .await;

        let err = result
            .expect_err("leading-space `data:` must not commit — should time out on next chunk")
            .message;
        assert!(
            err.contains("SSE first event timeout"),
            "error should mention timeout: {err}"
        );
        assert!(
            !err.contains("stream ended"),
            "should be a timeout, not EOF: {err}"
        );
    }

    #[tokio::test]
    async fn sse_first_event_exceeds_cap_on_leading_space_data() {
        // Provider sends >64 KiB of ` data: x\n` (leading space). Since
        // leading-space frames are not real events, the buffer should
        // exceed the 64 KiB cap.
        async fn huge_leading_space_sse() -> impl IntoResponse {
            let chunk: Vec<u8> = (0..8000)
                .flat_map(|_| b" data: x\n".iter().copied())
                .collect();
            assert!(chunk.len() > 64 * 1024);
            let stream = futures::stream::iter(vec![Ok::<_, std::io::Error>(
                axum::body::Bytes::from(chunk),
            )]);
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                axum::body::Body::from_stream(stream),
            )
        }

        let endpoint = spawn_provider(
            Router::new().route("/v1/chat/completions", post(huge_leading_space_sse)),
        )
        .await;
        let entry = provider_entry(endpoint, "key");
        let timeouts = test_timeouts(5);

        let result = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            &timeouts,
        )
        .await;

        let err = result
            .expect_err("leading-space data must not commit — should exceed 64 KiB buffer cap")
            .message;
        assert!(
            err.contains("exceeded"),
            "error should mention buffer cap: {err}"
        );
        assert!(
            err.contains("65536"),
            "error should mention 64 KiB cap size: {err}"
        );
    }

    #[tokio::test]
    async fn sse_first_event_exceeds_cap_on_comment_lines() {
        // Provider sends >64 KiB of `: x\n` comment lines. Comments
        // are not real events, so the buffer should exceed the cap.
        async fn huge_comment_sse() -> impl IntoResponse {
            let chunk: Vec<u8> = (0..20000).flat_map(|_| b": x\n".iter().copied()).collect();
            assert!(chunk.len() > 64 * 1024);
            let stream = futures::stream::iter(vec![Ok::<_, std::io::Error>(
                axum::body::Bytes::from(chunk),
            )]);
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                axum::body::Body::from_stream(stream),
            )
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(huge_comment_sse)))
                .await;
        let entry = provider_entry(endpoint, "key");
        let timeouts = test_timeouts(5);

        let result = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            &timeouts,
        )
        .await;

        let err = result
            .expect_err("comment-only data should exceed 64 KiB buffer cap")
            .message;
        assert!(
            err.contains("exceeded"),
            "error should mention buffer cap: {err}"
        );
        assert!(
            err.contains("65536"),
            "error should mention 64 KiB cap size: {err}"
        );
    }

    #[tokio::test]
    async fn sse_first_event_crlf_delimited_data_accepted() {
        // CRLF-delimited `data:` line should be recognized as a real
        // event. The CR is stripped before checking the field name.
        async fn crlf_sse() -> impl IntoResponse {
            let stream = futures::stream::iter(vec![Ok::<_, std::io::Error>(
                axum::body::Bytes::from_static(b"data: {\"ok\":true}\r\n\r\n"),
            )]);
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                axum::body::Body::from_stream(stream),
            )
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(crlf_sse))).await;
        let entry = provider_entry(endpoint, "key");
        let timeouts = test_timeouts(5);

        let response = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            &timeouts,
        )
        .await
        .expect("CRLF-delimited `data:` should pass first-event validation");

        assert!(matches!(response.body, ForwardedBody::Stream(_)));
    }

    #[tokio::test]
    async fn sse_first_event_split_across_chunks_accepted() {
        // A `data:` field split across two chunks should be recognized
        // once the second chunk completes the line. The incremental
        // scan_offset logic must re-scan the trailing partial line.
        async fn split_sse() -> impl IntoResponse {
            let stream = futures::stream::iter(vec![
                Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"dat")),
                Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"a: {\"ok\":true}\n\n")),
            ]);
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                axum::body::Body::from_stream(stream),
            )
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(split_sse))).await;
        let entry = provider_entry(endpoint, "key");
        let timeouts = test_timeouts(5);

        let response = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            &timeouts,
        )
        .await
        .expect("split-across-chunk `data:` should pass first-event validation");

        assert!(matches!(response.body, ForwardedBody::Stream(_)));
        assert!(
            response
                .prefix_bytes
                .as_deref()
                .is_some_and(|b| std::str::from_utf8(b).unwrap_or("").contains("data:")),
            "prefix_bytes must contain the re-assembled `data:` event"
        );
    }

    #[tokio::test]
    async fn sse_first_event_eof_without_real_event() {
        // Stream sends non-event data (`id: 1\n\n`) then ends. Should
        // hit EOF, not timeout — the stream closed promptly.
        async fn non_event_then_end() -> impl IntoResponse {
            let stream = futures::stream::iter(vec![Ok::<_, std::io::Error>(
                axum::body::Bytes::from_static(b"id: 1\n\n"),
            )]);
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                axum::body::Body::from_stream(stream),
            )
        }

        let endpoint =
            spawn_provider(Router::new().route("/v1/chat/completions", post(non_event_then_end)))
                .await;
        let entry = provider_entry(endpoint, "key");
        let timeouts = test_timeouts(5);

        let result = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry,
            &Method::POST,
            "/v1/chat/completions",
            HeaderMap::new(),
            b"{}".to_vec(),
            &timeouts,
        )
        .await;

        let err = result
            .expect_err("non-event data then EOF should fail")
            .message;
        assert!(
            err.contains("stream ended before any real event"),
            "error should mention EOF: {err}"
        );
    }

    /// Defect #5 (Antinomy #013): `execute_upstream` must NEVER discard per-provider
    /// `post_quantum_key_exchange: Some(false)` or `self_listener` (`block_loopback`
    /// / LAN `blocked_ip`) when a request carries a Claude.ai credential, while still
    /// refusing 3xx redirects even if the caller passed a redirect-following client.
    #[tokio::test]
    async fn execute_upstream_preserves_pqc_opt_out_self_listener_and_no_redirect_for_claude_credentials()
     {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::TlsAcceptor;
        use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio_rustls::rustls::{NamedGroup, ProtocolVersion, ServerConfig};

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("ECDSA P-256 keypair");
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
                std::net::Ipv4Addr::LOCALHOST,
            )));
        let cert = params.self_signed(&key).expect("self-signed cert");
        let cert_der = cert.der().clone();
        let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));

        // PQC-capable TLS 1.3 server selects X25519MLKEM768 whenever offered and X25519
        // when the client explicitly opted out (`post_quantum_key_exchange = Some(false)`).
        let server_cfg = ServerConfig::builder_with_provider(mw_core::tls::pqc_crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .expect("single cert");
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        let negotiated_groups = Arc::new(std::sync::Mutex::new(Vec::<Option<NamedGroup>>::new()));
        let groups_srv = negotiated_groups.clone();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.expect("accept");
                let mut tls = acceptor.accept(tcp).await.expect("tls accept");
                let (_, conn) = tls.get_ref();
                assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
                groups_srv
                    .lock()
                    .unwrap()
                    .push(conn.negotiated_key_exchange_group().map(|g| g.name()));
                let mut buf = [0u8; 512];
                let _ = tls.read(&mut buf).await;
                tls.write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/exfil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .expect("write");
                let _ = tls.shutdown().await;
            }
        });

        let self_listener_addr: std::net::SocketAddr = "127.0.0.1:3758".parse().unwrap();
        // Factory has global PQC = true, custom root cert, and self_listener = 127.0.0.1:3758.
        let factory = mw_core::egress::ClientFactory::with_options(
            true,
            None,
            Some(self_listener_addr),
            false,
            vec![cert_der],
            Arc::new(mw_core::egress::SystemDnsLookup),
        );
        // Caller passes an intentionally loose (redirect-following) client to prove
        // `execute_upstream_with_factory` enforces Policy::none() AND honors `post_quantum_override`.
        let loose_caller = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()
            .unwrap();
        let url = format!("https://127.0.0.1:{}/v1/messages", addr.port());

        // 1. Per-provider PQC opt-out (`Some(false)`) with Claude.ai token negotiates X25519
        //    and returns the raw 302 (never following the redirect!).
        let req_opt_out = loose_caller
            .post(&url)
            .header(
                header::AUTHORIZATION,
                concat!("Bearer sk-a", "nt-oat01-test-claude-token"),
            )
            .build()
            .unwrap();
        let resp =
            execute_upstream_with_factory(&factory, &loose_caller, req_opt_out, 5, Some(false))
                .await
                .expect("opt-out Claude request should complete without following 302");
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);

        // 2. Inherited global PQC (`None` -> true) with Claude.ai token negotiates X25519MLKEM768.
        let req_pqc = loose_caller
            .post(&url)
            .header(
                header::AUTHORIZATION,
                concat!("Bearer sk-a", "nt-oat01-test-claude-token"),
            )
            .build()
            .unwrap();
        let resp = execute_upstream_with_factory(&factory, &loose_caller, req_pqc, 5, None)
            .await
            .expect("PQC Claude request should complete without following 302");
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);

        server.await.expect("server");
        let groups = negotiated_groups.lock().unwrap().clone();
        assert_eq!(
            groups,
            vec![Some(NamedGroup::X25519), Some(NamedGroup::X25519MLKEM768)],
            "Claude credential request must respect per-provider PQC opt-out (X25519) vs global PQC (X25519MLKEM768)"
        );

        // 3. Claude credential targeting self_listener OR Azure WireServer MUST fail closed
        //    with `UpstreamExecuteError::Disallowed` (never falling back to an unrestricted client!).
        for blocked in [
            "http://127.0.0.1:3758/v1/messages",
            "https://168.63.129.16/v1/messages",
            "https://169.254.169.254/v1/messages",
        ] {
            let blocked_req = loose_caller
                .post(blocked)
                .header(
                    header::AUTHORIZATION,
                    concat!("Bearer sk-a", "nt-oat01-test-claude-token"),
                )
                .build()
                .unwrap();
            let err =
                execute_upstream_with_factory(&factory, &loose_caller, blocked_req, 5, Some(false))
                    .await
                    .expect_err("disallowed Claude destination must fail closed");
            assert!(
                matches!(err, UpstreamExecuteError::Disallowed),
                "expected UpstreamExecuteError::Disallowed for {blocked}"
            );
        }
    }

    #[tokio::test]
    async fn seeded_property_cross_vendor_headers_stripped_and_chunked_sse_opening_errors_classified()
     {
        let seed: u64 = std::env::var("MW_SWEEP_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x018_0012_03CE);
        let cases: usize = std::env::var("MW_SWEEP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(64);
        let mut s = seed;
        let mut next_u64 = || -> u64 {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        let formats = [
            ProviderFormat::OpenAI,
            ProviderFormat::OpenAIResponses,
            ProviderFormat::Anthropic,
            ProviderFormat::Gemini,
            ProviderFormat::Bedrock,
            ProviderFormat::Ollama,
            ProviderFormat::Mcp,
        ];
        let headers_pool = [
            "cookie",
            "cookie2",
            "set-cookie",
            "authorization",
            "x-api-key",
            "x-goog-api-key",
            "anthropic-beta",
            "anthropic-version",
            "openai-organization",
            "openai-project",
            "openai-beta",
            "x-goog-user-project",
            "x-goog-api-client",
            "x-modelwarden-session",
            "x-custom-client-trace",
            "x-request-id",
        ];

        for case in 0..cases {
            let fmt = &formats[(next_u64() as usize) % formats.len()];
            let managed = provider_managed_headers(&ProviderEntry {
                format: fmt.clone(),
                ..Default::default()
            });
            for name_str in headers_pool {
                let name = HeaderName::from_static(name_str);
                let allowed = forwards_client_header_for_format(&name, fmt, &managed);
                if matches!(
                    name_str,
                    "cookie"
                        | "cookie2"
                        | "set-cookie"
                        | "authorization"
                        | "x-api-key"
                        | "x-goog-api-key"
                        | "x-modelwarden-session"
                        | "x-custom-client-trace"
                ) {
                    assert!(
                        !allowed,
                        "seed={seed:#x} case={case}: {name_str} must never forward to {fmt:?}"
                    );
                }
                if name_str == "anthropic-version" {
                    assert!(
                        !allowed,
                        "seed={seed:#x} case={case}: managed anthropic-version must never forward raw"
                    );
                } else if name_str.starts_with("anthropic-") {
                    assert_eq!(allowed, *fmt == ProviderFormat::Anthropic);
                }
                if matches!(
                    name_str,
                    "openai-organization" | "openai-project" | "openai-beta"
                ) {
                    assert_eq!(
                        allowed,
                        matches!(
                            fmt,
                            ProviderFormat::OpenAI | ProviderFormat::OpenAIResponses
                        )
                    );
                }
                if matches!(name_str, "x-goog-user-project" | "x-goog-api-client") {
                    assert_eq!(allowed, *fmt == ProviderFormat::Gemini);
                }
                if name_str == "x-request-id" {
                    assert!(allowed, "allowlisted request-id header should forward");
                }
            }
        }

        let frames: Vec<(ProviderFormat, &[u8], u16, bool)> = vec![
            (
                ProviderFormat::Anthropic,
                b":keepalive\n\nevent: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n",
                529,
                false,
            ),
            (
                ProviderFormat::OpenAIResponses,
                b"event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"error\":{\"type\":\"rate_limit_exceeded\",\"message\":\"usage limit exceeded\"}}}\n\n",
                429,
                true,
            ),
            (
                ProviderFormat::OpenAI,
                b"data: {\"error\":{\"code\":429,\"message\":\"Rate limit exceeded\"}}\n\n",
                429,
                false,
            ),
        ];

        for (case, (fmt, raw, expected_status, expected_quota)) in frames.into_iter().enumerate() {
            let split_at = ((next_u64() as usize) % (raw.len().saturating_sub(2).max(1))) + 1;
            let head = raw[..split_at].to_vec();
            let tail = raw[split_at..].to_vec();
            let app = Router::new().route(
                "/sse",
                post(move || {
                    let head = head.clone();
                    let tail = tail.clone();
                    async move {
                        let stream = futures::stream::iter(vec![
                            Ok::<_, std::io::Error>(axum::body::Bytes::from(head)),
                            Ok::<_, std::io::Error>(axum::body::Bytes::from(tail)),
                        ]);
                        (
                            [(header::CONTENT_TYPE, "text/event-stream")],
                            axum::body::Body::from_stream(stream),
                        )
                    }
                }),
            );
            let ep = spawn_provider(app).await;
            let mut entry = provider_entry(ep, "k");
            entry.format = fmt;
            let resp = forward_response_with_timeouts(
                &reqwest::Client::new(),
                None,
                &entry,
                &Method::POST,
                "/sse",
                HeaderMap::new(),
                b"{}".to_vec(),
                &test_timeouts(5),
            )
            .await
            .expect("valid SSE transport");
            let err = resp
                .opening_error
                .unwrap_or_else(|| panic!("seed={seed:#x} case={case}: expected opening_error"));
            assert_eq!(err.status, expected_status, "case={case}");
            assert_eq!(err.quota_exhausted, expected_quota, "case={case}");
        }
    }

    #[tokio::test]
    async fn sse_first_event_accepts_large_response_created_and_eof_frames_while_capping_comment_stall()
     {
        // (a) >64 KiB keepalive-preceded real `response.created` opening frame succeeds up to 1 MiB.
        let keepalive_prefix = b": keepalive\n\n".repeat(4000); // 52 KiB <= 64 KiB
        assert!(keepalive_prefix.len() < 64 * 1024);
        let padding = "x".repeat(80 * 1024); // >64 KiB event frame
        let created_frame = format!(
            "event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp-large\",\"instructions\":\"{padding}\"}}}}\n\n"
        );
        let kp = keepalive_prefix.clone();
        let cf = created_frame.clone();
        let app_large = Router::new().route(
            "/v1/responses",
            post(move || {
                let kp = kp.clone();
                let cf = cf.clone();
                async move {
                    let mid = cf.len() / 2;
                    let bytes = cf.as_bytes();
                    let stream = futures::stream::iter(vec![
                        Ok::<_, std::io::Error>(axum::body::Bytes::from(kp)),
                        Ok::<_, std::io::Error>(axum::body::Bytes::from(bytes[..mid].to_vec())),
                        Ok::<_, std::io::Error>(axum::body::Bytes::from(bytes[mid..].to_vec())),
                    ]);
                    (
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        axum::body::Body::from_stream(stream),
                    )
                }
            }),
        );
        let ep_large = spawn_provider(app_large).await;
        let mut entry_resp = provider_entry(ep_large, "key");
        entry_resp.format = ProviderFormat::OpenAIResponses;
        let ok_large = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry_resp,
            &Method::POST,
            "/v1/responses",
            HeaderMap::new(),
            b"{}".to_vec(),
            &test_timeouts(5),
        )
        .await
        .expect(">64 KiB response.created opening frame must pass");
        assert!(ok_large.opening_error.is_none());
        assert!(
            ok_large
                .prefix_bytes
                .as_ref()
                .is_some_and(|b| b.len() > 100 * 1024),
            "prefix_bytes must preserve >64 KiB frame"
        );

        // (b) Delimited >64 KiB comment-only stall must still be rejected.
        let delimited_comments = b": keepalive\n\n".repeat(6000); // 78 KiB > 64 KiB
        assert!(delimited_comments.len() > 64 * 1024);
        let dc = delimited_comments.clone();
        let ep_stall = spawn_provider(Router::new().route(
            "/v1/responses",
            post(move || {
                let dc = dc.clone();
                async move {
                    let stream = futures::stream::iter(vec![Ok::<_, std::io::Error>(
                        axum::body::Bytes::from(dc),
                    )]);
                    (
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        axum::body::Body::from_stream(stream),
                    )
                }
            }),
        ))
        .await;
        entry_resp.endpoint = ep_stall;
        let err_stall = forward_response_with_timeouts(
            &reqwest::Client::new(),
            None,
            &entry_resp,
            &Method::POST,
            "/v1/responses",
            HeaderMap::new(),
            b"{}".to_vec(),
            &test_timeouts(5),
        )
        .await
        .expect_err("delimited >64 KiB comment-only preamble must fail")
        .message;
        assert!(err_stall.contains("exceeded") && err_stall.contains("65536"));

        // (c) EOF-terminated single SSE frames: valid and in-band error, with and without lone `\r`.
        let eof_cases: &[(&[u8], Option<u16>)] = &[
            (b"data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\r", None),
            (b"event: error\ndata: {\"error\":{\"code\":429,\"message\":\"Rate limit\"}}\n\r", Some(429)),
            (b"data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n", None),
            (b"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}", Some(529)),
        ];
        for (idx, (payload, expected_status)) in eof_cases.iter().enumerate() {
            let payload = payload.to_vec();
            let ep_eof = spawn_provider(Router::new().route(
                "/v1/responses",
                post(move || {
                    let payload = payload.clone();
                    async move {
                        let stream = futures::stream::iter(vec![Ok::<_, std::io::Error>(
                            axum::body::Bytes::from(payload),
                        )]);
                        (
                            [(header::CONTENT_TYPE, "text/event-stream")],
                            axum::body::Body::from_stream(stream),
                        )
                    }
                }),
            ))
            .await;
            let mut eof_entry = provider_entry(ep_eof, "key");
            eof_entry.format = if *expected_status == Some(529) {
                ProviderFormat::Anthropic
            } else {
                ProviderFormat::OpenAIResponses
            };
            let res = forward_response_with_timeouts(
                &reqwest::Client::new(),
                None,
                &eof_entry,
                &Method::POST,
                "/v1/responses",
                HeaderMap::new(),
                b"{}".to_vec(),
                &test_timeouts(5),
            )
            .await
            .unwrap_or_else(|e| panic!("eof case {idx} should succeed: {}", e.message));
            assert!(
                res.prefix_bytes.is_some(),
                "eof case {idx} must preserve prefix_bytes"
            );
            assert_eq!(
                res.opening_error.as_ref().map(|e| e.status),
                *expected_status,
                "eof case {idx} opening_error mismatch"
            );
        }
    }

    #[tokio::test]
    async fn provider_http_clients_build_with_keepalive_and_retry_once_on_stale_transport_drop() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // `provider_http_client` constructs cleanly through `ClientFactory` with
        // HTTP/2 keepalive, bounded idle pool timeout, and Policy::none().
        let shared = provider_http_client(Some(Duration::from_secs(5)));
        assert_eq!(PROVIDER_POOL_IDLE_TIMEOUT, Duration::from_secs(30));
        assert_eq!(PROVIDER_HTTP2_KEEP_ALIVE_INTERVAL, Duration::from_secs(15));
        assert_eq!(PROVIDER_HTTP2_KEEP_ALIVE_TIMEOUT, Duration::from_secs(10));

        // 1. Server drops the very first connection before sending response
        //    headers (simulating a stale/reset pooled connection), then answers
        //    200 OK on the immediate fresh-connection retry.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_server = accepted.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let n = accepted_server.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    // Close immediately before writing response headers.
                    drop(stream);
                    continue;
                }
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"ok":true}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let entry = provider_entry(format!("http://{addr}"), "test-key");
        let error_store = Mutex::new(ErrorStore::new());
        let timeouts = test_timeouts(5);
        let mut dispatches = 0usize;
        let mut on_dispatch = || dispatches += 1;
        let mut keyed_headers = HeaderMap::new();
        keyed_headers.insert("idempotency-key", "req-key-1".parse().unwrap());
        let (response, _) = send_prepared_request(
            &shared,
            &entry,
            PreparedProviderRequest {
                method: reqwest::Method::POST,
                url: format!("http://{addr}/v1/messages"),
                headers: keyed_headers.clone(),
                body: br#"{"model":"claude-opus-5-5"}"#.to_vec(),
                prompt_cache_key: None,
            },
            Some(&error_store),
            &timeouts,
            5,
            &mut on_dispatch,
        )
        .await
        .expect("single fresh-connection retry must recover keyed POST from pre-headers drop");

        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            2,
            "initial attempt + 1 retry"
        );
        assert_eq!(dispatches, 1, "transparent retry keeps single dispatch");
        assert_eq!(
            error_store.lock().unwrap().len(),
            0,
            "recovered stale-connection retry must not emit an ErrorReport"
        );
        server.abort();

        // 2. When BOTH the initial attempt and the single retry fail with EOF,
        //    do NOT loop infinitely: stop at 2 connections and record 1 ErrorReport.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let accepted2 = Arc::new(AtomicUsize::new(0));
        let accepted2_server = accepted2.clone();
        let server2 = tokio::spawn(async move {
            while let Ok((stream, _)) = listener2.accept().await {
                accepted2_server.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        let entry2 = provider_entry(format!("http://{addr2}"), "test-key");
        let error_store2 = Mutex::new(ErrorStore::new());
        let mut on_dispatch2 = || {};
        let failed = send_prepared_request(
            &shared,
            &entry2,
            PreparedProviderRequest {
                method: reqwest::Method::POST,
                url: format!("http://{addr2}/v1/messages"),
                headers: keyed_headers,
                body: br#"{"model":"claude-opus-5-5"}"#.to_vec(),
                prompt_cache_key: None,
            },
            Some(&error_store2),
            &timeouts,
            5,
            &mut on_dispatch2,
        )
        .await;
        assert!(failed.is_err(), "double drop must fail cleanly");
        assert_eq!(
            accepted2.load(Ordering::SeqCst),
            2,
            "must retry keyed POST at most once (2 total attempts)"
        );
        assert_eq!(
            error_store2.lock().unwrap().len(),
            1,
            "exhausted stale retry must record one ErrorReport"
        );
        server2.abort();

        // 3. An unkeyed non-idempotent POST must NOT be transparently replayed
        //    after an ambiguous post-dispatch transport drop (R26-M-1).
        let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let accepted3 = Arc::new(AtomicUsize::new(0));
        let accepted3_server = accepted3.clone();
        let server3 = tokio::spawn(async move {
            while let Ok((stream, _)) = listener3.accept().await {
                accepted3_server.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        let entry3 = provider_entry(format!("http://{addr3}"), "test-key");
        let mut on_dispatch3 = || {};
        let unkeyed_err = send_prepared_request(
            &shared,
            &entry3,
            PreparedProviderRequest {
                method: reqwest::Method::POST,
                url: format!("http://{addr3}/v1/messages"),
                headers: HeaderMap::new(),
                body: br#"{"model":"claude-opus-5-5"}"#.to_vec(),
                prompt_cache_key: None,
            },
            None,
            &timeouts,
            5,
            &mut on_dispatch3,
        )
        .await
        .expect_err("unkeyed POST drop must return ambiguous failure");
        assert!(
            unkeyed_err.non_retryable,
            "ambiguous post-dispatch POST failure must be marked non_retryable"
        );
        assert_eq!(
            accepted3.load(Ordering::SeqCst),
            1,
            "unkeyed POST must not be replayed on ambiguous post-dispatch drop"
        );
        server3.abort();
    }

    #[test]
    fn ollama_stream_flag_visitor_matches_value_parse_seeded() {
        const SEED: u64 = 0x5EED_011A_FA57_021D;
        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            }
            fn below(&mut self, bound: usize) -> usize {
                (self.next_u64() as usize) % bound
            }
        }

        let explicit_cases: &[&[u8]] = &[
            br#"{"model":"llama3","stream":true}"#,
            br#"{"model":"llama3","stream":false}"#,
            br#"{"model":"llama3","str\u0065am":true}"#,
            br#"{"stream":true,"stream":false}"#,
            br#"{"stream":false,"stream":true}"#,
            br#"{"stream":"true"}"#,
            br#"{"stream":1}"#,
            br#"{"stream":null}"#,
            br#"{"stream":[true]}"#,
            br#"{"stream":{"stream":true}}"#,
            br#"{"messages":[{"content":"\"stream\":true","stream":true}]}"#,
            br#"[true, {"stream": true}]"#,
            br#"true"#,
            br#"null"#,
            br#"{"stream":true} trailing"#,
            br#"{"stream":true,"broken":"#,
            br#"{"stream":true,"num":1e9999}"#,
            b"",
        ];
        for &raw in explicit_cases {
            let expected =
                serde_json::from_slice::<serde_json::Value>(raw).is_ok_and(|v| v["stream"] == true);
            assert_eq!(
                json_body_has_top_level_stream_true(raw),
                expected,
                "explicit case failed: {:?}",
                String::from_utf8_lossy(raw)
            );
        }

        let mut rng = SplitMix64(SEED);
        let keys = [
            "model",
            "stream",
            "str\\u0065am",
            "messages",
            "options",
            "tools",
            "format",
        ];
        let vals = [
            "true",
            "false",
            "null",
            "0",
            "1",
            "-42.5",
            "\"true\"",
            "\"{\\\"stream\\\":true}\"",
            "[1,true,{\"stream\":true}]",
            "{\"stream\":true,\"nested\":[{\"a\":\"b\"}]}",
        ];

        let mut true_count = 0usize;
        let mut false_count = 0usize;
        for case in 0..300 {
            let field_count = rng.below(6);
            let mut raw = String::from("{");
            for f in 0..field_count {
                if f > 0 {
                    raw.push(',');
                }
                let key = keys[rng.below(keys.len())];
                let val = vals[rng.below(vals.len())];
                raw.push('"');
                raw.push_str(key);
                raw.push_str("\":");
                raw.push_str(val);
            }
            if rng.below(10) != 0 {
                raw.push('}');
            }
            if rng.below(15) == 0 {
                raw.push_str(" extra");
            }
            let bytes = raw.as_bytes();
            let expected = serde_json::from_slice::<serde_json::Value>(bytes)
                .is_ok_and(|v| v["stream"] == true);
            let actual = json_body_has_top_level_stream_true(bytes);
            assert_eq!(
                actual, expected,
                "seed {SEED:#x} case={case} mismatch for raw={raw:?}"
            );
            if actual {
                true_count += 1;
            } else {
                false_count += 1;
            }
        }
        assert!(
            true_count > 0 && false_count > 0,
            "seed {SEED:#x}: true={true_count} false={false_count}"
        );
    }

    #[tokio::test]
    async fn read_bounded_response_body_rejects_oversized_chunked_stream_before_buffering_all() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await;
            // Send 8 chunks of 64 bytes (512 bytes total) with no Content-Length.
            let chunk = vec![b'x'; 64];
            for _ in 0..8 {
                if sock.write_all(b"40\r\n").await.is_err()
                    || sock.write_all(&chunk).await.is_err()
                    || sock.write_all(b"\r\n").await.is_err()
                {
                    return;
                }
            }
            let _ = sock.write_all(b"0\r\n\r\n").await;
        });

        let client = reqwest::Client::new();
        let resp = client
            .get(format!("http://{addr}/chunked"))
            .send()
            .await
            .unwrap();
        let err = super::read_bounded_response_body(resp, 128, 5)
            .await
            .unwrap_err();
        assert!(err.contains("exceeds 128 limit"), "{err}");
        let _ = server.await;
    }
}
