//! Shared image-routing plan resolution + failure-arm rendering.
//!
//! Wave-4 pure-move extraction of the blocks formerly duplicated across
//! `chat.rs` / `messages.rs` / `responses.rs`. Behavioral contracts that
//! MUST survive any future edit (byte-preservation targets live in
//! `tests/image_fallback_test.rs`, `tests/image_unknown_tier_test.rs`,
//! `src/server.rs` protocol twins, `tests/universal_error_shape_test.rs`):
//!
//! - Failure-arm order in callers: NoCapableAvailable → AllProvidersFailed
//!   → InvalidRequest; never reorder.
//! - Zero-attempt exhaustion keeps the exact legacy 400 wording/status inside
//!   the requesting protocol's JSON invalid-request envelope.
//! - Validation-only zero-candidate image requests are warning diagnostics;
//!   attempted chains that exhaust remain terminal errors.
//! - Alert-contract prefix lives in `response.rs`; don't re-render it here.
//!
//! The SUCCESS arm intentionally stays at each call site: it destructures
//! the protocol-concrete forward result and applies the D-D always-clear
//! heal on its concrete `.entry`.

use axum::response::{IntoResponse, Response};
use mw_core::config::ModelWardenConfig;
use mw_core::observability::error_monitoring::{ErrorCategory, ErrorReport, ErrorSeverity};
use serde_json::Value;

use crate::protocol_bridge::WireProtocol;

use crate::{
    request_analysis::ImageRoutingPlan, response::upstream_failure_response, server::AppState,
};

/// Resolution result: either a ready-to-execute plan (+ whether it came
/// from the single cooldown-bypass retry) or an early-return HTTP response.
pub(crate) enum PlanResolution {
    Plan {
        plan: ImageRoutingPlan,
        bypass_engaged: bool,
        bypass_engagement: Option<crate::route::ImageBypassEngagement>,
        /// Time exclusions of the resolution the plan was actually built
        /// from: empty on the primary path, the bypass resolution's own
        /// `time_excluded_entries` when the D3 bypass engaged. Handlers use
        /// it to keep skip rows truthful for the EXECUTED chain even if a
        /// schedule boundary crossed between the two resolutions.
        bypassed_time_excluded: Vec<mw_core::types::ProviderEntry>,
    },
    Early(Response),
}

fn apply_thinking_preference(
    state: &AppState,
    config: &ModelWardenConfig,
    body: Option<&Value>,
    plan: &mut ImageRoutingPlan,
) {
    if config.enabled
        && config.proxy.prefer_native_thinking_on_failover
        && let Some(object) = body.and_then(Value::as_object)
        && !object.contains_key("thinking")
        && let Some(level) = crate::thinking_wire::requested_level(object)
    {
        let now = std::time::Instant::now();
        plan.prefer_native_thinking(level, |entry| {
            state
                .provider_health
                .cooldown_remaining(&entry.name, entry.account_ref.as_deref(), now)
                .is_none()
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_image_plan_with_gate(
    state: &AppState,
    config: &ModelWardenConfig,
    model: &str,
    route_canonical: Option<&str>,
    unfiltered_has_capable: bool,
    providers: &[mw_core::types::ProviderEntry],
    capability_snapshots: &[mw_core::types::RouteProviderDiscoverySnapshot],
    time_excluded_has_image_candidate: bool,
    excluded_bindings: &crate::failover_log::ExcludedBindings,
    request_body: Option<&Value>,
    protocol: WireProtocol,
) -> PlanResolution {
    match crate::request_analysis::resolve_image_routing_plan_with_discovery(
        config,
        providers,
        capability_snapshots,
        protocol,
        request_body,
    ) {
        Some(mut plan) => {
            apply_thinking_preference(state, config, request_body, &mut plan);
            PlanResolution::Plan {
                plan,
                bypass_engaged: false,
                bypass_engagement: None,
                // Primary (filtered) resolution governs; no bypass exclusions.
                bypassed_time_excluded: Vec::new(),
            }
        }
        None => {
            if time_excluded_has_image_candidate {
                crate::handlers::record_exclusion_skips(
                    state,
                    route_canonical.unwrap_or(model),
                    excluded_bindings,
                    (1, crate::failover_log::FollowedBy::NoAttempt),
                );
                return PlanResolution::Early(crate::response::time_exclusion_response(
                    route_canonical.unwrap_or(model),
                    true,
                    protocol,
                ));
            }
            let health_cooldown_has_image_candidate =
                excluded_bindings.cooldown.iter().any(|(entry, reason)| {
                    matches!(
                        reason,
                        crate::failover_log::SkipReason::HealthCooldown { .. }
                    ) && crate::request_analysis::entry_can_serve_current_image_with_discovery(
                        config,
                        entry,
                        capability_snapshots,
                    )
                });
            let quota_cooldown_has_image_candidate =
                excluded_bindings.cooldown.iter().any(|(entry, reason)| {
                    matches!(
                        reason,
                        crate::failover_log::SkipReason::QuotaCooldown { .. }
                    ) && crate::request_analysis::entry_can_serve_current_image_with_discovery(
                        config,
                        entry,
                        capability_snapshots,
                    )
                });
            let context_has_image_candidate = excluded_bindings.context.iter().any(|(entry, _)| {
                crate::request_analysis::entry_can_serve_current_image_with_discovery(
                    config,
                    entry,
                    capability_snapshots,
                )
            });
            if !health_cooldown_has_image_candidate && quota_cooldown_has_image_candidate {
                crate::handlers::record_exclusion_skips(
                    state,
                    route_canonical.unwrap_or(model),
                    excluded_bindings,
                    (1, crate::failover_log::FollowedBy::NoAttempt),
                );
                state
                    .total_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                record_no_available_provider_failure(state, model);
                return PlanResolution::Early(upstream_failure_response(
                    "No available providers".to_string(),
                    config.upstream_timeouts.provider_health_cooldown_secs,
                    protocol,
                ));
            }
            if !health_cooldown_has_image_candidate && context_has_image_candidate {
                crate::handlers::record_exclusion_skips(
                    state,
                    route_canonical.unwrap_or(model),
                    excluded_bindings,
                    (1, crate::failover_log::FollowedBy::NoAttempt),
                );
                return PlanResolution::Early(crate::response::context_exclusion_response(
                    route_canonical.unwrap_or(model),
                    protocol,
                ));
            }
            // D3: single cooldown-bypass retry. The unfiltered route held an
            // image-capable entry, so the empty partition came from health
            // cooldowns, not from genuine absence — retry exactly once
            // without the health filter (schedules/caches untouched). Never
            // loops a second bypass; zero-capable-after-bypass stays 400.
            if !unfiltered_has_capable {
                return PlanResolution::Early(legacy_no_provider_400(state, model, protocol));
            }
            // Probe is in-memory only; budget consumes solely on a viable plan.
            let Some(bypassed) =
                crate::route::resolve_route_bypassing_health_cooldown(state, model).await
            else {
                return PlanResolution::Early(legacy_no_provider_400(state, model, protocol));
            };
            let quota_cooldown_identities: std::collections::HashSet<_> = excluded_bindings
                .cooldown
                .iter()
                .filter(|(_, reason)| {
                    matches!(
                        reason,
                        crate::failover_log::SkipReason::QuotaCooldown { .. }
                    )
                })
                .map(|(entry, _)| {
                    (
                        entry.name.as_str(),
                        entry.account_ref.as_deref(),
                        entry.priority,
                    )
                })
                .collect();
            let bypass_providers: Vec<_> = bypassed
                .providers
                .iter()
                .filter(|entry| {
                    !quota_cooldown_identities.contains(&(
                        entry.name.as_str(),
                        entry.account_ref.as_deref(),
                        entry.priority,
                    ))
                })
                .cloned()
                .collect();
            // The bypass re-resolves outside the handler's request-time
            // capability filter: apply the same tools/document skip here so a
            // bypass-restored binding cannot be sent a request it declared it
            // cannot serve.
            let capability_filter = crate::request_analysis::filter_bindings_for_request(
                config,
                bypass_providers,
                &bypassed.capability_snapshots,
                protocol,
                request_body,
            );
            if !capability_filter.fallback.is_empty() {
                tracing::warn!(
                    route = %route_canonical.unwrap_or(model),
                    capabilities = ?capability_filter.fallback,
                    "every bypass binding explicitly lacks a capability this request needs; trying them all instead of failing the request"
                );
            }
            let bypass_providers = capability_filter.providers;
            // The bypass also re-resolves outside the handler's request-time
            // strict structured-output filter: a strict request must never be
            // handed to a bypass-restored binding that cannot guarantee it.
            let strict_filter = crate::request_analysis::filter_bindings_for_strict_output(
                protocol,
                bypass_providers,
                request_body,
            );
            if let Some(field) = strict_filter.unsatisfied {
                crate::handlers::record_exclusion_skips(
                    state,
                    route_canonical.unwrap_or(model),
                    excluded_bindings,
                    (1, crate::failover_log::FollowedBy::NoAttempt),
                );
                return PlanResolution::Early(crate::handlers::strict_output_unsatisfied_response(
                    protocol, field,
                ));
            }
            let bypass_providers = strict_filter.providers;
            let Some(mut bypass_plan) =
                crate::request_analysis::resolve_image_routing_plan_with_discovery(
                    config,
                    &bypass_providers,
                    &bypassed.capability_snapshots,
                    protocol,
                    request_body,
                )
            else {
                // A schedule can change between primary and bypass resolution.
                // Explain only the bypass snapshot's actual image exclusions;
                // the existing unsupported-request response stays unchanged.
                if crate::request_analysis::time_excluded_covers_image_capable_with_discovery(
                    config,
                    &bypassed.time_excluded_entries,
                    &bypassed.capability_snapshots,
                ) {
                    let excluded = crate::handlers::classify_excluded_bindings(
                        state,
                        bypassed.time_excluded_entries,
                        bypassed.cooldown_excluded,
                    );
                    crate::handlers::record_exclusion_skips(
                        state,
                        route_canonical.unwrap_or(model),
                        &excluded,
                        (1, crate::failover_log::FollowedBy::NoAttempt),
                    );
                }
                return PlanResolution::Early(legacy_no_provider_400(state, model, protocol));
            };
            // Atomic check+consume (one write lock, dropped before awaits).
            let route_key = route_canonical.unwrap_or(model);
            let window = config
                .upstream_timeouts
                .provider_health_cooldown_secs
                .max(1);
            if let Some(bypass_engagement) =
                state
                    .bypass_ledger
                    .try_engage(route_key, std::time::Instant::now(), window)
            {
                tracing::info!(
                    route = %model,
                    "[image-routing:bypass] retrying health-cooldown-starved image candidates"
                );
                apply_thinking_preference(state, config, request_body, &mut bypass_plan);
                PlanResolution::Plan {
                    plan: bypass_plan,
                    bypass_engaged: true,
                    bypass_engagement: Some(bypass_engagement),
                    // The bypass resolution's own time exclusions govern the
                    // executed chain: a schedule boundary crossing between
                    // the primary and bypass resolutions (sub-second window)
                    // must not leave a stale time_window skip row behind.
                    bypassed_time_excluded: bypassed.time_excluded_entries.clone(),
                }
            } else {
                state
                    .total_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let throttled = crate::response::image_route_throttled_message(model);
                let mut es = state.error_store.lock().unwrap_or_else(|e| e.into_inner());
                crate::error_capture::push_with_request_stack(
                    &mut es,
                    ErrorReport::new(
                        ErrorCategory::UpstreamError,
                        ErrorSeverity::Warning,
                        throttled.clone(),
                        String::new(),
                    )
                    .with_fingerprint("image_admission:bypass_rate_limited")
                    .with_metadata(serde_json::json!({
                        "classification": "bypass_rate_limited",
                        "model": model,
                        "terminal": false,
                    })),
                );
                drop(es);
                PlanResolution::Early(upstream_failure_response(
                    throttled,
                    config.upstream_timeouts.provider_health_cooldown_secs,
                    protocol,
                ))
            }
        }
    }
}

pub(crate) fn refund_zero_dispatch_bypass(
    state: &AppState,
    engagement: Option<&crate::route::ImageBypassEngagement>,
    upstream_dispatched: &std::sync::atomic::AtomicBool,
) {
    if !upstream_dispatched.load(std::sync::atomic::Ordering::Relaxed)
        && let Some(engagement) = engagement
    {
        state.bypass_ledger.refund(engagement);
    }
}

fn legacy_no_provider_400(state: &AppState, model: &str, protocol: WireProtocol) -> Response {
    let message = format!("No provider for model {model} supports image input");
    record_image_validation_warning(state, model, &message);
    super::request_errors::invalid_request_response(protocol, &message)
}

/// Build + record + respond for the NoCapableAvailable outcome.
/// Returns the client-facing `Response`.
pub(crate) fn no_capable_available_response(
    state: &AppState,
    model: &str,
    attempts: &[crate::image_routing::ImageAttempt],
    stage_marker: &str,
    bypass_engaged: bool,
    cooldown_secs: u64,
    protocol: WireProtocol,
) -> Response {
    let rendered = crate::response::image_route_exhausted_message(
        model,
        stage_marker,
        attempts,
        bypass_engaged,
    );
    if attempts.is_empty() {
        return legacy_no_provider_400(state, model, protocol);
    }
    record_all_provider_failure(state, model, &rendered);
    upstream_failure_response(rendered, cooldown_secs, protocol)
}

/// Build + record + respond for the AllProvidersFailed outcome.
///
/// `retry_after_secs` is the FINAL terminal value computed by the handler
/// via `crate::retry::terminal_retry_after_secs` (cooldown floor, upstream
/// `Retry-After` clamped by the cap when honoring is enabled).
#[allow(clippy::too_many_arguments)]
pub(crate) fn all_providers_failed_response(
    state: &AppState,
    model: &str,
    error: &str,
    attempts: &[crate::image_routing::ImageAttempt],
    stage_marker: Option<&str>,
    retry_after_secs: u64,
    protocol: WireProtocol,
    failure: Option<&crate::forward::UpstreamFailure>,
) -> Response {
    let rendered = crate::response::image_route_all_failed_message(stage_marker, error, attempts);
    record_all_provider_failure(state, model, &rendered);
    // A missing model: when the bindings ran out on a 404, the client gets a
    // 404 — never a 502 or a 503 "overloaded" (Worker/Gemini-Live #4006;
    // review #4024). The body follows the security reviewer's rule (#4994,
    // #5084): the upstream's own body raw when the last binding speaks the
    // client's wire, and on any other wire the upstream's message inside the
    // client's own error envelope, capped and redacted.
    // Only when every attempt ended in a missing-model 404 (#4006 rule 3): a
    // route whose first binding was overloaded and whose last model is gone
    // keeps the retryable answer, not a "model not found".
    if let Some(failure) = failure
        && failure.status == 404
        && !attempts.is_empty()
        && attempts.iter().all(|attempt| attempt.status == 404)
        && let Some(body) = failure.upstream_body.as_ref()
    {
        if same_wire(protocol, failure.upstream_format.clone()) {
            return (
                axum::http::StatusCode::NOT_FOUND,
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                body.clone(),
            )
                .into_response();
        }
        let message = missing_model_message(body);
        return (
            axum::http::StatusCode::NOT_FOUND,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            crate::response::wire_error_body(
                &message,
                "invalid_request_error",
                "model_not_found",
                "invalid_request_error",
                protocol,
            ),
        )
            .into_response();
    }
    if let Some(response) = client_login_rate_limit_response(attempts, protocol, failure) {
        return response;
    }
    upstream_failure_response(rendered, retry_after_secs, protocol)
}

/// U7: when every attempt ended in a 429 on the client's own Claude.ai login,
/// that is the client's usage limit. Anthropic's own answer (status, body,
/// reset time and `anthropic-ratelimit-*` headers) reaches the client
/// unchanged on its own wire, as a same-wire success would, so Claude Code
/// shows its usage-limit message instead of a synthetic 503 "overloaded". A
/// route whose last attempt failed any other way keeps the retryable 503.
fn client_login_rate_limit_response(
    attempts: &[crate::image_routing::ImageAttempt],
    protocol: WireProtocol,
    failure: Option<&crate::forward::UpstreamFailure>,
) -> Option<Response> {
    let failure = failure?;
    if failure.status != 429
        || attempts.is_empty()
        || !attempts.iter().all(|attempt| attempt.status == 429)
        || !same_wire(protocol, failure.upstream_format.clone())
    {
        return None;
    }
    let (body, headers) = (
        failure.upstream_body.as_ref()?,
        failure.upstream_headers.as_ref()?,
    );
    let mut response = Response::builder()
        .status(axum::http::StatusCode::TOO_MANY_REQUESTS)
        .body(axum::body::Body::from(body.clone()))
        .ok()?;
    crate::forward::copy_safe_upstream_response_headers(headers, response.headers_mut(), true);
    Some(response)
}

/// Whether an upstream on `format` speaks the client's `protocol` wire, so its
/// 404 body can be passed through unchanged.
fn same_wire(protocol: WireProtocol, format: Option<mw_core::types::ProviderFormat>) -> bool {
    use mw_core::types::ProviderFormat;
    match (protocol, format) {
        (WireProtocol::Messages, Some(ProviderFormat::Anthropic)) => true,
        (WireProtocol::ChatCompletions, Some(ProviderFormat::OpenAI | ProviderFormat::Ollama)) => {
            true
        }
        (WireProtocol::Responses, Some(ProviderFormat::OpenAIResponses)) => true,
        // An unknown or foreign wire is never assumed to be the client's.
        _ => false,
    }
}

/// The message a cross-wire 404 carries into the client's envelope: the
/// upstream's `error.message` (or `message`), else the body text — redacted of
/// credential-shaped content and capped, so a foreign error body cannot leak a
/// secret or a wall of text through another wire (review #4994/#5084).
pub(crate) fn missing_model_message(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let message = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .pointer("/error/message")
                .and_then(Value::as_str)
                .or_else(|| value.get("message").and_then(Value::as_str))
                .map(str::to_owned)
        })
        .unwrap_or_else(|| text.trim().to_owned());
    // Redact first, cap second: a credential is replaced whole, never cut.
    let redacted = mw_core::redaction::redact_text(&message);
    cap_message(redacted)
}

/// An error message capped to about 2 KB on a character boundary.
fn cap_message(message: String) -> String {
    const MAX_MESSAGE_BYTES: usize = 2_048;
    if message.len() <= MAX_MESSAGE_BYTES {
        return message;
    }
    let mut end = MAX_MESSAGE_BYTES;
    while end > 0 && !message.is_char_boundary(end) {
        end -= 1;
    }
    let mut capped = message[..end].to_owned();
    capped.push('…');
    capped
}

/// Moved verbatim from the three handler files (byte-identical copies).
pub(crate) fn record_all_provider_failure(state: &AppState, model: &str, error: &str) {
    let mut es = state.error_store.lock().unwrap_or_else(|e| e.into_inner());
    crate::error_capture::push_with_request_stack(
        &mut es,
        ErrorReport::new(
            ErrorCategory::UpstreamError,
            ErrorSeverity::Error,
            format!("All providers failed for model {model}: {error}"),
            String::new(),
        )
        .with_fingerprint(format!("upstream_terminal:all_providers_failed:{model}"))
        .with_metadata(serde_json::json!({
            "model": model,
            "classification": "all_providers_failed",
            "terminal": true,
        })),
    );
}

pub(crate) fn record_no_available_provider_failure(state: &AppState, model: &str) {
    let mut store = state.error_store.lock().unwrap_or_else(|e| e.into_inner());
    crate::error_capture::push_with_request_stack(
        &mut store,
        ErrorReport::new(
            ErrorCategory::UpstreamError,
            ErrorSeverity::Error,
            format!("No available providers for model: {model}"),
            String::new(),
        )
        .with_fingerprint(format!("upstream_terminal:no_available_providers:{model}"))
        .with_metadata(serde_json::json!({
            "model": model,
            "classification": "no_available_providers",
            "terminal": true,
        })),
    );
}

fn record_image_validation_warning(state: &AppState, model: &str, message: &str) {
    let mut store = state.error_store.lock().unwrap_or_else(|e| e.into_inner());
    crate::error_capture::push_with_request_stack(
        &mut store,
        ErrorReport::new(
            ErrorCategory::UpstreamError,
            ErrorSeverity::Warning,
            format!("Image request has no capable provider for model {model}: {message}"),
            String::new(),
        )
        .with_fingerprint(format!("request_validation:image_unsupported:{model}"))
        .with_metadata(serde_json::json!({
            "model": model,
            "classification": "unsupported_image_input",
            "terminal": false,
        })),
    );
}
