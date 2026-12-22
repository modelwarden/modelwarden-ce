//! `POST /v1/messages/count_tokens`: Anthropic's token-count endpoint,
//! proxied to the route's first Anthropic binding (owner Worker/Routing
//! #3688/#3692: "make anthropic work").
//!
//! Claude Code with an API key, and other Anthropic SDK clients, call it to
//! count a prompt's tokens. Anthropic's endpoint takes the same body as
//! `/v1/messages` (`model`, `messages`, `system`, `tools`, `thinking`, …)
//! without `max_tokens`, and answers `{"input_tokens": N}`.
//!
//! **Request DLP runs as on Messages** (Reviewer/review #4673/#4677): the prompt a
//! count sends upstream is the prompt the request would send, so a secret
//! Messages blocks is blocked here before any upstream call, and a redacting
//! policy counts the redacted body. Its audit row says `endpoint:
//! count_tokens`, so it is not taken for a model call.
//!
//! **Only the binding that would serve the request now counts** (review #4673):
//! the route's normal resolution (health cooldowns and time windows) and the
//! request's capability filter (tools, documents), as on Messages, must put an
//! Anthropic binding first. A route whose first binding is another
//! provider answers a 400 instead of sending the prompt to a fallback the
//! route would not use for it; the client then estimates on its own.
//!
//! Counting generates nothing, so the response pipeline does not run, and
//! there is no retry and no failover to the next binding: the upstream's
//! status and body are passed through as they arrived. Request rate limiting
//! mirrors `/v1/messages` (`BucketKind::Request`).
//! The count leaves out what the proxy adds on the real path (the
//! output-leakage verification token when it is on, the tool-definition
//! preamble and a DLP notice), so it can be a few dozen tokens under the
//! request's real input.

use std::time::Duration;

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use mw_core::rate_limit::BucketKind;
use mw_core::types::{ProviderEntry, ProviderFormat};
use serde_json::{Value, json};

use crate::auth::{extract_model_from_value, validate_model_client_key};
use crate::protocol_bridge::WireProtocol;
use crate::response::{rate_limit_response, session_scope_from_headers};
use crate::server::AppState;

/// The upstream path Anthropic's token counter answers on.
const COUNT_TOKENS_PATH: &str = "/v1/messages/count_tokens";

/// The fields Anthropic's `count_tokens` rejects. Everything else the client
/// sends (`messages`, `system`, `tools`, `tool_choice`, `thinking`,
/// `mcp_servers`) is kept: the counter counts them.
const REJECTED_FIELDS: &[&str] = &[
    "max_tokens",
    "stream",
    "metadata",
    "temperature",
    "stop_sequences",
    "top_p",
    "top_k",
    "service_tier",
    "container",
];

/// `POST /v1/messages/count_tokens`.
pub async fn handle_count_tokens(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if state.kill_switch.is_active().await {
        return crate::response::kill_switch_response(WireProtocol::Messages);
    }

    let (config, logging) = {
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        if !validate_model_client_key(&headers, &config, &client_key) {
            return (StatusCode::UNAUTHORIZED, "Invalid API key").into_response();
        }
        (
            crate::free_config::effective_config(&config),
            state.component_logger.logging_state().snapshot(),
        )
    };

    let mut request_body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if let Err(msg) = crate::response::validate_session_header_strict(&headers) {
        return super::request_errors::invalid_request_response(WireProtocol::Messages, msg);
    }
    if let Err(msg) = crate::response::validate_request_body_session_ids(&request_body) {
        return super::request_errors::invalid_request_response(WireProtocol::Messages, msg);
    }
    let Some(model) = extract_model_from_value(&request_body) else {
        return super::request_errors::invalid_request_response(
            WireProtocol::Messages,
            "Missing or invalid model field",
        );
    };

    let session_scope = session_scope_from_headers(&headers, &model, &request_body);
    let session_id = session_scope.session_id.clone();

    let rate_limits = config.rate_limit.limits_for_tier("free");
    let rate_limit_key = crate::response::rate_limit_bucket_key(&headers, None);
    let rate_limit_decision =
        state
            .rate_limiter
            .check(&rate_limit_key, BucketKind::Request, rate_limits);
    if !rate_limit_decision.allowed {
        state.extension_runner.try_enqueue_session_health(
            crate::extensions::context::SessionHealthEvent {
                kind: crate::extensions::context::SessionHealthKind::RateLimited,
                session_id: session_id.clone(),
                harness: session_scope
                    .client_identity
                    .as_deref()
                    .map(|id| id.client.clone()),
                client_context: crate::extensions::context::client_context_from_headers(&headers),
                provider: None,
                model: Some(model.clone()),
                detail: Some("request_rate_limit".into()),
                approval_wait_ms: None,
                timestamp: chrono::Utc::now().to_rfc3339(),
            },
        );
        return rate_limit_response(rate_limit_decision, WireProtocol::Messages);
    }

    // Request-side DLP, exactly as on Messages, before anything leaves: a
    // block fails closed with no upstream call, a redaction is what gets
    // counted.
    if config.enabled && config.dlp.enabled {
        match crate::dlp_inspect::dlp_gate(
            &state,
            &config,
            &logging,
            &mut request_body,
            crate::dlp_inspect::DlpRowContext {
                wire: WireProtocol::Messages,
                session_id: &session_id,
                model: &model,
                client_identity: session_scope.client_identity.as_deref(),
                count_only: true,
            },
        )
        .await
        {
            crate::dlp_inspect::DlpGate::Blocked(response) => return response,
            crate::dlp_inspect::DlpGate::Pass { .. } => {}
        }
    }

    // The route's normal resolution (health cooldowns and time windows): its
    // first binding is the one a request would go to now.
    let Some(resolution) =
        crate::route::resolve_route_cached_with_canonical_and_exclusions(&state, &model).await
    else {
        return super::request_errors::no_route_response(WireProtocol::Messages);
    };
    let route = resolution
        .canonical
        .clone()
        .unwrap_or_else(|| model.clone());
    if resolution.all_bindings_disabled {
        return crate::response::all_bindings_disabled_response(&route, WireProtocol::Messages);
    }
    // The capability filter Messages runs before its first binding (Reviewer
    // #4780): a binding that explicitly cannot take this request's tools or
    // documents is skipped, so the count goes where the request would.
    let providers = crate::request_analysis::filter_bindings_for_request(
        &config,
        resolution.providers,
        &resolution.capability_snapshots,
        WireProtocol::Messages,
        Some(&request_body),
    )
    .providers;

    // Only that binding counts, and only when it is Anthropic: the prompt never
    // goes to a fallback provider the route would not send it to now.
    let Some(entry) = providers
        .first()
        .filter(|entry| entry.format == ProviderFormat::Anthropic)
    else {
        return super::request_errors::invalid_request_response(
            WireProtocol::Messages,
            &format!(
                "token counting needs the binding serving route '{route}' now to be an Anthropic binding"
            ),
        );
    };

    let payload = count_tokens_payload(request_body, entry, &model);
    forward_count_tokens(&state, &config, &headers, entry, &route, payload).await
}

/// The upstream body: the client's (after DLP), without the fields
/// `count_tokens` rejects, with `model` replaced by the upstream model (as
/// Messages does).
fn count_tokens_payload(mut payload: Value, entry: &ProviderEntry, model: &str) -> Vec<u8> {
    if let Some(object) = payload.as_object_mut() {
        for field in REJECTED_FIELDS {
            object.remove(*field);
        }
        object.insert(
            "model".to_owned(),
            Value::String(crate::forward::upstream_request_model(entry, model).to_owned()),
        );
    }
    serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec())
}

/// The upstream call and the reply, as it arrived (with live pool-key selection
/// and in-place key rotation on key-shaped failures).
async fn forward_count_tokens(
    state: &AppState,
    config: &mw_core::config::ModelWardenConfig,
    headers: &HeaderMap,
    entry: &ProviderEntry,
    route: &str,
    payload: Vec<u8>,
) -> Response {
    let url = crate::forward::endpoint_url(&entry.endpoint, COUNT_TOKENS_PATH);
    let timeouts = &config.upstream_timeouts;
    let client_spec =
        mw_core::egress::ClientSpec::new(mw_core::egress::TrustZone::OperatorEndpoint)
            .with_connect_timeout(Duration::from_secs(timeouts.connect_timeout_secs))
            .with_pool_max_idle_per_host(32)
            .with_post_quantum(entry.post_quantum_key_exchange);
    let (_, http_client) =
        match mw_core::egress::global_client_factory().client_for_url(&url, client_spec) {
            Ok(pair) => pair,
            Err(reason) => {
                return upstream_failure(&format!("upstream endpoint refused: {reason}"));
            }
        };
    let retry_policy = crate::retry::RetryPolicy::from_config(&config.upstream_retry);
    let pool: Vec<String> = if entry.api_keys.is_empty() {
        vec![entry.api_key.clone()]
    } else {
        entry.api_keys.clone()
    };
    let key_scope = crate::key_rotation::scope_key(&entry.endpoint, &entry.name);
    let start_now = std::time::Instant::now();
    let mut key_index = state.key_cooldowns.next_live_key_index(
        &key_scope,
        entry.account_ref.as_deref(),
        &pool,
        0,
        start_now,
    );
    if key_index >= pool.len() {
        state.component_logger.log_event(
            "proxy.count_tokens",
            &json!({
                "binding": entry.name,
                "route": route,
                "status": 503,
                "reason": "all_keys_cooling"
            }),
        );
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "application/json")],
            crate::response::wire_error_body(
                "all provider API keys are temporarily cooling down",
                "rate_limit_error",
                "provider_key_cooling",
                "overloaded_error",
                WireProtocol::Messages,
            ),
        )
            .into_response();
    }

    loop {
        let mut keyed = entry.clone();
        keyed.api_key = pool[key_index].clone();
        let request = http_client.post(&url);
        // The binding's credential, resolved exactly as a forwarded Messages
        // request resolves it: no auth header at all for `auth_style: none` or an
        // empty key, the client's own Claude.ai login for `claude_client_login`,
        // and a refusal (never a call) for a credential the binding cannot use.
        let auth_material = match crate::forward::resolve_provider_auth(
            &http_client,
            &keyed,
            timeouts,
            Some(headers),
        )
        .await
        {
            Ok(material) => material,
            Err(message) => {
                tracing::warn!(
                    binding = %keyed.name,
                    error = %message,
                    "count_tokens authentication refused"
                );
                state.component_logger.log_event(
                    "proxy.count_tokens",
                    &json!({
                        "binding": keyed.name,
                        "route": route,
                        "status": 502
                    }),
                );
                return upstream_failure(&message);
            }
        };
        // The client's headers, as Messages forwards them: `anthropic-beta` goes
        // upstream, the client's own credentials never do (a client-login binding
        // sends only the client's Claude.ai Authorization). The body is JSON, so
        // the content type is ours.
        let mut request = crate::forward::apply_client_headers_and_auth(
            request,
            &keyed,
            headers,
            auth_material,
            &[header::CONTENT_TYPE],
        );
        request = request.header(header::CONTENT_TYPE, "application/json");
        request = request.header(header::ACCEPT_ENCODING, "identity");
        request = crate::forward::apply_format_headers(request, &keyed.format);

        let request = match request.body(payload.clone()).build() {
            Ok(request) => request,
            Err(error) => {
                return upstream_failure(&format!(
                    "request build failed: {}",
                    crate::forward::reqwest_error_chain(error)
                ));
            }
        };
        if let Err(message) = crate::forward::claude_subscription_backstop(&keyed, &request) {
            tracing::warn!(
                binding = %keyed.name,
                error = %message,
                "count_tokens authentication refused"
            );
            return upstream_failure(&message);
        }
        let carries_credential = crate::forward::carries_claude_credential(&request);
        // The upstream timeout's request value covers the headers and the body.
        // The reply is read in chunks and bounded: a token count is a few bytes,
        // so a reply larger than the cap is refused instead of being buffered.
        let outcome = tokio::time::timeout(
            Duration::from_secs(timeouts.response_header_timeout_secs),
            async {
                let mut response = crate::forward::execute_upstream(
                    &http_client,
                    request,
                    timeouts.connect_timeout_secs,
                    keyed.post_quantum_key_exchange,
                )
                .await
                .map_err(|err| match err {
                    crate::forward::UpstreamExecuteError::Reqwest(e) => ReplyFailure::Transport(e),
                    crate::forward::UpstreamExecuteError::Disallowed => ReplyFailure::Disallowed,
                })?;
                let status = response.status().as_u16();
                let mut resp_headers = response.headers().clone();
                // Fast-reject unsupported Content-Encoding (`br`, `zstd`, stacked)
                // before buffering any body bytes.
                crate::forward::validate_buffered_content_encoding(&resp_headers)
                    .map_err(ReplyFailure::InvalidEncoding)?;
                let mut body = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(ReplyFailure::Transport)? {
                    if body.len().saturating_add(chunk.len()) > MAX_REPLY_BYTES {
                        return Err(ReplyFailure::TooLarge);
                    }
                    body.extend_from_slice(&chunk);
                }
                let decoded = crate::forward::decode_buffered_content_encoding_with_limit(
                    &mut resp_headers,
                    body,
                    MAX_REPLY_BYTES,
                )
                .map_err(ReplyFailure::InvalidEncoding)?;
                Ok((status, resp_headers, Bytes::from(decoded)))
            },
        )
        .await;

        let (status, resp_headers, body) = match outcome {
            Ok(Ok(tuple)) => tuple,
            Ok(Err(ReplyFailure::TooLarge)) => {
                tracing::warn!(binding = %keyed.name, "count_tokens upstream reply too large");
                state.component_logger.log_event(
                    "proxy.count_tokens",
                    &json!({
                        "binding": keyed.name,
                        "route": route,
                        "status": 502
                    }),
                );
                return upstream_failure("upstream reply too large for a token count");
            }
            Ok(Err(ReplyFailure::InvalidEncoding(error))) => {
                tracing::warn!(error = %error, binding = %keyed.name, "count_tokens upstream Content-Encoding refused");
                state.component_logger.log_event(
                    "proxy.count_tokens",
                    &json!({
                        "binding": keyed.name,
                        "route": route,
                        "status": 502
                    }),
                );
                return upstream_failure(&error);
            }
            Ok(Err(ReplyFailure::Disallowed)) => {
                tracing::warn!(binding = %keyed.name, "count_tokens upstream disallowed by egress policy");
                state.component_logger.log_event(
                    "proxy.count_tokens",
                    &json!({
                        "binding": keyed.name,
                        "route": route,
                        "status": 502
                    }),
                );
                return upstream_failure("upstream endpoint disallowed by egress policy");
            }
            Ok(Err(ReplyFailure::Transport(error))) => {
                // Never echo where the upstream lives: the same sanitiser as every
                // forwarded request (I052) drops the URL and the endpoint's host
                // from the error and its causes, for the client and the log alike.
                let error = crate::forward::reqwest_error_chain(error);
                tracing::warn!(error = %error, binding = %keyed.name, "count_tokens upstream failed");
                state.component_logger.log_event(
                    "proxy.count_tokens",
                    &json!({
                        "binding": keyed.name,
                        "route": route,
                        "status": 502
                    }),
                );
                return upstream_failure(&format!("upstream request failed: {error}"));
            }
            Err(_) => {
                tracing::warn!(binding = %keyed.name, "count_tokens upstream timed out");
                state.component_logger.log_event(
                    "proxy.count_tokens",
                    &json!({
                        "binding": keyed.name,
                        "route": route,
                        "status": 502
                    }),
                );
                return upstream_failure("upstream request timed out");
            }
        };
        if (300..400).contains(&status) {
            tracing::warn!(binding = %keyed.name, status, "count_tokens upstream redirect refused");
            state.component_logger.log_event(
                "proxy.count_tokens",
                &json!({
                    "binding": keyed.name,
                    "route": route,
                    "status": 502
                }),
            );
            let reason = if carries_credential {
                crate::forward::CREDENTIAL_REDIRECT_REFUSED
            } else {
                crate::forward::PROVIDER_REDIRECT_REFUSED
            };
            return upstream_failure(&format!(
                "provider '{}': {reason} (HTTP {status})",
                keyed.name
            ));
        }

        // Record cooldown on key-shaped rejections (401/402/403/429) even for
        // single-key pools, and rotate across untried sibling keys when available.
        if matches!(status, 401 | 402 | 403 | 429) {
            let now = std::time::Instant::now();
            let failure = crate::forward::UpstreamFailure {
                status,
                retry_after_secs: crate::forward::parse_retry_after_secs(&resp_headers),
                ..crate::forward::UpstreamFailure::from(format!("upstream returned {status}"))
            };
            crate::handlers::cool_failed_key(state, timeouts, &retry_policy, &keyed, &failure, now);
            if pool.len() > 1 {
                let next_key = state.key_cooldowns.next_live_key_index(
                    &key_scope,
                    entry.account_ref.as_deref(),
                    &pool,
                    key_index + 1,
                    now,
                );
                if next_key < pool.len() {
                    key_index = next_key;
                    continue;
                }
            }
        }

        state.component_logger.log_event(
            "proxy.count_tokens",
            &json!({
                "binding": keyed.name,
                "route": route,
                "status": status
            }),
        );

        if !(200..300).contains(&status) {
            let sanitized = sanitize_upstream_error_body(status, &body, &config.redact_keys);
            return (
                StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
                [(header::CONTENT_TYPE, "application/json")],
                sanitized,
            )
                .into_response();
        }

        return (
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
            [(header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response();
    }
}

/// Maximum excerpt length for non-2xx upstream error messages returned by
/// `count_tokens` (EC-2: never echo raw upstream HTML/stack bodies verbatim).
const MAX_UPSTREAM_ERROR_MESSAGE_CHARS: usize = 300;

/// Sanitize and truncate a non-2xx upstream error body into Anthropic's JSON
/// error envelope while redacting configured secret keys and stripping control
/// characters.
fn sanitize_upstream_error_body(status: u16, body: &[u8], redact_keys: &[String]) -> String {
    let raw_message = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .pointer("/error/message")
                .or_else(|| value.get("message"))
                .or_else(|| value.get("detail"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    let message = match raw_message {
        Some(msg) => {
            let redacted = mw_core::redaction::redact_text_with_keys(&msg, redact_keys);
            let cleaned: String = redacted
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(MAX_UPSTREAM_ERROR_MESSAGE_CHARS)
                .collect();
            let trimmed = cleaned.trim();
            if trimmed.is_empty() {
                format!("upstream returned HTTP {status}")
            } else {
                trimmed.to_owned()
            }
        }
        None => format!("upstream returned HTTP {status}"),
    };
    let error_type = match status {
        400 => "invalid_request_error",
        401 => "authentication_error",
        403 => "permission_error",
        404 => "not_found_error",
        429 => "rate_limit_error",
        _ => "api_error",
    };
    crate::response::wire_error_body(
        &message,
        error_type,
        "upstream_error",
        error_type,
        WireProtocol::Messages,
    )
}

/// The largest upstream reply read for a token count. Anthropic answers
/// `{"input_tokens": N}`; an error body is a few hundred bytes.
const MAX_REPLY_BYTES: usize = 1024 * 1024;

/// Why the upstream's reply could not be read.
enum ReplyFailure {
    Transport(reqwest::Error),
    Disallowed,
    TooLarge,
    InvalidEncoding(String),
}

/// A transport failure, in Anthropic's error shape.
fn upstream_failure(message: &str) -> Response {
    (
        StatusCode::BAD_GATEWAY,
        [(header::CONTENT_TYPE, "application/json")],
        crate::response::wire_error_body(
            message,
            "api_error",
            "upstream_error",
            "api_error",
            WireProtocol::Messages,
        ),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::config::ModelWardenConfig;

    #[tokio::test]
    async fn count_tokens_enforces_request_rate_limit() {
        let mut config = ModelWardenConfig::default_valid();
        config.api_key = "test-key".into();
        config.rate_limit.requests_per_minute = 1;
        let state = crate::server::test_state(config);

        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", "test-key".parse().unwrap());
        headers.insert("x-session-id", "rl-sess".parse().unwrap());
        let body = Bytes::from_static(
            br#"{"model":"claude-sonnet-4","messages":[{"role":"user","content":"hi"}]}"#,
        );

        let first = handle_count_tokens(State(state.clone()), headers.clone(), body.clone()).await;
        assert_ne!(first.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_ne!(first.status(), StatusCode::PAYMENT_REQUIRED);

        let second = handle_count_tokens(State(state), headers, body).await;
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn forward_count_tokens_refuses_when_all_keys_are_cooling() {
        let config = ModelWardenConfig::default_valid();
        let state = crate::server::test_state(config.clone());
        let mut entry = ProviderEntry {
            name: "anthropic-cool".into(),
            endpoint: "https://example.test".into(),
            model: "claude-sonnet-4".into(),
            api_key: "single-key".into(),
            format: ProviderFormat::Anthropic,
            ..Default::default()
        };
        entry.api_keys.clear();
        let scope = crate::key_rotation::scope_key(&entry.endpoint, &entry.name);
        state.key_cooldowns.record_key(
            &scope,
            entry.account_ref.as_deref(),
            &entry.api_key,
            std::time::Instant::now() + Duration::from_secs(60),
        );

        let response = forward_count_tokens(
            &state,
            &config,
            &HeaderMap::new(),
            &entry,
            "claude-sonnet-4",
            br#"{"model":"claude-sonnet-4","messages":[{"role":"user","content":"hi"}]}"#.to_vec(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn ec2_sanitize_upstream_error_body_redacts_and_truncates() {
        let keys = vec!["tenant_secret".to_string()];
        let html = sanitize_upstream_error_body(
            502,
            b"<html>stack trace sk-secret1234567890</html>",
            &keys,
        );
        assert!(html.contains("upstream returned HTTP 502"), "{html}");
        assert!(!html.contains("stack trace"), "{html}");

        let long_msg = format!(
            "bad input tenant_secret=super-secret-val {}",
            "x".repeat(600)
        );
        let raw_json = serde_json::json!({"error": {"message": long_msg}}).to_string();
        let sanitized = sanitize_upstream_error_body(400, raw_json.as_bytes(), &keys);
        assert!(!sanitized.contains("super-secret-val"), "{sanitized}");
        assert!(
            sanitized.len() < 500,
            "expected truncated error: {}",
            sanitized.len()
        );
    }
}
