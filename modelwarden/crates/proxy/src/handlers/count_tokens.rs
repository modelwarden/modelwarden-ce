//! `POST /v1/messages/count_tokens` proxies Anthropic's token-count request
//! through the route's sole admitted binding when it uses Anthropic format.
//!
//! Clients submit prompt fields such as `model`, `messages`, `system`, `tools`
//! and `thinking`. Completion-only controls are removed before forwarding;
//! the upstream counter answers with its input-token estimate.
//!
//! Request DLP runs before the upstream send, as on Messages. A blocked
//! prompt makes no count request. Count audit metadata names `count_tokens`
//! so the operation is distinguishable from a model-generation request.
//!
//! Scalar route resolution and time-window rules must admit the configured
//! binding, and it must use Anthropic format. No match, an unavailable or
//! schedule-excluded binding, or another format produces a client 400 response without
//! a count send. Ordinary tool/document capability support remains advisory.
//!
//! Dispatch makes at most one counting request, with no key rotation or
//! retry pass. A bounded readable response keeps the upstream status/body;
//! transport, timeout and response-read failures use the count 502 envelope.
//! Counting runs no generated-response pipeline and applies no request-rate
//! bucket. Its prompt excludes the output-leakage verification token,
//! tool-definition preamble and DLP notice added by the generation path.

use std::time::Duration;

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use mw_core::types::{ProviderEntry, ProviderFormat};
use serde_json::{Value, json};

use crate::auth::{extract_model, validate_anthropic_api_key};
use crate::protocol_bridge::WireProtocol;
use crate::response::session_scope_from_headers;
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
        // Match the current client key to the running config snapshot. The
        // read barrier is enough here; counting never waits for the writer.
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        if !validate_anthropic_api_key(&headers, &config, &client_key) {
            return (StatusCode::UNAUTHORIZED, "Invalid API key").into_response();
        }
        (
            config.clone(),
            state.component_logger.logging_state().snapshot(),
        )
    };

    let Some(model) = extract_model(&body) else {
        return super::request_errors::invalid_request_response(
            WireProtocol::Messages,
            "Missing or invalid model field",
        );
    };
    let mut request_body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);

    let session_scope = session_scope_from_headers(&headers, &model, &request_body);
    let session_id = session_scope.session_id.clone();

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

    let invalid_binding = |route: &str| {
        super::request_errors::invalid_request_response(
            WireProtocol::Messages,
            &format!(
                "token counting needs the binding serving route '{route}' now to be an Anthropic binding"
            ),
        )
    };
    let binding = match crate::route::resolve_single_route(&state, &model).await {
        crate::route::SingleRouteResolution::NoMatch => {
            return super::request_errors::no_route_response(WireProtocol::Messages);
        }
        crate::route::SingleRouteResolution::MatchedUnavailable { facts, .. }
        | crate::route::SingleRouteResolution::ScheduleExcluded { facts, .. } => {
            return invalid_binding(facts.identity.canonical.as_deref().unwrap_or(&model));
        }
        crate::route::SingleRouteResolution::Admitted(binding) => binding,
    };
    let route = binding
        .facts()
        .identity
        .canonical
        .clone()
        .unwrap_or_else(|| model.clone());
    let entry = binding.entry();
    // Ordinary tools/document support is advisory for this sole admitted binding.
    // Counting remains Anthropic-only and never selects a different binding.
    if entry.format != ProviderFormat::Anthropic {
        return invalid_binding(&route);
    }

    let payload = count_tokens_payload(request_body, entry, &model);
    Box::pin(forward_count_tokens(
        &state, &config, &headers, entry, &route, payload,
    ))
    .await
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

/// The upstream call and the reply, as it arrived.
async fn forward_count_tokens(
    state: &AppState,
    config: &mw_core::config::ModelWardenConfig,
    headers: &HeaderMap,
    entry: &ProviderEntry,
    route: &str,
    payload: Vec<u8>,
) -> Response {
    let url = crate::forward::endpoint_url(&entry.endpoint, COUNT_TOKENS_PATH);
    let mut request = state.http_client.post(&url);
    // The client's headers, as Messages forwards them: `anthropic-beta` goes
    // upstream, the client's own credentials never do. The body is JSON, so
    // the content type is ours.
    let managed = crate::forward::provider_managed_headers(entry);
    for (name, value) in headers.iter() {
        if name == header::CONTENT_TYPE {
            continue;
        }
        if crate::forward::forwards_client_header(name, &managed) {
            request = request.header(name, value);
        }
    }
    request = request.header(header::CONTENT_TYPE, "application/json");
    request = request.header(header::ACCEPT_ENCODING, "identity");
    let timeouts = &config.upstream_timeouts;
    // The binding's credential, resolved exactly as a forwarded Messages
    // request resolves it: no auth header at all for `auth_style: none` or an
    // empty key, and a refusal (never a call) for a credential the binding
    // cannot use.
    let auth_material =
        match crate::forward::resolve_provider_auth(&state.http_client, entry, timeouts).await {
            Ok(material) => material,
            Err(message) => {
                tracing::warn!(
                    binding = %entry.name,
                    error = %message,
                    "count_tokens authentication refused"
                );
                state.component_logger.log_event(
                    "proxy.count_tokens",
                    &json!({
                        "binding": entry.name,
                        "route": route,
                        "status": 502
                    }),
                );
                return upstream_failure(&message);
            }
        };
    if let Some(material) = auth_material {
        request = crate::forward::apply_provider_auth(
            request,
            &entry.format,
            entry.auth_style.as_ref(),
            material,
        );
    }
    request = crate::forward::apply_format_headers(request, &entry.format);

    let request = request.body(payload);
    // The upstream timeout's request value covers the headers and the body.
    // The reply is read in chunks and bounded: a token count is a few bytes,
    // so a reply larger than the cap is refused instead of being buffered.
    let outcome = tokio::time::timeout(
        Duration::from_secs(timeouts.response_header_timeout_secs),
        async {
            let mut response = request.send().await.map_err(ReplyFailure::Transport)?;
            let status = response.status().as_u16();
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(ReplyFailure::Transport)? {
                if body.len().saturating_add(chunk.len()) > MAX_REPLY_BYTES {
                    return Err(ReplyFailure::TooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok((status, Bytes::from(body)))
        },
    )
    .await;

    let (status, body) = match outcome {
        Ok(Ok(pair)) => pair,
        Ok(Err(ReplyFailure::TooLarge)) => {
            tracing::warn!(binding = %entry.name, "count_tokens upstream reply too large");
            state.component_logger.log_event(
                "proxy.count_tokens",
                &json!({
                    "binding": entry.name,
                    "route": route,
                    "status": 502
                }),
            );
            return upstream_failure("upstream reply too large for a token count");
        }
        Ok(Err(ReplyFailure::Transport(error))) => {
            // Never echo where the upstream lives: the same sanitiser as every
            // forwarded request drops the URL and the endpoint's host
            // from the error and its causes, for the client and the log alike.
            let error = crate::forward::reqwest_error_chain(error);
            tracing::warn!(error = %error, binding = %entry.name, "count_tokens upstream failed");
            state.component_logger.log_event(
                "proxy.count_tokens",
                &json!({
                    "binding": entry.name,
                    "route": route,
                    "status": 502
                }),
            );
            return upstream_failure(&format!("upstream request failed: {error}"));
        }
        Err(_) => {
            tracing::warn!(binding = %entry.name, "count_tokens upstream timed out");
            state.component_logger.log_event(
                "proxy.count_tokens",
                &json!({
                    "binding": entry.name,
                    "route": route,
                    "status": 502
                }),
            );
            return upstream_failure("upstream request timed out");
        }
    };

    state.component_logger.log_event(
        "proxy.count_tokens",
        &json!({
            "binding": entry.name,
            "route": route,
            "status": status
        }),
    );

    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
        [(header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response()
}

/// The largest upstream reply read for a token count. Anthropic answers
/// `{"input_tokens": N}`; an error body is a few hundred bytes.
const MAX_REPLY_BYTES: usize = 1024 * 1024;

/// Why the upstream's reply could not be read.
enum ReplyFailure {
    Transport(reqwest::Error),
    TooLarge,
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
