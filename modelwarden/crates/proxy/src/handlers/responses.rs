use std::sync::atomic::Ordering;

use axum::{
    body::{Bytes, to_bytes},
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use futures::StreamExt;
use mw_core::observability::RoutedRequest;
use mw_core::rate_limit::BucketKind;
use mw_core::types::ProviderEntry;
use serde_json::Value;
use uuid::Uuid;

use crate::auth::{extract_model, validate_api_key};
use crate::protocol_bridge::{
    BridgeError, WireProtocol, forward_protocol_request_with_support, stream_requested,
    validate_request_images,
};
use crate::response::{
    ProviderResponseContext, current_unix_time, provider_response, rate_limit_response,
    session_denial_dropped_response, session_scope_from_headers, time_exclusion_response,
    upstream_failure_response,
};
use crate::server::AppState;

const MAX_WEBSOCKET_RESPONSE_BYTES: usize = 50 * 1024 * 1024;

/// Fixture-owned barrier after event collection, before any socket release.
#[cfg(any(test, feature = "test-helpers"))]
#[derive(Default)]
pub struct WebsocketReleaseBarrier {
    pub reached: tokio::sync::Notify,
    pub resume: tokio::sync::Notify,
}

pub async fn handle_responses_websocket(
    State(state): State<AppState>,
    headers: HeaderMap,
    #[cfg(any(test, feature = "test-helpers"))] release_barrier: Option<
        axum::Extension<std::sync::Arc<WebsocketReleaseBarrier>>,
    >,
    websocket: WebSocketUpgrade,
) -> Response {
    if state.kill_switch.is_active().await {
        return crate::response::kill_switch_response(WireProtocol::Responses);
    }
    let config = state.config.read().await;
    let client_key = state.client_key.snapshot();
    if !validate_api_key(&headers, &config, &client_key) {
        return (StatusCode::UNAUTHORIZED, "Invalid API key").into_response();
    }
    drop(config);

    websocket.on_upgrade(move |socket| {
        responses_websocket_loop(
            socket,
            state,
            headers,
            #[cfg(any(test, feature = "test-helpers"))]
            release_barrier.map(|extension| extension.0),
        )
    })
}

async fn responses_websocket_loop(
    mut socket: WebSocket,
    state: AppState,
    mut headers: HeaderMap,
    #[cfg(any(test, feature = "test-helpers"))] release_barrier: Option<
        std::sync::Arc<WebsocketReleaseBarrier>,
    >,
) {
    for name in [
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-protocol",
        "origin",
    ] {
        headers.remove(name);
    }
    // The HTTP body is constructed from a JSON WebSocket event, not from the
    // upgrade request. Describe those new bytes for upstream JSON parsers.
    headers.remove(axum::http::header::CONTENT_LENGTH);
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );

    while let Some(message) = socket.next().await {
        let message = match message {
            Ok(message) => message,
            Err(error) => {
                tracing::warn!(%error, "Responses WebSocket receive failed");
                break;
            }
        };
        match message {
            Message::Text(text) => {
                let request = match responses_request_from_websocket_event(text.as_str()) {
                    Ok(request) => request,
                    Err(message) => {
                        if send_websocket_error(
                            &mut socket,
                            "invalid_request_error",
                            &message,
                            None,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                let encoded = match serde_json::to_vec(&request) {
                    Ok(encoded) => encoded,
                    Err(error) => {
                        if send_websocket_error(
                            &mut socket,
                            "server_error",
                            &format!("failed to encode request: {error}"),
                            None,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                // Each response.create rechecks the client key against the current config.
                let response = responses_with_transport(
                    state.clone(),
                    headers.clone(),
                    Bytes::from(encoded),
                    ResponsesTransport::WebSocket,
                )
                .await;
                let status = response.status();
                let body = match to_bytes(response.into_body(), MAX_WEBSOCKET_RESPONSE_BYTES).await
                {
                    Ok(body) => body,
                    Err(error) => {
                        if send_websocket_error(
                            &mut socket,
                            "server_error",
                            &format!("failed to read proxied response: {error}"),
                            Some(status.as_u16()),
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                if !status.is_success() {
                    // Policy errors (request-side DLP block, code-bearing
                    // wire-error bodies) surface their own error type + the
                    // original status instead of the generic upstream_error
                    // shape (plan H7: WS block = policy error type).
                    let (error_type, error_status) = websocket_policy_error(&body)
                        .unwrap_or(("upstream_error", status.as_u16()));
                    let message = websocket_error_message(&body);
                    if send_websocket_error(&mut socket, error_type, &message, Some(error_status))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                let events = match responses_websocket_events(&body) {
                    Ok(events) => events,
                    Err(message) => {
                        if send_websocket_error(&mut socket, "server_error", &message, None)
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                #[cfg(any(test, feature = "test-helpers"))]
                if let Some(barrier) = &release_barrier {
                    barrier.reached.notify_one();
                    barrier.resume.notified().await;
                }
                for event in events {
                    if socket.send(Message::Text(event.into())).await.is_err() {
                        return;
                    }
                }
            }
            Message::Ping(payload) => {
                if socket.send(Message::Pong(payload)).await.is_err() {
                    break;
                }
            }
            Message::Close(_) => break,
            Message::Binary(_) | Message::Pong(_) => {}
        }
    }
}

fn responses_request_from_websocket_event(text: &str) -> Result<serde_json::Value, String> {
    let mut event: serde_json::Value = serde_json::from_str(text)
        .map_err(|error| format!("WebSocket message must be valid JSON: {error}"))?;
    let event_type = event.get("type").and_then(serde_json::Value::as_str);
    if event_type != Some("response.create") {
        return Err(format!(
            "Unsupported Responses WebSocket event '{}'. ModelWarden supports text-only response.create events; Realtime session/audio events are not supported.",
            event_type.unwrap_or("<missing>")
        ));
    }
    let mut request = event
        .as_object_mut()
        .and_then(|object| object.remove("response"))
        .unwrap_or(event);
    let object = request
        .as_object_mut()
        .ok_or_else(|| "response.create payload must be a JSON object".to_string())?;
    object.remove("type");
    object.remove("event_id");
    object.remove("sequence_number");
    if requests_audio(object) {
        return Err(
            "Responses WebSocket audio output is not supported; request text output instead."
                .to_string(),
        );
    }
    object.insert("stream".into(), serde_json::Value::Bool(true));
    object.insert("store".into(), serde_json::Value::Bool(false));
    Ok(request)
}

fn requests_audio(object: &serde_json::Map<String, serde_json::Value>) -> bool {
    ["modalities", "output_modalities"]
        .into_iter()
        .filter_map(|key| object.get(key).and_then(serde_json::Value::as_array))
        .flatten()
        .any(|value| value.as_str() == Some("audio"))
}

fn responses_websocket_events(body: &[u8]) -> Result<Vec<String>, String> {
    let stream = if serde_json::from_slice::<serde_json::Value>(body).is_ok() {
        let value = serde_json::from_slice::<serde_json::Value>(body)
            .map_err(|error| format!("invalid Responses JSON: {error}"))?;
        crate::protocol_bridge::encode_stream(WireProtocol::Responses, &value)?
    } else {
        body.to_vec()
    };
    let events = String::from_utf8_lossy(&stream)
        .replace("\r\n", "\n")
        .split("\n\n")
        .filter_map(|event| {
            let data = event
                .lines()
                .filter_map(|line| line.strip_prefix("data:").map(str::trim_start))
                .collect::<Vec<_>>()
                .join("\n");
            (!data.is_empty() && data != "[DONE]").then_some(data)
        })
        .collect::<Vec<_>>();
    if events.is_empty() {
        return Err("proxied Responses request returned no WebSocket events".to_string());
    }
    Ok(events)
}

fn websocket_error_message(body: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .pointer("/error/message")
                .or_else(|| value.get("detail"))
                .or_else(|| value.get("error"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| String::from_utf8_lossy(body).trim().to_string())
}

/// Map a code-bearing proxy policy body (e.g. the request-side DLP 400 with
/// `error.code = "dlp_policy"`) onto its wire error type + original status.
/// Returns `None` for plain upstream failures, which keep the generic
/// `upstream_error` shape.
fn websocket_policy_error(body: &[u8]) -> Option<(&'static str, u16)> {
    let parsed = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    let code = parsed.pointer("/error/code")?.as_str()?;
    match code {
        "dlp_policy" => Some(("invalid_request_error", 400)),
        _ => None,
    }
}

async fn send_websocket_error(
    socket: &mut WebSocket,
    error_type: &str,
    message: &str,
    status: Option<u16>,
) -> Result<(), axum::Error> {
    let payload = serde_json::json!({
        "type": "error",
        "error": {
            "type": error_type,
            "message": message,
            "status": status,
        }
    });
    socket.send(Message::Text(payload.to_string().into())).await
}

/// How the Responses request reached the proxy. HTTP can relay a bridged stream as
/// SSE. The WebSocket path collects a bounded body before releasing events.
/// The transport is determined by the route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponsesTransport {
    Http,
    WebSocket,
}

pub async fn handle_responses(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    responses_with_transport(state, headers, body, ResponsesTransport::Http).await
}

async fn responses_with_transport(
    state: AppState,
    headers: HeaderMap,
    body: Bytes,
    transport: ResponsesTransport,
) -> Response {
    if state.kill_switch.is_active().await {
        return crate::response::kill_switch_response(WireProtocol::Responses);
    }

    let (
        config,
        provider_credentials,
        logging_snapshot,
        behavioral_detector,
        leakage_detector,
        allocation_view,
        template,
    ) = {
        // Match publisher lock ordering and admit local keys with this config.
        let _writer = state.config_write_lock.lock().await;
        {
            let config = state.config.read().await;
            let client_key = state.client_key.snapshot();
            if !validate_api_key(&headers, &config, &client_key) {
                return (StatusCode::UNAUTHORIZED, "Invalid API key").into_response();
            }
        }
        let allocation_capture = state.allocations_runtime.begin_request_capture().await;
        let config = state.config.read().await;
        (
            config.clone(),
            state.provider_credentials.snapshot(),
            state.component_logger.logging_state().snapshot(),
            state.behavioral.snapshot(),
            state.output_leakage.snapshot(),
            if config.enabled {
                allocation_capture.capture_view(&config.allocations)
            } else {
                Ok(None)
            },
            // The engine template paired with this admitted config.
            state.pipeline_templates.current(),
        )
    };

    // Keep the large request future on the heap for both transports.
    Box::pin(async move {
        let mut config = config;
        // Capture the policy and scheduling clock at the original request
        // boundary; choosing the binding later must not restart the clock.
        let retry_policy = crate::retry::RetryPolicy::from_config(&config.upstream_retry);
        let retry_started = std::time::Instant::now();

        let Some(model) = extract_model(&body) else {
            return super::request_errors::invalid_request_response(
                WireProtocol::Responses,
                "Missing or invalid model field",
            );
        };
        let mut request_body_value = serde_json::from_slice::<serde_json::Value>(&body).ok();
        if let Some(request_body) = request_body_value.as_ref()
            && let Err(error) = validate_request_images(WireProtocol::Responses, request_body)
        {
            return super::request_errors::invalid_request_response(
                WireProtocol::Responses,
                &error.to_string(),
            );
        }
        // A non-boolean `strict` is neither true nor false; refuse it instead of
        // guessing which mode the client meant.
        if let Some(request_body) = request_body_value.as_ref()
            && let crate::request_analysis::StrictStructuredOutput::NonBoolean { field } =
                crate::request_analysis::strict_structured_output(
                    WireProtocol::Responses,
                    request_body,
                )
        {
            return super::request_errors::invalid_request_response(
                WireProtocol::Responses,
                &format!("{} must be a boolean (true or false)", field.path()),
            );
        }
        let client_stream_requested = request_body_value.as_ref().is_some_and(stream_requested);
        let empty_request = serde_json::Value::Null;
        let session_scope = session_scope_from_headers(
            &headers,
            &model,
            request_body_value.as_ref().unwrap_or(&empty_request),
        );
        let session_id = session_scope.session_id.clone();
        // A session or global mode applies to this /v1 path too. The resolver
        // takes the ledger key, so the client's id is keyed here.
        let mode_client = session_scope
            .client_identity
            .as_deref()
            .map(|identity| identity.client.as_str());
        let mode_session_id = mode_client.map_or_else(
            || session_id.clone(),
            |client| crate::hook_gateway::client_session_id(client, &session_id),
        );
        let enforcement_mode = crate::hook_gateway::session_modes::effective_request_config(
            &state,
            mode_client,
            &mode_session_id,
            session_scope.is_explicit,
            crate::hook_gateway::session_modes::ModePath::V1,
            &mut config,
        );
        if session_scope.is_explicit
            && !config.audit_only
            && config.loop_prevention.drop_connection_on_denial_limit
            && state.session_denial_tracker.is_dropped(&session_id, true)
        {
            return session_denial_dropped_response();
        }
        let rate_limits = config.rate_limit.limits();
        let allocation_view = match allocation_view {
            Ok(view) => view,
            Err(error) => {
                return crate::response::allocation_unavailable_response(
                    crate::allocations_runtime::AllocationFailure::Admission(error),
                    WireProtocol::Responses,
                    Some(&state.error_store),
                    &session_id,
                    Uuid::nil(),
                );
            }
        };
        let rate_limit_decision =
            state
                .rate_limiter
                .check(&session_id, BucketKind::Request, rate_limits);
        if !rate_limit_decision.allowed {
            return rate_limit_response(rate_limit_decision, WireProtocol::Responses);
        }
        // Request-side DLP gate runs BEFORE tool_def_inject (H5) so the injected
        // preamble is never scanned; blocks fail closed before any upstream call.
        let mut dlp_notice: Option<String> = None;
        if config.enabled
            && config.dlp.enabled
            && let Some(request_body) = request_body_value.as_mut()
        {
            match crate::dlp_inspect::dlp_gate(
                &state,
                &config,
                &logging_snapshot,
                request_body,
                crate::dlp_inspect::DlpRowContext {
                    wire: WireProtocol::Responses,
                    session_id: &session_id,
                    model: &model,
                    client_identity: session_scope.client_identity.as_deref(),
                    count_only: false,
                },
            )
            .await
            {
                crate::dlp_inspect::DlpGate::Blocked(response) => return response,
                crate::dlp_inspect::DlpGate::Pass { notice } => dlp_notice = notice,
            }
        }
        let mut leakage_scan = None;
        if config.enabled
            && let Some(request_body) = request_body_value.as_mut()
        {
            if let Some(detector) = &leakage_detector {
                leakage_scan = detector
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .prepare_request(
                        &session_id,
                        &mw_core::types::ProviderFormat::OpenAIResponses,
                        request_body,
                    );
            }
            crate::tool_def_inspect::inspect_and_inject_with(
                state.tool_def_inspector.as_ref(),
                request_body,
            );
        }
        state
            .total_sessions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let binding = match crate::route::resolve_single_route(&state, &model).await {
            crate::route::SingleRouteResolution::NoMatch => {
                return super::request_errors::no_route_response(WireProtocol::Responses);
            }
            crate::route::SingleRouteResolution::MatchedUnavailable { .. } => {
                state.total_errors.fetch_add(1, Ordering::Relaxed);
                super::image_plan::record_no_available_provider_failure(&state, &model);
                return upstream_failure_response(
                    "No available providers".to_string(),
                    config.upstream_timeouts.provider_health_cooldown_secs,
                    WireProtocol::Responses,
                );
            }
            crate::route::SingleRouteResolution::ScheduleExcluded { facts, binding } => {
                let route_model = facts.identity.canonical.as_deref().unwrap_or(&model);
                super::record_single_skip(
                    &state,
                    route_model,
                    &binding,
                    crate::failover_log::SkipReason::TimeWindow,
                    (1, crate::failover_log::FollowedBy::NoAttempt),
                );
                return time_exclusion_response(route_model, false, WireProtocol::Responses);
            }
            crate::route::SingleRouteResolution::Admitted(binding) => binding,
        };
        let route_canonical = binding.facts().identity.canonical.clone();
        let route_model = route_canonical.as_deref().unwrap_or(&model);
        let prepared = match super::prepare_generation_binding(
            &config,
            WireProtocol::Responses,
            binding,
            request_body_value.clone().unwrap_or(Value::Null),
        ) {
            Ok(prepared) => {
                warn_responses_capability(route_model, prepared.capability_warning.as_ref());
                prepared
            }
            Err(super::GenerationPreparationRefusal::Context {
                facts,
                binding,
                skip,
                capability_warning,
            }) => {
                let route_model = facts.identity.canonical.as_deref().unwrap_or(&model);
                warn_responses_capability(route_model, capability_warning.as_ref());
                super::record_single_skip(
                    &state,
                    route_model,
                    &binding,
                    skip.into(),
                    (1, crate::failover_log::FollowedBy::NoAttempt),
                );
                return crate::response::context_exclusion_response(
                    route_model,
                    WireProtocol::Responses,
                );
            }
            Err(super::GenerationPreparationRefusal::Strict {
                facts,
                binding,
                field,
                prior_context_skip,
                capability_warning,
            }) => {
                let route_model = facts.identity.canonical.as_deref().unwrap_or(&model);
                warn_responses_capability(route_model, capability_warning.as_ref());
                tracing::warn!(
                    route = %route_model,
                    field = field.path(),
                    "strict structured output requested but no binding on this route can guarantee it; refusing before dispatch"
                );
                let reason = prior_context_skip.map(Into::into).unwrap_or(
                    crate::failover_log::SkipReason::StrictResponseFormatUnproven { field },
                );
                super::record_single_skip(
                    &state,
                    route_model,
                    &binding,
                    reason,
                    (1, crate::failover_log::FollowedBy::NoAttempt),
                );
                return super::strict_output_unsatisfied_response(WireProtocol::Responses, field);
            }
            Err(super::GenerationPreparationRefusal::UnsupportedCurrentImage {
                facts,
                capability_warning,
                ..
            }) => {
                let route_model = facts.identity.canonical.as_deref().unwrap_or(&model);
                warn_responses_capability(route_model, capability_warning.as_ref());
                return super::image_plan::legacy_no_provider_400(
                    &state,
                    &model,
                    WireProtocol::Responses,
                );
            }
        };
        let mut retry_controller = crate::retry::RetryController::new_at(
            retry_started,
            crate::route::BindingDiagnostic::from(prepared.binding.entry()),
        );
        let result = try_responses_binding(
            &state,
            &config.upstream_timeouts,
            &retry_policy,
            &mut retry_controller,
            &prepared,
            &headers,
        )
        .await;
        let outcome = crate::image_routing::classify_single_binding_result(
            prepared.image.failure_family,
            result,
        );

        let forwarded = match outcome {
            crate::image_routing::ImageRoutingOutcome::Success(result) => {
                // Selecting the forwarded response heals health/quota independently
                // of its image health-write policy or downstream completion.
                state
                    .provider_health
                    .clear_entry(&result.entry.name, result.entry.account_ref.as_deref());
                state
                    .quota_strikes
                    .clear(&result.entry.name, result.entry.account_ref.as_deref());
                result
            }
            crate::image_routing::ImageRoutingOutcome::NoCapableAvailable { attempts, marker } => {
                crate::handlers::record_terminal_skips(
                    &state,
                    route_canonical.as_deref().unwrap_or(&model),
                    &mut retry_controller,
                );
                return crate::handlers::image_plan::no_capable_available_response(
                    &state,
                    &model,
                    &attempts,
                    marker,
                    false,
                    config.upstream_timeouts.provider_health_cooldown_secs,
                    WireProtocol::Responses,
                );
            }
            crate::image_routing::ImageRoutingOutcome::AllProvidersFailed {
                error,
                retry_after_secs,
                attempts,
                marker,
                failure,
            } => {
                if let Some(last) = attempts.last() {
                    state
                        .observability_store
                        .write()
                        .await
                        .record_llm_request_error(
                            &last.provider,
                            route_canonical.as_deref().unwrap_or(&model),
                            if last.model.is_empty() {
                                &model
                            } else {
                                &last.model
                            },
                            current_unix_time(),
                        );
                }
                crate::handlers::record_terminal_skips(
                    &state,
                    route_canonical.as_deref().unwrap_or(&model),
                    &mut retry_controller,
                );
                return crate::handlers::image_plan::all_providers_failed_response(
                    &state,
                    &model,
                    &error,
                    &attempts,
                    marker,
                    crate::retry::terminal_retry_after_secs(&config, retry_after_secs),
                    WireProtocol::Responses,
                    failure.as_ref(),
                );
            }
            crate::image_routing::ImageRoutingOutcome::InvalidRequest { message, .. } => {
                crate::handlers::record_context_skips_for_invalid_request(
                    &state,
                    route_canonical.as_deref().unwrap_or(&model),
                    &mut retry_controller,
                );
                return super::request_errors::invalid_request_response(
                    WireProtocol::Responses,
                    &message,
                );
            }
            crate::image_routing::ImageRoutingOutcome::ContextExcluded => {
                crate::handlers::record_terminal_skips(
                    &state,
                    route_canonical.as_deref().unwrap_or(&model),
                    &mut retry_controller,
                );
                return crate::response::context_exclusion_response(
                    route_canonical.as_deref().unwrap_or(&model),
                    WireProtocol::Responses,
                );
            }
        };
        // Baseline request/audit/error correlation, independent of paid tracing.
        let trace_id = Uuid::new_v4();
        let ResponsesForwardResult {
            response,
            entry,
            request_body,
            protocol,
            bridged,
        } = forwarded;
        state
            .observability_store
            .write()
            .await
            .record_routed_request(RoutedRequest {
                recorded_at: current_unix_time(),
                route: route_canonical.as_deref().unwrap_or(&model).to_owned(),
                model: crate::forward::upstream_request_model(&entry, &model).into(),
                provider: entry.name.clone(),
                session_id: session_scope.is_explicit.then(|| session_id.clone()),
            });
        let leakage = leakage_scan.map(|scan| {
            crate::output_leakage::runtime::LeakageObserver::new(
                scan,
                &state,
                &config,
                logging_snapshot.clone(),
                crate::output_leakage::LeakageEventContext {
                    session_id: &session_id,
                    trace_id: Some(trace_id),
                    upstream: &entry,
                    route_model: &model,
                },
                protocol,
            )
            .with_client_identity(session_scope.client_identity.clone())
        });
        let context = ProviderResponseContext {
            allocation_view,
            parser_format: protocol.response_parser_format(&entry),
            leakage,
            behavioral_detector,
            response,
            entry: &entry,
            config: &config,
            request_body: Some(&request_body),
            dlp_notice,
            session_id,
            trace_id,
            route_canonical,
            pipeline: template.clone(),
            wrapper: crate::response::runtime_wrapper(
                config.wrapper_runtime.clone(),
                config.judge.blocked_prefixes.clone(),
            ),
            judge_concurrency: state.judge_concurrency.clone(),
            audit_store: state.audit_store.clone(),
            observability_store: Some(state.observability_store.clone()),
            error_store: Some(state.error_store.clone()),
            total_blocks: Some(state.total_blocks.clone()),
            provider_credentials: Some(provider_credentials),
            logging_snapshot: Some(logging_snapshot),
            capacity_kill_switch: Some(state.kill_switch.clone()),
            session_denial_tracker: (!config.audit_only)
                .then(|| state.session_denial_tracker.clone()),
            session_is_explicit: session_scope.is_explicit,
            judge_client_root: session_scope.judge_client_root.clone(),
            client_identity: session_scope.client_identity.clone(),
            enforcement_mode,
        };
        // A native Responses provider can still answer an explicit `stream:false`
        // request with SSE. Route that compatibility mismatch through the bounded
        // collector so the client receives one inspected JSON response; leave
        // ordinary JSON and the explicit streaming path on their existing routes.
        let buffer_native_responses_sse = !client_stream_requested
            && !bridged
            && protocol == WireProtocol::Responses
            && matches!(
                &context.response.body,
                crate::forward::ForwardedBody::Stream(_)
            );
        if bridged || buffer_native_responses_sse {
            crate::response::provider_response_bridged_with_request(
                context,
                protocol,
                WireProtocol::Responses,
                &model,
                client_stream_requested,
                request_body_value.as_ref(),
                transport == ResponsesTransport::Http,
            )
            .await
        } else {
            provider_response(context).await
        }
    })
    .await
}

fn warn_responses_capability(
    route_model: &str,
    warning: Option<&crate::request_analysis::CapabilityWarning>,
) {
    if let Some(warning) = warning {
        tracing::warn!(
            route = %route_model,
            capabilities = ?warning.required,
            "configured binding explicitly lacks a requested ordinary capability; this check is advisory"
        );
    }
}

struct ResponsesForwardResult {
    response: crate::forward::ForwardedResponse,
    entry: ProviderEntry,
    request_body: Value,
    protocol: WireProtocol,
    bridged: bool,
}

// Resolve failed-attempt disposition from a real same-binding retry dispatch, never
// from a due-time prediction. Keep only the existing bounded log fields;
// credentials and the ProviderEntry itself are not retained.
struct DeferredResponsesAttempt {
    binding_name: String,
    binding_priority: u32,
    binding_model: String,
    outcome: crate::failover_log::FailoverOutcome,
    detail: String,
    duration_ms: u64,
    key_index: Option<u32>,
    pass_index: u32,
}

struct DeferredResponsesFailure<'a> {
    log: &'a crate::failover_log::FailoverLog,
    route_model: &'a str,
    retry_enabled: bool,
    // Normally one entry. Pre-dispatch failures may add entries without a
    // network dispatch; retain them rather than overwrite a previous failure.
    // This has the same existing key/pass bound as the attempt chain.
    pending: Vec<DeferredResponsesAttempt>,
}

impl<'a> DeferredResponsesFailure<'a> {
    fn new(
        log: &'a crate::failover_log::FailoverLog,
        route_model: &'a str,
        retry_enabled: bool,
    ) -> Self {
        Self {
            log,
            route_model,
            retry_enabled,
            pending: Vec::new(),
        }
    }

    fn defer(
        &mut self,
        entry: &ProviderEntry,
        outcome: crate::failover_log::FailoverOutcome,
        detail: &str,
        duration_ms: u64,
        key_index: Option<u32>,
        pass_index: u32,
    ) {
        self.pending.push(DeferredResponsesAttempt {
            binding_name: entry.name.clone(),
            binding_priority: entry.priority,
            binding_model: entry.model.clone(),
            outcome,
            detail: detail.chars().take(256).collect(),
            duration_ms,
            key_index,
            pass_index,
        });
    }

    fn resolve(&mut self, retried: bool) -> Option<crate::failover_log::FollowedBy> {
        use crate::failover_log::FollowedBy;
        let disposition = if retried {
            FollowedBy::Retried
        } else if self.retry_enabled {
            FollowedBy::TerminalEarlyAbort
        } else {
            FollowedBy::Exhausted
        };
        let pending = std::mem::take(&mut self.pending);
        let present = !pending.is_empty();
        for attempt in pending {
            // Preserve the single-provider first-pass omission. Later retry
            // passes and its final failure retain their existing records.
            let record = self.retry_enabled && (!retried || attempt.pass_index >= 2);
            if record {
                self.log.record(
                    self.route_model,
                    &attempt.binding_name,
                    attempt.binding_priority,
                    &attempt.binding_model,
                    attempt.outcome,
                    &attempt.detail,
                    attempt.duration_ms,
                    disposition,
                    attempt.key_index,
                    attempt.pass_index,
                );
            }
        }
        present.then_some(disposition)
    }

    fn retry_dispatched(&mut self) -> Option<crate::failover_log::FollowedBy> {
        self.resolve(true)
    }

    fn finish(&mut self) -> Option<crate::failover_log::FollowedBy> {
        self.resolve(false)
    }
}

impl Drop for DeferredResponsesFailure<'_> {
    fn drop(&mut self) {
        // Early returns and cancellation must not lose a real failed attempt.
        // No further dispatch can follow after this forwarding scope is gone.
        let _ = self.finish();
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_responses_binding(
    state: &AppState,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    retry_policy: &crate::retry::RetryPolicy,
    retry_controller: &mut crate::retry::RetryController,
    prepared: &super::PreparedGeneration,
    headers: &HeaderMap,
) -> Result<ResponsesForwardResult, crate::image_routing::ImageAttemptChain> {
    let entry = prepared.binding.entry();
    let facts = prepared.binding.facts();
    let route_model = facts
        .identity
        .canonical
        .as_deref()
        .unwrap_or(&facts.identity.requested_model);
    let mut last_failure = None;
    let mut attempts: Vec<crate::image_routing::ImageAttempt> = Vec::new();
    let mut terminal: Option<crate::failover_log::FollowedBy> = None;
    let mut pending_failure = DeferredResponsesFailure::new(
        state.failover_log.as_ref(),
        route_model,
        retry_policy.enabled,
    );
    loop {
        let pass = retry_controller.pass();
        // This block is one pass of the same binding, not a provider loop.
        // A skip still reaches the existing inter-pass scheduling decision.
        'binding_pass: {
            let now = std::time::Instant::now();
            if pass > 1 && retry_controller.elapsed() >= retry_policy.deadline {
                break 'binding_pass;
            }
            let dead = pass > 1 && retry_controller.observe_dead_skip();
            let due = retry_controller.is_due(now);
            if dead || (pass > 1 && !due) {
                break 'binding_pass;
            }
            let attempt_started = std::time::Instant::now();
            // A pool contains only this admitted binding's local account keys.
            let pool: Vec<String> = if entry.api_keys.is_empty() {
                vec![entry.api_key.clone()]
            } else {
                entry.api_keys.clone()
            };
            let mut key_index = state.key_cooldowns.next_live_key_index(
                &entry.name,
                entry.account_ref.as_deref(),
                &pool,
                0,
                attempt_started,
            );
            if key_index >= pool.len() {
                break 'binding_pass;
            }
            'keys: loop {
                let mut keyed = entry.clone();
                keyed.api_key = pool[key_index].clone();
                let key_index_u32 = key_index as u32;
                let request_body = prepared.image.body.clone();
                // Preserve the existing learned-transport suppression boundary.
                let allow_transport_flip = !state.kill_switch.is_active().await;
                let attempt_headers =
                    super::upstream_headers(state, &keyed, headers.clone(), &request_body).await;
                let forward_result = {
                    let mut on_dispatch = || {
                        if let Some(followed_by) = pending_failure.retry_dispatched() {
                            terminal = Some(followed_by);
                        }
                    };
                    forward_protocol_request_with_support(
                        &state.http_client,
                        &state.error_store,
                        timeouts,
                        &keyed,
                        &prepared.parameter_support,
                        attempt_headers,
                        WireProtocol::Responses,
                        request_body,
                        allow_transport_flip,
                        &mut on_dispatch,
                    )
                    .await
                };
                match forward_result {
                    Ok(forwarded) => {
                        // A buffered context400 stays on this same response path;
                        // there is no other binding/image stage to recover onto.
                        let served_ok = (200..300).contains(&forwarded.response.status);
                        super::record_bridge_retry_metadata(
                            state,
                            route_model,
                            &keyed,
                            forwarded.thinking_strip_retry.as_ref(),
                            forwarded.transport_flip.as_ref(),
                            attempt_started.elapsed().as_millis() as u64,
                            served_ok,
                            key_index_u32,
                            pass,
                        );
                        return Ok(ResponsesForwardResult {
                            response: forwarded.response,
                            entry: keyed.clone(),
                            request_body: forwarded.request_body,
                            protocol: forwarded.protocol,
                            bridged: forwarded.bridged,
                        });
                    }
                    Err(BridgeError::InvalidRequest(msg)) => {
                        if let Some(followed_by) = pending_failure.finish() {
                            terminal = Some(followed_by);
                        }
                        super::note_terminal(retry_controller, terminal);
                        return Err(crate::image_routing::ImageAttemptChain {
                            attempts,
                            error: BridgeError::InvalidRequest(msg),
                        });
                    }
                    Err(BridgeError::UnsupportedParameter(msg)) => {
                        if let Some(followed_by) = pending_failure.finish() {
                            terminal = Some(followed_by);
                        }
                        super::note_terminal(retry_controller, terminal);
                        return Err(crate::image_routing::ImageAttemptChain {
                            attempts,
                            error: BridgeError::UnsupportedParameter(msg),
                        });
                    }
                    Err(BridgeError::ContextExcluded) => {
                        return Err(crate::image_routing::ImageAttemptChain {
                            attempts,
                            error: BridgeError::ContextExcluded,
                        });
                    }
                    Err(BridgeError::Upstream(error)) => {
                        state.total_errors.fetch_add(1, Ordering::Relaxed);
                        let now = std::time::Instant::now();
                        let key_shaped =
                            error.key_failure_class() == crate::forward::KeyFailureClass::KeyShaped;
                        let next_key = state.key_cooldowns.next_live_key_index(
                            &entry.name,
                            entry.account_ref.as_deref(),
                            &pool,
                            key_index + 1,
                            now,
                        );
                        let has_sibling = next_key < pool.len();
                        if key_shaped && has_sibling {
                            if prepared.image.record_health {
                                super::cool_failed_key(
                                    state,
                                    timeouts,
                                    retry_policy,
                                    &keyed,
                                    &error,
                                    now,
                                );
                            }
                            attempts.push(crate::image_routing::ImageAttempt {
                                provider: keyed.name.clone(),
                                model: keyed.model.trim().to_string(),
                                error: error.message().to_string(),
                                status: error.status,
                            });
                            // A sibling failure does not enter the binding ledger.
                            key_index = next_key;
                            continue 'keys;
                        }
                        if prepared.image.record_health {
                            super::cool_failed_binding(
                                state,
                                timeouts,
                                retry_policy,
                                entry,
                                &error,
                                now,
                            );
                        }
                        retry_controller.record_failure(
                            retry_policy,
                            &error,
                            now,
                            crate::retry::default_jitter_factor(),
                        );
                        pending_failure.defer(
                            &keyed,
                            crate::failover_log::FailoverOutcome::classify_upstream_error(
                                error.message(),
                            ),
                            error.message(),
                            attempt_started.elapsed().as_millis() as u64,
                            Some(key_index_u32),
                            pass,
                        );
                        attempts.push(crate::image_routing::ImageAttempt {
                            provider: keyed.name.clone(),
                            model: keyed.model.trim().to_string(),
                            error: error.message().to_string(),
                            status: error.status,
                        });
                        last_failure = Some(error);
                        break 'keys;
                    }
                }
            }
        }
        match retry_controller.inter_pass_decision(retry_policy, std::time::Instant::now()) {
            crate::retry::PassDecision::Continue(wait) => {
                tokio::time::sleep(wait).await;
                retry_controller.advance_pass();
            }
            crate::retry::PassDecision::Exhausted => break,
            crate::retry::PassDecision::EarlyAbort => {
                if !attempts.is_empty() {
                    state.early_abort_count.fetch_add(1, Ordering::Relaxed);
                }
                break;
            }
        }
    }
    if let Some(followed_by) = pending_failure.finish() {
        terminal = Some(followed_by);
    }
    super::note_terminal(retry_controller, terminal);
    Err(crate::image_routing::ImageAttemptChain {
        attempts,
        error: BridgeError::Upstream(
            // No key dispatched, for example because the sole pool was cooling:
            // keep an empty attempt chain and the existing zero-attempt mapping.
            last_failure.unwrap_or_else(|| "No available providers".to_string().into()),
        ),
    })
}

#[cfg(test)]
mod websocket_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn accepts_flat_and_nested_response_create_events() {
        let flat = responses_request_from_websocket_event(
            r#"{"type":"response.create","model":"gpt-test","input":"hello"}"#,
        )
        .unwrap();
        assert_eq!(flat.get("model"), Some(&json!("gpt-test")));
        assert_eq!(flat.get("stream"), Some(&json!(true)));
        assert_eq!(flat.get("store"), Some(&json!(false)));
        assert!(flat.get("type").is_none());

        let nested = responses_request_from_websocket_event(
            r#"{"type":"response.create","response":{"model":"gpt-test","input":[{"role":"user","content":"hello"}]}}"#,
        )
        .unwrap();
        assert_eq!(nested.pointer("/input/0/role"), Some(&json!("user")));
    }

    #[test]
    fn rejects_realtime_and_audio_events() {
        let realtime =
            responses_request_from_websocket_event(r#"{"type":"session.update","session":{}}"#)
                .unwrap_err();
        assert!(realtime.contains("Realtime session/audio events"));

        let audio = responses_request_from_websocket_event(
            r#"{"type":"response.create","model":"gpt-test","modalities":["text","audio"]}"#,
        )
        .unwrap_err();
        assert!(audio.contains("audio output is not supported"));
    }

    #[test]
    fn converts_buffered_responses_json_to_websocket_events() {
        let body = serde_json::to_vec(&json!({
            "id": "resp_1",
            "object": "response",
            "status": "completed",
            "model": "gpt-test",
            "output": [{
                "id": "msg_1",
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "hello", "annotations": []}]
            }]
        }))
        .unwrap();
        let events = responses_websocket_events(&body).unwrap();
        assert!(
            events
                .iter()
                .any(|event| event.contains("response.created"))
        );
        assert!(
            events
                .iter()
                .any(|event| event.contains("response.output_text.delta"))
        );
        assert!(
            events
                .iter()
                .any(|event| event.contains("response.completed"))
        );
    }

    fn disposition_entry(name: &str, priority: u32) -> ProviderEntry {
        ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: name.into(),
            endpoint: "http://127.0.0.1:1".into(),
            api_key: String::new(),
            auth: None,
            format: mw_core::types::ProviderFormat::OpenAI,
            priority,
            model: format!("model-{name}"),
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

    fn defer_disposition_failure(
        pending: &mut DeferredResponsesFailure<'_>,
        entry: &ProviderEntry,
        pass: u32,
    ) {
        pending.defer(
            entry,
            crate::failover_log::FailoverOutcome::classify_upstream_error(
                "upstream returned 503: owned test",
            ),
            "upstream returned 503: owned test",
            2,
            Some(0),
            pass,
        );
    }

    #[test]
    fn disposition_tracks_actual_same_binding_dispatch_at_due_boundary() {
        use crate::failover_log::FollowedBy;
        use crate::retry::{PassDecision, RetryController, RetryPolicy};
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let log = crate::failover_log::FailoverLog::new(dir.path().to_owned());
        let entry = disposition_entry("A", 1);
        let policy = RetryPolicy {
            enabled: true,
            deadline: Duration::from_secs(10),
            max_passes: 3,
            backoff_base: Duration::from_millis(20),
            backoff_max: Duration::from_millis(20),
            honor_retry_after: true,
            retry_after_cap: Duration::from_secs(10),
            quota_cooldown_cap_secs: 60,
        };
        let error = crate::forward::UpstreamFailure {
            message: "upstream returned 503: owned test".into(),
            retry_after_secs: None,
            quota_exhausted: false,
            status: 503,
            upstream_body: None,
            upstream_format: None,
            html_body: false,
        };
        let start = Instant::now();
        let mut controller =
            RetryController::new_at(start, crate::route::BindingDiagnostic::from(&entry));
        controller.record_failure(&policy, &error, start, 0.0);
        assert!(matches!(
            controller.inter_pass_decision(&policy, start),
            PassDecision::Continue(wait) if wait == Duration::from_millis(20)
        ));
        controller.advance_pass();
        let second_failure = start + Duration::from_millis(20);
        controller.record_failure(&policy, &error, second_failure, 0.0);
        assert!(matches!(
            controller.inter_pass_decision(&policy, second_failure),
            PassDecision::Continue(wait) if wait == Duration::from_millis(20)
        ));
        let mut pending = DeferredResponsesFailure::new(&log, "general", true);
        defer_disposition_failure(&mut pending, &entry, 2);
        assert!(!controller.is_due(start + Duration::from_millis(39)));
        assert!(log.recent(10).is_empty());
        let dispatch_now = start + Duration::from_millis(40);
        controller.advance_pass();
        assert_eq!(controller.pass(), 3);
        assert!(controller.is_due(dispatch_now));
        assert!(
            log.recent(10).is_empty(),
            "eligibility is not proof of a physical dispatch"
        );
        assert_eq!(pending.retry_dispatched(), Some(FollowedBy::Retried));
        defer_disposition_failure(&mut pending, &entry, 3);
        assert_eq!(pending.finish(), Some(FollowedBy::TerminalEarlyAbort));
        assert_eq!(
            pending.finish(),
            None,
            "Drop must not duplicate a terminal row"
        );
        let records = log.recent(10);
        assert_eq!(records.len(), 2);
        assert_eq!(records[1].followed_by, FollowedBy::Retried);
        assert_eq!(records[0].followed_by, FollowedBy::TerminalEarlyAbort);
        assert_eq!(records[1].pass_index, 2);
        assert_eq!(records[0].pass_index, 3);
        assert!(records.iter().all(|row| row.binding_name == entry.name
            && row.key_index == Some(0)
            && row.duration_ms == 2));
    }

    #[test]
    fn disposition_requires_actual_same_binding_retry_dispatch() {
        use crate::failover_log::FollowedBy;
        let dir = tempfile::tempdir().unwrap();
        let log = crate::failover_log::FailoverLog::new(dir.path().to_owned());
        let entry = disposition_entry("A", 1);
        let mut pending = DeferredResponsesFailure::new(&log, "general", true);
        defer_disposition_failure(&mut pending, &entry, 2);
        // Considering a later key/pass is not a dispatch.
        assert!(log.recent(10).is_empty());
        assert_eq!(pending.finish(), Some(FollowedBy::TerminalEarlyAbort));
        let records = log.recent(10);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].followed_by, FollowedBy::TerminalEarlyAbort);
    }

    #[test]
    fn disposition_retains_same_binding_pending_failures_on_scope_exit() {
        use crate::failover_log::FollowedBy;
        let dir = tempfile::tempdir().unwrap();
        let log = crate::failover_log::FailoverLog::new(dir.path().to_owned());
        let entry = disposition_entry("A", 1);
        {
            let mut pending = DeferredResponsesFailure::new(&log, "general", true);
            defer_disposition_failure(&mut pending, &entry, 2);
            // A later pre-dispatch auth/build failure must not overwrite it.
            defer_disposition_failure(&mut pending, &entry, 2);
        }
        let records = log.recent(10);
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|row| row.binding_name == entry.name
            && row.followed_by == FollowedBy::TerminalEarlyAbort));
    }

    #[test]
    fn exhausted_disposition_preserves_single_provider_first_pass_omission() {
        use crate::failover_log::FollowedBy;
        let dir = tempfile::tempdir().unwrap();
        let log = crate::failover_log::FailoverLog::new(dir.path().to_owned());
        let entry = disposition_entry("A", 1);
        let mut pending = DeferredResponsesFailure::new(&log, "general", true);
        defer_disposition_failure(&mut pending, &entry, 1);
        assert_eq!(pending.retry_dispatched(), Some(FollowedBy::Retried));
        assert!(log.recent(10).is_empty());
        defer_disposition_failure(&mut pending, &entry, 2);
        assert_eq!(pending.finish(), Some(FollowedBy::TerminalEarlyAbort));
        let records = log.recent(10);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].followed_by, FollowedBy::TerminalEarlyAbort);
        assert_eq!(records[0].pass_index, 2);
    }
}
