use std::sync::atomic::Ordering;

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use mw_core::observability::RoutedRequest;
use mw_core::rate_limit::BucketKind;
use mw_core::types::ProviderEntry;
use serde_json::Value;
use uuid::Uuid;

use crate::auth::{extract_model_from_value, validate_api_key};
use crate::protocol_bridge::{
    BridgeError, WireProtocol, forward_protocol_request_with_settings, stream_requested,
    validate_request_images,
};
use crate::response::{
    ProviderResponseContext, current_unix_time, provider_response, provider_response_bridged,
    rate_limit_response, session_denial_dropped_response, session_scope_from_headers,
    time_exclusion_response, upstream_failure_response,
};
use crate::server::AppState;

struct ChatForwardResult {
    response: crate::forward::ForwardedResponse,
    entry: ProviderEntry,
    request_body: Option<Value>,
    protocol: WireProtocol,
    bridged: bool,
    thinking_strip_retry: Option<crate::thinking_profiles::StripRetryInfo>,
    transport_flip: Option<crate::protocol_bridge::TransportFlipInfo>,
    /// The output cap the bridge lowered to fit the binding's window, carried
    /// onto the request's trace.
    context_fit: Option<mw_core::observability::ContextFit>,
    health_outcome: Option<crate::response::BindingHealthOutcomeTracker>,
}

pub async fn handle_chat_completion(
    State(state): State<AppState>,
    connect_info: Option<
        axum::Extension<axum::extract::ConnectInfo<crate::response::PeerConnectAddr>>,
    >,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let remote_peer_ip = crate::response::remote_peer_ip_from_connect_info(connect_info);
    chat_completion(state, headers, body, remote_peer_ip).await
}

async fn chat_completion(
    state: AppState,
    headers: HeaderMap,
    body: Bytes,
    remote_peer_ip: Option<std::net::IpAddr>,
) -> Response {
    if state.kill_switch.is_active().await {
        return crate::response::kill_switch_response(WireProtocol::ChatCompletions);
    }

    let (
        mut config,
        provider_credentials,
        wrapper_credentials,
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
        let effective = crate::free_config::effective_config(&config);
        (
            effective,
            state.provider_credentials.snapshot(),
            state.wrapper_credentials.snapshot(),
            state.component_logger.logging_state().snapshot(),
            state.behavioral.snapshot(),
            state.output_leakage.snapshot(),
            if config.enabled {
                allocation_capture.capture_view(&config.allocations)
            } else {
                Ok(None)
            },
            // The engine template paired with this admitted config (S6).
            state.pipeline_templates.current(),
        )
    };
    {
        {
            // Retry policy + controller are per-request (§4.1): built from this
            // request's config snapshot so the kill switch and budget changes take
            // effect on the next request. The controller is shared across image-plan
            // stages so the deadline is genuinely per request.
            let retry_policy = crate::retry::RetryPolicy::from_config(&config.upstream_retry);
            let retry_controller =
                std::sync::Arc::new(std::sync::Mutex::new(crate::retry::RetryController::new()));

            let mut request_body_value =
                match crate::providers::parse_request_json_no_dup_keys(&body) {
                    Ok(value) => value,
                    Err(error) => {
                        return super::request_errors::invalid_request_response(
                            WireProtocol::ChatCompletions,
                            &format!("Duplicate JSON object key rejected: {error}"),
                        );
                    }
                };
            if let Err(msg) = crate::response::validate_session_header_strict(&headers) {
                return super::request_errors::invalid_request_response(
                    WireProtocol::ChatCompletions,
                    msg,
                );
            }
            if let Some(request_body) = request_body_value.as_ref()
                && let Err(msg) = crate::response::validate_request_body_session_ids(request_body)
            {
                return super::request_errors::invalid_request_response(
                    WireProtocol::ChatCompletions,
                    msg,
                );
            }
            let Some(model) = request_body_value
                .as_ref()
                .and_then(extract_model_from_value)
            else {
                return super::request_errors::invalid_request_response(
                    WireProtocol::ChatCompletions,
                    "Missing or invalid model field",
                );
            };
            if let Some(request_body) = request_body_value.as_ref()
                && let Err(error) =
                    validate_request_images(WireProtocol::ChatCompletions, request_body)
            {
                return super::request_errors::invalid_request_response(
                    WireProtocol::ChatCompletions,
                    &error.to_string(),
                );
            }
            // A non-boolean `strict` is neither true nor false; refuse it
            // instead of guessing which mode the client meant.
            if let Some(request_body) = request_body_value.as_ref()
                && let crate::request_analysis::StrictStructuredOutput::NonBoolean { field } =
                    crate::request_analysis::strict_structured_output(
                        WireProtocol::ChatCompletions,
                        request_body,
                    )
            {
                return super::request_errors::invalid_request_response(
                    WireProtocol::ChatCompletions,
                    &format!("{} must be a boolean (true or false)", field.path()),
                );
            }
            let empty_request = serde_json::Value::Null;
            let mut session_scope = session_scope_from_headers(
                &headers,
                &model,
                request_body_value.as_ref().unwrap_or(&empty_request),
            );
            session_scope.wrapper_peer.remote_ip = remote_peer_ip;
            let session_id = session_scope.session_id.clone();
            // U1: a session or global mode applies to this /v1 path too. The
            // resolver takes the ledger key, so the client's id is keyed here.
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
            let rate_limits = config.rate_limit.limits_for_default_tier();
            let allocation_view = match allocation_view {
                Ok(view) => view,
                Err(error) => {
                    return crate::response::allocation_unavailable_response(
                        crate::allocations_runtime::AllocationFailure::Admission(error),
                        WireProtocol::ChatCompletions,
                        Some(&state.error_store),
                        &session_id,
                        Uuid::nil(),
                    );
                }
            };
            let client_context = crate::extensions::context::client_context_from_headers(&headers);
            let rate_limit_key = crate::response::rate_limit_bucket_key(&headers, remote_peer_ip);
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
                        client_context: client_context.clone(),
                        provider: None,
                        model: Some(model.clone()),
                        detail: Some("request_rate_limit".into()),
                        approval_wait_ms: None,
                        timestamp: chrono::Utc::now().to_rfc3339(),
                    },
                );
                return rate_limit_response(rate_limit_decision, WireProtocol::ChatCompletions);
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
                        wire: WireProtocol::ChatCompletions,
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
            if config.enabled
                && let Some(request_body) = request_body_value.as_mut()
            {
                match crate::extensions::post_tool::post_tool_result_request_gate(
                    &state,
                    &config,
                    &logging_snapshot,
                    request_body,
                    crate::extensions::post_tool::PostToolRowContext {
                        wire: WireProtocol::ChatCompletions,
                        session_id: &session_id,
                        model: &model,
                        client_identity: session_scope.client_identity.as_deref(),
                        client_context: client_context.as_ref(),
                    },
                )
                .await
                {
                    crate::extensions::post_tool::PostToolRequestGate::Blocked(response) => {
                        return response;
                    }
                    crate::extensions::post_tool::PostToolRequestGate::Pass { notice } => {
                        dlp_notice =
                            crate::extensions::post_tool::merge_notices(dlp_notice, notice);
                    }
                }
            }
            let _replay_request_body = (config.enabled && config.dlp.enabled)
                .then(|| request_body_value.clone())
                .flatten();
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
                            &mw_core::types::ProviderFormat::OpenAI,
                            request_body,
                        );
                }
                let detect_drift = config.mcp_gateway.schema_pinning.enabled
                    && config.mcp_gateway.schema_pinning.detect_http_session_drift;
                let principal_key = crate::response::authenticated_principal_key(&headers);
                let hits = state
                    .tool_def_inspector
                    .inspect_and_inject_for_protocol_with_principal_session(
                        &config.blocklist_patterns,
                        request_body,
                        WireProtocol::ChatCompletions,
                        crate::tool_def_inspect::ClientTools::Unknown,
                        &principal_key,
                        session_scope.is_explicit.then_some(session_id.as_str()),
                        detect_drift,
                    );
                crate::tool_def_inspect::log_tool_def_hits(&hits, &session_id, "openai");
                crate::tool_def_inspect::record_http_session_drift_audit_events(
                    &hits,
                    crate::tool_def_inspect::HttpSessionDriftAuditContext {
                        state: &state,
                        config: &config,
                        logging: &logging_snapshot,
                        session_id: &session_id,
                        model: &model,
                        wire_format: "openai",
                        client_identity: session_scope.client_identity.as_deref(),
                        client_context: client_context.as_ref(),
                    },
                )
                .await;
            }

            state
                .total_sessions
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

            let forward_body = request_body_value
                .as_ref()
                .and_then(|request_body| serde_json::to_vec(request_body).ok())
                .unwrap_or_else(|| body.to_vec());
            let Some(resolution) =
                crate::route::resolve_route_cached_with_canonical_and_exclusions(&state, &model)
                    .await
            else {
                return super::request_errors::no_route_response(WireProtocol::ChatCompletions);
            };
            let unfiltered_has_capable = resolution.unfiltered_has_capable;
            let crate::route::RouteResolution {
                canonical: route_canonical,
                route_key,
                providers,
                time_excluded_names,
                cooldown_excluded,
                time_excluded_entries,
                capability_snapshots,
                all_bindings_disabled,
                ..
            } = resolution;
            {
                let effective_route = route_canonical
                    .as_deref()
                    .or(route_key.as_deref())
                    .unwrap_or(&model);
                let route_now_unix =
                    u64::try_from(crate::response::current_unix_time()).unwrap_or(0);
                if session_scope.is_explicit {
                    state.session_active_route.record(
                        &session_id,
                        Some(&mode_session_id),
                        effective_route,
                        route_now_unix,
                    );
                }
                let _ = config.apply_route_judge_policy(effective_route);
                if enforcement_mode
                    == Some(
                        crate::hook_gateway::session_modes::EnforcementMode::SessionHeuristicsOnly,
                    )
                {
                    config.heuristics_only = true;
                }
            }
            // Never-attempted bindings, classified ONCE at resolution time so the
            // recorded reason/remaining reflects the skip decision (plan §5.4) and
            // terminal emission stays a pure write.
            let time_excluded_has_image_candidate =
                crate::request_analysis::time_excluded_covers_image_capable_with_discovery(
                    &config,
                    &time_excluded_entries,
                    &capability_snapshots,
                );
            let mut excluded_bindings = crate::handlers::classify_excluded_bindings(
                &state,
                time_excluded_entries,
                cooldown_excluded,
            );

            if providers.is_empty() {
                if all_bindings_disabled {
                    return crate::response::all_bindings_disabled_response(
                        route_canonical.as_deref().unwrap_or(&model),
                        WireProtocol::ChatCompletions,
                    );
                }
                if !time_excluded_names.is_empty() {
                    crate::handlers::record_exclusion_skips(
                        &state,
                        route_canonical.as_deref().unwrap_or(&model),
                        &excluded_bindings,
                        (1, crate::failover_log::FollowedBy::NoAttempt),
                    );
                    return time_exclusion_response(
                        route_canonical.as_deref().unwrap_or(&model),
                        false,
                        WireProtocol::ChatCompletions,
                    );
                }
                state.total_errors.fetch_add(1, Ordering::Relaxed);
                crate::handlers::image_plan::record_no_available_provider_failure(&state, &model);
                return upstream_failure_response(
                    "No available providers".to_string(),
                    config.upstream_timeouts.provider_health_cooldown_secs,
                    WireProtocol::ChatCompletions,
                );
            }

            // Build only the target-protocol variants that can affect a positive
            // context window in this resolved set. Dispatch will extend the snapshot
            // if a cooldown bypass restores a different target protocol.
            let context_request = crate::context_gate::ContextRequest::for_providers(
                WireProtocol::ChatCompletions,
                request_body_value.as_ref().unwrap_or(&empty_request),
                &providers,
            );
            let historical_fallback = crate::handlers::uses_historical_image_fallback(
                &config,
                WireProtocol::ChatCompletions,
                request_body_value.as_ref(),
            );
            let providers = if historical_fallback {
                providers
            } else {
                crate::handlers::gate_context_undersized(
                    &mut excluded_bindings,
                    providers,
                    &context_request,
                )
            };
            if providers.is_empty()
                && !request_body_value.as_ref().is_some_and(|body| {
                    crate::request_analysis::body_has_current_message_image(
                        WireProtocol::ChatCompletions,
                        body,
                    )
                })
            {
                return crate::handlers::text_exclusion_response(
                    &state,
                    &model,
                    route_canonical.as_deref().unwrap_or(&model),
                    &excluded_bindings,
                    config.upstream_timeouts.provider_health_cooldown_secs,
                    WireProtocol::ChatCompletions,
                );
            }

            let providers = crate::handlers::filter_required_capability_bindings(
                &config,
                route_canonical.as_deref().unwrap_or(&model),
                WireProtocol::ChatCompletions,
                request_body_value.as_ref(),
                &capability_snapshots,
                &mut excluded_bindings,
                providers,
            );

            // A strict structured-output request may only use bindings that
            // can prove the guarantee; fail closed rather than forward it as
            // best effort.
            let providers = match crate::handlers::filter_strict_output_bindings(
                route_canonical.as_deref().unwrap_or(&model),
                WireProtocol::ChatCompletions,
                request_body_value.as_ref(),
                &mut excluded_bindings,
                providers,
            ) {
                Ok(providers) => providers,
                Err(field) => {
                    crate::handlers::record_exclusion_skips(
                        &state,
                        route_canonical.as_deref().unwrap_or(&model),
                        &excluded_bindings,
                        (1, crate::failover_log::FollowedBy::NoAttempt),
                    );
                    return crate::handlers::strict_output_unsatisfied_response(
                        WireProtocol::ChatCompletions,
                        field,
                    );
                }
            };

            let (plan, bypass_engaged, mut bypass_guard, bypassed_time_excluded) =
                match crate::handlers::image_plan::resolve_image_plan_with_gate(
                    &state,
                    &config,
                    &model,
                    route_canonical.as_deref(),
                    unfiltered_has_capable,
                    &providers,
                    &capability_snapshots,
                    time_excluded_has_image_candidate,
                    &excluded_bindings,
                    request_body_value.as_ref(),
                    WireProtocol::ChatCompletions,
                )
                .await
                {
                    crate::handlers::image_plan::PlanResolution::Plan {
                        plan,
                        bypass_engaged,
                        bypass_guard,
                        bypassed_time_excluded,
                    } => (plan, bypass_engaged, bypass_guard, bypassed_time_excluded),
                    crate::handlers::image_plan::PlanResolution::Early(response) => {
                        return response;
                    }
                };
            if bypass_engaged {
                excluded_bindings.suppress_cooldown_skips_for_bypass();
                excluded_bindings.time_window = bypassed_time_excluded;
            }
            retry_controller
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .defer_resolution_skips(&excluded_bindings, 1);

            let client_stream_requested = request_body_value.as_ref().is_some_and(stream_requested);
            let pending_context_overflow = std::sync::Arc::new(std::sync::Mutex::new(None));
            let upstream_dispatched =
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            if let Some(guard) = bypass_guard.as_mut() {
                guard.bind_dispatched_flag(upstream_dispatched.clone());
            }
            let mut outcome = crate::image_routing::execute_image_routing_plan(
                &plan,
                WireProtocol::ChatCompletions,
                request_body_value.as_ref(),
                |provider_list, record_health, body_value, next_stage_providers| {
                    let state = state.clone();
                    let headers = headers.clone();
                    let forward_body = forward_body.clone();
                    let request_body_value = request_body_value.clone();
                    let timeouts = config.upstream_timeouts.clone();
                    let prompt_caching = config.prompt_caching.clone();
                    let mut virtual_context = config.effective_virtual_context().clone();
                    if !session_scope.is_explicit {
                        virtual_context.paging_enabled = false;
                    }
                    let principal_key = crate::response::authenticated_principal_key(&headers);
                    let vctx_session_id =
                        crate::virtual_context::scoped_virtual_context_session_key(
                            &principal_key,
                            &session_id,
                        );
                    let max_incomplete_event_bytes = config.streaming.max_incomplete_event_bytes;
                    let retry_policy = retry_policy.clone();
                    let retry_controller = retry_controller.clone();
                    let provider_list = provider_list.to_vec();
                    let record_health = record_health.to_vec();
                    let next_stage_providers = next_stage_providers.to_vec();
                    let parameter_support = crate::request_analysis::parameter_support_map(
                        &config,
                        provider_list.iter().chain(next_stage_providers.iter()),
                        &capability_snapshots,
                    );
                    let pending_context_overflow = pending_context_overflow.clone();
                    let upstream_dispatched = upstream_dispatched.clone();
                    let route_label = route_canonical.clone().unwrap_or_else(|| model.clone());
                    let excluded_bindings = excluded_bindings.clone();
                    async move {
                        let stage_context_request = context_request.for_stage_providers(
                            WireProtocol::ChatCompletions,
                            request_body_value.as_ref(),
                            body_value.as_ref(),
                            &provider_list,
                        );
                        let body = body_value.as_ref().or(request_body_value.as_ref());
                        let forward_body_for_call = body
                            .and_then(|v| serde_json::to_vec(v).ok())
                            .unwrap_or_else(|| forward_body.clone());
                        try_chat_providers(
                            &state,
                            &timeouts,
                            &prompt_caching,
                            &virtual_context,
                            &vctx_session_id,
                            max_incomplete_event_bytes,
                            config.enabled,
                            &retry_policy,
                            &retry_controller,
                            &route_label,
                            &provider_list,
                            &record_health,
                            &excluded_bindings,
                            &parameter_support,
                            &headers,
                            &forward_body_for_call,
                            body,
                            stage_context_request,
                            client_stream_requested,
                            &next_stage_providers,
                            &pending_context_overflow,
                            &upstream_dispatched,
                        )
                        .await
                    }
                },
            )
            .await;

            if let Some(pending) = pending_context_overflow
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take()
            {
                pending.record_exhausted(&state, route_canonical.as_deref().unwrap_or(&model));
                retry_controller
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .note_terminal_attempt(crate::failover_log::FollowedBy::Exhausted);
                crate::handlers::record_terminal_skips(
                    &state,
                    route_canonical.as_deref().unwrap_or(&model),
                    &retry_controller,
                );
                outcome =
                    crate::image_routing::ImageRoutingOutcome::Success(pending.into_forwarded());
            }

            let forwarded = match outcome {
                crate::image_routing::ImageRoutingOutcome::Success(result) => result,
                crate::image_routing::ImageRoutingOutcome::NoCapableAvailable {
                    attempts,
                    marker,
                } => {
                    crate::handlers::record_terminal_skips(
                        &state,
                        route_canonical.as_deref().unwrap_or(&model),
                        &retry_controller,
                    );
                    return crate::handlers::image_plan::no_capable_available_response(
                        &state,
                        &model,
                        &attempts,
                        marker,
                        bypass_engaged,
                        config.upstream_timeouts.provider_health_cooldown_secs,
                        WireProtocol::ChatCompletions,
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
                        let class =
                            mw_core::observability::usage_attachment::llm_error_class_from_status(
                                last.status,
                            );
                        state
                            .observability_store
                            .write()
                            .await
                            .record_llm_request_error_classified_for_route(
                                &last.provider,
                                route_canonical.as_deref().unwrap_or(&model),
                                route_canonical.as_deref().or(route_key.as_deref()),
                                if last.model.is_empty() {
                                    &model
                                } else {
                                    &last.model
                                },
                                current_unix_time(),
                                class,
                            );
                        if let Some(kind) =
                            crate::extensions::context::classify_upstream_health_failure(
                                Some(last.status),
                                &error,
                            )
                        {
                            state.extension_runner.try_enqueue_session_health(
                                crate::extensions::context::SessionHealthEvent {
                                    kind,
                                    session_id: session_id.clone(),
                                    harness: session_scope
                                        .client_identity
                                        .as_deref()
                                        .map(|id| id.client.clone()),
                                    client_context: client_context.clone(),
                                    provider: Some(last.provider.clone()),
                                    model: Some(model.clone()),
                                    detail: Some(format!("upstream_status:{:?}", last.status)),
                                    approval_wait_ms: None,
                                    timestamp: chrono::Utc::now().to_rfc3339(),
                                },
                            );
                        }
                    }
                    crate::handlers::record_terminal_skips(
                        &state,
                        route_canonical.as_deref().unwrap_or(&model),
                        &retry_controller,
                    );
                    return crate::handlers::image_plan::all_providers_failed_response(
                        &state,
                        &model,
                        &error,
                        &attempts,
                        marker,
                        crate::retry::terminal_retry_after_secs(&config, retry_after_secs),
                        WireProtocol::ChatCompletions,
                        failure.as_ref(),
                    );
                }
                crate::image_routing::ImageRoutingOutcome::InvalidRequest { message, .. } => {
                    crate::handlers::record_context_skips_for_invalid_request(
                        &state,
                        route_canonical.as_deref().unwrap_or(&model),
                        &retry_controller,
                    );
                    return super::request_errors::invalid_request_response(
                        WireProtocol::ChatCompletions,
                        &message,
                    );
                }
                crate::image_routing::ImageRoutingOutcome::ContextExcluded => {
                    crate::handlers::record_terminal_skips(
                        &state,
                        route_canonical.as_deref().unwrap_or(&model),
                        &retry_controller,
                    );
                    return crate::response::context_exclusion_response(
                        route_canonical.as_deref().unwrap_or(&model),
                        WireProtocol::ChatCompletions,
                    );
                }
            };
            let trace_id = Uuid::new_v4();
            let ChatForwardResult {
                response,
                entry,
                request_body,
                protocol,
                bridged,
                thinking_strip_retry: _,
                transport_flip: _,
                context_fit,
                health_outcome,
            } = forwarded;
            crate::handlers::record_answered_request_for_route(
                &state,
                RoutedRequest {
                    recorded_at: current_unix_time(),
                    route: route_canonical.as_deref().unwrap_or(&model).to_owned(),
                    model: crate::forward::upstream_request_model(&entry, &model).into(),
                    provider: entry.name.clone(),
                    session_id: session_scope.is_explicit.then(|| session_id.clone()),
                },
                route_canonical.as_deref().or(route_key.as_deref()),
                &response,
                request_body.as_ref(),
                bridged,
            )
            .await;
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
            let resolved_wrapper = crate::response::runtime_wrapper_for_request(
                &config,
                mw_core::config::ClientOs::host(),
                Some(&wrapper_credentials),
                session_scope.wrapper_peer.peer_id.as_deref(),
                session_scope
                    .client_identity
                    .as_deref()
                    .and_then(|identity| identity.host.as_deref()),
                session_scope.wrapper_peer.remote_ip,
            );
            let wrapper_peer = session_scope
                .wrapper_peer
                .clone()
                .with_resolved(&resolved_wrapper);
            let context = ProviderResponseContext {
                allocation_view,
                parser_format: protocol.response_parser_format(&entry),
                leakage,
                behavioral_detector,
                response,
                entry: &entry,
                config: &config,
                request_body: request_body.as_ref(),
                dlp_notice,
                route_canonical,
                route_key,
                session_id,
                trace_id,
                pipeline: template.clone(),
                context_fit,
                wrapper: resolved_wrapper.wrapper,
                judge_concurrency: state.judge_concurrency.clone(),
                audit_store: state.audit_store.clone(),
                observability_store: Some(state.observability_store.clone()),
                trace_store: None,
                session_replay_store: None,
                error_store: Some(state.error_store.clone()),
                total_blocks: Some(state.total_blocks.clone()),
                approvals_runtime: Some(state.approvals_runtime.clone()),
                provider_credentials: Some(provider_credentials),
                wrapper_credentials: Some(wrapper_credentials),
                logging_snapshot: Some(logging_snapshot),
                approvals_kill_switch: Some(state.kill_switch.clone()),
                approvals_entitled: Some(state.approvals_entitled.clone()),
                session_denial_tracker: (!config.audit_only)
                    .then(|| state.session_denial_tracker.clone()),
                session_is_explicit: session_scope.is_explicit,
                judge_client_root: session_scope.judge_client_root.clone(),
                client_identity: session_scope.client_identity.clone(),
                client_context,
                wrapper_peer,
                approval_scope: session_scope.approval_scope.clone(),
                enforcement_mode,
                served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
                health_outcome,
            };
            if bridged {
                provider_response_bridged(
                    context,
                    protocol,
                    WireProtocol::ChatCompletions,
                    &model,
                    request_body_value.as_ref().is_some_and(stream_requested),
                )
                .await
            } else {
                provider_response(context).await
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_chat_providers(
    state: &AppState,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    prompt_caching: &mw_core::config::PromptCachingConfig,
    virtual_context: &mw_core::config::VirtualContextPolicy,
    session_id: &str,
    max_incomplete_event_bytes: usize,
    safety_enabled: bool,
    retry_policy: &crate::retry::RetryPolicy,
    retry_controller: &std::sync::Arc<std::sync::Mutex<crate::retry::RetryController>>,
    route_model: &str,
    providers: &[ProviderEntry],
    record_health: &[bool],
    excluded_bindings: &crate::failover_log::ExcludedBindings,
    parameter_support: &std::collections::HashMap<
        (String, u32),
        crate::request_analysis::BindingParameterSupport,
    >,
    headers: &HeaderMap,
    forward_body: &[u8],
    request_body: Option<&Value>,
    context_request: crate::context_gate::ContextRequest,
    client_stream_requested: bool,
    next_stage_providers: &[ProviderEntry],
    pending_context_overflow: &std::sync::Arc<
        std::sync::Mutex<Option<crate::handlers::PendingContextOverflow<ChatForwardResult>>>,
    >,
    upstream_dispatched: &std::sync::atomic::AtomicBool,
) -> Result<ChatForwardResult, crate::image_routing::ImageAttemptChain> {
    // Re-apply the exact same request budget to bindings restored by the
    // health-cooldown bypass.
    let mut excluded_bindings = excluded_bindings.clone();
    let context_count_before = excluded_bindings.context.len();
    let stage_providers = crate::handlers::gate_context_undersized(
        &mut excluded_bindings,
        providers.to_vec(),
        &context_request,
    );
    let providers: &[ProviderEntry] = &stage_providers;
    if let Some(chain) = crate::handlers::observe_dispatch_context_gate(
        retry_controller,
        &excluded_bindings.context,
        context_count_before,
        providers.is_empty(),
    ) {
        return Err(chain);
    }
    let mut last_failure = None;
    let mut attempts: Vec<crate::image_routing::ImageAttempt> = Vec::new();
    let failover_eligible_route = providers.len() > 1;
    let context_failover_eligible = failover_eligible_route || !next_stage_providers.is_empty();
    // Latest real upstream failure. This anchors deferred skip records even
    // when policy deliberately suppresses a single-binding attempt row.
    let mut terminal: Option<crate::failover_log::FollowedBy> = None;
    loop {
        let pass = retry_controller
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pass();
        for (attempt_index, entry) in providers.iter().enumerate() {
            // Pass ≥ 2 budget gate + pruning: attempts stop once the
            // wall-clock deadline is consumed (so a started pass cannot
            // extend the request by N× per-attempt timeouts), and providers
            // ledgered dead are skipped in every stage and pass; pass ≥ 2
            // additionally skips bindings that are not yet due (§4.3).
            let now = std::time::Instant::now();
            let (dead, due) = {
                let mut controller = retry_controller.lock().unwrap_or_else(|e| e.into_inner());
                if pass > 1 && controller.elapsed() >= retry_policy.deadline {
                    break;
                }
                (
                    pass > 1 && controller.observe_dead_skip(entry),
                    controller.is_due(&entry.name, entry.account_ref.as_deref(), now),
                )
            };
            if dead || (pass > 1 && !due) {
                continue;
            }
            let attempt_started = std::time::Instant::now();
            // Key-rotation pool (megaplan W4.1): every attempt consumes the
            // pool member at `key_index`. A key-shaped failure advances to
            // the sibling key IN PLACE (no binding hop, no binding cooldown,
            // no ledger write); host-shaped failures or an exhausted pool
            // fall through to the binding-failure path below.
            let pool: Vec<String> = if entry.api_keys.is_empty() {
                vec![entry.api_key.clone()]
            } else {
                entry.api_keys.clone()
            };
            let key_scope = crate::key_rotation::scope_key(&entry.endpoint, &entry.name);
            let Some(mut key_index) = crate::handlers::select_pool_key_for_attempt(
                state,
                retry_policy,
                retry_controller,
                entry,
                providers,
                attempt_index,
                pass,
                &pool,
                attempt_started,
            ) else {
                // Every key of this binding is cooling — skip the binding
                // this pass (earliest wake time synced into RetryController).
                continue;
            };
            'keys: loop {
                let mut keyed = entry.clone();
                keyed.api_key = pool[key_index].clone();
                let key_index_u32 = key_index as u32;
                let support = parameter_support
                    .get(&(entry.name.clone(), entry.priority))
                    .copied()
                    .unwrap_or_default();
                let forward_result = {
                    let mut on_dispatch = || {
                        upstream_dispatched.store(true, Ordering::Relaxed);
                        if let Some(pending) = pending_context_overflow
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .take()
                        {
                            pending.record_retry(state, route_model, &mut attempts, &mut terminal);
                        }
                    };
                    forward_chat_completion(
                        state,
                        timeouts,
                        prompt_caching,
                        safety_enabled.then_some(virtual_context),
                        session_id,
                        max_incomplete_event_bytes,
                        &keyed,
                        &support,
                        headers.clone(),
                        forward_body,
                        request_body,
                        &mut on_dispatch,
                    )
                    .await
                };
                let inspect_outcome = match forward_result {
                    Ok(mut forwarded) => {
                        let next_key_for_opening = state.key_cooldowns.next_live_key_index(
                            &key_scope,
                            entry.account_ref.as_deref(),
                            &pool,
                            key_index + 1,
                            std::time::Instant::now(),
                        );
                        let has_sibling_for_opening = next_key_for_opening < pool.len();
                        let record_health_flag =
                            record_health.get(attempt_index).copied().unwrap_or(true);
                        match crate::handlers::inspect_opening_or_precollect_sse(
                            state,
                            timeouts,
                            retry_policy,
                            entry,
                            &mut forwarded.response,
                            forwarded.protocol,
                            WireProtocol::ChatCompletions,
                            forwarded.bridged,
                            client_stream_requested,
                            failover_eligible_route,
                            !next_stage_providers.is_empty(),
                            has_sibling_for_opening,
                            record_health_flag,
                            safety_enabled,
                        )
                        .await
                        {
                            crate::handlers::OpeningOrPrecollectOutcome::Proceed {
                                heal_eligible,
                            } => Ok((forwarded, heal_eligible)),
                            crate::handlers::OpeningOrPrecollectOutcome::UpstreamFailure(err) => {
                                Err(BridgeError::Upstream(err))
                            }
                            crate::handlers::OpeningOrPrecollectOutcome::ContextOverflowFailover(
                                err,
                            ) => {
                                let now = std::time::Instant::now();
                                retry_controller
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .mark_dead_for_request(
                                        &entry.name,
                                        entry.account_ref.as_deref(),
                                        now,
                                    );
                                let more_in_route =
                                    attempt_index + 1 < providers.len() || !next_stage_providers.is_empty();
                                let followed_by = if more_in_route {
                                    crate::failover_log::FollowedBy::Retried
                                } else {
                                    crate::failover_log::FollowedBy::Exhausted
                                };
                                if failover_eligible_route {
                                    state.failover_log.record(
                                        route_model,
                                        &entry.name,
                                        entry.priority,
                                        &entry.model,
                                        crate::failover_log::FailoverOutcome::classify_upstream_error(
                                            err.message(),
                                        ),
                                        err.message(),
                                        attempt_started.elapsed().as_millis() as u64,
                                        followed_by,
                                        Some(key_index_u32),
                                        pass,
                                    );
                                }
                                terminal = Some(followed_by);
                                attempts.push(crate::image_routing::ImageAttempt {
                                    provider: entry.name.clone(),
                                    model: entry.model.trim().to_string(),
                                    error: err.message().to_string(),
                                    status: err.status,
                                });
                                last_failure = Some(err);
                                break 'keys;
                            }
                        }
                    }
                    Err(err) => Err(err),
                };
                match inspect_outcome {
                    Ok((mut forwarded, heal_eligible)) => {
                        // Reactive 400 floor (megaplan W5.2): a buffered 400
                        // whose body matches a context-overflow signature, or
                        // rejects the request's own tool schema (B1), kills
                        // the binding FOR THIS REQUEST ONLY (request size and
                        // tools vary — no cross-request cooldown, no quota
                        // strike) and the next binding is tried. Strip-retry
                        // has already consumed its own 400s inside the
                        // bridge; ambiguous 400s fall through verbatim.
                        if context_failover_eligible
                            && forwarded.response.status == 400
                            && let crate::forward::ForwardedBody::Bytes(body_bytes) =
                                &forwarded.response.body
                            && let Some(cause) = crate::handlers::RequestShaped400::of(
                                body_bytes,
                                forwarded.request_body.as_ref(),
                            )
                        {
                            let now = std::time::Instant::now();
                            crate::handlers::record_bridge_retry_metadata(
                                state,
                                route_model,
                                &keyed,
                                forwarded.thinking_strip_retry.as_ref(),
                                forwarded.transport_flip.as_ref(),
                                attempt_started.elapsed().as_millis() as u64,
                                false,
                                key_index_u32,
                                pass,
                                context_failover_eligible,
                            );
                            retry_controller
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .mark_dead_for_request(
                                    &entry.name,
                                    entry.account_ref.as_deref(),
                                    now,
                                );
                            *pending_context_overflow
                                .lock()
                                .unwrap_or_else(|error| error.into_inner()) =
                                Some(crate::handlers::PendingContextOverflow::new(
                                    ChatForwardResult {
                                        health_outcome: None,
                                        ..forwarded
                                    },
                                    entry,
                                    attempt_started,
                                    pass,
                                    key_index_u32,
                                    cause,
                                ));
                            // A request-shaped 400 is binding-shaped: every
                            // key of this binding would fail identically.
                            break 'keys;
                        }
                        let served_ok = (200..300).contains(&forwarded.response.status);
                        let bridge_retry_recorded = crate::handlers::record_bridge_retry_metadata(
                            state,
                            route_model,
                            &keyed,
                            forwarded.thinking_strip_retry.as_ref(),
                            forwarded.transport_flip.as_ref(),
                            attempt_started.elapsed().as_millis() as u64,
                            served_ok,
                            key_index_u32,
                            pass,
                            failover_eligible_route,
                        );
                        if failover_eligible_route && served_ok && !bridge_retry_recorded {
                            state.failover_log.record_served(
                                route_model,
                                &keyed.name,
                                keyed.priority,
                                &keyed.model,
                                forwarded.response.status,
                                attempt_started.elapsed().as_millis() as u64,
                                Some(key_index_u32),
                                pass,
                            );
                        }
                        forwarded.health_outcome = heal_eligible.then(|| {
                            crate::response::BindingHealthOutcomeTracker::new(
                                state,
                                timeouts,
                                retry_policy,
                                entry,
                                record_health.get(attempt_index).copied().unwrap_or(true),
                            )
                        });
                        return Ok(forwarded);
                    }
                    Err(BridgeError::InvalidRequest(msg)) => {
                        crate::handlers::note_terminal(retry_controller, terminal);
                        return Err(crate::image_routing::ImageAttemptChain {
                            attempts,
                            error: BridgeError::InvalidRequest(msg),
                        });
                    }
                    Err(BridgeError::UnsupportedParameter(msg)) => {
                        // The target wire cannot carry this control: the same
                        // terminal client error as a malformed request, with
                        // no attempt on any other binding.
                        crate::handlers::note_terminal(retry_controller, terminal);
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
                            &key_scope,
                            entry.account_ref.as_deref(),
                            &pool,
                            key_index + 1,
                            now,
                        );
                        let has_sibling = next_key < pool.len();
                        if key_shaped && has_sibling {
                            // Advance to the sibling key IN PLACE (megaplan
                            // W4.1): no binding cooldown, no ledger write, no
                            // strike — only the failed key cools down.
                            if record_health.get(attempt_index).copied().unwrap_or(true) {
                                crate::handlers::cool_failed_key(
                                    state,
                                    timeouts,
                                    retry_policy,
                                    &keyed,
                                    &error,
                                    now,
                                );
                            }
                            if failover_eligible_route {
                                state.failover_log.record(
                                    route_model,
                                    &keyed.name,
                                    keyed.priority,
                                    &keyed.model,
                                    crate::failover_log::FailoverOutcome::classify_upstream_error(
                                        error.message(),
                                    ),
                                    error.message(),
                                    attempt_started.elapsed().as_millis() as u64,
                                    crate::failover_log::FollowedBy::Retried,
                                    Some(key_index_u32),
                                    pass,
                                );
                            }
                            attempts.push(crate::image_routing::ImageAttempt {
                                provider: keyed.name.clone(),
                                model: keyed.model.trim().to_string(),
                                error: error.message().to_string(),
                                status: error.status,
                            });
                            // last_failure intentionally NOT set here: from this point the
                            // only exits are another key attempt (which overwrites it) or the
                            // binding-failure path (which assigns it) — provably unread.
                            key_index = next_key;
                            continue 'keys;
                        }
                        crate::handlers::record_binding_failure_with_pool(
                            state,
                            timeouts,
                            retry_policy,
                            retry_controller,
                            entry,
                            &keyed,
                            &pool,
                            &error,
                            record_health.get(attempt_index).copied().unwrap_or(true),
                            now,
                        );
                        // `Retried` means *planned at log time*: later candidates
                        // in this pass (alive + due) or a plannable future pass.
                        let more_in_pass = providers.iter().skip(attempt_index + 1).any(|later| {
                            if pass == 1 {
                                return true;
                            }
                            let controller =
                                retry_controller.lock().unwrap_or_else(|e| e.into_inner());
                            !controller.is_dead(&later.name, later.account_ref.as_deref())
                                && controller.is_due(&later.name, later.account_ref.as_deref(), now)
                        });
                        // `Retried` means another attempt will truly follow: a
                        // next pass the controller will actually schedule (a
                        // Continue decision — Exhausted/EarlyAbort mean the
                        // request terminates after this attempt, so `Exhausted`
                        // is logged even when passes nominally remain).
                        let future_pass_planned = retry_policy.enabled
                            && pass < retry_policy.max_passes
                            && matches!(
                                retry_controller
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .inter_pass_decision(retry_policy, providers, now),
                                crate::retry::PassDecision::Continue(_)
                            );
                        let followed_by = if more_in_pass || future_pass_planned {
                            crate::failover_log::FollowedBy::Retried
                        } else {
                            crate::failover_log::FollowedBy::Exhausted
                        };
                        let record_single_terminal = retry_policy.enabled
                            && (pass >= 2
                                || followed_by == crate::failover_log::FollowedBy::Exhausted);
                        let terminal_followed_by = if !failover_eligible_route
                            && record_single_terminal
                            && followed_by == crate::failover_log::FollowedBy::Exhausted
                        {
                            crate::failover_log::FollowedBy::TerminalEarlyAbort
                        } else {
                            followed_by
                        };
                        if failover_eligible_route {
                            state.failover_log.record(
                                route_model,
                                &entry.name,
                                entry.priority,
                                &entry.model,
                                crate::failover_log::FailoverOutcome::classify_upstream_error(
                                    error.message(),
                                ),
                                error.message(),
                                attempt_started.elapsed().as_millis() as u64,
                                followed_by,
                                Some(key_index_u32),
                                pass,
                            );
                        } else if record_single_terminal {
                            // Terminal attempt of a single-provider route: logged
                            // with a distinct outcome so the ride-through scenario
                            // stays observable (§4.6).
                            state.failover_log.record(
                                route_model,
                                &entry.name,
                                entry.priority,
                                &entry.model,
                                crate::failover_log::FailoverOutcome::classify_upstream_error(
                                    error.message(),
                                ),
                                error.message(),
                                attempt_started.elapsed().as_millis() as u64,
                                terminal_followed_by,
                                Some(key_index_u32),
                                pass,
                            );
                        }
                        terminal = Some(terminal_followed_by);
                        attempts.push(crate::image_routing::ImageAttempt {
                            provider: entry.name.clone(),
                            model: entry.model.trim().to_string(),
                            error: error.message().to_string(),
                            status: error.status,
                        });
                        last_failure = Some(error);
                        break 'keys;
                    }
                }
            }
        }
        // Next-pass decision (§4.3): sleep to the earliest survivor, abort
        // early when nothing is schedulable, or fall through to the terminal.
        let decision = {
            let controller = retry_controller.lock().unwrap_or_else(|e| e.into_inner());
            controller.inter_pass_decision(retry_policy, providers, std::time::Instant::now())
        };
        match decision {
            crate::retry::PassDecision::Continue(wait) => {
                tokio::time::sleep(wait).await;
                retry_controller
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .advance_pass();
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
    // Explain the bindings that never got an attempt before the terminal
    // response ships: without this, "All providers failed" is ambiguous
    // whenever time-window rules or cooldowns shrank the effective chain.
    crate::handlers::note_terminal(retry_controller, terminal);
    Err(crate::image_routing::ImageAttemptChain {
        attempts,
        error: BridgeError::Upstream(
            // Sentinel only reached when a non-empty provider list yielded no
            // attempts (e.g. every candidate pre-cleared); attempts stay empty,
            // so handlers keep the zero-candidate 400 contract.
            last_failure.unwrap_or_else(|| "No available providers".to_string().into()),
        ),
    })
}

#[allow(clippy::too_many_arguments)]
async fn forward_chat_completion(
    state: &AppState,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    prompt_caching: &mw_core::config::PromptCachingConfig,
    virtual_context: Option<&mw_core::config::VirtualContextPolicy>,
    session_id: &str,
    max_incomplete_event_bytes: usize,
    entry: &ProviderEntry,
    support: &crate::request_analysis::BindingParameterSupport,
    headers: HeaderMap,
    forward_body: &[u8],
    request_body: Option<&Value>,
    on_dispatch: &mut (dyn FnMut() + Send),
) -> Result<ChatForwardResult, BridgeError> {
    let body = request_body.cloned().map(Ok).unwrap_or_else(|| {
        serde_json::from_slice(forward_body).map_err(|error| {
            BridgeError::Upstream(format!("invalid Chat Completions request JSON: {error}").into())
        })
    })?;
    // Learned-transport flips are suppressed while the kill switch is
    // active (megaplan W6.1); the license lock already gates entry above.
    let allow_transport_flip = !state.kill_switch.is_active().await;
    let headers = super::upstream_headers(state, entry, headers, &body).await;
    let http_client = state.live_provider_http_client(timeouts.connect_timeout_secs);
    let forwarded = forward_protocol_request_with_settings(
        &http_client,
        &state.error_store,
        timeouts,
        entry,
        crate::forward::DispatchSettings {
            support,
            prompt_caching: Some(prompt_caching),
            virtual_context: virtual_context.map(|policy| crate::forward::VirtualContextDispatch {
                store: state.virtual_context.as_ref(),
                policy,
                session_key: session_id,
            }),
            max_incomplete_event_bytes: Some(max_incomplete_event_bytes),
        },
        headers,
        WireProtocol::ChatCompletions,
        body,
        allow_transport_flip,
        on_dispatch,
    )
    .await?;
    Ok(ChatForwardResult {
        response: forwarded.response,
        entry: entry.clone(),
        request_body: Some(forwarded.request_body),
        protocol: forwarded.protocol,
        bridged: forwarded.bridged,
        thinking_strip_retry: forwarded.thinking_strip_retry,
        transport_flip: forwarded.transport_flip,
        context_fit: forwarded.context_fit,
        health_outcome: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ec1_chat_rejects_invalid_body_id_before_route_lookup() {
        let mut config = mw_core::config::ModelWardenConfig::default_valid();
        config.api_key = "test-key".into();
        let state = crate::server::test_state(config);
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/json".parse().unwrap());
        headers.insert("authorization", "Bearer test-key".parse().unwrap());

        let bad_body = Bytes::from_static(
            br#"{"model":"gpt-4","id":"../bad/","messages":[{"role":"user","content":"hi"}]}"#,
        );
        let resp =
            handle_chat_completion(State(state.clone()), None, headers.clone(), bad_body).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["error"]["type"], "invalid_request_error");
        assert!(
            json["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("Invalid id"),
            "unexpected error body: {json}"
        );

        let valid_body = Bytes::from_static(
            br#"{"model":"unconfigured-route","id":"chatcmpl-ok_1.2:a","messages":[{"role":"user","content":"hi"}]}"#,
        );
        let resp = handle_chat_completion(State(state), None, headers, valid_body).await;
        let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains("Invalid id"),
            "valid chat id must pass EC-1 boundary validation: {text}"
        );
    }
}
