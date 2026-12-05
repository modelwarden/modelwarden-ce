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

use crate::auth::{extract_model, validate_api_key};
use crate::protocol_bridge::{
    BridgeError, WireProtocol, forward_protocol_request_with_support, stream_requested,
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
}

pub async fn handle_chat_completion(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // The complete request is a large async state machine. Keep it on the
    // heap across polls so debug worker stacks do not hold nested copies.
    Box::pin(chat_completion(state, headers, body)).await
}

async fn chat_completion(state: AppState, headers: HeaderMap, body: Bytes) -> Response {
    if state.kill_switch.is_active().await {
        return crate::response::kill_switch_response(WireProtocol::ChatCompletions);
    }

    let (
        mut config,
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

    // Capture the per-request retry budget at the original constructor
    // site, before parsing/preprocessing. The one binding is attached
    // later without resetting that start time.
    let retry_policy = crate::retry::RetryPolicy::from_config(&config.upstream_retry);
    let retry_started = std::time::Instant::now();

    let Some(model) = extract_model(&body) else {
        return super::request_errors::invalid_request_response(
            WireProtocol::ChatCompletions,
            "Missing or invalid model field",
        );
    };
    let mut request_body_value = serde_json::from_slice::<serde_json::Value>(&body).ok();
    if let Some(request_body) = request_body_value.as_ref()
        && let Err(error) = validate_request_images(WireProtocol::ChatCompletions, request_body)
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
    let session_scope = session_scope_from_headers(
        &headers,
        &model,
        request_body_value.as_ref().unwrap_or(&empty_request),
    );
    let session_id = session_scope.session_id.clone();
    // A session or global mode applies to this /v1 path too. The resolver takes
    // the ledger key, so the client's id is keyed here.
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
                WireProtocol::ChatCompletions,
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
        crate::tool_def_inspect::inspect_and_inject_with(
            state.tool_def_inspector.as_ref(),
            request_body,
        );
    }

    state
        .total_sessions
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    // Resolve after request preflight. The resolver pairs the current route
    // config with its credentials; the response pipeline below keeps the
    // safety and Judge resources captured for this request.
    let binding = match crate::route::resolve_single_route(&state, &model).await {
        crate::route::SingleRouteResolution::NoMatch => {
            return super::request_errors::no_route_response(WireProtocol::ChatCompletions);
        }
        crate::route::SingleRouteResolution::MatchedUnavailable { .. } => {
            state.total_errors.fetch_add(1, Ordering::Relaxed);
            crate::handlers::image_plan::record_no_available_provider_failure(&state, &model);
            return upstream_failure_response(
                "No available providers".to_string(),
                config.upstream_timeouts.provider_health_cooldown_secs,
                WireProtocol::ChatCompletions,
            );
        }
        crate::route::SingleRouteResolution::ScheduleExcluded { facts, binding } => {
            let route_label = facts.identity.canonical.as_deref().unwrap_or(&model);
            crate::handlers::record_single_skip(
                &state,
                route_label,
                &binding,
                crate::failover_log::SkipReason::TimeWindow,
                (1, crate::failover_log::FollowedBy::NoAttempt),
            );
            return time_exclusion_response(route_label, false, WireProtocol::ChatCompletions);
        }
        crate::route::SingleRouteResolution::Admitted(binding) => binding,
    };
    // extract_model succeeded on these same bytes. Preprocessing only
    // mutates that parsed value, so this is the admitted request body.
    let preparation = crate::handlers::prepare_generation_binding(
        &config,
        WireProtocol::ChatCompletions,
        binding,
        request_body_value
            .clone()
            .expect("model extraction requires a JSON request"),
    );
    let prepared = match preparation {
        Ok(prepared) => {
            if let Some(warning) = &prepared.capability_warning {
                tracing::warn!(
                    route = %prepared.binding.facts().identity.canonical.as_deref().unwrap_or(&model),
                    capabilities = ?warning.required,
                    "configured binding explicitly lacks a requested ordinary capability; this check is advisory"
                );
            }
            prepared
        }
        Err(crate::handlers::GenerationPreparationRefusal::Context {
            facts,
            binding,
            skip,
            capability_warning,
        }) => {
            let route_label = facts.identity.canonical.as_deref().unwrap_or(&model);
            if let Some(warning) = capability_warning {
                tracing::warn!(route = %route_label, capabilities = ?warning.required,
                    "configured binding explicitly lacks a requested ordinary capability; this check is advisory");
            }
            crate::handlers::record_single_skip(
                &state,
                route_label,
                &binding,
                skip.into(),
                (1, crate::failover_log::FollowedBy::NoAttempt),
            );
            return crate::response::context_exclusion_response(
                route_label,
                WireProtocol::ChatCompletions,
            );
        }
        Err(crate::handlers::GenerationPreparationRefusal::Strict {
            facts,
            binding,
            field,
            prior_context_skip,
            capability_warning,
        }) => {
            let route_label = facts.identity.canonical.as_deref().unwrap_or(&model);
            if let Some(warning) = capability_warning {
                tracing::warn!(route = %route_label, capabilities = ?warning.required,
                    "configured binding explicitly lacks a requested ordinary capability; this check is advisory");
            }
            // Context exclusion preceded strict refusal in the original
            // ordering. Preserve its actual reason rather than inventing
            // an unproven-strict skip for an already excluded binding.
            let reason = prior_context_skip
                .map(Into::into)
                .unwrap_or(crate::failover_log::SkipReason::StrictResponseFormatUnproven { field });
            crate::handlers::record_single_skip(
                &state,
                route_label,
                &binding,
                reason,
                (1, crate::failover_log::FollowedBy::NoAttempt),
            );
            return crate::handlers::strict_output_unsatisfied_response(
                WireProtocol::ChatCompletions,
                field,
            );
        }
        Err(crate::handlers::GenerationPreparationRefusal::UnsupportedCurrentImage {
            facts,
            capability_warning,
            ..
        }) => {
            if let Some(warning) = capability_warning {
                let route_label = facts.identity.canonical.as_deref().unwrap_or(&model);
                tracing::warn!(route = %route_label, capabilities = ?warning.required,
                    "configured binding explicitly lacks a requested ordinary capability; this check is advisory");
            }
            return crate::handlers::image_plan::legacy_no_provider_400(
                &state,
                &model,
                WireProtocol::ChatCompletions,
            );
        }
    };
    let route_canonical = prepared.binding.facts().identity.canonical.clone();
    let mut retry_controller = crate::retry::RetryController::new_at(
        retry_started,
        crate::route::BindingDiagnostic::from(prepared.binding.entry()),
    );

    let result = try_chat_binding(
        &state,
        &config.upstream_timeouts,
        &retry_policy,
        &mut retry_controller,
        &prepared,
        &headers,
    )
    .await;
    let outcome =
        crate::image_routing::classify_single_binding_result(prepared.image.failure_family, result);

    let forwarded = match outcome {
        crate::image_routing::ImageRoutingOutcome::Success(result) => {
            // Preserve the forwarded-response heal independently of
            // the selected image attempt's failure-health-write flag.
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
                WireProtocol::ChatCompletions,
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
                WireProtocol::ChatCompletions,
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
                WireProtocol::ChatCompletions,
            );
        }
    };
    // One selected-response correlation ID for downstream audit/error
    // metadata. This does not record a trace or create a trace span.
    let trace_id = Uuid::new_v4();
    let ChatForwardResult {
        response,
        entry,
        request_body,
        protocol,
        bridged,
        thinking_strip_retry: _,
        transport_flip: _,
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
        request_body: request_body.as_ref(),
        dlp_notice,
        route_canonical,
        session_id,
        trace_id,
        pipeline: template,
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
        session_denial_tracker: (!config.audit_only).then(|| state.session_denial_tracker.clone()),
        session_is_explicit: session_scope.is_explicit,
        judge_client_root: session_scope.judge_client_root.clone(),
        client_identity: session_scope.client_identity.clone(),
        enforcement_mode,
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

async fn try_chat_binding(
    state: &AppState,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    retry_policy: &crate::retry::RetryPolicy,
    retry: &mut crate::retry::RetryController,
    prepared: &crate::handlers::PreparedGeneration,
    headers: &HeaderMap,
) -> Result<ChatForwardResult, crate::image_routing::ImageAttemptChain> {
    use crate::failover_log::FollowedBy;
    let entry = prepared.binding.entry();
    let identity = &prepared.binding.facts().identity;
    let route_model = identity
        .canonical
        .as_deref()
        .unwrap_or(&identity.requested_model);
    // Preserve the old dispatch-level context check over the selected body.
    if let Some(skip) = crate::context_gate::context_skip(entry, &prepared.context) {
        retry.defer_skip(skip.into(), retry.pass());
        retry.note_terminal_disposition_if_absent(FollowedBy::NoAttempt);
        return Err(crate::image_routing::ImageAttemptChain {
            attempts: Vec::new(),
            error: BridgeError::ContextExcluded,
        });
    }
    let forward_body =
        serde_json::to_vec(&prepared.image.body).expect("prepared JSON request serializes");
    let mut last_failure = None;
    let mut attempts = Vec::new();
    let mut terminal = None;
    'passes: loop {
        let pass = retry.pass();
        let now = std::time::Instant::now();
        // Scheduling budget gates later passes only. Same-pass keys and
        // already-started waits keep their original timeout contract.
        if pass > 1 && retry.elapsed() >= retry_policy.deadline {
            break 'passes;
        }
        let dead = pass > 1 && retry.observe_dead_skip();
        let due = retry.is_due(now);
        if !dead && (pass == 1 || due) {
            // One binding's pass start remains the duration anchor for every
            // same-pass key attempt, as in the original driver.
            let attempt_started = std::time::Instant::now();
            let pool = if entry.api_keys.is_empty() {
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
            // If every key is already cooling, fall through to the one-state
            // pass decision. No recorded failure means EarlyAbort, not a retry.
            if key_index < pool.len() {
                'keys: loop {
                    let mut keyed = entry.clone();
                    keyed.api_key = pool[key_index].clone();
                    let key_index_u32 = key_index as u32;
                    let forward_result = forward_chat_completion(
                        state,
                        timeouts,
                        &keyed,
                        &prepared.parameter_support,
                        headers.clone(),
                        &forward_body,
                        Some(&prepared.image.body),
                    )
                    .await;
                    match forward_result {
                        Ok(forwarded) => {
                            let served_ok = (200..300).contains(&forwarded.response.status);
                            // The shared scalar helper retains only the baseline
                            // learned-transport new-entry diagnostic, never paid served rows.
                            crate::handlers::record_bridge_retry_metadata(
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
                            return Ok(forwarded);
                        }
                        Err(BridgeError::InvalidRequest(message)) => {
                            crate::handlers::note_terminal(retry, terminal);
                            return Err(crate::image_routing::ImageAttemptChain {
                                attempts,
                                error: BridgeError::InvalidRequest(message),
                            });
                        }
                        Err(BridgeError::UnsupportedParameter(message)) => {
                            crate::handlers::note_terminal(retry, terminal);
                            return Err(crate::image_routing::ImageAttemptChain {
                                attempts,
                                error: BridgeError::UnsupportedParameter(message),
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
                            let key_shaped = error.key_failure_class()
                                == crate::forward::KeyFailureClass::KeyShaped;
                            let next_key = state.key_cooldowns.next_live_key_index(
                                &entry.name,
                                entry.account_ref.as_deref(),
                                &pool,
                                key_index + 1,
                                now,
                            );
                            if key_shaped && next_key < pool.len() {
                                if prepared.image.record_health {
                                    crate::handlers::cool_failed_key(
                                        state,
                                        timeouts,
                                        retry_policy,
                                        &keyed,
                                        &error,
                                        now,
                                    );
                                }
                                // Single-binding key failures remain suppressed in
                                // the failover log; attempt diagnostics still record them.
                                attempts.push(crate::image_routing::ImageAttempt {
                                    provider: keyed.name.clone(),
                                    model: keyed.model.trim().to_string(),
                                    error: error.message().to_string(),
                                    status: error.status,
                                });
                                key_index = next_key;
                                continue 'keys;
                            }
                            if prepared.image.record_health {
                                crate::handlers::cool_failed_binding(
                                    state,
                                    timeouts,
                                    retry_policy,
                                    entry,
                                    &error,
                                    now,
                                );
                            }
                            retry.record_failure(
                                retry_policy,
                                &error,
                                now,
                                crate::retry::default_jitter_factor(),
                            );
                            let future_pass_planned = retry_policy.enabled
                                && pass < retry_policy.max_passes
                                && matches!(
                                    retry.inter_pass_decision(retry_policy, now),
                                    crate::retry::PassDecision::Continue(_)
                                );
                            let followed_by = if future_pass_planned {
                                FollowedBy::Retried
                            } else {
                                FollowedBy::Exhausted
                            };
                            let record_single_terminal = retry_policy.enabled
                                && (pass >= 2 || followed_by == FollowedBy::Exhausted);
                            let terminal_followed_by =
                                if record_single_terminal && followed_by == FollowedBy::Exhausted {
                                    FollowedBy::TerminalEarlyAbort
                                } else {
                                    followed_by
                                };
                            if record_single_terminal {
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
        }
        match retry.inter_pass_decision(retry_policy, std::time::Instant::now()) {
            crate::retry::PassDecision::Continue(wait) => {
                tokio::time::sleep(wait).await;
                retry.advance_pass();
            }
            crate::retry::PassDecision::Exhausted => break 'passes,
            crate::retry::PassDecision::EarlyAbort => {
                if !attempts.is_empty() {
                    state.early_abort_count.fetch_add(1, Ordering::Relaxed);
                }
                break 'passes;
            }
        }
    }
    crate::handlers::note_terminal(retry, terminal);
    Err(crate::image_routing::ImageAttemptChain {
        attempts,
        error: BridgeError::Upstream(
            last_failure.unwrap_or_else(|| "No available providers".to_string().into()),
        ),
    })
}

async fn forward_chat_completion(
    state: &AppState,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    entry: &ProviderEntry,
    support: &crate::request_analysis::BindingParameterSupport,
    headers: HeaderMap,
    forward_body: &[u8],
    request_body: Option<&Value>,
) -> Result<ChatForwardResult, BridgeError> {
    let body = request_body.cloned().map(Ok).unwrap_or_else(|| {
        serde_json::from_slice(forward_body).map_err(|error| {
            BridgeError::Upstream(format!("invalid Chat Completions request JSON: {error}").into())
        })
    })?;
    // Learned-transport flips are suppressed while the kill switch is
    // active.
    let allow_transport_flip = !state.kill_switch.is_active().await;
    let headers = super::upstream_headers(state, entry, headers, &body).await;
    let forwarded = forward_protocol_request_with_support(
        &state.http_client,
        &state.error_store,
        timeouts,
        entry,
        support,
        headers,
        WireProtocol::ChatCompletions,
        body,
        allow_transport_flip,
        &mut || {},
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, body::Body, http::Request, routing::post};
    use mw_core::config::{ModelWardenConfig, ProviderConfig};
    use serde_json::json;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::sync::RwLock;
    use tower::ServiceExt;

    struct TestUpstream(tokio::task::JoinHandle<()>);
    impl Drop for TestUpstream {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    // Exercise the real selected-response -> safety evaluation -> live audit
    // path. This correlation metadata does not depend on tracing entitlement
    // and never creates a span, trace store or trace endpoint.
    #[tokio::test]
    async fn free_selected_response_shares_one_non_nil_audit_correlation_id() {
        let sends = Arc::new(AtomicUsize::new(0));
        let upstream = Router::new().route("/v1/chat/completions", post({
            let sends = sends.clone();
            move || {
                let sequence = sends.fetch_add(1, Ordering::Relaxed);
                async move {
                    Json(json!({
                        "id": format!("correlation-response-{sequence}"),
                        "object": "chat.completion", "model": "fixture",
                        "choices": [{"index": 0, "message": {
                            "role": "assistant", "content": null,
                            "tool_calls": [
                                {"id": format!("correlation-{sequence}-a"), "type": "function",
                                 "function": {"name": "exec_command", "arguments": "{\"cmd\":\"printf baseline_a\"}"}},
                                {"id": format!("correlation-{sequence}-b"), "type": "function",
                                 "function": {"name": "exec_command", "arguments": "{\"cmd\":\"printf baseline_b\"}"}}
                            ]
                        }, "finish_reason": "tool_calls"}]
                    }))
                }
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let _upstream = TestUpstream(tokio::spawn(async move {
            axum::serve(listener, upstream).await.unwrap();
        }));
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = true;
        config.api_key = "chat-correlation-client-key".into();
        config.kill_switch.enabled = false;
        config.audit.log_allowed = true;
        config.audit.log_dir = directory.path().join("audit").display().to_string();
        config.logging.folder = directory.path().join("logs").display().to_string();
        config.route.clear();
        config.provider_accounts.clear();
        config.provider_models.clear();
        config.route.insert(
            "fixture".into(),
            vec![ProviderConfig {
                name: "correlation-receiver".into(),
                endpoint: format!("http://{address}/v1/chat/completions"),
                api_key: "synthetic-upstream-key".into(),
                model: "fixture".into(),
                ..ProviderConfig::default()
            }],
        );
        let state = crate::server::config_write_state(
            Arc::new(RwLock::new(config)),
            directory.path().join("config.json"),
        );
        let router = Router::new()
            .route("/v1/chat/completions", post(handle_chat_completion))
            .with_state(state.clone());
        let mut response_ids = Vec::new();
        for session in ["correlation-request-one", "correlation-request-two"] {
            let request = Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("authorization", "Bearer chat-correlation-client-key")
                .header("content-type", "application/json")
                .header("x-modelwarden-session", session)
                .body(Body::from(
                    json!({"model":"fixture", "stream":false,
                    "messages":[{"role":"user","content":"hello"}]})
                    .to_string(),
                ))
                .unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            // Finish the client body so all safety evaluations and live events
            // are observed before reading the store.
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let reply: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                reply["choices"][0]["message"]["tool_calls"]
                    .as_array()
                    .unwrap()
                    .len(),
                2
            );
            let events: Vec<_> = state
                .audit_store
                .events()
                .into_iter()
                .filter(|event| event.session_id == session && event.tool_name == "exec_command")
                .collect();
            assert_eq!(
                events.len(),
                2,
                "both selected-response tool evaluations must be auditable"
            );
            let correlation = events[0]
                .trace_id
                .expect("selected response has correlation metadata");
            assert!(!correlation.is_nil());
            assert!(
                events
                    .iter()
                    .all(|event| event.trace_id == Some(correlation)),
                "all evaluations from one selected response must keep the same ID"
            );
            response_ids.push(correlation);
        }
        assert_ne!(
            response_ids[0], response_ids[1],
            "different selected responses need different IDs"
        );
        assert_eq!(
            sends.load(Ordering::Relaxed),
            2,
            "exactly one physical send per request"
        );
    }
}
