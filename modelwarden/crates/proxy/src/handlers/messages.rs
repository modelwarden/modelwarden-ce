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

use crate::auth::{extract_model, validate_anthropic_api_key};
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

pub async fn handle_messages_completion(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // The complete request is a large async state machine. Keep it on the
    // heap across polls so debug worker stacks do not hold nested copies.
    Box::pin(messages_completion(state, headers, body)).await
}

async fn messages_completion(state: AppState, headers: HeaderMap, body: Bytes) -> Response {
    if state.kill_switch.is_active().await {
        return crate::response::kill_switch_response(WireProtocol::Messages);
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
            if !validate_anthropic_api_key(&headers, &config, &client_key) {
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

    // Keep the original per-request clock site before model parsing,
    // DLP and preprocessing; attach the one binding without resetting it.
    let retry_policy = crate::retry::RetryPolicy::from_config(&config.upstream_retry);
    let retry_started = std::time::Instant::now();

    let Some(model) = extract_model(&body) else {
        return super::request_errors::invalid_request_response(
            WireProtocol::Messages,
            "Missing or invalid model field",
        );
    };
    let mut request_body_value = serde_json::from_slice::<serde_json::Value>(&body).ok();
    if let Some(request_body) = request_body_value.as_ref()
        && let Err(error) = validate_request_images(WireProtocol::Messages, request_body)
    {
        return super::request_errors::invalid_request_response(
            WireProtocol::Messages,
            &error.to_string(),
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
                WireProtocol::Messages,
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
        return rate_limit_response(rate_limit_decision, WireProtocol::Messages);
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
                wire: WireProtocol::Messages,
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
                    &mw_core::types::ProviderFormat::Anthropic,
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
            return super::request_errors::no_route_response(WireProtocol::Messages);
        }
        crate::route::SingleRouteResolution::MatchedUnavailable { .. } => {
            state.total_errors.fetch_add(1, Ordering::Relaxed);
            crate::handlers::image_plan::record_no_available_provider_failure(&state, &model);
            return upstream_failure_response(
                "No available providers".to_string(),
                config.upstream_timeouts.provider_health_cooldown_secs,
                WireProtocol::Messages,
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
            return time_exclusion_response(route_label, false, WireProtocol::Messages);
        }
        crate::route::SingleRouteResolution::Admitted(binding) => binding,
    };
    // The same bytes already passed extract_model; preparation receives
    // the post-DLP/injection Messages value, not a reconstructed wire body.
    let preparation = crate::handlers::prepare_generation_binding(
        &config,
        WireProtocol::Messages,
        binding,
        request_body_value
            .clone()
            .expect("model extraction requires a JSON request"),
    );
    let (facts, warning) = match &preparation {
        Ok(prepared) => (
            prepared.binding.facts(),
            prepared.capability_warning.as_ref(),
        ),
        Err(
            crate::handlers::GenerationPreparationRefusal::Context {
                facts,
                capability_warning,
                ..
            }
            | crate::handlers::GenerationPreparationRefusal::Strict {
                facts,
                capability_warning,
                ..
            }
            | crate::handlers::GenerationPreparationRefusal::UnsupportedCurrentImage {
                facts,
                capability_warning,
                ..
            },
        ) => (facts, capability_warning.as_ref()),
    };
    if let Some(warning) = warning {
        tracing::warn!(
            route = %facts.identity.canonical.as_deref().unwrap_or(&model),
            capabilities = ?warning.required,
            "configured binding explicitly lacks a requested ordinary capability; this check is advisory"
        );
    }
    let prepared = match preparation {
        Ok(prepared) => prepared,
        Err(crate::handlers::GenerationPreparationRefusal::Context {
            facts,
            binding,
            skip,
            ..
        }) => {
            let route_label = facts.identity.canonical.as_deref().unwrap_or(&model);
            crate::handlers::record_single_skip(
                &state,
                route_label,
                &binding,
                skip.into(),
                (1, crate::failover_log::FollowedBy::NoAttempt),
            );
            return crate::response::context_exclusion_response(
                route_label,
                WireProtocol::Messages,
            );
        }
        Err(crate::handlers::GenerationPreparationRefusal::Strict {
            facts,
            binding,
            field,
            prior_context_skip,
            ..
        }) => {
            // Messages remains BestEffort under the shared classifier.
            // Handle the shared typed refusal without losing an earlier
            // context fact if a future classified request can produce it.
            let route_label = facts.identity.canonical.as_deref().unwrap_or(&model);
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
                WireProtocol::Messages,
                field,
            );
        }
        Err(crate::handlers::GenerationPreparationRefusal::UnsupportedCurrentImage { .. }) => {
            return crate::handlers::image_plan::legacy_no_provider_400(
                &state,
                &model,
                WireProtocol::Messages,
            );
        }
    };
    let route_canonical = prepared.binding.facts().identity.canonical.clone();
    let mut retry_controller = crate::retry::RetryController::new_at(
        retry_started,
        crate::route::BindingDiagnostic::from(prepared.binding.entry()),
    );

    let result = try_messages_binding(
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
            // The singleton forwards buffered client errors directly;
            // preserve existing success-path health/quota healing.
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
                WireProtocol::Messages,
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
                WireProtocol::Messages,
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
                WireProtocol::Messages,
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
                WireProtocol::Messages,
            );
        }
    };
    // Baseline selected-response audit/error correlation, without trace
    // recording, a span or a trace endpoint.
    let trace_id = Uuid::new_v4();
    let MessagesForwardResult {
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
            WireProtocol::Messages,
            &model,
            client_stream_requested,
        )
        .await
    } else {
        provider_response(context).await
    }
}

struct MessagesForwardResult {
    response: crate::forward::ForwardedResponse,
    entry: ProviderEntry,
    request_body: Value,
    protocol: WireProtocol,
    bridged: bool,
}

async fn try_messages_binding(
    state: &AppState,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    retry_policy: &crate::retry::RetryPolicy,
    retry: &mut crate::retry::RetryController,
    prepared: &crate::handlers::PreparedGeneration,
    headers: &HeaderMap,
) -> Result<MessagesForwardResult, crate::image_routing::ImageAttemptChain> {
    use crate::failover_log::FollowedBy;
    let entry = prepared.binding.entry();
    let identity = &prepared.binding.facts().identity;
    let route_model = identity
        .canonical
        .as_deref()
        .unwrap_or(&identity.requested_model);
    if let Some(skip) = crate::context_gate::context_skip(entry, &prepared.context) {
        retry.defer_skip(skip.into(), retry.pass());
        retry.note_terminal_disposition_if_absent(FollowedBy::NoAttempt);
        return Err(crate::image_routing::ImageAttemptChain {
            attempts: Vec::new(),
            error: BridgeError::ContextExcluded,
        });
    }
    let mut last_failure = None;
    let mut attempts = Vec::new();
    let mut terminal = None;
    'passes: loop {
        let pass = retry.pass();
        let now = std::time::Instant::now();
        if pass > 1 && retry.elapsed() >= retry_policy.deadline {
            break 'passes;
        }
        let dead = pass > 1 && retry.observe_dead_skip();
        let due = retry.is_due(now);
        if !dead && (pass == 1 || due) {
            // Preserve the original per-binding/pass duration anchor even
            // while rotating sibling keys in place.
            let attempt_started = std::time::Instant::now();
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
            // Precooled keys cause no failure/ledger write. In particular,
            // a None retry state remains EarlyAbort at the pass decision.
            if key_index < pool.len() {
                'keys: loop {
                    let mut keyed = entry.clone();
                    keyed.api_key = pool[key_index].clone();
                    let key_index_u32 = key_index as u32;
                    // Preparation owns the same parsed Messages body that the
                    // model check admitted; keep one clone per key send.
                    let request_body = prepared.image.body.clone();
                    // Learned-transport flips retain their existing live kill
                    // switch check.
                    let allow_transport_flip = !state.kill_switch.is_active().await;
                    let attempt_headers =
                        super::upstream_headers(state, &keyed, headers.clone(), &request_body)
                            .await;
                    let support = prepared.parameter_support;
                    let forward_result = forward_protocol_request_with_support(
                        &state.http_client,
                        &state.error_store,
                        timeouts,
                        &keyed,
                        &support,
                        attempt_headers,
                        WireProtocol::Messages,
                        request_body,
                        allow_transport_flip,
                        &mut || {},
                    )
                    .await;
                    match forward_result {
                        Ok(forwarded) => {
                            let served_ok = (200..300).contains(&forwarded.response.status);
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
                            return Ok(MessagesForwardResult {
                                response: forwarded.response,
                                entry: keyed.clone(),
                                request_body: forwarded.request_body,
                                protocol: forwarded.protocol,
                                bridged: forwarded.bridged,
                            });
                        }
                        Err(BridgeError::InvalidRequest(msg)) => {
                            crate::handlers::note_terminal(retry, terminal);
                            return Err(crate::image_routing::ImageAttemptChain {
                                attempts,
                                error: BridgeError::InvalidRequest(msg),
                            });
                        }
                        Err(BridgeError::UnsupportedParameter(msg)) => {
                            // The target wire cannot carry this control: the same
                            // terminal client error as a malformed request, with
                            // no attempt on any other binding.
                            crate::handlers::note_terminal(retry, terminal);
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
                                // Original single-binding sibling failures do not
                                // emit paid failover rows; keep attempt diagnostics.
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
                            // Keep Messages' original planning-at-log-time policy.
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
                                    &keyed.name,
                                    keyed.priority,
                                    &keyed.model,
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, body::Body, http::Request, routing::post};
    use mw_core::config::{ModelWardenConfig, ProviderConfig};
    use mw_core::types::ProviderFormat;
    use serde_json::json;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::sync::RwLock;
    use tower::ServiceExt;

    struct Fixture {
        state: AppState,
        router: Router,
        upstream: tokio::task::JoinHandle<()>,
        _directory: tempfile::TempDir,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.upstream.abort();
        }
    }

    fn native_reply(with_tools: bool) -> Value {
        let content = if with_tools {
            json!([
                {"type":"tool_use", "id":"messages-correlation-a", "name":"exec_command", "input":{"cmd":"printf baseline_a"}},
                {"type":"tool_use", "id":"messages-correlation-b", "name":"exec_command", "input":{"cmd":"printf baseline_b"}}
            ])
        } else {
            json!([{"type":"text", "text":"receiver replied"}])
        };
        json!({"id":"messages-baseline", "type":"message", "role":"assistant", "model":"fixture",
            "content":content, "stop_reason":if with_tools {"tool_use"} else {"end_turn"},
            "stop_sequence":null,
            "usage":{"input_tokens":11, "output_tokens":7, "cache_read_input_tokens":3}})
    }

    async fn fixture(upstream: Router, key_pool: bool) -> Fixture {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            axum::serve(listener, upstream).await.unwrap();
        });
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = true;
        config.api_key = "messages-client-test-key".into();
        config.kill_switch.enabled = false;
        config.audit.log_allowed = true;
        config.audit.log_dir = directory.path().join("audit").display().to_string();
        config.logging.folder = directory.path().join("logs").display().to_string();
        // Sibling-key rotation is independent of enabling later retry passes.
        config.upstream_retry.enabled = false;
        config.route.clear();
        config.provider_accounts.clear();
        config.provider_models.clear();
        let endpoint = format!("http://{address}/v1/messages");
        if key_pool {
            config.provider_accounts = serde_json::from_value(json!({"account": {
                "api_key":"messages-key-primary", "api_keys":["messages-key-secondary"],
                "transports":{"messages":{"endpoint":endpoint,"format":"anthropic"}}
            }}))
            .unwrap();
            config.provider_models = serde_json::from_value(json!({"fixture_binding": {
                "account_ref":"account", "transport_ref":"messages", "model":"fixture"
            }}))
            .unwrap();
            config.route.insert(
                "fixture".into(),
                vec![ProviderConfig {
                    provider_ref: Some("fixture_binding".into()),
                    ..ProviderConfig::default()
                }],
            );
        } else {
            config.route.insert(
                "fixture".into(),
                vec![ProviderConfig {
                    name: "messages-receiver".into(),
                    endpoint,
                    api_key: "messages-key-primary".into(),
                    format: ProviderFormat::Anthropic,
                    model: "fixture".into(),
                    ..ProviderConfig::default()
                }],
            );
        }
        let state = crate::server::config_write_state(
            Arc::new(RwLock::new(config)),
            directory.path().join("config.json"),
        );
        let router = Router::new()
            .route("/v1/messages", post(handle_messages_completion))
            .with_state(state.clone());
        Fixture {
            state,
            router,
            upstream,
            _directory: directory,
        }
    }

    async fn request(fixture: &Fixture, session: &str) -> (StatusCode, Value) {
        let request = Request::builder()
            .method("POST")
            .uri("/v1/messages")
            .header("x-api-key", "messages-client-test-key")
            .header("anthropic-version", "2023-06-01")
            .header("content-type", "application/json")
            .header("x-modelwarden-session", session)
            .body(Body::from(
                json!({"model":"fixture", "stream":false,"max_tokens":16,
                "messages":[{"role":"user","content":"hello"}]})
                .to_string(),
            ))
            .unwrap();
        let response = fixture.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn free_messages_keep_native_wire_usage_and_one_selected_response_correlation_id() {
        let sends = Arc::new(AtomicUsize::new(0));
        let upstream = Router::new().route(
            "/v1/messages",
            post({
                let sends = sends.clone();
                move || {
                    let sends = sends.clone();
                    async move {
                        sends.fetch_add(1, Ordering::Relaxed);
                        Json(native_reply(true))
                    }
                }
            }),
        );
        let fixture = fixture(upstream, false).await;
        let mut ids = Vec::new();
        for session in ["messages-correlation-one", "messages-correlation-two"] {
            let (status, reply) = request(&fixture, session).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(reply["type"], "message");
            assert_eq!(reply["stop_reason"], "tool_use");
            assert_eq!(reply["content"].as_array().unwrap().len(), 2);
            assert_eq!(
                reply["usage"],
                native_reply(true)["usage"],
                "raw native usage passes through without analytics storage"
            );
            let events: Vec<_> = fixture
                .state
                .audit_store
                .events()
                .into_iter()
                .filter(|event| event.session_id == session && event.tool_name == "exec_command")
                .collect();
            assert_eq!(events.len(), 2);
            let correlation = events[0]
                .trace_id
                .expect("selected response carries correlation metadata");
            assert!(!correlation.is_nil());
            assert!(
                events
                    .iter()
                    .all(|event| event.trace_id == Some(correlation))
            );
            ids.push(correlation);
        }
        assert_ne!(ids[0], ids[1]);
        assert_eq!(
            sends.load(Ordering::Relaxed),
            2,
            "one native send per successful request"
        );
    }

    #[tokio::test]
    async fn free_messages_rotate_same_binding_keys_even_with_retry_passes_disabled() {
        let received_keys = Arc::new(Mutex::new(Vec::new()));
        let upstream = Router::new().route(
            "/v1/messages",
            post({
                let received_keys = received_keys.clone();
                move |headers: HeaderMap, Json(body): Json<Value>| {
                    let received_keys = received_keys.clone();
                    async move {
                        assert_eq!(body["model"], "fixture");
                        let key = headers
                            .get("x-api-key")
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_owned();
                        received_keys.lock().unwrap().push(key.clone());
                        if key == "messages-key-primary" {
                            (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"type":"error","error":{
                            "type":"authentication_error","message":"invalid api key"}})),
                            )
                                .into_response()
                        } else {
                            assert_eq!(key, "messages-key-secondary");
                            Json(native_reply(false)).into_response()
                        }
                    }
                }
            }),
        );
        let fixture = fixture(upstream, true).await;
        let (status, reply) = request(&fixture, "messages-key-rotation").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(reply["stop_reason"], "end_turn");
        assert_eq!(
            *received_keys.lock().unwrap(),
            ["messages-key-primary", "messages-key-secondary"]
        );
        assert_eq!(reply["usage"], native_reply(false)["usage"]);
        let pool = vec![
            "messages-key-primary".to_owned(),
            "messages-key-secondary".to_owned(),
        ];
        assert_eq!(
            fixture.state.key_cooldowns.next_live_key_index(
                "fixture_binding",
                Some("account"),
                &pool,
                0,
                std::time::Instant::now()
            ),
            1,
            "the failed primary key alone remains cooled after sibling success"
        );
    }
}
