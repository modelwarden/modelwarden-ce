pub mod admin;
#[cfg(test)]
mod allocation_admission_tests;
pub mod chat;
pub mod count_tokens;
pub(crate) mod image_plan;
pub mod messages;
mod request_errors;
pub mod responses;

const OPENCODE_GO_ID_SUFFIX: &str = ".opencode-go-installation-id";

pub(crate) fn opencode_go_id_path(config_path: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut name = config_path.file_name()?.to_os_string();
    name.push(OPENCODE_GO_ID_SUFFIX);
    Some(config_path.with_file_name(name))
}

async fn load_or_create_opencode_go_id(config_path: &std::path::Path) -> Option<String> {
    use mw_core::sensitive_file::{
        create_sensitive_file_if_absent_async, read_sensitive_file_async,
    };

    const UUID_BYTES: usize = 36;
    let path = opencode_go_id_path(config_path)?;
    let bytes = match read_sensitive_file_async(&path, UUID_BYTES).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let generated = uuid::Uuid::new_v4().hyphenated().to_string();
            create_sensitive_file_if_absent_async(&path, generated.as_bytes())
                .await
                .ok()?;
            // Reopen the protected object in either case. A concurrent
            // initializer may have installed its identity first.
            read_sensitive_file_async(&path, UUID_BYTES).await.ok()?
        }
        Err(_) => return None,
    };
    let stored = std::str::from_utf8(bytes.as_slice()).ok()?;
    let id = uuid::Uuid::parse_str(stored).ok()?;
    (id.get_version_num() == 4
        && id.get_variant() == uuid::Variant::RFC4122
        && id.hyphenated().to_string() == stored)
        .then(|| stored.to_owned())
}

/// Supply the installation's derived OpenCode Go session when the client has
/// left the header unset. Initialize the local identity only when needed.
pub(crate) async fn upstream_headers(
    state: &crate::server::AppState,
    entry: &mw_core::types::ProviderEntry,
    headers: axum::http::HeaderMap,
    body: &serde_json::Value,
) -> axum::http::HeaderMap {
    if headers.contains_key(crate::forward::OPENCODE_SESSION_HEADER)
        || !mw_core::config::is_opencode_go_endpoint(&entry.endpoint)
    {
        return headers;
    }

    let Some(installation_id) = state
        .opencode_go_installation_id
        .get_or_init(|| async {
            let config_path = state.config_file_path.as_deref()?;
            let identity = load_or_create_opencode_go_id(config_path).await;
            if identity.is_none() {
                tracing::warn!("OpenCode Go installation identity is unavailable");
            }
            identity
        })
        .await
        .as_deref()
    else {
        return headers;
    };
    let session_id = crate::response::session_id_from_headers(&headers, &entry.model, body);
    crate::forward::with_opencode_session(entry, headers, installation_id, &session_id)
}

/// The client-facing refusal for a strict structured-output request that no
/// binding on the route can guarantee: names the field the client set, says no
/// binding on this route guarantees a strict JSON schema, and gives every way
/// out (an enforced binding, `strict: false`, or dropping `--output-schema`).
pub(crate) fn strict_output_unsatisfied_response(
    protocol: crate::protocol_bridge::WireProtocol,
    field: crate::failover_log::StrictField,
) -> axum::response::Response {
    let message = format!(
        "{} asks for a strict JSON schema, but no binding on this route guarantees a strict JSON schema; route to a binding with an enforced strict JSON schema, send strict: false (best effort), or drop --output-schema",
        field.path()
    );
    request_errors::invalid_request_response(protocol, &message)
}

/// One admitted binding and the exact body/context/parameter facts its driver consumes.
pub(crate) struct PreparedGeneration {
    pub binding: crate::route::SingleBinding,
    pub image: crate::image_routing::PreparedImageRequest,
    pub parameter_support: crate::request_analysis::BindingParameterSupport,
    pub context: crate::context_gate::ContextRequest,
    pub capability_warning: Option<crate::request_analysis::CapabilityWarning>,
}

pub(crate) enum GenerationPreparationRefusal {
    Context {
        facts: crate::route::MatchedRouteFacts,
        binding: crate::route::BindingDiagnostic,
        skip: crate::context_gate::ContextSkip,
        capability_warning: Option<crate::request_analysis::CapabilityWarning>,
    },
    Strict {
        facts: crate::route::MatchedRouteFacts,
        binding: crate::route::BindingDiagnostic,
        field: crate::failover_log::StrictField,
        prior_context_skip: Option<crate::context_gate::ContextSkip>,
        capability_warning: Option<crate::request_analysis::CapabilityWarning>,
    },
    UnsupportedCurrentImage {
        facts: crate::route::MatchedRouteFacts,
        #[allow(dead_code)]
        binding: crate::route::BindingDiagnostic,
        capability_warning: Option<crate::request_analysis::CapabilityWarning>,
    },
}

#[allow(clippy::result_large_err)]
pub(crate) fn prepare_generation_binding(
    config: &mw_core::config::ModelWardenConfig,
    protocol: crate::protocol_bridge::WireProtocol,
    binding: crate::route::SingleBinding,
    body: serde_json::Value,
) -> Result<PreparedGeneration, GenerationPreparationRefusal> {
    use crate::request_analysis::{
        ImageCapabilityTier, body_has_current_message_image, image_capability_tier,
        request_has_images,
    };
    let current = body_has_current_message_image(protocol, &body);
    let historical_fallback = !current
        && request_has_images(protocol, &body)
        && config.proxy.drop_historical_image_fallback;
    let tier = image_capability_tier(config, binding.entry(), binding.discovery());
    let original_context =
        crate::context_gate::ContextRequest::for_binding(protocol, &body, binding.entry());
    let initial_skip = if historical_fallback {
        None
    } else {
        crate::context_gate::context_skip(binding.entry(), &original_context)
    };
    let diagnostic = crate::route::BindingDiagnostic::from(binding.entry());
    if !current && let Some(skip) = initial_skip {
        let (facts, _, _) = binding.into_parts();
        return Err(GenerationPreparationRefusal::Context {
            facts,
            binding: diagnostic,
            skip,
            capability_warning: None,
        });
    }
    let candidate = initial_skip.is_none().then_some(binding.entry());
    let capability_warning = crate::request_analysis::capability_warning(
        config,
        candidate,
        binding.discovery(),
        protocol,
        Some(&body),
    );
    if let Err(field) =
        crate::request_analysis::check_strict_binding(protocol, candidate, Some(&body))
    {
        let (facts, _, _) = binding.into_parts();
        return Err(GenerationPreparationRefusal::Strict {
            facts,
            binding: diagnostic,
            field,
            prior_context_skip: initial_skip,
            capability_warning,
        });
    }
    let parameter_support = crate::request_analysis::binding_parameter_support(
        config,
        binding.entry(),
        binding.discovery(),
    );
    let image = match crate::image_routing::prepare_image_request(config, &binding, protocol, body)
    {
        Ok(image) => image,
        Err(crate::image_routing::ImagePreparationRefusal::UnsupportedCurrentImage) => {
            let (facts, _, _) = binding.into_parts();
            return Err(GenerationPreparationRefusal::UnsupportedCurrentImage {
                facts,
                binding: diagnostic,
                capability_warning,
            });
        }
    };
    // A stripped value must be measured again without cloning the original request.
    let changed = historical_fallback && tier != ImageCapabilityTier::Capable;
    let context = original_context.for_stage_binding(
        protocol,
        (!changed).then_some(&image.body),
        Some(&image.body),
        binding.entry(),
    );
    if let Some(skip) = crate::context_gate::context_skip(binding.entry(), &context) {
        let (facts, _, _) = binding.into_parts();
        return Err(GenerationPreparationRefusal::Context {
            facts,
            binding: diagnostic,
            skip,
            capability_warning,
        });
    }
    Ok(PreparedGeneration {
        binding,
        image,
        parameter_support,
        context,
        capability_warning,
    })
}

impl From<crate::context_gate::ContextSkip> for crate::failover_log::SkipReason {
    fn from(skip: crate::context_gate::ContextSkip) -> Self {
        Self::ContextTooSmall {
            limit: skip.limit,
            limit_source: skip.limit_source,
            estimated: skip.input_estimate,
            output_reserve: skip.output_reserve,
            method: skip.method,
            confidence: skip.confidence,
            basis: skip.basis,
            effective_transport: skip.effective_transport,
        }
    }
}

/// Write the frozen decision identity/reason; no credentials or mutable health reads.
pub(crate) fn record_single_skip(
    state: &crate::server::AppState,
    route_model: &str,
    binding: &crate::route::BindingDiagnostic,
    reason: crate::failover_log::SkipReason,
    terminal: (u32, crate::failover_log::FollowedBy),
) {
    state.failover_log.record(
        route_model,
        &binding.name,
        binding.priority,
        &binding.model,
        crate::failover_log::FailoverOutcome::Skipped { reason },
        &reason.detail(),
        0,
        terminal.1,
        None,
        terminal.0,
    );
}

pub(crate) fn record_terminal_skips(
    state: &crate::server::AppState,
    route_model: &str,
    controller: &mut crate::retry::RetryController,
) {
    record_deferred_skips(state, route_model, controller.take_terminal_skips());
}

pub(crate) fn record_context_skips_for_invalid_request(
    state: &crate::server::AppState,
    route_model: &str,
    controller: &mut crate::retry::RetryController,
) {
    record_deferred_skips(
        state,
        route_model,
        controller.take_context_skips_for_invalid_request(),
    );
}

fn record_deferred_skips(
    state: &crate::server::AppState,
    route_model: &str,
    pending: Option<(
        Vec<crate::failover_log::DeferredSkip>,
        crate::failover_log::FollowedBy,
    )>,
) {
    if let Some((skips, followed_by)) = pending {
        for skip in skips {
            state
                .failover_log
                .record_deferred_skip(route_model, &skip, followed_by);
        }
    }
}

/// A key-shaped failure with an untried sibling key: cool down only the
/// failed key, honoring the provider's `Retry-After`. The
/// binding itself stays healthy so the sibling key can be tried in place.
pub(crate) fn cool_failed_key(
    state: &crate::server::AppState,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    retry_policy: &crate::retry::RetryPolicy,
    keyed: &mw_core::types::ProviderEntry,
    error: &crate::forward::UpstreamFailure,
    now: std::time::Instant,
) {
    let ttl_secs = retry_policy
        .honored(error.retry_after_secs())
        .map(|duration| duration.as_secs().max(1))
        .unwrap_or(timeouts.provider_health_cooldown_secs.max(1));
    state.key_cooldowns.record_key(
        &keyed.name,
        keyed.account_ref.as_deref(),
        &keyed.api_key,
        now + std::time::Duration::from_secs(ttl_secs),
    );
}

/// Cross-request cooldown for a whole binding, used when no untried
/// sibling key remains or the failure is host-shaped.
///
/// Quota-exhausted 429s escalate via the two-strike rule unless the provider
/// sent an authoritative wait; everything else cools for the configured
/// default, raised to the error's own floor (a missing model gets at least 600
/// s —).
pub(crate) fn cool_failed_binding(
    state: &crate::server::AppState,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    retry_policy: &crate::retry::RetryPolicy,
    entry: &mw_core::types::ProviderEntry,
    error: &crate::forward::UpstreamFailure,
    now: std::time::Instant,
) {
    let default_cooldown_secs = timeouts.provider_health_cooldown_secs;
    let ttl_secs = if error.quota_exhausted {
        match crate::retry::authoritative_quota_ttl_secs(retry_policy, error.retry_after_secs()) {
            Some(ttl) => ttl,
            None => state.quota_strikes.record_strike(
                &entry.name,
                entry.account_ref.as_deref(),
                now,
                crate::retry::QUOTA_STRIKE_WINDOW,
                default_cooldown_secs,
                retry_policy.quota_cooldown_cap_secs,
            ),
        }
    } else {
        default_cooldown_secs.max(error.cooldown_floor_secs())
    };
    state.provider_health.record_failure_with_ttl(
        &entry.name,
        entry.account_ref.as_deref(),
        now,
        std::time::Duration::from_secs(ttl_secs.max(1)),
    );
}

/// Record an actual terminal attempt on this request's sole retry controller.
pub(crate) fn note_terminal(
    retry_controller: &mut crate::retry::RetryController,
    terminal: Option<crate::failover_log::FollowedBy>,
) {
    if let Some(followed_by) = terminal {
        retry_controller.note_terminal_attempt(followed_by);
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "bridge retry audit fields mirror the failover-log contract"
)]
pub(crate) fn record_bridge_retry_metadata(
    state: &crate::server::AppState,
    route_model: &str,
    entry: &mw_core::types::ProviderEntry,
    thinking_strip_retry: Option<&crate::thinking_profiles::StripRetryInfo>,
    transport_flip: Option<&crate::protocol_bridge::TransportFlipInfo>,
    duration_ms: u64,
    succeeded_after_retry: bool,
    key_index: u32,
    pass: u32,
) -> bool {
    if thinking_strip_retry.is_none()
        && let Some(flip) = transport_flip
        && flip.new_entry
    {
        state.failover_log.record_transport_flip(
            route_model,
            &entry.name,
            entry.priority,
            &entry.model,
            flip.flipped_to.label(),
            flip.original_status,
            flip.new_entry,
            duration_ms,
            succeeded_after_retry,
            Some(key_index),
            pass,
        );
        true
    } else {
        false
    }
}

#[cfg(test)]
mod context_gate_tests {
    use super::*;
    use crate::protocol_bridge::WireProtocol;
    use serde_json::json;

    fn entry(name: &str, context_window: Option<u64>) -> mw_core::types::ProviderEntry {
        mw_core::types::ProviderEntry {
            name: name.into(),
            context_window,
            ..Default::default()
        }
    }
    fn binding(
        config: &mw_core::config::ModelWardenConfig,
        entry: mw_core::types::ProviderEntry,
    ) -> crate::route::SingleBinding {
        crate::route::SingleBinding::for_test(
            crate::route::MatchedRouteFacts {
                identity: crate::route::RouteIdentity {
                    requested_model: "route".into(),
                    canonical: Some("route".into()),
                    route_key: "route".into(),
                },
                credential_generation: std::sync::Arc::new(
                    mw_core::provider_credentials::PreparedProviderCredentials::prepare_sync(
                        config,
                    )
                    .unwrap(),
                ),
            },
            entry,
            None,
        )
    }
    fn image_config() -> mw_core::config::ModelWardenConfig {
        let mut config = mw_core::config::ModelWardenConfig::default_valid();
        config.provider_models.insert(
            "selected".into(),
            mw_core::config::ProviderModelConfig {
                transport_inferred: false,
                account_ref: "account".into(),
                transport_ref: "responses".into(),
                model: "upstream".into(),
                capabilities: Some(mw_core::config::CapabilityDeclaration {
                    input: Some(mw_core::config::ModalitySet {
                        text: true,
                        image: true,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                context_window: None,
                catalog_filled: false,
            },
        );
        config
    }
    fn selected_entry() -> mw_core::types::ProviderEntry {
        mw_core::types::ProviderEntry {
            name: "selected".into(),
            endpoint: "https://api.openai.com/v1".into(),
            format: mw_core::types::ProviderFormat::OpenAIResponses,
            account_ref: Some("account".into()),
            context_window: Some(256),
            ..Default::default()
        }
    }

    #[test]
    fn proven_undersized_entries_extend_context_with_truthful_details() {
        let request = crate::context_gate::ContextRequest::from_parsed(
            WireProtocol::Responses,
            &json!({"model":"route","input":"hi","max_output_tokens":300}),
        );
        let skip = crate::context_gate::context_skip(&entry("small", Some(256)), &request).unwrap();
        assert!(crate::context_gate::context_skip(&entry("big", Some(512)), &request).is_none());
        let reason: crate::failover_log::SkipReason = skip.into();
        match reason {
            crate::failover_log::SkipReason::ContextTooSmall {
                limit,
                limit_source,
                estimated,
                output_reserve,
                method,
                confidence,
                basis,
                effective_transport,
            } => {
                assert_eq!(limit, 256);
                assert_eq!(limit_source, mw_core::types::ContextWindowSource::Unknown);
                assert!(estimated > 0);
                assert_eq!(output_reserve, 300);
                assert_eq!(
                    method,
                    crate::context_gate::ContextEstimateMethod::ParsedCompactJsonBytesDiv4
                );
                assert_eq!(
                    confidence,
                    crate::context_gate::ContextEstimateConfidence::TokenizerUncertain
                );
                assert_eq!(
                    basis,
                    crate::context_gate::ContextGateBasis::ExplicitOutputReserve
                );
                assert_eq!(
                    effective_transport,
                    crate::context_gate::ContextTransport::ChatCompletions
                );
            }
            other => panic!("unexpected skip reason: {other:?}"),
        }
    }

    #[test]
    fn unknown_and_zero_limits_never_gate() {
        let request = crate::context_gate::ContextRequest::from_parsed(
            WireProtocol::Messages,
            &json!({"model":"route","messages":[],"max_tokens":u64::MAX}),
        );
        assert!(crate::context_gate::context_skip(&entry("unknown", None), &request).is_none());
        assert!(crate::context_gate::context_skip(&entry("zero", Some(0)), &request).is_none());
    }

    #[test]
    fn dispatch_context_skip_retains_later_decision_pass() {
        let mut controller = crate::retry::RetryController::new_at(
            std::time::Instant::now(),
            crate::route::BindingDiagnostic::from(&entry("stage-small", Some(256))),
        );
        controller.advance_pass();
        let reason = crate::failover_log::SkipReason::ContextTooSmall {
            limit: 256,
            limit_source: Default::default(),
            estimated: 128,
            output_reserve: 300,
            method: crate::context_gate::ContextEstimateMethod::ParsedCompactJsonBytesDiv4,
            confidence: crate::context_gate::ContextEstimateConfidence::TokenizerUncertain,
            basis: crate::context_gate::ContextGateBasis::ExplicitOutputReserve,
            effective_transport: crate::context_gate::ContextTransport::ChatCompletions,
        };
        controller.defer_skip(reason, controller.pass());
        controller.note_terminal_attempt(crate::failover_log::FollowedBy::Exhausted);
        let (skips, disposition) = controller.take_terminal_skips().unwrap();
        assert_eq!(disposition, crate::failover_log::FollowedBy::Exhausted);
        assert_eq!(skips.len(), 1);
        assert_eq!(skips[0].pass, 2);
        assert_eq!(skips[0].binding_name, "stage-small");
    }

    #[test]
    fn pre_dispatch_no_attempt_disposition_does_not_fabricate_a_skip() {
        let mut controller = crate::retry::RetryController::new_at(
            std::time::Instant::now(),
            crate::route::BindingDiagnostic::from(&entry("selected", None)),
        );
        controller.note_terminal_disposition_if_absent(crate::failover_log::FollowedBy::NoAttempt);
        let (skips, disposition) = controller.take_terminal_skips().unwrap();
        assert!(skips.is_empty());
        assert_eq!(disposition, crate::failover_log::FollowedBy::NoAttempt);
    }

    #[test]
    fn shared_preparation_preserves_current_context_strict_precedence() {
        let config = image_config();
        let body = json!({"input":[{"role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,AAA"}]}],"max_output_tokens":257,"text":{"format":{"type":"json_schema","name":"x","schema":{"type":"object"},"strict":true}}});
        assert!(
            crate::request_analysis::check_strict_binding(
                WireProtocol::Responses,
                Some(&selected_entry()),
                Some(&body)
            )
            .is_ok(),
            "entry alone proves strict; context removal must change the candidate fact"
        );
        match prepare_generation_binding(
            &config,
            WireProtocol::Responses,
            binding(&config, selected_entry()),
            body.clone(),
        ) {
            Err(GenerationPreparationRefusal::Strict {
                field,
                prior_context_skip,
                ..
            }) => {
                assert_eq!(field, crate::failover_log::StrictField::ResponsesTextFormat);
                let reason: crate::failover_log::SkipReason = prior_context_skip
                    .expect("original context decision must survive strict400")
                    .into();
                assert!(matches!(
                    reason,
                    crate::failover_log::SkipReason::ContextTooSmall {
                        limit: 256,
                        output_reserve: 257,
                        ..
                    }
                ));
            }
            _ => panic!(
                "current image with context-removed candidate keeps strict refusal precedence"
            ),
        }
        let mut unproven = selected_entry();
        unproven.endpoint = "https://example.test/v1".into();
        unproven.context_window = Some(1024);
        match prepare_generation_binding(
            &config,
            WireProtocol::Responses,
            binding(&config, unproven),
            body.clone(),
        ) {
            Err(GenerationPreparationRefusal::Strict {
                prior_context_skip, ..
            }) => assert!(
                prior_context_skip.is_none(),
                "a remaining unproven candidate has the strict reason, not a fabricated context skip"
            ),
            _ => panic!("unproven remaining candidate must retain strict refusal"),
        }
        let mut best_effort = body;
        best_effort["text"]["format"]["strict"] = json!(false);
        match prepare_generation_binding(
            &config,
            WireProtocol::Responses,
            binding(&config, selected_entry()),
            best_effort,
        ) {
            Err(GenerationPreparationRefusal::Context { skip, .. }) => {
                assert_eq!(skip.limit, 256);
                assert_eq!(skip.output_reserve, 257);
            }
            _ => panic!("without required strict, current capable image retains context503 fact"),
        }
    }

    #[test]
    fn noncurrent_context_refusal_precedes_strict_and_capability_warning() {
        let config = image_config();
        let body = json!({"input":"hello","max_output_tokens":257,"tools":[{"type":"function","name":"x"}],"text":{"format":{"type":"json_schema","name":"x","schema":{"type":"object"},"strict":true}}});
        match prepare_generation_binding(
            &config,
            WireProtocol::Responses,
            binding(&config, selected_entry()),
            body,
        ) {
            Err(GenerationPreparationRefusal::Context {
                capability_warning,
                skip,
                ..
            }) => {
                assert!(capability_warning.is_none());
                assert_eq!(skip.output_reserve, 257);
            }
            _ => {
                panic!("noncurrent context refusal must occur before strict/capability inspection")
            }
        }
    }

    #[test]
    fn messages_stays_best_effort_for_structured_output_spelling() {
        let config = image_config();
        let body = json!({"messages":[{"role":"user","content":"hello"}],"max_tokens":32,"text":{"format":{"type":"json_schema","strict":true}}});
        assert_eq!(
            crate::request_analysis::strict_structured_output(WireProtocol::Messages, &body),
            crate::request_analysis::StrictStructuredOutput::BestEffort
        );
        assert!(
            prepare_generation_binding(
                &config,
                WireProtocol::Messages,
                binding(&config, selected_entry()),
                body
            )
            .is_ok()
        );
    }

    #[test]
    fn shared_preparation_reaccounts_actual_stripped_body_before_dispatch() {
        let mut config = image_config();
        config.proxy.drop_historical_image_fallback = true;
        config
            .provider_models
            .get_mut("selected")
            .unwrap()
            .capabilities = None;
        let entry = selected_entry();
        let body = json!({"input":[{"role":"user","content":[{"type":"input_image","image_url":format!("data:image/png;base64,{}","A".repeat(10_000))}]},{"role":"assistant","content":"seen"},{"role":"user","content":"continue"}],"max_output_tokens":32});
        let stripped =
            crate::request_analysis::strip_historical_images(WireProtocol::Responses, &body);
        let original_context = crate::context_gate::ContextRequest::for_binding(
            WireProtocol::Responses,
            &body,
            &entry,
        );
        let expected = crate::context_gate::ContextRequest::for_binding(
            WireProtocol::Responses,
            &stripped,
            &entry,
        );
        assert_ne!(original_context, expected);
        match prepare_generation_binding(
            &config,
            WireProtocol::Responses,
            binding(&config, entry),
            body,
        ) {
            Ok(prepared) => {
                assert_eq!(prepared.image.body, stripped);
                assert_eq!(prepared.context, expected);
                assert!(!prepared.image.record_health);
                assert_eq!(
                    prepared.image.failure_family,
                    crate::image_routing::ImageFailureFamily::Historical
                );
            }
            Err(_) => panic!("valid output reserve must keep the stripped single binding admitted"),
        }
    }
}

#[cfg(test)]
mod opencode_go_identity_tests {
    use super::*;
    use crate::forward::OPENCODE_SESSION_HEADER;
    use axum::http::{HeaderMap, HeaderValue};
    use mw_core::{
        config::{ModelWardenConfig, OPENCODE_GO_BASE_URL},
        sensitive_file::{
            private_test_tempdir, read_sensitive_file_async, write_sensitive_file_async,
        },
        types::ProviderEntry,
    };
    use serde_json::json;

    fn state(config_path: Option<std::path::PathBuf>) -> crate::server::AppState {
        let mut state = crate::server::test_state(ModelWardenConfig::default_valid());
        state.config_file_path = config_path;
        state
    }

    fn go_entry() -> ProviderEntry {
        ProviderEntry {
            endpoint: OPENCODE_GO_BASE_URL.into(),
            model: "fixture-model".into(),
            ..Default::default()
        }
    }

    fn request_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-modelwarden-session",
            HeaderValue::from_static("fixture-session"),
        );
        headers
    }

    #[tokio::test]
    async fn unrelated_bindings_and_a_supplied_header_leave_the_identity_uninitialized() {
        let directory = private_test_tempdir().unwrap();
        let config_path = directory.path().join("config.json");
        let state = state(Some(config_path.clone()));
        let body = json!({"model": "fixture-model", "messages": []});
        let headers = request_headers();
        for endpoint in ["https://example.test/v1", "https://opencode.ai/zen/v1"] {
            let other = ProviderEntry {
                endpoint: endpoint.into(),
                ..go_entry()
            };
            assert_eq!(
                upstream_headers(&state, &other, headers.clone(), &body).await,
                headers
            );
            assert!(state.opencode_go_installation_id.get().is_none());
        }

        let mut supplied = headers;
        supplied.insert(
            OPENCODE_SESSION_HEADER,
            HeaderValue::from_static("client-session"),
        );
        assert_eq!(
            upstream_headers(&state, &go_entry(), supplied.clone(), &body).await,
            supplied
        );
        assert!(state.opencode_go_installation_id.get().is_none());
        assert!(!opencode_go_id_path(&config_path).unwrap().exists());
    }

    #[tokio::test]
    async fn an_installation_reuses_its_protected_identity_across_runtime_states() {
        let directory = private_test_tempdir().unwrap();
        let config_path = directory.path().join("config.json");
        let other_path = directory.path().join("other-config.json");
        let body = json!({"model": "fixture-model", "messages": []});
        let entry = go_entry();
        let one = state(Some(config_path.clone()));
        let two = state(Some(config_path.clone()));
        let (first, second) = tokio::join!(
            upstream_headers(&one, &entry, request_headers(), &body),
            upstream_headers(&two, &entry, request_headers(), &body)
        );
        let sidecar = opencode_go_id_path(&config_path).unwrap();
        let persisted = read_sensitive_file_async(&sidecar, 36).await.unwrap();
        let stored = std::str::from_utf8(persisted.as_slice()).unwrap();
        assert_eq!(uuid::Uuid::parse_str(stored).unwrap().get_version_num(), 4);
        let expected = crate::forward::with_opencode_session(
            &entry,
            request_headers(),
            stored,
            "fixture-session",
        );
        let resumed = state(Some(config_path));
        assert!(first.contains_key(OPENCODE_SESSION_HEADER));
        assert_eq!(first, second);
        assert_eq!(first, expected);
        assert_eq!(
            upstream_headers(&resumed, &entry, request_headers(), &body).await,
            first
        );

        let separate =
            upstream_headers(&state(Some(other_path)), &entry, request_headers(), &body).await;
        assert!(separate.contains_key(OPENCODE_SESSION_HEADER));
        assert_ne!(
            separate[OPENCODE_SESSION_HEADER],
            first[OPENCODE_SESSION_HEADER]
        );
    }

    #[tokio::test]
    async fn invalid_or_absent_installation_identity_does_not_improvise_a_header() {
        const NON_RFC_V4: &str = "12345678-1234-4234-1234-123456789abc";
        let wrong_variant = uuid::Uuid::parse_str(NON_RFC_V4).unwrap();
        assert_eq!(wrong_variant.hyphenated().to_string(), NON_RFC_V4);
        assert_eq!(wrong_variant.get_version_num(), 4);
        assert_eq!(wrong_variant.get_variant(), uuid::Variant::NCS);

        let directory = private_test_tempdir().unwrap();
        let body = json!({"model": "fixture-model", "messages": []});
        let headers = request_headers();
        for (file, contents) in [
            ("invalid.json", b"invalid-id".as_slice()),
            ("non-rfc.json", NON_RFC_V4.as_bytes()),
        ] {
            let config_path = directory.path().join(file);
            let sidecar = opencode_go_id_path(&config_path).unwrap();
            write_sensitive_file_async(&sidecar, contents)
                .await
                .unwrap();

            let invalid = state(Some(config_path));
            assert_eq!(
                upstream_headers(&invalid, &go_entry(), headers.clone(), &body).await,
                headers
            );
            let saved = read_sensitive_file_async(&sidecar, 36).await.unwrap();
            assert_eq!(saved.as_slice(), contents);
        }

        let pathless = state(None);
        assert_eq!(
            upstream_headers(&pathless, &go_entry(), headers.clone(), &body).await,
            headers
        );
    }
}
