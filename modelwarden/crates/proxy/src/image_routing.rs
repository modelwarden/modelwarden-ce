use serde_json::Value;

use crate::protocol_bridge::BridgeError;
use crate::protocol_bridge::WireProtocol;
use crate::request_analysis::{
    ImageCapabilityTier, image_capability_tier, strip_historical_images,
};
use crate::route::SingleBinding;
use mw_core::config::ModelWardenConfig;

/// Forensic stage markers rendered into error messages/audit records (D5).
///
/// The three canonical names from the hardening plan are
/// `image-routing:current` / `image-routing:bypass` / `image-routing:unknown-lastresort`;
/// the executor contributes these outcome-stage constants, and handlers add
/// [`IMAGE_STAGE_BYPASS`] context. [`IMAGE_STAGE_HISTORICAL`] extends the
/// set for the historical fallback path (recorded as a benign superset in
/// the plan notes). The plain `All` plan carries NO marker so image-free
/// traffic keeps byte-identical failure messages.
pub(crate) const IMAGE_STAGE_CURRENT: &str = "image-routing:current";
pub(crate) const IMAGE_STAGE_UNKNOWN_LAST_RESORT: &str = "image-routing:unknown-lastresort";
pub(crate) const IMAGE_STAGE_BYPASS: &str = "image-routing:bypass";
pub(crate) const IMAGE_STAGE_HISTORICAL: &str = "image-routing:historical";

/// One failed upstream attempt recorded for the outcome's attempt chain
/// (D5 rendering input).
#[derive(Debug, Clone)]
pub(crate) struct ImageAttempt {
    pub provider: String,
    /// The binding's configured model, trimmed; empty on a pass-through
    /// binding (row 44c). The all-failed error row resolves it the way
    /// `forward::upstream_request_model` does for the served row: this model,
    /// or the client's model when it is empty, so both land on one Models row.
    pub model: String,
    pub error: String,
    /// The upstream's HTTP status for this attempt (0 when it never got one). A
    /// missing-model 404 is answered as such only when every attempt was a 404.
    pub status: u16,
}

/// Error side of the provider-attempt closure contract: carries every
/// failed attempt from a group run alongside the terminal error.
#[derive(Debug)]
pub(crate) struct ImageAttemptChain {
    pub attempts: Vec<ImageAttempt>,
    pub error: BridgeError,
}

/// Outcome of executing an image-routing plan through the shared executor.
///
/// Handlers match on this to produce protocol-specific responses.
/// Non-success variants carry the exhausted-attempt chain plus an executor
/// stage marker (`[image-routing:*]`) consumed by the Task 5 error rendering.
#[derive(Debug)]
pub(crate) enum ImageRoutingOutcome<T> {
    /// A provider returned successfully.
    Success(T),
    /// The current message requires an image-capable provider but none are
    /// available, or all capable (and, as last resort, unknown-tier)
    /// providers failed upstream with nothing else left.  Handlers render
    /// this 400 (zero attempts recorded) or 503 envelope (upstream-attempted).
    NoCapableAvailable {
        attempts: Vec<ImageAttempt>,
        marker: &'static str,
    },
    /// Every provider of the plan failed with upstream errors.  The handler
    /// must return the retryable 503 wire envelope.  `marker` is `None` for
    /// image-free (`All`) exhaustion so TEXT-only routing messages stay
    /// byte-for-byte unchanged.  `retry_after_secs` is the last upstream
    /// failure's raw `Retry-After` (None when absent/unparseable); the
    /// handler clamps it into the terminal `Retry-After` header.
    AllProvidersFailed {
        error: String,
        retry_after_secs: Option<u64>,
        attempts: Vec<ImageAttempt>,
        marker: Option<&'static str>,
        /// The terminal upstream failure. Carried so the response can hand a
        /// missing-model 404 back exactly as the last upstream sent it.
        failure: Option<crate::forward::UpstreamFailure>,
    },
    /// The upstream returned an invalid request (e.g. malformed image
    /// conversion).  The handler must return a 400 with the message;
    /// `attempts` are carried for forensic parity but not rendered.
    InvalidRequest {
        message: String,
        #[allow(dead_code)]
        attempts: Vec<ImageAttempt>,
    },
    /// Every candidate available to the executed stage or stages was removed
    /// by a proven context-admission check before an upstream call.
    ContextExcluded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImageFailureFamily {
    Plain,
    Current,
    UnknownCurrent,
    Historical,
}

pub(crate) struct PreparedImageRequest {
    pub body: Value,
    pub record_health: bool,
    pub failure_family: ImageFailureFamily,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImagePreparationRefusal {
    UnsupportedCurrentImage,
}

pub(crate) fn prepare_image_request(
    config: &ModelWardenConfig,
    binding: &SingleBinding,
    protocol: WireProtocol,
    body: Value,
) -> Result<PreparedImageRequest, ImagePreparationRefusal> {
    use crate::request_analysis::{body_has_current_message_image, request_has_images};
    let tier = image_capability_tier(config, binding.entry(), binding.discovery());
    if body_has_current_message_image(protocol, &body) {
        return match tier {
            ImageCapabilityTier::Capable => Ok(PreparedImageRequest {
                body,
                record_health: true,
                failure_family: ImageFailureFamily::Current,
            }),
            ImageCapabilityTier::Unknown => Ok(PreparedImageRequest {
                body,
                record_health: false,
                failure_family: ImageFailureFamily::UnknownCurrent,
            }),
            ImageCapabilityTier::Incapable => Err(ImagePreparationRefusal::UnsupportedCurrentImage),
        };
    }
    if request_has_images(protocol, &body) && config.proxy.drop_historical_image_fallback {
        let body = if tier == ImageCapabilityTier::Capable {
            body
        } else {
            strip_historical_images(protocol, &body)
        };
        return Ok(PreparedImageRequest {
            body,
            record_health: tier != ImageCapabilityTier::Unknown,
            failure_family: ImageFailureFamily::Historical,
        });
    }
    Ok(PreparedImageRequest {
        body,
        record_health: true,
        failure_family: ImageFailureFamily::Plain,
    })
}

pub(crate) fn classify_single_binding_result<T>(
    family: ImageFailureFamily,
    result: Result<T, ImageAttemptChain>,
) -> ImageRoutingOutcome<T> {
    let chain = match result {
        Ok(value) => return ImageRoutingOutcome::Success(value),
        Err(chain) => chain,
    };
    let ImageAttemptChain { attempts, error } = chain;
    match error {
        BridgeError::InvalidRequest(message) | BridgeError::UnsupportedParameter(message) => {
            ImageRoutingOutcome::InvalidRequest { message, attempts }
        }
        BridgeError::ContextExcluded => ImageRoutingOutcome::ContextExcluded,
        BridgeError::Upstream(error) => match family {
            ImageFailureFamily::Current | ImageFailureFamily::UnknownCurrent => {
                ImageRoutingOutcome::NoCapableAvailable {
                    attempts,
                    marker: if family == ImageFailureFamily::Current {
                        IMAGE_STAGE_CURRENT
                    } else {
                        IMAGE_STAGE_UNKNOWN_LAST_RESORT
                    },
                }
            }
            ImageFailureFamily::Plain | ImageFailureFamily::Historical => {
                ImageRoutingOutcome::AllProvidersFailed {
                    error: error.message().to_string(),
                    retry_after_secs: error.retry_after_secs(),
                    attempts,
                    marker: (family == ImageFailureFamily::Historical)
                        .then_some(IMAGE_STAGE_HISTORICAL),
                    failure: Some(error),
                }
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request_analysis::ImageCapabilityTier;
    use serde_json::json;

    fn fixture(
        tier: ImageCapabilityTier,
        drop_historical: bool,
    ) -> (ModelWardenConfig, SingleBinding) {
        let mut config = ModelWardenConfig::default_valid();
        config.proxy.drop_historical_image_fallback = drop_historical;
        config.provider_models.insert(
            "provider".into(),
            mw_core::config::ProviderModelConfig {
                transport_inferred: false,
                account_ref: "account".into(),
                transport_ref: "chat".into(),
                model: "upstream".into(),
                capabilities: match tier {
                    ImageCapabilityTier::Unknown => None,
                    ImageCapabilityTier::Capable | ImageCapabilityTier::Incapable => {
                        Some(mw_core::config::CapabilityDeclaration {
                            input: Some(mw_core::config::ModalitySet {
                                text: true,
                                image: tier == ImageCapabilityTier::Capable,
                                ..Default::default()
                            }),
                            ..Default::default()
                        })
                    }
                },
                context_window: None,
                catalog_filled: false,
            },
        );
        let entry = mw_core::types::ProviderEntry {
            name: "provider".into(),
            account_ref: Some("account".into()),
            model: "upstream".into(),
            format: mw_core::types::ProviderFormat::OpenAI,
            context_window: Some(256),
            ..Default::default()
        };
        let facts = crate::route::MatchedRouteFacts {
            identity: crate::route::RouteIdentity {
                requested_model: "route".into(),
                canonical: Some("route".into()),
                route_key: "route".into(),
            },
            credential_generation: std::sync::Arc::new(
                mw_core::provider_credentials::PreparedProviderCredentials::prepare_sync(&config)
                    .unwrap(),
            ),
        };
        (config, SingleBinding::for_test(facts, entry, None))
    }

    fn current_body() -> Value {
        json!({"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AAA"}}]}]})
    }
    fn historical_body() -> Value {
        json!({"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AAA"}},{"type":"text","text":"keep"}]},{"role":"assistant","content":"seen"},{"role":"user","content":"continue"}]})
    }
    fn text_body() -> Value {
        json!({"messages":[{"role":"user","content":"hello"}]})
    }
    fn upstream(message: &str) -> ImageAttemptChain {
        ImageAttemptChain {
            attempts: vec![ImageAttempt {
                provider: "provider".into(),
                model: "upstream".into(),
                error: message.into(),
                status: 500,
            }],
            error: BridgeError::Upstream(message.to_string().into()),
        }
    }
    fn invalid(message: &str) -> ImageAttemptChain {
        ImageAttemptChain {
            attempts: Vec::new(),
            error: BridgeError::InvalidRequest(message.into()),
        }
    }
    fn context_excluded() -> ImageAttemptChain {
        ImageAttemptChain {
            attempts: Vec::new(),
            error: BridgeError::ContextExcluded,
        }
    }
    fn prepared(tier: ImageCapabilityTier, drop: bool, body: Value) -> PreparedImageRequest {
        let (config, binding) = fixture(tier, drop);
        prepare_image_request(&config, &binding, WireProtocol::ChatCompletions, body).unwrap()
    }

    #[test]
    fn scalar_current_image_success() {
        let image = prepared(ImageCapabilityTier::Capable, false, current_body());
        assert!(matches!(
            classify_single_binding_result(
                image.failure_family,
                Ok::<_, ImageAttemptChain>("selected")
            ),
            ImageRoutingOutcome::Success("selected")
        ));
    }

    #[test]
    fn scalar_current_image_upstream_returns_no_capable() {
        let image = prepared(ImageCapabilityTier::Capable, false, current_body());
        match classify_single_binding_result::<()>(image.failure_family, Err(upstream("fail"))) {
            ImageRoutingOutcome::NoCapableAvailable { attempts, marker } => {
                assert_eq!(attempts.len(), 1);
                assert_eq!(marker, IMAGE_STAGE_CURRENT);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scalar_context_exclusion_is_distinct_from_missing_image_capability() {
        for family in [
            ImageFailureFamily::Plain,
            ImageFailureFamily::Current,
            ImageFailureFamily::UnknownCurrent,
            ImageFailureFamily::Historical,
        ] {
            assert!(matches!(
                classify_single_binding_result::<()>(family, Err(context_excluded())),
                ImageRoutingOutcome::ContextExcluded
            ));
        }
    }

    #[test]
    fn scalar_historical_failure_keeps_real_upstream() {
        match classify_single_binding_result::<()>(
            ImageFailureFamily::Historical,
            Err(upstream("real-upstream")),
        ) {
            ImageRoutingOutcome::AllProvidersFailed {
                error,
                attempts,
                marker,
                failure,
                ..
            } => {
                assert_eq!(error, "real-upstream");
                assert_eq!(attempts.len(), 1);
                assert_eq!(marker, Some(IMAGE_STAGE_HISTORICAL));
                assert_eq!(failure.unwrap().message(), "real-upstream");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scalar_historical_capable_failure_is_not_replaced() {
        match classify_single_binding_result::<()>(
            ImageFailureFamily::Historical,
            Err(upstream("real-upstream")),
        ) {
            ImageRoutingOutcome::AllProvidersFailed {
                error,
                attempts,
                marker,
                failure,
                ..
            } => {
                assert_eq!(error, "real-upstream");
                assert_eq!(attempts.len(), 1);
                assert_eq!(marker, Some(IMAGE_STAGE_HISTORICAL));
                assert_eq!(failure.unwrap().message(), "real-upstream");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scalar_plain_upstream_returns_all_failed() {
        match classify_single_binding_result::<()>(
            ImageFailureFamily::Plain,
            Err(upstream("real-upstream")),
        ) {
            ImageRoutingOutcome::AllProvidersFailed {
                error,
                attempts,
                marker,
                failure,
                ..
            } => {
                assert_eq!(error, "real-upstream");
                assert_eq!(attempts.len(), 1);
                assert_eq!(marker, None);
                assert_eq!(failure.unwrap().message(), "real-upstream");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scalar_historical_upstream_returns_all_failed() {
        match classify_single_binding_result::<()>(
            ImageFailureFamily::Historical,
            Err(upstream("real-upstream")),
        ) {
            ImageRoutingOutcome::AllProvidersFailed {
                error,
                attempts,
                marker,
                failure,
                ..
            } => {
                assert_eq!(error, "real-upstream");
                assert_eq!(attempts.len(), 1);
                assert_eq!(marker, Some(IMAGE_STAGE_HISTORICAL));
                assert_eq!(failure.unwrap().message(), "real-upstream");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scalar_current_failure_keeps_real_attempts() {
        let outcome = classify_single_binding_result::<()>(
            ImageFailureFamily::Current,
            Err(upstream("real")),
        );
        match outcome {
            ImageRoutingOutcome::NoCapableAvailable { attempts, marker } => {
                assert_eq!(attempts[0].error, "real");
                assert_eq!(marker, IMAGE_STAGE_CURRENT);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scalar_current_invalid_request_propagates() {
        match classify_single_binding_result::<()>(ImageFailureFamily::Current, Err(invalid("bad")))
        {
            ImageRoutingOutcome::InvalidRequest { message, attempts } => {
                assert_eq!(message, "bad");
                assert!(attempts.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scalar_historical_invalid_request_short_circuits() {
        match classify_single_binding_result::<()>(
            ImageFailureFamily::Historical,
            Err(invalid("bad")),
        ) {
            ImageRoutingOutcome::InvalidRequest { message, attempts } => {
                assert_eq!(message, "bad");
                assert!(attempts.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scalar_plain_invalid_request_propagates() {
        match classify_single_binding_result::<()>(ImageFailureFamily::Plain, Err(invalid("bad"))) {
            ImageRoutingOutcome::InvalidRequest { message, attempts } => {
                assert_eq!(message, "bad");
                assert!(attempts.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scalar_unknown_current_preserves_same_binding_attempt_history() {
        let mut chain = upstream("second-key");
        chain.attempts.insert(
            0,
            ImageAttempt {
                provider: "provider".into(),
                model: "upstream".into(),
                error: "first-key".into(),
                status: 429,
            },
        );
        match classify_single_binding_result::<()>(ImageFailureFamily::UnknownCurrent, Err(chain)) {
            ImageRoutingOutcome::NoCapableAvailable { attempts, marker } => {
                assert_eq!(attempts.len(), 2);
                assert_eq!(attempts[0].error, "first-key");
                assert_eq!(attempts[1].error, "second-key");
                assert_eq!(marker, IMAGE_STAGE_UNKNOWN_LAST_RESORT);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scalar_image_health_policy_controls_local_cooldown_fixture() {
        use crate::route::ProviderHealthStore;
        for (tier, drop, body, expected_health) in [
            (ImageCapabilityTier::Unknown, false, current_body(), false),
            (ImageCapabilityTier::Capable, false, current_body(), true),
            (
                ImageCapabilityTier::Incapable,
                true,
                historical_body(),
                true,
            ),
            (ImageCapabilityTier::Unknown, false, historical_body(), true),
        ] {
            let health = ProviderHealthStore::new(30);
            let image = prepared(tier, drop, body);
            assert_eq!(image.record_health, expected_health);
            let now = std::time::Instant::now();
            if image.record_health {
                health.record_failure("provider", Some("account"), now);
            }
            assert_eq!(
                health.is_healthy("provider", Some("account"), now),
                !expected_health
            );
        }
    }

    #[test]
    fn scalar_historical_capable_keeps_original_body() {
        let body = historical_body();
        let image = prepared(ImageCapabilityTier::Capable, true, body.clone());
        assert_eq!(image.body, body);
        assert!(image.record_health);
        assert!(matches!(
            classify_single_binding_result(image.failure_family, Ok::<_, ImageAttemptChain>(())),
            ImageRoutingOutcome::Success(())
        ));
    }

    #[test]
    fn scalar_historical_unknown_strips_before_first_send() {
        let body = historical_body();
        let image = prepared(ImageCapabilityTier::Unknown, true, body.clone());
        assert_eq!(
            image.body,
            strip_historical_images(WireProtocol::ChatCompletions, &body)
        );
        assert!(!image.record_health);
        assert!(matches!(
            classify_single_binding_result(image.failure_family, Ok::<_, ImageAttemptChain>(())),
            ImageRoutingOutcome::Success(())
        ));
    }

    #[test]
    fn scalar_historical_stripped_context_metadata_matches_selected_body() {
        let (config, binding) = fixture(ImageCapabilityTier::Incapable, true);
        let body = json!({"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":format!("data:image/png;base64,{}", "A".repeat(10_000))}}]},{"role":"assistant","content":"seen"},{"role":"user","content":"latest text"}],"max_tokens":257});
        let original = crate::context_gate::ContextRequest::for_binding(
            WireProtocol::ChatCompletions,
            &body,
            binding.entry(),
        );
        let original_skip = crate::context_gate::context_skip(binding.entry(), &original).unwrap();
        let stripped = strip_historical_images(WireProtocol::ChatCompletions, &body);
        let selected = crate::context_gate::ContextRequest::for_binding(
            WireProtocol::ChatCompletions,
            &stripped,
            binding.entry(),
        );
        let selected_skip = crate::context_gate::context_skip(binding.entry(), &selected).unwrap();
        assert!(selected_skip.input_estimate < original_skip.input_estimate);
        assert_eq!(
            original_skip.confidence,
            crate::context_gate::ContextEstimateConfidence::TokenizerAndMediaUncertain
        );
        assert_eq!(
            selected_skip.confidence,
            crate::context_gate::ContextEstimateConfidence::TokenizerUncertain
        );
        match crate::handlers::prepare_generation_binding(
            &config,
            WireProtocol::ChatCompletions,
            binding,
            body,
        ) {
            Err(crate::handlers::GenerationPreparationRefusal::Context { skip, .. }) => {
                assert_eq!(skip, selected_skip);
                assert_eq!(skip.output_reserve, 257);
                assert_eq!(
                    skip.basis,
                    crate::context_gate::ContextGateBasis::ExplicitOutputReserve
                );
            }
            _ => panic!("selected stripped body must carry its own proven context metadata"),
        }
    }

    #[test]
    fn scalar_plain_success() {
        let image = prepared(ImageCapabilityTier::Unknown, false, text_body());
        assert!(image.record_health);
        assert!(matches!(
            classify_single_binding_result(image.failure_family, Ok::<_, ImageAttemptChain>("ok")),
            ImageRoutingOutcome::Success("ok")
        ));
    }

    #[test]
    fn scalar_stripping_keeps_non_image_siblings() {
        let original = historical_body();
        let image = prepared(ImageCapabilityTier::Incapable, true, original.clone());
        assert!(!crate::request_analysis::request_has_images(
            WireProtocol::ChatCompletions,
            &image.body
        ));
        assert_eq!(
            image.body["messages"][0]["content"],
            json!([{"type":"text","text":"keep"}])
        );
        assert_eq!(image.body["messages"][2], original["messages"][2]);
    }

    #[test]
    fn scalar_image_matrix_covers_all_eighteen_body_health_failure_cases() {
        let mut cases = 0;
        for class in 0..3 {
            for tier in [
                ImageCapabilityTier::Capable,
                ImageCapabilityTier::Unknown,
                ImageCapabilityTier::Incapable,
            ] {
                for drop in [false, true] {
                    cases += 1;
                    let (config, binding) = fixture(tier, drop);
                    let original = match class {
                        0 => text_body(),
                        1 => current_body(),
                        _ => historical_body(),
                    };
                    let result = prepare_image_request(
                        &config,
                        &binding,
                        WireProtocol::ChatCompletions,
                        original.clone(),
                    );
                    if class == 1 && tier == ImageCapabilityTier::Incapable {
                        assert!(matches!(
                            result,
                            Err(ImagePreparationRefusal::UnsupportedCurrentImage)
                        ));
                        continue;
                    }
                    let image = result.unwrap();
                    let stripped = class == 2 && drop && tier != ImageCapabilityTier::Capable;
                    assert_eq!(
                        image.body,
                        if stripped {
                            strip_historical_images(WireProtocol::ChatCompletions, &original)
                        } else {
                            original
                        }
                    );
                    let image_specific = class == 1 || (class == 2 && drop);
                    assert_eq!(
                        image.record_health,
                        !(image_specific && tier == ImageCapabilityTier::Unknown)
                    );
                    let family = match (class, drop, tier) {
                        (1, _, ImageCapabilityTier::Unknown) => ImageFailureFamily::UnknownCurrent,
                        (1, _, _) => ImageFailureFamily::Current,
                        (2, true, _) => ImageFailureFamily::Historical,
                        _ => ImageFailureFamily::Plain,
                    };
                    assert_eq!(image.failure_family, family);
                }
            }
        }
        assert_eq!(cases, 18);
    }

    #[test]
    fn scalar_classifier_keeps_retry_after_and_missing_model_metadata_for_renderer() {
        let mut failure: crate::forward::UpstreamFailure = "missing model".to_string().into();
        failure.status = 404;
        failure.retry_after_secs = Some(17);
        failure.upstream_body = Some(br#"{"error":{"message":"missing model"}}"#.to_vec());
        failure.upstream_format = Some(mw_core::types::ProviderFormat::OpenAI);
        let chain = ImageAttemptChain {
            attempts: vec![ImageAttempt {
                provider: "provider".into(),
                model: "upstream".into(),
                error: "missing model".into(),
                status: 404,
            }],
            error: BridgeError::Upstream(failure),
        };
        match classify_single_binding_result::<()>(ImageFailureFamily::Historical, Err(chain)) {
            ImageRoutingOutcome::AllProvidersFailed {
                retry_after_secs,
                attempts,
                marker,
                failure,
                ..
            } => {
                assert_eq!(retry_after_secs, Some(17));
                assert_eq!(attempts[0].status, 404);
                assert_eq!(marker, Some(IMAGE_STAGE_HISTORICAL));
                let failure = failure.unwrap();
                assert_eq!(failure.status, 404);
                assert_eq!(
                    failure.upstream_body.unwrap(),
                    br#"{"error":{"message":"missing model"}}"#
                );
                assert_eq!(
                    failure.upstream_format,
                    Some(mw_core::types::ProviderFormat::OpenAI)
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scalar_classifier_preserves_unsupported_parameter_and_context_exclusion_types() {
        for family in [
            ImageFailureFamily::Plain,
            ImageFailureFamily::Current,
            ImageFailureFamily::UnknownCurrent,
            ImageFailureFamily::Historical,
        ] {
            let unsupported = ImageAttemptChain {
                attempts: Vec::new(),
                error: BridgeError::UnsupportedParameter("strict unsupported".into()),
            };
            assert!(
                matches!(classify_single_binding_result::<()>(family, Err(unsupported)), ImageRoutingOutcome::InvalidRequest { message, .. } if message == "strict unsupported")
            );
            let excluded = ImageAttemptChain {
                attempts: Vec::new(),
                error: BridgeError::ContextExcluded,
            };
            assert!(matches!(
                classify_single_binding_result::<()>(family, Err(excluded)),
                ImageRoutingOutcome::ContextExcluded
            ));
        }
    }
}
