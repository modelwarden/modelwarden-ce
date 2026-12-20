use serde_json::Value;

use crate::protocol_bridge::BridgeError;
use crate::request_analysis::{ImageRoutingPlan, strip_historical_images};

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
    /// The upstream's HTTP status for this attempt (0 when it never got one).
    /// A missing-model 404 is answered as such only when every attempt was a
    /// 404 (Worker/Gemini-Live #4006 rule 3).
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
        /// missing-model 404 back exactly as the last upstream sent it
        /// (Worker/Gemini-Live #4006).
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

/// Execute an image-routing plan against the given provider set.
///
/// `try_providers` is a protocol-specific async closure that receives the
/// provider slice, the parallel per-entry health-record slice (D2c:
/// `false` only for unknown-tier entries), an optional body value
/// (the original body for the first attempt, or a freshly stripped body
/// for fallback attempts), and the next stage's providers. It attempts each
/// provider in priority order and returns `Ok(T)` on success or
/// `Err(ImageAttemptChain)` on failure.
///
/// The executor handles the three-way match on `ImageRoutingPlan`:
/// - `CurrentImage`: try image-capable providers first; if they are all
///   exhausted upstream, try the unknown-tier group as last resort (D2b);
///   on exhaustion of both return `NoCapableAvailable`.
/// - `HistoricalFallback`: try image-capable first; on upstream failure,
///   strip historical images and try the merged unknown+incapable group;
///   on exhaustion return `AllProvidersFailed`.
/// - `All`: try all providers; on exhaustion return `AllProvidersFailed`.
///
/// `InvalidRequest` from any attempt short-circuits immediately
/// regardless of plan variant.
///
/// `original_body` is the parsed request body (if available), used
/// to produce the stripped body for `HistoricalFallback`.
/// `protocol` is the wire protocol, passed to `strip_historical_images`.
pub(crate) async fn execute_image_routing_plan<T, F, Fut>(
    plan: &ImageRoutingPlan,
    protocol: crate::protocol_bridge::WireProtocol,
    original_body: Option<&Value>,
    try_providers: F,
) -> ImageRoutingOutcome<T>
where
    F: Fn(
        &[mw_core::types::ProviderEntry],
        &[bool],
        Option<Value>,
        &[mw_core::types::ProviderEntry],
    ) -> Fut,
    Fut: std::future::Future<Output = Result<T, ImageAttemptChain>>,
{
    match plan {
        ImageRoutingPlan::CurrentImage {
            image_capable,
            unknown_capable,
        } => {
            let mut attempts = Vec::new();
            let image_error = match try_providers(
                &image_capable.entries,
                &image_capable.record_health,
                original_body.cloned(),
                &unknown_capable.entries,
            )
            .await
            {
                Ok(result) => return ImageRoutingOutcome::Success(result),
                Err(chain) => {
                    attempts.extend(chain.attempts);
                    match chain.error {
                        BridgeError::InvalidRequest(message)
                        | BridgeError::UnsupportedParameter(message) => {
                            return ImageRoutingOutcome::InvalidRequest { message, attempts };
                        }
                        BridgeError::Upstream(error) => Some(error),
                        BridgeError::ContextExcluded => None,
                    }
                }
            };
            if unknown_capable.is_empty() {
                return if image_error.is_some() {
                    ImageRoutingOutcome::NoCapableAvailable {
                        attempts,
                        marker: IMAGE_STAGE_CURRENT,
                    }
                } else {
                    ImageRoutingOutcome::ContextExcluded
                };
            }
            match try_providers(
                &unknown_capable.entries,
                &unknown_capable.record_health,
                original_body.cloned(),
                &[],
            )
            .await
            {
                Ok(result) => ImageRoutingOutcome::Success(result),
                Err(chain) => {
                    attempts.extend(chain.attempts);
                    match chain.error {
                        // A parameter the target wire cannot carry is the
                        // client's own request failing, exactly like a
                        // malformed one: the same terminal 400, never a
                        // fallback to a binding that would answer something
                        // else.
                        BridgeError::InvalidRequest(message)
                        | BridgeError::UnsupportedParameter(message) => {
                            ImageRoutingOutcome::InvalidRequest { message, attempts }
                        }
                        BridgeError::Upstream(_) => ImageRoutingOutcome::NoCapableAvailable {
                            attempts,
                            marker: IMAGE_STAGE_UNKNOWN_LAST_RESORT,
                        },
                        BridgeError::ContextExcluded if attempts.is_empty() => {
                            ImageRoutingOutcome::ContextExcluded
                        }
                        BridgeError::ContextExcluded => ImageRoutingOutcome::NoCapableAvailable {
                            attempts,
                            marker: IMAGE_STAGE_UNKNOWN_LAST_RESORT,
                        },
                    }
                }
            }
        }
        ImageRoutingPlan::HistoricalFallback {
            image_capable,
            non_image_capable,
        } => {
            let mut attempts = Vec::new();
            let image_error = match try_providers(
                &image_capable.entries,
                &image_capable.record_health,
                original_body.cloned(),
                &non_image_capable.entries,
            )
            .await
            {
                Ok(result) => return ImageRoutingOutcome::Success(result),
                Err(chain) => {
                    attempts.extend(chain.attempts);
                    match chain.error {
                        BridgeError::InvalidRequest(message)
                        | BridgeError::UnsupportedParameter(message) => {
                            return ImageRoutingOutcome::InvalidRequest { message, attempts };
                        }
                        BridgeError::Upstream(error) => Some(error),
                        BridgeError::ContextExcluded => None,
                    }
                }
            };
            if non_image_capable.is_empty() && image_error.is_none() {
                return ImageRoutingOutcome::ContextExcluded;
            }
            let stripped_body = original_body.map(|body| strip_historical_images(protocol, body));
            match try_providers(
                &non_image_capable.entries,
                &non_image_capable.record_health,
                stripped_body,
                &[],
            )
            .await
            {
                Ok(result) => ImageRoutingOutcome::Success(result),
                Err(chain) => {
                    attempts.extend(chain.attempts);
                    match chain.error {
                        BridgeError::InvalidRequest(message)
                        | BridgeError::UnsupportedParameter(message) => {
                            ImageRoutingOutcome::InvalidRequest { message, attempts }
                        }
                        BridgeError::ContextExcluded => match image_error {
                            Some(error) => ImageRoutingOutcome::AllProvidersFailed {
                                error: error.message().to_string(),
                                retry_after_secs: error.retry_after_secs(),
                                attempts,
                                marker: Some(IMAGE_STAGE_HISTORICAL),
                                failure: Some(error),
                            },
                            None => ImageRoutingOutcome::ContextExcluded,
                        },
                        BridgeError::Upstream(error) => {
                            // Keep the existing final-error preference: without any
                            // fallback entries the image-group error is more meaningful.
                            let final_error = if non_image_capable.is_empty() {
                                image_error.unwrap_or(error)
                            } else {
                                error
                            };
                            ImageRoutingOutcome::AllProvidersFailed {
                                error: final_error.message().to_string(),
                                retry_after_secs: final_error.retry_after_secs(),
                                attempts,
                                marker: Some(IMAGE_STAGE_HISTORICAL),
                                failure: Some(final_error),
                            }
                        }
                    }
                }
            }
        }
        ImageRoutingPlan::All { providers } => {
            match try_providers(
                &providers.entries,
                &providers.record_health,
                original_body.cloned(),
                &[],
            )
            .await
            {
                Ok(result) => ImageRoutingOutcome::Success(result),
                Err(chain) => match chain.error {
                    BridgeError::InvalidRequest(message)
                    | BridgeError::UnsupportedParameter(message) => {
                        ImageRoutingOutcome::InvalidRequest {
                            message,
                            attempts: chain.attempts,
                        }
                    }
                    BridgeError::Upstream(error) => ImageRoutingOutcome::AllProvidersFailed {
                        error: error.message().to_string(),
                        retry_after_secs: error.retry_after_secs(),
                        attempts: chain.attempts,
                        marker: None,
                        failure: Some(error),
                    },
                    BridgeError::ContextExcluded => ImageRoutingOutcome::ContextExcluded,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use mw_core::config::ModelWardenConfig;
    use mw_core::types::{ProviderEntry, ProviderFormat};
    use serde_json::json;

    use super::*;
    use crate::protocol_bridge::WireProtocol;
    use crate::request_analysis::resolve_image_routing_plan;

    fn make_entries(count: usize) -> Vec<ProviderEntry> {
        (0..count)
            .map(|i| ProviderEntry {
                auth_style: None,
                transport_inferred: false,
                api_keys: Vec::new(),
                context_window: None,
                context_window_source: None,
                name: format!("provider-{i}"),
                endpoint: format!("http://upstream-{i}"),
                api_key: String::new(),
                auth: None,
                format: ProviderFormat::OpenAI,
                priority: (i + 1) as u32,
                model: String::new(),
                chatgpt_subscription: false,
                claude_subscription_endpoint: false,
                account_ref: Some(format!("acct-{i}")),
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
            })
            .collect()
    }

    fn make_config(image_capable: &[bool], drop_historical: bool) -> ModelWardenConfig {
        let declarations: Vec<Option<bool>> = image_capable.iter().map(|b| Some(*b)).collect();
        make_config_tiers(&declarations, drop_historical)
    }

    /// `Some(image)` declares capabilities explicitly; `None` omits the
    /// declaration entirely (unknown tier).
    fn make_config_tiers(
        declarations: &[Option<bool>],
        drop_historical: bool,
    ) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        let route = config.route.entry("test-model".to_string()).or_default();
        for (i, declaration) in declarations.iter().enumerate() {
            let name = format!("provider-{i}");
            route.push(mw_core::config::ProviderConfig::reference(
                &name,
                (i + 1) as u32,
            ));
            config.provider_models.insert(
                name.clone(),
                mw_core::config::ProviderModelConfig {
                    transport_inferred: false,
                    account_ref: format!("acct-{i}"),
                    transport_ref: "chat".to_string(),
                    model: "upstream".to_string(),
                    capabilities: declaration.map(|image| mw_core::config::CapabilityDeclaration {
                        input: Some(mw_core::config::ModalitySet {
                            text: true,
                            image,
                            video: false,
                            audio: false,
                            pdf: false,
                        }),
                        output: Some(mw_core::config::ModalitySet::default()),
                        ..Default::default()
                    }),
                    context_window: None,
                    catalog_filled: false,
                    default_parameters: None,
                },
            );
        }
        config.proxy.drop_historical_image_fallback = drop_historical;
        config
    }

    fn current_image_body() -> Value {
        json!({"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "current"}}]}]})
    }

    fn historical_image_body() -> Value {
        json!({"messages": [
            {"role": "user", "content": [{"type": "image_url", "image_url": {"url": "old"}}]},
            {"role": "assistant", "content": "reply"},
            {"role": "user", "content": "latest text"}
        ]})
    }

    fn text_only_body() -> Value {
        json!({"messages": [{"role": "user", "content": "just text"}]})
    }

    fn chain_upstream(
        entries: &[mw_core::types::ProviderEntry],
        message: &str,
    ) -> ImageAttemptChain {
        ImageAttemptChain {
            attempts: entries
                .iter()
                .map(|entry| ImageAttempt {
                    provider: entry.name.clone(),
                    model: entry.model.clone(),
                    error: message.to_string(),
                    status: 0,
                })
                .collect(),
            error: BridgeError::Upstream(message.to_string().into()),
        }
    }

    fn chain_invalid(message: &str) -> ImageAttemptChain {
        ImageAttemptChain {
            attempts: Vec::new(),
            error: BridgeError::InvalidRequest(message.to_string()),
        }
    }

    fn chain_context_excluded() -> ImageAttemptChain {
        ImageAttemptChain {
            attempts: Vec::new(),
            error: BridgeError::ContextExcluded,
        }
    }

    #[tokio::test]
    async fn executor_current_image_success() {
        let config = make_config(&[true], false);
        let providers = make_entries(1);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        )
        .expect("plan exists");
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
            |_, _, _, _| async { Ok::<_, ImageAttemptChain>("success") },
        )
        .await;
        assert!(matches!(result, ImageRoutingOutcome::Success(_)));
    }

    #[tokio::test]
    async fn executor_current_image_upstream_returns_no_capable() {
        let config = make_config(&[true], false);
        let providers = make_entries(1);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        )
        .expect("plan exists");
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
            |entries, _, _, _| {
                let chain = chain_upstream(entries, "fail");
                async move { Err::<&str, _>(chain) }
            },
        )
        .await;
        match result {
            ImageRoutingOutcome::NoCapableAvailable { attempts, marker } => {
                assert_eq!(marker, IMAGE_STAGE_CURRENT);
                assert_eq!(attempts.len(), 1);
                assert_eq!(attempts[0].provider, "provider-0");
                assert_eq!(attempts[0].error, "fail");
            }
            _ => panic!("expected NoCapableAvailable, got {result:?}"),
        }
    }

    #[tokio::test]
    async fn executor_context_exclusion_is_distinct_from_missing_image_capability() {
        let config = make_config(&[true], false);
        let providers = make_entries(1);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        )
        .expect("plan exists");
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
            |_, _, _, _| async { Err::<&str, _>(chain_context_excluded()) },
        )
        .await;
        assert!(matches!(result, ImageRoutingOutcome::ContextExcluded));
    }

    #[tokio::test]
    async fn executor_context_excluded_stage_does_not_hide_a_viable_later_stage() {
        let config = make_config_tiers(&[Some(true), None], false);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        )
        .expect("plan exists");
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_for_closure = calls.clone();
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
            move |_, _, _, _| {
                let call = calls_for_closure.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    if call == 0 {
                        Err(chain_context_excluded())
                    } else {
                        Ok("fallback-success")
                    }
                }
            },
        )
        .await;
        assert!(matches!(
            result,
            ImageRoutingOutcome::Success("fallback-success")
        ));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn executor_exposes_only_the_immediately_later_stage() {
        async fn observed_stages(
            plan: &ImageRoutingPlan,
            protocol: WireProtocol,
            body: &Value,
        ) -> Vec<(Vec<String>, Vec<String>)> {
            let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let seen_for_closure = seen.clone();
            let outcome = execute_image_routing_plan(
                plan,
                protocol,
                Some(body),
                move |entries, _, _, next_stage| {
                    let entries = entries.to_vec();
                    let next_stage = next_stage.to_vec();
                    let seen = seen_for_closure.clone();
                    async move {
                        seen.lock().unwrap().push((
                            entries.iter().map(|entry| entry.name.clone()).collect(),
                            next_stage.iter().map(|entry| entry.name.clone()).collect(),
                        ));
                        if next_stage.is_empty() {
                            Ok::<_, ImageAttemptChain>("later-stage-success")
                        } else {
                            Err(chain_context_excluded())
                        }
                    }
                },
            )
            .await;
            assert!(matches!(
                outcome,
                ImageRoutingOutcome::Success("later-stage-success")
            ));
            std::sync::Arc::try_unwrap(seen)
                .expect("executor released observation clone")
                .into_inner()
                .unwrap()
        }

        let current_config = make_config_tiers(&[Some(true), None], false);
        let current_providers = make_entries(2);
        let current_body = current_image_body();
        let current_plan = resolve_image_routing_plan(
            &current_config,
            &current_providers,
            WireProtocol::ChatCompletions,
            Some(&current_body),
        )
        .expect("current-image plan exists");
        assert_eq!(
            observed_stages(&current_plan, WireProtocol::ChatCompletions, &current_body).await,
            vec![
                (
                    vec!["provider-0".to_string()],
                    vec!["provider-1".to_string()]
                ),
                (vec!["provider-1".to_string()], Vec::new()),
            ]
        );

        let historical_config = make_config(&[true, false], true);
        let historical_providers = make_entries(2);
        let historical_body = historical_image_body();
        let historical_plan = resolve_image_routing_plan(
            &historical_config,
            &historical_providers,
            WireProtocol::ChatCompletions,
            Some(&historical_body),
        )
        .expect("historical-image plan exists");
        assert_eq!(
            observed_stages(
                &historical_plan,
                WireProtocol::ChatCompletions,
                &historical_body
            )
            .await,
            vec![
                (
                    vec!["provider-0".to_string()],
                    vec!["provider-1".to_string()]
                ),
                (vec!["provider-1".to_string()], Vec::new()),
            ]
        );
    }

    #[tokio::test]
    async fn executor_real_historical_failure_survives_context_excluded_fallback() {
        let config = make_config(&[true, false], true);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
        )
        .expect("plan exists");
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_for_closure = calls.clone();
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
            move |entries, _, _, _| {
                let entries = entries.to_vec();
                let call = calls_for_closure.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    if call == 0 {
                        Err::<&str, _>(chain_upstream(&entries, "capable-real-failure"))
                    } else {
                        Err(chain_context_excluded())
                    }
                }
            },
        )
        .await;
        match result {
            ImageRoutingOutcome::AllProvidersFailed {
                error,
                attempts,
                marker,
                ..
            } => {
                assert_eq!(error, "capable-real-failure");
                assert_eq!(attempts.len(), 1);
                assert_eq!(marker, Some(IMAGE_STAGE_HISTORICAL));
            }
            _ => panic!("expected AllProvidersFailed, got {result:?}"),
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn executor_current_image_real_failure_survives_context_excluded_unknown_stage() {
        let config = make_config_tiers(&[Some(true), None], false);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        )
        .expect("plan exists");
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_for_closure = calls.clone();
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
            move |entries, _, _, _| {
                let entries = entries.to_vec();
                let call = calls_for_closure.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    if call == 0 {
                        Err::<&str, _>(chain_upstream(&entries, "capable-real-failure"))
                    } else {
                        Err(chain_context_excluded())
                    }
                }
            },
        )
        .await;
        match result {
            ImageRoutingOutcome::NoCapableAvailable { attempts, marker } => {
                assert_eq!(marker, IMAGE_STAGE_UNKNOWN_LAST_RESORT);
                assert_eq!(attempts.len(), 1);
                assert_eq!(attempts[0].provider, "provider-0");
                assert_eq!(attempts[0].error, "capable-real-failure");
            }
            _ => panic!("expected NoCapableAvailable, got {result:?}"),
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn executor_current_image_invalid_request_propagates() {
        let config = make_config(&[true], false);
        let providers = make_entries(1);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        )
        .expect("plan exists");
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
            |_, _, _, _| async { Err::<&str, _>(chain_invalid("bad")) },
        )
        .await;
        match result {
            ImageRoutingOutcome::InvalidRequest { message, attempts } => {
                assert_eq!(message, "bad");
                assert!(attempts.is_empty());
            }
            _ => panic!("expected InvalidRequest, got {result:?}"),
        }
    }

    #[tokio::test]
    async fn executor_current_image_tries_unknown_tier_after_capable_fails() {
        // capable declares image=true; unknown omits the declaration.
        let config = make_config_tiers(&[Some(true), None], false);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        )
        .expect("plan exists");
        let seen_groups =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::<(Vec<String>, Vec<bool>)>::new()));
        let seen_clone = seen_groups.clone();
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
            |entries, record_health, _, _| {
                let seen = seen_clone.clone();
                let entries = entries.to_vec();
                let flags = record_health.to_vec();
                async move {
                    seen.lock()
                        .unwrap()
                        .push((entries.iter().map(|e| e.name.clone()).collect(), flags));
                    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
                    if names.contains(&"provider-0") {
                        Err(chain_upstream(&entries, "capable-fail"))
                    } else {
                        Ok("unknown-success")
                    }
                }
            },
        )
        .await;
        match result {
            ImageRoutingOutcome::Success(value) => assert_eq!(value, "unknown-success"),
            _ => panic!("expected Success via unknown tier, got {result:?}"),
        }
        let groups = seen_groups.lock().unwrap().clone();
        assert_eq!(
            groups,
            vec![
                (vec!["provider-0".to_string()], vec![true]),
                (vec!["provider-1".to_string()], vec![false]),
            ],
            "capable group must run first, unknown second with flag false"
        );
    }

    #[tokio::test]
    async fn executor_current_image_both_groups_fail_returns_no_capable_with_attempts() {
        let config = make_config_tiers(&[None], false);
        let providers = make_entries(1);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        )
        .expect("plan exists");
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
            |entries, _, _, _| {
                let chain = chain_upstream(entries, "unknown-fail");
                async move { Err::<&str, _>(chain) }
            },
        )
        .await;
        match result {
            ImageRoutingOutcome::NoCapableAvailable { attempts, marker } => {
                assert_eq!(marker, IMAGE_STAGE_UNKNOWN_LAST_RESORT);
                assert_eq!(attempts.len(), 1);
                assert_eq!(attempts[0].provider, "provider-0");
                assert_eq!(attempts[0].error, "unknown-fail");
            }
            _ => panic!("expected NoCapableAvailable, got {result:?}"),
        }
    }

    #[tokio::test]
    async fn executor_current_image_unknown_failure_no_cooldown_write() {
        use crate::route::ProviderHealthStore;

        let health = ProviderHealthStore::new(30);

        // Phase 1: CurrentImage over a capable + an unknown-tier provider.
        // Emulates the production handler loop: failures record health ONLY
        // when the executor-supplied flag says so.
        let config = make_config_tiers(&[Some(true), None], false);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
        )
        .expect("plan exists");
        let outcome = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&current_image_body()),
            |entries, record_health, _, _| {
                let health = health.clone();
                let entries = entries.to_vec();
                let flags = record_health.to_vec();
                async move {
                    for (index, entry) in entries.iter().enumerate() {
                        if flags.get(index).copied().unwrap_or(true) {
                            health.record_failure(
                                &entry.name,
                                entry.account_ref.as_deref(),
                                std::time::Instant::now(),
                            );
                        }
                    }
                    Err::<&str, _>(chain_upstream(&entries, "fail"))
                }
            },
        )
        .await;
        assert!(matches!(
            outcome,
            ImageRoutingOutcome::NoCapableAvailable { .. }
        ));
        assert!(
            health.is_healthy("provider-1", Some("acct-1"), std::time::Instant::now()),
            "unknown-tier failure must not write a cooldown"
        );
        assert!(
            !health.is_healthy("provider-0", Some("acct-0"), std::time::Instant::now()),
            "capable-tier failure must cool normally"
        );

        // Phase 2: an incapable-tier failure cools its provider even though
        // the previous run left the store otherwise healthy.
        let config = make_config(&[false], true);
        let providers = make_entries(1);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
        )
        .expect("plan exists");
        let outcome = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
            |entries, record_health, _, _| {
                let health = health.clone();
                let entries = entries.to_vec();
                let flags = record_health.to_vec();
                async move {
                    for (index, entry) in entries.iter().enumerate() {
                        if flags.get(index).copied().unwrap_or(true) {
                            health.record_failure(
                                &entry.name,
                                entry.account_ref.as_deref(),
                                std::time::Instant::now(),
                            );
                        }
                    }
                    Err::<&str, _>(chain_upstream(&entries, "incapable-fail"))
                }
            },
        )
        .await;
        assert!(matches!(
            outcome,
            ImageRoutingOutcome::AllProvidersFailed { .. }
        ));
        assert!(
            !health.is_healthy("provider-0", Some("acct-0"), std::time::Instant::now()),
            "incapable-tier failure must cool the provider"
        );
    }

    #[tokio::test]
    async fn executor_historical_fallback_success_on_first_group() {
        let config = make_config(&[true, false], true);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
        )
        .expect("plan exists");
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
            |entries, _, _, _| {
                let len = entries.len();
                async move { Ok::<_, ImageAttemptChain>(len) }
            },
        )
        .await;
        match result {
            ImageRoutingOutcome::Success(count) => assert_eq!(count, 1),
            _ => panic!("expected Success, got {result:?}"),
        }
    }

    #[tokio::test]
    async fn executor_historical_fallback_success_on_second_group() {
        let config = make_config(&[true, false], true);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
        )
        .expect("plan exists");
        let call_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let call_count_clone = call_count.clone();
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
            |entries, _, _, _| {
                let call_count = call_count_clone.clone();
                let len = entries.len();
                async move {
                    let n = call_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if n == 0 {
                        Err(chain_upstream(&[], "fail"))
                    } else {
                        Ok(len)
                    }
                }
            },
        )
        .await;
        match result {
            ImageRoutingOutcome::Success(count) => assert_eq!(count, 1),
            _ => panic!("expected Success, got {result:?}"),
        }
        assert_eq!(call_count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn executor_historical_fallback_accounts_from_the_stripped_stage_body() {
        let config = make_config(&[true, false], true);
        let providers = make_entries(2);
        let original = json!({
            "messages": [
                {"role": "user", "content": [{
                    "type": "image_url",
                    "image_url": {"url": format!("data:image/png;base64,{}", "A".repeat(10_000))}
                }]},
                {"role": "assistant", "content": "seen"},
                {"role": "user", "content": "latest text"}
            ],
            "max_tokens": 32
        });
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&original),
        )
        .expect("plan exists");
        let request = crate::context_gate::ContextRequest::from_parsed(
            WireProtocol::ChatCompletions,
            &original,
        );
        let snapshots = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let call_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let original_for_stage = original.clone();
        let outcome =
            execute_image_routing_plan(&plan, WireProtocol::ChatCompletions, Some(&original), {
                let snapshots = snapshots.clone();
                let call_count = call_count.clone();
                move |entries, _, body_value, _| {
                    let snapshots = snapshots.clone();
                    let call_count = call_count.clone();
                    let entries = entries.to_vec();
                    let original = original_for_stage.clone();
                    async move {
                        let mut probe = entries.first().cloned().expect("stage has a provider");
                        probe.context_window = Some(31);
                        let stage_request = request.for_stage_providers(
                            WireProtocol::ChatCompletions,
                            Some(&original),
                            body_value.as_ref(),
                            std::slice::from_ref(&probe),
                        );
                        let (_, skipped) =
                            crate::context_gate::apply_context_gate(vec![probe], &stage_request);
                        snapshots
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .push(skipped.into_iter().next().expect("hard skip metadata").1);

                        if call_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                            Err(chain_upstream(&entries, "image-stage-fail"))
                        } else {
                            Ok(())
                        }
                    }
                }
            })
            .await;

        assert!(matches!(outcome, ImageRoutingOutcome::Success(())));
        let snapshots = snapshots.lock().unwrap_or_else(|error| error.into_inner());
        assert_eq!(snapshots.len(), 2);
        assert!(snapshots[1].input_estimate < snapshots[0].input_estimate);
        assert_eq!(
            snapshots[0].confidence,
            crate::context_gate::ContextEstimateConfidence::TokenizerAndMediaUncertain
        );
        assert_eq!(
            snapshots[1].confidence,
            crate::context_gate::ContextEstimateConfidence::TokenizerUncertain
        );
        for snapshot in snapshots.iter() {
            assert_eq!(snapshot.output_reserve, 32);
            assert_eq!(
                snapshot.basis,
                crate::context_gate::ContextGateBasis::ExplicitOutputReserve
            );
        }
    }

    #[tokio::test]
    async fn executor_historical_fallback_all_fail_returns_all_providers_failed() {
        let config = make_config(&[true, false], true);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
        )
        .expect("plan exists");
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
            |entries, _, _, _| {
                let chain = chain_upstream(entries, "fail");
                async move { Err::<&str, _>(chain) }
            },
        )
        .await;
        match result {
            ImageRoutingOutcome::AllProvidersFailed {
                error,
                retry_after_secs: _,
                attempts,
                marker,
                failure: _,
            } => {
                assert_eq!(error, "fail");
                assert_eq!(marker, Some(IMAGE_STAGE_HISTORICAL));
                assert_eq!(attempts.len(), 2);
                assert_eq!(attempts[0].provider, "provider-0");
                assert_eq!(attempts[1].provider, "provider-1");
            }
            _ => panic!("expected AllProvidersFailed, got {result:?}"),
        }
    }

    #[tokio::test]
    async fn executor_historical_fallback_no_noncapable_uses_image_error() {
        let config = make_config(&[true], true);
        let providers = make_entries(1);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
        )
        .expect("plan exists");
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
            |entries, _, _, _| {
                let chain = chain_upstream(entries, "image-fail");
                async move { Err::<&str, _>(chain) }
            },
        )
        .await;
        match result {
            ImageRoutingOutcome::AllProvidersFailed { error, .. } => {
                assert_eq!(error, "image-fail");
            }
            _ => panic!("expected AllProvidersFailed, got {result:?}"),
        }
    }

    #[tokio::test]
    async fn executor_historical_fallback_invalid_request_short_circuits() {
        let config = make_config(&[true, false], true);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
        )
        .expect("plan exists");
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
            |_, _, _, _| async { Err::<&str, _>(chain_invalid("bad")) },
        )
        .await;
        match result {
            ImageRoutingOutcome::InvalidRequest { message, attempts } => {
                assert_eq!(message, "bad");
                assert!(attempts.is_empty());
            }
            _ => panic!("expected InvalidRequest, got {result:?}"),
        }
    }

    #[tokio::test]
    async fn executor_all_success() {
        let config = make_config(&[true, false], false);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&text_only_body()),
        )
        .expect("plan exists");
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&text_only_body()),
            |_, _, _, _| async { Ok::<_, ImageAttemptChain>("success") },
        )
        .await;
        assert!(matches!(result, ImageRoutingOutcome::Success(_)));
    }

    #[tokio::test]
    async fn executor_all_upstream_returns_all_providers_failed() {
        let config = make_config(&[true, false], false);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&text_only_body()),
        )
        .expect("plan exists");
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&text_only_body()),
            |entries, _, _, _| {
                let chain = chain_upstream(entries, "fail");
                async move { Err::<&str, _>(chain) }
            },
        )
        .await;
        match result {
            ImageRoutingOutcome::AllProvidersFailed {
                error: _error,
                retry_after_secs: _,
                attempts,
                marker,
                failure: _,
            } => {
                // Plain-`All` (image-free) exhaustion must stay UNMARKED so
                // text-only failure messages keep their legacy shape.
                assert_eq!(marker, None);
                assert_eq!(attempts.len(), 2);
            }
            _ => panic!("expected AllProvidersFailed, got {result:?}"),
        }
    }

    #[tokio::test]
    async fn executor_all_invalid_request_propagates() {
        let config = make_config(&[true, false], false);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&text_only_body()),
        )
        .expect("plan exists");
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&text_only_body()),
            |_, _, _, _| async { Err::<&str, _>(chain_invalid("bad")) },
        )
        .await;
        match result {
            ImageRoutingOutcome::InvalidRequest { message, attempts } => {
                assert_eq!(message, "bad");
                assert!(attempts.is_empty());
            }
            _ => panic!("expected InvalidRequest, got {result:?}"),
        }
    }

    #[tokio::test]
    async fn executor_strips_historical_images_for_fallback() {
        let config = make_config(&[true, false], true);
        let providers = make_entries(2);
        let plan = resolve_image_routing_plan(
            &config,
            &providers,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
        )
        .expect("plan exists");
        let received_body = std::sync::Arc::new(std::sync::Mutex::new(None::<Value>));
        let received_body_clone = received_body.clone();
        let result = execute_image_routing_plan(
            &plan,
            WireProtocol::ChatCompletions,
            Some(&historical_image_body()),
            |entries, record_health, body, _| {
                let received_body = received_body_clone.clone();
                let entries = entries.to_vec();
                let _flags_kept = record_health.to_vec();
                async move {
                    if entries.len() == 1 && entries[0].name == "provider-0" {
                        Err(chain_upstream(&entries, "fail"))
                    } else {
                        *received_body.lock().unwrap() = body;
                        Ok("success")
                    }
                }
            },
        )
        .await;
        assert!(matches!(result, ImageRoutingOutcome::Success(_)));
        let stripped = received_body
            .lock()
            .unwrap()
            .clone()
            .expect("body received");
        let messages = stripped.get("messages").and_then(Value::as_array).unwrap();
        assert!(
            messages[0]
                .get("content")
                .and_then(Value::as_array)
                .is_some_and(|c| c.is_empty())
        );
    }
}
