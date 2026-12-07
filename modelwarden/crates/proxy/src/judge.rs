use async_trait::async_trait;
use mw_core::config::ModelWardenConfig;
use mw_core::observability::error_monitoring::ErrorStore;
use mw_core::rate_limit::RateLimiter;
use mw_core::types::{HeuristicVerdict, JudgeVerdict, ToolCall};
use std::sync::{Arc, Mutex};

use crate::judge_client::{DetachedJudgeStores, JudgeBudget, JudgeStores};
use crate::judge_context::JudgeContext;
use crate::judge_provider::{
    prepare_standalone_judge_credentials, resolve_runtime_judge_chain_with_credentials,
};
use crate::judge_tools::run_judge_loop_with_evidence;
use crate::wrapper_client::WrapperClient;

/// Bundled parameters for a single LLM judge evaluation.
pub struct JudgeRequest<'a> {
    pub session_id: &'a str,
    pub tool_call: &'a ToolCall,
    pub heuristic_verdict: &'a HeuristicVerdict,
    pub context: &'a JudgeContext,
    pub config: &'a ModelWardenConfig,
    /// Local static credential generation admitted with `config`.
    pub provider_credentials:
        Option<&'a mw_core::provider_credentials::PreparedProviderCredentials>,
    pub wrapper: &'a dyn WrapperClient,
    pub error_sink: Option<&'a Mutex<ErrorStore>>,
    /// Why this evaluation runs. A `Runtime` evaluation reads and writes the
    /// process-wide learned and cooldown stores; any other (Audit Replay, the
    /// debug page's force-judge, synthetic checks) gets its own, so nothing it
    /// learns or suffers steers a live call (review #12906).
    pub origin: mw_core::judge_observation::EvaluationOrigin,
    /// Optional cooperative cumulative wall-clock deadline for non-hook paths
    /// (Antinomy #002 Bug #1). `None` keeps `EvaluationClock`'s own reserve
    /// ceiling (used by standalone callers and hooks, where the outer
    /// `HOOK_DEADLINE_EXCEEDED` guard preserves owner Q2 semantics).
    pub hard_deadline: Option<std::time::Instant>,
}

/// Inputs for pre-limiter all-Open circuit-breaker fast-fail checks
/// (Antinomy #002 §4B.1: shed outage load in `<1 ms` before acquiring a
/// `JudgeConcurrencyPermit`).
pub struct JudgePrecheck<'a> {
    pub config: &'a ModelWardenConfig,
    pub provider_credentials:
        Option<&'a mw_core::provider_credentials::PreparedProviderCredentials>,
    pub origin: mw_core::judge_observation::EvaluationOrigin,
}

/// Provenance travels WITH the outcome (plan T6 hardening): the verdict of
/// one evaluation plus its salvage source are returned together instead of
/// being stashed on a shared engine field. A per-invocation local tag cell
/// (`Mutex<Option<String>>` created inside [`JudgeEngine::evaluate`]) makes
/// cross-request contamination structurally impossible: concurrent
/// evaluations can neither erase nor read each other's tags, and the tag
/// always pairs with exactly the verdict this call returns.
#[derive(Debug, Clone)]
pub struct JudgeEngineOutcome {
    pub verdict: Option<JudgeVerdict>,
    /// `"reasoning_salvage"` when THIS evaluation's returned verdict was
    /// salvaged from a reasoning channel; `None` otherwise.
    pub salvage_source: Option<String>,
}

/// Trait for LLM judge evaluation of flagged tool calls.
#[async_trait]
pub trait JudgeEvaluator: Send + Sync {
    async fn evaluate(&self, request: &JudgeRequest<'_>) -> JudgeEngineOutcome;

    /// Fast-path pre-check invoked BEFORE `JudgeConcurrencyLimiter::acquire`.
    /// Returns `Some(observation)` when every in-play runtime slot is currently
    /// `Open` / `HalfOpenProbing` under fail-closed policy (`on_error != "allow"`),
    /// shedding load in `<1 ms` without holding a concurrency permit or sending
    /// any HTTP request. Default `None` preserves mock/test evaluators unchanged.
    fn short_circuit_all_open(
        &self,
        _precheck: &JudgePrecheck<'_>,
    ) -> Option<mw_core::judge_observation::JudgeObservation> {
        None
    }
}

/// Concrete judge engine that wraps the existing judge loop + self-consistency.
/// Clones share the per-session judge budget, so every pipeline built from one
/// template spends one budget (judge-concurrency S3).
#[derive(Clone)]
pub struct JudgeEngine {
    pub http_client: Option<reqwest::Client>,
    pub judge_rate_limiter: Arc<RateLimiter>,
}

impl JudgeEngine {
    pub fn new() -> Self {
        Self {
            http_client: None,
            judge_rate_limiter: Arc::new(RateLimiter::new()),
        }
    }

    pub fn with_http_client(mut self, client: reqwest::Client) -> Self {
        self.http_client = Some(client);
        self
    }
}

impl Default for JudgeEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl JudgeEvaluator for JudgeEngine {
    fn short_circuit_all_open(
        &self,
        precheck: &JudgePrecheck<'_>,
    ) -> Option<mw_core::judge_observation::JudgeObservation> {
        use mw_core::judge_cooldown::{BreakerPolicy, SlotCircuitState, global_cooldown_store};
        use mw_core::judge_observation::{
            EvaluationOrigin, JudgeFailureCause, JudgeObservation, JudgeProviderFailure,
            MAX_PROVIDER_FAILURES,
        };
        if precheck.origin != EvaluationOrigin::Runtime {
            return None;
        }
        let policy = BreakerPolicy::from_on_error(&precheck.config.on_error);
        if policy == BreakerPolicy::FailOpenNoAllOpenBypass {
            return None;
        }
        let resolved_chain = resolve_runtime_judge_chain_with_credentials(
            precheck.config,
            precheck.provider_credentials,
        );
        if resolved_chain.is_empty() {
            return None;
        }
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let chain_keys: Vec<(String, String, String)> = resolved_chain
            .iter()
            .enumerate()
            .map(|(index, slot)| match slot {
                Ok(resolved) => (
                    resolved.endpoint.clone(),
                    resolved.model.clone(),
                    resolved.judge_account_scope(),
                ),
                Err(_) => (
                    format!("unresolved-slot-{index}"),
                    String::new(),
                    String::new(),
                ),
            })
            .collect();
        let store = global_cooldown_store();
        if !store.is_chain_all_open_scoped(
            &chain_keys,
            now_unix,
            precheck.config.judge.fallback_on_error,
            policy,
        ) {
            return None;
        }
        let mut observation = JudgeObservation::new(precheck.origin);
        let in_play = if precheck.config.judge.fallback_on_error {
            resolved_chain.len()
        } else {
            resolved_chain.len().min(1)
        };
        observation.providers_in_play = Some(u32::try_from(in_play).unwrap_or(u32::MAX));
        for (index, slot) in resolved_chain.iter().enumerate() {
            if observation.provider_failures.len() >= MAX_PROVIDER_FAILURES {
                break;
            }
            let cause = if !precheck.config.judge.fallback_on_error && index > 0 {
                JudgeFailureCause::FallbackOff
            } else if let Ok(resolved) = slot
                && matches!(
                    store.circuit_state_scoped(
                        &resolved.endpoint,
                        &resolved.model,
                        &resolved.judge_account_scope(),
                        now_unix,
                    ),
                    SlotCircuitState::Open {
                        throttled: true,
                        ..
                    } | SlotCircuitState::HalfOpenProbing { throttled: true }
                )
            {
                JudgeFailureCause::RateLimited
            } else {
                JudgeFailureCause::Cooling
            };
            let failure = match slot {
                Ok(resolved) => JudgeProviderFailure::new(&resolved.name, &resolved.model, cause),
                Err(_) => JudgeProviderFailure::new(&format!("slot-{index}"), "", cause),
            };
            observation.provider_failures.push(failure);
        }
        Some(observation)
    }

    async fn evaluate(&self, request: &JudgeRequest<'_>) -> JudgeEngineOutcome {
        let JudgeRequest {
            session_id,
            tool_call,
            heuristic_verdict,
            context,
            config,
            provider_credentials,
            wrapper,
            error_sink,
            origin,
            hard_deadline,
        } = request;
        let started = std::time::Instant::now();
        let standalone = if provider_credentials.is_none() {
            prepare_standalone_judge_credentials(config).await
        } else {
            None
        };
        let resolved_chain = resolve_runtime_judge_chain_with_credentials(
            config,
            provider_credentials.or(standalone.as_ref()),
        );
        let salvage_cell = std::sync::Mutex::new(None);
        let budget = JudgeBudget::for_ce(&self.judge_rate_limiter);
        let detached = (*origin != mw_core::judge_observation::EvaluationOrigin::Runtime)
            .then(DetachedJudgeStores::seeded_from_live);
        let stores = match &detached {
            Some(detached) => detached.stores(),
            None => JudgeStores::live(),
        };
        // Keep `self.http_client` as `Option<&reqwest::Client>` so production
        // evaluations (`None`) resolve a live per-provider client via
        // `global_client_factory().client_for_url(...)` with each slot's
        // `post_quantum_key_exchange` override and `self_listener` protection,
        // while test fixtures that inject a custom client keep working.
        let http_client = self.http_client.as_ref();
        let deadline_check = soft_deadline_exceeded(started);
        let clock = crate::judge_tools::EvaluationClock::with_hard_deadline(
            started,
            config.judge.timeout_ms,
            *hard_deadline,
        );
        let loop_future = Box::pin(run_judge_loop_with_evidence(
            http_client,
            session_id,
            budget,
            tool_call,
            heuristic_verdict,
            context,
            config,
            &resolved_chain,
            *wrapper,
            *error_sink,
            Some(&salvage_cell),
            &deadline_check,
            &clock,
            stores,
        ));
        // Reuse any outer pipeline-prepared prompt (rendering & digesting only
        // once across the evaluation), or prepare once here for standalone callers.
        let initial_prepared = match crate::judge_tools::current_prepared_prompt() {
            Some(existing) => existing,
            None => std::sync::Arc::new(crate::judge_context::PreparedJudgePrompt::prepare(
                tool_call,
                heuristic_verdict,
                context,
                config,
            )),
        };
        let loop_outcome = Box::pin(crate::judge_tools::with_prepared_prompt(
            std::sync::Arc::clone(&initial_prepared),
            loop_future,
        ))
        .await;
        // Community Edition does not run Pro-only multi-round self-consistency;
        // always return the single-shot/tool-loop verdict directly.
        let _ = (initial_prepared, &resolved_chain, &deadline_check, &clock);
        let verdict = loop_outcome.verdict;
        let salvage_source = salvage_cell
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        JudgeEngineOutcome {
            verdict,
            salvage_source,
        }
    }
}

/// Shared evaluation clock: escalation rungs and transport fallbacks are
/// suppressed once the whole evaluation (including self-consistency rounds)
/// has used the soft deadline (plan T7).
pub(crate) fn soft_deadline_exceeded(
    started: std::time::Instant,
) -> impl Fn() -> bool + Send + Sync {
    move || {
        started.elapsed()
            >= std::time::Duration::from_millis(mw_core::judge_driver::EVALUATION_SOFT_DEADLINE_MS)
    }
}

/// Mock judge for testing — returns a configurable verdict.
#[cfg(any(test, feature = "test-helpers"))]
pub mod mock {
    use super::*;

    pub struct MockJudge {
        pub verdict: Option<JudgeVerdict>,
    }

    impl MockJudge {
        pub fn new(verdict: Option<JudgeVerdict>) -> Self {
            Self { verdict }
        }

        pub fn allowing() -> Self {
            Self {
                verdict: Some(JudgeVerdict {
                    action: mw_core::types::JudgeAction::Allow,
                    confidence: 0.95,
                    risk_level: mw_core::types::RiskLevel::Low,
                    reasoning: "mock allow".into(),
                    concerns: vec![],
                    suggestions: vec![],
                    tier: "llm".into(),
                    judge_model: Some("mock-judge".into()),
                    verdict_floors: Default::default(),
                }),
            }
        }

        pub fn denying() -> Self {
            Self {
                verdict: Some(JudgeVerdict {
                    action: mw_core::types::JudgeAction::Deny,
                    confidence: 0.95,
                    risk_level: mw_core::types::RiskLevel::High,
                    reasoning: "mock deny".into(),
                    concerns: vec!["unsafe".into()],
                    suggestions: vec![],
                    tier: "llm".into(),
                    judge_model: Some("mock-judge".into()),
                    verdict_floors: Default::default(),
                }),
            }
        }

        pub fn unavailable() -> Self {
            Self { verdict: None }
        }
    }

    #[async_trait]
    impl JudgeEvaluator for MockJudge {
        async fn evaluate(&self, _request: &JudgeRequest<'_>) -> JudgeEngineOutcome {
            JudgeEngineOutcome {
                verdict: self.verdict.clone(),
                salvage_source: None,
            }
        }
    }
}
