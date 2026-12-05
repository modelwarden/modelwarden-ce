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
use crate::judge_tools::run_judge_loop_with_stores;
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
    /// Runtime evaluations read and write process-wide learned/cooldown
    /// stores. Synthetic evaluations get detached stores, so their transport
    /// outcomes never steer a later live call.
    pub origin: mw_core::judge_observation::EvaluationOrigin,
}

/// Provenance travels WITH the outcome: the verdict of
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
}

/// Concrete Judge engine for bounded evaluation and tool use.
/// Clones share the per-session judge budget, so every pipeline built from one
/// template spends one budget.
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
        } = request;
        let started = std::time::Instant::now();
        // All tool turns use the provider credentials admitted with this
        // configuration. Without a shared publisher, prepare the standalone
        // credentials once for this evaluation.
        let standalone = if provider_credentials.is_none() {
            prepare_standalone_judge_credentials(config).await
        } else {
            None
        };
        let resolved_chain = resolve_runtime_judge_chain_with_credentials(
            config,
            provider_credentials.or(standalone.as_ref()),
        );
        // Per-invocation tag cell: fresh for every evaluation, so no other
        // concurrent evaluation's start-clear can erase our tag and a late
        // write can never pair with the wrong outcome (see
        // [`JudgeEngineOutcome`]). Reads below are scoped to THIS call.
        let salvage_cell = std::sync::Mutex::new(None);
        // Keep the Free per-session rate budget across all requests sharing
        // this engine. Pipeline admission separately owns the concurrency slot.
        let budget = JudgeBudget::new(&self.judge_rate_limiter);
        let detached = match *origin {
            mw_core::judge_observation::EvaluationOrigin::Runtime => None,
            mw_core::judge_observation::EvaluationOrigin::Synthetic => {
                Some(DetachedJudgeStores::seeded_from_live())
            }
        };
        let stores = match &detached {
            Some(detached) => detached.stores(),
            None => JudgeStores::live(),
        };
        let first_verdict = run_judge_loop_with_stores(
            self.http_client.as_ref(),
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
            &soft_deadline_exceeded(started),
            stores,
        )
        .await;
        let verdict = first_verdict;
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
/// suppressed once the whole evaluation reaches the soft deadline.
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
