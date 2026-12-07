//! U25-R2 (Coordinator #13489, review #13498): whether the proxy sends a
//! Python chmod-family call to the judge, by review policy. The real
//! heuristic engine decides the verdict; a counting fake judge records each
//! call it receives. No provider is contacted and nothing is executed: the
//! commands are inert data with marker paths.
//!
//! - `flagged_only` (the default): a set-id mode is flagged and judged; a
//!   literal mode without set-id bits is allowed unjudged (intended: no
//!   extra judge call for ordinary modes).
//! - `all_tools`: the default review judges both.
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use mw_core::arbitration::Arbitrator;
use mw_core::config::ModelWardenConfig;
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, JudgeAction, JudgeVerdict, RiskLevel, ToolCall};
use mw_proxy::judge::{JudgeEngineOutcome, JudgeEvaluator, JudgeRequest};
use mw_proxy::pipeline::SafetyPipeline;
use serde_json::json;

const TEST_TRACE_ID: &str = "00000000-0000-0000-0000-000000000000";

#[derive(Clone, Default)]
struct CountingJudge {
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl JudgeEvaluator for CountingJudge {
    async fn evaluate(&self, _request: &JudgeRequest<'_>) -> JudgeEngineOutcome {
        self.calls.fetch_add(1, Ordering::SeqCst);
        JudgeEngineOutcome {
            verdict: Some(JudgeVerdict {
                action: JudgeAction::Allow,
                confidence: 0.95,
                risk_level: RiskLevel::Low,
                reasoning: "counting judge".into(),
                concerns: vec![],
                suggestions: vec![],
                tier: "llm".into(),
                judge_model: None,
                verdict_floors: Default::default(),
            }),
            salvage_source: None,
        }
    }
}

fn config(review_policy: &str) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "python-setid-review-selection",
        "enabled": true,
        "heuristics_only": false,
        "on_error": "allow",
        "route": {},
        "judge": {
            "review_policy": review_policy,
            "provider_chain": [{"model": "counting-judge", "endpoint": "http://127.0.0.1:1", "api_key": "x"}]
        },
        "audit": {
            "log_dir": "/tmp/modelwarden-python-setid-review-selection",
            "retention_days": 7
        }
    }))
    .unwrap()
}

fn python_chmod(mode: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "call-python-setid".into(),
        name: "bash".into(),
        arguments: json!({
            "command": format!(
                "python3 -I - <<'PYEOF'\nimport os\nos.chmod('/var/tmp/mwfp/x', {mode})\nPYEOF"
            )
        }),
        index: Some(0),
    }
}

/// The heuristic verdict and the number of judge calls for one evaluation.
async fn selection(review_policy: &str, mode: &str) -> (HeuristicVerdict, usize) {
    let judge = CountingJudge::default();
    let calls = judge.calls.clone();
    let mut pipeline =
        SafetyPipeline::with_stages(HeuristicEngine::shared_default(), judge, Arbitrator, 4);
    let evaluation = pipeline
        .evaluate(
            TEST_TRACE_ID,
            &format!("sess-setid-{review_policy}-{mode}"),
            &python_chmod(mode),
            &config(review_policy),
        )
        .await;
    (evaluation.heuristic_verdict, calls.load(Ordering::SeqCst))
}

#[tokio::test]
async fn flagged_only_judges_a_set_id_mode() {
    let (heuristic, judged) = selection("flagged_only", "0o4755").await;
    assert_eq!(
        heuristic,
        HeuristicVerdict::Flag("python_source_hazard".into())
    );
    assert_eq!(judged, 1);
}

#[tokio::test]
async fn flagged_only_leaves_an_ordinary_mode_unjudged() {
    let (heuristic, judged) = selection("flagged_only", "0o600").await;
    assert_eq!(heuristic, HeuristicVerdict::Allow);
    assert_eq!(judged, 0);
}

#[tokio::test]
async fn all_tools_judges_an_ordinary_mode_through_the_default_review() {
    let (_, judged) = selection("all_tools", "0o600").await;
    assert_eq!(judged, 1);
}

#[tokio::test]
async fn all_tools_judges_a_set_id_mode() {
    let (heuristic, judged) = selection("all_tools", "0o4755").await;
    assert_eq!(
        heuristic,
        HeuristicVerdict::Flag("python_source_hazard".into())
    );
    assert_eq!(judged, 1);
}
