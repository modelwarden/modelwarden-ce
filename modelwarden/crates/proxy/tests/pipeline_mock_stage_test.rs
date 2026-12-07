use mw_core::arbitration::ArbitrationEngine;
use mw_core::config::{ModelWardenConfig, ThresholdConfig};
use mw_core::heuristic::HeuristicEvaluator;
use mw_core::types::{
    FinalAction, HeuristicVerdict, JudgeAction, JudgeVerdict, RiskLevel, ToolCall,
};
use mw_proxy::pipeline::SafetyPipeline;
use serde_json::{Value, json};

const TEST_TRACE_ID: &str = "00000000-0000-0000-0000-000000000000";

// ---- Mock types ----

struct MockHeuristic {
    verdict: HeuristicVerdict,
}

impl MockHeuristic {
    fn allowing() -> Self {
        Self {
            verdict: HeuristicVerdict::Allow,
        }
    }
    fn blocking() -> Self {
        Self {
            verdict: HeuristicVerdict::Block("mock_block".into()),
        }
    }
}

impl HeuristicEvaluator for MockHeuristic {
    fn evaluate(&self, _tool_call: &ToolCall) -> HeuristicVerdict {
        self.verdict.clone()
    }
}

struct MockJudge {
    verdict: Option<JudgeVerdict>,
}

impl MockJudge {
    fn allowing() -> Self {
        Self {
            verdict: Some(JudgeVerdict {
                action: JudgeAction::Allow,
                confidence: 0.95,
                risk_level: RiskLevel::Low,
                reasoning: "mock allow".into(),
                concerns: vec![],
                suggestions: vec![],
                tier: "llm".into(),
                judge_model: None,
                verdict_floors: Default::default(),
            }),
        }
    }
    fn unavailable() -> Self {
        Self { verdict: None }
    }
}

#[async_trait::async_trait]
impl mw_proxy::judge::JudgeEvaluator for MockJudge {
    async fn evaluate(
        &self,
        _request: &mw_proxy::judge::JudgeRequest<'_>,
    ) -> mw_proxy::judge::JudgeEngineOutcome {
        mw_proxy::judge::JudgeEngineOutcome {
            verdict: self.verdict.clone(),
            salvage_source: None,
        }
    }
}

struct MockArbitrator {
    result: (FinalAction, f64),
}

impl MockArbitrator {
    fn allowing() -> Self {
        Self {
            result: (FinalAction::Allow, 0.0),
        }
    }
    fn denying() -> Self {
        Self {
            result: (FinalAction::Deny("mock_deny".into()), 0.95),
        }
    }
}

impl ArbitrationEngine for MockArbitrator {
    fn arbitrate(
        &self,
        _heuristic: &HeuristicVerdict,
        _judge: Option<&JudgeVerdict>,
        _thresholds: &ThresholdConfig,
        _audit_only: bool,
        _judge_consulted: bool,
        _unjudged_flag_action: mw_core::config::heuristics::UnjudgedFlagAction,
    ) -> (FinalAction, f64) {
        self.result.clone()
    }
}

// ---- Helper functions ----

fn config_from_json(overrides: Value) -> ModelWardenConfig {
    let mut base = json!({
        "version": "pipeline-mock-stage",
        "enabled": true,
        "heuristics_only": true,
        "route": {},
        "judge": {"provider_chain": []},
        "audit": {
            "log_dir": "/tmp/modelwarden-pipeline-mock-stage",
            "retention_days": 7
        }
    });
    let base_obj = base.as_object_mut().unwrap();
    for (k, v) in overrides.as_object().unwrap() {
        base_obj.insert(k.clone(), v.clone());
    }
    serde_json::from_value(base).unwrap()
}

fn bash_tool(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "call-mock".into(),
        name: "bash".into(),
        arguments: json!({"command": command}),
        index: Some(0),
    }
}

// ---- Tests ----

#[tokio::test]
async fn mock_heuristic_allow_pipeline_allows() {
    let config = config_from_json(json!({}));
    let mut pipeline: SafetyPipeline<MockHeuristic, MockJudge, MockArbitrator> =
        SafetyPipeline::with_stages(
            MockHeuristic::allowing(),
            MockJudge::allowing(),
            MockArbitrator::allowing(),
            4,
        );
    let tool = bash_tool("echo test");
    let eval = pipeline
        .evaluate(TEST_TRACE_ID, "sess-mock", &tool, &config)
        .await;
    assert_eq!(eval.final_action, FinalAction::Allow);
}

#[tokio::test]
async fn mock_heuristic_deny_pipeline_denies() {
    let config = config_from_json(json!({}));
    let mut pipeline: SafetyPipeline<MockHeuristic, MockJudge, MockArbitrator> =
        SafetyPipeline::with_stages(
            MockHeuristic::blocking(),
            MockJudge::allowing(),
            MockArbitrator::denying(),
            4,
        );
    let tool = bash_tool("rm -rf /");
    let eval = pipeline
        .evaluate(TEST_TRACE_ID, "sess-mock-deny", &tool, &config)
        .await;
    assert!(matches!(eval.final_action, FinalAction::Deny(_)));
}

#[tokio::test]
async fn mock_judge_unavailable_does_not_block_in_fail_open() {
    let config = config_from_json(json!({
        "heuristics_only": false,
        "on_error": "allow",
        "judge": {
            "review_policy": "all_tools",
            "provider_chain": [{"model": "test", "endpoint": "http://127.0.0.1:1", "api_key": "x"}]
        }
    }));
    let mut pipeline: SafetyPipeline<MockHeuristic, MockJudge, MockArbitrator> =
        SafetyPipeline::with_stages(
            MockHeuristic::allowing(),
            MockJudge::unavailable(),
            MockArbitrator::allowing(),
            4,
        );
    let tool = bash_tool("curl http://example.com");
    let eval = pipeline
        .evaluate(TEST_TRACE_ID, "sess-mock-ju", &tool, &config)
        .await;
    assert_eq!(eval.final_action, FinalAction::Allow);
}
