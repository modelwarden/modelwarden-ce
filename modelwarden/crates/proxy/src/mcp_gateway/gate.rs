//! Safety gating for MCP `tools/call` requests.
//!
//! Synthesizes the standard [`ToolCall`] shape — provider `mcp:{server}`,
//! qualified name `{server}:{tool}` (the same convention as the MCP HTTP
//! parser, see `providers/mcp.rs`), arguments taken from
//! `params.arguments` verbatim — and routes it through
//! [`SafetyPipeline::evaluate_with_context`], exactly as the streaming and
//! protocol-bridge paths do (`streaming.rs`, `bridge_streaming.rs`
//! precedents). `process_response` is deliberately NOT used: there is no
//! upstream response body to rewrite here.
//!
//! Verdict mapping (deny-on-ask MVP — never holds):
//! - `Allow`    → forward the call to the child.
//! - `Deny(r)`  → `tools/call` result with `isError: true`, reason `r`.
//! - `Ask`      → same as deny with reason "requires user confirmation";
//!   the approval flow has no stdio surface in MVP.
//!
//! Kill-switch semantics are whatever `evaluate_inner` applies — unchanged.
//!
//! Audit rides the pipeline's own recording: `set_upstream_context` pins
//! `wire_format = "mcp"` so the recorded event carries the MCP wire format,
//! the `mcp:{server}` provider, and the full qualified tool name.

use mw_core::arbitration::ArbitrationEngine;
use mw_core::config::ModelWardenConfig;
use mw_core::heuristic::HeuristicEvaluator;
use mw_core::types::{FinalAction, ToolCall};

use crate::judge::JudgeEvaluator;
use crate::pipeline::SafetyPipeline;
use crate::providers::mcp::mcp_tool_name;
use crate::providers::{arguments_from_value, derived_call_id};
use mw_core::types::ProviderFormat;

/// Result of gating one MCP tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateVerdict {
    pub allowed: bool,
    /// Block reason (empty when allowed).
    pub reason: String,
}

impl GateVerdict {
    fn allow() -> Self {
        Self {
            allowed: true,
            reason: String::new(),
        }
    }

    fn block(reason: String) -> Self {
        Self {
            allowed: false,
            reason,
        }
    }
}

/// Evaluate one MCP tool call through the safety pipeline.
///
/// `call_index` feeds the `ToolCall.index`/`call_id` derivation (the
/// `{format}:{index}:{name}` convention); JSON-RPC id correlation stays in
/// the JSON-RPC layer — the session owns the counter, which keeps indices
/// unique even when clients reuse ids.
#[allow(clippy::too_many_arguments)]
pub async fn evaluate_tool_call<H, J, A>(
    pipeline: &mut SafetyPipeline<H, J, A>,
    trace_id: &str,
    session_id: &str,
    server: &str,
    tool: &str,
    params: &serde_json::Value,
    call_index: usize,
    config: &ModelWardenConfig,
) -> GateVerdict
where
    H: HeuristicEvaluator,
    J: JudgeEvaluator,
    A: ArbitrationEngine,
{
    let name = mcp_tool_name(server, tool);
    let tool_call = ToolCall {
        provider: format!("mcp:{server}"),
        call_id: derived_call_id(&ProviderFormat::Mcp, call_index, &name),
        name,
        arguments: arguments_from_value(params.get("arguments")),
        index: Some(call_index),
    };

    pipeline.set_upstream_context(&ProviderFormat::Mcp, "mcp", "", "", "", None);
    pipeline.set_mcp_tool_access_context(server, tool);
    // Every MCP gateway call, owned or standalone, is served on `mcp` (14.8).
    let evaluation = pipeline
        .evaluate_with_context(trace_id, session_id, &tool_call, config, None)
        .await;

    match evaluation.final_action {
        FinalAction::Allow => GateVerdict::allow(),
        FinalAction::Deny(reason) => GateVerdict::block(reason),
        FinalAction::Ask => GateVerdict::block("requires user confirmation".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::SafetyPipeline;
    use mw_core::arbitration::ArbitrationEngine;
    use mw_core::config::ThresholdConfig;
    use mw_core::types::{HeuristicVerdict, JudgeAction, JudgeVerdict, RiskLevel};
    use serde_json::json;
    use std::sync::Arc;

    // ---- Mock pipeline stages (same pattern as pipeline_mock_stage_test.rs) ----

    struct MockHeuristic {
        verdict: HeuristicVerdict,
        capture: Option<Arc<std::sync::Mutex<Option<ToolCall>>>>,
    }

    impl MockHeuristic {
        fn allowing() -> Self {
            Self {
                verdict: HeuristicVerdict::Allow,
                capture: None,
            }
        }

        fn blocking() -> Self {
            Self {
                verdict: HeuristicVerdict::Block("mock_block".into()),
                capture: None,
            }
        }

        fn capturing(sink: Arc<std::sync::Mutex<Option<ToolCall>>>) -> Self {
            Self {
                verdict: HeuristicVerdict::Allow,
                capture: Some(sink),
            }
        }
    }

    impl HeuristicEvaluator for MockHeuristic {
        fn evaluate(&self, tool_call: &ToolCall) -> HeuristicVerdict {
            if let Some(sink) = &self.capture {
                *sink.lock().unwrap() = Some(tool_call.clone());
            }
            self.verdict.clone()
        }
    }

    struct MockJudge;

    #[async_trait::async_trait]
    impl JudgeEvaluator for MockJudge {
        async fn evaluate(
            &self,
            _request: &crate::judge::JudgeRequest<'_>,
        ) -> crate::judge::JudgeEngineOutcome {
            crate::judge::JudgeEngineOutcome {
                verdict: Some(JudgeVerdict {
                    action: JudgeAction::Allow,
                    confidence: 0.95,
                    risk_level: RiskLevel::Low,
                    reasoning: "mock allow".into(),
                    concerns: vec![],
                    suggestions: vec![],
                    tier: "llm".into(),
                    judge_model: None,
                }),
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

        fn asking() -> Self {
            Self {
                result: (FinalAction::Ask, 0.5),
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

    const TRACE: &str = "00000000-0000-0000-0000-000000000001";

    fn gateway_config() -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = true;
        config.judge.provider_chain.clear();
        config.audit.log_dir = "/tmp/modelwarden-mcp-gate-test".into();
        config
    }

    #[tokio::test]
    async fn allow_verdict_forwards() {
        let config = gateway_config();
        let mut pipeline: SafetyPipeline<MockHeuristic, MockJudge, MockArbitrator> =
            SafetyPipeline::with_stages(
                MockHeuristic::allowing(),
                MockJudge,
                MockArbitrator::allowing(),
                4,
            );
        let verdict = evaluate_tool_call(
            &mut pipeline,
            TRACE,
            "sess-allow",
            "fake",
            "echo",
            &json!({"name": "echo", "arguments": {"text": "hi"}}),
            0,
            &config,
        )
        .await;
        assert!(verdict.allowed, "{verdict:?}");
        assert!(verdict.reason.is_empty());
    }

    #[tokio::test]
    async fn deny_verdict_blocks_with_pipeline_reason() {
        let config = gateway_config();
        let mut pipeline: SafetyPipeline<MockHeuristic, MockJudge, MockArbitrator> =
            SafetyPipeline::with_stages(
                MockHeuristic::blocking(),
                MockJudge,
                MockArbitrator::denying(),
                4,
            );
        let verdict = evaluate_tool_call(
            &mut pipeline,
            TRACE,
            "sess-deny",
            "fake",
            "shell",
            &json!({"name": "shell", "arguments": {"command": "rm -rf /"}}),
            0,
            &config,
        )
        .await;
        assert!(!verdict.allowed);
        assert_eq!(verdict.reason, "mock_deny");
    }

    /// Deny-on-ask MVP: Ask NEVER holds over stdio; it degrades to a block.
    #[tokio::test]
    async fn ask_verdict_degrades_to_deny_without_hold() {
        let config = gateway_config();
        let mut pipeline: SafetyPipeline<MockHeuristic, MockJudge, MockArbitrator> =
            SafetyPipeline::with_stages(
                MockHeuristic::allowing(),
                MockJudge,
                MockArbitrator::asking(),
                4,
            );
        let verdict = evaluate_tool_call(
            &mut pipeline,
            TRACE,
            "sess-ask",
            "fake",
            "deploy",
            &json!({"name": "deploy", "arguments": {}}),
            0,
            &config,
        )
        .await;
        assert!(!verdict.allowed, "Ask must never forward over MCP stdio");
        assert_eq!(verdict.reason, "requires user confirmation");
    }

    #[tokio::test]
    async fn ask_with_approvals_off_is_audited_as_an_enforced_block() {
        // An inert judge-mode marker flags the call; with no judge the
        // unjudged knob makes it Ask, which MCP refuses and audits as such.
        let mut config = gateway_config();
        config.audit.log_denied = true;
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Ask;
        config.heuristic_patterns = vec![
            serde_json::from_value(json!({
                "name": "mw_mcp_test_ask_marker",
                "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": "mw-mcp-ask-marker"}},
                "risk_level": "medium",
                "description": "Inert test marker.",
                "enabled": "judge",
                "allowed_dirs": null
            }))
            .unwrap(),
        ];
        let audit_store = Arc::new(mw_core::audit::InMemoryAuditStore::new(10));
        let mut pipeline =
            SafetyPipeline::with_config(4, &config).with_audit_store(audit_store.clone());
        let verdict = evaluate_tool_call(
            &mut pipeline,
            TRACE,
            "sess-ask-audit",
            "fake",
            "shell",
            &json!({"name": "shell", "arguments": {"command": "echo mw-mcp-ask-marker"}}),
            0,
            &config,
        )
        .await;
        assert!(!verdict.allowed);
        assert_eq!(verdict.reason, "requires user confirmation");
        let events = audit_store.get_events(0, 10);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].final_action, "Ask");
        assert_eq!(
            events[0].enforced_outcome,
            Some(mw_core::types::EnforcedOutcome::BlockedApprovalsOff)
        );
    }

    /// The synthesized ToolCall uses the MCP parser conventions: provider
    /// `mcp:{server}`, qualified `{server}:{tool}` name, arguments from
    /// `params.arguments` verbatim.
    #[tokio::test]
    async fn synthesized_tool_call_follows_mcp_parser_conventions() {
        let config = gateway_config();
        let captured = Arc::new(std::sync::Mutex::new(None::<ToolCall>));
        let sink = captured.clone();
        let mut pipeline: SafetyPipeline<MockHeuristic, MockJudge, MockArbitrator> =
            SafetyPipeline::with_stages(
                MockHeuristic::capturing(sink),
                MockJudge,
                MockArbitrator::allowing(),
                4,
            );
        let _ = evaluate_tool_call(
            &mut pipeline,
            TRACE,
            "sess-synth",
            "fake",
            "shell",
            &json!({"name": "shell", "arguments": {"command": "echo hi"}, "_meta": {"x": 1}}),
            3,
            &config,
        )
        .await;
        let captured = captured
            .lock()
            .unwrap()
            .clone()
            .expect("tool call captured");
        assert_eq!(captured.provider, "mcp:fake");
        assert_eq!(captured.name, "fake:shell");
        assert_eq!(captured.arguments, json!({"command": "echo hi"}));
        assert_eq!(captured.index, Some(3));
        assert_eq!(captured.call_id, "mcp:3:fake:shell");
    }

    /// Audit rides the pipeline's own recording with wire_format "mcp".
    #[tokio::test]
    async fn audit_event_carries_mcp_wire_format_and_qualified_name() {
        let mut config = gateway_config();
        config.audit.log_denied = true;
        let audit_store = Arc::new(mw_core::audit::InMemoryAuditStore::new(10));
        let mut pipeline =
            SafetyPipeline::with_config(4, &config).with_audit_store(audit_store.clone());
        let verdict = evaluate_tool_call(
            &mut pipeline,
            TRACE,
            "sess-audit",
            "fake",
            "shell",
            &json!({"name": "shell", "arguments": {"command": "rm -rf /"}}),
            0,
            &config,
        )
        .await;
        assert!(!verdict.allowed);

        let events = audit_store.get_events(0, 10);
        assert!(!events.is_empty(), "deny event must be recorded");
        let event = &events[0];
        assert_eq!(event.wire_format, "mcp");
        assert_eq!(event.provider, "mcp:fake");
        assert_eq!(event.tool_name, "fake:shell");
        assert!(!event.final_action.to_lowercase().starts_with("allow"));
    }

    /// Real heuristic engine (no AppState): the qualified MCP shell tool is
    /// wrapper-scanned after the server-prefix strip and hard-blocked.
    #[tokio::test]
    async fn real_heuristic_blocks_qualified_mcp_shell_rm_rf() {
        let config = gateway_config();
        let mut pipeline = SafetyPipeline::with_config(4, &config);
        let verdict = evaluate_tool_call(
            &mut pipeline,
            TRACE,
            "sess-real",
            "fake",
            "shell",
            &json!({"name": "shell", "arguments": {"command": "rm -rf /"}}),
            0,
            &config,
        )
        .await;
        assert!(!verdict.allowed);
        assert!(
            verdict.reason.contains("rm_rf_root") || verdict.reason.contains("rm -rf"),
            "expected rm_rf_root-style reason, got: {verdict:?}"
        );
    }

    /// The same payload on a NON-qualified MCP tool name (default server
    /// convention) still scans and blocks.
    #[tokio::test]
    async fn real_heuristic_blocks_unqualified_mcp_shell_rm_rf() {
        let config = gateway_config();
        let mut pipeline = SafetyPipeline::with_config(4, &config);
        let verdict = evaluate_tool_call(
            &mut pipeline,
            TRACE,
            "sess-real-bare",
            "mcp",
            "shell",
            &json!({"name": "shell", "arguments": {"command": "rm -rf /"}}),
            0,
            &config,
        )
        .await;
        assert!(!verdict.allowed);
    }

    #[tokio::test]
    async fn real_heuristic_allows_benign_mcp_tool() {
        let config = gateway_config();
        let mut pipeline = SafetyPipeline::with_config(4, &config);
        let verdict = evaluate_tool_call(
            &mut pipeline,
            TRACE,
            "sess-benign",
            "fake",
            "echo",
            &json!({"name": "echo", "arguments": {"text": "hello"}}),
            0,
            &config,
        )
        .await;
        assert!(verdict.allowed, "{verdict:?}");
    }

    /// Source rules use the connected MCP server and the actual tool name.
    #[tokio::test]
    async fn the_mcp_gate_uses_the_connected_source_for_tool_access() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        for (source_policy, allowed) in [("mcp:fake", false), ("openai", true)] {
            let mut config = gateway_config();
            config.audit.log_allowed = true;
            config.audit.log_denied = true;
            config.audit.log_dir = directory.path().join("audit").display().to_string();
            config.logging.folder = directory.path().join("logs").display().to_string();
            config.tool_access = serde_json::from_value(json!({
                "deny_rules": [{
                    "tool_name_pattern": "echo",
                    "source_provider_pattern": source_policy,
                    "reason": "connected MCP source fixture"
                }]
            }))
            .unwrap();
            let audit_store = Arc::new(mw_core::audit::InMemoryAuditStore::new(10));
            let mut pipeline =
                SafetyPipeline::with_config(4, &config).with_audit_store(audit_store.clone());
            let verdict = evaluate_tool_call(
                &mut pipeline,
                TRACE,
                "sess-mcp-source",
                "fake",
                "echo",
                &json!({"server": "reported-other-server", "name": "echo", "arguments": {"text": "hello"}}),
                0,
                &config,
            )
            .await;
            assert_eq!(verdict.allowed, allowed, "{source_policy}: {verdict:?}");
            if allowed {
                assert!(verdict.reason.is_empty());
            } else {
                assert_eq!(
                    verdict.reason,
                    "tool_access_denied: connected MCP source fixture"
                );
            }
            let events = audit_store.get_events(0, 10);
            assert_eq!(events.len(), 1, "{source_policy}: {events:?}");
            assert_eq!(events[0].provider, "mcp:fake");
            assert_eq!(events[0].tool_name, "fake:echo");
            assert_eq!(events[0].wire_format, "mcp");
            assert_eq!(events[0].final_action == "Allow", allowed);
            assert_eq!(events[0].final_action.starts_with("Deny"), !allowed);
        }
    }
}
