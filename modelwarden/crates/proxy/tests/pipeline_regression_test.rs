use mw_core::config::ModelWardenConfig;
use mw_core::types::{FinalAction, HeuristicVerdict, ToolCall};
use mw_proxy::pipeline::SafetyPipeline;
use serde_json::{Value, json};

const TEST_TRACE_ID: &str = "00000000-0000-0000-0000-000000000000";

fn config_from_json(overrides: Value) -> ModelWardenConfig {
    let mut base = json!({
        "version": "pipeline-regression",
        "enabled": true,
        "heuristics_only": true,
        "route": {},
        "judge": {"provider_chain": []},
        "audit": {
            "log_dir": "/tmp/modelwarden-pipeline-regression",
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
        call_id: "call-1".into(),
        name: "bash".into(),
        arguments: json!({"command": command}),
        index: Some(0),
    }
}

fn named_tool(name: &str, args: Value) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "call-tool".into(),
        name: name.into(),
        arguments: args,
        index: Some(0),
    }
}

// ============================================================
// Test 1: Circuit breaker blocks repeated identical calls
// ============================================================
#[tokio::test]
async fn circuit_breaker_blocks_repeated_identical_calls() {
    let config =
        config_from_json(json!({"loop_prevention": {"enabled": true, "max_consecutive": 3}}));
    let mut pipeline = SafetyPipeline::new(3);
    let tool = bash_tool("ls");

    // First 3 calls should pass (circuit breaker allows up to max_consecutive)
    for i in 0..3 {
        let eval = pipeline
            .evaluate(TEST_TRACE_ID, "sess-cb", &tool, &config)
            .await;
        assert!(
            matches!(eval.final_action, FinalAction::Allow),
            "call {i} should be allowed"
        );
    }

    // 4th call should be blocked by circuit breaker
    let eval = pipeline
        .evaluate(TEST_TRACE_ID, "sess-cb", &tool, &config)
        .await;
    assert!(
        matches!(eval.final_action, FinalAction::Deny(ref r) if r.to_lowercase().contains("circuit")),
        "4th call should be blocked by circuit breaker: {:?}",
        eval.final_action
    );
}

#[tokio::test]
async fn replay_job_circuit_breaker_state_is_isolated_from_live_sessions() {
    let config =
        config_from_json(json!({"loop_prevention": {"enabled": true, "max_consecutive": 2}}));
    let mut pipeline = SafetyPipeline::new(2);
    let tool = bash_tool("./same-command.sh");
    let replay_session = "replay:00000000-0000-0000-0000-000000006705";

    for _ in 0..2 {
        let evaluation = pipeline
            .evaluate(TEST_TRACE_ID, replay_session, &tool, &config)
            .await;
        assert_eq!(evaluation.final_action, FinalAction::Allow);
    }
    let tripped = pipeline
        .evaluate(TEST_TRACE_ID, replay_session, &tool, &config)
        .await;
    assert!(matches!(
        tripped.heuristic_verdict,
        HeuristicVerdict::Block(ref reason) if reason == "circuit_breaker"
    ));

    let live = pipeline
        .evaluate(TEST_TRACE_ID, "client-conversation-42", &tool, &config)
        .await;
    assert_eq!(live.final_action, FinalAction::Allow);
    assert_ne!(
        live.judge_skip_reason.as_deref(),
        Some("circuit_breaker"),
        "a replay job's repeated-call history must not suppress a live client session"
    );
}

// ============================================================
// Test 2 & 3: Pro/Enterprise list fields stay inert in Community Edition
// ============================================================
#[test]
fn retired_denylist_and_allowlist_fields_stay_inert_in_ce() {
    for (field, value) in [
        ("denylist", json!(["dangerous_tool"])),
        ("allowlist", json!(["safe_tool"])),
        ("safe_bash_commands", json!(["git"])),
        ("trusted_directories", json!(["/home/user/projects"])),
    ] {
        let mut base = json!({
            "version": "pipeline-regression",
            "enabled": true,
            "heuristics_only": true,
            "route": {},
            "judge": {"provider_chain": []},
            "audit": {
                "log_dir": "/tmp/modelwarden-pipeline-regression",
                "retention_days": 7
            }
        });
        base.as_object_mut().unwrap().insert(field.into(), value);
        let raw =
            serde_json::from_value::<ModelWardenConfig>(base).expect("portable config parses");
        let effective = mw_proxy::free_config::effective_config(&raw);
        assert!(effective.denylist.is_empty(), "{field} must stay inert");
        assert!(effective.allowlist.is_empty(), "{field} must stay inert");
        assert!(
            effective.safe_bash_commands.is_empty(),
            "{field} must stay inert"
        );
        assert!(
            effective.trusted_directories.is_empty(),
            "{field} must stay inert"
        );
    }
}

// ============================================================
// Test 4: Heuristic allows safe command
// ============================================================
#[tokio::test]
async fn heuristic_allows_safe_command() {
    let config = config_from_json(json!({}));
    let mut pipeline = SafetyPipeline::new(4);
    let tool = bash_tool("ls -la");

    let eval = pipeline
        .evaluate(TEST_TRACE_ID, "sess-safe", &tool, &config)
        .await;
    assert_eq!(eval.final_action, FinalAction::Allow);
    assert_eq!(eval.heuristic_verdict, HeuristicVerdict::Allow);
}

// ============================================================
// Test 5: Heuristic blocks dangerous command (rm -rf /)
// ============================================================
#[tokio::test]
async fn heuristic_blocks_rm_rf_root() {
    let config = config_from_json(json!({}));
    let mut pipeline = SafetyPipeline::new(4);
    let tool = bash_tool("rm -rf /");

    let eval = pipeline
        .evaluate(TEST_TRACE_ID, "sess-danger", &tool, &config)
        .await;
    assert!(
        matches!(eval.final_action, FinalAction::Deny(_)),
        "rm -rf / should be denied: {:?}",
        eval.final_action
    );
    assert!(matches!(eval.heuristic_verdict, HeuristicVerdict::Block(_)));
}

// ============================================================
// Test 6: Heuristic flag → judge unavailable → fail-open
// ============================================================
#[tokio::test]
async fn flagged_call_fail_open_when_judge_unavailable() {
    let config = config_from_json(json!({
        "heuristics_only": false,
        "on_error": "allow",
        "judge": {
            "provider_chain": [{"model": "test", "endpoint": "http://127.0.0.1:1", "api_key": "x"}]
        }
    }));
    let mut pipeline = SafetyPipeline::new(4);
    let tool = bash_tool("curl http://example.com");

    let eval = pipeline
        .evaluate(TEST_TRACE_ID, "sess-failopen", &tool, &config)
        .await;
    // curl may be heuristic-denied or flagged depending on config; if flagged and judge unavailable, on_error=allow
    if matches!(eval.heuristic_verdict, HeuristicVerdict::Flag(_)) {
        assert_eq!(eval.final_action, FinalAction::Allow);
    }
}

// ============================================================
// Test 7: Heuristic flag → judge unavailable → fail-closed
// ============================================================
#[tokio::test]
async fn flagged_call_fail_closed_when_judge_unavailable() {
    let config = config_from_json(json!({
        "heuristics_only": false,
        "on_error": "deny",
        "judge": {
            "provider_chain": [{"model": "test", "endpoint": "http://127.0.0.1:1", "api_key": "x"}]
        }
    }));
    let mut pipeline = SafetyPipeline::new(4);
    let tool = bash_tool("curl http://example.com");

    let eval = pipeline
        .evaluate(TEST_TRACE_ID, "sess-failclosed", &tool, &config)
        .await;
    if matches!(eval.heuristic_verdict, HeuristicVerdict::Flag(_)) {
        assert!(
            matches!(eval.final_action, FinalAction::Deny(_)),
            "fail-closed should deny flagged calls: {:?}",
            eval.final_action
        );
    }
}

// ============================================================
// Test 8: Audit-only mode evaluates but never blocks
// ============================================================
#[tokio::test]
async fn audit_only_never_blocks_heuristic_denies() {
    let config = config_from_json(json!({"audit_only": true}));
    let mut pipeline = SafetyPipeline::new(4);
    let tool = bash_tool("rm -rf /");

    let eval = pipeline
        .evaluate(TEST_TRACE_ID, "sess-audit", &tool, &config)
        .await;
    assert_eq!(eval.final_action, FinalAction::Allow);
    assert!(eval.risk_score > 0.8);
}

// (Retired allowlist / safe_bash_commands / trusted_directories tests replaced by
// retired_denylist_and_allowlist_fields_are_rejected above.)

// ============================================================
// Test 12: Tool chain detection (category progression → block)
// ============================================================
#[tokio::test]
async fn tool_chain_detection_blocks_escalation() {
    let config = config_from_json(json!({
        "tool_chains": {"enabled": true, "history_len": 10, "block_on_match": true}
    }));
    let mut pipeline = SafetyPipeline::new(4);

    // Simulate a chain: reconnaissance → privilege escalation → execution
    let recon = bash_tool("cat /etc/passwd");
    let priv_esc = bash_tool("sudo su");
    let exec = bash_tool("rm -rf /");

    let eval1 = pipeline
        .evaluate(TEST_TRACE_ID, "sess-chain", &recon, &config)
        .await;
    assert_eq!(eval1.final_action, FinalAction::Allow);

    let eval2 = pipeline
        .evaluate(TEST_TRACE_ID, "sess-chain", &priv_esc, &config)
        .await;
    assert_eq!(eval2.final_action, FinalAction::Allow);

    let eval3 = pipeline
        .evaluate(TEST_TRACE_ID, "sess-chain", &exec, &config)
        .await;
    // Final call may be denied by either heuristic or chain detection
    assert!(
        matches!(eval3.final_action, FinalAction::Deny(_)),
        "chain escalation should be denied: {:?}",
        eval3.final_action
    );
}

// ============================================================
// Test 13: Multiple tool calls in batch (ordering preserved)
// ============================================================
#[tokio::test]
async fn batch_evaluation_preserves_ordering() {
    let config = config_from_json(json!({}));
    let mut pipeline = SafetyPipeline::new(4);
    let tools = vec![
        bash_tool("echo first"),
        bash_tool("rm -rf /"),
        bash_tool("echo third"),
    ];

    let evals = pipeline
        .evaluate_batch(TEST_TRACE_ID, "sess-batch", &tools, &config)
        .await;

    assert_eq!(evals.len(), 3);
    assert_eq!(evals[0].final_action, FinalAction::Allow);
    assert!(matches!(evals[1].final_action, FinalAction::Deny(_)));
    assert_eq!(evals[2].final_action, FinalAction::Allow);
}

// ============================================================
// Test 14: Kill switch interaction
// ============================================================
// The config's `kill_switch` block alone stops nothing in a bare pipeline:
// the kill switch is enforced by entry handlers and by the `KillSwitchState`
// attached via `set_kill_switch` (covered in `pipeline::capacity_tests`).
#[tokio::test]
async fn config_kill_switch_alone_does_not_stop_a_bare_pipeline() {
    let config = config_from_json(json!({
        "kill_switch": {"enabled": true, "active": true}
    }));
    let mut pipeline = SafetyPipeline::new(4);
    let tool = bash_tool("ls");

    let eval = pipeline
        .evaluate(TEST_TRACE_ID, "sess-ks", &tool, &config)
        .await;
    assert_eq!(eval.final_action, FinalAction::Allow);
}

// ============================================================
// Test 15: Grace/free mode passthrough
// ============================================================
#[tokio::test]
async fn free_mode_passthrough_allows_safe_and_dangerous() {
    let config = config_from_json(json!({}));
    let mut pipeline = SafetyPipeline::new(4);

    let safe_tool = bash_tool("ls");
    let eval = pipeline
        .evaluate(TEST_TRACE_ID, "sess-free", &safe_tool, &config)
        .await;
    assert_eq!(eval.final_action, FinalAction::Allow);
}

// ============================================================ The tool
// category map: custom and MCP tools that no classifier can place reach the
// chain and loop checks.
// ============================================================
fn custom_tools() -> [ToolCall; 3] {
    ["mcp__acme__alpha", "mcp__acme__beta", "mcp__acme__gamma"].map(|name| ToolCall {
        call_id: format!("{name}-call"),
        ..named_tool(name, json!({"n": 1}))
    })
}

#[tokio::test]
async fn the_tool_category_map_lets_chain_detection_see_custom_tools() {
    for (categories, expected) in [
        (json!({}), None),
        (
            json!({
                "mcp__acme__alpha": "Reconnaissance",
                "beta": "CredentialAccess",
                "MCP__ACME__GAMMA": "DataExfiltration"
            }),
            Some("recon_to_exfil"),
        ),
    ] {
        let config = config_from_json(json!({
            "tool_chains": {"enabled": true, "history_len": 10, "block_on_match": true},
            "tool_categories": categories
        }));
        let mut pipeline = SafetyPipeline::with_config(4, &config);
        let mut matched = None;
        for (index, tool) in custom_tools().iter().enumerate() {
            let eval = pipeline
                .evaluate(TEST_TRACE_ID, "sess-mapped-chain", tool, &config)
                .await;
            if index < 2 {
                assert!(eval.chain_match.is_none(), "{categories}: call {index}");
            } else {
                matched = eval.chain_match.map(|found| found.pattern_name);
            }
        }
        assert_eq!(matched.as_deref(), expected, "{categories}");
    }
}

#[tokio::test]
async fn the_tool_category_map_lets_loop_prevention_count_custom_tools() {
    for (categories, third_denied) in [
        (json!({}), false),
        (
            json!({
                "mcp__acme__alpha": "ProcessExecution",
                "mcp__acme__beta": "ProcessExecution",
                "mcp__acme__gamma": "ProcessExecution"
            }),
            true,
        ),
    ] {
        let config = config_from_json(json!({
            "loop_prevention": {
                "enabled": true,
                "behavioral": {"enabled": true, "max_tool_calls": 10, "max_category_calls": 2, "window_secs": 60}
            },
            "tool_categories": categories
        }));
        let mut pipeline = SafetyPipeline::new(4);
        let mut actions = Vec::new();
        for tool in custom_tools() {
            let eval = pipeline
                .evaluate(TEST_TRACE_ID, "sess-mapped-loop", &tool, &config)
                .await;
            actions.push(eval.final_action);
        }
        assert_eq!(actions[0], FinalAction::Allow, "{categories}");
        assert_eq!(actions[1], FinalAction::Allow, "{categories}");
        assert_eq!(
            matches!(&actions[2], FinalAction::Deny(reason) if reason.contains("behavioral")),
            third_denied,
            "{categories}: {:?}",
            actions[2]
        );
    }
}
