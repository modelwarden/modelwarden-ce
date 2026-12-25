//! Buffered built-in items through the safety pipeline (plan
//! `builtin-action-items-and-computer-use` r4, slice S1a): wire-keyed
//! prechecks, structural removal in every enforcement mode (MINOR-9), the
//! deferred and stamped audit rows (MAJOR-1, M2, n2) and their flush when the
//! evaluation is cancelled (§2D guard drop).
//!
//! Every fixture proposes harmless commands only; nothing is executed.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use mw_core::arbitration::Arbitrator;
use mw_core::audit::InMemoryAuditStore;
use mw_core::config::{EnforcementLevel, ModelWardenConfig};
use mw_core::heuristic::HeuristicEvaluator;
use mw_core::types::{
    AuditEvent, EnforcedOutcome, FinalAction, HeuristicVerdict, ProviderFormat, ToolCall,
};
use serde_json::{Value, json};
use tempfile::TempDir;

use super::trace_timing::CancellationProgress;
use super::{BuiltinDirective, BuiltinDirectives, SafetyPipeline};
use crate::judge::{JudgeEngineOutcome, JudgeEvaluator, JudgeRequest};

const TRACE_ID: &str = "00000000-0000-0000-0000-0000000000b1";
const MARKER: &str = "mwmarker_bi";

fn config(audit_dir: &TempDir) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.loop_prevention.enabled = false;
    config.audit.log_dir = audit_dir.path().to_string_lossy().into_owned();
    config.heuristic_patterns.push(json!({
        "name": "bi-inert-hard-block",
        "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": MARKER}},
        "risk_level": "critical",
        "description": "built-in item fixture marker",
        "enabled": "true",
        "allowed_dirs": null
    }));
    config
}

fn body(output: Value) -> Value {
    json!({"id": "resp_bi", "object": "response", "status": "completed", "output": output})
}

fn directives(body: &Value) -> BuiltinDirectives {
    crate::builtin_items::collect_records(body)
        .into_iter()
        .map(BuiltinDirective::for_record)
        .collect()
}

/// One buffered evaluation the way `apply_pipeline` runs it.
async fn evaluate(
    pipeline: &mut SafetyPipeline,
    config: &ModelWardenConfig,
    body: &Value,
) -> super::PipelineResult {
    let response =
        crate::intercept::parse_provider_response(ProviderFormat::OpenAIResponses, body.clone());
    let mut scope = pipeline.scope_builtin_items(directives(body));
    scope
        .process_response(TRACE_ID, "builtin-session", response, config)
        .await
}

fn pipeline(config: &ModelWardenConfig, audit: &Arc<InMemoryAuditStore>) -> SafetyPipeline {
    SafetyPipeline::with_config(8, config).with_audit_store(audit.clone())
}

async fn audit_rows(audit: &InMemoryAuditStore, expected: usize) -> Vec<AuditEvent> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let events = audit.events();
        if events.len() >= expected || tokio::time::Instant::now() >= deadline {
            return events;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn unparsable_local_shell() -> Value {
    // `command` must be an argv array; a string cannot be read safely.
    json!({"type": "local_shell_call", "id": "lsh_bad", "call_id": "call_bad",
        "status": "completed", "action": {"type": "exec", "command": "echo mwmarker_bi"}})
}

/// One enforcement-mode variant of the test config.
type ConfigAdjust = fn(&mut ModelWardenConfig);

/// MAJOR-5 / MINOR-9: an unparsable item that is the only output item is
/// removed with a notice under the default policy, `audit_only`,
/// `enforcement: warn`, a heuristic stage exclusion and an audit stage
/// exclusion. The marker is never delivered.
#[tokio::test]
async fn unparsable_only_item_is_removed_in_every_mode() {
    let modes: [(&str, ConfigAdjust); 5] = [
        ("default", |_| {}),
        ("audit_only", |config| config.audit_only = true),
        ("warn", |config| config.enforcement = EnforcementLevel::Warn),
        // Commit a1c9b5652 (Wave 3) hardened `check_stage_exclusion` to reject
        // empty-string wildcard prefixes; match the unparsable item's actual path.
        ("heuristic excluded", |config| {
            let item = unparsable_local_shell();
            let kind = crate::builtin_items::landed_builtin_kind(&item).unwrap();
            let call_id = crate::builtin_items::item_call_id(0, &item);
            config.stage_exclusions.heuristic = vec![
                crate::builtin_items::item_views(kind, 0, &call_id, &item).calls[0]
                    .arguments
                    .to_string(),
            ]
        }),
        ("audit excluded", |config| {
            let item = unparsable_local_shell();
            let kind = crate::builtin_items::landed_builtin_kind(&item).unwrap();
            let call_id = crate::builtin_items::item_call_id(0, &item);
            config.stage_exclusions.audit = vec![
                crate::builtin_items::item_views(kind, 0, &call_id, &item).calls[0]
                    .arguments
                    .to_string(),
            ]
        }),
    ];
    for (mode, adjust) in modes {
        let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = config(&audit_dir);
        adjust(&mut config);
        let audit = Arc::new(InMemoryAuditStore::new(32));
        let mut pipeline = pipeline(&config, &audit);
        let body = body(json!([unparsable_local_shell()]));
        let result = evaluate(&mut pipeline, &config, &body).await;

        let output = result.body["output"].as_array().unwrap();
        assert!(
            !result.body.to_string().contains(MARKER),
            "{mode}: {}",
            result.body
        );
        assert_eq!(output.len(), 1, "{mode}");
        assert_eq!(output[0]["type"], "message", "{mode}");
        assert!(
            output[0]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("could not be safety-checked"),
            "{mode}"
        );
        assert_eq!(result.evaluations.len(), 1, "{mode}");
        assert_eq!(result.evaluations[0].tool_call.name, "local_shell_call");
        if mode == "audit excluded" {
            assert!(audit_rows(&audit, 0).await.is_empty(), "{mode}");
            continue;
        }
        let rows = audit_rows(&audit, 1).await;
        assert_eq!(rows.len(), 1, "{mode}: {rows:?}");
        assert_eq!(
            rows[0].enforced_outcome,
            Some(EnforcedOutcome::RemovedUnparsable),
            "{mode}"
        );
        assert!(rows[0].was_blocked(), "{mode}");
        // The precheck Block survives a heuristic stage exclusion; otherwise
        // the engine verdict on the malformed view is at least that Block.
        let expected = if mode == "heuristic excluded" {
            "block:builtin_item_unparsable"
        } else {
            "block:"
        };
        assert!(
            rows[0].heuristic_result.starts_with(expected),
            "{mode}: {}",
            rows[0].heuristic_result
        );
        // The pipeline is shared between requests: nothing is left behind.
        assert!(pipeline.builtin_directives.is_empty(), "{mode}");
        assert!(pipeline.deferred_audit.is_empty(), "{mode}");
    }
}

/// The `audit_only` denylist row (`record_audit_event_with_effective_decision`
/// called directly) is deferred and stamped like every other view row.
#[tokio::test]
async fn audit_only_denylist_row_of_an_unparsable_item_is_stamped() {
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = config(&audit_dir);
    config.audit_only = true;
    config.denylist = vec!["local_shell_call".into()];
    let audit = Arc::new(InMemoryAuditStore::new(32));
    let mut pipeline = pipeline(&config, &audit);
    let body = body(json!([unparsable_local_shell()]));
    let result = evaluate(&mut pipeline, &config, &body).await;
    assert!(!result.body.to_string().contains(MARKER));
    let rows = audit_rows(&audit, 1).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].final_action.starts_with("Deny"), "{rows:?}");
    assert_eq!(
        rows[0].enforced_outcome,
        Some(EnforcedOutcome::RemovedUnparsable)
    );
}

/// n2: in a mixed batch the `function_call` row is persisted as before
/// (unstamped); the built-in item's rows carry its stamp. One disarm.
#[tokio::test]
async fn mixed_batch_defers_only_built_in_rows_and_disarms_once() {
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = config(&audit_dir);
    config.audit.log_allowed = true;
    let audit = Arc::new(InMemoryAuditStore::new(32));
    let mut pipeline = pipeline(&config, &audit);
    let body = body(json!([
        {"type": "function_call", "id": "fc_1", "call_id": "call_fn", "name": "bash",
            "arguments": json!({"command": "echo harmless"}).to_string()},
        {"type": "shell_call", "id": "sh_1", "call_id": "call_sh", "status": "completed",
            "action": {"commands": ["echo harmless", "echo mwmarker_bi"]}}
    ]));
    let result = evaluate(&mut pipeline, &config, &body).await;

    let output = result.body["output"].as_array().unwrap();
    assert_eq!(
        output[0], body["output"][0],
        "the function call is untouched"
    );
    assert_eq!(output[1]["type"], "shell_call");
    assert_eq!(output[1]["call_id"], "call_sh");
    let commands = output[1]["action"]["commands"].as_array().unwrap();
    assert_eq!(commands.len(), 1);
    assert!(
        commands[0]
            .as_str()
            .unwrap()
            .contains("BLOCKED by ModelWarden")
    );
    assert!(!commands[0].as_str().unwrap().contains(MARKER));

    let rows = audit_rows(&audit, 3).await;
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(rows[0].tool_name, "bash");
    assert_eq!(rows[0].enforced_outcome, None);
    let harmless = rows
        .iter()
        .find(|row| {
            row.tool_name == "exec_command" && row.tool_args_redacted["cmd"] == "echo harmless"
        })
        .expect("harmless view row");
    assert_eq!(harmless.final_action, "Allow");
    assert_eq!(
        harmless.enforced_outcome,
        Some(EnforcedOutcome::ItemNotDelivered)
    );
}

/// A precheck only adds severity, keyed on the wire item: an injected
/// loader variable blocks; the same arguments as a plain function call are
/// not strengthened (a model cannot obtain or avoid a directive through its
/// arguments).
#[tokio::test]
async fn prechecks_are_keyed_on_the_wire_item() {
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config = config(&audit_dir);
    let audit = Arc::new(InMemoryAuditStore::new(32));
    let mut pipeline = pipeline(&config, &audit);
    // Commit 0931d6c1d (Wave 1, R3-1) promoted `LD_PRELOAD` to core Block-tier
    // `env_code_loading_critical`; use `GCONV_PATH` (in `INJECTION_ENV` only)
    // to exercise `local_shell_risky_env` wire-item keying without weakening R3-1.
    let body = body(json!([
        {"type": "local_shell_call", "id": "lsh_1", "call_id": "call_env", "status": "completed",
            "action": {"type": "exec", "command": ["echo", "harmless"],
                "env": {"GCONV_PATH": "/tmp/mwmarker-gconv"}}},
        {"type": "function_call", "id": "fc_1", "call_id": "call_env", "name": "exec_command",
            "arguments": json!({"cmd": "GCONV_PATH=/tmp/mwmarker-gconv echo harmless",
                "_builtin_item": "local_shell_call"}).to_string()}
    ]));
    let result = evaluate(&mut pipeline, &config, &body).await;
    assert_eq!(
        result.evaluations[0].heuristic_verdict,
        HeuristicVerdict::Block("local_shell_risky_env:GCONV_PATH".into())
    );
    assert!(!matches!(
        result.evaluations[1].heuristic_verdict,
        HeuristicVerdict::Block(ref reason) if reason.starts_with("local_shell_risky_env")
    ));
    let disarmed = &result.body["output"][0];
    assert_eq!(disarmed["action"]["env"], json!({}));
}

/// Flags `exec_command` views whose command is `flag-me`, allows the rest.
#[derive(Clone)]
struct FlagMarkedViews;

impl HeuristicEvaluator for FlagMarkedViews {
    fn evaluate(&self, tool_call: &ToolCall) -> HeuristicVerdict {
        if tool_call.arguments["cmd"] == "flag-me" {
            HeuristicVerdict::Flag("fixture_flag".into())
        } else {
            HeuristicVerdict::Allow
        }
    }
}

/// A judge that never answers, so the evaluation can be cancelled while a
/// later view of the item waits for it.
struct SilentJudge;

#[async_trait]
impl JudgeEvaluator for SilentJudge {
    async fn evaluate(&self, _request: &JudgeRequest<'_>) -> JudgeEngineOutcome {
        std::future::pending().await
    }
}

/// §2D guard drop: the client goes away while view 1 waits for the judge.
/// View 0's deferred row persists, stamped `item_not_delivered`, and the
/// cancellation progress still holds its decision (escalation trigger 3 is
/// not hit).
#[tokio::test]
async fn cancelled_buffered_item_persists_its_deferred_rows() {
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = config(&audit_dir);
    config.heuristics_only = false;
    config.judge = serde_json::from_value(json!({
        "provider_chain": [{"model": "mock-judge", "endpoint": "http://127.0.0.1:1",
            "api_key": "judge-key"}]
    }))
    .unwrap();
    let audit = Arc::new(InMemoryAuditStore::new(32));
    let mut pipeline = SafetyPipeline::with_stages(FlagMarkedViews, SilentJudge, Arbitrator, 8);
    pipeline.audit_store = Some(audit.clone());
    let progress = Arc::new(std::sync::Mutex::new(CancellationProgress::default()));
    pipeline.cancellation_progress = Some(progress.clone());
    let body = body(json!([
        {"type": "shell_call", "id": "sh_1", "call_id": "call_cancel", "status": "completed",
            "action": {"commands": ["echo harmless", "flag-me"]}}
    ]));
    let response =
        crate::intercept::parse_provider_response(ProviderFormat::OpenAIResponses, body.clone());
    let cancelled = tokio::time::timeout(Duration::from_millis(300), async {
        let mut scope = pipeline.scope_builtin_items(directives(&body));
        scope
            .process_response(TRACE_ID, "builtin-cancel", response, &config)
            .await
    })
    .await;
    assert!(cancelled.is_err(), "the judge must still be waiting");

    let rows = audit_rows(&audit, 1).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].tool_args_redacted["cmd"], "echo harmless");
    assert_eq!(
        rows[0].enforced_outcome,
        Some(EnforcedOutcome::ItemNotDelivered)
    );
    let progress = progress.lock().unwrap_or_else(|error| error.into_inner());
    assert_eq!(progress.decisions.len(), 1);
    assert_eq!(
        progress.decisions[0].evaluation.final_action,
        FinalAction::Allow
    );
    drop(progress);
    assert!(pipeline.builtin_directives.is_empty());
    assert!(pipeline.deferred_audit.is_empty());
}
