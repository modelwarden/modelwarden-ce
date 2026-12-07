//! Native Responses built-in items on the streaming path (plan
//! `builtin-action-items-and-computer-use` r4, slice S1a): complete-item
//! identity (B1, N1), the item-less withhold, failure handling, the audit
//! stamps and (S1b) item-level approvals, driven through the real
//! `StreamPipeline`.
//!
//! Every fixture proposes harmless commands only (`echo` markers); nothing is
//! executed. The hard block is a `CommandsArgRegex` on `echo mwmarker_bi`.

use super::{ApprovalsRuntime, StreamPipeline};
use std::sync::Arc;
use std::time::Duration;

use mw_core::approvals::{DecisionRegistry, InMemorySink};
use mw_core::audit::InMemoryAuditStore;
use mw_core::config::{ApprovalsMode, EnforcementLevel, ExpiryAction, ModelWardenConfig};
use mw_core::types::{AuditEvent, EnforcedOutcome, FinalAction, ProviderFormat};
use serde_json::{Value, json};
use tempfile::TempDir;

const MARKER: &str = "mwmarker_bi";
const ASK_MARKER: &str = "mwmarker_ask";
const DISARMED: &str = "BLOCKED by ModelWarden";
const REMOVED: &str = "could not be safety-checked";

struct Fixture {
    pipeline: StreamPipeline,
    config: ModelWardenConfig,
    audit: Arc<InMemoryAuditStore>,
    audit_dir: TempDir,
}

fn config(audit_dir: &TempDir) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.audit.log_dir = audit_dir.path().to_string_lossy().into_owned();
    config.heuristic_patterns.push(json!({
        "name": "bi-inert-hard-block",
        "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": MARKER}},
        "risk_level": "critical",
        "description": "built-in item fixture marker",
        "enabled": "true",
        "allowed_dirs": null
    }));
    // Judge tier: Flags `echo mwmarker_ask`; with no judge the unjudged knob
    // decides (S1b approvals tests set it to Ask).
    config.heuristic_patterns.push(json!({
        "name": "bi-inert-ask",
        "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": ASK_MARKER}},
        "risk_level": "high",
        "description": "built-in item approval fixture marker",
        "enabled": "judge",
        "allowed_dirs": null
    }));
    config
}

fn pipeline_for(config: &ModelWardenConfig, audit: &Arc<InMemoryAuditStore>) -> StreamPipeline {
    StreamPipeline::new(
        ProviderFormat::OpenAIResponses,
        "builtin-session".into(),
        uuid::Uuid::new_v4().to_string(),
        8,
    )
    .with_safety_config(config)
    .with_audit_store(audit.clone())
}

fn fixture_with(adjust: impl FnOnce(&mut ModelWardenConfig)) -> Fixture {
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().expect("audit tempdir");
    let mut config = config(&audit_dir);
    adjust(&mut config);
    let audit = Arc::new(InMemoryAuditStore::new(128));
    let pipeline = pipeline_for(&config, &audit);
    Fixture {
        pipeline,
        config,
        audit,
        audit_dir,
    }
}

fn fixture() -> Fixture {
    fixture_with(|_| {})
}

fn frame(event: &str, mut value: Value) -> Vec<u8> {
    value["type"] = json!(event);
    format!("event: {event}\ndata: {value}\n\n").into_bytes()
}

fn local_shell(call_id: &str, argv: &[&str]) -> Value {
    json!({"type": "local_shell_call", "id": format!("lsh_{call_id}"), "call_id": call_id,
        "status": "completed", "action": {"type": "exec", "command": argv, "env": {}}})
}

fn shell_call(call_id: &str, commands: &[&str]) -> Value {
    json!({"type": "shell_call", "id": format!("sh_{call_id}"), "call_id": call_id,
        "status": "completed", "action": {"commands": commands}})
}

fn in_progress(item: &Value) -> Value {
    let mut item = item.clone();
    item["status"] = json!("in_progress");
    item
}

fn added(index: usize, item: &Value) -> Vec<u8> {
    frame(
        "response.output_item.added",
        json!({"output_index": index, "item": in_progress(item)}),
    )
}

fn done(index: usize, item: &Value) -> Vec<u8> {
    frame(
        "response.output_item.done",
        json!({"output_index": index, "item": item}),
    )
}

fn terminal(event: &str, status: &str, output: Value) -> Vec<u8> {
    frame(
        event,
        json!({"response": {"id": "resp_bi", "status": status, "output": output}}),
    )
}

fn completed(output: Value) -> Vec<u8> {
    terminal("response.completed", "completed", output)
}

async fn run(fixture: &mut Fixture, frames: &[Vec<u8>]) -> Vec<u8> {
    let mut output = Vec::new();
    for frame in frames {
        output.extend(fixture.pipeline.process_chunk(frame, &fixture.config).await);
    }
    output
}

fn values(output: &[u8]) -> Vec<Value> {
    let mut bytes = output.to_vec();
    crate::stream_sse::drain_complete_sse_events(&mut bytes)
        .into_iter()
        .filter_map(|frame| crate::stream_sse::parse_sse(&frame))
        .filter_map(|event| serde_json::from_str::<Value>(&event.data).ok())
        .collect()
}

/// Every command a client could execute from these frames: built-in item
/// actions in item frames and in terminal snapshots.
fn executable_commands(output: &[u8]) -> Vec<String> {
    let mut items = Vec::new();
    for value in values(output) {
        if let Some(item) = value.get("item") {
            items.push(item.clone());
        }
        if let Some(output) = value.pointer("/response/output").and_then(Value::as_array) {
            items.extend(output.iter().cloned());
        }
    }
    let mut commands = Vec::new();
    for item in items {
        if let Some(argv) = item.pointer("/action/command").and_then(Value::as_array) {
            commands.push(
                argv.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" "),
            );
        }
        if let Some(list) = item.pointer("/action/commands").and_then(Value::as_array) {
            commands.extend(list.iter().filter_map(Value::as_str).map(String::from));
        }
        if let Some(arguments) = item.get("arguments").and_then(Value::as_str) {
            commands.push(arguments.to_string());
        }
    }
    commands
}

fn marker_executable(output: &[u8], marker: &str) -> bool {
    executable_commands(output)
        .iter()
        .any(|command| command.contains(marker) && !command.contains(DISARMED))
}

fn terminal_output(output: &[u8], event: &str) -> Vec<Value> {
    values(output)
        .into_iter()
        .find(|value| value["type"] == event)
        .unwrap_or_else(|| panic!("{event} reaches the client: {}", lossy(output)))["response"]
        ["output"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn item_frames(output: &[u8], kind: &str) -> Vec<Value> {
    values(output)
        .into_iter()
        .filter(|value| value["type"] == kind)
        .map(|value| value["item"].clone())
        .collect()
}

fn lossy(output: &[u8]) -> String {
    String::from_utf8_lossy(output).into_owned()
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

/// The audit rows written to the JSONL audit log (the second sink, N2).
fn audit_log_rows(dir: &TempDir) -> Vec<Value> {
    let mut rows = Vec::new();
    for entry in std::fs::read_dir(dir.path()).expect("audit dir") {
        let path = entry.expect("audit entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name.starts_with("audit-") && name.ends_with(".jsonl") {
            let text = std::fs::read_to_string(&path).expect("audit log");
            rows.extend(
                text.lines()
                    .filter(|line| !line.trim().is_empty())
                    .map(|line| serde_json::from_str::<Value>(line).expect("audit row")),
            );
        }
    }
    rows
}

#[tokio::test]
async fn allowed_item_is_released_as_synthesized_frames_of_the_evaluated_item() {
    let mut fixture = fixture_with(|config| config.audit.log_allowed = true);
    let item = local_shell("call_ok", &["echo", "harmless"]);
    let progress = frame(
        "response.mw_fixture_progress",
        json!({"output_index": 0, "delta": "mwmarker_delta"}),
    );
    let output = run(
        &mut fixture,
        &[
            added(0, &item),
            progress,
            done(0, &item),
            completed(json!([item])),
        ],
    )
    .await;

    // No upstream frame of the item is forwarded, including deltas.
    assert!(
        !lossy(&output).contains("mwmarker_delta"),
        "{}",
        lossy(&output)
    );
    assert_eq!(
        item_frames(&output, "response.output_item.done"),
        vec![item.clone()]
    );
    assert_eq!(
        item_frames(&output, "response.output_item.added"),
        vec![in_progress(&item)]
    );
    assert_eq!(terminal_output(&output, "response.completed"), vec![item]);
    let evaluations = fixture.pipeline.completed_evaluations();
    assert_eq!(evaluations.len(), 1);
    assert_eq!(evaluations[0].tool_call.name, "exec_command");
    assert_eq!(evaluations[0].tool_call.call_id, "call_ok");
    assert_eq!(evaluations[0].final_action, FinalAction::Allow);
    let rows = audit_rows(&fixture.audit, 1).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].final_action, "Allow");
    assert_eq!(rows[0].enforced_outcome, None);
}

#[tokio::test]
async fn denied_item_is_disarmed_in_its_own_type() {
    let mut fixture = fixture();
    let item = local_shell("call_deny", &["echo", MARKER]);
    let output = run(
        &mut fixture,
        &[added(0, &item), done(0, &item), completed(json!([item]))],
    )
    .await;

    assert!(!marker_executable(&output, MARKER), "{}", lossy(&output));
    let delivered = item_frames(&output, "response.output_item.done");
    assert_eq!(delivered.len(), 1, "{}", lossy(&output));
    assert_eq!(delivered[0]["type"], "local_shell_call");
    assert_eq!(delivered[0]["call_id"], "call_deny");
    assert_eq!(delivered[0]["id"], "lsh_call_deny");
    assert_eq!(delivered[0]["action"]["env"], json!({}));
    assert_eq!(delivered[0]["action"]["command"][0], "sh");
    assert!(
        delivered[0]["action"]["command"][2]
            .as_str()
            .unwrap()
            .contains(DISARMED)
    );
    assert_eq!(
        terminal_output(&output, "response.completed"),
        vec![delivered[0].clone()]
    );
    let rows = audit_rows(&fixture.audit, 1).await;
    assert!(rows[0].final_action.starts_with("Deny"), "{rows:?}");
}

/// B1 (1): a benign `added` followed by a marker `done` is evaluated on the
/// `done` item.
#[tokio::test]
async fn done_item_supersedes_a_benign_added_item() {
    let mut fixture = fixture();
    let benign = local_shell("call_b1", &["echo", "harmless"]);
    let marker = local_shell("call_b1", &["echo", MARKER]);
    let output = run(
        &mut fixture,
        &[added(0, &benign), done(0, &marker), completed(json!([]))],
    )
    .await;
    assert!(!marker_executable(&output, MARKER), "{}", lossy(&output));
    assert!(matches!(
        fixture.pipeline.completed_evaluations()[0].final_action,
        FinalAction::Deny(_)
    ));
}

/// B1 (2) + Bug 13: a benign `done` finalizes immediately on `output_item.done`,
/// and a tampered marker item at the same index in `response.completed` is
/// replaced with a removal notice so `MARKER` can never reach the client.
#[tokio::test]
async fn terminal_item_supersedes_a_benign_done_item() {
    let mut fixture = fixture();
    let benign = local_shell("call_b2", &["echo", "harmless"]);
    let marker = local_shell("call_b2", &["echo", MARKER]);
    let output = run(
        &mut fixture,
        &[
            added(0, &benign),
            done(0, &benign),
            completed(json!([marker])),
        ],
    )
    .await;
    assert!(!marker_executable(&output, MARKER), "{}", lossy(&output));
    let terminal = terminal_output(&output, "response.completed");
    assert_eq!(terminal.len(), 1);
    assert!(
        terminal[0].to_string().contains(REMOVED) || terminal[0].to_string().contains(DISARMED),
        "{terminal:?}"
    );
    assert!(!terminal[0].to_string().contains(MARKER), "{terminal:?}");
}

/// B1 (3): without a `done` item the terminal item is evaluated; without
/// either, the item is removed and never released.
#[tokio::test]
async fn an_item_without_a_complete_form_is_removed() {
    let mut fixture = fixture();
    let marker = local_shell("call_b3", &["echo", MARKER]);
    let progress = frame(
        "response.mw_fixture_progress",
        json!({"output_index": 0, "delta": "echo"}),
    );
    let output = run(
        &mut fixture,
        &[
            added(0, &marker),
            progress.clone(),
            completed(json!([marker])),
        ],
    )
    .await;
    assert!(!marker_executable(&output, MARKER), "{}", lossy(&output));
    assert!(matches!(
        fixture.pipeline.completed_evaluations()[0].final_action,
        FinalAction::Deny(_)
    ));

    let mut salvaged = self::fixture();
    let benign = local_shell("call_b3b", &["echo", "harmless"]);
    let mut output = run(&mut salvaged, &[added(0, &benign), progress]).await;
    output.extend(salvaged.pipeline.finish(&salvaged.config).await);
    assert!(
        item_frames(&output, "response.output_item.done")
            .iter()
            .all(|item| item["type"] == "message")
    );
    assert!(lossy(&output).contains(REMOVED), "{}", lossy(&output));
    let rows = audit_rows(&salvaged.audit, 1).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        rows[0].enforced_outcome,
        Some(EnforcedOutcome::RemovedUnparsable)
    );
    assert!(
        rows[0]
            .heuristic_result
            .contains(crate::builtin_items::INCOMPLETE),
        "{rows:?}"
    );
}

/// B1 (4): a `function_call` `added` followed by a `local_shell_call` `done`
/// at the same index is an identity conflict: removed, never released.
#[tokio::test]
async fn kind_change_at_one_index_is_removed() {
    let mut fixture = fixture();
    let function = json!({"type": "function_call", "id": "fc_b4", "call_id": "call_b4",
        "name": "bash", "arguments": json!({"command": "echo harmless"}).to_string()});
    let shell = local_shell("call_b4", &["echo", "harmless"]);
    let output = run(
        &mut fixture,
        &[
            added(0, &function),
            done(0, &shell),
            completed(json!([shell])),
        ],
    )
    .await;
    assert!(
        executable_commands(&output).is_empty(),
        "{}",
        lossy(&output)
    );
    assert!(lossy(&output).contains(REMOVED), "{}", lossy(&output));
    let terminal = terminal_output(&output, "response.completed");
    assert_eq!(terminal.len(), 1);
    assert_eq!(terminal[0]["type"], "message");
    let rows = audit_rows(&fixture.audit, 1).await;
    assert_eq!(
        rows[0].enforced_outcome,
        Some(EnforcedOutcome::RemovedUnparsable)
    );
}

/// B1 (5), N1: a `local_shell_call` `done`, then a `function_call` with a
/// new `call_id` at the same index in the terminal. The terminal function
/// call never reaches `response.completed`, in every enforcement mode.
#[tokio::test]
async fn terminal_function_call_at_a_built_in_index_is_removed_in_every_mode() {
    for warn in [false, true] {
        let mut fixture = fixture_with(|config| {
            if warn {
                config.enforcement = EnforcementLevel::Warn;
            }
        });
        let shell = local_shell("call_n1", &["echo", "harmless"]);
        let function = json!({"type": "function_call", "id": "fc_n1", "call_id": "call_n1_new",
            "name": "bash",
            "arguments": json!({"command": "echo mwmarker_n1_fc"}).to_string()});
        let output = run(
            &mut fixture,
            &[
                added(0, &shell),
                done(0, &shell),
                completed(json!([function])),
            ],
        )
        .await;
        assert!(
            !lossy(&output).contains("mwmarker_n1_fc"),
            "warn={warn}: {}",
            lossy(&output)
        );
        let terminal = terminal_output(&output, "response.completed");
        assert!(
            terminal.iter().all(|item| item["type"] != "function_call"),
            "warn={warn}: {terminal:?}"
        );
    }
}

/// Control: two distinct `function_call`s at one index finalize cleanly on
/// `output_item.done` (Bug 3 + Bug 13) without merging.
#[tokio::test]
async fn distinct_function_calls_at_one_index_keep_their_relocation() {
    let mut fixture = fixture();
    let first = json!({"type": "function_call", "id": "fc_1", "call_id": "call_1",
        "name": "bash", "arguments": json!({"command": "echo one"}).to_string()});
    let second = json!({"type": "function_call", "id": "fc_2", "call_id": "call_2",
        "name": "read_file", "arguments": json!({"path": "/tmp/mwmarker"}).to_string()});
    let out = run(&mut fixture, &[done(0, &first), done(0, &second)]).await;
    assert_eq!(fixture.pipeline.completed_evaluations().len(), 2);
    assert_eq!(
        item_frames(&out, "response.output_item.done").len(),
        2,
        "both distinct function calls finalized without merging"
    );
}

#[tokio::test]
async fn terminal_only_item_is_evaluated_once() {
    let mut fixture = fixture_with(|config| config.audit.log_allowed = true);
    let item = local_shell("call_t", &["echo", "harmless"]);
    let terminal = completed(json!([item]));
    let output = run(&mut fixture, std::slice::from_ref(&terminal)).await;
    assert_eq!(fixture.pipeline.completed_evaluations().len(), 1);
    assert_eq!(
        item_frames(&output, "response.output_item.done"),
        vec![item]
    );
    // The terminal frame is forwarded byte-identically after the item.
    assert!(output.ends_with(&terminal), "{}", lossy(&output));
    assert_eq!(audit_rows(&fixture.audit, 1).await.len(), 1);
}

/// m2: `response.incomplete` takes the terminal path and is written from
/// the outcome.
#[tokio::test]
async fn incomplete_terminal_is_written_from_the_outcome() {
    let mut fixture = fixture();
    let marker = local_shell("call_inc", &["echo", MARKER]);
    let output = run(
        &mut fixture,
        &[
            added(0, &marker),
            done(0, &marker),
            terminal("response.incomplete", "incomplete", json!([marker])),
        ],
    )
    .await;
    assert!(!marker_executable(&output, MARKER), "{}", lossy(&output));
    let terminal = terminal_output(&output, "response.incomplete");
    assert!(terminal[0].to_string().contains(DISARMED), "{terminal:?}");
}

/// MAJOR-6, m3: after a native failure the item is stripped from the
/// failure snapshot, and later frames at its index are dropped.
#[tokio::test]
async fn native_failure_strips_the_item_and_drops_its_later_frames() {
    for event in ["response.failed", "response.cancelled"] {
        let mut fixture = fixture();
        let marker = local_shell("call_fail", &["echo", MARKER]);
        let status = event.trim_start_matches("response.");
        let output = run(
            &mut fixture,
            &[added(0, &marker), terminal(event, status, json!([marker]))],
        )
        .await;
        assert!(lossy(&output).contains(event), "{}", lossy(&output));
        assert!(
            !lossy(&output).contains(MARKER),
            "{event}: {}",
            lossy(&output)
        );
        let later = run(
            &mut fixture,
            &[
                frame(
                    "response.mw_fixture_progress",
                    json!({"output_index": 0, "delta": MARKER}),
                ),
                done(0, &marker),
            ],
        )
        .await;
        assert!(later.is_empty(), "{event}: {}", lossy(&later));
        assert!(fixture.pipeline.completed_evaluations().is_empty());
    }
}

// ---------------------------------------------------------------------------
// S1b: item-level approvals (plan §7)
// ---------------------------------------------------------------------------

/// A harmless command and a judge-tier marker (Flagged; with no judge the
/// unjudged knob asks). Nothing here is ever executed.
const ASK_COMMAND: &str = "echo mwmarker_ask";

fn approvals_fixture(mode: ApprovalsMode, expiry: ExpiryAction) -> (Fixture, DecisionRegistry) {
    let mut fixture = fixture_with(|config| {
        config.approvals.mode = mode;
        config.approvals.held_call = mw_core::config::HeldCall::Continue;
        config.approvals.expiry_action = expiry;
        config.approvals.hold_ttl_secs = 60;
        config.approvals.max_concurrent_holds = 1;
        config.approvals.developer_urls = true;
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Ask;
    });
    let registry = DecisionRegistry::new(
        Arc::new(InMemorySink {
            store: fixture.audit.clone(),
        }),
        Duration::from_secs(60),
    );
    fixture.pipeline = pipeline_for(&fixture.config, &fixture.audit)
        .with_approvals(Arc::new(ApprovalsRuntime {
            registry: Arc::new(registry.clone()),
        }))
        .with_hold_ping_secs(1);
    (fixture, registry)
}

fn asking_shell_call(call_id: &str) -> Value {
    shell_call(call_id, &["echo harmless", ASK_COMMAND])
}

/// The item-level approval arguments of [`asking_shell_call`] (§7: one
/// composite per multi-view item).
fn item_level_arguments() -> Value {
    json!({"commands": ["echo harmless", ASK_COMMAND], "_builtin_item": "shell_call"})
}

async fn finish_hold(fixture: &mut Fixture) -> Vec<u8> {
    let mut output = fixture.pipeline.pump_hold().await;
    output.extend(
        fixture
            .pipeline
            .resume_after_hold_with_context(&fixture.config, None)
            .await,
    );
    output
}

fn view_rows(rows: &[AuditEvent]) -> (Option<&AuditEvent>, Option<&AuditEvent>) {
    let find = |cmd: &str| {
        rows.iter()
            .find(|row| row.tool_name == "exec_command" && row.tool_args_redacted["cmd"] == cmd)
    };
    (find("echo harmless"), find(ASK_COMMAND))
}

/// Hold: one item-level approval; approve releases synthesized frames of the
/// evaluated item; the allowed sibling view is stamped `pending_item_approval`.
#[tokio::test]
async fn built_in_hold_approve_releases_the_evaluated_item() {
    let (mut fixture, registry) = approvals_fixture(ApprovalsMode::Hold, ExpiryAction::Deny);
    let item = asking_shell_call("call_hold");
    let mut output = run(
        &mut fixture,
        &[added(0, &item), done(0, &item), completed(json!([item]))],
    )
    .await;
    assert!(fixture.pipeline.has_pending_hold(), "{}", lossy(&output));
    assert!(
        item_frames(&output, "response.output_item.done")
            .iter()
            .all(|frame| frame["type"] == "message"),
        "nothing of the item is released before the decision: {}",
        lossy(&output)
    );
    let pending = registry.pending_list();
    assert_eq!(pending.len(), 1, "one approval per item: {pending:?}");
    assert_eq!(pending[0].tool_name, "exec_command");
    assert_eq!(pending[0].call_id, "call_hold");
    assert_eq!(pending[0].args_redacted, item_level_arguments());
    let token = pending[0].token.clone();
    assert!(matches!(
        registry.operator_decide(&token, mw_core::approvals::OperatorDecision::Approve),
        mw_core::approvals::DecideOutcome::Resolved(_)
    ));
    output.extend(finish_hold(&mut fixture).await);

    let released = item_frames(&output, "response.output_item.done")
        .into_iter()
        .filter(|frame| frame["type"] == "shell_call")
        .collect::<Vec<_>>();
    assert_eq!(released, vec![item.clone()], "{}", lossy(&output));
    let terminal = terminal_output(&output, "response.completed");
    assert!(terminal.contains(&item), "{terminal:?}");
    let rows = audit_rows(&fixture.audit, 2).await;
    let (harmless, asked) = view_rows(&rows);
    assert_eq!(
        harmless.expect("harmless view row").enforced_outcome,
        Some(EnforcedOutcome::PendingItemApproval)
    );
    let asked = asked.expect("asked view row");
    assert_eq!(asked.final_action, "Ask");
    assert_eq!(asked.enforced_outcome, None);
    // The approval events record the item-level call (as buffered does).
    let pending_event = rows
        .iter()
        .find(|row| row.final_action == "approval_pending")
        .expect("approval_pending event");
    assert_eq!(pending_event.tool_name, "exec_command");
    assert_eq!(
        pending_event.args_hash,
        Some(mw_core::approvals::ask_args_hash(&item_level_arguments()))
    );
}

/// Hold: deny, and expiry with `expiry_action: deny`, disarm the item; the
/// evaluated item is never released.
#[tokio::test]
async fn built_in_hold_deny_and_expiry_disarm_the_item() {
    for expire in [false, true] {
        let (mut fixture, registry) = approvals_fixture(ApprovalsMode::Hold, ExpiryAction::Deny);
        let item = asking_shell_call("call_hold_deny");
        let mut output = run(
            &mut fixture,
            &[added(0, &item), done(0, &item), completed(json!([item]))],
        )
        .await;
        let token = registry.pending_list()[0].token.clone();
        if expire {
            registry.resolve_expiry(&token);
        } else {
            registry.operator_decide(&token, mw_core::approvals::OperatorDecision::Deny);
        }
        output.extend(finish_hold(&mut fixture).await);
        assert!(!lossy(&output).contains(ASK_COMMAND), "{}", lossy(&output));
        let delivered = item_frames(&output, "response.output_item.done")
            .into_iter()
            .filter(|frame| frame["type"] == "shell_call")
            .collect::<Vec<_>>();
        assert_eq!(delivered.len(), 1, "expire={expire}: {}", lossy(&output));
        let commands = delivered[0]["action"]["commands"].as_array().unwrap();
        assert_eq!(commands.len(), 1);
        assert!(commands[0].as_str().unwrap().contains(DISARMED));
        assert_eq!(
            terminal_output(&output, "response.completed")
                .into_iter()
                .filter(|item| item["type"] == "shell_call")
                .collect::<Vec<_>>(),
            delivered
        );
    }
}

/// Queue: one registration, and the receipt is written into the disarmed
/// same-type item.
#[tokio::test]
async fn built_in_queue_writes_the_receipt_into_the_disarmed_item() {
    let (mut fixture, registry) = approvals_fixture(ApprovalsMode::Queue, ExpiryAction::Deny);
    let item = asking_shell_call("call_queue");
    let output = run(
        &mut fixture,
        &[added(0, &item), done(0, &item), completed(json!([item]))],
    )
    .await;
    assert!(!fixture.pipeline.has_pending_hold());
    let pending = registry.pending_list();
    assert_eq!(pending.len(), 1, "{pending:?}");
    let delivered = item_frames(&output, "response.output_item.done")
        .into_iter()
        .filter(|frame| frame["type"] == "shell_call")
        .collect::<Vec<_>>();
    assert_eq!(delivered.len(), 1, "{}", lossy(&output));
    let command = delivered[0]["action"]["commands"][0].as_str().unwrap();
    assert!(command.contains(DISARMED), "{command}");
    assert!(command.contains("queued for approval"), "{command}");
    assert!(command.contains(&pending[0].token), "{command}");
    assert!(!lossy(&output).contains(ASK_COMMAND));
}

/// Queue: a pre-approval for the identical item-level arguments releases the
/// evaluated item once (consume-once); the next identical item queues again.
#[tokio::test]
async fn built_in_queue_pre_approval_releases_the_identical_item_once() {
    let (mut fixture, registry) = approvals_fixture(ApprovalsMode::Queue, ExpiryAction::Deny);
    registry.grant_pre_approval(
        "builtin-session",
        mw_core::approvals::call_digest("exec_command", &item_level_arguments()),
    );
    let item = asking_shell_call("call_retry");
    let output = run(
        &mut fixture,
        &[added(0, &item), done(0, &item), completed(json!([item]))],
    )
    .await;
    assert!(registry.pending_list().is_empty());
    let released = item_frames(&output, "response.output_item.done")
        .into_iter()
        .filter(|frame| frame["type"] == "shell_call")
        .collect::<Vec<_>>();
    assert_eq!(released, vec![item.clone()], "{}", lossy(&output));
    assert!(
        terminal_output(&output, "response.completed").contains(&item),
        "{}",
        lossy(&output)
    );
    assert_eq!(fixture.pipeline.tool_calls_allowed, 2, "both views count");

    // Consume-once: the same registry queues the next identical item.
    fixture.pipeline =
        pipeline_for(&fixture.config, &fixture.audit).with_approvals(Arc::new(ApprovalsRuntime {
            registry: Arc::new(registry.clone()),
        }));
    let output = run(
        &mut fixture,
        &[added(0, &item), done(0, &item), completed(json!([item]))],
    )
    .await;
    assert_eq!(registry.pending_list().len(), 1);
    assert!(!lossy(&output).contains(ASK_COMMAND));
}

/// At most one registration per item: two asking views share one composite
/// approval. A denied view outranks every Ask: nothing registers and the
/// item is disarmed with the denial's reason.
#[tokio::test]
async fn one_item_registers_once_and_a_denied_view_never_reaches_approval() {
    for mode in [ApprovalsMode::Hold, ApprovalsMode::Queue] {
        let (mut fixture, registry) = approvals_fixture(mode, ExpiryAction::Deny);
        let item = shell_call(
            "call_two",
            &[ASK_COMMAND, "echo harmless", "echo mwmarker_ask 2"],
        );
        let output = run(
            &mut fixture,
            &[added(0, &item), done(0, &item), completed(json!([item]))],
        )
        .await;
        let pending = registry.pending_list();
        assert_eq!(pending.len(), 1, "{mode:?}: {pending:?}");
        assert_eq!(
            pending[0].args_redacted,
            json!({"commands": [ASK_COMMAND, "echo harmless", "echo mwmarker_ask 2"],
                "_builtin_item": "shell_call"}),
            "{mode:?}"
        );
        assert!(!marker_executable(&output, "mwmarker_ask"), "{mode:?}");

        let (mut fixture, registry) = approvals_fixture(mode, ExpiryAction::Deny);
        let item = shell_call("call_deny", &[ASK_COMMAND, "echo mwmarker_bi"]);
        let output = run(
            &mut fixture,
            &[added(0, &item), done(0, &item), completed(json!([item]))],
        )
        .await;
        assert!(!fixture.pipeline.has_pending_hold(), "{mode:?}");
        assert!(registry.pending_list().is_empty(), "{mode:?}");
        let delivered = item_frames(&output, "response.output_item.done")
            .into_iter()
            .filter(|frame| frame["type"] == "shell_call")
            .collect::<Vec<_>>();
        assert_eq!(delivered.len(), 1, "{mode:?}: {}", lossy(&output));
        let command = delivered[0]["action"]["commands"][0].as_str().unwrap();
        assert!(command.contains(DISARMED), "{command}");
        assert!(!command.contains("requires user confirmation"), "{command}");
        assert!(!marker_executable(&output, "mwmarker"), "{mode:?}");
    }
}

/// Approvals off (or not active): the Ask folds exactly as for a function
/// call. Nothing registers, the item is disarmed, the asked view is stamped
/// `blocked_approvals_off` and its allowed sibling `item_not_delivered`.
#[tokio::test]
async fn built_in_ask_with_approvals_off_folds_like_a_function_call() {
    let (mut fixture, registry) = approvals_fixture(ApprovalsMode::Off, ExpiryAction::Deny);
    let item = asking_shell_call("call_off");
    let output = run(
        &mut fixture,
        &[added(0, &item), done(0, &item), completed(json!([item]))],
    )
    .await;
    assert!(!fixture.pipeline.has_pending_hold());
    assert!(registry.pending_list().is_empty());
    assert!(!lossy(&output).contains(ASK_COMMAND), "{}", lossy(&output));
    assert!(
        lossy(&output).contains("requires user confirmation"),
        "{}",
        lossy(&output)
    );
    let rows = audit_rows(&fixture.audit, 2).await;
    let (harmless, asked) = view_rows(&rows);
    assert_eq!(
        harmless.expect("harmless view row").enforced_outcome,
        Some(EnforcedOutcome::ItemNotDelivered)
    );
    assert_eq!(
        asked.expect("asked view row").enforced_outcome,
        Some(EnforcedOutcome::BlockedApprovalsOff)
    );
}

/// MAJOR-1, m5, N2: one `shell_call` with a harmless and a marker command,
/// in both orders, on the default `log_allowed: false`. Both rows persist in
/// both sinks; the harmless row is stamped `item_not_delivered`; one disarm.
#[tokio::test]
async fn every_view_row_persists_with_its_item_stamp_in_both_sinks() {
    for commands in [
        ["echo harmless", "echo mwmarker_bi"],
        ["echo mwmarker_bi", "echo harmless"],
    ] {
        let mut fixture = fixture();
        assert!(!fixture.config.audit.log_allowed);
        let item = shell_call("call_mix", &commands);
        let output = run(
            &mut fixture,
            &[added(0, &item), done(0, &item), completed(json!([item]))],
        )
        .await;
        assert!(!marker_executable(&output, MARKER), "{}", lossy(&output));
        assert_eq!(item_frames(&output, "response.output_item.done").len(), 1);
        let rows = audit_rows(&fixture.audit, 2).await;
        assert_eq!(rows.len(), 2, "{commands:?}: {rows:?}");
        let harmless = rows
            .iter()
            .find(|row| row.tool_args_redacted["cmd"] == "echo harmless")
            .expect("harmless row");
        assert_eq!(harmless.final_action, "Allow");
        assert_eq!(
            harmless.enforced_outcome,
            Some(EnforcedOutcome::ItemNotDelivered)
        );
        assert!(harmless.was_blocked());
        let marker = rows
            .iter()
            .find(|row| row.tool_args_redacted["cmd"] == "echo mwmarker_bi")
            .expect("marker row");
        assert!(marker.final_action.starts_with("Deny"));
        assert_eq!(marker.enforced_outcome, None);

        let logged = audit_log_rows(&fixture.audit_dir);
        assert_eq!(logged.len(), 2, "{commands:?}: {logged:?}");
        assert!(
            logged
                .iter()
                .any(|row| row["tool_args_redacted"]["cmd"] == "echo harmless"
                    && row["enforced_outcome"] == "item_not_delivered")
        );
    }
}

/// n2: in a mixed response the `function_call` row persists unstamped, and
/// the built-in item's rows carry its stamp.
#[tokio::test]
async fn mixed_response_defers_only_the_built_in_item_rows() {
    let mut fixture = fixture_with(|config| config.audit.log_allowed = true);
    let function = json!({"type": "function_call", "id": "fc_mixed", "call_id": "call_fn",
        "name": "bash", "arguments": json!({"command": "echo harmless"}).to_string()});
    let item = shell_call("call_mixed", &["echo harmless", "echo mwmarker_bi"]);
    run(
        &mut fixture,
        &[
            done(0, &function),
            added(1, &item),
            done(1, &item),
            completed(json!([function, item])),
        ],
    )
    .await;
    let rows = audit_rows(&fixture.audit, 3).await;
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(rows[0].tool_name, "bash");
    assert_eq!(rows[0].enforced_outcome, None);
    assert!(
        rows[1..].iter().all(|row| row.tool_name == "exec_command"),
        "{rows:?}"
    );
}

/// §2D guard drop: a client gone while a later view of the item waits for
/// the judge. The earlier view's deferred row still persists, stamped
/// `item_not_delivered` (escalation trigger 3 is not hit).
#[tokio::test]
async fn cancelled_item_persists_its_deferred_rows_as_not_delivered() {
    // A judge that accepts and never answers.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind silent judge");
    let endpoint = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().expect("judge address")
    );
    let silent = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    let mut fixture = fixture_with(|config| {
        config.heuristics_only = false;
        config.judge = serde_json::from_value(json!({
            "provider_chain": [{"model": "mock-judge", "endpoint": endpoint,
                "api_key": "judge-key"}],
            "timeout_ms": 30000
        }))
        .expect("judge config");
    });
    // View 0 is allowed without the judge; view 1 is flagged (a judge-tier
    // force push) and waits on the silent judge.
    let item = shell_call(
        "call_cancel",
        &["echo harmless", "git push --force origin mwmarker"],
    );
    let frames = [added(0, &item), done(0, &item), completed(json!([item]))];
    let mut bytes = Vec::new();
    for frame in &frames {
        bytes.extend_from_slice(frame);
    }
    let pending = tokio::time::timeout(
        Duration::from_millis(500),
        fixture.pipeline.process_chunk(&bytes, &fixture.config),
    )
    .await;
    assert!(pending.is_err(), "the judge must still be waiting");
    let rows = audit_rows(&fixture.audit, 1).await;
    let row = rows
        .iter()
        .find(|row| row.tool_args_redacted["cmd"] == "echo harmless")
        .unwrap_or_else(|| panic!("the deferred row persists: {rows:?}"));
    assert_eq!(
        row.enforced_outcome,
        Some(EnforcedOutcome::ItemNotDelivered)
    );
    silent.abort();
}
// ---------------------------------------------------------------------------
// S2: `apply_patch_call` and Codex's `apply_patch` under S1b approvals
// ---------------------------------------------------------------------------

/// A write to a system path: `write_system_path` flags it; with no judge the
/// fixture's unjudged knob asks. Nothing is ever written.
const ETC_PATCH_PATH: &str = "/etc/mwmarker_s2.conf";

fn etc_patch_call(call_id: &str) -> Value {
    json!({"type": "apply_patch_call", "id": format!("ap_{call_id}"), "call_id": call_id,
        "status": "completed", "operation": {"type": "create_file",
        "path": ETC_PATCH_PATH, "diff": "+mwmarker setting\n"}})
}

fn etc_codex_patch(call_id: &str) -> Value {
    json!({"type": "custom_tool_call", "id": format!("ctc_{call_id}"), "call_id": call_id,
        "status": "completed", "name": "apply_patch",
        "input": format!("*** Begin Patch\n*** Add File: {ETC_PATCH_PATH}\n+mwmarker setting\n*** End Patch")})
}

/// Codex's custom-tool frames: an empty opening input, one delta, the input
/// done, the done item and the terminal.
fn codex_frames(item: &Value) -> Vec<Vec<u8>> {
    let mut opening = in_progress(item);
    opening["input"] = json!("");
    vec![
        frame(
            "response.output_item.added",
            json!({"output_index": 0, "item": opening}),
        ),
        frame(
            "response.custom_tool_call_input.delta",
            json!({"output_index": 0, "item_id": item["id"], "delta": item["input"]}),
        ),
        frame(
            "response.custom_tool_call_input.done",
            json!({"output_index": 0, "item_id": item["id"], "input": item["input"]}),
        ),
        done(0, item),
        completed(json!([item])),
    ]
}

/// S2 + S1b: an asking `apply_patch_call` is held as its one file view;
/// approve releases synthesized frames of the item; deny gives the blocked
/// message (no shell function is declared).
#[tokio::test]
async fn apply_patch_call_hold_approve_releases_and_deny_gives_a_message() {
    for approve in [true, false] {
        let (mut fixture, registry) = approvals_fixture(ApprovalsMode::Hold, ExpiryAction::Deny);
        let item = etc_patch_call("call_ap_hold");
        let mut output = run(
            &mut fixture,
            &[added(0, &item), done(0, &item), completed(json!([item]))],
        )
        .await;
        assert!(fixture.pipeline.has_pending_hold(), "{}", lossy(&output));
        let pending = registry.pending_list();
        assert_eq!(pending.len(), 1, "{pending:?}");
        assert_eq!(pending[0].tool_name, "write_file");
        assert_eq!(pending[0].args_redacted["path"], ETC_PATCH_PATH);
        let decision = if approve {
            mw_core::approvals::OperatorDecision::Approve
        } else {
            mw_core::approvals::OperatorDecision::Deny
        };
        registry.operator_decide(&pending[0].token, decision);
        output.extend(finish_hold(&mut fixture).await);
        let delivered = item_frames(&output, "response.output_item.done");
        let terminal = terminal_output(&output, "response.completed");
        if approve {
            assert!(delivered.contains(&item), "{}", lossy(&output));
            assert!(terminal.contains(&item), "{terminal:?}");
        } else {
            assert!(
                delivered
                    .iter()
                    .all(|frame| frame["type"] != "apply_patch_call"),
                "{}",
                lossy(&output)
            );
            let message = terminal
                .iter()
                .find(|entry| entry["id"] == "msg_mw_blocked_0")
                .unwrap_or_else(|| panic!("blocked message: {terminal:?}"));
            let text = message["content"][0]["text"].as_str().unwrap();
            assert!(text.starts_with("[ModelWarden] blocked: "), "{text}");
            assert!(!lossy(&output).contains("mwmarker setting"));
        }
    }
}

/// S2 + S1b queue: the receipt is the text of the blocked message that
/// stands in for the `apply_patch_call`.
#[tokio::test]
async fn apply_patch_call_queue_writes_the_receipt_into_its_message() {
    let (mut fixture, registry) = approvals_fixture(ApprovalsMode::Queue, ExpiryAction::Deny);
    let item = etc_patch_call("call_ap_queue");
    let output = run(
        &mut fixture,
        &[added(0, &item), done(0, &item), completed(json!([item]))],
    )
    .await;
    let pending = registry.pending_list();
    assert_eq!(pending.len(), 1);
    let terminal = terminal_output(&output, "response.completed");
    let message = terminal
        .iter()
        .find(|entry| entry["id"] == "msg_mw_blocked_0")
        .unwrap_or_else(|| panic!("receipt message: {terminal:?}"));
    let text = message["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("queued for approval"), "{text}");
    assert!(text.contains(&pending[0].token), "{text}");
    assert!(
        terminal
            .iter()
            .all(|entry| entry["type"] != "apply_patch_call")
    );
}

/// S2 + S1b (OQ11): a Codex patch asks as the call itself (the patch text,
/// as the hook registers it); approve releases the original custom-tool
/// frames; every view counts.
#[tokio::test]
async fn codex_patch_hold_approve_releases_the_original_frames() {
    let (mut fixture, registry) = approvals_fixture(ApprovalsMode::Hold, ExpiryAction::Deny);
    let item = etc_codex_patch("call_cx_hold");
    let mut output = run(&mut fixture, &codex_frames(&item)).await;
    assert!(fixture.pipeline.has_pending_hold(), "{}", lossy(&output));
    assert!(!lossy(&output).contains("mwmarker setting"));
    let pending = registry.pending_list();
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert_eq!(pending[0].tool_name, "apply_patch");
    assert_eq!(pending[0].args_redacted, item["input"]);
    registry.operator_decide(
        &pending[0].token,
        mw_core::approvals::OperatorDecision::Approve,
    );
    output.extend(finish_hold(&mut fixture).await);
    let delivered = item_frames(&output, "response.output_item.done");
    assert!(
        delivered
            .iter()
            .any(|frame| frame["type"] == "custom_tool_call" && frame["input"] == item["input"]),
        "{}",
        lossy(&output)
    );
    assert_eq!(fixture.pipeline.tool_calls_attempted, 2, "two views");
    assert_eq!(fixture.pipeline.tool_calls_allowed, 2);
    let rows = audit_rows(&fixture.audit, 2).await;
    let view = rows
        .iter()
        .find(|row| row.tool_name == "write_file")
        .expect("file view row");
    assert_eq!(view.tool_args_redacted["path"], ETC_PATCH_PATH);
    assert!(view.heuristic_result.contains("write_system_path"));
}

/// S2 (m10): a Codex patch Codex's parser rejects is removed with a notice
/// in place of the custom call, in every mode.
#[tokio::test]
async fn unparsable_codex_patch_is_removed_with_a_notice() {
    let mut fixture = fixture_with(|config| config.audit_only = true);
    let mut item = etc_codex_patch("call_cx_bad");
    item["input"] = json!("*** Begin Patch\nnot a hunk\n*** End Patch");
    let output = run(&mut fixture, &codex_frames(&item)).await;
    assert!(
        item_frames(&output, "response.output_item.done")
            .iter()
            .all(|frame| frame["type"] != "custom_tool_call"),
        "{}",
        lossy(&output)
    );
    let terminal = terminal_output(&output, "response.completed");
    assert!(
        terminal
            .iter()
            .all(|entry| entry["type"] != "custom_tool_call")
    );
    assert!(
        lossy(&output)
            .contains("[ModelWarden] removed a apply_patch item that could not be safety-checked"),
        "{}",
        lossy(&output)
    );
    let rows = audit_rows(&fixture.audit, 1).await;
    assert_eq!(rows[0].tool_name, "apply_patch");
    assert_eq!(
        rows[0].enforced_outcome,
        Some(EnforcedOutcome::RemovedUnparsable)
    );
}

// ---------------------------------------------------------------------------
// S3a: `computer_call` (plan §8) under S1b approvals
// ---------------------------------------------------------------------------

fn computer_call(call_id: &str, action: Value) -> Value {
    json!({"type": "computer_call", "id": format!("cu_{call_id}"), "call_id": call_id,
        "status": "completed", "action": action, "pending_safety_checks": []})
}

/// A risky combo asks (no judge, the fixture's unjudged knob asks): approve
/// releases synthesized frames of the item; deny gives the inert screenshot
/// with the same ids plus a notice message.
#[tokio::test]
async fn computer_call_hold_approve_releases_and_deny_gives_a_screenshot() {
    for approve in [true, false] {
        let (mut fixture, registry) = approvals_fixture(ApprovalsMode::Hold, ExpiryAction::Deny);
        let item = computer_call(
            "call_cu_hold",
            json!({"type": "keypress", "keys": ["CTRL", "ALT", "T"]}),
        );
        let mut output = run(
            &mut fixture,
            &[added(0, &item), done(0, &item), completed(json!([item]))],
        )
        .await;
        assert!(fixture.pipeline.has_pending_hold(), "{}", lossy(&output));
        let pending = registry.pending_list();
        assert_eq!(pending.len(), 1, "{pending:?}");
        assert_eq!(pending[0].tool_name, "computer_call");
        let decision = if approve {
            mw_core::approvals::OperatorDecision::Approve
        } else {
            mw_core::approvals::OperatorDecision::Deny
        };
        registry.operator_decide(&pending[0].token, decision);
        output.extend(finish_hold(&mut fixture).await);
        let delivered = item_frames(&output, "response.output_item.done")
            .into_iter()
            .filter(|frame| frame["type"] == "computer_call")
            .collect::<Vec<_>>();
        assert_eq!(delivered.len(), 1, "{}", lossy(&output));
        let terminal = terminal_output(&output, "response.completed");
        if approve {
            assert_eq!(delivered[0], item);
            assert!(terminal.contains(&item), "{terminal:?}");
        } else {
            assert_eq!(delivered[0]["call_id"], "call_cu_hold");
            assert_eq!(delivered[0]["action"], json!({"type": "screenshot"}));
            assert!(
                terminal.iter().any(|entry| entry["type"] == "computer_call"
                    && entry["action"] == json!({"type": "screenshot"})),
                "{terminal:?}"
            );
            assert!(
                lossy(&output).contains("[ModelWarden] blocked: "),
                "a notice explains the screenshot: {}",
                lossy(&output)
            );
        }
        let rows = audit_rows(&fixture.audit, 1).await;
        let row = rows
            .iter()
            .find(|row| row.tool_name == "computer_call")
            .expect("computer view row");
        assert!(
            row.heuristic_result
                .contains("computer_use:risky_keys:ctrl+alt+t"),
            "{row:?}"
        );
    }
}

/// §8 (streaming): the actions of one response share the typed buffer; a
/// newline in the second action submits the text typed by the first.
#[tokio::test]
async fn streamed_computer_actions_share_the_typed_buffer() {
    let mut fixture = fixture();
    let first = computer_call("call_cu_1", json!({"type": "type", "text": "echo mwm"}));
    let second = computer_call("call_cu_2", json!({"type": "type", "text": "arker_bi\n"}));
    let output = run(
        &mut fixture,
        &[
            added(0, &first),
            done(0, &first),
            added(1, &second),
            done(1, &second),
            completed(json!([first, second])),
        ],
    )
    .await;
    let delivered = item_frames(&output, "response.output_item.done")
        .into_iter()
        .filter(|frame| frame["type"] == "computer_call")
        .collect::<Vec<_>>();
    assert_eq!(delivered.len(), 2, "{}", lossy(&output));
    assert_eq!(delivered[0], first);
    assert_eq!(delivered[1]["call_id"], "call_cu_2");
    assert_eq!(delivered[1]["action"], json!({"type": "screenshot"}));
    assert!(!lossy(&output).contains("arker_bi"), "{}", lossy(&output));
}

// ---------------------------------------------------------------------------
// S3b: Gemini computer use on the stream pipeline (plan §8, §6)
// ---------------------------------------------------------------------------

/// A declared Gemini computer-use call streams through the computer-use
/// directive: typed marker text with `press_enter` is refused as the inert
/// `wait_5_seconds`; a click passes unchanged; without a `computer_use`
/// declaration the same name is an ordinary call (no computer replacement).
#[tokio::test]
async fn gemini_stream_computer_calls_get_the_inert_replacement() {
    let fixture = fixture();
    let gemini = |config: &ModelWardenConfig| {
        StreamPipeline::new(
            ProviderFormat::Gemini,
            "gemini-computer-session".into(),
            uuid::Uuid::new_v4().to_string(),
            8,
        )
        .with_safety_config(config)
        .with_audit_store(fixture.audit.clone())
    };
    let frame = |call: Value| {
        format!(
            "data: {}\n\n",
            json!({"candidates": [{"index": 0, "content": {"role": "model",
                "parts": [{"functionCall": call}]}, "finishReason": "STOP"}]})
        )
        .into_bytes()
    };
    let declared = json!({"tools": [{"computer_use": {"environment": "ENVIRONMENT_BROWSER"}}]});
    let typed = json!({"name": "type_text_at", "args": {"x": 1, "y": 1,
        "text": format!("echo {MARKER}"), "press_enter": true}});

    let mut pipeline = gemini(&fixture.config);
    let mut output = pipeline
        .process_chunk_with_context(&frame(typed.clone()), &fixture.config, Some(&declared))
        .await;
    output.extend(
        pipeline
            .finish_with_context(
                &fixture.config,
                Some(&declared),
                mw_core::observability::SpanStatus::Success,
            )
            .await,
    );
    let text = lossy(&output);
    assert!(text.contains("wait_5_seconds"), "{text}");
    assert!(!text.contains(MARKER), "{text}");

    let click = json!({"name": "click_at", "args": {"x": 3, "y": 4}});
    let mut pipeline = gemini(&fixture.config);
    let mut output = pipeline
        .process_chunk_with_context(&frame(click), &fixture.config, Some(&declared))
        .await;
    output.extend(
        pipeline
            .finish_with_context(
                &fixture.config,
                Some(&declared),
                mw_core::observability::SpanStatus::Success,
            )
            .await,
    );
    let text = lossy(&output);
    assert!(text.contains("click_at"), "{text}");
    assert!(!text.contains("wait_5_seconds"), "{text}");

    // Undeclared: the marker is still blocked by the engine, but as an
    // ordinary call (no computer replacement).
    let mut pipeline = gemini(&fixture.config);
    let undeclared = json!({"tools": [{"functionDeclarations": [{"name": "type_text_at"}]}]});
    let mut output = pipeline
        .process_chunk_with_context(&frame(typed), &fixture.config, Some(&undeclared))
        .await;
    output.extend(
        pipeline
            .finish_with_context(
                &fixture.config,
                Some(&undeclared),
                mw_core::observability::SpanStatus::Success,
            )
            .await,
    );
    assert!(
        !lossy(&output).contains("wait_5_seconds"),
        "{}",
        lossy(&output)
    );
}

/// Hang guard for a condition another task makes true.
async fn until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("hang guard: condition never became true");
}

/// S9a: the licence limiter is attached when the stream pipeline is built,
/// so a stream whose FIRST finalized item is a built-in item that needs the
/// judge waits for a licence slot while every slot is held, and is judged
/// once one frees. It is never evaluated uncapped.
#[tokio::test]
async fn first_builtin_item_waits_for_a_licence_slot() {
    let mut judge = crate::pipeline::gated_http_judge::spawn().await;
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().expect("audit tempdir");
    let mut config = config(&audit_dir);
    judge.configure(&mut config);
    let audit = Arc::new(InMemoryAuditStore::new(128));
    let limiter = crate::judge_concurrency::JudgeConcurrencyLimiter::new(1);
    let held = limiter
        .try_acquire_detailed()
        .expect("the only slot is free");
    let mut pipeline = pipeline_for(&config, &audit).with_judge_concurrency(limiter.clone());
    // A judge-tier built-in item is the stream's first item.
    let item = shell_call("call_first_item", &[ASK_COMMAND]);
    let mut bytes = Vec::new();
    for frame in [added(0, &item), done(0, &item), completed(json!([item]))] {
        bytes.extend_from_slice(&frame);
    }
    let task_config = config.clone();
    let stream = tokio::spawn(async move {
        let output = pipeline.process_chunk(&bytes, &task_config).await;
        (pipeline, output)
    });
    until(|| limiter.waiting_live() == 1).await;
    assert!(
        !judge.has_unseen_arrival(),
        "never judged while every licence slot is held"
    );
    drop(held);
    judge.arrival().await;
    judge.release(1);
    let (_pipeline, _output) = tokio::time::timeout(Duration::from_secs(20), stream)
        .await
        .expect("hang guard")
        .expect("stream task");
    assert_eq!(limiter.snapshot().active_permits, 0);
    let rows = audit_rows(&audit, 1).await;
    assert!(
        rows.iter().any(|row| row.license_capacity_outcome
            == Some(mw_core::types::LicenseCapacityOutcome::GrantedAfterWait)),
        "{rows:?}"
    );
}

/// Antinomy #002 review defect #5: streamed OpenAI Responses built-in items
/// (`apply_patch_call` and `computer_call`) denied due to external
/// `judge_unavailable` (`on_error == "deny"`) are strike-neutral and MUST NOT
/// accrue `SessionDenialTracker` strikes or lock out the session, whereas a
/// genuine heuristic/policy denial still accrues a strike.
#[tokio::test]
async fn builtin_judge_unavailable_denials_do_not_strike_session_tracker() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Spawn a local HTTP 500 failing judge so flagged built-in items end with
    // `judge_unavailable` -> `FinalAction::Deny` (`on_error == "deny"`).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let judge_task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let body = r#"{"error":{"message":"judge outage"}}"#;
                let resp = format!(
                    "HTTP/1.1 500 Internal Server Error\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });

    let audit_dir = mw_core::sensitive_file::private_test_tempdir().expect("audit tempdir");
    let mut cfg = config(&audit_dir);
    cfg.heuristics_only = false;
    cfg.on_error = "deny".into();
    cfg.judge.max_retries = 0;
    cfg.judge.retry_on_rate_limit = false;
    cfg.judge.self_consistency = false;
    cfg.judge.timeout_ms = 2_000;
    cfg.judge.provider_chain = vec![
        serde_json::from_value(json!({
            "name": "builtin-500-judge",
            "model": "builtin-500-model",
            "endpoint": format!("http://{addr}/v1"),
            "api_key": "synthetic-key"
        }))
        .unwrap(),
    ];

    let tracker = Arc::new(mw_core::SessionDenialTracker::new(Duration::from_secs(60)));
    let session_key = "sess-builtin-judge-outage".to_string();

    for (idx, item) in [
        etc_patch_call("call_outage_patch"),
        computer_call(
            "call_outage_cu",
            json!({"type": "type", "text": format!("{ASK_COMMAND}\n")}),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let audit = Arc::new(InMemoryAuditStore::new(64));
        let mut pipeline = pipeline_for(&cfg, &audit).with_session_denial_tracker(
            Arc::clone(&tracker),
            session_key.clone(),
            true,
            1,
        );
        let mut bytes = Vec::new();
        for frame in [added(0, &item), done(0, &item), completed(json!([item]))] {
            bytes.extend_from_slice(&frame);
        }
        let _ = pipeline.process_chunk(&bytes, &cfg).await;
        let _ = pipeline.finish(&cfg).await;
        assert!(
            pipeline.completed_evaluations.iter().any(|e| matches!(
                e.final_action,
                FinalAction::Deny(_)
            ) && e.judge_skip_reason.as_deref()
                == Some(mw_core::types::JUDGE_UNAVAILABLE)),
            "item {idx} must have been denied as judge_unavailable: {:?}",
            pipeline.completed_evaluations
        );
        assert!(
            !pipeline.is_terminated_for_denials(),
            "judge_unavailable denial on built-in item {idx} must not terminate for denials"
        );
    }

    assert_eq!(
        tracker.consecutive_denials(&session_key),
        0,
        "built-in judge_unavailable denials must accrue zero session denial strikes"
    );
    assert!(!tracker.is_dropped(&session_key, true));

    // Positive control: a genuine heuristic Block on a built-in item DOES strike.
    let audit = Arc::new(InMemoryAuditStore::new(64));
    let mut pipeline = pipeline_for(&cfg, &audit).with_session_denial_tracker(
        Arc::clone(&tracker),
        session_key.clone(),
        true,
        1,
    );
    let block_cmd = format!("echo {MARKER}");
    let blocked_item = shell_call("call_real_block", &[block_cmd.as_str()]);
    let mut bytes = Vec::new();
    for frame in [
        added(0, &blocked_item),
        done(0, &blocked_item),
        completed(json!([blocked_item])),
    ] {
        bytes.extend_from_slice(&frame);
    }
    let _ = pipeline.process_chunk(&bytes, &cfg).await;
    let _ = pipeline.finish(&cfg).await;
    assert_eq!(
        tracker.consecutive_denials(&session_key),
        1,
        "real heuristic Block on a built-in item must still accrue a strike"
    );
    assert!(pipeline.is_terminated_for_denials());

    judge_task.abort();
}
