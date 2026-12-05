//! Native Responses built-in items on the streaming path (plan
//! `builtin-action-items-and-computer-use` r4, slice S1a): complete-item
//! identity (N1), the item-less withhold, failure handling, and audit stamps,
//! driven through the real `StreamPipeline`. The Free Ask fallback and
//! signed-Free Judge-capacity boundary are covered without an approval runtime.
//!
//! Every fixture proposes harmless commands only (`echo` markers); nothing is
//! executed. The hard block is a `CommandsArgRegex` on `echo mwmarker_bi`.

use super::StreamPipeline;
use std::sync::Arc;
use std::time::Duration;

use mw_core::audit::InMemoryAuditStore;
use mw_core::config::ModelWardenConfig;
use mw_core::types::{AuditEvent, EnforcedOutcome, FinalAction, ProviderFormat};
use serde_json::{Value, json};

const MARKER: &str = "mwmarker_bi";
const ASK_MARKER: &str = "mwmarker_ask";
const DISARMED: &str = "BLOCKED by ModelWarden";
const REMOVED: &str = "could not be safety-checked";

struct Fixture {
    pipeline: StreamPipeline,
    config: ModelWardenConfig,
    audit: Arc<InMemoryAuditStore>,
    judge_concurrency: crate::judge_concurrency::JudgeConcurrencyLimiter,
}

fn config() -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.heuristic_patterns.push(json!({
        "name": "bi-inert-hard-block",
        "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": MARKER}},
        "risk_level": "critical",
        "description": "built-in item fixture marker",
        "enabled": "true",
        "allowed_dirs": null
    }));
    // The signed-Free Judge-capacity case sends this Judge-tier marker through the BYO Judge.
    config.heuristic_patterns.push(json!({
        "name": "bi-inert-ask",
        "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": ASK_MARKER}},
        "risk_level": "high",
        "description": "built-in item Free Ask fixture marker",
        "enabled": "judge",
        "allowed_dirs": null
    }));
    config
}

fn pipeline_for(
    config: &ModelWardenConfig,
    audit: &Arc<InMemoryAuditStore>,
) -> (
    StreamPipeline,
    crate::judge_concurrency::JudgeConcurrencyLimiter,
) {
    let judge_concurrency = crate::judge_concurrency::JudgeConcurrencyLimiter::new();
    assert_eq!(judge_concurrency.snapshot().max_permits, 1);
    assert_eq!(judge_concurrency.snapshot().active_permits, 0);
    let pipeline = StreamPipeline::new(
        ProviderFormat::OpenAIResponses,
        "builtin-session".into(),
        uuid::Uuid::new_v4().to_string(),
        8,
    )
    .with_safety_config(config)
    .with_audit_store(audit.clone())
    .with_judge_concurrency(judge_concurrency.clone());
    (pipeline, judge_concurrency)
}

fn fixture_with(adjust: impl FnOnce(&mut ModelWardenConfig)) -> Fixture {
    let mut config = config();
    adjust(&mut config);
    let audit = Arc::new(InMemoryAuditStore::new(128));
    let (pipeline, judge_concurrency) = pipeline_for(&config, &audit);
    Fixture {
        pipeline,
        config,
        audit,
        judge_concurrency,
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

/// A benign `added` followed by a marker `done` is evaluated on the `done`
/// item.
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

/// A benign `done` followed by a marker item in the terminal snapshot: the
/// terminal item is the evaluation input, and the terminal is written from the
/// evaluated outcome.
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
    assert!(terminal[0].to_string().contains(DISARMED), "{terminal:?}");
    // The benign `done` was never released either: only the replacement.
    assert_eq!(item_frames(&output, "response.output_item.done").len(), 1);
}

/// Without a `done` item the terminal item is evaluated; without either, the
/// item is removed and never released.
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

/// A `function_call` `added` followed by a `local_shell_call` `done` at the
/// same index is an identity conflict: removed, never released.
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
#[tokio::test]
async fn terminal_function_call_at_a_built_in_index_is_removed_in_free_mode() {
    let mut fixture = fixture();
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
        "{}",
        lossy(&output)
    );
    let terminal = terminal_output(&output, "response.completed");
    assert!(
        terminal.iter().all(|item| item["type"] != "function_call"),
        "{terminal:?}"
    );
}

/// Control: two distinct `function_call`s at one index keep today's
/// name-collision relocation (no built-in involvement).
#[tokio::test]
async fn distinct_function_calls_at_one_index_keep_their_relocation() {
    let mut fixture = fixture();
    let first = json!({"type": "function_call", "id": "fc_1", "call_id": "call_1",
        "name": "bash", "arguments": json!({"command": "echo one"}).to_string()});
    let second = json!({"type": "function_call", "id": "fc_2", "call_id": "call_2",
        "name": "read_file", "arguments": json!({"path": "/tmp/mwmarker"}).to_string()});
    run(&mut fixture, &[done(0, &first), done(0, &second)]).await;
    let pending = &fixture.pipeline.pending;
    assert_eq!(pending.len(), 2, "relocated, not merged");
    assert!(pending.values().all(|entry| !entry.is_builtin_involved()));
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
// S1b: Free item-level refusal and in-memory audit
// ---------------------------------------------------------------------------

/// A harmless command and a judge-tier marker (Flagged; with no judge the
/// unjudged knob asks). Nothing here is ever executed.
const ASK_COMMAND: &str = "echo mwmarker_ask";

fn asking_shell_call(call_id: &str) -> Value {
    shell_call(call_id, &["echo harmless", ASK_COMMAND])
}

fn view_rows(rows: &[AuditEvent]) -> (Option<&AuditEvent>, Option<&AuditEvent>) {
    let find = |cmd: &str| {
        rows.iter()
            .find(|row| row.tool_name == "exec_command" && row.tool_args_redacted["cmd"] == cmd)
    };
    (find("echo harmless"), find(ASK_COMMAND))
}
/// On Free, an Ask has no paid approval surface and folds to a blocked item.
#[tokio::test]
async fn built_in_ask_without_approval_flow_folds_to_a_blocked_item() {
    let mut fixture = fixture_with(|config| {
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Ask;
    });
    let item = asking_shell_call("call_free_ask");
    let output = run(
        &mut fixture,
        &[added(0, &item), done(0, &item), completed(json!([item]))],
    )
    .await;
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
/// MAJOR-1, m5, N2 Free case: in-memory rows for both shell views retain
/// the item stamp in either order.
#[tokio::test]
async fn every_view_row_remains_in_live_audit_with_its_item_stamp() {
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
// S2: native and Codex patch Free refusal and view audit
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

/// A valid native patch's Free Ask yields a message, with no file action.
#[tokio::test]
async fn apply_patch_call_free_ask_refuses_with_a_message_and_no_original_arguments() {
    let mut fixture = fixture_with(|config| {
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Ask;
        config.audit.enabled = true;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
    });
    let item = etc_patch_call("call_ap_free_ask");
    let output = run(
        &mut fixture,
        &[added(0, &item), done(0, &item), completed(json!([item]))],
    )
    .await;
    let delivered = item_frames(&output, "response.output_item.done");
    assert!(
        delivered
            .iter()
            .all(|entry| entry["type"] != "apply_patch_call"),
        "{}",
        lossy(&output)
    );
    let terminal = terminal_output(&output, "response.completed");
    assert!(
        terminal
            .iter()
            .all(|entry| entry["type"] != "apply_patch_call"),
        "{terminal:?}"
    );
    let message = terminal
        .iter()
        .find(|entry| entry["id"] == "msg_mw_blocked_0")
        .expect("native patch refusal message");
    let text = message["content"][0]["text"].as_str().unwrap();
    assert!(text.starts_with("[ModelWarden] blocked: "), "{text}");
    assert!(text.contains("requires user confirmation"), "{text}");
    assert!(
        !lossy(&output).contains("mwmarker setting"),
        "{}",
        lossy(&output)
    );
    assert!(
        !lossy(&output).contains(ETC_PATCH_PATH),
        "{}",
        lossy(&output)
    );
    assert_eq!(fixture.pipeline.tool_calls_attempted, 1);
    assert_eq!(fixture.pipeline.tool_calls_blocked, 1);
    assert_eq!(fixture.pipeline.tool_calls_allowed, 0);
    let rows = audit_rows(&fixture.audit, 1).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let view = rows
        .iter()
        .find(|row| row.tool_name == "write_file")
        .expect("native file view row");
    assert_eq!(view.tool_args_redacted["path"], ETC_PATCH_PATH);
    assert!(
        view.heuristic_result.contains("write_system_path"),
        "{view:?}"
    );
    assert_eq!(view.final_action, "Ask");
    assert_eq!(
        view.enforced_outcome,
        Some(EnforcedOutcome::BlockedApprovalsOff)
    );
}

/// A valid Codex patch is evaluated through both views and stays withheld.
#[tokio::test]
async fn codex_patch_free_ask_withholds_input_and_records_the_file_view() {
    let mut fixture = fixture_with(|config| {
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Ask;
        config.audit.enabled = true;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
    });
    let item = etc_codex_patch("call_cx_free_ask");
    let output = run(&mut fixture, &codex_frames(&item)).await;
    let delivered = item_frames(&output, "response.output_item.done");
    assert!(
        delivered
            .iter()
            .all(|entry| entry["type"] != "custom_tool_call"),
        "{}",
        lossy(&output)
    );
    let terminal = terminal_output(&output, "response.completed");
    assert!(
        terminal
            .iter()
            .all(|entry| entry["type"] != "custom_tool_call"),
        "{terminal:?}"
    );
    assert!(
        lossy(&output).contains("[ModelWarden] blocked: "),
        "{}",
        lossy(&output)
    );
    assert!(
        lossy(&output).contains("requires user confirmation"),
        "{}",
        lossy(&output)
    );
    assert!(
        !lossy(&output).contains("mwmarker setting"),
        "{}",
        lossy(&output)
    );
    assert!(
        !lossy(&output).contains("*** Begin Patch"),
        "{}",
        lossy(&output)
    );
    assert_eq!(
        fixture.pipeline.tool_calls_attempted, 2,
        "two actual patch views"
    );
    assert_eq!(fixture.pipeline.tool_calls_blocked, 2);
    assert_eq!(fixture.pipeline.tool_calls_allowed, 0);
    let rows = audit_rows(&fixture.audit, 2).await;
    assert_eq!(rows.len(), 2, "{rows:?}");
    let view = rows
        .iter()
        .find(|row| row.tool_name == "write_file")
        .expect("file view row");
    assert_eq!(view.tool_args_redacted["path"], ETC_PATCH_PATH);
    assert!(
        view.heuristic_result.contains("write_system_path"),
        "{view:?}"
    );
    assert_eq!(view.final_action, "Ask");
    assert_eq!(
        view.enforced_outcome,
        Some(EnforcedOutcome::BlockedApprovalsOff)
    );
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
// S3a: Free `computer_call` refusal and typed action buffering
// ---------------------------------------------------------------------------

fn computer_call(call_id: &str, action: Value) -> Value {
    json!({"type": "computer_call", "id": format!("cu_{call_id}"), "call_id": call_id,
        "status": "completed", "action": action, "pending_safety_checks": []})
}

/// Risky keys on Free produce an inert screenshot and retain the audit marker.
#[tokio::test]
async fn computer_call_free_ask_refuses_risky_keys_with_a_screenshot_and_audit() {
    let mut fixture = fixture_with(|config| {
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Ask;
        config.audit.enabled = true;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
    });
    let item = computer_call(
        "call_cu_free_ask",
        json!({"type": "keypress", "keys": ["CTRL", "ALT", "T"]}),
    );
    let output = run(
        &mut fixture,
        &[added(0, &item), done(0, &item), completed(json!([item]))],
    )
    .await;
    let delivered = item_frames(&output, "response.output_item.done")
        .into_iter()
        .filter(|entry| entry["type"] == "computer_call")
        .collect::<Vec<_>>();
    assert_eq!(delivered.len(), 1, "{}", lossy(&output));
    assert_eq!(delivered[0]["call_id"], "call_cu_free_ask");
    assert_eq!(delivered[0]["id"], "cu_call_cu_free_ask");
    assert_eq!(delivered[0]["action"], json!({"type": "screenshot"}));
    let terminal = terminal_output(&output, "response.completed");
    assert!(
        terminal.iter().any(|entry| entry["type"] == "computer_call"
            && entry["call_id"] == "call_cu_free_ask"
            && entry["action"] == json!({"type": "screenshot"})),
        "{terminal:?}"
    );
    assert!(
        lossy(&output).contains("[ModelWarden] blocked: "),
        "{}",
        lossy(&output)
    );
    assert!(
        lossy(&output).contains("requires user confirmation"),
        "{}",
        lossy(&output)
    );
    assert!(!lossy(&output).contains("\"keys\""), "{}", lossy(&output));
    assert_eq!(fixture.pipeline.tool_calls_attempted, 1);
    assert_eq!(fixture.pipeline.tool_calls_blocked, 1);
    assert_eq!(fixture.pipeline.tool_calls_allowed, 0);
    let rows = audit_rows(&fixture.audit, 1).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = rows
        .iter()
        .find(|row| row.tool_name == "computer_call")
        .expect("computer view row");
    assert!(
        row.heuristic_result
            .contains("computer_use:risky_keys:ctrl+alt+t"),
        "{row:?}"
    );
    assert_eq!(row.final_action, "Ask");
    assert_eq!(
        row.enforced_outcome,
        Some(EnforcedOutcome::BlockedApprovalsOff)
    );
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
// S3b: Gemini computer use on the stream pipeline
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
            .finish_with_context(&fixture.config, Some(&declared), super::SpanStatus::Success)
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
            .finish_with_context(&fixture.config, Some(&declared), super::SpanStatus::Success)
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
                super::SpanStatus::Success,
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

/// S9a: the fixed limiter is attached when the stream pipeline is built,
/// so a stream whose FIRST finalized item is a built-in item that needs the
/// judge waits while the shared slot is held, and is judged
/// once one frees. It is never evaluated uncapped.
#[tokio::test]
async fn first_builtin_item_waits_for_the_judge_slot() {
    let mut judge = crate::pipeline::gated_http_judge::spawn().await;
    let fixture = fixture_with(|config| {
        config.heuristics_only = false;
        judge.configure(config);
    });
    let limiter = fixture.judge_concurrency.clone();
    assert_eq!(limiter.snapshot().max_permits, 1);
    let held = limiter
        .try_acquire_detailed()
        .expect("the shared Free slot is free");
    let mut pipeline = fixture.pipeline;
    // A judge-tier built-in item is the stream's first item.
    let item = shell_call("call_first_item", &[ASK_COMMAND]);
    let mut bytes = Vec::new();
    for frame in [added(0, &item), done(0, &item), completed(json!([item]))] {
        bytes.extend_from_slice(&frame);
    }
    let task_config = fixture.config.clone();
    let stream = tokio::spawn(async move {
        let output = pipeline.process_chunk(&bytes, &task_config).await;
        (pipeline, output)
    });
    until(|| limiter.waiting_live() == 1).await;
    assert!(
        !judge.has_unseen_arrival(),
        "never judged while the shared slot is held"
    );
    drop(held);
    judge.arrival().await;
    judge.release(1);
    let (_pipeline, _output) = tokio::time::timeout(Duration::from_secs(20), stream)
        .await
        .expect("hang guard")
        .expect("stream task");
    assert_eq!(limiter.snapshot().active_permits, 0);
    let rows = audit_rows(&fixture.audit, 1).await;
    assert!(
        rows.iter().any(|row| row.license_capacity_outcome
            == Some(mw_core::types::LicenseCapacityOutcome::GrantedAfterWait)),
        "{rows:?}"
    );
}
