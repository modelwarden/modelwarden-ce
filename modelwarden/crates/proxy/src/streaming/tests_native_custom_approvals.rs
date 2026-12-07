//! Native Responses custom-tool approval lifecycle regressions.
//!
//! These tests stay inside `streaming.rs` so they can drive the real
//! `StreamPipeline` hold state and inspect its identity-keyed native
//! replacement map.  The custom tool is deliberately an `apply_patch`-like
//! freeform call: it has no advertised shell tool and its input remains raw
//! text even though the marker is harmless test data. It is not named
//! `apply_patch`: since S2 that name is Codex's patch tool, evaluated through
//! its V4A views (`streaming::tests_builtin_items` covers its approvals).

use super::{ApprovalsRuntime, StreamPipeline};
use std::sync::Arc;
use std::time::Duration;

use mw_core::approvals::{
    DecideOutcome, DecisionRegistry, InMemorySink, OperatorDecision, PendingState, TerminalStatus,
    TokenStatus,
};
use mw_core::audit::InMemoryAuditStore;
use mw_core::config::{ApprovalsMode, ExpiryAction, ModelWardenConfig};
use mw_core::types::{FinalAction, ProviderFormat};
use serde_json::{Value, json};

const CUSTOM_NAME: &str = "mw_custom_patch_fixture";
const CUSTOM_CALL_ID: &str = "custom-approval-call";
const CUSTOM_ITEM_ID: &str = "custom-approval-item";
const CUSTOM_MARKER: &str = "mw-native-custom-approval-marker";

fn approval_config(expiry_action: ExpiryAction) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.audit_only = false;
    config.heuristics_only = true;
    config.approvals.mode = ApprovalsMode::Hold;
    config.approvals.held_call = mw_core::config::HeldCall::Continue;
    config.approvals.expiry_action = expiry_action;
    config.approvals.hold_ttl_secs = 60;
    config.approvals.max_concurrent_holds = 1;
    config.heuristics.unjudged_flag_action = mw_core::config::heuristics::UnjudgedFlagAction::Ask;

    // Make the Ask decision come from the normal heuristic -> arbitration
    // path.  The test does not inject a final evaluation or bypass safety.
    config.heuristic_patterns.push(json!({
        "name": "native_custom_approval_fixture",
        "pattern_type": {
            "ArgRegex": {
                "cmd": CUSTOM_NAME,
                "regex": CUSTOM_MARKER
            }
        },
        "risk_level": "high",
        "description": "native custom approval fixture marker",
        "enabled": "judge",
        "allowed_dirs": null
    }));
    config
}

fn response_frame(event: &str, mut value: Value) -> Vec<u8> {
    if value.get("type").is_none() {
        value["type"] = json!(event);
    }
    format!("event: {event}\ndata: {value}\n\n").into_bytes()
}

fn custom_item(input: Value, status: &str) -> Value {
    json!({
        "id": CUSTOM_ITEM_ID,
        "type": "custom_tool_call",
        "status": status,
        "call_id": CUSTOM_CALL_ID,
        "name": CUSTOM_NAME,
        "input": input
    })
}

fn custom_events() -> Vec<Vec<u8>> {
    let added = custom_item(json!(""), "in_progress");
    let completed = custom_item(json!(CUSTOM_MARKER), "completed");
    vec![
        response_frame(
            "response.output_item.added",
            json!({"output_index": 0, "item": added}),
        ),
        response_frame(
            "response.custom_tool_call_input.delta",
            json!({"output_index": 0, "item_id": CUSTOM_ITEM_ID, "delta": CUSTOM_MARKER}),
        ),
        response_frame(
            "response.custom_tool_call_input.done",
            json!({"output_index": 0, "item_id": CUSTOM_ITEM_ID, "input": CUSTOM_MARKER}),
        ),
        response_frame(
            "response.output_item.done",
            json!({"output_index": 0, "item": completed.clone()}),
        ),
        response_frame(
            "response.completed",
            json!({
                "response": {
                    "id": "custom-approval-response",
                    "status": "completed",
                    "output": [completed]
                }
            }),
        ),
    ]
}

fn pipeline(
    registry: &DecisionRegistry,
    audit: Arc<InMemoryAuditStore>,
    config: &ModelWardenConfig,
    session_id: &str,
) -> StreamPipeline {
    StreamPipeline::new(
        ProviderFormat::OpenAIResponses,
        session_id.to_owned(),
        format!("trace-{session_id}"),
        4,
    )
    .with_safety_config(config)
    .with_audit_store(audit)
    .with_approvals(Arc::new(ApprovalsRuntime {
        registry: Arc::new(registry.clone()),
    }))
    .with_hold_ping_secs(1)
}

fn registry() -> (DecisionRegistry, Arc<InMemoryAuditStore>) {
    let audit = Arc::new(InMemoryAuditStore::new(128));
    let registry = DecisionRegistry::new(
        Arc::new(InMemorySink {
            store: audit.clone(),
        }),
        Duration::from_secs(60),
    );
    (registry, audit)
}

async fn drive_to_hold(pipeline: &mut StreamPipeline, config: &ModelWardenConfig) -> Vec<u8> {
    let mut output = Vec::new();
    for frame in custom_events() {
        output.extend(pipeline.process_chunk(&frame, config).await);
    }
    assert!(
        pipeline.has_pending_hold(),
        "custom-only Responses item must park an Ask hold"
    );
    assert!(
        !String::from_utf8_lossy(&output).contains(CUSTOM_MARKER),
        "raw custom input must stay withheld before approval: {output:?}"
    );
    output
}

fn token_for(registry: &DecisionRegistry, state: PendingState) -> String {
    registry
        .pending_list()
        .into_iter()
        .find(|view| view.call_id == CUSTOM_CALL_ID && view.state == state)
        .map(|view| view.token)
        .unwrap_or_else(|| panic!("missing {state:?} custom approval"))
}

fn sse_values(output: &[u8]) -> Vec<Value> {
    let mut bytes = output.to_vec();
    crate::stream_sse::drain_complete_sse_events(&mut bytes)
        .into_iter()
        .filter_map(|frame| crate::stream_sse::parse_sse(&frame))
        .filter_map(|event| serde_json::from_str::<Value>(&event.data).ok())
        .collect()
}

fn terminal_response(output: &[u8]) -> Value {
    sse_values(output)
        .into_iter()
        .find(|value| {
            matches!(
                value.get("type").and_then(Value::as_str),
                Some("response.completed") | Some("response.done") | Some("response.incomplete")
            )
        })
        .unwrap_or_else(|| panic!("missing native terminal response: {output:?}"))
}

fn completed_message_events(output: &[u8]) -> Vec<Value> {
    sse_values(output)
        .into_iter()
        .filter(|value| {
            value.get("type").and_then(Value::as_str) == Some("response.output_item.done")
        })
        .filter(|value| value.pointer("/item/type").and_then(Value::as_str) == Some("message"))
        .collect()
}

fn assert_native_block(output: &[u8], reason: &str) {
    let rendered = String::from_utf8_lossy(output);
    assert!(
        rendered.contains(reason),
        "native denial must expose its actual reason: {rendered}"
    );
    assert!(
        !rendered.contains(CUSTOM_MARKER),
        "native denial must never release the custom input: {rendered}"
    );
    let messages = completed_message_events(output);
    assert_eq!(
        messages.len(),
        1,
        "denial must emit one completed native message, not a fake function call: {rendered}"
    );
    let terminal = terminal_response(output);
    let terminal_output = terminal["response"]["output"]
        .as_array()
        .expect("terminal response output array");
    assert_eq!(terminal_output.len(), 1, "only the denial message remains");
    assert_eq!(terminal_output[0]["type"], "message");
    assert!(terminal.to_string().contains(reason));
    assert!(!terminal.to_string().contains(CUSTOM_MARKER));
}

/// A held call that is then refused: the approval notice streamed before the
/// hold is its own completed message, and the refusal is a second message.
/// Neither the call nor its input is ever released.
fn assert_native_block_after_hold(output: &[u8], reason: &str) {
    let rendered = String::from_utf8_lossy(output);
    assert!(rendered.contains(reason), "{rendered}");
    assert!(!rendered.contains(CUSTOM_MARKER), "{rendered}");
    let messages = completed_message_events(output);
    assert_eq!(
        messages.len(),
        2,
        "approval notice plus refusal: {rendered}"
    );
    let notice_ids: Vec<&str> = messages
        .iter()
        .filter_map(|event| event.pointer("/item/id").and_then(Value::as_str))
        .filter(|id| id.starts_with("msg_mw_notice_"))
        .collect();
    assert_eq!(
        notice_ids.len(),
        1,
        "exactly one inline approval notice: {rendered}"
    );
    // The refusal itself (not the notice) carries the actual reason.
    let refusal: Vec<&Value> = messages
        .iter()
        .filter(|event| event.pointer("/item/id").and_then(Value::as_str) != Some(notice_ids[0]))
        .collect();
    assert_eq!(refusal.len(), 1);
    assert!(refusal[0].to_string().contains(reason), "{rendered}");
    let terminal = terminal_response(output);
    let terminal_output = terminal["response"]["output"]
        .as_array()
        .expect("terminal response output array");
    assert_eq!(
        terminal_output.len(),
        2,
        "the notice and the refusal message remain"
    );
    assert!(terminal_output.iter().all(|item| item["type"] == "message"));
    assert!(
        terminal_output
            .iter()
            .any(|item| item["id"].as_str() == Some(notice_ids[0]))
    );
    assert!(terminal.to_string().contains(reason));
    assert!(!terminal.to_string().contains(CUSTOM_MARKER));
}

fn assert_approval_audit(audit: &Arc<InMemoryAuditStore>, terminal_action: &str, state: &str) {
    let events = audit
        .events()
        .into_iter()
        .filter(|event| event.decision_source == "approvals")
        .collect::<Vec<_>>();
    assert!(
        events
            .iter()
            .any(|event| event.final_action == "approval_pending"),
        "approval_pending event missing: {events:?}"
    );
    assert!(
        events.iter().any(|event| {
            event.final_action == terminal_action && event.approval_state.as_deref() == Some(state)
        }),
        "{terminal_action}/{state} decision event missing: {events:?}"
    );
}

#[tokio::test]
async fn native_custom_hold_operator_approve_releases_original_identity_once() {
    let (registry, audit) = registry();
    let config = approval_config(ExpiryAction::Deny);
    let mut pipeline = pipeline(&registry, audit.clone(), &config, "custom-approve-session");
    let before = drive_to_hold(&mut pipeline, &config).await;
    let token = token_for(&registry, PendingState::Held);

    assert_eq!(
        registry.operator_decide(&token, OperatorDecision::Approve),
        DecideOutcome::Resolved(TerminalStatus::Approved)
    );
    let mut after = pipeline.pump_hold().await;
    after.extend(pipeline.resume_after_hold_with_context(&config, None).await);
    let mut output = before;
    output.extend(after);
    let rendered = String::from_utf8_lossy(&output);

    assert!(rendered.contains(CUSTOM_MARKER));
    assert!(rendered.contains(CUSTOM_CALL_ID));
    assert!(rendered.contains(CUSTOM_ITEM_ID));
    assert!(!pipeline.has_pending_hold());
    assert_eq!(pipeline.tool_calls_attempted, 1);
    assert_eq!(pipeline.tool_calls_allowed, 1);
    assert_eq!(pipeline.tool_calls_blocked, 0);
    assert_eq!(pipeline.tool_calls_disarmed, 0);
    assert!(pipeline.responses_disarmed_calls.is_empty());
    assert!(
        pipeline
            .responses_approved_calls
            .contains(&(0, CUSTOM_CALL_ID.into()))
    );
    assert_eq!(
        pipeline.completed_evaluations[0].final_action,
        FinalAction::Ask
    );
    let terminal = terminal_response(&output);
    assert_eq!(
        terminal["response"]["output"][0]["type"],
        "custom_tool_call"
    );
    assert_eq!(terminal["response"]["output"][0]["call_id"], CUSTOM_CALL_ID);
    assert_eq!(terminal["response"]["output"][0]["input"], CUSTOM_MARKER);
    assert_eq!(
        sse_values(&output)
            .iter()
            .filter(|value| {
                value.get("type").and_then(Value::as_str) == Some("response.output_item.done")
                    && value.pointer("/item/type").and_then(Value::as_str)
                        == Some("custom_tool_call")
            })
            .count(),
        1,
        "the held custom item must be released once"
    );
    assert_approval_audit(&audit, "approval_approved", "approved");
    assert!(matches!(
        registry.token_status(&token),
        TokenStatus::Decided {
            status: TerminalStatus::Approved,
            ..
        }
    ));
}

#[tokio::test]
async fn native_custom_hold_expiry_allow_releases_original_and_records_expired() {
    let (registry, audit) = registry();
    let config = approval_config(ExpiryAction::Allow);
    let mut pipeline = pipeline(
        &registry,
        audit.clone(),
        &config,
        "custom-expiry-allow-session",
    );
    let before = drive_to_hold(&mut pipeline, &config).await;
    let token = token_for(&registry, PendingState::Held);

    registry.resolve_expiry(&token);
    let mut after = pipeline.pump_hold().await;
    after.extend(pipeline.resume_after_hold_with_context(&config, None).await);
    let mut output = before;
    output.extend(after);
    let rendered = String::from_utf8_lossy(&output);
    assert!(rendered.contains(CUSTOM_MARKER));
    assert!(!rendered.contains("approval expired"));
    assert_eq!(pipeline.tool_calls_allowed, 1);
    assert_eq!(pipeline.tool_calls_disarmed, 0);
    let terminal = terminal_response(&output);
    assert_eq!(
        terminal["response"]["output"][0]["type"],
        "custom_tool_call"
    );
    assert_eq!(terminal["response"]["output"][0]["call_id"], CUSTOM_CALL_ID);
    assert_approval_audit(&audit, "approval_expired", "expired");
    assert!(matches!(
        registry.token_status(&token),
        TokenStatus::Decided {
            status: TerminalStatus::Expired,
            ..
        }
    ));
}

#[tokio::test]
async fn native_custom_hold_expiry_deny_emits_actual_reason_and_message_only() {
    let (registry, audit) = registry();
    let config = approval_config(ExpiryAction::Deny);
    let mut pipeline = pipeline(
        &registry,
        audit.clone(),
        &config,
        "custom-expiry-deny-session",
    );
    let before = drive_to_hold(&mut pipeline, &config).await;
    let token = token_for(&registry, PendingState::Held);

    registry.resolve_expiry(&token);
    let mut after = pipeline.pump_hold().await;
    after.extend(pipeline.resume_after_hold_with_context(&config, None).await);
    let mut output = before;
    output.extend(after);
    assert_native_block_after_hold(&output, "[ModelWarden] blocked: approval expired");
    // U9: the built-in Message fallback names the card's audit event too.
    let TokenStatus::Decided {
        pending_event_id, ..
    } = registry.token_status(&token)
    else {
        panic!("expired");
    };
    assert!(
        String::from_utf8_lossy(&output).contains(&format!(
            "approval expired (audit event {pending_event_id}: /admin/audit?event_id={pending_event_id})"
        )),
        "{}",
        String::from_utf8_lossy(&output)
    );
    assert_eq!(pipeline.tool_calls_allowed, 0);
    assert_eq!(pipeline.tool_calls_blocked, 1);
    assert_eq!(pipeline.tool_calls_disarmed, 1);
    assert!(
        pipeline
            .responses_disarmed_calls
            .contains_key(&(0, CUSTOM_CALL_ID.into()))
    );
    assert_approval_audit(&audit, "approval_expired", "expired");
    assert!(matches!(
        registry.token_status(&token),
        TokenStatus::Decided {
            status: TerminalStatus::Expired,
            ..
        }
    ));
}

#[tokio::test]
async fn native_custom_hold_operator_deny_emits_actual_reason_and_message_only() {
    let (registry, audit) = registry();
    let config = approval_config(ExpiryAction::Deny);
    let mut pipeline = pipeline(
        &registry,
        audit.clone(),
        &config,
        "custom-operator-deny-session",
    );
    let before = drive_to_hold(&mut pipeline, &config).await;
    let token = token_for(&registry, PendingState::Held);

    assert_eq!(
        registry.operator_decide(&token, OperatorDecision::Deny),
        DecideOutcome::Resolved(TerminalStatus::Denied)
    );
    let mut after = pipeline.pump_hold().await;
    after.extend(pipeline.resume_after_hold_with_context(&config, None).await);
    let mut output = before;
    output.extend(after);
    assert_native_block_after_hold(&output, "[ModelWarden] blocked: operator denied");
    assert_eq!(pipeline.tool_calls_allowed, 0);
    assert_eq!(pipeline.tool_calls_blocked, 1);
    assert_eq!(pipeline.tool_calls_disarmed, 1);
    assert_approval_audit(&audit, "approval_denied", "denied");
}

#[tokio::test]
async fn native_custom_receiver_loss_resolves_as_approved_no_client_without_release() {
    let (registry, audit) = registry();
    let config = approval_config(ExpiryAction::Deny);
    let mut pipeline = pipeline(
        &registry,
        audit.clone(),
        &config,
        "custom-receiver-loss-session",
    );
    let before = drive_to_hold(&mut pipeline, &config).await;
    let token = token_for(&registry, PendingState::Held);

    // Dropping the actual pipeline receiver models downstream cancellation.
    // The registry still resolves through its real operator CAS path, but it
    // must record that no client could receive the approval and no held bytes
    // may be released after that cancellation.
    drop(pipeline.hold.take());
    assert_eq!(
        registry.operator_decide(&token, OperatorDecision::Approve),
        DecideOutcome::Resolved(TerminalStatus::ApprovedNoClient)
    );
    let rendered = String::from_utf8_lossy(&before);
    assert!(!rendered.contains(CUSTOM_MARKER));
    assert!(!pipeline.has_pending_hold());
    assert_eq!(pipeline.tool_calls_allowed, 0);
    assert_eq!(pipeline.tool_calls_blocked, 0);
    assert_approval_audit(&audit, "approval_approved_no_client", "approved_no_client");
    assert!(matches!(
        registry.token_status(&token),
        TokenStatus::Decided {
            status: TerminalStatus::ApprovedNoClient,
            ..
        }
    ));
}

#[tokio::test]
async fn native_custom_queue_degradation_emits_queued_receipt_and_denies_identity() {
    let (registry, audit) = registry();
    let config = approval_config(ExpiryAction::Deny);
    let mut first = pipeline(
        &registry,
        audit.clone(),
        &config,
        "custom-queue-first-session",
    );
    let _first_notice = drive_to_hold(&mut first, &config).await;
    let first_token = token_for(&registry, PendingState::Held);

    let mut queued = pipeline(
        &registry,
        audit.clone(),
        &config,
        "custom-queue-second-session",
    );
    let queued_output = {
        let mut output = Vec::new();
        for frame in custom_events() {
            output.extend(queued.process_chunk(&frame, &config).await);
        }
        output
    };
    let rendered = String::from_utf8_lossy(&queued_output);
    assert!(!queued.has_pending_hold());
    assert!(!rendered.contains(CUSTOM_MARKER));
    assert!(rendered.contains("queued for approval"), "{rendered}");
    assert_eq!(queued.tool_calls_attempted, 1);
    assert_eq!(queued.tool_calls_blocked, 1);
    assert_eq!(queued.tool_calls_disarmed, 1);
    assert_native_block(&queued_output, "queued for approval");
    assert!(
        queued
            .responses_disarmed_calls
            .contains_key(&(0, CUSTOM_CALL_ID.into()))
    );
    let queued_token = token_for(&registry, PendingState::Queued);
    assert_eq!(
        registry.operator_decide(&queued_token, OperatorDecision::Deny),
        DecideOutcome::Resolved(TerminalStatus::Denied)
    );
    assert_approval_audit(&audit, "approval_denied", "denied");

    // Resolve the occupied first hold so this test does not leave a live
    // receiver behind when the Tokio test runtime shuts down.
    assert_eq!(
        registry.operator_decide(&first_token, OperatorDecision::Deny),
        DecideOutcome::Resolved(TerminalStatus::Denied)
    );
    let _ = first.pump_hold().await;
}
