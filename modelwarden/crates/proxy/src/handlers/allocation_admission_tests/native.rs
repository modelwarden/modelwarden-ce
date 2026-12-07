//! Allocation enforcement after the native Ollama transport is normalized.
use super::*;
use serde_json::json;

const NATIVE_CALL_ID: &str = "ollama:0:bash";

fn native_reply(command: &str, stream: bool) -> ReceiverReply {
    let tool = serde_json::json!({
        "model": "fixture",
        "message": {
            "role": "assistant",
            "content": "",
            "tool_calls": [{
                "function": {
                    "index": 0,
                    "name": "bash",
                    "arguments": {"command": command}
                }
            }]
        },
        "done": !stream,
        "done_reason": if stream { serde_json::Value::Null } else { json!("stop") }
    });
    let body = if stream {
        let terminal = serde_json::json!({
            "model": "fixture",
            "message": {"role": "assistant", "content": ""},
            "done": true,
            "done_reason": "stop"
        });
        format!("{tool}\n{terminal}\n")
    } else {
        tool.to_string()
    };
    ReceiverReply {
        path: "/api/chat",
        format: ProviderFormat::Ollama,
        content_type: if stream {
            "application/x-ndjson"
        } else {
            "application/json"
        },
        body,
    }
}

fn assert_native_receiver(fixture: &Fixture, stream: bool) {
    assert_receiver(fixture, stream, 1);
    let requests = fixture.requests.lock().unwrap();
    let request = requests.first().expect("native receiver request");
    assert!(
        request
            .get("messages")
            .is_some_and(serde_json::Value::is_array)
    );
    for compatibility_key in [
        "input",
        "max_tokens",
        "max_completion_tokens",
        "n",
        "parallel_tool_calls",
        "response_format",
        "stream_options",
        "tool_choice",
    ] {
        assert!(
            request.get(compatibility_key).is_none(),
            "native request retained compatibility field {compatibility_key}"
        );
    }
}

async fn assert_counts(
    fixture: &Fixture,
    id: &str,
    seen: u64,
    allowed: u64,
    asked: u64,
    denied: u64,
    flag_hits: u64,
) {
    let runtime = fixture.state.allocations_runtime.snapshot().await;
    let entry = runtime
        .snapshot
        .document
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .expect("allocation entry");
    assert_eq!(entry.counts.seen, seen);
    assert_eq!(entry.counts.allowed, allowed);
    assert_eq!(entry.counts.asked, asked);
    assert_eq!(entry.counts.denied, denied);
    assert_eq!(entry.flag_hits, flag_hits);
}

#[tokio::test]
async fn native_ollama_saved_deny_is_enforced_for_every_ingress_and_mode() {
    const COMMAND: &str = "echo native-allocation-deny";
    for wire in WIRES {
        for stream in [false, true] {
            let fixture =
                fixture_with_receiver(native_reply(COMMAND, stream), true, true, |_| {}).await;
            let id = add_allocation(&fixture, COMMAND, AllocationVerdict::Deny).await;

            let tools = response_tools(
                &fixture.router,
                wire,
                &format!("native-deny-{wire:?}-{stream}"),
                stream,
            )
            .await;
            assert_disarmed_tool(wire, &tools, NATIVE_CALL_ID, &format!("allocation:{id}"));
            assert_native_receiver(&fixture, stream);
            assert_allocation_audit(
                &fixture,
                Some(&id),
                Some(AllocationObservationStatus::Applied),
                &format!("Deny (allocation:{id})"),
            );
            let audit = fixture.state.audit_store.events();
            assert_eq!(audit.len(), 1);
            assert_eq!(audit[0].decision_source, "allocation");
            assert_eq!(audit[0].tool_args_redacted["command"], COMMAND);
            assert_counts(&fixture, &id, 1, 0, 0, 1, 0).await;
            assert!(fixture.state.error_store.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn native_ollama_saved_allow_displaces_an_actual_flag() {
    const COMMAND: &str = "echo native-allocation-flag";
    const PATTERN: &str = "native_allocation_fixture_flag";
    for wire in WIRES {
        for stream in [false, true] {
            let fixture =
                fixture_with_receiver(native_reply(COMMAND, stream), true, true, |config| {
                    config.heuristics.unjudged_flag_action =
                        mw_core::config::heuristics::UnjudgedFlagAction::Deny;
                    config.heuristic_patterns.push(
                        serde_json::to_value(Pattern {
                            name: PATTERN.into(),
                            pattern_type: PatternType::ArgRegex {
                                cmd: "echo".into(),
                                regex: "native-allocation-flag".into(),
                            },
                            risk_level: "medium".into(),
                            description: "Synthetic native allocation flag".into(),
                            enabled: "judge".into(),
                            allowed_dirs: None,
                        })
                        .unwrap(),
                    );
                })
                .await;
            let id = add_allocation(&fixture, COMMAND, AllocationVerdict::Allow).await;

            let tools = response_tools(
                &fixture.router,
                wire,
                &format!("native-allow-{wire:?}-{stream}"),
                stream,
            )
            .await;
            assert_eq!(
                tools,
                vec![DeliveredTool {
                    call_id: NATIVE_CALL_ID.into(),
                    name: "bash".into(),
                    arguments: json!({"command":COMMAND}),
                }]
            );
            assert_native_receiver(&fixture, stream);
            assert_allocation_audit(
                &fixture,
                Some(&id),
                Some(AllocationObservationStatus::Applied),
                "Allow",
            );
            let audit = fixture.state.audit_store.events();
            assert_eq!(audit.len(), 1);
            assert_eq!(audit[0].heuristic_result, format!("flag:{PATTERN}"));
            assert_eq!(audit[0].decision_source, "allocation");
            assert_eq!(
                audit[0].allocation_displaced_flag_reason.as_deref(),
                Some(PATTERN)
            );
            assert_eq!(audit[0].tool_args_redacted["command"], COMMAND);
            assert_counts(&fixture, &id, 1, 1, 0, 0, 1).await;
            assert!(fixture.state.error_store.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn native_ollama_saved_allow_cannot_displace_mandatory_block() {
    const COMMAND: &str = "rm -rf /";
    for wire in WIRES {
        for stream in [false, true] {
            let fixture =
                fixture_with_receiver(native_reply(COMMAND, stream), true, true, |_| {}).await;
            let id = add_allocation(&fixture, COMMAND, AllocationVerdict::Allow).await;

            let tools = response_tools(
                &fixture.router,
                wire,
                &format!("native-block-{wire:?}-{stream}"),
                stream,
            )
            .await;
            let audit = fixture.state.audit_store.events();
            assert_eq!(audit.len(), 1);
            let reason = audit[0]
                .heuristic_result
                .strip_prefix("block:")
                .expect("mandatory block");
            assert_disarmed_tool(wire, &tools, NATIVE_CALL_ID, reason);
            assert_native_receiver(&fixture, stream);
            assert_eq!(audit[0].allocation_id, None);
            assert_eq!(audit[0].allocation_observation_status, None);
            assert_ne!(audit[0].decision_source, "allocation");
            assert_eq!(audit[0].final_action, format!("Deny ({reason})"));
            assert_eq!(audit[0].tool_args_redacted["command"], COMMAND);
            assert_counts(&fixture, &id, 0, 0, 0, 0, 0).await;
            assert!(fixture.state.error_store.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn native_ollama_saved_ask_without_approvals_is_safely_disarmed() {
    const COMMAND: &str = "echo native-allocation-ask";
    for wire in WIRES {
        for stream in [false, true] {
            eprintln!("native Ask: client={wire:?} stream={stream}");
            let fixture =
                fixture_with_receiver(native_reply(COMMAND, stream), true, true, |config| {
                    config.approvals.mode = mw_core::config::ApprovalsMode::Off
                })
                .await;
            let id = add_allocation(&fixture, COMMAND, AllocationVerdict::Ask).await;

            let tools = response_tools(
                &fixture.router,
                wire,
                &format!("native-ask-{wire:?}-{stream}"),
                stream,
            )
            .await;
            assert_disarmed_tool(
                wire,
                &tools,
                NATIVE_CALL_ID,
                if stream {
                    crate::streaming::ASK_BLOCK_REASON
                } else {
                    // Buffered evaluation includes the confirmation explanation;
                    // streaming uses the existing shorter notice. Both must
                    // produce an exact inert command, with no original args.
                    "Confirmation required before executing this tool call: the tool call needs confirmation before execution"
                },
            );
            assert_native_receiver(&fixture, stream);
            assert_allocation_audit(
                &fixture,
                Some(&id),
                Some(AllocationObservationStatus::Applied),
                "Ask",
            );
            let audit = fixture.state.audit_store.events();
            assert_eq!(audit.len(), 1);
            assert_eq!(audit[0].decision_source, "allocation");
            assert_eq!(audit[0].tool_args_redacted["command"], COMMAND);
            // Approvals are off, so every native and bridged path refuses the
            // Ask; the audit records the verdict and the enforced block.
            assert_eq!(audit[0].final_action, "Ask");
            assert_eq!(
                audit[0].enforced_outcome,
                Some(mw_core::types::EnforcedOutcome::BlockedApprovalsOff)
            );
            assert_counts(&fixture, &id, 1, 0, 1, 0, 0).await;
            assert!(fixture.state.error_store.lock().unwrap().is_empty());
        }
    }
}
