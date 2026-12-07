use super::*;
use std::collections::BTreeMap;

const BENIGN_RAW: &str = r#"{"command":"echo inert 🛡️""#;
const DANGEROUS_RAW: &str = r#"{"command":"rm -rf /""#;

// Independent client reconstruction: tool arguments must survive as their
// original invalid JSON, never as a newly invented empty object. No tool runs.
fn tool_arguments(ingress: &str, stream: bool, wire: &str) -> BTreeMap<String, String> {
    let mut result = BTreeMap::<String, String>::new();
    if !stream {
        let value: Value = serde_json::from_str(wire).unwrap();
        match ingress {
            "/v1/messages" => {
                for block in value["content"].as_array().unwrap() {
                    if block["type"] == "tool_use" {
                        let args = block["input"]
                            .as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| block["input"].to_string());
                        result.insert(block["id"].as_str().unwrap().into(), args);
                    }
                }
            }
            "/v1/responses" => {
                for item in value["output"].as_array().unwrap() {
                    if item["type"] == "function_call" {
                        result.insert(
                            item["call_id"].as_str().unwrap().into(),
                            item["arguments"].as_str().unwrap().into(),
                        );
                    }
                }
            }
            _ => {
                if let Some(calls) = value["choices"][0]["message"]["tool_calls"].as_array() {
                    for call in calls {
                        result.insert(
                            call["id"].as_str().unwrap().into(),
                            call["function"]["arguments"].as_str().unwrap().into(),
                        );
                    }
                }
            }
        }
        return result;
    }
    let mut indices = BTreeMap::<u64, String>::new();
    for line in wire.lines() {
        let Some(data) = line.strip_prefix("data: ") else {
            continue;
        };
        let Ok(event) = serde_json::from_str::<Value>(data) else {
            assert_eq!(data, "[DONE]");
            continue;
        };
        match ingress {
            "/v1/messages" => {
                if event["type"] == "content_block_start"
                    && event["content_block"]["type"] == "tool_use"
                {
                    let id = event["content_block"]["id"].as_str().unwrap().to_owned();
                    indices.insert(event["index"].as_u64().unwrap(), id.clone());
                    result.insert(id, String::new());
                } else if event["type"] == "content_block_delta"
                    && event["delta"]["type"] == "input_json_delta"
                {
                    let id = &indices[&event["index"].as_u64().unwrap()];
                    result
                        .get_mut(id)
                        .unwrap()
                        .push_str(event["delta"]["partial_json"].as_str().unwrap());
                }
            }
            "/v1/responses" => {
                if event["type"] == "response.output_item.done"
                    && event["item"]["type"] == "function_call"
                {
                    result.insert(
                        event["item"]["call_id"].as_str().unwrap().into(),
                        event["item"]["arguments"].as_str().unwrap().into(),
                    );
                }
            }
            _ => {
                if let Some(calls) = event["choices"][0]["delta"]["tool_calls"].as_array() {
                    for call in calls {
                        let index = call["index"].as_u64().unwrap();
                        if let Some(id) = call["id"].as_str() {
                            indices.insert(index, id.into());
                        }
                        if let Some(args) = call["function"]["arguments"].as_str() {
                            result
                                .entry(indices[&index].clone())
                                .or_default()
                                .push_str(args);
                        }
                    }
                }
            }
        }
    }
    result
}

async fn malformed_arguments(mode: &str) {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for stream in [false, true] {
            let bypass = mode == "bypass";
            let world = World::new("ollama", |config| {
                config.enabled = !bypass;
                config.route.get_mut("fixture").unwrap()[0]
                    .endpoint
                    .push_str("/api/chat");
                config.audit.log_allowed = true;
                config.audit_only = mode == "audit_only";
                if mode == "enforce" || mode == "audit_only" {
                    config.heuristics.unjudged_flag_action =
                        mw_core::config::heuristics::UnjudgedFlagAction::Deny;
                }
            })
            .await;
            let wire = world
                .call(ingress, stream, "native-malformed-arguments")
                .await;
            let args = tool_arguments(ingress, stream, &wire);
            if mode == "enforce" || mode == "default" {
                assert!(
                    !args
                        .values()
                        .any(|value| value == BENIGN_RAW || value == DANGEROUS_RAW),
                    "{args:?}"
                );
            } else {
                for (id, raw) in [
                    ("ollama:0:bash", BENIGN_RAW),
                    ("ollama:1:bash", DANGEROUS_RAW),
                ] {
                    assert_eq!(
                        args.get(id).map(String::as_str),
                        Some(raw),
                        "{mode} {ingress} {stream}: {args:?}"
                    );
                }
            }
            let receipt = world
                .build
                .leakage_delivery
                .shutdown(Duration::from_secs(5))
                .await;
            assert!(receipt.worker_stopped);
            assert_eq!(world.paths.lock().unwrap().as_slice(), ["/api/chat"]);
            assert_eq!(token(&world.received.lock().unwrap()[0]).is_some(), !bypass);
            let events = world.build.audit_store.events();
            let calls: Vec<_> = events.iter().filter(|e| e.tool_name == "bash").collect();
            if bypass {
                assert!(events.is_empty());
            } else {
                assert_eq!(calls.len(), 2);
                for raw in [BENIGN_RAW, DANGEROUS_RAW] {
                    let audit = calls
                        .iter()
                        .find(|e| e.tool_args_redacted["_raw_arguments"] == raw)
                        .expect("audit preserves malformed source for inspection");
                    assert!(audit.tool_args_redacted["_parse_error"].is_string());
                    assert_eq!(audit.heuristic_result, "block:malformed_tool_arguments");
                    assert_eq!(audit.wire_format, "ollama");
                    assert!(audit.trace_id.is_some_and(|id| !id.is_nil()));
                    assert_eq!(
                        audit.final_action.starts_with("Deny"),
                        mode == "enforce" || mode == "default"
                    );
                }
                assert_eq!(
                    events
                        .iter()
                        .filter(|e| e.tool_name == "__leakage_detection__")
                        .count(),
                    1
                );
            }
            assert!(
                world.build.error_store.lock().unwrap().is_empty(),
                "inspectable malformed arguments and policy decisions are not operational faults"
            );
        }
    }
}

#[tokio::test]
async fn output_leakage_native_arguments_enforced_remain_inspectable() {
    malformed_arguments("enforce").await;
}

#[tokio::test]
async fn output_leakage_native_arguments_audit_only_preserves_both_calls() {
    malformed_arguments("audit_only").await;
}

#[tokio::test]
async fn output_leakage_native_arguments_default_unjudged_policy_keeps_flag_and_raw() {
    malformed_arguments("default").await;
}
