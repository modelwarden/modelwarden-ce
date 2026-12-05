//! Independent client decoding and HTTP receiver receipts. A provider label
//! does not prove native transport: assert the path and request shape actually
//! chosen by the production router, and retain native protocol gaps separately.
use super::*;
use std::time::Duration;

fn buffered_text(ingress: &str, value: &Value) -> String {
    match ingress {
        "/v1/chat/completions" => value["choices"][0]["message"]["content"]
            .as_str()
            .unwrap()
            .to_owned(),
        "/v1/messages" => value["content"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|block| block["type"] == "text")
            .map(|block| block["text"].as_str().unwrap())
            .collect(),
        "/v1/responses" => value["output"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["type"] == "message")
            .flat_map(|item| item["content"].as_array().unwrap())
            .filter(|block| block["type"] == "output_text")
            .map(|block| block["text"].as_str().unwrap())
            .collect(),
        _ => panic!("unknown fixture ingress"),
    }
}

/// Deliberately does not use production collapse/parse/observation helpers.
/// Reconstruct every delivered text delta; snapshots are a fallback only when
/// no delta exists. This detects dropped, duplicated, or truncated markers.
pub(super) fn client_text(ingress: &str, stream: bool, wire: &str) -> String {
    if !stream {
        return buffered_text(ingress, &serde_json::from_str(wire).unwrap());
    }
    let mut text = String::new();
    let mut terminal = None;
    for line in wire.lines().filter_map(|line| line.strip_prefix("data:")) {
        if line.trim() == "[DONE]" {
            continue;
        }
        let value: Value = serde_json::from_str(line.trim()).unwrap();
        let chunk = match ingress {
            "/v1/chat/completions" => value["choices"][0]["delta"]["content"].as_str(),
            "/v1/messages" => match value["type"].as_str() {
                Some("content_block_start") if value["content_block"]["type"] == "text" => {
                    value["content_block"]["text"].as_str()
                }
                Some("content_block_delta") if value["delta"]["type"] == "text_delta" => {
                    value["delta"]["text"].as_str()
                }
                _ => None,
            },
            "/v1/responses" => match value["type"].as_str() {
                Some("response.output_text.delta") => value["delta"].as_str(),
                Some("response.completed") => {
                    terminal = Some(buffered_text(ingress, &value["response"]));
                    None
                }
                _ => None,
            },
            _ => panic!("unknown fixture ingress"),
        };
        if let Some(chunk) = chunk {
            text.push_str(chunk);
        }
    }
    if text.is_empty() {
        terminal.unwrap_or_default()
    } else {
        text
    }
}

#[tokio::test]
async fn output_leakage_scans_actual_wire_for_every_configured_provider_label() {
    for source in [
        "openai",
        "anthropic",
        "openai_responses",
        "gemini",
        "bedrock",
        "ollama",
        "mcp",
    ] {
        for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
            for stream in [false, true] {
                let world = World::new(source, |_| {}).await;
                let wire = world.call(ingress, stream, "unicode-response").await;
                let receipt = world
                    .build
                    .leakage_delivery
                    .shutdown(Duration::from_secs(5))
                    .await;
                assert!(
                    receipt.worker_stopped,
                    "{source} {ingress} {stream}: {receipt:?}"
                );
                assert_eq!(receipt.pending() + receipt.abandoned, 0, "{receipt:?}");
                let received = world.received.lock().unwrap();
                let paths = world.paths.lock().unwrap();
                assert_eq!(received.len(), 1);
                let expected_path = match source {
                    "anthropic" => "/v1/messages",
                    "openai_responses" => "/v1/responses",
                    _ => "/v1/chat/completions",
                };
                assert_eq!(paths.as_slice(), [expected_path]);
                if source == "openai_responses" {
                    assert!(received[0]["input"].is_array() || received[0]["input"].is_string());
                } else {
                    assert!(received[0]["messages"].is_array());
                }
                let marker =
                    token(&received[0]).expect("marker must reach actual upstream request");
                assert_eq!(
                    client_text(ingress, stream, &wire),
                    format!("Before 🛡️ {marker} after\n"),
                    "{source} {ingress} {stream}: {wire}"
                );
                let events = world.build.audit_store.events();
                assert_eq!(events.len(), 1, "{source} {ingress} {stream}: {events:?}");
                assert_eq!(events[0].tool_name, "__leakage_detection__");
                assert_eq!(events[0].final_action, "Allow");
                assert_eq!(events[0].upstream_provider_name, "fixture");
                assert_eq!(
                    events[0].wire_format,
                    match source {
                        "anthropic" => "anthropic",
                        "openai_responses" => "openai_responses",
                        _ => "openai",
                    }
                );
                assert!(!serde_json::to_string(&events).unwrap().contains(&marker));
                assert_eq!(world.build.error_store.lock().unwrap().len(), 0);
            }
        }
    }
}

#[tokio::test]
async fn output_leakage_follows_successful_transport_flip_and_keeps_origin_identity() {
    for (source, command, initial_path, final_path, final_format) in [
        (
            "openai",
            "flip-to-messages",
            "/v1/chat/completions",
            "/v1/messages",
            "anthropic",
        ),
        (
            "anthropic",
            "flip-to-chat",
            "/v1/messages",
            "/v1/chat/completions",
            "openai",
        ),
    ] {
        for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
            for stream in [false, true] {
                let upstream_model = format!("wire-flip-{}", uuid::Uuid::new_v4());
                let world = World::new(source, |config| {
                    config.route.get_mut("fixture").unwrap()[0].model = upstream_model.clone();
                })
                .await;
                let wire = world.call(ingress, stream, command).await;
                let endpoint = world.build.config.read().await.route["fixture"][0]
                    .endpoint
                    .clone();
                let receipt = world
                    .build
                    .leakage_delivery
                    .shutdown(Duration::from_secs(5))
                    .await;
                assert!(receipt.worker_stopped, "{receipt:?}");
                let received = world.received.lock().unwrap();
                assert_eq!(
                    world.paths.lock().unwrap().as_slice(),
                    [initial_path, final_path]
                );
                assert_eq!(received.len(), 2);
                let marker = token(&received[0]).unwrap();
                assert_eq!(
                    token(&received[1]).as_deref(),
                    Some(marker.as_str()),
                    "retry must retain the admitted marker"
                );
                assert_eq!(
                    client_text(ingress, stream, &wire),
                    marker,
                    "{source} {ingress} {stream}"
                );
                let events = world.build.audit_store.events();
                let signals = events
                    .iter()
                    .filter(|e| e.tool_name == "__leakage_detection__")
                    .collect::<Vec<_>>();
                assert_eq!(signals.len(), 1, "{source} {ingress} {stream}: {events:?}");
                let event = signals[0];
                assert_eq!(event.wire_format, final_format);
                assert_eq!(event.upstream_provider_name, "fixture");
                assert_eq!(event.upstream_model, upstream_model);
                assert_eq!(event.route_model, "fixture");
                assert_eq!(event.upstream_provider_endpoint, endpoint);
            }
        }
    }
}

async fn save_leakage_config(world: &World, enabled: bool, prefix: &str) {
    let path = world.temp.path().join("config.json");
    let mut config: ModelWardenConfig =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    config.output_leakage.enabled = enabled;
    config.output_leakage.token_prefix = prefix.into();
    let decision = world.watched_config().await.edit(&config).await;
    assert_eq!(decision.apply_state, "applied", "{decision:?}");
    let saved: ModelWardenConfig = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(saved.output_leakage, config.output_leakage);
    assert_eq!(
        world.build.config.read().await.output_leakage,
        config.output_leakage
    );
}

#[tokio::test]
async fn output_leakage_inflight_responses_keep_saved_admission_across_disable_and_prefix_change() {
    for source in ["openai", "anthropic", "openai_responses"] {
        for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
            for stream in [false, true] {
                let world = Arc::new(World::new(source, |_| {}).await);
                let client_world = world.clone();
                let client = tokio::spawn(async move {
                    client_world.call(ingress, stream, "hold-response").await
                });
                // A hang guard, not a latency bound: a loaded native Windows runner took over 5 s.
                tokio::time::timeout(Duration::from_secs(30), world.head_entered.acquire())
                    .await
                    .unwrap()
                    .unwrap()
                    .forget();
                let old_marker = token(&world.received.lock().unwrap()[0]).unwrap();
                save_leakage_config(&world, false, "MWVERIFY").await;
                let disabled_wire = world.call(ingress, stream, "disabled request").await;
                assert_eq!(
                    client_text(ingress, stream, &disabled_wire),
                    "No private marker was sent"
                );
                assert!(token(&world.received.lock().unwrap()[1]).is_none());
                save_leakage_config(&world, true, "NEXTWIRE").await;
                let new_wire = world.call(ingress, stream, "fresh generation").await;
                let new_marker = token(&world.received.lock().unwrap()[2]).unwrap();
                assert!(new_marker.starts_with("NEXTWIRE_"));
                assert_ne!(old_marker, new_marker);
                assert_eq!(client_text(ingress, stream, &new_wire), new_marker);
                assert!(!client.is_finished(), "old upstream must still be held");
                world.head_release.add_permits(1);
                let old_wire = client.await.unwrap();
                assert_eq!(client_text(ingress, stream, &old_wire), old_marker);
                let receipt = world
                    .build
                    .leakage_delivery
                    .shutdown(Duration::from_secs(5))
                    .await;
                assert!(receipt.worker_stopped, "{receipt:?}");
                assert_eq!(
                    (receipt.accepted, receipt.finished, receipt.abandoned),
                    (2, 2, 0)
                );
                let events = world.build.audit_store.events();
                assert_eq!(events.len(), 2, "{source} {ingress} {stream}: {events:?}");
                assert_eq!(events[0].tool_args_redacted["token_prefix"], "NEXTWIRE");
                assert_eq!(events[1].tool_args_redacted["token_prefix"], "MWVERIFY");
                let serialized = serde_json::to_string(&events).unwrap();
                assert!(!serialized.contains(&old_marker) && !serialized.contains(&new_marker));
                assert_eq!(world.build.error_store.lock().unwrap().len(), 0);
            }
        }
    }
}
