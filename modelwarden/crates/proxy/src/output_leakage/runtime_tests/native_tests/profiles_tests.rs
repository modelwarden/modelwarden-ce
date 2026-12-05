use super::*;

#[tokio::test]
async fn output_leakage_native_profiles_enabled_preserves_safety_and_usage() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for stream in [false, true] {
            let world = native_world().await;
            let wire = world.call(ingress, stream, "tool-fixture").await;
            let receipt = world
                .build
                .leakage_delivery
                .shutdown(Duration::from_secs(5))
                .await;
            assert!(receipt.worker_stopped);
            assert!(!wire.contains("rm -rf /"));
            assert!(wire.contains("echo inert-fixture"));
            assert!(token(&world.received.lock().unwrap()[0]).is_some());
            assert_eq!(world.paths.lock().unwrap().as_slice(), ["/api/chat"]);
            assert_wire_usage(ingress, stream, &wire);
            let events = world.build.audit_store.events();
            assert_eq!(
                events
                    .iter()
                    .filter(|e| e.tool_name == "__leakage_detection__")
                    .count(),
                1
            );
            assert_eq!(events.iter().filter(|e| e.tool_name == "bash").count(), 2);
            assert!(
                events
                    .iter()
                    .all(|event| event.trace_id.is_some_and(|id| !id.is_nil()))
            );
            assert!(world.build.error_store.lock().unwrap().is_empty());
        }
    }
}

fn assert_wire_usage(ingress: &str, stream: bool, wire: &str) {
    let frames = if stream {
        wire.lines()
            .filter_map(|line| {
                line.strip_prefix("data: ")
                    .or_else(|| line.strip_prefix("data:"))
            })
            .filter(|frame| frame.trim() != "[DONE]")
            .map(|frame| serde_json::from_str::<Value>(frame).unwrap())
            .collect::<Vec<_>>()
    } else {
        vec![serde_json::from_str::<Value>(wire).unwrap()]
    };
    let usage = frames
        .iter()
        .rev()
        .find_map(|frame| {
            frame
                .get("usage")
                .filter(|usage| usage.is_object())
                .or_else(|| {
                    frame
                        .get("response")?
                        .get("usage")
                        .filter(|usage| usage.is_object())
                })
        })
        .expect("native terminal reports the receiver's token usage");
    match ingress {
        "/v1/chat/completions" => {
            assert_eq!(usage["prompt_tokens"], 7);
            assert_eq!(usage["completion_tokens"], 3);
            assert_eq!(usage["total_tokens"], 10);
        }
        _ => {
            assert_eq!(usage["input_tokens"], 7);
            assert_eq!(usage["output_tokens"], 3);
            if ingress == "/v1/responses" {
                assert_eq!(usage["total_tokens"], 10);
            }
        }
    }
}
