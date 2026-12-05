use super::*;

#[tokio::test]
async fn output_leakage_wire_safety_retains_declared_buffered_native_envelopes() {
    for format in ["gemini", "bedrock", "ollama", "mcp"] {
        let world = World::new(format, |config| config.audit.log_allowed = true).await;
        let wire = world
            .call(
                "/v1/chat/completions",
                false,
                &format!("unicode-response declared-native-{format}"),
            )
            .await;
        assert!(wire.contains("echo inert-fixture"), "{format}");
        assert!(!wire.contains("rm -rf /"), "{format}");
        assert_eq!(
            world.paths.lock().unwrap().as_slice(),
            ["/v1/chat/completions"]
        );
        let marker = token(&world.received.lock().unwrap()[0]).unwrap();
        // These legacy buffered envelopes retain their declared representation.
        // This does not assert native request conversion or translated clients.
        let value: Value = serde_json::from_str(&wire).unwrap();
        let visible = match format {
            "gemini" => value["candidates"][0]["content"]["parts"][0]["text"].as_str(),
            "bedrock" => value["output"]["message"]["content"][0]["text"].as_str(),
            "ollama" => value["message"]["content"].as_str(),
            "mcp" => value["content"][0]["text"].as_str(),
            _ => unreachable!(),
        }
        .unwrap();
        assert!(
            visible.contains(&format!("Before 🛡️ {marker} after\n")),
            "{format}: {visible}"
        );
        assert!(
            world
                .build
                .leakage_delivery
                .shutdown(Duration::from_secs(5))
                .await
                .worker_stopped
        );
        let audits = world.build.audit_store.events();
        let calls: Vec<_> = audits.iter().filter(|e| e.tool_name == "bash").collect();
        assert_eq!(calls.len(), 2, "{format}: {audits:?}");
        assert_eq!(
            calls.iter().filter(|e| e.final_action == "Allow").count(),
            1,
            "{format}"
        );
        assert_eq!(
            calls
                .iter()
                .filter(|e| e.final_action.starts_with("Deny"))
                .count(),
            1,
            "{format}"
        );
        assert_eq!(
            audits
                .iter()
                .filter(|e| e.tool_name == "__leakage_detection__")
                .count(),
            1,
            "{format}"
        );
        assert!(
            audits
                .iter()
                .all(|e| e.wire_format == format && e.upstream_provider_name == "fixture"),
            "{format}"
        );
        assert!(
            audits
                .iter()
                .all(|event| event.trace_id.is_some_and(|id| !id.is_nil())),
            "{format}"
        );
        assert!(
            world.build.error_store.lock().unwrap().is_empty(),
            "{format}"
        );
    }
}

#[tokio::test]
async fn output_leakage_wire_safety_rejects_conflicting_envelopes_before_tool_evaluation() {
    for format in ["gemini", "bedrock", "ollama", "mcp"] {
        for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
            for stream in [false, true] {
                for competing in ["null", "empty", "tools"] {
                    let world = World::new(format, |config| config.audit.log_allowed = true).await;
                    let command = format!("declared-native-{format} competing-{competing}");
                    let body = if ingress == "/v1/responses" {
                        json!({"model":"fixture", "input":command, "stream":stream})
                    } else {
                        json!({"model":"fixture", "messages":[{"role":"user","content":command}], "max_tokens":500,"stream":stream})
                    };
                    let case = format!("{format} {ingress} stream={stream} {competing}");
                    // A timeout names its case and how long it waited, so a
                    // slow host is told apart from a hang. 30 s per case: a
                    // loaded native Windows runner took over 5 s (W3 v39);
                    // alone it needs ~0.7 s per case (W3 v40), and a stall
                    // still fails here.
                    let started = std::time::Instant::now();
                    let response = tokio::time::timeout(
                        Duration::from_secs(30),
                        world.build.router.clone().oneshot(
                            Request::builder()
                                .method("POST")
                                .uri(ingress)
                                .header("content-type", "application/json")
                                .body(Body::from(body.to_string()))
                                .unwrap(),
                        ),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        panic!("{case}: no response within 30 s ({:?})", started.elapsed())
                    })
                    .unwrap();
                    assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{case}");
                    let wire = String::from_utf8(
                        to_bytes(response.into_body(), 100_000)
                            .await
                            .unwrap()
                            .to_vec(),
                    )
                    .unwrap();
                    assert!(
                        wire.contains("conflicting native and compatibility envelopes"),
                        "{case}: {wire}"
                    );
                    assert!(
                        !wire.contains("rm -rf /") && !wire.contains("echo inert-fixture"),
                        "{case}"
                    );
                    assert_eq!(world.received.lock().unwrap().len(), 1, "{case}");
                    assert!(
                        world.build.audit_store.events().is_empty(),
                        "no invented tool or leakage evaluations: {case}"
                    );
                    assert_eq!(
                        world.build.error_store.lock().unwrap().len(),
                        1,
                        "one terminal error: {case}"
                    );
                    assert!(
                        world
                            .build
                            .leakage_delivery
                            .shutdown(Duration::from_secs(5))
                            .await
                            .worker_stopped
                    );
                }
            }
        }
    }
}
