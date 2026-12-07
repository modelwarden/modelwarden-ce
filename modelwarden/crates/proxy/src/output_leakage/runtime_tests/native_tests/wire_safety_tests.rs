use super::*;

#[tokio::test]
async fn output_leakage_wire_safety_uses_actual_protocol_for_all_provider_labels() {
    for source in [
        "openai",
        "ollama",
        "gemini",
        "bedrock",
        "mcp",
        "anthropic",
        "openai_responses",
    ] {
        for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
            for stream in [false, true] {
                let world = World::new(source, |config| {
                    config.audit.log_allowed = true;
                    let policy_source = if source == "mcp" {
                        "mcp:fixture"
                    } else {
                        source
                    };
                    config.tool_access = serde_json::from_value(json!({"allow_rules":[{
                        "tool_name_pattern":"bash", "source_provider_pattern":policy_source
                    }]}))
                    .unwrap();
                })
                .await;
                let wire = world
                    .call(ingress, stream, "unicode-response wire-tool-fixture")
                    .await;
                let case = format!("{source} {ingress} stream={stream}");
                assert!(
                    wire.contains("echo inert-fixture"),
                    "safe call lost: {case}"
                );
                assert!(
                    !wire.contains("rm -rf /"),
                    "denied arguments reached the client: {case}"
                );
                let expected_path = match source {
                    "anthropic" => "/v1/messages",
                    "openai_responses" => "/v1/responses",
                    _ => "/v1/chat/completions",
                };
                let expected_format = match source {
                    "anthropic" => "anthropic",
                    "openai_responses" => "openai_responses",
                    _ => "openai",
                };
                let marker = {
                    let received = world.received.lock().unwrap();
                    assert_eq!(received.len(), 1, "{case}");
                    if expected_path == "/v1/responses" {
                        assert!(
                            received[0]["input"].is_array() || received[0]["input"].is_string()
                        );
                    } else {
                        assert!(received[0]["messages"].is_array());
                    }
                    token(&received[0]).unwrap()
                };
                assert_eq!(
                    world.paths.lock().unwrap().as_slice(),
                    [expected_path],
                    "{case}"
                );
                let visible = wire_tests::client_text(ingress, stream, &wire);
                assert!(
                    visible.contains(&format!("Before 🛡️ {marker} after\n")),
                    "visible text lost: {case}"
                );
                assert_eq!(
                    visible.matches(&marker).count(),
                    1,
                    "text duplicated: {case}"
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
                let tools: Vec<_> = audits.iter().filter(|e| e.tool_name == "bash").collect();
                assert_eq!(
                    tools.len(),
                    2,
                    "one evaluation per upstream call: {case} {audits:?}"
                );
                assert_eq!(
                    tools.iter().filter(|e| e.final_action == "Allow").count(),
                    1,
                    "{case}"
                );
                assert_eq!(
                    tools
                        .iter()
                        .filter(|e| e.final_action.starts_with("Deny"))
                        .count(),
                    1,
                    "{case}"
                );
                assert_eq!(
                    audits
                        .iter()
                        .filter(|e| e.tool_name == "__leakage_detection__")
                        .count(),
                    1,
                    "{case}"
                );
                assert!(
                    audits.iter().all(|e| e.upstream_provider_name == "fixture"
                        && e.route_model == "fixture"
                        && e.wire_format == expected_format),
                    "{case}"
                );
                assert!(!serde_json::to_string(&audits).unwrap().contains(&marker));
                assert!(
                    audits
                        .iter()
                        .all(|event| event.trace_id.is_some_and(|id| !id.is_nil())),
                    "{case}"
                );
                assert!(world.build.error_store.lock().unwrap().is_empty(), "{case}");
            }
        }
    }
}

#[tokio::test]
async fn output_leakage_wire_safety_after_transport_flip_preserves_policy_source() {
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
                for deny_source in [false, true] {
                    // Transport learning is model-scoped; each case starts cold.
                    let model = format!("wire-safety-flip-{}", uuid::Uuid::new_v4());
                    let world = World::new(source, |config| {
                        config.audit.log_allowed = true;
                        config.route.get_mut("fixture").unwrap()[0].model = model.clone();
                        let rule = json!({"tool_name_pattern":"bash", "source_provider_pattern":source,
                            "reason":"configured source policy"});
                        config.tool_access = serde_json::from_value(if deny_source {
                            json!({"deny_rules":[rule]})
                        } else {
                            json!({"allow_rules":[rule]})
                        }).unwrap();
                    }).await;
                    let wire = world
                        .call(
                            ingress,
                            stream,
                            &format!(
                                "{command} unicode-response wire-tool-fixture wire-policy-fixture"
                            ),
                        )
                        .await;
                    let case =
                        format!("{source} {ingress} stream={stream} deny_source={deny_source}");
                    assert!(
                        !wire.contains(":(){ :|:& };:"),
                        "denied call escaped: {case}"
                    );
                    assert_eq!(
                        wire.contains("echo inert-fixture"),
                        !deny_source,
                        "configured source rule lost: {case}"
                    );
                    assert_eq!(
                        world.paths.lock().unwrap().as_slice(),
                        [initial_path, final_path],
                        "{case}"
                    );
                    let marker = {
                        let requests = world.received.lock().unwrap();
                        assert_eq!(requests.len(), 2, "{case}");
                        let marker = token(&requests[0]).unwrap();
                        assert_eq!(
                            token(&requests[1]).as_deref(),
                            Some(marker.as_str()),
                            "{case}"
                        );
                        marker
                    };
                    assert!(
                        wire_tests::client_text(ingress, stream, &wire)
                            .contains(&format!("Before 🛡️ {marker} after\n")),
                        "{case}"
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
                    let tools: Vec<_> = audits.iter().filter(|e| e.tool_name == "bash").collect();
                    assert_eq!(tools.len(), 2, "{case}: {audits:?}");
                    assert_eq!(
                        tools.iter().filter(|e| e.final_action == "Allow").count(),
                        usize::from(!deny_source),
                        "{case}"
                    );
                    assert_eq!(
                        tools
                            .iter()
                            .filter(|e| e.final_action.starts_with("Deny"))
                            .count(),
                        if deny_source { 2 } else { 1 },
                        "{case}"
                    );
                    if deny_source {
                        assert!(
                            tools
                                .iter()
                                .all(|e| e.final_action.contains("configured source policy")),
                            "{case}"
                        );
                    }
                    assert_eq!(
                        audits
                            .iter()
                            .filter(|e| e.tool_name == "__leakage_detection__")
                            .count(),
                        1,
                        "{case}"
                    );
                    assert!(
                        audits.iter().all(|e| e.wire_format == final_format
                            && e.upstream_provider_name == "fixture"
                            && e.upstream_model == model
                            && e.route_model == "fixture"),
                        "{case}"
                    );
                    assert!(
                        audits
                            .iter()
                            .all(|event| event.trace_id.is_some_and(|id| !id.is_nil())),
                        "{case}"
                    );
                    assert!(world.build.error_store.lock().unwrap().is_empty(), "{case}");
                }
            }
        }
    }
}

#[tokio::test]
async fn output_leakage_wire_safety_identity_matches_actual_native_model_override() {
    for source in ["openai", "ollama"] {
        for (case, configured_model, expected_peer_model) in [
            ("padded", "  configured-model \t", "configured-model"),
            ("empty", "", "fixture"),
            ("whitespace-only", " \t", "fixture"),
        ] {
            let world = World::new(source, |config| {
                config.route.get_mut("fixture").unwrap()[0].model = configured_model.into();
                if source == "ollama" {
                    config.route.get_mut("fixture").unwrap()[0]
                        .endpoint
                        .push_str("/api/chat");
                }
            })
            .await;
            let output = world
                .call("/v1/chat/completions", false, "unicode-response")
                .await;
            let case_name = format!("{source} {case}");
            let received = world.received.lock().unwrap().clone();
            assert_eq!(received.len(), 1, "{case_name}");
            let actual_peer_model = received[0]["model"]
                .as_str()
                .expect("native receiver must receive a model")
                .to_owned();
            assert_eq!(actual_peer_model, expected_peer_model, "{case_name}");
            let marker = token(&received[0]).expect("leakage marker reached native receiver");
            let path = if source == "ollama" {
                "/api/chat"
            } else {
                "/v1/chat/completions"
            };
            assert_eq!(
                world.paths.lock().unwrap().as_slice(),
                [path],
                "{case_name}"
            );
            assert!(
                output.contains(&marker),
                "marker was not reflected: {case_name}"
            );

            let receipt = world
                .build
                .leakage_delivery
                .shutdown(std::time::Duration::from_secs(5))
                .await;
            assert!(receipt.worker_stopped, "{case_name}: {receipt:?}");
            let audits = world.build.audit_store.events();
            let leakage = audits
                .iter()
                .find(|event| event.tool_name == "__leakage_detection__")
                .expect("native leakage audit event");
            assert_eq!(leakage.final_action, "Allow", "{case_name}");
            assert_eq!(leakage.model, actual_peer_model, "{case_name}");
            assert_eq!(leakage.upstream_model, actual_peer_model, "{case_name}");
            assert_eq!(leakage.route_model, "fixture", "{case_name}");
            assert!(
                leakage.trace_id.is_some_and(|id| !id.is_nil()),
                "leakage event must carry a non-nil correlation ID: {case_name}"
            );
            assert!(!serde_json::to_string(&audits).unwrap().contains(&marker));
            assert!(
                world.build.error_store.lock().unwrap().is_empty(),
                "{case_name}"
            );
        }
    }
}
