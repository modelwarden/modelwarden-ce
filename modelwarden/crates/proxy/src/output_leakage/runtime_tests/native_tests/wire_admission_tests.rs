use super::*;

fn source_policy(format: &str, provider: &str, deny: bool) -> mw_core::config::ToolAccessConfig {
    let source = if format == "mcp" {
        format!("mcp:{provider}")
    } else {
        format.into()
    };
    let rule = json!({"tool_name_pattern":"bash", "source_provider_pattern":source, "reason":"new source policy"});
    serde_json::from_value(if deny {
        json!({"deny_rules":[rule]})
    } else {
        json!({"allow_rules":[rule]})
    })
    .unwrap()
}

fn wire_format(source: &str) -> &str {
    match source {
        "anthropic" => "anthropic",
        "openai_responses" => "openai_responses",
        _ => "openai",
    }
}

fn wire_path(source: &str) -> &str {
    match source {
        "anthropic" => "/v1/messages",
        "openai_responses" => "/v1/responses",
        _ => "/v1/chat/completions",
    }
}

async fn replace_saved_source(world: &World, source: &str) {
    let path = world.temp.path().join("config.json");
    let mut config: ModelWardenConfig =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    const OP_TOKEN: &str = "mwop_wire_admission_test_operator_token_0123456789";
    world
        .build
        .state
        .authentication
        .set_operator_token(Some(
            mw_core::credentials::SecretValue::new(OP_TOKEN.to_owned()).unwrap(),
        ))
        .expect("install test operator token");
    let bearer = format!("Bearer {OP_TOKEN}");
    let provider = &mut config.route.get_mut("fixture").unwrap()[0];
    provider.name = "after-source".into();
    provider.model = format!("after-{}", uuid::Uuid::new_v4());
    provider.format = serde_json::from_value(json!(source)).unwrap();
    config.tool_access = source_policy(source, "after-source", true);
    config.output_leakage.token_prefix = "NEXTWIRE".into();
    let admin = Router::new()
        .route(
            "/admin/api/v1/config",
            axum::routing::put(crate::handlers::admin::handle_config_write),
        )
        .with_state(world.build.state.clone());
    let response = admin
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/admin/api/v1/config")
                .header("authorization", &bearer)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&config).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let saved: ModelWardenConfig = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let active = world.build.config.read().await;
    for readback in [&saved, &*active] {
        assert_eq!(readback.route["fixture"][0].name, "after-source");
        assert_eq!(readback.route["fixture"][0].format.as_wire_format(), source);
        assert_eq!(
            readback.route["fixture"][0].model,
            config.route["fixture"][0].model
        );
        assert_eq!(readback.tool_access, config.tool_access);
        assert_eq!(readback.output_leakage.token_prefix, "NEXTWIRE");
    }
}

fn assert_recorded(world: &World, provider: &str, wire: &str, allowed: usize, prefix: &str) {
    let audits = world.build.audit_store.events();
    let group: Vec<_> = audits
        .iter()
        .filter(|e| e.upstream_provider_name == provider)
        .collect();
    let tools: Vec<_> = group.iter().filter(|e| e.tool_name == "bash").collect();
    assert_eq!(group.len(), 3, "{provider}: {audits:?}");
    assert_eq!(tools.len(), 2, "{provider}");
    assert_eq!(
        tools.iter().filter(|e| e.final_action == "Allow").count(),
        allowed,
        "{provider}"
    );
    assert_eq!(
        tools
            .iter()
            .filter(|e| e.final_action.starts_with("Deny"))
            .count(),
        2 - allowed,
        "{provider}"
    );
    if allowed == 0 {
        assert!(
            tools
                .iter()
                .all(|e| e.final_action.contains("new source policy")),
            "{provider}"
        );
    }
    let signal = group
        .iter()
        .find(|e| e.tool_name == "__leakage_detection__")
        .unwrap();
    assert_eq!(
        signal.tool_args_redacted["token_prefix"], prefix,
        "{provider}"
    );
    assert!(
        group
            .iter()
            .all(|e| e.wire_format == wire && e.route_model == "fixture"),
        "{provider}"
    );
    assert!(
        group
            .iter()
            .all(|event| event.trace_id.is_some_and(|id| !id.is_nil())),
        "{provider}"
    );
}

#[test]
fn output_leakage_wire_admission_saved_source_change_preserves_inflight_tool_policy() {
    for (before, after) in [
        ("gemini", "anthropic"),
        ("mcp", "openai_responses"),
        ("anthropic", "ollama"),
        ("openai_responses", "bedrock"),
    ] {
        for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
            check_wire_modes(|stream| async move {
                let world = Arc::new(
                    World::new(before, |config| {
                        config.audit.log_allowed = true;
                        config.dashboard.password = "wire-admission-operator-password".into();
                        let provider = &mut config.route.get_mut("fixture").unwrap()[0];
                        provider.name = "before-source".into();
                        provider.model = format!("before-{}", uuid::Uuid::new_v4());
                        config.tool_access = source_policy(before, "before-source", false);
                    })
                    .await,
                );
                let fork_bomb = [":(){ ", ":|:& };:"].concat();
                let client_world = world.clone();
                let pending = tokio::spawn(async move {
                    client_world
                        .call(
                            ingress,
                            stream,
                            "hold-response unicode-response wire-tool-fixture wire-policy-fixture",
                        )
                        .await
                });
                // A hang guard, not a latency bound: a loaded native Windows runner took over 5 s.
                tokio::time::timeout(Duration::from_secs(30), world.head_entered.acquire())
                    .await
                    .unwrap()
                    .unwrap()
                    .forget();
                let old_marker = token(&world.received.lock().unwrap()[0]).unwrap();
                replace_saved_source(&world, after).await;
                let new_wire = world
                    .call(
                        ingress,
                        stream,
                        "unicode-response wire-tool-fixture wire-policy-fixture",
                    )
                    .await;
                let new_marker = token(&world.received.lock().unwrap()[1]).unwrap();
                let case = format!("{before}->{after} {ingress} stream={stream}");
                assert!(new_marker.starts_with("NEXTWIRE_"), "{case}");
                assert_ne!(old_marker, new_marker, "{case}");
                assert!(
                    !new_wire.contains("echo inert-fixture") && !new_wire.contains(&fork_bomb),
                    "new deny policy: {case}"
                );
                assert!(
                    !pending.is_finished(),
                    "old upstream must still be held: {case}"
                );
                world.head_release.add_permits(1);
                let old_wire = pending.await.unwrap();
                assert!(
                    old_wire.contains("echo inert-fixture"),
                    "old allow policy lost: {case}"
                );
                assert!(
                    !old_wire.contains(&fork_bomb),
                    "old hard block lost: {case}"
                );
                for (wire, marker) in [(&old_wire, &old_marker), (&new_wire, &new_marker)] {
                    assert!(
                        wire_tests::client_text(ingress, stream, wire)
                            .contains(&format!("Before 🛡️ {marker} after\n")),
                        "{case}"
                    );
                }
                assert_eq!(
                    world.paths.lock().unwrap().as_slice(),
                    [wire_path(before), wire_path(after)],
                    "{case}"
                );
                let receipt = world
                    .build
                    .leakage_delivery
                    .shutdown(Duration::from_secs(5))
                    .await;
                assert!(receipt.worker_stopped, "{case}");
                assert_eq!(
                    (receipt.accepted, receipt.finished, receipt.abandoned),
                    (2, 2, 0),
                    "{case}"
                );
                assert_recorded(&world, "before-source", wire_format(before), 1, "MWVERIFY");
                assert_recorded(&world, "after-source", wire_format(after), 0, "NEXTWIRE");
                assert!(world.build.error_store.lock().unwrap().is_empty(), "{case}");
            });
        }
    }
}

#[test]
fn output_leakage_wire_admission_keeps_selected_source_policy_and_one_signal() {
    use mw_core::observability::error_monitoring::ErrorSeverity;
    for (alternate, selected) in [
        ("gemini", "openai_responses"),
        ("anthropic", "mcp"),
        ("openai_responses", "ollama"),
    ] {
        for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
            check_wire_modes(|stream| async move {
                let world = World::new(selected, |config| {
                    config.audit.log_allowed = true;
                    config.tool_access = source_policy(selected, "selected", false);
                    let entries = config.route.get_mut("fixture").unwrap();
                    entries[0].name = "selected".into();
                    entries[0].model = format!("selected-{}", uuid::Uuid::new_v4());
                    entries[0].priority = 1;
                    let mut dormant = entries[0].clone();
                    dormant.name = "unselected-binding".into();
                    dormant.priority = 2;
                    dormant.format = serde_json::from_value(json!(alternate)).unwrap();
                    dormant.endpoint.push_str("/unavailable");
                    entries.push(dormant);
                })
                .await;
                {
                    let config = world.build.config.read().await;
                    let admitted = &config.route["fixture"];
                    assert_eq!(admitted.len(), 1);
                    assert_eq!(admitted[0].name, "selected");
                    assert_eq!(admitted[0].format.as_wire_format(), selected);
                }
                let wire = world
                    .call(ingress, stream, "unicode-response wire-tool-fixture")
                    .await;
                let case = format!("{alternate} excluded by {selected} {ingress} stream={stream}");
                assert!(
                    wire.contains("echo inert-fixture") && !wire.contains("rm -rf /"),
                    "{case}"
                );
                let marker = {
                    let requests = world.received.lock().unwrap();
                    assert_eq!(requests.len(), 1, "{case}");
                    token(&requests[0]).unwrap()
                };
                assert_eq!(
                    world.paths.lock().unwrap().as_slice(),
                    [wire_path(selected)],
                    "{case}"
                );
                assert!(
                    wire_tests::client_text(ingress, stream, &wire)
                        .contains(&format!("Before 🛡️ {marker} after\n")),
                    "{case}"
                );
                let receipt = world
                    .build
                    .leakage_delivery
                    .shutdown(Duration::from_secs(5))
                    .await;
                assert!(receipt.worker_stopped, "{case}");
                assert_eq!(
                    (receipt.accepted, receipt.finished, receipt.abandoned),
                    (1, 1, 0),
                    "{case}"
                );
                assert_eq!(world.build.audit_store.events().len(), 3, "{case}");
                assert_recorded(&world, "selected", wire_format(selected), 1, "MWVERIFY");
                assert!(
                    !serde_json::to_string(&world.build.audit_store.events())
                        .unwrap()
                        .contains(&marker),
                    "{case}"
                );
                assert!(
                    world
                        .build
                        .error_store
                        .lock()
                        .unwrap()
                        .all(0, 100)
                        .iter()
                        .all(|report| report.severity != ErrorSeverity::Error),
                    "the selected source reports no terminal Error: {case}"
                );
            });
        }
    }
}
