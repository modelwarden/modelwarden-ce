use super::*;

#[tokio::test]
async fn output_leakage_native_outcomes_one_report_for_propagated_upstream_failure() {
    let bypass = false;
    {
        for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
            let world = World::new("ollama", |config| {
                config.enabled = !bypass;
                config.route.get_mut("fixture").unwrap()[0]
                    .endpoint
                    .push_str("/api/chat");
                config.audit.log_allowed = true;
            })
            .await;
            let mut source = streaming_response(&world, ingress, "native-late-error tool-fixture")
                .await
                .into_body()
                .into_data_stream();
            let mut received = Vec::new();
            let failed = tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(chunk) = source.next().await {
                    match chunk {
                        Ok(bytes) => received.extend_from_slice(&bytes),
                        Err(_) => return true,
                    }
                }
                false
            })
            .await
            .unwrap();
            assert!(
                failed,
                "the upstream sends an actual error after visible text"
            );
            drop(source);
            let wire = std::str::from_utf8(&received).unwrap();
            assert!(wire.contains("Native"));
            for forbidden in [
                "private-upstream-error",
                "response.completed",
                "message_stop",
                "[DONE]",
            ] {
                assert!(
                    !wire.contains(forbidden),
                    "{ingress} bypass={bypass}: {forbidden}"
                );
            }
            assert_eq!(wire.contains("echo inert-fixture"), bypass);
            assert!(
                world
                    .build
                    .leakage_delivery
                    .shutdown(Duration::from_secs(5))
                    .await
                    .worker_stopped
            );
            let audits = world.build.audit_store.events();
            assert_eq!(audits.len(), if bypass { 0 } else { 3 });
            assert_eq!(
                audits.iter().filter(|e| e.tool_name == "bash").count(),
                if bypass { 0 } else { 2 }
            );
            assert_eq!(
                audits
                    .iter()
                    .filter(|e| e.tool_name == "__leakage_detection__")
                    .count(),
                if bypass { 0 } else { 1 }
            );
            let errors = world.build.error_store.lock().unwrap();
            let reports = errors.all(0, 100);
            assert_eq!(
                reports.len(),
                1,
                "one upstream fault must not become a second encoder fault: {ingress} bypass={bypass} {reports:?}"
            );
            assert!(reports[0].severity.is_error());
            assert_eq!(
                reports[0].metadata.as_ref().unwrap()["classification"],
                "stream_read_error"
            );
            assert!(
                !serde_json::to_string(&reports)
                    .unwrap()
                    .contains("private-upstream-error")
            );
            assert!(
                reports[0].metadata.as_ref().unwrap()["trace_id"]
                    .as_str()
                    .is_some_and(|id| !id.is_empty())
            );
            assert!(
                audits
                    .iter()
                    .all(|event| event.trace_id.is_some_and(|id| !id.is_nil()))
            );
            assert_eq!(world.paths.lock().unwrap().as_slice(), ["/api/chat"]);
        }
    }
}

#[tokio::test]
async fn output_leakage_native_outcomes_stream_policy_drop_is_not_encoder_error() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        let world = World::new("ollama", |config| {
            config.route.get_mut("fixture").unwrap()[0]
                .endpoint
                .push_str("/api/chat");
            config.audit.log_allowed = true;
            config.loop_prevention.max_denials_per_session = 2;
            config.loop_prevention.drop_connection_on_denial_limit = true;
        })
        .await;
        let first = world.call(ingress, true, "tool-fixture").await;
        assert!(first.contains("echo inert-fixture"));
        assert!(!first.contains("rm -rf /"));
        let response = streaming_response(&world, ingress, "tool-fixture").await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "headers precede the policy drop"
        );
        let mut source = response.into_body().into_data_stream();
        let mut received = Vec::new();
        let failed = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(chunk) = source.next().await {
                match chunk {
                    Ok(bytes) => received.extend_from_slice(&bytes),
                    Err(_) => return true,
                }
            }
            false
        })
        .await
        .unwrap();
        assert!(failed, "the configured policy terminates the second stream");
        drop(source);
        let wire = std::str::from_utf8(&received).unwrap();
        for forbidden in [
            "echo inert-fixture",
            "rm -rf /",
            "[DONE]",
            "message_stop",
            "response.completed",
        ] {
            assert!(!wire.contains(forbidden), "{ingress}: {forbidden}");
        }
        assert!(
            world
                .build
                .leakage_delivery
                .shutdown(Duration::from_secs(5))
                .await
                .worker_stopped
        );
        assert!(
            world.build.error_store.lock().unwrap().is_empty(),
            "policy termination must not create an encoder fault"
        );
        let audits = world.build.audit_store.events();
        let tools: Vec<_> = audits.iter().filter(|e| e.tool_name == "bash").collect();
        assert_eq!(tools.len(), 4);
        assert_eq!(
            tools
                .iter()
                .filter(|e| e.final_action.starts_with("Deny"))
                .count(),
            2
        );
        assert_eq!(
            tools.iter().filter(|e| e.final_action == "Allow").count(),
            2
        );
        assert_eq!(
            world.paths.lock().unwrap().as_slice(),
            ["/api/chat", "/api/chat"]
        );
    }
}

#[tokio::test]
async fn output_leakage_native_outcomes_buffered_policy_status_matches_client() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        let world = World::new("ollama", |config| {
            config.route.get_mut("fixture").unwrap()[0]
                .endpoint
                .push_str("/api/chat");
            config.audit.log_allowed = true;
            config.loop_prevention.max_denials_per_session = 2;
            config.loop_prevention.drop_connection_on_denial_limit = true;
        })
        .await;
        let request = if ingress == "/v1/responses" {
            json!({"model":"fixture","input":"tool-fixture","stream":false})
        } else {
            json!({"model":"fixture","messages":[{"role":"user","content":"tool-fixture"}],"max_tokens":500,"stream":false})
        };
        for turn in 1..=3 {
            let response = tokio::time::timeout(
                Duration::from_secs(5),
                world.build.router.clone().oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(ingress)
                        .header("content-type", "application/json")
                        .header("x-session-id", "native-policy-fixture")
                        .body(Body::from(request.to_string()))
                        .unwrap(),
                ),
            )
            .await
            .unwrap()
            .unwrap();
            let status = response.status();
            assert_eq!(
                status,
                if turn == 1 {
                    StatusCode::OK
                } else {
                    StatusCode::FORBIDDEN
                }
            );
            let bytes = tokio::time::timeout(
                Duration::from_secs(5),
                axum::body::to_bytes(response.into_body(), 1024 * 1024),
            )
            .await
            .unwrap()
            .unwrap();
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            if turn > 1 {
                assert_eq!(value["error"]["code"], "session_denial_limit_exceeded");
            }
            assert_eq!(
                world.paths.lock().unwrap().len(),
                turn.min(2),
                "closed session must not reach the peer"
            );
            assert!(
                world.build.error_store.lock().unwrap().is_empty(),
                "policy denial is not an operational fault"
            );
        }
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
        assert_eq!(tools.len(), 4);
        assert_eq!(
            tools
                .iter()
                .filter(|e| e.final_action.starts_with("Deny"))
                .count(),
            2
        );
        assert_eq!(
            tools.iter().filter(|e| e.final_action == "Allow").count(),
            2
        );
        assert!(world.paths.lock().unwrap().iter().all(|p| p == "/api/chat"));
    }
}
