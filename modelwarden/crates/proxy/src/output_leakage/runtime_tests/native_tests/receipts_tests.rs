#[path = "arguments_tests.rs"]
mod arguments_tests;
#[path = "buffered_format_tests.rs"]
mod buffered_format_tests;
#[path = "encoder_tests.rs"]
mod encoder_tests;
#[path = "gemini_tests.rs"]
mod gemini_tests;
#[path = "limit_tests.rs"]
mod limit_tests;
#[path = "outcomes_tests.rs"]
mod outcomes_tests;
#[path = "profiles_tests.rs"]
mod profiles_tests;
#[path = "wire_admission_tests.rs"]
mod wire_admission_tests;
#[path = "wire_safety_tests.rs"]
mod wire_safety_tests;

use super::*;

fn run_router_case<F: std::future::Future>(case: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(case)
}

// The router starts background monitors that live until runtime shutdown.
// Keep them out of the next case, even when running a whole matrix in one test.
fn check_wire_modes<F: std::future::Future<Output = ()>>(check: impl Fn(bool) -> F) {
    for stream in [false, true] {
        run_router_case(check(stream));
    }
}

#[test]
fn dropping_a_router_runtime_releases_approval_and_diagnostic_owners() {
    let (registry, runner, errors, traces) = run_router_case(async {
        let world = World::new("openai", |config| config.audit.log_allowed = true).await;
        let build = &world.build;
        (
            std::sync::Arc::downgrade(&build.approvals_registry),
            std::sync::Arc::downgrade(&build.extension_runner),
            std::sync::Arc::downgrade(&build.error_store),
            std::sync::Arc::downgrade(&build.trace_store),
        )
    });
    assert_eq!(
        (
            registry.strong_count(),
            runner.strong_count(),
            errors.strong_count(),
            traces.strong_count(),
        ),
        (0, 0, 0, 0),
        "remaining owners of the registry, runner, error store and trace store"
    );
}

async fn world() -> World {
    World::new("ollama", |config| {
        config.audit.log_allowed = true;
        config.route.get_mut("fixture").unwrap()[0]
            .endpoint
            .push_str("/api/chat");
    })
    .await
}

#[tokio::test]
async fn output_leakage_native_receipts_wire_and_audit_share_upstream_identity() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for stream in [false, true] {
            let world = world().await;
            let wire = world.call(ingress, stream, "tool-fixture").await;
            let receipt = world
                .build
                .leakage_delivery
                .shutdown(Duration::from_secs(5))
                .await;
            assert!(receipt.worker_stopped);
            let marker = token(&world.received.lock().unwrap()[0])
                .expect("native request carries the detector marker");
            let visible = wire_tests::client_text(ingress, stream, &wire);
            assert_eq!(
                visible.matches(&marker).count(),
                1,
                "{ingress} {stream}: {visible}"
            );
            assert!(wire.contains("echo inert-fixture"));
            let events = world.build.audit_store.events();
            assert_eq!(
                events
                    .iter()
                    .filter(|event| event.tool_name == "bash")
                    .count(),
                2
            );
            assert_eq!(
                events
                    .iter()
                    .filter(|event| event.tool_name == "__leakage_detection__")
                    .count(),
                1
            );
            assert!(events.iter().all(|event| event.wire_format == "ollama"
                && event.upstream_provider_name == "fixture"
                && event.trace_id.is_some_and(|id| !id.is_nil())));
            assert!(!serde_json::to_string(&events).unwrap().contains(&marker));
            assert!(world.build.error_store.lock().unwrap().is_empty());
        }
    }
}

async fn streaming_response(world: &World, ingress: &str, command: &str) -> Response {
    client_response(world, ingress, true, command).await
}

async fn client_response(world: &World, ingress: &str, stream: bool, command: &str) -> Response {
    let response = send_response(world, ingress, stream, command).await;
    assert_eq!(response.status(), StatusCode::OK);
    response
}

async fn send_response(world: &World, ingress: &str, stream: bool, command: &str) -> Response {
    let body = if ingress == "/v1/responses" {
        json!({"model":"fixture","input":command,"stream":stream})
    } else {
        json!({"model":"fixture","messages":[{"role":"user","content":command}],"max_tokens":500,"stream":stream})
    };
    tokio::time::timeout(
        Duration::from_secs(5),
        world.build.router.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ingress)
                .header("content-type", "application/json")
                .header("x-session-id", "leakage-fixture")
                .body(Body::from(body.to_string()))
                .unwrap(),
        ),
    )
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn output_leakage_native_receipts_consumer_stops_at_terminal_without_false_cancellation() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        let world = world().await;
        let mut source = streaming_response(&world, ingress, "tool-fixture")
            .await
            .into_body()
            .into_data_stream();
        let mut wire = String::new();
        // A hang detector, not a latency claim: each audit row is fsync'd before
        // its call is released, so a slow disk stretches the stream (5 s ran out
        // on native Windows W3 v60). 10 s matches the sibling replay test.
        let outcome = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(chunk) = source.next().await {
                wire.push_str(std::str::from_utf8(&chunk.unwrap()).unwrap());
                let terminal = match ingress {
                    "/v1/messages" => "message_stop",
                    "/v1/responses" => "response.completed",
                    _ => "[DONE]",
                };
                if wire.contains(terminal) {
                    return;
                }
            }
            panic!("must receive terminal before EOF");
        })
        .await;
        assert!(
            outcome.is_ok(),
            "{ingress}: no terminal within 10 s; {} bytes read",
            wire.len()
        );
        drop(source);
        let events = world.build.audit_store.events();
        assert_eq!(
            events
                .iter()
                .filter(|event| event.tool_name == "bash")
                .count(),
            2
        );
        assert!(
            events
                .iter()
                .all(|event| event.trace_id.is_some_and(|id| !id.is_nil()))
        );
        assert!(world.build.error_store.lock().unwrap().is_empty());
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

#[tokio::test]
async fn output_leakage_native_receipts_cancel_and_failure_keep_only_observed_bytes() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for fail in [false, true] {
            let world = world().await;
            let command = if fail {
                "native-late-error tool-fixture"
            } else {
                "hold-tail tool-fixture"
            };
            let mut source = streaming_response(&world, ingress, command)
                .await
                .into_body()
                .into_data_stream();
            let mut received = Vec::new();
            let mut saw_error = false;
            tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(chunk) = source.next().await {
                    match chunk {
                        Ok(bytes) => {
                            received.extend(bytes);
                            if !fail {
                                break;
                            }
                        }
                        Err(_) => {
                            saw_error = true;
                            break;
                        }
                    }
                }
            })
            .await
            .unwrap();
            drop(source);
            assert_eq!(saw_error, fail);
            assert!(!received.is_empty());
            let wire = std::str::from_utf8(&received).unwrap();
            assert!(!wire.contains("private-upstream-error"), "{ingress}");
            assert!(
                world
                    .build
                    .audit_store
                    .events()
                    .iter()
                    .all(|event| event.trace_id.is_some_and(|id| !id.is_nil()))
            );
            assert_eq!(!world.build.error_store.lock().unwrap().is_empty(), fail);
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

#[tokio::test]
async fn output_leakage_native_receipts_body_budget_does_not_truncate_client_output() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for stream in [false, true] {
            let world = world().await;
            let response = client_response(
                &world,
                ingress,
                stream,
                "native-large-response tool-fixture",
            )
            .await;
            // Responses emits deltas and terminal snapshots of the same text;
            // allow their framing overhead in this deliberately large client.
            let bytes = tokio::time::timeout(
                Duration::from_secs(30),
                to_bytes(response.into_body(), 4 * 1024 * 1024),
            )
            .await
            .unwrap()
            .unwrap();
            let wire = String::from_utf8(bytes.to_vec()).unwrap();
            let text = wire_tests::client_text(ingress, stream, &wire);
            assert_eq!(
                text.trim_matches('\n'),
                "x".repeat(300 * 1024),
                "{ingress} {stream}"
            );
            let events = world.build.audit_store.events();
            assert_eq!(
                events
                    .iter()
                    .filter(|event| event.tool_name == "bash")
                    .count(),
                2
            );
            assert!(
                events
                    .iter()
                    .all(|event| event.trace_id.is_some_and(|id| !id.is_nil()))
            );
            assert!(world.build.error_store.lock().unwrap().is_empty());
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

#[tokio::test]
async fn output_leakage_native_receipts_dlp_blocks_before_upstream_and_audit_redacts_keys() {
    const MARKER: &str = "INERT_REPLAY_SECRET";
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for stream in [false, true] {
            let world = World::new("ollama", |config| {
                config.route.get_mut("fixture").unwrap()[0]
                    .endpoint
                    .push_str("/api/chat");
                config.audit.log_allowed = true;
                config.dlp.enabled = true;
                config.dlp.actions.secrets = mw_core::config::dlp::DlpAction::Block;
                config.dlp.secret_patterns_extras = vec![MARKER.into()];
                config.redact_keys = vec!["command".into()];
            })
            .await;
            let response = send_response(&world, ingress, stream, MARKER).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
            let wire = std::str::from_utf8(&body).unwrap();
            assert!(wire.contains("ModelWarden DLP blocked the request"));
            assert!(!wire.contains(MARKER));
            assert!(world.received.lock().unwrap().is_empty());
            let refused = world.build.audit_store.events();
            assert_eq!(refused.len(), 1);
            assert_eq!(refused[0].decision_source, "dlp");
            assert_eq!(refused[0].dlp_action.as_deref(), Some("block"));
            assert!(refused[0].final_action.starts_with("Deny"));

            let clean = world.call(ingress, stream, "tool-fixture").await;
            assert!(clean.contains("echo inert-fixture"));
            let marker = {
                let requests = world.received.lock().unwrap();
                assert_eq!(requests.len(), 1);
                assert!(!requests[0].to_string().contains(MARKER));
                token(&requests[0]).expect("clean request carries the detector marker")
            };
            let events = world.build.audit_store.events();
            let calls: Vec<_> = events
                .iter()
                .filter(|event| event.tool_name == "bash")
                .collect();
            assert_eq!(calls.len(), 2);
            assert!(
                calls
                    .iter()
                    .all(|event| event.tool_args_redacted.get("command").is_some())
            );
            let captured = serde_json::to_string(&events).unwrap();
            assert!(!captured.contains(MARKER));
            assert!(!captured.contains(&marker));
            assert!(!captured.contains("echo inert-fixture"));
            assert!(refused[0].trace_id.is_none());
            assert!(
                calls
                    .iter()
                    .all(|event| event.trace_id.is_some_and(|id| !id.is_nil()))
            );
            assert!(world.build.error_store.lock().unwrap().is_empty());
            let receipt = world
                .build
                .leakage_delivery
                .shutdown(Duration::from_secs(5))
                .await;
            assert!(receipt.worker_stopped);
        }
    }
}
