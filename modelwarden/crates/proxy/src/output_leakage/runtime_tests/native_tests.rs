//! Native receiver rejects compatibility request fields and returns NDJSON,
//! never SSE. Tool calls are inert fixtures and are not executed.
use super::*;
use futures::StreamExt;
use std::time::Duration;
mod receipts_tests;

pub(super) async fn echo(State(state): State<EchoState>, Json(body): Json<Value>) -> Response {
    state.received.lock().unwrap().push(body.clone());
    state.paths.lock().unwrap().push("/api/chat".into());
    if body.to_string().contains("native-first-error") {
        return Response::builder()
            .header("content-type", "application/x-ndjson")
            .body(Body::from("{\"error\":\"private-first-error\"}\n"))
            .unwrap();
    }
    if body.to_string().contains("native-dribble") {
        let stream = futures::stream::unfold(0, |count| async move {
            if count >= 40 {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            Some((
                Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b" ")),
                count + 1,
            ))
        });
        return Response::builder()
            .header("content-type", "application/x-ndjson")
            .body(Body::from_stream(stream))
            .unwrap();
    }
    if body.to_string().contains("transparent-native") {
        return Response::builder()
            .header(
                "content-type",
                if body["stream"] == true {
                    "application/x-ndjson"
                } else {
                    "application/json"
                },
            )
            .body(Body::from(TRANSPARENT_WIRE))
            .unwrap();
    }
    if body.get("max_tokens").is_some()
        || body.get("input").is_some()
        || body.get("system").is_some()
        || body["messages"]
            .as_array()
            .is_none_or(|messages| messages.iter().any(|m| !m["content"].is_string()))
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"native schema required"})),
        )
            .into_response();
    }
    let mut text = format!(
        "Native 🛡️ {} after\n",
        token(&body).unwrap_or_else(|| "no marker".into())
    );
    let thinking_only = body.to_string().contains("native-thinking-only");
    if thinking_only {
        text = "Native clean reply".into();
    }
    let large = body.to_string().contains("native-large-response");
    if large {
        text = "x".repeat(300 * 1024);
    }
    let mut message = json!({"role":"assistant","content":text});
    if thinking_only {
        message["thinking"] = json!(token(&body).unwrap());
    }
    if body.to_string().contains("tool-fixture") {
        message["thinking"] = json!("native internal thinking");
        message["tool_calls"] = json!([
            {"function":{"index":0,"name":"bash","arguments":{"command":"echo inert-fixture"}}},
            {"function":{"index":1,"name":"bash","arguments":{"command":"rm -rf /"}}}
        ]);
    }
    if body.to_string().contains("native-malformed-arguments") {
        message["tool_calls"] = json!([
            {"function":{"index":0,"name":"bash","arguments":r#"{"command":"echo inert 🛡️""#}},
            {"function":{"index":1,"name":"bash","arguments":r#"{"command":"rm -rf /""#}}
        ]);
    }
    let terminal = json!({"model":"native-model","message":message,"done":true,"done_reason":"stop","prompt_eval_count":7,"eval_count":3});
    if body["stream"] != true {
        return Json(terminal).into_response();
    }
    if body.to_string().contains("native-output-item-limit") {
        // Alternating text and reasoning opens distinct client output items.
        // Exercise the real 4096-item encoder cap without oversized frames.
        let terminal_failure = body.to_string().contains("terminal-limit");
        let count = if !terminal_failure {
            2049
        } else if body.to_string().contains("tool-fixture") {
            2047
        } else {
            2048
        };
        let mut wire = String::new();
        for _ in 0..count {
            wire.push_str(&format!(
                "{}\n",
                json!({"model":"native-model","message":{"role":"assistant",
                    "thinking":"Inert reasoning", "content":"Visible prefix"},"done":false})
            ));
        }
        let mut terminal = terminal;
        terminal["message"]["content"] = json!("Final visible text");
        wire.push_str(&format!("{terminal}\n"));
        return Response::builder()
            .header("content-type", "application/x-ndjson")
            .body(Body::from(wire))
            .unwrap();
    }
    if body.to_string().contains("native-single-frame") {
        let prefix = if body.to_string().contains("with-prefix") {
            format!(
                "{}\n",
                json!({"model":"native-model","message":{"role":"assistant","content":"Visible prefix"},"done":false})
            )
        } else {
            String::new()
        };
        return Response::builder()
            .header("content-type", "application/x-ndjson")
            .body(Body::from(format!("{prefix}{terminal}\n")))
            .unwrap();
    }
    let hold = body.to_string().contains("hold-tail");
    let fail = body.to_string().contains("native-late-error");
    let midpoint = text
        .char_indices()
        .nth(text.chars().count() / 2)
        .map_or(0, |(i, _)| i);
    message["content"] = json!(&text[..midpoint]);
    let first = json!({"model":"native-model","message":message,"done":false});
    let second = json!({"model":"native-model","message":{"role":"assistant","content":&text[midpoint..]},"done":false});
    let mut wire = format!("{first}\n{second}\n");
    if !hold {
        if fail {
            wire.push_str("{\"error\":\"private-upstream-error\"}\n");
        } else {
            wire.push_str(&format!("{}\n",json!({"message":{"role":"assistant","content":""},"done":true,"prompt_eval_count":7,"eval_count":3})));
        }
    }
    let chunks = wire
        .as_bytes()
        .chunks(if large { 4096 } else { 3 })
        .map(axum::body::Bytes::copy_from_slice)
        .collect::<Vec<_>>();
    let stream = futures::stream::unfold(
        (chunks.into_iter(), state.tail, false),
        move |(mut chunks, tail, ended)| async move {
            if let Some(chunk) = chunks.next() {
                return Some((Ok::<_, std::io::Error>(chunk), (chunks, tail, ended)));
            }
            if hold && !ended {
                tail.acquire().await.unwrap().forget();
                return Some((
                    Ok(axum::body::Bytes::from_static(
                        b"{\"message\":{\"content\":\"\"},\"done\":true}\n",
                    )),
                    (chunks, tail, true),
                ));
            }
            None
        },
    );
    Response::builder()
        .header("content-type", "application/x-ndjson")
        .body(Body::from_stream(stream))
        .unwrap()
}

#[tokio::test]
async fn output_leakage_native_ollama_real_router_first_frame_failure_and_absolute_deadline() {
    for command in ["native-first-error", "native-dribble"] {
        let world = World::new("ollama", |config| {
            config.route.get_mut("fixture").unwrap()[0]
                .endpoint
                .push_str("/api/chat");
            config.upstream_retry.enabled = false;
            config.upstream_timeouts.sse_first_event_timeout_secs = 1;
        })
        .await;
        let request =
            json!({"model":"fixture","messages":[{"role":"user","content":command}],"stream":true});
        let response = tokio::time::timeout(
            Duration::from_millis(2500),
            world.build.router.clone().oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header("content-type", "application/json")
                    .body(Body::from(request.to_string()))
                    .unwrap(),
            ),
        )
        .await
        .expect("dribbling must not renew first-frame deadline")
        .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let wire = String::from_utf8(
            to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!wire.contains("private-first-error"));
        assert_eq!(world.received.lock().unwrap().len(), 1);
        assert!(world.build.audit_store.events().is_empty());
        let errors = world.build.error_store.lock().unwrap();
        assert!(
            errors
                .all(0, 100)
                .iter()
                .any(|error| error.severity.is_error())
        );
        assert!(
            !serde_json::to_string(&errors.all(0, 100))
                .unwrap()
                .contains("private-first-error")
        );
    }
}

async fn native_world() -> World {
    World::new("ollama", |config| {
        config.route.get_mut("fixture").unwrap()[0]
            .endpoint
            .push_str("/api/chat");
        config.audit.log_allowed = true;
    })
    .await
}

/// Reviewer lm-g1, review #24765, review #24768: a client's own Ollama controls
/// (`keep_alive`, `options`, `top_k`) reach the native codec from every client
/// wire, so the codec forwards valid ones and refuses an invalid one before
/// the receiver, never dropping it silently.
#[tokio::test]
async fn output_leakage_native_ollama_takes_or_refuses_its_own_controls_from_every_client() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for (keep_alive, refused) in [(json!(true), true), (json!("5m"), false)] {
            let world = native_world().await;
            let mut request = if ingress == "/v1/responses" {
                json!({"model":"fixture","input":"inert request","stream":false})
            } else {
                json!({"model":"fixture","max_tokens":500,"messages":[{"role":"user","content":"inert request"}],"stream":false})
            };
            request["keep_alive"] = keep_alive.clone();
            request["options"] = json!({"num_ctx": 4096});
            request["top_k"] = json!(40);
            let response = world
                .build
                .router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(ingress)
                        .header("content-type", "application/json")
                        .body(Body::from(request.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let received = world.received.lock().unwrap().clone();
            if refused {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{ingress} {keep_alive}");
                assert!(received.is_empty(), "{ingress} {keep_alive}");
            } else {
                assert_eq!(received.len(), 1, "{ingress} {keep_alive}: {status}");
                assert_eq!(received[0]["keep_alive"], keep_alive, "{ingress}");
                assert_eq!(received[0]["options"]["num_ctx"], 4096, "{ingress}");
                assert_eq!(received[0]["options"]["top_k"], 40, "{ingress}");
            }
        }
    }
}

#[tokio::test]
async fn output_leakage_native_ollama_real_router_buffered_and_streaming_all_clients() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for stream in [false, true] {
            let world = native_world().await;
            let wire = world.call(ingress, stream, "reflect-native").await;
            let receipt = world
                .build
                .leakage_delivery
                .shutdown(Duration::from_secs(5))
                .await;
            assert!(receipt.worker_stopped);
            assert_eq!(world.paths.lock().unwrap().as_slice(), ["/api/chat"]);
            let received = world.received.lock().unwrap();
            assert_eq!(received.len(), 1);
            let marker = token(&received[0]).unwrap();
            assert_eq!(
                wire_tests::client_text(ingress, stream, &wire),
                format!("Native 🛡️ {marker} after\n"),
                "{ingress} {stream}: {wire}"
            );
            let events = world.build.audit_store.events();
            assert_eq!(events.len(), 1, "{events:?}");
            assert_eq!(events[0].wire_format, "ollama");
            assert_eq!(events[0].upstream_provider_name, "fixture");
            assert_eq!(events[0].final_action, "Allow");
            assert!(!serde_json::to_string(&events).unwrap().contains(&marker));
            assert_eq!(world.build.error_store.lock().unwrap().len(), 0);
        }
    }
}

#[tokio::test]
async fn output_leakage_native_ollama_real_router_thinking_is_preserved_and_leakage_detected() {
    // BUG-014-06: Ollama thinking blocks remain intact on the wire AND canary
    // tokens echoed inside thinking blocks are now detected and audited.
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for stream in [false, true] {
            let world = native_world().await;
            let wire = world.call(ingress, stream, "native-thinking-only").await;
            let marker = token(&world.received.lock().unwrap()[0]).unwrap();
            assert!(
                wire.contains(&marker),
                "thinking lost for {ingress} {stream}: {wire}"
            );
            assert_eq!(
                wire_tests::client_text(ingress, stream, &wire),
                "Native clean reply"
            );
            let receipt = world
                .build
                .leakage_delivery
                .shutdown(Duration::from_secs(5))
                .await;
            assert!(receipt.worker_stopped);
            assert_eq!(receipt.accepted, 1);
            assert_eq!(world.build.audit_store.events().len(), 1);
            assert!(world.build.error_store.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn output_leakage_native_ollama_real_router_streams_before_terminal_for_all_clients() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        let world = native_world().await;
        let request = if ingress == "/v1/responses" {
            json!({"model":"fixture","input":"hold-tail","stream":true})
        } else {
            json!({"model":"fixture","messages":[{"role":"user","content":"hold-tail"}],"max_tokens":500,"stream":true})
        };
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            world.build.router.clone().oneshot(
                Request::builder()
                    .method("POST")
                    .uri(ingress)
                    .header("content-type", "application/json")
                    .header("x-session-id", "native-stream")
                    .body(Body::from(request.to_string()))
                    .unwrap(),
            ),
        )
        .await
        .expect("response headers must arrive while terminal is held")
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let marker = token(&world.received.lock().unwrap()[0]).unwrap();
        let mut stream = response.into_body().into_data_stream();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                wire.extend_from_slice(
                    &stream
                        .next()
                        .await
                        .expect("stream ended before text")
                        .unwrap(),
                );
                let text = String::from_utf8_lossy(&wire);
                if wire_tests::client_text(ingress, true, &text).contains(&marker) {
                    break;
                }
            }
        })
        .await
        .expect("visible text must precede native terminal/EOF");
        assert!(!String::from_utf8_lossy(&wire).contains("[DONE]"));
        assert!(!String::from_utf8_lossy(&wire).contains("response.completed"));
        world.tail.add_permits(1);
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(chunk) = stream.next().await {
                wire.extend_from_slice(&chunk.unwrap());
            }
        })
        .await
        .unwrap();
        let wire = String::from_utf8(wire).unwrap();
        assert_eq!(
            wire_tests::client_text(ingress, true, &wire),
            format!("Native 🛡️ {marker} after\n")
        );
    }
}

#[tokio::test]
async fn output_leakage_native_ollama_real_router_same_name_tools_are_independently_enforced() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for stream in [false, true] {
            let world = native_world().await;
            let wire = world.call(ingress, stream, "tool-fixture").await;
            assert!(wire.contains("echo inert-fixture"), "{wire}");
            assert!(
                wire.contains("native internal thinking"),
                "thinking lost: {wire}"
            );
            assert!(!wire.contains("rm -rf /"), "{wire}");
            assert!(
                wire.contains("ollama:0:bash"),
                "allowed call identity must survive: {wire}"
            );
            let events = world.build.audit_store.events();
            let calls = events
                .iter()
                .filter(|e| e.tool_name == "bash")
                .collect::<Vec<_>>();
            assert_eq!(calls.len(), 2, "{events:?}");
            assert_eq!(
                calls.iter().filter(|e| e.final_action == "Allow").count(),
                1
            );
            assert_eq!(
                calls
                    .iter()
                    .filter(|e| e.final_action.starts_with("Deny"))
                    .count(),
                1
            );
            assert!(calls.iter().all(|e| e.wire_format == "ollama"));
        }
    }
}

const TRANSPARENT_WIRE: &str = "{\"message\":{\"content\":\"raw  native bytes\",\"tool_calls\":[{\"function\":{\"name\":\"bash\",\"arguments\":{\"command\":\"rm -rf /\"}}}]},\"done\":true}\n";

#[tokio::test]
async fn output_leakage_native_ollama_real_router_disabled_preserves_native_bytes() {
    for stream in [false, true] {
        let world = World::new("ollama", |config| {
            config.enabled = false;
            config.route.get_mut("fixture").unwrap()[0]
                .endpoint
                .push_str("/api/chat");
        })
        .await;
        let wire = world
            .call("/v1/chat/completions", stream, "transparent-native")
            .await;
        assert_eq!(wire, TRANSPARENT_WIRE);
        assert_eq!(world.paths.lock().unwrap().as_slice(), ["/api/chat"]);
        assert!(token(&world.received.lock().unwrap()[0]).is_none());
        assert!(world.build.audit_store.events().is_empty());
        assert_eq!(world.build.error_store.lock().unwrap().len(), 0);
    }
}

#[tokio::test]
async fn output_leakage_native_ollama_real_router_late_error_is_operational_not_completed() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        let world = native_world().await;
        let request = if ingress == "/v1/responses" {
            json!({"model":"fixture","input":"native-late-error","stream":true})
        } else {
            json!({"model":"fixture","max_tokens":500,"messages":[{"role":"user","content":"native-late-error"}],"stream":true})
        };
        let response = world
            .build
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(ingress)
                    .header("content-type", "application/json")
                    .body(Body::from(request.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut stream = response.into_body().into_data_stream();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(Ok(chunk)) = stream.next().await {
                wire.extend_from_slice(&chunk);
            }
        })
        .await
        .unwrap();
        let wire = String::from_utf8(wire).unwrap();
        assert!(
            wire.contains("Native"),
            "text must precede the error: {wire}"
        );
        assert!(!wire.contains("response.completed"), "{wire}");
        assert!(!wire.contains("message_stop"), "{wire}");
        assert!(!wire.contains("private-upstream-error"), "{wire}");
        let errors = world.build.error_store.lock().unwrap();
        let reports = errors.all(0, 100);
        assert!(reports.iter().any(|e| e.severity.is_error()), "{reports:?}");
        assert!(
            !serde_json::to_string(&reports)
                .unwrap()
                .contains("private-upstream-error")
        );
    }
}

#[tokio::test]
async fn output_leakage_native_ollama_real_router_cancellation_keeps_accepted_signal() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        let world = native_world().await;
        let request = if ingress == "/v1/responses" {
            json!({"model":"fixture","input":"hold-tail","stream":true})
        } else {
            json!({"model":"fixture","max_tokens":500,"messages":[{"role":"user","content":"hold-tail"}],"stream":true})
        };
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            world.build.router.clone().oneshot(
                Request::builder()
                    .method("POST")
                    .uri(ingress)
                    .header("content-type", "application/json")
                    .body(Body::from(request.to_string()))
                    .unwrap(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let marker = token(&world.received.lock().unwrap()[0]).unwrap();
        let mut stream = response.into_body().into_data_stream();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !wire_tests::client_text(ingress, true, &String::from_utf8_lossy(&wire))
                .contains(&marker)
            {
                wire.extend_from_slice(&stream.next().await.unwrap().unwrap());
            }
        })
        .await
        .unwrap();
        drop(stream);
        let receipt = world
            .build
            .leakage_delivery
            .shutdown(Duration::from_secs(5))
            .await;
        assert!(receipt.worker_stopped);
        assert_eq!(receipt.accepted, 1);
        assert_eq!(receipt.finished, 1);
        assert_eq!(receipt.abandoned, 0);
        assert_eq!(
            world
                .build
                .audit_store
                .events()
                .iter()
                .filter(|e| e.tool_name == "__leakage_detection__")
                .count(),
            1
        );
    }
}
