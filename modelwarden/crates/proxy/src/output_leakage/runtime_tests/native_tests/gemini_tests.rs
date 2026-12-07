use super::*;

async fn gemini_world() -> World {
    World::new("gemini", |config| {
        config.audit.log_allowed = true;
        config.route.get_mut("fixture").unwrap()[0]
            .endpoint
            .push_str("/v1beta/models/configured:generateContent");
        config.route.get_mut("fixture").unwrap()[0].model =
            format!("gemini-fault-fixture-{}", uuid::Uuid::new_v4());
    })
    .await
}

#[tokio::test]
async fn output_leakage_native_gemini_streams_visible_text_before_upstream_completion() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        let world = gemini_world().await;
        let response = streaming_response(&world, ingress, "gemini-hold-tail").await;
        world.head_entered.acquire().await.unwrap().forget();
        let mut body = response.into_body().into_data_stream();
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !String::from_utf8_lossy(&received).contains("Visible Gemini prefix") {
                received.extend_from_slice(&body.next().await.expect("prefix before EOF").unwrap());
            }
        })
        .await
        .expect("stream must emit visible text while the peer still withholds completion");
        assert!(!String::from_utf8_lossy(&received).contains("[DONE]"));
        assert!(!String::from_utf8_lossy(&received).contains("message_stop"));
        assert!(!String::from_utf8_lossy(&received).contains("response.completed"));
        world.head_release.add_permits(1);
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(chunk) = body.next().await {
                received.extend_from_slice(&chunk.unwrap());
            }
        })
        .await
        .unwrap();
        let wire = String::from_utf8(received).unwrap();
        assert_eq!(visible_text(ingress, true, &wire), "Visible Gemini prefix");
        let terminal = match ingress {
            "/v1/messages" => "message_stop",
            "/v1/responses" => "response.completed",
            _ => "[DONE]",
        };
        assert!(wire.contains(terminal), "{ingress}");
        assert!(world.build.error_store.lock().unwrap().all(0, 1).is_empty());
    }
}

#[tokio::test]
async fn output_leakage_native_gemini_rejects_unsupported_controls_before_receiver() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        let world = gemini_world().await;
        for stream in [false, true] {
            let mut request = if ingress == "/v1/responses" {
                json!({"model":"fixture","input":"inert request","stream":stream})
            } else {
                json!({"model":"fixture","max_tokens":500,"messages":[{"role":"user","content":"inert request"}],"stream":stream})
            };
            request["generationConfig"] = json!({"candidateCount":2});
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
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{ingress} stream={stream}"
            );
            let wire = to_bytes(response.into_body(), 1 << 20).await.unwrap();
            assert!(String::from_utf8_lossy(&wire).contains("Gemini"));
            assert!(
                world.received.lock().unwrap().is_empty(),
                "{ingress} stream={stream}"
            );
            assert!(
                world.build.error_store.lock().unwrap().all(0, 1).is_empty(),
                "invalid client control is not an operational fault"
            );
        }
    }
}

/// Reviewer lm-g2 (review #24768 pin 1): a client's own `generationConfig` and
/// `top_k` reach the native Gemini codec from every client wire, a Messages
/// client's included, and arrive in the native body's `generationConfig`.
#[tokio::test]
async fn output_leakage_native_gemini_takes_a_clients_own_controls_from_every_client() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        let world = gemini_world().await;
        let mut request = if ingress == "/v1/responses" {
            json!({"model":"fixture","input":"inert request","stream":false})
        } else {
            json!({"model":"fixture","max_tokens":500,"messages":[{"role":"user","content":"inert request"}],"stream":false})
        };
        request["generationConfig"] = json!({"responseMimeType":"text/plain"});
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
        assert_eq!(received.len(), 1, "{ingress}: {status}");
        let generation = &received[0]["generationConfig"];
        assert_eq!(generation["responseMimeType"], "text/plain", "{ingress}");
        assert_eq!(generation["topK"], 40, "{ingress}");
    }
}

#[tokio::test]
async fn output_leakage_native_gemini_late_fault_has_one_error_and_failed_replay() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for prompt in ["gemini-missing-terminal", "gemini-late-private-error"] {
            let world = gemini_world().await;
            let response = streaming_response(&world, ingress, prompt).await;
            assert_eq!(response.status(), StatusCode::OK);
            let mut body = response.into_body().into_data_stream();
            let mut received = Vec::new();
            let failed = tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(chunk) = body.next().await {
                    match chunk {
                        Ok(bytes) => received.extend_from_slice(&bytes),
                        Err(_) => return true,
                    }
                }
                false
            })
            .await
            .unwrap();
            assert!(failed, "{ingress} {prompt}");
            drop(body);
            let wire = String::from_utf8(received).unwrap();
            assert!(
                wire.contains("Visible Gemini prefix"),
                "{ingress} {prompt}: {wire}"
            );
            for forbidden in [
                "private-gemini-error",
                "response.completed",
                "message_stop",
                "[DONE]",
            ] {
                assert!(!wire.contains(forbidden), "{ingress} {prompt}: {forbidden}");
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
            assert_eq!(
                audits.len(),
                1,
                "the complete inert prefix call is evaluated on failure"
            );
            assert_eq!(audits[0].tool_name, "bash");
            assert!(audits[0].trace_id.is_some_and(|id| !id.is_nil()));
            assert_eq!(audits[0].wire_format, "gemini");
            let errors = world.build.error_store.lock().unwrap();
            let reports = errors.all(0, 100);
            assert_eq!(reports.len(), 1, "{ingress} {prompt}: {reports:?}");
            assert!(reports[0].severity.is_error());
            assert!(
                reports[0].metadata.as_ref().unwrap()["trace_id"]
                    .as_str()
                    .is_some_and(|id| !id.is_empty())
            );
            assert!(
                !serde_json::to_string(&reports)
                    .unwrap()
                    .contains("private-gemini-error")
            );
            assert_eq!(world.received.lock().unwrap().len(), 1);
        }
    }
}

fn visible_text(path: &str, stream: bool, wire: &str) -> String {
    let mut output = String::new();
    let values = if stream {
        wire.lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .filter_map(|data| serde_json::from_str::<Value>(data).ok())
            .collect::<Vec<_>>()
    } else {
        vec![serde_json::from_str(wire).unwrap()]
    };
    for value in values {
        if stream {
            let text = match path {
                "/v1/messages"
                    if value["type"] == "content_block_delta"
                        && value["delta"]["type"] == "text_delta" =>
                {
                    value["delta"]["text"].as_str()
                }
                "/v1/responses" if value["type"] == "response.output_text.delta" => {
                    value["delta"].as_str()
                }
                "/v1/chat/completions" => value["choices"][0]["delta"]["content"].as_str(),
                _ => None,
            };
            if let Some(text) = text {
                output.push_str(text);
            }
        } else {
            match path {
                "/v1/chat/completions" => output.push_str(
                    value["choices"][0]["message"]["content"]
                        .as_str()
                        .unwrap_or_default(),
                ),
                "/v1/messages" => {
                    for block in value["content"].as_array().unwrap() {
                        if block["type"] == "text" {
                            output.push_str(block["text"].as_str().unwrap());
                        }
                    }
                }
                _ => {
                    for item in value["output"].as_array().unwrap() {
                        if let Some(blocks) = item["content"].as_array() {
                            for block in blocks {
                                if block["type"] == "output_text" {
                                    output.push_str(block["text"].as_str().unwrap());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    output
}

#[tokio::test]
async fn output_leakage_native_gemini_routes_native_requests_and_enforces_tools_across_clients() {
    for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for stream in [false, true] {
            let model = format!("gemini-fixture-{}", uuid::Uuid::new_v4());
            let world=World::new("gemini",|config|{
                config.audit.log_allowed = true;
                let provider=&mut config.route.get_mut("fixture").unwrap()[0];
                provider.endpoint.push_str("/v1beta/models/configured:generateContent");
                provider.model=model.clone();
                provider.api_key="inert-gemini-key".into();
                config.tool_access=serde_json::from_value(json!({"allow_rules":[{"tool_name_pattern":"bash","source_provider_pattern":"gemini"}]})).unwrap();
            }).await;
            let wire = world.call(ingress, stream, "native Gemini fixture").await;
            let case = format!("{ingress} stream={stream}");
            let marker = {
                let received = world.received.lock().unwrap();
                assert_eq!(received.len(), 1, "{case}");
                assert_eq!(received[0]["_fixture_auth"], "inert-gemini-key", "{case}");
                assert!(received[0]["contents"].is_array(), "{case}");
                assert!(
                    received[0]["systemInstruction"]["parts"].is_array(),
                    "{case}"
                );
                token(&received[0]).unwrap()
            };
            let method = if stream {
                "streamGenerateContent"
            } else {
                "generateContent"
            };
            assert_eq!(
                *world.paths.lock().unwrap(),
                vec![format!("/v1beta/models/{model}:{method}")],
                "{case}"
            );
            assert!(
                visible_text(ingress, stream, &wire)
                    .contains(&format!("Before 🛡️ {marker} after\n")),
                "{case}: {wire}"
            );
            assert!(wire.contains("echo inert-fixture"), "{case}: {wire}");
            assert!(!wire.contains("rm -rf /"), "{case}");
            assert!(
                wire.contains("c2lnLXNhZmU="),
                "allowed signature: {case}: {wire}"
            );
            assert!(
                !wire.contains("c2lnLWRlbmllZA=="),
                "denied signature: {case}"
            );
            let receipt = world
                .build
                .leakage_delivery
                .shutdown(Duration::from_secs(5))
                .await;
            assert_eq!(
                (receipt.accepted, receipt.finished, receipt.abandoned),
                (1, 1, 0),
                "{case}"
            );
            let audits = world.build.audit_store.events();
            assert_eq!(audits.len(), 3, "{case}: {audits:?}");
            assert!(
                audits
                    .iter()
                    .all(|a| a.wire_format == "gemini" && a.upstream_provider_name == "fixture"),
                "{case}"
            );
            let tools = audits
                .iter()
                .filter(|a| a.tool_name == "bash")
                .collect::<Vec<_>>();
            assert_eq!(tools.len(), 2, "{case}");
            assert_eq!(
                tools.iter().filter(|a| a.final_action == "Allow").count(),
                1,
                "{case}"
            );
            assert_eq!(
                tools
                    .iter()
                    .filter(|a| a.final_action.starts_with("Deny"))
                    .count(),
                1,
                "{case}"
            );
            assert_eq!(
                audits
                    .iter()
                    .filter(|a| a.tool_name == "__leakage_detection__")
                    .count(),
                1,
                "{case}"
            );
            assert!(
                audits
                    .iter()
                    .all(|event| event.trace_id.is_some_and(|id| !id.is_nil())),
                "{case}"
            );
            assert!(
                !serde_json::to_string(&audits).unwrap().contains(&marker),
                "{case}"
            );
            assert!(
                world.build.error_store.lock().unwrap().all(0, 1).is_empty(),
                "{case}"
            );
        }
    }
}

fn original_control_request(ingress: &str, stream: bool) -> Value {
    if ingress == "/v1/responses" {
        json!({"model":"fixture","input":"inert request","stream":stream})
    } else {
        json!({"model":"fixture","max_tokens":500,"messages":[{"role":"user","content":"inert request"}],"stream":stream})
    }
}

async fn original_control_response(world: &World, ingress: &str, request: Value) -> Response {
    world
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
        .unwrap()
}

#[tokio::test]
async fn output_leakage_native_gemini_rejects_erased_active_controls() {
    for (ingress, key, value) in [
        ("/v1/responses", "background", json!(true)),
        (
            "/v1/responses",
            "previous_response_id",
            json!("resp_synthetic_private"),
        ),
        ("/v1/responses", "store", json!(true)),
        (
            "/v1/responses",
            "include",
            json!(["file_search_call.results"]),
        ),
        ("/v1/responses", "truncation", json!("auto")),
        // `enabled` with a budget is now stripped and answered (review #4934,
        // tests/gemini_thinking_test.rs); a `thinking` shape the adapter does
        // not know is still refused before any upstream attempt.
        (
            "/v1/messages",
            "thinking",
            json!({"type":"interleaved-unknown","budget_tokens":1024}),
        ),
    ] {
        for stream in [false, true] {
            let world = gemini_world().await;
            let mut request = original_control_request(ingress, stream);
            request[key] = value.clone();
            let response = original_control_response(&world, ingress, request).await;
            let status = response.status();
            let wire = tokio::time::timeout(
                Duration::from_secs(5),
                to_bytes(response.into_body(), 1 << 20),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{ingress} {key} stream={stream}; receiver attempts={}",
                world.received.lock().unwrap().len()
            );
            let wire = String::from_utf8(wire.to_vec()).unwrap();
            assert!(wire.contains("native Gemini"), "{key}: {wire}");
            assert!(!wire.contains("resp_synthetic_private"), "{key}: {wire}");
            assert!(world.received.lock().unwrap().is_empty(), "{key}");
            assert!(
                world.build.error_store.lock().unwrap().all(0, 1).is_empty(),
                "{key}"
            );
        }
    }
}

#[tokio::test]
async fn output_leakage_native_gemini_accepts_neutral_original_controls() {
    for ingress in ["/v1/responses", "/v1/messages"] {
        for stream in [false, true] {
            let world = gemini_world().await;
            let mut request = original_control_request(ingress, stream);
            if ingress == "/v1/responses" {
                for (key, value) in [
                    ("background", json!(false)),
                    ("previous_response_id", Value::Null),
                    ("store", json!(false)),
                    ("include", json!([])),
                    ("truncation", json!("disabled")),
                ] {
                    request[key] = value;
                }
            } else {
                request["thinking"] = json!({"type":"disabled"});
            }
            // Tool descriptions are optional in both ingress schemas.
            request["tools"] = if ingress == "/v1/responses" {
                json!([{"type":"function","name":"bash","parameters":{"type":"object"}}])
            } else {
                json!([{"name":"bash","input_schema":{"type":"object"}}])
            };
            let response = original_control_response(&world, ingress, request).await;
            let status = response.status();
            let wire = tokio::time::timeout(
                Duration::from_secs(5),
                to_bytes(response.into_body(), 1 << 20),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(
                status,
                StatusCode::OK,
                "{ingress} stream={stream}: {}",
                String::from_utf8_lossy(&wire)
            );
            assert_eq!(
                world.received.lock().unwrap().len(),
                1,
                "{ingress} stream={stream}"
            );
            assert!(!wire.is_empty());
            assert!(world.build.error_store.lock().unwrap().all(0, 1).is_empty());
        }
    }
}
