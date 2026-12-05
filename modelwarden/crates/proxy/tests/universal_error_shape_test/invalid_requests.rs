use super::*;

const CLIENT_CANARY: &str = "I052_CLIENT_VALIDATION_CANARY";
const IMAGE_URL_CANARY: &str = "ftp://user:i052-image-secret@bad.invalid/image.png";
const IMAGE_SECRET_CANARY: &str = "i052-image-secret";
const IMAGE_SOURCE_CANARY: &str = "I052_SOURCE_TYPE_CANARY";
const IMAGE_MEDIA_CANARY: &str = "data:i052-media-canary;base64,AAAA";
const IMAGE_MEDIA_TYPE_CANARY: &str = "i052-media-canary";
const PATHS: [&str; 3] = ["/v1/chat/completions", "/v1/messages", "/v1/responses"];

async fn spawn_validation_proxy(mut config: ModelWardenConfig) -> String {
    config.audit.enabled = true;
    spawn_proxy(config).await
}

fn body_for(path: &str, stream: bool, model: &str) -> Value {
    let mut body = match path {
        "/v1/chat/completions" => chat_request(model),
        "/v1/messages" => messages_request(model),
        "/v1/responses" => responses_request(model),
        _ => unreachable!("invalid-request matrix contains only mounted client endpoints"),
    };
    body.as_object_mut()
        .expect("request fixture must be an object")
        .insert("stream".into(), json!(stream));
    body
}

fn invalid_model_body(path: &str, stream: bool, non_string: bool) -> Value {
    let mut body = body_for(path, stream, "universal-invalid");
    let object = body
        .as_object_mut()
        .expect("request fixture must be an object");
    object.insert("client_canary".into(), json!(CLIENT_CANARY));
    if non_string {
        object.insert("model".into(), json!({"value": CLIENT_CANARY}));
    } else {
        object.remove("model");
    }
    body
}

fn malformed_image_body(path: &str, stream: bool, model: &str) -> Value {
    let mut body = body_for(path, stream, model);
    let object = body
        .as_object_mut()
        .expect("request fixture must be an object");
    object.insert("client_canary".into(), json!(CLIENT_CANARY));
    match path {
        "/v1/chat/completions" => {
            object.insert(
                "messages".into(),
                json!([{
                    "role": "user",
                    "content": [{
                        "type": "image_url",
                        "image_url": IMAGE_URL_CANARY
                    }]
                }]),
            );
        }
        "/v1/messages" => {
            object.insert(
                "messages".into(),
                json!([{
                    "role": "user",
                    "content": [{
                        "type": "image",
                        "source": {
                            "type": IMAGE_SOURCE_CANARY,
                            "data": CLIENT_CANARY
                        }
                    }]
                }]),
            );
        }
        "/v1/responses" => {
            object.insert(
                "input".into(),
                json!([{
                    "type": "input_image",
                    "image_url": IMAGE_MEDIA_CANARY
                }]),
            );
        }
        _ => unreachable!("invalid-image matrix contains only mounted client endpoints"),
    }
    body
}

fn assert_invalid_request_envelope(
    path: &str,
    probe: &Probe,
    context: &str,
    forbidden_values: &[&str],
    message_predicate: impl FnOnce(&str),
) {
    assert_eq!(
        probe.status,
        StatusCode::BAD_REQUEST,
        "local invalid request must be HTTP 400 via {path} ({context}): {}",
        probe.body
    );
    assert_eq!(
        probe.content_type.as_deref(),
        Some("application/json"),
        "local invalid request must be JSON via {path} ({context}): {}",
        probe.body
    );
    assert!(
        probe.retry_after.is_none(),
        "local invalid request must not advertise Retry-After via {path} ({context})"
    );
    assert!(
        probe.retry_after_ms.is_none(),
        "local invalid request must not advertise retry-after-ms via {path} ({context})"
    );
    for forbidden in forbidden_values {
        assert!(
            !probe.body.contains(forbidden),
            "local invalid request must not reflect `{forbidden}` via {path} ({context}): {}",
            probe.body
        );
    }

    let parsed: Value = serde_json::from_str(&probe.body)
        .unwrap_or_else(|error| panic!("local invalid request must be JSON ({context}): {error}"));
    let message = if path == "/v1/messages" {
        assert_eq!(
            parsed["type"], "error",
            "Anthropic invalid-request envelope via {path} ({context}): {}",
            probe.body
        );
        assert_eq!(parsed["error"]["type"], "invalid_request_error");
        let top = parsed
            .as_object()
            .expect("Anthropic body must be an object");
        assert!(
            top.contains_key("type") && top.contains_key("error") && top.len() == 2,
            "Anthropic invalid-request envelope must contain exactly type/error via {path} ({context}): {}",
            probe.body
        );
        parsed["error"]["message"]
            .as_str()
            .expect("Anthropic invalid-request message must be a string")
    } else {
        assert_eq!(parsed["error"]["type"], "invalid_request_error");
        assert_eq!(parsed["error"]["code"], "invalid_request");
        let top = parsed.as_object().expect("OpenAI body must be an object");
        assert!(
            top.contains_key("error") && top.len() == 1,
            "OpenAI invalid-request envelope must contain exactly error via {path} ({context}): {}",
            probe.body
        );
        parsed["error"]["message"]
            .as_str()
            .expect("OpenAI invalid-request message must be a string")
    };
    for forbidden in forbidden_values {
        assert!(!message.contains(forbidden));
    }
    message_predicate(message);
}

async fn assert_no_invalid_request_diagnostics(proxy_url: &str, context: &str) {
    let groups = error_groups(proxy_url).await;
    assert!(
        groups.is_empty(),
        "purely invalid request must not create ErrorStore diagnostics ({context}): {groups:?}"
    );
    let failovers = failover_records(proxy_url).await;
    assert!(
        failovers.is_empty(),
        "purely invalid request must not create failover records ({context}): {failovers:?}"
    );
    assert_no_request_history(proxy_url, context).await;
}

async fn assert_no_request_history(proxy_url: &str, context: &str) {
    let audit = dashboard_json(proxy_url, "/admin/json_api/audit?limit=50").await;
    assert_eq!(
        audit["events"].as_array().map(Vec::len),
        Some(0),
        "purely invalid request must not create Audit events ({context}): {audit:?}"
    );
    // Removed dashboard-only trace and session-replay routes stay absent in headless mode.
    for removed in [
        "/admin/api/v1/traces?limit=50",
        "/admin/api/v1/session-replay?limit=50",
    ] {
        let response = client()
            .get(format!("{proxy_url}{removed}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "removed route {removed} must return 404 ({context})"
        );
    }
}

#[tokio::test]
async fn missing_and_non_string_model_are_canonical_400_across_clients_and_stream_flags() {
    let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
        status: StatusCode::OK,
        raw_body: None,
    })
    .await;
    let route_name = format!("i052-invalid-model-{}", std::process::id());
    let config = fresh_i052_audit_dir(
        build_config(
            &route_name,
            single_provider_route("invalid-model-provider"),
            &[("invalid-model-provider", upstream.as_str(), "openai")],
        ),
        &route_name,
    );
    let proxy_url = spawn_validation_proxy(config).await;

    for path in PATHS {
        for stream in [false, true] {
            for non_string in [false, true] {
                let body = invalid_model_body(path, stream, non_string);
                let request = FailureRequest { path, body };
                let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;
                let context = format!("{path} stream={stream} non_string={non_string}");
                assert_invalid_request_envelope(
                    path,
                    &probe,
                    &context,
                    &[CLIENT_CANARY],
                    |message| {
                        assert_eq!(message, "Missing or invalid model field", "{context}");
                    },
                );
            }
        }
    }

    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "missing/non-string model requests must fail before any inference POST"
    );
    assert_no_invalid_request_diagnostics(&proxy_url, "missing/non-string model matrix").await;
}

#[tokio::test]
async fn malformed_images_are_canonical_400_across_clients_and_stream_flags() {
    let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
        status: StatusCode::OK,
        raw_body: None,
    })
    .await;
    let route_name = format!("i052-invalid-image-{}", std::process::id());
    let config = fresh_i052_audit_dir(
        build_config(
            &route_name,
            single_provider_route("invalid-image-provider"),
            &[("invalid-image-provider", upstream.as_str(), "openai")],
        ),
        &route_name,
    );
    let proxy_url = spawn_validation_proxy(config).await;

    for path in PATHS {
        for stream in [false, true] {
            let body = malformed_image_body(path, stream, &route_name);
            let request = FailureRequest { path, body };
            let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;
            let context = format!("{path} stream={stream}");
            let forbidden = match path {
                "/v1/chat/completions" => {
                    &[CLIENT_CANARY, IMAGE_URL_CANARY, IMAGE_SECRET_CANARY][..]
                }
                "/v1/messages" => &[CLIENT_CANARY, IMAGE_SOURCE_CANARY][..],
                "/v1/responses" => {
                    &[CLIENT_CANARY, IMAGE_MEDIA_CANARY, IMAGE_MEDIA_TYPE_CANARY][..]
                }
                _ => unreachable!(),
            };
            assert_invalid_request_envelope(path, &probe, &context, forbidden, |message| {
                assert!(
                    message.to_ascii_lowercase().contains("image"),
                    "malformed-image diagnostic must describe the image input ({context}): {message}"
                );
            });
        }
    }

    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "malformed images must be rejected before any inference POST"
    );
    assert_no_invalid_request_diagnostics(&proxy_url, "malformed-image matrix").await;
}

#[tokio::test]
async fn chat_bridge_conversion_failures_are_canonical_400_without_routing() {
    for (target_format, provider_name) in [
        ("anthropic", "anthropic-conversion-provider"),
        ("openai_responses", "responses-conversion-provider"),
    ] {
        let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
            status: StatusCode::OK,
            raw_body: None,
        })
        .await;
        let route_name = format!(
            "i052-invalid-conversion-{}-{}",
            target_format,
            std::process::id()
        );
        let endpoint = upstream.clone();
        let config = fresh_i052_audit_dir(
            build_config(
                &route_name,
                single_provider_route(provider_name),
                &[(provider_name, endpoint.as_str(), target_format)],
            ),
            &route_name,
        );
        let proxy_url = spawn_validation_proxy(config).await;

        for stream in [false, true] {
            let body = json!({
                "model": route_name.as_str(),
                "stream": stream,
                "client_canary": CLIENT_CANARY
            });
            let request = FailureRequest {
                path: "/v1/chat/completions",
                body,
            };
            let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;
            let context = format!("Chat to {target_format} stream={stream}");
            assert_invalid_request_envelope(
                request.path,
                &probe,
                &context,
                &[CLIENT_CANARY],
                |message| {
                    assert!(
                        message.to_ascii_lowercase().contains("missing messages"),
                        "conversion diagnostic must come from the Chat request converter ({context}): {message}"
                    );
                },
            );
        }

        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "Chat to {target_format} conversion failure must not issue an inference POST"
        );
        assert_no_invalid_request_diagnostics(
            &proxy_url,
            &format!("Chat to {target_format} conversion"),
        )
        .await;
    }
}

#[tokio::test]
async fn invalid_base64_images_are_safe_400_across_clients_and_stream_flags() {
    let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
        status: StatusCode::OK,
        raw_body: None,
    })
    .await;
    let route_name = format!("i052-invalid-base64-{}", std::process::id());
    let config = fresh_i052_audit_dir(
        build_config(
            &route_name,
            single_provider_route("invalid-base64-provider"),
            &[("invalid-base64-provider", upstream.as_str(), "openai")],
        ),
        &route_name,
    );
    let proxy_url = spawn_validation_proxy(config).await;
    let image_url = format!("data:image/png;base64,{CLIENT_CANARY}");

    for path in PATHS {
        for stream in [false, true] {
            let mut body = body_for(path, stream, &route_name);
            match path {
                "/v1/chat/completions" => {
                    body["messages"][0]["content"] = json!([{
                        "type": "image_url", "image_url": {"url": image_url}
                    }]);
                }
                "/v1/messages" => {
                    body["messages"][0]["content"] = json!([{
                        "type": "image", "source": {
                            "type": "base64", "media_type": "image/png", "data": CLIENT_CANARY
                        }
                    }]);
                }
                "/v1/responses" => {
                    body["input"] = json!([{
                        "type": "input_image", "image_url": image_url
                    }]);
                }
                _ => unreachable!(),
            }
            let probe =
                Probe::capture(post_failure(&proxy_url, &FailureRequest { path, body }).await)
                    .await;
            let context = format!("invalid base64 {path} stream={stream}");
            assert_invalid_request_envelope(path, &probe, &context, &[CLIENT_CANARY], |message| {
                assert_eq!(message, "Invalid base64 image data");
            });
        }
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_no_invalid_request_diagnostics(&proxy_url, "invalid base64 image matrix").await;
}

#[tokio::test]
async fn native_messages_and_responses_conversion_failures_are_canonical_400_without_dispatch() {
    let native_cases = [
        ("ollama", "/api/chat", "invalid native Ollama request"),
        ("gemini", "/v1beta/models", "invalid native Gemini request"),
    ];

    for (format, endpoint_suffix, expected_message) in native_cases {
        let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
            status: StatusCode::OK,
            raw_body: None,
        })
        .await;
        let route_name = format!("i052-native-invalid-{}-{}", format, std::process::id());
        let endpoint = format!("{}{endpoint_suffix}", upstream);
        let mut config = fresh_i052_audit_dir(
            build_config(
                &route_name,
                single_provider_route("native-invalid-provider"),
                &[("native-invalid-provider", endpoint.as_str(), format)],
            ),
            &route_name,
        );
        // Native codecs are disabled on transparent routes. Exercise their
        // real validation boundary without enabling a judge provider.
        config.enabled = true;
        config.heuristics_only = true;
        let proxy_url = spawn_validation_proxy(config).await;

        for path in ["/v1/messages", "/v1/responses"] {
            let mut body = if path == "/v1/messages" {
                messages_request(&route_name)
            } else {
                responses_request(&route_name)
            };
            body.as_object_mut()
                .expect("native request fixture must be an object")
                .insert("stream".into(), json!("yes"));
            body.as_object_mut()
                .expect("native request fixture must be an object")
                .insert("client_canary".into(), json!(CLIENT_CANARY));
            let request = FailureRequest { path, body };
            let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;
            let context = format!("{format} {path} stream=yes");
            assert_invalid_request_envelope(path, &probe, &context, &[CLIENT_CANARY], |message| {
                assert_eq!(message, expected_message, "{context}");
            });
        }

        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "{format} native conversion errors must not dispatch to the peer"
        );
        assert_no_invalid_request_diagnostics(&proxy_url, &format!("{format} native conversion"))
            .await;
    }
}

#[tokio::test]
async fn zero_image_capable_provider_keeps_legacy_warning_in_canonical_400() {
    let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
        status: StatusCode::OK,
        raw_body: None,
    })
    .await;
    let route_name = format!("i052-zero-image-capable-{}", std::process::id());
    let config = fresh_i052_audit_dir(
        build_config(
            &route_name,
            single_provider_route("text-only-provider"),
            &[("text-only-provider", upstream.as_str(), "openai")],
        ),
        &route_name,
    );
    let proxy_url = spawn_validation_proxy(config).await;

    for path in PATHS {
        for stream in [false, true] {
            let mut body = body_for(path, stream, &route_name);
            let image_url = "https://example.test/i052-zero-capable.png";
            match path {
                "/v1/chat/completions" => {
                    body["messages"][0]["content"] = json!([{
                        "type": "image_url", "image_url": {"url": image_url}
                    }]);
                }
                "/v1/messages" => {
                    body["messages"][0]["content"] = json!([{
                        "type": "image", "source": {"type": "url", "url": image_url}
                    }]);
                }
                "/v1/responses" => {
                    body["input"] = json!([{
                        "type": "input_image", "image_url": image_url
                    }]);
                }
                _ => unreachable!(),
            }
            let request = FailureRequest { path, body };
            let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;
            let context = format!("zero image-capable provider {path} stream={stream}");
            assert_invalid_request_envelope(request.path, &probe, &context, &[], |message| {
                assert!(
                    message.contains(&format!(
                        "No provider for model {route_name} supports image input"
                    )),
                    "legacy image warning phrase must remain in the safe message ({context}): {message}"
                );
            });
        }
    }

    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "zero image-capable providers must not dispatch an inference POST"
    );
    let groups = error_groups(&proxy_url).await;
    assert_eq!(groups.len(), 1, "one Warning group expected: {groups:?}");
    assert_eq!(groups[0]["severity"], "Warning");
    assert_eq!(
        groups[0]["metadata"]["classification"],
        "unsupported_image_input"
    );
    assert_eq!(groups[0]["metadata"]["terminal"], false);
    assert!(
        groups[0]["message"]
            .as_str()
            .is_some_and(|message| message.contains(&route_name))
    );
    let failovers = failover_records(&proxy_url).await;
    assert!(
        failovers.is_empty(),
        "zero image-capable provider must not create failover records: {failovers:?}"
    );
    assert_no_request_history(&proxy_url, "zero image-capable provider").await;
}

#[tokio::test]
#[ignore = "opt-in local fixture for headed request-validation browser acceptance"]
async fn request_validation_browser_fixture() {
    let manifest = std::path::PathBuf::from(
        std::env::var_os("MW_I052_VALIDATION_MANIFEST")
            .expect("explicit fixture manifest path is required"),
    );
    let shutdown = manifest.with_extension("stop");
    assert!(!manifest.exists() && !shutdown.exists());
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
        status: StatusCode::OK,
        raw_body: None,
    })
    .await;
    let route = "validation-browser";
    let mut config = build_config(
        route,
        single_provider_route("validation-peer"),
        &[("validation-peer", upstream.as_str(), "openai_responses")],
    );
    config.audit.log_dir = audit_dir.path().to_string_lossy().into_owned();
    // Keep Logs searches inside the disposable fixture, including component
    // logs; the default folder may contain the developer proxy's retained data.
    config.logging.folder = config.audit.log_dir.clone();
    let proxy_url = spawn_validation_proxy(config).await;
    std::fs::write(
        &manifest,
        serde_json::to_vec(&json!({
            "base_url": proxy_url, "model": route, "shutdown": shutdown
        }))
        .unwrap(),
    )
    .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
    while !shutdown.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "browser fixture timed out"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "validation browser must not dispatch upstream"
    );
    assert_no_operational_errors(&error_groups(&proxy_url).await, "browser validation");
    assert_no_request_history(&proxy_url, "browser validation").await;
}
