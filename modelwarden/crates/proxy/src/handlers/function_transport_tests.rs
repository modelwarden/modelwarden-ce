use crate::protocol_bridge::{self, WireProtocol};
use mw_core::types::{ProviderEntry, ProviderFormat};
use serde_json::{Value, json};

fn binding(model: &str) -> ProviderEntry {
    ProviderEntry {
        name: "catalog-example".into(),
        endpoint: "https://api.openai.com/v1".into(),
        model: model.into(),
        format: ProviderFormat::OpenAI,
        ..Default::default()
    }
}
fn project_for_call(protocol: WireProtocol, body: &Value, entry: ProviderEntry) -> ProviderEntry {
    let mut skipped = crate::failover_log::ExcludedBindings::default();
    let mut providers = super::filter_required_capability_bindings(
        &mw_core::config::ModelWardenConfig::default_valid(),
        "example",
        protocol,
        Some(body),
        &[],
        &mut skipped,
        vec![entry],
    );
    assert!(skipped.capability.is_empty());
    assert_eq!(providers.len(), 1);
    providers.remove(0)
}

fn learned(wire: WireProtocol, body: &Value, mut entry: ProviderEntry) -> ProviderEntry {
    let store = crate::learned_transports::LearnedTransportStore::default();
    let key = super::function_transport::scope(&entry, wire, body).unwrap();
    store.set_tool_wire(key, crate::learned_transports::ToolWire::Responses);
    super::function_transport::apply_learned(std::slice::from_mut(&mut entry), wire, body, &store);
    entry
}

#[test]
fn messages_effort_survives_tool_transport_selection_and_trace() {
    for model in ["unlisted-model", "another-alias"] {
        for (setting, expected) in [
            (None, None),
            (Some("low"), Some("low")),
            (Some("medium"), Some("medium")),
            (Some("high"), Some("high")),
            (Some("xhigh"), Some("xhigh")),
            (Some("max"), Some("max")),
        ] {
            let mut request = json!({"model":"example","messages":[{"role":"user","content":"read"}],
                "tools":[{"name":"read","input_schema":{"type":"object","properties":{}}}]});
            if let Some(level) = setting {
                request["output_config"] = json!({"effort":level});
            }
            let chat = binding(model);
            let responses = learned(WireProtocol::Messages, &request, chat.clone());
            for (provider, field) in [
                (&chat, "/reasoning_effort"),
                (&responses, "/reasoning/effort"),
            ] {
                let prepared = protocol_bridge::prepare_request(
                    WireProtocol::Messages,
                    provider,
                    request.clone(),
                )
                .unwrap();
                assert!(prepared.body.get("output_config").is_none());
                assert_eq!(
                    prepared.body.pointer(field).and_then(Value::as_str),
                    expected
                );
                let trace = crate::forward::reasoning_effort_resolution(provider, Some(&request));
                assert_eq!(trace.as_ref().map(|r| r.requested.as_str()), expected);
            }
        }
    }
}

#[test]
fn picker_effort_fields_collapse_to_one_per_operation() {
    let mut cases = 0;
    for level in ["off", "low", "medium", "high", "xhigh", "max"] {
        for key in ["snake", "camel", "both"] {
            for stream in [false, true] {
                let mut body = json!({"model":"alias","stream":stream,
                    "messages":[{"role":"user","content":"read"}],
                    "tools":[{"type":"function","function":{"name":"read",
                        "parameters":{"type":"object","properties":{"reasoningEffort":{"type":"string"}}}}}]});
                if key != "snake" {
                    body["reasoningEffort"] = json!(level);
                }
                if key != "camel" {
                    body["reasoning_effort"] = json!(level);
                }
                let client = WireProtocol::ChatCompletions;
                let chat = binding("arbitrary-deployment");
                let responses = learned(client, &body, chat.clone());
                for (target, wire_field, other) in [
                    (&chat, "/reasoning_effort", "/reasoning/effort"),
                    (&responses, "/reasoning/effort", "/reasoning_effort"),
                ] {
                    let result =
                        protocol_bridge::prepare_request(client, target, body.clone()).unwrap();
                    assert_eq!(
                        result.body.pointer(wire_field),
                        Some(&json!(level)),
                        "case {cases} {key}"
                    );
                    assert!(
                        result.body.get("reasoningEffort").is_none(),
                        "case {cases} {key}"
                    );
                    assert!(result.body.pointer(other).is_none());
                    let path = if result.bridged {
                        "/tools/0/parameters/properties/reasoningEffort/type"
                    } else {
                        "/tools/0/function/parameters/properties/reasoningEffort/type"
                    };
                    assert_eq!(result.body.pointer(path), Some(&json!("string")));
                    cases += 1;
                }
                let mut transparent = chat;
                transparent.transparent_forward = true;
                let result =
                    protocol_bridge::prepare_request(client, &transparent, body.clone()).unwrap();
                for field in ["reasoningEffort", "reasoning_effort"] {
                    assert_eq!(result.body.get(field), body.get(field));
                }
            }
        }
    }
    assert_eq!(cases, 72);
}

#[test]
fn confirmed_function_api_preserves_each_client_effort() {
    for effort in [
        None,
        Some("low"),
        Some("medium"),
        Some("high"),
        Some("xhigh"),
        Some("max"),
    ] {
        for stream in [false, true] {
            let model = "gpt-6.3-astra";
            let mut body = json!({"model":"example","messages":[{"role":"user","content":"Find a label"}],
                "stream":stream,"tools":[{"type":"function","function":{"name":"find_label","description":"Find label",
                 "parameters":{"type":"object","properties":{"label":{"type":"string","pattern":"^[a-z]+$"}},"required":["label"]}}}]});
            if let Some(level) = effort {
                body["reasoning_effort"] = json!(level);
            }
            let saved = binding(model);
            let dispatch = learned(WireProtocol::ChatCompletions, &body, saved.clone());
            assert_eq!(saved.format, ProviderFormat::OpenAI);
            assert_eq!(dispatch.name, saved.name);
            let prepared =
                protocol_bridge::prepare_request(WireProtocol::ChatCompletions, &dispatch, body)
                    .unwrap();
            assert_eq!(prepared.path, "/v1/responses");
            assert!(prepared.bridged);
            assert_eq!(prepared.body["tools"][0]["name"], "find_label");
            assert_eq!(
                prepared.body["tools"][0]["parameters"]["properties"]["label"]["pattern"],
                "^[a-z]+$"
            );
            assert_eq!(prepared.body["tools"][0]["strict"], false);
            assert_eq!(prepared.body["store"], false);
            assert!(prepared.body.get("reasoning_effort").is_none());
            assert_eq!(
                prepared
                    .body
                    .pointer("/reasoning/effort")
                    .and_then(Value::as_str),
                effort
            );
        }
    }
}

/// Protocol selection is per request, independent of the client brand and route label.
#[test]
fn generated_wire_matrix_keeps_unrelated_bindings_and_preserves_history() {
    let chat = WireProtocol::ChatCompletions;
    let probes = [
        (
            chat,
            json!({"tools":[{"type":"function","function":{"name":"find_label","parameters":{"type":"object"}}}]}),
            true,
        ),
        (
            chat,
            json!({"functions":[{"name":"find_label","parameters":{"type":"object"}}]}),
            true,
        ),
        (
            chat,
            json!({"messages":[{"role":"assistant","tool_calls":[{"id":"call_a","type":"function","function":{"name":"find_label","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_a","content":"blue"}]}),
            true,
        ),
        (
            WireProtocol::Responses,
            json!({"input":[{"type":"function_call_output","call_id":"call_a","output":"blue"}]}),
            true,
        ),
        (
            WireProtocol::Messages,
            json!({"tools":[{"name":"find_label","input_schema":{"type":"object"}}]}),
            true,
        ),
        (
            chat,
            json!({"messages":[{"role":"user","content":"function call"}]}),
            false,
        ),
        (chat, json!({"tools":[],"functions":[]}), false),
        (
            chat,
            json!({"tools":[{"type":"custom","custom":{"name":"custom_tool"}}]}),
            false,
        ),
    ];
    let mut cases = 0;
    for (wire, body, has_tools) in probes {
        for model in [
            "gpt-6.3-astra",
            "gpt-6.4-astra",
            "nova",
            "bigBilly",
            "gpt-5.5",
            "acme/dev:1",
            "next-v2",
            "TEAM",
            "unreleased",
        ] {
            for (endpoint, base) in [
                ("https://api.openai.com/v1", true),
                ("https://gateway.example.test/v1", true),
                ("https://gateway.example.test/custom", true),
                (
                    "https://gateway.example.test/openai/deployments/fast?api-version=2026-03-01",
                    true,
                ),
                ("https://models.example.test/customer/v1", true),
                ("http://gateway.example.test:8080/v1/", true),
                ("https://api.openai.com/v1/chat/completions", false),
                ("https://gateway.example.test/v1?format=chat", false),
                ("https://gateway.example.test/v1/responses", false),
            ] {
                for transparent in [false, true] {
                    let mut entry = binding(model);
                    entry.endpoint = endpoint.into();
                    entry.transparent_forward = transparent;
                    let key = super::function_transport::scope(&entry, wire, &body);
                    assert_eq!(
                        key.is_some(),
                        base && has_tools && !transparent,
                        "{model} {endpoint} {wire:?}"
                    );
                    let store = crate::learned_transports::LearnedTransportStore::default();
                    super::function_transport::apply_learned(
                        std::slice::from_mut(&mut entry),
                        wire,
                        &body,
                        &store,
                    );
                    assert_eq!(entry.format, ProviderFormat::OpenAI);
                    if let Some(key) = key {
                        store.set_tool_wire(key, crate::learned_transports::ToolWire::Responses);
                        super::function_transport::apply_learned(
                            std::slice::from_mut(&mut entry),
                            wire,
                            &body,
                            &store,
                        );
                        assert_eq!(entry.format, ProviderFormat::OpenAIResponses);
                    }
                    assert_eq!(entry.endpoint, endpoint);
                    assert_eq!(entry.model, model);
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 1296);
}

/// A configured Chat endpoint is tried as-is until the provider says otherwise.
/// This test never executes a tool. Both upstream operations are local fixtures.
#[tokio::test]
async fn explicit_rejection_negotiates_once_and_only_for_the_matching_tool_request() {
    use axum::{
        Json, Router,
        http::{HeaderMap, StatusCode},
        routing::post,
    };
    use mw_core::{config::UpstreamTimeoutConfig, observability::error_monitoring::ErrorStore};
    use std::sync::Mutex;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap();
    let (sender, mut requests) = tokio::sync::mpsc::channel::<(&'static str, Value)>(32);
    let chat = sender.clone();
    let router=Router::new().route("/v1/chat/completions",post(move |Json(body):Json<Value>| {
        let tx=chat.clone();
        async move {
            let model=body["model"].as_str().unwrap_or("").to_string();
            tx.send(("chat",body)).await.unwrap();
            if model=="works-on-chat" {
                return (StatusCode::OK, Json(json!({"choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}]})));
            }
            (StatusCode::BAD_REQUEST, Json(json!({"error":{"type":"invalid_request_error","param":"reasoning_effort","code":null,
                "message":"On this model, function tools conflict with the default 'reasoning_effort' in Chat Completions. For reasoning across tool turns, check whether /v1/responses supports your model and settings."}})))
        }
    })).route("/v1/responses",post(move |Json(body):Json<Value>| {
        let tx=sender.clone();
        async move {
            let model=body["model"].clone();
            tx.send(("responses",body)).await.unwrap();
            if model=="reject-both" {
                return (StatusCode::BAD_REQUEST,Json(json!({"error":{"type":"invalid_request_error","message":"Function tools require /v1/chat/completions"}})));
            }
            if model=="misleading-200" {
                return (StatusCode::OK,Json(json!({"error":{"message":"No result"}})));
            }
            (StatusCode::OK,Json(json!({"id":"resp_sample","object":"response","model":model,"status":"completed",
                "output":[{"type":"function_call","id":"fc_test","call_id":"call_next","name":"read_label","arguments":"{}","status":"completed"}]})))
        }
    }));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut baseline = binding("");
    baseline.endpoint = format!("http://{local}/v1");
    let chat = WireProtocol::ChatCompletions;
    let template = json!({"model":"example","messages":[{"role":"user","content":"Read it"},
        {"role":"assistant","content":null,"tool_calls":[{"id":"call_prev","type":"function","function":{"name":"read_label","arguments":"{}"}}]},
        {"role":"tool","tool_call_id":"call_prev","content":"green"}],
        "tools":[{"type":"function","function":{"name":"read_label","parameters":{"type":"object","properties":{"label":{"type":"string","pattern":"^[a-z]+$"}}}}}],
        "tool_choice":{"type":"function","function":{"name":"read_label"}}});
    for (model, explicit, allow_switch, expected) in [
        ("works-on-chat", false, true, "chat"),
        ("nova", false, false, "chat"),
        ("nova", false, true, "learn"),
        ("nova", false, true, "remembered"),
        ("nova", true, true, "learn"),
        ("bigBilly", true, true, "learn"),
        ("gpt-6.4-astra", false, true, "learn"),
        ("gpt-6.3-astra", false, true, "learn"),
        ("reject-both", false, true, "neither"),
        ("misleading-200", false, true, "invalid"),
    ] {
        let mut body = template.clone();
        if explicit {
            body["reasoning_effort"] = json!("high");
        }
        baseline.model = model.into();
        let live = project_for_call(chat, &body, baseline.clone());
        assert_eq!(
            live.format == ProviderFormat::OpenAIResponses,
            expected == "remembered",
            "{model}"
        );
        let mut sends = 0;
        let reply = protocol_bridge::forward_protocol_request(
            &client,
            &Mutex::new(ErrorStore::default()),
            &UpstreamTimeoutConfig::default(),
            &live,
            HeaderMap::from_iter([(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("application/json"),
            )]),
            chat,
            body.clone(),
            allow_switch,
            &mut || sends += 1,
        )
        .await
        .expect("local endpoint");
        assert_eq!(sends, 1, "one provider admission for {model}");
        if expected != "remembered" {
            let (op, first) = requests.try_recv().unwrap();
            assert_eq!(op, "chat");
            assert_eq!(first["model"], model);
        }
        let cached = project_for_call(chat, &body, baseline.clone());
        if expected == "chat" {
            assert_eq!(cached.format, ProviderFormat::OpenAI);
            assert!(requests.try_recv().is_err());
            assert_eq!(reply.response.status, if allow_switch { 200 } else { 400 });
            continue;
        }
        let (op, sent) = requests.try_recv().expect("a single alternate request");
        assert_eq!(op, "responses");
        assert!(requests.try_recv().is_err(), "no third attempt");
        assert_eq!(sent["model"], model);
        assert_eq!(sent["tool_choice"]["name"], "read_label");
        assert_eq!(
            sent["tools"][0]["parameters"]["properties"]["label"]["pattern"],
            "^[a-z]+$"
        );
        assert!(sent.get("messages").is_none());
        let turns = sent["input"].as_array().unwrap();
        for kind in ["function_call", "function_call_output"] {
            assert!(
                turns
                    .iter()
                    .any(|t| t["type"] == kind && t["call_id"] == "call_prev")
            );
        }
        assert_eq!(
            sent.pointer("/reasoning/effort").and_then(Value::as_str),
            explicit.then_some("high")
        );
        if matches!(expected, "neither" | "invalid") {
            assert_eq!(reply.response.status, 400);
            assert_eq!(cached.format, ProviderFormat::OpenAI);
            continue;
        }
        assert_eq!(reply.response.status, 200);
        assert_eq!(cached.format, ProviderFormat::OpenAIResponses);
        assert_eq!(baseline.format, ProviderFormat::OpenAI);
        let mut other = baseline.clone();
        other.account_ref = Some("other-account".into());
        assert_eq!(
            project_for_call(chat, &body, other).format,
            ProviderFormat::OpenAI
        );
        let text = json!({"model":"example","messages":[{"role":"user","content":"hello"}]});
        assert_eq!(
            project_for_call(chat, &text, baseline.clone()).format,
            ProviderFormat::OpenAI
        );
        let crate::forward::ForwardedBody::Bytes(bytes) = reply.response.body else {
            panic!("expected a buffered reply")
        };
        let chat_response = protocol_bridge::convert_response(
            reply.protocol,
            chat,
            serde_json::from_slice(&bytes).unwrap(),
            "example",
        )
        .unwrap();
        assert_eq!(
            chat_response["choices"][0]["message"]["tool_calls"][0]["function"]["name"],
            "read_label"
        );
        assert_eq!(
            chat_response["choices"][0]["message"]["tool_calls"][0]["id"],
            "call_next"
        );
    }
    server.abort();
    let _ = server.await;
}

/// Eligibility is a property of the two operations and the request, never
/// the model spelling. Negative controls protect unrelated error classes.
#[test]
fn effort_rejection_matrix_requires_exact_field_value_and_an_alternative_set() {
    use super::function_transport::effort_correction;
    let chat = WireProtocol::ChatCompletions;
    let responses = WireProtocol::Responses;
    let mut cases = 0;
    for level in ["low", "medium", "high", "xhigh", "max"] {
        let options = ["low", "medium", "high", "xhigh", "max"]
            .into_iter()
            .filter(|v| *v != level)
            .collect::<Vec<_>>()
            .join(", ");
        let message = format!("Unsupported value '{level}'. Supported values are: {options}.");
        let template = json!({"error":{"type":"invalid_request_error","code":"unsupported_value","param":"reasoning_effort","message":message}});
        let for_level = json!({"reasoning_effort":level,"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}]});
        for status in [400, 422, 403, 429, 502, 200] {
            for wire in [chat, responses, WireProtocol::Messages] {
                for edge in [
                    "valid",
                    "field",
                    "secondary_field",
                    "code",
                    "wrong_level",
                    "unsupported_flag",
                    "mentions_accepted",
                    "missing_effort",
                    "no_tools",
                    "not_enum",
                    "wrapped_error",
                    "schema",
                    "untagged",
                ] {
                    let mut request = for_level.clone();
                    let mut error = template.clone();
                    match edge {
                        "field" => error["error"]["param"] = json!("tools[0].function.parameters"),
                        "secondary_field" => error["error"]["parameter"] = json!("messages[1]"),
                        "code" => error["error"]["code"] = json!("context_length_exceeded"),
                        "wrong_level" => {
                            error["error"]["message"] = json!(format!(
                                "Requested value invalid. Supported values are: {options}."
                            ))
                        }
                        "unsupported_flag" => {
                            error["error"]["code"] = json!("unsupported_parameter")
                        }
                        "mentions_accepted" => {
                            error["error"]["message"] = json!(format!(
                                "Unsupported value: {level}. Supported values are: {options}, {level}."
                            ))
                        }
                        "missing_effort" => request["reasoning_effort"] = Value::Null,
                        "no_tools" => request["tools"] = json!([]),
                        "not_enum" => {
                            error["error"]["message"] = json!(format!("Cannot use {level}."))
                        }
                        "wrapped_error" => error["error"]["type"] = json!("permission_error"),
                        "schema" => {
                            error["error"]["message"] = json!(format!("Bad schema. {message}"))
                        }
                        "untagged" => error["error"]["param"] = Value::Null,
                        _ => {}
                    }
                    let actual = effort_correction(
                        status,
                        wire,
                        &request,
                        &serde_json::to_vec(&error).unwrap(),
                    )
                    .map(|r| r.1);
                    let eligible = matches!(status, 400 | 422) && wire == chat && edge == "valid";
                    assert_eq!(
                        actual,
                        eligible.then_some(responses),
                        "{status} {wire:?} {level} {edge}"
                    );
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 1170);
}

/// A provider can validate the requested effort before it validates tools.
/// Retrying without the field used to hit another 400 (default plus tools),
/// poisoning the model-wide profile and losing the original effort.
#[tokio::test]
async fn rejected_effort_with_tools_preserves_the_request_on_the_other_operation() {
    use axum::{
        Json, Router,
        http::{HeaderMap, StatusCode},
        routing::post,
    };
    use mw_core::{config::UpstreamTimeoutConfig, observability::error_monitoring::ErrorStore};
    use std::sync::Mutex;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap();
    let (sender, mut requests) = tokio::sync::mpsc::channel::<(&'static str, Value)>(32);
    let chat = sender.clone();
    let router = Router::new()
        .route("/v1/chat/completions",post(move |Json(body):Json<Value>| {
            let tx=chat.clone();
            async move {
                let effort=body.get("reasoning_effort").and_then(Value::as_str).map(str::to_owned);
                tx.send(("chat",body)).await.unwrap();
                let error=if let Some(value) = effort {
                    json!({"param":"reasoning_effort","type":"invalid_request_error","code":"unsupported_value",
                      "message":format!("Unsupported value: '{value}' is not supported with this model. Supported values are: 'low', 'medium', 'high'.")})
                } else {
                    json!({"param":"reasoning_effort","type":"invalid_request_error","code":null,
                      "message":"Function tools conflict with the default reasoning_effort in Chat Completions. Check whether /v1/responses supports your model and settings."})
                };
                (StatusCode::BAD_REQUEST, Json(json!({"error":error})))
            }
        }))
        .route("/v1/responses",post(move |Json(body):Json<Value>| {
            let tx=sender.clone();
            async move {
                let model=body["model"].clone();
                tx.send(("responses",body)).await.unwrap();
                if model=="neither-operation" {
                    return (StatusCode::BAD_REQUEST, Json(json!({"error":{"type":"invalid_request_error","param":"tools","message":"Function calls require Chat Completions."}})));
                }
                (StatusCode::OK, Json(json!({"id":"resp_result","object":"response","model":model,"status":"completed",
                    "output":[{"type":"function_call","call_id":"call_next","name":"pick","arguments":"{}","status":"completed"}]})))
            }
        }));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let wire = WireProtocol::ChatCompletions;
    for model in ["unseen-test-v17", "neither-operation"] {
        let mut baseline = binding(model);
        baseline.endpoint = format!("http://{local}/v1");
        for effort in ["max", "xhigh"] {
            let body = json!({"model":"example","messages":[{"role":"user","content":"read"},
                {"role":"assistant","content":null,"tool_calls":[{"id":"call_prev","type":"function","function":{"name":"pick","arguments":"{}"}}]},
                {"role":"tool","tool_call_id":"call_prev","content":"green"}],
                "tools":[{"type":"function","function":{"name":"pick","parameters":{"type":"object","properties":{"label":{"type":"string","pattern":"^[a-z]+$"}}}}}],
                "reasoning_effort":effort});
            for warm in [false, true] {
                let known = warm && model != "neither-operation";
                let live = project_for_call(wire, &body, baseline.clone());
                let mut admissions = 0;
                let reply = protocol_bridge::forward_protocol_request(
                    &client,
                    &Mutex::new(ErrorStore::default()),
                    &UpstreamTimeoutConfig::default(),
                    &live,
                    HeaderMap::from_iter([(
                        axum::http::header::CONTENT_TYPE,
                        axum::http::HeaderValue::from_static("application/json"),
                    )]),
                    wire,
                    body.clone(),
                    true,
                    &mut || admissions += 1,
                )
                .await
                .unwrap();
                assert_eq!(admissions, 1);
                if !known {
                    let (operation, first) = requests.try_recv().unwrap();
                    assert_eq!(operation, "chat");
                    assert_eq!(first["reasoning_effort"], effort);
                }
                let (operation, actual) = requests.try_recv().unwrap();
                assert_eq!(operation, "responses", "{model}, {effort}, warm={warm}");
                assert_eq!(actual.pointer("/reasoning/effort"), Some(&json!(effort)));
                assert_eq!(
                    actual["tools"][0]["parameters"]["properties"]["label"]["pattern"],
                    "^[a-z]+$"
                );
                assert!(
                    actual["input"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|part| part["type"] == "function_call_output"
                            && part["call_id"] == "call_prev")
                );
                assert!(requests.try_recv().is_err());
                assert_eq!(
                    reply.response.status,
                    if model == "neither-operation" {
                        400
                    } else {
                        200
                    }
                );
                assert!(reply.thinking_strip_retry.is_none());
            }
        }
    }
    server.abort();
    let _ = server.await;
}

#[test]
fn ambiguous_errors_do_not_start_a_protocol_search() {
    use super::function_transport::correction;
    let chat = WireProtocol::ChatCompletions;
    let resp = WireProtocol::Responses;
    let base = json!({"error":{"type":"invalid_request_error","param":"tools","message":"Function calling is not supported on Chat Completions. Use the Responses API."}});
    let decide = |status, body: &Value| {
        correction(status, chat, chat, &serde_json::to_vec(body).unwrap()).map(|(_, target)| target)
    };
    assert_eq!(decide(400, &base), Some(resp));
    for status in [200, 401, 402, 403, 404, 408, 429, 500, 502, 503] {
        assert_eq!(decide(status, &base), None);
    }
    for (field, bad) in [
        ("param", "tools[0].function.parameters"),
        ("param", "messages[3]"),
        ("type", "authentication_error"),
        ("code", "invalid_function_parameters"),
        ("message", "Invalid function schema. Use the Responses API."),
        ("message", "Unknown parameter reasoning_effort"),
        ("message", "This model does not support tools."),
        (
            "message",
            "Function tools are unsupported on the Responses API. Use Chat Completions.",
        ),
    ] {
        let mut rejected = base.clone();
        rejected["error"][field] = json!(bad);
        assert_eq!(decide(400, &rejected), None, "{field} {bad}");
    }
    for message in [
        "Function tools conflict. Do not use the Responses API.",
        "Function tools require /v1/responses-preview.",
        "Tool calling is unsupported. Never try /v1/responses.",
    ] {
        assert_eq!(
            decide(400, &json!({"error":{"message":message}})),
            None,
            "{message}"
        );
    }
    assert!(correction(400, chat, chat, b"gateway HTML").is_none());
    let reverse = json!({"error":{"message":"Function tools require /v1/chat/completions"}});
    assert_eq!(
        correction(400, resp, chat, &serde_json::to_vec(&reverse).unwrap())
            .unwrap()
            .1,
        chat
    );
    assert!(correction(400, resp, resp, &serde_json::to_vec(&reverse).unwrap()).is_none());
}

#[test]
fn no_alias_or_effort_setting_changes_a_different_providers_protocol() {
    let chat = WireProtocol::ChatCompletions;
    let api = ProviderFormat::OpenAI;
    let mut row = binding("future");
    let tools = json!({"model":"alias","messages":[{"role":"user","content":"label"}],"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"},"strict":true}}]});
    let switched = learned(chat, &tools, row.clone());
    let prepared = protocol_bridge::prepare_request(chat, &switched, tools.clone()).unwrap();
    assert_eq!(prepared.body["tools"][0]["strict"], true);
    let mut strict = tools.clone();
    strict["response_format"] = json!({"type":"json_schema","json_schema":{"name":"test","strict":true,"schema":{"type":"object"}}});
    let preserved = project_for_call(chat, &strict, row.clone());
    assert_eq!(preserved.format, api);
    assert_eq!(
        protocol_bridge::prepare_request(chat, &preserved, strict.clone())
            .unwrap()
            .body["response_format"],
        strict["response_format"]
    );
    assert!(super::function_transport::scope(&row, chat, &strict).is_none());
    row.format = ProviderFormat::Anthropic;
    assert_eq!(
        project_for_call(chat, &tools, row).format,
        ProviderFormat::Anthropic
    );
}

#[test]
fn streamed_responses_keep_function_call_ids_across_the_chat_bridge() {
    let chat = WireProtocol::ChatCompletions;
    let body = json!({"messages":[{"role":"user","content":"test"}],"stream":true,"tools":[{"type":"function","function":{"name":"probe","parameters":{"type":"object"}}}]});
    let dispatch = learned(chat, &body, binding("bigBilly"));
    let prepared = protocol_bridge::prepare_request(chat, &dispatch, body).unwrap();
    let value = json!({"id":"resp_sample","object":"response","model":"gpt-6.3-astra","status":"completed",
        "output":[{"type":"function_call","id":"fc_test","call_id":"call_next","name":"probe","arguments":"{}","status":"completed"}]});
    let wire = prepared.protocol;
    assert_eq!(wire, WireProtocol::Responses);
    let streamed = protocol_bridge::encode_stream(wire, &value).unwrap();
    let decoded = protocol_bridge::collapse_stream(wire, &streamed).unwrap();
    let reply = protocol_bridge::convert_response(
        wire,
        chat,
        serde_json::from_slice(&decoded).unwrap(),
        "alias",
    )
    .unwrap();
    let chat_stream = protocol_bridge::encode_stream(chat, &reply).unwrap();
    let client = protocol_bridge::collapse_stream(chat, &chat_stream).unwrap();
    let finished: Value = serde_json::from_slice(&client).unwrap();
    assert_eq!(
        finished.pointer("/choices/0/message/tool_calls/0/id"),
        Some(&json!("call_next"))
    );
    assert_eq!(
        finished.pointer("/choices/0/message/tool_calls/0/function/name"),
        Some(&json!("probe"))
    );
    assert_eq!(
        finished.pointer("/choices/0/message/tool_calls/0/function/arguments"),
        Some(&json!("{}"))
    );
}

/// A compatible API can accept Responses only, or Chat only. Discover the
/// supported operation from an explicit rejection with no model-name hints.
/// Real SSE framing is read by the same forwarding path as a client request.
#[tokio::test]
async fn negotiated_stream_retains_tools_and_learns_in_both_directions() {
    use axum::{
        Json, Router,
        http::{HeaderMap, StatusCode, header},
        response::IntoResponse,
        routing::post,
    };
    use mw_core::{config::UpstreamTimeoutConfig, observability::error_monitoring::ErrorStore};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    let text = WireProtocol::ChatCompletions;
    let responses = WireProtocol::Responses;
    let value = json!({"id":"resp_case","object":"response","status":"completed","model":"new-name",
        "output":[{"type":"function_call","name":"read_label","arguments":"{}","id":"fc_test","call_id":"call_next","status":"completed"}]});
    let chat_value =
        protocol_bridge::convert_response(responses, text, value.clone(), "new-name").unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let mut router = Router::new();
    for (wire, body) in [(text, chat_value), (responses, value)] {
        let hits = Arc::clone(&hits);
        router=router.route(wire.path(),post(move |Json(input):Json<Value>|{
            let hits=Arc::clone(&hits);
            let result=body.clone();
            async move {
                hits.fetch_add(1,Ordering::SeqCst);
                assert_eq!(input["stream"],true);
                assert!(input["tools"].is_array());
                let model=input["model"].as_str().unwrap();
                if (wire==responses) != (model=="new-name") {
                    let msg=if wire==text {"Function calling is not supported on Chat Completions. Use the Responses API."}
                        else {"Function tools are unsupported on this endpoint. Use /v1/chat/completions instead."};
                    return (StatusCode::BAD_REQUEST,Json(json!({"error":{"type":"invalid_request_error","message":msg}}))).into_response();
                }
                ([(header::CONTENT_TYPE,"text/event-stream")],protocol_bridge::encode_stream(wire,&result).unwrap()).into_response()
            }
        }));
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for (model, configured, works) in [
        ("new-name", text, responses),
        ("existing-deployment", responses, text),
    ] {
        let mut candidate = binding(model);
        candidate.endpoint = url.clone();
        candidate.format = configured.provider_format();
        let body = json!({"model":"shared-route","messages":[{"role":"user","content":"check"}],"stream":true,"tools":[{"type":"function","function":{"name":"read_label","parameters":{"type":"object","properties":{}}}}]});
        for first in [true, false] {
            let count = hits.load(Ordering::SeqCst);
            let projected = project_for_call(text, &body, candidate.clone());
            assert_eq!(
                projected.format,
                if first { configured } else { works }.provider_format()
            );
            let mut answer = protocol_bridge::forward_protocol_request(
                &client,
                &Mutex::new(ErrorStore::default()),
                &UpstreamTimeoutConfig::default(),
                &projected,
                HeaderMap::from_iter([(
                    header::CONTENT_TYPE,
                    axum::http::HeaderValue::from_static("application/json"),
                )]),
                text,
                body.clone(),
                true,
                &mut || {},
            )
            .await
            .unwrap();
            assert_eq!(answer.response.status, 200);
            assert_eq!(answer.protocol, works);
            let mut bytes = answer.response.prefix_bytes.take().unwrap_or_default();
            if let crate::forward::ForwardedBody::Stream(stream) = answer.response.body {
                bytes.extend_from_slice(&stream.bytes().await.unwrap());
            } else {
                panic!("expected a streamed reply");
            }
            let merged = protocol_bridge::collapse_stream(works, &bytes).unwrap();
            let reply = protocol_bridge::convert_response(
                works,
                text,
                serde_json::from_slice(&merged).unwrap(),
                "shared-route",
            )
            .unwrap();
            assert_eq!(
                reply.pointer("/choices/0/message/tool_calls/0/id"),
                Some(&json!("call_next"))
            );
            assert_eq!(
                hits.load(Ordering::SeqCst) - count,
                if first { 2 } else { 1 }
            );
            assert_eq!(candidate.format, configured.provider_format());
        }
    }
    server.abort();
    let _ = server.await;
}
