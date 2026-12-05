//! Strict structured-output routing (fail-closed).
//!
//! A request that sets `text.format.strict: true` (Responses) or
//! `response_format.json_schema.strict: true` (Chat Completions) demands a
//! guarantee. Only a native Responses pass-through binding or a Chat-wire
//! OpenAI-format binding on `api.openai.com` can provide one; every other
//! binding gets a skip row and is never attempted, and a route with no
//! eligible binding is refused with a 400 before any upstream call.
//!
//! The binding that could not reach OpenAI's own host is pinned at unit level
//! (`request_analysis::strict_support_is_pass_through_enforced_or_unknown_by_
//! construction`), because an `api.openai.com`-hosted binding cannot reach a
//! loopback fake upstream offline. Everything else here runs the mounted
//! router against owned loopback providers whose hit counts are asserted.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use mw_core::config::ModelWardenConfig;
use mw_proxy::server::build_router;
use serde_json::{Value, json};
use tokio::sync::RwLock;

const ROUTE: &str = "strict-route";
const API_KEY: &str = "mw-secret";

struct PrivateTestStorage(PathBuf);

impl Drop for PrivateTestStorage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn storage_root_path(prefix: &str) -> String {
    std::env::temp_dir()
        .join(format!("{prefix}-{}", uuid::Uuid::new_v4()))
        .to_string_lossy()
        .into_owned()
}

fn prepare_private_test_storage(path: &str, prefix: &str) -> Option<PrivateTestStorage> {
    let configured_path = Path::new(path);
    let temp_dir = std::env::temp_dir();
    let root = configured_path.ancestors().find(|candidate| {
        candidate.parent() == Some(temp_dir.as_path())
            && candidate
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(prefix))
    })?;
    mw_core::sensitive_file::create_private_directory(root)
        .expect("create private strict-output test storage root");
    if configured_path != root {
        mw_core::sensitive_file::create_private_directory(configured_path)
            .expect("create private strict-output test storage directory");
    }
    Some(PrivateTestStorage(root.to_path_buf()))
}

#[derive(Clone)]
struct UpstreamCapture {
    requests: Arc<Mutex<Vec<Value>>>,
}

async fn chat_handler(State(state): State<UpstreamCapture>, Json(body): Json<Value>) -> Response {
    state.requests.lock().unwrap().push(body);
    Json(json!({
        "id": "chatcmpl-strict-test",
        "object": "chat.completion",
        "created": 1,
        "model": "upstream-model",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "{\"answer\":\"hi\"}"},
            "finish_reason": "stop"
        }]
    }))
    .into_response()
}

async fn messages_handler(
    State(state): State<UpstreamCapture>,
    Json(body): Json<Value>,
) -> Response {
    state.requests.lock().unwrap().push(body);
    Json(json!({
        "id": "msg-strict-test",
        "type": "message",
        "role": "assistant",
        "model": "upstream-model",
        "content": [{"type": "text", "text": "{\"answer\":\"hi\"}"}],
        "stop_reason": "end_turn"
    }))
    .into_response()
}

async fn responses_handler(
    State(state): State<UpstreamCapture>,
    Json(body): Json<Value>,
) -> Response {
    state.requests.lock().unwrap().push(body);
    Json(json!({
        "id": "resp-strict-test",
        "object": "response",
        "created_at": 1,
        "status": "completed",
        "model": "upstream-model",
        "output": [{
            "type": "message",
            "id": "msg_1",
            "role": "assistant",
            "status": "completed",
            "content": [{"type": "output_text", "text": "{\"answer\":\"hi\"}", "annotations": []}]
        }],
        "usage": {"input_tokens": 3, "output_tokens": 3, "total_tokens": 6}
    }))
    .into_response()
}

async fn spawn_upstream() -> (String, UpstreamCapture) {
    let capture = UpstreamCapture {
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = capture.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(chat_handler))
                .route("/v1/messages", post(messages_handler))
                .route("/v1/responses", post(responses_handler))
                .with_state(state),
        )
        .await
        .unwrap();
    });
    (format!("http://{addr}"), capture)
}

/// One binding: `(name, endpoint, wire format, declared capabilities)`.
type Binding<'a> = (&'a str, &'a str, &'a str, Option<Value>);

fn build_config(providers: &[Binding]) -> ModelWardenConfig {
    let route: Vec<Value> = providers
        .iter()
        .enumerate()
        .map(|(i, (name, _, _, _))| json!({"provider_ref": name, "priority": i + 1}))
        .collect();
    let storage_path = storage_root_path("modelwarden-strict-structured-output-test");
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "strict-structured-output-test",
        "enabled": false,
        "api_key": API_KEY,
        "route": {ROUTE: route},
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": false,
            "log_dir": storage_path.clone(),
            "retention_days": 7
        },
        "logging": {
            "folder": storage_path
        },
    }))
    .unwrap();
    config.provider_accounts = providers
        .iter()
        .map(|(name, endpoint, format, _)| {
            (
                (*name).to_string(),
                serde_json::from_value(json!({
                    "api_key": "provider-key",
                    "transports": {
                        "wire": {
                            "endpoint": endpoint,
                            "format": format,
                            "auth_style": "bearer"
                        }
                    }
                }))
                .unwrap(),
            )
        })
        .collect();
    config.provider_models = providers
        .iter()
        .map(|(name, _, _, capabilities)| {
            let mut model = json!({
                "account_ref": name,
                "transport_ref": "wire",
                "model": "upstream-model"
            });
            if let Some(capabilities) = capabilities {
                model["capabilities"] = capabilities.clone();
            }
            ((*name).to_string(), serde_json::from_value(model).unwrap())
        })
        .collect();
    config.upstream_retry.enabled = false;
    config
}

async fn spawn_proxy(config: ModelWardenConfig) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let storage = prepare_private_test_storage(
        &config.audit.log_dir,
        "modelwarden-strict-structured-output-",
    );
    let router = build_router(Arc::new(RwLock::new(config)));
    tokio::spawn(async move {
        let _storage = storage;
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

/// The captured Codex `--output-schema` shape (codex-cli 0.166.0): a real
/// `strict: true` plus `verbosity`, over an inert schema.
fn codex_text_block(strict: Value) -> Value {
    json!({
        "format": {
            "type": "json_schema",
            "name": "codex_output_schema",
            "schema": {
                "type": "object",
                "properties": {"answer": {"type": "string"}},
                "additionalProperties": false
            },
            "strict": strict
        },
        "verbosity": "low"
    })
}

fn responses_request(strict: Value) -> Value {
    let mut body = json!({
        "model": ROUTE,
        "instructions": "Answer in JSON.",
        "input": [{
            "type": "message",
            "role": "user",
            "content": [{"type": "input_text", "text": "say hi"}]
        }],
        "text": codex_text_block(strict)
    });
    body.as_object_mut().unwrap().remove("store");
    body
}

fn chat_request(strict: Value) -> Value {
    json!({
        "model": ROUTE,
        "messages": [{"role": "user", "content": "say hi"}],
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "codex_output_schema",
                "schema": {
                    "type": "object",
                    "properties": {"answer": {"type": "string"}},
                    "additionalProperties": false
                },
                "strict": strict
            }
        }
    })
}

fn with_stream(mut body: Value, stream: bool) -> Value {
    body["stream"] = json!(stream);
    body
}

async fn post_json(proxy: &str, path: &str, body: &Value) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{proxy}{path}"))
        .bearer_auth(API_KEY)
        .header("anthropic-version", "2023-06-01")
        .json(body)
        .send()
        .await
        .unwrap()
}

async fn error_body(response: reqwest::Response) -> Value {
    response.json::<Value>().await.unwrap()
}

fn error_message(body: &Value) -> String {
    body["error"]["message"]
        .as_str()
        .or_else(|| body["message"].as_str())
        .unwrap_or_default()
        .to_string()
}

async fn failover_records(proxy: &str) -> Vec<Value> {
    use sha2::Digest;
    let dashboard_bearer = format!("{:x}", sha2::Sha256::digest(API_KEY.as_bytes()));
    let response = reqwest::Client::new()
        .get(format!("{proxy}/admin/api/v1/failovers?limit=100"))
        .bearer_auth(dashboard_bearer)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json::<Value>().await.unwrap()["failovers"]
        .as_array()
        .cloned()
        .expect("failover API must return rows")
}

/// C2: a Responses-wire host with no trust evidence is `Unknown`, so a strict
/// request is refused before dispatch. The pass-through body pin lives at unit
/// level (`protocol_bridge::tests::a_pass_through_responses_binding_keeps_the_codex_text_block_verbatim`),
/// because a local fake Responses upstream cannot be a trusted ChatGPT relay
/// without OAuth credentials and the `/codex/responses` URL rewrite.
#[tokio::test]
async fn a_responses_binding_on_an_untrusted_host_is_refused_for_strict() {
    let (endpoint, upstream) = spawn_upstream().await;
    let proxy = spawn_proxy(build_config(&[(
        "native",
        endpoint.as_str(),
        "openai_responses",
        None,
    )]))
    .await;

    let request = responses_request(json!(true));
    let response = post_json(&proxy, "/v1/responses", &request).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let message = error_message(&error_body(response).await);
    assert!(
        message.contains("text.format.strict") && message.contains("strict: false"),
        "the refusal must name the field and the way out: {message}"
    );
    assert_eq!(
        upstream.requests.lock().unwrap().len(),
        0,
        "an untrusted Responses-wire binding must not receive a strict request"
    );

    let records = failover_records(&proxy).await;
    let skip = records
        .iter()
        .find(|record| record["binding_name"] == "native")
        .expect("the excluded binding must appear in the failover detail");
    assert_eq!(
        skip["outcome"]["skipped"]["reason"]["strict_response_format_unproven"]["field"],
        json!("responses_text_format")
    );
}

#[tokio::test]
async fn a_best_effort_codex_request_reaches_a_chat_binding_as_response_format() {
    let (endpoint, upstream) = spawn_upstream().await;
    let proxy = spawn_proxy(build_config(&[(
        "custom",
        endpoint.as_str(),
        "openai",
        None,
    )]))
    .await;

    // `strict: false` is best effort, so the unknown Chat binding still serves
    // — and it receives the mapped format, never `text`.
    let response = post_json(&proxy, "/v1/responses", &responses_request(json!(false))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let received = upstream.requests.lock().unwrap();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0]["response_format"]["type"], "json_schema");
    assert_eq!(
        received[0]["response_format"]["json_schema"]["strict"],
        json!(false)
    );
    assert_eq!(received[0]["verbosity"], "low");
    assert!(
        received[0].get("text").is_none(),
        "text is always removed: {}",
        received[0]
    );
}

#[tokio::test]
async fn a_best_effort_codex_request_reaches_an_anthropic_binding_as_output_config() {
    let (endpoint, upstream) = spawn_upstream().await;
    let proxy = spawn_proxy(build_config(&[(
        "anthropic",
        endpoint.as_str(),
        "anthropic",
        None,
    )]))
    .await;

    let response = post_json(&proxy, "/v1/responses", &responses_request(json!(false))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let received = upstream.requests.lock().unwrap();
    assert_eq!(received.len(), 1);
    let output_config = &received[0]["output_config"];
    assert_eq!(output_config["format"]["type"], "json_schema");
    assert_eq!(
        output_config["format"]["schema"],
        json!({"type": "object", "properties": {"answer": {"type": "string"}}, "additionalProperties": false})
    );
    let rendered = output_config.to_string();
    for absent in ["strict", "codex_output_schema", "description"] {
        assert!(
            !rendered.contains(absent),
            "{absent} must never reach the Messages wire: {rendered}"
        );
    }
    assert!(received[0].get("text").is_none());
    assert!(received[0].get("verbosity").is_none());
    assert!(received[0].get("response_format").is_none());
}

#[tokio::test]
async fn json_object_on_an_anthropic_binding_is_refused_before_any_upstream_call() {
    let (endpoint, upstream) = spawn_upstream().await;
    let proxy = spawn_proxy(build_config(&[(
        "anthropic",
        endpoint.as_str(),
        "anthropic",
        None,
    )]))
    .await;

    // The Messages wire has no json_object form, so the request is refused by
    // name and nothing is dispatched.
    let mut request = chat_request(json!(false));
    request["response_format"] = json!({"type": "json_object"});
    let response = post_json(&proxy, "/v1/chat/completions", &request).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let message = error_message(&error_body(response).await);
    assert!(
        message.contains("response_format") && message.contains("json_object"),
        "the refusal must name the parameter: {message}"
    );
    assert_eq!(
        upstream.requests.lock().unwrap().len(),
        0,
        "a refused json_object request must not reach an upstream"
    );
}

#[tokio::test]
async fn a_strict_request_over_the_responses_websocket_is_refused_with_an_error_event() {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};

    let (endpoint, upstream) = spawn_upstream().await;
    let proxy = spawn_proxy(build_config(&[(
        "custom",
        endpoint.as_str(),
        "openai",
        None,
    )]))
    .await;

    // C3: the WebSocket Responses transport reaches the same handler, so a
    // strict request on a route with no eligible binding answers the WS error
    // event and dispatches nothing.
    let url = format!("{}/v1/responses", proxy.replacen("http://", "ws://", 1));
    let mut request = url.into_client_request().unwrap();
    request.headers_mut().insert(
        reqwest::header::AUTHORIZATION,
        format!("Bearer {API_KEY}").parse().unwrap(),
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let mut event = responses_request(json!(true));
    event["type"] = json!("response.create");
    socket
        .send(WsMessage::Text(event.to_string().into()))
        .await
        .unwrap();

    let mut received = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        while let Some(message) = socket.next().await {
            let WsMessage::Text(text) = message.unwrap() else {
                continue;
            };
            let value: Value = serde_json::from_str(text.as_str()).unwrap();
            let terminal = value["type"] == "error";
            received.push(value);
            if terminal {
                break;
            }
        }
    })
    .await
    .expect("a WebSocket error event");

    let event = received.last().expect("an event was received");
    assert_eq!(event["type"], "error", "{event}");
    let message = event["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("text.format.strict") && message.contains("strict: false"),
        "the error event must carry the refusal: {event}"
    );
    assert_eq!(event["error"]["status"], 400, "{event}");
    assert_eq!(
        upstream.requests.lock().unwrap().len(),
        0,
        "a refused strict WebSocket request must not reach an upstream"
    );
    socket.close(None).await.unwrap();
}

#[tokio::test]
async fn a_route_of_only_unknown_bindings_is_refused_before_any_upstream_call() {
    let (endpoint, upstream) = spawn_upstream().await;
    let proxy = spawn_proxy(build_config(&[(
        "custom",
        endpoint.as_str(),
        "openai",
        None,
    )]))
    .await;

    // AMENDMENT 1 item 5: zero upstream hits for `stream: false` as well as
    // for the absent field, on both spellings.
    for stream in [None, Some(false)] {
        let request = match stream {
            Some(stream) => with_stream(responses_request(json!(true)), stream),
            None => responses_request(json!(true)),
        };
        // The captured Codex Responses shape, bridged to a Chat-wire binding.
        let response = post_json(&proxy, "/v1/responses", &request).await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "stream: {stream:?}"
        );
        let message = error_message(&error_body(response).await);
        assert!(
            message.contains("text.format.strict"),
            "the refusal must name the field: {message}"
        );
        // AMENDMENT 1 item 4: no route binding guarantees a strict JSON
        // schema, and the three ways out are given.
        assert!(
            message.contains("no binding on this route guarantees a strict JSON schema"),
            "the refusal must say the route cannot guarantee it: {message}"
        );
        assert!(
            message.contains("enforced strict JSON schema"),
            "the refusal must point at an enforced binding: {message}"
        );
        assert!(
            message.contains("strict: false"),
            "the refusal must offer the best-effort alternative: {message}"
        );
        assert!(
            message.contains("--output-schema"),
            "the refusal must offer dropping the output schema: {message}"
        );

        // The Chat spelling of the same requirement.
        let request = match stream {
            Some(stream) => with_stream(chat_request(json!(true)), stream),
            None => chat_request(json!(true)),
        };
        let response = post_json(&proxy, "/v1/chat/completions", &request).await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "stream: {stream:?}"
        );
        let message = error_message(&error_body(response).await);
        assert!(
            message.contains("response_format.json_schema.strict"),
            "the refusal must name the field: {message}"
        );
        assert!(message.contains("no binding on this route guarantees a strict JSON schema"));
        assert!(message.contains("strict: false"));
        assert!(message.contains("--output-schema"));
    }
    assert_eq!(
        upstream.requests.lock().unwrap().len(),
        0,
        "a refused strict request must not reach an upstream, streaming or not"
    );

    // Every excluded binding keeps a truthful skip row, naming the field the
    // client sent on each wire.
    let records = failover_records(&proxy).await;
    let skipped: Vec<&Value> = records
        .iter()
        .filter(|record| record["binding_name"] == "custom")
        .collect();
    assert!(
        skipped.iter().any(|record| record["detail"]
            .as_str()
            .is_some_and(|detail| detail.ends_with("for text.format.strict"))),
        "the Responses exclusion must be recorded: {skipped:?}"
    );
    assert!(
        skipped.iter().any(|record| record["detail"]
            .as_str()
            .is_some_and(|detail| detail.ends_with("for response_format.json_schema.strict"))),
        "the Chat exclusion must be recorded: {skipped:?}"
    );
    let chat_skip = skipped
        .iter()
        .find(|record| {
            record["outcome"]["skipped"]["reason"]
                .get("strict_response_format_unproven")
                .is_some()
        })
        .expect("the typed strict_response_format_unproven reason must be recorded");
    assert!(
        chat_skip["outcome"]["skipped"]["reason"]["strict_response_format_unproven"]["field"]
            .as_str()
            .is_some_and(
                |field| field == "responses_text_format" || field == "chat_response_format"
            )
    );
    // The reason names the binding and the client field only: no schema text.
    let rendered = chat_skip.to_string();
    assert!(
        !rendered.contains("additionalProperties") && !rendered.contains("codex_output_schema"),
        "a skip row must never carry schema content: {rendered}"
    );
}

#[tokio::test]
async fn a_streaming_strict_request_is_refused_before_any_upstream_call() {
    let (endpoint, upstream) = spawn_upstream().await;
    let proxy = spawn_proxy(build_config(&[(
        "custom",
        endpoint.as_str(),
        "openai",
        None,
    )]))
    .await;

    // AMENDMENT 1 item 5: `stream: true` is refused the same way — a JSON 400
    // before dispatch, never a stream that then fails, and 0 upstream hits.
    for (path, request) in [
        (
            "/v1/responses",
            with_stream(responses_request(json!(true)), true),
        ),
        (
            "/v1/chat/completions",
            with_stream(chat_request(json!(true)), true),
        ),
    ] {
        let response = post_json(&proxy, path, &request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(
            content_type.starts_with("application/json"),
            "a refused streaming request answers JSON, not SSE: {content_type}"
        );
        let message = error_message(&error_body(response).await);
        assert!(
            message.contains("strict: false") && message.contains("--output-schema"),
            "unexpected refusal for {path}: {message}"
        );
    }
    assert_eq!(
        upstream.requests.lock().unwrap().len(),
        0,
        "a refused streaming strict request must not reach an upstream"
    );
}

#[tokio::test]
async fn a_skipped_unknown_binding_keeps_its_skip_row_on_the_terminal_path() {
    let (unknown_endpoint, unknown) = spawn_upstream().await;
    // Skip rows are deferred until the request terminates (that is the shared
    // machinery's contract), so the pin uses a guaranteeing binding whose
    // port is closed: the unknown binding must still never be attempted.
    let proxy = spawn_proxy(build_config(&[
        ("custom", unknown_endpoint.as_str(), "openai", None),
        ("native", "http://127.0.0.1:1/v1", "openai_responses", None),
    ]))
    .await;

    let response = post_json(&proxy, "/v1/responses", &responses_request(json!(true))).await;
    assert_ne!(response.status(), StatusCode::OK);
    assert!(
        unknown.requests.lock().unwrap().is_empty(),
        "the unknown binding must never be attempted, even when nothing answers"
    );

    let records = failover_records(&proxy).await;
    let skip = records
        .iter()
        .find(|record| record["binding_name"] == "custom")
        .expect("the skipped binding must appear in the failover detail");
    assert!(
        skip["detail"]
            .as_str()
            .is_some_and(|detail| detail
                .contains("does not prove a strict JSON schema for text.format.strict")),
        "unexpected skip detail: {skip}"
    );
}

#[tokio::test]
async fn best_effort_requests_still_reach_an_unknown_binding() {
    let (endpoint, upstream) = spawn_upstream().await;
    let proxy = spawn_proxy(build_config(&[(
        "custom",
        endpoint.as_str(),
        "openai",
        None,
    )]))
    .await;

    for strict in [json!(false), Value::Null] {
        let response = post_json(
            &proxy,
            "/v1/chat/completions",
            &chat_request(strict.clone()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "strict: {strict}");
    }
    // Absent `text` entirely.
    let mut absent = chat_request(json!(false));
    absent.as_object_mut().unwrap().remove("response_format");
    let response = post_json(&proxy, "/v1/chat/completions", &absent).await;
    assert_eq!(response.status(), StatusCode::OK);

    let received = upstream.requests.lock().unwrap();
    assert_eq!(
        received.len(),
        3,
        "best-effort requests are forwarded as today"
    );
    assert_eq!(
        received[0]["response_format"]["json_schema"]["strict"],
        json!(false)
    );
    assert!(received[2].get("response_format").is_none());
}

#[tokio::test]
async fn a_non_boolean_strict_is_refused_naming_the_field() {
    let (endpoint, upstream) = spawn_upstream().await;
    let proxy = spawn_proxy(build_config(&[(
        "native",
        endpoint.as_str(),
        "openai_responses",
        None,
    )]))
    .await;

    for not_a_boolean in [json!("true"), json!(1), json!({})] {
        let response = post_json(
            &proxy,
            "/v1/responses",
            &responses_request(not_a_boolean.clone()),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "strict: {not_a_boolean}"
        );
        let message = error_message(&error_body(response).await);
        assert!(
            message.contains("text.format.strict") && message.contains("must be a boolean"),
            "unexpected refusal: {message}"
        );
    }
    // The Chat spelling.
    let response = post_json(&proxy, "/v1/chat/completions", &chat_request(json!("true"))).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let message = error_message(&error_body(response).await);
    assert!(
        message.contains("response_format.json_schema.strict")
            && message.contains("must be a boolean"),
        "unexpected refusal: {message}"
    );
    assert_eq!(
        upstream.requests.lock().unwrap().len(),
        0,
        "a malformed strict request never reaches an upstream"
    );
}
