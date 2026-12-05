//! Wire-level request-traffic coverage using only disposable loopback peers.
//!
//! The fixture uses only ephemeral loopback peers and a disposable config.

use std::sync::{Arc, Mutex};

use axum::{
    Router,
    body::to_bytes,
    extract::{Request, State},
    http::{StatusCode, header},
    response::Json,
    response::{IntoResponse, Response},
};
use mw_core::{
    config::{ModelWardenConfig, ProviderConfig},
    observability::RequestTrafficSnapshot,
    types::ProviderFormat,
};
use mw_proxy::server::{RouterBuildResult, build_router_with_config_path_and_kill_switch};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{
    net::TcpListener,
    sync::RwLock,
    task::{JoinHandle, spawn},
};

const CLIENT_KEY: &str = "request-traffic-client-key";
const TOOL_MODEL: &str = "request-traffic-tools";

struct ServerTask(JoinHandle<()>);

impl Drop for ServerTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone)]
enum UpstreamReply {
    Chat,
    Messages,
    Responses,
    Tools,
    Capture,
}

/// Raw request bodies the `Capture` upstream received, in order. Only the
/// developer-role test uses that variant.
static CAPTURED_BODIES: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

async fn upstream(State(reply): State<UpstreamReply>, request: Request) -> Response {
    let path = request.uri().path().to_string();
    let body = to_bytes(request.into_body(), 4 * 1024 * 1024)
        .await
        .expect("fixture request body should be bounded");
    if matches!(&reply, UpstreamReply::Capture) && path.ends_with("/v1/chat/completions") {
        CAPTURED_BODIES.lock().unwrap().push(body.to_vec());
    }
    match reply {
        UpstreamReply::Chat | UpstreamReply::Capture => JsonResponse::chat().into_response(),
        UpstreamReply::Messages => Json(json!({"id":"msg-native", "type":"message", "role":"assistant", "model":"up-messages", "content":[{"type":"text","text":"native messages text"}], "stop_reason":"end_turn", "stop_sequence":null, "usage":{"input_tokens":1,"output_tokens":3}})).into_response(),
        UpstreamReply::Responses => JsonResponse::responses().into_response(),
        UpstreamReply::Tools => JsonResponse::tools().into_response(),
    }
}

struct JsonResponse {
    body: Value,
}

impl JsonResponse {
    fn chat() -> Self {
        Self {
            body: json!({
                "id": "request-traffic-chat",
                "object": "chat.completion",
                "created": 1,
                "model": "request-traffic-upstream-chat",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": "native text"},
                    "finish_reason": "stop"
                }]
            }),
        }
    }

    fn responses() -> Self {
        Self {
            body: json!({
                "id": "request-traffic-response",
                "object": "response",
                "created_at": 1,
                "status": "completed",
                "model": "request-traffic-upstream-responses",
                "output": [{
                    "id": "request-traffic-message",
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": "responses text", "annotations": []}]
                }]
            }),
        }
    }

    fn tools() -> Self {
        Self {
            body: json!({
                "id": "request-traffic-tools",
                "object": "chat.completion",
                "created": 1,
                "model": TOOL_MODEL,
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": null,
                        "tool_calls": [
                            {"id": "call-one", "type": "function", "function": {"name": "bash", "arguments": "{\"command\":\"echo one\"}"}},
                            {"id": "call-two", "type": "function", "function": {"name": "bash", "arguments": "{\"command\":\"echo two\"}"}}
                        ]
                    },
                    "finish_reason": "tool_calls"
                }]
            }),
        }
    }
}

impl IntoResponse for JsonResponse {
    fn into_response(self) -> Response {
        Json(self.body).into_response()
    }
}

async fn upstream_sse(State(_reply): State<UpstreamReply>, request: Request) -> Response {
    let _body = to_bytes(request.into_body(), 4 * 1024 * 1024)
        .await
        .expect("fixture request body should be bounded");
    let first = json!({
        "id": "request-traffic-sse",
        "object": "chat.completion.chunk",
        "created": 1,
        "model": "request-traffic-upstream-sse",
        "choices": [{"index": 0, "delta": {"role": "assistant", "content": "stream text"}, "finish_reason": null}]
    });
    let last = json!({
        "id": "request-traffic-sse",
        "object": "chat.completion.chunk",
        "created": 1,
        "model": "request-traffic-upstream-sse",
        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
    });
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/event-stream")],
        format!("data: {first}\n\ndata: {last}\n\ndata: [DONE]\n\n"),
    )
        .into_response()
}

async fn spawn_upstream(reply: UpstreamReply, sse: bool) -> (String, ServerTask) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback upstream should bind");
    let address = listener
        .local_addr()
        .expect("loopback upstream should have an address");
    let router = if sse {
        Router::new().fallback(upstream_sse).with_state(reply)
    } else {
        Router::new().fallback(upstream).with_state(reply)
    };
    let task = spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("loopback upstream should serve");
    });
    (format!("http://{address}"), ServerTask(task))
}

async fn spawn_proxy(router: Router) -> (String, ServerTask) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("proxy fixture should bind");
    let address = listener
        .local_addr()
        .expect("proxy fixture should have an address");
    let task = spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("proxy fixture should serve");
    });
    (format!("http://{address}"), ServerTask(task))
}

fn provider(name: &str, endpoint: &str, format: ProviderFormat, model: &str) -> ProviderConfig {
    ProviderConfig {
        name: name.into(),
        endpoint: endpoint.into(),
        api_key: format!("{name}-provider-key"),
        format,
        model: model.into(),
        priority: 1,
        ..ProviderConfig::default()
    }
}

fn request_body(model: &str) -> Value {
    json!({"model": model, "messages": [{"role": "user", "content": "request traffic"}]})
}

fn responses_body(model: &str) -> Value {
    json!({"model": model, "input": "request traffic"})
}

async fn send_json(
    client: &reqwest::Client,
    base: &str,
    path: &str,
    body: Value,
    session: Option<&str>,
) -> reqwest::Response {
    let mut request = client.post(format!("{base}{path}")).json(&body);
    request = if path == "/v1/messages" {
        request.header("x-api-key", CLIENT_KEY)
    } else {
        request.bearer_auth(CLIENT_KEY)
    };
    if let Some(session) = session {
        request = request.header("x-modelwarden-session", session);
    }
    request.send().await.expect("proxy request should complete")
}

async fn snapshot(built: &RouterBuildResult) -> RequestTrafficSnapshot {
    built
        .observability_store
        .read()
        .await
        .request_traffic_snapshot(chrono::Utc::now().timestamp())
}

/// Write the fixture's initial startup configuration.
fn write_config(root: &TempDir, config: &ModelWardenConfig) -> std::path::PathBuf {
    let path = root.path().join("config.json");
    std::fs::write(&path, serde_json::to_vec_pretty(config).unwrap())
        .expect("fixture config should be written");
    path
}

#[tokio::test]
async fn request_traffic_records_native_bridge_sse_disabled_and_multi_tool_once() {
    let root =
        mw_core::sensitive_file::private_test_tempdir().expect("fixture temp root should exist");
    let (chat_url, chat_upstream_task) = spawn_upstream(UpstreamReply::Chat, false).await;
    let (messages_url, messages_upstream_task) =
        spawn_upstream(UpstreamReply::Messages, false).await;
    let (responses_url, responses_upstream_task) =
        spawn_upstream(UpstreamReply::Responses, false).await;
    let (sse_url, sse_upstream_task) = spawn_upstream(UpstreamReply::Chat, true).await;
    let (tools_url, tools_upstream_task) = spawn_upstream(UpstreamReply::Tools, false).await;

    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.api_key = CLIENT_KEY.into();
    config.audit.enabled = true;
    config.audit.log_allowed = true;
    config.audit.log_denied = true;
    config.audit.log_dir = root.path().join("audit").display().to_string();
    config.logging.folder = root.path().join("logs").display().to_string();
    config.route.insert(
        "chat-native".into(),
        vec![provider(
            "native-chat",
            &chat_url,
            ProviderFormat::OpenAI,
            "up-chat",
        )],
    );
    config.route.insert(
        "messages-native".into(),
        vec![provider(
            "native-messages",
            &messages_url,
            ProviderFormat::Anthropic,
            "up-messages",
        )],
    );
    config.route.insert(
        "messages-bridge".into(),
        vec![provider(
            "bridge-messages",
            &chat_url,
            ProviderFormat::OpenAI,
            "up-bridge",
        )],
    );
    config.route.insert(
        "responses-native".into(),
        vec![provider(
            "native-responses",
            &responses_url,
            ProviderFormat::OpenAIResponses,
            "up-responses",
        )],
    );
    config.route.insert(
        "sse-native".into(),
        vec![provider(
            "native-sse",
            &sse_url,
            ProviderFormat::OpenAI,
            "up-sse",
        )],
    );
    config.route.insert(
        TOOL_MODEL.into(),
        vec![provider(
            "native-tools",
            &tools_url,
            ProviderFormat::OpenAI,
            TOOL_MODEL,
        )],
    );
    let config_path = write_config(&root, &config);
    let built =
        build_router_with_config_path_and_kill_switch(Arc::new(RwLock::new(config)), config_path);
    assert!(built.client_key_ready);
    let (base, proxy_task) = spawn_proxy(built.router.clone()).await;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    let response = send_json(
        &client,
        &base,
        "/v1/chat/completions",
        request_body("chat-native"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let _ = response.text().await.unwrap();

    let response = send_json(
        &client,
        &base,
        "/v1/messages",
        json!({"model":"messages-bridge","max_tokens":16,"messages":[{"role":"user","content":"request traffic"}]}),
        Some("explicit-session"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let _ = response.text().await.unwrap();

    let response = send_json(
        &client,
        &base,
        "/v1/responses",
        responses_body("responses-native"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let _ = response.text().await.unwrap();

    let response = send_json(
        &client,
        &base,
        "/v1/chat/completions",
        json!({"model":"sse-native","stream":true,"messages":[{"role":"user","content":"request traffic"}]}),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/event-stream"))
    );
    let _ = response.text().await.unwrap();

    let native_messages = send_json(&client, &base, "/v1/messages", json!({"model":"messages-native", "max_tokens":16, "messages":[{"role":"user","content":"request traffic"}]}), None).await;
    assert_eq!(native_messages.status(), StatusCode::OK);
    assert!(
        native_messages
            .text()
            .await
            .unwrap()
            .contains("native messages text")
    );

    let before_tools = snapshot(&built).await;
    assert_eq!(before_tools.requests.len(), 5);
    assert!(
        built.audit_store.is_empty(),
        "text requests must not synthesize tool audits"
    );
    assert!(
        before_tools
            .requests
            .iter()
            .any(|request| request.route == "messages-native"
                && request.model == "up-messages"
                && request.provider == "native-messages")
    );
    assert!(
        before_tools
            .requests
            .iter()
            .any(|request| request.route == "messages-bridge"
                && request.session_id.as_deref() == Some("explicit-session"))
    );
    assert!(
        before_tools
            .requests
            .iter()
            .any(|request| request.route == "chat-native"
                && request.model == "up-chat"
                && request.provider == "native-chat"
                && request.session_id.is_none())
    );
    assert!(
        before_tools
            .requests
            .iter()
            .any(|request| request.route == "responses-native"
                && request.model == "up-responses"
                && request.provider == "native-responses"
                && request.session_id.is_none())
    );
    assert!(
        before_tools
            .requests
            .iter()
            .any(|request| request.route == "sse-native"
                && request.model == "up-sse"
                && request.provider == "native-sse"
                && request.session_id.is_none())
    );
    assert!(
        before_tools
            .requests
            .iter()
            .any(|request| request.route == "messages-bridge"
                && request.model == "up-bridge"
                && request.provider == "bridge-messages")
    );

    let response = send_json(
        &client,
        &base,
        "/v1/chat/completions",
        json!({
            "model": TOOL_MODEL,
            "messages": [{"role":"user","content":"request traffic"}],
            "tools": [{"type":"function","function":{"name":"bash","parameters":{"type":"object"}}}]
        }),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let _ = response.text().await.unwrap();

    let events = built.audit_store.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.tool_name == "bash")
            .count(),
        2,
        "one client response containing two tools must retain two tool audits"
    );
    let after_tools = snapshot(&built).await;
    assert_eq!(after_tools.requests.len(), 6);
    assert_eq!(
        after_tools
            .requests
            .iter()
            .filter(|request| request.route == TOOL_MODEL)
            .count(),
        1,
        "tool-bearing request must produce one routed-request record"
    );

    let before_catalog = after_tools.requests.len();
    let catalog = client
        .get(format!("{base}/v1/models"))
        .bearer_auth(CLIENT_KEY)
        .send()
        .await
        .expect("catalog request should complete");
    assert_eq!(catalog.status(), StatusCode::OK);
    let _ = catalog.text().await.unwrap();
    assert_eq!(snapshot(&built).await.requests.len(), before_catalog);

    built.config.write().await.enabled = false;
    let response = send_json(
        &client,
        &base,
        "/v1/chat/completions",
        request_body("chat-native"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let _ = response.text().await.unwrap();
    let disabled = snapshot(&built).await;
    assert_eq!(disabled.requests.len(), 7);
    assert!(
        disabled
            .requests
            .iter()
            .filter(|request| request.route == "chat-native")
            .count()
            >= 2
    );

    drop(proxy_task);
    drop(chat_upstream_task);
    drop(responses_upstream_task);
    drop(messages_upstream_task);
    drop(sse_upstream_task);
    drop(tools_upstream_task);
}

/// The live `role: "developer"` 400: an OpenAI-compatible upstream that is
/// not OpenAI's own API receives the role as `system`, with content and order
/// untouched; a body without the role is forwarded byte-for-byte.
#[tokio::test]
async fn developer_role_is_mapped_to_system_for_a_non_openai_upstream() {
    CAPTURED_BODIES.lock().unwrap().clear();
    let root =
        mw_core::sensitive_file::private_test_tempdir().expect("fixture temp root should exist");
    let (upstream_url, upstream_task) = spawn_upstream(UpstreamReply::Capture, false).await;

    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.api_key = CLIENT_KEY.into();
    config.audit.enabled = false;
    config.audit.log_dir = root.path().join("audit").display().to_string();
    config.logging.folder = root.path().join("logs").display().to_string();
    // An empty provider model keeps the client's model spelling, so the
    // byte-identical comparison is not disturbed by a model override.
    config.route.insert(
        "developer-route".into(),
        vec![provider(
            "developer-upstream",
            &upstream_url,
            ProviderFormat::OpenAI,
            "",
        )],
    );
    let config_path = write_config(&root, &config);
    let built =
        build_router_with_config_path_and_kill_switch(Arc::new(RwLock::new(config)), config_path);
    assert!(built.client_key_ready);
    let (base, proxy_task) = spawn_proxy(built.router.clone()).await;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    let developer_body = json!({
        "model": "developer-route",
        "messages": [
            {"role": "system", "content": "base"},
            {"role": "developer", "content": [{"type": "text", "text": "follow"}]},
            {"role": "user", "content": "hi"}
        ]
    });
    let response = send_json(
        &client,
        &base,
        "/v1/chat/completions",
        developer_body.clone(),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let _ = response.text().await.unwrap();
    let forwarded: Value = {
        let bodies = CAPTURED_BODIES.lock().unwrap();
        assert_eq!(bodies.len(), 1, "one upstream request");
        serde_json::from_slice(&bodies[0]).unwrap()
    };
    assert_eq!(forwarded["messages"][0]["role"], "system");
    assert_eq!(forwarded["messages"][1]["role"], "system");
    assert_eq!(
        forwarded["messages"][1]["content"],
        json!([{"type": "text", "text": "follow"}])
    );
    assert_eq!(forwarded["messages"][2], developer_body["messages"][2]);

    // A request without `developer` is not rewritten at all.
    CAPTURED_BODIES.lock().unwrap().clear();
    let plain_body = json!({
        "model": "developer-route",
        "messages": [{"role": "user", "content": "plain"}]
    });
    let sent = serde_json::to_vec(&plain_body).unwrap();
    let response = send_json(&client, &base, "/v1/chat/completions", plain_body, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let _ = response.text().await.unwrap();
    let captured = CAPTURED_BODIES
        .lock()
        .unwrap()
        .pop()
        .expect("one upstream request");
    assert_eq!(captured, sent, "a body without developer is unchanged");

    drop(proxy_task);
    drop(upstream_task);
}
