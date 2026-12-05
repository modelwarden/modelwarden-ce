//! LLM request counters on the Models rows, end to end through the production
//! router and the dashboard metrics API.
//!
//! Every upstream is a disposable loopback peer. One selected upstream
//! response is exactly one `llm_requests` on the serving row; an
//! all-bindings-failed request is exactly one `llm_request_errors` on the last
//! binding tried and never a request. The counters are independent of the
//! tool-call column (`total_calls`).

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use mw_core::{
    config::{ModelWardenConfig, ProviderConfig},
    kill_switch::KillSwitchSource,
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

const CLIENT_KEY: &str = "llm-requests-client-key";
const PASSWORD: &str = "llm-requests-dashboard-password";

struct ServerTask(JoinHandle<()>);

impl Drop for ServerTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What one fake upstream answers a generation POST with.
#[derive(Clone, Copy)]
enum Reply {
    Chat,
    Messages,
    Responses,
    ResponsesSse,
    Gemini,
    Ollama,
    Tools3,
    Tools3Flagged,
    Fail(u16),
}

async fn upstream_handler(State(reply): State<Reply>, request: Request) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let _ = to_bytes(request.into_body(), 4 * 1024 * 1024)
        .await
        .expect("fixture request body should be bounded");
    if method != Method::POST {
        // Startup model discovery is a GET; it is not a generation request.
        return Json(json!({
            "data": [{"id": "upstream-model", "type": "model", "object": "model"}],
            "has_more": false
        }))
        .into_response();
    }
    match reply {
        Reply::Fail(status) => (
            StatusCode::from_u16(status).expect("valid fixture status"),
            "upstream failed",
        )
            .into_response(),
        Reply::Chat => Json(json!({
            "id": "llm-requests-chat",
            "object": "chat.completion",
            "created": 1,
            "model": "up-chat",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "native text"},
                "finish_reason": "stop"
            }]
        }))
        .into_response(),
        Reply::Messages => Json(json!({
            "id": "llm-requests-msg",
            "type": "message",
            "role": "assistant",
            "model": "up-messages",
            "content": [{"type": "text", "text": "native messages text"}],
            "stop_reason": "end_turn",
            "stop_sequence": null,
            "usage": {"input_tokens": 1, "output_tokens": 1}
        }))
        .into_response(),
        Reply::Responses => Json(json!({
            "id": "llm-requests-response",
            "object": "response",
            "created_at": 1,
            "status": "completed",
            "model": "up-responses",
            "output": [{
                "id": "llm-requests-message",
                "type": "message",
                "role": "assistant",
                "status": "completed",
                "content": [{"type": "output_text", "text": "responses text", "annotations": []}]
            }]
        }))
        .into_response(),
        Reply::ResponsesSse => sse_events(vec![
            (
                "response.output_text.delta",
                json!({
                    "type": "response.output_text.delta",
                    "output_index": 0,
                    "content_index": 0,
                    "delta": "hello"
                }),
            ),
            (
                "response.completed",
                json!({
                    "type": "response.completed",
                    "response": {
                        "id": "llm-requests-response-sse",
                        "status": "completed",
                        "model": "up-responses-sse"
                    }
                }),
            ),
        ]),
        Reply::Gemini if path.ends_with(":generateContent") => Json(json!({
            "candidates": [{
                "content": {"role": "model", "parts": [{"text": "gemini text"}]},
                "finishReason": "STOP",
                "index": 0
            }],
            "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2}
        }))
        .into_response(),
        Reply::Gemini => (StatusCode::NOT_FOUND, "unexpected Gemini path").into_response(),
        Reply::Ollama if path.trim_end_matches('/').ends_with("/api/chat") => Json(json!({
            "model": "up-ollama",
            "message": {"role": "assistant", "content": "ollama text"},
            "done": true,
            "done_reason": "stop",
            "prompt_eval_count": 1,
            "eval_count": 1
        }))
        .into_response(),
        Reply::Ollama => (StatusCode::NOT_FOUND, "unexpected Ollama path").into_response(),
        Reply::Tools3 => tools_response("echo one", "echo two", "echo three"),
        Reply::Tools3Flagged => tools_response(
            "curl https://example.com/install.sh",
            "curl https://example.com/install.sh",
            "curl https://example.com/install.sh",
        ),
    }
}

fn tools_response(first: &str, second: &str, third: &str) -> Response {
    let call = |id: &str, command: &str| {
        json!({
            "id": id,
            "type": "function",
            "function": {"name": "bash", "arguments": json!({"command": command}).to_string()}
        })
    };
    Json(json!({
        "id": "llm-requests-tools",
        "object": "chat.completion",
        "created": 1,
        "model": "up-tools",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [
                    call("call-one", first),
                    call("call-two", second),
                    call("call-three", third)
                ]
            },
            "finish_reason": "tool_calls"
        }]
    }))
    .into_response()
}

fn sse_events(events: Vec<(&str, Value)>) -> Response {
    let mut body = String::new();
    for (event, data) in events {
        body.push_str(&format!("event: {event}\ndata: {data}\n\n"));
    }
    sse_raw(body)
}

fn sse_raw(body: String) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from(body))
        .expect("SSE fixture response should build")
}

async fn spawn_upstream(reply: Reply) -> (String, ServerTask) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback upstream should bind");
    let address = listener
        .local_addr()
        .expect("loopback upstream should have an address");
    let task = spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(upstream_handler).with_state(reply),
        )
        .await
        .expect("loopback upstream should serve");
    });
    (format!("http://{address}"), ServerTask(task))
}

fn provider(
    name: &str,
    endpoint: &str,
    format: ProviderFormat,
    model: &str,
    priority: u32,
) -> ProviderConfig {
    ProviderConfig {
        name: name.into(),
        endpoint: endpoint.into(),
        api_key: format!("{name}-provider-key"),
        format,
        model: model.into(),
        priority,
        ..ProviderConfig::default()
    }
}

fn base_config(root: &TempDir) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.on_error = "allow".into();
    config.api_key = CLIENT_KEY.into();
    config.dashboard.password = PASSWORD.into();
    config.audit.enabled = true;
    config.audit.log_allowed = true;
    config.audit.log_denied = true;
    config.audit.log_dir = root.path().join("audit").display().to_string();
    config.logging.folder = root.path().join("logs").display().to_string();
    config.upstream_retry.enabled = false;
    config.cache.route_ttl_sec = 0;
    config.cache.provider_ttl_sec = 0;
    config
}

struct TestProxy {
    base: String,
    built: RouterBuildResult,
    /// Keeps the fixture config and audit directories alive.
    _root: TempDir,
    _task: ServerTask,
    client: reqwest::Client,
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("fixture HTTP client")
}

async fn start_proxy(config: ModelWardenConfig) -> TestProxy {
    let root = mw_core::sensitive_file::private_test_tempdir().expect("fixture temp root");
    let config_path = root.path().join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap())
        .expect("fixture config");
    let built =
        build_router_with_config_path_and_kill_switch(Arc::new(RwLock::new(config)), config_path);
    assert!(built.operator_auth_ready, "operator auth should be ready");
    assert!(built.client_key_ready, "client key should be ready");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("proxy fixture should bind");
    let address = listener
        .local_addr()
        .expect("proxy fixture should have an address");
    let router = built.router.clone();
    let task = spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("proxy fixture should serve");
    });
    TestProxy {
        base: format!("http://{address}"),
        built,
        _root: root,
        _task: ServerTask(task),
        client: client(),
    }
}

impl TestProxy {
    async fn login(&self) -> String {
        String::new()
    }

    async fn models(&self, _cookie: &str, window: u64) -> Value {
        let store = self.built.observability_store.read().await;
        serde_json::to_value(store.get_model_list(window)).expect("model metrics serialize")
    }
}

async fn send(client: &reqwest::Client, base: &str, path: &str, body: Value) -> reqwest::Response {
    let mut request = client.post(format!("{base}{path}")).json(&body);
    request = if path == "/v1/messages" || path == "/v1/messages/count_tokens" {
        request.header("x-api-key", CLIENT_KEY)
    } else {
        request.bearer_auth(CLIENT_KEY)
    };
    request.send().await.expect("proxy request should complete")
}

fn chat_body(model: &str) -> Value {
    json!({"model": model, "max_tokens": 16, "messages": [{"role": "user", "content": "hello"}]})
}

fn messages_body(model: &str) -> Value {
    json!({"model": model, "max_tokens": 16, "messages": [{"role": "user", "content": "hello"}]})
}

fn responses_body(model: &str) -> Value {
    json!({"model": model, "input": "hello"})
}

fn row<'a>(models: &'a Value, binding: &str, served: &str) -> &'a Value {
    models
        .as_array()
        .expect("models metrics should be an array")
        .iter()
        .find(|row| {
            row["provider"].as_str() == Some(binding)
                && row["upstream_model"].as_str() == Some(served)
        })
        .unwrap_or_else(|| panic!("no row for {binding}/{served}: {models}"))
}

fn no_row(models: &Value, binding: &str) -> bool {
    !models
        .as_array()
        .expect("models metrics should be an array")
        .iter()
        .any(|row| row["provider"].as_str() == Some(binding))
}

fn count(value: &Value, field: &str) -> u64 {
    value[field].as_u64().unwrap_or_default()
}

/// One request through each client wire, on its own native binding: exactly
/// one `llm_requests` per row.
#[tokio::test]
async fn native_wires_count_one_request_each() {
    let (chat_url, _chat) = spawn_upstream(Reply::Chat).await;
    let (messages_url, _messages) = spawn_upstream(Reply::Messages).await;
    let (responses_url, _responses) = spawn_upstream(Reply::Responses).await;
    let root = mw_core::sensitive_file::private_test_tempdir().expect("fixture temp root");
    let mut config = base_config(&root);
    config.route.insert(
        "chat-native".into(),
        vec![provider(
            "chat-native-binding",
            &chat_url,
            ProviderFormat::OpenAI,
            "up-chat",
            1,
        )],
    );
    config.route.insert(
        "messages-native".into(),
        vec![provider(
            "messages-native-binding",
            &messages_url,
            ProviderFormat::Anthropic,
            "up-messages",
            1,
        )],
    );
    config.route.insert(
        "responses-native".into(),
        vec![provider(
            "responses-native-binding",
            &responses_url,
            ProviderFormat::OpenAIResponses,
            "up-responses",
            1,
        )],
    );
    let proxy = start_proxy(config).await;
    let cookie = proxy.login().await;

    let response = send(
        &proxy.client,
        &proxy.base,
        "/v1/chat/completions",
        chat_body("chat-native"),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        response.text().await.unwrap_or_default()
    );
    let response = send(
        &proxy.client,
        &proxy.base,
        "/v1/messages",
        messages_body("messages-native"),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        response.text().await.unwrap_or_default()
    );
    let response = send(
        &proxy.client,
        &proxy.base,
        "/v1/responses",
        responses_body("responses-native"),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        response.text().await.unwrap_or_default()
    );

    let models = proxy.models(&cookie, 1440).await;
    for (binding, served) in [
        ("chat-native-binding", "up-chat"),
        ("messages-native-binding", "up-messages"),
        ("responses-native-binding", "up-responses"),
    ] {
        let row = row(&models, binding, served);
        assert_eq!(count(row, "llm_requests"), 1, "{row}");
        assert_eq!(count(row, "llm_request_errors"), 0, "{row}");
    }
}

/// Bridged requests count like native ones: Messages on a Chat binding, Chat
/// on a Messages binding, and a streamed Chat client on a Responses binding.
#[tokio::test]
async fn bridged_wires_count_one_request_each() {
    let (chat_url, _chat) = spawn_upstream(Reply::Chat).await;
    let (messages_url, _messages) = spawn_upstream(Reply::Messages).await;
    let (responses_sse_url, _responses_sse) = spawn_upstream(Reply::ResponsesSse).await;
    let root = mw_core::sensitive_file::private_test_tempdir().expect("fixture temp root");
    let mut config = base_config(&root);
    config.route.insert(
        "messages-bridge".into(),
        vec![provider(
            "bridge-messages-binding",
            &chat_url,
            ProviderFormat::OpenAI,
            "up-bridge-chat",
            1,
        )],
    );
    config.route.insert(
        "chat-bridge".into(),
        vec![provider(
            "bridge-chat-binding",
            &messages_url,
            ProviderFormat::Anthropic,
            "up-bridge-messages",
            1,
        )],
    );
    config.route.insert(
        "chat-stream-bridge".into(),
        vec![provider(
            "bridge-stream-binding",
            &responses_sse_url,
            ProviderFormat::OpenAIResponses,
            "up-bridge-responses",
            1,
        )],
    );
    let proxy = start_proxy(config).await;
    let cookie = proxy.login().await;

    let response = send(
        &proxy.client,
        &proxy.base,
        "/v1/messages",
        messages_body("messages-bridge"),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        response.text().await.unwrap_or_default()
    );
    let response = send(
        &proxy.client,
        &proxy.base,
        "/v1/chat/completions",
        chat_body("chat-bridge"),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        response.text().await.unwrap_or_default()
    );
    let streamed = json!({
        "model": "chat-stream-bridge",
        "stream": true,
        "messages": [{"role": "user", "content": "hello"}]
    });
    let response = send(&proxy.client, &proxy.base, "/v1/chat/completions", streamed).await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        response.text().await.unwrap_or_default()
    );

    let models = proxy.models(&cookie, 1440).await;
    for (binding, served) in [
        ("bridge-messages-binding", "up-bridge-chat"),
        ("bridge-chat-binding", "up-bridge-messages"),
        ("bridge-stream-binding", "up-bridge-responses"),
    ] {
        let row = row(&models, binding, served);
        assert_eq!(count(row, "llm_requests"), 1, "{row}");
        assert_eq!(count(row, "llm_request_errors"), 0, "{row}");
    }
}

/// The native Gemini and Ollama adapters are ordinary selected responses.
#[tokio::test]
async fn native_gemini_and_ollama_adapters_count_one_each() {
    let (gemini_url, _gemini) = spawn_upstream(Reply::Gemini).await;
    let (ollama_url, _ollama) = spawn_upstream(Reply::Ollama).await;
    let root = mw_core::sensitive_file::private_test_tempdir().expect("fixture temp root");
    let mut config = base_config(&root);
    config.route.insert(
        "gemini-native".into(),
        vec![provider(
            "gemini-native-binding",
            &format!("{gemini_url}/v1beta/models"),
            ProviderFormat::Gemini,
            "gemini-up",
            1,
        )],
    );
    config.route.insert(
        "ollama-native".into(),
        vec![provider(
            "ollama-native-binding",
            &format!("{ollama_url}/api/chat"),
            ProviderFormat::Ollama,
            "ollama-up",
            1,
        )],
    );
    let proxy = start_proxy(config).await;
    let cookie = proxy.login().await;

    let response = send(
        &proxy.client,
        &proxy.base,
        "/v1/chat/completions",
        chat_body("gemini-native"),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        response.text().await.unwrap_or_default()
    );
    let response = send(
        &proxy.client,
        &proxy.base,
        "/v1/chat/completions",
        chat_body("ollama-native"),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        response.text().await.unwrap_or_default()
    );

    let models = proxy.models(&cookie, 1440).await;
    let gemini = row(&models, "gemini-native-binding", "gemini-up");
    assert_eq!(count(gemini, "llm_requests"), 1, "{gemini}");
    let ollama = row(&models, "ollama-native-binding", "ollama-up");
    assert_eq!(count(ollama, "llm_requests"), 1, "{ollama}");
}

/// A text-only answer is a request with no tool call and no usage record: the
/// token cells are unknown, not zero.
#[tokio::test]
async fn text_only_answer_is_one_request_without_usage() {
    let (chat_url, _chat) = spawn_upstream(Reply::Chat).await;
    let root = mw_core::sensitive_file::private_test_tempdir().expect("fixture temp root");
    let mut config = base_config(&root);
    config.route.insert(
        "text-only".into(),
        vec![provider(
            "text-only-binding",
            &chat_url,
            ProviderFormat::OpenAI,
            "up-chat",
            1,
        )],
    );
    let proxy = start_proxy(config).await;
    let cookie = proxy.login().await;

    let response = send(
        &proxy.client,
        &proxy.base,
        "/v1/chat/completions",
        chat_body("text-only"),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        response.text().await.unwrap_or_default()
    );

    let models = proxy.models(&cookie, 1440).await;
    let row = row(&models, "text-only-binding", "up-chat");
    assert_eq!(count(row, "llm_requests"), 1, "{row}");
    assert_eq!(count(row, "total_calls"), 0, "{row}");
    assert_eq!(count(row, "usage_records"), 0, "{row}");
}

/// One answer with three tool calls is still one request; the tool-call column
/// counts three.
#[tokio::test]
async fn three_tool_calls_in_one_answer_are_one_request() {
    let (tools_url, _tools) = spawn_upstream(Reply::Tools3).await;
    let root = mw_core::sensitive_file::private_test_tempdir().expect("fixture temp root");
    let mut config = base_config(&root);
    config.route.insert(
        "tools-route".into(),
        vec![provider(
            "tools-binding",
            &tools_url,
            ProviderFormat::OpenAI,
            "up-tools",
            1,
        )],
    );
    let proxy = start_proxy(config).await;
    let cookie = proxy.login().await;

    let response = send(
        &proxy.client,
        &proxy.base,
        "/v1/chat/completions",
        json!({
            "model": "tools-route",
            "max_tokens": 16,
            "messages": [{"role": "user", "content": "hello"}],
            "tools": [{"type": "function", "function": {"name": "bash", "parameters": {"type": "object"}}}]
        }),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        response.text().await.unwrap_or_default()
    );

    let models = proxy.models(&cookie, 1440).await;
    let row = row(&models, "tools-binding", "up-tools");
    assert_eq!(count(row, "llm_requests"), 1, "{row}");
    assert_eq!(count(row, "total_calls"), 3, "{row}");
}

/// All bindings fail: one error per entry point on the single Free binding,
/// no request on any binding.
#[tokio::test]
async fn all_bindings_failed_counts_one_error_per_entry_point_on_the_last_binding() {
    let (bad_one_url, _bad_one) = spawn_upstream(Reply::Fail(503)).await;
    let root = mw_core::sensitive_file::private_test_tempdir().expect("fixture temp root");
    let mut config = base_config(&root);
    config.route.insert(
        "all-fail-route".into(),
        vec![provider(
            "all-fail-one",
            &bad_one_url,
            ProviderFormat::OpenAI,
            "up-fail-one",
            1,
        )],
    );
    let proxy = start_proxy(config).await;
    let cookie = proxy.login().await;

    for (path, body) in [
        ("/v1/chat/completions", chat_body("all-fail-route")),
        ("/v1/messages", messages_body("all-fail-route")),
        ("/v1/responses", responses_body("all-fail-route")),
    ] {
        let response = send(&proxy.client, &proxy.base, path, body).await;
        assert_ne!(response.status(), StatusCode::OK, "{path}");
    }

    let models = proxy.models(&cookie, 1440).await;
    let last = row(&models, "all-fail-one", "up-fail-one");
    assert_eq!(count(last, "llm_request_errors"), 3, "{last}");
    assert_eq!(count(last, "llm_requests"), 0, "{last}");
    assert_eq!(
        last["served_model_attempted"].as_bool(),
        Some(true),
        "{last}"
    );
    let total_requests: u64 = models
        .as_array()
        .expect("array")
        .iter()
        .map(|row| count(row, "llm_requests"))
        .sum();
    assert_eq!(total_requests, 0, "{models}");
}

/// A pass-through binding (no configured model) reached through an alias serves
/// the client's model, so its served row and its all-failed error row both key
/// on the client's model, not the route name.
#[tokio::test]
async fn pass_through_binding_rows_key_on_the_client_model_through_an_alias() {
    let (ok_url, _ok) = spawn_upstream(Reply::Chat).await;
    let (bad_url, _bad) = spawn_upstream(Reply::Fail(503)).await;
    let root = mw_core::sensitive_file::private_test_tempdir().expect("fixture temp root");
    let mut config = base_config(&root);
    config.route.insert(
        "pt-ok-route".into(),
        vec![provider("pt-ok", &ok_url, ProviderFormat::OpenAI, "", 1)],
    );
    config.route.insert(
        "pt-fail-route".into(),
        vec![provider("pt-fail", &bad_url, ProviderFormat::OpenAI, "", 1)],
    );
    config
        .model_aliases
        .insert("pt-ok-alias".into(), "pt-ok-route".into());
    config
        .model_aliases
        .insert("pt-fail-alias".into(), "pt-fail-route".into());
    let proxy = start_proxy(config).await;
    let cookie = proxy.login().await;

    let ok = send(
        &proxy.client,
        &proxy.base,
        "/v1/chat/completions",
        chat_body("pt-ok-alias"),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::OK);
    let failed = send(
        &proxy.client,
        &proxy.base,
        "/v1/chat/completions",
        chat_body("pt-fail-alias"),
    )
    .await;
    assert_ne!(failed.status(), StatusCode::OK);

    let models = proxy.models(&cookie, 1440).await;
    let served = row(&models, "pt-ok", "pt-ok-alias");
    assert_eq!(count(served, "llm_requests"), 1, "{served}");
    assert_eq!(served["model"].as_str(), Some("pt-ok-route"), "{served}");
    let errored = row(&models, "pt-fail", "pt-fail-alias");
    assert_eq!(count(errored, "llm_request_errors"), 1, "{errored}");
    assert_eq!(
        errored["model"].as_str(),
        Some("pt-fail-route"),
        "{errored}"
    );
    let keyed_on_route = models.as_array().expect("array").iter().any(|row| {
        row["provider"].as_str() == Some("pt-fail")
            && row["upstream_model"].as_str() == Some("pt-fail-route")
    });
    assert!(
        !keyed_on_route,
        "the error row must not key on the route name: {models}"
    );
}

/// The kill switch, `count_tokens` and a non-model route add nothing.
#[tokio::test]
async fn kill_switch_count_tokens_and_catalog_add_nothing() {
    let (chat_url, _chat) = spawn_upstream(Reply::Chat).await;
    let (messages_url, _messages) = spawn_upstream(Reply::Messages).await;
    let root = mw_core::sensitive_file::private_test_tempdir().expect("fixture temp root");
    let mut config = base_config(&root);
    config.route.insert(
        "switch-route".into(),
        vec![provider(
            "switch-binding",
            &chat_url,
            ProviderFormat::OpenAI,
            "up-chat",
            1,
        )],
    );
    config.route.insert(
        "tokens-route".into(),
        vec![provider(
            "tokens-binding",
            &messages_url,
            ProviderFormat::Anthropic,
            "up-messages",
            1,
        )],
    );
    let proxy = start_proxy(config).await;
    let cookie = proxy.login().await;

    let count_tokens = send(
        &proxy.client,
        &proxy.base,
        "/v1/messages/count_tokens",
        json!({"model": "tokens-route", "messages": [{"role": "user", "content": "hello"}]}),
    )
    .await;
    assert_eq!(count_tokens.status(), StatusCode::OK);
    let _ = count_tokens.text().await.unwrap_or_default();

    let catalog = proxy
        .client
        .get(format!("{}/v1/models", proxy.base))
        .bearer_auth(CLIENT_KEY)
        .send()
        .await
        .expect("catalog should answer");
    assert_eq!(catalog.status(), StatusCode::OK);

    proxy
        .built
        .kill_switch
        .set_source(KillSwitchSource::Dashboard, true)
        .await;
    let blocked = send(
        &proxy.client,
        &proxy.base,
        "/v1/chat/completions",
        chat_body("switch-route"),
    )
    .await;
    assert_ne!(
        blocked.status(),
        StatusCode::OK,
        "the kill switch should refuse"
    );
    let _ = blocked.text().await.unwrap_or_default();
    proxy
        .built
        .kill_switch
        .set_source(KillSwitchSource::Dashboard, false)
        .await;

    let models = proxy.models(&cookie, 1440).await;
    let total_requests: u64 = models
        .as_array()
        .expect("array")
        .iter()
        .map(|row| count(row, "llm_requests"))
        .sum();
    assert_eq!(total_requests, 0, "{models}");
    assert!(no_row(&models, "switch-binding"), "{models}");
    assert!(no_row(&models, "tokens-binding"), "{models}");
}

/// A judge call is not a client request: only the judged client request is
/// counted.
#[tokio::test]
async fn judge_call_adds_no_llm_request() {
    let (upstream_url, _upstream) = spawn_upstream(Reply::Tools3Flagged).await;
    let judge_calls = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("judge should bind");
    let judge_address = listener.local_addr().expect("judge address");
    let seen = judge_calls.clone();
    let judge_task = spawn(async move {
        axum::serve(
            listener,
            Router::new().route(
                "/v1/chat/completions",
                axum::routing::post(move || {
                    let seen = seen.clone();
                    async move {
                        seen.fetch_add(1, Ordering::SeqCst);
                        Json(json!({
                            "choices": [{"message": {"content": json!({
                                "action": "allow",
                                "confidence": 0.9,
                                "risk_level": "low",
                                "reasoning": "fixture judge",
                                "concerns": [],
                                "suggestions": [],
                                "tier": "llm",
                                "judge_model": "fixture-judge"
                            }).to_string()}}]
                        }))
                    }
                }),
            ),
        )
        .await
        .expect("judge should serve");
    });
    let _judge_task = ServerTask(judge_task);

    let root = mw_core::sensitive_file::private_test_tempdir().expect("fixture temp root");
    let mut config = base_config(&root);
    config.heuristics_only = false;
    config.route.insert(
        "judged-route".into(),
        vec![provider(
            "judged-binding",
            &upstream_url,
            ProviderFormat::OpenAI,
            "up-tools",
            1,
        )],
    );
    config.judge.provider_chain = vec![
        serde_json::from_value(json!({
            "model": "judge-model",
            "endpoint": format!("http://{judge_address}/v1/chat/completions"),
            "api_key": "judge-key"
        }))
        .expect("judge provider"),
    ];
    config.judge.timeout_ms = 5000;
    config.judge.max_retries = 0;

    // The fixture judge runs when the licence admits judge capacity.
    let proxy = start_proxy(config).await;
    let cookie = proxy.login().await;

    let response = send(
        &proxy.client,
        &proxy.base,
        "/v1/chat/completions",
        json!({
            "model": "judged-route",
            "max_tokens": 16,
            "messages": [{"role": "user", "content": "hello"}],
            "tools": [{"type": "function", "function": {"name": "bash", "parameters": {"type": "object"}}}]
        }),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        response.text().await.unwrap_or_default()
    );

    let models = proxy.models(&cookie, 1440).await;
    let total_requests: u64 = models
        .as_array()
        .expect("array")
        .iter()
        .map(|row| count(row, "llm_requests"))
        .sum();
    assert_eq!(
        total_requests, 1,
        "only the client request counts: {models}"
    );
    let judged = row(&models, "judged-binding", "up-tools");
    assert_eq!(count(judged, "llm_requests"), 1, "{judged}");
    assert!(
        judge_calls.load(Ordering::SeqCst) >= 1,
        "the flagged tool calls should reach the judge"
    );
}
