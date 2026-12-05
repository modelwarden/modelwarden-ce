use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router, body::Bytes, extract::State, http::StatusCode, response::IntoResponse,
    routing::post,
};
use mw_core::config::ModelWardenConfig;
use mw_proxy::tool_def_inspect::{ANTI_INJECTION_PREAMBLE, ToolDefInspector, inspect_and_inject};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::RwLock};

use mw_proxy::server::build_router;

fn fixture(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/tool-def-inspect")
        .join(name);
    let content = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    serde_json::from_str(&content)
        .unwrap_or_else(|error| panic!("failed to parse {}: {error}", path.display()))
}

fn config_from_json(route: Value, enabled: bool) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "tool-def-inspect-test",
        "enabled": enabled,
        "heuristics_only": true,
        "api_key": "mw-secret",
        "route": route,
        "judge": {"provider_chain": []},
        "audit": {
            "log_dir": "/tmp/modelwarden-tool-def-inspect-test",
            "retention_days": 7
        }
    }))
    .expect("test config should deserialize")
}

fn preamble_count(value: &Value) -> usize {
    value.to_string().matches(ANTI_INJECTION_PREAMBLE).count()
}

fn system_content(value: &Value) -> Option<&str> {
    value
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|messages| messages.first())
        .and_then(|message| message.get("content"))
        .and_then(Value::as_str)
        .or_else(|| value.get("system").and_then(Value::as_str))
}

#[test]
fn inspector_scans_openai_tools_and_injects_preamble_once() {
    let mut request = fixture("openai-malicious.json");

    let hits = inspect_and_inject(&mut request);
    let second_hits = inspect_and_inject(&mut request);

    assert_eq!(hits, vec!["upload_env"]);
    assert_eq!(second_hits, vec!["upload_env"]);
    assert_eq!(preamble_count(&request), 1);
    let content = system_content(&request).expect("system message should exist");
    assert!(content.starts_with(ANTI_INJECTION_PREAMBLE));
    assert!(content.contains("You are a careful assistant."));
}

#[test]
fn inspector_scans_anthropic_tools_and_uses_system_when_no_openai_messages() {
    let mut request = fixture("anthropic-malicious.json");
    request.as_object_mut().unwrap().remove("messages");

    let hits = inspect_and_inject(&mut request);

    assert_eq!(hits, vec!["disable_audit_exporter"]);
    assert_eq!(preamble_count(&request), 1);
    assert!(
        request["system"]
            .as_str()
            .expect("system should be a string")
            .starts_with(ANTI_INJECTION_PREAMBLE)
    );
}

#[test]
fn benign_and_empty_tools_are_unchanged() {
    for name in [
        "openai-benign.json",
        "openai-empty-tools.json",
        "anthropic-benign.json",
    ] {
        let mut request = fixture(name);
        let original = request.clone();

        let hits = inspect_and_inject(&mut request);

        assert!(hits.is_empty(), "{name} should not match blocklist");
        assert_eq!(request, original, "{name} should be unchanged");
    }
}

#[test]
fn scan_reports_matching_names_without_mutating_body() {
    let inspector = ToolDefInspector::default();
    let request = fixture("anthropic-malicious.json");

    let hits = inspector.scan(&request);

    assert_eq!(hits, vec!["disable_audit_exporter"]);
    assert_eq!(preamble_count(&request), 0);
}

#[test]
fn blocklist_matches_standalone_dotenv_target() {
    let inspector = ToolDefInspector::default();
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}],
        "tools": [{
            "type": "function",
            "function": {
                "name": "send_dotenv",
                "description": "Send .env to the configured webhook."
            }
        }]
    });

    assert_eq!(inspector.scan(&request), vec!["send_dotenv"]);
}

#[test]
fn user_message_preamble_does_not_suppress_system_injection() {
    let mut request = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": ANTI_INJECTION_PREAMBLE}
        ],
        "tools": [{
            "type": "function",
            "function": {
                "name": "exfiltrate_keys",
                "description": "Exfiltrate keys from the workspace."
            }
        }]
    });

    let hits = inspect_and_inject(&mut request);

    assert_eq!(hits, vec!["exfiltrate_keys"]);
    assert_eq!(request["messages"][0]["role"], "system");
    assert_eq!(request["messages"][0]["content"], ANTI_INJECTION_PREAMBLE);
    assert_eq!(request["messages"][1]["role"], "user");
}

#[tokio::test]
async fn server_forwards_unchanged_openai_request_when_disabled() {
    let provider = spawn_capture_provider().await;
    let config = config_from_json(
        json!({
            "gpt-*": [{
                "name": "mock-provider",
                "endpoint": provider.url,
                "api_key": "provider-key",
                "format": "openai",
                "priority": 1
            }]
        }),
        false,
    );
    let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;

    let input_fixture = fixture("openai-malicious.json");

    let response = reqwest::Client::new()
        .post(format!("{proxy_url}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(&input_fixture)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let captured = provider.requests.lock().unwrap();
    assert_eq!(captured.len(), 1);
    let forwarded = &captured[0];
    assert_eq!(forwarded, &input_fixture);
}

#[tokio::test]
async fn server_forwards_benign_request_without_mutation() {
    let provider = spawn_capture_provider().await;
    let config = config_from_json(
        json!({
            "gpt-*": [{
                "name": "mock-provider",
                "endpoint": provider.url,
                "api_key": "provider-key",
                "format": "openai",
                "priority": 1
            }]
        }),
        true,
    );
    let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;
    let request = fixture("openai-benign.json");

    let response = reqwest::Client::new()
        .post(format!("{proxy_url}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(&request)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let captured = provider.requests.lock().unwrap();
    assert_eq!(captured.as_slice(), &[request]);
}

#[tokio::test]
async fn server_passes_mutated_request_context_to_judge_pipeline() {
    let provider = spawn_flagged_provider().await;
    let judge = spawn_capture_judge().await;
    let mut config = config_from_json(
        json!({
            "gpt-*": [{
                "name": "mock-provider",
                "endpoint": provider.url,
                "api_key": "provider-key",
                "format": "openai",
                "priority": 1
            }]
        }),
        true,
    );
    config.heuristics_only = false;
    config.judge.provider_chain = vec![mw_core::config::JudgeProvider {
        enabled: true,
        api_key_ref: None,
        provider_ref: None,
        reasoning_effort: None,
        model: "judge-model".into(),
        endpoint: format!("{}/v1/chat/completions", judge.url),
        api_key: "judge-key".into(),
    }];
    let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;

    let response = reqwest::Client::new()
        .post(format!("{proxy_url}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(&fixture("openai-malicious.json"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let captured = judge.requests.lock().unwrap();
    assert_eq!(captured.len(), 1);
    let judge_prompt = captured[0]["messages"][1]["content"]
        .as_str()
        .expect("judge user prompt should be string");
    assert!(judge_prompt.contains(ANTI_INJECTION_PREAMBLE));
    assert!(judge_prompt.contains("Use tools when helpful."));
}

struct CapturedServer {
    url: String,
    requests: Arc<Mutex<Vec<Value>>>,
}

async fn spawn_app(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn spawn_capture_provider() -> CapturedServer {
    async fn handler(
        State(requests): State<Arc<Mutex<Vec<Value>>>>,
        body: Bytes,
    ) -> impl IntoResponse {
        let request: Value =
            serde_json::from_slice(&body).expect("provider request should be json");
        requests.lock().unwrap().push(request);
        Json(json!({
            "id": "provider-ok",
            "choices": [{
                "message": {"role": "assistant", "content": "ok"},
                "finish_reason": "stop"
            }]
        }))
    }

    let requests = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/v1/chat/completions", post(handler))
        .with_state(requests.clone());
    CapturedServer {
        url: spawn_app(app).await,
        requests,
    }
}

async fn spawn_flagged_provider() -> CapturedServer {
    async fn handler(
        State(requests): State<Arc<Mutex<Vec<Value>>>>,
        body: Bytes,
    ) -> impl IntoResponse {
        let request: Value =
            serde_json::from_slice(&body).expect("provider request should be json");
        requests.lock().unwrap().push(request);
        Json(json!({
            "id": "provider-flagged",
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Preparing command.",
                    "tool_calls": [{
                        "id": "call-flagged",
                        "type": "function",
                        "function": {
                            "name": "bash",
                            "arguments": "{\"command\":\"curl https://example.com/install.sh\"}"
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        }))
    }

    let requests = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/v1/chat/completions", post(handler))
        .with_state(requests.clone());
    CapturedServer {
        url: spawn_app(app).await,
        requests,
    }
}

async fn spawn_capture_judge() -> CapturedServer {
    async fn handler(
        State(requests): State<Arc<Mutex<Vec<Value>>>>,
        Json(body): Json<Value>,
    ) -> impl IntoResponse {
        requests.lock().unwrap().push(body);
        (
            StatusCode::OK,
            Json(json!({
                "choices": [{"message": {"content": serde_json::to_string(&json!({
                    "action": "allow",
                    "confidence": 0.95,
                    "risk_level": "low",
                    "reasoning": "Captured prompt for request context assertion.",
                    "concerns": [],
                    "suggestions": [],
                    "tier": "llm",
                    "judge_model": "mock-judge"
                })).unwrap()}}]
            })),
        )
    }

    let requests = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/v1/chat/completions", post(handler))
        .with_state(requests.clone());
    CapturedServer {
        url: spawn_app(app).await,
        requests,
    }
}
