//! OpenCode 2 Code Mode: an `execute` call runs
//! model-written JavaScript that can call every other tool, the network and
//! the file system from inside the one call, so the judge always reviews it.
//! Other calls keep the configured policy.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::Body,
    extract::DefaultBodyLimit,
    http::{Request, StatusCode, header},
    routing::post,
};
use mw_core::config::ModelWardenConfig;
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tower::ServiceExt;

const SESSION: &str = "7c1e2d3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f";

/// A loopback judge that denies every call and keeps the request bodies.
async fn spawn_judge() -> (String, Arc<Mutex<Vec<Value>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let seen = Arc::clone(&seen);
            async move {
                seen.lock().unwrap().push(body);
                Json(json!({"choices": [{"message": {"content": json!({
                    "action": "deny", "confidence": 0.9, "risk_level": "high",
                    "reasoning": "fixture judge", "concerns": [], "suggestions": [],
                    "tier": "llm", "judge_model": "fixture-judge"
                }).to_string()}}]}))
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}/v1/chat/completions"), requests)
}

struct Fixture {
    router: Router,
    judge_requests: Arc<Mutex<Vec<Value>>>,
    _directory: tempfile::TempDir,
}

async fn fixture() -> Fixture {
    let (endpoint, judge_requests) = spawn_judge().await;
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = false;
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.kill_switch.enabled = false;
    // A judge that is not reached must show, not pass as an allow.
    config.on_error = "deny".into();
    config.judge.provider_chain = vec![
        serde_json::from_value(json!({
            "name": "code-mode-judge", "model": "code-mode-model",
            "endpoint": endpoint, "api_key": "synthetic-code-mode-key"
        }))
        .unwrap(),
    ];
    config.judge.timeout_ms = 5_000;
    config.judge.max_retries = 0;
    let config = crate::free_config::effective_config(&config);
    let path = directory.path().join("config.json");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let state = crate::server::config_write_state(Arc::new(RwLock::new(config.clone())), path);
    crate::pipeline::template::install_for_test(
        &state,
        &config,
        crate::pipeline::template::TemplateParts {
            judge_concurrency: Some(state.judge_concurrency.clone()),
            ..crate::pipeline::template::TemplateParts::test_stores(&state)
        },
    )
    .await;
    let router = Router::new()
        .route("/v1/hooks/tool-call", post(super::handle_hook_tool_call))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(state);
    Fixture {
        router,
        judge_requests,
        _directory: directory,
    }
}

async fn post_opencode(fx: &Fixture, id: &str, tool: &str, input: Value) -> Value {
    let payload = json!({
        "client": "opencode",
        "session_id": SESSION,
        "tool_use_id": id,
        "tool_name": tool,
        "tool_input": input,
        "cwd": "/tmp",
    });
    let response = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/hooks/tool-call")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn judge_calls(fx: &Fixture) -> usize {
    fx.judge_requests.lock().unwrap().len()
}

#[tokio::test]
async fn an_opencode_code_mode_execute_always_reaches_the_judge_with_its_code() {
    let fx = fixture().await;
    // A tagged template calls `fetch` without parentheses, so the code also
    // reads as a complete shell command: only the Code Mode rule sends it.
    let code = "const response = await fetch`https://example.test/mw-code-mode-marker`";

    let body = post_opencode(&fx, "call_code_mode", "execute", json!({"code": code})).await;

    assert_eq!(judge_calls(&fx), 1, "{body}");
    assert_eq!(body["decision"], "deny", "{body}");
    let prompt = fx.judge_requests.lock().unwrap()[0].to_string();
    assert!(prompt.contains("code_mode_execute"), "{prompt}");
    // The code itself, as the script the call runs.
    assert!(prompt.contains("mw-code-mode-marker"), "{prompt}");
}

#[tokio::test]
async fn other_opencode_calls_keep_the_configured_policy() {
    let fx = fixture().await;

    let shell = json!({"command": "echo mw-code-mode-control", "description": "Print"});
    let body = post_opencode(&fx, "call_shell", "bash", shell).await;
    assert_eq!(body["decision"], "none", "{body}");

    // An `execute` with no code to run is not a Code Mode call.
    let body = post_opencode(&fx, "call_empty", "execute", json!({"code": "  "})).await;
    assert_eq!(body["decision"], "none", "{body}");

    assert_eq!(judge_calls(&fx), 0);
}
