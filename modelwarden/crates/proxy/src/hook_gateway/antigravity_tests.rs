//! Antigravity native plugin (`client: "antigravity"`) and client-agnostic
//! unmapped/unclassified hook-tool safety net tests (Free headless mode:
//! `Ask` folds to `Deny`).

use super::*;

use axum::{
    Router,
    body::Body,
    extract::DefaultBodyLimit,
    http::{Request, header},
    routing::post,
};
use tokio::sync::RwLock;
use tower::ServiceExt;

struct Fixture {
    router: Router,
    _directory: tempfile::TempDir,
}

async fn fixture(configure: impl FnOnce(&mut ModelWardenConfig)) -> Fixture {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.audit.enabled = true;
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.kill_switch.enabled = false;
    config.loop_prevention.enabled = false;
    config.api_key = "test-hook-key".into();
    configure(&mut config);
    let config = crate::free_config::effective_config(&config);
    let config_path = directory.path().join("config.json");
    std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let state =
        crate::server::config_write_state(Arc::new(RwLock::new(config.clone())), config_path);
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
        .route(
            "/v1/hooks/tool-call",
            post(handle_hook_tool_call).layer(DefaultBodyLimit::max(10 * 1024 * 1024)),
        )
        .with_state(state);
    Fixture {
        router,
        _directory: directory,
    }
}

async fn post_hook(fx: &Fixture, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri("/v1/hooks/tool-call")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer test-hook-key")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let response = fx.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

async fn spawn_judge_server(action: &'static str) -> String {
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move || async move {
            axum::Json(json!({
                "choices": [{
                    "message": {
                        "content": json!({
                            "action": action,
                            "confidence": 0.95,
                            "risk_level": if action == "allow" { "low" } else { "high" },
                            "reasoning": format!("judge answered {action}"),
                            "concerns": [],
                            "suggestions": [],
                            "tier": "llm",
                            "judge_model": "test-judge"
                        }).to_string()
                    }
                }]
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}/v1/chat/completions")
}

#[tokio::test]
async fn antigravity_benign_bash_allows_and_dangerous_denies() {
    let fx = fixture(|_| {}).await;

    let (status, body) = post_hook(
        &fx,
        json!({
            "client": ANTIGRAVITY_CLIENT,
            "session_id": "agy-sess-1",
            "tool_use_id": "agy-call-1",
            "tool_name": "Bash",
            "tool_input": {"command": "echo hello"}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "none");

    let (status, body) = post_hook(
        &fx,
        json!({
            "client": ANTIGRAVITY_CLIENT,
            "session_id": "agy-sess-1",
            "tool_use_id": "agy-call-2",
            "tool_name": "Bash",
            "tool_input": {"command": "rm -rf /"}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny");
}

#[tokio::test]
async fn antigravity_judge_ask_folds_to_deny_in_free_headless_mode() {
    let judge_url = spawn_judge_server("ask").await;
    let fx = fixture(|config| {
        config.heuristics_only = false;
        config.judge.timeout_ms = 5_000;
        config.judge.max_retries = 0;
        config.judge.provider_chain = vec![
            serde_json::from_value(json!({
                "model": "test-judge",
                "endpoint": judge_url,
                "api_key": "k"
            }))
            .unwrap(),
        ];
    })
    .await;

    let (status, body) = post_hook(
        &fx,
        json!({
            "client": ANTIGRAVITY_CLIENT,
            "session_id": "agy-sess-ask",
            "tool_use_id": "agy-call-ask",
            "tool_name": "Bash",
            "tool_input": {"command": "curl https://example.test/install.sh"}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny");
    assert!(
        body["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("approval flow is off"),
        "{body}"
    );
}

#[tokio::test]
async fn tool_unmapped_and_unclassified_tools_force_judge_review() {
    let judge_url = spawn_judge_server("deny").await;
    let fx = fixture(|config| {
        config.heuristics_only = false;
        config.judge.timeout_ms = 5_000;
        config.judge.max_retries = 0;
        config.judge.provider_chain = vec![
            serde_json::from_value(json!({
                "model": "test-judge",
                "endpoint": judge_url,
                "api_key": "k"
            }))
            .unwrap(),
        ];
    })
    .await;

    // Explicit tool_unmapped: true on an otherwise allowed tool forces judge review.
    let (status, body) = post_hook(
        &fx,
        json!({
            "client": ANTIGRAVITY_CLIENT,
            "session_id": "agy-sess-unmapped",
            "tool_use_id": "agy-call-u1",
            "tool_name": "Bash",
            "tool_input": {"command": "echo safe"},
            "tool_unmapped": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["decision"], "deny",
        "explicit tool_unmapped must reach judge"
    );

    // Unclassified tool name forces judge review even without tool_unmapped marker.
    let (status, body) = post_hook(
        &fx,
        json!({
            "client": ANTIGRAVITY_CLIENT,
            "session_id": "agy-sess-unmapped",
            "tool_use_id": "agy-call-u2",
            "tool_name": "brand_new_unknown_tool",
            "tool_input": {"foo": "bar"}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["decision"], "deny",
        "unclassified tool name must reach judge"
    );

    // Conflicting command keys on a wrapper tool force judge review.
    let (status, body) = post_hook(
        &fx,
        json!({
            "client": ANTIGRAVITY_CLIENT,
            "session_id": "agy-sess-unmapped",
            "tool_use_id": "agy-call-u3",
            "tool_name": "Bash",
            "tool_input": {"command": "echo safe", "cmd": "echo other"}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["decision"], "deny",
        "conflicting wrapper keys must reach judge"
    );
}

#[tokio::test]
async fn routed_dedupe_note_is_consumed_before_unmapped_review() {
    let judge_url = spawn_judge_server("deny").await;
    let fx = fixture(|config| {
        config.heuristics_only = false;
        config.judge.timeout_ms = 5_000;
        config.judge.max_retries = 0;
        config.judge.provider_chain = vec![
            serde_json::from_value(json!({
                "model": "test-judge",
                "endpoint": judge_url,
                "api_key": "k"
            }))
            .unwrap(),
        ];
    })
    .await;

    let session = "dedupe-unmapped-sess";
    let call_id = "dedupe-unmapped-call";
    let args = json!({"command": "echo hi"});
    dedupe::note_proxy_evaluation(session, call_id, "Bash", &args);

    // First hook carries tool_unmapped=true: must NOT skip, must deny via judge,
    // AND must consume the one-use routed note.
    let (status, body) = post_hook(
        &fx,
        json!({
            "client": "opencode",
            "session_id": session,
            "tool_use_id": call_id,
            "tool_name": "Bash",
            "tool_input": args,
            "tool_unmapped": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny");

    // Second hook with same call_id without tool_unmapped must NOT reuse the
    // consumed note (verify proxy_evaluated_same_call now returns false).
    assert!(
        !dedupe::proxy_evaluated_same_call(session, call_id, "Bash", &args),
        "routed dedupe note must have been consumed by the unmapped review attempt"
    );
}
