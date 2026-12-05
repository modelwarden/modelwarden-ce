use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use axum::{Json, Router, response::IntoResponse, routing::post};
use mw_core::{
    config::ModelWardenConfig,
    sensitive_file::{private_test_tempdir, write_sensitive_file_sync},
};
use mw_proxy::{
    free_config::validate_startup,
    server::{build_router, build_router_with_config_path_and_listener},
};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::RwLock};

const CLIENT_KEY: &str = "free-native-admission-fixture";
const LEGACY_GRACE_NOTICE: &str =
    "[ModelWarden license grace expired: protection is degraded until heartbeat succeeds.]";

fn serve(listener: TcpListener, router: Router) -> String {
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{address}")
}

async fn spawn_app(router: Router) -> String {
    serve(TcpListener::bind("127.0.0.1:0").await.unwrap(), router)
}

async fn dangerous_response() -> impl IntoResponse {
    Json(json!({
        "id": "chatcmpl-license-test",
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "Preparing command.",
                "tool_calls": [{
                    "id": "call-danger",
                    "type": "function",
                    "function": {
                        "name": "bash",
                        "arguments": "{\"command\":\"rm -rf /\"}"
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    }))
}

fn fixture_config(provider_url: &str, directory: &Path) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "free-native-admission-test",
        "enabled": true,
        "heuristics_only": true,
        "api_key": CLIENT_KEY,
        "route": {
            "gpt-*": [{
                "name": "mock-provider",
                "endpoint": provider_url,
                "api_key": "provider-key",
                "format": "openai",
                "priority": 1
            }]
        },
        "judge": {"provider_chain": []},
        "audit": {"log_dir": directory.join("audit"), "retention_days": 7},
        "logging": {"folder": directory.join("logs")},
    }))
    .expect("test config should deserialize")
}

async fn send_chat(proxy_url: &str, session_id: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{proxy_url}/v1/chat/completions"))
        .bearer_auth(CLIENT_KEY)
        .header("x-modelwarden-session", session_id)
        .json(&json!({"model": "gpt-4o", "messages": []}))
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn native_safety_pipeline_blocks_without_putting_legacy_notices_in_output() {
    let directory = private_test_tempdir().unwrap();
    let provider =
        spawn_app(Router::new().route("/v1/chat/completions", post(dangerous_response))).await;
    let config = fixture_config(&provider, directory.path());
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;
    let response_body: Value = send_chat(&proxy, "native-safety")
        .await
        .json()
        .await
        .unwrap();

    assert!(
        response_body
            .pointer("/choices/0/message/tool_calls")
            .is_some()
    );
    assert!(
        response_body
            .to_string()
            .contains("[Tool call BLOCKED by ModelWarden]")
    );
    let content = response_body
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(!content.contains(LEGACY_GRACE_NOTICE));
}

#[tokio::test]
async fn native_free_requests_are_rate_limited() {
    let directory = private_test_tempdir().unwrap();
    let provider =
        spawn_app(Router::new().route("/v1/chat/completions", post(dangerous_response))).await;
    let mut config = fixture_config(&provider, directory.path());
    config.rate_limit.requests_per_minute = 1;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;

    let first = send_chat(&proxy, "free-rate-session").await;
    let second = send_chat(&proxy, "free-rate-session").await;

    assert_eq!(first.status(), reqwest::StatusCode::OK);
    assert_eq!(second.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn actual_listener_host_controls_native_startup_and_loopback_serving() {
    let directory = private_test_tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let provider = spawn_app(Router::new().route(
        "/v1/chat/completions",
        post({
            let calls = calls.clone();
            move || {
                let calls = calls.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    dangerous_response().await.into_response()
                }
            }
        }),
    ))
    .await;
    let mut config = fixture_config(&provider, directory.path());
    config.proxy.host = "127.0.0.1".into();
    assert_eq!(
        validate_startup(&config, "0.0.0.0").unwrap_err(),
        vec!["Free edition accepts only loopback listeners".to_owned()]
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "no provider request before admission"
    );

    config.proxy.host = "0.0.0.0".into();
    validate_startup(&config, "127.0.0.1").unwrap();
    let path = directory.path().join("config.json");
    write_sensitive_file_sync(&path, &serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let built = build_router_with_config_path_and_listener(
        Arc::new(RwLock::new(config)),
        path,
        "127.0.0.1",
    );
    assert!(built.client_key_ready);
    assert!(built.operator_auth_ready);
    built.start_bound_listener(address, false).await.unwrap();
    let proxy = serve(listener, built.router.clone());
    assert_eq!(
        reqwest::get(format!("{proxy}/health"))
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        send_chat(&proxy, "local-free").await.status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
