//! `prompt_caching.*` works end to end (owner Worker/Settings-All #2352: saved settings must work): a large
//! request a Messages client sends through a route to an Anthropic Messages upstream arrives there with
//! explicit `cache_control` breakpoints when the setting is on, and untouched when it is off, below the
//! threshold, or when the client placed its own marker.
//!
//! The published plan is process-wide, so the scenarios run in one test, one after another. Helpers
//! replicate the file-local pattern of `thinking_wire_test.rs`.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::State,
    response::{IntoResponse, Response},
    routing::post,
};
use mw_core::config::{ModelWardenConfig, PromptCachingConfig};
use serde_json::{Value, json};
use tokio::sync::RwLock;

use mw_proxy::server::build_router as activated_router;

#[derive(Clone)]
struct UpstreamCapture {
    requests: Arc<Mutex<Vec<Value>>>,
}

async fn messages_handler(
    State(state): State<UpstreamCapture>,
    Json(body): Json<Value>,
) -> Response {
    state.requests.lock().unwrap().push(body);
    Json(json!({
        "id": "msg-prompt-caching-test",
        "type": "message",
        "role": "assistant",
        "model": "claude-fixture",
        "content": [{"type": "text", "text": "ok"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 10, "output_tokens": 1}
    }))
    .into_response()
}

async fn spawn_messages_upstream() -> (String, UpstreamCapture) {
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
                .route("/v1/messages", post(messages_handler))
                .with_state(state),
        )
        .await
        .unwrap();
    });
    (format!("http://{addr}"), capture)
}

/// One route `cache-route` with one Anthropic (Messages) binding.
fn build_config(endpoint: &str) -> ModelWardenConfig {
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "prompt-caching-test",
        "enabled": true,
        "api_key": "mw-secret",
        "route": {"cache-route": [{"provider_ref": "anthropic", "priority": 1}]},
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": false,
            "log_dir": "/tmp/modelwarden-prompt-caching-test",
            "retention_days": 7
        }
    }))
    .unwrap();
    config.provider_accounts = [(
        "anthropic".to_string(),
        serde_json::from_value(json!({
            "api_key": "provider-key",
            "transports": {
                "chat": {
                    "endpoint": endpoint,
                    "format": "anthropic",
                    "auth_style": "x_api_key"
                }
            }
        }))
        .unwrap(),
    )]
    .into_iter()
    .collect();
    config.provider_models = [(
        "anthropic".to_string(),
        serde_json::from_value(json!({
            "account_ref": "anthropic",
            "transport_ref": "chat",
            "model": "claude-opus-5-5"
        }))
        .unwrap(),
    )]
    .into_iter()
    .collect();
    config.upstream_retry.enabled = false;
    config
}

async fn spawn_proxy(config: ModelWardenConfig) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = activated_router(Arc::new(RwLock::new(config)));
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

fn conversation() -> Value {
    json!({
        "model": "cache-route",
        "max_tokens": 64,
        "system": "You are a careful coding agent working in a large repository; read before you edit.",
        "messages": [
            {"role": "user", "content": "Read the module and summarise what it does."},
            {"role": "assistant", "content": [{"type": "text", "text": "It parses the configuration."}]},
            {"role": "user", "content": "Now explain the second function in detail, please."}
        ]
    })
}

async fn post_messages(proxy: &str, body: &Value) {
    let response = reqwest::Client::new()
        .post(format!("{proxy}/v1/messages"))
        .bearer_auth("mw-secret")
        .header("x-api-key", "mw-secret")
        .header("anthropic-version", "2023-06-01")
        .json(body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    assert!(
        status.is_success(),
        "{status}: {}",
        response.text().await.unwrap_or_default()
    );
}

async fn last_sent(capture: &UpstreamCapture) -> Value {
    capture
        .requests
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("an upstream call")
}

fn markers(value: &Value) -> usize {
    match value {
        Value::Object(map) => {
            usize::from(map.contains_key("cache_control"))
                + map.values().map(markers).sum::<usize>()
        }
        Value::Array(items) => items.iter().map(markers).sum(),
        _ => 0,
    }
}

#[tokio::test]
async fn prompt_caching_follows_its_settings_on_the_way_to_a_messages_upstream() {
    let (endpoint, capture) = spawn_messages_upstream().await;
    let setting =
        |enabled: bool, min_token_threshold: u32, defer_to_client: bool| PromptCachingConfig {
            enabled,
            min_token_threshold,
            ttl: Default::default(),
            defer_to_client,
            ..Default::default()
        };
    let spawn_with = |prompt_caching: PromptCachingConfig| {
        let endpoint = endpoint.clone();
        async move {
            let mut config = build_config(&endpoint);
            config.prompt_caching = prompt_caching;
            spawn_proxy(config).await
        }
    };

    // On, above the threshold: the prefix and the conversation get a breakpoint each.
    let proxy = spawn_with(setting(true, 10, true)).await;
    post_messages(&proxy, &conversation()).await;
    let sent = last_sent(&capture).await;
    assert_eq!(
        sent["system"][0]["cache_control"],
        json!({"type": "ephemeral"}),
        "{sent}"
    );
    assert_eq!(sent["system"][0]["text"], conversation()["system"]);
    assert_eq!(
        sent["messages"][2]["content"][0]["cache_control"],
        json!({"type": "ephemeral"}),
        "{sent}"
    );
    assert_eq!(markers(&sent), 2, "{sent}");
    assert!(
        sent.get("cache_control").is_none(),
        "never the top-level field: {sent}"
    );

    // Off: nothing added.
    let proxy = spawn_with(setting(false, 10, true)).await;
    post_messages(&proxy, &conversation()).await;
    assert_eq!(markers(&last_sent(&capture).await), 0);

    // On, but the request is below the threshold: nothing added.
    let proxy = spawn_with(setting(true, 1_000_000, true)).await;
    post_messages(&proxy, &conversation()).await;
    assert_eq!(markers(&last_sent(&capture).await), 0);

    // With 1h TTL configured, prefix and conversation breakpoints carry "ttl": "1h".
    let mut one_hour = setting(true, 10, true);
    one_hour.ttl = mw_core::config::AnthropicCacheTtl::OneHour;
    let proxy = spawn_with(one_hour).await;
    post_messages(&proxy, &conversation()).await;
    let sent = last_sent(&capture).await;
    assert_eq!(
        sent["system"][0]["cache_control"],
        json!({"type": "ephemeral", "ttl": "1h"}),
        "{sent}"
    );
    assert_eq!(
        sent["messages"][2]["content"][0]["cache_control"],
        json!({"type": "ephemeral", "ttl": "1h"}),
        "{sent}"
    );
    assert_eq!(markers(&sent), 2, "{sent}");

    // With 1h TTL and defer_to_client = false, an earlier 5m/untagged client marker clamps the
    // injected trailing breakpoint to 5m so Anthropic's monotonic TTL rule holds.
    let mut one_hour_nodefer = setting(true, 10, false);
    one_hour_nodefer.ttl = mw_core::config::AnthropicCacheTtl::OneHour;
    let proxy = spawn_with(one_hour_nodefer).await;
    let mut client_5m = conversation();
    client_5m["system"] =
        json!([{"type": "text", "text": "fixed prefix", "cache_control": {"type": "ephemeral"}}]);
    post_messages(&proxy, &client_5m).await;
    let sent = last_sent(&capture).await;
    assert_eq!(
        sent["system"][0]["cache_control"],
        json!({"type": "ephemeral"})
    );
    assert_eq!(
        sent["messages"][2]["content"][0]["cache_control"],
        json!({"type": "ephemeral"}),
        "must clamp trailing injected breakpoint to 5m after client 5m: {sent}"
    );
    assert_eq!(markers(&sent), 2, "{sent}");

    // The client placed its own marker and the proxy defers: exactly the client's marker arrives.
    let proxy = spawn_with(setting(true, 10, true)).await;
    let mut own = conversation();
    own["system"] = json!([{"type": "text", "text": "fixed prefix", "cache_control": {"type": "ephemeral", "ttl": "1h"}}]);
    post_messages(&proxy, &own).await;
    let sent = last_sent(&capture).await;
    assert_eq!(markers(&sent), 1, "{sent}");
    assert_eq!(sent["system"][0]["cache_control"]["ttl"], "1h");
}

/// The same settings through the real `mw-proxy` binary: the plan it publishes at start, then the one it publishes
/// each time the config file watcher applies a saved edit (no restart). Every step changes the expected outcome and
/// the test waits for it, so each step proves its edit was applied.
#[cfg(unix)]
#[tokio::test]
async fn the_real_proxy_applies_prompt_caching_at_start_and_after_each_saved_edit() {
    let (endpoint, capture) = spawn_messages_upstream().await;
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("config.json");
    let home = dir.path().join("home");
    for private in [&home, &dir.path().join("run")] {
        mw_core::sensitive_file::create_private_directory(private).unwrap();
    }
    let mut config = build_config(&endpoint);
    config.heuristics_only = true;
    config.audit.log_dir = dir.path().join("audits").to_string_lossy().into_owned();
    config.logging.folder = dir.path().join("logs").to_string_lossy().into_owned();
    config.audit_chain.signing_key_path =
        dir.path().join("audit-key").to_string_lossy().into_owned();
    config.prompt_caching = PromptCachingConfig {
        enabled: true,
        min_token_threshold: 10,
        ttl: Default::default(),
        defer_to_client: true,
        ..Default::default()
    };
    mw_core::sensitive_file::write_sensitive_file_sync(
        &path,
        &serde_json::to_vec_pretty(&config).unwrap(),
    )
    .unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let stderr = dir.path().join("stderr.log");
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_mw-proxy"))
        .arg("--config")
        .arg(&path)
        .args(["--host", "127.0.0.1", "--port", &port.to_string()])
        .current_dir(dir.path())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("XDG_RUNTIME_DIR", dir.path().join("run"))
        .env_remove("RUST_LOG")
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&stderr).unwrap())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let proxy = format!("http://127.0.0.1:{port}");
    let diagnosis = || std::fs::read_to_string(&stderr).unwrap_or_default();
    let mut up = false;
    for _ in 0..120 {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("mw-proxy exited {status}: {}", diagnosis());
        }
        if reqwest::get(format!("{proxy}/health"))
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            up = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(up, "mw-proxy never became healthy: {}", diagnosis());

    let plain = conversation();
    let mut own = conversation();
    own["system"] = json!([{"type": "text", "text": "fixed prefix", "cache_control": {"type": "ephemeral", "ttl": "1h"}}]);

    // Published at start: on, min 10, deferring.
    let sent = sent_with_markers(&proxy, &capture, &plain, 2).await;
    assert_eq!(
        sent["system"][0]["cache_control"],
        json!({"type": "ephemeral"}),
        "{sent}"
    );
    save_prompt_caching(&path, json!({"min_token_threshold": 1_000_000}));
    sent_with_markers(&proxy, &capture, &plain, 0).await;
    save_prompt_caching(&path, json!({"min_token_threshold": 10}));
    sent_with_markers(&proxy, &capture, &plain, 2).await;
    save_prompt_caching(&path, json!({"enabled": false}));
    sent_with_markers(&proxy, &capture, &plain, 0).await;
    save_prompt_caching(&path, json!({"enabled": true}));
    let sent = sent_with_markers(&proxy, &capture, &own, 1).await;
    assert_eq!(
        sent["system"][0]["cache_control"]["ttl"], "1h",
        "the client's marker arrives as sent"
    );
    save_prompt_caching(&path, json!({"defer_to_client": false}));
    let sent = sent_with_markers(&proxy, &capture, &own, 2).await;
    assert_eq!(sent["system"][0]["cache_control"]["ttl"], "1h", "{sent}");
    assert_eq!(
        sent["messages"][2]["content"][0]["cache_control"],
        json!({"type": "ephemeral"}),
        "{sent}"
    );

    save_prompt_caching(&path, json!({"ttl": "1h"}));
    let mut seen_1h = false;
    for _ in 0..120 {
        post_messages(&proxy, &own).await;
        let sent = last_sent(&capture).await;
        if sent["messages"][2]["content"][0]["cache_control"]
            == json!({"type": "ephemeral", "ttl": "1h"})
        {
            seen_1h = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(
        seen_1h,
        "config watcher never switched trailing marker to 1h"
    );

    child.kill().await.unwrap();
}

/// Edits the `prompt_caching` section of the config file in place, as a person editing the file would.
#[cfg(unix)]
fn save_prompt_caching(path: &std::path::Path, patch: Value) {
    let mut config: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    for (key, value) in patch.as_object().unwrap() {
        config["prompt_caching"][key] = value.clone();
    }
    std::fs::write(path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
}

/// Sends `body` until the upstream receives it with `expected` markers (the watcher applies an edit within seconds),
/// and returns what the upstream received.
#[cfg(unix)]
async fn sent_with_markers(
    proxy: &str,
    capture: &UpstreamCapture,
    body: &Value,
    expected: usize,
) -> Value {
    let mut seen = Vec::new();
    for _ in 0..120 {
        post_messages(proxy, body).await;
        let sent = last_sent(capture).await;
        if markers(&sent) == expected {
            return sent;
        }
        seen.push(markers(&sent));
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("never {expected} markers; saw {seen:?}");
}
