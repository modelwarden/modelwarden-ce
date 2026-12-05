//! Root client-key acceptance against owned upstream and dashboard receivers.
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use futures::{SinkExt, StreamExt};
use mw_core::{
    client_credentials::PreparedClientKey,
    config::{ModelWardenConfig, ProviderConfig},
    credentials::SecretReference,
    types::ProviderFormat,
};
use mw_proxy::server::{RouterBuildResult, build_router_with_config_path_and_kill_switch};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tempfile::TempDir;
use tokio::sync::{Notify, RwLock};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
use tower::ServiceExt;

const CLIENT_A: &str = "B1_CLIENT_A_CANARY";
const CLIENT_B: &str = "B1_CLIENT_B_CANARY";
const PROVIDER: &str = "B1_PROVIDER_CANARY";
const PASSWORD: &str = "B1_DASHBOARD_PASSWORD_CANARY";
const MODEL: &str = "client-key-fixture";
const WAIT: Duration = Duration::from_secs(10);

struct ServerTask(tokio::task::JoinHandle<()>);
impl Drop for ServerTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone, Default)]
struct Receiver {
    receipts: Arc<Mutex<Vec<(HeaderMap, Value)>>>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
}
async fn upstream(
    State(state): State<Receiver>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    state.receipts.lock().unwrap().push((headers, body.clone()));
    if body.get("hold").and_then(Value::as_bool) == Some(true) {
        state.entered.notify_one();
        state.release.notified().await;
    }
    if body["stream"] == true {
        let chunk = json!({"id":"chatcmpl-client-key","object":"chat.completion.chunk","created":1,"model":MODEL,
            "choices":[{"index":0,"delta":{"role":"assistant","content":"credential fixture ok"},"finish_reason":null}]});
        let end = json!({"id":"chatcmpl-client-key","object":"chat.completion.chunk","created":1,"model":MODEL,
            "choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}});
        return (
            [(header::CONTENT_TYPE, "text/event-stream")],
            format!("data: {chunk}\n\ndata: {end}\n\ndata: [DONE]\n\n"),
        )
            .into_response();
    }
    Json(json!({"id":"chatcmpl-client-key", "object":"chat.completion", "created":1, "model":MODEL,
        "choices":[{"index":0,"message":{"role":"assistant","content":"credential fixture ok"},"finish_reason":"stop"}],
        "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}})).into_response()
}
async fn spawn(router: Router) -> (String, ServerTask) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    (
        base,
        ServerTask(tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        })),
    )
}
fn secret(path: &Path, value: &str) {
    std::fs::write(path, value).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}
fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(WAIT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}
fn admin_token() -> String {
    format!("{:x}", Sha256::digest(PASSWORD.as_bytes()))
}

struct World {
    directory: TempDir,
    config: ModelWardenConfig,
    built: RouterBuildResult,
    receiver: Receiver,
    base: String,
    _upstream: ServerTask,
    _proxy: ServerTask,
}
impl World {
    async fn native() -> Self {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let key_path = directory.path().join("client.secret");
        secret(&key_path, CLIENT_A);
        let receiver = Receiver::default();
        let (endpoint, upstream) = spawn(
            Router::new()
                .route("/v1/chat/completions", post(upstream))
                .with_state(receiver.clone()),
        )
        .await;
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = false;
        config.audit.enabled = false;
        config.audit.log_dir = directory.path().join("audit").display().to_string();
        config.logging.folder = directory.path().join("logs").display().to_string();
        config.dashboard.password = PASSWORD.into();
        config.dashboard.config_file_path = Some(directory.path().join("config.json"));
        config.api_key_ref = Some(SecretReference::File { path: key_path });
        config.route.insert(
            MODEL.into(),
            vec![ProviderConfig {
                name: "client-peer".into(),
                endpoint,
                api_key: PROVIDER.into(),
                format: ProviderFormat::OpenAI,
                model: MODEL.into(),
                ..ProviderConfig::default()
            }],
        );
        std::fs::write(
            directory.path().join("config.json"),
            serde_json::to_vec_pretty(&config).unwrap(),
        )
        .unwrap();
        let built = build_router_with_config_path_and_kill_switch(
            Arc::new(RwLock::new(config.clone())),
            directory.path().join("config.json"),
        );
        assert!(built.client_key_ready && built.operator_auth_ready);
        let (base, proxy) = spawn(built.router.clone()).await;
        Self {
            directory,
            config,
            built,
            receiver,
            base,
            _upstream: upstream,
            _proxy: proxy,
        }
    }
    async fn request(&self, path: &str, key: Option<&str>, hold: bool) -> reqwest::Response {
        let body = match path {
            "/v1/messages" => {
                json!({"model":MODEL,"max_tokens":20,"messages":[{"role":"user","content":"fixture"}]})
            }
            "/v1/responses" => json!({"model":MODEL,"input":"fixture"}),
            _ => {
                json!({"model":MODEL,"messages":[{"role":"user","content":"fixture"}],"hold":hold})
            }
        };
        let mut request = client().post(format!("{}{path}", self.base)).json(&body);
        if let Some(key) = key {
            request = if path == "/v1/messages" {
                request.header("x-api-key", key)
            } else {
                request.bearer_auth(key)
            };
        }
        request.send().await.unwrap()
    }
    async fn publish_prepared_client_key(&self) {
        let prepared = PreparedClientKey::prepare(&self.config).await.unwrap();
        let _config = self.built.config.write().await;
        self.built.state.client_key.apply(prepared);
    }

    fn count(&self) -> usize {
        self.receiver.receipts.lock().unwrap().len()
    }
}

#[tokio::test]
async fn prepared_key_publication_preserves_in_flight_requests() {
    let world = World::native().await;
    let held = world.request("/v1/chat/completions", Some(CLIENT_A), true);
    tokio::pin!(held);
    tokio::select! { _=world.receiver.entered.notified()=>{}, _=&mut held=>panic!("held request completed early"), _=tokio::time::sleep(WAIT)=>panic!("receiver did not see admitted request") }
    secret(&world.directory.path().join("client.secret"), CLIENT_B);
    assert_eq!(
        world
            .request("/v1/chat/completions", Some(CLIENT_B), false)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    world.publish_prepared_client_key().await;
    let count = world.count();
    assert_eq!(
        world
            .request("/v1/chat/completions", Some(CLIENT_A), false)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(world.count(), count);
    assert_eq!(
        world
            .request("/v1/chat/completions", Some(CLIENT_B), false)
            .await
            .status(),
        StatusCode::OK
    );
    world.receiver.release.notify_one();
    assert_eq!(
        tokio::time::timeout(WAIT, &mut held)
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert!(world.built.config.read().await.api_key.is_empty());
    assert!(world.built.error_store.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unavailable_reference_rejects_preparation_and_startup_without_disabling_current_auth() {
    let world = World::native().await;
    std::fs::remove_file(world.directory.path().join("client.secret")).unwrap();
    let path = world.directory.path().join("config.json");
    let before = std::fs::read(&path).unwrap();
    // Requests use the admitted immutable snapshot even when its source is gone.
    assert_eq!(
        world
            .request("/v1/chat/completions", Some(CLIENT_A), false)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        world
            .request("/v1/chat/completions", None, false)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let error = PreparedClientKey::prepare(&world.config)
        .await
        .expect_err("a missing client key reference must fail preparation");
    assert!(!error.to_string().contains(CLIENT_A));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        world
            .request("/v1/chat/completions", Some(CLIENT_A), false)
            .await
            .status(),
        StatusCode::OK
    );
    // Keep the original router alive to prove its admitted authentication is
    // preserved, but give this separate startup attempt its own config identity.
    // Reusing `path` would compete for the first router's MCP owner socket and
    // introduce an unrelated listener failure into this credential test.
    let startup_path = world.directory.path().join("failed-startup-config.json");
    let mut startup_config = world.config.clone();
    startup_config.dashboard.config_file_path = Some(startup_path.clone());
    let startup_bytes = serde_json::to_vec_pretty(&startup_config).unwrap();
    std::fs::write(&startup_path, &startup_bytes).unwrap();
    let failed = build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(startup_config)),
        startup_path.clone(),
    );
    assert!(!failed.client_key_ready);
    assert!(failed.operator_auth_ready);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(std::fs::read(&startup_path).unwrap(), startup_bytes);
    {
        let reports = failed.error_store.lock().unwrap();
        assert_eq!(
            reports.len(),
            1,
            "startup reports: {:?}",
            reports.all(0, 10)
        );
        assert_eq!(
            reports.all(0, 1)[0].fingerprint.as_deref(),
            Some("client_key:startup")
        );
    }
    let response = failed
        .router
        .oneshot(
            axum::http::Request::post("/v1/chat/completions")
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({"model":MODEL,"messages":[]}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn websocket_checks_referenced_key_at_upgrade_and_again_after_rotation() {
    let world = World::native().await;
    let url = format!(
        "{}/v1/responses",
        world.base.replacen("http://", "ws://", 1)
    );
    let mut bad = url.clone().into_client_request().unwrap();
    bad.headers_mut()
        .insert(header::AUTHORIZATION, "Bearer wrong".parse().unwrap());
    let error = tokio::time::timeout(WAIT, tokio_tungstenite::connect_async(bad))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error,tokio_tungstenite::tungstenite::Error::Http(response) if response.status()==StatusCode::UNAUTHORIZED)
    );
    assert_eq!(world.count(), 0);
    let mut request = url.into_client_request().unwrap();
    request.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {CLIENT_A}").parse().unwrap(),
    );
    let (mut websocket, _) = tokio::time::timeout(WAIT, tokio_tungstenite::connect_async(request))
        .await
        .unwrap()
        .unwrap();
    let event = json!({"type":"response.create","model":MODEL,"input":"fixture"}).to_string();
    websocket
        .send(Message::Text(event.clone().into()))
        .await
        .unwrap();
    let completed = tokio::time::timeout(WAIT, async {
        for _ in 0..32 {
            let text = websocket
                .next()
                .await
                .unwrap()
                .unwrap()
                .into_text()
                .unwrap();
            let event: Value = serde_json::from_str(&text).unwrap();
            assert_ne!(event["type"], "error", "{event}");
            if event["type"] == "response.completed" {
                return event;
            }
        }
        panic!("bounded fixture did not finish");
    })
    .await
    .unwrap();
    assert!(
        completed.to_string().contains("credential fixture ok"),
        "{completed}"
    );
    secret(&world.directory.path().join("client.secret"), CLIENT_B);
    world.publish_prepared_client_key().await;
    let count = world.count();
    websocket.send(Message::Text(event.into())).await.unwrap();
    let rejected = tokio::time::timeout(WAIT, websocket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    let rejected: Value = serde_json::from_str(&rejected).unwrap();
    assert_eq!(rejected["type"], "error");
    assert_eq!(rejected["error"]["status"], 401);
    assert_eq!(world.count(), count);
    websocket.close(None).await.unwrap();
}

#[tokio::test]
async fn native_referenced_client_key_authenticates_all_http_protocols_without_reaching_upstream() {
    let world = World::native().await;
    let admin = admin_token();
    for path in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for key in [None, Some("wrong"), Some(admin.as_str())] {
            let count = world.count();
            assert_eq!(
                world.request(path, key, false).await.status(),
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
            assert_eq!(world.count(), count);
        }
        let response = world.request(path, Some(CLIENT_A), false).await;
        let status = response.status();
        let text = response.text().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{path}: {text}");
        assert!(text.contains("credential fixture ok"), "{path}: {text}");
    }
    assert_eq!(world.count(), 3);
    for (headers, body) in world.receiver.receipts.lock().unwrap().iter() {
        assert_eq!(
            headers.get(header::AUTHORIZATION).unwrap(),
            format!("Bearer {PROVIDER}").as_str()
        );
        assert!(!format!("{headers:?}{body}").contains(CLIENT_A));
        assert!(!headers.contains_key("x-api-key"));
    }
    assert!(world.built.error_store.lock().unwrap().is_empty());
    let saved = std::fs::read_to_string(world.directory.path().join("config.json")).unwrap();
    assert!(!saved.contains(CLIENT_A));
    let typed: ModelWardenConfig = serde_json::from_str(&saved).unwrap();
    let source = world.directory.path().join("client.secret");
    assert!(typed.api_key.is_empty());
    assert_eq!(
        typed.api_key_ref,
        Some(SecretReference::File {
            path: source.clone()
        })
    );

    let protected = format!("{}/admin/api/v1/providers", world.base);
    let refused = client()
        .get(&protected)
        .bearer_auth(CLIENT_A)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    let response = client()
        .get(&protected)
        .bearer_auth(&admin)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let readback = response.text().await.unwrap();
    assert!(!readback.contains(CLIENT_A));
    assert!(!readback.contains(source.to_str().unwrap()));
}

#[tokio::test]
async fn missing_client_source_locks_new_startup_and_preserves_the_running_key() {
    let world = World::native().await;
    std::fs::remove_file(world.directory.path().join("client.secret")).unwrap();
    let saved_path = world.directory.path().join("config.json");
    let saved = std::fs::read(&saved_path).unwrap();
    assert_eq!(
        world
            .request("/v1/chat/completions", Some(CLIENT_A), false)
            .await
            .status(),
        StatusCode::OK
    );
    let count = world.count();
    assert_eq!(
        world
            .request("/v1/chat/completions", None, false)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(world.count(), count);

    let startup_path = world.directory.path().join("failed-startup-config.json");
    let mut config = world.config.clone();
    config.dashboard.config_file_path = Some(startup_path.clone());
    let bytes = serde_json::to_vec_pretty(&config).unwrap();
    mw_core::sensitive_file::write_sensitive_file_sync(&startup_path, &bytes).unwrap();
    let failed = build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(config)),
        startup_path.clone(),
    );
    assert!(!failed.client_key_ready);
    assert!(failed.operator_auth_ready);
    {
        let reports = failed.error_store.lock().unwrap();
        assert_eq!(
            reports.len(),
            1,
            "startup reports: {:?}",
            reports.all(0, 10)
        );
        let reports = reports.all(0, 1);
        assert_eq!(
            reports[0].fingerprint.as_deref(),
            Some("client_key:startup")
        );
        let safe = serde_json::to_string(&reports).unwrap();
        assert!(!safe.contains(CLIENT_A) && !safe.contains("client.secret"));
    }
    for key in [None, Some(CLIENT_A)] {
        let mut request = axum::http::Request::post("/v1/chat/completions")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(key) = key {
            request = request.header(header::AUTHORIZATION, format!("Bearer {key}"));
        }
        let response = failed
            .router
            .clone()
            .oneshot(
                request
                    .body(axum::body::Body::from(
                        json!({"model": MODEL, "messages": []}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(world.count(), count);
    }
    assert_eq!(std::fs::read(&saved_path).unwrap(), saved);
    assert_eq!(std::fs::read(&startup_path).unwrap(), bytes);
    assert_eq!(
        world
            .request("/v1/chat/completions", Some(CLIENT_A), false)
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn native_websocket_checks_referenced_client_key_at_upgrade() {
    let world = World::native().await;
    let url = format!(
        "{}/v1/responses",
        world.base.replacen("http://", "ws://", 1)
    );
    let mut bad = url.clone().into_client_request().unwrap();
    bad.headers_mut()
        .insert(header::AUTHORIZATION, "Bearer wrong".parse().unwrap());
    let error = tokio::time::timeout(WAIT, tokio_tungstenite::connect_async(bad))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error,tokio_tungstenite::tungstenite::Error::Http(response) if response.status()==StatusCode::UNAUTHORIZED)
    );
    assert_eq!(world.count(), 0);
    let mut request = url.into_client_request().unwrap();
    request.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {CLIENT_A}").parse().unwrap(),
    );
    let (mut websocket, _) = tokio::time::timeout(WAIT, tokio_tungstenite::connect_async(request))
        .await
        .unwrap()
        .unwrap();
    let event = json!({"type":"response.create","model":MODEL,"input":"fixture"}).to_string();
    websocket.send(Message::Text(event.into())).await.unwrap();
    let completed = tokio::time::timeout(WAIT, async {
        for _ in 0..32 {
            let text = websocket
                .next()
                .await
                .unwrap()
                .unwrap()
                .into_text()
                .unwrap();
            let event: Value = serde_json::from_str(&text).unwrap();
            assert_ne!(event["type"], "error", "{event}");
            if event["type"] == "response.completed" {
                return event;
            }
        }
        panic!("bounded fixture did not finish");
    })
    .await
    .unwrap();
    assert!(
        completed.to_string().contains("credential fixture ok"),
        "{completed}"
    );
    assert_eq!(world.count(), 1);
    assert!(!completed.to_string().contains(CLIENT_A));
    websocket.close(None).await.unwrap();
}
