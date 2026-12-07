//! Real proxy/config transactions and independent upstream credential receipts.
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use mw_core::{
    config::{ModelWardenConfig, ProviderConfig},
    credentials::SecretReference,
    sensitive_file::{
        MAX_TRACKED_CONFIG_BYTES, read_sensitive_file_snapshot_async, write_sensitive_file_async,
    },
};
use mw_proxy::server::{RouterBuildResult, build_router_with_config_path_and_kill_switch};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{Notify, RwLock};

const PASSWORD: &str = "fixture-provider-admin";
const WAIT: Duration = Duration::from_secs(15);

struct ServerTask(tokio::task::JoinHandle<()>);
impl Drop for ServerTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone, Default)]
struct Receiver {
    receipts: Arc<Mutex<Vec<(String, Value)>>>,
    rejected_keys: Arc<Mutex<Vec<String>>>,
    entered: Arc<Notify>,
    hold_consumed: Arc<std::sync::atomic::AtomicBool>,
    release: Arc<Notify>,
}

async fn upstream(
    State(receiver): State<Receiver>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let credential = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    receiver
        .receipts
        .lock()
        .unwrap()
        .push((credential.clone(), body.clone()));
    if body["hold"] == true
        && !receiver
            .hold_consumed
            .swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        receiver.entered.notify_one();
        receiver.release.notified().await;
    }
    if receiver.rejected_keys.lock().unwrap().contains(&credential) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "120")],
            Json(json!({"error":{"message":"synthetic key quota exceeded","type":"insufficient_quota","code":"insufficient_quota"}})),
        )
            .into_response();
    }
    Json(
        json!({"id":"provider-credential-fixture","object":"chat.completion","created":1,"model":"upstream-model",
        "choices":[{"index":0,"message":{"role":"assistant","content":"receiver acknowledged"},"finish_reason":"stop"}],
        "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}),
    )
    .into_response()
}

async fn spawn(router: Router) -> (String, ServerTask) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (endpoint, ServerTask(task))
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(WAIT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}
fn token() -> String {
    format!("{:x}", Sha256::digest(PASSWORD.as_bytes()))
}

struct World {
    directory: tempfile::TempDir,
    config: ModelWardenConfig,
    saved: PathBuf,
    source: PathBuf,
    base: String,
    built: RouterBuildResult,
    receiver: Receiver,
    _servers: Vec<ServerTask>,
}
impl World {
    async fn native(inline: bool) -> Self {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let source = directory.path().join("provider.secret");
        let saved = directory.path().join("config.json");
        write_sensitive_file_async(&source, b"PROVIDER_RUNTIME_A")
            .await
            .unwrap();
        let receiver = Receiver::default();
        let (endpoint, upstream_task) = spawn(
            Router::new()
                .route("/v1/chat/completions", post(upstream))
                .route("/v1/models", get(|| async { Json(json!({"data":[]})) }))
                .with_state(receiver.clone()),
        )
        .await;
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = false;
        config.audit.enabled = false;
        config.audit.log_dir = directory.path().join("audit").display().to_string();
        config.logging.folder = directory.path().join("logs").display().to_string();
        config.dashboard.password = PASSWORD.into();
        config.dashboard.config_file_path = Some(saved.clone());
        config.cache.route_ttl_sec = 3600;
        config.cache.provider_ttl_sec = 3600;
        config.provider_accounts = serde_json::from_value(json!({"account": {
            "transports":{"chat":{"endpoint":endpoint,"format":"openai","auth_style":"bearer"}}
        }}))
        .unwrap();
        let account = config.provider_accounts.get_mut("account").unwrap();
        account.api_key_ref = Some(SecretReference::File {
            path: source.clone(),
        });
        config.provider_models = serde_json::from_value(json!({"provider": {
            "account_ref":"account","transport_ref":"chat","model":"upstream-model"
        }}))
        .unwrap();
        config.route.insert(
            "credential-route".into(),
            vec![ProviderConfig::reference("provider", 1)],
        );
        if inline {
            config.provider_accounts.clear();
            config.provider_models.clear();
            config.route.insert(
                "credential-route".into(),
                vec![ProviderConfig {
                    name: "provider".into(),
                    endpoint,
                    model: "upstream-model".into(),
                    priority: 1,
                    api_key: String::new(),
                    api_key_ref: Some(SecretReference::File {
                        path: source.clone(),
                    }),
                    ..Default::default()
                }],
            );
        }
        write_sensitive_file_async(&saved, &serde_json::to_vec_pretty(&config).unwrap())
            .await
            .unwrap();
        let built = build_router_with_config_path_and_kill_switch(
            Arc::new(RwLock::new(config.clone())),
            saved.clone(),
        );
        assert!(built.client_key_ready && built.operator_auth_ready);
        let (base, proxy_task) = spawn(built.router.clone()).await;
        Self {
            directory,
            config,
            saved,
            source,
            base,
            built,
            receiver,
            _servers: vec![upstream_task, proxy_task],
        }
    }

    async fn request(&self) {
        let response = client().post(format!("{}/v1/chat/completions",self.base))
            .json(&json!({"model":"credential-route","messages":[{"role":"user","content":"fixture"}]}))
            .send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = response.json().await.unwrap();
        assert_eq!(
            body["choices"][0]["message"]["content"],
            "receiver acknowledged"
        );
    }

    async fn edit_discovery_interval(&self, candidate: &mut ModelWardenConfig) {
        candidate.proxy.model_discovery_interval_secs += 1;
        let prepared = self.built.provider_credentials.snapshot();
        let admitted = read_sensitive_file_snapshot_async(&self.saved, MAX_TRACKED_CONFIG_BYTES)
            .await
            .unwrap();
        mw_proxy::config_watcher::spawn_config_watcher(
            self.built.state.clone(),
            self.saved.clone(),
            admitted,
        )
        .await;
        let bytes = serde_json::to_vec_pretty(candidate).unwrap();
        std::fs::write(&self.saved, &bytes).unwrap();
        tokio::time::timeout(WAIT, async {
            while self
                .built
                .config
                .read()
                .await
                .proxy
                .model_discovery_interval_secs
                != candidate.proxy.model_discovery_interval_secs
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _writer = self.built.state.config_write_lock.lock().await;
            assert_eq!(tokio::fs::read(&self.saved).await.unwrap(), bytes);
        })
        .await
        .expect("watcher did not apply the discovery setting");
        assert!(Arc::ptr_eq(
            &prepared,
            &self.built.provider_credentials.snapshot()
        ));
    }

    fn keys(&self) -> Vec<String> {
        self.receiver
            .receipts
            .lock()
            .unwrap()
            .iter()
            .map(|(key, _)| key.clone())
            .collect()
    }
}

#[tokio::test]
async fn inline_source_reaches_real_upstream_and_missing_fresh_source_never_sends_anonymous_request()
 {
    let world = World::native(true).await;
    let saved = tokio::fs::read(&world.saved).await.unwrap();
    tokio::fs::remove_file(&world.source).await.unwrap();
    world.request().await;
    assert_eq!(world.keys(), vec!["Bearer PROVIDER_RUNTIME_A"]);
    assert_eq!(tokio::fs::read(&world.saved).await.unwrap(), saved);
    let projected = client()
        .get(format!("{}/admin/api/v1/providers", world.base))
        .bearer_auth(token())
        .send()
        .await
        .unwrap();
    assert_eq!(projected.status(), StatusCode::OK);
    let projected = projected.text().await.unwrap();
    assert!(!projected.contains("provider.secret") && !projected.contains("PROVIDER_RUNTIME_A"));

    // The unrelated local edit still uses the admitted inline credential.
    let mut candidate = world.config.clone();
    world.edit_discovery_interval(&mut candidate).await;
    let after = tokio::fs::read(&world.saved).await.unwrap();
    let persisted: ModelWardenConfig = serde_json::from_slice(&after).unwrap();
    assert_eq!(
        serde_json::to_value(&persisted.route).unwrap(),
        serde_json::to_value(&world.config.route).unwrap()
    );
    assert!(!String::from_utf8_lossy(&after).contains("<redacted:inline:"));
    world.request().await;
    assert_eq!(world.keys(), vec!["Bearer PROVIDER_RUNTIME_A"; 2]);

    assert!(world.built.error_store.lock().unwrap().is_empty());

    let mut fresh_config = world.config.clone();
    let fresh_path = world.directory.path().join("fresh.json");
    fresh_config.dashboard.config_file_path = Some(fresh_path.clone());
    write_sensitive_file_async(&fresh_path, &serde_json::to_vec(&fresh_config).unwrap())
        .await
        .unwrap();
    let fresh = build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(fresh_config)),
        fresh_path,
    );
    let (base, mut task) = spawn(fresh.router.clone()).await;
    let response = client()
        .post(format!("{base}/v1/chat/completions"))
        .json(&json!({"model":"credential-route","messages":[{"role":"user","content":"fixture"}]}))
        .send()
        .await
        .unwrap();
    assert!(response.status().is_server_error());
    let body = response.text().await.unwrap();
    assert!(!body.contains("provider.secret") && !body.contains("PROVIDER_RUNTIME_A"));
    assert_eq!(world.keys(), vec!["Bearer PROVIDER_RUNTIME_A"; 2]);
    task.0.abort();
    let _ = tokio::time::timeout(WAIT, &mut task.0).await.unwrap();
}

#[tokio::test]
async fn native_protected_provider_sources_authenticate_and_fresh_missing_sources_refuse() {
    for inline in [true, false] {
        let world = World::native(inline).await;
        let saved = tokio::fs::read(&world.saved).await.unwrap();
        world.request().await;
        assert_eq!(world.keys(), vec!["Bearer PROVIDER_RUNTIME_A"]);
        tokio::fs::remove_file(&world.source).await.unwrap();
        world.request().await;
        assert_eq!(world.keys(), vec!["Bearer PROVIDER_RUNTIME_A"; 2]);
        assert_eq!(tokio::fs::read(&world.saved).await.unwrap(), saved);

        let path = format!("{}/admin/api/v1/providers", world.base);
        let refused = client().get(&path).send().await.unwrap();
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
        let readback = client()
            .get(&path)
            .bearer_auth(token())
            .send()
            .await
            .unwrap();
        assert_eq!(readback.status(), StatusCode::OK);
        let readback: Value = readback.json().await.unwrap();
        let routes = readback["routes"].as_array().unwrap();
        let route = routes
            .iter()
            .find(|route| route["model"] == "credential-route")
            .unwrap();
        let providers = route["providers"].as_array().unwrap();
        assert_eq!(providers.len(), 1);
        assert_eq!(
            providers[0]["auth"],
            json!({"type": "api_key", "status": "configured"})
        );
        let safe = readback.to_string();
        assert!(!safe.contains("provider.secret") && !safe.contains("PROVIDER_RUNTIME_A"));
        assert!(world.built.error_store.lock().unwrap().is_empty());

        let fresh_path = world.directory.path().join("native-fresh-provider.json");
        let mut fresh_config = world.config.clone();
        fresh_config.dashboard.config_file_path = Some(fresh_path.clone());
        let fresh_saved = serde_json::to_vec(&fresh_config).unwrap();
        write_sensitive_file_async(&fresh_path, &fresh_saved)
            .await
            .unwrap();
        let fresh = build_router_with_config_path_and_kill_switch(
            Arc::new(RwLock::new(fresh_config)),
            fresh_path.clone(),
        );
        assert!(fresh.client_key_ready && fresh.operator_auth_ready);
        {
            let reports = fresh.error_store.lock().unwrap();
            let reports = reports.all(0, 100);
            assert!(
                reports.iter().any(|report| {
                    report.fingerprint.as_deref() == Some("provider_credentials.startup")
                }),
                "inline={inline}: reports={reports:?}"
            );
            let safe = serde_json::to_string(&reports).unwrap();
            assert!(!safe.contains("provider.secret") && !safe.contains("PROVIDER_RUNTIME_A"));
        }
        let (base, _fresh_task) = spawn(fresh.router.clone()).await;
        let response = client()
            .post(format!("{base}/v1/chat/completions"))
            .json(&json!({
                "model": "credential-route",
                "messages": [{"role": "user", "content": "fixture"}]
            }))
            .send()
            .await
            .unwrap();
        assert!(response.status().is_server_error());
        let safe = response.text().await.unwrap();
        assert!(!safe.contains("provider.secret") && !safe.contains("PROVIDER_RUNTIME_A"));
        assert_eq!(world.keys(), vec!["Bearer PROVIDER_RUNTIME_A"; 2]);
        assert_eq!(tokio::fs::read(&world.saved).await.unwrap(), saved);
        assert_eq!(tokio::fs::read(&fresh_path).await.unwrap(), fresh_saved);
    }
}
