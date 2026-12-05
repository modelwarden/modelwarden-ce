//! C5: remembered provider facts at the proxy boundary.
use super::*;
use mw_core::config::{ProviderConfig, ProviderModelConfig};
use mw_core::model_facts::{
    BindingIdentity, LoadedFact, ModelFact, ModelFactsStore, PersistedLevel,
};
use serde_json::json;

struct TempStore {
    store: ModelFactsStore,
    dir: std::path::PathBuf,
}
impl TempStore {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "mw-proxy-facts-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        mw_core::sensitive_file::create_private_directory(&dir).unwrap();
        let store = ModelFactsStore::default();
        store.set_path(&dir.join(mw_core::model_facts::FILE_NAME));
        Self { store, dir }
    }
}
impl Drop for TempStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn route_config(
    persist: bool,
    override_level: Option<&str>,
    context_window: Option<u64>,
) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.proxy.persist_discovered_facts = persist;
    let mut provider = ProviderConfig::reference("primary", 1);
    if let Some(level) = override_level {
        provider.thinking = Some(serde_json::from_value(json!({"high": level})).unwrap());
    }
    config.route.insert("mini".into(), vec![provider]);
    config.provider_accounts = serde_json::from_value(json!({
        "acct": {
            "api_key": "k",
            "transports": {"chat": {
                "endpoint": "https://one.example/v1",
                "format": "openai",
                "auth_style": "bearer"
            }}
        }
    }))
    .unwrap();
    let mut model: ProviderModelConfig = serde_json::from_value(json!({
        "account_ref": "acct",
        "transport_ref": "chat",
        "model": "upstream-model"
    }))
    .unwrap();
    model.context_window = context_window;
    config.provider_models.insert("primary".into(), model);
    config
}

fn identity() -> BindingIdentity {
    BindingIdentity::for_endpoint("primary", "https://one.example/v1", None).expect("identity")
}

fn fact(context: u64, level: &str) -> LoadedFact {
    LoadedFact {
        identity: identity(),
        model: "upstream-model".into(),
        fact: ModelFact {
            observed_at: mw_core::model_facts::observed_at_now(),
            source: mw_core::model_facts::ORDINARY_PROVIDER_API_SOURCE.into(),
            levels: vec![PersistedLevel {
                level: level.into(),
                wire: Some(level.into()),
            }],
            context: Some(context),
            output: Some(8192),
            capabilities: Some(json!({"toolcall": true})),
        },
    }
}

fn ordinary_limit(
    config: &ModelWardenConfig,
    limit: &crate::model_discovery::RouteDiscoveryLimit,
) -> mw_core::config::ModelLimitConfig {
    let raw = config.route["mini"].first().unwrap();
    let provider = config.resolve_provider_metadata(raw).unwrap();
    let catalogs = crate::dashboard_catalog::CatalogStore::default();
    let public = std::collections::HashMap::new();
    let view = catalogs.binding_metadata(&config.provider_security, &provider, &public);
    limit
        .advertisement(&view, config.proxy.thinking_vocabulary)
        .expect("ordinary selected binding")
}

fn ordinary_snapshot(
    config: &ModelWardenConfig,
    snapshot: &crate::model_discovery::SelectedBindingSnapshot,
) -> mw_core::types::RouteProviderDiscoverySnapshot {
    let raw = config.route["mini"].first().unwrap();
    let provider = config.resolve_provider_metadata(raw).unwrap();
    let catalogs = crate::dashboard_catalog::CatalogStore::default();
    let public = std::collections::HashMap::new();
    let view = catalogs.binding_metadata(&config.provider_security, &provider, &public);
    snapshot.authorized(&view).row().clone()
}

#[test]
fn persisted_facts_survive_a_restart_and_lose_to_a_live_probe() {
    let temp = TempStore::new("restart");
    assert_eq!(temp.store.record_many(&[fact(200_000, "high")]), 1);

    // A fresh store over the same file: the probe result survived.
    let restarted = ModelFactsStore::default();
    restarted.load_from_path(&temp.dir.join(mw_core::model_facts::FILE_NAME));
    let facts = restarted.fresh_facts(30, mw_core::thinking_learned::now_secs());
    let config = route_config(true, None, None);
    let seeded = crate::model_discovery::persisted_discovery_seed(&config, &facts);
    assert_eq!(
        ordinary_limit(&config, &seeded.limits["mini"]).context,
        200_000
    );
    assert_eq!(
        ordinary_snapshot(&config, &seeded.snapshots["mini"]).numeric_limits["context"],
        200_000
    );
    assert_eq!(
        ordinary_snapshot(&config, &seeded.snapshots["mini"]).observation_status,
        mw_core::types::DiscoveryObservationStatus::Known
    );

    // A live pass replaces the persisted route limit.
    let mut limits = seeded.limits;
    let mut snapshots = seeded.snapshots;
    let prepared = std::sync::Arc::new(
        mw_core::provider_credentials::PreparedProviderCredentials::prepare_sync(&config).unwrap(),
    );
    let run = crate::model_discovery::selected_fixture_run(
        &config,
        prepared,
        std::collections::HashMap::from([(
            "mini".to_string(),
            crate::model_discovery::ProviderObservation::Known(Box::new(
                mw_core::config::ModelLimitConfig {
                    context: 123_000,
                    ..Default::default()
                },
            )),
        )]),
    )
    .expect("real first-binding factory refuses foreign/OAuth fixture authority");
    assert!(apply_discovery_run_if_current(
        &config,
        &mut limits,
        &mut snapshots,
        run
    ));
    assert_eq!(ordinary_limit(&config, &limits["mini"]).context, 123_000);
}

#[test]
fn persisted_facts_never_outrank_an_operator_override() {
    let temp = TempStore::new("override");
    temp.store.record_many(&[fact(200_000, "low")]);
    let facts = temp
        .store
        .fresh_facts(30, mw_core::thinking_learned::now_secs());
    // C4 (user_vocabulary, the default): the route offers every canonical
    // level and each binding rounds onto its own profile at forward time, so
    // the offered set no longer shows which source won. The declared context
    // still wins, and the operator's level is offered.
    let config = route_config(true, Some("high"), Some(50_000));
    let seeded = crate::model_discovery::persisted_discovery_seed(&config, &facts);
    let limit = ordinary_limit(&config, &seeded.limits["mini"]);
    assert_eq!(limit.context, 50_000, "declared context wins");
    let levels = limit.variants.as_ref().unwrap().as_object().unwrap();
    assert!(
        levels.contains_key("high"),
        "operator profile wins: {levels:?}"
    );

    // `intersection` offers exactly what the winning source names, which is
    // where the precedence is visible: the persisted level must not outrank
    // the override.
    let mut config = route_config(true, Some("high"), Some(50_000));
    config.proxy.thinking_vocabulary = mw_core::thinking::ThinkingVocabulary::Intersection;
    let seeded = crate::model_discovery::persisted_discovery_seed(&config, &facts);
    let limit = ordinary_limit(&config, &seeded.limits["mini"]);
    assert_eq!(limit.context, 50_000, "declared context wins");
    let levels = limit.variants.as_ref().unwrap().as_object().unwrap();
    assert!(
        levels.contains_key("high"),
        "operator profile wins: {levels:?}"
    );
    assert!(
        !levels.contains_key("low"),
        "the persisted level must not outrank the override: {levels:?}"
    );
}

#[test]
fn persist_off_writes_nothing_and_reads_nothing() {
    let config = route_config(false, None, None);
    let local = ModelFactsStore::default();
    assert_eq!(
        crate::discovery_state::record_live_facts(&config, &[fact(111_000, "high")], &local),
        0
    );
    assert!(local.is_empty());

    // Seed the global store with a unique binding so the reset gate can be
    // observed without affecting other tests.
    let mut global_fact = fact(222_000, "high");
    global_fact.identity =
        BindingIdentity::for_endpoint("off-test-primary", "https://off.example/v1", None)
            .expect("off identity");
    mw_core::model_facts::global_model_facts_store().record_many(&[global_fact]);
    let model_limits = std::sync::RwLock::new(std::collections::HashMap::new());
    let route_limits = std::sync::RwLock::new(std::collections::HashMap::new());
    let snapshots = std::sync::RwLock::new(std::collections::HashMap::new());
    reset_discovery_stores(&config, &model_limits, &route_limits, &snapshots);
    assert!(route_limits.read().unwrap().is_empty());
    assert!(snapshots.read().unwrap().is_empty());
    assert!(model_limits.read().unwrap().is_empty());
}

async fn c5_api_isolated_child(full_name: &str) -> bool {
    const CHILD: &str = "MW_C5_FACT_API_CHILD";
    if std::env::var(CHILD).as_deref() == Ok(full_name) {
        return false;
    }
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        tokio::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg(full_name)
            .arg("--nocapture")
            .env(CHILD, full_name)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("C5 API child deadline")
    .expect("C5 API child launch");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "child failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "exact-name child did not execute one test: {stdout}"
    );
    true
}

async fn install_api_rows(path: &std::path::Path, rows: &[LoadedFact]) -> Vec<u8> {
    let mut bindings: std::collections::BTreeMap<String, mw_core::model_facts::BindingFacts> =
        std::collections::BTreeMap::new();
    for loaded in rows {
        let id = &loaded.identity;
        bindings
            .entry(id.fingerprint())
            .or_insert_with(|| mw_core::model_facts::BindingFacts {
                provider_ref: id.provider_ref.clone(),
                scheme: id.scheme.clone(),
                endpoint_host: id.endpoint_host.clone(),
                port: id.port,
                path_digest: id.path_digest.clone(),
                models_dev_provider: id.models_dev_provider.clone(),
                models: std::collections::BTreeMap::new(),
            })
            .models
            .insert(loaded.model.clone(), loaded.fact.clone());
    }
    let bytes = serde_json::to_vec_pretty(&json!({"schema_version":1,"facts":bindings})).unwrap();
    mw_core::sensitive_file::write_sensitive_file_async(path, &bytes)
        .await
        .unwrap();
    mw_core::model_facts::global_model_facts_store().load_from_path(path);
    assert_eq!(
        std::fs::read(path).unwrap(),
        bytes,
        "load rewrote the mixed legacy file"
    );
    bytes
}

fn mixed_api_rows(mut current: LoadedFact) -> Vec<LoadedFact> {
    current.model = "ordinary-current".into();
    let mut stale = current.clone();
    stale.model = "ordinary-stale".into();
    stale.fact.observed_at = "2000-01-01T00:00:00Z".into();
    let mut legacy = current.clone();
    legacy.model = "legacy-future".into();
    legacy.fact.source = "provider_api".into();
    legacy.fact.observed_at = "9999-01-01T00:00:00Z".into();
    legacy.fact.context = Some(900_000);
    vec![current, stale, legacy]
}

fn assert_api_rows(body: &serde_json::Value, persisting: bool, age: u32) {
    let mut keys = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    keys.sort_unstable();
    assert_eq!(keys, ["max_age_days", "model_facts", "persisting"]);
    assert_eq!(body["persisting"], persisting);
    assert_eq!(body["max_age_days"], age);
    let rows = body["model_facts"].as_array().unwrap();
    assert_eq!(
        rows.len(),
        2,
        "only eligible ordinary rows may be listed: {body}"
    );
    assert_eq!(rows[0]["model"], "ordinary-current");
    assert_eq!(rows[1]["model"], "ordinary-stale");
    assert_eq!(rows[0]["fresh"], true);
    assert_eq!(rows[1]["fresh"], age == 0);
    for row in rows {
        assert_eq!(row["source"], "provider_api", "DTO label remains stable");
        assert_eq!(row["context"], 200_000);
        assert_eq!(row["output"], 8192);
        assert_eq!(row["levels"][0]["level"], "high");
    }
    let encoded = body.to_string();
    assert!(!encoded.contains("legacy-future"));
    assert!(!encoded.contains("900000"));
    assert!(!encoded.contains("ordinary_provider_api_v1"));
}

async fn admin_facts_get(
    state: crate::server::AppState,
    bearer: Option<&str>,
) -> (axum::http::StatusCode, serde_json::Value) {
    use tower::ServiceExt;
    let app = axum::Router::new()
        .route(
            "/admin/api/v1/model-facts",
            axum::routing::get(crate::handlers::admin::handle_list_model_facts),
        )
        .with_state(state);
    let mut request = axum::http::Request::builder().uri("/admin/api/v1/model-facts");
    if let Some(bearer) = bearer {
        request = request.header(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}"),
        );
    }
    let response = app
        .oneshot(request.body(axum::body::Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn admin_model_facts_listing_quarantines_legacy_for_all_age_policies() {
    if c5_api_isolated_child("server::model_facts_tests::admin_model_facts_listing_quarantines_legacy_for_all_age_policies").await { return; }
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = directory.path().join("api-facts.json");
    let store = mw_core::model_facts::global_model_facts_store();
    let before = install_api_rows(&path, &mixed_api_rows(fact(200_000, "high"))).await;
    assert_eq!(store.len(), 2);
    for persisting in [false, true] {
        for age in [0, 30] {
            let mut config = ModelWardenConfig::default_valid();
            config.route.clear();
            config.provider_accounts.clear();
            config.provider_models.clear();
            config.judge.provider_chain.clear();
            config.api_key = "c5-admin-fixture-key".into();
            config.dashboard.password = "c5-admin-fixture-password".into();
            config.proxy.persist_discovered_facts = persisting;
            config.proxy.learned_thinking_max_age_days = age;
            config.audit.enabled = false;
            config.audit.log_dir = directory.path().join("audit").display().to_string();
            config.logging.folder = directory.path().join("logs").display().to_string();
            let bearer = crate::operator_auth::legacy_password_hash(&config).unwrap();
            let state = crate::server::test_state(config);
            for supplied in [None, Some("wrong-fixture-bearer")] {
                let (status, body) = admin_facts_get(state.clone(), supplied).await;
                assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
                assert_eq!(body["error"], "unauthorized");
            }
            let (status, body) = admin_facts_get(state, Some(&bearer)).await;
            assert_eq!(status, axum::http::StatusCode::OK, "{body}");
            assert_api_rows(&body, persisting, age);
            assert_eq!(
                std::fs::read(&path).unwrap(),
                before,
                "listing rewrote legacy storage"
            );
        }
    }
    store.clear();
}
