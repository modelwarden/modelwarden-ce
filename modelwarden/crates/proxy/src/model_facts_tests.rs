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
            source: "provider_api".into(),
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
    assert_eq!(seeded.limits["mini"].context, 200_000);
    assert_eq!(
        seeded.snapshots["mini"][0].numeric_limits["context"],
        200_000
    );
    assert_eq!(
        seeded.snapshots["mini"][0].observation_status,
        mw_core::types::DiscoveryObservationStatus::Known
    );

    // A live pass replaces the persisted route limit.
    let mut limits = seeded.limits;
    let mut snapshots = seeded.snapshots;
    let run = crate::model_discovery::DiscoveryRun {
        limits: std::collections::HashMap::from([(
            "mini".to_string(),
            mw_core::config::ModelLimitConfig {
                context: 123_000,
                ..Default::default()
            },
        )]),
        refreshed_routes: std::collections::HashSet::from(["mini".to_string()]),
        fingerprint: crate::model_discovery::discovery_identity_fingerprint(&config),
        ..Default::default()
    };
    assert!(apply_discovery_run_if_current(
        &config,
        &mut limits,
        &mut snapshots,
        run
    ));
    assert_eq!(limits["mini"].context, 123_000);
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
    let limit = &seeded.limits["mini"];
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
    let limit = &seeded.limits["mini"];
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
