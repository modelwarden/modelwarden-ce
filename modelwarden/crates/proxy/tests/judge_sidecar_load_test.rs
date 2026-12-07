//! File-layer QA for the judge-learning sidecar load path (F3 gap #1).
//!
//! Core tests cover envelope decode and `apply_startup_policy` in isolation;
//! these tests exercise `load_learning_from_sidecar` end-to-end at the file
//! boundary: missing file stays silent, corrupt bytes leave an empty store,
//! valid payloads land with orphan pruning applied.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio::sync::Mutex as AsyncMutex;

/// The learning stores are process-global singletons; these file-layer tests
/// mutate them, so they serialize on this lock (same pattern as the dashboard
/// page-test suite).
static STORE_LOCK: AsyncMutex<()> = AsyncMutex::const_new(());

use mw_core::config::ModelWardenConfig;
use mw_core::judge_learning::{
    LearnedKey, LearningFileEnvelope, apply_startup_policy, global_learned_store,
};
use mw_proxy::judge_learning_runtime::load_learning_from_sidecar;
use serde_json::json;

fn private_sidecar(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join(name);
    (dir, path)
}

fn keep_keys_from(config: &ModelWardenConfig) -> BTreeSet<LearnedKey> {
    config
        .judge
        .provider_chain
        .iter()
        .map(|provider| (provider.endpoint.clone(), provider.model.clone()))
        .collect()
}

fn chain_config() -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "sidecar-load-test",
        "heuristics_only": false,
        "route": {},
        "judge": {
            "provider_chain": [{
                "model": "minimax-m3",
                "endpoint": "https://ollama.com/v1",
                "api_key": "k"
            }]
        },
        "audit": {"log_dir": "/tmp/modelwarden-sidecar-test", "retention_days": 7}
    }))
    .unwrap()
}

fn seeded_store_entry() -> (LearnedKey, mw_core::judge_learning::LearnedAdaptation) {
    // Build a trusted proven-budget entry through the public mutator surface.
    let store = global_learned_store();
    store.clear_all();
    let now = 1_800_000_000_i64;
    store.record_success("https://ollama.com/v1", "minimax-m3", 4096, now);
    store.record_success("https://ollama.com/v1", "minimax-m3", 4096, now + 1);
    let snapshot = store.snapshot();
    (
        snapshot.keys().next().unwrap().clone(),
        snapshot.values().next().unwrap().clone(),
    )
}

#[tokio::test]
async fn missing_sidecar_stays_silent_and_leaves_store_untouched() {
    let _guard = STORE_LOCK.lock().await;
    let config = chain_config();
    let store = global_learned_store();
    store.clear_all();

    let (_dir, sidecar) = private_sidecar("missing.json");

    load_learning_from_sidecar(
        store,
        Some(&sidecar),
        &keep_keys_from(&config),
        1_800_000_000,
        None,
    )
    .await;

    assert!(store.snapshot().is_empty());
}

#[tokio::test]
async fn corrupt_sidecar_discards_and_starts_empty() {
    let _guard = STORE_LOCK.lock().await;
    let config = chain_config();
    let store = global_learned_store();
    store.clear_all();

    let (_dir, sidecar) = private_sidecar("corrupt.json");
    mw_core::sensitive_file::write_sensitive_file_sync(
        &sidecar,
        b"{ not a valid learning envelope !!",
    )
    .unwrap();

    load_learning_from_sidecar(
        store,
        Some(&sidecar),
        &keep_keys_from(&config),
        1_800_000_000,
        None,
    )
    .await;

    assert!(
        store.snapshot().is_empty(),
        "corrupt sidecar must not poison the store"
    );
}

#[tokio::test]
async fn valid_sidecar_loads_and_prunes_orphans() {
    let _guard = STORE_LOCK.lock().await;
    let config = chain_config();
    let store = global_learned_store();
    store.clear_all();

    // In-memory seed → encode an envelope carrying the chain slot PLUS one
    // orphan that must be pruned on load.
    let (key, adaptation) = seeded_store_entry();
    let entries: BTreeMap<LearnedKey, mw_core::judge_learning::LearnedAdaptation> =
        store.snapshot();
    let serialized = mw_core::judge_learning::serialize_entries(&entries);
    let mut entries = mw_core::judge_learning::deserialize_entries(serialized);

    let orphan: LearnedKey = ("https://legacy.example/v1".into(), "old-model".into());
    entries.insert(orphan, adaptation.clone());

    let bytes = LearningFileEnvelope::encode(&entries);
    let (_dir, sidecar) = private_sidecar("valid.json");
    mw_core::sensitive_file::write_sensitive_file_sync(&sidecar, &bytes).unwrap();

    load_learning_from_sidecar(
        store,
        Some(&sidecar),
        &keep_keys_from(&config),
        1_800_000_001,
        None,
    )
    .await;

    let snapshot = store.snapshot();
    assert_eq!(snapshot.len(), 1, "orphan must be pruned on load");
    assert!(snapshot.contains_key(&key));
    assert_eq!(snapshot[&key].transport, None);
    assert!(snapshot[&key].effective_max_tokens >= 2048);

    store.clear_all();
}

#[tokio::test]
async fn startup_policy_filters_decayed_entries_but_keeps_overrides() {
    // Direct coverage of the startup-policy contract at the loader layer:
    // organic entries decay below trust over a long idle period and are
    // dropped WITH operator warnings; only manual overrides survive.
    let _guard = STORE_LOCK.lock().await;
    let store = global_learned_store();
    store.clear_all();
    let now = 1_800_000_000_i64;
    store.record_success("https://a.example/v1", "m", 4096, now);
    store.record_success("https://a.example/v1", "m", 4096, now + 1);
    store.apply_user_override("https://override.example/v1", "m2", Some(4096), None, now);
    let entries = store.snapshot();

    // 400 days later every organic fact has decayed below trust.
    let later = now + 400 * 86_400;
    let (kept, warnings) = apply_startup_policy(entries, later);
    assert_eq!(
        kept.len(),
        1,
        "only the manual override survives deep decay"
    );
    let override_key = ("https://override.example/v1".to_string(), "m2".to_string());
    assert!(kept.contains_key(&override_key));
    assert!(kept[&override_key].user_override);
    assert!(
        !warnings.is_empty(),
        "decayed-but-present organic facts must produce operator warnings"
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("https://a.example/v1"))
    );
}

#[tokio::test]
async fn corrupt_sidecar_pushes_single_config_warning_into_error_store() {
    let _guard = STORE_LOCK.lock().await;
    let config = chain_config();
    let store = global_learned_store();
    store.clear_all();

    let error_store = Arc::new(std::sync::Mutex::new(
        mw_core::observability::error_monitoring::ErrorStore::new(),
    ));
    let (_dir, sidecar) = private_sidecar("sink.json");
    mw_core::sensitive_file::write_sensitive_file_sync(
        &sidecar,
        b"{ not a valid learning envelope !!",
    )
    .unwrap();

    load_learning_from_sidecar(
        store,
        Some(&sidecar),
        &keep_keys_from(&config),
        1_800_000_000,
        Some(error_store.as_ref()),
    )
    .await;

    let guard = error_store.lock().unwrap();
    assert_eq!(guard.len(), 1, "exactly one operator warning expected");
    let report = guard.all(0, 10)[0];
    assert_eq!(
        report.category,
        mw_core::observability::error_monitoring::ErrorCategory::ConfigError
    );
    assert_eq!(
        report.severity,
        mw_core::observability::error_monitoring::ErrorSeverity::Warning
    );
    drop(guard);
}

#[tokio::test]
async fn decayed_warnings_reach_the_error_store_sink() {
    let _guard = STORE_LOCK.lock().await;
    let config = chain_config();
    let store = global_learned_store();
    store.clear_all();

    // One long-idle organic fact → decayed below trust on load.
    let now = 1_800_000_000_i64;
    store.record_success(
        "https://ollama.com/v1",
        "minimax-m3",
        4096,
        now - 400 * 86_400,
    );
    let entries = store.snapshot();

    let bytes = LearningFileEnvelope::encode(&entries);
    let (_dir, sidecar) = private_sidecar("decayed.json");
    mw_core::sensitive_file::write_sensitive_file_sync(&sidecar, &bytes).unwrap();

    let error_store = Arc::new(std::sync::Mutex::new(
        mw_core::observability::error_monitoring::ErrorStore::new(),
    ));
    load_learning_from_sidecar(
        store,
        Some(&sidecar),
        &keep_keys_from(&config),
        now,
        Some(error_store.as_ref()),
    )
    .await;

    let guard = error_store.lock().unwrap();
    assert_eq!(guard.len(), 1, "decayed-below-trust fact must warn once");
    let report = guard.all(0, 10)[0];
    assert!(report.message.contains("decayed"), "{report:?}");
    drop(guard);
    store.clear_all();
}

#[tokio::test]
async fn orphaned_sidecar_temp_files_are_swept_at_load() {
    let _guard = STORE_LOCK.lock().await;
    let config = chain_config();
    let store = global_learned_store();
    store.clear_all();

    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    // The sidecar itself is absent (normal first run), yet the sweep must
    // still clear leftovers from an abnormal drop between temp-write and
    // rename. The writer names temps `.<basename>.<uuid>.tmp`.
    let sidecar = dir.path().join("config.judge-learning.json");
    let orphan = dir
        .path()
        .join(".config.judge-learning.json.deadbeef01.tmp");
    let foreign = dir.path().join("unrelated.tmp");
    mw_core::sensitive_file::write_sensitive_file_sync(&orphan, b"partial write").unwrap();
    mw_core::sensitive_file::write_sensitive_file_sync(&foreign, b"keep me").unwrap();

    load_learning_from_sidecar(
        store,
        Some(&sidecar),
        &keep_keys_from(&config),
        1_800_000_000,
        None,
    )
    .await;

    assert!(
        !orphan.exists(),
        "orphaned sidecar temp file must be swept at load"
    );
    assert!(foreign.exists(), "unrelated tmp files must not be touched");
}

#[cfg(unix)]
#[tokio::test]
async fn unsafe_sidecar_and_orphan_are_rejected_and_preserved() {
    use std::os::unix::fs::PermissionsExt;

    let _guard = STORE_LOCK.lock().await;
    let config = chain_config();
    let store = global_learned_store();
    store.clear_all();
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let sidecar = dir.path().join("config.judge-learning.json");
    std::fs::write(&sidecar, b"{} ").unwrap();
    std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o644)).unwrap();
    let orphan = dir.path().join(".config.judge-learning.json.unsafe.tmp");
    std::fs::write(&orphan, b"unsafe orphan").unwrap();
    std::fs::set_permissions(&orphan, std::fs::Permissions::from_mode(0o644)).unwrap();

    load_learning_from_sidecar(
        store,
        Some(&sidecar),
        &keep_keys_from(&config),
        1_800_000_000,
        None,
    )
    .await;

    assert!(store.snapshot().is_empty());
    assert_eq!(std::fs::read(&sidecar).unwrap(), b"{} ");
    assert_eq!(std::fs::read(&orphan).unwrap(), b"unsafe orphan");
}
