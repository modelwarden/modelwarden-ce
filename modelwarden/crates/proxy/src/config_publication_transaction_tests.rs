use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::http::{HeaderMap, header};
use mw_core::{
    config::ModelWardenConfig,
    credentials::SecretReference,
    sensitive_file::{private_test_tempdir, write_sensitive_file_async},
};
use serde_json::{Value, json};
use tokio::{sync::Notify, time::timeout};

use super::{
    ConfigApplyError, ConfigPersistence, ConfigTransactionError, ConfigTransactionFailureReporter,
    ConfigTransactionPhase, PreparedConfigApply, spawn_config_transaction,
    spawn_config_transaction_with_persistence,
};
use crate::{
    config_application::prepare,
    config_persistence::{
        config_document_revision, config_revision, testing::arm_destination_fail,
    },
    config_write_lock::OwnedConfigWriteGuard,
    free_config::effective_config,
    owner_only::{self, AdmittedCandidate},
    server::{AppState, test_state},
};

fn config_in(directory: &Path) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.dashboard.password = "fixture-admin-password".into();
    config.logging.folder = directory.join("logs").display().to_string();
    config.audit.log_dir = directory.join("audit").display().to_string();
    config.kill_switch.sentinel_path = directory.join("kill-switch").display().to_string();
    config
}

async fn write_document(path: &Path, document: &Value) -> Vec<u8> {
    // Noncanonical whitespace distinguishes the prior bytes from reserialization.
    let bytes = format!("\n{}\n \n", serde_json::to_string(document).unwrap()).into_bytes();
    write_sensitive_file_async(path, &bytes).await.unwrap();
    bytes
}

fn backups(path: &Path) -> Vec<PathBuf> {
    let prefix = format!(
        "{}.provider-backup-",
        path.file_name().unwrap().to_string_lossy()
    );
    std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(prefix.as_str())
        })
        .map(|entry| entry.path())
        .collect()
}

fn record_reports() -> (
    Arc<Mutex<Vec<ConfigTransactionPhase>>>,
    ConfigTransactionFailureReporter,
) {
    let reports = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::clone(&reports);
    (
        reports,
        Arc::new(move |phase| observed.lock().unwrap().push(phase)),
    )
}

async fn admit(
    state: &AppState,
    baseline: &ModelWardenConfig,
    candidate: ModelWardenConfig,
) -> (OwnedConfigWriteGuard, AdmittedCandidate) {
    let mut headers = HeaderMap::new();
    let secret = if !baseline.dashboard.password.is_empty() {
        baseline.dashboard.password.clone()
    } else {
        baseline.api_key.clone()
    };
    if !secret.is_empty() {
        let cookie = state
            .authentication
            .login(secret)
            .await
            .expect("fixture password authenticates");
        headers.insert(
            header::COOKIE,
            cookie.split(';').next().unwrap().parse().unwrap(),
        );
    }
    let grant = state.authentication.authenticate(&headers).unwrap();
    let guard = state.config_write_lock.clone().lock_owned().await;
    assert!(state.authentication.is_current_grant(&grant));
    let raw = owner_only::admit(&grant, baseline, candidate).unwrap();
    (guard, raw)
}

#[tokio::test]
async fn selected_document_keeps_raw_preferences_and_returns_its_revision() {
    let directory = private_test_tempdir().unwrap();
    let path = directory.path().join("config.json");
    let mut baseline = config_in(directory.path());
    baseline.route = serde_json::from_value(json!({
        "fixture-model": [
            {"name":"first", "endpoint":"http://127.0.0.1:9/v1", "api_key":"fixture-one", "priority":1},
            {"name":"second", "endpoint":"http://127.0.0.1:9/v1", "api_key":"fixture-two", "priority":2}
        ]
    }))
    .unwrap();
    // The same raw route begins with two bindings, while runtime keeps one.
    let state = test_state(effective_config(&baseline));
    assert_eq!(state.config.read().await.route["fixture-model"].len(), 1);
    let mut before = serde_json::to_value(&baseline).unwrap();
    before.as_object_mut().unwrap().remove("api_key");
    before["audit"]["fixture_extension"] = json!("keep");
    let previous_bytes = write_document(&path, &before).await;
    let mut document = before.clone();
    document["audit"]["log_allowed"] = json!(true);
    let mut candidate = baseline.clone();
    candidate.audit.log_allowed = true;

    let (guard, raw) = admit(&state, &baseline, candidate).await;
    let prepared = prepare(&state, &baseline, raw.config().clone(), Default::default())
        .await
        .unwrap();
    let (reports, report) = record_reports();
    let committed = spawn_config_transaction_with_persistence(
        state.clone(),
        guard,
        ConfigPersistence {
            path: Some(path.clone()),
            previous_revision: config_document_revision(&before),
            document: Some(document.clone()),
            rollback_document: None,
            check_saved_revision: true,
        },
        raw,
        prepared,
        report,
    )
    .await
    .unwrap()
    .unwrap();

    assert_eq!(committed.revision, config_document_revision(&document));
    assert_ne!(committed.revision, config_revision(&committed.raw));
    assert_eq!(committed.raw.route["fixture-model"].len(), 2);
    assert_eq!(committed.effective.route["fixture-model"].len(), 1);
    let running = state.config.read().await;
    assert_eq!(running.route["fixture-model"].len(), 1);
    assert!(running.audit.log_allowed);
    let saved: Value = serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
    assert_eq!(saved, document);
    let backup = backups(&path);
    assert_eq!(backup.len(), 1);
    assert_eq!(tokio::fs::read(&backup[0]).await.unwrap(), previous_bytes);
    assert!(reports.lock().unwrap().is_empty());
}

#[tokio::test]
async fn mismatched_or_unparseable_document_is_rejected_before_persist_or_apply() {
    let directory = private_test_tempdir().unwrap();
    let path = directory.path().join("config.json");
    let baseline = config_in(directory.path());
    let state = test_state(baseline.clone());
    let before = serde_json::to_value(&baseline).unwrap();
    let previous_bytes = write_document(&path, &before).await;
    let mut mismatched = before.clone();
    mismatched["audit_only"] = json!(true);
    let mut unparseable = before.clone();
    unparseable["enabled"] = json!("not-a-bool");

    for document in [mismatched, unparseable] {
        let (guard, raw) = admit(&state, &baseline, baseline.clone()).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let applied = Arc::clone(&calls);
        let candidate = baseline.clone();
        let prepared = PreparedConfigApply::new(async move {
            applied.fetch_add(1, Ordering::SeqCst);
            candidate
        });
        let (reports, report) = record_reports();
        let result = spawn_config_transaction_with_persistence(
            state.clone(),
            guard,
            ConfigPersistence {
                path: Some(path.clone()),
                previous_revision: config_document_revision(&before),
                document: Some(document),
                rollback_document: None,
                check_saved_revision: true,
            },
            raw,
            prepared,
            report,
        )
        .await
        .unwrap();

        assert!(matches!(result, Err(ConfigTransactionError::Apply)));
        assert_eq!(
            reports.lock().unwrap().as_slice(),
            &[ConfigTransactionPhase::Apply]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!state.config.read().await.audit_only);
        assert_eq!(tokio::fs::read(&path).await.unwrap(), previous_bytes);
        assert!(backups(&path).is_empty());
    }
}

#[tokio::test]
async fn a_changed_saved_revision_has_no_backup_or_application_side_effects() {
    let directory = private_test_tempdir().unwrap();
    let path = directory.path().join("config.json");
    let baseline = config_in(directory.path());
    let state = test_state(baseline.clone());
    let before = serde_json::to_value(&baseline).unwrap();
    let mut external = before.clone();
    external["version"] = json!("external-update");
    let external_bytes = write_document(&path, &external).await;
    let mut candidate = baseline.clone();
    candidate.version = "admitted-update".into();
    let document = serde_json::to_value(&candidate).unwrap();

    let (guard, raw) = admit(&state, &baseline, candidate).await;
    let prepared = prepare(&state, &baseline, raw.config().clone(), Default::default())
        .await
        .unwrap();
    let (reports, report) = record_reports();
    let result = spawn_config_transaction_with_persistence(
        state.clone(),
        guard,
        ConfigPersistence {
            path: Some(path.clone()),
            previous_revision: config_document_revision(&before),
            document: Some(document),
            rollback_document: None,
            check_saved_revision: true,
        },
        raw,
        prepared,
        report,
    )
    .await
    .unwrap();

    assert!(matches!(result, Err(ConfigTransactionError::Conflict)));
    assert!(reports.lock().unwrap().is_empty());
    assert_eq!(state.config.read().await.version, baseline.version);
    assert_eq!(tokio::fs::read(&path).await.unwrap(), external_bytes);
    assert!(backups(&path).is_empty());
}

#[tokio::test]
async fn detached_destination_failure_keeps_the_prior_file_and_verified_backup() {
    let directory = private_test_tempdir().unwrap();
    let path = directory.path().join("config.json");
    let baseline = config_in(directory.path());
    let state = test_state(baseline.clone());
    let before = serde_json::to_value(&baseline).unwrap();
    let previous_bytes = write_document(&path, &before).await;
    let mut candidate = baseline.clone();
    candidate.version = "should-remain-unapplied".into();

    let (guard, raw) = admit(&state, &baseline, candidate).await;
    let prepared = prepare(&state, &baseline, raw.config().clone(), Default::default())
        .await
        .unwrap();
    let (reports, report) = record_reports();
    let result = arm_destination_fail(async {
        spawn_config_transaction(
            state.clone(),
            guard,
            Some(path.clone()),
            config_revision(&baseline),
            raw,
            prepared,
            report,
        )
        .await
        .unwrap()
    })
    .await;

    assert!(matches!(result, Err(ConfigTransactionError::Persist)));
    assert_eq!(
        reports.lock().unwrap().as_slice(),
        &[ConfigTransactionPhase::Persist]
    );
    assert_eq!(state.config.read().await.version, baseline.version);
    assert_eq!(tokio::fs::read(&path).await.unwrap(), previous_bytes);
    let backup = backups(&path);
    assert_eq!(backup.len(), 1);
    assert_eq!(tokio::fs::read(&backup[0]).await.unwrap(), previous_bytes);
    assert!(state.config_write_lock.try_lock().is_ok());
}

#[tokio::test]
async fn credential_migration_uses_the_protected_rollback_document() {
    let directory = private_test_tempdir().unwrap();
    let path = directory.path().join("config.json");
    let old_source = directory.path().join("old-client-key");
    let new_source = directory.path().join("new-client-key");
    // These are synthetic fixture values, stored only in this test directory.
    const OLD: &str = "original-client-fixture-key";
    const NEW: &str = "replacement-client-fixture-key";
    write_sensitive_file_async(&old_source, OLD.as_bytes())
        .await
        .unwrap();
    write_sensitive_file_async(&new_source, NEW.as_bytes())
        .await
        .unwrap();
    let mut baseline = config_in(directory.path());
    baseline.api_key = OLD.into();
    let state = test_state(baseline.clone());
    let before = serde_json::to_value(&baseline).unwrap();
    write_document(&path, &before).await;

    let mut rollback = baseline.clone();
    rollback.api_key.clear();
    rollback.api_key_ref = Some(SecretReference::File { path: old_source });
    let rollback_document = serde_json::to_value(&rollback).unwrap();
    let mut candidate = baseline.clone();
    candidate.api_key.clear();
    candidate.api_key_ref = Some(SecretReference::File { path: new_source });
    let document = serde_json::to_value(&candidate).unwrap();

    let (guard, raw) = admit(&state, &baseline, candidate).await;
    let prepared = prepare(&state, &baseline, raw.config().clone(), Default::default())
        .await
        .unwrap();
    let (reports, report) = record_reports();
    spawn_config_transaction_with_persistence(
        state.clone(),
        guard,
        ConfigPersistence {
            path: Some(path.clone()),
            previous_revision: config_document_revision(&before),
            document: Some(document.clone()),
            rollback_document: Some(rollback_document.clone()),
            check_saved_revision: true,
        },
        raw,
        prepared,
        report,
    )
    .await
    .unwrap()
    .unwrap();

    let backup = backups(&path);
    assert_eq!(backup.len(), 1);
    let backup_text = tokio::fs::read_to_string(&backup[0]).await.unwrap();
    assert!(!backup_text.contains(OLD));
    assert_eq!(
        serde_json::from_str::<Value>(&backup_text).unwrap(),
        rollback_document
    );
    let saved = tokio::fs::read_to_string(&path).await.unwrap();
    assert!(!saved.contains(OLD));
    assert!(!saved.contains(NEW));
    assert_eq!(serde_json::from_str::<Value>(&saved).unwrap(), document);
    let active = state.config.read().await;
    assert_eq!(
        state.client_key.snapshot().key_for_config(&active).unwrap(),
        Some(NEW)
    );
    assert!(reports.lock().unwrap().is_empty());
}

#[tokio::test]
async fn apply_errors_and_panics_report_apply_once_after_persistence() {
    for simulated_panic in [false, true] {
        let directory = private_test_tempdir().unwrap();
        let path = directory.path().join("config.json");
        let baseline = config_in(directory.path());
        let state = test_state(baseline.clone());
        let before = serde_json::to_value(&baseline).unwrap();
        let previous_bytes = write_document(&path, &before).await;
        let mut candidate = baseline.clone();
        candidate.version = "saved-but-unapplied".into();
        let (guard, raw) = admit(&state, &baseline, candidate).await;
        let prepared = PreparedConfigApply::try_new(async move {
            assert!(!simulated_panic, "simulated dependent application panic");
            Err(ConfigApplyError::Publication)
        });
        let (reports, report) = record_reports();
        let result = spawn_config_transaction(
            state.clone(),
            guard,
            Some(path.clone()),
            config_revision(&baseline),
            raw,
            prepared,
            report,
        )
        .await
        .unwrap();

        assert!(matches!(result, Err(ConfigTransactionError::Apply)));
        assert_eq!(
            reports.lock().unwrap().as_slice(),
            &[ConfigTransactionPhase::Apply]
        );
        assert_eq!(state.config.read().await.version, baseline.version);
        let saved: ModelWardenConfig =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        assert_eq!(saved.version, "saved-but-unapplied");
        let backup = backups(&path);
        assert_eq!(backup.len(), 1);
        assert_eq!(tokio::fs::read(&backup[0]).await.unwrap(), previous_bytes);
        assert!(state.config_write_lock.try_lock().is_ok());
    }
}

#[tokio::test]
async fn aborting_the_waiter_keeps_the_writer_through_the_owned_observer() {
    let directory = private_test_tempdir().unwrap();
    let path = directory.path().join("config.json");
    let baseline = config_in(directory.path());
    let state = test_state(baseline.clone());
    write_document(&path, &serde_json::to_value(&baseline).unwrap()).await;
    let mut candidate = baseline.clone();
    candidate.version = "detached-observer".into();
    let (guard, raw) = admit(&state, &baseline, candidate).await;

    let entered = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let completed = Arc::new(AtomicUsize::new(0));
    let notify = Arc::clone(&entered);
    let release = Arc::clone(&resume);
    let finished = Arc::clone(&completed);
    let prepared = prepare(&state, &baseline, raw.config().clone(), Default::default())
        .await
        .unwrap()
        .observe(move |effective| async move {
            assert_eq!(effective.version, "detached-observer");
            notify.notify_one();
            release.notified().await;
            finished.fetch_add(1, Ordering::SeqCst);
        });
    let (reports, report) = record_reports();
    let transaction = spawn_config_transaction(
        state.clone(),
        guard,
        Some(path.clone()),
        config_revision(&baseline),
        raw,
        prepared,
        report,
    );
    let waiter = tokio::spawn(transaction);
    timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    waiter.abort();
    assert!(matches!(waiter.await, Err(error) if error.is_cancelled()));

    assert!(state.config_write_lock.try_lock().is_err());
    assert_eq!(completed.load(Ordering::SeqCst), 0);
    assert_eq!(state.config.read().await.version, "detached-observer");
    let saved: ModelWardenConfig =
        serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
    assert_eq!(saved.version, "detached-observer");

    resume.notify_one();
    let _next = timeout(
        Duration::from_secs(2),
        state.config_write_lock.clone().lock_owned(),
    )
    .await
    .unwrap();
    assert_eq!(completed.load(Ordering::SeqCst), 1);
    assert!(reports.lock().unwrap().is_empty());
}

#[tokio::test]
async fn provider_publication_preserves_loaded_sources_on_failed_replacement() {
    let directory = private_test_tempdir().unwrap();
    let source = directory.path().join("provider.secret");
    let replacement = directory.path().join("replacement.secret");
    write_sensitive_file_async(&source, b"EMBEDDED_A")
        .await
        .unwrap();
    let mut baseline = config_in(directory.path());
    baseline.provider_accounts = serde_json::from_value(json!({"account": {
        "transports":{"chat":{"endpoint":"http://127.0.0.1:9/v1", "format":"openai"}}
    }}))
    .unwrap();
    baseline
        .provider_accounts
        .get_mut("account")
        .unwrap()
        .api_key_ref = Some(SecretReference::File {
        path: source.clone(),
    });
    let state = test_state(effective_config(&baseline));
    let first = state.provider_credentials.snapshot();
    tokio::fs::remove_file(source).await.unwrap();

    let mut unrelated = baseline.clone();
    unrelated.audit.log_allowed = !baseline.audit.log_allowed;
    let (guard, raw) = admit(&state, &baseline, unrelated.clone()).await;
    let prepared = prepare(&state, &baseline, raw.config().clone(), Default::default())
        .await
        .unwrap();
    let (reports, report) = record_reports();
    spawn_config_transaction(
        state.clone(),
        guard,
        None,
        config_revision(&baseline),
        raw,
        prepared,
        report,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(Arc::ptr_eq(&first, &state.provider_credentials.snapshot()));
    assert_eq!(
        state.config.read().await.audit.log_allowed,
        unrelated.audit.log_allowed
    );
    assert!(reports.lock().unwrap().is_empty());

    let mut updated = unrelated.clone();
    updated
        .provider_accounts
        .get_mut("account")
        .unwrap()
        .api_key_ref = Some(SecretReference::File {
        path: replacement.clone(),
    });
    let (guard, raw) = admit(&state, &unrelated, updated.clone()).await;
    assert!(
        prepare(&state, &unrelated, raw.config().clone(), Default::default())
            .await
            .is_err()
    );
    assert!(Arc::ptr_eq(&first, &state.provider_credentials.snapshot()));
    drop((guard, raw));

    write_sensitive_file_async(&replacement, b"EMBEDDED_B")
        .await
        .unwrap();
    let (guard, raw) = admit(&state, &unrelated, updated).await;
    let prepared = prepare(&state, &unrelated, raw.config().clone(), Default::default())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&first, &state.provider_credentials.snapshot()));
    let (reports, report) = record_reports();
    spawn_config_transaction(
        state.clone(),
        guard,
        None,
        config_revision(&unrelated),
        raw,
        prepared,
        report,
    )
    .await
    .unwrap()
    .unwrap();
    let current = state.provider_credentials.snapshot();
    assert!(!Arc::ptr_eq(&first, &current));
    assert_eq!(
        current
            .account_pool(&*state.config.read().await, "account")
            .unwrap()
            .unwrap()
            .primary(),
        "EMBEDDED_B"
    );
    assert!(reports.lock().unwrap().is_empty());
}
