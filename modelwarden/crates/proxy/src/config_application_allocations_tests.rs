use super::{
    WatchedConfig, prepare,
    tests::{raw_preferences, runtime},
};
use axum::http::{HeaderMap, header};
use chrono::Utc;
use mw_core::{
    allocations::{
        ALLOCATION_SCHEMA_VERSION, AllocationDocument, AllocationDraft, AllocationError,
        AllocationKind, AllocationMutation, AllocationRuntimeError, AllocationVerdict,
    },
    config::ModelWardenConfig,
    observability::ErrorStore,
    types::{FinalAction, ToolCall},
};
use serde_json::json;
use std::{
    future::Future,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
    time::Duration,
};

use crate::{
    allocations_runtime::{AllocationsRuntime, sidecar_path},
    config_persistence::config_revision,
    config_publication::{
        ConfigApplyError, ConfigTransactionError, ConfigTransactionPhase, PreparedConfigApply,
        spawn_config_transaction,
    },
    owner_only,
    pipeline::SafetyPipeline,
    server::AppState,
};
use tokio::sync::oneshot;

const RAW_PUBLICATION_MARKER: &str = "raw-allocation-publication-marker";

async fn evaluate_raw_publication_marker(
    pipeline: &mut SafetyPipeline,
    config: &ModelWardenConfig,
) -> FinalAction {
    pipeline
        .evaluate(
            "00000000-0000-0000-0000-000000000019",
            "raw-allocation-publication",
            &ToolCall {
                provider: "fixture".into(),
                call_id: "raw-publication-call".into(),
                name: "bash".into(),
                arguments: json!({"command": format!("echo {RAW_PUBLICATION_MARKER}")}),
                index: None,
            },
            config,
        )
        .await
        .final_action
}

fn owned_temp() -> tempfile::TempDir {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    directory
}

fn admitted_pipeline(state: &AppState) -> SafetyPipeline {
    state
        .pipeline_templates
        .current()
        .request_pipeline(
            state.behavioral.snapshot(),
            crate::pipeline::capacity::CapacityPolicy::fail_fast(),
            crate::pipeline::EndpointCeiling::Unknown,
        )
        .with_judge_concurrency(state.judge_concurrency.clone())
}

fn fixture_config(directory: &Path, enabled: bool) -> ModelWardenConfig {
    let mut raw = raw_preferences();
    raw.dashboard.password = "allocation-publication-password".into();
    raw.audit.log_dir = directory.join("audit").display().to_string();
    raw.logging.folder = directory.join("logs").display().to_string();
    raw.allocations.enabled = enabled;
    raw
}

fn write_config(path: &Path, config: &ModelWardenConfig) -> Vec<u8> {
    let bytes = serde_json::to_vec_pretty(config).unwrap();
    mw_core::sensitive_file::write_sensitive_file_sync(path, &bytes).unwrap();
    bytes
}

const TEST_OPERATOR_TOKEN: &str = "mwop_alloc_test_operator_automation_token_0123456789";

fn authorization(state: &AppState) -> HeaderMap {
    state
        .authentication
        .set_operator_token(Some(
            mw_core::credentials::SecretValue::new(TEST_OPERATOR_TOKEN.to_owned()).unwrap(),
        ))
        .expect("install test operator token");
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {TEST_OPERATOR_TOKEN}").parse().unwrap(),
    );
    headers
}

async fn initialize(state: &AppState, config: &ModelWardenConfig) {
    let prepared = state
        .allocations_runtime
        .prepare_config(config.allocations.clone(), Utc::now())
        .await
        .unwrap();
    state.allocations_runtime.commit_config(prepared).unwrap();
}

fn draft(pattern: &str) -> AllocationMutation {
    AllocationMutation::AddManual(AllocationDraft {
        tool_name: "shell".into(),
        kind: AllocationKind::Exact,
        pattern: pattern.into(),
        verdict: AllocationVerdict::Ask,
        confidence: 90,
        risk_tier: 2,
        pinned: false,
        route_scope: None,
    })
}

async fn seed_sidecar(config_path: &Path, pattern: &str) -> AllocationDocument {
    let runtime = AllocationsRuntime::new(
        Some(config_path.to_path_buf()),
        Arc::new(Mutex::new(ErrorStore::new())),
    );
    let mut config = mw_core::config::AllocationsConfig {
        enabled: true,
        ..Default::default()
    };
    let prepared = runtime
        .prepare_config(config.clone(), Utc::now())
        .await
        .unwrap();
    let version = runtime.commit_config(prepared).unwrap();
    runtime
        .mutate(version, draft(pattern), Utc::now())
        .await
        .unwrap();
    config.enabled = false;
    let prepared = runtime.prepare_config(config, Utc::now()).await.unwrap();
    runtime.commit_config(prepared).unwrap();
    serde_json::from_slice(&std::fs::read(sidecar_path(config_path)).unwrap()).unwrap()
}

fn allocation_pattern(document: &AllocationDocument) -> Option<&str> {
    document.entries.first().map(|entry| entry.pattern.as_str())
}

#[tokio::test]
async fn watched_enable_loads_existing_sidecar_and_unrelated_edits_do_not_reread_it() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let raw = fixture_config(directory.path(), false);
    write_config(&config_path, &raw);
    let state = runtime(&config_path, &raw);
    initialize(&state, &raw).await;
    let seeded = seed_sidecar(&config_path, "echo loaded-from-disk").await;
    assert_eq!(allocation_pattern(&seeded), Some("echo loaded-from-disk"));

    let mut enabled = raw.clone();
    enabled.allocations.enabled = true;
    let watched = WatchedConfig::start(&state).await;
    let decision = watched.edit(&enabled).await;
    assert_eq!(decision.apply_state, "applied", "{decision:?}");
    let loaded = state.allocations_runtime.snapshot().await;
    assert!(loaded.ready);
    assert!(loaded.snapshot.enabled);
    assert_eq!(
        allocation_pattern(&loaded.snapshot.document),
        Some("echo loaded-from-disk")
    );

    mw_core::sensitive_file::write_sensitive_file_async(
        &sidecar_path(&config_path),
        b"corrupt only if unexpectedly reread",
    )
    .await
    .unwrap();

    // Preparing an unrelated same-enabled edit reuses the admitted store.
    let mut settings_edit = enabled.clone();
    settings_edit.audit.log_denied = !settings_edit.audit.log_denied;
    let config_guard = state.config_write_lock.clone().lock_owned().await;
    let plan = prepare(&state, &enabled, settings_edit, Default::default())
        .await
        .unwrap();
    plan.commit().await.unwrap();
    drop(config_guard);
    assert_eq!(
        allocation_pattern(&state.allocations_runtime.snapshot().await.snapshot.document),
        Some("echo loaded-from-disk")
    );

    let mut raw_edit = enabled.clone();
    raw_edit.audit.log_allowed = !raw_edit.audit.log_allowed;
    let decision = watched.edit(&raw_edit).await;
    assert_eq!(decision.apply_state, "applied", "{decision:?}");
    assert_eq!(
        allocation_pattern(&state.allocations_runtime.snapshot().await.snapshot.document),
        Some("echo loaded-from-disk")
    );
}

#[derive(Clone, Copy)]
enum InvalidSidecar {
    Corrupt,
    Future,
    #[cfg(unix)]
    UnsafePermissions,
}

impl InvalidSidecar {
    fn label(&self) -> &'static str {
        match self {
            Self::Corrupt => "corrupt",
            Self::Future => "future",
            #[cfg(unix)]
            Self::UnsafePermissions => "unsafe-permissions",
        }
    }

    fn expected_error(&self) -> AllocationRuntimeError {
        match self {
            Self::Corrupt => AllocationError::InvalidDocument.into(),
            Self::Future => AllocationError::UnsupportedSchema.into(),
            #[cfg(unix)]
            Self::UnsafePermissions => AllocationRuntimeError::StorageRead,
        }
    }
}

#[tokio::test]
async fn enable_preparation_rejects_unreadable_or_invalid_sidecars_inertly() {
    let cases = [
        InvalidSidecar::Corrupt,
        InvalidSidecar::Future,
        #[cfg(unix)]
        InvalidSidecar::UnsafePermissions,
    ];

    for case in cases {
        let directory = owned_temp();
        let case_dir = directory.path().join(case.label());
        std::fs::create_dir(&case_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&case_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let config_path = case_dir.join("config.json");
        let raw = fixture_config(&case_dir, false);
        let saved = write_config(&config_path, &raw);
        let state = runtime(&config_path, &raw);
        initialize(&state, &raw).await;

        let sidecar = sidecar_path(&config_path);
        let bytes = match case {
            InvalidSidecar::Corrupt => b"not allocation JSON".to_vec(),
            InvalidSidecar::Future => {
                let document = AllocationDocument {
                    schema_version: ALLOCATION_SCHEMA_VERSION + 1,
                    ..AllocationDocument::default()
                };
                serde_json::to_vec(&document).unwrap()
            }
            #[cfg(unix)]
            InvalidSidecar::UnsafePermissions => {
                serde_json::to_vec(&AllocationDocument::default()).unwrap()
            }
        };
        mw_core::sensitive_file::write_sensitive_file_async(&sidecar, &bytes)
            .await
            .unwrap();
        #[cfg(unix)]
        if matches!(case, InvalidSidecar::UnsafePermissions) {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        let mut candidate = raw.clone();
        candidate.allocations.enabled = true;
        {
            let _writer = state.config_write_lock.clone().lock_owned().await;
            match prepare(&state, &raw, candidate, Default::default()).await {
                Err(ConfigApplyError::Allocation(error)) => {
                    assert_eq!(error, case.expected_error(), "{}", case.label());
                }
                _ => panic!("invalid sidecar was not refused: {}", case.label()),
            }
        }
        assert_eq!(
            std::fs::read(&config_path).unwrap(),
            saved,
            "{}",
            case.label()
        );
        assert_eq!(std::fs::read(&sidecar).unwrap(), bytes, "{}", case.label());

        let active = state.config.read().await;
        assert!(!active.allocations.enabled, "{}", case.label());
        drop(active);
        let snapshot = state.allocations_runtime.snapshot().await;
        assert!(snapshot.ready, "{}", case.label());
        assert!(!snapshot.snapshot.enabled, "{}", case.label());
        assert!(
            snapshot.snapshot.document.entries.is_empty(),
            "{}",
            case.label()
        );
        let errors = state.error_store.lock().unwrap();
        assert_eq!(errors.len(), 1, "{}", case.label());
        assert_eq!(
            errors.all(0, 1)[0].fingerprint.as_deref(),
            Some("allocations.load_failed"),
            "{}",
            case.label()
        );
    }
}

#[tokio::test]
async fn watched_disable_flushes_admitted_mutations_before_deactivating() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let raw = fixture_config(directory.path(), true);
    write_config(&config_path, &raw);
    let state = runtime(&config_path, &raw);
    initialize(&state, &raw).await;
    let version = state.allocations_runtime.snapshot().await.snapshot.version;
    state
        .allocations_runtime
        .mutate(version, draft("echo flush-before-disable"), Utc::now())
        .await
        .unwrap();

    let mut disabled = raw.clone();
    disabled.allocations.enabled = false;
    let watched = WatchedConfig::start(&state).await;
    let decision = watched.edit(&disabled).await;
    assert_eq!(decision.apply_state, "applied", "{decision:?}");

    let saved: ModelWardenConfig =
        serde_json::from_slice(&std::fs::read(&config_path).unwrap()).unwrap();
    assert!(!saved.allocations.enabled);
    assert!(!state.config.read().await.allocations.enabled);
    let snapshot = state.allocations_runtime.snapshot().await;
    assert!(!snapshot.snapshot.enabled);
    let persisted: AllocationDocument =
        serde_json::from_slice(&std::fs::read(sidecar_path(&config_path)).unwrap()).unwrap();
    assert_eq!(
        allocation_pattern(&persisted),
        Some("echo flush-before-disable")
    );
    assert!(state.error_store.lock().unwrap().is_empty());
}

#[tokio::test]
async fn cancelled_raw_writer_keeps_config_and_allocations_excluded_until_publication() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let mut raw = fixture_config(directory.path(), true);
    raw.heuristics_only = true;
    let state = runtime(&config_path, &raw);
    write_config(&config_path, &raw);
    initialize(&state, &raw).await;

    let mut candidate = raw.clone();
    candidate.version = "atomic-allocation-publication".into();
    candidate.loop_prevention.max_consecutive =
        candidate.loop_prevention.max_consecutive.saturating_add(1);
    candidate.heuristic_patterns.push(json!({
        "name": RAW_PUBLICATION_MARKER,
        "pattern_type": {
            "ArgRegex": {
                "cmd": "echo",
                "regex": RAW_PUBLICATION_MARKER,
            }
        },
        "risk_level": "low",
        "description": "fixture publication marker",
        "enabled": "true",
        "allowed_dirs": null,
    }));

    // An evaluation admitted before the write keeps its config and engine.
    let mut old_pipeline = admitted_pipeline(&state);
    assert_eq!(
        evaluate_raw_publication_marker(&mut old_pipeline, &raw).await,
        FinalAction::Allow
    );
    // The detached transaction starts the prepared commit after the write.
    // Park that commit while its plan still owns the allocation operation.
    let (persisted_tx, persisted_rx) = oneshot::channel();
    let (publish_tx, publish_rx) = oneshot::channel();
    let write_state = state.clone();
    let write_path = config_path.clone();
    let write_baseline = raw.clone();
    let write_candidate = candidate.clone();
    let writer = tokio::spawn(async move {
        let grant = write_state
            .authentication
            .authenticate_bearer(&authorization(&write_state))
            .unwrap();
        let guard = write_state.config_write_lock.clone().lock_owned().await;
        assert!(write_state.authentication.is_current_grant(&grant));
        let admitted = owner_only::admit(&grant, &write_baseline, write_candidate.clone())
            .unwrap_or_else(|_| panic!("allocation fixture did not admit its raw update"));
        let plan = prepare(
            &write_state,
            &write_baseline,
            write_candidate,
            Default::default(),
        )
        .await
        .unwrap();
        let parked = PreparedConfigApply::try_new(async move {
            persisted_tx
                .send(())
                .expect("test is watching for durable persistence");
            publish_rx
                .await
                .expect("test releases the publication gate");
            plan.commit().await
        });
        spawn_config_transaction(
            write_state,
            guard,
            Some(write_path),
            config_revision(&write_baseline),
            admitted,
            parked,
            Arc::new(|phase| panic!("unexpected transaction failure: {phase:?}")),
        )
        .await
        .unwrap()
    });

    tokio::time::timeout(Duration::from_secs(5), persisted_rx)
        .await
        .expect("detached transaction did not reach its commit")
        .unwrap();
    let persisted: ModelWardenConfig =
        serde_json::from_slice(&std::fs::read(&config_path).unwrap()).unwrap();
    assert_eq!(persisted.version, candidate.version);
    // Readers are not parked behind the held transaction and still see the
    // configuration that matches the admitted engine.
    let visible = tokio::time::timeout(Duration::from_millis(250), state.config.read())
        .await
        .expect("active config readers must not wait behind the transaction")
        .version
        .clone();
    assert_ne!(
        visible, candidate.version,
        "the new config was visible before its pipeline"
    );
    assert!(!writer.is_finished());
    assert!(state.config_write_lock.try_lock().is_err());

    let mut evaluation = Box::pin(state.allocations_runtime.begin_evaluation());
    let evaluation_waited = std::future::poll_fn(|context| {
        Poll::Ready(matches!(evaluation.as_mut().poll(context), Poll::Pending))
    })
    .await;
    assert!(
        evaluation_waited,
        "allocation operation was released before config and pipeline publication"
    );

    // The handler waiting on its owned transaction may be cancelled, but the
    // admitted durable transaction must retain both publication guards.
    writer.abort();
    assert!(matches!(writer.await, Err(error) if error.is_cancelled()));
    assert_ne!(
        state.config.read().await.version,
        candidate.version,
        "the admitted transaction must still wait for its publication window"
    );

    assert!(state.config_write_lock.try_lock().is_err());
    publish_tx
        .send(())
        .expect("transaction survived caller cancellation");
    let permit = tokio::time::timeout(Duration::from_secs(5), evaluation.as_mut())
        .await
        .expect("allocation operation was not released after publication")
        .unwrap();
    drop(permit);

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(guard) = state.config_write_lock.try_lock() {
                drop(guard);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("owned raw-config transaction did not finish after caller cancellation");

    let active = state.config.read().await.clone();
    assert_eq!(active.version, "atomic-allocation-publication");
    let persisted: ModelWardenConfig =
        serde_json::from_slice(&std::fs::read(&config_path).unwrap()).unwrap();
    assert_eq!(persisted.version, "atomic-allocation-publication");
    let snapshot = state.allocations_runtime.snapshot().await;
    assert!(snapshot.ready);
    assert!(snapshot.snapshot.enabled);
    let mut pipeline = admitted_pipeline(&state);
    assert!(matches!(
        evaluate_raw_publication_marker(&mut pipeline, &active).await,
        FinalAction::Deny(_)
    ));
    drop((pipeline, old_pipeline));
    assert!(state.error_store.lock().unwrap().is_empty());
}

#[tokio::test]
async fn failed_sidecar_flush_rejects_disable_and_preserves_saved_and_effective_state() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let raw = fixture_config(directory.path(), true);
    let saved = write_config(&config_path, &raw);
    let state = runtime(&config_path, &raw);
    initialize(&state, &raw).await;
    let version = state.allocations_runtime.snapshot().await.snapshot.version;
    state
        .allocations_runtime
        .mutate(version, draft("echo retained-after-failure"), Utc::now())
        .await
        .unwrap();
    let sidecar = sidecar_path(&config_path);
    std::fs::create_dir(&sidecar).unwrap();

    let mut disabled = raw.clone();
    disabled.allocations.enabled = false;
    {
        let _writer = state.config_write_lock.clone().lock_owned().await;
        assert!(matches!(
            prepare(&state, &raw, disabled, Default::default()).await,
            Err(ConfigApplyError::Allocation(
                AllocationRuntimeError::StorageWrite
            ))
        ));
    }
    assert_eq!(std::fs::read(&config_path).unwrap(), saved);
    assert!(state.config.read().await.allocations.enabled);
    let snapshot = state.allocations_runtime.snapshot().await;
    assert!(snapshot.snapshot.enabled);
    assert_eq!(
        allocation_pattern(&snapshot.snapshot.document),
        Some("echo retained-after-failure")
    );
    let errors = state.error_store.lock().unwrap();
    assert_eq!(errors.len(), 1);
    assert_eq!(
        errors.all(0, 1)[0].fingerprint.as_deref(),
        Some("allocations.persist_failed")
    );
}

#[tokio::test]
async fn dropped_plan_and_failed_config_persistence_never_publish_loaded_store() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let raw = fixture_config(directory.path(), false);
    write_config(&config_path, &raw);
    seed_sidecar(&config_path, "echo publish-only-after-persist").await;
    let state = runtime(&config_path, &raw);
    initialize(&state, &raw).await;
    let mut enabled = raw.clone();
    enabled.allocations.enabled = true;

    let guard = state.config_write_lock.clone().lock_owned().await;
    let dropped = prepare(&state, &raw, enabled.clone(), Default::default())
        .await
        .unwrap();
    drop(dropped);
    let after_drop = state.allocations_runtime.snapshot().await;
    assert!(!after_drop.snapshot.enabled);
    assert!(after_drop.snapshot.document.entries.is_empty());

    let grant = state
        .authentication
        .authenticate_bearer(&authorization(&state))
        .unwrap();
    assert!(state.authentication.is_current_grant(&grant));
    let admitted = owner_only::admit(&grant, &raw, enabled.clone())
        .unwrap_or_else(|_| panic!("allocation fixture did not admit its raw update"));
    let prepared = prepare(&state, &raw, enabled, Default::default())
        .await
        .unwrap();
    let reports = Arc::new(AtomicUsize::new(0));
    let persist_reports = reports.clone();
    let missing_destination = directory.path().join("missing-parent").join("config.json");
    let transaction = spawn_config_transaction(
        state.clone(),
        guard,
        Some(missing_destination.clone()),
        config_revision(&raw),
        admitted,
        prepared,
        Arc::new(move |phase| {
            assert_eq!(phase, ConfigTransactionPhase::Persist);
            persist_reports.fetch_add(1, Ordering::SeqCst);
        }),
    );
    match transaction.await.unwrap() {
        Err(ConfigTransactionError::Persist) => {}
        Err(other) => panic!("unexpected transaction failure: {other:?}"),
        Ok(_) => panic!("config persistence unexpectedly succeeded"),
    }
    assert_eq!(reports.load(Ordering::SeqCst), 1);
    assert!(!missing_destination.exists());
    let after_failure = state.allocations_runtime.snapshot().await;
    assert!(!after_failure.snapshot.enabled);
    assert!(after_failure.snapshot.document.entries.is_empty());
    assert_eq!(
        allocation_pattern(
            &serde_json::from_slice::<AllocationDocument>(
                &std::fs::read(sidecar_path(&config_path)).unwrap()
            )
            .unwrap()
        ),
        Some("echo publish-only-after-persist")
    );
}
