use super::*;
use mw_core::allocations::{
    AllocationDraft, AllocationError, AllocationKind, AllocationProvenance, AllocationQuery,
    AllocationStatus, AllocationVerdict,
};
use std::{future::Future, task::Poll};
use tempfile::TempDir;

#[path = "expiry_tests.rs"]
mod expiry_tests;

#[path = "learning_tests.rs"]
mod learning_tests;

#[path = "activity_tests.rs"]
mod activity_tests;

fn errors() -> Arc<StdMutex<ErrorStore>> {
    Arc::new(StdMutex::new(ErrorStore::new()))
}

fn config(enabled: bool) -> AllocationsConfig {
    AllocationsConfig {
        enabled,
        ..AllocationsConfig::default()
    }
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

fn owned_temp() -> TempDir {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    directory
}

async fn configure(runtime: &AllocationsRuntime, enabled: bool) -> u64 {
    let prepared = runtime
        .prepare_config(config(enabled), Utc::now())
        .await
        .unwrap();
    runtime.commit_config(prepared).unwrap()
}

#[tokio::test]
async fn disabled_runtime_never_touches_an_unavailable_sidecar_parent() {
    let directory = owned_temp();
    let missing_parent = directory.path().join("absent");
    let config_path = missing_parent.join("config.json");
    let sink = errors();
    let runtime = AllocationsRuntime::new(Some(config_path.clone()), sink.clone());

    let invalid = AllocationsConfig {
        enabled: true,
        min_confidence: 101,
        ..AllocationsConfig::default()
    };
    assert_eq!(
        runtime.prepare_config(invalid, Utc::now()).await.err(),
        Some(AllocationRuntimeError::Invalid {
            error: AllocationError::InvalidEntry,
        })
    );
    assert_eq!(sink.lock().unwrap().len(), 0);
    assert!(!missing_parent.exists());

    let version = configure(&runtime, false).await;
    assert_eq!(
        runtime
            .mutate(version, draft("echo must-not-apply"), Utc::now())
            .await
            .err(),
        Some(AllocationRuntimeError::Invalid {
            error: AllocationError::Disabled,
        })
    );
    let writer = runtime.start_persistence_writer();
    tokio::time::sleep(PERSISTENCE_INTERVAL * 2).await;
    runtime.stop_and_flush().await.unwrap();
    writer.await.unwrap();

    let snapshot = runtime.snapshot().await;
    assert!(snapshot.ready);
    assert!(!snapshot.snapshot.enabled);
    assert!(snapshot.persistence_configured);
    assert!(!missing_parent.exists());
    assert!(!sidecar_path(&config_path).exists());
}

#[tokio::test]
async fn missing_sidecar_enables_empty_then_flushes_and_reloads_exact_state() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let runtime = AllocationsRuntime::new(Some(config_path.clone()), errors());
    let version = configure(&runtime, true).await;
    assert_eq!(version, 1);
    assert!(!sidecar_path(&config_path).exists());
    assert_eq!(runtime.snapshot().await.persisted_version, None);

    let changed = runtime
        .mutate(version, draft("echo persisted"), Utc::now())
        .await
        .unwrap();
    assert!(changed.changed);

    // Disabling first flushes the last enabled revision. Re-enabling reloads
    // that same sidecar instead of treating retained memory as durable truth.
    configure(&runtime, false).await;
    let disabled = runtime.snapshot().await;
    assert!(!disabled.snapshot.enabled);
    assert!(sidecar_path(&config_path).is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(sidecar_path(&config_path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    configure(&runtime, true).await;
    assert_eq!(runtime.snapshot().await.snapshot.document.entries.len(), 1);
    runtime.stop_and_flush().await.unwrap();

    let path = sidecar_path(&config_path);
    let bytes = std::fs::read(&path).unwrap();
    let document: AllocationDocument = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(document.entries.len(), 1);
    assert_eq!(document.entries[0].pattern, "echo persisted");
    assert_eq!(document.entries[0].status, AllocationStatus::Approved);
    assert_eq!(document.entries[0].provenance, AllocationProvenance::User);

    let loaded = load_read_only(&config_path, &config(true), Utc::now())
        .await
        .unwrap();
    assert_eq!(loaded.snapshot().document, document);
}

#[tokio::test]
async fn dropped_prepared_enable_retains_unready_disabled_state() {
    let directory = owned_temp();
    let runtime = AllocationsRuntime::new(Some(directory.path().join("config.json")), errors());
    let prepared = runtime
        .prepare_config(config(true), Utc::now())
        .await
        .unwrap();
    drop(prepared);

    let snapshot = runtime.snapshot().await;
    assert!(!snapshot.ready);
    assert!(!snapshot.snapshot.enabled);
    assert_eq!(snapshot.snapshot.version, 0);
    assert_eq!(
        runtime
            .mutate(0, draft("echo not-ready"), Utc::now())
            .await
            .err(),
        Some(AllocationRuntimeError::NotReady)
    );
}

#[tokio::test]
async fn corrupt_startup_is_unready_preserves_bytes_and_recovers_on_retry() {
    let directory = owned_temp();
    let config_path = directory.path().join("allocation-path-canary.json");
    let path = sidecar_path(&config_path);
    let corrupt = b"{not allocation json";
    mw_core::sensitive_file::write_sensitive_file_async(&path, corrupt)
        .await
        .unwrap();
    let sink = errors();
    let runtime = AllocationsRuntime::new(Some(config_path), sink.clone());

    assert!(matches!(
        runtime.prepare_config(config(true), Utc::now()).await,
        Err(AllocationRuntimeError::Invalid {
            error: AllocationError::InvalidDocument
        })
    ));
    assert!(matches!(
        runtime.prepare_config(config(true), Utc::now()).await,
        Err(AllocationRuntimeError::Invalid {
            error: AllocationError::InvalidDocument
        })
    ));
    assert_eq!(std::fs::read(&path).unwrap(), corrupt);
    let snapshot = runtime.snapshot().await;
    assert!(!snapshot.ready);
    assert!(!snapshot.snapshot.enabled);
    {
        let reports = sink.lock().unwrap();
        assert_eq!(reports.len(), 1);
        let rendered = serde_json::to_string(reports.all(0, 1)[0]).unwrap();
        assert!(!rendered.contains("allocation-path-canary"));
        assert!(!rendered.contains("not allocation json"));
    }

    mw_core::sensitive_file::write_sensitive_file_async(
        &path,
        &serde_json::to_vec(&AllocationDocument::default()).unwrap(),
    )
    .await
    .unwrap();
    configure(&runtime, true).await;
    assert!(runtime.snapshot().await.ready);
}

#[tokio::test]
async fn future_schema_is_preserved_and_never_arms_the_writer() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let path = sidecar_path(&config_path);
    let future = br#"{"schema_version":99,"normalizer_version":1,"entries":[],"quarantine":[]}"#;
    mw_core::sensitive_file::write_sensitive_file_async(&path, future)
        .await
        .unwrap();
    let runtime = AllocationsRuntime::new(Some(config_path), errors());

    assert!(matches!(
        runtime.prepare_config(config(true), Utc::now()).await,
        Err(AllocationRuntimeError::Invalid {
            error: AllocationError::UnsupportedSchema
        })
    ));
    let writer = runtime.start_persistence_writer();
    tokio::time::sleep(PERSISTENCE_INTERVAL * 2).await;
    runtime.stop_and_flush().await.unwrap();
    writer.await.unwrap();
    assert_eq!(std::fs::read(path).unwrap(), future);
}

#[cfg(unix)]
#[tokio::test]
async fn unsafe_sidecar_permissions_fail_static_bounded_read() {
    use std::os::unix::fs::PermissionsExt;

    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let path = sidecar_path(&config_path);
    std::fs::write(
        &path,
        serde_json::to_vec(&AllocationDocument::default()).unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let runtime = AllocationsRuntime::new(Some(config_path.clone()), errors());

    assert_eq!(
        runtime.prepare_config(config(true), Utc::now()).await.err(),
        Some(AllocationRuntimeError::StorageRead)
    );
    assert_eq!(
        load_read_only(&config_path, &config(true), Utc::now())
            .await
            .err(),
        Some(AllocationRuntimeError::StorageRead)
    );
}

#[tokio::test]
async fn oversized_sidecar_is_rejected_before_document_parsing() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let path = sidecar_path(&config_path);
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(u64::try_from(MAX_ALLOCATION_DOCUMENT_BYTES).unwrap() + 1)
        .unwrap();
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let runtime = AllocationsRuntime::new(Some(config_path), errors());

    assert_eq!(
        runtime.prepare_config(config(true), Utc::now()).await.err(),
        Some(AllocationRuntimeError::StorageRead)
    );
    assert_eq!(std::fs::metadata(path).unwrap().len(), 16 * 1024 * 1024 + 1);
}

#[tokio::test]
async fn failed_flush_rejects_disable_deduplicates_report_and_can_retry() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let path = sidecar_path(&config_path);
    let sink = errors();
    let runtime = AllocationsRuntime::new(Some(config_path), sink.clone());
    let version = configure(&runtime, true).await;
    runtime
        .mutate(version, draft("echo retained"), Utc::now())
        .await
        .unwrap();
    std::fs::create_dir(&path).unwrap();

    for _ in 0..2 {
        assert_eq!(
            runtime
                .prepare_config(config(false), Utc::now())
                .await
                .err(),
            Some(AllocationRuntimeError::StorageWrite)
        );
        let snapshot = runtime.snapshot().await;
        assert!(snapshot.ready);
        assert!(snapshot.snapshot.enabled);
    }
    {
        let reports = sink.lock().unwrap();
        assert_eq!(reports.len(), 1);
        let report = reports.all(0, 1)[0];
        assert_eq!(
            report.fingerprint.as_deref(),
            Some("allocations.persist_failed")
        );
        assert_eq!(report.metadata.as_ref().unwrap()["operation"], "persist");
    }

    // A no-op config commit is not storage recovery and must not re-arm the
    // same revision's diagnostic.
    configure(&runtime, true).await;
    assert_eq!(
        runtime
            .prepare_config(config(false), Utc::now())
            .await
            .err(),
        Some(AllocationRuntimeError::StorageWrite)
    );
    assert_eq!(sink.lock().unwrap().len(), 1);

    std::fs::remove_dir(&path).unwrap();
    let prepared = runtime
        .prepare_config(config(false), Utc::now())
        .await
        .unwrap();
    runtime.commit_config(prepared).unwrap();
    let snapshot = runtime.snapshot().await;
    assert!(!snapshot.snapshot.enabled);
    assert!(path.is_file());
}

#[tokio::test]
async fn canceled_disable_waiter_cannot_cancel_admitted_flush_or_failure_report() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let path = sidecar_path(&config_path);
    let sink = errors();
    let runtime = AllocationsRuntime::new(Some(config_path), sink.clone());
    let version = configure(&runtime, true).await;
    runtime
        .mutate(version, draft("echo cancellation-safe"), Utc::now())
        .await
        .unwrap();

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    *runtime
        .inner
        .write_pause
        .lock()
        .unwrap_or_else(|error| error.into_inner()) = Some((entered.clone(), release.clone()));
    let waiter_runtime = runtime.clone();
    let waiter = tokio::spawn(async move {
        waiter_runtime
            .prepare_config(config(false), Utc::now())
            .await
    });
    entered.notified().await;
    waiter.abort();
    release.notify_one();

    // Snapshot takes the same operation lock, so returning proves the detached
    // write finished and released its owned guard without a timing assumption.
    let snapshot = runtime.snapshot().await;
    assert!(snapshot.snapshot.enabled);
    assert!(path.is_file());
    let document: AllocationDocument =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(document.entries[0].pattern, "echo cancellation-safe");

    let current = runtime.snapshot().await.snapshot.version;
    runtime
        .mutate(current, draft("echo failure-still-reported"), Utc::now())
        .await
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let failed_entered = Arc::new(Notify::new());
    let failed_release = Arc::new(Notify::new());
    *runtime
        .inner
        .write_pause
        .lock()
        .unwrap_or_else(|error| error.into_inner()) =
        Some((failed_entered.clone(), failed_release.clone()));
    let waiter_runtime = runtime.clone();
    let failed_waiter = tokio::spawn(async move {
        waiter_runtime
            .prepare_config(config(false), Utc::now())
            .await
    });
    failed_entered.notified().await;
    failed_waiter.abort();
    failed_release.notify_one();

    let failed = runtime.snapshot().await;
    assert!(failed.snapshot.enabled);
    let reports = sink.lock().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(
        reports.all(0, 1)[0].fingerprint.as_deref(),
        Some("allocations.persist_failed")
    );
}

#[tokio::test]
async fn writer_coalesces_changed_revision_and_shutdown_is_idempotent() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let path = sidecar_path(&config_path);
    let runtime = AllocationsRuntime::new(Some(config_path), errors());
    let version = configure(&runtime, true).await;
    let writer = runtime.start_persistence_writer();
    runtime.start_persistence_writer().await.unwrap();
    let first = runtime
        .mutate(version, draft("echo first"), Utc::now())
        .await
        .unwrap();
    runtime
        .mutate(first.version, draft("echo second"), Utc::now())
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if path.is_file() {
                let snapshot = runtime.snapshot().await;
                if snapshot.persisted_version == Some(snapshot.snapshot.version) {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let document: AllocationDocument =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(document.entries.len(), 2);

    runtime.stop_and_flush().await.unwrap();
    runtime.stop_and_flush().await.unwrap();
    writer.await.unwrap();
    assert_eq!(
        runtime
            .mutate(
                runtime.snapshot().await.snapshot.version,
                draft("echo late"),
                Utc::now()
            )
            .await
            .err(),
        Some(AllocationRuntimeError::Stopped)
    );
}

#[tokio::test]
async fn memory_only_runtime_is_truthful_and_retains_state_across_disable() {
    let runtime = AllocationsRuntime::new(None, errors());
    let version = configure(&runtime, true).await;
    let changed = runtime
        .mutate(version, draft("echo memory"), Utc::now())
        .await
        .unwrap();
    configure(&runtime, false).await;
    configure(&runtime, true).await;
    let snapshot = runtime.snapshot().await;
    assert!(snapshot.ready);
    assert!(!snapshot.persistence_configured);
    assert_eq!(snapshot.persisted_version, None);
    assert_eq!(snapshot.snapshot.document.entries.len(), 1);
    assert!(snapshot.snapshot.version > changed.version);
}

async fn runtime_with_counted_entry(config_path: Option<PathBuf>) -> AllocationsRuntime {
    let runtime = AllocationsRuntime::new(config_path, errors());
    let version = configure(&runtime, true).await;
    runtime
        .mutate(version, draft("echo counted"), Utc::now())
        .await
        .unwrap();
    runtime
}

fn observation(view: &AllocationLookupSnapshot) -> AllocationObservation {
    view.lookup_for_observation(AllocationQuery {
        command: "echo counted",
        tool_name: "shell",
        route_scope: None,
        context_scope: None,
        workspace_root: Path::new("/tmp"),
        now: Utc::now(),
        allow_live_judge: false,
    })
    .unwrap()
    .unwrap()
}

async fn counted_view(runtime: &AllocationsRuntime) -> AllocationLookupSnapshot {
    runtime
        .capture_lookup_snapshot(&config(true))
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn completed_usage_survives_caller_cancellation_and_reloads_after_shutdown() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let runtime = runtime_with_counted_entry(Some(config_path.clone())).await;
    let ticket = observation(&counted_view(&runtime).await);
    let (completed, completion) = tokio::sync::oneshot::channel();
    let task_runtime = runtime.clone();
    let task = tokio::spawn(async move {
        let mut permit = task_runtime.begin_evaluation().await.unwrap();
        assert!(matches!(
            permit
                .observe_effective(ticket, Some("specific_flag"))
                .await
                .unwrap(),
            AllocationObservationResult::Applied { .. }
        ));
        completed.send(()).unwrap();
        std::future::pending::<()>().await;
        drop(permit);
    });
    completion.await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let snapshot = runtime.snapshot().await.snapshot;
    assert_eq!(snapshot.document.entries[0].counts.seen, 1);
    assert_eq!(snapshot.document.entries[0].counts.asked, 1);
    assert_eq!(snapshot.document.entries[0].flag_hits, 0);
    runtime.stop_and_flush().await.unwrap();

    let reloaded = AllocationsRuntime::new(Some(config_path), errors());
    configure(&reloaded, true).await;
    assert_eq!(
        reloaded.snapshot().await.snapshot.document,
        snapshot.document
    );
    assert_eq!(reloaded.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn shutdown_waits_for_admitted_usage_and_rejects_new_permits() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let runtime = runtime_with_counted_entry(Some(config_path.clone())).await;
    let ticket = observation(&counted_view(&runtime).await);
    let mut permit = runtime.begin_evaluation().await.unwrap();
    let stopping_runtime = runtime.clone();
    let stopping = tokio::spawn(async move { stopping_runtime.stop_and_flush().await });
    tokio::time::timeout(Duration::from_secs(2), async {
        while !runtime.inner.stopped.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!stopping.is_finished());
    assert_eq!(
        runtime.begin_evaluation().await.err(),
        Some(AllocationRuntimeError::Stopped)
    );
    assert!(matches!(
        permit.observe_effective(ticket, None).await.unwrap(),
        AllocationObservationResult::Applied { .. }
    ));
    drop(permit);
    tokio::time::timeout(Duration::from_secs(2), stopping)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let disk: AllocationDocument =
        serde_json::from_slice(&std::fs::read(sidecar_path(&config_path)).unwrap()).unwrap();
    assert_eq!(disk.entries[0].counts.seen, 1);
    assert_eq!(disk.entries[0].counts.asked, 1);
}

#[tokio::test]
async fn disable_serializes_with_usage_flushes_it_and_retires_old_tickets() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let runtime = runtime_with_counted_entry(Some(config_path.clone())).await;
    let view = counted_view(&runtime).await;
    let applied = observation(&view);
    let retired = observation(&view);
    let mut permit = runtime.begin_evaluation().await.unwrap();
    let task_runtime = runtime.clone();
    let (started, start) = tokio::sync::oneshot::channel();
    let disabling = tokio::spawn(async move {
        started.send(()).unwrap();
        configure(&task_runtime, false).await
    });
    start.await.unwrap();
    assert!(!disabling.is_finished());
    assert!(matches!(
        permit.observe_effective(applied, None).await.unwrap(),
        AllocationObservationResult::Applied { .. }
    ));
    drop(permit);
    tokio::time::timeout(Duration::from_secs(2), disabling)
        .await
        .unwrap()
        .unwrap();
    let bytes = std::fs::read(sidecar_path(&config_path)).unwrap();
    let disk: AllocationDocument = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(disk.entries[0].counts.asked, 1);
    let before = runtime.snapshot().await.snapshot;
    let mut permit = runtime.begin_evaluation().await.unwrap();
    assert_eq!(
        permit.observe_effective(retired, None).await.unwrap(),
        AllocationObservationResult::Retired {
            version: before.version
        }
    );
    drop(permit);
    assert_eq!(runtime.snapshot().await.snapshot, before);
    assert_eq!(std::fs::read(sidecar_path(&config_path)).unwrap(), bytes);
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn cancellation_before_permit_admission_leaves_usage_unchanged() {
    let runtime = runtime_with_counted_entry(None).await;
    let ticket = observation(&counted_view(&runtime).await);
    let before = runtime.snapshot().await.snapshot;
    // Fix 2: an admitted permit no longer blocks admission; a publication in
    // progress still does.
    let blocker = runtime.begin_publication().await;
    let task_runtime = runtime.clone();
    let (started, start) = tokio::sync::oneshot::channel();
    let waiting = tokio::spawn(async move {
        started.send(()).unwrap();
        let mut permit = task_runtime.begin_evaluation().await.unwrap();
        permit.observe_effective(ticket, None).await.unwrap();
    });
    start.await.unwrap();
    assert!(!waiting.is_finished());
    waiting.abort();
    assert!(waiting.await.unwrap_err().is_cancelled());
    drop(blocker);
    assert_eq!(runtime.snapshot().await.snapshot, before);
}

#[tokio::test]
async fn usage_persistence_failure_preserves_dirty_counts_and_retries() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let path = sidecar_path(&config_path);
    let runtime = runtime_with_counted_entry(Some(config_path)).await;
    let ticket = observation(&counted_view(&runtime).await);
    let mut permit = runtime.begin_evaluation().await.unwrap();
    permit.observe_effective(ticket, None).await.unwrap();
    drop(permit);
    let expected = runtime.snapshot().await.snapshot;
    std::fs::create_dir(&path).unwrap();
    let guard = runtime.inner.operation.clone().lock_owned().await;
    assert_eq!(
        runtime.flush_owned(guard).await.err(),
        Some(AllocationRuntimeError::StorageWrite)
    );
    assert_eq!(runtime.snapshot().await.snapshot, expected);
    assert!(runtime.inner.operation.lock().await.dirty);
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 1);
    std::fs::remove_dir(&path).unwrap();
    let guard = runtime.inner.operation.clone().lock_owned().await;
    drop(runtime.flush_owned(guard).await.unwrap());
    let actual = runtime.snapshot().await;
    assert_eq!(actual.persisted_version, Some(expected.version));
    assert_eq!(
        serde_json::from_slice::<AllocationDocument>(&std::fs::read(path).unwrap()).unwrap(),
        expected.document
    );
}

#[tokio::test]
async fn capture_distinguishes_disabled_unready_and_mismatched_config() {
    let runtime = AllocationsRuntime::new(None, errors());
    assert!(
        runtime
            .capture_lookup_snapshot(&config(false))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        runtime.capture_lookup_snapshot(&config(true)).await.err(),
        Some(AllocationRuntimeError::NotReady)
    );
    configure(&runtime, true).await;
    let mut mismatch = config(true);
    mismatch.ttl_days += 1;
    assert_eq!(
        runtime.capture_lookup_snapshot(&mismatch).await.err(),
        Some(AllocationRuntimeError::Unavailable)
    );
    assert!(
        runtime
            .capture_lookup_snapshot(&config(true))
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn invalid_observation_records_a_static_operational_error_without_private_text() {
    let runtime = runtime_with_counted_entry(None).await;
    let foreign = runtime_with_counted_entry(None).await;
    let ticket = observation(&counted_view(&foreign).await);
    let before = runtime.snapshot().await.snapshot;
    let mut permit = runtime.begin_evaluation().await.unwrap();
    assert_eq!(
        permit
            .observe_effective(ticket, Some("api_key=private-observation-canary"))
            .await
            .err(),
        Some(AllocationRuntimeError::Invalid {
            error: AllocationError::InvalidEntry
        })
    );
    drop(permit);
    assert_eq!(runtime.snapshot().await.snapshot, before);
    let reports = runtime.inner.error_store.lock().unwrap();
    assert_eq!(reports.len(), 1);
    let encoded = serde_json::to_string(&reports.all(0, 10)).unwrap();
    assert!(encoded.contains("allocations.observe_failed"));
    assert!(!encoded.contains("private-observation-canary"));
}

#[tokio::test]
async fn coalescing_writer_persists_usage_without_an_api_mutation_after_it() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let runtime = runtime_with_counted_entry(Some(config_path.clone())).await;
    let guard = runtime.inner.operation.clone().lock_owned().await;
    drop(runtime.flush_owned(guard).await.unwrap());
    let ticket = observation(&counted_view(&runtime).await);
    let writer = runtime.start_persistence_writer();
    let mut permit = runtime.begin_evaluation().await.unwrap();
    let AllocationObservationResult::Applied { version } =
        permit.observe_effective(ticket, None).await.unwrap()
    else {
        panic!("unchanged allocation must accept its usage");
    };
    drop(permit);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if runtime.snapshot().await.persisted_version == Some(version) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let disk: AllocationDocument =
        serde_json::from_slice(&std::fs::read(sidecar_path(&config_path)).unwrap()).unwrap();
    assert_eq!(disk.entries[0].counts.asked, 1);
    assert_eq!(disk.entries[0].counts.seen, 1);
    runtime.stop_and_flush().await.unwrap();
    writer.await.unwrap();
}

#[tokio::test]
async fn dropped_prepared_config_releases_waiting_usage_without_losing_it() {
    let runtime = runtime_with_counted_entry(None).await;
    let ticket = observation(&counted_view(&runtime).await);
    let prepared = runtime
        .prepare_config(config(true), Utc::now())
        .await
        .unwrap();
    let task_runtime = runtime.clone();
    let (started, start) = tokio::sync::oneshot::channel();
    let usage = tokio::spawn(async move {
        started.send(()).unwrap();
        let mut permit = task_runtime.begin_evaluation().await.unwrap();
        permit.observe_effective(ticket, None).await.unwrap()
    });
    start.await.unwrap();
    assert!(!usage.is_finished());
    drop(prepared);
    let result = tokio::time::timeout(Duration::from_secs(2), usage)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        result,
        AllocationObservationResult::Applied { .. }
    ));
    assert_eq!(
        runtime.snapshot().await.snapshot.document.entries[0]
            .counts
            .asked,
        1
    );
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn request_capture_classifies_disabled_unready_mismatch_and_shutdown() {
    let sink = errors();
    let runtime = AllocationsRuntime::new(None, sink.clone());

    let capture = runtime.begin_request_capture().await;
    assert!(capture.capture(&config(false)).unwrap().is_none());
    assert_eq!(
        capture.capture(&config(true)).err(),
        Some(AllocationRuntimeError::NotReady)
    );
    drop(capture);

    configure(&runtime, true).await;
    let capture = runtime.begin_request_capture().await;
    let mut mismatch = config(true);
    mismatch.ttl_days += 1;
    assert_eq!(
        capture.capture(&mismatch).err(),
        Some(AllocationRuntimeError::Unavailable)
    );
    assert!(capture.capture(&config(true)).unwrap().is_some());
    drop(capture);

    runtime.stop_and_flush().await.unwrap();
    let capture = runtime.begin_request_capture().await;
    assert!(capture.capture(&config(false)).unwrap().is_none());
    assert_eq!(
        capture.capture(&config(true)).err(),
        Some(AllocationRuntimeError::Stopped)
    );
    assert_eq!(sink.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn publication_excludes_request_capture_and_capture_does_not_relock() {
    let runtime = runtime_with_counted_entry(None).await;
    let publication = runtime.begin_publication().await;
    let mut capture = Box::pin(runtime.begin_request_capture());
    let capture_waited = std::future::poll_fn(|context| {
        Poll::Ready(matches!(capture.as_mut().poll(context), Poll::Pending))
    })
    .await;
    assert!(
        capture_waited,
        "request capture did not wait for the retained publication guard"
    );

    drop(publication);
    let capture = tokio::time::timeout(Duration::from_secs(2), capture)
        .await
        .unwrap();
    let first = capture.capture(&config(true)).unwrap().unwrap();
    let second = capture.capture(&config(true)).unwrap().unwrap();
    assert_eq!(first.version(), second.version());

    let mut evaluation = Box::pin(runtime.begin_evaluation());
    let evaluation_waited = std::future::poll_fn(|context| {
        Poll::Ready(matches!(evaluation.as_mut().poll(context), Poll::Pending))
    })
    .await;
    assert!(
        evaluation_waited,
        "synchronous capture unexpectedly released or reacquired its operation guard"
    );
    drop(capture);
    tokio::time::timeout(Duration::from_secs(2), evaluation)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn cancelling_queued_request_capture_releases_admission_cleanly() {
    let runtime = runtime_with_counted_entry(None).await;
    let publication = runtime.begin_publication().await;
    let mut queued = Box::pin(runtime.begin_request_capture());
    let queued_waited = std::future::poll_fn(|context| {
        Poll::Ready(matches!(queued.as_mut().poll(context), Poll::Pending))
    })
    .await;
    assert!(queued_waited, "capture was not queued behind publication");
    drop(queued);
    drop(publication);

    let capture = tokio::time::timeout(Duration::from_secs(2), runtime.begin_request_capture())
        .await
        .unwrap();
    assert!(capture.capture(&config(true)).unwrap().is_some());
    drop(capture);
    tokio::time::timeout(Duration::from_secs(2), runtime.begin_evaluation())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn released_request_capture_keeps_an_immutable_view_after_store_mutation() {
    let runtime = runtime_with_counted_entry(None).await;
    let capture = runtime.begin_request_capture().await;
    let old = capture.capture(&config(true)).unwrap().unwrap();
    drop(capture);

    let query = || AllocationQuery {
        command: "echo counted",
        tool_name: "shell",
        route_scope: None,
        context_scope: None,
        workspace_root: Path::new("/tmp"),
        now: Utc::now(),
        allow_live_judge: false,
    };
    let old_match = old.lookup(query()).unwrap().unwrap();
    let active = runtime.snapshot().await.snapshot;
    let deleted = runtime
        .mutate(
            active.version,
            AllocationMutation::Delete {
                id: active.document.entries[0].id.clone(),
            },
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(deleted.changed);

    let capture = runtime.begin_request_capture().await;
    let current = capture.capture(&config(true)).unwrap().unwrap();
    drop(capture);
    assert!(current.lookup(query()).unwrap().is_none());
    let retained = old.lookup(query()).unwrap().unwrap();
    assert_eq!(retained.id, old_match.id);
    assert_eq!(retained.verdict, AllocationVerdict::Ask);
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

fn overlap_learning(session: &str) -> AllocationLearningInput<'_> {
    AllocationLearningInput {
        command: "echo overlap-learning",
        tool_name: "shell",
        route_scope: Some("canonical-route"),
        context_scope: None,
        verdict: AllocationVerdict::Allow,
        confidence: 99,
        risk_tier: 0,
        header_session_id: Some(session),
        rejudge: None,
    }
}

/// Owner #3535, fix 2: an admitted permit holds a ticket, not the operation
/// guard. Permits are admitted together (the barrier completes only if all
/// four are held at once), each records its usage, activity and learning,
/// and the counts add up. Meanwhile a publication, a request capture (the
/// chat/messages/responses handlers take it under the config writer) and a
/// dashboard read do not wait for them.
#[tokio::test]
async fn permits_overlap_and_their_usage_adds_up() {
    const PERMITS: usize = 4;
    let runtime = runtime_with_counted_entry(None).await;
    let view = counted_view(&runtime).await;
    let admitted = Arc::new(tokio::sync::Barrier::new(PERMITS + 1));
    let recorded = Arc::new(tokio::sync::Barrier::new(PERMITS + 1));
    let tasks = (0..PERMITS)
        .map(|index| {
            let runtime = runtime.clone();
            let view = view.clone();
            let admitted = admitted.clone();
            let recorded = recorded.clone();
            tokio::spawn(async move {
                let mut permit = runtime.begin_evaluation().await.unwrap();
                admitted.wait().await;
                let usage = permit
                    .observe_effective(observation(&view), None)
                    .await
                    .unwrap();
                assert!(matches!(usage, AllocationObservationResult::Applied { .. }));
                permit
                    .record_activity(AllocationActivityEvent::Hit {
                        judge_call_saved: true,
                    })
                    .await;
                permit.record_activity(AllocationActivityEvent::Miss).await;
                let session = format!("overlap-session-{index}");
                let learned = permit
                    .learn_from_judge(&view, overlap_learning(&session), Utc::now())
                    .await
                    .unwrap();
                assert!(learned.changed, "{learned:?}");
                // Still admitted while the others record.
                recorded.wait().await;
                drop(permit);
            })
        })
        .collect::<Vec<_>>();
    tokio::time::timeout(Duration::from_secs(2), admitted.wait())
        .await
        .expect("a held permit kept another evaluation from being admitted");
    tokio::time::timeout(Duration::from_secs(2), async {
        drop(runtime.begin_publication().await);
        let capture = runtime.begin_request_capture().await;
        assert!(capture.capture(&config(true)).unwrap().is_some());
        drop(capture);
        runtime.snapshot().await
    })
    .await
    .expect("held permits blocked a publication, a request capture or a dashboard read");
    tokio::time::timeout(Duration::from_secs(2), recorded.wait())
        .await
        .expect("a held permit kept another one from recording its usage");
    for task in tasks {
        task.await.unwrap();
    }
    let after = runtime.snapshot().await;
    assert_eq!(
        after.activity,
        AllocationActivity {
            hits: PERMITS as u64,
            misses: PERMITS as u64,
            judge_calls_saved: PERMITS as u64,
        }
    );
    let entry = &after.snapshot.document.entries[0];
    assert_eq!(entry.counts.seen, PERMITS as u64);
    assert_eq!(entry.counts.asked, PERMITS as u64);
    assert_eq!(after.snapshot.document.learning_candidates.len(), 1);
    assert_eq!(
        after.snapshot.document.learning_candidates[0]
            .dual_gate
            .distinct_sessions,
        PERMITS
    );
    assert!(runtime.inner.operation.lock().await.dirty);
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

/// the baseline's edge (owner #3535, fix 2): a disabling config still waits for
/// every admitted evaluation, not only the first, and flushes the usage of
/// all of them. Its wait holds no operation guard, so the evaluations' usage
/// updates, dashboard reads and publications go on meanwhile. A permit
/// admitted after the disable retires its old ticket.
#[tokio::test]
async fn disable_waits_for_every_in_flight_ticket_and_flushes_their_usage() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let runtime = runtime_with_counted_entry(Some(config_path.clone())).await;
    let view = counted_view(&runtime).await;
    let (first_usage, second_usage, late_usage) =
        (observation(&view), observation(&view), observation(&view));
    let mut first = runtime.begin_evaluation().await.unwrap();
    let mut second = tokio::time::timeout(Duration::from_secs(2), runtime.begin_evaluation())
        .await
        .expect("a held permit kept another evaluation from being admitted")
        .unwrap();
    let task_runtime = runtime.clone();
    let disabling = tokio::spawn(async move { configure(&task_runtime, false).await });
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(
        !disabling.is_finished(),
        "the disable waits for admitted evaluations"
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        runtime.snapshot().await;
        drop(runtime.begin_publication().await);
    })
    .await
    .expect("a disable waiting for evaluations held the operation guard");
    assert!(matches!(
        first.observe_effective(first_usage, None).await.unwrap(),
        AllocationObservationResult::Applied { .. }
    ));
    drop(first);
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(
        !disabling.is_finished(),
        "the disable waits for every admitted evaluation"
    );
    assert!(matches!(
        second.observe_effective(second_usage, None).await.unwrap(),
        AllocationObservationResult::Applied { .. }
    ));
    drop(second);
    tokio::time::timeout(Duration::from_secs(2), disabling)
        .await
        .unwrap()
        .unwrap();
    let bytes = std::fs::read(sidecar_path(&config_path)).unwrap();
    let disk: AllocationDocument = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(disk.entries[0].counts.seen, 2);
    assert_eq!(disk.entries[0].counts.asked, 2);
    let before = runtime.snapshot().await.snapshot;
    assert!(!before.enabled);
    let mut late = runtime.begin_evaluation().await.unwrap();
    assert_eq!(
        late.observe_effective(late_usage, None).await.unwrap(),
        AllocationObservationResult::Retired {
            version: before.version
        }
    );
    drop(late);
    assert_eq!(runtime.snapshot().await.snapshot, before);
    assert_eq!(std::fs::read(sidecar_path(&config_path)).unwrap(), bytes);
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

/// Fix 2 behaviour change: a config change that keeps saved decisions on no
/// longer waits for an admitted evaluation. That evaluation's later usage and
/// learning were captured for the old config, so both retire: no mutation,
/// no dirty write and no error.
#[tokio::test]
async fn config_change_while_a_permit_is_held_retires_its_learning_and_usage() {
    let runtime = runtime_with_counted_entry(None).await;
    let view = counted_view(&runtime).await;
    let usage = observation(&view);
    let mut permit = runtime.begin_evaluation().await.unwrap();
    let mut changed = config(true);
    changed.ttl_days = 60;
    let version = tokio::time::timeout(Duration::from_secs(2), async {
        let prepared = runtime.prepare_config(changed, Utc::now()).await.unwrap();
        runtime.commit_config(prepared).unwrap()
    })
    .await
    .expect("a config change waited for an admitted evaluation");
    let before = runtime.snapshot().await.snapshot;
    assert_eq!(before.version, version);
    assert_eq!(
        permit.observe_effective(usage, None).await.unwrap(),
        AllocationObservationResult::Retired { version }
    );
    let learned = permit
        .learn_from_judge(&view, overlap_learning("held-across-change"), Utc::now())
        .await
        .unwrap();
    assert_eq!(
        learned.outcome,
        mw_core::allocations::AllocationLearningOutcome::Retired
    );
    assert!(!learned.changed);
    drop(permit);
    assert_eq!(runtime.snapshot().await.snapshot, before);
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

/// RESTART 75 (Reviewer, 2026-10-27): shutdown's wait for admitted evaluations
/// is bounded. An evaluation still running after `STOP_EVALUATION_WAIT` does
/// not keep the usage committed before it from being written; new permits are
/// refused, and that evaluation's later usage is not written.
#[tokio::test]
async fn shutdown_flushes_committed_usage_within_its_bound_while_an_evaluation_runs() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let runtime = runtime_with_counted_entry(Some(config_path.clone())).await;
    let view = counted_view(&runtime).await;
    let late_usage = observation(&view);
    let mut running = runtime.begin_evaluation().await.unwrap();
    assert!(matches!(
        running
            .observe_effective(observation(&view), None)
            .await
            .unwrap(),
        AllocationObservationResult::Applied { .. }
    ));
    let started = std::time::Instant::now();
    tokio::time::timeout(
        STOP_EVALUATION_WAIT + Duration::from_secs(2),
        runtime.stop_and_flush(),
    )
    .await
    .expect("shutdown waited past its bound for a running evaluation")
    .unwrap();
    assert!(started.elapsed() >= STOP_EVALUATION_WAIT);
    let bytes = std::fs::read(sidecar_path(&config_path)).unwrap();
    let disk: AllocationDocument = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(disk.entries[0].counts.asked, 1);
    assert_eq!(
        runtime.begin_evaluation().await.err(),
        Some(AllocationRuntimeError::Stopped)
    );
    running.observe_effective(late_usage, None).await.unwrap();
    drop(running);
    assert_eq!(std::fs::read(sidecar_path(&config_path)).unwrap(), bytes);
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}
