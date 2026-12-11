use super::*;
use chrono::TimeDelta;
use mw_core::allocations::{AllocationDualGate, AllocationSource};

async fn runtime_with_learning_streak(
    config_path: PathBuf,
    seen: DateTime<Utc>,
    pinned: bool,
) -> AllocationsRuntime {
    let store = AllocationStore::new(config(true)).unwrap();
    store.apply(0, draft("echo expiry-fixture"), seen).unwrap();
    let mut document = store.snapshot().document;
    let entry = &mut document.entries[0];
    entry.source = AllocationSource::Judge;
    entry.provenance = AllocationProvenance::LiveJudge;
    entry.verdict = AllocationVerdict::Allow;
    entry.risk_tier = 0;
    entry.confidence = 99;
    entry.pinned = pinned;
    entry.dual_gate = Some(AllocationDualGate {
        distinct_sessions: 5,
        session_ids: (0..5).map(|index| format!("{index:064x}")).collect(),
        first_seen: seen - TimeDelta::days(2),
    });
    mw_core::sensitive_file::write_sensitive_file_async(
        &sidecar_path(&config_path),
        &serde_json::to_vec(&document).unwrap(),
    )
    .await
    .unwrap();
    let runtime = AllocationsRuntime::new(Some(config_path), errors());
    let prepared = runtime.prepare_config(config(true), seen).await.unwrap();
    runtime.commit_config(prepared).unwrap();
    // Settle any canonicalization rewrite before measuring TTL-only activity.
    let guard = runtime.inner.operation.clone().lock_owned().await;
    drop(runtime.flush_owned(guard).await.unwrap());
    assert!(
        runtime.snapshot().await.snapshot.document.entries[0]
            .dual_gate
            .is_some()
    );
    runtime
}

fn lookup_at(runtime: &AllocationsRuntime, now: DateTime<Utc>) -> bool {
    runtime
        .inner
        .store
        .lookup(AllocationQuery {
            command: "echo expiry-fixture",
            tool_name: "shell",
            route_scope: None,
            context_scope: None,
            workspace_root: Path::new("/work"),
            now,
            allow_live_judge: true,
        })
        .unwrap()
        .is_some()
}

#[tokio::test]
async fn expiry_tick_clears_and_persists_once_without_deleting_or_reviving_grant() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let seen = Utc::now();
    let runtime = runtime_with_learning_streak(config_path.clone(), seen, false).await;
    let before = runtime.snapshot().await.snapshot;
    let expires = before.document.entries[0].expires_at.unwrap();
    assert!(lookup_at(&runtime, expires - TimeDelta::nanoseconds(1)));
    assert!(!lookup_at(&runtime, expires));
    runtime
        .maintain_and_flush(expires - TimeDelta::nanoseconds(1))
        .await
        .unwrap();
    assert_eq!(runtime.snapshot().await.snapshot, before);

    runtime.maintain_and_flush(expires).await.unwrap();
    let after = runtime.snapshot().await;
    assert_eq!(after.snapshot.version, before.version + 1);
    assert_eq!(after.persisted_version, Some(after.snapshot.version));
    let mut expected = before.document;
    expected.entries[0].dual_gate = None;
    assert_eq!(after.snapshot.document, expected);
    assert!(!runtime.inner.operation.lock().await.dirty);
    assert!(!lookup_at(&runtime, expires));
    let path = sidecar_path(&config_path);
    let bytes = std::fs::read(&path).unwrap();
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    for now in [expires, expires + TimeDelta::days(2), seen] {
        runtime.maintain_and_flush(now).await.unwrap();
        assert_eq!(runtime.snapshot().await.snapshot, after.snapshot);
    }
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        modified
    );
    let reloaded = load_read_only(&config_path, &config(true), expires)
        .await
        .unwrap();
    assert_eq!(reloaded.snapshot().document, expected);
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn expiry_maintenance_skips_pinned_disabled_unready_and_stopped_runtimes() {
    let directory = owned_temp();
    let seen = Utc::now();
    let future = seen + TimeDelta::days(31);
    for (name, pinned) in [("pinned", true), ("disabled", false)] {
        let config_path = directory.path().join(name);
        let runtime = runtime_with_learning_streak(config_path.clone(), seen, pinned).await;
        if !pinned {
            configure(&runtime, false).await;
        }
        let before = runtime.snapshot().await.snapshot;
        let path = sidecar_path(&config_path);
        let bytes = std::fs::read(&path).unwrap();
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        runtime.maintain_and_flush(future).await.unwrap();
        assert_eq!(runtime.snapshot().await.snapshot, before);
        assert!(!runtime.inner.operation.lock().await.dirty);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            modified
        );
        assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
    }
    let absent = directory.path().join("absent/config.json");
    let unready = AllocationsRuntime::new(Some(absent.clone()), errors());
    unready.maintain_and_flush(future).await.unwrap();
    assert_eq!(unready.snapshot().await.snapshot.version, 0);
    assert!(!sidecar_path(&absent).exists());
    let stopped = runtime_with_learning_streak(directory.path().join("stopped"), seen, false).await;
    stopped.stop_and_flush().await.unwrap();
    let before = stopped.snapshot().await.snapshot;
    stopped.maintain_and_flush(future).await.unwrap();
    assert_eq!(stopped.snapshot().await.snapshot, before);
}

#[tokio::test]
async fn persistence_loop_expires_learning_streak_without_an_api_mutation() {
    let directory = owned_temp();
    let seen = Utc::now() - TimeDelta::days(31);
    let runtime =
        runtime_with_learning_streak(directory.path().join("config.json"), seen, false).await;
    let before = runtime.snapshot().await.snapshot.version;
    let writer = runtime.start_persistence_writer();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let snapshot = runtime.snapshot().await;
            if snapshot.snapshot.version == before + 1
                && snapshot.persisted_version == Some(before + 1)
            {
                assert!(snapshot.snapshot.document.entries[0].dual_gate.is_none());
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    runtime.stop_and_flush().await.unwrap();
    writer.await.unwrap();
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn shutdown_performs_final_expiry_sweep_before_persisting() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let runtime =
        runtime_with_learning_streak(config_path.clone(), Utc::now() - TimeDelta::days(31), false)
            .await;
    let before = runtime.snapshot().await.snapshot.version;
    runtime.stop_and_flush().await.unwrap();
    runtime.stop_and_flush().await.unwrap();
    let after = runtime.snapshot().await;
    assert_eq!(after.snapshot.version, before + 1);
    assert_eq!(after.persisted_version, Some(before + 1));
    let document: AllocationDocument =
        serde_json::from_slice(&std::fs::read(sidecar_path(&config_path)).unwrap()).unwrap();
    assert_eq!(document, after.snapshot.document);
    assert!(document.entries[0].dual_gate.is_none());
}

#[tokio::test]
async fn failed_expiry_write_retains_dirty_state_and_retries_without_a_new_revision() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let seen = Utc::now();
    let runtime = runtime_with_learning_streak(config_path.clone(), seen, false).await;
    let before = runtime.snapshot().await.snapshot.version;
    let path = sidecar_path(&config_path);
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let future = seen + TimeDelta::days(31);
    for _ in 0..2 {
        assert_eq!(
            runtime.maintain_and_flush(future).await.err(),
            Some(AllocationRuntimeError::StorageWrite)
        );
    }
    assert!(runtime.inner.operation.lock().await.dirty);
    assert_eq!(runtime.snapshot().await.snapshot.version, before + 1);
    {
        let errors = runtime.inner.error_store.lock().unwrap();
        assert_eq!(errors.len(), 1);
        assert_eq!(
            errors.all(0, 1)[0].fingerprint.as_deref(),
            Some("allocations.persist_failed")
        );
    }
    std::fs::remove_dir(&path).unwrap();
    runtime.maintain_and_flush(future).await.unwrap();
    let after = runtime.snapshot().await;
    assert_eq!(after.snapshot.version, before + 1);
    assert_eq!(after.persisted_version, Some(before + 1));
    assert!(!runtime.inner.operation.lock().await.dirty);
    let document: AllocationDocument =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(document.entries[0].dual_gate.is_none());
}

#[tokio::test]
async fn canceled_expiry_waiter_keeps_owned_write_and_shutdown_waits_for_it() {
    let directory = owned_temp();
    let seen = Utc::now();
    let runtime =
        runtime_with_learning_streak(directory.path().join("config.json"), seen, false).await;
    let before = runtime.snapshot().await.snapshot.version;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    *runtime.inner.write_pause.lock().unwrap() = Some((entered.clone(), release.clone()));
    let task_runtime = runtime.clone();
    let maintenance = tokio::spawn(async move {
        task_runtime
            .maintain_and_flush(seen + TimeDelta::days(31))
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    maintenance.abort();
    assert!(maintenance.await.unwrap_err().is_cancelled());
    let stopping_runtime = runtime.clone();
    let mut stopping = Box::pin(stopping_runtime.stop_and_flush());
    assert!(matches!(
        std::future::poll_fn(|cx| Poll::Ready(stopping.as_mut().poll(cx))).await,
        Poll::Pending
    ));
    assert!(runtime.inner.stopped.load(Ordering::Acquire));
    release.notify_one();
    tokio::time::timeout(Duration::from_secs(2), stopping)
        .await
        .unwrap()
        .unwrap();
    let after = runtime.snapshot().await;
    assert_eq!(after.snapshot.version, before + 1);
    assert_eq!(after.persisted_version, Some(before + 1));
    assert!(after.snapshot.document.entries[0].dual_gate.is_none());
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn expiry_maintenance_waits_for_config_publication_and_uses_the_committed_ttl() {
    let directory = owned_temp();
    let seen = Utc::now();
    let runtime =
        runtime_with_learning_streak(directory.path().join("config.json"), seen, false).await;
    let mut extended = config(true);
    extended.ttl_days = 60;
    let prepared = runtime.prepare_config(extended, seen).await.unwrap();
    let mut maintenance = Box::pin(runtime.maintain_and_flush(seen + TimeDelta::days(31)));
    assert!(matches!(
        std::future::poll_fn(|cx| Poll::Ready(maintenance.as_mut().poll(cx))).await,
        Poll::Pending
    ));
    let committed = runtime.commit_config(prepared).unwrap();
    maintenance.await.unwrap();
    let after = runtime.snapshot().await;
    assert_eq!(after.snapshot.version, committed);
    assert_eq!(after.persisted_version, Some(committed));
    assert!(after.snapshot.document.entries[0].dual_gate.is_some());
    assert_eq!(
        after.snapshot.document.entries[0].expires_at,
        Some(seen + TimeDelta::days(60))
    );
    assert!(lookup_at(&runtime, seen + TimeDelta::days(31)));
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn expiry_failure_still_flushes_admitted_edits_and_is_reported_once() {
    let directory = owned_temp();
    for shutdown in [false, true] {
        let config_path = directory.path().join(format!("failure-{shutdown}.json"));
        let seen = Utc::now() - TimeDelta::days(31);
        let runtime = runtime_with_learning_streak(config_path.clone(), seen, false).await;
        let version = runtime.snapshot().await.snapshot.version;
        runtime
            .mutate(
                version,
                draft("echo admitted-before-expiry-failure"),
                Utc::now(),
            )
            .await
            .unwrap();
        let admitted = runtime.snapshot().await.snapshot;
        assert!(runtime.inner.operation.lock().await.dirty);
        // Core's private-state test proves the actual MAX-version failure is
        // atomic. Inject that checked failure at the runtime boundary here;
        // reaching it through public mutations would require 2^64 revisions.
        *runtime.inner.expiry_failure.lock().unwrap() = Some(AllocationError::VersionExhausted);
        for _ in 0..2 {
            let result = if shutdown {
                runtime.stop_and_flush().await
            } else {
                runtime.maintain_and_flush(Utc::now()).await
            };
            assert_eq!(
                result.err(),
                Some(AllocationRuntimeError::Invalid {
                    error: AllocationError::VersionExhausted
                })
            );
        }
        let after = runtime.snapshot().await;
        assert_eq!(after.snapshot, admitted);
        assert_eq!(after.persisted_version, Some(admitted.version));
        assert!(!runtime.inner.operation.lock().await.dirty);
        let document: AllocationDocument =
            serde_json::from_slice(&std::fs::read(sidecar_path(&config_path)).unwrap()).unwrap();
        assert_eq!(document, admitted.document);
        assert!(!lookup_at(&runtime, Utc::now()));
        let errors = runtime.inner.error_store.lock().unwrap();
        assert_eq!(errors.len(), 1);
        assert_eq!(
            errors.all(0, 1)[0].fingerprint.as_deref(),
            Some("allocations.expire_failed")
        );
    }
}

#[tokio::test]
async fn expiry_failure_report_survives_cancellation_during_admitted_write() {
    let directory = owned_temp();
    let seen = Utc::now() - TimeDelta::days(31);
    let runtime =
        runtime_with_learning_streak(directory.path().join("config.json"), seen, false).await;
    let version = runtime.snapshot().await.snapshot.version;
    runtime
        .mutate(
            version,
            draft("echo preserve-error-on-cancellation"),
            Utc::now(),
        )
        .await
        .unwrap();
    let admitted = runtime.snapshot().await.snapshot;
    *runtime.inner.expiry_failure.lock().unwrap() = Some(AllocationError::VersionExhausted);
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    *runtime.inner.write_pause.lock().unwrap() = Some((entered.clone(), release.clone()));
    let task_runtime = runtime.clone();
    let waiter = tokio::spawn(async move { task_runtime.maintain_and_flush(Utc::now()).await });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    release.notify_one();
    let after = runtime.snapshot().await;
    assert_eq!(after.snapshot, admitted);
    assert_eq!(after.persisted_version, Some(admitted.version));
    let errors = runtime.inner.error_store.lock().unwrap();
    assert_eq!(
        errors.len(),
        1,
        "cancelling a waiter must not lose the already-detected expiry failure"
    );
    assert_eq!(
        errors.all(0, 1)[0].fingerprint.as_deref(),
        Some("allocations.expire_failed")
    );
}

#[tokio::test]
async fn combined_expiry_and_write_failure_deduplicates_and_recovers_in_order() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let seen = Utc::now() - TimeDelta::days(31);
    let runtime = runtime_with_learning_streak(config_path.clone(), seen, false).await;
    let version = runtime.snapshot().await.snapshot.version;
    runtime
        .mutate(version, draft("echo combined-failure"), Utc::now())
        .await
        .unwrap();
    let admitted = runtime.snapshot().await.snapshot.version;
    *runtime.inner.expiry_failure.lock().unwrap() = Some(AllocationError::VersionExhausted);
    let path = sidecar_path(&config_path);
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    for _ in 0..3 {
        assert_eq!(
            runtime.maintain_and_flush(Utc::now()).await.err(),
            Some(AllocationRuntimeError::StorageWrite)
        );
    }
    {
        let errors = runtime.inner.error_store.lock().unwrap();
        assert_eq!(errors.len(), 1);
        assert_eq!(
            errors.all(0, 1)[0].fingerprint.as_deref(),
            Some("allocations.persist_failed")
        );
    }
    assert!(runtime.inner.operation.lock().await.dirty);
    std::fs::remove_dir(&path).unwrap();
    for _ in 0..2 {
        assert_eq!(
            runtime.maintain_and_flush(Utc::now()).await.err(),
            Some(AllocationRuntimeError::Invalid {
                error: AllocationError::VersionExhausted
            })
        );
    }
    assert_eq!(runtime.snapshot().await.persisted_version, Some(admitted));
    assert!(!runtime.inner.operation.lock().await.dirty);
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 2);
    *runtime.inner.expiry_failure.lock().unwrap() = None;
    runtime.maintain_and_flush(Utc::now()).await.unwrap();
    let after = runtime.snapshot().await;
    assert_eq!(after.snapshot.version, admitted + 1);
    assert_eq!(after.persisted_version, Some(admitted + 1));
    assert!(
        after
            .snapshot
            .document
            .entries
            .iter()
            .find(|entry| entry.pattern == "echo expiry-fixture")
            .unwrap()
            .dual_gate
            .is_none()
    );
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 2);
}

/// Fix 2, the baseline's fourth behaviour change (accepted, Reviewer/Judge): the
/// persistence tick no longer waits for an admitted evaluation. When that tick
/// expires an entry's live-learning streak, it changes the store's semantic
/// version, so the learning of a judge call admitted before it retires. The
/// control pass one nanosecond earlier expires nothing, and the same learning
/// applies.
#[tokio::test]
async fn entry_streak_expiry_during_an_evaluation_retires_its_learning() {
    let directory = owned_temp();
    for expire in [false, true] {
        let config_path = directory
            .path()
            .join(format!("expiry-during-evaluation-{expire}.json"));
        let seen = Utc::now();
        let runtime = runtime_with_learning_streak(config_path, seen, false).await;
        let expires = runtime.snapshot().await.snapshot.document.entries[0]
            .expires_at
            .unwrap();
        // The view a request captures with its config, then its permit.
        let view = runtime.inner.store.lookup_snapshot();
        let mut permit = runtime.begin_evaluation().await.unwrap();
        let tick = if expire {
            expires
        } else {
            expires - TimeDelta::nanoseconds(1)
        };
        tokio::time::timeout(Duration::from_secs(2), runtime.maintain_and_flush(tick))
            .await
            .expect("the maintenance pass waited for an admitted evaluation")
            .unwrap();
        assert_eq!(
            runtime.snapshot().await.snapshot.document.entries[0]
                .dual_gate
                .is_none(),
            expire,
            "the pass expired the entry streak only at its expiry time"
        );
        let learned = permit
            .learn_from_judge(
                &view,
                AllocationLearningInput {
                    command: "echo expiry-overlap-learning",
                    tool_name: "shell",
                    route_scope: Some("canonical-route"),
                    context_scope: None,
                    verdict: AllocationVerdict::Allow,
                    confidence: 99,
                    risk_tier: 0,
                    header_session_id: Some("expiry-overlap-session"),
                    rejudge: None,
                },
                seen,
            )
            .await
            .unwrap();
        if expire {
            assert_eq!(
                learned.outcome,
                mw_core::allocations::AllocationLearningOutcome::Retired
            );
            assert!(!learned.changed);
        } else {
            assert_eq!(
                learned.outcome,
                mw_core::allocations::AllocationLearningOutcome::CandidateUpdated
            );
            assert!(learned.changed);
        }
        drop(permit);
        assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
    }
}
