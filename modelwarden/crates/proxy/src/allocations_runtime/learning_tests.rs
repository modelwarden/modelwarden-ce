use super::*;
use chrono::TimeDelta;
use mw_core::allocations::{AllocationLearningInput, AllocationLearningOutcome};

fn learning_input(session: Option<&str>) -> AllocationLearningInput<'_> {
    AllocationLearningInput {
        command: "echo learning-fixture",
        tool_name: "shell",
        route_scope: Some("canonical-route"),
        context_scope: None,
        verdict: AllocationVerdict::Allow,
        confidence: 99,
        risk_tier: 0,
        header_session_id: session,
        rejudge: None,
    }
}

#[tokio::test]
async fn headerless_inertness_warning_is_bounded_and_stops_after_explicit_session() {
    #[derive(Clone)]
    struct Capture(Arc<StdMutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    for explicit_first in [false, true] {
        let runtime = AllocationsRuntime::new(None, errors());
        configure(&runtime, true).await;
        let mut permit = runtime.begin_evaluation().await.unwrap();
        let captured = Arc::new(StdMutex::new(Vec::new()));
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || Capture(writer.clone()))
            .finish();
        {
            // The methods await their state lock (fix 2): a scoped default on
            // this current-thread test runtime instead of a sync closure.
            let _default = tracing::subscriber::set_default(subscriber);
            if explicit_first {
                permit.note_learning_session(true).await;
            }
            for _ in 0..31 {
                permit.note_learning_session(false).await;
            }
            assert!(captured.lock().unwrap().is_empty());
            permit.note_learning_session(false).await;
            let once = captured.lock().unwrap().clone();
            if explicit_first {
                assert!(once.is_empty());
            } else {
                let text = String::from_utf8(once.clone()).unwrap();
                assert!(text.contains("WARN"));
                assert!(text.contains("headerless clients cannot create learned allocations"));
            }
            for _ in 0..40 {
                permit.note_learning_session(false).await;
            }
            permit.note_learning_session(true).await;
            for _ in 0..40 {
                permit.note_learning_session(false).await;
            }
            assert_eq!(*captured.lock().unwrap(), once);
        }
        assert!(runtime.inner.error_store.lock().unwrap().is_empty());
    }
}

async fn learn(
    runtime: &AllocationsRuntime,
    session: Option<&str>,
    now: DateTime<Utc>,
) -> AllocationLearningResult {
    let view = runtime.inner.store.lookup_snapshot();
    runtime
        .begin_evaluation()
        .await
        .unwrap()
        .learn_from_judge(&view, learning_input(session), now)
        .await
        .unwrap()
}

async fn flush(runtime: &AllocationsRuntime) {
    let guard = runtime.inner.operation.clone().lock_owned().await;
    drop(runtime.flush_owned(guard).await.unwrap());
}

#[tokio::test]
async fn learning_candidates_persist_without_allocations_and_promote_after_restart() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let runtime = AllocationsRuntime::new(Some(config_path.clone()), errors());
    configure(&runtime, true).await;
    let now = Utc::now();
    for session in [
        "raw-session-A",
        "raw-session-B",
        "raw-session-C",
        "raw-session-D",
    ] {
        let result = learn(&runtime, Some(session), now).await;
        assert!(result.changed);
        assert_eq!(result.outcome, AllocationLearningOutcome::CandidateUpdated);
        assert!(
            runtime
                .snapshot()
                .await
                .snapshot
                .document
                .entries
                .is_empty()
        );
    }
    runtime.stop_and_flush().await.unwrap();
    let bytes = std::fs::read(sidecar_path(&config_path)).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("raw-session-"));
    let document: AllocationDocument = serde_json::from_slice(&bytes).unwrap();
    assert!(document.entries.is_empty());
    assert_eq!(document.learning_candidates.len(), 1);
    assert_eq!(
        document.learning_candidates[0].dual_gate.distinct_sessions,
        4
    );

    let reloaded = AllocationsRuntime::new(Some(config_path.clone()), errors());
    configure(&reloaded, true).await;
    // Neither a repeated explicit session nor a fallback session promotes.
    learn(&reloaded, Some("raw-session-A"), now).await;
    learn(&reloaded, None, now).await;
    assert!(
        reloaded
            .snapshot()
            .await
            .snapshot
            .document
            .entries
            .is_empty()
    );
    let fifth = learn(&reloaded, Some("raw-session-E"), now).await;
    assert_eq!(fifth.outcome, AllocationLearningOutcome::Promoted);
    reloaded.stop_and_flush().await.unwrap();
    let after = reloaded.snapshot().await;
    assert_eq!(after.persisted_version, Some(after.snapshot.version));
    assert!(after.snapshot.document.learning_candidates.is_empty());
    assert_eq!(after.snapshot.document.entries.len(), 1);
    let entry = &after.snapshot.document.entries[0];
    assert_eq!(entry.kind, AllocationKind::Exact);
    assert_eq!(entry.verdict, AllocationVerdict::Allow);
    assert_eq!(entry.provenance, AllocationProvenance::LiveJudge);
    assert_eq!(entry.route_scope.as_deref(), Some("canonical-route"));
    assert_eq!(entry.dual_gate.as_ref().unwrap().distinct_sessions, 5);
    let bytes = std::fs::read(sidecar_path(&config_path)).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("raw-session-"));
    assert_eq!(reloaded.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn headerless_real_judge_results_never_create_learning_state_or_dirty_writes() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let runtime = AllocationsRuntime::new(Some(config_path.clone()), errors());
    configure(&runtime, true).await;
    flush(&runtime).await;
    let before = runtime.snapshot().await.snapshot;
    let path = sidecar_path(&config_path);
    let bytes = std::fs::read(&path).unwrap();
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    for verdict in [
        AllocationVerdict::Allow,
        AllocationVerdict::Ask,
        AllocationVerdict::Deny,
    ] {
        let view = runtime.inner.store.lookup_snapshot();
        let result = runtime
            .begin_evaluation()
            .await
            .unwrap()
            .learn_from_judge(
                &view,
                AllocationLearningInput {
                    verdict,
                    ..learning_input(None)
                },
                Utc::now(),
            )
            .await
            .unwrap();
        assert!(!result.changed);
        assert_eq!(result.outcome, AllocationLearningOutcome::Ignored);
    }
    assert_eq!(runtime.snapshot().await.snapshot, before);
    assert!(!runtime.inner.operation.lock().await.dirty);
    runtime.maintain_and_flush(Utc::now()).await.unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        modified
    );
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn stale_learning_view_after_config_change_is_retired_without_mutation_or_error() {
    let runtime = AllocationsRuntime::new(None, errors());
    configure(&runtime, true).await;
    let view = runtime.inner.store.lookup_snapshot();
    let mut changed = config(true);
    changed.ttl_days = 60;
    let prepared = runtime.prepare_config(changed, Utc::now()).await.unwrap();
    runtime.commit_config(prepared).unwrap();
    let before = runtime.snapshot().await.snapshot;
    let result = runtime
        .begin_evaluation()
        .await
        .unwrap()
        .learn_from_judge(&view, learning_input(Some("stale-session")), Utc::now())
        .await
        .unwrap();
    assert_eq!(result.outcome, AllocationLearningOutcome::Retired);
    assert!(!result.changed);
    assert_eq!(runtime.snapshot().await.snapshot, before);
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn admitted_learning_persists_when_its_caller_is_cancelled_and_shutdown_waits() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let runtime = AllocationsRuntime::new(Some(config_path.clone()), errors());
    configure(&runtime, true).await;
    let view = runtime.inner.store.lookup_snapshot();
    let entered = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let task_runtime = runtime.clone();
    let task_entered = entered.clone();
    let caller = tokio::spawn(async move {
        let mut permit = task_runtime.begin_evaluation().await.unwrap();
        let result = permit
            .learn_from_judge(&view, learning_input(Some("cancelled-session")), Utc::now())
            .await
            .unwrap();
        assert!(result.changed);
        task_entered.notify_one();
        gate.notified().await;
        drop(permit);
    });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    let stopping_runtime = runtime.clone();
    let mut stopping = Box::pin(stopping_runtime.stop_and_flush());
    assert!(matches!(
        std::future::poll_fn(|cx| Poll::Ready(stopping.as_mut().poll(cx))).await,
        Poll::Pending
    ));
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(2), stopping)
        .await
        .unwrap()
        .unwrap();
    let after = runtime.snapshot().await;
    assert_eq!(after.persisted_version, Some(after.snapshot.version));
    assert!(after.snapshot.document.entries.is_empty());
    assert_eq!(after.snapshot.document.learning_candidates.len(), 1);
    let document: AllocationDocument =
        serde_json::from_slice(&std::fs::read(sidecar_path(&config_path)).unwrap()).unwrap();
    assert_eq!(document, after.snapshot.document);
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn learning_candidate_write_failure_retries_the_same_revision_and_reports_storage_error() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let runtime = AllocationsRuntime::new(Some(config_path.clone()), errors());
    configure(&runtime, true).await;
    let learned = learn(&runtime, Some("write-failure-session"), Utc::now()).await;
    let path = sidecar_path(&config_path);
    std::fs::create_dir(&path).unwrap();
    for _ in 0..2 {
        let guard = runtime.inner.operation.clone().lock_owned().await;
        assert_eq!(
            runtime.flush_owned(guard).await.err(),
            Some(AllocationRuntimeError::StorageWrite)
        );
    }
    assert_eq!(runtime.snapshot().await.snapshot.version, learned.version);
    assert!(runtime.inner.operation.lock().await.dirty);
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 1);
    std::fs::remove_dir(&path).unwrap();
    flush(&runtime).await;
    let after = runtime.snapshot().await;
    assert_eq!(after.persisted_version, Some(learned.version));
    assert_eq!(after.snapshot.document.learning_candidates.len(), 1);
    assert!(!runtime.inner.operation.lock().await.dirty);
}

#[tokio::test]
async fn learning_capacity_is_a_warning_and_does_not_overwrite_existing_state() {
    let runtime = AllocationsRuntime::new(None, errors());
    let mut settings = config(true);
    settings.max_entries = 1;
    let prepared = runtime.prepare_config(settings, Utc::now()).await.unwrap();
    runtime.commit_config(prepared).unwrap();
    learn(&runtime, Some("capacity-session"), Utc::now()).await;
    let before = runtime.snapshot().await.snapshot;
    for _ in 0..2 {
        let view = runtime.inner.store.lookup_snapshot();
        let result = runtime
            .begin_evaluation()
            .await
            .unwrap()
            .learn_from_judge(
                &view,
                AllocationLearningInput {
                    command: "echo another-learning-key",
                    ..learning_input(Some("capacity-session"))
                },
                Utc::now(),
            )
            .await;
        assert_eq!(
            result.err(),
            Some(AllocationRuntimeError::Invalid {
                error: AllocationError::Capacity
            })
        );
    }
    assert_eq!(runtime.snapshot().await.snapshot, before);
    let errors = runtime.inner.error_store.lock().unwrap();
    assert_eq!(errors.len(), 1);
    let report = errors.all(0, 1)[0];
    assert_eq!(report.severity, ErrorSeverity::Warning);
    assert_eq!(
        report.fingerprint.as_deref(),
        Some("allocations.learn_capacity")
    );
    assert_eq!(report.metadata.as_ref().unwrap()["terminal"], false);
}

#[tokio::test]
async fn ttl_sweep_resets_unpromoted_candidates_before_later_learning() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let runtime = AllocationsRuntime::new(Some(config_path.clone()), errors());
    configure(&runtime, true).await;
    let seen = Utc::now();
    for session in ["old-A", "old-B", "old-C", "old-D"] {
        learn(&runtime, Some(session), seen).await;
    }
    runtime
        .maintain_and_flush(seen + TimeDelta::days(31))
        .await
        .unwrap();
    let after = runtime.snapshot().await;
    assert!(after.snapshot.document.entries.is_empty());
    assert!(
        after
            .snapshot
            .document
            .learning_candidates
            .iter()
            .all(|candidate| candidate.dual_gate.distinct_sessions == 0)
    );
    assert_eq!(
        after.snapshot.document.learning_candidates[0].last_seen_at,
        seen
    );
    let reloaded_after_expiry =
        load_read_only(&config_path, &config(true), seen + TimeDelta::days(31))
            .await
            .unwrap();
    assert_eq!(
        reloaded_after_expiry.snapshot().document,
        after.snapshot.document
    );
    let learned = learn(&runtime, Some("new-session"), seen + TimeDelta::days(31)).await;
    assert_eq!(learned.outcome, AllocationLearningOutcome::CandidateUpdated);
    flush(&runtime).await;
    let final_state = runtime.snapshot().await;
    assert!(final_state.snapshot.document.entries.is_empty());
    assert_eq!(final_state.snapshot.document.learning_candidates.len(), 1);
    assert_eq!(
        final_state.snapshot.document.learning_candidates[0]
            .dual_gate
            .distinct_sessions,
        1
    );
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn disabled_learning_is_inert_and_never_reports_an_operational_error() {
    for allocations_enabled in [false, true] {
        let runtime = AllocationsRuntime::new(None, errors());
        let mut settings = config(allocations_enabled);
        settings.learn_from_judge = false;
        let prepared = runtime.prepare_config(settings, Utc::now()).await.unwrap();
        runtime.commit_config(prepared).unwrap();
        let before = runtime.snapshot().await.snapshot;
        let learned = learn(&runtime, Some("disabled-learning-session"), Utc::now()).await;
        assert_eq!(learned.outcome, AllocationLearningOutcome::Ignored);
        assert!(!learned.changed);
        assert_eq!(runtime.snapshot().await.snapshot, before);
        assert!(!runtime.inner.operation.lock().await.dirty);
        assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
    }
}

#[tokio::test]
async fn manual_override_at_capacity_retires_candidate_and_later_delete_starts_fresh() {
    let runtime = AllocationsRuntime::new(None, errors());
    let mut settings = config(true);
    settings.max_entries = 1;
    let prepared = runtime.prepare_config(settings, Utc::now()).await.unwrap();
    runtime.commit_config(prepared).unwrap();
    for session in [
        "before-manual-A",
        "before-manual-B",
        "before-manual-C",
        "before-manual-D",
    ] {
        learn(&runtime, Some(session), Utc::now()).await;
    }
    let before = runtime.snapshot().await.snapshot;
    let manual = runtime
        .mutate(
            before.version,
            AllocationMutation::AddManual(AllocationDraft {
                tool_name: "shell".into(),
                kind: AllocationKind::Exact,
                pattern: "echo learning-fixture".into(),
                verdict: AllocationVerdict::Deny,
                confidence: 99,
                risk_tier: 0,
                pinned: false,
                route_scope: Some("canonical-route".into()),
            }),
            Utc::now(),
        )
        .await
        .unwrap();
    let overridden = runtime.snapshot().await.snapshot;
    assert!(overridden.document.learning_candidates.is_empty());
    assert_eq!(overridden.document.entries.len(), 1);
    assert_eq!(
        overridden.document.entries[0].verdict,
        AllocationVerdict::Deny
    );
    runtime
        .mutate(
            manual.version,
            AllocationMutation::Delete {
                id: manual.ids[0].clone(),
            },
            Utc::now(),
        )
        .await
        .unwrap();
    let result = learn(&runtime, Some("after-manual-delete"), Utc::now()).await;
    assert_eq!(result.outcome, AllocationLearningOutcome::CandidateUpdated);
    let after = runtime.snapshot().await.snapshot;
    assert!(after.document.entries.is_empty());
    assert_eq!(after.document.learning_candidates.len(), 1);
    assert_eq!(
        after.document.learning_candidates[0]
            .dual_gate
            .distinct_sessions,
        1
    );
    assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn a_different_runtime_cannot_learn_from_another_owners_request_view() {
    let first = AllocationsRuntime::new(None, errors());
    let second = AllocationsRuntime::new(None, errors());
    configure(&first, true).await;
    configure(&second, true).await;
    let foreign_view = first.inner.store.lookup_snapshot();
    let before = second.snapshot().await.snapshot;
    let result = second
        .begin_evaluation()
        .await
        .unwrap()
        .learn_from_judge(
            &foreign_view,
            learning_input(Some("foreign-owner-session")),
            Utc::now(),
        )
        .await;
    assert_eq!(
        result.err(),
        Some(AllocationRuntimeError::Invalid {
            error: AllocationError::InvalidEntry
        })
    );
    assert_eq!(second.snapshot().await.snapshot, before);
    let errors = second.inner.error_store.lock().unwrap();
    assert_eq!(errors.len(), 1);
    assert_eq!(
        errors.all(0, 1)[0].fingerprint.as_deref(),
        Some("allocations.learn_failed")
    );
    assert_eq!(errors.all(0, 1)[0].severity, ErrorSeverity::Error);
    assert_eq!(
        errors.all(0, 1)[0].metadata.as_ref().unwrap()["terminal"],
        false
    );
    assert_eq!(
        errors.all(0, 1)[0].metadata.as_ref().unwrap()["reason"],
        "InvalidEntry"
    );
    assert!(
        !serde_json::to_string(errors.all(0, 1)[0])
            .unwrap()
            .contains("foreign-owner-session")
    );
}

fn learned_lookup(runtime: &AllocationsRuntime, now: DateTime<Utc>) -> bool {
    runtime
        .inner
        .store
        .lookup(AllocationQuery {
            command: "echo learning-fixture",
            tool_name: "shell",
            route_scope: Some("canonical-route"),
            context_scope: None,
            workspace_root: Path::new("/work"),
            now,
            allow_live_judge: true,
        })
        .unwrap()
        .is_some()
}

#[tokio::test]
async fn retained_expired_grant_relearns_only_after_five_fresh_explicit_sessions() {
    for sweep_first in [false, true] {
        let runtime = AllocationsRuntime::new(None, errors());
        configure(&runtime, true).await;
        let seen = Utc::now();
        for session in [
            "original-A",
            "original-B",
            "original-C",
            "original-D",
            "original-E",
        ] {
            learn(&runtime, Some(session), seen).await;
        }
        let original = runtime.snapshot().await.snapshot.document.entries[0].clone();
        assert!(learned_lookup(&runtime, seen));
        let expired = seen + TimeDelta::days(31);
        assert!(!learned_lookup(&runtime, expired));
        if sweep_first {
            runtime.maintain_and_flush(expired).await.unwrap();
        }
        for session in ["fresh-A", "fresh-B", "fresh-C", "fresh-D"] {
            assert!(learn(&runtime, Some(session), expired).await.changed);
            let snapshot = runtime.snapshot().await.snapshot;
            assert_eq!(snapshot.document.entries.len(), 1);
            assert_eq!(snapshot.document.entries[0].id, original.id);
            assert!(!learned_lookup(&runtime, expired));
        }
        assert!(learn(&runtime, Some("fresh-E"), expired).await.changed);
        assert!(learned_lookup(&runtime, expired));
        let after = runtime.snapshot().await.snapshot;
        let gate = after.document.entries[0].dual_gate.as_ref().unwrap();
        assert_eq!(gate.distinct_sessions, 5);
        assert!(gate.session_ids.iter().all(|id| {
            !original
                .dual_gate
                .as_ref()
                .unwrap()
                .session_ids
                .contains(id)
        }));
        assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
    }
}

#[tokio::test]
async fn headerless_feedback_cannot_revive_expired_grant_before_sweep_or_after_reload() {
    let directory = owned_temp();
    for verdict in [
        AllocationVerdict::Allow,
        AllocationVerdict::Ask,
        AllocationVerdict::Deny,
    ] {
        let config_path = directory.path().join(format!("fallback-{verdict:?}.json"));
        let runtime = AllocationsRuntime::new(Some(config_path.clone()), errors());
        configure(&runtime, true).await;
        let seen = Utc::now();
        for session in [
            "initial-A",
            "initial-B",
            "initial-C",
            "initial-D",
            "initial-E",
        ] {
            learn(&runtime, Some(session), seen).await;
        }
        let expired = seen + TimeDelta::days(31);
        let before = runtime.snapshot().await.snapshot;
        let view = runtime.inner.store.lookup_snapshot();
        runtime
            .begin_evaluation()
            .await
            .unwrap()
            .learn_from_judge(
                &view,
                AllocationLearningInput {
                    verdict,
                    ..learning_input(None)
                },
                expired,
            )
            .await
            .unwrap();
        assert!(!learned_lookup(&runtime, expired));
        assert_eq!(
            runtime.snapshot().await.snapshot.document.entries[0].id,
            before.document.entries[0].id
        );
        flush(&runtime).await;
        let reloaded = load_read_only(&config_path, &config(true), expired)
            .await
            .unwrap();
        assert!(
            reloaded
                .lookup(AllocationQuery {
                    command: "echo learning-fixture",
                    tool_name: "shell",
                    route_scope: Some("canonical-route"),
                    context_scope: None,
                    workspace_root: Path::new("/work"),
                    now: expired,
                    allow_live_judge: true,
                })
                .unwrap()
                .is_none()
        );
        assert_eq!(runtime.inner.error_store.lock().unwrap().len(), 0);
    }
}
