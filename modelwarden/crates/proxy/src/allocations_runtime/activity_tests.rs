use super::*;

#[tokio::test]
async fn activity_is_serialized_but_does_not_change_sidecar_or_revision() {
    let directory = owned_temp();
    let config_path = directory.path().join("config.json");
    let runtime = AllocationsRuntime::new(Some(config_path.clone()), errors());
    let version = configure(&runtime, true).await;
    runtime
        .mutate(
            version,
            draft("echo activity-persistence-fixture"),
            Utc::now(),
        )
        .await
        .unwrap();
    let guard = runtime.inner.operation.clone().lock_owned().await;
    runtime.flush_owned(guard).await.unwrap();
    let before = runtime.snapshot().await;
    let path = sidecar_path(&config_path);
    let bytes = std::fs::read(&path).unwrap();
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let owner = runtime.clone();
        handles.push(tokio::spawn(async move {
            let mut permit = owner.begin_evaluation().await.unwrap();
            for _ in 0..16 {
                permit
                    .record_activity(AllocationActivityEvent::Hit {
                        judge_call_saved: true,
                    })
                    .await;
                permit.record_activity(AllocationActivityEvent::Miss).await;
            }
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }
    let after = runtime.snapshot().await;
    assert_eq!(
        after.activity,
        AllocationActivity {
            hits: 128,
            misses: 128,
            judge_calls_saved: 128
        }
    );
    assert_eq!(after.snapshot, before.snapshot);
    assert_eq!(after.persisted_version, before.persisted_version);
    assert!(!runtime.inner.operation.lock().await.dirty);
    let guard = runtime.inner.operation.clone().lock_owned().await;
    runtime.flush_owned(guard).await.unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        modified
    );
    configure(&runtime, false).await;
    configure(&runtime, true).await;
    assert_eq!(runtime.snapshot().await.activity, after.activity);
    let restarted = AllocationsRuntime::new(Some(config_path), errors());
    configure(&restarted, true).await;
    assert_eq!(
        restarted.snapshot().await.activity,
        AllocationActivity::default()
    );
}

#[tokio::test]
async fn activity_saturates_without_wrapping_or_reporting_a_storage_failure() {
    let runtime = AllocationsRuntime::new(None, errors());
    configure(&runtime, true).await;
    let before = runtime.snapshot().await.snapshot;
    {
        let mut permit = runtime.begin_evaluation().await.unwrap();
        // The permit holds no runtime state guard (fix 2): set it directly.
        runtime.inner.operation.lock().await.activity = AllocationActivity {
            hits: u64::MAX - 1,
            misses: u64::MAX - 1,
            judge_calls_saved: u64::MAX - 1,
        };
        for _ in 0..3 {
            permit
                .record_activity(AllocationActivityEvent::Hit {
                    judge_call_saved: true,
                })
                .await;
            permit.record_activity(AllocationActivityEvent::Miss).await;
        }
        assert!(!runtime.inner.operation.lock().await.dirty);
    }
    let after = runtime.snapshot().await;
    assert_eq!(after.snapshot, before);
    assert_eq!(
        after.activity,
        AllocationActivity {
            hits: u64::MAX,
            misses: u64::MAX,
            judge_calls_saved: u64::MAX
        }
    );
    assert!(runtime.inner.error_store.lock().unwrap().is_empty());
}
