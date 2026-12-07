use mw_core::{
    audit::{InMemoryAuditStore, hydrate_audit_store, load_audit_history},
    sensitive_file::write_protected_file_sync,
    types::AuditEvent,
};

#[tokio::test]
async fn absent_history_is_empty_but_a_failed_existence_check_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let absent = load_audit_history(&dir.path().join("absent"), 7, None, &[], 10, &[])
        .await
        .unwrap();
    assert!(absent.exhausted && absent.events.is_empty());
    #[cfg(unix)]
    {
        let cycle = dir.path().join("self-referencing-link");
        std::os::unix::fs::symlink(&cycle, &cycle).unwrap();
        assert!(
            load_audit_history(&cycle, 7, None, &[], 10, &[])
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn scan_status_distinguishes_a_cap_from_skipped_and_unreadable_records() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::remove_dir(dir.path()).unwrap();
    mw_core::sensitive_file::create_private_directory(dir.path()).unwrap();
    let today = chrono::Local::now().date_naive();
    std::fs::create_dir(dir.path().join(format!("audit-{today}.jsonl"))).unwrap();
    let path = dir
        .path()
        .join(format!("audit-{}.jsonl", today.pred_opt().unwrap()));
    let events = (1..=2)
        .map(|id| AuditEvent {
            allocation_id: None,
            allocation_displaced_flag_reason: None,
            allocation_observation_status: None,
            event_id: uuid::Uuid::from_u128(id),
            timestamp: chrono::Utc::now().to_rfc3339(),
            tool_args_redacted: serde_json::json!({"private_marker":"never-return-this"}),
            ..Default::default()
        })
        .collect::<Vec<_>>();
    write_protected_file_sync(
        &path,
        format!(
            "{}\n{}\nmalformed-private-content\n",
            serde_json::to_string(&events[0]).unwrap(),
            serde_json::to_string(&events[1]).unwrap()
        )
        .as_bytes(),
    )
    .unwrap();
    let keys = ["private_marker".to_owned()];
    let all = load_audit_history(dir.path(), 7, None, &[], 10, &keys)
        .await
        .unwrap();
    assert!(all.exhausted);
    assert_eq!((all.read_failures, all.malformed_records), (1, 1));
    assert_eq!(
        all.events
            .iter()
            .map(|e| e.event_id.as_u128())
            .collect::<Vec<_>>(),
        vec![2, 1]
    );
    assert!(
        !serde_json::to_string(&all.events)
            .unwrap()
            .contains("never-return-this")
    );
    let capped = load_audit_history(dir.path(), 7, None, &[], 1, &keys)
        .await
        .unwrap();
    assert!(!capped.exhausted);
    assert_eq!((capped.read_failures, capped.malformed_records), (1, 1));
    assert_eq!(capped.events.len(), 1);
    let filtered = load_audit_history(dir.path(), 7, None, &[events[1].event_id], 10, &keys)
        .await
        .unwrap();
    assert_eq!(filtered.events.len(), 1);
    assert_eq!(filtered.events[0].event_id, events[0].event_id);
}

#[tokio::test]
async fn oversized_daily_file_keeps_recent_rows_and_discards_only_a_partial_first_line() {
    const TAIL_WINDOW: usize = 16 * 1024 * 1024;

    fn event(id: u128) -> AuditEvent {
        AuditEvent {
            event_id: uuid::Uuid::from_u128(id),
            timestamp: chrono::Utc::now().to_rfc3339(),
            ..Default::default()
        }
    }

    let dir = tempfile::tempdir().unwrap();
    std::fs::remove_dir(dir.path()).unwrap();
    mw_core::sensitive_file::create_private_directory(dir.path()).unwrap();
    let path = dir
        .path()
        .join(format!("audit-{}.jsonl", chrono::Local::now().date_naive()));
    let first = serde_json::to_vec(&event(1)).unwrap();
    let recent = serde_json::to_vec(&event(2)).unwrap();

    // The file is one byte larger than the protected read window. The window
    // begins in an older, incomplete line, which must be discarded while both
    // complete recent records remain available.
    let mut tail = b"partial-older-record\n".to_vec();
    tail.extend_from_slice(&first);
    tail.push(b'\n');
    let padding = TAIL_WINDOW - tail.len() - recent.len() - 1;
    tail.extend(std::iter::repeat_n(b' ', padding));
    tail.push(b'\n');
    tail.extend_from_slice(&recent);
    let mut bytes = Vec::with_capacity(TAIL_WINDOW + 1);
    bytes.push(b'x');
    bytes.extend_from_slice(&tail);
    assert_eq!(bytes.len(), TAIL_WINDOW + 1);
    write_protected_file_sync(&path, &bytes).unwrap();

    let loaded = load_audit_history(dir.path(), 7, None, &[], 10, &[])
        .await
        .unwrap();
    assert_eq!(
        loaded
            .events
            .iter()
            .map(|item| item.event_id.as_u128())
            .collect::<Vec<_>>(),
        vec![2, 1]
    );
    assert!(
        !loaded.exhausted,
        "the older part of the day was outside the tail window"
    );
    assert_eq!(loaded.read_failures, 0);

    let store = InMemoryAuditStore::new(10);
    assert_eq!(
        hydrate_audit_store(&store, dir.path(), 7, 10)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        store
            .events()
            .iter()
            .map(|item| item.event_id.as_u128())
            .collect::<Vec<_>>(),
        vec![1, 2]
    );

    // When the window starts exactly after a newline, preserve the complete
    // first record instead of dropping it as a partial line.
    let mut tail = first;
    tail.push(b'\n');
    let padding = TAIL_WINDOW - tail.len() - recent.len() - 1;
    tail.extend(std::iter::repeat_n(b' ', padding));
    tail.push(b'\n');
    tail.extend_from_slice(&recent);
    let mut bytes = Vec::with_capacity(TAIL_WINDOW + 1);
    bytes.push(b'\n');
    bytes.extend_from_slice(&tail);
    assert_eq!(bytes.len(), TAIL_WINDOW + 1);
    write_protected_file_sync(&path, &bytes).unwrap();

    let loaded = load_audit_history(dir.path(), 7, None, &[], 10, &[])
        .await
        .unwrap();
    assert_eq!(
        loaded
            .events
            .iter()
            .map(|item| item.event_id.as_u128())
            .collect::<Vec<_>>(),
        vec![2, 1]
    );
    assert!(!loaded.exhausted);
}
