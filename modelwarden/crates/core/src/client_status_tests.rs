use super::*;

const BUCKET: &str = "key:0123456789abcdef";

fn report(instance: &str, secret: &str, kind: Kind, state: WatchState, reason: Reason) -> Report {
    Report {
        client: "codex".into(),
        kind,
        instance: instance.into(),
        secret: secret.into(),
        state,
        reason,
        plugin_version: "0.4.22".into(),
        mode: "hooks".into(),
        trust_kind: "content".into(),
        fail_open: false,
        state_file: "ok".into(),
        home: "aaaaaaaaaaaaaaaa".into(),
        resolved_home: "aaaaaaaaaaaaaaaa".into(),
        host: None,
    }
}

fn instance(n: usize) -> String {
    format!("{n:032x}")
}

fn secret(n: usize) -> String {
    format!("{n:064x}")
}

fn state(store: &ClientStatusStore, n: usize, s: WatchState, now: u64) -> Outcome {
    let reason = match s {
        WatchState::Off => Reason::FilesChanged,
        WatchState::Unconfirmed => Reason::ProxyUnchecked,
        _ => Reason::None,
    };
    store.report(
        BUCKET,
        &report(&instance(n), &secret(n), Kind::State, s, reason),
        now,
    )
}

fn class_of(store: &ClientStatusStore, n: usize, now: u64) -> Option<Class> {
    let hash = sha256_hex(&instance(n));
    store
        .snapshot(now)
        .0
        .into_iter()
        .find(|e| e.instance_hash == hash)
        .map(|e| e.shown_class(now))
}

fn stored(outcome: &Outcome) -> (Option<Class>, Option<Class>, bool) {
    match outcome {
        Outcome::Stored {
            from, to, audit, ..
        } => (*from, *to, *audit),
        other => panic!("expected Stored, got {other:?}"),
    }
}

#[test]
fn a_healthy_session_start_is_stored_quietly_and_a_raise_is_audited() {
    let store = ClientStatusStore::in_memory();
    assert_eq!(
        stored(&state(&store, 1, WatchState::Current, 100)),
        (None, Some(Class::Green), false)
    );
    assert_eq!(
        stored(&state(&store, 1, WatchState::Off, 160)),
        (Some(Class::Green), Some(Class::Red), true)
    );
    assert_eq!(class_of(&store, 1, 160), Some(Class::Red));
}

#[test]
fn anyone_may_raise_but_only_the_secret_clears() {
    let store = ClientStatusStore::in_memory();
    state(&store, 1, WatchState::Current, 100);
    // A forger with the key but not the secret: a raise is accepted (fail loud) ...
    let forged_raise = report(
        &instance(1),
        &secret(99),
        Kind::State,
        WatchState::Off,
        Reason::FilesChanged,
    );
    assert_eq!(
        stored(&store.report(BUCKET, &forged_raise, 170)).1,
        Some(Class::Red)
    );
    // ... but no move toward green, no refresh and no end.
    for kind in [Kind::State, Kind::Heartbeat, Kind::Ended] {
        let forged = report(
            &instance(1),
            &secret(99),
            kind,
            WatchState::Current,
            Reason::None,
        );
        assert!(
            matches!(
                store.report(BUCKET, &forged, 240),
                Outcome::SecretMismatch { .. }
            ),
            "{kind:?}"
        );
    }
    assert_eq!(class_of(&store, 1, 240), Some(Class::Red));
    // The instance itself clears its own red. The clear is quiet: the mismatch row at 240 opened the
    // one-per-instance-per-10-minutes window that clears share (contract: clears and repeats limited).
    assert_eq!(
        stored(&state(&store, 1, WatchState::Current, 400)),
        (Some(Class::Red), Some(Class::Green), false)
    );
}

#[test]
fn a_new_instance_cannot_clear_an_old_one() {
    let store = ClientStatusStore::in_memory();
    state(&store, 1, WatchState::Off, 100);
    state(&store, 2, WatchState::Current, 110);
    assert_eq!(class_of(&store, 1, 110), Some(Class::Red));
}

#[test]
fn ended_after_red_reads_amber_closed_after_a_change_and_plain_ended_removes() {
    let store = ClientStatusStore::in_memory();
    state(&store, 1, WatchState::Off, 100);
    let ended = report(
        &instance(1),
        &secret(1),
        Kind::Ended,
        WatchState::Off,
        Reason::FilesChanged,
    );
    assert_eq!(
        stored(&store.report(BUCKET, &ended, 200)),
        (Some(Class::Red), Some(Class::Amber), true)
    );
    let entry = store.snapshot(200).0.remove(0);
    assert_eq!(
        (entry.class, entry.reason),
        (Class::Amber, Reason::ClosedAfterChange)
    );
    state(&store, 2, WatchState::Current, 300);
    let ended = report(
        &instance(2),
        &secret(2),
        Kind::Ended,
        WatchState::Current,
        Reason::None,
    );
    assert_eq!(stored(&store.report(BUCKET, &ended, 310)).1, None);
    assert_eq!(class_of(&store, 2, 310), None);
}

#[test]
fn silence_turns_green_amber_and_leaves_red_red() {
    let store = ClientStatusStore::in_memory();
    state(&store, 1, WatchState::Current, 100);
    state(&store, 2, WatchState::Off, 100);
    let later = 100 + SILENCE_SECS + 1;
    assert_eq!(class_of(&store, 1, later), Some(Class::Amber));
    assert_eq!(class_of(&store, 2, later), Some(Class::Red));
    assert_eq!(class_of(&store, 1, 100 + SILENCE_SECS), Some(Class::Green));
}

#[test]
fn a_flood_of_green_instances_never_evicts_a_red_or_an_amber() {
    let store = ClientStatusStore::in_memory();
    state(&store, 1, WatchState::Off, 0);
    state(&store, 2, WatchState::Unconfirmed, 0);
    let ended = report(
        &instance(3),
        &secret(3),
        Kind::State,
        WatchState::Off,
        Reason::FilesChanged,
    );
    store.report(BUCKET, &ended, 0);
    store.report(
        BUCKET,
        &report(
            &instance(3),
            &secret(3),
            Kind::Ended,
            WatchState::Off,
            Reason::FilesChanged,
        ),
        0,
    );
    // 61 green instances, paced under the new-instance limit, fill and then cycle the bucket.
    let mut now = 1000;
    for n in 10..10 + BUCKET_ENTRIES + 20 {
        now += 60 / BUCKET_NEW_INSTANCES_PER_MINUTE as u64 + 1;
        state(&store, n, WatchState::Current, now);
    }
    assert_eq!(class_of(&store, 1, now), Some(Class::Red));
    assert_eq!(class_of(&store, 2, now), Some(Class::Amber));
    assert_eq!(
        class_of(&store, 3, now),
        Some(Class::Amber),
        "closed_after_change survives"
    );
    let (entries, _) = store.snapshot(now);
    assert_eq!(entries.len(), BUCKET_ENTRIES);
}

#[test]
fn a_raise_that_cannot_be_stored_or_is_rate_limited_leaves_a_dropped_mark() {
    let store = ClientStatusStore::in_memory();
    let mut now = 0;
    for n in 0..BUCKET_ENTRIES {
        now += 61;
        state(&store, n, WatchState::Off, now);
    }
    now += 61;
    assert_eq!(
        state(&store, 500, WatchState::Off, now),
        Outcome::Dropped { first: true }
    );
    assert_eq!(store.snapshot(now).1, Some(now));
    // A second refused raise keeps the first time and is not "first" (one save, one audit row).
    assert_eq!(
        state(&store, 502, WatchState::Off, now + 61),
        Outcome::Dropped { first: false }
    );
    assert_eq!(store.snapshot(now + 61).1, Some(now));
    now += 61;
    // Amber and green can't take a place either, and are refused without a mark.
    store.clear_dropped();
    now += 61;
    assert_eq!(state(&store, 501, WatchState::Current, now), Outcome::Full);
    assert_eq!(store.snapshot(now).1, None);

    // A rate-limited raise on an existing instance leaves the mark too; the next heartbeat lands it.
    let store = ClientStatusStore::in_memory();
    for second in 0..INSTANCE_REPORTS_PER_MINUTE as u64 {
        state(&store, 1, WatchState::Current, second);
    }
    assert_eq!(
        state(&store, 1, WatchState::Off, 10),
        Outcome::Dropped { first: true }
    );
    assert_eq!(store.snapshot(10).1, Some(10));
    // A plain refresh over the limit is refused without a mark.
    let fresh = ClientStatusStore::in_memory();
    for second in 0..INSTANCE_REPORTS_PER_MINUTE as u64 {
        state(&fresh, 1, WatchState::Current, second);
    }
    assert_eq!(
        state(&fresh, 1, WatchState::Current, 10),
        Outcome::RateLimited
    );
    assert_eq!(fresh.snapshot(10).1, None);
    let heartbeat = report(
        &instance(1),
        &secret(1),
        Kind::Heartbeat,
        WatchState::Off,
        Reason::FilesChanged,
    );
    assert_eq!(
        stored(&store.report(BUCKET, &heartbeat, 300)).1,
        Some(Class::Red)
    );
}

#[test]
fn a_new_red_instance_over_the_new_instance_limit_leaves_the_mark() {
    let store = ClientStatusStore::in_memory();
    for n in 0..BUCKET_NEW_INSTANCES_PER_MINUTE {
        state(&store, n, WatchState::Current, 5);
    }
    assert_eq!(
        state(&store, 300, WatchState::Off, 6),
        Outcome::Dropped { first: true }
    );
    assert_eq!(store.snapshot(6).1, Some(6));
}

#[test]
fn new_instances_are_limited_per_bucket_and_per_declared_host() {
    let store = ClientStatusStore::in_memory();
    let with_host = |n: usize, host: &str| {
        let mut r = report(
            &instance(n),
            &secret(n),
            Kind::State,
            WatchState::Current,
            Reason::None,
        );
        r.host = Some(host.into());
        store.report(BUCKET, &r, 5)
    };
    for n in 0..HOST_NEW_INSTANCES_PER_MINUTE {
        assert!(matches!(with_host(n, "box-a"), Outcome::Stored { .. }));
    }
    assert_eq!(with_host(100, "box-a"), Outcome::RateLimited);
    assert!(matches!(with_host(101, "box-b"), Outcome::Stored { .. }));
    let store = ClientStatusStore::in_memory();
    for n in 0..BUCKET_NEW_INSTANCES_PER_MINUTE {
        assert!(matches!(
            state(&store, n, WatchState::Current, 5),
            Outcome::Stored { .. }
        ));
    }
    assert_eq!(
        state(&store, 200, WatchState::Current, 5),
        Outcome::RateLimited
    );
    assert_eq!(
        state(&store, 200, WatchState::Current, 70),
        Outcome::Stored {
            tag: sha256_hex(&instance(200))[..8].into(),
            from: None,
            to: Some(Class::Green),
            reason: Reason::None,
            audit: false
        }
    );
}

#[test]
fn the_first_mismatch_on_evidence_is_audited_and_later_ones_counted() {
    let store = ClientStatusStore::in_memory();
    state(&store, 1, WatchState::Off, 100);
    let forged = report(
        &instance(1),
        &secret(7),
        Kind::State,
        WatchState::Current,
        Reason::None,
    );
    let audits: Vec<(bool, u32)> = [101, 102, 103, 100 + AUDIT_QUIET_SECS + 1]
        .iter()
        .map(|now| match store.report(BUCKET, &forged, *now) {
            Outcome::SecretMismatch { audit, count, .. } => (audit, count),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(audits, vec![(true, 1), (false, 2), (false, 3), (true, 4)]);
}

#[test]
fn clears_and_repeats_are_audited_at_most_once_per_quiet_window_raises_always() {
    let store = ClientStatusStore::in_memory();
    state(&store, 1, WatchState::Current, 0);
    // A flap inside the window: both raises audited, the clear between them not.
    assert!(stored(&state(&store, 1, WatchState::Off, 10)).2);
    assert!(!stored(&state(&store, 1, WatchState::Current, 20)).2);
    assert!(stored(&state(&store, 1, WatchState::Off, 30)).2);
    assert!(
        stored(&state(
            &store,
            1,
            WatchState::Current,
            40 + AUDIT_QUIET_SECS
        ))
        .2
    );
}

#[test]
fn inactive_with_the_secret_removes_the_entry() {
    let store = ClientStatusStore::in_memory();
    state(&store, 1, WatchState::Unconfirmed, 0);
    assert!(matches!(
        store.report(
            BUCKET,
            &report(
                &instance(1),
                &secret(2),
                Kind::State,
                WatchState::Inactive,
                Reason::None
            ),
            10
        ),
        Outcome::SecretMismatch { .. }
    ));
    assert_eq!(stored(&state(&store, 1, WatchState::Inactive, 20)).1, None);
    assert_eq!(class_of(&store, 1, 20), None);
}

#[test]
fn inactive_after_red_keeps_the_evidence_amber() {
    let store = ClientStatusStore::in_memory();
    state(&store, 1, WatchState::Off, 0);
    assert_eq!(
        stored(&state(&store, 1, WatchState::Inactive, 30)),
        (Some(Class::Red), Some(Class::Amber), true)
    );
    let entry = store.snapshot(30).0.remove(0);
    assert_eq!(
        (entry.class, entry.reason),
        (Class::Amber, Reason::ClosedAfterChange)
    );
}

#[test]
fn acknowledgement_removes_one_entry_by_bucket_and_full_hash() {
    let dir = crate::sensitive_file::private_test_tempdir().unwrap();
    let store = ClientStatusStore::open(dir.path());
    state(&store, 1, WatchState::Off, 0);
    let hash = sha256_hex(&instance(1));
    // Another bucket, a tag alone or an unknown hash: nothing changes.
    assert!(store.acknowledge("loopback", &hash).is_none());
    assert!(store.acknowledge(BUCKET, &hash[..8]).is_none());
    assert!(store.acknowledge(BUCKET, &sha256_hex("unknown")).is_none());
    assert_eq!(class_of(&store, 1, 0), Some(Class::Red));
    // The real pair removes it and hands back what was cleared.
    let removed = store.acknowledge(BUCKET, &hash).unwrap();
    assert_eq!(
        (removed.class, removed.reason),
        (Class::Red, Reason::FilesChanged)
    );
    assert!(store.acknowledge(BUCKET, &hash).is_none());
    assert_eq!(
        class_of(&ClientStatusStore::open(dir.path()), 1, 0),
        None,
        "saved"
    );
    // A session still running reports again: a fresh raise, audited as one.
    assert_eq!(
        stored(&state(&store, 1, WatchState::Off, 100)),
        (None, Some(Class::Red), true)
    );
}

#[test]
fn clearing_the_dropped_mark_says_whether_one_was_set() {
    let dir = crate::sensitive_file::private_test_tempdir().unwrap();
    crate::sensitive_file::write_sensitive_file_sync(&dir.path().join(STORE_FILE), b"{not json")
        .unwrap();
    let store = ClientStatusStore::open(dir.path());
    assert!(store.clear_dropped().is_some());
    assert!(store.clear_dropped().is_none());
    assert_eq!(
        ClientStatusStore::open(dir.path()).snapshot(0).1,
        None,
        "saved"
    );
}

#[test]
fn the_store_persists_hashes_only_and_survives_damage() {
    let dir = crate::sensitive_file::private_test_tempdir().unwrap();
    {
        let store = ClientStatusStore::open(dir.path());
        state(&store, 1, WatchState::Off, 100);
        let mut r = report(
            &instance(2),
            &secret(2),
            Kind::State,
            WatchState::Current,
            Reason::None,
        );
        r.resolved_home = "bbbbbbbbbbbbbbbb".into();
        store.report(BUCKET, &r, 100);
    }
    let text = std::fs::read_to_string(dir.path().join(STORE_FILE)).unwrap();
    for raw in [instance(1), secret(1), instance(2), secret(2)] {
        assert!(!text.contains(&raw), "a raw id or secret reached the file");
    }
    let reopened = ClientStatusStore::open(dir.path());
    assert_eq!(class_of(&reopened, 1, 200), Some(Class::Red));
    let entries = reopened.snapshot(200).0;
    assert!(
        entries.iter().any(|e| e.home_mismatch),
        "a home mismatch is kept"
    );
    assert_eq!(
        entries
            .iter()
            .find(|e| e.class == Class::Red)
            .unwrap()
            .tag()
            .len(),
        8
    );
    // The secret still guards the reopened entry.
    let forged = report(
        &instance(1),
        &secret(9),
        Kind::State,
        WatchState::Current,
        Reason::None,
    );
    assert!(matches!(
        reopened.report(BUCKET, &forged, 300),
        Outcome::SecretMismatch { .. }
    ));
    drop(reopened);
    crate::sensitive_file::write_sensitive_file_sync(&dir.path().join(STORE_FILE), b"{not json")
        .unwrap();
    assert!(ClientStatusStore::open(dir.path()).snapshot(0).0.is_empty());
}

#[test]
fn reasons_and_states_use_the_wire_names() {
    assert_eq!(
        serde_json::to_string(&WatchState::FailOpen).unwrap(),
        "\"fail_open\""
    );
    assert_eq!(
        serde_json::to_string(&Reason::FilesChangedSinceEnable).unwrap(),
        "\"files_changed_since_enable\""
    );
    assert_eq!(
        serde_json::to_string(&Reason::HooksLauncherUnproven).unwrap(),
        "\"hooks_launcher_unproven\""
    );
    assert_eq!(
        serde_json::from_str::<Kind>("\"heartbeat\"").unwrap(),
        Kind::Heartbeat
    );
    assert_eq!(WatchState::Inactive.class(), None);
    assert!(Class::Red > Class::Amber && Class::Amber > Class::Green);
}

fn amber(store: &ClientStatusStore, n: usize, reason: Reason, now: u64) -> Outcome {
    store.report(
        BUCKET,
        &report(
            &instance(n),
            &secret(n),
            Kind::State,
            WatchState::Unconfirmed,
            reason,
        ),
        now,
    )
}

fn close(store: &ClientStatusStore, n: usize, kind: Kind, now: u64) -> Outcome {
    let state = if kind == Kind::Ended {
        WatchState::Unconfirmed
    } else {
        WatchState::Inactive
    };
    store.report(
        BUCKET,
        &report(&instance(n), &secret(n), kind, state, Reason::None),
        now,
    )
}

fn entry_of(store: &ClientStatusStore, n: usize) -> Option<Entry> {
    let hash = sha256_hex(&instance(n));
    store
        .snapshot(0)
        .0
        .into_iter()
        .find(|e| e.instance_hash == hash)
}

#[test]
fn a_change_undone_then_closed_still_leaves_the_evidence() {
    // review #23666: red, then amber `undone` (accepted with the secret), then the session ends.
    for kind in [Kind::Ended, Kind::State] {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let store = ClientStatusStore::open(dir.path());
        state(&store, 1, WatchState::Off, 0);
        amber(&store, 1, Reason::Undone, 100);
        let reopened = ClientStatusStore::open(dir.path());
        assert!(entry_of(&reopened, 1).unwrap().ever_red, "persisted");
        drop(store);
        assert_eq!(
            stored(&close(&reopened, 1, kind, 200)).1,
            Some(Class::Amber),
            "{kind:?}"
        );
        let entry = entry_of(&reopened, 1).unwrap();
        assert_eq!(
            (entry.class, entry.reason),
            (Class::Amber, Reason::ClosedAfterChange)
        );
        // A second close of the same instance keeps it too.
        close(&reopened, 1, Kind::Ended, 300);
        assert!(entry_of(&reopened, 1).is_some());
    }
}

#[test]
fn change_reason_ambers_close_as_evidence_and_others_are_removed() {
    for (n, reason) in CHANGE_REASONS.iter().enumerate() {
        let store = ClientStatusStore::in_memory();
        amber(&store, n, *reason, 0);
        close(&store, n, Kind::Ended, 10);
        assert_eq!(
            entry_of(&store, n).map(|e| e.reason),
            Some(Reason::ClosedAfterChange),
            "{reason:?}"
        );
    }
    for reason in [
        Reason::ProxyUnchecked,
        Reason::FilesUnreadable,
        Reason::StateRefused,
        Reason::HooksLauncherUnproven,
    ] {
        let store = ClientStatusStore::in_memory();
        amber(&store, 1, reason, 0);
        close(&store, 1, Kind::Ended, 10);
        assert!(entry_of(&store, 1).is_none(), "{reason:?}");
    }
}

#[test]
fn a_refused_amber_leaves_the_mark() {
    let store = ClientStatusStore::in_memory();
    for n in 0..BUCKET_NEW_INSTANCES_PER_MINUTE {
        state(&store, n, WatchState::Current, 5);
    }
    assert_eq!(
        amber(&store, 100, Reason::VersionSkew, 6),
        Outcome::Dropped { first: true }
    );
    let store = ClientStatusStore::in_memory();
    let mut now = 0;
    for n in 0..BUCKET_ENTRIES {
        now += 61;
        state(&store, n, WatchState::Off, now);
    }
    assert_eq!(
        amber(&store, 200, Reason::ProxyUnchecked, now + 61),
        Outcome::Dropped { first: true }
    );
}

#[test]
fn a_damaged_or_refused_store_file_sets_the_mark_and_a_missing_one_does_not() {
    let dir = crate::sensitive_file::private_test_tempdir().unwrap();
    assert_eq!(ClientStatusStore::open(dir.path()).snapshot(0).1, None);
    let path = dir.path().join(STORE_FILE);
    crate::sensitive_file::write_sensitive_file_sync(&path, b"{not json").unwrap();
    assert!(ClientStatusStore::open(dir.path()).snapshot(0).1.is_some());
    {
        let store = ClientStatusStore::open(dir.path());
        store.clear_dropped();
        state(&store, 1, WatchState::Off, 0);
    }
    assert_eq!(
        ClientStatusStore::open(dir.path()).snapshot(0).1,
        None,
        "a good file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let reopened = ClientStatusStore::open(dir.path());
        assert!(
            reopened.snapshot(0).1.is_some(),
            "a file others can read is refused"
        );
        assert!(reopened.snapshot(0).0.is_empty());
    }
}

#[test]
fn declared_hosts_cannot_grow_the_host_table_against_a_full_store() {
    let store = ClientStatusStore::in_memory();
    let mut now = 0;
    for n in 0..BUCKET_ENTRIES {
        now += 61;
        state(&store, n, WatchState::Off, now);
    }
    for n in 0..(TOTAL_ENTRIES * 3) {
        // A minute apart, so the bucket's report limit never answers first.
        now += 61;
        let mut r = report(
            &instance(1000 + n),
            &secret(1000 + n),
            Kind::State,
            WatchState::Current,
            Reason::None,
        );
        r.host = Some(format!("host-{n}"));
        assert_eq!(store.report(BUCKET, &r, now), Outcome::Full);
    }
    let hosts = store.inner.lock().unwrap().host_new_instances.len();
    assert!(hosts <= TOTAL_ENTRIES + 1, "{hosts}");
}

#[test]
fn reports_refused_by_a_full_bucket_never_grow_the_rate_windows() {
    // review #24196 (3): a refused report allocated an instance window before the bucket's limit
    // answered, and returned before `note_report` could prune it.
    let store = ClientStatusStore::in_memory();
    let now = 1_000;
    for n in 0..BUCKET_REPORTS_PER_MINUTE {
        state(&store, n, WatchState::Current, now);
    }
    let windows = || store.inner.lock().unwrap().instance_reports.len();
    let admitted = windows();
    assert_eq!(admitted, BUCKET_REPORTS_PER_MINUTE);
    for n in 0..(TOTAL_ENTRIES * 3) {
        // A green is only a 429; a red is a refused raise and leaves the mark.
        let (watch, refused) = if n % 2 == 0 {
            (WatchState::Current, Outcome::RateLimited)
        } else {
            (WatchState::Off, Outcome::Dropped { first: n == 1 })
        };
        assert_eq!(state(&store, 10_000 + n, watch, now), refused, "report {n}");
    }
    assert_eq!(windows(), admitted, "refusals allocated rate windows");
    // A report on an instance with a live window is still limited by it, without a new one.
    for _ in 0..INSTANCE_REPORTS_PER_MINUTE {
        state(&store, 0, WatchState::Current, now + 61);
    }
    assert_eq!(
        state(&store, 0, WatchState::Current, now + 61),
        Outcome::RateLimited
    );
}

#[test]
fn a_past_red_alone_keeps_the_evidence() {
    // The amber after the red carries no change reason: only `ever_red` keeps it.
    let store = ClientStatusStore::in_memory();
    state(&store, 1, WatchState::Off, 0);
    amber(&store, 1, Reason::ProxyUnchecked, 100);
    close(&store, 1, Kind::Ended, 200);
    assert_eq!(
        entry_of(&store, 1).map(|e| e.reason),
        Some(Reason::ClosedAfterChange)
    );
}

#[test]
fn a_close_that_keeps_evidence_names_closed_after_change_for_the_row() {
    // Lab b3-lab2: the row said the report's old reason (`red->amber:files_changed`).
    let store = ClientStatusStore::in_memory();
    state(&store, 1, WatchState::Off, 0);
    assert!(matches!(
        close(&store, 1, Kind::Ended, 10),
        Outcome::Stored {
            reason: Reason::ClosedAfterChange,
            audit: true,
            ..
        }
    ));
}
