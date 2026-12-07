//! Rows for the repeat floor's store (judge-repeat-floor.md r5 §6; bounds per
//! review #16467 (2)).

use super::*;

const T: u64 = 1_800_000_000;
const DAY: u64 = 24 * 3600;

fn digest(byte: u8) -> CallDigest {
    [byte; 32]
}

/// An enforced call with a 24 h window.
fn see(floor: &RepeatFloor, scope: &str, call: u8, judged: Judged, now: u64) -> Observed {
    floor.observe(scope, digest(call), judged, true, DAY, now)
}

/// Whether a fresh judge Allow of this call would be floored.
fn floored(floor: &RepeatFloor, scope: &str, call: u8, now: u64) -> bool {
    see(floor, scope, call, Judged::Allow, now).mark.is_some()
}

fn level(floor: &RepeatFloor, scope: &str, call: u8, now: u64) -> Option<FloorLevel> {
    see(floor, scope, call, Judged::Allow, now)
        .mark
        .map(|mark| mark.earlier_level)
}

const RECORDED: Observed = Observed {
    mark: None,
    recorded: true,
    pressure: Pressure::None,
};

#[test]
fn a_judged_ask_or_deny_floors_the_identical_repeat() {
    let floor = RepeatFloor::default();
    assert_eq!(see(&floor, "s", 1, Judged::Deny, T), RECORDED);
    let event = Uuid::new_v4();
    floor.attach_event("s", digest(1), event);
    let repeat = see(&floor, "s", 1, Judged::Allow, T + 60);
    let expected = FloorMark {
        earlier_event: Some(event),
        earlier_level: FloorLevel::Deny,
    };
    assert_eq!(repeat.mark, Some(expected));
    assert!(!repeat.recorded, "an Allow records nothing");

    see(&floor, "s", 2, Judged::Ask, T);
    assert!(floored(&floor, "s", 2, T + 1));
}

#[test]
fn an_allow_or_an_unjudged_call_records_nothing() {
    let floor = RepeatFloor::default();
    assert!(!see(&floor, "s", 1, Judged::Allow, T).recorded);
    assert!(!see(&floor, "s", 1, Judged::Unjudged, T).recorded);
    assert!(floor.is_empty());
    assert!(!floored(&floor, "s", 1, T + 1));
}

#[test]
fn an_unjudged_call_is_floored_by_an_existing_entry() {
    let floor = RepeatFloor::default();
    see(&floor, "s", 1, Judged::Deny, T);
    let unjudged = see(&floor, "s", 1, Judged::Unjudged, T + 1);
    assert!(
        unjudged.mark.is_some(),
        "a judge outage or a capacity skip too"
    );
    assert!(!unjudged.recorded);
}

#[test]
fn the_strictest_level_is_kept() {
    let floor = RepeatFloor::default();
    see(&floor, "s", 1, Judged::Ask, T);
    see(&floor, "s", 1, Judged::Deny, T + 1);
    see(&floor, "s", 1, Judged::Ask, T + 2);
    assert_eq!(level(&floor, "s", 1, T + 3), Some(FloorLevel::Deny));
}

#[test]
fn another_scope_another_call_or_past_the_window_is_judged_afresh() {
    let floor = RepeatFloor::default();
    see(&floor, "s", 1, Judged::Deny, T);
    assert!(!floored(&floor, "t", 1, T + 1), "another scope");
    assert!(!floored(&floor, "s", 2, T + 1), "another call");
    assert!(floored(&floor, "s", 1, T + DAY - 1));
    // The repeats above recorded nothing, so the window still runs from T.
    assert!(!floored(&floor, "s", 1, T + DAY), "past the window");
}

#[test]
fn a_non_enforced_entry_floors_an_enforced_repeat_within_an_hour_only() {
    let floor = RepeatFloor::default();
    floor.observe("s", digest(1), Judged::Deny, false, DAY, T);
    let unenforced = floor.observe("s", digest(1), Judged::Allow, false, DAY, T + 7200);
    assert!(
        unenforced.mark.is_some(),
        "recorded and shown where not enforced"
    );
    assert!(floored(&floor, "s", 1, T + 3599));
    assert!(!floored(&floor, "s", 1, T + 3600));
}

#[test]
fn clear_forgets_only_that_call_in_that_scope() {
    let floor = RepeatFloor::default();
    see(&floor, "s", 1, Judged::Deny, T);
    see(&floor, "s", 2, Judged::Deny, T);
    see(&floor, "t", 1, Judged::Deny, T);
    ApprovalObserver::operator_approved(&floor, "s", digest(1));
    assert!(!floored(&floor, "s", 1, T + 1));
    assert!(floored(&floor, "s", 2, T + 1));
    assert!(floored(&floor, "t", 1, T + 1));
    ApprovalObserver::pre_approval_consumed(&floor, "s", digest(2));
    assert!(!floored(&floor, "s", 2, T + 2));
}

#[test]
fn a_full_scope_evicts_its_oldest_ask_and_never_a_deny() {
    let floor = RepeatFloor::with_bounds(3, 100);
    see(&floor, "s", 1, Judged::Deny, T);
    see(&floor, "s", 2, Judged::Ask, T + 1);
    see(&floor, "s", 3, Judged::Ask, T + 2);
    let fourth = see(&floor, "s", 4, Judged::Deny, T + 3);
    assert_eq!(fourth.pressure, Pressure::EvictedAsk);
    assert!(fourth.recorded);
    assert!(!floored(&floor, "s", 2, T + 4), "the oldest Ask made room");
    assert_eq!(level(&floor, "s", 1, T + 4), Some(FloorLevel::Deny), "kept");
    assert!(floored(&floor, "s", 3, T + 4));
    // An Allow in a full scope is untouched: only recording is affected.
    let allow = see(&floor, "s", 9, Judged::Allow, T + 4);
    assert_eq!((allow.mark, allow.pressure), (None, Pressure::None));
    // Every slot a Deny: the new verdict isn't kept, and nothing is evicted.
    see(&floor, "s", 5, Judged::Deny, T + 5);
    assert_eq!(level(&floor, "s", 3, T + 6), None, "the last Ask went");
    let refused = see(&floor, "s", 6, Judged::Ask, T + 6);
    assert_eq!(refused.pressure, Pressure::NotRecorded);
    assert!(!refused.recorded);
    for call in [1, 4, 5] {
        assert_eq!(level(&floor, "s", call, T + 7), Some(FloorLevel::Deny));
    }
    assert!(
        !floored(&floor, "t", 3, T + 7),
        "other scopes are unaffected"
    );
    // Once its entries expire, the scope records freely again.
    assert_eq!(see(&floor, "s", 6, Judged::Ask, T + DAY + 10), RECORDED);
}

#[test]
fn a_full_store_evicts_the_oldest_ask_anywhere_and_never_a_deny() {
    let floor = RepeatFloor::with_bounds(10, 2);
    see(&floor, "a", 1, Judged::Ask, T);
    see(&floor, "b", 1, Judged::Deny, T + 1);
    let newcomer = see(&floor, "c", 1, Judged::Ask, T + 2);
    assert_eq!(newcomer.pressure, Pressure::EvictedAsk);
    assert!(!floored(&floor, "a", 1, T + 3));
    assert!(floored(&floor, "b", 1, T + 3));
    assert_eq!(floor.len(), 2);
    // An existing entry is raised in place, needing no slot.
    let raised = see(&floor, "c", 1, Judged::Deny, T + 3);
    assert_eq!((raised.recorded, raised.pressure), (true, Pressure::None));
    let refused = see(&floor, "d", 1, Judged::Deny, T + 4);
    assert_eq!(refused.pressure, Pressure::NotRecorded);
    assert_eq!(floor.len(), 2);
}

/// Sonnet review 01, F1: with the scope and the store both full, one Ask
/// eviction makes room for both; and a verdict that can't be kept evicts
/// nothing at all.
#[test]
fn a_full_scope_and_a_full_store_evict_once_or_not_at_all() {
    let floor = RepeatFloor::with_bounds(2, 3);
    see(&floor, "s", 1, Judged::Deny, T);
    see(&floor, "s", 2, Judged::Ask, T + 1);
    see(&floor, "t", 1, Judged::Ask, T + 2);
    let newcomer = see(&floor, "s", 3, Judged::Deny, T + 3);
    assert_eq!(
        (newcomer.recorded, newcomer.pressure),
        (true, Pressure::EvictedAsk)
    );
    assert_eq!(floor.len(), 3);
    assert!(!floored(&floor, "s", 2, T + 4), "the scope's Ask made room");
    assert!(floored(&floor, "t", 1, T + 4), "and only it went");
    // The scope is all Denies now: nothing of it, or of another scope, goes.
    let refused = see(&floor, "s", 4, Judged::Ask, T + 5);
    assert_eq!(
        (refused.recorded, refused.pressure),
        (false, Pressure::NotRecorded)
    );
    assert_eq!(floor.len(), 3);
    assert!(
        floored(&floor, "t", 1, T + 6),
        "the other scope's Ask stays"
    );
}

#[test]
fn identical_calls_racing_are_floored_once() {
    let floor = std::sync::Arc::new(RepeatFloor::default());
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let floor = floor.clone();
            std::thread::spawn(move || see(&floor, "s", 9, Judged::Ask, T))
        })
        .collect();
    let floored_count = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .filter(|observed| observed.mark.is_some())
        .count();
    assert_eq!(floored_count, 7, "only the first passes unfloored");
}

#[test]
fn attach_event_and_clear_preserve_persisted_denies_under_custom_window_and_non_wall_clock() {
    let dir = crate::sensitive_file::private_test_tempdir().unwrap();
    // Deterministic non-wall clock far from SystemTime::now(), plus a 7-day window (> 86_400s).
    let t0: u64 = 100_000;
    let seven_days: u64 = 7 * 24 * 3600;
    let floor = RepeatFloor::open(dir.path(), t0).unwrap();

    // Record two Deny entries at t0 with a 7-day window.
    let first = floor.observe("s1", digest(1), Judged::Deny, true, seven_days, t0);
    assert!(first.recorded);
    let second = floor.observe(
        "s1",
        digest(2),
        Judged::Deny,
        true,
        seven_days,
        t0 + 2 * 24 * 3600, // > 24h after t0, still well inside 7-day window!
    );
    assert!(second.recorded);

    // Calling attach_event and clear must NOT use SystemTime::now() or hardcoded 24h WINDOW_SECS,
    // so digest(1) (which is 48h old relative to t0+48h, and far older than wall time) survives!
    let ev1 = Uuid::new_v4();
    floor.attach_event("s1", digest(1), ev1);
    floor.clear("s1", digest(2));

    let reloaded = RepeatFloor::open(dir.path(), t0 + 3 * 24 * 3600).unwrap();
    let check1 = reloaded.observe(
        "s1",
        digest(1),
        Judged::Allow,
        true,
        seven_days,
        t0 + 3 * 24 * 3600,
    );
    assert_eq!(
        check1.mark,
        Some(FloorMark {
            earlier_event: Some(ev1),
            earlier_level: FloorLevel::Deny,
        }),
        "active 7-day Deny with attached event must survive attach_event, clear, and reload"
    );
    let check2 = reloaded.observe(
        "s1",
        digest(2),
        Judged::Allow,
        true,
        seven_days,
        t0 + 3 * 24 * 3600,
    );
    assert_eq!(
        check2.mark, None,
        "cleared Deny must remain cleared across reload"
    );
}

#[test]
fn persist_failure_is_surfaced_without_dropping_in_memory_deny_floor() {
    let dir = crate::sensitive_file::private_test_tempdir().unwrap();
    let t0: u64 = 500_000;
    let floor = RepeatFloor::open(dir.path(), t0).unwrap();

    // Block persistence with a non-empty directory at `repeat-floor.json`.
    let floor_path = dir.path().join(REPEAT_FLOOR_FILE);
    std::fs::create_dir(&floor_path).unwrap();
    std::fs::write(floor_path.join("blocker"), b"fail-floor").unwrap();

    let obs = floor.observe("s1", digest(7), Judged::Deny, true, WINDOW_SECS, t0);
    assert!(obs.recorded);
    assert_eq!(floor.persistence_error_count(), 1);
    assert!(floor.last_persistence_error().is_some());

    // In-memory floor stays enforced (fail-closed) even while disk persist failed.
    let repeat = floor.observe("s1", digest(7), Judged::Allow, true, WINDOW_SECS, t0 + 10);
    assert_eq!(repeat.mark.map(|m| m.earlier_level), Some(FloorLevel::Deny));

    // Clear obstacle -> next persist succeeds and clears last_persistence_error.
    std::fs::remove_dir_all(&floor_path).unwrap();
    let ev = Uuid::new_v4();
    floor.attach_event("s1", digest(7), ev);
    assert!(floor.last_persistence_error().is_none());

    let reloaded = RepeatFloor::open(dir.path(), t0 + 20).unwrap();
    let after = reloaded.observe("s1", digest(7), Judged::Allow, true, WINDOW_SECS, t0 + 20);
    assert_eq!(after.mark.map(|m| m.earlier_level), Some(FloorLevel::Deny));
}
