//! The versioned audit `since` page must answer honestly when a retained day is
//! bigger than the bounded tail window (Coordinator #9282): a short page that a
//! truncated window could have cut short is `complete: false`, never an error and
//! never a completeness claim built from tail timestamps.
use chrono::{Duration, Local, NaiveDate, Utc};
use mw_core::audit::load_audit_events_since_page;
use mw_core::sensitive_file::{create_private_directory, write_protected_file_sync};
use mw_core::types::AuditEvent;
use std::path::{Path, PathBuf};

const TAIL_WINDOW: usize = 16 * 1024 * 1024;
/// Retention wide enough that the synthetic days stay inside the window.
const RETAIN_EVERYTHING: u32 = 3_650;
/// The fixed reason a truncated window reports.
const TRUNCATED: &str = "history_window_truncated";

/// Oversized fixtures are large, so keep them off a small RAM-backed `/tmp`.
/// The leaf is created through the production protected-directory helper (as
/// the other audit scan tests do), which is what the protected writer validates.
/// The parent is canonicalized first: on macOS `/var` is a symlink to
/// `/private/var`, and the protected-directory helper refuses a symlinked
/// ancestor, so the resolved path is used (`/private/var/tmp` on macOS,
/// `/var/tmp` on Linux).
fn fixture_dir() -> tempfile::TempDir {
    let parent = std::fs::canonicalize("/var/tmp")
        .ok()
        .filter(|parent| parent.is_dir());
    let dir = if let Some(parent) = parent.as_deref() {
        match tempfile::Builder::new()
            .prefix("mw-audit-since-")
            .tempdir_in(parent)
        {
            Ok(dir) => dir,
            Err(_) => tempfile::tempdir().unwrap(),
        }
    } else {
        tempfile::tempdir().unwrap()
    };
    std::fs::remove_dir(dir.path()).unwrap();
    create_private_directory(dir.path()).unwrap();
    dir
}

fn event(id: u128, at: chrono::DateTime<Utc>) -> AuditEvent {
    AuditEvent {
        event_id: uuid::Uuid::from_u128(id),
        timestamp: at.to_rfc3339(),
        tool_name: format!("tool-{id}"),
        ..Default::default()
    }
}

fn day_path(dir: &Path, day: NaiveDate) -> PathBuf {
    dir.join(format!("audit-{day}.jsonl"))
}

fn write_day(dir: &Path, day: NaiveDate, rows: &[AuditEvent]) {
    let mut bytes = Vec::new();
    for row in rows {
        bytes.extend_from_slice(&serde_json::to_vec(row).unwrap());
        bytes.push(b'\n');
    }
    write_protected_file_sync(&day_path(dir, day), &bytes).unwrap();
}

/// A day of `TAIL_WINDOW + 1` bytes: `hidden` is the prefix the bounded read
/// cannot see, `visible` are complete rows inside the window.
fn write_oversized_day(dir: &Path, day: NaiveDate, hidden: &[AuditEvent], visible: &[AuditEvent]) {
    let mut bytes = Vec::new();
    for row in hidden {
        bytes.extend_from_slice(&serde_json::to_vec(row).unwrap());
        bytes.push(b'\n');
    }
    let visible_len: usize = visible
        .iter()
        .map(|row| serde_json::to_vec(row).unwrap().len() + 1)
        .sum();
    let padding = TAIL_WINDOW + 1 - bytes.len() - visible_len - 1;
    bytes.extend(std::iter::repeat_n(b' ', padding));
    bytes.push(b'\n');
    for row in visible {
        bytes.extend_from_slice(&serde_json::to_vec(row).unwrap());
        bytes.push(b'\n');
    }
    assert_eq!(bytes.len(), TAIL_WINDOW + 1);
    write_protected_file_sync(&day_path(dir, day), &bytes).unwrap();
}

fn ids(events: &[AuditEvent]) -> Vec<u128> {
    events
        .iter()
        .map(|event| event.event_id.as_u128())
        .collect()
}

/// Pin 1: the live 500. Three recent rows in a small day, an older day over the
/// tail window whose every readable row is before `since`.
#[tokio::test]
async fn a_short_since_page_is_partial_not_an_error_when_a_day_window_is_truncated() {
    let dir = fixture_dir();
    let today = Local::now().date_naive();
    let yesterday = today - Duration::days(1);
    let since = Utc::now() - Duration::hours(2);

    write_oversized_day(
        dir.path(),
        yesterday,
        &[event(1, since - Duration::minutes(30))],
        &[event(2, since - Duration::minutes(20))],
    );
    write_day(
        dir.path(),
        today,
        &[
            event(3, since + Duration::minutes(1)),
            event(4, since + Duration::minutes(2)),
            event(5, since + Duration::minutes(3)),
        ],
    );

    let page = load_audit_events_since_page(dir.path(), RETAIN_EVERYTHING, Some(since), 100, &[])
        .await
        .expect("a short `since` page must not be an error");
    // Newest first, as every bounded audit read returns them.
    assert_eq!(ids(&page.events), vec![5, 4, 3]);
    assert!(!page.complete, "a truncated window could have hidden rows");
    assert_eq!(page.incomplete_reason, Some(TRUNCATED));
}

/// Pin 2: the counterexample that kills a "tail minimum before `since`" rule.
/// The day was written with a late stamp first (then the clock went back), so the
/// unread prefix holds a row **after** `since` while every visible row is before
/// it. The scan cannot see that row, and must not claim completeness.
#[tokio::test]
async fn an_unread_prefix_can_hide_a_newer_row() {
    let dir = fixture_dir();
    let today = Local::now().date_naive();
    let since = Utc::now() - Duration::hours(2);

    write_oversized_day(
        dir.path(),
        today,
        &[event(1, since + Duration::hours(1))],
        &[
            event(2, since - Duration::minutes(50)),
            event(3, since - Duration::minutes(40)),
        ],
    );

    let page = load_audit_events_since_page(dir.path(), RETAIN_EVERYTHING, Some(since), 100, &[])
        .await
        .unwrap();
    assert!(
        page.events.is_empty(),
        "the hidden row is outside the window"
    );
    assert!(
        !page.complete,
        "the tail's oldest stamp being before `since` proves nothing"
    );
    assert_eq!(page.incomplete_reason, Some(TRUNCATED));
}

/// Pin 3: nothing truncated, so a short page is the whole answer.
#[tokio::test]
async fn no_truncation_means_complete() {
    let dir = fixture_dir();
    let today = Local::now().date_naive();
    let since = Utc::now() - Duration::hours(2);

    write_day(dir.path(), today, &[event(1, since + Duration::minutes(1))]);

    let page = load_audit_events_since_page(dir.path(), RETAIN_EVERYTHING, Some(since), 100, &[])
        .await
        .unwrap();
    assert_eq!(ids(&page.events), vec![1]);
    assert!(page.complete);
    assert_eq!(page.incomplete_reason, None);
}

/// Pin 4: no bound at all, a short page, a truncated day — still partial (this
/// call used to be the 500 too).
#[tokio::test]
async fn no_since_with_a_truncated_day_is_partial() {
    let dir = fixture_dir();
    let today = Local::now().date_naive();
    let at = Utc::now() - Duration::minutes(5);

    write_oversized_day(
        dir.path(),
        today,
        &[event(1, at - Duration::hours(3))],
        &[event(2, at - Duration::hours(2))],
    );

    let page = load_audit_events_since_page(dir.path(), RETAIN_EVERYTHING, None, 100, &[])
        .await
        .unwrap();
    assert_eq!(ids(&page.events), vec![2]);
    assert!(!page.complete);
    assert_eq!(page.incomplete_reason, Some(TRUNCATED));
}

/// Pin 5: an unreadable retained day is still a refusal, never a short history.
#[tokio::test]
async fn a_read_failure_still_refuses() {
    let dir = fixture_dir();
    let today = Local::now().date_naive();
    write_protected_file_sync(
        &day_path(dir.path(), today),
        b"{\"timestamp\":\"not utf-8 \xff\xfe\"}\n",
    )
    .unwrap();

    let result = load_audit_events_since_page(dir.path(), RETAIN_EVERYTHING, None, 100, &[]).await;
    assert!(
        result.is_err(),
        "an unreadable day must not look like a short page: {result:?}"
    );
}

/// Pin 2b (review #9303): a **full** page is not complete when the scan met a
/// truncated window — the unread prefix can still hold a newer row.
#[tokio::test]
async fn a_full_page_past_a_truncated_window_is_not_complete() {
    let dir = fixture_dir();
    let today = Local::now().date_naive();
    let since = Utc::now() - Duration::hours(2);

    // The unread prefix holds a row after `since`; the visible window has more
    // rows after `since` than a limit of 2, so the page fills inside the day.
    write_oversized_day(
        dir.path(),
        today,
        &[event(1, since + Duration::hours(1))],
        &[
            event(2, since + Duration::minutes(3)),
            event(3, since + Duration::minutes(2)),
            event(4, since + Duration::minutes(1)),
        ],
    );

    let page = load_audit_events_since_page(dir.path(), RETAIN_EVERYTHING, Some(since), 2, &[])
        .await
        .unwrap();
    assert_eq!(page.events.len(), 2, "the page is full");
    assert_eq!(ids(&page.events), vec![4, 3], "newest line first");
    assert!(
        !page.complete,
        "a full page over a truncated window is still not certified"
    );
    assert_eq!(page.incomplete_reason, Some(TRUNCATED));
}

/// Pin 2c: a page that fills from a newer day before the scan reaches an older
/// oversized day never met that window, so it is complete.
#[tokio::test]
async fn a_full_page_before_any_truncated_day_is_complete() {
    let dir = fixture_dir();
    let today = Local::now().date_naive();
    let yesterday = today - Duration::days(1);
    let since = Utc::now() - Duration::hours(2);

    write_day(
        dir.path(),
        today,
        &[
            event(1, since + Duration::minutes(3)),
            event(2, since + Duration::minutes(2)),
            event(3, since + Duration::minutes(1)),
        ],
    );
    // Older and oversized: never reached once the page fills above it.
    write_oversized_day(
        dir.path(),
        yesterday,
        &[event(4, since - Duration::hours(3))],
        &[event(5, since - Duration::hours(2))],
    );

    let page = load_audit_events_since_page(dir.path(), RETAIN_EVERYTHING, Some(since), 2, &[])
        .await
        .unwrap();
    assert_eq!(page.events.len(), 2, "the page is full");
    assert_eq!(ids(&page.events), vec![3, 2], "newest line first");
    assert!(
        page.complete,
        "the truncated day was never met by this scan"
    );
    assert_eq!(page.incomplete_reason, None);
}
