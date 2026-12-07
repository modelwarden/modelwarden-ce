//! P2a reader contract (red first). Keyset pages over the derived index must
//! equal a full retained-file reference sorted by `(ts_ms, event key)`
//! newest first, re-read every row from its daily file under current
//! redaction, and return a fallback reason whenever the index cannot prove
//! that. Synthetic owned files only: no logger, network, service or live data.
use chrono::{Duration as ChronoDuration, Local, NaiveDate};
use mw_core::audit::DailyObservationBudget;
use mw_core::audit_index::{
    AuditIndexFallback, AuditIndexFilter, AuditIndexPage, AuditIndexRequest, AuditIndexWorker,
    AuditKeyset, DATABASE_NAME, read_audit_page,
};
use mw_core::sensitive_file::{open_protected_file_for_append, write_protected_file_sync};
use mw_core::types::AuditEvent;
use rusqlite::Connection;
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::Path;
use uuid::Uuid;

const RETENTION: u32 = 7;
const SECRET: &str = "synthetic-private-reader-value";

fn today() -> NaiveDate {
    Local::now().date_naive()
}

fn daily_name(day: NaiveDate) -> String {
    format!("audit-{day}.jsonl")
}

/// Row `i` of the synthetic history: seven retained days, many rows per
/// millisecond, and UUIDs whose order differs from append order.
fn synthetic(i: usize) -> AuditEvent {
    let day = today() - ChronoDuration::days((i % 7) as i64);
    let ms = (i / 7) % 13;
    let blocked = i.is_multiple_of(11);
    let asked = i % 11 == 1;
    let heuristic_flag = blocked || asked || i % 11 == 2;
    let mut event = AuditEvent {
        event_id: Uuid::from_u128(0x5000_0000 + ((i as u128 * 7919) % 100_003)),
        timestamp: format!("{day}T12:00:00.{ms:03}Z"),
        session_id: if i.is_multiple_of(3) {
            "term-alpha"
        } else {
            "term-beta"
        }
        .into(),
        provider: if i.is_multiple_of(2) {
            "provider-a"
        } else {
            "provider-b"
        }
        .into(),
        upstream_provider_name: if i.is_multiple_of(2) {
            "provider-a"
        } else {
            "provider-b"
        }
        .into(),
        model: if i.is_multiple_of(4) {
            "model-a"
        } else {
            "model-b"
        }
        .into(),
        route_model: if i.is_multiple_of(5) {
            "route-a"
        } else {
            "route-b"
        }
        .into(),
        tool_name: format!("synthetic-tool-{i}"),
        final_action: if blocked {
            "Block"
        } else if asked {
            "Ask"
        } else {
            "Allow"
        }
        .into(),
        heuristic_result: if heuristic_flag {
            "flag:synthetic"
        } else {
            "allow"
        }
        .into(),
        judge_result: (i.is_multiple_of(5)).then(|| "Allow:low".to_owned()),
        risk_level: "low".into(),
        tool_args_redacted: json!({"private_marker": SECRET, "row": i}),
        ..Default::default()
    };
    event.client_identity = Some(Box::new(
        serde_json::from_value(
            json!({"client": "codex", "source": "session_header", "cwd": "/synthetic/project"}),
        )
        .unwrap(),
    ));
    event
}

struct Stored {
    event: AuditEvent,
    file: String,
    offset: u64,
    len: u64,
}

impl Stored {
    fn key(&self) -> AuditKeyset {
        let ts_ms = chrono::DateTime::parse_from_rfc3339(&self.event.timestamp)
            .unwrap()
            .timestamp_millis();
        let event_key = if self.event.event_id.is_nil() {
            format!("legacy:{}:{}", self.file, self.offset)
        } else {
            self.event.event_id.to_string()
        };
        AuditKeyset { ts_ms, event_key }
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    rows: Vec<Stored>,
}

/// Build the index the way the runtime does (worker scan), then stop the
/// worker. Its persistent WAL and SHM sidecars stay, as at runtime.
fn index(dir: &Path) {
    let worker = AuditIndexWorker::start(dir, RETENTION, true)
        .unwrap()
        .unwrap();
    // A large first scan commits one fsync'd transaction per 500 rows; on a slow
    // disk it can outlast one 60 s barrier (native Windows W3 v60: 21,000 rows).
    // A timed-out barrier leaves that scan running, so wait for it with further
    // barriers instead of failing the setup.
    let mut attempts = 0;
    loop {
        match worker.flush() {
            Ok(()) => break,
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut && attempts < 4 => {
                attempts += 1;
            }
            Err(error) => panic!("audit index barrier after {attempts} retries: {error}"),
        }
    }
    worker.shutdown().unwrap();
}

impl Fixture {
    fn new(count: usize) -> Self {
        Self::shaped(count, |_, _| {})
    }

    fn shaped(count: usize, shape: impl Fn(usize, &mut AuditEvent)) -> Self {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut rows = Vec::new();
        for i in 0..count {
            let mut event = synthetic(i);
            shape(i, &mut event);
            let day = chrono::DateTime::parse_from_rfc3339(&event.timestamp)
                .map(|timestamp| timestamp.date_naive())
                .unwrap_or_else(|_| today());
            let file = daily_name(day);
            let bytes = files.entry(file.clone()).or_default();
            let offset = bytes.len() as u64;
            serde_json::to_writer(&mut *bytes, &event).unwrap();
            bytes.push(b'\n');
            rows.push(Stored {
                len: bytes.len() as u64 - offset,
                event,
                file,
                offset,
            });
        }
        for (name, bytes) in &files {
            write_protected_file_sync(&dir.path().join(name), bytes).unwrap();
        }
        index(dir.path());
        Self { dir, rows }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Full retained-file reference, newest first by `(ts_ms, event key)`.
    fn expected(&self, keep: impl Fn(&AuditEvent) -> bool) -> Vec<AuditKeyset> {
        let mut keys: Vec<AuditKeyset> = self
            .rows
            .iter()
            .filter(|row| keep(&row.event))
            .map(Stored::key)
            .collect();
        keys.sort_by(|left, right| right.cmp(left));
        keys
    }
}

// Independent reference predicates for the synthetic rows.
fn bucket(event: &AuditEvent) -> &'static str {
    if event.final_action == "Block" {
        "blocked"
    } else if event.final_action == "Ask" || event.heuristic_result.contains("flag") {
        "flagged"
    } else {
        "allowed"
    }
}

fn source(event: &AuditEvent) -> &'static str {
    if event.judge_result.is_some() {
        "judge"
    } else if event.heuristic_result != "allow" {
        "heuristics"
    } else {
        "all"
    }
}

fn event_day(event: &AuditEvent) -> NaiveDate {
    chrono::DateTime::parse_from_rfc3339(&event.timestamp)
        .unwrap()
        .date_naive()
}

fn budget() -> DailyObservationBudget {
    DailyObservationBudget::new(1 << 20, 64 << 20)
}

fn page_with(
    dir: &Path,
    filter: &AuditIndexFilter,
    before: Option<&AuditKeyset>,
    limit: usize,
    redact_keys: &[String],
    skip_ids: &HashSet<Uuid>,
    floor: Option<&AuditKeyset>,
) -> Result<AuditIndexPage, AuditIndexFallback> {
    let request = AuditIndexRequest {
        log_dir: dir,
        retention_days: RETENTION,
        before,
        floor,
        limit,
        filter,
        redact_keys,
        skip_ids,
    };
    read_audit_page(true, &request, &mut budget(), &|_: &AuditEvent| true)
}

fn page(
    dir: &Path,
    filter: &AuditIndexFilter,
    before: Option<&AuditKeyset>,
    limit: usize,
) -> Result<AuditIndexPage, AuditIndexFallback> {
    page_with(dir, filter, before, limit, &[], &HashSet::new(), None)
}

/// Follow keyset pages to the end; every page must come from the index and
/// re-read no more rows than it can show.
fn traverse(dir: &Path, filter: &AuditIndexFilter, limit: usize) -> Vec<AuditKeyset> {
    let mut keys = Vec::new();
    let mut before: Option<AuditKeyset> = None;
    for _ in 0..100_000 {
        let page = page(dir, filter, before.as_ref(), limit).expect("index answers");
        assert!(page.rows.len() <= limit + 1);
        assert!(
            page.rows_read <= limit + 1,
            "re-reads are bounded by the page"
        );
        let more = page.rows.len() > limit;
        let shown: Vec<AuditKeyset> = page.rows.into_iter().take(limit).map(|r| r.key).collect();
        before = shown.last().cloned();
        keys.extend(shown);
        if !more {
            return keys;
        }
    }
    panic!("keyset traversal did not end");
}

fn filter() -> AuditIndexFilter {
    AuditIndexFilter::default()
}

#[test]
fn keyset_pages_equal_the_full_file_reference_for_each_filter() {
    let fixture = Fixture::new(1500);
    let date = today() - ChronoDuration::days(3);
    let attention = || Some(vec!["blocked".to_owned(), "flagged".to_owned()]);
    type Keep = Box<dyn Fn(&AuditEvent) -> bool>;
    let cases: Vec<(&str, AuditIndexFilter, Keep)> = vec![
        ("everything", filter(), Box::new(|_: &AuditEvent| true)),
        (
            "provider",
            AuditIndexFilter {
                provider: Some("provider-a".into()),
                ..filter()
            },
            Box::new(|e: &AuditEvent| e.upstream_provider_name == "provider-a"),
        ),
        (
            "model",
            AuditIndexFilter {
                model: Some("model-a".into()),
                ..filter()
            },
            Box::new(|e: &AuditEvent| e.model == "model-a"),
        ),
        (
            "route",
            AuditIndexFilter {
                route: Some("route-a".into()),
                ..filter()
            },
            Box::new(|e: &AuditEvent| e.route_model == "route-a"),
        ),
        (
            "terminal",
            AuditIndexFilter {
                terminal_key: Some("s:term-alpha".into()),
                ..filter()
            },
            Box::new(|e: &AuditEvent| e.session_id == "term-alpha"),
        ),
        (
            "judge",
            AuditIndexFilter {
                source_bucket: Some("judge".into()),
                ..filter()
            },
            Box::new(|e: &AuditEvent| source(e) == "judge"),
        ),
        (
            "heuristics",
            AuditIndexFilter {
                source_bucket: Some("heuristics".into()),
                ..filter()
            },
            Box::new(|e: &AuditEvent| source(e) == "heuristics"),
        ),
        (
            "attention",
            AuditIndexFilter {
                action_buckets: attention(),
                ..filter()
            },
            Box::new(|e: &AuditEvent| bucket(e) != "allowed"),
        ),
        (
            "allowed",
            AuditIndexFilter {
                action_buckets: Some(vec!["allowed".into()]),
                ..filter()
            },
            Box::new(|e: &AuditEvent| bucket(e) == "allowed"),
        ),
        (
            "literal action that names no bucket",
            AuditIndexFilter {
                action_buckets: Some(vec!["all".into()]),
                ..filter()
            },
            Box::new(|_: &AuditEvent| false),
        ),
        (
            "date and terminal",
            AuditIndexFilter {
                event_date: Some(date),
                terminal_key: Some("s:term-beta".into()),
                ..filter()
            },
            Box::new(move |e: &AuditEvent| event_day(e) == date && e.session_id == "term-beta"),
        ),
        (
            "attention, provider, model and route",
            AuditIndexFilter {
                action_buckets: attention(),
                provider: Some("provider-a".into()),
                model: Some("model-a".into()),
                route: Some("route-a".into()),
                ..filter()
            },
            Box::new(|e: &AuditEvent| {
                bucket(e) != "allowed"
                    && e.upstream_provider_name == "provider-a"
                    && e.model == "model-a"
                    && e.route_model == "route-a"
            }),
        ),
    ];
    for (name, filter, keep) in cases {
        let expected = fixture.expected(keep);
        let actual = traverse(fixture.path(), &filter, 97);
        assert_eq!(actual.len(), expected.len(), "{name}");
        assert_eq!(actual, expected, "{name}");
    }
}

#[test]
fn one_millisecond_ties_split_across_pages_without_loss_or_repeat() {
    let day = today();
    let fixture = Fixture::shaped(60, |_, event| {
        event.timestamp = format!("{day}T08:00:00.123Z");
    });
    let actual = traverse(fixture.path(), &filter(), 7);
    let unique: HashSet<&AuditKeyset> = actual.iter().collect();
    assert_eq!(unique.len(), 60, "no row repeats across pages");
    assert_eq!(actual, fixture.expected(|_| true), "no row is skipped");
}

#[test]
fn rows_without_an_event_id_page_by_their_stored_position() {
    let fixture = Fixture::shaped(40, |i, event| {
        if i.is_multiple_of(4) {
            event.event_id = Uuid::nil();
        }
    });
    let actual = traverse(fixture.path(), &filter(), 9);
    assert_eq!(actual, fixture.expected(|_| true));
    assert!(
        actual.iter().any(
            |key| key.event_key.starts_with("legacy:") && key.display_id() == Some(Uuid::nil())
        )
    );
}

#[test]
fn every_row_is_reread_from_its_daily_file_under_current_redaction() {
    let fixture = Fixture::new(120);
    let keys = vec!["private_marker".to_owned()];
    let page = page_with(
        fixture.path(),
        &filter(),
        None,
        200,
        &keys,
        &HashSet::new(),
        None,
    )
    .expect("index answers");
    assert_eq!(page.rows.len(), 120);
    for row in &page.rows {
        assert_eq!(row.event.tool_args_redacted["private_marker"], "<redacted>");
        let stored = fixture
            .rows
            .iter()
            .find(|stored| stored.key() == row.key)
            .unwrap();
        // The observation names the exact stored row the page displays.
        assert_eq!(row.daily.file_name, stored.file);
        assert_eq!(row.daily.byte_offset, stored.offset);
        assert_eq!(row.daily.byte_len, stored.len);
        let bytes = std::fs::read(fixture.path().join(&stored.file)).unwrap();
        let line = &bytes[stored.offset as usize..(stored.offset + stored.len) as usize];
        let facts = mw_core::audit_chain::parse_raw_event_row(line, 1 << 20)
            .unwrap()
            .1;
        assert_eq!(row.daily.facts.as_ref().ok(), Some(&facts));
        let protected = mw_core::sensitive_file::open_protected_file(
            &fixture.path().join(&stored.file),
            mw_core::sensitive_file::ProtectedFileAccess::ReadOnly,
        )
        .unwrap();
        assert_eq!(
            row.daily.source,
            mw_core::audit::DailySourceIdentity::from_protected(protected.identity())
        );
    }
    let text = format!("{:?}", page.rows);
    assert!(
        !text.contains(SECRET),
        "no configured secret leaves the reader"
    );
}

fn append(dir: &Path, events: &[AuditEvent]) {
    let path = dir.join(daily_name(today()));
    let mut file = open_protected_file_for_append(&path).unwrap().into_file();
    for event in events {
        serde_json::to_writer(&mut file, event).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.flush().unwrap();
    file.sync_data().unwrap();
}

fn newer(i: usize) -> AuditEvent {
    let mut event = synthetic(10_000 + i);
    event.event_id = Uuid::from_u128(0x9000_0000 + i as u128);
    event.timestamp = format!("{}T23:59:59.{i:03}Z", today());
    event
}

#[test]
fn rows_appended_after_the_last_index_pass_are_served_from_the_file_tail() {
    let fixture = Fixture::new(50);
    let appended: Vec<AuditEvent> = (0..3).map(newer).collect();
    append(fixture.path(), &appended);
    let page = page(fixture.path(), &filter(), None, 10).expect("small lag is served exactly");
    assert_eq!(page.tail_rows, 3);
    let mut expected: Vec<String> = appended.iter().map(|e| e.event_id.to_string()).collect();
    expected.reverse();
    let first: Vec<String> = page.rows[..3]
        .iter()
        .map(|row| row.key.event_key.clone())
        .collect();
    assert_eq!(first, expected);
    let bytes = std::fs::read(fixture.path().join(daily_name(today()))).unwrap();
    for row in &page.rows[..3] {
        let line = &bytes
            [row.daily.byte_offset as usize..(row.daily.byte_offset + row.daily.byte_len) as usize];
        let event: AuditEvent = serde_json::from_slice(line).unwrap();
        assert_eq!(event.event_id.to_string(), row.key.event_key);
    }
}

fn assert_fallback(dir: &Path, expected: AuditIndexFallback, case: &str) {
    match page(dir, &filter(), None, 25) {
        Err(reason) => assert_eq!(reason, expected, "{case}"),
        Ok(page) => panic!("{case}: index answered with {} rows", page.rows.len()),
    }
}

/// A writable connection for tampering. Keep it open until the reader has
/// run: a plain connection that closes last deletes the WAL and SHM files,
/// which the worker keeps, and the reader would then report `Missing`.
fn database(dir: &Path) -> Connection {
    Connection::open(dir.join(DATABASE_NAME)).unwrap()
}

#[test]
fn missing_index_files_and_directory_fall_back_as_missing() {
    for suffix in ["", "-wal", "-shm"] {
        let fixture = Fixture::new(20);
        let path = fixture.path().join(format!("{DATABASE_NAME}{suffix}"));
        std::fs::remove_file(&path).unwrap();
        assert_fallback(fixture.path(), AuditIndexFallback::Missing, suffix);
        assert!(!path.exists(), "the reader recreates nothing: {suffix:?}");
    }
    let fixture = Fixture::new(5);
    let missing = fixture.path().join("no-such-directory");
    assert_fallback(&missing, AuditIndexFallback::Missing, "directory");
    assert!(!missing.exists(), "the reader creates nothing");
}

#[test]
fn another_schema_version_falls_back_as_rebuilding() {
    let fixture = Fixture::new(20);
    let db = database(fixture.path());
    db.execute("UPDATE meta SET schema_version=2", []).unwrap();
    assert_fallback(fixture.path(), AuditIndexFallback::Rebuilding, "schema");
    drop(db);
}

#[test]
fn corrupt_database_falls_back_as_unhealthy() {
    let fixture = Fixture::new(20);
    // Overwrite in place: same protected file, invalid content.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(fixture.path().join(DATABASE_NAME))
        .unwrap();
    file.write_all(&[0x5a; 4096]).unwrap();
    file.sync_data().unwrap();
    drop(file);
    assert_fallback(fixture.path(), AuditIndexFallback::Unhealthy, "corrupt");
}

#[test]
fn lag_past_the_tail_bound_and_changed_files_fall_back_as_behind() {
    // More than the bounded tail appended after the last pass.
    let fixture = Fixture::new(20);
    let large: Vec<AuditEvent> = (0..80)
        .map(|i| {
            let mut event = newer(i);
            event.tool_args_redacted = json!({"padding": "x".repeat(64 * 1024)});
            event
        })
        .collect();
    append(fixture.path(), &large);
    assert_fallback(fixture.path(), AuditIndexFallback::Behind, "lag");

    // A retained file removed after it was indexed.
    let fixture = Fixture::new(20);
    std::fs::remove_file(
        fixture
            .path()
            .join(daily_name(today() - ChronoDuration::days(2))),
    )
    .unwrap();
    assert_fallback(fixture.path(), AuditIndexFallback::Behind, "removed");

    // An indexed file replaced by different bytes.
    let fixture = Fixture::new(20);
    let path = fixture.path().join(daily_name(today()));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.reverse();
    write_protected_file_sync(&path, &bytes).unwrap();
    assert_fallback(fixture.path(), AuditIndexFallback::Behind, "replaced");
}

#[test]
fn forged_pointers_and_projections_fall_back_as_unhealthy_never_wrong_rows() {
    let fixture = Fixture::new(30);
    let newest = fixture.expected(|_| true)[0].clone();
    let db = database(fixture.path());
    db.execute(
        "UPDATE events SET byte_offset=byte_offset+1 WHERE event_id=?1",
        [&newest.event_key],
    )
    .unwrap();
    assert_fallback(fixture.path(), AuditIndexFallback::Unhealthy, "pointer");
    drop(db);

    let fixture = Fixture::new(30);
    let newest = fixture.expected(|_| true)[0].clone();
    let db = database(fixture.path());
    db.execute(
        "UPDATE events SET provider='forged-provider' WHERE event_id=?1",
        [&newest.event_key],
    )
    .unwrap();
    let forged = AuditIndexFilter {
        provider: Some("forged-provider".into()),
        ..filter()
    };
    assert_eq!(
        page(fixture.path(), &forged, None, 25).err(),
        Some(AuditIndexFallback::Unhealthy),
        "a forged projection never selects a row"
    );
    drop(db);

    let fixture = Fixture::new(30);
    let newest = fixture.expected(|_| true)[0].clone();
    let db = database(fixture.path());
    db.execute(
        "UPDATE events SET event_id=?2 WHERE event_id=?1",
        [&newest.event_key, &Uuid::from_u128(1).to_string()],
    )
    .unwrap();
    assert_fallback(fixture.path(), AuditIndexFallback::Unhealthy, "identity");
    drop(db);
}

#[test]
fn rows_the_index_cannot_list_fall_back_as_uncovered() {
    // The same event ID in two retained files (rows 1 and 9 are on
    // different days).
    let fixture = Fixture::shaped(30, |i, event| {
        if i == 9 {
            event.event_id = synthetic(1).event_id;
        }
    });
    assert_fallback(fixture.path(), AuditIndexFallback::Uncovered, "repeated id");
    let counted: i64 = database(fixture.path())
        .query_row("SELECT SUM(unindexed_rows) FROM cursor", [], |r| r.get(0))
        .unwrap();
    assert!(counted >= 2, "both files count the repeat: {counted}");

    // A row with no valid timestamp.
    let fixture = Fixture::shaped(30, |i, event| {
        if i == 4 {
            event.timestamp = "not-a-time".into();
        }
    });
    assert_fallback(fixture.path(), AuditIndexFallback::Uncovered, "timestamp");

    // The same cases arriving after the last pass.
    let fixture = Fixture::new(30);
    let mut repeat = newer(1);
    repeat.event_id = synthetic(2).event_id;
    append(fixture.path(), &[repeat]);
    assert_fallback(fixture.path(), AuditIndexFallback::Uncovered, "tail repeat");
    let fixture = Fixture::new(30);
    let mut untimed = newer(2);
    untimed.timestamp = "later".into();
    append(fixture.path(), &[untimed]);
    assert_fallback(
        fixture.path(),
        AuditIndexFallback::Uncovered,
        "tail timestamp",
    );

    // A daily-looking name the file reader reads but the index never does.
    let fixture = Fixture::new(30);
    write_protected_file_sync(
        &fixture
            .path()
            .join(format!("audit-{}.extra.jsonl", today())),
        format!("{}\n", serde_json::to_string(&newer(3)).unwrap()).as_bytes(),
    )
    .unwrap();
    assert_fallback(fixture.path(), AuditIndexFallback::Uncovered, "file name");
}

#[test]
fn schema_three_records_source_bucket_event_date_and_coverage() {
    let fixture = Fixture::new(40);
    let db = database(fixture.path());
    for stored in &fixture.rows {
        let (source_bucket, event_date): (String, String) = db
            .query_row(
                "SELECT source_bucket,event_date FROM events WHERE event_id=?1",
                [stored.event.event_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(source_bucket, source(&stored.event));
        assert_eq!(event_date, event_day(&stored.event).to_string());
    }
    let unindexed: i64 = db
        .query_row("SELECT SUM(unindexed_rows) FROM cursor", [], |r| r.get(0))
        .unwrap();
    assert_eq!(unindexed, 0);
    let version: i64 = db
        .query_row("SELECT schema_version FROM meta", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, mw_core::audit_index::SCHEMA_VERSION);
    assert_eq!(version, 5);
}

#[test]
fn the_persistence_gate_returns_before_any_filesystem_access() {
    let fixture = Fixture::new(10);
    let skip = HashSet::new();
    for dir in [fixture.path().to_path_buf(), fixture.path().join("absent")] {
        let request = AuditIndexRequest {
            log_dir: &dir,
            retention_days: RETENTION,
            before: None,
            floor: None,
            limit: 10,
            filter: &filter(),
            redact_keys: &[],
            skip_ids: &skip,
        };
        let result = read_audit_page(false, &request, &mut budget(), &|_: &AuditEvent| -> bool {
            panic!("no row is read without paid history")
        });
        // `Disabled`, not `Missing`, for the absent directory: the gate
        // returned before any path was inspected.
        assert_eq!(result.err(), Some(AuditIndexFallback::Disabled));
    }
}

#[test]
fn memory_rows_hide_stored_copies_and_the_floor_bounds_reads() {
    let fixture = Fixture::new(200);
    let all = fixture.expected(|_| true);
    let skip: HashSet<Uuid> = all[..5]
        .iter()
        .map(|key| Uuid::parse_str(&key.event_key).unwrap())
        .collect();
    let page = page_with(fixture.path(), &filter(), None, 10, &[], &skip, None).unwrap();
    let keys: Vec<AuditKeyset> = page.rows.iter().take(10).map(|r| r.key.clone()).collect();
    assert_eq!(keys, all[5..15].to_vec());
    assert_eq!(page.rows_read, 11, "skipped rows are not re-read");

    let floor = all[20].clone();
    let page = page_with(
        fixture.path(),
        &filter(),
        None,
        150,
        &[],
        &HashSet::new(),
        Some(&floor),
    )
    .unwrap();
    assert!(page.complete);
    assert_eq!(page.rows.len(), 21, "rows at or above the floor only");
    assert!(page.rows_read <= 21);
}

#[test]
fn reads_stay_bounded_by_the_page_size_over_a_multi_day_history() {
    let fixture = Fixture::new(21_000);
    let all = fixture.expected(|_| true);
    let deep = all[15_000].clone();
    let date = today() - ChronoDuration::days(5);
    let cases = [
        filter(),
        AuditIndexFilter {
            action_buckets: Some(vec!["blocked".into(), "flagged".into()]),
            ..filter()
        },
        AuditIndexFilter {
            terminal_key: Some("s:term-alpha".into()),
            source_bucket: Some("judge".into()),
            ..filter()
        },
        AuditIndexFilter {
            event_date: Some(date),
            ..filter()
        },
    ];
    for filter in &cases {
        for before in [None, Some(&deep)] {
            let started = std::time::Instant::now();
            let page = page(fixture.path(), filter, before, 50).expect("index answers");
            assert_eq!(page.rows.len(), 51, "{filter:?}");
            assert!(
                page.rows_read <= 51,
                "{filter:?}: {} rows re-read for a 50-row page over 21,000",
                page.rows_read
            );
            eprintln!(
                "page {filter:?} before={} took {:?}",
                before.is_some(),
                started.elapsed()
            );
        }
    }
}

#[test]
fn page_cursor_text_is_canonical_and_bounded() {
    let key = AuditKeyset {
        ts_ms: 1_791_885_600_123,
        event_key: Uuid::from_u128(42).to_string(),
    };
    assert_eq!(AuditKeyset::parse(&key.encode()), Some(key.clone()));
    let legacy = AuditKeyset {
        ts_ms: -5,
        event_key: "legacy:audit-2026-10-13.jsonl:1024".into(),
    };
    assert_eq!(AuditKeyset::parse(&legacy.encode()), Some(legacy));
    for bad in [
        "",
        "123",
        "0123:00000000-0000-0000-0000-00000000002a",
        "+123:00000000-0000-0000-0000-00000000002a",
        "123:00000000-0000-0000-0000-00000000002A",
        "123:{00000000-0000-0000-0000-00000000002a}",
        "123:0000000000000000000000000000002a",
        "123:legacy:../audit-2026-10-13.jsonl:1",
        "123:legacy:audit-2026-10-13.jsonl:01",
        "123:legacy:audit-2026-13-13.jsonl:1",
        "123:legacy:audit-2026-10-13.jsonl",
        "99999999999999999999:00000000-0000-0000-0000-00000000002a",
    ] {
        assert_eq!(AuditKeyset::parse(bad), None, "{bad}");
    }
    assert_eq!(AuditKeyset::parse(&format!("1:{}", "a".repeat(200))), None);
}

#[test]
fn rebuilds_and_page_reads_interleave_without_wrong_rows() {
    let fixture = Fixture::new(300);
    let expected: Vec<AuditKeyset> = fixture.expected(|_| true)[..20].to_vec();
    let dir = fixture.path().to_path_buf();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let readers: Vec<_> = (0..2)
        .map(|_| {
            let dir = dir.clone();
            let stop = stop.clone();
            let expected = expected.clone();
            std::thread::spawn(move || {
                let mut answered = 0;
                let started = std::time::Instant::now();
                // Keep reading after the last rebuild until one page answers.
                while !(stop.load(std::sync::atomic::Ordering::Acquire) && answered > 0)
                    && started.elapsed() < std::time::Duration::from_secs(60)
                {
                    match page(&dir, &filter(), None, 20) {
                        Ok(page) => {
                            let keys: Vec<AuditKeyset> =
                                page.rows.into_iter().take(20).map(|r| r.key).collect();
                            assert_eq!(keys, expected, "an answered page is exact");
                            answered += 1;
                        }
                        Err(reason) => assert!(
                            matches!(
                                reason,
                                AuditIndexFallback::Missing
                                    | AuditIndexFallback::Rebuilding
                                    | AuditIndexFallback::Unhealthy
                                    | AuditIndexFallback::Behind
                            ),
                            "{reason:?}"
                        ),
                    }
                }
                answered
            })
        })
        .collect();
    for _ in 0..3 {
        mw_core::audit_index::rebuild(&dir, RETENTION).unwrap();
        index(&dir);
    }
    stop.store(true, std::sync::atomic::Ordering::Release);
    let answered: usize = readers.into_iter().map(|r| r.join().unwrap()).sum();
    assert!(answered > 0, "readers were served between rebuilds");
}

/// Whether another process sees a read lock on byte `offset` of `path`: a
/// forked child asks with `F_GETLK` and exits with the answer. Record locks
/// belong to a process, so only another process can see this one's.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(clippy::unnecessary_cast)] // The lock constants' types differ by platform.
fn another_process_sees_read_lock(path: &std::path::Path, offset: i64) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: the child calls only async-signal-safe functions, then exits.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork failed");
    if child == 0 {
        // SAFETY: `path` is NUL-terminated and `lock` is a valid flock.
        unsafe {
            let fd = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            let mut lock: libc::flock = std::mem::zeroed();
            lock.l_type = libc::F_WRLCK as libc::c_short;
            lock.l_whence = libc::SEEK_SET as libc::c_short;
            lock.l_start = offset;
            lock.l_len = 1;
            let held = fd >= 0
                && libc::fcntl(fd, libc::F_GETLK, &mut lock) == 0
                && lock.l_type == libc::F_RDLCK as libc::c_short;
            libc::_exit(if held { 0 } else { 1 });
        }
    }
    let mut status = 0;
    // SAFETY: `child` is this process's own child.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
}

/// SQLite's WAL locks are POSIX record locks: closing any other descriptor of
/// an index file drops every one this process holds on it, and another
/// process then takes the index for unused and truncates `-shm` under the
/// live mappings (3758 SIGBUS, 2026-10-19). The running worker's lock must
/// survive its own revalidation and a page reader's pins.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn the_workers_wal_lock_survives_its_checks_and_page_reads() {
    // SQLite's unix VFS read-locks this `-shm` byte while a connection maps
    // the WAL index (UNIX_SHM_DMS); a first opener truncates without it.
    const DEAD_MAN_BYTE: i64 = 128;
    let fixture = Fixture::new(40);
    let shm = fixture.path().join(format!("{DATABASE_NAME}-shm"));
    let worker = AuditIndexWorker::start(fixture.path(), RETENTION, true)
        .unwrap()
        .unwrap();
    worker.flush().unwrap();
    assert!(
        another_process_sees_read_lock(&shm, DEAD_MAN_BYTE),
        "the worker's scan dropped its WAL lock"
    );
    let first = page(fixture.path(), &filter(), None, 5).unwrap();
    assert!(!first.rows.is_empty());
    assert!(
        another_process_sees_read_lock(&shm, DEAD_MAN_BYTE),
        "a page read dropped the worker's WAL lock"
    );
    worker.flush().unwrap();
    assert!(another_process_sees_read_lock(&shm, DEAD_MAN_BYTE));
    worker.shutdown().unwrap();
}
