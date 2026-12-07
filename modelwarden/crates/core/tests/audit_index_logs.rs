//! P2b Logs contract (red first). The index keeps one row per physical line of
//! every retained daily audit file, exactly as the Logs search reads it, and
//! answers a Logs request only when it can prove it still matches those files.
//! Synthetic owned files only: no logger, network, service or live data.
use chrono::{DateTime, Duration as ChronoDuration, Local, NaiveDate, Utc};
use mw_core::audit_index::{
    AuditIndexFallback, AuditIndexWorker, DATABASE_NAME, LOGS_DEFAULT_REDACT_KEYS,
    LogsIndexRequest, LogsIndexRow, LogsIndexSnapshot, LogsLine, LogsProjection,
    logs_line_projection, logs_redaction_fingerprint,
};
use mw_core::sensitive_file::{open_protected_file_for_append, write_protected_file_sync};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

const RETENTION: u32 = 7;
/// Expected selection of one filter case.
type Accept = Box<dyn Fn(&LogsProjection) -> bool>;
/// Resolved Logs rows and per-file Logs cursor counts.
type ResolvedRows = (Vec<Vec<String>>, BTreeMap<String, (i64, i64, i64)>);
const SECRET: &str = "synthetic-logs-private-value";

fn today() -> NaiveDate {
    Local::now().date_naive()
}

fn daily_name(day: NaiveDate) -> String {
    format!("audit-{day}.jsonl")
}

fn default_keys() -> Vec<String> {
    LOGS_DEFAULT_REDACT_KEYS
        .iter()
        .map(|key| (*key).to_owned())
        .collect()
}

/// Build the index the way the runtime does (worker scan), then stop it.
fn index(dir: &Path) {
    let worker = AuditIndexWorker::start(dir, RETENTION, true)
        .unwrap()
        .unwrap();
    worker.flush().unwrap();
    worker.shutdown().unwrap();
}

fn database(dir: &Path) -> Connection {
    Connection::open(dir.join(DATABASE_NAME)).unwrap()
}

fn audit_row(day: NaiveDate, ms: u32, session: &str, tool: &str, action: &str) -> Value {
    json!({
        "timestamp": format!("{day}T12:00:00.{ms:03}Z"),
        "event_id": format!("00000000-0000-4000-8000-{:012}", ms as u64 * 1000 + tool.len() as u64),
        "session_id": session,
        "provider": "provider-a",
        "upstream_provider_name": "provider-a",
        "model": "model-a",
        "tool_name": tool,
        "tool_args_redacted": {"private_marker": SECRET},
        "heuristic_result": "allow",
        "decision_source": "pipeline",
        "final_action": action,
        "risk_level": "low",
        "latency_ms": 1,
        "client_identity": {"client": "codex", "source": "session_header", "cwd": format!("/synthetic/{session}"), "host": "host-a"},
    })
}

/// The lines of one day: ordinary rows, a repeated event ID, rows without a
/// valid time, non-object JSON, a diagnostic, a blank and a malformed line.
fn day_lines(day: NaiveDate, offset: u32) -> Vec<String> {
    let mut lines = Vec::new();
    for i in 0..12_u32 {
        let action = if i.is_multiple_of(5) {
            "Block"
        } else {
            "Allow"
        };
        let session = if i.is_multiple_of(3) {
            "term-alpha"
        } else {
            "term-beta"
        };
        let mut row = audit_row(
            day,
            offset + i % 4,
            session,
            &format!("tool-{}", i % 3),
            action,
        );
        row["event_id"] = json!(format!("00000000-0000-4000-8000-{:012}", offset * 100 + i));
        lines.push(row.to_string());
    }
    // The same event ID on another physical line: two Logs rows.
    let mut repeat = audit_row(day, offset + 1, "term-alpha", "tool-repeat", "Allow");
    repeat["event_id"] = json!(format!("00000000-0000-4000-8000-{:012}", offset * 100));
    lines.push(repeat.to_string());
    let mut untimed = audit_row(day, 0, "term-alpha", "tool-untimed", "Allow");
    untimed["timestamp"] = json!("not-a-time");
    lines.push(untimed.to_string());
    let mut missing = audit_row(day, 0, "term-beta", "tool-missing-time", "Allow");
    missing.as_object_mut().unwrap().shift_remove("timestamp");
    lines.push(missing.to_string());
    lines.push(json!([1, 2, 3]).to_string());
    lines.push("42".to_owned());
    lines.push(
        json!({"timestamp": format!("{day}T12:00:00.002Z"), "event": "audit-diagnostic",
            "final_action": "Allow", "tool_name": "diag", "heuristic_result": "allow"})
        .to_string(),
    );
    lines.push(String::new());
    lines.push("{malformed".to_owned());
    lines
}

/// Expected Logs rows for every retained file, computed line by line with
/// the public projection, in Logs order (newest first, then file and line).
struct Expected {
    rows: Vec<(String, u64, u64, u64, LogsProjection)>,
    malformed: usize,
}

fn expected(dir: &Path, keys: &[String]) -> Expected {
    let mut files: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("audit-") && name.ends_with(".jsonl"))
        .collect();
    files.sort();
    let mut rows = Vec::new();
    let mut malformed = 0;
    for file in files {
        let bytes = std::fs::read(dir.join(&file)).unwrap();
        let mut offset = 0_u64;
        let mut line = 0_u64;
        for chunk in bytes.split_inclusive(|byte| *byte == b'\n') {
            line += 1;
            match logs_line_projection(chunk, keys) {
                LogsLine::Row(row) => {
                    rows.push((file.clone(), line, offset, chunk.len() as u64, *row));
                }
                LogsLine::Malformed => malformed += 1,
                LogsLine::Blank => {}
                LogsLine::Uncovered => panic!("fixture row is uncovered: {file}:{line}"),
            }
            offset += chunk.len() as u64;
        }
    }
    // A stable sort keeps file and line order inside one millisecond.
    rows.sort_by_key(|row| std::cmp::Reverse(row.4.sort_ms));
    Expected { rows, malformed }
}

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        for back in 0..4 {
            let day = today() - ChronoDuration::days(back);
            let text = day_lines(day, back as u32 * 10).join("\n") + "\n";
            write_protected_file_sync(&dir.path().join(daily_name(day)), text.as_bytes()).unwrap();
        }
        index(dir.path());
        Self { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }
}

fn append_lines(dir: &Path, lines: &[String], final_newline: bool) {
    let path = dir.join(daily_name(today()));
    let mut file = open_protected_file_for_append(&path).unwrap().into_file();
    let mut text = lines.join("\n");
    if final_newline {
        text.push('\n');
    }
    file.write_all(text.as_bytes()).unwrap();
    file.sync_data().unwrap();
}

#[derive(Default)]
struct Filters {
    level: Option<String>,
    module: Option<String>,
    provider: Option<String>,
    terminal: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
}

fn open_with(
    dir: &Path,
    keys: &[String],
    filters: &Filters,
) -> Result<LogsIndexSnapshot, AuditIndexFallback> {
    let level = |value: &str| {
        filters
            .level
            .as_deref()
            .is_none_or(|level| value.eq_ignore_ascii_case(level))
    };
    let module = |value: &str| filters.module.as_deref().is_none_or(|m| value == m);
    let provider = |value: &str| filters.provider.as_deref().is_none_or(|p| value == p);
    let terminal = |label: &str, key: &str| {
        filters
            .terminal
            .as_deref()
            .is_none_or(|t| label.contains(t) || key.contains(t))
    };
    let request = LogsIndexRequest {
        log_dir: dir,
        retention_days: RETENTION,
        redact_keys: keys,
        from: filters.from,
        to: filters.to,
        level: filters
            .level
            .as_ref()
            .map(|_| &level as &dyn Fn(&str) -> bool),
        module: filters
            .module
            .as_ref()
            .map(|_| &module as &dyn Fn(&str) -> bool),
        provider: filters
            .provider
            .as_ref()
            .map(|_| &provider as &dyn Fn(&str) -> bool),
        terminal: filters
            .terminal
            .as_ref()
            .map(|_| &terminal as &dyn Fn(&str, &str) -> bool),
    };
    LogsIndexSnapshot::open(true, &request)
}

fn walk(snapshot: &LogsIndexSnapshot) -> Vec<LogsIndexRow> {
    let mut rows = Vec::new();
    snapshot.walk(&mut |row| rows.push(*row)).unwrap();
    rows
}

fn located(snapshot: &LogsIndexSnapshot, rows: &[LogsIndexRow]) -> Vec<(String, u64, u64, u64)> {
    rows.iter()
        .map(|row| {
            (
                snapshot.file_name(row.locator.file).to_owned(),
                row.locator.line_number,
                row.locator.byte_offset,
                row.locator.byte_len,
            )
        })
        .collect()
}

fn expected_located(
    rows: &[&(String, u64, u64, u64, LogsProjection)],
) -> Vec<(String, u64, u64, u64)> {
    rows.iter()
        .map(|(file, line, offset, len, _)| (file.clone(), *line, *offset, *len))
        .collect()
}

fn assert_fallback(dir: &Path, keys: &[String], reason: AuditIndexFallback, label: &str) {
    match open_with(dir, keys, &Filters::default()) {
        Ok(_) => panic!("{label}: the index answered"),
        Err(actual) => assert_eq!(actual, reason, "{label}"),
    }
}

#[test]
fn schema_four_is_current() {
    assert_eq!(mw_core::audit_index::SCHEMA_VERSION, 5);
    let fixture = Fixture::new();
    let db = database(fixture.path());
    let (version, redaction): (i64, String) = db
        .query_row(
            "SELECT schema_version,logs_redaction FROM meta WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(version, 5);
    assert_eq!(redaction, logs_redaction_fingerprint(&default_keys()));
    // No raw arguments or messages are stored: the private argument value
    // and the free-text tool names appear nowhere in the Logs tables.
    let stored: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM logs_values WHERE value LIKE ?1 OR value LIKE '%tool-%'",
            [format!("%{SECRET}%")],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored, 0);
}

#[test]
fn every_physical_json_line_is_one_logs_row_in_logs_order() {
    let fixture = Fixture::new();
    let keys = default_keys();
    let expected = expected(fixture.path(), &keys);
    let snapshot = open_with(fixture.path(), &keys, &Filters::default()).unwrap();
    let rows = walk(&snapshot);
    let all: Vec<_> = expected.rows.iter().collect();
    assert_eq!(located(&snapshot, &rows), expected_located(&all));
    for (row, (_, _, _, _, projection)) in rows.iter().zip(&expected.rows) {
        assert_eq!(row.sort_ms, projection.sort_ms);
        assert_eq!(row.ts_us, projection.ts_us);
        assert_eq!(row.allowed, projection.allowed);
    }
    // Duplicated IDs stay two rows; rows without a valid time sort last.
    let repeated = rows
        .iter()
        .zip(&expected.rows)
        .filter(|(_, row)| {
            row.4.event_id.as_deref() == Some("00000000-0000-4000-8000-000000000000")
        })
        .count();
    assert_eq!(repeated, 2);
    assert!(rows.last().unwrap().ts_us.is_none());
    assert_eq!(snapshot.malformed_lines(), expected.malformed);
    snapshot.finish().unwrap();
}

#[test]
fn caller_filters_and_inclusive_microsecond_bounds_select_exactly() {
    let fixture = Fixture::new();
    let keys = default_keys();
    let expected = expected(fixture.path(), &keys);
    let day = today() - ChronoDuration::days(1);
    let at = |text: &str| {
        DateTime::parse_from_rfc3339(text)
            .unwrap()
            .with_timezone(&Utc)
    };
    let cases: Vec<(Filters, Accept)> = vec![
        (
            Filters {
                level: Some("WARN".into()),
                ..Filters::default()
            },
            Box::new(|row| row.level.eq_ignore_ascii_case("warn")),
        ),
        (
            Filters {
                module: Some("audit".into()),
                ..Filters::default()
            },
            Box::new(|row| row.module == "audit"),
        ),
        (
            Filters {
                terminal: Some("alpha".into()),
                ..Filters::default()
            },
            Box::new(|row| {
                row.terminal_label.contains("alpha") || row.terminal_key.contains("alpha")
            }),
        ),
        (
            Filters {
                provider: Some("provider-a".into()),
                terminal: Some("beta".into()),
                ..Filters::default()
            },
            Box::new(|row| {
                row.provider == "provider-a"
                    && (row.terminal_label.contains("beta") || row.terminal_key.contains("beta"))
            }),
        ),
        // Inclusive bounds at microsecond precision; rows without a valid
        // time never match a bounded search.
        (
            Filters {
                from: Some(at(&format!("{day}T12:00:00.011000001Z"))),
                to: Some(at(&format!("{day}T12:00:00.013Z"))),
                ..Filters::default()
            },
            Box::new(move |row| {
                row.ts_us.is_some_and(|ts| {
                    ts > at(&format!("{day}T12:00:00.011000001Z")).timestamp_micros()
                        && ts <= at(&format!("{day}T12:00:00.013Z")).timestamp_micros()
                })
            }),
        ),
        (
            Filters {
                to: Some(at(&format!("{day}T12:00:00.010Z"))),
                ..Filters::default()
            },
            Box::new(move |row| {
                row.ts_us
                    .is_some_and(|ts| ts <= at(&format!("{day}T12:00:00.010Z")).timestamp_micros())
            }),
        ),
    ];
    for (index, (filters, accept)) in cases.iter().enumerate() {
        let snapshot = open_with(fixture.path(), &keys, filters).unwrap();
        let rows = walk(&snapshot);
        let want: Vec<_> = expected.rows.iter().filter(|row| accept(&row.4)).collect();
        assert!(!want.is_empty(), "case {index} selects rows");
        assert_eq!(
            located(&snapshot, &rows),
            expected_located(&want),
            "case {index}"
        );
        snapshot.finish().unwrap();
    }
}

#[test]
fn rows_after_the_cursor_are_read_from_the_file_with_their_line_numbers() {
    let fixture = Fixture::new();
    let keys = default_keys();
    let mut late = audit_row(today(), 999, "term-gamma", "tool-late", "Allow");
    late["event_id"] = json!("00000000-0000-4000-8000-999999999999");
    let fragment = audit_row(today(), 998, "term-gamma", "tool-fragment", "Block");
    append_lines(
        fixture.path(),
        &[late.to_string(), "{tail malformed".to_owned()],
        true,
    );
    // A valid final row without its newline is a row, as the Logs search
    // reads it today.
    append_lines(fixture.path(), &[fragment.to_string()], false);
    let expected = expected(fixture.path(), &keys);
    let snapshot = open_with(fixture.path(), &keys, &Filters::default()).unwrap();
    let rows = walk(&snapshot);
    let all: Vec<_> = expected.rows.iter().collect();
    assert_eq!(located(&snapshot, &rows), expected_located(&all));
    assert_eq!(snapshot.malformed_lines(), expected.malformed);
    let newest = &rows[0];
    let bytes = snapshot.read_row(&newest.locator).unwrap();
    assert_eq!(&bytes[..], format!("{late}\n").as_bytes());
    snapshot.finish().unwrap();
}

#[test]
fn stored_projection_is_verified_against_the_reread_row() {
    let fixture = Fixture::new();
    let keys = default_keys();
    let snapshot = open_with(fixture.path(), &keys, &Filters::default()).unwrap();
    let rows = walk(&snapshot);
    for row in rows.iter().take(8) {
        let bytes = snapshot.read_row(&row.locator).unwrap();
        let LogsLine::Row(projection) = logs_line_projection(&bytes, &keys) else {
            panic!("indexed row re-reads as a row");
        };
        assert!(snapshot.verify(&row.locator, &projection.view()).unwrap());
        let mut changed = (*projection).clone();
        changed.message.push_str(" changed");
        assert!(!snapshot.verify(&row.locator, &changed.view()).unwrap());
        let mut changed = (*projection).clone();
        changed.allowed = !changed.allowed;
        assert!(!snapshot.verify(&row.locator, &changed.view()).unwrap());
    }
    snapshot.finish().unwrap();

    // A forged stored value is caught by the re-read row. The writing
    // connection stays open: closing the last connection removes the WAL
    // and SHM files the reader requires (as the worker never does).
    let db = database(fixture.path());
    db.execute("UPDATE logs_rows SET allowed=1-allowed", [])
        .unwrap();
    let snapshot = open_with(fixture.path(), &keys, &Filters::default()).unwrap();
    let row = walk(&snapshot)[0];
    let bytes = snapshot.read_row(&row.locator).unwrap();
    let LogsLine::Row(projection) = logs_line_projection(&bytes, &keys) else {
        panic!("row");
    };
    assert!(!snapshot.verify(&row.locator, &projection.view()).unwrap());
    drop(snapshot);
    drop(db);
}

#[test]
fn event_lookups_follow_the_logs_link_and_memory_rules() {
    let fixture = Fixture::new();
    let keys = default_keys();
    let repeated = "00000000-0000-4000-8000-000000000000";
    let expected = expected(fixture.path(), &keys);
    let copies: Vec<_> = expected
        .rows
        .iter()
        .filter(|row| row.4.event_id.as_deref() == Some(repeated))
        .collect();
    assert_eq!(copies.len(), 2);
    let first = copies
        .iter()
        .map(|row| (row.0.clone(), row.1))
        .min()
        .unwrap();
    let last = copies
        .iter()
        .map(|row| (row.0.clone(), row.1))
        .max()
        .unwrap();
    let snapshot = open_with(fixture.path(), &keys, &Filters::default()).unwrap();
    assert!(snapshot.has_matching_event(repeated).unwrap());
    assert_eq!(
        resolve(&snapshot, snapshot.last_matching_event(repeated).unwrap()),
        Some(last.clone())
    );
    assert_eq!(
        resolve(&snapshot, snapshot.first_event(repeated).unwrap()),
        Some(first.clone())
    );
    assert!(!snapshot.has_matching_event("not-an-indexed-id").unwrap());
    snapshot.finish().unwrap();

    // Matching uses the caller's filters; the first-row link does not.
    let tool_repeat_session = copies
        .iter()
        .find(|row| row.4.message.starts_with("tool-repeat"))
        .map(|row| row.4.terminal_key.clone())
        .unwrap();
    let other = if tool_repeat_session.contains("alpha") {
        "term-beta"
    } else {
        "term-alpha"
    };
    let filters = Filters {
        terminal: Some(other.into()),
        ..Filters::default()
    };
    let snapshot = open_with(fixture.path(), &keys, &filters).unwrap();
    let matching: Vec<_> = copies
        .iter()
        .filter(|row| row.4.terminal_key.contains(other) || row.4.terminal_label.contains(other))
        .map(|row| (row.0.clone(), row.1))
        .collect();
    assert_eq!(
        snapshot.has_matching_event(repeated).unwrap(),
        !matching.is_empty()
    );
    assert_eq!(
        resolve(&snapshot, snapshot.last_matching_event(repeated).unwrap()),
        matching.iter().max().cloned()
    );
    assert_eq!(
        resolve(&snapshot, snapshot.first_event(repeated).unwrap()),
        Some(first)
    );
}

fn resolve(snapshot: &LogsIndexSnapshot, found: Option<(usize, u64)>) -> Option<(String, u64)> {
    found.map(|(file, line)| (snapshot.file_name(file).to_owned(), line))
}

#[test]
fn reasons_the_index_cannot_answer_a_logs_request() {
    let keys = default_keys();
    // Free: nothing is opened.
    let fixture = Fixture::new();
    let request = LogsIndexRequest {
        log_dir: fixture.path(),
        retention_days: RETENTION,
        redact_keys: &keys,
        from: None,
        to: None,
        level: None,
        module: None,
        provider: None,
        terminal: None,
    };
    assert_eq!(
        LogsIndexSnapshot::open(false, &request).err(),
        Some(AuditIndexFallback::Disabled)
    );

    // Missing database files.
    let fixture = Fixture::new();
    std::fs::remove_file(fixture.path().join(DATABASE_NAME)).unwrap();
    assert_fallback(
        fixture.path(),
        &keys,
        AuditIndexFallback::Missing,
        "missing",
    );

    // Another schema (the writing connection stays open, as above).
    let fixture = Fixture::new();
    let db = database(fixture.path());
    db.execute("UPDATE meta SET schema_version=3", []).unwrap();
    assert_fallback(
        fixture.path(),
        &keys,
        AuditIndexFallback::Rebuilding,
        "schema",
    );
    drop(db);

    // Built under other redaction keys than the search uses.
    let fixture = Fixture::new();
    let mut configured = keys.clone();
    configured.push("private_marker".into());
    assert_fallback(
        fixture.path(),
        &configured,
        AuditIndexFallback::Redaction,
        "keys",
    );
    // Order, case and duplicates do not change the key set.
    let mut same = vec!["AUTHORIZATION".to_owned(), "Api-Key".to_owned()];
    same.extend(keys.iter().rev().cloned());
    assert!(open_with(fixture.path(), &same, &Filters::default()).is_ok());

    // A row too large for the index.
    let fixture = Fixture::new();
    let mut large = audit_row(today(), 500, "term-alpha", "tool-large", "Allow");
    large["tool_args_redacted"] = json!({"padding": "x".repeat(9 * 1024 * 1024)});
    append_lines(fixture.path(), &[large.to_string()], true);
    let worker = AuditIndexWorker::start(fixture.path(), RETENTION, true)
        .unwrap()
        .unwrap();
    worker.flush().unwrap();
    worker.shutdown().unwrap();
    assert_fallback(
        fixture.path(),
        &keys,
        AuditIndexFallback::Uncovered,
        "oversize",
    );

    // A line that is not UTF-8 text stops the Logs file read.
    let fixture = Fixture::new();
    let path = fixture.path().join(daily_name(today()));
    let mut file = open_protected_file_for_append(&path).unwrap().into_file();
    file.write_all(b"{\"timestamp\":\"x\xff\"}\n").unwrap();
    file.sync_data().unwrap();
    drop(file);
    index(fixture.path());
    assert_fallback(
        fixture.path(),
        &keys,
        AuditIndexFallback::Uncovered,
        "utf-8",
    );

    // The Logs search also reads an expired day the cleanup has not removed
    // yet, and any other audit-*.jsonl name.
    let fixture = Fixture::new();
    let old = today() - ChronoDuration::days(i64::from(RETENTION) + 3);
    write_protected_file_sync(
        &fixture.path().join(daily_name(old)),
        format!("{}\n", audit_row(old, 1, "term-alpha", "tool-old", "Allow")).as_bytes(),
    )
    .unwrap();
    assert_fallback(
        fixture.path(),
        &keys,
        AuditIndexFallback::Uncovered,
        "expired",
    );
    let fixture = Fixture::new();
    write_protected_file_sync(
        &fixture.path().join("audit-notes.jsonl"),
        format!(
            "{}\n",
            audit_row(today(), 1, "term-alpha", "tool-odd", "Allow")
        )
        .as_bytes(),
    )
    .unwrap();
    assert_fallback(fixture.path(), &keys, AuditIndexFallback::Uncovered, "name");

    // More than the bounded tail since the last pass.
    let fixture = Fixture::new();
    let large: Vec<String> = (0..80)
        .map(|i| {
            let mut row = audit_row(today(), 600 + i, "term-alpha", "tool-lag", "Allow");
            row["tool_args_redacted"] = json!({"padding": "x".repeat(64 * 1024)});
            row.to_string()
        })
        .collect();
    append_lines(fixture.path(), &large, true);
    assert_fallback(fixture.path(), &keys, AuditIndexFallback::Behind, "lag");

    // An indexed file replaced by different bytes.
    let fixture = Fixture::new();
    let path = fixture.path().join(daily_name(today()));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.reverse();
    write_protected_file_sync(&path, &bytes).unwrap();
    assert_fallback(
        fixture.path(),
        &keys,
        AuditIndexFallback::Behind,
        "replaced",
    );
}

#[test]
fn configured_logs_keys_rebuild_the_projection() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let day = today();
    let text = day_lines(day, 0).join("\n") + "\n";
    write_protected_file_sync(&dir.path().join(daily_name(day)), text.as_bytes()).unwrap();
    let mut configured = default_keys();
    configured.push("session".into());
    let worker = AuditIndexWorker::start(dir.path(), RETENTION, true)
        .unwrap()
        .unwrap();
    worker.flush().unwrap();
    assert!(open_with(dir.path(), &default_keys(), &Filters::default()).is_ok());
    worker.set_logs_redact_keys(&configured);
    worker.flush().unwrap();
    worker.shutdown().unwrap();
    assert_fallback(
        dir.path(),
        &default_keys(),
        AuditIndexFallback::Redaction,
        "defaults",
    );
    let snapshot = open_with(dir.path(), &configured, &Filters::default()).unwrap();
    let rows = walk(&snapshot);
    let expected = expected(dir.path(), &configured);
    let all: Vec<_> = expected.rows.iter().collect();
    assert_eq!(located(&snapshot, &rows), expected_located(&all));
    // A configured key that names `session_id` changes the projection: the
    // terminal key is built from the redacted session text.
    let sessions: Vec<_> = expected
        .rows
        .iter()
        .filter(|row| row.4.event_id.is_some())
        .collect();
    assert!(!sessions.is_empty());
    assert!(
        sessions
            .iter()
            .all(|row| row.4.terminal_key.contains("redacted")),
        "{:?}",
        sessions
            .iter()
            .map(|row| &row.4.terminal_key)
            .collect::<Vec<_>>()
    );
}

#[test]
fn incremental_and_rebuilt_logs_rows_are_equal() {
    let fixture = Fixture::new();
    let mut late = audit_row(today(), 777, "term-delta", "tool-incremental", "Allow");
    late["event_id"] = json!("00000000-0000-4000-8000-777777777777");
    append_lines(fixture.path(), &[late.to_string(), String::new()], true);
    index(fixture.path());
    let incremental = resolved_rows(fixture.path());
    std::fs::remove_file(fixture.path().join(DATABASE_NAME)).unwrap();
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(fixture.path().join(format!("{DATABASE_NAME}{suffix}")));
    }
    index(fixture.path());
    assert_eq!(resolved_rows(fixture.path()), incremental);
}

/// Every stored Logs column with dictionary values resolved, and collapse
/// digests replaced by their equality class (the digest key is per index).
fn resolved_rows(dir: &Path) -> ResolvedRows {
    let db = database(dir);
    let mut statement = db
        .prepare(
            "SELECT r.rank,r.file_no,r.line_number,r.byte_offset,r.byte_len,r.ts_us,l.value,m.value,p.value,t.value,r.collapse,r.allowed,r.event_id \
             FROM logs_rows r JOIN logs_values l ON l.id=r.level_id JOIN logs_values m ON m.id=r.module_id \
             JOIN logs_values p ON p.id=r.provider_id JOIN logs_values t ON t.id=r.terminal_id \
             ORDER BY r.rank,r.file_no,r.line_number",
        )
        .unwrap();
    let mut classes: BTreeMap<i64, usize> = BTreeMap::new();
    let rows: Vec<Vec<String>> = statement
        .query_map([], |r| {
            Ok((
                (0..10)
                    .map(|i| {
                        r.get::<_, Option<rusqlite::types::Value>>(i)
                            .map(|v| format!("{v:?}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                r.get::<_, i64>(10)?,
                r.get::<_, i64>(11)?,
                r.get::<_, Option<String>>(12)?,
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .map(|(mut columns, collapse, allowed, event_id)| {
            let next = classes.len();
            let class = *classes.entry(collapse).or_insert(next);
            columns.push(class.to_string());
            columns.push(allowed.to_string());
            columns.push(event_id.unwrap_or_default());
            columns
        })
        .collect();
    let mut statement = db
        .prepare("SELECT file,logs_lines,logs_malformed,logs_uncovered FROM cursor ORDER BY file")
        .unwrap();
    let cursors = statement
        .query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?))))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    (rows, cursors)
}
