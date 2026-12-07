//! P3 index contract (red first): compressing an indexed day re-indexes
//! nothing; a compressed day whose stream differs resets; a rebuild over
//! plain and compressed days equals the incremental index; the Audit page,
//! its fallback scan and the Logs snapshot read compressed days exactly as
//! plain ones; retention removes compressed days and then their rows; an
//! undecodable compressed day makes readers fall back without stopping the
//! index. Synthetic owned files only: no network, service or live data.
use chrono::{Duration, Local, NaiveDate};
use mw_core::audit::{
    AuditLogger, DailyObservationBudget, InMemoryAuditStore, hydrate_audit_store,
    load_audit_history, load_audit_history_observed,
};
use mw_core::audit_day_file::{compress_days, compressed_name, write_block_gzip};
use mw_core::audit_index::{
    AuditIndexFallback, AuditIndexFilter, AuditIndexRequest, AuditIndexWorker, AuditKeyset,
    DATABASE_NAME, LOGS_DEFAULT_REDACT_KEYS, LogsIndexRequest, LogsIndexSnapshot, LogsLine,
    logs_line_projection, read_audit_page,
};
use mw_core::config::{AuditConfig, ModelWardenConfig};
use mw_core::sensitive_file::{remove_protected_file, write_protected_file_sync};
use mw_core::types::AuditEvent;
use rusqlite::{Connection, OpenFlags};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use uuid::Uuid;

const RETENTION: u32 = 7;
const DAYS: i64 = 7;
/// Rows per day; with their padding each day spans two gzip members.
const ROWS: usize = 40;

fn today() -> NaiveDate {
    Local::now().date_naive()
}

fn day_name(back: i64) -> String {
    format!("audit-{}.jsonl", today() - Duration::days(back))
}

fn synthetic(back: i64, j: usize) -> AuditEvent {
    let day = today() - Duration::days(back);
    let blocked = j.is_multiple_of(7);
    AuditEvent {
        event_id: Uuid::from_u128(0x6000_0000 + back as u128 * 1_000 + j as u128),
        timestamp: format!("{day}T12:{:02}:{:02}.{:03}Z", (j / 60) % 60, j % 60, j),
        session_id: ["s-alpha", "s-beta", "s-gamma"][j % 3].into(),
        provider: "provider-a".into(),
        upstream_provider_name: if j.is_multiple_of(2) {
            "provider-a"
        } else {
            "provider-b"
        }
        .into(),
        model: "model-a".into(),
        route_model: "route-a".into(),
        tool_name: format!("synthetic-tool-{j}"),
        final_action: if blocked { "Block" } else { "Allow" }.into(),
        heuristic_result: if blocked { "flag:synthetic" } else { "allow" }.into(),
        risk_level: "low".into(),
        decision_source: "pipeline".into(),
        tool_args_redacted: json!({
            "command": format!("echo needle-{back}-{j}"),
            "padding": "z".repeat(40_000),
        }),
        ..Default::default()
    }
}

fn row_bytes(event: &AuditEvent) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(event).unwrap();
    bytes.push(b'\n');
    bytes
}

/// Build the index the way the runtime does (worker scan), then stop it.
fn index(dir: &Path) {
    let worker = AuditIndexWorker::start(dir, RETENTION, true)
        .unwrap()
        .unwrap();
    worker.flush().unwrap();
    worker.shutdown().unwrap();
}

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        for back in 0..DAYS {
            let mut bytes = Vec::new();
            for j in 0..ROWS {
                bytes.extend(row_bytes(&synthetic(back, j)));
            }
            write_protected_file_sync(&dir.path().join(day_name(back)), &bytes).unwrap();
        }
        index(dir.path());
        Self { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }
}

fn open(dir: &Path) -> Connection {
    Connection::open_with_flags(dir.join(DATABASE_NAME), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
}

fn rows(dir: &Path, sql: &str) -> Vec<Vec<String>> {
    let db = open(dir);
    let mut statement = db.prepare(sql).unwrap();
    let columns = statement.column_count();
    statement
        .query_map([], |row| {
            (0..columns)
                .map(|i| {
                    row.get::<_, rusqlite::types::Value>(i)
                        .map(|value| format!("{value:?}"))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// `file -> (identity, encoding, stored tail)` of every cursor.
fn sources(dir: &Path) -> BTreeMap<String, (String, String, String)> {
    let db = open(dir);
    let mut statement = db
        .prepare("SELECT file,source_identity,source_encoding,stored_tail_sha256 FROM cursor")
        .unwrap();
    statement
        .query_map([], |row| {
            Ok((row.get(0)?, (row.get(1)?, row.get(2)?, row.get(3)?)))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

const EVENTS: &str = "SELECT rowid,event_id,ts_ms,day,file,byte_offset,byte_len,session_id,terminal_key,client,route,provider,model,tool_name,action_bucket,final_action_short,decision_source,risk_level,source_bucket,event_date FROM events ORDER BY event_id";
const LOGS: &str = "SELECT rank,file_no,line_number,byte_offset,byte_len,ts_us,level_id,module_id,provider_id,terminal_id,collapse,allowed,event_id FROM logs_rows ORDER BY file_no,line_number";
const CURSORS: &str = "SELECT file,byte_offset,source_len,tail_sha256,logs_lines,unindexed_rows,logs_malformed,logs_uncovered FROM cursor ORDER BY file";

#[test]
fn compressing_indexed_days_reindexes_nothing() {
    let fixture = Fixture::new();
    let dir = fixture.path();
    let (events, logs, cursors, before) = (
        rows(dir, EVENTS),
        rows(dir, LOGS),
        rows(dir, CURSORS),
        sources(dir),
    );
    assert_eq!(events.len(), ROWS * DAYS as usize);
    let pass = compress_days(dir, today(), 3);
    assert_eq!(pass.compressed.len(), 4, "{pass:?}");
    index(dir);
    assert_eq!(
        rows(dir, EVENTS),
        events,
        "same rows and row ids: no re-index"
    );
    assert_eq!(rows(dir, LOGS), logs, "same Logs rows");
    assert_eq!(
        rows(dir, CURSORS),
        cursors,
        "offsets, lengths, tails and coverage unchanged; no unindexed rows"
    );
    for (file, (identity, encoding, stored_tail)) in sources(dir) {
        let (old_identity, old_encoding, old_tail) = &before[&file];
        if pass.compressed.contains(&file) {
            assert_eq!(old_encoding, "plain");
            assert_eq!(encoding, "gzip", "{file}");
            assert_ne!(&identity, old_identity, "{file}: the compressed object");
            assert_eq!(stored_tail.len(), 64, "{file}");
        } else {
            assert_eq!(
                (&identity, &encoding, &stored_tail),
                (old_identity, old_encoding, old_tail)
            );
        }
    }
}

#[test]
fn a_compressed_day_whose_stream_differs_resets_and_is_reindexed() {
    let name = day_name(4);
    for case in ["same length", "longer"] {
        let fixture = Fixture::new();
        let dir = fixture.path();
        let plain = dir.join(&name);
        let original = fs::read(&plain).unwrap();
        let mut changed = original.clone();
        let mut expected_rows = ROWS;
        if case == "same length" {
            let marker = b"synthetic-tool-";
            let at = original
                .windows(marker.len())
                .rposition(|window| window == marker)
                .unwrap();
            changed[at + 13] = b'z'; // "synthetic-tooz-", same length.
        } else {
            changed.extend(row_bytes(&synthetic(4, ROWS)));
            expected_rows += 1;
        }
        let mut stored = Vec::new();
        write_block_gzip(&mut &changed[..], &mut stored).unwrap();
        write_protected_file_sync(&dir.join(compressed_name(&name)), &stored).unwrap();
        remove_protected_file(&plain).unwrap();
        let rowids = |dir: &Path| -> Vec<i64> {
            let db = open(dir);
            let mut statement = db
                .prepare("SELECT rowid FROM events WHERE file=?1 ORDER BY rowid")
                .unwrap();
            statement
                .query_map([&name], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let before: HashSet<i64> = rowids(dir).into_iter().collect();
        index(dir);
        let after = rowids(dir);
        assert_eq!(after.len(), expected_rows, "{case}");
        assert!(
            after.iter().all(|id| !before.contains(id)),
            "{case}: the day was indexed again"
        );
        let last_tool: String = open(dir)
            .query_row(
                "SELECT tool_name FROM events WHERE file=?1 ORDER BY byte_offset DESC LIMIT 1",
                [&name],
                |row| row.get(0),
            )
            .unwrap();
        if case == "same length" {
            assert!(last_tool.starts_with("synthetic-tooz-"), "{last_tool}");
        } else {
            assert_eq!(last_tool, format!("synthetic-tool-{ROWS}"));
        }
        let (encoding, unindexed, uncovered): (String, i64, i64) = open(dir)
            .query_row(
                "SELECT source_encoding,unindexed_rows,logs_uncovered FROM cursor WHERE file=?1",
                [&name],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!((encoding.as_str(), unindexed, uncovered), ("gzip", 0, 0));
    }
}

/// Every stored fact except the per-index collapse key and row ids, with
/// collapse groups compared as groups.
fn index_facts(dir: &Path) -> Vec<Vec<Vec<String>>> {
    vec![
        rows(
            dir,
            "SELECT event_id,ts_ms,day,file,byte_offset,byte_len,session_id,terminal_key,client,route,provider,model,tool_name,action_bucket,final_action_short,decision_source,risk_level,source_bucket,event_date FROM events ORDER BY event_id",
        ),
        rows(
            dir,
            "SELECT r.rank,r.file_no,r.line_number,r.byte_offset,r.byte_len,r.ts_us,l.value,m.value,p.value,t.value,r.allowed,r.event_id FROM logs_rows r JOIN logs_values l ON l.id=r.level_id JOIN logs_values m ON m.id=r.module_id JOIN logs_values p ON p.id=r.provider_id JOIN logs_values t ON t.id=r.terminal_id ORDER BY r.file_no,r.line_number",
        ),
        rows(
            dir,
            "SELECT group_concat(file_no || ':' || line_number) FROM (SELECT * FROM logs_rows ORDER BY file_no,line_number) GROUP BY collapse ORDER BY 1",
        ),
        rows(
            dir,
            "SELECT file,byte_offset,source_identity,source_len,source_mtime,tail_sha256,unindexed_rows,logs_lines,logs_malformed,logs_uncovered,source_encoding,stored_tail_sha256 FROM cursor ORDER BY file",
        ),
    ]
}

#[test]
fn a_rebuild_over_plain_and_compressed_days_equals_the_incremental_index() {
    let fixture = Fixture::new();
    let dir = fixture.path();
    assert_eq!(compress_days(dir, today(), 3).compressed.len(), 4);
    index(dir);
    let incremental = index_facts(dir);
    mw_core::audit_index::rebuild(dir, RETENTION).unwrap();
    assert_eq!(index_facts(dir), incremental);
}

fn budget() -> DailyObservationBudget {
    DailyObservationBudget::new(1 << 20, 256 << 20)
}

type PageRow = (AuditKeyset, Uuid, String, u64, u64, String);

/// Follow keyset pages ("Load more") to the end through the index.
fn traverse(dir: &Path) -> Vec<PageRow> {
    let filter = AuditIndexFilter::default();
    let skip = HashSet::new();
    let mut out = Vec::new();
    let mut before: Option<AuditKeyset> = None;
    loop {
        let request = AuditIndexRequest {
            log_dir: dir,
            retention_days: RETENTION,
            before: before.as_ref(),
            floor: None,
            limit: 25,
            filter: &filter,
            redact_keys: &[],
            skip_ids: &skip,
        };
        let page = read_audit_page(true, &request, &mut budget(), &|_: &AuditEvent| true)
            .expect("the index answers");
        let more = page.rows.len() > 25;
        for row in page.rows.into_iter().take(25) {
            before = Some(row.key.clone());
            out.push((
                row.key,
                row.event.event_id,
                row.daily.file_name,
                row.daily.byte_offset,
                row.daily.byte_len,
                format!("{:?}", row.daily.facts),
            ));
        }
        if !more {
            return out;
        }
    }
}

#[test]
fn audit_pages_and_load_more_read_compressed_days_like_plain_ones() {
    let fixture = Fixture::new();
    let dir = fixture.path();
    let reference = traverse(dir);
    assert_eq!(reference.len(), ROWS * DAYS as usize);
    assert_eq!(compress_days(dir, today(), 2).compressed.len(), 5);
    index(dir);
    assert_eq!(traverse(dir), reference);
}

type HistoryRow = (Uuid, Option<(String, u64, u64, String)>);

async fn history(dir: &Path) -> (Vec<HistoryRow>, bool, usize, usize) {
    let mut budget = budget();
    let loaded = load_audit_history_observed(dir, RETENTION, None, &[], 10_000, &[], &mut budget)
        .await
        .unwrap();
    let rows = loaded
        .events
        .into_iter()
        .map(|row| {
            (
                row.event.event_id,
                row.daily.map(|daily| {
                    (
                        daily.file_name,
                        daily.byte_offset,
                        daily.byte_len,
                        format!("{:?}", daily.facts),
                    )
                }),
            )
        })
        .collect();
    (
        rows,
        loaded.exhausted,
        loaded.read_failures,
        loaded.malformed_records,
    )
}

#[tokio::test]
async fn the_audit_fallback_scan_and_hydration_read_compressed_days() {
    let fixture = Fixture::new();
    let dir = fixture.path();
    let reference = history(dir).await;
    let day = today() - Duration::days(4);
    let one_day: Vec<Uuid> = load_audit_history(dir, RETENTION, Some(day), &[], 1_000, &[])
        .await
        .unwrap()
        .events
        .iter()
        .map(|event| event.event_id)
        .collect();
    let hydrated = hydrate_audit_store(&InMemoryAuditStore::new(10_000), dir, RETENTION, 10_000)
        .await
        .unwrap();
    assert_eq!(compress_days(dir, today(), 2).compressed.len(), 5);
    let after = history(dir).await;
    assert_eq!(after, reference);
    assert_eq!((after.1, after.2, after.3), (true, 0, 0));
    let after_day: Vec<Uuid> = load_audit_history(dir, RETENTION, Some(day), &[], 1_000, &[])
        .await
        .unwrap()
        .events
        .iter()
        .map(|event| event.event_id)
        .collect();
    assert_eq!(after_day, one_day);
    assert_eq!(one_day.len(), ROWS);
    assert_eq!(
        hydrate_audit_store(&InMemoryAuditStore::new(10_000), dir, RETENTION, 10_000)
            .await
            .unwrap(),
        hydrated
    );
}

fn default_keys() -> Vec<String> {
    LOGS_DEFAULT_REDACT_KEYS
        .iter()
        .map(|key| (*key).to_owned())
        .collect()
}

type LogsSummary = (
    usize,
    usize,
    usize,
    BTreeMap<String, usize>,
    Vec<(String, u64)>,
);

/// Counts the Logs page shows (rows, allowed rows hidden by the attention
/// view, malformed lines, rows per terminal) and every row's position,
/// each row re-read and verified.
fn logs_summary(dir: &Path) -> LogsSummary {
    let keys = default_keys();
    let request = LogsIndexRequest {
        log_dir: dir,
        retention_days: RETENTION,
        redact_keys: &keys,
        from: None,
        to: None,
        level: None,
        module: None,
        provider: None,
        terminal: None,
    };
    let snapshot = LogsIndexSnapshot::open(true, &request).expect("the index answers");
    let mut seen = Vec::new();
    snapshot.walk(&mut |row| seen.push(*row)).unwrap();
    let mut terminals = BTreeMap::new();
    let mut positions = Vec::new();
    for row in &seen {
        let bytes = snapshot.read_row(&row.locator).unwrap();
        let LogsLine::Row(projection) = logs_line_projection(&bytes, &keys) else {
            panic!("an audit row")
        };
        assert!(snapshot.verify(&row.locator, &projection.view()).unwrap());
        let key = snapshot.terminal(row.terminal).unwrap().key.to_owned();
        *terminals.entry(key).or_insert(0) += 1;
        positions.push((
            snapshot.file_name(row.locator.file).to_owned(),
            row.locator.line_number,
        ));
    }
    let summary = (
        seen.len(),
        seen.iter().filter(|row| row.allowed).count(),
        snapshot.malformed_lines(),
        terminals,
        positions,
    );
    snapshot.finish().unwrap();
    summary
}

#[test]
fn logs_counts_hidden_rows_and_terminal_facets_read_compressed_days() {
    let fixture = Fixture::new();
    let dir = fixture.path();
    let reference = logs_summary(dir);
    assert_eq!(reference.0, ROWS * DAYS as usize);
    assert!(reference.1 > 0 && reference.1 < reference.0);
    assert_eq!(compress_days(dir, today(), 2).compressed.len(), 5);
    index(dir);
    assert_eq!(logs_summary(dir), reference);
}

#[test]
fn retention_removes_compressed_days_and_then_their_index_rows() {
    let fixture = Fixture::new();
    let dir = fixture.path();
    assert_eq!(compress_days(dir, today(), 2).compressed.len(), 5);
    index(dir);
    let config = AuditConfig {
        enabled: true,
        persist_enabled: true,
        log_dir: dir.to_string_lossy().into_owned(),
        retention_days: 3,
        compress_after_days: 0,
        ..ModelWardenConfig::default_valid().audit
    };
    let logger = AuditLogger::new(config, vec![]);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(logger.cleanup_for_date(&today().format("%Y-%m-%d").to_string()))
        .unwrap();
    drop(logger);
    for back in 4..DAYS {
        let name = day_name(back);
        assert!(!dir.join(&name).exists(), "{name}");
        assert!(!dir.join(compressed_name(&name)).exists(), "{name}");
    }
    index(dir);
    let kept: Vec<String> = (0..4).rev().map(day_name).collect();
    let files = |sql: &str| -> Vec<String> {
        rows(dir, sql)
            .into_iter()
            .map(|row| row[0].clone())
            .collect()
    };
    let expected: Vec<String> = kept.iter().map(|name| format!("Text({name:?})")).collect();
    assert_eq!(
        files("SELECT DISTINCT file FROM events ORDER BY file"),
        expected
    );
    assert_eq!(files("SELECT file FROM cursor ORDER BY file"), expected);
    assert_eq!(
        rows(dir, "SELECT COUNT(*) FROM logs_rows")[0][0],
        format!("Integer({})", ROWS * 4)
    );
}

#[test]
fn an_undecodable_compressed_day_makes_readers_fall_back_without_stopping_the_index() {
    let fixture = Fixture::new();
    let dir = fixture.path();
    assert_eq!(compress_days(dir, today(), 3).compressed.len(), 4);
    let name = day_name(5);
    let compressed = dir.join(compressed_name(&name));
    let mut stored = fs::read(&compressed).unwrap();
    let crc = stored.len() - 6; // Inside the last member's CRC32.
    stored[crc] ^= 0xff;
    write_protected_file_sync(&compressed, &stored).unwrap();
    index(dir);
    let (unindexed, uncovered, events): (i64, i64, i64) = open(dir)
        .query_row(
            "SELECT unindexed_rows,logs_uncovered,(SELECT COUNT(*) FROM events WHERE file=?1) FROM cursor WHERE file=?1",
            [&name],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!((unindexed, uncovered, events), (1, 1, 0));
    assert_eq!(
        rows(dir, "SELECT COUNT(*) FROM events")[0][0],
        format!("Integer({})", ROWS * (DAYS as usize - 1))
    );
    let filter = AuditIndexFilter::default();
    let skip = HashSet::new();
    let request = AuditIndexRequest {
        log_dir: dir,
        retention_days: RETENTION,
        before: None,
        floor: None,
        limit: 25,
        filter: &filter,
        redact_keys: &[],
        skip_ids: &skip,
    };
    assert_eq!(
        read_audit_page(true, &request, &mut budget(), &|_: &AuditEvent| true).err(),
        Some(AuditIndexFallback::Uncovered)
    );
    let keys = default_keys();
    let logs = LogsIndexRequest {
        log_dir: dir,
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
        LogsIndexSnapshot::open(true, &logs).err(),
        Some(AuditIndexFallback::Uncovered)
    );
}
