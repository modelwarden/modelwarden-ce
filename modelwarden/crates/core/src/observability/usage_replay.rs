//! The usage-history replay pass (B5p): restore the Models and Costs views from
//! the journal's retained day files.
//!
//! The pass is accounting only: it restores what the journal recorded and
//! never reconstructs what it did not. Startup captures its file boundary
//! before opening the live journal writer, then runs this bounded pass.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::NaiveDate;
use tokio::sync::RwLock;

use crate::observability::audit_jsonl_ingest::{FileSnapshot, ReplaySnapshot, scan_usage_day_file};
use crate::observability::request_traffic::RoutedRequest;
use crate::observability::store::{
    ObservabilityStore, RecordPrice, ReplayedLlmError, TokenUsage, UsageHistoryCoverage,
    UsageHistoryGap, UsagePurpose, UsageReplayBatch,
};
use crate::observability::usage_journal::{
    GapReason, JournalLine, JournalPurpose, PriceState, UnpricedReason, parse_line,
    usage_journal_day,
};

/// The whole pass is bounded by one deadline.
const PASS_DEADLINE: Duration = Duration::from_secs(30);

/// Lines one pass may read across all days.
const MAX_PASS_LINES: u64 = 1_000_000;

/// Lines one `apply_usage_replay_batch` call may carry.
const CHUNK_LINES: usize = 4_096;

/// Gap entries the coverage keeps.
const MAX_GAP_ENTRIES: usize = 64;

/// The window the day files may cover, in minutes, for the row counts.
#[cfg(test)]
const ROW_COUNT_WINDOW_MINUTES: u64 = 43_200;

/// A record older than the first retained `start` (informational).
const REASON_RETENTION_BOUNDARY: &str = "retention_boundary";
/// A file the scan refused to open.
const REASON_FILE_REFUSED: &str = "file_refused";
/// Usage rows the store had no room for.
const REASON_USAGE_CAP: &str = "usage_cap";
/// Routed records the full 24 h ledger skipped.
const REASON_LEDGER_FULL: &str = "ledger_full";
/// Routed or error records the Models key cap did not count.
const REASON_MODEL_ROW_CAP: &str = "model_row_cap";
/// Counts whose minute fell off the old end of a full bucket list.
const REASON_BUCKET_CAP: &str = "bucket_cap";
/// A batch the store refused, so the pass ended.
const REASON_REPLAY_REFUSED: &str = "replay_refused";
/// A stored price that failed the frozen check.
const REASON_INVALID_PRICE: &str = "invalid_price";
/// More gaps than the coverage keeps.
const REASON_MORE_GAPS: &str = "more_gaps";
/// The pass ran out of its line budget.
const REASON_EVENT_BUDGET: &str = "event_budget";
/// The pass ran out of time.
const REASON_DEADLINE: &str = "deadline";
/// An inferred unclean stop.
const REASON_UNCLEAN_STOP: &str = "unclean_stop";

// The deadline the tests shorten; `u64::MAX` is the real deadline. It is
// thread-local so a test that shortens it cannot shorten another's pass.
#[cfg(test)]
thread_local! {
    static TEST_DEADLINE_MILLIS: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) };
}

// The line budget the tests shorten; `u64::MAX` is the real budget. It is
// thread-local so a test that shortens it cannot shorten another's pass.
#[cfg(test)]
thread_local! {
    static TEST_MAX_PASS_LINES: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) };
}

/// The lines one pass may read across all days.
fn pass_line_budget() -> u64 {
    #[cfg(test)]
    {
        let lines = TEST_MAX_PASS_LINES.with(std::cell::Cell::get);
        if lines != u64::MAX {
            return lines;
        }
    }
    MAX_PASS_LINES
}

fn pass_deadline() -> Duration {
    #[cfg(test)]
    {
        let millis = TEST_DEADLINE_MILLIS.with(std::cell::Cell::get);
        if millis != u64::MAX {
            return Duration::from_millis(millis);
        }
    }
    PASS_DEADLINE
}

/// One replayable row of the journal.
enum DayEvent {
    Usage(TokenUsage),
    Routed(RoutedRequest),
    Error(ReplayedLlmError),
}

/// One retained journal line, in the order the file holds it. The gap markers
/// are kept apart: they are not run boundaries.
enum SeqKind {
    Start { at: i64 },
    Stop { clean: bool },
    Record,
}

/// The gap markers of the scan, in file order.
struct GapMarker {
    at: i64,
    reason: &'static str,
    dropped: u64,
}

/// The word a `gap` record carries.
fn gap_reason_word(reason: GapReason) -> &'static str {
    match reason {
        GapReason::Overflow => "overflow",
        GapReason::WriteFailed => "write_failed",
        GapReason::FileReplaced => "file_replaced",
        GapReason::Oversize => "oversize",
        GapReason::DayCap => "day_cap",
        GapReason::UncleanStop => "unclean_stop",
    }
}

/// The day files the snapshot holds, newest day first.
fn collect_days(
    dir: &Path,
    snapshot: &ReplaySnapshot,
    oldest_day: NaiveDate,
) -> Vec<(NaiveDate, PathBuf, FileSnapshot)> {
    let mut days = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return days;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(day) = usage_journal_day(&name) else {
            continue;
        };
        if day < oldest_day {
            continue;
        }
        // Only a file the snapshot saw is this pass's history.
        let Some(file) = snapshot.get(&name).copied() else {
            continue;
        };
        days.push((day, entry.path(), file));
    }
    days.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    days
}

/// Restore the usage history the journal holds.
///
/// `snapshot` is taken by the caller before the journal opens; `snapshot_at_ms`
/// is when it was taken. The pass restores rows, request and error buckets and
/// the coverage, and never writes to the journal.
pub async fn replay_usage_journal(
    store: Arc<RwLock<ObservabilityStore>>,
    dir: PathBuf,
    snapshot: ReplaySnapshot,
    snapshot_at_ms: i64,
    oldest_day: NaiveDate,
) {
    // One pass per store: a second call applies nothing.
    let Some(generation) = store.write().await.begin_usage_replay() else {
        return;
    };
    let deadline = Instant::now() + pass_deadline();
    let retention_start_ms = oldest_day
        .and_hms_opt(0, 0, 0)
        .map(|day| day.and_utc().timestamp_millis())
        .unwrap_or(snapshot_at_ms);
    let window = retention_start_ms..=snapshot_at_ms.saturating_add(300_000);

    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut sequences: Vec<Vec<SeqKind>> = Vec::new();
    let mut gap_markers: Vec<GapMarker> = Vec::new();
    let mut earliest_start_at: Option<i64> = None;
    let mut oldest_applied_record_at: Option<i64> = None;
    let mut usage_cap_total: usize = 0;
    let mut ledger_full_total: usize = 0;
    let mut model_row_cap_total: usize = 0;
    let mut bucket_cap_total: usize = 0;
    let mut total_lines: u64 = 0;

    for (_day, path, file_snapshot) in collect_days(&dir, &snapshot, oldest_day) {
        if Instant::now() >= deadline {
            *counts.entry(REASON_DEADLINE).or_default() += 1;
            break;
        }
        let scanned = tokio::task::spawn_blocking({
            let path = path.clone();
            move || scan_usage_day_file(&path, deadline, file_snapshot)
        })
        .await;
        let (scan, lines) = match scanned {
            Ok(Ok(scanned)) => scanned,
            _ => {
                *counts.entry(REASON_FILE_REFUSED).or_default() += 1;
                continue;
            }
        };
        for reason in scan.reasons() {
            *counts.entry(reason).or_default() += 1;
        }
        if total_lines.saturating_add(lines.len() as u64) > pass_line_budget() {
            *counts.entry(REASON_EVENT_BUDGET).or_default() += 1;
            break;
        }
        total_lines += lines.len() as u64;

        let mut events: Vec<DayEvent> = Vec::new();
        let mut sequence: Vec<SeqKind> = Vec::new();
        for line in lines {
            let read = match parse_line(&line, window.clone()) {
                Ok(read) => read,
                Err(reason) => {
                    *counts.entry(reason.as_str()).or_default() += 1;
                    continue;
                }
            };
            match read.line {
                JournalLine::Usage(record) => {
                    let record_price = match read.price {
                        Some(PriceState::Priced(price)) => RecordPrice::Frozen(price),
                        Some(PriceState::Unpriced(reason)) => {
                            if reason == UnpricedReason::InvalidPrice {
                                *counts.entry(REASON_INVALID_PRICE).or_default() += 1;
                            }
                            RecordPrice::Unpriced(reason)
                        }
                        None => RecordPrice::Unpriced(UnpricedReason::NotPricedAtRecord),
                    };
                    events.push(DayEvent::Usage(TokenUsage {
                        provider: record.provider,
                        model: record.route,
                        upstream_model: record.upstream_model,
                        purpose: match record.purpose {
                            JournalPurpose::Request => UsagePurpose::Request,
                            JournalPurpose::Judge => UsagePurpose::Judge,
                        },
                        prompt_tokens: record.prompt_tokens,
                        completion_tokens: record.completion_tokens,
                        total_tokens: record.total_tokens,
                        cache_creation_input_tokens: record.cache_creation_input_tokens,
                        cache_creation_1h_input_tokens: record.cache_creation_1h_input_tokens,
                        cache_read_input_tokens: record.cache_read_input_tokens,
                        reasoning_tokens: record.reasoning_tokens,
                        client_harness: record.client_harness,
                        cache_read_reported: record.cache_read_reported,
                        cache_write_reported: record.cache_write_reported,
                        cache_tokens_in_prompt: record.cache_tokens_in_prompt,
                        recorded_at: record.at / 1000,
                        input_output_complete: record.input_output_complete,
                        record_price,
                    }));
                    sequence.push(SeqKind::Record);
                }
                JournalLine::Routed(record) => {
                    events.push(DayEvent::Routed(RoutedRequest {
                        recorded_at: record.at / 1000,
                        route: record.route,
                        model: record.model,
                        provider: record.provider,
                        // The journal carries no session id.
                        session_id: None,
                    }));
                    sequence.push(SeqKind::Record);
                }
                JournalLine::LlmError(record) => {
                    events.push(DayEvent::Error(ReplayedLlmError {
                        binding: record.binding,
                        route: record.route,
                        model: record.model,
                        at: record.at / 1000,
                        class: record.class,
                    }));
                    sequence.push(SeqKind::Record);
                }
                JournalLine::Start(record) => {
                    let at = record.at / 1000;
                    earliest_start_at =
                        Some(earliest_start_at.map_or(at, |current: i64| current.min(at)));
                    sequence.push(SeqKind::Start { at });
                }
                JournalLine::Stop(record) => {
                    sequence.push(SeqKind::Stop {
                        clean: record.clean,
                    });
                }
                JournalLine::Gap(record) => {
                    gap_markers.push(GapMarker {
                        at: record.at / 1000,
                        reason: gap_reason_word(record.reason),
                        dropped: record.dropped,
                    });
                }
            }
        }

        // Newest first inside the day, so the store keeps the newest rows.
        events.reverse();
        let mut refused = false;
        for chunk in events.chunks(CHUNK_LINES) {
            let mut usage = Vec::new();
            let mut routed = Vec::new();
            let mut errors = Vec::new();
            for event in chunk {
                match event {
                    DayEvent::Usage(usage_row) => usage.push(usage_row.clone()),
                    DayEvent::Routed(routed_row) => routed.push(routed_row.clone()),
                    DayEvent::Error(error_row) => errors.push(error_row.clone()),
                }
            }
            let batch = UsageReplayBatch {
                usage,
                routed,
                errors,
            };
            let Some(applied) =
                store
                    .write()
                    .await
                    .apply_usage_replay_batch(generation, batch, now_seconds())
            else {
                // A refused batch ends the pass: a stale generation, or a row
                // the store would reprice with today's table.
                *counts.entry(REASON_REPLAY_REFUSED).or_default() += 1;
                refused = true;
                break;
            };
            usage_cap_total += applied.usage_dropped_cap;
            ledger_full_total += applied.ledger_full_skipped;
            model_row_cap_total += applied.model_row_cap_skipped;
            bucket_cap_total += applied.bucket_cap_dropped;
            if let Some(oldest) = applied.oldest_applied_usage_at {
                oldest_applied_record_at = Some(
                    oldest_applied_record_at.map_or(oldest, |current: i64| current.min(oldest)),
                );
            }
        }
        if refused {
            break;
        }
        // The routed and error rows always get their bucket.
        for event in &events {
            let recorded_at = match event {
                DayEvent::Usage(_) => None,
                DayEvent::Routed(routed_row) => Some(routed_row.recorded_at),
                DayEvent::Error(error_row) => Some(error_row.at),
            };
            if let Some(recorded_at) = recorded_at {
                oldest_applied_record_at = Some(
                    oldest_applied_record_at
                        .map_or(recorded_at, |current: i64| current.min(recorded_at)),
                );
            }
        }
        sequences.push(sequence);
    }

    // Chronological order: the oldest day first, file order within a day.
    let mut ordered: Vec<SeqKind> = Vec::new();
    for sequence in sequences.into_iter().rev() {
        ordered.extend(sequence);
    }

    let mut gaps: Vec<UsageHistoryGap> = Vec::new();
    let mut seen_record = false;
    let mut previous_was_clean_stop = false;
    for kind in &ordered {
        match kind {
            SeqKind::Start { at } => {
                // A start with a retained record before it, whose predecessor is
                // not a clean stop, means the previous run never stopped cleanly.
                if seen_record && !previous_was_clean_stop {
                    gaps.push(UsageHistoryGap {
                        reason: REASON_UNCLEAN_STOP,
                        at: Some(*at),
                        dropped_at_least: None,
                    });
                }
                seen_record = true;
                previous_was_clean_stop = false;
            }
            SeqKind::Stop { clean } => {
                seen_record = true;
                previous_was_clean_stop = *clean;
            }
            SeqKind::Record => {
                seen_record = true;
                previous_was_clean_stop = false;
            }
        }
    }
    for marker in &gap_markers {
        gaps.push(UsageHistoryGap {
            reason: marker.reason,
            at: Some(marker.at),
            dropped_at_least: Some(marker.dropped),
        });
    }

    // The collection start, and the two rules that may move it.
    let mut retention_boundary = false;
    let collection_since = match (earliest_start_at, oldest_applied_record_at) {
        (Some(start), Some(oldest)) if oldest < start => {
            retention_boundary = true;
            Some(oldest)
        }
        (Some(start), _) => Some(start),
        (None, Some(oldest)) => Some(oldest),
        (None, None) => None,
    };
    if usage_cap_total > 0 {
        *counts.entry(REASON_USAGE_CAP).or_default() += usage_cap_total as u64;
    }
    if ledger_full_total > 0 {
        *counts.entry(REASON_LEDGER_FULL).or_default() += ledger_full_total as u64;
    }
    if model_row_cap_total > 0 {
        *counts.entry(REASON_MODEL_ROW_CAP).or_default() += model_row_cap_total as u64;
    }
    if bucket_cap_total > 0 {
        *counts.entry(REASON_BUCKET_CAP).or_default() += bucket_cap_total as u64;
    }
    if retention_boundary {
        *counts.entry(REASON_RETENTION_BOUNDARY).or_default() += 1;
    }

    for (reason, count) in &counts {
        gaps.push(UsageHistoryGap {
            reason,
            at: None,
            dropped_at_least: Some(*count),
        });
    }
    if gaps.len() > MAX_GAP_ENTRIES {
        let remaining = gaps.len() - (MAX_GAP_ENTRIES - 1);
        gaps.truncate(MAX_GAP_ENTRIES - 1);
        gaps.push(UsageHistoryGap {
            reason: REASON_MORE_GAPS,
            at: None,
            dropped_at_least: Some(remaining as u64),
        });
    }

    // Only an informational retention boundary leaves the pass complete.
    let partial = gaps
        .iter()
        .any(|gap| gap.reason != REASON_RETENTION_BOUNDARY);

    let coverage = UsageHistoryCoverage {
        restoring: false,
        collection_since,
        oldest_record_at: oldest_applied_record_at,
        partial,
        gaps,
    };
    let _ = store
        .write()
        .await
        .set_usage_history_for(generation, coverage);
}

fn now_seconds() -> i64 {
    chrono::Utc::now().timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observability::audit_jsonl_ingest::capture_usage_snapshot;
    use crate::observability::pricing::PriceBasis;
    use crate::observability::pricing_catalog::{RecordPricing, empty_pricing_table};
    use crate::observability::store::ModelVolumeRow;
    use crate::observability::usage_attachment::UsageAttachment;
    use crate::observability::usage_journal::{AllowedNames, JournalPolicy, UsageJournal};
    use chrono::Utc;
    use std::sync::Arc;

    const DAY: &str = "2026-11-03";
    const OLDER_DAY: &str = "2026-11-01";

    fn oldest() -> NaiveDate {
        NaiveDate::parse_from_str(OLDER_DAY, "%Y-%m-%d").unwrap()
    }

    fn temp_dir() -> tempfile::TempDir {
        crate::sensitive_file::private_test_tempdir().unwrap()
    }

    fn line(value: serde_json::Value) -> Vec<u8> {
        let mut bytes = serde_json::to_vec(&value).unwrap();
        bytes.push(b'\n');
        bytes
    }

    fn hex_id(seed: u8) -> String {
        format!("{:0>32}", format!("{seed:x}"))
    }

    fn priced_price() -> serde_json::Value {
        serde_json::json!({
            "prompt_cost": 0.1,
            "completion_cost": 0.4,
            "cache_cost": 0.0,
            "total_cost": 0.5,
            "currency": "USD",
            "source": "configured",
            "unpriced": false,
            "model_estimated": false,
            "cache_estimated": false,
            "cache_unpriced": false,
            "long_prompt_estimated": false,
            "incomplete_usage": false
        })
    }

    fn usage_line(id: &str, at: i64, price: Option<serde_json::Value>) -> Vec<u8> {
        let mut value = serde_json::json!({
            "kind": "usage",
            "v": 1,
            "id": id,
            "at": at,
            "provider": "alpha",
            "route": "route-model",
            "upstream_model": "deepseek-chat",
            "purpose": "request",
            "prompt_tokens": 100,
            "completion_tokens": 50,
            "total_tokens": 150,
            "cache_creation_input_tokens": 0,
            "cache_creation_1h_input_tokens": 0,
            "cache_read_input_tokens": 0,
            "cache_tokens_in_prompt": true,
            "input_output_complete": true
        });
        if let Some(price) = price {
            value["price"] = price;
        }
        line(value)
    }

    fn forged_usage_line(id: &str, at: i64) -> Vec<u8> {
        let value = serde_json::json!({
            "kind": "usage",
            "v": 1,
            "id": id,
            "at": at,
            "provider": "alpha",
            "route": "route-model",
            "purpose": "request",
            "prompt_tokens": 100,
            "completion_tokens": 50,
            "total_tokens": 150,
            "input_output_complete": true,
            "prompt": "canary"
        });
        line(value)
    }

    fn start_line(id: &str, at: i64) -> Vec<u8> {
        line(serde_json::json!({
            "kind": "start",
            "v": 1,
            "id": id,
            "at": at,
            "build": "test-build"
        }))
    }

    fn stop_line(id: &str, at: i64, clean: bool) -> Vec<u8> {
        line(serde_json::json!({
            "kind": "stop",
            "v": 1,
            "id": id,
            "at": at,
            "clean": clean
        }))
    }

    fn gap_line(id: &str, at: i64, reason: &str, dropped: u64) -> Vec<u8> {
        line(serde_json::json!({
            "kind": "gap",
            "v": 1,
            "id": id,
            "at": at,
            "reason": reason,
            "dropped": dropped
        }))
    }

    fn routed_line(id: &str, at: i64) -> Vec<u8> {
        line(serde_json::json!({
            "kind": "routed",
            "v": 1,
            "id": id,
            "at": at,
            "provider": "alpha",
            "route": "route-model",
            "model": "deepseek-chat"
        }))
    }

    fn error_line(id: &str, at: i64) -> Vec<u8> {
        line(serde_json::json!({
            "kind": "llm_error",
            "v": 1,
            "id": id,
            "at": at,
            "binding": "alpha",
            "route": "route-model",
            "model": "deepseek-chat",
            "class": "timeout"
        }))
    }

    fn write_day(dir: &Path, name: &str, lines: &[Vec<u8>]) {
        let mut bytes = Vec::new();
        for entry in lines {
            bytes.extend_from_slice(entry);
        }
        crate::sensitive_file::write_protected_file_sync(&dir.join(name), &bytes).unwrap();
    }

    fn snapshot_of(dir: &Path) -> ReplaySnapshot {
        capture_usage_snapshot(dir, oldest())
    }

    async fn run_with(
        store: &Arc<RwLock<ObservabilityStore>>,
        dir: &Path,
        snapshot: ReplaySnapshot,
        snapshot_at_ms: i64,
    ) {
        replay_usage_journal(
            store.clone(),
            dir.to_path_buf(),
            snapshot,
            snapshot_at_ms,
            oldest(),
        )
        .await;
    }

    async fn run_all(store: &Arc<RwLock<ObservabilityStore>>, dir: &Path, snapshot_at_ms: i64) {
        let snapshot = snapshot_of(dir);
        run_with(store, dir, snapshot, snapshot_at_ms).await;
    }

    fn rows(store: &ObservabilityStore) -> Vec<ModelVolumeRow> {
        store.get_model_list(ROW_COUNT_WINDOW_MINUTES)
    }

    fn costs(store: &ObservabilityStore) -> Vec<crate::observability::pricing::RequestCostRecord> {
        store.get_cost_records(ROW_COUNT_WINDOW_MINUTES, &empty_pricing_table())
    }

    fn gap_reason(coverage: &UsageHistoryCoverage, reason: &str) -> Option<u64> {
        coverage
            .gaps
            .iter()
            .find(|gap| gap.reason == reason)
            .and_then(|gap| gap.dropped_at_least)
    }

    fn live_row(model: &str) -> TokenUsage {
        TokenUsage {
            provider: "alpha".into(),
            model: model.into(),
            prompt_tokens: 1,
            completion_tokens: 1,
            total_tokens: 2,
            recorded_at: now_seconds(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn replay_preserves_cache_report_presence_and_legacy_absence() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        let mut flagged: serde_json::Value =
            serde_json::from_slice(&usage_line(&hex_id(1), base, None)).unwrap();
        flagged["route"] = serde_json::json!("flagged-model");
        flagged["cache_read_input_tokens"] = serde_json::json!(20);
        flagged["cache_read_reported"] = serde_json::json!(true);
        flagged["cache_write_reported"] = serde_json::json!(true);
        let mut legacy: serde_json::Value =
            serde_json::from_slice(&usage_line(&hex_id(2), base, None)).unwrap();
        legacy["route"] = serde_json::json!("legacy-model");
        legacy["cache_read_input_tokens"] = serde_json::json!(20);
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(3), base - 1_000),
                line(flagged),
                line(legacy),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;
        let guard = store.read().await;
        let models = rows(&guard);
        let flagged = models
            .iter()
            .find(|row| row.model == "flagged-model")
            .unwrap();
        assert!(flagged.cache_reads_known);
        assert!(flagged.cache_writes_known);
        assert!((flagged.cache_hit_rate - 0.2).abs() < 1e-12);
        let legacy = models
            .iter()
            .find(|row| row.model == "legacy-model")
            .unwrap();
        assert!(legacy.cache_reads_known, "a positive legacy count is known");
        assert!(!legacy.cache_writes_known, "an absent zero stays unknown");
        assert!((legacy.cache_hit_rate - 0.2).abs() < 1e-12);
    }

    #[tokio::test]
    async fn a_journal_restores_rows_costs_buckets_and_since() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        let start_at = base - 3_600_000;
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(1), start_at),
                usage_line(&hex_id(2), start_at + 1_000, Some(priced_price())),
                usage_line(&hex_id(3), start_at + 2_000, None),
                routed_line(&hex_id(4), start_at + 3_000),
                error_line(&hex_id(5), start_at + 4_000),
                stop_line(&hex_id(6), start_at + 5_000, true),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let models = rows(&guard);
        assert_eq!(models.len(), 1, "{models:?}");
        assert_eq!(models[0].usage_records, 2);
        assert_eq!(models[0].llm_requests, 1);
        assert_eq!(models[0].llm_request_errors, 1);
        assert_eq!(models[0].usage_since, start_at / 1000 / 60 * 60);

        let records = costs(&guard);
        assert_eq!(records.len(), 2, "{records:?}");
        let frozen = records
            .iter()
            .find(|record| record.price_basis == PriceBasis::Frozen)
            .expect("a frozen record");
        assert_eq!(frozen.total_cost, 0.5);
        assert_eq!(frozen.currency.as_deref(), Some("USD"));
        let unpriced = records
            .iter()
            .find(|record| record.price_basis == PriceBasis::Unpriced)
            .expect("an unpriced record");
        assert!(unpriced.unpriced);
        assert_eq!(unpriced.total_cost, 0.0);

        let coverage = guard.usage_history();
        assert_eq!(coverage.collection_since, Some(start_at / 1000));
        assert!(!coverage.partial, "{:?}", coverage.gaps);
        assert!(coverage.gaps.is_empty(), "{:?}", coverage.gaps);
    }

    #[tokio::test]
    async fn an_invalid_price_is_restored_unpriced_and_partial() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        let mut price = priced_price();
        price["total_cost"] = serde_json::json!(-1.0);
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(1), base - 1_000),
                usage_line(&hex_id(2), base, Some(price)),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let records = costs(&guard);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].price_basis, PriceBasis::Unpriced);
        assert!(records[0].unpriced);
        assert_eq!(records[0].total_cost, 0.0);
        let coverage = guard.usage_history();
        assert!(coverage.partial, "{:?}", coverage.gaps);
        assert_eq!(gap_reason(coverage, REASON_INVALID_PRICE), Some(1));
    }

    #[tokio::test]
    async fn a_start_after_a_record_that_is_not_a_clean_stop_is_an_unclean_stop() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                routed_line(&hex_id(1), base - 2_000),
                start_line(&hex_id(2), base - 1_000),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let coverage = guard.usage_history();
        let gap = coverage
            .gaps
            .iter()
            .find(|gap| gap.reason == REASON_UNCLEAN_STOP)
            .expect("an unclean stop gap");
        assert_eq!(gap.at, Some((base - 1_000) / 1000));
        assert!(coverage.partial);
    }

    #[tokio::test]
    async fn a_start_with_no_retained_record_before_it_is_not_an_unclean_stop() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(1), base - 3_000),
                usage_line(&hex_id(2), base - 2_000, None),
                stop_line(&hex_id(3), base - 1_000, true),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let coverage = guard.usage_history();
        assert!(
            coverage
                .gaps
                .iter()
                .all(|gap| gap.reason != REASON_UNCLEAN_STOP),
            "{:?}",
            coverage.gaps
        );
    }

    #[tokio::test]
    async fn a_clean_stop_then_a_start_is_continuous() {
        let base = Utc::now().timestamp_millis();

        // One day: a clean stop, then the next run's start.
        let temp = temp_dir();
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(1), base - 5_000),
                usage_line(&hex_id(2), base - 4_000, None),
                stop_line(&hex_id(3), base - 3_000, true),
                start_line(&hex_id(4), base - 2_000),
                usage_line(&hex_id(5), base - 1_000, None),
                stop_line(&hex_id(6), base, true),
            ],
        );
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;
        let coverage = store.read().await.usage_history().clone();
        assert!(
            coverage
                .gaps
                .iter()
                .all(|gap| gap.reason != REASON_UNCLEAN_STOP),
            "one day: {:?}",
            coverage.gaps
        );

        // Across a day boundary: yesterday's clean stop, today's start.
        let temp = temp_dir();
        write_day(
            temp.path(),
            &format!("usage-{OLDER_DAY}.jsonl"),
            &[
                start_line(&hex_id(7), base - 5_000),
                usage_line(&hex_id(8), base - 4_000, None),
                stop_line(&hex_id(9), base - 3_000, true),
            ],
        );
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(10), base - 2_000),
                usage_line(&hex_id(11), base - 1_000, None),
                stop_line(&hex_id(12), base, true),
            ],
        );
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;
        let coverage = store.read().await.usage_history().clone();
        assert!(
            coverage
                .gaps
                .iter()
                .all(|gap| gap.reason != REASON_UNCLEAN_STOP),
            "across days: {:?}",
            coverage.gaps
        );
    }

    #[tokio::test]
    async fn records_of_a_pruned_run_then_the_first_retained_start_is_an_unclean_stop() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        // The run's own start was pruned; its records are still there.
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                usage_line(&hex_id(1), base - 3_000, None),
                usage_line(&hex_id(2), base - 2_000, None),
                start_line(&hex_id(3), base - 1_000),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let coverage = guard.usage_history();
        assert!(
            coverage
                .gaps
                .iter()
                .any(|gap| gap.reason == REASON_UNCLEAN_STOP),
            "{:?}",
            coverage.gaps
        );
        assert!(coverage.partial);
    }

    #[tokio::test]
    async fn a_usage_cap_drop_moves_since_to_the_oldest_applied_usage_row() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        let start_at = base - 7_200_000;
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(1), start_at),
                usage_line(&hex_id(2), start_at + 1_000, None),
                usage_line(&hex_id(3), start_at + 2_000, None),
                usage_line(&hex_id(4), start_at + 3_000, None),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new_with_config(
            43_200, 2, 1_000, 43_200,
        )));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let coverage = guard.usage_history();
        assert_eq!(costs(&guard).len(), 2, "only two rows fit");
        assert_eq!(
            coverage.collection_since,
            Some((start_at + 2_000) / 1000),
            "since is the oldest applied usage row, not the start"
        );
        assert!(coverage.partial, "{:?}", coverage.gaps);
        assert_eq!(gap_reason(coverage, REASON_USAGE_CAP), Some(1));
    }

    #[tokio::test]
    async fn a_day_cap_gap_reports_at_least_its_dropped_count_and_partial() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(1), base - 3_000),
                usage_line(&hex_id(2), base - 2_000, None),
                gap_line(&hex_id(3), base - 1_000, "day_cap", 7),
                stop_line(&hex_id(4), base, true),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let coverage = guard.usage_history();
        let gap = coverage
            .gaps
            .iter()
            .find(|gap| gap.reason == "day_cap")
            .unwrap_or_else(|| panic!("a day_cap gap: {:?}", coverage.gaps));
        assert_eq!(gap.dropped_at_least, Some(7));
        assert!(coverage.partial, "{:?}", coverage.gaps);
    }

    #[tokio::test]
    async fn a_rejected_line_is_skipped_counted_and_partial() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(1), base - 3_000),
                usage_line(&hex_id(2), base - 2_000, None),
                forged_usage_line(&hex_id(3), base - 1_000),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        assert_eq!(costs(&guard).len(), 1, "the valid row is restored");
        let coverage = guard.usage_history();
        assert!(coverage.partial, "{:?}", coverage.gaps);
        assert_eq!(gap_reason(coverage, "unknown_field"), Some(1));
    }

    #[tokio::test]
    async fn live_rows_recorded_before_the_pass_survive_a_capped_replay() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(1), base - 4_000),
                usage_line(&hex_id(2), base - 3_000, None),
                usage_line(&hex_id(3), base - 2_000, None),
                usage_line(&hex_id(4), base - 1_000, None),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new_with_config(
            43_200, 3, 1_000, 43_200,
        )));
        {
            let mut guard = store.write().await;
            guard.record_token_usage(live_row("live-one"));
            guard.record_token_usage(live_row("live-two"));
        }
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let records = costs(&guard);
        assert_eq!(records.len(), 3, "two live rows and one replayed row");
        assert_eq!(
            records
                .iter()
                .filter(|record| record.model == "live-one")
                .count(),
            1,
            "the live rows survive"
        );
        assert_eq!(
            records
                .iter()
                .filter(|record| record.model == "live-two")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn newest_rows_are_kept_when_one_day_exceeds_the_room() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                usage_line(&hex_id(1), base - 3_000, None),
                usage_line(&hex_id(2), base - 2_000, None),
                usage_line(&hex_id(3), base - 1_000, None),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new_with_config(
            43_200, 2, 1_000, 43_200,
        )));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let records = costs(&guard);
        assert_eq!(records.len(), 2);
        let mut ats: Vec<i64> = records.iter().map(|record| record.recorded_at).collect();
        ats.sort_unstable();
        assert_eq!(
            ats,
            vec![(base - 2_000) / 1000, (base - 1_000) / 1000],
            "the newest rows of the day are kept"
        );
    }

    #[tokio::test]
    async fn a_second_pass_applies_nothing() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(1), base - 2_000),
                usage_line(&hex_id(2), base - 1_000, None),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;
        let first = store.read().await.usage_history().clone();
        let rows_after_first = {
            let guard = store.read().await;
            costs(&guard).len()
        };

        run_all(&store, temp.path(), base).await;
        let guard = store.read().await;
        assert_eq!(
            *guard.usage_history(),
            first,
            "the second pass changes nothing"
        );
        assert_eq!(costs(&guard).len(), rows_after_first);
    }

    #[tokio::test]
    async fn records_older_than_the_first_start_set_since_with_a_retention_boundary() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                usage_line(&hex_id(1), base - 10_000_000, None),
                stop_line(&hex_id(2), base - 9_000_000, true),
                start_line(&hex_id(3), base - 3_600_000),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let coverage = guard.usage_history();
        assert_eq!(coverage.collection_since, Some((base - 10_000_000) / 1000));
        assert_eq!(gap_reason(coverage, REASON_RETENTION_BOUNDARY), Some(1));
        assert!(
            !coverage.partial,
            "a retention boundary is informational: {:?}",
            coverage.gaps
        );
    }

    #[tokio::test]
    async fn no_records_restores_nothing_and_keeps_today_since() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        {
            let mut guard = store.write().await;
            guard.record_token_usage(live_row("live-only"));
        }
        let since_before = {
            let guard = store.read().await;
            rows(&guard)[0].usage_since
        };

        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let coverage = guard.usage_history();
        assert_eq!(coverage.collection_since, None);
        assert!(coverage.gaps.is_empty(), "{:?}", coverage.gaps);
        assert!(!coverage.partial);
        assert_eq!(rows(&guard)[0].usage_since, since_before);
    }

    #[tokio::test]
    async fn a_line_appended_after_the_snapshot_is_not_replayed() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        let path = temp.path().join(format!("usage-{DAY}.jsonl"));
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[usage_line(&hex_id(1), base - 2_000, None)],
        );
        let snapshot = snapshot_of(temp.path());
        {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            file.write_all(&usage_line(&hex_id(2), base - 1_000, None))
                .unwrap();
        }

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_with(&store, temp.path(), snapshot, base).await;

        let guard = store.read().await;
        assert_eq!(
            costs(&guard).len(),
            1,
            "only the snapshot's bytes are replayed"
        );
    }

    #[tokio::test]
    async fn a_day_before_the_oldest_day_is_not_read() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        write_day(
            temp.path(),
            "usage-2026-10-01.jsonl",
            &[usage_line(&hex_id(1), base - 3_000, None)],
        );
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[usage_line(&hex_id(2), base - 2_000, None)],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let records = costs(&guard);
        assert_eq!(records.len(), 1, "only the retained day is read");
        assert_eq!(records[0].recorded_at, (base - 2_000) / 1000);
    }

    #[tokio::test]
    async fn a_deadline_stop_is_partial() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[usage_line(&hex_id(1), base - 1_000, None)],
        );

        TEST_DEADLINE_MILLIS.with(|cell| cell.set(0));
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;
        TEST_DEADLINE_MILLIS.with(|cell| cell.set(u64::MAX));

        let guard = store.read().await;
        let coverage = guard.usage_history();
        assert!(coverage.partial, "{:?}", coverage.gaps);
        assert_eq!(gap_reason(coverage, REASON_DEADLINE), Some(1));
    }

    #[tokio::test]
    async fn a_line_outside_the_time_window_is_rejected_as_at_out_of_range() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        // The day before the oldest retained day, at 00:00 UTC.
        let before_retention = NaiveDate::from_ymd_opt(2026, 10, 31)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp_millis();
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(1), base - 4_000),
                usage_line(&hex_id(2), base - 3_000, None),
                // More than five minutes after the snapshot.
                usage_line(&hex_id(3), base + 400_000, None),
                // Before the oldest retained day.
                usage_line(&hex_id(4), before_retention, None),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        assert_eq!(costs(&guard).len(), 1, "only the in-window row is restored");
        let coverage = guard.usage_history();
        assert!(coverage.partial, "{:?}", coverage.gaps);
        assert_eq!(gap_reason(coverage, "at_out_of_range"), Some(2));
    }

    #[tokio::test]
    async fn more_than_64_gaps_keep_63_and_one_more_gaps_entry() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        let total = 70usize;
        let mut lines = vec![start_line(&hex_id(1), base - 100_000)];
        for index in 0..total {
            lines.push(gap_line(
                &format!("{:0>32}", format!("{:x}", index + 1)),
                base - 90_000 + index as i64,
                "overflow",
                1,
            ));
        }
        write_day(temp.path(), &format!("usage-{DAY}.jsonl"), &lines);

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let coverage = guard.usage_history();
        assert_eq!(coverage.gaps.len(), 64, "{:?}", coverage.gaps);
        let last = coverage.gaps.last().expect("a last entry");
        assert_eq!(last.reason, REASON_MORE_GAPS);
        assert_eq!(
            last.dropped_at_least,
            Some((total - 63) as u64),
            "the remaining count of {total} gap entries"
        );
    }

    #[tokio::test]
    async fn the_line_budget_stops_the_pass_partial() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(1), base - 3_000),
                usage_line(&hex_id(2), base - 2_000, None),
            ],
        );
        write_day(
            temp.path(),
            &format!("usage-{OLDER_DAY}.jsonl"),
            &[
                start_line(&hex_id(3), base - 5_000),
                usage_line(&hex_id(4), base - 4_000, None),
            ],
        );

        // The budget is thread-local, so this cannot shorten another test's pass.
        TEST_MAX_PASS_LINES.with(|cell| cell.set(3));
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;
        TEST_MAX_PASS_LINES.with(|cell| cell.set(u64::MAX));

        let guard = store.read().await;
        let records = costs(&guard);
        assert_eq!(records.len(), 1, "only the newest day's row is restored");
        assert_eq!(
            records[0].recorded_at,
            (base - 2_000) / 1000,
            "the newest day's row is the one restored"
        );
        let coverage = guard.usage_history();
        assert!(coverage.partial, "{:?}", coverage.gaps);
        assert_eq!(gap_reason(coverage, REASON_EVENT_BUDGET), Some(1));
    }

    #[tokio::test]
    async fn an_unclean_stop_record_before_a_start_is_an_unclean_stop() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(1), base - 5_000),
                usage_line(&hex_id(2), base - 4_000, None),
                stop_line(&hex_id(3), base - 3_000, false),
                start_line(&hex_id(4), base - 2_000),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let coverage = guard.usage_history();
        let gap = coverage
            .gaps
            .iter()
            .find(|gap| gap.reason == REASON_UNCLEAN_STOP)
            .unwrap_or_else(|| panic!("an unclean stop gap: {:?}", coverage.gaps));
        assert_eq!(gap.at, Some((base - 2_000) / 1000));
        assert!(coverage.partial, "{:?}", coverage.gaps);
    }

    #[tokio::test]
    async fn the_pass_never_journals() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        let journal_dir = temp.path().join("logs");
        let journal = Arc::new(
            UsageJournal::open_with_allowed_names(
                journal_dir.clone(),
                JournalPolicy::default(),
                "test-build",
                AllowedNames::default(),
            )
            .unwrap(),
        );
        let pricing = Arc::new(RecordPricing::new(
            crate::config::ModelWardenConfig::default_valid(),
            crate::models_dev::Catalog::empty(),
        ));

        let replay_dir = temp.path().join("replay");
        crate::sensitive_file::create_private_directory(&replay_dir).unwrap();
        write_day(
            &replay_dir,
            &format!("usage-{DAY}.jsonl"),
            &[
                start_line(&hex_id(1), base - 2_000),
                usage_line(&hex_id(2), base - 1_000, None),
                routed_line(&hex_id(3), base),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        store
            .write()
            .await
            .set_usage_attachment(Some(Arc::new(UsageAttachment::new(
                journal.clone(),
                pricing,
            ))));

        let snapshot = capture_usage_snapshot(&replay_dir, oldest());
        replay_usage_journal(store.clone(), replay_dir.clone(), snapshot, base, oldest()).await;
        journal.flush().unwrap();

        let kinds: Vec<String> = journal_kinds(&journal_dir);
        assert_eq!(
            kinds,
            vec!["start".to_string()],
            "the pass journals nothing"
        );
        let restored = {
            let guard = store.read().await;
            costs(&guard).len()
        };
        assert_eq!(restored, 1, "the rows are restored");
    }

    #[tokio::test]
    async fn a_usage_cap_drop_with_a_retention_boundary_sets_since_to_the_oldest_applied_row_and_partial()
     {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        let start_at = base - 1_000;
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[
                // The journal's file order is chronological: the oldest first.
                usage_line(&hex_id(2), base - 4_000, None),
                usage_line(&hex_id(3), base - 3_000, None),
                usage_line(&hex_id(4), base - 2_000, None),
                start_line(&hex_id(1), start_at),
            ],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new_with_config(
            43_200, 2, 1_000, 43_200,
        )));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let coverage = guard.usage_history();
        assert!(
            coverage.partial,
            "a drop and a boundary are partial: {:?}",
            coverage.gaps
        );
        assert_eq!(
            coverage.collection_since,
            Some((base - 3_000) / 1000),
            "since is the oldest applied usage row"
        );
        assert_eq!(gap_reason(coverage, REASON_USAGE_CAP), Some(1));
        assert_eq!(gap_reason(coverage, REASON_RETENTION_BOUNDARY), Some(1));
    }

    #[tokio::test]
    async fn a_refused_batch_ends_the_pass_partial() {
        // The pass cannot produce a Legacy row (the reader yields priced,
        // unpriced or invalid), so the refusal is driven at the store level:
        // a Legacy batch under the pass's own generation is refused, and the
        // pass that follows it applies nothing.
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[usage_line(&hex_id(1), base - 1_000, None)],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let generation = store.write().await.begin_usage_replay().unwrap();
        let mut legacy = TokenUsage {
            provider: "alpha".into(),
            model: "route-model".into(),
            prompt_tokens: 1,
            completion_tokens: 1,
            total_tokens: 2,
            recorded_at: (base - 1_000) / 1000,
            ..Default::default()
        };
        legacy.record_price = RecordPrice::Legacy;
        let refused = store.write().await.apply_usage_replay_batch(
            generation,
            UsageReplayBatch {
                usage: vec![legacy],
                ..Default::default()
            },
            base / 1000,
        );
        assert!(refused.is_none(), "a Legacy row refuses the batch");

        // The pass finds the pass already begun: it applies nothing.
        run_all(&store, temp.path(), base).await;
        let guard = store.read().await;
        assert!(costs(&guard).is_empty(), "no row is applied");
        let coverage = guard.usage_history();
        assert!(coverage.restoring, "the pass's provisional state stays");
        assert!(coverage.partial);
    }

    #[tokio::test]
    async fn a_full_ledger_and_a_key_cap_skip_are_partial_gaps() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        let mut lines: Vec<Vec<u8>> = Vec::new();
        // More routed records than the 24 h ledger holds, all on one key.
        for _ in 0..10_005 {
            lines.push(routed_line(&hex_id(1), base - 1_000));
        }
        // More keys than the replay may add.
        for index in 0..12 {
            let mut value = serde_json::json!({
                "kind": "routed",
                "v": 1,
                "id": hex_id(2),
                "at": base - 1_000,
                "provider": "alpha",
                "route": format!("route-{index}"),
                "model": "deepseek-chat"
            });
            value["id"] = serde_json::json!(format!("{:0>32}", format!("{:x}", index + 10)));
            lines.push(line(value));
        }
        write_day(temp.path(), &format!("usage-{DAY}.jsonl"), &lines);

        let store = Arc::new(RwLock::new(ObservabilityStore::new_with_config(
            43_200, 1_000, 10, 43_200,
        )));
        run_all(&store, temp.path(), base).await;

        let guard = store.read().await;
        let coverage = guard.usage_history();
        assert!(coverage.partial, "{:?}", coverage.gaps);
        assert!(
            gap_reason(coverage, REASON_LEDGER_FULL).is_some_and(|count| count > 0),
            "the full ledger is a gap: {:?}",
            coverage.gaps
        );
        assert!(
            gap_reason(coverage, REASON_MODEL_ROW_CAP).is_some_and(|count| count > 0),
            "the key cap is a gap: {:?}",
            coverage.gaps
        );
    }

    fn journal_kinds(dir: &Path) -> Vec<String> {
        let mut kinds = Vec::new();
        let Ok(entries) = std::fs::read_dir(dir) else {
            return kinds;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !(name.starts_with("usage-") && name.ends_with(".jsonl")) {
                continue;
            }
            let text = std::fs::read_to_string(entry.path()).unwrap();
            for line in text.lines().filter(|line| !line.trim().is_empty()) {
                let value: serde_json::Value = serde_json::from_str(line).unwrap();
                kinds.push(value["kind"].as_str().unwrap().to_string());
            }
        }
        kinds
    }

    #[tokio::test]
    async fn replay_preserves_reasoning_tokens_and_client_harness() {
        let temp = temp_dir();
        let base = Utc::now().timestamp_millis();
        let mut line_val: serde_json::Value =
            serde_json::from_slice(&usage_line(&hex_id(1), base - 1_000, None)).unwrap();
        line_val["reasoning_tokens"] = serde_json::json!(37);
        line_val["client_harness"] = serde_json::json!("codex");
        write_day(
            temp.path(),
            &format!("usage-{DAY}.jsonl"),
            &[line(line_val)],
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        run_all(&store, temp.path(), base).await;
        let guard = store.read().await;
        let replayed: Vec<_> = guard.token_usage_iter().collect();
        assert_eq!(replayed.len(), 1);
        assert_eq!(replayed[0].reasoning_tokens, Some(37));
        assert_eq!(replayed[0].client_harness.as_deref(), Some("codex"));
        let model_rows = rows(&guard);
        assert_eq!(model_rows[0].reasoning_tokens, 37);
    }
}
