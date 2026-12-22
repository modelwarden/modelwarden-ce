use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::RwLock;
use tokio::time::timeout;

use crate::observability::store::{
    ObservabilityStore, REPLAY_REASON_CORRUPT_LINE, REPLAY_REASON_DEADLINE,
    REPLAY_REASON_DECODE_BUDGET, REPLAY_REASON_EVENT_BUDGET, REPLAY_REASON_FILE_SHRANK,
    REPLAY_REASON_LINE_TOO_LONG, REPLAY_REASON_TAIL_WINDOW, REPLAY_REASON_UNREADABLE_FILE,
    ReplayAuditRow, ReplayStatus,
};
use crate::sensitive_file::open_sensitive_file_sync;

/// The newest bytes read from one plain audit day file. A busy day is 22–28 MB,
/// so the window holds a whole day; only a file larger than this is read from an
/// offset, and then it starts on a line boundary and is reported partial
/// (`tail_window`).
const TAIL_BYTES: u64 = 64 * 1024 * 1024;

/// One line may not exceed this. A longer line is skipped and counted, and
/// nothing ever buffers beyond it: the accumulator stops at the cap and the rest
/// of the line is discarded in bounded chunks. 4 MiB (#21654): rows written
/// before the audit's argument cap reached 3.1 MB with a whole file `content`
/// or `diff`, and a 1 MiB cap left them out of every restart.
const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Decoded bytes one compressed day may run through its decoder.
const MAX_DECODED_WORK: u64 = 1024 * 1024 * 1024;

/// Events one replay pass may ingest, across all files.
const MAX_REPLAY_EVENTS: u64 = 1_000_000;

/// Fixed read size for the plain and the decoded streams.
const CHUNK_BYTES: usize = 64 * 1024;

/// The whole pass is bounded, including the cooperative deadline checks.
const REPLAY_TIMEOUT: Duration = Duration::from_secs(30);

/// One candidate day file as it was before the pass started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSnapshot {
    dev: u64,
    ino: u64,
    len: u64,
}

/// The day files that existed when the pass was asked to run, by file name.
/// Captured **synchronously before** the replay is spawned: nothing written
/// after this point is replayed, and a file replaced after it is noticed by its
/// `(dev, ino)`.
#[derive(Debug, Clone, Default)]
pub struct ReplaySnapshot {
    days: std::collections::HashMap<String, FileSnapshot>,
    dir: std::path::PathBuf,
}

impl ReplaySnapshot {
    pub fn get(&self, file_name: &str) -> Option<&FileSnapshot> {
        self.days.get(file_name)
    }

    /// The directory the snapshot was taken of.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// How many day files the snapshot saw.
    pub fn files(&self) -> usize {
        self.days.len()
    }
}

/// `(device, inode)` of an opened or listed file: the same object, or not.
#[cfg(unix)]
fn identity(metadata: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt as _;
    (metadata.dev(), metadata.ino())
}

/// Limitation (R44-A1): non-Unix targets fall back to `(0, 0)` because no
/// portable `(volume_serial, file_index)` pair is exposed by `std::fs::Metadata`
/// on Windows without extra handle queries, so a same-name, same-length
/// replacement cannot be distinguished by object identity there.
#[cfg(not(unix))]
fn identity(_metadata: &std::fs::Metadata) -> (u64, u64) {
    (0, 0)
}

/// Record every candidate file's identity and length. `symlink_metadata` does
/// not follow a final link, so a symlinked entry is simply not a candidate.
fn capture_snapshot(dir: &Path, is_candidate: &dyn Fn(&str) -> bool) -> ReplaySnapshot {
    let mut days = std::collections::HashMap::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return ReplaySnapshot {
            days,
            dir: dir.to_path_buf(),
        };
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !is_candidate(&name) {
            continue;
        }
        let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        let (dev, ino) = identity(&metadata);
        days.insert(
            name,
            FileSnapshot {
                dev,
                ino,
                len: metadata.len(),
            },
        );
    }
    ReplaySnapshot {
        days,
        dir: dir.to_path_buf(),
    }
}

/// Snapshot the audit day files: `audit-*.jsonl` and the compressed logical
/// name of each. This is the pass's only audit candidate rule.
pub fn capture_replay_snapshot(audit_dir: &Path) -> ReplaySnapshot {
    capture_snapshot(audit_dir, &|name| {
        (name.starts_with("audit-") && name.ends_with(".jsonl"))
            || crate::audit_day_file::compressed_logical_name(name).is_some()
    })
}

/// Snapshot the plain usage-journal day files at or after `oldest_day`. Exactly
/// `usage-YYYY-MM-DD.jsonl` with a real calendar date; retention is by the
/// name's date, never the file's modification time.
/// Callers capture this before opening the live journal writer.
pub fn capture_usage_snapshot(dir: &Path, oldest_day: chrono::NaiveDate) -> ReplaySnapshot {
    capture_snapshot(dir, &|name| {
        crate::observability::usage_journal::usage_journal_day(name)
            .is_some_and(|day| day >= oldest_day)
    })
}

/// RAII guard ensuring [`ObservabilityStore::replay_status`] can never stay
/// stuck at [`ReplayStatus::in_progress`] if [`ingest_audit_jsonl`] panics or
/// its future is dropped/cancelled mid-pass (`BUG-016-03`).
struct ReplayInProgressGuard {
    store: Arc<RwLock<ObservabilityStore>>,
    generation: u64,
    armed: bool,
}

impl ReplayInProgressGuard {
    fn new(store: &Arc<RwLock<ObservabilityStore>>, generation: u64) -> Self {
        Self {
            store: Arc::clone(store),
            generation,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ReplayInProgressGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let fallback = ReplayStatus::partial(REPLAY_REASON_UNREADABLE_FILE);
        if let Ok(mut guard) = self.store.try_write() {
            guard.set_replay_status_for(self.generation, fallback);
            return;
        }
        // Write lock is momentarily contended: hand off cleanup to the current
        // Tokio runtime so `in_progress` still clears deterministically.
        let store = Arc::clone(&self.store);
        let generation = self.generation;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                store
                    .write()
                    .await
                    .set_replay_status_for(generation, fallback);
            });
        }
    }
}

pub async fn ingest_audit_jsonl(
    store: &Arc<RwLock<ObservabilityStore>>,
    snapshot: ReplaySnapshot,
    max_age: Duration,
) {
    ingest_audit_jsonl_with_hook(store, snapshot, max_age, &|_| {}).await;
}

async fn ingest_audit_jsonl_with_hook<F>(
    store: &Arc<RwLock<ObservabilityStore>>,
    snapshot: ReplaySnapshot,
    max_age: Duration,
    before_read: &F,
) where
    F: Fn(&Path) + Sync,
{
    // Every pass takes its own generation: a delayed pass can neither add
    // events nor overwrite the status of a later one.
    let generation = store.write().await.begin_replay_pass();
    // Mark replay actively in progress (never pre-write `deadline` before the
    // pass runs: BUG-016-03). The pass replaces this with `Complete` or true
    // `Partial(...)` when it ends, if the timeout fires, or via the RAII guard
    // if the pass panics or is cancelled mid-flight.
    store
        .write()
        .await
        .set_replay_status_for(generation, ReplayStatus::in_progress(0, snapshot.files()));
    let mut guard = ReplayInProgressGuard::new(store, generation);
    let started = Instant::now();
    let deadline = started + REPLAY_TIMEOUT;
    let status = match timeout(
        REPLAY_TIMEOUT,
        replay_pass(
            store,
            &snapshot,
            max_age,
            deadline,
            generation,
            before_read,
            &|| false,
        ),
    )
    .await
    {
        Ok(status) => status,
        Err(_) => {
            tracing::warn!(
                audit_dir_snapshot = snapshot.files(),
                "observability replay timed out before all audit files were processed"
            );
            ReplayStatus::partial(REPLAY_REASON_DEADLINE)
        }
    };
    log_pass_time(started.elapsed(), &status);
    store
        .write()
        .await
        .set_replay_status_for(generation, status);
    guard.disarm();
}

/// One line per pass with its time against [`REPLAY_TIMEOUT`] (#21654: a pass
/// took 24 s of its 30 s, so a busier month would end partial for `deadline`).
/// A pass that used half its time or more is a warning.
fn log_pass_time(elapsed: Duration, status: &ReplayStatus) {
    let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let timeout_ms = u64::try_from(REPLAY_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
    let complete = status.is_complete();
    if elapsed.saturating_mul(2) >= REPLAY_TIMEOUT {
        tracing::warn!(
            elapsed_ms,
            timeout_ms,
            complete,
            "observability replay pass used half or more of its time limit"
        );
    } else {
        tracing::info!(
            elapsed_ms,
            timeout_ms,
            complete,
            "observability replay pass finished"
        );
    }
}

/// [`ingest_audit_jsonl`] with the test hook that runs before each file's read
/// (the pathname-replacement pin).
#[cfg(test)]
async fn ingest_audit_jsonl_inner_with_hook<F>(
    store: &Arc<RwLock<ObservabilityStore>>,
    audit_dir: &Path,
    max_age: Duration,
    before_read: F,
) -> ReplayStatus
where
    F: Fn(&Path) + Sync,
{
    let snapshot = capture_replay_snapshot(audit_dir);
    let generation = store.write().await.begin_replay_pass();
    let deadline = Instant::now() + REPLAY_TIMEOUT;
    replay_pass(
        store,
        &snapshot,
        max_age,
        deadline,
        generation,
        &before_read,
        &|| false,
    )
    .await
}

/// One replay pass under an explicit deadline, with optional test seams: the
/// hook that runs before each file's read, and `stop`, which ends the pass as
/// if the outer timeout had fired (the deadline pin).
async fn replay_pass(
    store: &Arc<RwLock<ObservabilityStore>>,
    snapshot: &ReplaySnapshot,
    max_age: Duration,
    deadline: Instant,
    generation: u64,
    // `Sync`, so the pass future is `Send` and the proxy can `tokio::spawn` it.
    before_read: &(dyn Fn(&Path) + Sync),
    stop: &(dyn Fn() -> bool + Sync),
) -> ReplayStatus {
    let audit_dir = snapshot.dir();
    let mut status = ReplayStatus::complete();
    let dir = match tokio::fs::read_dir(audit_dir).await {
        Ok(dir) => dir,
        Err(e) => {
            tracing::warn!(
                audit_dir = ?audit_dir,
                error = %e,
                "observability replay cannot read audit directory"
            );
            status.note(REPLAY_REASON_UNREADABLE_FILE);
            return status;
        }
    };

    let mut entries = Vec::new();
    let mut stream = dir;
    loop {
        match stream.next_entry().await {
            Ok(Some(entry)) => entries.push(entry),
            Ok(None) => break,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "observability replay failed while reading audit directory entry"
                );
                break;
            }
        }
    }

    let cutoff = std::time::SystemTime::now()
        .checked_sub(max_age)
        .unwrap_or(std::time::UNIX_EPOCH);
    let plain_names: std::collections::HashSet<String> = entries
        .iter()
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .filter(|name| name.starts_with("audit-") && name.ends_with(".jsonl"))
        .collect();

    // Newest first: a bounded pass must restore the newest days before the
    // oldest, so a deadline leaves the operator with today, not with last
    // month. The date is in the name (`audit-YYYY-MM-DD.jsonl`), so a
    // descending name order is a descending date order, and a compressed day
    // sorts with the plain day it holds.
    let mut candidates: Vec<(String, PathBuf, bool)> = Vec::new();
    for entry in &entries {
        let path = entry.path();
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();

        // A compressed day (which keeps its day's modification time) is
        // replayed only when its plain file is absent: the plain file is
        // the record, and a day is never replayed twice.
        let compressed = crate::audit_day_file::compressed_logical_name(&file_name)
            .is_some_and(|logical| !plain_names.contains(logical));
        if !compressed && (!file_name.starts_with("audit-") || !file_name.ends_with(".jsonl")) {
            continue;
        }

        // Verify the entry is a regular file (not a symlink, FIFO, or device)
        // to prevent symlink-following attacks that could expose arbitrary files
        // through the dashboard observability replay.
        match entry.file_type().await {
            Ok(ft) if !ft.is_file() => {
                tracing::warn!(
                    path = ?path,
                    file_type = ?ft,
                    "observability replay skipping non-regular file"
                );
                continue;
            }
            Err(_) => continue,
            _ => {}
        }

        let metadata = match entry.metadata().await {
            Ok(m) => m,
            Err(_) => continue,
        };

        let modified = match metadata.modified() {
            Ok(t) => t,
            Err(_) => continue,
        };

        // The retention window is the user's policy, not a limit of the
        // replay: a day outside it is not partial history.
        if modified < cutoff {
            continue;
        }

        candidates.push((file_name, path, compressed));
    }
    candidates.sort_by(|left, right| right.0.cmp(&left.0));
    // Captured once, before the first file: an event stamped at or after this is
    // this process's own live traffic, which the store already holds.
    // The newest plain day is the one whose trailing unterminated line may be a
    // write in progress. (A compressed day is finished, so it has none.)
    let newest_plain = candidates.iter().position(|(_, _, compressed)| !compressed);

    let total_files = candidates.len();
    let mut events = 0u64;
    for (index, (file_name, path, compressed)) in candidates.into_iter().enumerate() {
        if stop() {
            status.note(REPLAY_REASON_DEADLINE);
            break;
        }
        if Instant::now() >= deadline {
            status.note(REPLAY_REASON_DEADLINE);
            break;
        }
        if events >= MAX_REPLAY_EVENTS {
            status.note(REPLAY_REASON_EVENT_BUDGET);
            break;
        }

        // The metadata and file-type checks above are retained for filtering
        // and useful diagnostics. The actual read must be bound to the
        // protected handle so a replacement after those checks cannot redirect
        // replay through the pathname.
        before_read(&path);
        // Only a file the snapshot saw is replayed, and only up to the length it
        // had then: a file written after the snapshot is not this pass's history.
        let day_snapshot = match snapshot.get(&file_name) {
            Some(day) => *day,
            None => continue,
        };
        let scan = if compressed {
            ingest_file(
                store,
                &path,
                NySource::Compressed,
                deadline,
                MAX_REPLAY_EVENTS - events,
                day_snapshot,
                generation,
                false,
            )
            .await
        } else {
            ingest_file(
                store,
                &path,
                NySource::Plain,
                deadline,
                MAX_REPLAY_EVENTS - events,
                day_snapshot,
                generation,
                newest_plain == Some(index),
            )
            .await
        };
        events += scan.ingested;
        for reason in scan.reasons() {
            status.note(reason);
        }
        status.note_rows(REPLAY_REASON_LINE_TOO_LONG, scan.skipped_long);
        status.note_rows(REPLAY_REASON_CORRUPT_LINE, scan.corrupt);
        tracing::warn!(
            path = ?path,
            newest = file_name,
            events = scan.ingested,
            bytes = scan.bytes,
            skipped_long = scan.skipped_long,
            corrupt = scan.corrupt,
            prefix = scan.prefix,
            "observability replay ingested audit events"
        );
        // Update live progress only while still actively running and not
        // superseded by a newer pass.
        {
            let mut guard = store.write().await;
            if guard.replay_generation_is(generation) && guard.replay_status().is_in_progress() {
                guard.set_replay_status_for(
                    generation,
                    ReplayStatus::in_progress(index + 1, total_files),
                );
            }
        }
    }
    status
}

/// Where one file's bytes come from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NySource {
    Plain,
    Compressed,
}

/// What one file contributed, in the terms the status and the log line use.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct FileScan {
    pub(crate) ingested: u64,
    pub(crate) bytes: u64,
    pub(crate) skipped_long: u64,
    pub(crate) corrupt: u64,
    /// The oldest bytes of this file were not kept: read from an offset, or
    /// evicted from the ring.
    pub(crate) tail_window: bool,
    /// A decoded day whose work budget or the deadline stopped it before EOF:
    /// its lines are a prefix, not the newest tail.
    pub(crate) prefix: bool,
    pub(crate) unreadable: bool,
    pub(crate) deadline_hit: bool,
    pub(crate) event_budget_hit: bool,
    /// The file grew past the snapshot between the read and now: a trailing
    /// unterminated line is then a write in progress, not corruption.
    pub(crate) grew_beyond_snapshot: bool,
    /// The file shrank below the snapshot's length: the bytes read are a
    /// shorter history than the snapshot promised, so the pass is partial.
    ///
    /// A detected shrink still applies the valid lines up to the shorter end
    /// and marks the pass partial. The check compares lengths only (a plain
    /// day at open and after the scan; a compressed day only from its
    /// pre-open stat, so a shrink during its decode is not seen). A same-inode
    /// file truncated and regrown past the snapshot length between the
    /// snapshot and the scan is not flagged. A complete pass therefore reports
    /// continuity of what was read: it is not tamper evidence (the audit hash
    /// chain's job) and not a guarantee that no row is missing, and a missing
    /// `file_shrank` never certifies a file on its own (review #9746,
    /// Coordinator #9798).
    pub(crate) shrank_below_snapshot: bool,
    /// The last line of this file had no trailing newline: a write in progress
    /// in the newest plain day, not corrupt history.
    pub(crate) last_line_unterminated: bool,
}

impl FileScan {
    /// The fixed reasons this file makes the pass partial.
    pub(crate) fn reasons(&self) -> Vec<&'static str> {
        let mut reasons = Vec::new();
        if self.tail_window {
            reasons.push(REPLAY_REASON_TAIL_WINDOW);
        }
        if self.shrank_below_snapshot {
            reasons.push(REPLAY_REASON_FILE_SHRANK);
        }
        if self.skipped_long > 0 {
            reasons.push(REPLAY_REASON_LINE_TOO_LONG);
        }
        if self.corrupt > 0 {
            reasons.push(REPLAY_REASON_CORRUPT_LINE);
        }
        if self.prefix {
            reasons.push(REPLAY_REASON_DECODE_BUDGET);
        }
        if self.unreadable {
            reasons.push(REPLAY_REASON_UNREADABLE_FILE);
        }
        if self.deadline_hit {
            reasons.push(REPLAY_REASON_DEADLINE);
        }
        if self.event_budget_hit {
            reasons.push(REPLAY_REASON_EVENT_BUDGET);
        }
        reasons
    }
}

/// Usage replay scans from byte 0 up to this ceiling (twice the default
/// 64 MiB `day_cap`) so a capped day plus its 512-byte gap reserve never drops
/// early records via the audit tail window (R13-C-3).
const USAGE_DAY_MAX_BYTES: u64 = 128 * 1024 * 1024;

/// The newest complete lines kept for one file, bounded by `max_bytes`.
struct KeptLines {
    lines: VecDeque<Vec<u8>>,
    bytes: u64,
    max_bytes: u64,
}

impl KeptLines {
    fn new(max_bytes: u64) -> Self {
        Self {
            lines: VecDeque::new(),
            bytes: 0,
            max_bytes,
        }
    }

    /// Keep this line, evicting the oldest until the window holds it. Returns
    /// whether anything was dropped.
    fn push(&mut self, line: Vec<u8>) -> bool {
        if line.len() as u64 > self.max_bytes {
            return true;
        }
        let mut dropped = false;
        while self.bytes + line.len() as u64 > self.max_bytes {
            let Some(old) = self.lines.pop_front() else {
                break;
            };
            self.bytes -= old.len() as u64;
            dropped = true;
        }
        self.bytes += line.len() as u64;
        self.lines.push_back(line);
        dropped
    }

    fn into_vec(self) -> Vec<Vec<u8>> {
        self.lines.into_iter().collect()
    }
}

/// The bounded line scanner both sources share.
///
/// It enforces [`MAX_LINE_BYTES`] **while accumulating**: past the cap the rest
/// of the line is dropped as it streams past, in the same chunked reads, and
/// counted as skipped. Nothing ever buffers more than the cap, and no
/// `read_line`/`read_until` is used.
struct LineScanner<R> {
    source: R,
    chunk: Vec<u8>,
    current: Vec<u8>,
    overlong: bool,
    skip_to_newline: bool,
    keep: KeptLines,
    scan: FileScan,
}

impl<R: Read> LineScanner<R> {
    #[cfg(test)]
    fn new(source: R, skip_to_newline: bool) -> Self {
        Self::with_max_bytes(source, skip_to_newline, TAIL_BYTES)
    }

    fn with_max_bytes(source: R, skip_to_newline: bool, max_bytes: u64) -> Self {
        Self {
            source,
            chunk: vec![0u8; CHUNK_BYTES],
            current: Vec::new(),
            overlong: false,
            skip_to_newline,
            keep: KeptLines::new(max_bytes),
            scan: FileScan {
                tail_window: skip_to_newline,
                ..FileScan::default()
            },
        }
    }

    /// One bounded read, at most `limit` bytes (the decode work budget).
    fn read_chunk(&mut self, limit: usize) -> std::io::Result<usize> {
        let want = limit.clamp(1, self.chunk.len());
        self.source.read(&mut self.chunk[..want])
    }

    /// Consume the bytes just read. Newlines are found by scanning the slice
    /// (no `memchr` in this crate's dependencies), and the runs between them are
    /// extended onto the line as slices, so a long line costs a few copies per
    /// chunk rather than one `push` per byte.
    fn consume(&mut self, read: usize) {
        self.scan.bytes += read as u64;
        // Take the chunk buffer out so the runs between newlines can be borrowed
        // from it while `self` is mutated; it is put back before returning.
        let chunk = std::mem::take(&mut self.chunk);
        let mut rest = &chunk[..read];
        while let Some(at) = rest.iter().position(|byte| *byte == b'\n') {
            let (segment, after) = rest.split_at(at);
            if self.skip_to_newline {
                // The window began mid-line: the rest of that line is not a line.
                self.skip_to_newline = false;
            } else {
                self.segment(segment);
                if self.overlong {
                    self.scan.skipped_long += 1;
                    self.overlong = false;
                } else if self.take_line() {
                    self.scan.tail_window = true;
                }
            }
            rest = &after[1..];
        }
        if !rest.is_empty() && !self.skip_to_newline {
            self.segment(rest);
        }
        self.chunk = chunk;
    }

    /// Extend the line in progress with one newline-free run, keeping the cap:
    /// past [`MAX_LINE_BYTES`] the line is marked over-long and its buffer is
    /// dropped, so nothing ever grows beyond the cap.
    fn segment(&mut self, segment: &[u8]) {
        if self.overlong || segment.is_empty() {
            return;
        }
        let room = MAX_LINE_BYTES - self.current.len();
        if segment.len() > room {
            self.current.extend_from_slice(&segment[..room]);
            self.overlong = true;
            self.current = Vec::new();
            return;
        }
        self.current.extend_from_slice(segment);
    }

    /// Keep the line accumulated so far; returns whether the window dropped
    /// anything.
    fn take_line(&mut self) -> bool {
        let mut line = std::mem::take(&mut self.current);
        while line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() {
            return false;
        }
        self.keep.push(line)
    }

    /// Keep a last line that has no trailing newline. It is flagged as
    /// unterminated: in the newest plain day that line is a write in progress,
    /// not corrupt history.
    fn finish(&mut self) {
        if self.overlong {
            return;
        }
        if !self.current.is_empty() {
            self.scan.last_line_unterminated = true;
        }
        if self.take_line() {
            self.scan.tail_window = true;
        }
    }

    fn into_lines(self) -> Vec<Vec<u8>> {
        self.keep.into_vec()
    }
}

/// Drive one scanner to EOF, the deadline or the byte budget. This is a plain
/// `fn`: the whole open + seek + scan of a file runs inside one
/// `spawn_blocking`, so no blocking I/O or decoding happens on an async worker
/// (amendment r3), and the per-chunk deadline check lives inside that loop.
/// `yield_now` stays in the async ingest loop.
fn scan_to_end<R: Read>(
    scanner: &mut LineScanner<R>,
    deadline: Instant,
    budget: Option<u64>,
    budget_is_prefix: bool,
) {
    let mut work = 0u64;
    loop {
        if Instant::now() >= deadline {
            scanner.scan.deadline_hit = true;
            return;
        }
        let limit = match budget {
            Some(budget) if work >= budget => {
                if budget_is_prefix {
                    scanner.scan.prefix = true;
                } else {
                    // The budget is the file's end as it was at the open: a last
                    // line without a newline is still a line.
                    scanner.finish();
                }
                return;
            }
            Some(budget) => usize::try_from(budget - work)
                .unwrap_or(CHUNK_BYTES)
                .min(CHUNK_BYTES),
            None => CHUNK_BYTES,
        };
        match scanner.read_chunk(limit) {
            Ok(0) => {
                scanner.finish();
                return;
            }
            Ok(read) => {
                work += read as u64;
                scanner.consume(read);
            }
            Err(error) => {
                tracing::warn!(error = %error, "observability replay cannot read audit file");
                scanner.scan.unreadable = true;
                return;
            }
        }
    }
}

/// Open, seek and scan one **plain** day file, all on the calling (blocking)
/// thread. The read is bounded by the length seen at the open: bytes appended
/// while the pass runs are not this pass's history.
#[cfg(test)]
fn scan_plain(
    path: &Path,
    deadline: Instant,
    snapshot: Option<FileSnapshot>,
) -> std::io::Result<(FileScan, Vec<Vec<u8>>)> {
    scan_plain_with_window(path, deadline, snapshot, TAIL_BYTES, false)
}

fn scan_plain_with_window(
    path: &Path,
    deadline: Instant,
    snapshot: Option<FileSnapshot>,
    max_kept_bytes: u64,
    from_start: bool,
) -> std::io::Result<(FileScan, Vec<Vec<u8>>)> {
    let handle = open_sensitive_file_sync(path)?;
    let opened = handle.file().metadata()?;
    if let Some(snapshot) = snapshot
        && identity(&opened) != (snapshot.dev, snapshot.ino)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "the audit day file was replaced after the replay snapshot",
        ));
    }
    let len = opened.len();
    let start = if from_start {
        0
    } else {
        len.saturating_sub(TAIL_BYTES)
    };
    // Only bytes that existed at the snapshot are this pass's history.
    let end = snapshot.map_or(len, |snapshot| len.min(snapshot.len));
    let mut file = handle.file();
    file.seek(SeekFrom::Start(start))?;
    let mut scanner = LineScanner::with_max_bytes(file, start > 0, max_kept_bytes);
    scan_to_end(
        &mut scanner,
        deadline,
        Some(end.saturating_sub(start)),
        false,
    );
    let now_len = handle.file().metadata().map(|m| m.len()).unwrap_or(len);
    let mut scan = scanner.scan;
    // The writer kept going past the snapshot: a trailing half record is a
    // write in progress rather than corruption.
    scan.grew_beyond_snapshot = snapshot.is_some_and(|snapshot| now_len > snapshot.len);
    // A shorter file is a shorter history than the snapshot promised. The lines
    // up to the shorter end are still scanned; the pass is just not complete.
    scan.shrank_below_snapshot =
        snapshot.is_some_and(|snapshot| len < snapshot.len || now_len < snapshot.len);
    let lines = scanner.into_lines();
    if !scan.unreadable {
        handle.revalidate(path)?;
    }
    Ok((scan, lines))
}

/// Scan one plain usage-journal day file from byte 0 through the same
/// protected open, identity check and snapshot-length bound as an audit day
/// file, using `USAGE_DAY_MAX_BYTES` so a 64 MiB capped day plus its 512-byte
/// `day_cap` gap reserve never loses early records (R13-C-3).
pub(crate) fn scan_usage_day_file(
    path: &Path,
    deadline: Instant,
    snapshot: FileSnapshot,
) -> std::io::Result<(FileScan, Vec<Vec<u8>>)> {
    scan_plain_with_window(path, deadline, Some(snapshot), USAGE_DAY_MAX_BYTES, true)
}

/// Open, decode and scan one **compressed** day file on the calling (blocking)
/// thread, under the decoded work budget.
#[cfg(test)]
fn scan_compressed(
    path: &Path,
    deadline: Instant,
    snapshot: Option<FileSnapshot>,
) -> std::io::Result<(FileScan, Vec<Vec<u8>>)> {
    // `AuditDayFile` exposes no stored-length accessor, so the only length this
    // path can compare is the one `symlink_metadata` gives before the open (the
    // same observation the identity check uses). No new length is invented.
    let mut compressed_len = None;
    if let Some(snapshot) = snapshot
        && let Ok(metadata) = std::fs::symlink_metadata(path)
    {
        if identity(&metadata) != (snapshot.dev, snapshot.ino) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "the compressed audit day was replaced after the replay snapshot",
            ));
        }
        compressed_len = Some(metadata.len());
    }
    let day = crate::audit_day_file::AuditDayFile::open_path(
        path,
        crate::audit_day_file::OpenMode::Protected,
    )?;
    let reader = day.reader_from(0)?;
    let mut scanner = LineScanner::new(reader, false);
    scan_to_end(&mut scanner, deadline, Some(MAX_DECODED_WORK), true);
    let mut scan = scanner.scan;
    if let (Some(snapshot), Some(len)) = (snapshot, compressed_len) {
        scan.shrank_below_snapshot = len < snapshot.len;
    }
    let lines = scanner.into_lines();
    if !scan.unreadable {
        day.revalidate_current_path()?;
    }
    Ok((scan, lines))
}

/// Events applied under a single `ObservabilityStore` write lock during startup
/// replay before pruning once and yielding back to the async runtime.
const STORE_BATCH_SIZE: usize = 512;

/// Slim deserialization projection of `AuditEvent` used during startup
/// observability replay: validates the same required fields while skipping
/// giant `tool_args_redacted` JSON payloads with zero heap allocations.
fn into_compact_replay_event(row: ReplayAuditRow) -> CompactReplayEvent {
    CompactReplayEvent {
        timestamp: row.timestamp,
        provider: row.provider,
        model: row.model,
        route_model: row.route_model,
        route_canonical: row.route_canonical,
        upstream_provider_name: row.upstream_provider_name,
        upstream_model: row.upstream_model,
        tool_name: row.tool_name,
        decision_source: row.decision_source,
        final_action: row.final_action,
        enforced_outcome: row.enforced_outcome,
        latency_ms: row.latency_ms,
    }
}

struct CompactReplayEvent {
    timestamp: String,
    provider: String,
    model: String,
    route_model: String,
    route_canonical: String,
    upstream_provider_name: String,
    upstream_model: String,
    tool_name: String,
    decision_source: String,
    final_action: String,
    enforced_outcome: Option<crate::types::EnforcedOutcome>,
    latency_ms: u64,
}

enum BoundedLineRead {
    Eof,
    Deadline,
    DecodeBudget,
    Overlong { saw_newline: bool },
    Line { saw_newline: bool },
}

/// Read one newline-delimited line into the reused `buf` via `BufReader`
/// without allocating per-line buffers or exceeding `MAX_LINE_BYTES`, checking
/// `deadline` and `work_budget` on every buffer refill.
fn read_bounded_line<R: Read>(
    reader: &mut BufReader<R>,
    buf: &mut Vec<u8>,
    deadline: Instant,
    work: &mut u64,
    work_budget: Option<u64>,
    total_bytes: &mut u64,
) -> std::io::Result<BoundedLineRead> {
    buf.clear();
    let mut overlong = false;
    let mut read_any = false;
    loop {
        if Instant::now() >= deadline {
            return Ok(BoundedLineRead::Deadline);
        }
        if let Some(budget) = work_budget
            && *work >= budget
        {
            return Ok(BoundedLineRead::DecodeBudget);
        }
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if !read_any {
                return Ok(BoundedLineRead::Eof);
            }
            return Ok(if overlong {
                BoundedLineRead::Overlong { saw_newline: false }
            } else {
                BoundedLineRead::Line { saw_newline: false }
            });
        }
        let max_take = match work_budget {
            Some(budget) => usize::try_from(budget - *work)
                .unwrap_or(available.len())
                .min(available.len()),
            None => available.len(),
        };
        let slice = &available[..max_take];
        if let Some(nl) = slice.iter().position(|&b| b == b'\n') {
            let segment = &slice[..nl];
            let consumed = nl + 1;
            if !overlong {
                if buf.len().saturating_add(segment.len()) > MAX_LINE_BYTES {
                    overlong = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(segment);
                }
            }
            reader.consume(consumed);
            *work += consumed as u64;
            *total_bytes += consumed as u64;
            return Ok(if overlong {
                BoundedLineRead::Overlong { saw_newline: true }
            } else {
                BoundedLineRead::Line { saw_newline: true }
            });
        }
        if !overlong {
            if buf.len().saturating_add(slice.len()) > MAX_LINE_BYTES {
                overlong = true;
                buf.clear();
            } else {
                buf.extend_from_slice(slice);
            }
        }
        let consumed = slice.len();
        reader.consume(consumed);
        *work += consumed as u64;
        *total_bytes += consumed as u64;
        read_any = true;
    }
}

/// Discard bytes through the first `\n` (used when seeking into `TAIL_BYTES`
/// mid-line on a large plain file).
fn skip_partial_line<R: Read>(
    reader: &mut BufReader<R>,
    deadline: Instant,
    total_bytes: &mut u64,
) -> std::io::Result<bool> {
    loop {
        if Instant::now() >= deadline {
            return Ok(false);
        }
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(true);
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let consumed = nl + 1;
            reader.consume(consumed);
            *total_bytes += consumed as u64;
            return Ok(true);
        }
        let consumed = available.len();
        reader.consume(consumed);
        *total_bytes += consumed as u64;
    }
}

/// Stream-read and parse one plain audit day file on the blocking thread using
/// a single reused line buffer (no `Vec<Vec<u8>>` materialization).
fn stream_parse_plain(
    path: &Path,
    deadline: Instant,
    snapshot: FileSnapshot,
    newest_plain: bool,
) -> std::io::Result<(FileScan, Vec<CompactReplayEvent>)> {
    let handle = open_sensitive_file_sync(path)?;
    let opened = handle.file().metadata()?;
    if identity(&opened) != (snapshot.dev, snapshot.ino) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "the audit day file was replaced after the replay snapshot",
        ));
    }
    let len = opened.len();
    let start = len.saturating_sub(TAIL_BYTES);
    let end = len.min(snapshot.len);
    let mut file = handle.file();
    file.seek(SeekFrom::Start(start))?;

    let mut scan = FileScan {
        tail_window: start > 0,
        ..FileScan::default()
    };
    let mut reader = BufReader::with_capacity(CHUNK_BYTES, file.take(end.saturating_sub(start)));
    if start > 0 && !skip_partial_line(&mut reader, deadline, &mut scan.bytes)? {
        scan.deadline_hit = true;
    }

    let mut line_buf = Vec::with_capacity(4096);
    let mut events = Vec::new();
    let mut work = 0u64;
    let mut pending_unterminated_corrupt = false;

    if !scan.deadline_hit {
        loop {
            match read_bounded_line(
                &mut reader,
                &mut line_buf,
                deadline,
                &mut work,
                None,
                &mut scan.bytes,
            ) {
                Ok(BoundedLineRead::Eof) => break,
                Ok(BoundedLineRead::Deadline) => {
                    scan.deadline_hit = true;
                    break;
                }
                Ok(BoundedLineRead::DecodeBudget) => break,
                Ok(BoundedLineRead::Overlong { saw_newline }) => {
                    if saw_newline {
                        scan.skipped_long += 1;
                    }
                    if !saw_newline {
                        break;
                    }
                }
                Ok(BoundedLineRead::Line { saw_newline }) => {
                    while line_buf.last() == Some(&b'\r') {
                        line_buf.pop();
                    }
                    if !saw_newline && !line_buf.is_empty() {
                        scan.last_line_unterminated = true;
                    }
                    if !line_buf.is_empty() {
                        match serde_json::from_slice::<ReplayAuditRow>(&line_buf) {
                            Ok(row) => events.push(into_compact_replay_event(row)),
                            Err(_) => {
                                if !saw_newline {
                                    pending_unterminated_corrupt = true;
                                } else {
                                    scan.corrupt += 1;
                                }
                            }
                        }
                    }
                    if !saw_newline {
                        break;
                    }
                }
                Err(error) => {
                    tracing::warn!(error = %error, "observability replay cannot read audit file");
                    scan.unreadable = true;
                    break;
                }
            }
        }
    }

    let now_len = handle.file().metadata().map(|m| m.len()).unwrap_or(len);
    scan.grew_beyond_snapshot = now_len > snapshot.len;
    scan.shrank_below_snapshot = len < snapshot.len || now_len < snapshot.len;
    if pending_unterminated_corrupt
        && !(newest_plain && scan.last_line_unterminated && scan.grew_beyond_snapshot)
    {
        scan.corrupt += 1;
    }
    if !scan.unreadable {
        handle.revalidate(path)?;
    }
    Ok((scan, events))
}

/// Stream-decode and parse one compressed audit day file on the blocking thread
/// using a single reused line buffer and bounded `TAIL_BYTES` ring of parsed
/// events (never materializing raw `Vec<Vec<u8>>`).
fn stream_parse_compressed(
    path: &Path,
    deadline: Instant,
    snapshot: FileSnapshot,
) -> std::io::Result<(FileScan, Vec<CompactReplayEvent>)> {
    stream_parse_compressed_with_budget(path, deadline, snapshot, MAX_DECODED_WORK)
}

fn stream_parse_compressed_with_budget(
    path: &Path,
    deadline: Instant,
    snapshot: FileSnapshot,
    work_budget: u64,
) -> std::io::Result<(FileScan, Vec<CompactReplayEvent>)> {
    let mut compressed_len = None;
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if identity(&metadata) != (snapshot.dev, snapshot.ino) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "the compressed audit day was replaced after the replay snapshot",
            ));
        }
        compressed_len = Some(metadata.len());
    }
    let day = crate::audit_day_file::AuditDayFile::open_path(
        path,
        crate::audit_day_file::OpenMode::Protected,
    )?;
    let reader = day.reader_from(0)?;
    let mut reader = BufReader::with_capacity(CHUNK_BYTES, reader);
    let mut scan = FileScan::default();
    let mut line_buf = Vec::with_capacity(4096);
    let mut work = 0u64;
    let mut ring: VecDeque<(Option<CompactReplayEvent>, u64)> = VecDeque::new();
    let mut ring_bytes = 0u64;

    loop {
        match read_bounded_line(
            &mut reader,
            &mut line_buf,
            deadline,
            &mut work,
            Some(work_budget),
            &mut scan.bytes,
        ) {
            Ok(BoundedLineRead::Eof) => break,
            Ok(BoundedLineRead::Deadline) => {
                scan.deadline_hit = true;
                break;
            }
            Ok(BoundedLineRead::DecodeBudget) => {
                scan.prefix = true;
                break;
            }
            Ok(BoundedLineRead::Overlong { saw_newline }) => {
                if saw_newline {
                    scan.skipped_long += 1;
                }
                if !saw_newline {
                    break;
                }
            }
            Ok(BoundedLineRead::Line { saw_newline }) => {
                while line_buf.last() == Some(&b'\r') {
                    line_buf.pop();
                }
                if !saw_newline && !line_buf.is_empty() {
                    scan.last_line_unterminated = true;
                }
                if !line_buf.is_empty() {
                    let line_len = line_buf.len() as u64;
                    if line_len > TAIL_BYTES {
                        scan.tail_window = true;
                    } else {
                        while ring_bytes + line_len > TAIL_BYTES {
                            let Some((_, old_len)) = ring.pop_front() else {
                                break;
                            };
                            ring_bytes -= old_len;
                            scan.tail_window = true;
                        }
                        let parsed = serde_json::from_slice::<ReplayAuditRow>(&line_buf)
                            .ok()
                            .map(into_compact_replay_event);
                        ring_bytes += line_len;
                        ring.push_back((parsed, line_len));
                    }
                }
                if !saw_newline {
                    break;
                }
            }
            Err(error) => {
                tracing::warn!(error = %error, "observability replay cannot read audit file");
                scan.unreadable = true;
                break;
            }
        }
    }

    if let Some(len) = compressed_len {
        scan.shrank_below_snapshot = len < snapshot.len;
    }
    if !scan.unreadable {
        day.revalidate_current_path()?;
    }

    let mut events = Vec::with_capacity(ring.len());
    for (parsed, _) in ring {
        match parsed {
            Some(event) => events.push(event),
            None => scan.corrupt += 1,
        }
    }
    Ok((scan, events))
}

/// Stream-read and parse one file on a blocking thread, then ingest its compact
/// events in coalesced batches on the async side.
#[allow(clippy::too_many_arguments)]
async fn ingest_file(
    store: &Arc<RwLock<ObservabilityStore>>,
    path: &Path,
    source: NySource,
    deadline: Instant,
    event_room: u64,
    snapshot: FileSnapshot,
    generation: u64,
    newest_plain: bool,
) -> FileScan {
    let unreadable = FileScan {
        unreadable: true,
        ..FileScan::default()
    };
    let owned = path.to_owned();
    let scanned = tokio::task::spawn_blocking(move || match source {
        NySource::Plain => stream_parse_plain(&owned, deadline, snapshot, newest_plain),
        NySource::Compressed => stream_parse_compressed(&owned, deadline, snapshot),
    })
    .await;
    let (mut scan, events) = match scanned {
        Ok(Ok(scanned)) => scanned,
        Ok(Err(error)) => {
            tracing::warn!(
                path = ?path,
                error = %error,
                "observability replay cannot read audit file"
            );
            return unreadable;
        }
        Err(_) => return unreadable,
    };
    if scan.unreadable {
        return unreadable;
    }

    for chunk in events.chunks(STORE_BATCH_SIZE) {
        if Instant::now() >= deadline {
            scan.deadline_hit = true;
            break;
        }
        tokio::task::yield_now().await;
        let mut guard = store.write().await;
        if !guard.replay_generation_is(generation) {
            // A later pass began: this pass applies nothing more.
            break;
        }
        for item in chunk {
            if scan.ingested >= event_room {
                scan.event_budget_hit = true;
                break;
            }
            guard.ingest_replay_parts_deferred(
                &item.timestamp,
                &item.provider,
                &item.model,
                &item.route_model,
                &item.route_canonical,
                &item.upstream_provider_name,
                &item.upstream_model,
                &item.tool_name,
                &item.decision_source,
                &item.final_action,
                item.enforced_outcome,
                item.latency_ms,
            );
            scan.ingested += 1;
        }
        guard.prune_now();
        drop(guard);
        if scan.event_budget_hit {
            break;
        }
    }
    scan
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The proxy's shape: capture the snapshot first, then replay it. The pins
    /// use this so every one of them exercises the snapshot bound.
    async fn ingest_audit_jsonl(
        store: &Arc<RwLock<ObservabilityStore>>,
        audit_dir: &Path,
        max_age: Duration,
    ) {
        let snapshot = capture_replay_snapshot(audit_dir);
        super::ingest_audit_jsonl(store, snapshot, max_age).await;
    }

    /// The same shape with an explicit deadline. The tail-window pin writes
    /// more than the real 64 MiB `TAIL_BYTES`, so it must not depend on how
    /// fast the runner parses that many bytes: the real 30 s limit is pinned
    /// elsewhere.
    async fn ingest_audit_jsonl_with_deadline(
        store: &Arc<RwLock<ObservabilityStore>>,
        audit_dir: &Path,
        max_age: Duration,
        budget: Duration,
    ) {
        let snapshot = capture_replay_snapshot(audit_dir);
        let generation = store.write().await.begin_replay_pass();
        let status = replay_pass(
            store,
            &snapshot,
            max_age,
            Instant::now() + budget,
            generation,
            &|_| {},
            &|| false,
        )
        .await;
        let _ = store
            .write()
            .await
            .set_replay_status_for(generation, status);
    }
    use crate::types::AuditEvent;
    use std::path::PathBuf;
    use uuid::Uuid;

    fn make_event_json(provider: &str, action: &str) -> String {
        use chrono::Utc;
        serde_json::to_string(&AuditEvent {
            allocation_id: None,
            allocation_displaced_flag_reason: None,
            allocation_observation_status: None,
            timestamp: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            event_id: Uuid::new_v4(),
            session_id: "test".to_string(),
            trace_id: None,
            provider: provider.to_string(),
            model: "gpt-4".to_string(),
            tool_name: "bash".to_string(),
            tool_args_redacted: serde_json::json!({}),
            heuristic_result: "none".to_string(),
            judge_result: None,
            chain_result: None,
            final_action: action.to_string(),
            risk_level: "low".to_string(),
            latency_ms: 0,
            judge_reasoning: None,
            judge_concerns: None,
            judge_suggestions: None,
            wire_format: String::new(),
            upstream_provider_name: String::new(),
            upstream_provider_endpoint: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
            judge_provider_name: None,
            judge_model: None,
            judge_endpoint: None,
            judge_attempt_count: 0,
            self_consistency_attempt_count: 0,
            judge_latency_ms: None,
            judge_timeout_ms: None,
            judge_provider_count: None,
            decision_source: String::new(),
            judge_routing_reason: None,
            judge_skip_reason: None,
            ..Default::default()
        })
        .unwrap()
    }

    #[tokio::test]
    async fn replay_reads_valid_lines() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let file_path = dir.path().join("audit-test.jsonl");
        let content = format!(
            "{}\n{}\n{}\n",
            make_event_json("openai", "allow"),
            make_event_json("anthropic", "deny"),
            make_event_json("openai", "allow"),
        );
        crate::sensitive_file::write_protected_file_sync(&file_path, content.as_bytes()).unwrap();

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;

        let overview = store.read().await.get_overview(1440);
        assert_eq!(overview.total_calls, 3);
    }

    #[tokio::test]
    async fn replay_skips_corrupt_lines() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let file_path = dir.path().join("audit-test.jsonl");
        let content = format!(
            "{}\nTHIS IS NOT JSON\n{}\n",
            make_event_json("openai", "allow"),
            make_event_json("anthropic", "deny"),
        );
        crate::sensitive_file::write_protected_file_sync(&file_path, content.as_bytes()).unwrap();

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;

        let overview = store.read().await.get_overview(1440);
        assert_eq!(overview.total_calls, 2);
    }

    #[tokio::test]
    async fn replay_skips_old_files() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let file_path = dir.path().join("audit-test.jsonl");
        crate::sensitive_file::write_protected_file_sync(
            &file_path,
            make_event_json("openai", "allow").as_bytes(),
        )
        .unwrap();

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(0)).await;

        let overview = store.read().await.get_overview(1440);
        assert_eq!(overview.total_calls, 0);
    }

    #[tokio::test]
    async fn replay_empty_directory() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;
        let overview = store.read().await.get_overview(1440);
        assert_eq!(overview.total_calls, 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn replay_skips_symlinked_audit_files() {
        use std::os::unix::fs::symlink;

        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let target = dir.path().join("outside.jsonl");
        let linked = dir.path().join("audit-linked.jsonl");
        crate::sensitive_file::write_protected_file_sync(
            &target,
            make_event_json("openai", "allow").as_bytes(),
        )
        .unwrap();
        symlink(&target, &linked).unwrap();

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;

        let overview = store.read().await.get_overview(1440);
        assert_eq!(overview.total_calls, 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn replay_rejects_audit_path_replaced_after_metadata_check() {
        use std::os::unix::fs::symlink;

        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let file_path = dir.path().join("audit-replaced.jsonl");
        let replacement_target = dir.path().join("replacement-target.jsonl");
        crate::sensitive_file::write_protected_file_sync(
            &file_path,
            make_event_json("openai", "allow").as_bytes(),
        )
        .unwrap();
        crate::sensitive_file::write_protected_file_sync(
            &replacement_target,
            make_event_json("anthropic", "deny").as_bytes(),
        )
        .unwrap();

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl_inner_with_hook(
            &store,
            dir.path(),
            Duration::from_secs(86400),
            |path| {
                std::fs::remove_file(path).unwrap();
                symlink(&replacement_target, path).unwrap();
            },
        )
        .await;

        let overview = store.read().await.get_overview(1440);
        assert_eq!(overview.total_calls, 0);
    }

    #[tokio::test]
    async fn replay_skips_oversized_audit_files() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let file_path = dir.path().join("audit-oversized.jsonl");
        // One line over the per-line cap (the old rule refused the whole file
        // over 16 MiB; a large file is now streamed and only a line over
        // MAX_LINE_BYTES is skipped).
        let content = vec![b'x'; MAX_LINE_BYTES + 1];
        crate::sensitive_file::write_protected_file_sync(&file_path, &content).unwrap();

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;

        let overview = store.read().await.get_overview(1440);
        assert_eq!(overview.total_calls, 0);
    }

    #[tokio::test]
    async fn replay_missing_directory() {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(
            &store,
            &PathBuf::from("/tmp/nonexistent-dir-12345"),
            Duration::from_secs(86400),
        )
        .await;
        let overview = store.read().await.get_overview(1440);
        assert_eq!(overview.total_calls, 0);
    }

    // -----------------------------------------------------------------
    // Bounded replay (restart #6): the newest days first, a tail window
    // instead of a 16 MiB refusal, a bounded line cap, and a status the
    // dashboard can show. Every fixture here is synthetic, in a private
    // temp dir.
    // -----------------------------------------------------------------

    /// A record time well inside every replay window these tests use (one
    /// hour ago), so a fixture never ages out of `max_age` as the calendar
    /// moves on. A test that needs an old record computes one older than
    /// `max_age` instead of writing a calendar date.
    fn recent_timestamp() -> String {
        (chrono::Utc::now() - chrono::Duration::hours(1))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string()
    }

    /// A small, fully-defaulted event with a known id.
    fn event_with_id(event_id: Uuid) -> AuditEvent {
        AuditEvent {
            timestamp: recent_timestamp(),
            event_id,
            session_id: "bounded".to_string(),
            provider: "openai".to_string(),
            model: "gpt-4".to_string(),
            tool_name: "bash".to_string(),
            heuristic_result: "none".to_string(),
            final_action: "allow".to_string(),
            risk_level: "low".to_string(),
            ..Default::default()
        }
    }

    fn line_of(event: &AuditEvent) -> Vec<u8> {
        let mut line = serde_json::to_vec(event).unwrap();
        line.push(b'\n');
        line
    }

    fn day_with_bytes(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        crate::sensitive_file::write_protected_file_sync(&path, bytes).unwrap();
        path
    }

    /// Append bytes to a file in place (same object), the way an append-only
    /// audit writer does: `std::fs::write` would replace the object.
    fn append_in_place(path: &Path, bytes: &[u8]) {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .expect("open the day file for append");
        file.write_all(bytes).expect("append the record");
        file.sync_all().expect("sync the appended record");
    }

    async fn status(store: &Arc<RwLock<ObservabilityStore>>) -> ReplayStatus {
        store.read().await.replay_status().clone()
    }

    async fn reasons_of(store: &Arc<RwLock<ObservabilityStore>>) -> Vec<&'static str> {
        store.read().await.replay_status().reasons().collect()
    }

    async fn total_calls(store: &Arc<RwLock<ObservabilityStore>>) -> u64 {
        store.read().await.get_overview(1440).total_calls
    }

    /// Pin 1: a busy 40 MiB day (well under the 64 MiB tail window) is restored
    /// whole, and the status says so.
    #[tokio::test]
    async fn a_forty_mib_day_is_restored_whole_and_reported_complete() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let sample = serde_json::to_vec(&event_with_id(Uuid::new_v4())).unwrap();
        let per_line = sample.len() + 1;
        let lines = (40 * 1024 * 1024) / per_line + 1;
        let mut bytes = Vec::with_capacity(lines * per_line);
        for _ in 0..lines {
            bytes.extend_from_slice(&line_of(&event_with_id(Uuid::new_v4())));
        }
        assert!(bytes.len() > 40 * 1024 * 1024, "the pin needs 40 MiB");
        day_with_bytes(dir.path(), "audit-2026-11-01.jsonl", &bytes);

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;

        assert_eq!(total_calls(&store).await, lines as u64);
        assert!(
            status(&store).await.is_complete(),
            "{:?}",
            reasons_of(&store).await
        );
    }

    /// Pin 2: a day over the 64 MiB window is read from a line boundary: the
    /// newest event is restored, the oldest is not, nothing is corrupt, and the
    /// status is partial with `tail_window`.
    #[tokio::test]
    async fn a_day_over_the_tail_window_is_restored_from_a_line_boundary() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let oldest = Uuid::new_v4();
        let newest = Uuid::new_v4();
        let filler = line_of(&event_with_id(Uuid::new_v4()));
        let mut bytes = line_of(&event_with_id(oldest));
        let mut lines_total = 1usize;
        while bytes.len() <= (TAIL_BYTES as usize) + filler.len() * 2 {
            bytes.extend_from_slice(&filler);
            lines_total += 1;
        }
        bytes.extend_from_slice(&line_of(&event_with_id(newest)));
        lines_total += 1;
        day_with_bytes(dir.path(), "audit-2026-11-02.jsonl", &bytes);

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        // A generous deadline: this pin is about the tail window, not about how
        // fast the runner parses more than 64 MiB.
        ingest_audit_jsonl_with_deadline(
            &store,
            dir.path(),
            Duration::from_secs(86400),
            Duration::from_secs(600),
        )
        .await;

        let total = total_calls(&store).await;
        assert!(total > 0, "the window must restore the newest events");
        assert!(
            (total as usize) < lines_total,
            "the oldest event is outside the window: {total} of {lines_total}"
        );
        // A half line at the window start would be a corrupt line; the boundary
        // skip prevents it, and nothing else is partial.
        assert_eq!(reasons_of(&store).await, vec![REPLAY_REASON_TAIL_WINDOW]);
    }

    /// Pin 3 (unit): the accumulator never grows past the line cap, and a line
    /// over it is marked skipped rather than buffered.
    #[test]
    fn the_line_accumulator_never_grows_past_the_cap() {
        struct Endless;
        impl Read for Endless {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                buffer.fill(b'a');
                Ok(buffer.len())
            }
        }
        let mut scanner = LineScanner::new(Endless, false);
        let mut fed = 0usize;
        while fed <= MAX_LINE_BYTES + CHUNK_BYTES {
            let read = scanner.read_chunk(CHUNK_BYTES).unwrap();
            fed += read;
            scanner.consume(read);
            assert!(
                scanner.current.len() <= MAX_LINE_BYTES,
                "{} bytes accumulated",
                scanner.current.len()
            );
        }
        assert!(scanner.overlong, "the over-long line must be marked");
    }

    /// Pin 3 (end to end): a line 1 MiB over the cap between normal lines is
    /// skipped and counted, its neighbours are restored, and the status is
    /// partial with `line_too_long` and one row for it.
    #[tokio::test]
    async fn an_overlong_line_is_skipped_and_counted() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let before = Uuid::new_v4();
        let after = Uuid::new_v4();
        let mut bytes = line_of(&event_with_id(before));
        bytes.extend(std::iter::repeat_n(b'x', MAX_LINE_BYTES + 1024 * 1024));
        bytes.push(b'\n');
        bytes.extend_from_slice(&line_of(&event_with_id(after)));
        day_with_bytes(dir.path(), "audit-2026-11-03.jsonl", &bytes);

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;

        let snapshot = store.read().await;
        assert_eq!(
            snapshot.get_overview(1440).total_calls,
            2,
            "the line before and the line after the over-long one are restored"
        );
        drop(snapshot);
        assert_eq!(reasons_of(&store).await, vec![REPLAY_REASON_LINE_TOO_LONG]);
        let status = status(&store).await;
        assert_eq!(status.rows(REPLAY_REASON_LINE_TOO_LONG), Some(1));
        assert_eq!(status.rows(REPLAY_REASON_CORRUPT_LINE), None);
    }

    /// #21654: rows written before the audit's argument cap hold a whole file
    /// `content` (up to 3.1 MB on the owner's machine). Such a row is under the
    /// 4 MiB line cap, so it is restored and the pass stays complete.
    #[tokio::test]
    async fn a_three_megabyte_row_from_before_the_argument_cap_is_restored() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let mut big = event_with_id(Uuid::new_v4());
        big.tool_name = "write_file".into();
        big.tool_args_redacted = serde_json::json!({
            "path": "src/generated.rs",
            "content": "x".repeat(3_100_000),
        });
        let mut bytes = line_of(&event_with_id(Uuid::new_v4()));
        let big_line = line_of(&big);
        assert!(
            big_line.len() > 3_000_000 && big_line.len() < MAX_LINE_BYTES,
            "{} bytes",
            big_line.len()
        );
        bytes.extend_from_slice(&big_line);
        bytes.extend_from_slice(&line_of(&event_with_id(Uuid::new_v4())));
        day_with_bytes(dir.path(), "audit-2026-11-03.jsonl", &bytes);

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;

        assert_eq!(total_calls(&store).await, 3, "the 3 MB row comes back");
        let status = status(&store).await;
        assert!(
            status.is_complete(),
            "{:?}",
            status.reasons().collect::<Vec<_>>()
        );
        assert_eq!(status.rows(REPLAY_REASON_LINE_TOO_LONG), None);
    }

    /// The counted reasons sum over files, and zero rows record nothing.
    #[tokio::test]
    async fn skipped_and_corrupt_rows_are_counted_across_files() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let overlong = {
            let mut line = vec![b'x'; MAX_LINE_BYTES + 1];
            line.push(b'\n');
            line
        };
        let mut older = line_of(&event_with_id(Uuid::new_v4()));
        older.extend_from_slice(&overlong);
        older.extend_from_slice(b"{not json\n");
        older.extend_from_slice(&line_of(&event_with_id(Uuid::new_v4())));
        day_with_bytes(dir.path(), "audit-2026-11-02.jsonl", &older);
        let mut newer = overlong.clone();
        newer.extend_from_slice(&overlong);
        newer.extend_from_slice(&line_of(&event_with_id(Uuid::new_v4())));
        day_with_bytes(dir.path(), "audit-2026-11-03.jsonl", &newer);

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;

        assert_eq!(total_calls(&store).await, 3);
        let status = status(&store).await;
        assert_eq!(status.rows(REPLAY_REASON_LINE_TOO_LONG), Some(3));
        assert_eq!(status.rows(REPLAY_REASON_CORRUPT_LINE), Some(1));
        assert_eq!(
            reasons_of(&store).await,
            vec![REPLAY_REASON_CORRUPT_LINE, REPLAY_REASON_LINE_TOO_LONG]
        );

        let mut none = ReplayStatus::complete();
        none.note_rows(REPLAY_REASON_LINE_TOO_LONG, 0);
        assert!(none.is_complete(), "zero rows is not a reason");
        assert_eq!(none.rows(REPLAY_REASON_LINE_TOO_LONG), None);
    }

    /// Pin 4: newest first. The pass is stopped after the first file, the newest
    /// day is the one that was ingested, and the status is partial `deadline`.
    #[tokio::test]
    async fn the_newest_day_is_replayed_first_and_a_stop_marks_the_pass_partial() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        // The newest day holds three events and the older one a single event, so
        // the count says WHICH day was read: stopping after the first file must
        // leave three, not one.
        let newest: Vec<u8> = (0..3)
            .flat_map(|_| line_of(&event_with_id(Uuid::new_v4())))
            .collect();
        day_with_bytes(dir.path(), "audit-2026-11-05.jsonl", &newest);
        day_with_bytes(
            dir.path(),
            "audit-2026-11-04.jsonl",
            &line_of(&event_with_id(Uuid::new_v4())),
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let seen = std::sync::atomic::AtomicUsize::new(0);
        let hook = |_: &Path| {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        };
        let stop = || seen.load(std::sync::atomic::Ordering::SeqCst) >= 1;
        let deadline = Instant::now() + REPLAY_TIMEOUT;
        let snapshot = capture_replay_snapshot(dir.path());
        let generation = store.write().await.begin_replay_pass();
        let status = replay_pass(
            &store,
            &snapshot,
            Duration::from_secs(86400),
            deadline,
            generation,
            &hook,
            &stop,
        )
        .await;

        let snapshot = store.read().await;
        assert_eq!(
            snapshot.get_overview(1440).total_calls,
            3,
            "the newest day must be replayed first"
        );
        drop(snapshot);
        assert!(!status.is_complete());
        assert_eq!(
            status.reasons().collect::<Vec<_>>(),
            vec![REPLAY_REASON_DEADLINE]
        );
    }

    /// Pin 6: a day that has both a plain and a compressed file is replayed
    /// once, from the plain file, with no duplicate events.
    #[tokio::test]
    async fn a_day_with_its_plain_file_is_replayed_once() {
        use std::io::Cursor;
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        day_with_bytes(
            dir.path(),
            "audit-2026-11-06.jsonl",
            &line_of(&event_with_id(Uuid::new_v4())),
        );
        let payload = line_of(&event_with_id(Uuid::new_v4()));
        let mut compressed = Vec::new();
        crate::audit_day_file::write_block_gzip(&mut Cursor::new(payload), &mut compressed)
            .unwrap();
        day_with_bytes(dir.path(), "audit-2026-11-06.jsonl.gz", &compressed);

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;

        let snapshot = store.read().await;
        assert!(
            snapshot.get_overview(1440).total_calls == 1,
            "the plain day is the record; the .gz is skipped"
        );
        drop(snapshot);
        assert!(
            status(&store).await.is_complete(),
            "{:?}",
            reasons_of(&store).await
        );
    }

    /// Pin 5: a compressed day over 16 MiB decoded (under the work budget) is
    /// replayed whole, and a decode that exhausts the work budget is a prefix:
    /// partial `decode_budget`.
    #[tokio::test]
    async fn a_compressed_day_over_sixteen_mib_decodes_and_a_budget_stop_is_a_prefix() {
        use std::io::Cursor;
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let sample = serde_json::to_vec(&event_with_id(Uuid::new_v4())).unwrap();
        let lines = (17 * 1024 * 1024) / (sample.len() + 1) + 8;
        let mut payload = Vec::with_capacity(lines * (sample.len() + 1));
        for _ in 0..lines {
            payload.extend_from_slice(&line_of(&event_with_id(Uuid::new_v4())));
        }
        assert!(payload.len() > 17 * 1024 * 1024);
        let mut compressed = Vec::new();
        crate::audit_day_file::write_block_gzip(&mut Cursor::new(payload), &mut compressed)
            .unwrap();
        day_with_bytes(dir.path(), "audit-2026-11-07.jsonl.gz", &compressed);

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;
        assert!(total_calls(&store).await > 0);
        assert!(
            status(&store).await.is_complete(),
            "{:?}",
            reasons_of(&store).await
        );

        // The same scanner with the work budget: it stops before EOF and says
        // the result is a prefix.
        struct Endless;
        impl Read for Endless {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                buffer.fill(b'a');
                Ok(buffer.len())
            }
        }
        let mut scanner = LineScanner::new(Endless, false);
        let deadline = Instant::now() + REPLAY_TIMEOUT;
        scan_to_end(&mut scanner, deadline, Some(CHUNK_BYTES as u64), true);
        assert!(scanner.scan.prefix, "a budget stop is a prefix");
        assert!(
            scanner
                .scan
                .reasons()
                .contains(&REPLAY_REASON_DECODE_BUDGET)
        );
    }

    /// Pin 7a (amendment r2): the deadline holds while one endless line is
    /// consumed, because the check and the yield run per chunk read, not per
    /// 4096 complete lines. Both the plain and the decoded path use the same
    /// scanner, so both are covered here.
    #[tokio::test]
    async fn the_deadline_holds_while_an_endless_line_streams() {
        // Endless as far as a 1 s deadline can tell: it streams one line until
        // well past the deadline and only then ends. A scan that ignored the
        // deadline therefore fails the assertions below instead of hanging
        // the test run (replay gate r1, mutation R8).
        struct Endless {
            until: Instant,
        }
        impl Read for Endless {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if Instant::now() >= self.until {
                    return Ok(0);
                }
                buffer.fill(b'a');
                Ok(buffer.len())
            }
        }
        for work_limit in [None, Some(MAX_DECODED_WORK)] {
            let started = Instant::now();
            let reader = Endless {
                until: started + Duration::from_secs(10),
            };
            let mut scanner = LineScanner::new(reader, false);
            scan_to_end(
                &mut scanner,
                started + Duration::from_secs(1),
                work_limit,
                work_limit.is_some(),
            );
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_secs(2),
                "the pass overran its deadline: {elapsed:?}"
            );
            assert!(scanner.scan.deadline_hit, "{work_limit:?}");
            assert!(scanner.scan.bytes > 0);
            assert!(
                scanner.scan.reasons().contains(&REPLAY_REASON_DEADLINE),
                "{work_limit:?}"
            );
        }
    }

    // -----------------------------------------------------------------
    // Amendment r4: a pre-live snapshot bounds the pass, the in-progress
    // line is judged by growth, and a superseded pass applies nothing.
    // -----------------------------------------------------------------

    /// Amendment r3 item 1: the scan entry points are plain `fn`s, so a file's
    /// open, seek and scan can only run on a blocking thread.
    /// The shape of one whole-file scan; the pin below proves it is a plain `fn`.
    type ScanFn =
        fn(&Path, Instant, Option<FileSnapshot>) -> std::io::Result<(FileScan, Vec<Vec<u8>>)>;

    #[test]
    fn the_scan_entry_points_are_blocking_fns() {
        let _: fn(&mut LineScanner<std::fs::File>, Instant, Option<u64>, bool) = scan_to_end;
        let _: ScanFn = scan_plain;
        let _: ScanFn = scan_compressed;
    }

    /// r4 pin 1: a record with a timestamp in the future, present before the
    /// snapshot, is history and is ingested exactly once (no timestamp filter).
    #[tokio::test]
    async fn a_future_timestamped_record_present_before_the_snapshot_is_ingested_once() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let mut event = event_with_id(Uuid::new_v4());
        event.timestamp = (chrono::Utc::now() + chrono::Duration::days(365))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        day_with_bytes(dir.path(), "audit-2026-11-11.jsonl", &line_of(&event));

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;

        assert_eq!(total_calls(&store).await, 1, "history, once");
        assert!(
            status(&store).await.is_complete(),
            "{:?}",
            reasons_of(&store).await
        );
    }

    /// r4 pin 2: a line appended after the snapshot is not replayed.
    #[tokio::test]
    async fn a_line_appended_after_the_snapshot_is_not_replayed() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("audit-2026-11-12.jsonl");
        let first = line_of(&event_with_id(Uuid::new_v4()));
        day_with_bytes(dir.path(), "audit-2026-11-12.jsonl", &first);
        let snapshot = capture_replay_snapshot(dir.path());
        assert_eq!(
            snapshot.get("audit-2026-11-12.jsonl").map(|day| day.len),
            Some(first.len() as u64)
        );

        // The writer adds a second record after the snapshot was taken, in
        // place (same object, the way an append-only audit writer does).
        let mut grown = first.clone();
        grown.extend_from_slice(&line_of(&event_with_id(Uuid::new_v4())));
        append_in_place(&path, &grown[first.len()..]);

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        super::ingest_audit_jsonl(&store, snapshot, Duration::from_secs(86400)).await;

        assert_eq!(
            total_calls(&store).await,
            1,
            "only the bytes that existed at the snapshot"
        );
    }

    /// r4 pin 3: a file replaced after the snapshot (a new inode) is refused.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_day_file_replaced_after_the_snapshot_is_unreadable() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("audit-2026-11-13.jsonl");
        let original = line_of(&event_with_id(Uuid::new_v4()));
        day_with_bytes(dir.path(), "audit-2026-11-13.jsonl", &original);
        // Pin the old object so the filesystem cannot hand its inode to the
        // replacement: the new file is then a genuinely different object.
        let pinned = path.with_extension("pinned");
        std::fs::hard_link(&path, &pinned).unwrap();
        let snapshot = capture_replay_snapshot(dir.path());

        // A different object at the same name.
        std::fs::remove_file(&path).unwrap();
        day_with_bytes(
            dir.path(),
            "audit-2026-11-13.jsonl",
            &line_of(&event_with_id(Uuid::new_v4())),
        );

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        super::ingest_audit_jsonl(&store, snapshot, Duration::from_secs(86400)).await;

        assert_eq!(
            total_calls(&store).await,
            0,
            "a replaced file is not replayed"
        );
        assert_eq!(
            reasons_of(&store).await,
            vec![REPLAY_REASON_UNREADABLE_FILE]
        );
    }

    /// r4 pin 4: a trailing line with no newline is ingested when it parses, is
    /// in progress when the writer kept going past the snapshot, and is corrupt
    /// when the file has not grown since.
    #[tokio::test]
    async fn an_unterminated_trailing_line_is_judged_by_growth() {
        // (a) Complete JSON without a trailing newline: ingested.
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let mut complete = line_of(&event_with_id(Uuid::new_v4()));
        complete.pop(); // drop the newline only
        day_with_bytes(dir.path(), "audit-2026-11-14.jsonl", &complete);
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;
        assert_eq!(total_calls(&store).await, 1, "a complete record is history");
        assert!(
            reasons_of(&store).await.is_empty(),
            "{:?}",
            reasons_of(&store).await
        );

        // (b) Half a record at the end, and the writer kept going: in progress.
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("audit-2026-11-15.jsonl");
        let mut stable = line_of(&event_with_id(Uuid::new_v4()));
        stable.extend_from_slice(format!("{{\"timestamp\":\"{}\"", recent_timestamp()).as_bytes());
        day_with_bytes(dir.path(), "audit-2026-11-15.jsonl", &stable);
        let snapshot = capture_replay_snapshot(dir.path());
        let mut grown = stable.clone();
        grown.extend_from_slice(b",\"event_id\":\"half");
        append_in_place(&path, &grown[stable.len()..]);
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        super::ingest_audit_jsonl(&store, snapshot, Duration::from_secs(86400)).await;
        assert_eq!(total_calls(&store).await, 1, "the complete record is kept");
        assert!(
            reasons_of(&store).await.is_empty(),
            "a line the writer is still writing is not corruption: {:?}",
            reasons_of(&store).await
        );

        // (c) The same half record, but the file has not grown: stable corruption.
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        day_with_bytes(dir.path(), "audit-2026-11-16.jsonl", &stable);
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;
        assert_eq!(total_calls(&store).await, 1);
        assert_eq!(reasons_of(&store).await, vec![REPLAY_REASON_CORRUPT_LINE]);
    }

    /// r4 pin 5: a pass superseded by a newer one applies no events and does not
    /// overwrite the newer pass's status.
    #[tokio::test]
    async fn a_superseded_pass_applies_no_events_and_no_status() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        day_with_bytes(
            dir.path(),
            "audit-2026-11-17.jsonl",
            &line_of(&event_with_id(Uuid::new_v4())),
        );
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let snapshot = capture_replay_snapshot(dir.path());
        let stale_generation = store.write().await.begin_replay_pass();
        let newer_generation = store.write().await.begin_replay_pass();
        assert!(newer_generation > stale_generation);

        // The delayed pass 1 finishes now: it must apply nothing.
        let deadline = Instant::now() + REPLAY_TIMEOUT;
        let stale_status = replay_pass(
            &store,
            &snapshot,
            Duration::from_secs(86400),
            deadline,
            stale_generation,
            &|_| {},
            &|| false,
        )
        .await;
        assert!(
            !store
                .write()
                .await
                .set_replay_status_for(stale_generation, stale_status)
        );
        assert_eq!(
            total_calls(&store).await,
            0,
            "a superseded pass applies no events"
        );
        assert!(
            status(&store).await.is_complete(),
            "and it does not overwrite the pass that owns the generation"
        );

        // The owning pass can still set its own status.
        assert!(store.write().await.set_replay_status_for(
            newer_generation,
            ReplayStatus::partial(REPLAY_REASON_LINE_TOO_LONG)
        ));
        assert_eq!(reasons_of(&store).await, vec![REPLAY_REASON_LINE_TOO_LONG]);
    }

    fn usage_oldest() -> chrono::NaiveDate {
        chrono::NaiveDate::from_ymd_opt(2026, 11, 1).unwrap()
    }

    fn usage_day(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        crate::sensitive_file::write_protected_file_sync(&path, b"{}\n").unwrap();
        path
    }

    #[test]
    fn usage_and_audit_candidates_are_disjoint_and_exact() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let names = [
            "usage-2026-11-03.jsonl",
            "audit-2026-11-03.jsonl",
            "usage-2026-13-40.jsonl",
            "usage-2026-11-3.jsonl",
            "usage-+2026-11-03.jsonl",
            "usage-2026-11-03.jsonl.zst",
            "usage-2026-11-03.jsonl.tmp",
            "audit-2026-11-03.jsonl.zst",
        ];
        for name in names {
            usage_day(dir.path(), name);
        }

        let usage = capture_usage_snapshot(dir.path(), usage_oldest());
        let audit = capture_replay_snapshot(dir.path());
        for name in names {
            assert_eq!(
                usage.get(name).is_some(),
                name == "usage-2026-11-03.jsonl",
                "usage snapshot: {name}"
            );
            assert_eq!(
                audit.get(name).is_some(),
                name == "audit-2026-11-03.jsonl",
                "audit snapshot: {name}"
            );
        }
        assert_eq!(usage.files(), 1);
        assert_eq!(audit.files(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_usage_snapshot_skips_links_non_files_and_days_before_the_oldest() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        usage_day(dir.path(), "usage-2026-11-03.jsonl");
        usage_day(dir.path(), "usage-2026-10-30.jsonl");
        let target = dir.path().join("target.jsonl");
        crate::sensitive_file::write_protected_file_sync(&target, b"{}\n").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("usage-2026-11-04.jsonl")).unwrap();
        crate::sensitive_file::create_private_directory(&dir.path().join("usage-2026-11-05.jsonl"))
            .unwrap();

        let snapshot = capture_usage_snapshot(dir.path(), usage_oldest());
        assert!(snapshot.get("usage-2026-11-03.jsonl").is_some());
        for name in [
            "usage-2026-10-30.jsonl",
            "usage-2026-11-04.jsonl",
            "usage-2026-11-05.jsonl",
        ] {
            assert!(snapshot.get(name).is_none(), "{name} is not a candidate");
        }
        assert_eq!(snapshot.files(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_usage_day_replaced_after_the_snapshot_is_refused() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let name = "usage-2026-11-03.jsonl";
        let path = usage_day(dir.path(), name);
        let pinned = path.with_extension("pinned");
        std::fs::hard_link(&path, &pinned).unwrap();
        let snapshot = capture_usage_snapshot(dir.path(), usage_oldest());
        let day = *snapshot.get(name).unwrap();

        std::fs::remove_file(&path).unwrap();
        crate::sensitive_file::write_protected_file_sync(&path, b"replacement\n").unwrap();

        let error =
            scan_usage_day_file(&path, Instant::now() + Duration::from_secs(5), day).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn a_usage_line_appended_after_the_snapshot_is_not_read() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let name = "usage-2026-11-03.jsonl";
        let path = dir.path().join(name);
        let first = b"{\"kind\":\"start\"}\n";
        crate::sensitive_file::write_protected_file_sync(&path, first).unwrap();
        let snapshot = capture_usage_snapshot(dir.path(), usage_oldest());
        let day = *snapshot.get(name).unwrap();

        append_in_place(&path, b"{\"kind\":\"usage\"}\n");
        let (scan, lines) =
            scan_usage_day_file(&path, Instant::now() + Duration::from_secs(5), day).unwrap();
        assert_eq!(lines, vec![b"{\"kind\":\"start\"}".to_vec()]);
        assert!(!scan.shrank_below_snapshot);
    }

    #[test]
    fn a_usage_day_shrunk_after_the_snapshot_is_partial() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let name = "usage-2026-11-03.jsonl";
        let path = dir.path().join(name);
        crate::sensitive_file::write_protected_file_sync(&path, b"line-1\nline-2\nline-3\n")
            .unwrap();
        let snapshot = capture_usage_snapshot(dir.path(), usage_oldest());
        let day = *snapshot.get(name).unwrap();

        // Truncate in place: same inode, shorter than the snapshot.
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(7).unwrap();
        drop(file);

        let (scan, lines) =
            scan_usage_day_file(&path, Instant::now() + Duration::from_secs(5), day).unwrap();
        assert!(
            scan.reasons().contains(&REPLAY_REASON_FILE_SHRANK),
            "{:?}",
            scan.reasons()
        );
        assert_eq!(lines, vec![b"line-1".to_vec()]);
        assert!(scan.shrank_below_snapshot);
    }

    #[test]
    fn usage_day_scan_keeps_first_line_past_64_mib_gap_reserve() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let name = "usage-2026-11-04.jsonl";
        let path = dir.path().join(name);
        let first = b"{\"kind\":\"start\",\"first\":true}\n";
        let filler = format!("{{\"kind\":\"usage\",\"pad\":\"{}\"}}\n", "x".repeat(4000));
        let gap = b"{\"kind\":\"gap\",\"reason\":\"day_cap\"}\n";
        let mut bytes = Vec::with_capacity((TAIL_BYTES as usize) + 4096);
        bytes.extend_from_slice(first);
        while bytes.len() <= (TAIL_BYTES as usize) {
            bytes.extend_from_slice(filler.as_bytes());
        }
        bytes.extend_from_slice(gap);
        crate::sensitive_file::write_protected_file_sync(&path, &bytes).unwrap();
        let snapshot = capture_usage_snapshot(dir.path(), usage_oldest());
        let day = *snapshot.get(name).unwrap();

        let (scan, lines) =
            scan_usage_day_file(&path, Instant::now() + Duration::from_secs(5), day).unwrap();
        assert!(!scan.tail_window);
        assert_eq!(
            lines.first().map(Vec::as_slice),
            Some(&first[..first.len() - 1])
        );
        assert_eq!(lines.last().map(Vec::as_slice), Some(&gap[..gap.len() - 1]));
    }

    #[tokio::test]
    async fn an_audit_day_shrunk_after_the_snapshot_makes_the_replay_partial() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let name = "audit-2026-11-03.jsonl";
        let path = dir.path().join(name);
        let first = line_of(&event_with_id(Uuid::new_v4()));
        let second = line_of(&event_with_id(Uuid::new_v4()));
        let short = first.len() as u64;
        let mut bytes = first;
        bytes.extend_from_slice(&second);
        crate::sensitive_file::write_protected_file_sync(&path, &bytes).unwrap();

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let status = ingest_audit_jsonl_inner_with_hook(
            &store,
            dir.path(),
            Duration::from_secs(86400),
            |path| {
                // Shrink in place: same inode, shorter than the snapshot.
                let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
                file.set_len(short).unwrap();
            },
        )
        .await;

        assert!(!status.is_complete());
        assert!(
            status
                .reasons()
                .collect::<Vec<_>>()
                .contains(&REPLAY_REASON_FILE_SHRANK),
            "{:?}",
            status.reasons().collect::<Vec<_>>()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_compressed_day_shrunk_after_the_snapshot_makes_the_replay_partial() {
        use std::io::{Cursor, Write as _};
        use std::os::unix::fs::MetadataExt as _;

        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let name = "audit-2026-11-03.jsonl.gz";
        let path = dir.path().join(name);

        let mut long_payload = Vec::new();
        for _ in 0..5 {
            long_payload.extend_from_slice(&line_of(&event_with_id(Uuid::new_v4())));
        }
        let mut long_compressed = Vec::new();
        crate::audit_day_file::write_block_gzip(
            &mut Cursor::new(long_payload),
            &mut long_compressed,
        )
        .unwrap();
        day_with_bytes(dir.path(), name, &long_compressed);

        let mut short_payload = line_of(&event_with_id(Uuid::new_v4()));
        short_payload.extend_from_slice(&line_of(&event_with_id(Uuid::new_v4())));
        let mut short_compressed = Vec::new();
        crate::audit_day_file::write_block_gzip(
            &mut Cursor::new(short_payload),
            &mut short_compressed,
        )
        .unwrap();
        assert!(short_compressed.len() < long_compressed.len());

        let inode_before = std::fs::metadata(&path).unwrap().ino();
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let status = ingest_audit_jsonl_inner_with_hook(
            &store,
            dir.path(),
            Duration::from_secs(86400),
            |path| {
                // Rewrite the same inode with a shorter, still valid gzip payload.
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(path)
                    .unwrap();
                file.write_all(&short_compressed).unwrap();
                file.sync_all().unwrap();
            },
        )
        .await;

        assert_eq!(
            std::fs::metadata(&path).unwrap().ino(),
            inode_before,
            "the compressed day keeps the same inode"
        );
        assert!(!status.is_complete());
        assert!(
            status
                .reasons()
                .collect::<Vec<_>>()
                .contains(&REPLAY_REASON_FILE_SHRANK),
            "{:?}",
            status.reasons().collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn streaming_batched_restore_handles_large_day_well_under_budget() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let pad = "a".repeat(2048);
        let mut base = event_with_id(Uuid::new_v4());
        base.tool_args_redacted = serde_json::json!({"command": pad, "extra": [1, 2, 3]});
        let single_line = line_of(&base);
        const COUNT: usize = 10_000;
        let mut payload = Vec::with_capacity(single_line.len() * COUNT);
        for _ in 0..COUNT {
            payload.extend_from_slice(&single_line);
        }
        day_with_bytes(dir.path(), "audit-2026-12-05.jsonl", &payload);

        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let started = Instant::now();
        ingest_audit_jsonl(&store, dir.path(), Duration::from_secs(86400)).await;
        let elapsed = started.elapsed();
        eprintln!(
            "perf[startup_audit_restore]: {} events ({:.1} MiB) restored in {:?}",
            COUNT,
            payload.len() as f64 / (1024.0 * 1024.0),
            elapsed
        );
        assert_eq!(total_calls(&store).await, COUNT as u64);
        assert!(status(&store).await.is_complete());
        assert!(
            elapsed < Duration::from_secs(5),
            "streaming restore too slow: {elapsed:?}"
        );
    }

    #[test]
    fn compressed_decode_budget_mid_line_sets_prefix_without_corrupt_line() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let line1 = line_of(&event_with_id(Uuid::new_v4()));
        let line2 = line_of(&event_with_id(Uuid::new_v4()));
        let line3 = line_of(&event_with_id(Uuid::new_v4()));
        let mut payload = Vec::new();
        payload.extend_from_slice(&line1);
        payload.extend_from_slice(&line2);
        payload.extend_from_slice(&line3);

        let mut compressed = Vec::new();
        crate::audit_day_file::write_block_gzip(
            &mut std::io::Cursor::new(&payload),
            &mut compressed,
        )
        .unwrap();
        let path = dir.path().join("audit-2026-12-04.jsonl.gz");
        crate::sensitive_file::write_protected_file_sync(&path, &compressed).unwrap();

        let meta = std::fs::symlink_metadata(&path).unwrap();
        let (dev, ino) = identity(&meta);
        let snapshot = FileSnapshot {
            dev,
            ino,
            len: meta.len(),
        };

        // Cut work_budget right in the middle of line 2.
        let mid_line_budget = (line1.len() + line2.len() / 2) as u64;
        let (scan, events) = stream_parse_compressed_with_budget(
            &path,
            Instant::now() + Duration::from_secs(10),
            snapshot,
            mid_line_budget,
        )
        .unwrap();

        assert!(
            scan.prefix,
            "mid-line decode budget cut must set scan.prefix"
        );
        assert_eq!(
            scan.corrupt, 0,
            "mid-line decode budget cut must not report a false corrupt_line"
        );
        assert!(!scan.last_line_unterminated);
        assert_eq!(
            events.len(),
            1,
            "only complete lines before budget cut should be parsed"
        );
        let reasons = scan.reasons();
        assert!(
            reasons.contains(&REPLAY_REASON_DECODE_BUDGET),
            "reasons={reasons:?}"
        );
        assert!(
            !reasons.contains(&REPLAY_REASON_CORRUPT_LINE),
            "reasons={reasons:?}"
        );
    }

    #[tokio::test]
    async fn panicked_ingest_pass_never_leaves_replay_status_in_progress() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        day_with_bytes(
            dir.path(),
            "audit-2026-11-04.jsonl",
            &line_of(&event_with_id(Uuid::new_v4())),
        );
        let snapshot = capture_replay_snapshot(dir.path());
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));

        let store_for_task = Arc::clone(&store);
        let handle = tokio::spawn(async move {
            ingest_audit_jsonl_with_hook(
                &store_for_task,
                snapshot,
                Duration::from_secs(86_400),
                &|_path| panic!("simulated mid-pass replay panic"),
            )
            .await;
        });

        let join_err = handle.await.expect_err("simulated panic must surface");
        assert!(join_err.is_panic());

        let guard = store.read().await;
        let status = guard.replay_status();
        assert!(
            !status.is_in_progress(),
            "panicking pass must never leave ReplayStatus stuck in_progress: {status:?}"
        );
        assert!(
            status
                .reasons()
                .collect::<Vec<_>>()
                .contains(&REPLAY_REASON_UNREADABLE_FILE),
            "panicking pass must mark partial(unreadable_file), got: {status:?}"
        );
    }

    #[tokio::test]
    async fn cancelled_ingest_pass_clears_in_progress_without_clobbering_newer_gen() {
        use std::future::Future as _;
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        day_with_bytes(
            dir.path(),
            "audit-2026-11-05.jsonl",
            &line_of(&event_with_id(Uuid::new_v4())),
        );
        let snapshot = capture_replay_snapshot(dir.path());
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));

        // 0. Poll the real public `ingest_audit_jsonl` future just until it enters
        //    `ReplayStatus::in_progress` and suspends inside `replay_pass`, then
        //    drop (cancel) it mid-flight.
        {
            let mut fut = Box::pin(super::ingest_audit_jsonl(
                &store,
                snapshot,
                Duration::from_secs(86_400),
            ));
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            let mut entered_in_progress = false;
            for _ in 0..16 {
                match fut.as_mut().poll(&mut cx) {
                    std::task::Poll::Pending => {
                        if store.read().await.replay_status().is_in_progress() {
                            entered_in_progress = true;
                            break;
                        }
                    }
                    std::task::Poll::Ready(()) => break,
                }
            }
            assert!(
                entered_in_progress,
                "future should have entered in_progress before suspending"
            );
            drop(fut);
        }
        {
            let guard = store.read().await;
            let status = guard.replay_status();
            assert!(
                !status.is_in_progress(),
                "dropping ingest_audit_jsonl future mid-pass must clear in_progress: {status:?}"
            );
            assert!(
                status
                    .reasons()
                    .collect::<Vec<_>>()
                    .contains(&REPLAY_REASON_UNREADABLE_FILE),
                "{status:?}"
            );
        }

        // 1. Direct drop while write lock is contended by a reader: spawned
        //    cleanup clears `in_progress` once the reader releases.
        let gen1 = store.write().await.begin_replay_pass();
        store
            .write()
            .await
            .set_replay_status_for(gen1, ReplayStatus::in_progress(0, 3));
        {
            let reader = store.read().await;
            let guard = ReplayInProgressGuard::new(&store, gen1);
            drop(guard);
            // Still in_progress while reader holds lock, queued onto runtime
            assert!(reader.replay_status().is_in_progress());
        }
        // Yield until spawned cleanup acquires write lock and updates status
        for _ in 0..50 {
            if !store.read().await.replay_status().is_in_progress() {
                break;
            }
            tokio::task::yield_now().await;
        }
        {
            let guard = store.read().await;
            let status = guard.replay_status();
            assert!(
                !status.is_in_progress(),
                "contended drop must still clear in_progress via spawned fallback: {status:?}"
            );
            assert!(
                status
                    .reasons()
                    .collect::<Vec<_>>()
                    .contains(&REPLAY_REASON_UNREADABLE_FILE),
                "{status:?}"
            );
        }

        // 2. Dropping a stale generation's guard must NEVER clobber a newer generation.
        let gen_old = store.write().await.begin_replay_pass();
        let old_guard = ReplayInProgressGuard::new(&store, gen_old);
        let gen_new = store.write().await.begin_replay_pass();
        store
            .write()
            .await
            .set_replay_status_for(gen_new, ReplayStatus::complete());
        drop(old_guard);
        assert!(
            store.read().await.replay_status().is_complete(),
            "stale dropped guard must not clobber newer generation's Complete status"
        );
    }
}
