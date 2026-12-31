//! Disposable projection of durable daily audit JSONL, the Audit page's
//! keyset reader over it, and the Logs search's physical-row reader. The
//! daily files stay the record of truth: the readers only locate rows,
//! re-read each displayed row from its daily file and fall back whenever they
//! cannot prove the index matches those files. Nothing in this module
//! participates in verdicts or hash-chain verification.
use crate::audit::{DailyObservationBudget, DailyRowObservation, DailySourceIdentity};
use crate::audit_day_file::{self, AuditDayFile, BlockCache, DayEncoding, OpenMode};
use crate::sensitive_file::{self, ProtectedFile, ProtectedFileAccess};
use crate::types::AuditEvent;
use chrono::{Local, NaiveDate};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cell::{Cell, OnceCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Condvar, Mutex, OnceLock, Weak,
    atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    mpsc,
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const DATABASE_NAME: &str = "audit-index.sqlite3";
/// Schema 3 (P2a): projection columns `source_bucket` and `event_date`, the
/// per-file `unindexed_rows` coverage counter, and projection values computed
/// after the built-in text redaction.
/// Schema 4 (P2b): the Logs projection. `logs_rows` holds one row per
/// physical line of a daily file (duplicate IDs and rows without a valid
/// time included) with its line number, sort keys, the U4 classification, a
/// keyed collapse digest and dictionary ids for level, module, provider and
/// terminal (`logs_values`); `cursor` counts lines, malformed lines and rows
/// the Logs projection cannot reproduce; `meta` records the redaction keys
/// the projection used and the digest key. No arguments or messages are
/// stored. A version change rebuilds the index. Changing the built-in
/// redaction rules, the Logs search's projection or either projection below
/// changes stored values, so it must bump this version too.
/// Schema 5 (P3): days are keyed by their logical name whether the file is
/// plain or gzip-compressed (`audit-YYYY-MM-DD.jsonl.gz`); offsets stay in
/// the uncompressed stream. `cursor.source_encoding` says which form the
/// cursor's source facts describe, and for a compressed day
/// `cursor.stored_tail_sha256` digests its last stored bytes, so an unchanged
/// compressed day is recognised without decompressing it. `source_len` and
/// `tail_sha256` keep their uncompressed meaning in both forms.
pub const SCHEMA_VERSION: i64 = 5;
const BATCH_ROWS: usize = 500;
const MAX_LINE_BYTES: usize = 8 * 1024 * 1024;
const WAL_CHECKPOINT_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;
const WAL_CHECKPOINT_INTERVAL: Duration = Duration::from_secs(30);
const INTERVAL: Duration = Duration::from_secs(1);
const MAX_FAILURE_BACKOFF: Duration = Duration::from_secs(60);
const UNAVAILABLE_WARN_INTERVAL: Duration = Duration::from_secs(300);
const STALE_TEMP_MIN_AGE: Duration = Duration::from_secs(600);
const STALE_TEMP_SWEEP_LIMIT: usize = 256;
const BARRIER_TIMEOUT: Duration = Duration::from_secs(60);
const CHECKPOINT_BYTES: usize = 4096;
type BoundedLine = (Option<Zeroizing<Vec<u8>>>, u64, bool, Zeroizing<Vec<u8>>);
struct CursorState {
    offset: u64,
    identity: String,
    source_len: u64,
    mtime: String,
    tail_sha256: String,
    /// Physical lines before `offset`, so the Logs rows keep line numbers.
    logs_lines: u64,
    /// `plain` or `gzip`: the form the source facts describe.
    encoding: String,
    /// A compressed day's last stored bytes; empty for a plain file.
    stored_tail: String,
}

/// One day file a catch-up scan indexes, and the source facts its cursor
/// records.
#[derive(Clone, Copy)]
struct DayScan<'a> {
    name: &'a str,
    day: &'a str,
    file_no: i64,
    identity: &'a str,
    /// Uncompressed length.
    len: u64,
    mtime: &'a str,
    encoding: DayEncoding,
    stored_tail: &'a str,
}

/// Where a scan starts: an uncompressed offset after a complete line, the
/// physical lines before it and the bytes just before it.
struct ScanStart {
    offset: u64,
    line_number: u64,
    cursor_tail: Zeroizing<Vec<u8>>,
}

/// A compressed day that does not decompress (corrupt or truncated) is
/// recorded as uncovered instead of failing every pass.
fn undecodable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput | io::ErrorKind::UnexpectedEof
    )
}

type Reply = mpsc::SyncSender<io::Result<()>>;

/// Lock-free coalescing append wakeup + control channel for the background
/// index worker (Antinomy #012 Bug 7): avoids per-event `PathBuf` allocations
/// and never drops wakeup hints under bursty producers.
struct WorkerSignal {
    pending_appends: AtomicUsize,
    ctrl: Mutex<WorkerControl>,
    wake: Condvar,
}

#[derive(Default)]
struct WorkerControl {
    activate: bool,
    cancel: bool,
    closed: bool,
    flush_waiters: Vec<Reply>,
    shutdown_waiters: Vec<Reply>,
}

impl WorkerSignal {
    fn new() -> Self {
        Self {
            pending_appends: AtomicUsize::new(0),
            ctrl: Mutex::new(WorkerControl::default()),
            wake: Condvar::new(),
        }
    }

    fn note_append(&self) {
        let prev = self.pending_appends.fetch_add(1, Ordering::AcqRel);
        if prev == 0 || prev.saturating_add(1) == BATCH_ROWS {
            let _guard = self.ctrl.lock().unwrap_or_else(|e| e.into_inner());
            self.wake.notify_one();
        }
    }

    fn notify_activate(&self) {
        let mut ctrl = self.ctrl.lock().unwrap_or_else(|e| e.into_inner());
        ctrl.activate = true;
        self.wake.notify_all();
    }

    fn notify_cancel(&self) {
        let mut ctrl = self.ctrl.lock().unwrap_or_else(|e| e.into_inner());
        ctrl.cancel = true;
        self.wake.notify_all();
    }

    fn notify_closed(&self) {
        let mut ctrl = self.ctrl.lock().unwrap_or_else(|e| e.into_inner());
        ctrl.closed = true;
        ctrl.flush_waiters.clear();
        ctrl.shutdown_waiters.clear();
        self.wake.notify_all();
    }

    fn enqueue_barrier(&self, shutdown: bool, reply: Reply) -> io::Result<()> {
        let mut ctrl = self.ctrl.lock().unwrap_or_else(|e| e.into_inner());
        if ctrl.closed || ctrl.cancel {
            return Err(io::Error::other("audit index unavailable"));
        }
        if shutdown {
            ctrl.shutdown_waiters.push(reply);
        } else {
            ctrl.flush_waiters.push(reply);
        }
        self.wake.notify_all();
        Ok(())
    }
}
struct Slot {
    handle: Weak<AuditIndexWorker>,
    join: Option<JoinHandle<()>>,
    retiring: bool,
    /// Page readers currently holding this directory's index open.
    readers: usize,
    /// A rebuild is replacing the database files; new readers fall back.
    replacing: bool,
}
struct SlotState {
    state: Mutex<Slot>,
    ready: Condvar,
}
type Registry = HashMap<PathBuf, Arc<SlotState>>;
// A reservation survives every join/rebuild error or panic exit. No waiter may
// start another generation while its predecessor's JoinHandle is outside Slot.
struct RetirementReservation(Arc<SlotState>);
impl Drop for RetirementReservation {
    fn drop(&mut self) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.retiring = false;
        self.0.ready.notify_all();
    }
}
static WORKERS: OnceLock<Mutex<Registry>> = OnceLock::new();
#[cfg(feature = "test-helpers")]
static NEXT_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn registry_slot(dir: &Path) -> io::Result<Arc<SlotState>> {
    Ok({
        let mut registry = WORKERS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .map_err(|_| io::Error::other("audit index registry poisoned"))?;
        registry.retain(|_, slot| {
            Arc::strong_count(slot) > 1
                || slot
                    .state
                    .try_lock()
                    .map(|s| {
                        s.handle.strong_count() > 0
                            || s.join.as_ref().is_some_and(|j| !j.is_finished())
                    })
                    .unwrap_or(true)
        });
        registry
            .entry(dir.to_owned())
            .or_insert_with(|| {
                Arc::new(SlotState {
                    state: Mutex::new(Slot {
                        handle: Weak::new(),
                        join: None,
                        retiring: false,
                        readers: 0,
                        replacing: false,
                    }),
                    ready: Condvar::new(),
                })
            })
            .clone()
    })
}

/// Cheap shared handle; the worker thread exits when the final logger drops
/// its handle. Retiring generations are joined before reuse.
pub struct AuditIndexWorker {
    signal: Arc<WorkerSignal>,
    cancelled: Arc<AtomicBool>,
    slot: Weak<SlotState>,
    armed: Arc<AtomicBool>,
    retention_days: Arc<AtomicU32>,
    logs_keys: Arc<LogsKeys>,
    #[cfg(feature = "test-helpers")]
    generation_id: u64,
}
impl Drop for AuditIndexWorker {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.signal.notify_cancel();
    }
}
impl AuditIndexWorker {
    /// The caller passes the EFFECTIVE persistence gate after license policy.
    /// Disabled/Free returns before inspecting or creating any filesystem path.
    /// Returns before catchup/rebuild; failure never changes audit append status.
    pub fn start(
        log_dir: &Path,
        retention_days: u32,
        persist_enabled: bool,
    ) -> io::Result<Option<Arc<Self>>> {
        Self::start_mode(log_dir, retention_days, persist_enabled, false)
    }

    /// Runtime ownership handoff. Retire any previous generation, then create
    /// an UNARMED worker: no JSONL scan, DB open or rebuild before activate().
    /// Blocking handoff runs only on the off-publication coordinator thread.
    pub fn start_paused(
        log_dir: &Path,
        retention_days: u32,
        persist_enabled: bool,
    ) -> io::Result<Option<Arc<Self>>> {
        Self::start_mode(log_dir, retention_days, persist_enabled, true)
    }
    fn start_mode(
        log_dir: &Path,
        retention_days: u32,
        persist_enabled: bool,
        paused: bool,
    ) -> io::Result<Option<Arc<Self>>> {
        if !persist_enabled {
            return Ok(None);
        }
        sensitive_file::create_private_directory_tree(log_dir)?;
        let dir = std::fs::canonicalize(log_dir)?;
        let slot = registry_slot(&dir)?;
        loop {
            let mut state = slot
                .state
                .lock()
                .map_err(|_| io::Error::other("audit index slot poisoned"))?;
            while state.retiring {
                state = slot
                    .ready
                    .wait(state)
                    .map_err(|_| io::Error::other("audit index slot poisoned"))?;
            }
            if let Some(handle) = state.handle.upgrade() {
                if !paused && !handle.is_stopped() {
                    handle.set_retention_days(retention_days);
                    // Never implicitly activate a managed paused generation.
                    return Ok(Some(handle));
                }
                handle.request_stop();
            }
            if let Some(join) = state.join.take() {
                state.retiring = true;
                state.handle = Weak::new();
                let reservation = RetirementReservation(slot.clone());
                drop(state);
                let result = join.join(); // No registry/slot/runtime lock held.
                drop(reservation); // Clears + notifies even on join panic error.
                result.map_err(|_| io::Error::other("audit index worker panicked"))?;
                continue;
            }
            let signal = Arc::new(WorkerSignal::new());
            let cancelled = Arc::new(AtomicBool::new(false));
            let armed = Arc::new(AtomicBool::new(!paused));
            let retention = Arc::new(AtomicU32::new(retention_days));
            let logs_keys = Arc::new(LogsKeys::new());
            let handle = Arc::new(Self {
                signal: signal.clone(),
                cancelled: cancelled.clone(),
                armed: armed.clone(),
                slot: Arc::downgrade(&slot),
                retention_days: retention.clone(),
                logs_keys: logs_keys.clone(),
                #[cfg(feature = "test-helpers")]
                generation_id: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            });
            let worker_dir = dir.clone();
            state.join = Some(
                std::thread::Builder::new()
                    .name("mw-audit-index".into())
                    .spawn(move || {
                        worker_loop(&worker_dir, retention, logs_keys, signal, cancelled, armed)
                    })?,
            );
            state.handle = Arc::downgrade(&handle);
            return Ok(Some(handle));
        }
    }

    /// Called only after runtime authority publishes this handle under its
    /// short state gate. Cancelled workers cannot be reactivated.
    pub fn activate(&self) -> io::Result<()> {
        if self.is_stopped() {
            return Err(io::Error::other("audit index generation stopped"));
        }
        self.armed.store(true, Ordering::Release);
        if self.is_stopped() {
            self.armed.store(false, Ordering::Release);
            return Err(io::Error::other("audit index generation stopped"));
        }
        self.signal.notify_activate();
        Ok(())
    }
    /// Payload-free coalescing notification sent only after JSONL sync_data
    /// succeeds. Producers never allocate per event or block on SQLite.
    pub fn notify_append(&self, file: PathBuf, byte_offset: u64, byte_len: u64) {
        if self.is_stopped() {
            return;
        }
        if file.file_name().is_none() || byte_offset.checked_add(byte_len).is_none() {
            return;
        }
        self.signal.note_append();
    }
    pub fn is_stopped(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
    pub fn set_retention_days(&self, retention_days: u32) {
        self.retention_days.store(retention_days, Ordering::Release);
    }
    /// The effective Logs redaction keys (configured keys plus the Logs
    /// defaults). The Logs projection is computed under them, so a different
    /// key set rebuilds the index on the worker's next pass. Until the
    /// runtime supplies them the worker uses [`LOGS_DEFAULT_REDACT_KEYS`],
    /// and Logs readers with other keys fall back.
    pub fn set_logs_redact_keys(&self, keys: &[String]) {
        self.logs_keys.set(keys);
    }
    #[cfg(feature = "test-helpers")]
    pub fn generation_id(&self) -> u64 {
        self.generation_id
    }

    /// Prompt, nonjoining revocation. Never opens/scans/rebuilds/deletes files.
    pub fn request_stop(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.armed.store(false, Ordering::Release);
        self.signal.notify_cancel();
    }
    /// Cancel without flushing/catchup, then join and close every handle.
    /// Run off the async executor/publication path. An already begun native
    /// operation/commit can finish while waiting; after return no work remains.
    pub fn stop_cancel_join(&self) -> io::Result<()> {
        self.request_stop();
        self.join_generation()
    }
    fn join_generation(&self) -> io::Result<()> {
        let Some(slot) = self.slot.upgrade() else {
            return Ok(());
        };
        let mut state = slot
            .state
            .lock()
            .map_err(|_| io::Error::other("audit index slot poisoned"))?;
        while state.retiring {
            state = slot
                .ready
                .wait(state)
                .map_err(|_| io::Error::other("audit index slot poisoned"))?;
        }
        if !state
            .handle
            .upgrade()
            .is_some_and(|handle| std::ptr::eq(Arc::as_ptr(&handle), self))
        {
            return Ok(()); // Already reaped by an ownership handoff.
        }
        let join = state.join.take();
        state.handle = Weak::new();
        state.retiring = true;
        let reservation = RetirementReservation(slot.clone());
        drop(state);
        let result = match join {
            Some(join) => join.join(),
            None => Ok(()),
        };
        drop(reservation);
        result.map_err(|_| io::Error::other("audit index worker panicked"))
    }
    /// Blocking barrier: call from spawn_blocking/a dedicated thread, never
    /// from an async executor that must resume a logger holding the daily lock.
    pub fn flush(&self) -> io::Result<()> {
        self.barrier(false)
    }
    pub fn rebuild(dir: &Path, retention_days: u32) -> io::Result<()> {
        rebuild(dir, retention_days)
    }
    /// Runtime ownership boundary: stop after producers release this generation.
    /// Existing clones become inert; start can replace their stopped generation.
    /// Blocking: runtime lifecycle must invoke this off the async executor.
    pub fn shutdown(&self) -> io::Result<()> {
        self.barrier(true)
    }
    fn barrier(&self, shutdown: bool) -> io::Result<()> {
        if self.is_stopped() {
            return Err(io::Error::other("audit index generation stopped"));
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let deadline = std::time::Instant::now() + BARRIER_TIMEOUT;
        self.signal.enqueue_barrier(shutdown, tx)?;
        // A worker still busy past the deadline is a timeout; only a gone
        // worker is "unavailable".
        let result = rx
            .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => {
                    io::Error::new(io::ErrorKind::TimedOut, "audit index barrier timed out")
                }
                mpsc::RecvTimeoutError::Disconnected => {
                    io::Error::other("audit index barrier unavailable")
                }
            })?;
        if shutdown {
            self.join_generation()?;
            self.cancelled.store(true, Ordering::Release);
        }
        result
    }
}

fn failure_backoff(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(6);
    INTERVAL
        .saturating_mul(1u32 << shift)
        .min(MAX_FAILURE_BACKOFF)
}

fn is_temp_audit_index_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".audit-index-") else {
        return false;
    };
    let uuid_part = rest
        .strip_suffix(".sqlite3")
        .or_else(|| rest.strip_suffix(".sqlite3-wal"))
        .or_else(|| rest.strip_suffix(".sqlite3-shm"));
    uuid_part.is_some_and(|raw| uuid::Uuid::parse_str(raw).is_ok())
}

/// Remove one of this module's own fresh private `.audit-index-<uuid>.sqlite3*`
/// temporary files directly relative to its validated private directory without
/// routing it through the public-basename quarantine rename (review #25227
/// condition 5).
fn remove_temp_index_file(path: &Path) -> io::Result<()> {
    let Some(name_str) = path.file_name().and_then(|name| name.to_str()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "audit index temporary path has no valid file name",
        ));
    };
    if !is_temp_audit_index_name(name_str) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing direct temp unlink on non-temporary audit index name",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let Some(parent) = path.parent() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "audit index temporary path has no parent directory",
            ));
        };
        let dir = match sensitive_file::open_private_directory_handle(parent) {
            Ok(handle) => handle,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        match sensitive_file::remove_private_child(&dir, std::ffi::OsStr::new(name_str)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        sensitive_file::remove_protected_file(path)
            .map(|_| ())
            .map_err(|error| io::Error::new(error.kind(), error.to_string()))
    }
}

/// Bounded startup sweep of stale `.audit-index-<uuid>.sqlite3{,-wal,-shm}`
/// leftovers older than `min_age`. Never touches the live `audit-index.sqlite3`
/// or its sidecars.
fn sweep_stale_temp_index_files(dir: &Path, min_age: Duration, max_removals: usize) -> usize {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let Ok(handle) = sensitive_file::open_private_directory_handle(dir) else {
            return 0;
        };
        let Ok(names) = sensitive_file::private_directory_names(&handle, 4096) else {
            return 0;
        };
        let now = std::time::SystemTime::now();
        let mut removed = 0usize;
        for name in names {
            if removed >= max_removals {
                break;
            }
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !is_temp_audit_index_name(name_str) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(dir.join(name_str)) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let age = meta
                .modified()
                .ok()
                .and_then(|mtime| now.duration_since(mtime).ok())
                .unwrap_or(Duration::ZERO);
            if age < min_age {
                continue;
            }
            if sensitive_file::remove_private_child(&handle, &name).is_ok() {
                removed += 1;
            }
        }
        removed
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return 0;
        };
        let now = std::time::SystemTime::now();
        let mut removed = 0usize;
        for entry in entries.take(4096).flatten() {
            if removed >= max_removals {
                break;
            }
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if !is_temp_audit_index_name(name_str) {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let age = meta
                .modified()
                .ok()
                .and_then(|mtime| now.duration_since(mtime).ok())
                .unwrap_or(Duration::ZERO);
            if age < min_age {
                continue;
            }
            if sensitive_file::remove_protected_file(&path).is_ok_and(|deleted| deleted) {
                removed += 1;
            }
        }
        removed
    }
}

fn worker_loop(
    dir: &Path,
    retention_days: Arc<AtomicU32>,
    logs_keys: Arc<LogsKeys>,
    signal: Arc<WorkerSignal>,
    cancelled: Arc<AtomicBool>,
    armed: Arc<AtomicBool>,
) {
    let mut db: Option<Database> = None;
    // The Logs key generation the open database was checked against.
    let mut opened: Option<u64> = None;
    let mut next_scan = std::time::Instant::now() + INTERVAL;
    let mut last_wal_checkpoint = std::time::Instant::now();
    let mut consecutive_failures: u32 = 0;
    let mut no_progress_streak: u32 = 0;
    let mut last_warn: Option<std::time::Instant> = None;
    let mut swept_stale = false;
    let mut waiters: Vec<Reply> = Vec::new();
    let mut stop;
    loop {
        if cancelled.load(Ordering::Acquire) {
            break;
        }
        waiters.clear();
        stop = false;
        let scan = {
            let mut ctrl = signal.ctrl.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if cancelled.load(Ordering::Acquire) || ctrl.cancel {
                    break false;
                }
                if !ctrl.shutdown_waiters.is_empty() {
                    waiters.append(&mut ctrl.flush_waiters);
                    waiters.append(&mut ctrl.shutdown_waiters);
                    stop = true;
                    break true;
                }
                if !ctrl.flush_waiters.is_empty() {
                    waiters.append(&mut ctrl.flush_waiters);
                    break true;
                }
                if ctrl.activate {
                    ctrl.activate = false;
                    break true;
                }
                let pending = signal.pending_appends.load(Ordering::Acquire);
                let now = std::time::Instant::now();
                if (consecutive_failures == 0 && pending >= BATCH_ROWS) || now >= next_scan {
                    break true;
                }
                let wait = next_scan.saturating_duration_since(now);
                let (next_ctrl, _) = signal
                    .wake
                    .wait_timeout(ctrl, wait)
                    .unwrap_or_else(|e| e.into_inner());
                ctrl = next_ctrl;
            }
        };
        if cancelled.load(Ordering::Acquire) || !scan {
            break;
        }
        if !armed.load(Ordering::Acquire) {
            for reply in waiters.drain(..) {
                let result = if stop {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "audit index generation not activated",
                    ))
                };
                let _ = reply.send(result);
            }
            if stop {
                break;
            }
            next_scan = std::time::Instant::now() + INTERVAL;
            continue;
        }
        if !swept_stale {
            swept_stale = true;
            let removed =
                sweep_stale_temp_index_files(dir, STALE_TEMP_MIN_AGE, STALE_TEMP_SWEEP_LIMIT);
            if removed > 0 {
                tracing::info!(removed, "swept stale temporary audit index files");
            }
        }
        let pending_before = signal.pending_appends.swap(0, Ordering::AcqRel);
        let result: io::Result<bool> = (|| {
            check_cancelled(&cancelled)?;
            let retention_days = retention_days.load(Ordering::Acquire);
            let (keys, generation) = logs_keys.snapshot();
            if opened != Some(generation) {
                db = None;
            }
            if db.is_none() {
                db = Some(Database::open_or_rebuild(
                    dir,
                    retention_days,
                    &keys,
                    &cancelled,
                )?);
                opened = Some(generation);
            }
            let database = db
                .as_mut()
                .ok_or_else(|| io::Error::other("audit index unavailable"))?;
            let wrote = database.catch_up(dir, retention_days, &cancelled)?;
            let now = std::time::Instant::now();
            if wrote
                || stop
                || now.saturating_duration_since(last_wal_checkpoint) >= WAL_CHECKPOINT_INTERVAL
            {
                let _ = database.maybe_checkpoint_wal(dir, stop);
                last_wal_checkpoint = now;
            }
            Ok(wrote)
        })();
        if let Err(ref error) = result {
            consecutive_failures = consecutive_failures.saturating_add(1);
            let backoff = failure_backoff(consecutive_failures);
            let now = std::time::Instant::now();
            next_scan = now + backoff;
            // No row contents, attacker-controlled paths or SQL errors in logs.
            // Rate-limit the warning so persistent filesystem failures never
            // flood logs at 1 Hz (review #25227 condition 5).
            let should_warn = last_warn.is_none_or(|prev| {
                now.saturating_duration_since(prev) >= UNAVAILABLE_WARN_INTERVAL
            });
            if !cancelled.load(Ordering::Acquire) && should_warn {
                let _ =
                    sweep_stale_temp_index_files(dir, STALE_TEMP_MIN_AGE, STALE_TEMP_SWEEP_LIMIT);
                tracing::warn!(
                    consecutive_failures,
                    retry_secs = backoff.as_secs(),
                    "derived audit index unavailable; JSONL remains authoritative"
                );
                last_warn = Some(now);
            }
            db = None;
            for reply in waiters.drain(..) {
                let _ = reply.send(Err(io::Error::new(error.kind(), error.to_string())));
            }
        } else {
            if consecutive_failures > 0 {
                tracing::info!(
                    prior_failures = consecutive_failures,
                    "derived audit index recovered"
                );
                consecutive_failures = 0;
                last_warn = None;
            }
            if matches!(result, Ok(false)) && pending_before >= BATCH_ROWS {
                // R20-L-07: Back off when notified of appends that produced no
                // complete-line progress (e.g. persistent incomplete tail).
                no_progress_streak = no_progress_streak.saturating_add(1);
                next_scan = std::time::Instant::now() + failure_backoff(no_progress_streak);
            } else {
                no_progress_streak = 0;
                next_scan = std::time::Instant::now() + INTERVAL;
            }
            for reply in waiters.drain(..) {
                let _ = reply.send(Ok(()));
            }
        }
        if stop {
            break;
        }
    }
    signal.notify_closed();
}

fn index_lock_path(dir: &Path) -> PathBuf {
    dir.join("audit-index.sqlite3.lock")
}

struct Database {
    // Declared before `protected` and `_os_lock`: the SQLite connection closes
    // before its pins and cross-process shared lock are released.
    conn: Connection,
    // Pin protected native handles across SQLite pathname opens and writes.
    protected: IndexPins,
    _os_lock: Option<std::fs::File>,
    logs: LogsWriter,
}
impl Database {
    fn open(path: &Path, cancelled: &AtomicBool, logs_keys: &[String]) -> io::Result<Self> {
        check_cancelled(cancelled)?;
        let is_temp = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(is_temp_audit_index_name);
        let os_lock = if !is_temp {
            if let Some(dir) = path.parent() {
                let lock_path = index_lock_path(dir);
                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    check_cancelled(cancelled)?;
                    match sensitive_file::try_lock_file_shared_sync(&lock_path)? {
                        Some(file) => break Some(file),
                        None => {
                            if Instant::now() >= deadline {
                                return Err(io::Error::new(
                                    io::ErrorKind::WouldBlock,
                                    "audit index cross-process replacement in progress",
                                ));
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            } else {
                None
            }
        } else {
            None
        };
        protect_sqlite_sidecars(path)?;
        let mut protected = Vec::with_capacity(3);
        for suffix in ["", "-wal", "-shm"] {
            check_cancelled(cancelled)?;
            let p = sidecar(path, suffix);
            let file = pin_index_file(&p, PinMode::Writer).map_err(|e| named(&p, e))?;
            protected.push((p, file));
        }
        check_cancelled(cancelled)?;
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(sql_error)?;
        conn.busy_timeout(Duration::from_secs(2))
            .map_err(sql_error)?;
        // Preserve precreated protected WAL and SHM names at connection close.
        // The Windows helper's directory ACEs do not inherit onto new files.
        let mut persist: std::ffi::c_int = 1;
        // SAFETY: handle is live, SQLite takes a synchronous pointer to an int;
        // SQLITE_FCNTL_PERSIST_WAL accepts a null database name for main.
        let rc = unsafe {
            rusqlite::ffi::sqlite3_file_control(
                conn.handle(),
                std::ptr::null(),
                rusqlite::ffi::SQLITE_FCNTL_PERSIST_WAL,
                (&mut persist as *mut std::ffi::c_int).cast(),
            )
        };
        if rc != rusqlite::ffi::SQLITE_OK {
            return Err(io::Error::other("audit index WAL persistence unsupported"));
        }
        check_cancelled(cancelled)?;
        let journal: String = conn
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
            .map_err(sql_error)?;
        if !journal.eq_ignore_ascii_case("wal") {
            return Err(io::Error::other("audit index WAL unavailable"));
        }
        check_cancelled(cancelled)?;
        // Tier-3 rebuildable derived index: NORMAL durability + bounded WAL
        // journal size limit + periodic autocheckpoint (Antinomy #012 Bug 7).
        conn.execute_batch(
            "PRAGMA synchronous=NORMAL; PRAGMA journal_size_limit=16777216; PRAGMA wal_autocheckpoint=1000; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;",
        )
        .map_err(sql_error)?;
        let db = Self {
            conn,
            protected,
            _os_lock: os_lock,
            logs: LogsWriter::new(logs_keys),
        };
        db.validate_files()?;
        Ok(db)
    }

    fn maybe_checkpoint_wal(&self, dir: &Path, force_truncate: bool) -> io::Result<()> {
        let wal_path = sidecar(&dir.join(DATABASE_NAME), "-wal");
        let wal_bytes = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        if !force_truncate && wal_bytes < WAL_CHECKPOINT_THRESHOLD_BYTES {
            return Ok(());
        }
        let mode = if force_truncate || wal_bytes >= WAL_CHECKPOINT_THRESHOLD_BYTES {
            "PRAGMA wal_checkpoint(TRUNCATE)"
        } else {
            "PRAGMA wal_checkpoint(PASSIVE)"
        };
        let (busy, _, _): (i64, i64, i64) = self
            .conn
            .query_row(mode, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(sql_error)?;
        if busy != 0 && mode.contains("TRUNCATE") {
            let _ = self
                .conn
                .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                });
        }
        Ok(())
    }
    fn validate_files(&self) -> io::Result<()> {
        for (path, handle) in &self.protected {
            handle.revalidate_current_path(path)?;
        }
        Ok(())
    }
    fn valid_schema(&self) -> io::Result<bool> {
        let check: String = self
            .conn
            .query_row("PRAGMA quick_check", [], |r| r.get(0))
            .map_err(sql_error)?;
        if check != "ok" {
            return Ok(false);
        }
        let version = self.conn.query_row(
            "SELECT schema_version,logs_redaction FROM meta WHERE singleton=1",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        );
        // The Logs projection depends on its redaction keys: another key set
        // is another projection, so it rebuilds like another schema.
        let wanted = (SCHEMA_VERSION, logs_redaction_fingerprint(&self.logs.keys));
        if version.ok() != Some(wanted) {
            return Ok(false);
        }
        Ok(self.conn.prepare("SELECT event_id,ts_ms,day,file,byte_offset,byte_len,session_id,terminal_key,client,route,provider,model,tool_name,action_bucket,final_action_short,decision_source,risk_level,source_bucket,event_date FROM events LIMIT 0").is_ok()
            && self.conn.prepare("SELECT file,byte_offset,source_identity,source_len,source_mtime,tail_sha256,unindexed_rows,logs_lines,logs_malformed,logs_uncovered,source_encoding,stored_tail_sha256 FROM cursor LIMIT 0").is_ok()
            && self.conn.prepare("SELECT rank,file_no,line_number,byte_offset,byte_len,ts_us,level_id,module_id,provider_id,terminal_id,collapse,allowed,event_id FROM logs_rows LIMIT 0").is_ok()
            && self.conn.prepare("SELECT id,kind,value FROM logs_values LIMIT 0").is_ok())
    }
    /// The open database's Logs digest key.
    fn load_logs_key(&mut self) -> io::Result<()> {
        let key: Vec<u8> = self
            .conn
            .query_row(
                "SELECT logs_digest_key FROM meta WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(sql_error)?;
        self.logs.digest_key = key
            .as_slice()
            .try_into()
            .map_err(|_| io::Error::other("audit index digest key invalid"))?;
        Ok(())
    }
    fn open_or_rebuild(
        dir: &Path,
        retention: u32,
        logs_keys: &[String],
        cancelled: &AtomicBool,
    ) -> io::Result<Self> {
        check_cancelled(cancelled)?;
        let path = dir.join(DATABASE_NAME);
        // Security errors must fail closed: never unlink unsafe paths. The only
        // repair is the private DACL on SQLite's own sidecars, validated next.
        protect_sqlite_sidecars(&path)?;
        for suffix in ["", "-wal", "-shm"] {
            let p = sidecar(&path, suffix);
            match pin_index_file(&p, PinMode::Existing) {
                Ok(_) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(named(&p, e)),
            }
        }
        if let Ok(mut db) = Self::open(&path, cancelled, logs_keys) {
            if db.valid_schema().unwrap_or(false) && db.load_logs_key().is_ok() {
                let _ = db.ensure_secondary_indexes();
                return Ok(db);
            }
            drop(db);
        }
        rebuild_inner(dir, retention, logs_keys, cancelled)?;
        let mut db = Self::open(&path, cancelled, logs_keys)?;
        db.load_logs_key()?;
        Ok(db)
    }
    fn ensure_secondary_indexes(&self) -> io::Result<()> {
        self.conn
            .execute_batch(LOGS_SECONDARY_INDEXES)
            .map_err(sql_error)
    }
    fn create_schema(&mut self, cancelled: &AtomicBool) -> io::Result<()> {
        check_cancelled(cancelled)?;
        self.conn.execute_batch(SCHEMA).map_err(sql_error)?;
        check_cancelled(cancelled)?;
        // A fresh per-index key: collapse digests cannot be precomputed
        // without reading this database, which sits beside its source files.
        let mut key = Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut key[..]).map_err(|_| io::Error::other("audit index randomness"))?;
        self.conn
            .execute(
                "INSERT INTO meta(singleton,schema_version,logs_redaction,logs_digest_key) VALUES(1,?1,?2,?3)",
                params![
                    SCHEMA_VERSION,
                    logs_redaction_fingerprint(&self.logs.keys),
                    &key[..]
                ],
            )
            .map_err(sql_error)?;
        self.logs.digest_key = *key;
        Ok(())
    }
    fn gc_logs_values(tx: &rusqlite::Transaction<'_>) -> io::Result<()> {
        tx.execute(
            "DELETE FROM logs_values WHERE id NOT IN (\
             SELECT level_id FROM logs_rows \
             UNION SELECT module_id FROM logs_rows \
             UNION SELECT provider_id FROM logs_rows \
             UNION SELECT terminal_id FROM logs_rows)",
            [],
        )
        .map_err(sql_error)?;
        Ok(())
    }

    fn catch_up(&mut self, dir: &Path, retention: u32, cancelled: &AtomicBool) -> io::Result<bool> {
        check_cancelled(cancelled)?;
        self.validate_files()?;
        let files = retained_files(dir, retention)?;
        let present: std::collections::HashSet<String> =
            files.iter().map(|(name, _)| name.clone()).collect();
        let stale: Vec<String> = {
            let mut statement = self
                .conn
                .prepare("SELECT file FROM cursor")
                .map_err(sql_error)?;
            let rows = statement
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(sql_error)?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .map_err(sql_error)?
        };
        let to_delete: Vec<String> = stale
            .into_iter()
            .filter(|name| !present.contains(name))
            .collect();
        let mut wrote = false;
        check_cancelled(cancelled)?;
        // Skip opening/committing an empty SQLite write transaction when no
        // days expired (eliminates unnecessary 1 Hz idle write activity).
        if !to_delete.is_empty() {
            let transaction = self.conn.transaction().map_err(sql_error)?;
            for name in to_delete {
                check_cancelled(cancelled)?;
                transaction
                    .execute("DELETE FROM events WHERE file=?1", [&name])
                    .map_err(sql_error)?;
                if let Some(file_no) = logs_file_no(&name) {
                    transaction
                        .execute("DELETE FROM logs_rows WHERE file_no=?1", [file_no])
                        .map_err(sql_error)?;
                }
                transaction
                    .execute("DELETE FROM cursor WHERE file=?1", [&name])
                    .map_err(sql_error)?;
            }
            Self::gc_logs_values(&transaction)?;
            check_cancelled(cancelled)?;
            transaction.commit().map_err(sql_error)?;
            self.logs.values.clear();
            self.logs.cached = 0;
            wrote = true;
        }
        for (name, day) in files {
            check_cancelled(cancelled)?;
            if self.scan_file(dir, &name, &day, cancelled)? {
                wrote = true;
            }
        }
        self.validate_files()?;
        Ok(wrote)
    }
    fn scan_file(
        &mut self,
        dir: &Path,
        name: &str,
        day: &str,
        cancelled: &AtomicBool,
    ) -> io::Result<bool> {
        check_cancelled(cancelled)?;
        let path = dir.join(name);
        let previous = self.read_cursor(name)?;

        // Fast read-only unchanged check BEFORE taking locks or opening
        // ReadWrite / calling sync_data() (eliminates idle 1 Hz disk writes —
        // Antinomy #012 Bug 7).
        if let Some(ref cursor) = previous
            && cursor.encoding == DayEncoding::Plain.as_str()
            && let Ok(ro) =
                sensitive_file::open_protected_file(&path, ProtectedFileAccess::ReadOnly)
        {
            let ro_identity = format!("{}:{:02x?}", ro.identity().volume(), ro.identity().object());
            if let Ok(meta) = ro.file().metadata()
                && let Ok(modified) = meta.modified()
            {
                let ro_len = meta.len();
                let ro_mtime = modification_stamp(modified);
                if cursor.identity == ro_identity
                    && cursor.offset <= ro_len
                    && cursor.source_len == ro_len
                    && cursor.mtime == ro_mtime
                {
                    return Ok(false);
                }
            }
        }

        // Retirement must remain responsive while an appender/compressor owns
        // this day's exclusive lock (in-process or in a sibling process).
        let guard = loop {
            check_cancelled(cancelled)?;
            if let Some(guard) = crate::audit::try_lock_daily_shared_sync(&path)
                .map_err(|_| io::Error::other("audit index daily lock unavailable"))?
            {
                break guard;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        check_cancelled(cancelled)?;
        // A restart scan or changed file may observe an append not yet fsynced.
        // Sync only on the changed/new path, never during idle polls.
        let protected =
            match sensitive_file::open_protected_file(&path, ProtectedFileAccess::ReadWrite) {
                Ok(file) => file,
                // The plain file is the record while it exists; a day without
                // one is read from its compressed file, if any.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let compressed = match AuditDayFile::open_path(
                        &dir.join(audit_day_file::compressed_name(name)),
                        OpenMode::Protected,
                    ) {
                        Ok(file) => file,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                        Err(e) => {
                            return Err(named(&dir.join(audit_day_file::compressed_name(name)), e));
                        }
                    };
                    // A compressed day is never appended to again.
                    drop(guard);
                    self.scan_compressed(name, day, &compressed, cancelled)?;
                    return Ok(true);
                }
                Err(e) => return Err(named(&path, e)),
            };
        protected.file().sync_data()?;
        let source_identity = format!(
            "{}:{:02x?}",
            protected.identity().volume(),
            protected.identity().object()
        );
        let metadata = protected.file().metadata()?;
        let end = metadata.len();
        let source_mtime = modification_stamp(metadata.modified()?);
        let mut file = protected.into_file();
        let file_no =
            logs_file_no(name).ok_or_else(|| io::Error::other("audit index daily file name"))?;
        let mut offset = previous.as_ref().map(|cursor| cursor.offset).unwrap_or(0);
        let mut line_number = previous.as_ref().map_or(0, |cursor| cursor.logs_lines);
        let mut cursor_tail = Zeroizing::new(Vec::new());
        if offset <= end {
            let length = offset.min(CHECKPOINT_BYTES as u64);
            file.seek(SeekFrom::Start(offset - length))?;
            cursor_tail.resize(length as usize, 0);
            file.read_exact(&mut cursor_tail)?;
        }
        let checkpoint = digest_tail(&cursor_tail);
        let reset = offset > end
            || previous.as_ref().is_some_and(|cursor| {
                cursor.encoding != DayEncoding::Plain.as_str()
                    || cursor.identity != source_identity
                    || end < cursor.source_len
                    || (end == cursor.source_len && source_mtime != cursor.mtime)
                    || cursor.tail_sha256 != checkpoint
            });
        // Source metadata and the old-cursor suffix are sampled together under
        // the shared lock. Checking 4KiB never hashes an entire historical file.
        drop(guard);
        if !reset
            && previous.as_ref().is_some_and(|cursor| {
                offset <= end && end == cursor.source_len && source_mtime == cursor.mtime
            })
        {
            return Ok(false);
        } // Unchanged file (complete or unchanged incomplete tail): no WAL write/fsync.
        if reset {
            self.reset_day(name, file_no, cancelled)?;
            offset = 0;
            line_number = 0;
            cursor_tail.clear();
        }
        file.seek(SeekFrom::Start(offset))?;
        let mut reader = BufReader::new(std::io::Read::take(file, end - offset));
        let scan = DayScan {
            name,
            day,
            file_no,
            identity: &source_identity,
            len: end,
            mtime: &source_mtime,
            encoding: DayEncoding::Plain,
            stored_tail: "",
        };
        let advanced = self.index_lines(
            &mut reader,
            &scan,
            ScanStart {
                offset,
                line_number,
                cursor_tail,
            },
            cancelled,
        )?;
        Ok(reset || advanced)
    }

    fn read_cursor(&self, name: &str) -> io::Result<Option<CursorState>> {
        fn nonneg_u64(row: &rusqlite::Row<'_>, idx: usize) -> rusqlite::Result<u64> {
            let v: i64 = row.get(idx)?;
            u64::try_from(v).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(idx, v))
        }
        self.conn.query_row(
            "SELECT byte_offset,source_identity,source_len,source_mtime,tail_sha256,logs_lines,source_encoding,stored_tail_sha256 FROM cursor WHERE file=?1",
            [name], |r| Ok(CursorState { offset: nonneg_u64(r, 0)?, identity: r.get(1)?, source_len: nonneg_u64(r, 2)?, mtime: r.get(3)?, tail_sha256: r.get(4)?, logs_lines: nonneg_u64(r, 5)?, encoding: r.get(6)?, stored_tail: r.get(7)? }))
            .optional().map_err(sql_error)
    }

    /// Drop a day's rows and cursor; it is indexed again from its start.
    fn reset_day(&mut self, name: &str, file_no: i64, cancelled: &AtomicBool) -> io::Result<()> {
        check_cancelled(cancelled)?;
        let tx = self.conn.transaction().map_err(sql_error)?;
        tx.execute("DELETE FROM events WHERE file=?1", [name])
            .map_err(sql_error)?;
        tx.execute("DELETE FROM logs_rows WHERE file_no=?1", [file_no])
            .map_err(sql_error)?;
        tx.execute("DELETE FROM cursor WHERE file=?1", [name])
            .map_err(sql_error)?;
        Self::gc_logs_values(&tx)?;
        check_cancelled(cancelled)?;
        tx.commit().map_err(sql_error)?;
        self.logs.values.clear();
        self.logs.cached = 0;
        Ok(())
    }

    /// A day stored only compressed. Compressing an indexed day must not
    /// re-index it: when the uncompressed stream has the cursor's length and
    /// the cursor's tail digest, only the source facts change. Anything else
    /// resets the day, which is then indexed from the uncompressed stream.
    fn scan_compressed(
        &mut self,
        name: &str,
        day: &str,
        compressed: &AuditDayFile,
        cancelled: &AtomicBool,
    ) -> io::Result<()> {
        check_cancelled(cancelled)?;
        let file_no =
            logs_file_no(name).ok_or_else(|| io::Error::other("audit index daily file name"))?;
        let identity = compressed
            .identity_text()
            .ok_or_else(|| io::Error::other("audit index compressed day not protected"))?;
        let mtime = modification_stamp(compressed.modified()?);
        let stored_tail = compressed.stored_tail_sha256()?;
        let previous = self.read_cursor(name)?;
        let scan = DayScan {
            name,
            day,
            file_no,
            identity: &identity,
            len: 0,
            mtime: &mtime,
            encoding: DayEncoding::Gzip,
            stored_tail: &stored_tail,
        };
        // Unchanged: the same compressed object, time and stored tail. No
        // decompression and no WAL write.
        if let Some(cursor) = &previous
            && cursor.encoding == DayEncoding::Gzip.as_str()
            && cursor.identity == identity
            && cursor.mtime == mtime
            && cursor.stored_tail == stored_tail
        {
            if cursor.offset >= cursor.source_len {
                return Ok(());
            }
            // An earlier pass stopped inside the day, or its last line has
            // no newline yet.
            return self.index_compressed(
                compressed,
                &DayScan {
                    len: cursor.source_len,
                    ..scan
                },
                cursor.offset,
                cursor.logs_lines,
                cancelled,
            );
        }
        let len = match compressed.logical_len() {
            Ok(len) => len,
            Err(error) if undecodable(&error) => return self.mark_uncovered(&scan),
            Err(error) => return Err(error),
        };
        // A day compressed by the cleanup keeps its plain file's length,
        // modification time and tail. The 4 KiB tail alone misses a
        // same-length edit further back, so the time must match too, as the
        // plain path requires; a copy whose time could not be kept is indexed
        // again, which is only slower.
        if let Some(cursor) = &previous
            && cursor.source_len == len
            && cursor.offset <= len
            && cursor.mtime == mtime
        {
            let start = cursor.offset - cursor.offset.min(CHECKPOINT_BYTES as u64);
            let mut tail = Zeroizing::new(vec![0_u8; (cursor.offset - start) as usize]);
            match compressed.read_exact_at(start, &mut tail) {
                Ok(()) => {}
                Err(error) if undecodable(&error) => return self.mark_uncovered(&scan),
                Err(error) => return Err(error),
            }
            if digest_tail(&tail) == cursor.tail_sha256 {
                check_cancelled(cancelled)?;
                self.conn
                    .execute(
                        "UPDATE cursor SET source_identity=?2,source_mtime=?3,source_encoding=?4,stored_tail_sha256=?5 WHERE file=?1",
                        params![name, identity, mtime, DayEncoding::Gzip.as_str(), stored_tail],
                    )
                    .map_err(sql_error)?;
                self.validate_files()?;
                if cursor.offset >= len {
                    return Ok(());
                }
                return self.index_compressed(
                    compressed,
                    &DayScan { len, ..scan },
                    cursor.offset,
                    cursor.logs_lines,
                    cancelled,
                );
            }
        }
        self.reset_day(name, file_no, cancelled)?;
        self.index_compressed(compressed, &DayScan { len, ..scan }, 0, 0, cancelled)
    }

    /// Index a compressed day's uncompressed stream from `offset`, a line
    /// start after `line_number` physical lines.
    fn index_compressed(
        &mut self,
        compressed: &AuditDayFile,
        scan: &DayScan<'_>,
        offset: u64,
        line_number: u64,
        cancelled: &AtomicBool,
    ) -> io::Result<()> {
        let result = (|| {
            let start = offset - offset.min(CHECKPOINT_BYTES as u64);
            let mut cursor_tail = Zeroizing::new(vec![0_u8; (offset - start) as usize]);
            compressed.read_exact_at(start, &mut cursor_tail)?;
            let mut reader = compressed.reader_from(offset)?.take(scan.len - offset);
            self.index_lines(
                &mut reader,
                scan,
                ScanStart {
                    offset,
                    line_number,
                    cursor_tail,
                },
                cancelled,
            )
            .map(|_| ())
        })();
        match result {
            Err(error) if undecodable(&error) => self.mark_uncovered(scan),
            other => other,
        }
    }

    /// A compressed day that does not decompress: no rows, and coverage
    /// counters that make every reader fall back to its file scan, which then
    /// reports the unreadable day. Its source facts stop it being retried
    /// until the file changes.
    fn mark_uncovered(&mut self, scan: &DayScan<'_>) -> io::Result<()> {
        let tx = self.conn.transaction().map_err(sql_error)?;
        tx.execute("DELETE FROM events WHERE file=?1", [scan.name])
            .map_err(sql_error)?;
        tx.execute("DELETE FROM logs_rows WHERE file_no=?1", [scan.file_no])
            .map_err(sql_error)?;
        tx.execute("INSERT INTO cursor(file,byte_offset,source_identity,source_len,source_mtime,tail_sha256,unindexed_rows,logs_lines,logs_malformed,logs_uncovered,source_encoding,stored_tail_sha256) VALUES(?1,0,?2,0,?3,?4,1,0,0,1,?5,?6) ON CONFLICT(file) DO UPDATE SET byte_offset=0,source_identity=excluded.source_identity,source_len=0,source_mtime=excluded.source_mtime,tail_sha256=excluded.tail_sha256,unindexed_rows=1,logs_lines=0,logs_malformed=0,logs_uncovered=1,source_encoding=excluded.source_encoding,stored_tail_sha256=excluded.stored_tail_sha256",
            params![scan.name, scan.identity, scan.mtime, digest_tail(&[]), scan.encoding.as_str(), scan.stored_tail]).map_err(sql_error)?;
        tx.commit().map_err(sql_error)?;
        self.validate_files()
    }

    /// Index complete lines from `reader` (positioned at `start.offset`) in
    /// batches, each committing its rows and the cursor together.
    fn index_lines<R: BufRead + ?Sized>(
        &mut self,
        reader: &mut R,
        scan: &DayScan<'_>,
        start: ScanStart,
        cancelled: &AtomicBool,
    ) -> io::Result<bool> {
        let ScanStart {
            mut offset,
            mut line_number,
            mut cursor_tail,
        } = start;
        let start_offset = offset;
        loop {
            check_cancelled(cancelled)?;
            let tx = self.conn.transaction().map_err(sql_error)?;
            let mut count = 0;
            // Complete rows a full-file reader would list but this index does
            // not list one-to-one at their own position (oversize, invalid
            // timestamp, repeated event ID). Any count makes readers fall back.
            let mut unindexed: i64 = 0;
            // The Logs projection's own counts for this batch: malformed
            // lines (the Logs search counts them) and lines it cannot
            // reproduce (Logs readers fall back).
            let mut logs_malformed: i64 = 0;
            let mut logs_uncovered: i64 = 0;
            while count < BATCH_ROWS {
                check_cancelled(cancelled)?;
                let (bytes, length, complete, line_tail) = bounded_line(reader)?;
                if !complete {
                    break;
                } // Leave incomplete final line for next scan.
                line_number = line_number
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("audit index line overflow"))?;
                match bytes {
                    // An oversized complete row cannot be parsed here.
                    None => {
                        unindexed += 1;
                        logs_uncovered += 1;
                    }
                    Some(bytes) => {
                        match logs_line_projection(&bytes, &self.logs.keys) {
                            LogsLine::Blank => {}
                            LogsLine::Malformed => logs_malformed += 1,
                            LogsLine::Uncovered => logs_uncovered += 1,
                            LogsLine::Row(row) => self.logs.insert(
                                &tx,
                                &row,
                                scan.file_no,
                                line_number,
                                offset,
                                length,
                            )?,
                        }
                        if let Ok(event) = serde_json::from_slice::<AuditEvent>(&bytes) {
                            match insert_event(
                                &tx,
                                event,
                                scan.name,
                                scan.day,
                                offset,
                                length,
                                &self.logs.keys,
                            )? {
                                InsertOutcome::Inserted => {}
                                InsertOutcome::Unindexable => unindexed += 1,
                                InsertOutcome::Duplicate { existing_file } => {
                                    unindexed += 1;
                                    if existing_file != scan.name {
                                        tx.execute(
                                            "UPDATE cursor SET unindexed_rows=unindexed_rows+1 WHERE file=?1",
                                            [&existing_file],
                                        )
                                        .map_err(sql_error)?;
                                    }
                                }
                            }
                        }
                    }
                }
                // Malformed complete rows are skipped by every reader alike.
                // Cursor advances over their bytes without fabricating data.
                offset = offset
                    .checked_add(length)
                    .ok_or_else(|| io::Error::other("audit index offset overflow"))?;
                append_tail(&mut cursor_tail, &line_tail);
                count += 1;
            }
            check_cancelled(cancelled)?;
            tx.execute("INSERT INTO cursor(file,byte_offset,source_identity,source_len,source_mtime,tail_sha256,unindexed_rows,logs_lines,logs_malformed,logs_uncovered,source_encoding,stored_tail_sha256) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12) ON CONFLICT(file) DO UPDATE SET byte_offset=excluded.byte_offset,source_identity=excluded.source_identity,source_len=excluded.source_len,source_mtime=excluded.source_mtime,tail_sha256=excluded.tail_sha256,unindexed_rows=unindexed_rows+excluded.unindexed_rows,logs_lines=excluded.logs_lines,logs_malformed=logs_malformed+excluded.logs_malformed,logs_uncovered=logs_uncovered+excluded.logs_uncovered,source_encoding=excluded.source_encoding,stored_tail_sha256=excluded.stored_tail_sha256",
                params![scan.name, checked_sql_integer(offset)?, scan.identity, checked_sql_integer(scan.len)?, scan.mtime, digest_tail(&cursor_tail), unindexed, checked_sql_integer(line_number)?, logs_malformed, logs_uncovered, scan.encoding.as_str(), scan.stored_tail]).map_err(sql_error)?;
            check_cancelled(cancelled)?;
            tx.commit().map_err(sql_error)?;
            self.validate_files()?;
            if count < BATCH_ROWS {
                break;
            }
        }
        Ok(offset > start_offset)
    }
}

fn bounded_line<R: BufRead + ?Sized>(reader: &mut R) -> io::Result<BoundedLine> {
    let mut bytes = Some(Zeroizing::new(Vec::new()));
    let mut length = 0u64;
    let mut line_tail = Zeroizing::new(Vec::new());
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok((bytes, length, false, line_tail));
        }
        let newline = available.iter().position(|b| *b == b'\n');
        let take = newline.map_or(available.len(), |n| n + 1);
        length = length
            .checked_add(take as u64)
            .ok_or_else(|| io::Error::other("audit index line overflow"))?;
        if let Some(buffer) = bytes.as_mut() {
            if buffer.len().saturating_add(take) <= MAX_LINE_BYTES {
                buffer.extend_from_slice(&available[..take]);
            } else {
                bytes = None;
            }
        }
        append_tail(&mut line_tail, &available[..take]);
        reader.consume(take);
        if newline.is_some() {
            return Ok((bytes, length, true, line_tail));
        }
    }
}
fn append_tail(tail: &mut Zeroizing<Vec<u8>>, bytes: &[u8]) {
    if bytes.len() >= CHECKPOINT_BYTES {
        tail.clear();
        tail.extend_from_slice(&bytes[bytes.len() - CHECKPOINT_BYTES..]);
    } else {
        let discard = tail
            .len()
            .saturating_add(bytes.len())
            .saturating_sub(CHECKPOINT_BYTES);
        if discard > 0 {
            tail.drain(..discard);
        }
        tail.extend_from_slice(bytes);
    }
}
fn digest_tail(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn modification_stamp(time: std::time::SystemTime) -> String {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => format!("{}:{}", duration.as_secs(), duration.subsec_nanos()),
        Err(error) => format!(
            "-{}:{}",
            error.duration().as_secs(),
            error.duration().subsec_nanos()
        ),
    }
}
fn retained_files(dir: &Path, retention: u32) -> io::Result<Vec<(String, String)>> {
    let cutoff = Local::now().date_naive() - chrono::Duration::days(i64::from(retention));
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        // A day is indexed under its logical name in either physical form.
        let name = audit_day_file::compressed_logical_name(&name)
            .map(str::to_owned)
            .unwrap_or(name);
        if name.len() != 22 || !name.starts_with("audit-") || !name.ends_with(".jsonl") {
            continue;
        }
        let Some(day) = name.get(6..16) else {
            continue;
        };
        let Ok(date) = NaiveDate::parse_from_str(day, "%Y-%m-%d") else {
            continue;
        };
        if date < cutoff {
            continue;
        }
        files.push((name.clone(), day.to_owned()));
    }
    files.sort();
    files.dedup();
    Ok(files)
}
/// SQLite creates `-wal` and `-shm` itself when any connection, read-only ones
/// included, opens the database while they are absent (rebuild's replacement
/// window, or another program). On Windows those files carry the folder's
/// inherited DACL (W3 v45 probe). Give exactly these two names the private
/// protected DACL before the strict check sees them; absent names stay absent.
fn protect_sqlite_sidecars(database: &Path) -> io::Result<()> {
    for suffix in ["-wal", "-shm"] {
        let path = sidecar(database, suffix);
        match sensitive_file::protect_library_created_file(&path) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(named(&path, e)),
        }
    }
    Ok(())
}
fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// Each index file's path and its shared pin (see `PINS`).
type IndexPins = Vec<(PathBuf, Arc<ProtectedFile>)>;

/// How `pin_index_file` treats a missing name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PinMode {
    /// The worker's own files: create a missing name; require owner read and
    /// write, which SQLite's read-write open needs.
    Writer,
    /// Checks and page readers: a missing name is `NotFound`.
    Existing,
}

/// Every descriptor this process holds on an index file besides SQLite's
/// own. On Unix, closing any descriptor of a file drops every POSIX record
/// lock the process holds on it, SQLite's WAL locks included; another
/// process opening the index then takes it for unused and truncates `-shm`
/// under this process's live mappings (3758 SIGBUS, 2026-10-19). Pins are
/// therefore shared and revalidated without opening, and the owner of every
/// connection keeps the pins of its three files until after the connection
/// closes: a pin closes only when no connection in this process uses it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
static PINS: OnceLock<Mutex<HashMap<PathBuf, Weak<ProtectedFile>>>> = OnceLock::new();

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn pin_index_file(path: &Path, mode: PinMode) -> io::Result<Arc<ProtectedFile>> {
    use std::os::unix::fs::MetadataExt;
    let mut pins = PINS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .map_err(|_| io::Error::other("audit index pins poisoned"))?;
    pins.retain(|_, pin| pin.strong_count() > 0);
    let current = match pins.get(path).and_then(Weak::upgrade) {
        Some(pin) => match pin.revalidate_current_path(path) {
            Ok(_) => Some(pin),
            // A pinned object that fails its checks keeps its pin and fails:
            // a second descriptor of it is what would drop the locks.
            Err(error) => match pin.names_current_path(path) {
                Ok(false) => None,
                Err(absent) if absent.kind() == io::ErrorKind::NotFound => None,
                _ => return Err(error),
            },
        },
        None => None,
    };
    let pin = match current {
        Some(pin) => pin,
        None => {
            let pin = Arc::new(open_pin(path, mode)?);
            pins.insert(path.to_path_buf(), Arc::downgrade(&pin));
            pin
        }
    };
    if mode == PinMode::Writer && pin.file().metadata()?.mode() & 0o600 != 0o600 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected file does not grant the requested owner access",
        ));
    }
    Ok(pin)
}

/// A new pin; `Writer` first creates a missing name. A name this call
/// creates has no other descriptor in this process, so closing the creating
/// handle drops no lock.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_pin(path: &Path, mode: PinMode) -> io::Result<ProtectedFile> {
    match sensitive_file::open_protected_file(path, ProtectedFileAccess::ReadOnly) {
        Err(error) if mode == PinMode::Writer && error.kind() == io::ErrorKind::NotFound => {
            match sensitive_file::create_protected_file_for_append(path) {
                Ok(created) => drop(created),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error),
            }
            sensitive_file::open_protected_file(path, ProtectedFileAccess::ReadOnly)
        }
        result => result,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn pin_index_file(path: &Path, mode: PinMode) -> io::Result<Arc<ProtectedFile>> {
    if mode == PinMode::Writer {
        // Create the protected name when missing. On Windows the creating
        // handle holds DELETE access (for its own failure cleanup), and
        // SQLite's open, which shares read and write but not delete, is
        // refused against it (SQLITE_CANTOPEN on every fresh index, W3
        // v40). The pin is therefore a fresh read-only protected open of
        // the same, re-validated file: it only revalidates the path.
        drop(sensitive_file::open_protected_file_for_append(path)?);
    }
    Ok(Arc::new(sensitive_file::open_protected_file(
        path,
        ProtectedFileAccess::ReadOnly,
    )?))
}

/// A protected open's refusal names the file it refused, with the same kind
/// (Windows "DACL is inherited" diagnosis, Reviewer W3 v42). The check is
/// unchanged; only the message gains the file name.
fn named(path: &Path, error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::NotFound {
        return error;
    }
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    io::Error::new(error.kind(), format!("{name}: {error}"))
}
fn checked_sql_integer(value: u64) -> io::Result<i64> {
    i64::try_from(value).map_err(|_| io::Error::other("audit index offset exceeds SQLite range"))
}
enum InsertOutcome {
    Inserted,
    /// The row has no valid timestamp, so it cannot take a keyset position.
    Unindexable,
    /// Another stored row already holds this event ID. The earliest position
    /// keeps the index row (deterministic across rebuilds); both files count
    /// the repeat, so readers fall back instead of hiding either copy.
    Duplicate {
        existing_file: String,
    },
}

fn insert_event(
    tx: &rusqlite::Transaction<'_>,
    event: AuditEvent,
    file: &str,
    day: &str,
    offset: u64,
    len: u64,
    redact_keys: &[String],
) -> io::Result<InsertOutcome> {
    let timestamp = match chrono::DateTime::parse_from_rfc3339(&event.timestamp) {
        Ok(timestamp) => timestamp,
        Err(_) => return Ok(InsertOutcome::Unindexable), // A timestamp cannot be invented.
    };
    let ts_ms = timestamp.timestamp_millis();
    let event_date = timestamp.date_naive().format("%Y-%m-%d").to_string();
    // Legacy rows may omit UUID (deserializes nil); derive identity from the
    // persisted pointer, never randomize on replay. Keep non-nil IDs untouched.
    let id = event_key(&event, file, offset);
    let view = projection_view(event, redact_keys);
    let projection = AuditProjection::of(&view);
    let short = view
        .final_action
        .split(" (")
        .next()
        .unwrap_or("")
        .trim()
        .to_owned();
    let offset_sql = checked_sql_integer(offset)?;
    let len_sql = checked_sql_integer(len)?;
    let values: [&dyn rusqlite::ToSql; 19] = [
        &id,
        &ts_ms,
        &day,
        &file,
        &offset_sql,
        &len_sql,
        &view.session_id,
        &projection.terminal_key,
        &projection.client,
        &projection.route,
        &projection.provider,
        &projection.model,
        &view.tool_name,
        &projection.action_bucket,
        &short,
        &view.decision_source,
        &view.risk_level,
        &projection.source_bucket,
        &event_date,
    ];
    // Fast path (99.999% of rows): single cached INSERT without a prior SELECT.
    // `ON CONFLICT(event_id) DO NOTHING` suppresses only primary-key conflicts
    // (preserving `UNIQUE(file,byte_offset)` / `CHECK` errors); only on an
    // actual duplicate do we read the prior `(file,byte_offset)` so we can
    // report the pre-update `existing_file` and overwrite strictly when the
    // new position sorts earlier.
    let inserted = tx
        .prepare_cached(
            "INSERT INTO events(event_id,ts_ms,day,file,byte_offset,byte_len,session_id,terminal_key,client,route,provider,model,tool_name,action_bucket,final_action_short,decision_source,risk_level,source_bucket,event_date) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19) ON CONFLICT(event_id) DO NOTHING",
        )
        .map_err(sql_error)?
        .execute(&values[..])
        .map_err(sql_error)?;
    if inserted == 1 {
        return Ok(InsertOutcome::Inserted);
    }
    let (existing_file, existing_offset): (String, i64) = tx
        .prepare_cached("SELECT file,byte_offset FROM events WHERE event_id=?1")
        .map_err(sql_error)?
        .query_row([&id], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(sql_error)?;
    if (file, offset_sql) < (existing_file.as_str(), existing_offset) {
        tx.prepare_cached(
            "INSERT INTO events(event_id,ts_ms,day,file,byte_offset,byte_len,session_id,terminal_key,client,route,provider,model,tool_name,action_bucket,final_action_short,decision_source,risk_level,source_bucket,event_date) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19) ON CONFLICT(event_id) DO UPDATE SET ts_ms=excluded.ts_ms,day=excluded.day,file=excluded.file,byte_offset=excluded.byte_offset,byte_len=excluded.byte_len,session_id=excluded.session_id,terminal_key=excluded.terminal_key,client=excluded.client,route=excluded.route,provider=excluded.provider,model=excluded.model,tool_name=excluded.tool_name,action_bucket=excluded.action_bucket,final_action_short=excluded.final_action_short,decision_source=excluded.decision_source,risk_level=excluded.risk_level,source_bucket=excluded.source_bucket,event_date=excluded.event_date WHERE excluded.file < events.file OR (excluded.file = events.file AND excluded.byte_offset < events.byte_offset)",
        )
        .map_err(sql_error)?
        .execute(&values[..])
        .map_err(sql_error)?;
    }
    Ok(InsertOutcome::Duplicate { existing_file })
}

/// The index key of a row stored at `byte_offset` of `file`.
fn event_key(event: &AuditEvent, file: &str, byte_offset: u64) -> String {
    if event.event_id.is_nil() {
        format!("legacy:{file}:{byte_offset}")
    } else {
        event.event_id.to_string()
    }
}

/// The persisted row as every reader presents it, minus its arguments: the
/// effective redaction keys are applied uniformly so indexed projection fields
/// never retain secrets when `redact_keys` is configured (BUG-014-11).
fn projection_view(mut event: AuditEvent, redact_keys: &[String]) -> AuditEvent {
    event.tool_args_redacted = serde_json::Value::Null;
    crate::redaction::redact_audit_event(&event, redact_keys)
}

/// The Audit page's filter projection of one row. The dashboard's own label
/// functions stay authoritative; a dashboard test pins their equality, and
/// the reader re-derives this from every displayed row before trusting it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditProjection {
    pub terminal_key: String,
    pub client: String,
    pub provider: String,
    pub model: String,
    pub route: String,
    pub action_bucket: &'static str,
    pub source_bucket: &'static str,
    /// The calendar date in the timestamp's own recorded offset; `None` when
    /// the timestamp does not parse.
    pub event_date: Option<NaiveDate>,
}

impl AuditProjection {
    pub fn of(event: &AuditEvent) -> Self {
        let approval = event.is_approval_event();
        let action_bucket = event.audit_action_bucket();
        let source_bucket =
            if approval && event.heuristic_result.is_empty() && event.judge_result.is_none() {
                "all"
            } else if !event.heuristic_result.eq_ignore_ascii_case("allow")
                && event.judge_result.is_none()
            {
                "heuristics"
            } else if event.judge_result.is_some() {
                "judge"
            } else {
                "all"
            };
        let provider = if !event.upstream_provider_name.is_empty() {
            event.upstream_provider_name.clone()
        } else if !approval && !event.provider.is_empty() {
            event.provider.clone()
        } else if approval {
            "Not recorded".to_owned()
        } else {
            "unknown".to_owned()
        };
        let model = if !event.model.is_empty() {
            event.model.clone()
        } else if approval {
            "Not recorded".to_owned()
        } else {
            "unknown".to_owned()
        };
        let route = if !event.route_model.is_empty() {
            event.route_model.clone()
        } else if approval {
            "Not recorded".to_owned()
        } else if !event.model.is_empty() {
            event.model.clone()
        } else {
            "unrouted".to_owned()
        };
        let terminal = crate::client_identity::terminal_view(
            event.client_identity.as_deref(),
            &event.session_id,
            &event.provider,
            &event.wire_format,
        );
        let client = event
            .client_identity
            .as_deref()
            .map(|identity| identity.client.clone())
            .unwrap_or_else(|| "unknown".to_owned());
        Self {
            terminal_key: terminal.key,
            client,
            provider,
            model,
            route,
            action_bucket,
            source_bucket,
            event_date: chrono::DateTime::parse_from_rfc3339(&event.timestamp)
                .ok()
                .map(|timestamp| timestamp.date_naive()),
        }
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> io::Result<()> {
    if cancelled.load(Ordering::Acquire) {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "audit index worker retired",
        ))
    } else {
        Ok(())
    }
}
/// The SQLite result codes are kept (never the message, which can hold
/// values), so a platform-specific failure can be told apart.
fn sql_error(error: rusqlite::Error) -> io::Error {
    match error {
        rusqlite::Error::SqliteFailure(failure, _) => io::Error::other(format!(
            "derived audit index SQLite operation failed ({:?}, extended code {})",
            failure.code, failure.extended_code
        )),
        _ => io::Error::other("derived audit index SQLite operation failed"),
    }
}

/// Blocking offline operator/test rebuild: run off the async executor.
/// Caller MUST ensure no active worker for this directory. Page readers in
/// this process are excluded during the final file replacement only.
pub fn rebuild(dir: &Path, retention_days: u32) -> io::Result<()> {
    sensitive_file::create_private_directory_tree(dir)?;
    let dir = std::fs::canonicalize(dir)?;
    let slot = registry_slot(&dir)?;
    let mut state = slot
        .state
        .lock()
        .map_err(|_| io::Error::other("audit index slot poisoned"))?;
    while state.retiring {
        state = slot
            .ready
            .wait(state)
            .map_err(|_| io::Error::other("audit index slot poisoned"))?;
    }
    if state.handle.strong_count() > 0 {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "audit index worker active",
        ));
    }
    let join = state.join.take();
    state.handle = Weak::new();
    state.retiring = true;
    let _reservation = RetirementReservation(slot.clone());
    drop(state);
    if let Some(join) = join {
        join.join()
            .map_err(|_| io::Error::other("audit index worker panicked"))?;
    }
    rebuild_inner(
        &dir,
        retention_days,
        &default_logs_keys(),
        &AtomicBool::new(false),
    )
}
fn rebuild_inner(
    dir: &Path,
    retention: u32,
    logs_keys: &[String],
    cancelled: &AtomicBool,
) -> io::Result<()> {
    check_cancelled(cancelled)?;
    let target = dir.join(DATABASE_NAME);
    // Validate all existing targets before doing any replacement/deletion.
    protect_sqlite_sidecars(&target)?;
    for suffix in ["", "-wal", "-shm"] {
        let p = sidecar(&target, suffix);
        match pin_index_file(&p, PinMode::Existing) {
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(named(&p, e)),
        }
    }
    let temporary = dir.join(format!(".audit-index-{}.sqlite3", uuid::Uuid::new_v4()));
    let _cleanup = TemporaryDatabaseCleanup {
        path: temporary.clone(),
        cancelled,
    };
    let mut db = Database::open(&temporary, cancelled, logs_keys)?;
    db.create_schema(cancelled)?;
    db.catch_up(dir, retention, cancelled)?;
    check_cancelled(cancelled)?;
    let (busy, _, _): (i64, i64, i64) = db
        .conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(sql_error)?;
    if busy != 0 {
        return Err(io::Error::other("audit index checkpoint busy"));
    }
    db.validate_files()?;
    drop(db); // Windows requires every SQLite and protected handle closed.
    // Page readers finish before the files change; new readers fall back
    // until the replacement is in place. Held until this function returns.
    let _replacement = ReplacementLease::acquire(dir, cancelled)?;
    // Sidecars from the previous DB must not replay into its replacement.
    for suffix in ["-wal", "-shm"] {
        check_cancelled(cancelled)?;
        sensitive_file::remove_protected_file(&sidecar(&target, suffix))
            .map_err(|_| io::Error::other("audit index sidecar removal failed"))?;
    }
    check_cancelled(cancelled)?;
    #[cfg(windows)]
    sensitive_file::remove_protected_file(&target)
        .map_err(|_| io::Error::other("audit index replacement removal failed"))?;
    check_cancelled(cancelled)?;
    std::fs::rename(&temporary, &target)?;
    sensitive_file::open_protected_file(&target, ProtectedFileAccess::ReadWrite)?
        .file()
        .sync_all()?;
    sensitive_file::sync_protected_parent_sync(&target)?;
    for suffix in ["-wal", "-shm"] {
        check_cancelled(cancelled)?;
        remove_temp_index_file(&sidecar(&temporary, suffix))
            .map_err(|_| io::Error::other("audit index temporary sidecar removal failed"))?;
    }
    Ok(())
}
// Failed rebuilds remove private temporary artifacts directly relative to the
// validated log directory without routing them through public quarantine
// rename; cancellation leaves them untouched so a downgrade initiates no
// cleanup deletion. Fields/locals drop the connection before this guard runs.
struct TemporaryDatabaseCleanup<'a> {
    path: PathBuf,
    cancelled: &'a AtomicBool,
}
impl Drop for TemporaryDatabaseCleanup<'_> {
    fn drop(&mut self) {
        if self.cancelled.load(Ordering::Acquire) {
            return;
        }
        for suffix in ["", "-wal", "-shm"] {
            if self.cancelled.load(Ordering::Acquire) {
                return;
            }
            let path = sidecar(&self.path, suffix);
            let _ = remove_temp_index_file(&path);
        }
    }
}
const LOGS_SECONDARY_INDEXES: &str = r#"
CREATE INDEX IF NOT EXISTS logs_rows_allowed_rank ON logs_rows(allowed,rank,file_no,line_number);
CREATE INDEX IF NOT EXISTS logs_rows_level_rank ON logs_rows(level_id,rank,file_no,line_number);
CREATE INDEX IF NOT EXISTS logs_rows_module_rank ON logs_rows(module_id,rank,file_no,line_number);
CREATE INDEX IF NOT EXISTS logs_rows_provider_rank ON logs_rows(provider_id,rank,file_no,line_number);
CREATE INDEX IF NOT EXISTS logs_rows_terminal_rank ON logs_rows(terminal_id,rank,file_no,line_number);
"#;
const SCHEMA: &str = r#"
CREATE TABLE meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1),schema_version INTEGER NOT NULL,logs_redaction TEXT NOT NULL,logs_digest_key BLOB NOT NULL CHECK(length(logs_digest_key)=32));
CREATE TABLE cursor(file TEXT PRIMARY KEY,byte_offset INTEGER NOT NULL CHECK(byte_offset>=0),source_identity TEXT NOT NULL,source_len INTEGER NOT NULL CHECK(source_len>=0),source_mtime TEXT NOT NULL,tail_sha256 TEXT NOT NULL,unindexed_rows INTEGER NOT NULL DEFAULT 0 CHECK(unindexed_rows>=0),logs_lines INTEGER NOT NULL DEFAULT 0 CHECK(logs_lines>=0),logs_malformed INTEGER NOT NULL DEFAULT 0 CHECK(logs_malformed>=0),logs_uncovered INTEGER NOT NULL DEFAULT 0 CHECK(logs_uncovered>=0),source_encoding TEXT NOT NULL DEFAULT 'plain' CHECK(source_encoding IN ('plain','gzip')),stored_tail_sha256 TEXT NOT NULL DEFAULT '');
CREATE TABLE events(event_id TEXT PRIMARY KEY,ts_ms INTEGER NOT NULL,day TEXT NOT NULL,file TEXT NOT NULL,byte_offset INTEGER NOT NULL CHECK(byte_offset>=0),byte_len INTEGER NOT NULL CHECK(byte_len>0),session_id TEXT NOT NULL,terminal_key TEXT NOT NULL,client TEXT NOT NULL,route TEXT NOT NULL,provider TEXT NOT NULL,model TEXT NOT NULL,tool_name TEXT NOT NULL,action_bucket TEXT NOT NULL,final_action_short TEXT NOT NULL,decision_source TEXT NOT NULL,risk_level TEXT NOT NULL,source_bucket TEXT NOT NULL,event_date TEXT NOT NULL,UNIQUE(file,byte_offset));
CREATE INDEX events_ts ON events(ts_ms,event_id);
CREATE INDEX events_action_ts ON events(action_bucket,ts_ms,event_id);
CREATE INDEX events_terminal_ts ON events(terminal_key,ts_ms,event_id);
CREATE INDEX events_session_ts ON events(session_id,ts_ms,event_id);
CREATE INDEX events_tool_ts ON events(tool_name,ts_ms,event_id);
CREATE INDEX events_source_ts ON events(source_bucket,ts_ms,event_id);
CREATE TABLE logs_values(id INTEGER PRIMARY KEY,kind INTEGER NOT NULL,value TEXT NOT NULL,UNIQUE(kind,value));
CREATE TABLE logs_rows(rank INTEGER NOT NULL,file_no INTEGER NOT NULL,line_number INTEGER NOT NULL CHECK(line_number>0),byte_offset INTEGER NOT NULL CHECK(byte_offset>=0),byte_len INTEGER NOT NULL CHECK(byte_len>0),ts_us INTEGER,level_id INTEGER NOT NULL,module_id INTEGER NOT NULL,provider_id INTEGER NOT NULL,terminal_id INTEGER NOT NULL,collapse INTEGER NOT NULL,allowed INTEGER NOT NULL CHECK(allowed IN (0,1)),event_id TEXT,PRIMARY KEY(rank,file_no,line_number)) WITHOUT ROWID;
CREATE UNIQUE INDEX logs_rows_position ON logs_rows(file_no,byte_offset);
CREATE INDEX logs_rows_event ON logs_rows(event_id) WHERE event_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS logs_rows_allowed_rank ON logs_rows(allowed,rank,file_no,line_number);
CREATE INDEX IF NOT EXISTS logs_rows_level_rank ON logs_rows(level_id,rank,file_no,line_number);
CREATE INDEX IF NOT EXISTS logs_rows_module_rank ON logs_rows(module_id,rank,file_no,line_number);
CREATE INDEX IF NOT EXISTS logs_rows_provider_rank ON logs_rows(provider_id,rank,file_no,line_number);
CREATE INDEX IF NOT EXISTS logs_rows_terminal_rank ON logs_rows(terminal_id,rank,file_no,line_number);
"#;

// ---------------------------------------------------------------------------
// Audit page reader (P2a). Keyset pages over this index, with every displayed
// row re-read from its daily file. The reader never writes and never repairs:
// anything it cannot prove returns a fallback reason, and the caller reads the
// daily files the old way.
// ---------------------------------------------------------------------------

/// Bytes past the files' cursors that one request reads straight from the
/// daily files: rows appended since the worker's last pass (once a second).
/// More lag than this is reported as `Behind`.
const MAX_TAIL_BYTES: u64 = 4 * 1024 * 1024;
/// Stored row bytes one page may re-read. A page that reaches it ends early
/// with its cursor at the last row shown; it never skips a row.
const MAX_HYDRATE_BYTES: u64 = 64 * 1024 * 1024;
/// Candidate rows fetched per SQL query and stream.
const CANDIDATE_BATCH: usize = 256;
/// Re-read rows that contradict the SQL selection. A narrower display
/// predicate (for example text in a redacted prompt) is not a contradiction.
const MAX_REJECTED_ROWS: usize = 64;
/// Longest accepted page cursor text.
const MAX_KEYSET_TEXT: usize = 128;
const READER_BUSY_TIMEOUT: Duration = Duration::from_millis(250);
/// How long a rebuild waits for page readers before it retries later.
const REPLACE_WAIT: Duration = Duration::from_secs(10);
const DAY_MS: i64 = 86_400_000;

static READER_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static READER_ROWS: AtomicU64 = AtomicU64::new(0);

/// Process-wide reader counters for diagnostics and tests: page reads that
/// passed the persistence gate, and stored rows they re-read by position.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuditIndexReaderCounters {
    pub attempts: u64,
    pub rows_read: u64,
}

pub fn reader_counters() -> AuditIndexReaderCounters {
    AuditIndexReaderCounters {
        attempts: READER_ATTEMPTS.load(Ordering::Relaxed),
        rows_read: READER_ROWS.load(Ordering::Relaxed),
    }
}

/// A page position, newest first by `(ts_ms, event_key)`; the key breaks
/// ties. `event_key` is the canonical event UUID, or for a stored row without
/// one, `legacy:<daily file>:<byte offset>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuditKeyset {
    pub ts_ms: i64,
    pub event_key: String,
}

impl AuditKeyset {
    /// The key of a row stored at `byte_offset` of `file_name`; `None` when
    /// its timestamp does not parse.
    pub fn for_stored(event: &AuditEvent, file_name: &str, byte_offset: u64) -> Option<Self> {
        let ts_ms = chrono::DateTime::parse_from_rfc3339(&event.timestamp)
            .ok()?
            .timestamp_millis();
        Some(Self {
            ts_ms,
            event_key: event_key(event, file_name, byte_offset),
        })
    }

    /// The key of an in-memory row, which has no stored position. An invalid
    /// timestamp orders as zero, as the page has always sorted it.
    pub fn for_memory(event: &AuditEvent) -> Self {
        Self {
            ts_ms: chrono::DateTime::parse_from_rfc3339(&event.timestamp)
                .map(|timestamp| timestamp.timestamp_millis())
                .unwrap_or(0),
            event_key: event.event_id.to_string(),
        }
    }

    /// The event ID a row with this key displays: nil for a legacy key.
    pub fn display_id(&self) -> Option<uuid::Uuid> {
        if self.event_key.starts_with("legacy:") {
            Some(uuid::Uuid::nil())
        } else {
            uuid::Uuid::parse_str(&self.event_key).ok()
        }
    }

    /// `<ts_ms>:<event_key>`, the text `parse` accepts.
    pub fn encode(&self) -> String {
        format!("{}:{}", self.ts_ms, self.event_key)
    }

    /// Strict inverse of `encode`: a canonical integer and a canonical key.
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() > MAX_KEYSET_TEXT {
            return None;
        }
        let (ts, key) = text.split_once(':')?;
        let ts_ms: i64 = ts.parse().ok()?;
        if ts_ms.to_string() != ts {
            return None;
        }
        let valid = match key.strip_prefix("legacy:") {
            Some(rest) => rest.rsplit_once(':').is_some_and(|(file, offset)| {
                is_index_daily_name(file)
                    && offset
                        .parse::<u64>()
                        .is_ok_and(|value| value.to_string() == offset)
            }),
            None => uuid::Uuid::parse_str(key).is_ok_and(|id| id.to_string() == key),
        };
        valid.then(|| Self {
            ts_ms,
            event_key: key.to_owned(),
        })
    }
}

/// Filters the index can apply exactly. Each field equals the matching
/// display filter on the current projection (`AuditProjection`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditIndexFilter {
    /// `None` accepts every action bucket; otherwise the row's bucket must be
    /// listed. An empty list matches nothing.
    pub action_buckets: Option<Vec<String>>,
    pub terminal_key: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub route: Option<String>,
    pub source_bucket: Option<String>,
    pub event_date: Option<NaiveDate>,
}

impl AuditIndexFilter {
    pub fn matches(&self, row: &AuditProjection) -> bool {
        self.action_buckets
            .as_ref()
            .is_none_or(|buckets| buckets.iter().any(|bucket| bucket == row.action_bucket))
            && self
                .terminal_key
                .as_ref()
                .is_none_or(|key| *key == row.terminal_key)
            && self
                .provider
                .as_ref()
                .is_none_or(|provider| *provider == row.provider)
            && self.model.as_ref().is_none_or(|model| *model == row.model)
            && self.route.as_ref().is_none_or(|route| *route == row.route)
            && self
                .source_bucket
                .as_ref()
                .is_none_or(|source| source == row.source_bucket)
            && self
                .event_date
                .is_none_or(|date| row.event_date == Some(date))
    }
}

/// Why the index did not answer a page. The caller reads the daily files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditIndexFallback {
    /// Persistence is off: nothing was opened.
    Disabled,
    /// The index files do not exist yet.
    Missing,
    /// The index has another schema version or is being replaced.
    Rebuilding,
    /// The index has not caught up with the daily files beyond the bounded
    /// tail, or a daily file changed under it.
    Behind,
    /// The index or a daily file failed a consistency check in this read.
    Unhealthy,
    /// A retained daily file holds rows the index cannot list one-to-one: a
    /// repeated event ID, an invalid timestamp, an oversized row, or a file
    /// name other than `audit-YYYY-MM-DD.jsonl`. For Logs: a row too large or
    /// not UTF-8 text, or an audit file the Logs search reads that the index
    /// does not cover (another name, or a day past retention).
    Uncovered,
    /// Logs only: the index projected its rows under other redaction keys
    /// than the search uses.
    Redaction,
}

impl AuditIndexFallback {
    pub fn code(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Missing => "missing",
            Self::Rebuilding => "rebuilding",
            Self::Behind => "behind",
            Self::Unhealthy => "unhealthy",
            Self::Uncovered => "uncovered",
            Self::Redaction => "redaction",
        }
    }
}

pub struct AuditIndexRequest<'a> {
    pub log_dir: &'a Path,
    pub retention_days: u32,
    /// Return only rows strictly older than this position.
    pub before: Option<&'a AuditKeyset>,
    /// The caller already holds `limit + 1` rows at or above this position,
    /// so stored rows below it cannot be shown and are not read.
    pub floor: Option<&'a AuditKeyset>,
    /// Page size: up to `limit + 1` rows are returned, so the caller can tell
    /// whether another page exists.
    pub limit: usize,
    pub filter: &'a AuditIndexFilter,
    /// Current configured redaction keys, applied to every returned row.
    pub redact_keys: &'a [String],
    /// Event IDs the caller shows from memory. Stored rows with these IDs are
    /// skipped, exactly as the file reader's skip list skips them.
    pub skip_ids: &'a HashSet<uuid::Uuid>,
}

/// One stored row: the current-redacted event re-read from its daily file,
/// and that read's observation for the daily-row comparison.
#[derive(Debug)]
pub struct AuditIndexRow {
    pub key: AuditKeyset,
    pub event: AuditEvent,
    pub daily: DailyRowObservation,
}

#[derive(Debug)]
pub struct AuditIndexPage {
    /// Newest first; at most `limit + 1` rows.
    pub rows: Vec<AuditIndexRow>,
    /// True when no further matching stored row exists above `floor`. False
    /// when the page stopped at `limit + 1` rows or at the re-read bound.
    pub complete: bool,
    /// Stored rows re-read by position for this page.
    pub rows_read: usize,
    /// Returned rows read from the unindexed end of a daily file.
    pub tail_rows: usize,
}

/// One keyset page of stored rows, or the reason the index cannot answer.
/// Blocking: run off the async executor. `persist_enabled` is the EFFECTIVE
/// paid-history gate; when it is false nothing is inspected or opened.
/// `accept` is the caller's own display filter, applied to every row after
/// current redaction.
pub fn read_audit_page(
    persist_enabled: bool,
    request: &AuditIndexRequest<'_>,
    budget: &mut DailyObservationBudget,
    accept: &dyn Fn(&AuditEvent) -> bool,
) -> Result<AuditIndexPage, AuditIndexFallback> {
    use AuditIndexFallback as Fallback;
    if !persist_enabled {
        return Err(Fallback::Disabled);
    }
    READER_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
    let dir = std::fs::canonicalize(request.log_dir).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Fallback::Missing
        } else {
            Fallback::Unhealthy
        }
    })?;
    let Some(_lease) = ReaderLease::acquire(&dir).map_err(unhealthy)? else {
        return Err(Fallback::Rebuilding);
    };
    let (pinned, mut conn) = open_reader_database(&dir)?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)
        .map_err(unhealthy)?;
    // The first SELECT pins one WAL snapshot for every later query, so the
    // cursors, coverage counters and candidate rows agree with each other.
    let version: i64 = tx
        .query_row(
            "SELECT schema_version FROM meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .map_err(unhealthy)?;
    if version != SCHEMA_VERSION {
        return Err(Fallback::Rebuilding);
    }
    let page = read_snapshot(&tx, &dir, request, budget, accept)?;
    drop(tx);
    for (path, handle) in &pinned {
        handle
            .revalidate_current_path(path)
            .map_err(|_| Fallback::Rebuilding)?;
    }
    Ok(page)
}

fn unhealthy<E>(_: E) -> AuditIndexFallback {
    AuditIndexFallback::Unhealthy
}

/// Pin the three index files and open a read-only, query-only connection.
/// The worker keeps all three files; a read-only connection never creates a
/// sidecar, so a missing one means the index is not ready.
///
/// Callers bind the result as `(pinned, conn)`: locals drop in reverse order,
/// so the connection closes before its pins.
fn open_reader_database(dir: &Path) -> Result<(IndexPins, Connection), AuditIndexFallback> {
    use AuditIndexFallback as Fallback;
    let database = dir.join(DATABASE_NAME);
    let mut pinned = Vec::with_capacity(3);
    for suffix in ["", "-wal", "-shm"] {
        let path = sidecar(&database, suffix);
        match pin_index_file(&path, PinMode::Existing) {
            Ok(file) => pinned.push((path, file)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(Fallback::Missing);
            }
            Err(_) => return Err(Fallback::Unhealthy),
        }
    }
    let conn = Connection::open_with_flags(
        &database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(unhealthy)?;
    conn.busy_timeout(READER_BUSY_TIMEOUT).map_err(unhealthy)?;
    // If this connection is ever the last one to close, it must keep the
    // worker's protected WAL and SHM files, exactly as the worker does.
    let mut persist: std::ffi::c_int = 1;
    // SAFETY: handle is live, SQLite takes a synchronous pointer to an int;
    // SQLITE_FCNTL_PERSIST_WAL accepts a null database name for main.
    let rc = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            conn.handle(),
            std::ptr::null(),
            rusqlite::ffi::SQLITE_FCNTL_PERSIST_WAL,
            (&mut persist as *mut std::ffi::c_int).cast(),
        )
    };
    if rc != rusqlite::ffi::SQLITE_OK {
        return Err(Fallback::Unhealthy);
    }
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")
        .map_err(unhealthy)?;
    Ok((pinned, conn))
}

fn slot_poisoned<T>(_: T) -> io::Error {
    io::Error::other("audit index slot poisoned")
}

/// A page reader's hold on a directory's index (in-process + cross-process OS
/// shared lock on `audit-index.sqlite3.lock` when present); rebuilds wait for
/// it before replacing the database files. Readers never create files on disk.
/// Field order releases `_os_lock` before decrementing in-process readers.
struct ReaderLease {
    _os_lock: Option<std::fs::File>,
    slot: Arc<SlotState>,
}

impl ReaderLease {
    /// `None` while a rebuild replaces the files (in this or another process):
    /// the caller falls back instead of waiting.
    fn acquire(dir: &Path) -> io::Result<Option<Self>> {
        let slot = registry_slot(dir)?;
        let mut state = slot.state.lock().map_err(slot_poisoned)?;
        if state.replacing {
            return Ok(None);
        }
        state.readers = state.readers.saturating_add(1);
        drop(state);
        let release_reader = |slot: &Arc<SlotState>| {
            let mut state = slot.state.lock().unwrap_or_else(|e| e.into_inner());
            state.readers = state.readers.saturating_sub(1);
            drop(state);
            slot.ready.notify_all();
        };
        let lock_path = index_lock_path(dir);
        let os_lock =
            match sensitive_file::open_protected_file(&lock_path, ProtectedFileAccess::ReadOnly) {
                Ok(file) => {
                    let file = file.into_file();
                    match file.try_lock_shared() {
                        Ok(()) => Some(file),
                        Err(std::fs::TryLockError::WouldBlock) => {
                            release_reader(&slot);
                            return Ok(None);
                        }
                        Err(std::fs::TryLockError::Error(error)) => {
                            release_reader(&slot);
                            return Err(error);
                        }
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => {
                    release_reader(&slot);
                    return Err(error);
                }
            };
        Ok(Some(Self {
            _os_lock: os_lock,
            slot,
        }))
    }
}

impl Drop for ReaderLease {
    fn drop(&mut self) {
        let mut state = self
            .slot
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.readers = state.readers.saturating_sub(1);
        drop(state);
        self.slot.ready.notify_all();
    }
}

/// Exclusive hold for replacing the database files (in-process + cross-process
/// OS exclusive lock on `audit-index.sqlite3.lock`): no page reader or sibling
/// process writer is open and none starts until it drops.
struct ReplacementLease {
    _os_lock: std::fs::File,
    slot: Arc<SlotState>,
}

impl ReplacementLease {
    fn acquire(dir: &Path, cancelled: &AtomicBool) -> io::Result<Self> {
        let slot = registry_slot(dir)?;
        let deadline = Instant::now() + REPLACE_WAIT;
        let mut state = slot.state.lock().map_err(slot_poisoned)?;
        while state.replacing {
            if cancelled.load(Ordering::Acquire) || Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "audit index replacement busy",
                ));
            }
            state = slot
                .ready
                .wait_timeout(state, Duration::from_millis(20))
                .map_err(slot_poisoned)?
                .0;
        }
        state.replacing = true;
        while state.readers > 0 {
            if cancelled.load(Ordering::Acquire) || Instant::now() >= deadline {
                state.replacing = false;
                drop(state);
                slot.ready.notify_all();
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "audit index readers active",
                ));
            }
            state = match slot.ready.wait_timeout(state, Duration::from_millis(20)) {
                Ok((state, _)) => state,
                Err(error) => {
                    let mut state = error.into_inner().0;
                    state.replacing = false;
                    drop(state);
                    slot.ready.notify_all();
                    return Err(io::Error::other("audit index slot poisoned"));
                }
            };
        }
        drop(state);

        let lock_path = index_lock_path(dir);
        let os_lock = loop {
            match sensitive_file::try_lock_file_exclusive_sync(&lock_path) {
                Ok(Some(file)) => break file,
                Ok(None) => {
                    if cancelled.load(Ordering::Acquire) || Instant::now() >= deadline {
                        let mut state = slot.state.lock().unwrap_or_else(|e| e.into_inner());
                        state.replacing = false;
                        drop(state);
                        slot.ready.notify_all();
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "audit index cross-process readers active",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => {
                    let mut state = slot.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.replacing = false;
                    drop(state);
                    slot.ready.notify_all();
                    return Err(error);
                }
            }
        };

        Ok(Self {
            _os_lock: os_lock,
            slot,
        })
    }
}

impl Drop for ReplacementLease {
    fn drop(&mut self) {
        let mut state = self
            .slot
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.replacing = false;
        drop(state);
        self.slot.ready.notify_all();
    }
}

#[derive(Clone)]
struct ReaderCursor {
    offset: u64,
    identity: String,
    source_len: u64,
    mtime: String,
    tail_sha256: String,
    unindexed_rows: i64,
    logs_lines: u64,
    logs_malformed: u64,
    logs_uncovered: i64,
    encoding: String,
    stored_tail: String,
}

#[derive(Clone, PartialEq, Eq)]
struct ClosedFileStat {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    size: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    #[cfg(unix)]
    ctime_secs: i64,
    #[cfg(unix)]
    ctime_nanos: u32,
    #[cfg(unix)]
    uid: u32,
    #[cfg(unix)]
    mode: u32,
    #[cfg(not(unix))]
    created_secs: i64,
    #[cfg(not(unix))]
    created_nanos: u32,
}

impl ClosedFileStat {
    fn of(meta: &std::fs::Metadata) -> Option<Self> {
        let modified = meta.modified().ok()?;
        let (mtime_secs, mtime_nanos) = system_time_parts(modified);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(Self {
                dev: meta.dev(),
                ino: meta.ino(),
                size: meta.len(),
                mtime_secs,
                mtime_nanos,
                ctime_secs: meta.ctime(),
                ctime_nanos: u32::try_from(meta.ctime_nsec()).unwrap_or(0),
                uid: meta.uid(),
                mode: meta.mode(),
            })
        }
        #[cfg(not(unix))]
        {
            let created = meta.created().ok()?;
            let (created_secs, created_nanos) = system_time_parts(created);
            Some(Self {
                size: meta.len(),
                mtime_secs,
                mtime_nanos,
                created_secs,
                created_nanos,
            })
        }
    }
}

fn system_time_parts(time: std::time::SystemTime) -> (i64, u32) {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (
            i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            d.subsec_nanos(),
        ),
        Err(err) => {
            let d = err.duration();
            (
                -(i64::try_from(d.as_secs()).unwrap_or(i64::MAX)),
                d.subsec_nanos(),
            )
        }
    }
}

#[derive(Clone)]
struct ValidatedClosedFile {
    physical_name: String,
    encoding: DayEncoding,
    stat: ClosedFileStat,
    cursor_encoding: String,
    cursor_identity: String,
    cursor_offset: u64,
    cursor_source_len: u64,
    cursor_mtime: String,
    cursor_tail_sha256: String,
    cursor_stored_tail: String,
    identity: DailySourceIdentity,
    len: u64,
    length_unproven: bool,
}

const CLOSED_FILE_CACHE_MAX: usize = 512;
static CLOSED_FILE_CACHE: OnceLock<Mutex<HashMap<(PathBuf, String), ValidatedClosedFile>>> =
    OnceLock::new();

fn closed_file_cache() -> &'static Mutex<HashMap<(PathBuf, String), ValidatedClosedFile>> {
    CLOSED_FILE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn is_closed_past_day(name: &str) -> bool {
    let Some(day) = name
        .get(6..16)
        .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
    else {
        return false;
    };
    day < Local::now().date_naive()
}

/// One retained day, by its logical name, held open on demand (or immediately
/// for active/uncached days). Positions and lengths are in the uncompressed
/// stream. Closed historical days whose `symlink_metadata` matches a previously
/// validated entry skip open + 4 KiB SHA-256 tail hashing until a displayed row
/// is actually read from them (at which point full protected open + cursor
/// verification + row proof runs).
struct ReaderSource {
    dir: PathBuf,
    name: String,
    cache: BlockCache,
    file: OnceCell<AuditDayFile>,
    lazy_cursor: Option<ReaderCursor>,
    identity: DailySourceIdentity,
    len: u64,
    /// Bytes `[0, indexed_end)` are listed by this index snapshot.
    indexed_end: u64,
    /// A compressed day's length came from its cursor; it is proven against
    /// the file before the first read from it.
    length_unproven: Cell<bool>,
}

impl ReaderSource {
    fn ensure_open(&self) -> Result<&AuditDayFile, AuditIndexFallback> {
        if let Some(file) = self.file.get() {
            return Ok(file);
        }
        use AuditIndexFallback as Fallback;
        let file = match AuditDayFile::open_with_cache(
            &self.dir,
            &self.name,
            OpenMode::Protected,
            &self.cache,
        ) {
            Ok(Some(file)) => file,
            Ok(None) => return Err(Fallback::Behind),
            Err(_) => return Err(Fallback::Unhealthy),
        };
        let identity = file.source_identity().ok_or(Fallback::Unhealthy)?;
        if identity != self.identity {
            return Err(Fallback::Behind);
        }
        if let Some(cursor) = &self.lazy_cursor {
            validate_open_file_against_cursor(&file, cursor)?;
        }
        let _ = self.file.set(file);
        self.file.get().ok_or(Fallback::Unhealthy)
    }

    fn read_exact_at(&self, offset: u64, buffer: &mut [u8]) -> Result<(), AuditIndexFallback> {
        let file = self.ensure_open()?;
        if self.length_unproven.get() {
            if file.logical_len().map_err(unhealthy)? != self.len {
                return Err(AuditIndexFallback::Unhealthy);
            }
            self.length_unproven.set(false);
        }
        file.read_exact_at(offset, buffer).map_err(unhealthy)
    }

    fn revalidate_if_open(&self) -> Result<(), AuditIndexFallback> {
        if let Some(file) = self.file.get() {
            file.revalidate_current_path()
                .map_err(|_| AuditIndexFallback::Behind)?;
        }
        Ok(())
    }
}

/// What the index stored for a candidate row, re-derived from the re-read
/// row before the row is trusted.
struct StoredProjection {
    terminal_key: String,
    client: String,
    provider: String,
    model: String,
    route: String,
    action_bucket: String,
    source_bucket: String,
    event_date: String,
}

impl StoredProjection {
    fn equals(&self, current: &AuditProjection) -> bool {
        self.terminal_key == current.terminal_key
            && self.client == current.client
            && self.provider == current.provider
            && self.model == current.model
            && self.route == current.route
            && self.action_bucket == current.action_bucket
            && self.source_bucket == current.source_bucket
            && current
                .event_date
                .is_some_and(|date| date.format("%Y-%m-%d").to_string() == self.event_date)
    }
}

struct Candidate {
    key: AuditKeyset,
    file: String,
    byte_offset: u64,
    byte_len: u64,
    stored: StoredProjection,
}

impl Candidate {
    fn from_row(row: &rusqlite::Row<'_>) -> Result<Self, AuditIndexFallback> {
        let text = |index: usize| row.get::<_, String>(index).map_err(unhealthy);
        let unsigned = |index: usize| {
            row.get::<_, i64>(index)
                .map_err(unhealthy)
                .and_then(|value| u64::try_from(value).map_err(unhealthy))
        };
        Ok(Self {
            key: AuditKeyset {
                event_key: text(0)?,
                ts_ms: row.get(1).map_err(unhealthy)?,
            },
            file: text(2)?,
            byte_offset: unsigned(3)?,
            byte_len: unsigned(4)?,
            stored: StoredProjection {
                terminal_key: text(5)?,
                client: text(6)?,
                provider: text(7)?,
                model: text(8)?,
                route: text(9)?,
                action_bucket: text(10)?,
                source_bucket: text(11)?,
                event_date: text(12)?,
            },
        })
    }
}

/// Candidates of one action bucket (or all), newest first, fetched in
/// batches inside the request's snapshot.
struct CandidateStream {
    bucket: Option<String>,
    /// Next query returns rows strictly older than this position.
    bound: Option<AuditKeyset>,
    buffer: VecDeque<Candidate>,
    done: bool,
}

impl CandidateStream {
    fn fill(
        &mut self,
        tx: &rusqlite::Transaction<'_>,
        filter: &AuditIndexFilter,
    ) -> Result<(), AuditIndexFallback> {
        if self.done || !self.buffer.is_empty() {
            return Ok(());
        }
        let (sql, values) = candidate_query(filter, self.bucket.as_deref(), self.bound.as_ref());
        let mut statement = tx.prepare_cached(&sql).map_err(unhealthy)?;
        let mut rows = statement
            .query(rusqlite::params_from_iter(values.iter()))
            .map_err(unhealthy)?;
        let mut fetched = 0;
        while let Some(row) = rows.next().map_err(unhealthy)? {
            let candidate = Candidate::from_row(row)?;
            self.bound = Some(candidate.key.clone());
            self.buffer.push_back(candidate);
            fetched += 1;
        }
        self.done = fetched < CANDIDATE_BATCH;
        Ok(())
    }
}

/// Parameterized candidate query. Column names are fixed literals; every
/// caller value is a bound parameter. `ts_ms <= ?` keeps the keyset bound an
/// index range, so a deep page costs the same as the first.
fn candidate_query(
    filter: &AuditIndexFilter,
    bucket: Option<&str>,
    bound: Option<&AuditKeyset>,
) -> (String, Vec<rusqlite::types::Value>) {
    use rusqlite::types::Value;
    let mut sql = String::from(
        "SELECT event_id,ts_ms,file,byte_offset,byte_len,terminal_key,client,provider,model,route,action_bucket,source_bucket,event_date FROM events WHERE 1=1",
    );
    fn bind(values: &mut Vec<Value>, value: Value) -> usize {
        values.push(value);
        values.len()
    }
    let mut values: Vec<Value> = Vec::new();
    if let Some(bound) = bound {
        let ts = bind(&mut values, Value::Integer(bound.ts_ms));
        let key = bind(&mut values, Value::Text(bound.event_key.clone()));
        sql.push_str(&format!(
            " AND ts_ms<=?{ts} AND (ts_ms<?{ts} OR event_id<?{key})"
        ));
    }
    if let Some(bucket) = bucket {
        let n = bind(&mut values, Value::Text(bucket.to_owned()));
        sql.push_str(&format!(" AND action_bucket=?{n}"));
    }
    for (column, value) in [
        ("terminal_key", &filter.terminal_key),
        ("provider", &filter.provider),
        ("model", &filter.model),
        ("route", &filter.route),
        ("source_bucket", &filter.source_bucket),
    ] {
        if let Some(value) = value {
            let n = bind(&mut values, Value::Text(value.clone()));
            sql.push_str(&format!(" AND {column}=?{n}"));
        }
    }
    if let Some(date) = filter.event_date {
        // Any recorded offset puts the instant within a day of the date's
        // UTC bounds; the exact date column decides.
        let start = date
            .and_hms_opt(0, 0, 0)
            .map(|midnight| midnight.and_utc().timestamp_millis())
            .unwrap_or(0);
        let low = bind(&mut values, Value::Integer(start.saturating_sub(DAY_MS)));
        let high = bind(
            &mut values,
            Value::Integer(start.saturating_add(DAY_MS.saturating_mul(2))),
        );
        let day = bind(
            &mut values,
            Value::Text(date.format("%Y-%m-%d").to_string()),
        );
        sql.push_str(&format!(
            " AND ts_ms>=?{low} AND ts_ms<?{high} AND event_date=?{day}"
        ));
    }
    sql.push_str(&format!(
        " ORDER BY ts_ms DESC,event_id DESC LIMIT {CANDIDATE_BATCH}"
    ));
    (sql, values)
}

/// A row from the unindexed end of a daily file, already filtered.
struct TailRow {
    key: AuditKeyset,
    event: AuditEvent,
    raw: Zeroizing<Vec<u8>>,
    source: usize,
    offset: u64,
}

fn read_snapshot(
    tx: &rusqlite::Transaction<'_>,
    dir: &Path,
    request: &AuditIndexRequest<'_>,
    budget: &mut DailyObservationBudget,
    accept: &dyn Fn(&AuditEvent) -> bool,
) -> Result<AuditIndexPage, AuditIndexFallback> {
    use AuditIndexFallback as Fallback;
    let cursors = read_cursors(tx)?;
    let names = reader_retained_files(dir, request.retention_days)?;
    let retained: HashSet<&str> = names.iter().map(String::as_str).collect();
    // A cursor for a file outside today's retained set (expired or removed)
    // means the worker has not pruned it yet.
    if cursors.keys().any(|file| !retained.contains(file.as_str())) {
        return Err(Fallback::Behind);
    }
    // Decoded members of compressed days this request reads, bounded for
    // the whole request.
    let cache = BlockCache::new(audit_day_file::REQUEST_CACHE_MEMBERS);
    let mut sources = Vec::with_capacity(names.len());
    let mut tail_bytes = 0_u64;
    for name in &names {
        if cursors
            .get(name)
            .is_some_and(|cursor| cursor.unindexed_rows != 0)
        {
            return Err(Fallback::Uncovered);
        }
        let source = observe_source(dir, name, cursors.get(name), &cache)?;
        tail_bytes = tail_bytes.saturating_add(source.len - source.indexed_end);
        if tail_bytes > MAX_TAIL_BYTES {
            return Err(Fallback::Behind);
        }
        sources.push(source);
    }
    let positions: HashMap<&str, usize> = sources
        .iter()
        .enumerate()
        .map(|(index, source)| (source.name.as_str(), index))
        .collect();
    let mut tail = read_tails(tx, &sources, request, accept)?;
    // Files this page read bytes from; each must still be the object the
    // path names when the page is returned.
    let mut used: Vec<bool> = sources
        .iter()
        .map(|source| source.len > source.indexed_end)
        .collect();
    // One stream per listed action bucket: each walks its own index range in
    // keyset order, and the streams are merged below.
    let buckets: Vec<Option<String>> = match &request.filter.action_buckets {
        None => vec![None],
        Some(buckets) => {
            let mut buckets = buckets.clone();
            buckets.sort();
            buckets.dedup();
            buckets.into_iter().map(Some).collect()
        }
    };
    let mut streams: Vec<CandidateStream> = buckets
        .into_iter()
        .map(|bucket| CandidateStream {
            bucket,
            bound: request.before.cloned(),
            buffer: VecDeque::new(),
            done: false,
        })
        .collect();

    let target = request.limit.saturating_add(1);
    let mut rows = Vec::new();
    let mut complete = true;
    let mut rows_read = 0_usize;
    let mut tail_rows = 0_usize;
    let mut hydrated = 0_u64;
    let mut rejected = 0_usize;
    loop {
        if rows.len() >= target {
            complete = false;
            break;
        }
        for stream in &mut streams {
            stream.fill(tx, request.filter)?;
        }
        let best = streams
            .iter()
            .enumerate()
            .filter_map(|(index, stream)| stream.buffer.front().map(|c| (index, &c.key)))
            .max_by(|left, right| left.1.cmp(right.1))
            .map(|(index, key)| (index, key.clone()));
        let tail_key = tail.front().map(|row| row.key.clone());
        let (from_tail, stream_index, key) = match (best, tail_key) {
            (None, None) => break,
            (Some((index, key)), None) => (false, index, key),
            (None, Some(key)) => (true, 0, key),
            (Some((index, stream_key)), Some(tail_key)) => {
                if tail_key > stream_key {
                    (true, 0, tail_key)
                } else {
                    (false, index, stream_key)
                }
            }
        };
        if request.floor.is_some_and(|floor| key < *floor) {
            break;
        }
        if from_tail {
            let Some(row) = tail.pop_front() else {
                break;
            };
            let source = &sources[row.source];
            let daily = crate::audit::observe_daily_row(
                &source.name,
                row.offset,
                &row.raw,
                source.identity,
                budget,
                chrono::Utc::now(),
            );
            rows.push(AuditIndexRow {
                key: row.key,
                event: row.event,
                daily,
            });
            tail_rows += 1;
            continue;
        }
        let Some(candidate) = streams[stream_index].buffer.pop_front() else {
            break;
        };
        let display_id = candidate.key.display_id().ok_or(Fallback::Unhealthy)?;
        if request.skip_ids.contains(&display_id) {
            continue;
        }
        if candidate.byte_len == 0 || candidate.byte_len > MAX_LINE_BYTES as u64 {
            return Err(Fallback::Unhealthy);
        }
        if hydrated.saturating_add(candidate.byte_len) > MAX_HYDRATE_BYTES {
            complete = false;
            break;
        }
        let Some(&position) = positions.get(candidate.file.as_str()) else {
            return Err(Fallback::Behind);
        };
        let source = &sources[position];
        used[position] = true;
        let (event, raw) = hydrate(source, &candidate, request.redact_keys)?;
        hydrated = hydrated.saturating_add(candidate.byte_len);
        rows_read += 1;
        READER_ROWS.fetch_add(1, Ordering::Relaxed);
        if !request.filter.matches(&AuditProjection::of(&event)) {
            rejected += 1;
            if rejected > MAX_REJECTED_ROWS {
                return Err(Fallback::Unhealthy);
            }
            continue;
        }
        // A caller can filter on fields that are deliberately absent from
        // the index. Ordinary misses count toward the byte budget above,
        // but neither fill the page nor indicate inconsistent index data.
        if !accept(&event) {
            continue;
        }
        let daily = crate::audit::observe_daily_row(
            &source.name,
            candidate.byte_offset,
            &raw,
            source.identity,
            budget,
            chrono::Utc::now(),
        );
        rows.push(AuditIndexRow {
            key: candidate.key,
            event,
            daily,
        });
    }
    // Every daily file this page read from must still be that object.
    for (source, used) in sources.iter().zip(used) {
        if used {
            source.revalidate_if_open()?;
        }
    }
    Ok(AuditIndexPage {
        rows,
        complete,
        rows_read,
        tail_rows,
    })
}

fn read_cursors(conn: &Connection) -> Result<HashMap<String, ReaderCursor>, AuditIndexFallback> {
    let mut statement = conn
        .prepare("SELECT file,byte_offset,source_identity,source_len,source_mtime,tail_sha256,unindexed_rows,logs_lines,logs_malformed,logs_uncovered,source_encoding,stored_tail_sha256 FROM cursor")
        .map_err(unhealthy)?;
    let mut rows = statement.query([]).map_err(unhealthy)?;
    let mut cursors = HashMap::new();
    while let Some(row) = rows.next().map_err(unhealthy)? {
        let unsigned = |index: usize| {
            row.get::<_, i64>(index)
                .map_err(unhealthy)
                .and_then(|value| u64::try_from(value).map_err(unhealthy))
        };
        let file: String = row.get(0).map_err(unhealthy)?;
        let cursor = ReaderCursor {
            offset: unsigned(1)?,
            identity: row.get(2).map_err(unhealthy)?,
            source_len: unsigned(3)?,
            mtime: row.get(4).map_err(unhealthy)?,
            tail_sha256: row.get(5).map_err(unhealthy)?,
            unindexed_rows: row.get(6).map_err(unhealthy)?,
            logs_lines: unsigned(7)?,
            logs_malformed: unsigned(8)?,
            logs_uncovered: row.get(9).map_err(unhealthy)?,
            encoding: row.get(10).map_err(unhealthy)?,
            stored_tail: row.get(11).map_err(unhealthy)?,
        };
        cursors.insert(file, cursor);
    }
    Ok(cursors)
}

/// The daily files the file reader would read, with the same name test and
/// local-date retention cutoff. A name that reader accepts but the index
/// never reads makes the index unable to answer.
fn reader_retained_files(dir: &Path, retention: u32) -> Result<Vec<String>, AuditIndexFallback> {
    let cutoff = Local::now().date_naive() - chrono::Duration::days(i64::from(retention));
    let entries = std::fs::read_dir(dir).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            AuditIndexFallback::Missing
        } else {
            AuditIndexFallback::Unhealthy
        }
    })?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(unhealthy)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // A compressed day is read under its logical name, like its plain
        // file; when both exist the plain file is the record.
        let name = audit_day_file::compressed_logical_name(&name)
            .map(str::to_owned)
            .unwrap_or(name);
        if !name.starts_with("audit-") || !name.ends_with(".jsonl") {
            continue;
        }
        let Some(date) = name
            .get(6..16)
            .and_then(|day| NaiveDate::parse_from_str(day, "%Y-%m-%d").ok())
        else {
            continue;
        };
        if date < cutoff {
            continue;
        }
        if !is_index_daily_name(&name) {
            return Err(AuditIndexFallback::Uncovered);
        }
        names.push(name);
    }
    names.sort();
    names.dedup();
    Ok(names)
}

fn is_index_daily_name(name: &str) -> bool {
    audit_day_file::is_daily_name(name)
}

fn validate_open_file_against_cursor(
    file: &AuditDayFile,
    cursor: &ReaderCursor,
) -> Result<(u64, u64, bool), AuditIndexFallback> {
    use AuditIndexFallback as Fallback;
    let identity_text = file.identity_text().ok_or(Fallback::Unhealthy)?;
    let mtime = modification_stamp(file.modified().map_err(unhealthy)?);
    match file.encoding() {
        DayEncoding::Plain => {
            let len = file.stored_len().map_err(unhealthy)?;
            if cursor.encoding != DayEncoding::Plain.as_str()
                || cursor.identity != identity_text
                || len < cursor.source_len
                || cursor.offset > len
            {
                return Err(Fallback::Behind);
            }
            // R20-L-08: Always compare mtime and revalidate checkpoint on any
            // change rather than skipping mtime validation when the file grew.
            if mtime != cursor.mtime && len == cursor.source_len {
                return Err(Fallback::Behind);
            }
            let start = cursor.offset - cursor.offset.min(CHECKPOINT_BYTES as u64);
            let mut checkpoint = Zeroizing::new(vec![0_u8; (cursor.offset - start) as usize]);
            file.read_exact_at(start, &mut checkpoint)
                .map_err(unhealthy)?;
            if digest_tail(&checkpoint) != cursor.tail_sha256 {
                return Err(Fallback::Behind);
            }
            Ok((len, cursor.offset, false))
        }
        DayEncoding::Gzip => {
            if cursor.encoding != DayEncoding::Gzip.as_str()
                || cursor.identity != identity_text
                || mtime != cursor.mtime
                || cursor.offset > cursor.source_len
                || file.stored_tail_sha256().map_err(unhealthy)? != cursor.stored_tail
            {
                return Err(Fallback::Behind);
            }
            Ok((cursor.source_len, cursor.offset, true))
        }
    }
}

/// Open one retained day and prove the snapshot's cursor still describes
/// it. For unchanged closed historical days whose `symlink_metadata` (dev, ino,
/// size, mtime, ctime, uid, mode) and cursor match a previously validated entry,
/// skips redundant open + 4 KiB SHA-256 tail hash until a displayed row is read
/// from that day.
fn observe_source(
    dir: &Path,
    name: &str,
    cursor: Option<&ReaderCursor>,
    cache: &BlockCache,
) -> Result<ReaderSource, AuditIndexFallback> {
    use AuditIndexFallback as Fallback;
    let closed_eligible =
        is_closed_past_day(name) && cursor.is_some_and(|c| c.offset == c.source_len);

    if closed_eligible && let Some(cursor) = cursor {
        let cached = closed_file_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(dir.to_path_buf(), name.to_owned()))
            .cloned();
        if let Some(entry) = cached {
            let plain_shadow = entry.encoding == DayEncoding::Gzip
                && std::fs::symlink_metadata(dir.join(name)).is_ok();
            let stat_matches = !plain_shadow
                && std::fs::symlink_metadata(dir.join(&entry.physical_name))
                    .ok()
                    .filter(|meta| meta.file_type().is_file())
                    .and_then(|meta| ClosedFileStat::of(&meta))
                    .is_some_and(|stat| stat == entry.stat);
            let cursor_matches = entry.cursor_encoding == cursor.encoding
                && entry.cursor_identity == cursor.identity
                && entry.cursor_offset == cursor.offset
                && entry.cursor_source_len == cursor.source_len
                && entry.cursor_mtime == cursor.mtime
                && entry.cursor_tail_sha256 == cursor.tail_sha256
                && entry.cursor_stored_tail == cursor.stored_tail;
            if stat_matches && cursor_matches {
                return Ok(ReaderSource {
                    dir: dir.to_path_buf(),
                    name: name.to_owned(),
                    cache: cache.clone(),
                    file: OnceCell::new(),
                    lazy_cursor: Some(cursor.clone()),
                    identity: entry.identity,
                    len: entry.len,
                    indexed_end: cursor.offset,
                    length_unproven: Cell::new(entry.length_unproven),
                });
            }
        }
    }

    let file = match AuditDayFile::open_with_cache(dir, name, OpenMode::Protected, cache) {
        Ok(Some(file)) => file,
        Ok(None) => return Err(Fallback::Behind),
        Err(_) => return Err(Fallback::Unhealthy),
    };
    let identity = file.source_identity().ok_or(Fallback::Unhealthy)?;
    let (len, indexed_end, length_unproven) = match cursor {
        None => (file.logical_len().map_err(unhealthy)?, 0, false),
        Some(cursor) => validate_open_file_against_cursor(&file, cursor)?,
    };

    if closed_eligible
        && len == indexed_end
        && let Some(cursor) = cursor
    {
        let encoding = file.encoding();
        let physical_name = match encoding {
            DayEncoding::Plain => name.to_owned(),
            DayEncoding::Gzip => audit_day_file::compressed_name(name),
        };
        if let Ok(meta) = std::fs::symlink_metadata(dir.join(&physical_name))
            && meta.file_type().is_file()
            && let Some(stat) = ClosedFileStat::of(&meta)
        {
            let mut guard = closed_file_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if guard.len() >= CLOSED_FILE_CACHE_MAX {
                guard.clear();
            }
            guard.insert(
                (dir.to_path_buf(), name.to_owned()),
                ValidatedClosedFile {
                    physical_name,
                    encoding,
                    stat,
                    cursor_encoding: cursor.encoding.clone(),
                    cursor_identity: cursor.identity.clone(),
                    cursor_offset: cursor.offset,
                    cursor_source_len: cursor.source_len,
                    cursor_mtime: cursor.mtime.clone(),
                    cursor_tail_sha256: cursor.tail_sha256.clone(),
                    cursor_stored_tail: cursor.stored_tail.clone(),
                    identity,
                    len,
                    length_unproven,
                },
            );
        }
    }

    let cell = OnceCell::new();
    let _ = cell.set(file);
    Ok(ReaderSource {
        dir: dir.to_path_buf(),
        name: name.to_owned(),
        cache: cache.clone(),
        file: cell,
        lazy_cursor: None,
        identity,
        len,
        indexed_end,
        length_unproven: Cell::new(length_unproven),
    })
}

/// Rows appended after the snapshot's cursors, read from the files held
/// open. They follow the worker's rules: a row the index could not list makes
/// the index unable to answer, so the result matches what it will list.
fn read_tails(
    tx: &rusqlite::Transaction<'_>,
    sources: &[ReaderSource],
    request: &AuditIndexRequest<'_>,
    accept: &dyn Fn(&AuditEvent) -> bool,
) -> Result<VecDeque<TailRow>, AuditIndexFallback> {
    use AuditIndexFallback as Fallback;
    let mut rows = Vec::new();
    let mut seen = HashSet::new();
    for (index, source) in sources.iter().enumerate() {
        if source.len <= source.indexed_end {
            continue;
        }
        let length = usize::try_from(source.len - source.indexed_end).map_err(unhealthy)?;
        let mut bytes = Zeroizing::new(vec![0_u8; length]);
        source.read_exact_at(source.indexed_end, &mut bytes)?;
        let mut start = 0_usize;
        // A final row without its newline is an append in progress.
        while let Some(newline) = bytes[start..].iter().position(|byte| *byte == b'\n') {
            let end = start + newline + 1;
            let line = &bytes[start..end];
            let offset = source.indexed_end + start as u64;
            start = end;
            if line.len() > MAX_LINE_BYTES {
                return Err(Fallback::Uncovered);
            }
            let Ok(event) = serde_json::from_slice::<AuditEvent>(line) else {
                continue; // Malformed rows are skipped by every reader alike.
            };
            let Some(key) = AuditKeyset::for_stored(&event, &source.name, offset) else {
                return Err(Fallback::Uncovered);
            };
            if !event.event_id.is_nil() {
                let indexed: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM events WHERE event_id=?1",
                        [&key.event_key],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(unhealthy)?;
                if indexed.is_some() || !seen.insert(event.event_id) {
                    return Err(Fallback::Uncovered);
                }
            }
            if request.before.is_some_and(|before| key >= *before)
                || request.skip_ids.contains(&event.event_id)
            {
                continue;
            }
            let event = crate::redaction::redact_audit_event(&event, request.redact_keys);
            if !request.filter.matches(&AuditProjection::of(&event)) || !accept(&event) {
                continue;
            }
            rows.push(TailRow {
                key,
                event,
                raw: Zeroizing::new(line.to_vec()),
                source: index,
                offset,
            });
        }
    }
    rows.sort_by(|left, right| right.key.cmp(&left.key));
    Ok(rows.into())
}

/// Re-read one candidate row through the file held open and prove it is the
/// row the index points at: exact line bounds, same key, same projection
/// under current redaction. Any difference rejects the whole page.
fn hydrate(
    source: &ReaderSource,
    candidate: &Candidate,
    redact_keys: &[String],
) -> Result<(AuditEvent, Zeroizing<Vec<u8>>), AuditIndexFallback> {
    use AuditIndexFallback as Fallback;
    let end = candidate
        .byte_offset
        .checked_add(candidate.byte_len)
        .ok_or(Fallback::Unhealthy)?;
    if end > source.indexed_end {
        return Err(Fallback::Unhealthy);
    }
    let lead = u64::from(candidate.byte_offset > 0);
    let length = usize::try_from(candidate.byte_len + lead).map_err(unhealthy)?;
    let mut bytes = Zeroizing::new(vec![0_u8; length]);
    source.read_exact_at(candidate.byte_offset - lead, &mut bytes)?;
    if lead == 1 {
        if bytes[0] != b'\n' {
            return Err(Fallback::Unhealthy);
        }
        bytes.remove(0);
    }
    if bytes.last() != Some(&b'\n') {
        return Err(Fallback::Unhealthy);
    }
    let event: AuditEvent = serde_json::from_slice(&bytes).map_err(unhealthy)?;
    if AuditKeyset::for_stored(&event, &source.name, candidate.byte_offset).as_ref()
        != Some(&candidate.key)
    {
        return Err(Fallback::Unhealthy);
    }
    let event = crate::redaction::redact_audit_event(&event, redact_keys);
    if !candidate.stored.equals(&AuditProjection::of(&event)) {
        return Err(Fallback::Unhealthy);
    }
    Ok((event, bytes))
}

/// Request for retained stored audit events matching an exact `tool_name` (and
/// optional exact `session_id`) via the derived `events_tool_ts` index.
pub struct ToolAuditHistoryRequest<'a> {
    pub log_dir: &'a Path,
    pub retention_days: u32,
    pub tool_name: &'a str,
    pub session_id: Option<&'a str>,
    pub redact_keys: &'a [String],
    /// Event IDs already held in memory; stored copies are skipped.
    pub skip_ids: &'a HashSet<uuid::Uuid>,
    /// Maximum matched stored rows to return.
    pub limit: usize,
}

#[derive(Debug)]
pub struct ToolAuditHistoryPage {
    /// Matching stored events redacted under `redact_keys`, newest first by
    /// `(ts_ms, event_id)`.
    pub events: Vec<AuditEvent>,
    /// True when every matching retained stored row was returned (neither
    /// `limit` nor `MAX_HYDRATE_BYTES` truncated the read).
    pub complete: bool,
    /// Stored rows re-read from daily files.
    pub rows_read: usize,
    /// Matched rows read from unindexed daily-file tails.
    pub tail_rows: usize,
    /// Malformed lines observed in retained daily files (indexed cursors plus
    /// unindexed tails).
    pub malformed_records: usize,
}

/// Read retained stored audit events matching `request.tool_name` (and optional
/// `request.session_id`) using the derived `events_tool_ts` index, re-reading
/// every returned row from its protected daily file under current redaction.
/// Blocking: run off the async executor. `persist_enabled` is the EFFECTIVE
/// paid-history gate; when false nothing is inspected or opened.
pub fn read_tool_audit_events(
    persist_enabled: bool,
    request: &ToolAuditHistoryRequest<'_>,
) -> Result<ToolAuditHistoryPage, AuditIndexFallback> {
    use AuditIndexFallback as Fallback;
    if !persist_enabled {
        return Err(Fallback::Disabled);
    }
    if request.limit == 0 {
        return Ok(ToolAuditHistoryPage {
            events: Vec::new(),
            complete: true,
            rows_read: 0,
            tail_rows: 0,
            malformed_records: 0,
        });
    }
    READER_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
    let dir = std::fs::canonicalize(request.log_dir).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Fallback::Missing
        } else {
            Fallback::Unhealthy
        }
    })?;
    let Some(_lease) = ReaderLease::acquire(&dir).map_err(unhealthy)? else {
        return Err(Fallback::Rebuilding);
    };
    let (pinned, mut conn) = open_reader_database(&dir)?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)
        .map_err(unhealthy)?;
    let version: i64 = tx
        .query_row(
            "SELECT schema_version FROM meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .map_err(unhealthy)?;
    if version != SCHEMA_VERSION {
        return Err(Fallback::Rebuilding);
    }
    let page = read_tool_snapshot(&tx, &dir, request)?;
    drop(tx);
    for (path, handle) in &pinned {
        handle
            .revalidate_current_path(path)
            .map_err(|_| Fallback::Rebuilding)?;
    }
    Ok(page)
}

fn tool_candidate_query(
    tool_name: &str,
    sql_session_id: Option<&str>,
    bound: Option<&AuditKeyset>,
) -> (String, Vec<rusqlite::types::Value>) {
    use rusqlite::types::Value;
    let mut sql = String::from(
        "SELECT event_id,ts_ms,file,byte_offset,byte_len,terminal_key,client,provider,model,route,action_bucket,source_bucket,event_date FROM events WHERE tool_name=?1",
    );
    let mut values = vec![Value::Text(tool_name.to_owned())];
    if let Some(session_id) = sql_session_id {
        values.push(Value::Text(session_id.to_owned()));
        let n = values.len();
        sql.push_str(&format!(" AND session_id=?{n}"));
    }
    if let Some(bound) = bound {
        values.push(Value::Integer(bound.ts_ms));
        let ts = values.len();
        values.push(Value::Text(bound.event_key.clone()));
        let key = values.len();
        sql.push_str(&format!(
            " AND ts_ms<=?{ts} AND (ts_ms<?{ts} OR event_id<?{key})"
        ));
    }
    sql.push_str(&format!(
        " ORDER BY ts_ms DESC,event_id DESC LIMIT {CANDIDATE_BATCH}"
    ));
    (sql, values)
}

struct ToolCandidateStream<'a> {
    tool_name: &'a str,
    sql_session_id: Option<&'a str>,
    bound: Option<AuditKeyset>,
    buffer: VecDeque<Candidate>,
    done: bool,
}

impl ToolCandidateStream<'_> {
    fn fill(&mut self, tx: &rusqlite::Transaction<'_>) -> Result<(), AuditIndexFallback> {
        if self.done || !self.buffer.is_empty() {
            return Ok(());
        }
        let (sql, values) =
            tool_candidate_query(self.tool_name, self.sql_session_id, self.bound.as_ref());
        let mut statement = tx.prepare_cached(&sql).map_err(unhealthy)?;
        let mut rows = statement
            .query(rusqlite::params_from_iter(values.iter()))
            .map_err(unhealthy)?;
        let mut fetched = 0;
        while let Some(row) = rows.next().map_err(unhealthy)? {
            let candidate = Candidate::from_row(row)?;
            self.bound = Some(candidate.key.clone());
            self.buffer.push_back(candidate);
            fetched += 1;
        }
        self.done = fetched < CANDIDATE_BATCH;
        Ok(())
    }
}

fn read_tool_tails(
    tx: &rusqlite::Transaction<'_>,
    sources: &[ReaderSource],
    request: &ToolAuditHistoryRequest<'_>,
) -> Result<(VecDeque<(AuditKeyset, AuditEvent)>, usize), AuditIndexFallback> {
    use AuditIndexFallback as Fallback;
    let mut rows = Vec::new();
    let mut seen = HashSet::new();
    let mut malformed = 0_usize;
    for source in sources {
        if source.len <= source.indexed_end {
            continue;
        }
        let length = usize::try_from(source.len - source.indexed_end).map_err(unhealthy)?;
        let mut bytes = Zeroizing::new(vec![0_u8; length]);
        source.read_exact_at(source.indexed_end, &mut bytes)?;
        let mut start = 0_usize;
        while let Some(newline) = bytes[start..].iter().position(|byte| *byte == b'\n') {
            let end = start + newline + 1;
            let line = &bytes[start..end];
            let offset = source.indexed_end + start as u64;
            start = end;
            if line.len() > MAX_LINE_BYTES {
                return Err(Fallback::Uncovered);
            }
            if line.iter().all(|byte| byte.is_ascii_whitespace()) {
                continue;
            }
            let Ok(event) = serde_json::from_slice::<AuditEvent>(line) else {
                malformed = malformed.saturating_add(1);
                continue;
            };
            let Some(key) = AuditKeyset::for_stored(&event, &source.name, offset) else {
                return Err(Fallback::Uncovered);
            };
            if !event.event_id.is_nil() {
                let indexed: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM events WHERE event_id=?1",
                        [&key.event_key],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(unhealthy)?;
                if indexed.is_some() || !seen.insert(event.event_id) {
                    return Err(Fallback::Uncovered);
                }
            }
            if !event.event_id.is_nil() && request.skip_ids.contains(&event.event_id) {
                continue;
            }
            let event = crate::redaction::redact_audit_event(&event, request.redact_keys);
            if event.tool_name != request.tool_name
                || request
                    .session_id
                    .is_some_and(|expected| event.session_id != expected)
            {
                continue;
            }
            rows.push((key, event));
        }
    }
    rows.sort_by(|left, right| right.0.cmp(&left.0));
    Ok((rows.into(), malformed))
}

/// Re-read one candidate row through the file held open, prove the index row
/// matches the physical JSONL line on disk (exact bounds, key, and stored
/// projection), and apply the caller's current `redact_keys` to the returned
/// event.
fn hydrate_tool_row(
    source: &ReaderSource,
    candidate: &Candidate,
    redact_keys: &[String],
) -> Result<AuditEvent, AuditIndexFallback> {
    use AuditIndexFallback as Fallback;
    let end = candidate
        .byte_offset
        .checked_add(candidate.byte_len)
        .ok_or(Fallback::Unhealthy)?;
    if end > source.indexed_end {
        return Err(Fallback::Unhealthy);
    }
    let lead = u64::from(candidate.byte_offset > 0);
    let length = usize::try_from(candidate.byte_len + lead).map_err(unhealthy)?;
    let mut bytes = Zeroizing::new(vec![0_u8; length]);
    source.read_exact_at(candidate.byte_offset - lead, &mut bytes)?;
    if lead == 1 {
        if bytes[0] != b'\n' {
            return Err(Fallback::Unhealthy);
        }
        bytes.remove(0);
    }
    if bytes.last() != Some(&b'\n') {
        return Err(Fallback::Unhealthy);
    }
    let raw_event: AuditEvent = serde_json::from_slice(&bytes).map_err(unhealthy)?;
    if AuditKeyset::for_stored(&raw_event, &source.name, candidate.byte_offset).as_ref()
        != Some(&candidate.key)
    {
        return Err(Fallback::Unhealthy);
    }
    let projected = projection_view(raw_event.clone(), redact_keys);
    if !candidate.stored.equals(&AuditProjection::of(&projected)) {
        return Err(Fallback::Unhealthy);
    }
    Ok(crate::redaction::redact_audit_event(
        &raw_event,
        redact_keys,
    ))
}

fn session_filter_has_redaction_marker(session: &str) -> bool {
    crate::secret_corpus::is_redaction_marker(session)
        || session.contains("<redacted")
        || session.contains("[REDACTED]")
        || session.to_ascii_lowercase().contains("[redacted]")
}

fn read_tool_snapshot(
    tx: &rusqlite::Transaction<'_>,
    dir: &Path,
    request: &ToolAuditHistoryRequest<'_>,
) -> Result<ToolAuditHistoryPage, AuditIndexFallback> {
    use AuditIndexFallback as Fallback;
    let cursors = read_cursors(tx)?;
    let names = reader_retained_files(dir, request.retention_days)?;
    let retained: HashSet<&str> = names.iter().map(String::as_str).collect();
    if cursors.keys().any(|file| !retained.contains(file.as_str())) {
        return Err(Fallback::Behind);
    }
    let cache = BlockCache::new(audit_day_file::REQUEST_CACHE_MEMBERS);
    let mut sources = Vec::with_capacity(names.len());
    let mut tail_bytes = 0_u64;
    let mut malformed_records = 0_usize;
    for name in &names {
        if let Some(cursor) = cursors.get(name) {
            if cursor.unindexed_rows != 0 || cursor.logs_uncovered != 0 {
                return Err(Fallback::Uncovered);
            }
            malformed_records = malformed_records
                .saturating_add(usize::try_from(cursor.logs_malformed).unwrap_or(usize::MAX));
        }
        let source = observe_source(dir, name, cursors.get(name), &cache)?;
        tail_bytes = tail_bytes.saturating_add(source.len - source.indexed_end);
        if tail_bytes > MAX_TAIL_BYTES {
            return Err(Fallback::Behind);
        }
        sources.push(source);
    }
    // Every indexed non-blank line with `unindexed_rows == 0` and
    // `logs_uncovered == 0` is either non-JSON (`logs_malformed`) or stored in
    // `logs_rows`; valid-JSON lines that fail `AuditEvent` deserialization (for
    // example `{}`) appear in `logs_rows` but not `events`. Counting the
    // difference keeps `malformed_records` consistent across indexed, tail, and
    // fallback scans.
    let indexed_json_rows: i64 = tx
        .query_row("SELECT COUNT(*) FROM logs_rows", [], |r| r.get(0))
        .map_err(unhealthy)?;
    let indexed_audit_rows: i64 = tx
        .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
        .map_err(unhealthy)?;
    if indexed_json_rows < indexed_audit_rows {
        return Err(Fallback::Unhealthy);
    }
    malformed_records = malformed_records.saturating_add(
        usize::try_from(indexed_json_rows - indexed_audit_rows).unwrap_or(usize::MAX),
    );
    let positions: HashMap<&str, usize> = sources
        .iter()
        .enumerate()
        .map(|(index, source)| (source.name.as_str(), index))
        .collect();
    let (mut tail, tail_malformed) = read_tool_tails(tx, &sources, request)?;
    malformed_records = malformed_records.saturating_add(tail_malformed);
    let mut used: Vec<bool> = sources
        .iter()
        .map(|source| source.len > source.indexed_end)
        .collect();

    // If the session filter contains a ModelWarden redaction marker (`<redacted>`,
    // typed `<redacted:...>`, or legacy `[REDACTED]`), caller `redact_keys` could
    // rewrite a stored `session_id` to match it; skip SQL pushdown and filter
    // after hydration.
    let sql_session_id = request
        .session_id
        .filter(|session| !session_filter_has_redaction_marker(session));
    let mut stream = ToolCandidateStream {
        tool_name: request.tool_name,
        sql_session_id,
        bound: None,
        buffer: VecDeque::new(),
        done: false,
    };

    let mut events = Vec::new();
    let mut seen_ids: HashSet<uuid::Uuid> = request
        .skip_ids
        .iter()
        .copied()
        .filter(|id| !id.is_nil())
        .collect();
    let mut complete = true;
    let mut rows_read = 0_usize;
    let mut tail_rows = 0_usize;
    let mut hydrated = 0_u64;

    loop {
        stream.fill(tx)?;
        let stream_key = stream.buffer.front().map(|c| c.key.clone());
        let tail_key = tail.front().map(|(key, _)| key.clone());
        let from_tail = match (stream_key, tail_key) {
            (None, None) => break,
            (Some(_), None) => false,
            (None, Some(_)) => true,
            (Some(sk), Some(tk)) => tk > sk,
        };
        if from_tail {
            let Some((_, event)) = tail.pop_front() else {
                break;
            };
            if !event.event_id.is_nil() && !seen_ids.insert(event.event_id) {
                continue;
            }
            if events.len() >= request.limit {
                complete = false;
                break;
            }
            events.push(event);
            tail_rows += 1;
            continue;
        }
        let Some(candidate) = stream.buffer.pop_front() else {
            break;
        };
        let display_id = candidate.key.display_id().ok_or(Fallback::Unhealthy)?;
        if !display_id.is_nil()
            && (seen_ids.contains(&display_id) || request.skip_ids.contains(&display_id))
        {
            continue;
        }
        if candidate.byte_len == 0 || candidate.byte_len > MAX_LINE_BYTES as u64 {
            return Err(Fallback::Unhealthy);
        }
        if hydrated.saturating_add(candidate.byte_len) > MAX_HYDRATE_BYTES {
            complete = false;
            break;
        }
        let Some(&position) = positions.get(candidate.file.as_str()) else {
            return Err(Fallback::Behind);
        };
        let source = &sources[position];
        used[position] = true;
        let event = hydrate_tool_row(source, &candidate, request.redact_keys)?;
        hydrated = hydrated.saturating_add(candidate.byte_len);
        rows_read += 1;
        READER_ROWS.fetch_add(1, Ordering::Relaxed);
        if event.tool_name != request.tool_name {
            return Err(Fallback::Unhealthy);
        }
        if request
            .session_id
            .is_some_and(|expected| event.session_id != expected)
        {
            continue;
        }
        if !event.event_id.is_nil() && !seen_ids.insert(event.event_id) {
            continue;
        }
        if events.len() >= request.limit {
            complete = false;
            break;
        }
        events.push(event);
    }

    for (source, was_used) in sources.iter().zip(used) {
        if was_used {
            source.revalidate_if_open()?;
        }
    }
    Ok(ToolAuditHistoryPage {
        events,
        complete,
        rows_read,
        tail_rows,
        malformed_records,
    })
}

// ---------------------------------------------------------------------------
// Logs projection (P2b). The Logs search lists every physical line of a daily
// audit file: it parses the line as any JSON value, redacts it with the
// effective Logs keys and projects it. The index stores that projection's
// filter, sort, collapse and U4 facts for every line, so Logs counts can be
// exact over the whole retention period without parsing each file per
// request. The dashboard's projection (`log_search.rs`) stays authoritative:
// its tests pin this copy, and the Logs reader re-derives every displayed row
// from its re-read line before showing it.
// ---------------------------------------------------------------------------

/// The dashboard's built-in Logs redaction keys (`log_search.rs`
/// `DEFAULT_REDACT_KEYS`): the effective Logs keys when none are configured.
/// Note: terminal `pass` keys (`DB_PASS`, `dbPass`, etc.) are masked
/// unconditionally via `secret_corpus::is_built_in_sensitive_key` /
/// `is_sensitive_pass_key` rather than adding bare `"pass"` here, because
/// `matches_configured_key` prefix-matches `pass_count`/`pass_rate`/
/// `pass_through` and extension IPC uses substring matching.
pub const LOGS_DEFAULT_REDACT_KEYS: [&str; 5] =
    ["api_key", "token", "secret", "password", "authorization"];

const LOGS_KIND_LEVEL: i64 = 1;
const LOGS_KIND_MODULE: i64 = 2;
const LOGS_KIND_PROVIDER: i64 = 3;
const LOGS_KIND_TERMINAL: i64 = 4;
/// Writer dictionary cache entries kept between batches.
const LOGS_VALUE_CACHE: usize = 100_000;
/// Accepted dictionary values one SQL `IN` list carries; a larger accepted
/// set is filtered row by row instead.
const LOGS_MAX_IN_VALUES: usize = 500;

fn default_logs_keys() -> Vec<String> {
    LOGS_DEFAULT_REDACT_KEYS
        .iter()
        .map(|key| (*key).to_owned())
        .collect()
}

/// The key set redaction distinguishes: keys match by their normalized form
/// (ASCII letters and digits, lower case), and any non-empty list turns the
/// field rules on. Order, case, punctuation and repeats do not matter.
pub fn logs_redaction_fingerprint(keys: &[String]) -> String {
    let mut normalized: Vec<String> = keys
        .iter()
        .map(|key| {
            key.chars()
                .filter(|character| character.is_ascii_alphanumeric())
                .flat_map(char::to_lowercase)
                .collect::<String>()
        })
        .filter(|key| !key.is_empty())
        .collect();
    normalized.sort();
    normalized.dedup();
    format!(
        "v1;{};{}",
        if keys.is_empty() { "off" } else { "on" },
        normalized.join(",")
    )
}

/// The keys the worker projects Logs rows under, and a generation that
/// changes with the key set.
struct LogsKeys {
    state: Mutex<(Vec<String>, u64)>,
}

impl LogsKeys {
    fn new() -> Self {
        Self {
            state: Mutex::new((default_logs_keys(), 0)),
        }
    }

    fn snapshot(&self) -> (Vec<String>, u64) {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        (state.0.clone(), state.1)
    }

    fn set(&self, keys: &[String]) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if logs_redaction_fingerprint(&state.0) != logs_redaction_fingerprint(keys) {
            state.0 = keys.to_vec();
            state.1 = state.1.wrapping_add(1);
        }
    }
}

/// One audit-file line as the Logs search projects it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogsProjection {
    /// The displayed timestamp text (capped to microseconds), or `unknown`.
    pub timestamp: String,
    /// The Logs sort key: milliseconds, or `i64::MIN` without a valid time.
    pub sort_ms: i64,
    /// Microseconds for the time filter; `None` without a valid time.
    pub ts_us: Option<i64>,
    pub level: String,
    pub module: String,
    pub provider: String,
    pub message: String,
    pub wire_format: Option<String>,
    pub correlation_id: Option<String>,
    /// `heartbeat`, `state_change` or `ungated`.
    pub gated_marker: &'static str,
    pub terminal_label: String,
    pub terminal_key: String,
    pub terminal_badge: Option<String>,
    pub terminal_detail: Option<String>,
    pub terminal_host: Option<String>,
    /// U4: an ordinary allowed audit decision, hidden by Needs attention.
    pub allowed: bool,
    pub event_id: Option<String>,
}

impl LogsProjection {
    pub fn view(&self) -> LogsRowView<'_> {
        LogsRowView {
            sort_ms: self.sort_ms,
            ts_us: self.ts_us,
            level: &self.level,
            module: &self.module,
            provider: &self.provider,
            message: &self.message,
            wire_format: self.wire_format.as_deref(),
            correlation_id: self.correlation_id.as_deref(),
            gated_marker: self.gated_marker,
            terminal_label: Some(&self.terminal_label),
            terminal_key: Some(&self.terminal_key),
            terminal_badge: self.terminal_badge.as_deref(),
            terminal_detail: self.terminal_detail.as_deref(),
            terminal_host: self.terminal_host.as_deref(),
            allowed: self.allowed,
            event_id: self.event_id.as_deref(),
        }
    }
}

/// The Logs facts of one audit-file row as a caller derived them, compared
/// with what the index stored for that row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogsRowView<'a> {
    pub sort_ms: i64,
    pub ts_us: Option<i64>,
    pub level: &'a str,
    pub module: &'a str,
    pub provider: &'a str,
    pub message: &'a str,
    pub wire_format: Option<&'a str>,
    pub correlation_id: Option<&'a str>,
    pub gated_marker: &'a str,
    pub terminal_label: Option<&'a str>,
    pub terminal_key: Option<&'a str>,
    pub terminal_badge: Option<&'a str>,
    pub terminal_detail: Option<&'a str>,
    pub terminal_host: Option<&'a str>,
    pub allowed: bool,
    pub event_id: Option<&'a str>,
}

/// What one physical line of a daily file is to the Logs search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogsLine {
    /// Whitespace only: no row, but still a line.
    Blank,
    /// Not JSON: counted as a malformed line.
    Malformed,
    /// A line the index cannot reproduce exactly (not UTF-8 text, a
    /// timestamp the search cannot cap, a leap second, or an event ID that
    /// redaction changes). Logs readers fall back.
    Uncovered,
    Row(Box<LogsProjection>),
}

/// The Logs projection of one physical line (with or without its newline),
/// redacted with `redact_keys` as the Logs search does.
pub fn logs_line_projection(row: &[u8], redact_keys: &[String]) -> LogsLine {
    let Ok(text) = std::str::from_utf8(row) else {
        return LogsLine::Uncovered;
    };
    let line = text
        .strip_suffix('\n')
        .map_or(text, |line| line.strip_suffix('\r').unwrap_or(line));
    if line.trim().is_empty() {
        return LogsLine::Blank;
    }
    let Ok(raw) = serde_json::from_str::<Value>(line) else {
        return LogsLine::Malformed;
    };
    // Detail links search the raw rows for an ID; the index stores the
    // redacted one. They must be the same text.
    let raw_event_id = logs_string_field(&raw, "event_id");
    let value = crate::redaction::redact_json(&raw, redact_keys);
    match logs_projection(&value) {
        Some(projection) if projection.event_id == raw_event_id => {
            LogsLine::Row(Box::new(projection))
        }
        _ => LogsLine::Uncovered,
    }
}

fn logs_projection(value: &Value) -> Option<LogsProjection> {
    let timestamp =
        match logs_string_field(value, "timestamp").or_else(|| logs_string_field(value, "ts")) {
            Some(timestamp) => logs_cap_timestamp(&timestamp)?,
            None => "unknown".to_owned(),
        };
    let (sort_ms, ts_us) = match chrono::DateTime::parse_from_rfc3339(&timestamp) {
        Ok(parsed) => {
            // A leap second orders by instant, not by its microsecond count.
            if parsed.timestamp_subsec_nanos() >= 1_000_000_000 {
                return None;
            }
            (
                parsed.with_timezone(&chrono::Utc).timestamp_millis(),
                Some(parsed.timestamp_micros()),
            )
        }
        Err(_) => (i64::MIN, None),
    };
    let session_id = logs_string_field(value, "session_id");
    let trace_id = logs_string_field(value, "trace_id");
    let identity: Option<crate::client_identity::ClientIdentity> = value
        .get(crate::client_identity::AUDIT_FIELD)
        .filter(|identity| identity.is_object())
        .and_then(|identity| serde_json::from_value(identity.clone()).ok());
    let terminal = crate::client_identity::terminal_view(
        identity.as_ref(),
        session_id.as_deref().unwrap_or_default(),
        &logs_string_field(value, "provider").unwrap_or_default(),
        &logs_string_field(value, "wire_format").unwrap_or_default(),
    );
    Some(LogsProjection {
        sort_ms,
        ts_us,
        level: logs_string_field(value, "level").unwrap_or_else(|| logs_derived_level(value)),
        module: logs_string_field(value, "module")
            .or_else(|| logs_string_field(value, "component"))
            .unwrap_or_else(|| "audit".to_owned()),
        provider: logs_string_field(value, "upstream_provider_name")
            .or_else(|| logs_string_field(value, "provider"))
            .unwrap_or_default(),
        message: logs_message(value),
        wire_format: logs_string_field(value, "wire_format").filter(|format| !format.is_empty()),
        correlation_id: logs_string_field(value, "correlation_id")
            .or_else(|| trace_id.clone())
            .or_else(|| session_id.clone()),
        gated_marker: logs_gated_marker(value),
        terminal_label: terminal.label,
        terminal_key: terminal.key,
        terminal_badge: terminal.badge,
        terminal_detail: identity.as_ref().map(logs_terminal_detail),
        terminal_host: identity.as_ref().and_then(|identity| identity.host.clone()),
        allowed: logs_allowed_decision(value),
        event_id: logs_string_field(value, "event_id"),
        timestamp,
    })
}

/// `log_search.rs` `string_field`.
fn logs_string_field(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(|value| match value {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    })
}

/// `log_search.rs` `cap_timestamp_to_micros`; `None` where that function
/// would slice inside a character.
fn logs_cap_timestamp(timestamp: &str) -> Option<String> {
    if timestamp == "unknown" {
        return Some(timestamp.to_owned());
    }
    let Some(dot) = timestamp.find('.') else {
        return Some(timestamp.to_owned());
    };
    let (base, rest) = timestamp.split_at(dot + 1);
    let end = rest.find(['Z', '+', '-']).unwrap_or(rest.len());
    let fraction = rest.get(..end.min(6))?;
    Some(format!("{base}{fraction}{}", &rest[end..]))
}

/// `log_search.rs` `derived_level`.
fn logs_derived_level(value: &Value) -> String {
    use crate::observability::event_severity::{audit_severity_with_outcome, component_severity};
    if let Some(event) = value.get("event").and_then(Value::as_str) {
        return component_severity(event, value.get("data").unwrap_or(&Value::Null))
            .log_level()
            .to_owned();
    }
    let enforced_outcome: Option<crate::types::EnforcedOutcome> = value
        .get("enforced_outcome")
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    audit_severity_with_outcome(
        value
            .get("risk_level")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        value
            .get("final_action")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        value
            .get("decision_source")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        enforced_outcome,
    )
    .log_level()
    .to_owned()
}

/// `log_search.rs` `message_for`.
fn logs_message(value: &Value) -> String {
    logs_string_field(value, "message")
        .or_else(|| {
            let tool = logs_string_field(value, "tool_name")?;
            let action =
                logs_string_field(value, "final_action").unwrap_or_else(|| "decision".to_owned());
            Some(format!("{tool} {action}"))
        })
        .or_else(|| logs_string_field(value, "action"))
        .or_else(|| logs_string_field(value, "event"))
        .unwrap_or_else(|| "structured log entry".to_owned())
}

/// `log_search.rs` `gated_state_marker_value`.
fn logs_gated_marker(value: &Value) -> &'static str {
    let Some(data) = value.get("data") else {
        return "ungated";
    };
    if data.get("heartbeat").is_some() {
        "heartbeat"
    } else if data.get("state_change").is_some() {
        "state_change"
    } else {
        "ungated"
    }
}

/// `log_search.rs` `is_allowed_audit_decision` for an audit-file row.
fn logs_allowed_decision(value: &Value) -> bool {
    if value.get("event").is_some() {
        return false;
    }
    let text = |key: &str| value.get(key).and_then(Value::as_str);
    let (Some(action), Some(tool), Some(heuristic)) = (
        text("final_action"),
        text("tool_name"),
        text("heuristic_result"),
    ) else {
        return false;
    };
    if !action.trim().eq_ignore_ascii_case("allow")
        || tool.trim().is_empty()
        || heuristic.to_ascii_lowercase().contains("flag")
    {
        return false;
    }
    let source = match value.get("decision_source") {
        None => "",
        Some(Value::String(source)) => source.as_str(),
        _ => return false,
    };
    let ordinary_source = matches!(
        source,
        "" | "pipeline"
            | "heuristic"
            | "judge"
            | "arbitration"
            | "denylist"
            | "circuit_breaker"
            | "allocation"
            | "tool_chain"
            | "unjudged_flag_action"
    ) || source.starts_with("heuristic=");
    if !ordinary_source {
        return false;
    }
    if value
        .get("enforced_outcome")
        .is_some_and(|outcome| !outcome.is_null())
    {
        return false;
    }
    ![
        "approval_state",
        "approval_token",
        "approval_ref_event_id",
        "delivery",
        "block_notice_in_response",
        "dlp_verdict",
        "dlp_action",
    ]
    .iter()
    .any(|key| value.get(*key).is_some_and(|value| !value.is_null()))
}

/// `handlers/audit.rs` `terminal_identity_summary`.
fn logs_terminal_detail(identity: &crate::client_identity::ClientIdentity) -> String {
    let project = identity
        .project_dir
        .as_deref()
        .map(|project| format!("Project directory: {project} · "))
        .unwrap_or_default();
    format!(
        "{project}Working directory: {} · Host: {}",
        identity.cwd.as_deref().unwrap_or("not reported"),
        identity.host_display()
    )
}

/// The keyed collapse identity of one row: two rows collapse in the Logs
/// list exactly when every field of the Logs collapse key is equal.
fn logs_collapse(key: &[u8; 32], row: &LogsRowView<'_>) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(b"mw-logs-collapse-v1");
    hasher.update(key);
    for field in [
        Some("audit"),
        Some(row.module),
        Some(row.provider),
        Some(row.level),
        Some(row.message),
        row.wire_format,
        row.correlation_id,
        Some(row.gated_marker),
        row.terminal_label,
        row.terminal_key,
        row.terminal_badge,
        row.terminal_detail,
        row.terminal_host,
    ] {
        match field {
            None => hasher.update([0_u8]),
            Some(text) => {
                hasher.update([1_u8]);
                hasher.update((text.len() as u64).to_le_bytes());
                hasher.update(text.as_bytes());
            }
        }
    }
    let digest = hasher.finalize();
    let mut first = [0_u8; 8];
    first.copy_from_slice(&digest[..8]);
    i64::from_le_bytes(first)
}

/// Logs order key: newest first, rows without a valid time last.
fn logs_rank(sort_ms: i64) -> i64 {
    if sort_ms == i64::MIN {
        i64::MAX
    } else {
        -sort_ms
    }
}

fn logs_sort_ms(rank: i64) -> i64 {
    if rank == i64::MAX { i64::MIN } else { -rank }
}

/// A canonical daily file's day number; its order is the file name order.
fn logs_file_no(name: &str) -> Option<i64> {
    use chrono::Datelike;
    if !is_index_daily_name(name) {
        return None;
    }
    NaiveDate::parse_from_str(name.get(6..16)?, "%Y-%m-%d")
        .ok()
        .map(|day| i64::from(day.num_days_from_ce()))
}

fn logs_terminal_value(key: &str, label: &str, host: Option<&str>) -> String {
    serde_json::json!([key, label, host]).to_string()
}

/// Writer side of the Logs projection: dictionary ids and the digest key.
struct LogsWriter {
    keys: Vec<String>,
    digest_key: [u8; 32],
    values: HashMap<i64, HashMap<String, i64>>,
    cached: usize,
}

impl LogsWriter {
    fn new(keys: &[String]) -> Self {
        Self {
            keys: keys.to_vec(),
            digest_key: [0; 32],
            values: HashMap::new(),
            cached: 0,
        }
    }

    fn value_id(
        &mut self,
        tx: &rusqlite::Transaction<'_>,
        kind: i64,
        value: &str,
    ) -> io::Result<i64> {
        if let Some(id) = self.values.get(&kind).and_then(|values| values.get(value)) {
            return Ok(*id);
        }
        tx.execute(
            "INSERT INTO logs_values(kind,value) VALUES(?1,?2) ON CONFLICT(kind,value) DO NOTHING",
            params![kind, value],
        )
        .map_err(sql_error)?;
        let id: i64 = tx
            .query_row(
                "SELECT id FROM logs_values WHERE kind=?1 AND value=?2",
                params![kind, value],
                |r| r.get(0),
            )
            .map_err(sql_error)?;
        if self.cached >= LOGS_VALUE_CACHE {
            self.values.clear();
            self.cached = 0;
        }
        self.values
            .entry(kind)
            .or_default()
            .insert(value.to_owned(), id);
        self.cached += 1;
        Ok(id)
    }

    fn insert(
        &mut self,
        tx: &rusqlite::Transaction<'_>,
        row: &LogsProjection,
        file_no: i64,
        line_number: u64,
        byte_offset: u64,
        byte_len: u64,
    ) -> io::Result<()> {
        let level = self.value_id(tx, LOGS_KIND_LEVEL, &row.level)?;
        let module = self.value_id(tx, LOGS_KIND_MODULE, &row.module)?;
        let provider = self.value_id(tx, LOGS_KIND_PROVIDER, &row.provider)?;
        let terminal = self.value_id(
            tx,
            LOGS_KIND_TERMINAL,
            &logs_terminal_value(
                &row.terminal_key,
                &row.terminal_label,
                row.terminal_host.as_deref(),
            ),
        )?;
        let collapse = logs_collapse(&self.digest_key, &row.view());
        tx.execute(
            "INSERT INTO logs_rows(rank,file_no,line_number,byte_offset,byte_len,ts_us,level_id,module_id,provider_id,terminal_id,collapse,allowed,event_id) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![
                logs_rank(row.sort_ms),
                file_no,
                checked_sql_integer(line_number)?,
                checked_sql_integer(byte_offset)?,
                checked_sql_integer(byte_len)?,
                row.ts_us,
                level,
                module,
                provider,
                terminal,
                collapse,
                row.allowed,
                row.event_id,
            ],
        )
        .map_err(sql_error)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Logs reader (P2b). One snapshot answers one Logs request: the audit rows
// that pass the caller's filters in Logs order, the rows a page displays
// re-read from their daily files, and the event-ID lookups for memory rows
// and detail links. Anything it cannot prove returns a fallback reason, and
// the caller scans the daily files the old way.
// ---------------------------------------------------------------------------

/// A Logs field filter: the caller's rule for one stored text value.
pub type LogsValueFilter<'a> = &'a dyn Fn(&str) -> bool;
/// A Logs terminal filter on a row's terminal `(label, key)`.
pub type LogsTerminalFilter<'a> = &'a dyn Fn(&str, &str) -> bool;

/// One Logs request against the index. Field filters are the caller's own
/// rules, evaluated on each distinct stored value, so the index never
/// reimplements their syntax.
pub struct LogsIndexRequest<'a> {
    pub log_dir: &'a Path,
    pub retention_days: u32,
    /// The search's effective redaction keys. The index answers only when
    /// it projected its rows under the same key set.
    pub redact_keys: &'a [String],
    /// Inclusive bounds. Without a valid time a row matches only when both
    /// are absent.
    pub from: Option<chrono::DateTime<chrono::Utc>>,
    pub to: Option<chrono::DateTime<chrono::Utc>>,
    pub level: Option<LogsValueFilter<'a>>,
    pub module: Option<LogsValueFilter<'a>>,
    pub provider: Option<LogsValueFilter<'a>>,
    /// `(label, key)` of an audit row's terminal.
    pub terminal: Option<LogsTerminalFilter<'a>>,
}

/// Where one Logs row is: the snapshot's file index, its 1-based physical
/// line number and its exact bytes, newline included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LogsRowLocator {
    pub file: usize,
    pub line_number: u64,
    pub byte_offset: u64,
    pub byte_len: u64,
}

/// One audit-file row that passed the request's filters, in Logs order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogsIndexRow {
    pub locator: LogsRowLocator,
    pub sort_ms: i64,
    pub ts_us: Option<i64>,
    /// Equal for two rows exactly when their Logs collapse keys are equal.
    pub collapse: i64,
    pub allowed: bool,
    /// Resolve with [`LogsIndexSnapshot::terminal`].
    pub terminal: i64,
}

/// A row's terminal as the S6 facets show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogsTerminal<'a> {
    pub key: &'a str,
    pub label: &'a str,
    pub host: Option<&'a str>,
}

struct LogsValue {
    kind: i64,
    text: String,
    terminal: Option<(String, String, Option<String>)>,
    accepted: bool,
}

/// A row from the unindexed end of a daily file, projected for this request.
struct LogsTailRow {
    rank: i64,
    file_no: i64,
    row: LogsIndexRow,
    level: i64,
    module: i64,
    provider: i64,
    event_id: Option<String>,
    raw: Zeroizing<Vec<u8>>,
}

/// What the index stored for one row, compared with a re-read row.
struct LogsStored {
    rank: i64,
    ts_us: Option<i64>,
    level: i64,
    module: i64,
    provider: i64,
    terminal: i64,
    collapse: i64,
    allowed: bool,
    event_id: Option<String>,
    line_number: u64,
    byte_len: u64,
}

pub struct LogsIndexSnapshot {
    // Field order is drop order: the connection closes before the files it
    // pinned and before the reader lease ends.
    conn: Connection,
    pinned: IndexPins,
    sources: Vec<ReaderSource>,
    file_nos: Vec<i64>,
    positions: HashMap<i64, usize>,
    used: Vec<Cell<bool>>,
    tail: Vec<LogsTailRow>,
    tail_at: HashMap<(usize, u64), usize>,
    values: HashMap<i64, LogsValue>,
    digest_key: [u8; 32],
    from_us: Option<i64>,
    to_us: Option<i64>,
    bounded: bool,
    sql_filters: Vec<(&'static str, Vec<i64>)>,
    /// True only when an active filter accepted more than `LOGS_MAX_IN_VALUES`
    /// dictionary IDs and must still be checked per row in Rust.
    has_rust_only_filter: bool,
    /// A field filter accepts no stored value: no stored row can match.
    no_stored_match: bool,
    malformed: usize,
    _lease: ReaderLease,
}

impl LogsIndexSnapshot {
    /// Open one read snapshot for a Logs request, or say why the index
    /// cannot answer it. Blocking: run off the async executor.
    /// `persist_enabled` is the EFFECTIVE paid-history gate; when it is false
    /// nothing is inspected or opened.
    pub fn open(
        persist_enabled: bool,
        request: &LogsIndexRequest<'_>,
    ) -> Result<Self, AuditIndexFallback> {
        use AuditIndexFallback as Fallback;
        if !persist_enabled {
            return Err(Fallback::Disabled);
        }
        READER_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
        let dir = std::fs::canonicalize(request.log_dir).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Fallback::Missing
            } else {
                Fallback::Unhealthy
            }
        })?;
        let Some(lease) = ReaderLease::acquire(&dir).map_err(unhealthy)? else {
            return Err(Fallback::Rebuilding);
        };
        let (pinned, conn) = open_reader_database(&dir)?;
        // The first SELECT pins one WAL snapshot for every later query in
        // this request: cursors, counters, dictionary and rows agree.
        conn.execute_batch("BEGIN").map_err(unhealthy)?;
        let version: i64 = conn
            .query_row(
                "SELECT schema_version FROM meta WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(unhealthy)?;
        if version != SCHEMA_VERSION {
            return Err(Fallback::Rebuilding);
        }
        let (redaction, key): (String, Vec<u8>) = conn
            .query_row(
                "SELECT logs_redaction,logs_digest_key FROM meta WHERE singleton=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(unhealthy)?;
        if redaction != logs_redaction_fingerprint(request.redact_keys) {
            return Err(Fallback::Redaction);
        }
        let digest_key: [u8; 32] = key.as_slice().try_into().map_err(unhealthy)?;
        let cursors = read_cursors(&conn)?;
        let names = reader_retained_files(&dir, request.retention_days)?;
        logs_files_covered(&dir, &names)?;
        // Decoded members of compressed days this request reads, bounded
        // for the whole request.
        let cache = BlockCache::new(audit_day_file::REQUEST_CACHE_MEMBERS);
        let retained: HashSet<&str> = names.iter().map(String::as_str).collect();
        if cursors.keys().any(|file| !retained.contains(file.as_str())) {
            return Err(Fallback::Behind);
        }
        let mut sources = Vec::with_capacity(names.len());
        let mut file_nos = Vec::with_capacity(names.len());
        let mut tail_bytes = 0_u64;
        let mut malformed = 0_usize;
        for name in &names {
            let cursor = cursors.get(name);
            if cursor.is_some_and(|cursor| cursor.logs_uncovered != 0) {
                return Err(Fallback::Uncovered);
            }
            let source = observe_source(&dir, name, cursor, &cache)?;
            tail_bytes = tail_bytes.saturating_add(source.len - source.indexed_end);
            if tail_bytes > MAX_TAIL_BYTES {
                return Err(Fallback::Behind);
            }
            malformed = malformed.saturating_add(
                usize::try_from(cursor.map_or(0, |cursor| cursor.logs_malformed))
                    .map_err(unhealthy)?,
            );
            file_nos.push(logs_file_no(name).ok_or(Fallback::Uncovered)?);
            sources.push(source);
        }
        let positions: HashMap<i64, usize> = file_nos
            .iter()
            .enumerate()
            .map(|(index, file_no)| (*file_no, index))
            .collect();
        let mut values = logs_read_values(&conn)?;
        let mut snapshot = Self {
            used: sources.iter().map(|_| Cell::new(false)).collect(),
            conn,
            pinned,
            sources,
            file_nos,
            positions,
            tail: Vec::new(),
            tail_at: HashMap::new(),
            values: HashMap::new(),
            digest_key,
            from_us: request.from.map(|from| {
                from.timestamp_micros()
                    .saturating_add(i64::from(from.timestamp_subsec_nanos() % 1_000 != 0))
            }),
            to_us: request.to.map(|to| to.timestamp_micros()),
            bounded: request.from.is_some() || request.to.is_some(),
            sql_filters: Vec::new(),
            has_rust_only_filter: false,
            no_stored_match: false,
            malformed,
            _lease: lease,
        };
        let stored_ids: HashSet<i64> = values.keys().copied().collect();
        let tail_malformed = snapshot.read_tails(&cursors, request.redact_keys, &mut values)?;
        snapshot.malformed = snapshot.malformed.saturating_add(tail_malformed);
        // Each distinct value is judged once, by the caller's own rules.
        for value in values.values_mut() {
            value.accepted = match value.kind {
                LOGS_KIND_LEVEL => request
                    .level
                    .is_none_or(|accept| accept(value.text.as_str())),
                LOGS_KIND_MODULE => request
                    .module
                    .is_none_or(|accept| accept(value.text.as_str())),
                LOGS_KIND_PROVIDER => request
                    .provider
                    .is_none_or(|accept| accept(value.text.as_str())),
                LOGS_KIND_TERMINAL => request.terminal.is_none_or(|accept| {
                    value
                        .terminal
                        .as_ref()
                        .is_some_and(|(key, label, _)| accept(label.as_str(), key.as_str()))
                }),
                _ => false,
            };
        }
        for (kind, column, filtered) in [
            (LOGS_KIND_LEVEL, "level_id", request.level.is_some()),
            (LOGS_KIND_MODULE, "module_id", request.module.is_some()),
            (
                LOGS_KIND_PROVIDER,
                "provider_id",
                request.provider.is_some(),
            ),
            (
                LOGS_KIND_TERMINAL,
                "terminal_id",
                request.terminal.is_some(),
            ),
        ] {
            if !filtered {
                continue;
            }
            let of_kind: Vec<(i64, bool)> = values
                .iter()
                .filter(|(id, value)| value.kind == kind && stored_ids.contains(id))
                .map(|(id, value)| (*id, value.accepted))
                .collect();
            let mut accepted: Vec<i64> = of_kind
                .iter()
                .filter(|(_, accepted)| *accepted)
                .map(|(id, _)| *id)
                .collect();
            if accepted.is_empty() {
                snapshot.no_stored_match = true;
            } else if accepted.len() < of_kind.len() {
                if accepted.len() <= LOGS_MAX_IN_VALUES {
                    accepted.sort_unstable();
                    snapshot.sql_filters.push((column, accepted));
                } else {
                    snapshot.has_rust_only_filter = true;
                }
            }
        }
        snapshot.values = values;
        Ok(snapshot)
    }

    /// Read the bytes past each file's cursor (bounded by `MAX_TAIL_BYTES`)
    /// exactly as the Logs search reads lines, a final line without its
    /// newline included. Returns the malformed lines among them.
    fn read_tails(
        &mut self,
        cursors: &HashMap<String, ReaderCursor>,
        redact_keys: &[String],
        values: &mut HashMap<i64, LogsValue>,
    ) -> Result<usize, AuditIndexFallback> {
        use AuditIndexFallback as Fallback;
        let mut lookup: HashMap<(i64, String), i64> = values
            .iter()
            .map(|(id, value)| ((value.kind, value.text.clone()), *id))
            .collect();
        let mut next_local = values.keys().max().copied().unwrap_or(0).saturating_add(1);
        let mut id_for = |kind: i64,
                          text: String,
                          values: &mut HashMap<i64, LogsValue>|
         -> Result<i64, AuditIndexFallback> {
            if let Some(id) = lookup.get(&(kind, text.clone())) {
                return Ok(*id);
            }
            let terminal = if kind == LOGS_KIND_TERMINAL {
                Some(logs_parse_terminal(&text)?)
            } else {
                None
            };
            let id = next_local;
            next_local = next_local.saturating_add(1);
            lookup.insert((kind, text.clone()), id);
            values.insert(
                id,
                LogsValue {
                    kind,
                    text,
                    terminal,
                    accepted: false,
                },
            );
            Ok(id)
        };
        let mut malformed = 0_usize;
        let mut tail = Vec::new();
        for (index, source) in self.sources.iter().enumerate() {
            if source.len <= source.indexed_end {
                continue;
            }
            self.used[index].set(true);
            let length = usize::try_from(source.len - source.indexed_end).map_err(unhealthy)?;
            let mut bytes = Zeroizing::new(vec![0_u8; length]);
            source.read_exact_at(source.indexed_end, &mut bytes)?;
            let mut line_number = cursors
                .get(&source.name)
                .map_or(0, |cursor| cursor.logs_lines);
            let mut start = 0_usize;
            while start < bytes.len() {
                let end = bytes[start..]
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .map_or(bytes.len(), |newline| start + newline + 1);
                let line = &bytes[start..end];
                let offset = source.indexed_end + start as u64;
                start = end;
                line_number = line_number.checked_add(1).ok_or(Fallback::Unhealthy)?;
                if line.len() > MAX_LINE_BYTES {
                    return Err(Fallback::Uncovered);
                }
                let projection = match logs_line_projection(line, redact_keys) {
                    LogsLine::Blank => continue,
                    LogsLine::Malformed => {
                        malformed = malformed.saturating_add(1);
                        continue;
                    }
                    LogsLine::Uncovered => return Err(Fallback::Uncovered),
                    LogsLine::Row(projection) => projection,
                };
                let level = id_for(LOGS_KIND_LEVEL, projection.level.clone(), values)?;
                let module = id_for(LOGS_KIND_MODULE, projection.module.clone(), values)?;
                let provider = id_for(LOGS_KIND_PROVIDER, projection.provider.clone(), values)?;
                let terminal = id_for(
                    LOGS_KIND_TERMINAL,
                    logs_terminal_value(
                        &projection.terminal_key,
                        &projection.terminal_label,
                        projection.terminal_host.as_deref(),
                    ),
                    values,
                )?;
                let rank = logs_rank(projection.sort_ms);
                tail.push(LogsTailRow {
                    rank,
                    file_no: self.file_nos[index],
                    row: LogsIndexRow {
                        locator: LogsRowLocator {
                            file: index,
                            line_number,
                            byte_offset: offset,
                            byte_len: line.len() as u64,
                        },
                        sort_ms: projection.sort_ms,
                        ts_us: projection.ts_us,
                        collapse: logs_collapse(&self.digest_key, &projection.view()),
                        allowed: projection.allowed,
                        terminal,
                    },
                    level,
                    module,
                    provider,
                    event_id: projection.event_id.clone(),
                    raw: Zeroizing::new(line.to_vec()),
                });
            }
        }
        tail.sort_by_key(|row| (row.rank, row.file_no, row.row.locator.line_number));
        self.tail_at = tail
            .iter()
            .enumerate()
            .map(|(position, row)| {
                (
                    (row.row.locator.file, row.row.locator.byte_offset),
                    position,
                )
            })
            .collect();
        self.tail = tail;
        Ok(malformed)
    }

    fn accepts(&self, ids: [i64; 4], ts_us: Option<i64>) -> Result<bool, AuditIndexFallback> {
        for id in ids {
            match self.values.get(&id) {
                Some(value) if value.accepted => {}
                Some(_) => return Ok(false),
                None => return Err(AuditIndexFallback::Unhealthy),
            }
        }
        Ok(match ts_us {
            None => !self.bounded,
            Some(ts) => {
                self.from_us.is_none_or(|from| ts >= from) && self.to_us.is_none_or(|to| ts <= to)
            }
        })
    }

    fn build_logs_where(
        &self,
        allowed_filter: Option<bool>,
    ) -> (String, Vec<rusqlite::types::Value>) {
        use rusqlite::types::Value as SqlValue;
        let low = self.to_us.map_or(i64::MIN, |to| -to.div_euclid(1_000));
        let high = self
            .from_us
            .map_or(if self.bounded { i64::MAX - 1 } else { i64::MAX }, |from| {
                -from.div_euclid(1_000)
            });
        let mut sql = String::from("rank>=?1 AND rank<=?2");
        let mut values = vec![SqlValue::Integer(low), SqlValue::Integer(high)];
        if let Some(allowed) = allowed_filter {
            let p = values.len() + 1;
            sql.push_str(&format!(" AND allowed=?{p}"));
            values.push(SqlValue::Integer(i64::from(allowed)));
        }
        if self.bounded {
            sql.push_str(" AND ts_us IS NOT NULL");
            if let Some(from) = self.from_us {
                let p = values.len() + 1;
                sql.push_str(&format!(" AND ts_us>=?{p}"));
                values.push(SqlValue::Integer(from));
            }
            if let Some(to) = self.to_us {
                let p = values.len() + 1;
                sql.push_str(&format!(" AND ts_us<=?{p}"));
                values.push(SqlValue::Integer(to));
            }
        }
        for (column, ids) in &self.sql_filters {
            let first = values.len() + 1;
            let placeholders: Vec<String> = (first..first + ids.len())
                .map(|n| format!("?{n}"))
                .collect();
            sql.push_str(&format!(" AND {column} IN ({})", placeholders.join(",")));
            values.extend(ids.iter().map(|id| SqlValue::Integer(*id)));
        }
        (sql, values)
    }

    /// Whether every active filter on this snapshot is pushed into SQLite.
    pub fn can_push_attention_sql(&self) -> bool {
        !self.has_rust_only_filter
    }

    /// Count matching physical rows via SQLite `SELECT COUNT(*)` plus tail.
    pub fn count_matching_rows(&self) -> Result<usize, AuditIndexFallback> {
        let mut count = 0usize;
        if !self.no_stored_match {
            if !self.has_rust_only_filter {
                let (where_sql, values) = self.build_logs_where(None);
                let sql = format!("SELECT COUNT(*) FROM logs_rows WHERE {where_sql}");
                let stored: i64 = self
                    .conn
                    .query_row(&sql, rusqlite::params_from_iter(values.iter()), |r| {
                        r.get(0)
                    })
                    .map_err(unhealthy)?;
                count = count.saturating_add(usize::try_from(stored).map_err(unhealthy)?);
            } else {
                self.walk(&mut |_| {
                    count = count.saturating_add(1);
                })?;
                return Ok(count);
            }
        }
        for next in &self.tail {
            if self.accepts(
                [next.level, next.module, next.provider, next.row.terminal],
                next.row.ts_us,
            )? {
                count = count.saturating_add(1);
            }
        }
        Ok(count)
    }

    /// Fetch one page of matching physical rows directly with SQLite
    /// `ORDER BY rank, file_no, line_number LIMIT ? OFFSET ?`, merged with any
    /// unindexed tail rows in exact newest-first order.
    pub fn query_page_rows(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<LogsIndexRow>, AuditIndexFallback> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        if self.has_rust_only_filter {
            let mut out = Vec::with_capacity(limit.min(256));
            let mut seen = 0usize;
            self.walk(&mut |row| {
                if seen >= offset && out.len() < limit {
                    out.push(*row);
                }
                seen = seen.saturating_add(1);
            })?;
            return Ok(out);
        }
        let mut matching_tail: Vec<&LogsTailRow> = Vec::new();
        for next in &self.tail {
            if self.accepts(
                [next.level, next.module, next.provider, next.row.terminal],
                next.row.ts_us,
            )? {
                matching_tail.push(next);
            }
        }
        if self.no_stored_match {
            return Ok(matching_tail
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|t| t.row)
                .collect());
        }

        use rusqlite::types::Value as SqlValue;
        let t_len = matching_tail.len();
        let sql_offset = offset.saturating_sub(t_len);
        let sql_limit = limit.saturating_add(t_len);
        let (where_sql, mut values) = self.build_logs_where(None);
        let p_lim = values.len() + 1;
        values.push(SqlValue::Integer(
            i64::try_from(sql_limit).unwrap_or(i64::MAX),
        ));
        let p_off = values.len() + 1;
        values.push(SqlValue::Integer(
            i64::try_from(sql_offset).unwrap_or(i64::MAX),
        ));
        let sql = format!(
            "SELECT rank,file_no,line_number,byte_offset,byte_len,ts_us,terminal_id,collapse,allowed \
             FROM logs_rows WHERE {where_sql} ORDER BY rank,file_no,line_number LIMIT ?{p_lim} OFFSET ?{p_off}"
        );
        let mut statement = self.conn.prepare(&sql).map_err(unhealthy)?;
        let mut rows = statement
            .query(rusqlite::params_from_iter(values.iter()))
            .map_err(unhealthy)?;
        let mut stored_window: Vec<((i64, i64, u64), LogsIndexRow)> = Vec::new();
        while let Some(row) = rows.next().map_err(unhealthy)? {
            let rank: i64 = row.get(0).map_err(unhealthy)?;
            let file_no: i64 = row.get(1).map_err(unhealthy)?;
            let unsigned = |index: usize| {
                row.get::<_, i64>(index)
                    .map_err(unhealthy)
                    .and_then(|value| u64::try_from(value).map_err(unhealthy))
            };
            let line_number = unsigned(2)?;
            let file = *self
                .positions
                .get(&file_no)
                .ok_or(AuditIndexFallback::Unhealthy)?;
            let allowed: i64 = row.get(8).map_err(unhealthy)?;
            stored_window.push((
                (rank, file_no, line_number),
                LogsIndexRow {
                    locator: LogsRowLocator {
                        file,
                        line_number,
                        byte_offset: unsigned(3)?,
                        byte_len: unsigned(4)?,
                    },
                    sort_ms: logs_sort_ms(rank),
                    ts_us: row.get(5).map_err(unhealthy)?,
                    collapse: row.get(7).map_err(unhealthy)?,
                    allowed: allowed != 0,
                    terminal: row.get(6).map_err(unhealthy)?,
                },
            ));
        }
        let mut out = Vec::with_capacity(limit);
        let (mut merged_idx, mut t_idx) = if let Some((first_key, _)) = stored_window.first() {
            if sql_offset == 0 {
                (0usize, 0usize)
            } else {
                let t_before = matching_tail.partition_point(|t| {
                    (t.rank, t.file_no, t.row.locator.line_number) < *first_key
                });
                (sql_offset.saturating_add(t_before), t_before)
            }
        } else {
            // All stored rows precede sql_offset; count stored total to find tail start.
            let (count_where, count_vals) = self.build_logs_where(None);
            let stored_total = usize::try_from(
                self.conn
                    .query_row(
                        &format!("SELECT COUNT(*) FROM logs_rows WHERE {count_where}"),
                        rusqlite::params_from_iter(count_vals.iter()),
                        |r| r.get::<_, i64>(0),
                    )
                    .map_err(unhealthy)?,
            )
            .map_err(unhealthy)?;
            (stored_total, 0usize)
        };
        let mut s_idx = 0usize;
        while out.len() < limit && (s_idx < stored_window.len() || t_idx < matching_tail.len()) {
            let take_tail = match (matching_tail.get(t_idx), stored_window.get(s_idx)) {
                (Some(t), Some((sk, _))) => (t.rank, t.file_no, t.row.locator.line_number) < *sk,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            if take_tail {
                if merged_idx >= offset {
                    out.push(matching_tail[t_idx].row);
                }
                t_idx += 1;
            } else {
                if merged_idx >= offset {
                    out.push(stored_window[s_idx].1);
                }
                s_idx += 1;
            }
            merged_idx = merged_idx.saturating_add(1);
        }
        Ok(out)
    }

    /// Attention-view fast walk (`allowed = 0` only): uses the secondary index
    /// `logs_rows_allowed_rank` to skip all ordinary allowed rows, computes the
    /// exact `hidden_allowed` count via `SELECT COUNT(*)`, and runs an O(log N)
    /// intervening-row check ONLY when two consecutive non-allowed rows share
    /// the same collapse digest, preserving 100% collapse parity.
    ///
    /// The callback receives `(row, split_run)` where `split_run` is `true`
    /// when a hidden allowed row appeared between the previous yielded row and
    /// `row`, preventing them from collapsing into one run.
    pub fn walk_attention(
        &self,
        visit: &mut dyn FnMut(&LogsIndexRow, bool),
    ) -> Result<usize, AuditIndexFallback> {
        if self.has_rust_only_filter {
            let mut hidden = 0usize;
            let mut saw_hidden_since_last = false;
            self.walk(&mut |row| {
                if row.allowed {
                    hidden = hidden.saturating_add(1);
                    saw_hidden_since_last = true;
                } else {
                    visit(row, saw_hidden_since_last);
                    saw_hidden_since_last = false;
                }
            })?;
            return Ok(hidden);
        }

        let mut hidden_allowed = 0usize;
        let mut allowed_tail_keys: Vec<(i64, i64, u64)> = Vec::new();
        let mut non_allowed_tail: Vec<&LogsTailRow> = Vec::new();
        for next in &self.tail {
            if self.accepts(
                [next.level, next.module, next.provider, next.row.terminal],
                next.row.ts_us,
            )? {
                if next.row.allowed {
                    hidden_allowed = hidden_allowed.saturating_add(1);
                    allowed_tail_keys.push((next.rank, next.file_no, next.row.locator.line_number));
                } else {
                    non_allowed_tail.push(next);
                }
            }
        }

        if !self.no_stored_match {
            let (where_hidden, vals_hidden) = self.build_logs_where(Some(true));
            let sql_hidden = format!("SELECT COUNT(*) FROM logs_rows WHERE {where_hidden}");
            let stored_hidden: i64 = self
                .conn
                .query_row(
                    &sql_hidden,
                    rusqlite::params_from_iter(vals_hidden.iter()),
                    |r| r.get(0),
                )
                .map_err(unhealthy)?;
            hidden_allowed =
                hidden_allowed.saturating_add(usize::try_from(stored_hidden).map_err(unhealthy)?);
        }

        let check_intervening = |prev: (i64, i64, u64),
                                 curr: (i64, i64, u64)|
         -> Result<bool, AuditIndexFallback> {
            // Check allowed tail keys first (sorted ascending).
            let pos = allowed_tail_keys.partition_point(|k| *k <= prev);
            if allowed_tail_keys.get(pos).is_some_and(|k| *k < curr) {
                return Ok(true);
            }
            if self.no_stored_match {
                return Ok(false);
            }
            use rusqlite::types::Value as SqlValue;
            let (where_hidden, mut vals) = self.build_logs_where(Some(true));
            let a1 = vals.len() + 1;
            vals.push(SqlValue::Integer(prev.0));
            let a2 = vals.len() + 1;
            vals.push(SqlValue::Integer(prev.1));
            let a3 = vals.len() + 1;
            vals.push(SqlValue::Integer(i64::try_from(prev.2).map_err(unhealthy)?));
            let b1 = vals.len() + 1;
            vals.push(SqlValue::Integer(curr.0));
            let b2 = vals.len() + 1;
            vals.push(SqlValue::Integer(curr.1));
            let b3 = vals.len() + 1;
            vals.push(SqlValue::Integer(i64::try_from(curr.2).map_err(unhealthy)?));
            let sql = format!(
                "SELECT 1 FROM logs_rows WHERE {where_hidden} \
                 AND (rank>?{a1} OR (rank=?{a1} AND (file_no>?{a2} OR (file_no=?{a2} AND line_number>?{a3})))) \
                 AND (rank<?{b1} OR (rank=?{b1} AND (file_no<?{b2} OR (file_no=?{b2} AND line_number<?{b3})))) \
                 LIMIT 1"
            );
            let mut stmt = self.conn.prepare_cached(&sql).map_err(unhealthy)?;
            let found: Option<i64> = stmt
                .query_row(rusqlite::params_from_iter(vals.iter()), |r| r.get(0))
                .optional()
                .map_err(unhealthy)?;
            Ok(found.is_some())
        };

        let mut prev_emitted: Option<((i64, i64, u64), i64)> = None;
        let mut emit = |key: (i64, i64, u64),
                        row: &LogsIndexRow,
                        visit: &mut dyn FnMut(&LogsIndexRow, bool)|
         -> Result<(), AuditIndexFallback> {
            let split = match prev_emitted {
                Some((prev_key, prev_collapse)) if prev_collapse == row.collapse => {
                    check_intervening(prev_key, key)?
                }
                _ => false,
            };
            visit(row, split);
            prev_emitted = Some((key, row.collapse));
            Ok(())
        };

        let mut tail = non_allowed_tail.into_iter().peekable();
        if !self.no_stored_match {
            let (where_sql, values) = self.build_logs_where(Some(false));
            let sql = format!(
                "SELECT rank,file_no,line_number,byte_offset,byte_len,ts_us,terminal_id,collapse \
                 FROM logs_rows WHERE {where_sql} ORDER BY rank,file_no,line_number"
            );
            let mut statement = self.conn.prepare(&sql).map_err(unhealthy)?;
            let mut rows = statement
                .query(rusqlite::params_from_iter(values.iter()))
                .map_err(unhealthy)?;
            while let Some(row) = rows.next().map_err(unhealthy)? {
                let rank: i64 = row.get(0).map_err(unhealthy)?;
                let file_no: i64 = row.get(1).map_err(unhealthy)?;
                let unsigned = |index: usize| {
                    row.get::<_, i64>(index)
                        .map_err(unhealthy)
                        .and_then(|value| u64::try_from(value).map_err(unhealthy))
                };
                let line_number = unsigned(2)?;
                let key = (rank, file_no, line_number);
                while let Some(next) = tail.peek()
                    && (next.rank, next.file_no, next.row.locator.line_number) < key
                {
                    let next_key = (next.rank, next.file_no, next.row.locator.line_number);
                    emit(next_key, &next.row, visit)?;
                    tail.next();
                }
                let file = *self
                    .positions
                    .get(&file_no)
                    .ok_or(AuditIndexFallback::Unhealthy)?;
                let index_row = LogsIndexRow {
                    locator: LogsRowLocator {
                        file,
                        line_number,
                        byte_offset: unsigned(3)?,
                        byte_len: unsigned(4)?,
                    },
                    sort_ms: logs_sort_ms(rank),
                    ts_us: row.get(5).map_err(unhealthy)?,
                    collapse: row.get(7).map_err(unhealthy)?,
                    allowed: false,
                    terminal: row.get(6).map_err(unhealthy)?,
                };
                emit(key, &index_row, visit)?;
            }
        }
        for next in tail {
            let next_key = (next.rank, next.file_no, next.row.locator.line_number);
            emit(next_key, &next.row, visit)?;
        }
        Ok(hidden_allowed)
    }

    /// Visit every audit-file row that passes the request's filters, newest
    /// first: by millisecond, then file name, then line, rows without a
    /// valid time last. This is the order the Logs search gives them.
    pub fn walk(&self, visit: &mut dyn FnMut(&LogsIndexRow)) -> Result<(), AuditIndexFallback> {
        let mut tail = self.tail.iter().peekable();
        if !self.no_stored_match {
            let (where_sql, values) = self.build_logs_where(None);
            let sql = if self.has_rust_only_filter {
                format!(
                    "SELECT rank,file_no,line_number,byte_offset,byte_len,ts_us,level_id,module_id,provider_id,terminal_id,collapse,allowed \
                     FROM logs_rows WHERE {where_sql} ORDER BY rank,file_no,line_number"
                )
            } else {
                format!(
                    "SELECT rank,file_no,line_number,byte_offset,byte_len,ts_us,terminal_id,collapse,allowed \
                     FROM logs_rows WHERE {where_sql} ORDER BY rank,file_no,line_number"
                )
            };
            let mut statement = self.conn.prepare(&sql).map_err(unhealthy)?;
            let mut rows = statement
                .query(rusqlite::params_from_iter(values.iter()))
                .map_err(unhealthy)?;
            while let Some(row) = rows.next().map_err(unhealthy)? {
                let rank: i64 = row.get(0).map_err(unhealthy)?;
                let file_no: i64 = row.get(1).map_err(unhealthy)?;
                let unsigned = |index: usize| {
                    row.get::<_, i64>(index)
                        .map_err(unhealthy)
                        .and_then(|value| u64::try_from(value).map_err(unhealthy))
                };
                let line_number = unsigned(2)?;
                while let Some(next) = tail.peek()
                    && (next.rank, next.file_no, next.row.locator.line_number)
                        < (rank, file_no, line_number)
                {
                    if self.accepts(
                        [next.level, next.module, next.provider, next.row.terminal],
                        next.row.ts_us,
                    )? {
                        visit(&next.row);
                    }
                    tail.next();
                }
                let file = *self
                    .positions
                    .get(&file_no)
                    .ok_or(AuditIndexFallback::Unhealthy)?;
                let ts_us: Option<i64> = row.get(5).map_err(unhealthy)?;
                let (terminal, collapse, allowed) = if self.has_rust_only_filter {
                    let ids = [
                        row.get(6).map_err(unhealthy)?,
                        row.get(7).map_err(unhealthy)?,
                        row.get(8).map_err(unhealthy)?,
                        row.get(9).map_err(unhealthy)?,
                    ];
                    if !self.accepts(ids, ts_us)? {
                        continue;
                    }
                    (
                        ids[3],
                        row.get::<_, i64>(10).map_err(unhealthy)?,
                        row.get::<_, i64>(11).map_err(unhealthy)?,
                    )
                } else {
                    (
                        row.get::<_, i64>(6).map_err(unhealthy)?,
                        row.get::<_, i64>(7).map_err(unhealthy)?,
                        row.get::<_, i64>(8).map_err(unhealthy)?,
                    )
                };
                visit(&LogsIndexRow {
                    locator: LogsRowLocator {
                        file,
                        line_number,
                        byte_offset: unsigned(3)?,
                        byte_len: unsigned(4)?,
                    },
                    sort_ms: logs_sort_ms(rank),
                    ts_us,
                    collapse,
                    allowed: allowed != 0,
                    terminal,
                });
            }
        }
        for next in tail {
            if self.accepts(
                [next.level, next.module, next.provider, next.row.terminal],
                next.row.ts_us,
            )? {
                visit(&next.row);
            }
        }
        Ok(())
    }

    /// The daily file name of a locator's `file`.
    pub fn file_name(&self, file: usize) -> &str {
        self.sources
            .get(file)
            .map_or("", |source| source.name.as_str())
    }

    /// A row's terminal key, label and host.
    pub fn terminal(&self, id: i64) -> Option<LogsTerminal<'_>> {
        let (key, label, host) = self.values.get(&id)?.terminal.as_ref()?;
        Some(LogsTerminal {
            key,
            label,
            host: host.as_deref(),
        })
    }

    /// Malformed lines in every retained audit file, as the Logs search
    /// counts them regardless of filters.
    pub fn malformed_lines(&self) -> usize {
        self.malformed
    }

    /// Re-read one row's exact bytes through the file held open since the
    /// snapshot began. Bounds are checked; the row is not yet trusted until
    /// [`Self::verify`] accepts the caller's projection of it.
    pub fn read_row(
        &self,
        locator: &LogsRowLocator,
    ) -> Result<Zeroizing<Vec<u8>>, AuditIndexFallback> {
        use AuditIndexFallback as Fallback;
        if let Some(position) = self.tail_at.get(&(locator.file, locator.byte_offset)) {
            let row = &self.tail[*position];
            if row.row.locator != *locator {
                return Err(Fallback::Unhealthy);
            }
            return Ok(row.raw.clone());
        }
        let source = self.sources.get(locator.file).ok_or(Fallback::Unhealthy)?;
        if locator.byte_len == 0 || locator.byte_len > MAX_LINE_BYTES as u64 {
            return Err(Fallback::Unhealthy);
        }
        let end = locator
            .byte_offset
            .checked_add(locator.byte_len)
            .ok_or(Fallback::Unhealthy)?;
        if end > source.indexed_end {
            return Err(Fallback::Unhealthy);
        }
        let lead = u64::from(locator.byte_offset > 0);
        let length = usize::try_from(locator.byte_len + lead).map_err(unhealthy)?;
        let mut bytes = Zeroizing::new(vec![0_u8; length]);
        source.read_exact_at(locator.byte_offset - lead, &mut bytes)?;
        if lead == 1 {
            if bytes[0] != b'\n' {
                return Err(Fallback::Unhealthy);
            }
            bytes.remove(0);
        }
        if bytes.last() != Some(&b'\n') {
            return Err(Fallback::Unhealthy);
        }
        self.used[locator.file].set(true);
        READER_ROWS.fetch_add(1, Ordering::Relaxed);
        Ok(bytes)
    }

    fn stored(&self, locator: &LogsRowLocator) -> Result<Option<LogsStored>, AuditIndexFallback> {
        if let Some(position) = self.tail_at.get(&(locator.file, locator.byte_offset)) {
            let row = &self.tail[*position];
            return Ok(Some(LogsStored {
                rank: row.rank,
                ts_us: row.row.ts_us,
                level: row.level,
                module: row.module,
                provider: row.provider,
                terminal: row.row.terminal,
                collapse: row.row.collapse,
                allowed: row.row.allowed,
                event_id: row.event_id.clone(),
                line_number: row.row.locator.line_number,
                byte_len: row.row.locator.byte_len,
            }));
        }
        let file_no = *self
            .file_nos
            .get(locator.file)
            .ok_or(AuditIndexFallback::Unhealthy)?;
        let offset = i64::try_from(locator.byte_offset).map_err(unhealthy)?;
        self.conn
            .query_row(
                "SELECT rank,ts_us,level_id,module_id,provider_id,terminal_id,collapse,allowed,event_id,line_number,byte_len FROM logs_rows WHERE file_no=?1 AND byte_offset=?2",
                params![file_no, offset],
                |r| {
                    Ok(LogsStored {
                        rank: r.get(0)?,
                        ts_us: r.get(1)?,
                        level: r.get(2)?,
                        module: r.get(3)?,
                        provider: r.get(4)?,
                        terminal: r.get(5)?,
                        collapse: r.get(6)?,
                        allowed: r.get::<_, i64>(7)? != 0,
                        event_id: r.get(8)?,
                        line_number: u64::try_from(r.get::<_, i64>(9)?).unwrap_or(0),
                        byte_len: u64::try_from(r.get::<_, i64>(10)?).unwrap_or(0),
                    })
                },
            )
            .optional()
            .map_err(unhealthy)
    }

    /// Whether `view`, the caller's projection of the re-read row at
    /// `locator`, is exactly what the index stored for that row.
    pub fn verify(
        &self,
        locator: &LogsRowLocator,
        view: &LogsRowView<'_>,
    ) -> Result<bool, AuditIndexFallback> {
        let Some(stored) = self.stored(locator)? else {
            return Ok(false);
        };
        let text = |id: i64| self.values.get(&id).map(|value| value.text.as_str());
        let terminal = self.terminal(stored.terminal);
        Ok(stored.rank == logs_rank(view.sort_ms)
            && stored.ts_us == view.ts_us
            && text(stored.level) == Some(view.level)
            && text(stored.module) == Some(view.module)
            && text(stored.provider) == Some(view.provider)
            && terminal.is_some_and(|terminal| {
                Some(terminal.key) == view.terminal_key
                    && Some(terminal.label) == view.terminal_label
                    && terminal.host == view.terminal_host
            })
            && stored.collapse == logs_collapse(&self.digest_key, view)
            && stored.allowed == view.allowed
            && stored.event_id.as_deref() == view.event_id
            && stored.line_number == locator.line_number
            && stored.byte_len == locator.byte_len)
    }

    /// Every stored or tail row with this event ID: `(file, line, passes the
    /// request's filters)`.
    fn event_rows(&self, event_id: &str) -> Result<Vec<(usize, u64, bool)>, AuditIndexFallback> {
        let mut found = Vec::new();
        let mut statement = self
            .conn
            .prepare_cached(
                "SELECT file_no,line_number,ts_us,level_id,module_id,provider_id,terminal_id FROM logs_rows WHERE event_id=?1",
            )
            .map_err(unhealthy)?;
        let mut rows = statement.query([event_id]).map_err(unhealthy)?;
        while let Some(row) = rows.next().map_err(unhealthy)? {
            let file_no: i64 = row.get(0).map_err(unhealthy)?;
            let file = *self
                .positions
                .get(&file_no)
                .ok_or(AuditIndexFallback::Unhealthy)?;
            let line =
                u64::try_from(row.get::<_, i64>(1).map_err(unhealthy)?).map_err(unhealthy)?;
            let ids = [
                row.get(3).map_err(unhealthy)?,
                row.get(4).map_err(unhealthy)?,
                row.get(5).map_err(unhealthy)?,
                row.get(6).map_err(unhealthy)?,
            ];
            let accepted = self.accepts(ids, row.get(2).map_err(unhealthy)?)?;
            found.push((file, line, accepted));
        }
        for row in &self.tail {
            if row.event_id.as_deref() == Some(event_id) {
                let accepted = self.accepts(
                    [row.level, row.module, row.provider, row.row.terminal],
                    row.row.ts_us,
                )?;
                found.push((row.row.locator.file, row.row.locator.line_number, accepted));
            }
        }
        Ok(found)
    }

    /// Whether any audit-file row with this event ID passes the filters: the
    /// Logs search then lists a memory copy of it once, as the file row.
    pub fn has_matching_event(&self, event_id: &str) -> Result<bool, AuditIndexFallback> {
        Ok(self
            .event_rows(event_id)?
            .iter()
            .any(|(_, _, accepted)| *accepted))
    }

    /// Batched version of [`Self::has_matching_event`]: checks all `event_ids`
    /// in chunked `WHERE event_id IN (...)` queries plus a single pass over
    /// `self.tail`, avoiding thousands of per-ID SQLite round trips.
    pub fn matching_events(
        &self,
        event_ids: &HashSet<String>,
    ) -> Result<HashSet<String>, AuditIndexFallback> {
        let mut matched = HashSet::new();
        if event_ids.is_empty() {
            return Ok(matched);
        }
        if !self.no_stored_match {
            use rusqlite::types::Value as SqlValue;
            let ids: Vec<&str> = event_ids.iter().map(String::as_str).collect();
            for chunk in ids.chunks(LOGS_MAX_IN_VALUES) {
                let placeholders: Vec<String> =
                    (1..=chunk.len()).map(|i| format!("?{i}")).collect();
                let sql = format!(
                    "SELECT event_id,ts_us,level_id,module_id,provider_id,terminal_id \
                     FROM logs_rows WHERE event_id IN ({})",
                    placeholders.join(",")
                );
                let values: Vec<SqlValue> = chunk
                    .iter()
                    .map(|id| SqlValue::Text((*id).to_owned()))
                    .collect();
                let mut stmt = self.conn.prepare(&sql).map_err(unhealthy)?;
                let mut rows = stmt
                    .query(rusqlite::params_from_iter(values.iter()))
                    .map_err(unhealthy)?;
                while let Some(row) = rows.next().map_err(unhealthy)? {
                    let event_id: String = row.get(0).map_err(unhealthy)?;
                    if matched.contains(&event_id) {
                        continue;
                    }
                    let ts_us: Option<i64> = row.get(1).map_err(unhealthy)?;
                    let dim_ids = [
                        row.get(2).map_err(unhealthy)?,
                        row.get(3).map_err(unhealthy)?,
                        row.get(4).map_err(unhealthy)?,
                        row.get(5).map_err(unhealthy)?,
                    ];
                    if self.accepts(dim_ids, ts_us)? {
                        matched.insert(event_id);
                    }
                }
            }
        }
        for row in &self.tail {
            if let Some(event_id) = row.event_id.as_deref()
                && event_ids.contains(event_id)
                && !matched.contains(event_id)
                && self.accepts(
                    [row.level, row.module, row.provider, row.row.terminal],
                    row.row.ts_us,
                )?
            {
                matched.insert(event_id.to_owned());
            }
        }
        Ok(matched)
    }

    /// The last (file, line) audit-file row with this event ID that passes
    /// the filters: the row a matching log line's audit link points to.
    pub fn last_matching_event(
        &self,
        event_id: &str,
    ) -> Result<Option<(usize, u64)>, AuditIndexFallback> {
        Ok(self
            .event_rows(event_id)?
            .into_iter()
            .filter(|(_, _, accepted)| *accepted)
            .map(|(file, line, _)| (file, line))
            .max())
    }

    /// The first (file, line) audit-file row with this event ID, filters
    /// aside: the row the Logs search links when no matching row has it.
    pub fn first_event(&self, event_id: &str) -> Result<Option<(usize, u64)>, AuditIndexFallback> {
        Ok(self
            .event_rows(event_id)?
            .into_iter()
            .map(|(file, line, _)| (file, line))
            .min())
    }

    /// End the snapshot: every daily file it read must still be the object
    /// its path names, and so must the index files.
    pub fn finish(self) -> Result<(), AuditIndexFallback> {
        let Self {
            conn,
            pinned,
            sources,
            used,
            ..
        } = self;
        drop(conn);
        for (source, used) in sources.iter().zip(used) {
            if used.get() {
                source.revalidate_if_open()?;
            }
        }
        for (path, handle) in &pinned {
            handle
                .revalidate_current_path(path)
                .map_err(|_| AuditIndexFallback::Rebuilding)?;
        }
        Ok(())
    }
}

/// Every audit file the Logs search reads (each regular `audit-*.jsonl`,
/// and each compressed day under its logical name) must be one the index
/// covers: a canonical name inside retention.
fn logs_files_covered(dir: &Path, retained: &[String]) -> Result<(), AuditIndexFallback> {
    let retained: HashSet<&str> = retained.iter().map(String::as_str).collect();
    let entries = std::fs::read_dir(dir).map_err(unhealthy)?;
    for entry in entries {
        let entry = entry.map_err(unhealthy)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let name = audit_day_file::compressed_logical_name(&name)
            .map(str::to_owned)
            .unwrap_or(name);
        if !name.starts_with("audit-") || !name.ends_with(".jsonl") {
            continue;
        }
        let regular = std::fs::symlink_metadata(entry.path())
            .map(|metadata| metadata.file_type().is_file())
            .map_err(unhealthy)?;
        if regular && !retained.contains(name.as_str()) {
            return Err(AuditIndexFallback::Uncovered);
        }
    }
    Ok(())
}

fn logs_parse_terminal(text: &str) -> Result<(String, String, Option<String>), AuditIndexFallback> {
    serde_json::from_str(text).map_err(unhealthy)
}

/// Autocomplete suggestions read directly from the derived SQLite audit index
/// (`logs_values` dictionary and `events.tool_name` index) without scanning
/// daily audit JSONL files.
#[derive(Debug, Clone, Default)]
pub struct LogsIndexSuggestions {
    pub providers: Vec<String>,
    pub modules: Vec<String>,
    pub tools: Vec<String>,
}

/// Read distinct provider/module values from `logs_values` (strictly those
/// referenced by retained `logs_rows`) and top tool names from `events` when
/// the paid-history audit index is present, covers every retained file inside
/// `retention_days`, and matches `redact_keys`. Returns `Err(AuditIndexFallback)`
/// if unavailable, uncovered, or behind so callers fall back safely without
/// leaking values from expired or deleted days.
pub fn read_logs_suggestions(
    persist_enabled: bool,
    log_dir: &Path,
    retention_days: u32,
    redact_keys: &[String],
) -> Result<LogsIndexSuggestions, AuditIndexFallback> {
    use AuditIndexFallback as Fallback;
    if !persist_enabled {
        return Err(Fallback::Disabled);
    }
    let dir = std::fs::canonicalize(log_dir).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Fallback::Missing
        } else {
            Fallback::Unhealthy
        }
    })?;
    let Some(_lease) = ReaderLease::acquire(&dir).map_err(unhealthy)? else {
        return Err(Fallback::Rebuilding);
    };
    let (pinned, conn) = open_reader_database(&dir)?;
    conn.execute_batch("BEGIN").map_err(unhealthy)?;
    let version: i64 = conn
        .query_row(
            "SELECT schema_version FROM meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .map_err(unhealthy)?;
    if version != SCHEMA_VERSION {
        return Err(Fallback::Rebuilding);
    }
    let redaction: String = conn
        .query_row(
            "SELECT logs_redaction FROM meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .map_err(unhealthy)?;
    if redaction != logs_redaction_fingerprint(redact_keys) {
        return Err(Fallback::Redaction);
    }

    let cursors = read_cursors(&conn)?;
    let names = reader_retained_files(&dir, retention_days)?;
    logs_files_covered(&dir, &names)?;
    let retained: HashSet<&str> = names.iter().map(String::as_str).collect();
    if cursors.keys().any(|file| !retained.contains(file.as_str())) {
        return Err(Fallback::Behind);
    }
    let cache = BlockCache::new(audit_day_file::REQUEST_CACHE_MEMBERS);
    let mut tail_bytes = 0_u64;
    for name in &names {
        let cursor = cursors.get(name);
        if cursor.is_some_and(|cursor| cursor.logs_uncovered != 0) {
            return Err(Fallback::Uncovered);
        }
        let source = observe_source(&dir, name, cursor, &cache)?;
        tail_bytes = tail_bytes.saturating_add(source.len - source.indexed_end);
        if tail_bytes > MAX_TAIL_BYTES {
            return Err(Fallback::Behind);
        }
        if logs_file_no(name).is_none() {
            return Err(Fallback::Uncovered);
        }
    }
    if names.is_empty() {
        drop(conn);
        for (path, handle) in &pinned {
            handle
                .revalidate_current_path(path)
                .map_err(|_| Fallback::Rebuilding)?;
        }
        return Ok(LogsIndexSuggestions::default());
    }

    let mut providers = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT v.value FROM logs_values v \
                 WHERE v.kind = ?1 \
                   AND EXISTS (SELECT 1 FROM logs_rows r WHERE r.provider_id = v.id LIMIT 1) \
                 ORDER BY v.id DESC LIMIT 2000",
            )
            .map_err(unhealthy)?;
        let mut rows = stmt.query([LOGS_KIND_PROVIDER]).map_err(unhealthy)?;
        while let Some(row) = rows.next().map_err(unhealthy)? {
            let value: String = row.get(0).map_err(unhealthy)?;
            if !value.is_empty() {
                providers.push(value);
            }
        }
    }

    let mut modules = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT v.value FROM logs_values v \
                 WHERE v.kind = ?1 \
                   AND EXISTS (SELECT 1 FROM logs_rows r WHERE r.module_id = v.id LIMIT 1) \
                 ORDER BY v.id DESC LIMIT 2000",
            )
            .map_err(unhealthy)?;
        let mut rows = stmt.query([LOGS_KIND_MODULE]).map_err(unhealthy)?;
        while let Some(row) = rows.next().map_err(unhealthy)? {
            let value: String = row.get(0).map_err(unhealthy)?;
            if !value.is_empty() {
                modules.push(value);
            }
        }
    }

    let mut tools = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT tool_name, COUNT(*) AS cnt FROM events WHERE tool_name != '' \
                 GROUP BY tool_name ORDER BY cnt DESC, tool_name ASC LIMIT 100",
            )
            .map_err(unhealthy)?;
        let mut rows = stmt.query([]).map_err(unhealthy)?;
        while let Some(row) = rows.next().map_err(unhealthy)? {
            let raw: String = row.get(0).map_err(unhealthy)?;
            let redacted = crate::redaction::redact_text_with_keys(&raw, redact_keys);
            if !redacted.is_empty() {
                tools.push(redacted);
            }
        }
    }

    drop(conn);
    for (path, handle) in &pinned {
        handle
            .revalidate_current_path(path)
            .map_err(|_| Fallback::Rebuilding)?;
    }
    Ok(LogsIndexSuggestions {
        providers,
        modules,
        tools,
    })
}

fn logs_read_values(conn: &Connection) -> Result<HashMap<i64, LogsValue>, AuditIndexFallback> {
    let mut statement = conn
        .prepare("SELECT id,kind,value FROM logs_values")
        .map_err(unhealthy)?;
    let mut rows = statement.query([]).map_err(unhealthy)?;
    let mut values = HashMap::new();
    while let Some(row) = rows.next().map_err(unhealthy)? {
        let id: i64 = row.get(0).map_err(unhealthy)?;
        let kind: i64 = row.get(1).map_err(unhealthy)?;
        let text: String = row.get(2).map_err(unhealthy)?;
        let terminal = match kind {
            LOGS_KIND_TERMINAL => Some(logs_parse_terminal(&text)?),
            LOGS_KIND_LEVEL | LOGS_KIND_MODULE | LOGS_KIND_PROVIDER => None,
            _ => return Err(AuditIndexFallback::Unhealthy),
        };
        values.insert(
            id,
            LogsValue {
                kind,
                text,
                terminal,
                accepted: false,
            },
        );
    }
    Ok(values)
}

#[cfg(test)]
mod sql_error_tests {
    /// The codes tell a platform failure apart; the message, which can hold
    /// values such as paths, never reaches the error text.
    #[test]
    fn a_sqlite_failure_reports_its_codes_but_never_its_message() {
        let failure = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
            Some("unable to open /secret/value".into()),
        );
        let text = super::sql_error(failure).to_string();
        assert!(
            text.starts_with("derived audit index SQLite operation failed ("),
            "{text}"
        );
        assert!(
            text.contains("CannotOpen") && text.contains("extended code 14"),
            "{text}"
        );
        assert!(!text.contains("/secret/value"), "{text}");
        let other = super::sql_error(rusqlite::Error::QueryReturnedNoRows).to_string();
        assert_eq!(other, "derived audit index SQLite operation failed");
    }

    fn usage_canary_directory() -> (tempfile::TempDir, String, String) {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let today = chrono::Local::now().date_naive();
        let audit = format!("audit-{}.jsonl", today.format("%Y-%m-%d"));
        let usage = format!("usage-{}.jsonl", today.format("%Y-%m-%d"));
        let canary = format!("{{\"tool_name\":\"usage-journal-canary\",\"usage\":\"{usage}\"}}\n");
        crate::sensitive_file::write_protected_file_sync(&dir.path().join(&audit), b"{}\n")
            .unwrap();
        crate::sensitive_file::write_protected_file_sync(
            &dir.path().join(&usage),
            canary.as_bytes(),
        )
        .unwrap();
        (dir, audit, usage)
    }

    #[test]
    fn retained_files_ignores_usage_journal_files() {
        let (dir, audit, usage) = usage_canary_directory();
        let day = audit
            .strip_prefix("audit-")
            .and_then(|rest| rest.strip_suffix(".jsonl"))
            .unwrap()
            .to_owned();

        let files = super::retained_files(dir.path(), 3_650).unwrap();

        assert_eq!(files, [(audit, day)], "only the audit day is listed");
        assert!(!files.iter().any(|(name, _)| name == &usage));
    }

    #[test]
    fn reader_retained_files_ignores_usage_journal_files() {
        let (dir, audit, usage) = usage_canary_directory();

        let names = super::reader_retained_files(dir.path(), 3_650).unwrap();

        assert_eq!(names, [audit]);
        assert!(!names.contains(&usage));
    }

    #[test]
    fn logs_files_covered_ignores_usage_journal_files() {
        let (dir, audit, usage) = usage_canary_directory();

        super::logs_files_covered(dir.path(), &[audit])
            .expect("the usage journal must not count as an uncovered audit file");
        assert!(dir.path().join(usage).exists());
    }

    #[test]
    fn temp_audit_index_name_matcher_and_backoff_are_strict() {
        let id = uuid::Uuid::new_v4();
        assert!(super::is_temp_audit_index_name(&format!(
            ".audit-index-{id}.sqlite3"
        )));
        assert!(super::is_temp_audit_index_name(&format!(
            ".audit-index-{id}.sqlite3-wal"
        )));
        assert!(super::is_temp_audit_index_name(&format!(
            ".audit-index-{id}.sqlite3-shm"
        )));
        assert!(!super::is_temp_audit_index_name("audit-index.sqlite3"));
        assert!(!super::is_temp_audit_index_name("audit-index.sqlite3-wal"));
        assert!(!super::is_temp_audit_index_name(
            ".audit-index-notauuid.sqlite3"
        ));
        assert!(!super::is_temp_audit_index_name("audit-2026-12-02.jsonl"));

        use std::time::Duration;
        assert_eq!(super::failure_backoff(1), Duration::from_secs(1));
        assert_eq!(super::failure_backoff(2), Duration::from_secs(2));
        assert_eq!(super::failure_backoff(3), Duration::from_secs(4));
        assert_eq!(super::failure_backoff(6), Duration::from_secs(32));
        assert_eq!(super::failure_backoff(7), Duration::from_secs(60));
        assert_eq!(super::failure_backoff(99), Duration::from_secs(60));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sweep_stale_temp_index_files_removes_only_aged_temp_files_and_keeps_live_index() {
        use std::time::Duration;
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let live = dir.path().join(super::DATABASE_NAME);
        let temp_a = dir
            .path()
            .join(format!(".audit-index-{}.sqlite3", uuid::Uuid::new_v4()));
        let temp_b = dir
            .path()
            .join(format!(".audit-index-{}.sqlite3-shm", uuid::Uuid::new_v4()));
        let unrelated = dir.path().join("audit-2026-12-02.jsonl");
        for path in [&live, &temp_a, &temp_b, &unrelated] {
            crate::sensitive_file::write_protected_file_sync(path, b"test").unwrap();
        }
        // Fresh files stay untouched when min_age > 0.
        assert_eq!(
            super::sweep_stale_temp_index_files(dir.path(), Duration::from_secs(600), 10),
            0
        );
        assert!(temp_a.exists() && temp_b.exists());

        // Aged temp files are removed up to the bound; live index and JSONL stay intact.
        let removed = super::sweep_stale_temp_index_files(dir.path(), Duration::ZERO, 1);
        assert_eq!(removed, 1);
        let removed_rest = super::sweep_stale_temp_index_files(dir.path(), Duration::ZERO, 10);
        assert_eq!(removed_rest, 1);
        assert!(!temp_a.exists() && !temp_b.exists());
        assert!(
            live.exists(),
            "live audit-index.sqlite3 must never be swept"
        );
        assert!(unrelated.exists(), "audit JSONL must never be swept");

        // Direct temp unlink refuses non-temp names.
        assert!(super::remove_temp_index_file(&live).is_err());
        assert!(live.exists());
    }

    #[test]
    fn insert_event_preserves_earliest_position_and_reports_previous_file_on_duplicate() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(super::SCHEMA).unwrap();
        let shared_id = uuid::Uuid::new_v4();
        let make_event = |timestamp: &str, event_id: uuid::Uuid, tool: &str| -> super::AuditEvent {
            serde_json::from_value(serde_json::json!({
                "timestamp": timestamp,
                "event_id": event_id,
                "session_id": "sess-1",
                "tool_name": tool,
                "tool_args_redacted": {},
                "heuristic_result": "allow",
                "final_action": "allow",
                "risk_level": "low",
                "latency_ms": 1
            }))
            .unwrap()
        };

        let tx = conn.transaction().unwrap();
        assert!(matches!(
            super::insert_event(
                &tx,
                make_event("not-a-timestamp", uuid::Uuid::new_v4(), "bash"),
                "audit-2026-12-02.jsonl",
                "2026-12-02",
                0,
                10,
                crate::redaction::default_effective_redact_keys(),
            )
            .unwrap(),
            super::InsertOutcome::Unindexable
        ));

        assert!(matches!(
            super::insert_event(
                &tx,
                make_event("2026-12-02T12:00:00Z", shared_id, "first_seen"),
                "audit-2026-12-02.jsonl",
                "2026-12-02",
                200,
                50,
                crate::redaction::default_effective_redact_keys(),
            )
            .unwrap(),
            super::InsertOutcome::Inserted
        ));

        // Later position duplicate: keeps stored row, reports existing_file.
        match super::insert_event(
            &tx,
            make_event("2026-12-02T12:01:00Z", shared_id, "later_dup"),
            "audit-2026-12-03.jsonl",
            "2026-12-03",
            10,
            50,
            crate::redaction::default_effective_redact_keys(),
        )
        .unwrap()
        {
            super::InsertOutcome::Duplicate { existing_file } => {
                assert_eq!(existing_file, "audit-2026-12-02.jsonl");
            }
            _ => panic!("expected duplicate outcome"),
        }
        let stored: (String, i64, String) = tx
            .query_row(
                "SELECT file,byte_offset,tool_name FROM events WHERE event_id=?1",
                [shared_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            stored,
            (
                "audit-2026-12-02.jsonl".to_string(),
                200,
                "first_seen".to_string()
            )
        );

        // Earlier position duplicate across files: updates stored row to the
        // earlier position AND still reports the pre-update `existing_file`.
        match super::insert_event(
            &tx,
            make_event("2026-12-01T12:00:00Z", shared_id, "earlier_dup"),
            "audit-2026-12-01.jsonl",
            "2026-12-01",
            40,
            50,
            crate::redaction::default_effective_redact_keys(),
        )
        .unwrap()
        {
            super::InsertOutcome::Duplicate { existing_file } => {
                assert_eq!(existing_file, "audit-2026-12-02.jsonl");
            }
            _ => panic!("expected duplicate outcome"),
        }
        let stored: (String, i64, String) = tx
            .query_row(
                "SELECT file,byte_offset,tool_name FROM events WHERE event_id=?1",
                [shared_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            stored,
            (
                "audit-2026-12-01.jsonl".to_string(),
                40,
                "earlier_dup".to_string()
            )
        );
        tx.commit().unwrap();
    }

    #[test]
    fn logs_index_secondary_indexes_pagination_attention_batch_and_suggestions() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let today = chrono::Local::now().date_naive();
        let yesterday = today.pred_opt().unwrap();
        let y_name = format!("audit-{}.jsonl", yesterday.format("%Y-%m-%d"));
        let t_name = format!("audit-{}.jsonl", today.format("%Y-%m-%d"));

        let make_line = |day: chrono::NaiveDate,
                         sec: u32,
                         id: u128,
                         provider: &str,
                         tool: &str,
                         action: &str| {
            let ts = day.and_hms_opt(10, 0, sec).unwrap().and_utc().to_rfc3339();
            serde_json::to_string(&crate::types::AuditEvent {
                timestamp: ts,
                event_id: uuid::Uuid::from_u128(id),
                session_id: "sess-idx".into(),
                provider: provider.into(),
                model: "gpt-test".into(),
                tool_name: tool.into(),
                tool_args_redacted: serde_json::json!({"command": "echo hi"}),
                heuristic_result: if action == "Allow" {
                    "allow".into()
                } else {
                    "block:rule".into()
                },
                final_action: action.into(),
                risk_level: "low".into(),
                latency_ms: 2,
                ..Default::default()
            })
            .unwrap()
        };

        // Yesterday: two denied calls separated by an allowed call (tests
        // `walk_attention` intervening-row collapse splitting!).
        let y_lines = [
            make_line(yesterday, 1, 101, "openai", "bash", "Deny"),
            make_line(yesterday, 2, 102, "openai", "bash", "Allow"),
            make_line(yesterday, 3, 103, "openai", "bash", "Deny"),
            make_line(yesterday, 4, 104, "anthropic", "read_file", "Allow"),
        ]
        .join("\n")
            + "\n";
        crate::sensitive_file::write_protected_file_sync(
            &dir.path().join(&y_name),
            y_lines.as_bytes(),
        )
        .unwrap();

        // Today: two consecutive identical denied calls (should NOT split) +
        // one allowed call.
        let t_lines = [
            make_line(today, 1, 201, "openai", "write_file", "Deny"),
            make_line(today, 2, 202, "openai", "write_file", "Deny"),
            make_line(today, 3, 203, "anthropic", "bash", "Allow"),
        ]
        .join("\n")
            + "\n";
        crate::sensitive_file::write_protected_file_sync(
            &dir.path().join(&t_name),
            t_lines.as_bytes(),
        )
        .unwrap();

        let worker = super::AuditIndexWorker::start(dir.path(), 30, true)
            .unwrap()
            .unwrap();
        worker.flush().unwrap();
        worker.shutdown().unwrap();

        let keys = super::default_logs_keys();
        let req = super::LogsIndexRequest {
            log_dir: dir.path(),
            retention_days: 30,
            redact_keys: &keys,
            from: None,
            to: None,
            level: None,
            module: None,
            provider: None,
            terminal: None,
        };

        // First open warms the closed-file metadata cache for yesterday; second
        // open reuses it while still proving every displayed row on read.
        for pass in 0..2 {
            let snap = super::LogsIndexSnapshot::open(true, &req).unwrap();
            assert_eq!(snap.count_matching_rows().unwrap(), 7, "pass={pass}");

            let mut all_walked = Vec::new();
            snap.walk(&mut |row| all_walked.push(*row)).unwrap();
            assert_eq!(all_walked.len(), 7);

            // SQLite LIMIT/OFFSET pagination matches full walk slice-for-slice.
            for (offset, limit) in [(0, 3), (3, 3), (6, 3), (10, 5)] {
                let page = snap.query_page_rows(offset, limit).unwrap();
                let expected: Vec<_> = all_walked
                    .iter()
                    .copied()
                    .skip(offset)
                    .take(limit)
                    .collect();
                assert_eq!(page, expected, "pass={pass} offset={offset} limit={limit}");
            }

            // Attention walk skips allowed rows, counts hidden allowed, and
            // reports `split=true` ONLY where an allowed row sat between two
            // identical denied rows (id 103 -> 101), never between 202 -> 201.
            let mut attn = Vec::new();
            let hidden = snap
                .walk_attention(&mut |row, split| attn.push((*row, split)))
                .unwrap();
            assert_eq!(hidden, 3);
            assert_eq!(attn.len(), 4);
            // Order is newest first: 202, 201, 103, 101.
            assert!(!attn[0].1, "first non-allowed row never splits");
            assert!(!attn[1].1, "202 and 201 have no intervening allowed row");
            assert!(!attn[2].1, "201 and 103 have different tool/collapse");
            assert!(
                attn[3].1,
                "103 and 101 had allowed row 102 between them and MUST split"
            );

            // Batched matching_events matches per-ID has_matching_event.
            let query_ids: std::collections::HashSet<String> = [101u128, 104, 202, 9999]
                .into_iter()
                .map(|id| uuid::Uuid::from_u128(id).to_string())
                .collect();
            let batched = snap.matching_events(&query_ids).unwrap();
            for id in &query_ids {
                assert_eq!(
                    batched.contains(id),
                    snap.has_matching_event(id).unwrap(),
                    "batched vs single mismatch for {id}"
                );
            }
            assert_eq!(batched.len(), 3);

            // Re-read and verify a displayed row from the lazily cached closed day.
            let y_row = attn[3].0;
            let raw = snap.read_row(&y_row.locator).unwrap();
            assert!(!raw.is_empty());
            snap.finish().unwrap();
        }

        // Suggestions sourced from SQLite logs_values + events.
        let sugg = super::read_logs_suggestions(true, dir.path(), 30, &keys).unwrap();
        assert!(sugg.providers.iter().any(|p| p == "openai"), "{sugg:?}");
        assert!(sugg.providers.iter().any(|p| p == "anthropic"), "{sugg:?}");
        assert!(sugg.tools.iter().any(|t| t == "bash"), "{sugg:?}");
        assert!(sugg.tools.iter().any(|t| t == "write_file"), "{sugg:?}");

        // Modifying yesterday's closed file invalidates the closed-file cache.
        let y_path = dir.path().join(&y_name);
        let mut altered = std::fs::read(&y_path).unwrap();
        altered.reverse();
        crate::sensitive_file::write_protected_file_sync(&y_path, &altered).unwrap();
        let err = super::LogsIndexSnapshot::open(true, &req)
            .err()
            .expect("modified closed file must invalidate cache and return Behind");
        assert_eq!(err, super::AuditIndexFallback::Behind);
    }

    #[test]
    fn logs_suggestions_enforce_retention_coverage_and_prune_expired_values() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();

        let today = chrono::Local::now().date_naive();
        let older = today - chrono::Duration::days(5);
        let older_name = format!("audit-{}.jsonl", older.format("%Y-%m-%d"));
        let today_name = format!("audit-{}.jsonl", today.format("%Y-%m-%d"));

        let mk = |day: chrono::NaiveDate, id: u128, provider: &str, tool: &str| {
            let ts = day.and_hms_opt(12, 0, 0).unwrap().and_utc().to_rfc3339();
            serde_json::to_string(&crate::types::AuditEvent {
                timestamp: ts,
                event_id: uuid::Uuid::from_u128(id),
                session_id: "sess-ret".into(),
                provider: provider.into(),
                model: "gpt-4o".into(),
                tool_name: tool.into(),
                tool_args_redacted: serde_json::json!({}),
                heuristic_result: "allow".into(),
                final_action: "Allow".into(),
                risk_level: "low".into(),
                latency_ms: 5,
                ..Default::default()
            })
            .unwrap()
        };

        crate::sensitive_file::write_protected_file_sync(
            &dir.path().join(&older_name),
            format!(
                "{}\n",
                mk(older, 5001, "expired-provider-xyz", "expired_tool_xyz")
            )
            .as_bytes(),
        )
        .unwrap();
        crate::sensitive_file::write_protected_file_sync(
            &dir.path().join(&today_name),
            format!(
                "{}\n",
                mk(today, 5002, "active-provider-abc", "active_tool_abc")
            )
            .as_bytes(),
        )
        .unwrap();

        let keys: Vec<String> = super::LOGS_DEFAULT_REDACT_KEYS
            .iter()
            .map(|k| (*k).to_owned())
            .collect();
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let mut db = super::Database::open_or_rebuild(dir.path(), 30, &keys, &cancel).unwrap();
        db.catch_up(dir.path(), 30, &cancel).unwrap();

        // With retention=30 both days are retained and returned.
        let both = super::read_logs_suggestions(true, dir.path(), 30, &keys).unwrap();
        assert!(both.providers.iter().any(|p| p == "expired-provider-xyz"));
        assert!(both.providers.iter().any(|p| p == "active-provider-abc"));
        assert!(both.tools.iter().any(|t| t == "expired_tool_xyz"));
        assert!(both.tools.iter().any(|t| t == "active_tool_abc"));

        // Shrinking retention to 1 BEFORE catch_up catches up must NOT leak the
        // expired day (falls back cleanly as Uncovered/Behind).
        let shrunk_before = super::read_logs_suggestions(true, dir.path(), 1, &keys)
            .expect_err("shrunk retention before catch_up must not return expired values");
        assert!(
            matches!(
                shrunk_before,
                super::AuditIndexFallback::Uncovered | super::AuditIndexFallback::Behind
            ),
            "unexpected fallback: {shrunk_before:?}"
        );

        // Delete the expired day file BEFORE catch_up runs: stale cursor must
        // refuse to serve suggestions (Behind) rather than leaking expired rows.
        std::fs::remove_file(dir.path().join(&older_name)).unwrap();
        let deleted_before = super::read_logs_suggestions(true, dir.path(), 1, &keys)
            .expect_err("deleted expired day before catch_up must fall back as Behind");
        assert_eq!(deleted_before, super::AuditIndexFallback::Behind);

        // Once catch_up runs, orphaned logs_values, logs_rows, events, and cursors
        // for the expired day are pruned and NEVER leaked by read_logs_suggestions.
        db.catch_up(dir.path(), 1, &cancel).unwrap();
        let after = super::read_logs_suggestions(true, dir.path(), 1, &keys).unwrap();
        assert!(
            !after.providers.iter().any(|p| p == "expired-provider-xyz"),
            "expired provider leaked: {after:?}"
        );
        assert!(
            !after.tools.iter().any(|t| t == "expired_tool_xyz"),
            "expired tool leaked: {after:?}"
        );
        assert!(after.providers.iter().any(|p| p == "active-provider-abc"));
        assert!(after.tools.iter().any(|t| t == "active_tool_abc"));

        // Confirm orphaned row was physically pruned from `logs_values`.
        let orphan_count: i64 = db
            .conn
            .query_row(
                "SELECT COUNT(*) FROM logs_values WHERE value = 'expired-provider-xyz'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(orphan_count, 0, "orphaned logs_values row must be pruned");

        // An uncovered extra audit file on disk must cause Fallback::Uncovered.
        crate::sensitive_file::write_protected_file_sync(
            &dir.path().join("audit-extra-noncanonical.jsonl"),
            b"{}\n",
        )
        .unwrap();
        let uncovered = super::read_logs_suggestions(true, dir.path(), 1, &keys)
            .expect_err("uncovered audit file must fall back as Uncovered");
        assert_eq!(uncovered, super::AuditIndexFallback::Uncovered);
    }

    #[test]
    fn projection_view_applies_custom_redact_keys() {
        let event = crate::types::AuditEvent {
            provider: "custom_secret=super-secret-value-123".into(),
            ..Default::default()
        };
        let custom_keys = vec!["custom_secret".to_string()];
        let projected = super::projection_view(event, &custom_keys);
        assert!(
            !projected.provider.contains("super-secret-value-123"),
            "custom redact key must mask projection fields: {}",
            projected.provider
        );
    }

    #[test]
    fn logs_projection_masks_terminal_pass_keys_without_clobbering_benign_fields() {
        let keys = super::default_logs_keys();
        let line = serde_json::json!({
            "timestamp": "2026-12-22T12:00:00Z",
            "event_id": "6f1d2c3b-4a5e-4f60-8172-93a4b5c6d7e1",
            "provider": "DB_PASS=synPassSecret987654 passport=US12345 pass_count=3",
            "tool_args_redacted": {
                "DB_PASS": "synEnvPassSecret12345",
                "dbPass": "synCamelPassSecret6789",
                "passport": "US12345",
                "passage": "ok",
                "pass_count": 3,
                "bypass": true,
            }
        });
        let redacted = crate::redaction::redact_json(&line, &keys);
        assert_eq!(redacted["tool_args_redacted"]["DB_PASS"], "<redacted>");
        assert_eq!(redacted["tool_args_redacted"]["dbPass"], "<redacted>");
        assert_eq!(redacted["tool_args_redacted"]["passport"], "US12345");
        assert_eq!(redacted["tool_args_redacted"]["passage"], "ok");
        assert_eq!(redacted["tool_args_redacted"]["pass_count"], 3);
        assert_eq!(redacted["tool_args_redacted"]["bypass"], true);
        let provider = redacted["provider"].as_str().unwrap();
        assert!(!provider.contains("synPassSecret987654"), "{provider}");
        assert!(provider.contains("passport=US12345"), "{provider}");
        assert!(provider.contains("pass_count=3"), "{provider}");
    }
}
