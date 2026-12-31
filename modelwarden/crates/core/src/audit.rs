use crate::audit_chain::{
    AuditChainName, AuditChainRecordMode, AuditChainWriter, ChainKeyConflict,
};
use crate::config::{AuditChainConfig, AuditConfig, LogDrainConfig, ModelWardenConfig};
use crate::log_drains::{
    LogDrainDispatcher, LogDrainError, drain_failure_event, report_drain_failures,
};
use crate::types::AuditEvent;
use chrono::{Datelike, Local, NaiveDate};
use ed25519_dalek::SigningKey;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Condvar, Mutex, OnceLock, RwLock as StdRwLock, Weak,
    atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use zeroize::{Zeroize, Zeroizing};

const DRAIN_QUEUE_CAPACITY: usize = 2048;

#[derive(Clone)]
struct AuditDrainQueue {
    sender: Arc<Mutex<Option<tokio::sync::mpsc::Sender<AuditDrainJob>>>>,
    pending: Arc<AtomicUsize>,
    dropped: Arc<AtomicU64>,
    drained: Arc<tokio::sync::Notify>,
    error_store: Arc<Mutex<Weak<Mutex<crate::observability::ErrorStore>>>>,
}

#[derive(Clone)]
enum DrainErrorSink {
    Weak(Weak<Mutex<crate::observability::ErrorStore>>),
    Strong(Arc<Mutex<crate::observability::ErrorStore>>),
}

impl DrainErrorSink {
    fn upgrade(&self) -> Option<Arc<Mutex<crate::observability::ErrorStore>>> {
        match self {
            Self::Weak(weak) => weak.upgrade(),
            Self::Strong(arc) => Some(arc.clone()),
        }
    }
}

struct PendingDrainGuard {
    pending: Arc<AtomicUsize>,
    drained: Arc<tokio::sync::Notify>,
}

impl PendingDrainGuard {
    fn new(pending: &Arc<AtomicUsize>, drained: &Arc<tokio::sync::Notify>) -> Self {
        pending.fetch_add(1, Ordering::AcqRel);
        Self {
            pending: pending.clone(),
            drained: drained.clone(),
        }
    }
}

impl Drop for PendingDrainGuard {
    fn drop(&mut self) {
        if self.pending.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drained.notify_waiters();
        }
    }
}

enum AuditDrainJob {
    Dispatch {
        payload: serde_json::Value,
        dispatcher: Box<LogDrainDispatcher>,
        error_store: Option<DrainErrorSink>,
        source: &'static str,
        retry_transient: bool,
        _guard: PendingDrainGuard,
    },
    Barrier(tokio::sync::oneshot::Sender<()>),
    #[cfg(test)]
    TestAction(Box<dyn FnOnce() + Send>),
}

impl AuditDrainQueue {
    fn new() -> Self {
        Self {
            sender: Arc::new(Mutex::new(None)),
            pending: Arc::new(AtomicUsize::new(0)),
            dropped: Arc::new(AtomicU64::new(0)),
            drained: Arc::new(tokio::sync::Notify::new()),
            error_store: Arc::new(Mutex::new(Weak::new())),
        }
    }

    fn attach_error_store(&self, store: &Arc<Mutex<crate::observability::ErrorStore>>) {
        *self.error_store.lock().unwrap_or_else(|e| e.into_inner()) = Arc::downgrade(store);
    }

    fn record_drop(&self, override_store: Option<&DrainErrorSink>, source: &'static str) {
        let count = self.dropped.fetch_add(1, Ordering::AcqRel) + 1;
        if count == 1 || count.is_multiple_of(100) {
            let target = override_store.and_then(|w| w.upgrade()).or_else(|| {
                self.error_store
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .upgrade()
            });
            if let Some(store) = target {
                use crate::observability::{ErrorCategory, ErrorReport, ErrorSeverity};
                let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());
                guard.push(
                    ErrorReport::new(
                        ErrorCategory::InternalError,
                        ErrorSeverity::Error,
                        format!("Log drain queue saturated; dropped {count} {source} events"),
                        String::new(),
                    )
                    .with_fingerprint(format!("log_drain:{source}:queue_overflow")),
                );
            }
            let _ = writeln!(
                std::io::stderr(),
                "{}",
                serde_json::json!({
                    "event": "log_drain.queue_overflow",
                    "level": "error",
                    "source": source,
                    "dropped_total": count
                })
            );
        }
    }

    fn ensure_worker(&self) -> Option<tokio::sync::mpsc::Sender<AuditDrainJob>> {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return None;
        };
        let mut slot = self.sender.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = slot.as_ref()
            && !existing.is_closed()
        {
            return Some(existing.clone());
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel::<AuditDrainJob>(DRAIN_QUEUE_CAPACITY);
        *slot = Some(tx.clone());
        let pending = self.pending.clone();
        #[cfg(test)]
        let drained = self.drained.clone();
        let fallback_error_store = self.error_store.clone();
        let concurrency = Arc::new(tokio::sync::Semaphore::new(32));
        handle.spawn(async move {
            while let Some(job) = rx.recv().await {
                match job {
                    AuditDrainJob::Barrier(done) => {
                        let _ = done.send(());
                    }
                    AuditDrainJob::Dispatch {
                        payload,
                        dispatcher,
                        error_store,
                        source,
                        retry_transient,
                        _guard,
                    } => {
                        let Ok(permit) = concurrency.clone().acquire_owned().await else {
                            continue;
                        };
                        let pending_task = pending.clone();
                        let fallback_task = fallback_error_store.clone();
                        let concurrency_task = concurrency.clone();
                        tokio::spawn(async move {
                            let _guard = _guard;
                            let _permit = permit;
                            let mut errors = dispatcher.dispatch(payload.clone()).await;
                            if retry_transient
                                && !errors.is_empty()
                                && errors.iter().any(is_transient_drain_error)
                                && concurrency_task.available_permits() > 8
                                && pending_task.load(Ordering::Acquire) < 64
                            {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                errors = dispatcher.dispatch(payload).await;
                            }
                            if !errors.is_empty() {
                                let target_store =
                                    error_store.and_then(|w| w.upgrade()).or_else(|| {
                                        fallback_task
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .upgrade()
                                    });
                                if let Some(store) = target_store {
                                    report_drain_failures(&store, &errors, source);
                                }
                                if let Some(event) = drain_failure_event(&errors) {
                                    let _ = writeln!(std::io::stderr(), "{event}");
                                }
                            }
                        });
                    }
                    #[cfg(test)]
                    AuditDrainJob::TestAction(f) => {
                        let Ok(permit) = concurrency.clone().acquire_owned().await else {
                            continue;
                        };
                        let pending_task = pending.clone();
                        let drained_task = drained.clone();
                        let guard = PendingDrainGuard::new(&pending_task, &drained_task);
                        tokio::spawn(async move {
                            let _guard = guard;
                            let _permit = permit;
                            f();
                        });
                    }
                }
            }
        });
        Some(tx)
    }

    fn enqueue(
        &self,
        payload: serde_json::Value,
        dispatcher: LogDrainDispatcher,
        error_store: Option<DrainErrorSink>,
        source: &'static str,
        retry_transient: bool,
    ) {
        if !dispatcher.has_enabled_drains() {
            return;
        }
        let Some(tx) = self.ensure_worker() else {
            self.record_drop(error_store.as_ref(), source);
            return;
        };
        let guard = PendingDrainGuard::new(&self.pending, &self.drained);
        if tx
            .try_send(AuditDrainJob::Dispatch {
                payload,
                dispatcher: Box::new(dispatcher),
                error_store: error_store.clone(),
                source,
                retry_transient,
                _guard: guard,
            })
            .is_err()
        {
            self.record_drop(None, source);
        }
    }

    async fn flush(&self) {
        self.flush_with_timeout(Duration::from_secs(10)).await;
    }

    async fn flush_with_timeout(&self, timeout: Duration) {
        let _ = tokio::time::timeout(timeout, async {
            let tx = {
                let slot = self.sender.lock().unwrap_or_else(|e| e.into_inner());
                slot.clone()
            };
            if let Some(tx) = tx
                && !tx.is_closed()
            {
                let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                if tx.send(AuditDrainJob::Barrier(done_tx)).await.is_ok() {
                    let _ = done_rx.await;
                }
            }
            loop {
                let notified = self.drained.notified();
                tokio::pin!(notified);
                if self.pending.load(Ordering::Acquire) == 0 {
                    break;
                }
                notified.await;
            }
        })
        .await;
    }
}

fn is_transient_drain_error(error: &LogDrainError) -> bool {
    match error {
        LogDrainError::Timeout(_) => true,
        LogDrainError::Delivery { failure, .. } => matches!(
            failure,
            crate::log_drains::LogDrainFailure::Transport
                | crate::log_drains::LogDrainFailure::HttpStatus(429 | 500..=599)
        ),
        _ => false,
    }
}

/// Retained audit history reads are bounded to the newest portion of a daily
/// file, so a busy day cannot turn history hydration into an unbounded read.
const MAX_AUDIT_TAIL_BYTES: usize = 16 * 1024 * 1024;

/// Read only the newest bounded region through a validated protected handle.
/// If the window begins in a line, discard that partial line; if it starts
/// exactly at a line boundary, preserve the first complete record.
async fn read_protected_audit_tail(path: &Path) -> std::io::Result<(Zeroizing<Vec<u8>>, bool)> {
    read_protected_audit_tail_located(path)
        .await
        .map(|tail| (tail.bytes, tail.truncated))
}

/// One protected tail read plus where its bytes sit in the file and which
/// object they came from, so a returned row can name its exact source.
struct AuditTail {
    bytes: Zeroizing<Vec<u8>>,
    truncated: bool,
    /// File offset of `bytes[0]`.
    start: u64,
    source: DailySourceIdentity,
}

/// `path` is a listed audit file: a compressed day (`audit-…jsonl.gz`) is
/// read in its uncompressed stream, so `start` and every row position are
/// uncompressed offsets, exactly as for its plain file.
async fn read_protected_audit_tail_located(path: &Path) -> std::io::Result<AuditTail> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        let day = crate::audit_day_file::AuditDayFile::open_path(
            &path,
            crate::audit_day_file::OpenMode::Protected,
        )?;
        let source = day
            .source_identity()
            .ok_or_else(|| std::io::Error::other("audit tail has no protected source"))?;
        let file_len = day.logical_len()?;
        let window = u64::try_from(MAX_AUDIT_TAIL_BYTES).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid audit tail limit")
        })?;
        let start = file_len.saturating_sub(window);
        let bytes_to_read = usize::try_from(file_len - start).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "audit tail is too large")
        })?;
        let mut bytes = Zeroizing::new(vec![0_u8; bytes_to_read]);
        day.read_exact_at(start, bytes.as_mut_slice())?;

        let truncated = start > 0;
        let mut first_byte = start;
        if truncated {
            let mut previous = [0_u8; 1];
            day.read_exact_at(start - 1, &mut previous)?;
            if previous[0] != b'\n' {
                if let Some(newline) = bytes.iter().position(|byte| *byte == b'\n') {
                    let discard = newline + 1;
                    let remaining = bytes.len() - discard;
                    bytes.copy_within(discard.., 0);
                    bytes[remaining..].zeroize();
                    bytes.truncate(remaining);
                    first_byte = start.saturating_add(discard as u64);
                } else {
                    bytes.as_mut_slice().zeroize();
                    bytes.clear();
                    first_byte = file_len;
                }
            }
        }

        Ok(AuditTail {
            bytes,
            truncated,
            start: first_byte,
            source,
        })
    })
    .await
    .map_err(|_| std::io::Error::other("audit tail reader could not complete"))?
}

/// `str::lines` with byte positions, for a buffer already known to be UTF-8.
/// Each item is `(start, text_end, row_end)`: `start..text_end` is the line
/// without its `\n` or `\r\n` terminator and `start..row_end` the stored row
/// including its terminator. A final line without `\n` has `text_end ==
/// row_end`. A trailing terminator yields no empty final line.
fn line_spans(content: &str) -> Vec<(usize, usize, usize)> {
    let bytes = content.as_bytes();
    let mut spans = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        match bytes[start..].iter().position(|byte| *byte == b'\n') {
            Some(relative) => {
                let newline = start + relative;
                let text_end = if newline > start && bytes[newline - 1] == b'\r' {
                    newline - 1
                } else {
                    newline
                };
                spans.push((start, text_end, newline + 1));
                start = newline + 1;
            }
            None => {
                spans.push((start, bytes.len(), bytes.len()));
                start = bytes.len();
            }
        }
    }
    spans
}

/// Identity of the protected file object a daily row was read through. It
/// carries no path, so it can be kept in caches and compared across reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DailySourceIdentity {
    pub volume: u64,
    pub object: [u8; 16],
}

impl DailySourceIdentity {
    pub fn from_protected(identity: &crate::sensitive_file::ProtectedFileIdentity) -> Self {
        Self {
            volume: identity.volume(),
            object: *identity.object(),
        }
    }
}

/// Why a returned daily row has no comparison facts. Carries no row content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DailyRowObservationError {
    /// The row itself was rejected (size, malformed, repeated key, shape).
    Row(crate::audit_chain::RawEventRowError),
    /// The row has no trailing newline yet: it may be a partial append.
    IncompleteRow,
    /// The request's comparison budget was spent before this row.
    BudgetExhausted,
}

/// Where one returned history row was stored and its comparison facts,
/// computed from the raw stored bytes before typed parsing or current
/// redaction. Neutral reader metadata: no row content and no absolute path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyRowObservation {
    /// The daily file's name inside the audit directory.
    pub file_name: String,
    /// Offset of the row's first byte in that file.
    pub byte_offset: u64,
    /// Row length in bytes, including its trailing newline.
    pub byte_len: u64,
    /// The protected object the row was read through.
    pub source: DailySourceIdentity,
    pub facts: Result<crate::audit_chain::RawEventDigest, DailyRowObservationError>,
    /// When the row's bytes were read.
    pub observed_at: chrono::DateTime<chrono::Utc>,
}

/// Work bound shared by every row whose digest one request computes. Rows
/// past a bound stay visible; their observation reports `BudgetExhausted`.
#[derive(Debug, Clone)]
pub struct DailyObservationBudget {
    max_row_bytes: usize,
    remaining_bytes: usize,
    time_limit: Option<Duration>,
    /// Set by the first `take`: the limit covers comparison work, not the
    /// request work that ran before it.
    started: Option<Instant>,
    exhausted: bool,
}

impl DailyObservationBudget {
    pub fn new(max_row_bytes: usize, total_bytes: usize) -> Self {
        Self {
            max_row_bytes,
            remaining_bytes: total_bytes,
            time_limit: None,
            started: None,
            exhausted: false,
        }
    }

    /// Stop starting new rows once `limit` has passed since the first row.
    /// Cooperative: a row already being hashed finishes; the byte bounds
    /// remain authoritative.
    pub fn with_time_limit(mut self, limit: Duration) -> Self {
        self.time_limit = Some(limit);
        self
    }

    pub fn max_row_bytes(&self) -> usize {
        self.max_row_bytes
    }

    pub fn remaining_bytes(&self) -> usize {
        self.remaining_bytes
    }

    /// Whether any row was refused for lack of budget or time.
    pub fn exhausted(&self) -> bool {
        self.exhausted
    }

    /// Reserve `len` bytes for one row; `false` reserves nothing.
    pub fn take(&mut self, len: usize) -> bool {
        let started = *self.started.get_or_insert_with(Instant::now);
        let late = self
            .time_limit
            .is_some_and(|limit| started.elapsed() >= limit);
        if late || len > self.remaining_bytes {
            self.exhausted = true;
            return false;
        }
        self.remaining_bytes -= len;
        true
    }
}

fn observe_tail_row(
    file_name: &str,
    tail: &AuditTail,
    start: usize,
    row_end: usize,
    budget: &mut DailyObservationBudget,
    observed_at: chrono::DateTime<chrono::Utc>,
) -> DailyRowObservation {
    observe_daily_row(
        file_name,
        tail.start.saturating_add(start as u64),
        &tail.bytes[start..row_end],
        tail.source,
        budget,
        observed_at,
    )
}

/// The observation of one stored row, computed from the exact bytes a reader
/// returned. The tail scan and the derived-index reader share it, so the
/// daily-row comparison sees the same facts, budget and error rules whichever
/// reader located the row.
pub(crate) fn observe_daily_row(
    file_name: &str,
    byte_offset: u64,
    row: &[u8],
    source: DailySourceIdentity,
    budget: &mut DailyObservationBudget,
    observed_at: chrono::DateTime<chrono::Utc>,
) -> DailyRowObservation {
    let facts = if !row.ends_with(b"\n") {
        Err(DailyRowObservationError::IncompleteRow)
    } else if row.len() > budget.max_row_bytes() {
        Err(DailyRowObservationError::Row(
            crate::audit_chain::RawEventRowError::TooLarge,
        ))
    } else if !budget.take(row.len()) {
        Err(DailyRowObservationError::BudgetExhausted)
    } else {
        crate::audit_chain::parse_raw_event_row(row, budget.max_row_bytes())
            .map(|(_, facts)| facts)
            .map_err(DailyRowObservationError::Row)
    };
    DailyRowObservation {
        file_name: file_name.to_owned(),
        byte_offset,
        byte_len: row.len() as u64,
        source,
        facts,
        observed_at,
    }
}

fn date_to_compact(today: NaiveDate) -> i64 {
    today.year() as i64 * 10_000 + today.month() as i64 * 100 + today.day() as i64
}

#[cfg(feature = "test-helpers")]
pub type AuditPostWriteHook = Arc<dyn Fn(&Path, u64, u64) + Send + Sync>;

/// The least of one argument string an audit row keeps when it cuts it
/// (#21654, review #21666).
pub const AUDIT_ARGUMENT_MIN_BYTES: usize = 64 * 1024;

/// The longest string in `tool_args_redacted` an audit row keeps whole.
///
/// 64 KiB, or more when the judge can be shown more of one value: the judge
/// is shown a call whole up to `context_token_budget × 4` bytes
/// (`judge_core::fit_judged_call`), and never less than the old binary's cut
/// (16,000 characters, or `tool_part_truncation` characters when that is
/// larger; at most 4 bytes a character). The judged text is JSON, where a raw
/// byte takes one byte or more, so a head of this many bytes holds every byte
/// of the value the judge read (review #21666 point 2).
pub fn audit_argument_cap(judge: &crate::config::JudgeConfig) -> usize {
    let characters = judge.context_token_budget.max(judge.tool_part_truncation) as usize;
    characters.saturating_mul(4).max(AUDIT_ARGUMENT_MIN_BYTES)
}

/// The kept head of a value the audit cut, read from its `{truncated, head,
/// bytes, sha256}` object. Only call it for a pointer the logger listed in
/// `AuditEvent::tool_args_cut`: tool arguments come from the model, so the
/// shape alone never means a cut (review #21921, review #21922).
pub fn cut_argument_head(value: &serde_json::Value) -> Option<&str> {
    value.get("head").and_then(serde_json::Value::as_str)
}

/// Whether a judge was sent this call's whole arguments, on positive
/// evidence only (review #21921/#21949 B1, review #21950/#21959): the prompt
/// as finally built held the whole arguments block (`judged_args_shown`, set
/// by the renderer: `include_tool_args` on and not cut) and at least one
/// judge request went out. When the decisive text fits the old binary's cut,
/// the renderer keeps the whole call above the budget, siblings included
/// (`judge_core::legacy_judged_chars`), so such a row is kept whole: every
/// byte the judge saw stays in the audit (review #21666 point 2). Arguments
/// left out of the prompt, a prompt never sent, or a row read back (the flag
/// is never serialized) are cut at the cap.
pub fn judge_saw_whole_arguments(event: &AuditEvent) -> bool {
    event.judge_observation.as_ref().is_some_and(|observation| {
        observation.outbound_post_count > 0
            && observation
                .context
                .as_ref()
                .is_some_and(|context| context.judged_args_shown && !context.judged_args_truncated)
    })
}

/// Cuts every string in `args` longer than `cap` bytes to its first `cap`
/// bytes (on a character boundary), as `{truncated: true, head, bytes,
/// sha256}`: `bytes` is the whole string's length and `sha256` the hex digest
/// of its UTF-8 bytes. The caller passes the **redacted** arguments
/// ([`AuditLogger`] cuts after `redact_audit_event`), so the head, the length
/// and the digest all describe the redacted string, never the raw one: a
/// digest of a raw value would be a fingerprint of any secret in it, letting
/// anyone confirm a guess of a short or low-entropy key (review #21898). Since
/// redaction masks the whole string before the cut, a secret across the cut
/// shows only its mask or the start of the mask.
///
/// Every value is walked, without recursion and whatever its shape: a model
/// argument that looks like a cut object gets its long strings cut like any
/// other (review #21921 B2). A real cut's own strings are all within the cap,
/// so cutting a row again at the same cap changes nothing. Returns the JSON
/// Pointers of the strings it cut, sorted: the logger's own record of its cuts
/// (`AuditEvent::tool_args_cut`).
pub fn cut_long_argument_strings(args: &mut serde_json::Value, cap: usize) -> Vec<String> {
    use sha2::{Digest, Sha256};
    let mut cut = Vec::new();
    let mut pending: Vec<(&mut serde_json::Value, String)> = vec![(args, String::new())];
    while let Some((value, pointer)) = pending.pop() {
        match value {
            serde_json::Value::String(text) if text.len() > cap => {
                let mut end = cap;
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                let replacement = serde_json::json!({
                    "truncated": true,
                    "head": &text[..end],
                    "bytes": text.len(),
                    "sha256": format!("{:x}", Sha256::digest(text.as_bytes())),
                });
                *value = replacement;
                cut.push(pointer);
            }
            serde_json::Value::Array(items) => {
                for (index, item) in items.iter_mut().enumerate() {
                    pending.push((item, format!("{pointer}/{index}")));
                }
            }
            serde_json::Value::Object(fields) => {
                for (key, item) in fields.iter_mut() {
                    let token = key.replace('~', "~0").replace('/', "~1");
                    pending.push((item, format!("{pointer}/{token}")));
                }
            }
            _ => {}
        }
    }
    cut.sort();
    cut
}

pub struct AuditLogger {
    index: Mutex<Option<Arc<crate::audit_index::AuditIndexWorker>>>,
    #[cfg(feature = "test-helpers")]
    post_write_hook: Mutex<Option<AuditPostWriteHook>>,
    config: AuditConfig,
    redact_keys: Vec<String>,
    last_cleanup_day: AtomicI64,
    cleanup_lock: tokio::sync::Mutex<()>,
    durability_actor: OnceLock<Arc<AuditDurabilityActor>>,
    chain_writer: Option<Arc<AuditChainWriter>>,
    history_chain_writer: Option<Arc<AuditChainWriter>>,
    chain_init_error: Option<AuditError>,
    drain_dispatcher: LogDrainDispatcher,
    drain_queue: Arc<AuditDrainQueue>,
}

/// The projection settings and the generation of stored events redacted under them.
///
/// The epoch changes only when the configured key set changes, so a reader can skip
/// re-redacting a slot whose event was already projected under the same keys.
struct RedactionState {
    keys: Vec<String>,
    epoch: u64,
}

/// One stored event and the redaction generation it was projected under.
struct StoredEvent {
    event: AuditEvent,
    epoch: u64,
}

pub struct InMemoryAuditStore {
    max_events: usize,
    events: Mutex<Vec<StoredEvent>>,
    redaction: StdRwLock<RedactionState>,
    broadcast_tx: broadcast::Sender<AuditEvent>,
}

/// In-process read/write coordination paired with the OS-level lock file so
/// both sibling threads in one process and separate OS processes (`mw-proxy`
/// and standalone `mw-proxy mcp`) serialize access to a daily audit file.
struct DailyInProcLock {
    /// `0` = unlocked, `-1` = exclusive writer, `> 0` = active shared readers.
    state: Mutex<isize>,
    cv: Condvar,
}

impl DailyInProcLock {
    fn new() -> Self {
        Self {
            state: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    fn lock_exclusive(self: &Arc<Self>) -> DailyInProcGuard {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while *state != 0 {
            state = self.cv.wait(state).unwrap_or_else(|e| e.into_inner());
        }
        *state = -1;
        DailyInProcGuard {
            lock: Arc::clone(self),
            exclusive: true,
        }
    }

    fn try_lock_exclusive(self: &Arc<Self>) -> Option<DailyInProcGuard> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if *state == 0 {
            *state = -1;
            Some(DailyInProcGuard {
                lock: Arc::clone(self),
                exclusive: true,
            })
        } else {
            None
        }
    }

    fn try_lock_shared(self: &Arc<Self>) -> Option<DailyInProcGuard> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if *state >= 0 {
            *state += 1;
            Some(DailyInProcGuard {
                lock: Arc::clone(self),
                exclusive: false,
            })
        } else {
            None
        }
    }
}

struct DailyInProcGuard {
    lock: Arc<DailyInProcLock>,
    exclusive: bool,
}

impl Drop for DailyInProcGuard {
    fn drop(&mut self) {
        let mut state = self.lock.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.exclusive {
            *state = 0;
            self.lock.cv.notify_all();
        } else {
            *state -= 1;
            if *state == 0 {
                self.lock.cv.notify_all();
            }
        }
    }
}

/// Process-local + cross-process OS-level lock guard for a daily audit file.
/// Field order ensures the OS lock file is released before the in-process guard.
pub(crate) struct DailyLockGuard {
    _os_lock: std::fs::File,
    _in_proc: DailyInProcGuard,
}

type DailyLockRegistry = HashMap<PathBuf, Weak<DailyInProcLock>>;

static DAILY_LOCKS: OnceLock<Mutex<DailyLockRegistry>> = OnceLock::new();

/// Sidecar OS lock path for a daily audit file: `.audit-YYYY-MM-DD.jsonl.lock`.
/// The leading dot keeps it disjoint from daily audit files and `.tmp` files.
pub(crate) fn daily_lock_path(path: &Path) -> Result<PathBuf, AuditError> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| AuditError::Io("audit log path has no valid file name".into()))?;
    Ok(path.with_file_name(format!(".{file_name}.lock")))
}

fn daily_in_proc_lock(path: &Path) -> Result<Arc<DailyInProcLock>, AuditError> {
    let key = if path.exists() {
        std::fs::canonicalize(path).map_err(|error| AuditError::Io(error.to_string()))?
    } else {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let parent = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        let file_name = path
            .file_name()
            .ok_or_else(|| AuditError::Io("audit log path has no file name".into()))?;
        parent.join(file_name)
    };
    let registry = DAILY_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut registry = registry
        .lock()
        .map_err(|_| AuditError::Io("audit daily lock registry poisoned".into()))?;
    if let Some(lock) = registry.get(&key).and_then(Weak::upgrade) {
        return Ok(lock);
    }
    registry.retain(|_, lock| lock.strong_count() > 0);
    let lock = Arc::new(DailyInProcLock::new());
    registry.insert(key, Arc::downgrade(&lock));
    Ok(lock)
}

/// Acquire an exclusive in-process + cross-process OS lock for a daily audit file.
/// Blocking: must be called off the Tokio async executor.
pub(crate) fn lock_daily_exclusive_sync(path: &Path) -> Result<DailyLockGuard, AuditError> {
    let in_proc_lock = daily_in_proc_lock(path)?;
    let in_proc = in_proc_lock.lock_exclusive();
    let lock_path = daily_lock_path(path)?;
    let os_lock = crate::sensitive_file::lock_file_exclusive_sync(&lock_path)
        .map_err(|error| AuditError::Io(error.to_string()))?;
    Ok(DailyLockGuard {
        _os_lock: os_lock,
        _in_proc: in_proc,
    })
}

/// Try to acquire an exclusive in-process + cross-process OS lock for a daily
/// audit file within `timeout`. Blocking: must be called off the Tokio executor.
pub(crate) fn try_lock_daily_exclusive_sync(
    path: &Path,
    timeout: Duration,
) -> Result<Option<DailyLockGuard>, AuditError> {
    let in_proc_lock = daily_in_proc_lock(path)?;
    let lock_path = daily_lock_path(path)?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(in_proc) = in_proc_lock.try_lock_exclusive() {
            match crate::sensitive_file::try_lock_file_exclusive_sync(&lock_path) {
                Ok(Some(os_lock)) => {
                    return Ok(Some(DailyLockGuard {
                        _os_lock: os_lock,
                        _in_proc: in_proc,
                    }));
                }
                Ok(None) => {
                    drop(in_proc);
                }
                Err(error) => return Err(AuditError::Io(error.to_string())),
            }
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Non-blocking shared in-process + cross-process OS lock for index readers.
pub(crate) fn try_lock_daily_shared_sync(
    path: &Path,
) -> Result<Option<DailyLockGuard>, AuditError> {
    let in_proc_lock = daily_in_proc_lock(path)?;
    let Some(in_proc) = in_proc_lock.try_lock_shared() else {
        return Ok(None);
    };
    let lock_path = daily_lock_path(path)?;
    match crate::sensitive_file::try_lock_file_shared_sync(&lock_path) {
        Ok(Some(os_lock)) => Ok(Some(DailyLockGuard {
            _os_lock: os_lock,
            _in_proc: in_proc,
        })),
        Ok(None) => Ok(None),
        Err(error) => Err(AuditError::Io(error.to_string())),
    }
}

const AUDIT_ACTOR_QUEUE_CAPACITY: usize = 1024;
const AUDIT_ACTOR_MAX_BATCH: usize = 64;
const AUDIT_GROUP_COMMIT_COALESCE_WINDOW: Duration = Duration::from_millis(12);

type AuditWriteReply = Result<Option<(PathBuf, u64, u64)>, AuditError>;

struct AuditWriteJob {
    event: AuditEvent,
    log_dir: PathBuf,
    persist_enabled: bool,
    immediate_flush: bool,
    chain_writer: Option<Arc<AuditChainWriter>>,
    history_chain_writer: Option<Arc<AuditChainWriter>>,
    reply: tokio::sync::oneshot::Sender<AuditWriteReply>,
}

/// Tier-2 ordered single-writer blocking durability actor with adaptive group
/// commit. Moves all daily JSONL appends, compressed-day reinflation, OS
/// locking, Ed25519 chain signing, and `sync_data()` calls completely off
/// Tokio async worker threads (Antinomy #012 Bug 4).
struct AuditDurabilityActor {
    tx: Mutex<Option<std::sync::mpsc::SyncSender<AuditWriteJob>>>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

type AuditActorRegistry = HashMap<PathBuf, Weak<AuditDurabilityActor>>;
static AUDIT_ACTORS: OnceLock<Mutex<AuditActorRegistry>> = OnceLock::new();

fn audit_durability_actor_for_dir(log_dir: &Path) -> Arc<AuditDurabilityActor> {
    let key = std::fs::canonicalize(log_dir)
        .or_else(|_| std::path::absolute(log_dir))
        .unwrap_or_else(|_| log_dir.to_path_buf());
    let registry = AUDIT_ACTORS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut registry = registry.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(actor) = registry.get(&key).and_then(Weak::upgrade) {
        return actor;
    }
    registry.retain(|_, weak| weak.strong_count() > 0);
    let actor = Arc::new(AuditDurabilityActor::spawn());
    registry.insert(key, Arc::downgrade(&actor));
    actor
}

impl AuditDurabilityActor {
    fn spawn() -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<AuditWriteJob>(AUDIT_ACTOR_QUEUE_CAPACITY);
        let handle = std::thread::Builder::new()
            .name("mw-audit-durability".into())
            .spawn(move || Self::worker_loop(rx))
            .ok();
        Self {
            tx: Mutex::new(Some(tx)),
            thread: Mutex::new(handle),
        }
    }

    async fn enqueue(&self, job: AuditWriteJob) -> Result<(), AuditError> {
        let sender = self
            .tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| AuditError::Io("audit durability actor is shut down".into()))?;
        match sender.try_send(job) {
            Ok(()) => Ok(()),
            Err(std::sync::mpsc::TrySendError::Full(job)) => {
                // Bounded backpressure off the async executor.
                let sent = tokio::task::spawn_blocking(move || sender.send(job).is_ok())
                    .await
                    .map_err(|_| {
                        AuditError::Io("audit durability enqueue task cancelled".into())
                    })?;
                if sent {
                    Ok(())
                } else {
                    Err(AuditError::Io("audit durability actor disconnected".into()))
                }
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                Err(AuditError::Io("audit durability actor disconnected".into()))
            }
        }
    }

    fn worker_loop(rx: std::sync::mpsc::Receiver<AuditWriteJob>) {
        let mut batch = Vec::with_capacity(AUDIT_ACTOR_MAX_BATCH);
        loop {
            batch.clear();
            let Ok(first) = rx.recv() else {
                break;
            };
            let mut flush_now = first.immediate_flush;
            batch.push(first);

            // Opportunistically drain already-queued events with zero added latency.
            while batch.len() < AUDIT_ACTOR_MAX_BATCH {
                match rx.try_recv() {
                    Ok(job) => {
                        flush_now |= job.immediate_flush;
                        batch.push(job);
                    }
                    Err(_) => break,
                }
            }

            // Adaptive group-commit: when concurrent non-urgent Allow writes are
            // already arriving in a burst (`batch.len() > 1 && !flush_now`),
            // coalesce briefly (up to 12ms) into a single fsync + chain batch;
            // uncontended single writes and urgent Deny/KillSwitch/Approval/
            // fail_closed writes commit immediately with zero artificial sleep.
            if !flush_now && batch.len() > 1 && batch.len() < AUDIT_ACTOR_MAX_BATCH {
                let deadline = Instant::now() + AUDIT_GROUP_COMMIT_COALESCE_WINDOW;
                while batch.len() < AUDIT_ACTOR_MAX_BATCH {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    match rx.recv_timeout(remaining) {
                        Ok(job) => {
                            let urgent = job.immediate_flush;
                            batch.push(job);
                            if urgent {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }

            Self::commit_batch(&mut batch);
        }
    }

    fn same_group(a: &AuditWriteJob, b: &AuditWriteJob) -> bool {
        let opt_ptr_eq =
            |x: &Option<Arc<AuditChainWriter>>, y: &Option<Arc<AuditChainWriter>>| match (x, y) {
                (Some(l), Some(r)) => Arc::ptr_eq(l, r),
                (None, None) => true,
                _ => false,
            };
        a.log_dir == b.log_dir
            && a.persist_enabled == b.persist_enabled
            && opt_ptr_eq(&a.chain_writer, &b.chain_writer)
            && opt_ptr_eq(&a.history_chain_writer, &b.history_chain_writer)
    }

    fn commit_batch(batch: &mut Vec<AuditWriteJob>) {
        let mut drained = batch.drain(..).peekable();
        let mut group = Vec::new();
        while let Some(first) = drained.next() {
            group.clear();
            group.push(first);
            while let Some(next) = drained.peek() {
                if Self::same_group(&group[0], next) {
                    group.push(drained.next().expect("peeked"));
                } else {
                    break;
                }
            }
            Self::commit_group(&mut group);
        }
    }

    fn commit_group(group: &mut Vec<AuditWriteJob>) {
        if group.is_empty() {
            return;
        }
        let log_dir = group[0].log_dir.clone();
        let persist_enabled = group[0].persist_enabled;
        let chain_writer = group[0].chain_writer.clone();
        let history_chain_writer = group[0].history_chain_writer.clone();

        // Serialize events once so daily JSONL and chains see identical JSON.
        let mut event_values = Vec::with_capacity(group.len());
        let mut daily_lines = Vec::with_capacity(group.len());
        for job in group.iter() {
            let value = match serde_json::to_value(&job.event) {
                Ok(v) => v,
                Err(error) => {
                    Self::reply_err(group, AuditError::Serialize(error.to_string()));
                    return;
                }
            };
            if persist_enabled {
                match serde_json::to_string(&job.event) {
                    Ok(mut line) => {
                        line.push('\n');
                        daily_lines.push(line);
                    }
                    Err(error) => {
                        Self::reply_err(group, AuditError::Serialize(error.to_string()));
                        return;
                    }
                }
            }
            event_values.push(value);
        }

        // Fixed lock order: daily lock -> chain lock.
        // Daily JSONL is written BEFORE chain commit so a failed daily write
        // never leaves an orphan chain entry; if a chain commit then fails,
        // the daily file is rolled back cleanly so no unchained daily row
        // remains (Antinomy #012 Bug 4).
        struct DailyBatchCommit {
            file_path: PathBuf,
            spans: Vec<(u64, u64)>,
            prev_len: u64,
            existed_before: bool,
            _guard: DailyLockGuard,
        }

        let mut daily_commit: Option<DailyBatchCommit> = None;
        if persist_enabled {
            if let Err(error) = crate::sensitive_file::create_private_directory_tree(&log_dir) {
                Self::reply_err(group, AuditError::Io(error.to_string()));
                return;
            }
            let mut file_path = log_dir.join(format!(
                "audit-{}.jsonl",
                Local::now().date_naive().format("%Y-%m-%d")
            ));
            let mut closed_day = false;
            let mut restore_error: Option<String> = None;
            let mut held_guard = None;
            for _ in 0..3 {
                let guard = match lock_daily_exclusive_sync(&file_path) {
                    Ok(guard) => guard,
                    Err(error) => {
                        Self::reply_err(group, error);
                        return;
                    }
                };
                closed_day = crate::audit_day_file::compressed_only(&file_path);
                if !closed_day {
                    held_guard = Some(guard);
                    break;
                }
                let current = log_dir.join(format!(
                    "audit-{}.jsonl",
                    Local::now().date_naive().format("%Y-%m-%d")
                ));
                if current == file_path {
                    match crate::audit_day_file::reinflate_day(&file_path) {
                        Ok(()) => closed_day = false,
                        Err(error) => restore_error = Some(error.to_string()),
                    }
                    held_guard = Some(guard);
                    break;
                }
                file_path = current;
            }

            if closed_day {
                Self::reply_err(
                    group,
                    AuditError::Io(format!(
                        "the local date moved back to an audit day that is stored compressed, and its plain file could not be restored for appending ({}); audit chain and daily log kept consistent",
                        restore_error
                            .as_deref()
                            .unwrap_or("the day changed again while waiting")
                    )),
                );
                return;
            }
            let Some(guard) = held_guard else {
                Self::reply_err(
                    group,
                    AuditError::Io("daily audit lock could not be acquired".into()),
                );
                return;
            };

            let existed_before = std::fs::symlink_metadata(&file_path).is_ok();
            let mut file = match crate::sensitive_file::open_protected_file_for_append(&file_path) {
                Ok(file) => file.into_file(),
                Err(error) => {
                    Self::reply_err(group, AuditError::Io(error.to_string()));
                    return;
                }
            };
            let prev_len = match file.metadata() {
                Ok(meta) => meta.len(),
                Err(error) => {
                    Self::reply_err(group, AuditError::Io(error.to_string()));
                    return;
                }
            };
            let mut combined = Vec::new();
            let mut spans = Vec::with_capacity(daily_lines.len());
            let mut offset = prev_len;
            for line in &daily_lines {
                let len = match u64::try_from(line.len()) {
                    Ok(len) => len,
                    Err(_) => {
                        Self::reply_err(group, AuditError::Io("audit line length overflow".into()));
                        return;
                    }
                };
                spans.push((offset, len));
                offset = offset.saturating_add(len);
                combined.extend_from_slice(line.as_bytes());
            }
            if let Err(error) = file
                .write_all(&combined)
                .and_then(|()| file.flush())
                .and_then(|()| file.sync_data())
            {
                drop(file);
                Self::rollback_daily(&file_path, prev_len, existed_before);
                Self::reply_err(group, AuditError::Io(error.to_string()));
                return;
            }
            drop(file);
            daily_commit = Some(DailyBatchCommit {
                file_path,
                spans,
                prev_len,
                existed_before,
                _guard: guard,
            });
        }

        // Commit history chain (if enabled) and baseline evidence chain in batch.
        for writer in [history_chain_writer.as_ref(), chain_writer.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Err(error) = writer.append_batch(&event_values) {
                if let Some(ref commit) = daily_commit {
                    Self::rollback_daily(&commit.file_path, commit.prev_len, commit.existed_before);
                }
                Self::reply_err(group, AuditError::ChainAppend(error.to_string()));
                return;
            }
        }

        if let Some(commit) = daily_commit {
            for (job, (offset, len)) in group.drain(..).zip(commit.spans) {
                let _ = job
                    .reply
                    .send(Ok(Some((commit.file_path.clone(), offset, len))));
            }
        } else {
            for job in group.drain(..) {
                let _ = job.reply.send(Ok(None));
            }
        }
    }

    fn rollback_daily(file_path: &Path, prev_len: u64, existed_before: bool) {
        if !existed_before && prev_len == 0 {
            let _ = crate::sensitive_file::remove_protected_file(file_path);
            return;
        }
        if let Ok(file) = crate::sensitive_file::open_protected_file(
            file_path,
            crate::sensitive_file::ProtectedFileAccess::ReadWrite,
        ) {
            let file = file.into_file();
            let _ = file.set_len(prev_len);
            let _ = file.sync_data();
        }
    }

    fn reply_err(group: &mut Vec<AuditWriteJob>, error: AuditError) {
        for job in group.drain(..) {
            let _ = job.reply.send(Err(error.clone()));
        }
    }
}

impl Drop for AuditDurabilityActor {
    fn drop(&mut self) {
        let _ = self.tx.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
    }
}

impl InMemoryAuditStore {
    pub fn new(max_events: usize) -> Self {
        let (broadcast_tx, _) = broadcast::channel(1024);
        Self {
            max_events: max_events.max(1),
            events: Mutex::new(Vec::new()),
            redaction: StdRwLock::new(RedactionState {
                keys: Vec::new(),
                epoch: 0,
            }),
            broadcast_tx,
        }
    }

    /// Replace the keys used for every in-memory audit projection.
    ///
    /// Audit configuration can be reloaded while this store outlives the
    /// logger that created it. Keeping the projection settings on the shared
    /// store means historical rows are re-projected with the current config
    /// at read time instead of retaining the keys from startup. The epoch is
    /// bumped only when the filtered key *set* changes, so the per-request
    /// sync with unchanged keys leaves every slot current.
    pub fn set_redact_keys(&self, keys: &[String]) {
        let mut state = self.redaction.write().unwrap_or_else(|error| {
            tracing::warn!("audit store redaction lock poisoned, recovering");
            error.into_inner()
        });
        let next: Vec<String> = keys
            .iter()
            .filter(|key| !key.trim().is_empty())
            .cloned()
            .collect();
        let changed = {
            let mut current: Vec<&str> = state.keys.iter().map(String::as_str).collect();
            let mut proposed: Vec<&str> = next.iter().map(String::as_str).collect();
            current.sort_unstable();
            proposed.sort_unstable();
            current != proposed
        };
        if changed {
            state.epoch = state.epoch.wrapping_add(1);
        }
        state.keys = next;
    }

    /// The current projection keys and the generation of slots redacted under them, from one lock hold.
    fn redaction_snapshot(&self) -> (Vec<String>, u64) {
        let state = self.redaction.read().unwrap_or_else(|error| {
            tracing::warn!("audit store redaction lock poisoned, recovering");
            error.into_inner()
        });
        (state.keys.clone(), state.epoch)
    }

    /// A stored event as the current reader would return it. A slot stamped with the current epoch was
    /// already projected under these keys; only an older slot is re-redacted.
    fn project_stored(
        event: AuditEvent,
        slot_epoch: u64,
        keys: &[String],
        epoch: u64,
    ) -> AuditEvent {
        if slot_epoch == epoch {
            event
        } else {
            crate::redaction::redact_audit_event(&event, keys)
        }
    }

    pub fn record_event(&self, event: AuditEvent) {
        let (keys, epoch) = self.redaction_snapshot();
        let event = crate::redaction::redact_audit_event(&event, &keys);
        self.push_redacted_event(event, epoch);
    }

    /// Record an event that the caller has already passed through
    /// `redact_audit_event(..., already_redacted_keys)`. Skips the redundant
    /// deep redaction pass when the store's active projection keys match;
    /// otherwise redacts with the store's current keys so no secret can slip
    /// through on a concurrent key change.
    pub fn record_pre_redacted_event(&self, event: AuditEvent, already_redacted_keys: &[String]) {
        let (keys, epoch) = self.redaction_snapshot();
        let event = if keys.as_slice() == already_redacted_keys {
            event
        } else {
            crate::redaction::redact_audit_event(&event, &keys)
        };
        self.push_redacted_event(event, epoch);
    }

    fn push_redacted_event(&self, event: AuditEvent, epoch: u64) {
        // Push to the in-memory Vec store first (authoritative record).
        let mut events = self.events.lock().unwrap_or_else(|e| {
            tracing::warn!("audit store lock poisoned, recovering at record_event");
            e.into_inner()
        });
        events.push(StoredEvent {
            event: event.clone(),
            epoch,
        });
        let overflow = events.len().saturating_sub(self.max_events);
        if overflow > 0 {
            tracing::warn!(
                max_events = self.max_events,
                overflow,
                "InMemoryAuditStore capacity reached; dropping oldest events"
            );
            events.drain(0..overflow);
        }
        drop(events);

        // Broadcast to live SSE subscribers (best-effort). The event is already
        // safely stored in the Vec; broadcast failure loses the live push but
        // does not lose the event.
        if let Err(e) = self.broadcast_tx.send(event) {
            let reason = match e {
                tokio::sync::broadcast::error::SendError(_) => "no active receivers",
            };
            tracing::warn!(
                error = %reason,
                "InMemoryAuditStore: broadcast lost, event preserved in Vec store"
            );
        }
    }

    pub fn events(&self) -> Vec<AuditEvent> {
        let (keys, epoch) = self.redaction_snapshot();
        let events: Vec<(AuditEvent, u64)> = self
            .events
            .lock()
            .unwrap_or_else(|e| {
                tracing::warn!("audit store lock poisoned, recovering at events");
                e.into_inner()
            })
            .iter()
            .map(|stored| (stored.event.clone(), stored.epoch))
            .collect();
        events
            .into_iter()
            .map(|(event, slot_epoch)| Self::project_stored(event, slot_epoch, &keys, epoch))
            .collect()
    }

    /// The ids of the events in memory: the same ids `events()` returns (redaction never changes an id), without
    /// cloning or redacting the events. For callers that only check whether an event is still held.
    pub fn event_ids(&self) -> std::collections::HashSet<String> {
        self.event_ids_at(|_| true)
    }

    /// Restrict by timestamp before allocating IDs. The predicate receives
    /// only the immutable timestamp and runs under the store lock.
    pub fn event_ids_at(&self, keep: impl Fn(&str) -> bool) -> std::collections::HashSet<String> {
        self.events
            .lock()
            .unwrap_or_else(|e| {
                tracing::warn!("audit store lock poisoned, recovering at event_ids");
                e.into_inner()
            })
            .iter()
            .filter(|stored| keep(&stored.event.timestamp))
            .map(|stored| stored.event.event_id.to_string())
            .collect()
    }

    /// `events()` without the events whose id is in `skip`; only the others are cloned and redacted.
    pub fn events_except(&self, skip: &std::collections::HashSet<String>) -> Vec<AuditEvent> {
        self.events_except_at(Some(skip), |_| true)
    }

    /// Keep the same redaction snapshot and order as events_except. The
    /// timestamp and ID are invariant under projection. No other fields are
    /// inspected until the event has passed through the redaction policy.
    pub fn events_except_at(
        &self,
        skip: Option<&std::collections::HashSet<String>>,
        keep: impl Fn(&str) -> bool,
    ) -> Vec<AuditEvent> {
        let (keys, epoch) = self.redaction_snapshot();
        let events: Vec<(AuditEvent, u64)> = self
            .events
            .lock()
            .unwrap_or_else(|e| {
                tracing::warn!("audit store lock poisoned, recovering at events_except");
                e.into_inner()
            })
            .iter()
            .filter(|stored| {
                keep(&stored.event.timestamp)
                    && skip.is_none_or(|ids| !ids.contains(&stored.event.event_id.to_string()))
            })
            .map(|stored| (stored.event.clone(), stored.epoch))
            .collect();
        events
            .into_iter()
            .map(|(event, slot_epoch)| Self::project_stored(event, slot_epoch, &keys, epoch))
            .collect()
    }

    /// `events()` restricted to the events of the given traces, in the same order and redacted the same way; only
    /// those are cloned and redacted (Tracing's audit join). The filter reads the stored event before redaction,
    /// which is safe because it reads `trace_id` alone and redaction never changes it
    /// (`redaction::tests::redact_audit_event_keeps_the_ids_and_timestamp_the_store_filters_read` pins that).
    pub fn events_for_traces(
        &self,
        trace_ids: &std::collections::HashSet<uuid::Uuid>,
    ) -> Vec<AuditEvent> {
        if trace_ids.is_empty() {
            return Vec::new();
        }
        let (keys, epoch) = self.redaction_snapshot();
        let events: Vec<(AuditEvent, u64)> = self
            .events
            .lock()
            .unwrap_or_else(|e| {
                tracing::warn!("audit store lock poisoned, recovering at events_for_traces");
                e.into_inner()
            })
            .iter()
            .filter(|stored| {
                stored
                    .event
                    .trace_id
                    .is_some_and(|id| trace_ids.contains(&id))
            })
            .map(|stored| (stored.event.clone(), stored.epoch))
            .collect();
        events
            .into_iter()
            .map(|(event, slot_epoch)| Self::project_stored(event, slot_epoch, &keys, epoch))
            .collect()
    }

    /// The `limit` newest events by `key`, returned oldest first (ascending key; equal keys keep their Vec order),
    /// redacted exactly as `events()` redacts them. Only the selected events are cloned and redacted, so this is
    /// the bounded alternative to sorting and slicing a cloned `events()` (Audit's live stream, owner #2307).
    ///
    /// The key reads the stored event before redaction, which is safe only for fields redaction never changes
    /// (`event_id`, `trace_id`, `timestamp`); the named fields are pinned by
    /// `redaction::tests::redact_audit_event_keeps_the_ids_and_timestamp_the_store_filters_read`.
    pub fn newest_events_by<K: Ord>(
        &self,
        limit: usize,
        key: impl Fn(&AuditEvent) -> K,
    ) -> Vec<AuditEvent> {
        if limit == 0 {
            return Vec::new();
        }
        let (keys, epoch) = self.redaction_snapshot();
        let events: Vec<(AuditEvent, u64)> = {
            let events = self.events.lock().unwrap_or_else(|e| {
                tracing::warn!("audit store lock poisoned, recovering at newest_events_by");
                e.into_inner()
            });
            // Keep the `limit` largest (key, Vec index) pairs. The index resolves equal keys in Vec order, which
            // is exactly the tail of a stable sort by key. The heap pops the smallest pair when it overflows, so
            // it retains the largest keys and, among equal keys, the later Vec positions.
            let mut newest: std::collections::BinaryHeap<std::cmp::Reverse<(K, usize)>> =
                std::collections::BinaryHeap::with_capacity(limit.min(events.len()));
            for (index, event) in events.iter().enumerate() {
                newest.push(std::cmp::Reverse((key(&event.event), index)));
                if newest.len() > limit {
                    newest.pop();
                }
            }
            let mut selected: Vec<(K, usize)> = newest
                .into_iter()
                .map(|std::cmp::Reverse(pair)| pair)
                .collect();
            selected.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
            selected
                .into_iter()
                .map(|(_, index)| (events[index].event.clone(), events[index].epoch))
                .collect()
        };
        events
            .into_iter()
            .map(|(event, slot_epoch)| Self::project_stored(event, slot_epoch, &keys, epoch))
            .collect()
    }

    /// The `limit` newest events by `key` that `keep` accepts, returned newest first (descending key; equal keys keep
    /// their later-Vec-position-first order, as `get_events` does), redacted as `events()` redacts them, plus every
    /// memory event id from the same lock hold. The lock covers one clone of every event (as `get_events`) and the
    /// id set; key computation, the key sort, redaction and filtering happen after it is released. Redaction and
    /// filtering stop at the `limit`th match, so unselected events are never projected (Audit's memory page,
    /// owner #2307).
    ///
    /// The key reads the unredacted clone, which is safe only for fields redaction never changes (`event_id`,
    /// `trace_id`, `timestamp`); `keep` sees the redacted event. The redaction keys are snapshotted once, like
    /// `events()`/`get_events()`, so a concurrent configuration change cannot mix projections. The ids are every
    /// memory event, not only the accepted newest slice: callers use them as the stored-row skip list.
    pub fn newest_matching_with_ids<K: Ord>(
        &self,
        limit: usize,
        key: impl Fn(&AuditEvent) -> K,
        mut keep: impl FnMut(&AuditEvent) -> bool,
    ) -> (Vec<AuditEvent>, std::collections::HashSet<uuid::Uuid>) {
        let (keys, epoch) = self.redaction_snapshot();
        let (events, ids): (
            Vec<(AuditEvent, u64)>,
            std::collections::HashSet<uuid::Uuid>,
        ) = {
            let events = self.events.lock().unwrap_or_else(|e| {
                tracing::warn!("audit store lock poisoned, recovering at newest_matching_with_ids");
                e.into_inner()
            });
            let ids = events.iter().map(|stored| stored.event.event_id).collect();
            if limit == 0 {
                (Vec::new(), ids)
            } else {
                (
                    events
                        .iter()
                        .map(|stored| (stored.event.clone(), stored.epoch))
                        .collect(),
                    ids,
                )
            }
        };
        if limit == 0 {
            return (Vec::new(), ids);
        }
        let mut order: Vec<(K, usize)> = events
            .iter()
            .enumerate()
            .map(|(index, (event, _))| (key(event), index))
            .collect();
        order.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| right.1.cmp(&left.1)));
        let mut matched: Vec<AuditEvent> = Vec::with_capacity(limit.min(events.len()));
        for (_, index) in order {
            let (event, slot_epoch) = &events[index];
            let event = Self::project_stored(event.clone(), *slot_epoch, &keys, epoch);
            if keep(&event) {
                matched.push(event);
                if matched.len() == limit {
                    break;
                }
            }
        }
        (matched, ids)
    }

    /// [`newest_matching_with_ids`](Self::newest_matching_with_ids) without the id set; the same single-lock
    /// snapshot, ordering and read-time redaction.
    pub fn newest_matching_by<K: Ord>(
        &self,
        limit: usize,
        key: impl Fn(&AuditEvent) -> K,
        keep: impl FnMut(&AuditEvent) -> bool,
    ) -> Vec<AuditEvent> {
        if limit == 0 {
            return Vec::new();
        }
        self.newest_matching_with_ids(limit, key, keep).0
    }

    pub fn get_events(&self, offset: usize, limit: usize) -> Vec<AuditEvent> {
        if limit == 0 {
            return Vec::new();
        }

        let (keys, epoch) = self.redaction_snapshot();
        let events: Vec<(AuditEvent, u64)> = self
            .events
            .lock()
            .unwrap_or_else(|e| {
                tracing::warn!("audit store lock poisoned, recovering at get_events");
                e.into_inner()
            })
            .iter()
            .rev()
            .skip(offset)
            .take(limit)
            .map(|stored| (stored.event.clone(), stored.epoch))
            .collect();
        events
            .into_iter()
            .map(|(event, slot_epoch)| Self::project_stored(event, slot_epoch, &keys, epoch))
            .collect()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AuditEvent> {
        self.broadcast_tx.subscribe()
    }

    pub fn event_count(&self) -> usize {
        self.events
            .lock()
            .unwrap_or_else(|e| {
                tracing::warn!("audit store lock poisoned, recovering at event_count");
                e.into_inner()
            })
            .len()
    }
    pub fn len(&self) -> usize {
        self.event_count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn capacity(&self) -> usize {
        self.max_events
    }

    /// Insert multiple events without broadcasting. Used for startup hydration.
    /// Assumes `events` is in chronological order. Drops oldest if over capacity.
    pub fn insert_many(&self, events: Vec<AuditEvent>) {
        if events.is_empty() {
            return;
        }
        let (keys, epoch) = self.redaction_snapshot();
        let events: Vec<StoredEvent> = events
            .iter()
            .map(|event| StoredEvent {
                event: crate::redaction::redact_audit_event(event, &keys),
                epoch,
            })
            .collect();
        let mut store = self.events.lock().unwrap_or_else(|e| {
            tracing::warn!("audit store lock poisoned, recovering at insert_many");
            e.into_inner()
        });
        store.extend(events);
        let overflow = store.len().saturating_sub(self.max_events);
        if overflow > 0 {
            store.drain(0..overflow);
        }
    }

    /// Insert older events at the front of the store without broadcasting.
    /// Deduplicates by event_id and drops the oldest events if the combined
    /// total exceeds max_events. Use for on-demand load-more from disk.
    pub fn insert_historical(&self, events: Vec<AuditEvent>) {
        if events.is_empty() {
            return;
        }
        let (keys, epoch) = self.redaction_snapshot();
        let mut events: Vec<StoredEvent> = events
            .iter()
            .map(|event| StoredEvent {
                event: crate::redaction::redact_audit_event(event, &keys),
                epoch,
            })
            .collect();
        let mut store = self.events.lock().unwrap_or_else(|e| {
            tracing::warn!("audit store lock poisoned, recovering at insert_historical");
            e.into_inner()
        });
        let existing: std::collections::HashSet<uuid::Uuid> =
            store.iter().map(|stored| stored.event.event_id).collect();
        events.retain(|stored| !existing.contains(&stored.event.event_id));
        if events.is_empty() {
            return;
        }
        // Prepend so chronological order is preserved inside the Vec:
        // oldest historical events first, existing newer events after.
        events.extend(store.drain(..));
        let overflow = events.len().saturating_sub(self.max_events);
        if overflow > 0 {
            events.drain(0..overflow);
        }
        *store = events;
    }
}

/// Replay persisted `audit-YYYY-MM-DD.jsonl` files into the in-memory store.
/// Files older than `retention_days` are skipped. Stops after `max_events`.
pub async fn hydrate_audit_store(
    store: &InMemoryAuditStore,
    log_dir: &std::path::Path,
    retention_days: u32,
    max_events: usize,
) -> Result<usize, AuditError> {
    if !tokio::fs::try_exists(log_dir).await.unwrap_or(false) {
        return Ok(0);
    }

    let today = Local::now().date_naive();
    let cutoff = today - chrono::Duration::days(retention_days as i64);

    let mut entries = Vec::new();
    let mut dir = tokio::fs::read_dir(log_dir)
        .await
        .map_err(|e| AuditError::Io(e.to_string()))?;
    while let Ok(Some(entry)) = dir.next_entry().await {
        entries.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
        ));
    }
    let mut entries = listed_audit_days(entries);

    // Sort by filename newest dates first and read each file newest line
    // first, so the capped batch keeps the MOST RECENT window of events.
    entries.sort_by(|a, b| b.0.cmp(&a.0));

    let mut loaded = 0usize;
    let mut batch = Vec::new();
    for (name, path) in entries {
        let Some(date_str) = name.get(6..16) else {
            continue;
        };
        let file_date = match NaiveDate::parse_from_str(date_str, "%Y-%m-%d") {
            Ok(d) => d,
            Err(_) => continue,
        };
        if file_date < cutoff {
            continue;
        }

        let (content, _) = match read_protected_audit_tail(&path).await {
            Ok(c) => c,
            Err(_) => continue,
        };
        let content = match std::str::from_utf8(content.as_slice()) {
            Ok(content) => content,
            Err(error) => {
                tracing::warn!(%error, "skipping non-UTF-8 audit file during hydration");
                continue;
            }
        };

        for line in content.lines().rev() {
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<AuditEvent>(line) {
                Ok(event) => {
                    batch.push(event);
                    loaded += 1;
                    if loaded >= max_events {
                        // Batch was collected newest-first; insert_many expects
                        // chronological order, so hand it over oldest-first.
                        batch.reverse();
                        store.insert_many(batch);
                        return Ok(loaded);
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "skipping malformed audit line during hydration");
                }
            }
        }
    }

    batch.reverse();
    store.insert_many(batch);
    Ok(loaded)
}

/// Load audit events from disk, optionally filtered to a single date.
/// Returns events in display order (newest first) and a boolean that is
/// `true` when the scan was exhausted or `false` when capped/incomplete.
pub async fn load_audit_events_from_disk(
    log_dir: &std::path::Path,
    retention_days: u32,
    date_filter: Option<NaiveDate>,
    skip_ids: &[uuid::Uuid],
    limit: usize,
) -> Result<(Vec<AuditEvent>, bool), AuditError> {
    load_audit_events_from_disk_with_redact_keys(
        log_dir,
        retention_days,
        date_filter,
        skip_ids,
        limit,
        &[],
    )
    .await
}

/// Load persisted events and apply the current configured redaction keys to
/// the returned projection. The legacy wrapper above intentionally remains
/// for non-dashboard callers that have no configuration snapshot.
pub async fn load_audit_events_from_disk_with_redact_keys(
    log_dir: &std::path::Path,
    retention_days: u32,
    date_filter: Option<NaiveDate>,
    skip_ids: &[uuid::Uuid],
    limit: usize,
    redact_keys: &[String],
) -> Result<(Vec<AuditEvent>, bool), AuditError> {
    let loaded = load_audit_history_inner(
        log_dir,
        retention_days,
        date_filter,
        skip_ids,
        limit,
        redact_keys,
        None,
    )
    .await?;
    Ok((loaded.events, loaded.exhausted && loaded.read_failures == 0))
}

/// A `since` page plus whether the scan could have missed rows that belong in
/// it. A truncated day window makes `complete` `false`: the unread prefix could
/// hold rows at or after `since` (out-of-order writes, or a clock moved back
/// inside one day), so the page never claims completeness from tail timestamps.
#[derive(Debug)]
pub struct AuditSincePage {
    /// The rows the scan returned, newest first.
    pub events: Vec<AuditEvent>,
    /// `true` only when the scan met **no** truncated day window. A full page does
    /// not make this true — `count == limit` is the paging signal, not
    /// completeness. It is not a timestamp-order proof across days: a scan whose
    /// page fills stops before older day files, so a row stamped newer than the
    /// page's rows but written to an older file (a clock moved back across days)
    /// is not seen, and that page can still say `true`. The sound proof is an
    /// index-backed page (`audit_index::read_audit_page`), a named follow-up.
    pub complete: bool,
    /// Why the page may be short, when `complete` is `false`.
    pub incomplete_reason: Option<&'static str>,
}

/// A bounded `since` page that answers honestly instead of refusing: rows before
/// a truncated window may exist and may be newer than `since`, so a page that met
/// one returns `complete: false` rather than an error, **whether or not it is
/// full**. `complete: true` means no truncated window was met by this scan (older
/// pages may still exist — that is paging; and see [`AuditSincePage::complete`]
/// for the clock-moved-back-across-days limit); `complete: false` means rows before a
/// truncated window may exist and may be newer than `since`, so the page is not
/// certified: ask with a narrower bound, or read the day through the Audit page.
/// An unreadable retained file is still an error, so a broken day never looks
/// like a short history.
pub async fn load_audit_events_since_page(
    log_dir: &std::path::Path,
    retention_days: u32,
    since: Option<chrono::DateTime<chrono::Utc>>,
    limit: usize,
    redact_keys: &[String],
) -> Result<AuditSincePage, AuditError> {
    let loaded = load_audit_history_inner(
        log_dir,
        retention_days,
        None,
        &[],
        limit,
        redact_keys,
        since,
    )
    .await?;
    if loaded.read_failures > 0 {
        return Err(AuditError::Io(
            "retained audit history read was incomplete".to_string(),
        ));
    }
    // One fact, independent of fullness: a window the scan met could hide a row
    // at or after `since`, so it is never certified. A truncated day the scan
    // never reached (the page filled first) does not count as met.
    let complete = !loaded.window_truncated;
    Ok(AuditSincePage {
        events: loaded.events,
        complete,
        incomplete_reason: (!complete).then_some("history_window_truncated"),
    })
}

/// Load a complete newest retained page while applying the timestamp lower
/// bound before the result limit. This lets paged API consumers fill a bounded
/// page even when append order and event timestamps differ after a clock
/// adjustment. An unreadable retained file, or a bounded tail that cannot fill
/// the requested page, is an error rather than a silently incomplete page; a
/// caller that can carry the uncertainty should use [`load_audit_events_since_page`].
pub async fn load_audit_events_since_with_redact_keys(
    log_dir: &std::path::Path,
    retention_days: u32,
    since: Option<chrono::DateTime<chrono::Utc>>,
    limit: usize,
    redact_keys: &[String],
) -> Result<Vec<AuditEvent>, AuditError> {
    let page =
        load_audit_events_since_page(log_dir, retention_days, since, limit, redact_keys).await?;
    // Today's rule, derived from the same scan facts: a truncated window is only
    // a refusal when it left the page short, so a full page answers as before.
    if !page.complete && page.events.len() < limit {
        return Err(AuditError::Io(
            "retained audit history read was incomplete".to_string(),
        ));
    }
    Ok(page.events)
}

/// A bounded event projection plus the state of the scan. Counts contain no
/// paths or record contents, so callers can safely explain incomplete history.
#[derive(Debug, Default)]
pub struct AuditHistoryLoad {
    /// Newest file/line first; preserves append order when timestamps tie.
    pub events: Vec<AuditEvent>,
    pub exhausted: bool,
    /// A bounded tail window was met, so rows before it were not read. This is
    /// carried on **both** return paths (a page that fills early still met the
    /// window it was reading), which `exhausted` alone cannot say.
    pub window_truncated: bool,
    pub read_failures: usize,
    pub malformed_records: usize,
}

pub async fn load_audit_history(
    log_dir: &std::path::Path,
    retention_days: u32,
    date_filter: Option<NaiveDate>,
    skip_ids: &[uuid::Uuid],
    limit: usize,
    redact_keys: &[String],
) -> Result<AuditHistoryLoad, AuditError> {
    load_audit_history_inner(
        log_dir,
        retention_days,
        date_filter,
        skip_ids,
        limit,
        redact_keys,
        None,
    )
    .await
}

async fn load_audit_history_inner(
    log_dir: &std::path::Path,
    retention_days: u32,
    date_filter: Option<NaiveDate>,
    skip_ids: &[uuid::Uuid],
    limit: usize,
    redact_keys: &[String],
    since: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<AuditHistoryLoad, AuditError> {
    let observed = load_observed_history_inner(
        log_dir,
        retention_days,
        date_filter,
        skip_ids,
        limit,
        redact_keys,
        since,
        None,
    )
    .await?;
    Ok(AuditHistoryLoad {
        events: observed.events.into_iter().map(|row| row.event).collect(),
        exhausted: observed.exhausted,
        window_truncated: observed.window_truncated,
        read_failures: observed.read_failures,
        malformed_records: observed.malformed_records,
    })
}

/// One returned history row: the currently redacted display event and, when
/// the caller asked for it, where the row was stored and its comparison facts.
#[derive(Debug, Clone)]
pub struct ObservedAuditEvent {
    pub event: AuditEvent,
    pub daily: Option<DailyRowObservation>,
}

/// [`AuditHistoryLoad`] with per-row source observations.
#[derive(Debug, Default)]
pub struct ObservedAuditHistoryLoad {
    /// Newest file/line first; preserves append order when timestamps tie.
    pub events: Vec<ObservedAuditEvent>,
    pub exhausted: bool,
    /// A bounded tail window was met, so rows before it were not read. Set on
    /// both return paths, including the early return of a full page.
    pub window_truncated: bool,
    pub read_failures: usize,
    pub malformed_records: usize,
}

/// Companion to [`load_audit_history`] that also returns, for each returned
/// row, a [`DailyRowObservation`] taken from the same protected tail read the
/// event came from. Digests are computed only for returned rows (after the
/// skip and date selection), within `budget`. The typed history APIs remain
/// adapters over the same scan and are unchanged.
pub async fn load_audit_history_observed(
    log_dir: &std::path::Path,
    retention_days: u32,
    date_filter: Option<NaiveDate>,
    skip_ids: &[uuid::Uuid],
    limit: usize,
    redact_keys: &[String],
    budget: &mut DailyObservationBudget,
) -> Result<ObservedAuditHistoryLoad, AuditError> {
    load_observed_history_inner(
        log_dir,
        retention_days,
        date_filter,
        skip_ids,
        limit,
        redact_keys,
        None,
        Some(budget),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn load_observed_history_inner(
    log_dir: &std::path::Path,
    retention_days: u32,
    date_filter: Option<NaiveDate>,
    skip_ids: &[uuid::Uuid],
    limit: usize,
    redact_keys: &[String],
    since: Option<chrono::DateTime<chrono::Utc>>,
    mut budget: Option<&mut DailyObservationBudget>,
) -> Result<ObservedAuditHistoryLoad, AuditError> {
    let mut loaded = ObservedAuditHistoryLoad::default();
    if limit == 0 {
        return Ok(loaded);
    }
    if !tokio::fs::try_exists(log_dir)
        .await
        .map_err(|e| AuditError::Io(e.to_string()))?
    {
        loaded.exhausted = true;
        return Ok(loaded);
    }

    let today = Local::now().date_naive();
    let cutoff = today - chrono::Duration::days(retention_days as i64);
    let skip: std::collections::HashSet<uuid::Uuid> = skip_ids.iter().copied().collect();
    let mut history_window_truncated = false;

    let mut entries = Vec::new();
    let mut dir = tokio::fs::read_dir(log_dir)
        .await
        .map_err(|e| AuditError::Io(e.to_string()))?;
    while let Some(entry) = dir
        .next_entry()
        .await
        .map_err(|e| AuditError::Io(e.to_string()))?
    {
        entries.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
        ));
    }
    let mut entries = listed_audit_days(entries);

    // Newest files first so we can stop early once we have `limit` rows.
    entries.sort_by(|a, b| b.0.cmp(&a.0));

    for (name, path) in entries {
        let Some(date_str) = name.get(6..16) else {
            continue;
        };
        let file_date = match NaiveDate::parse_from_str(date_str, "%Y-%m-%d") {
            Ok(d) => d,
            Err(_) => continue,
        };
        if file_date < cutoff {
            continue;
        }
        if let Some(filter) = date_filter
            && file_date != filter
        {
            continue;
        }

        let tail = match read_protected_audit_tail_located(&path).await {
            Ok(tail) => tail,
            Err(_) => {
                loaded.read_failures += 1;
                continue;
            }
        };
        let observed_at = chrono::Utc::now();
        history_window_truncated |= tail.truncated;
        let content = match std::str::from_utf8(tail.bytes.as_slice()) {
            Ok(content) => content,
            Err(error) => {
                loaded.read_failures += 1;
                tracing::warn!(%error, "skipping non-UTF-8 audit history file");
                continue;
            }
        };

        // Each file is chronological; read newest lines first.
        for (start, text_end, row_end) in line_spans(content).into_iter().rev() {
            let line = &content[start..text_end];
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<AuditEvent>(line) {
                Ok(event) => {
                    if skip.contains(&event.event_id) {
                        continue;
                    }
                    // A lower bound is an instant, not text: the stored stamp
                    // keeps its own offset and fraction length. With a bound, a
                    // missing or unparseable stamp cannot satisfy it.
                    if since.is_some_and(|since| {
                        !chrono::DateTime::parse_from_rfc3339(&event.timestamp)
                            .is_ok_and(|timestamp| timestamp.with_timezone(&chrono::Utc) >= since)
                    }) {
                        continue;
                    }
                    // Digest only rows this scan returns, from the same bytes.
                    let daily = budget.as_deref_mut().map(|budget| {
                        observe_tail_row(&name, &tail, start, row_end, budget, observed_at)
                    });
                    loaded.events.push(ObservedAuditEvent {
                        event: crate::redaction::redact_audit_event(&event, redact_keys),
                        daily,
                    });
                    if loaded.events.len() >= limit {
                        loaded.window_truncated = history_window_truncated;
                        return Ok(loaded);
                    }
                }
                Err(_) => {
                    loaded.malformed_records += 1;
                    tracing::warn!("Skipping malformed audit history record");
                }
            }
        }
    }

    // An oversized daily file still contributes its recent rows, but records
    // before the bounded tail window are unavailable to this scan.
    loaded.exhausted = !history_window_truncated;
    loaded.window_truncated = history_window_truncated;
    Ok(loaded)
}

/// Bounded total uncompressed bytes scanned across retained daily files when
/// filtering by tool name without a ready derived SQLite index.
const MAX_FILTERED_HISTORY_SCAN_BYTES: usize = 64 * 1024 * 1024;

/// Result of a bounded daily-file history scan filtered by exact `tool_name`
/// (and optional exact `session_id`).
#[derive(Debug, Default)]
pub struct FilteredAuditHistoryLoad {
    pub events: Vec<AuditEvent>,
    pub files_scanned: usize,
    pub exhausted: bool,
    pub window_truncated: bool,
    pub scan_budget_exceeded: bool,
    pub read_failures: usize,
    pub malformed_records: usize,
}

#[derive(serde::Deserialize)]
struct AuditToolProbe<'a> {
    #[serde(borrow)]
    #[allow(dead_code)]
    timestamp: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    #[allow(dead_code)]
    session_id: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    tool_name: std::borrow::Cow<'a, str>,
    #[serde(rename = "tool_args_redacted")]
    #[allow(dead_code)]
    tool_args_redacted: serde::de::IgnoredAny,
    #[serde(borrow)]
    #[allow(dead_code)]
    heuristic_result: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    #[allow(dead_code)]
    final_action: std::borrow::Cow<'a, str>,
}

/// Load retained audit events matching `tool_name` (and optional exact
/// `session_id`) from daily audit files within `retention_days`.
///
/// The scan is strictly bounded per file (`MAX_AUDIT_TAIL_BYTES`) and across
/// all retained files (`MAX_FILTERED_HISTORY_SCAN_BYTES`), deduplicates by
/// non-nil `event_id` against `skip_ids` and prior disk matches, applies
/// `redact_keys` before matching `session_id`, and returns newest-first rows.
pub async fn load_tool_audit_history(
    log_dir: &std::path::Path,
    retention_days: u32,
    tool_name: &str,
    session_id: Option<&str>,
    skip_ids: &[uuid::Uuid],
    limit: usize,
    redact_keys: &[String],
) -> Result<FilteredAuditHistoryLoad, AuditError> {
    let mut loaded = FilteredAuditHistoryLoad::default();
    if limit == 0 {
        loaded.exhausted = true;
        return Ok(loaded);
    }
    if !tokio::fs::try_exists(log_dir)
        .await
        .map_err(|e| AuditError::Io(e.to_string()))?
    {
        loaded.exhausted = true;
        return Ok(loaded);
    }

    let today = Local::now().date_naive();
    let cutoff = today - chrono::Duration::days(i64::from(retention_days));
    let mut seen_ids: std::collections::HashSet<uuid::Uuid> =
        skip_ids.iter().copied().filter(|id| !id.is_nil()).collect();
    let mut history_window_truncated = false;
    let mut bytes_scanned: usize = 0;

    let mut entries = Vec::new();
    let mut dir = tokio::fs::read_dir(log_dir)
        .await
        .map_err(|e| AuditError::Io(e.to_string()))?;
    while let Some(entry) = dir
        .next_entry()
        .await
        .map_err(|e| AuditError::Io(e.to_string()))?
    {
        entries.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
        ));
    }
    let mut entries = listed_audit_days(entries);
    entries.sort_by(|a, b| b.0.cmp(&a.0));

    for (name, path) in entries {
        let Some(date_str) = name.get(6..16) else {
            continue;
        };
        let file_date = match NaiveDate::parse_from_str(date_str, "%Y-%m-%d") {
            Ok(d) => d,
            Err(_) => continue,
        };
        if file_date < cutoff {
            continue;
        }
        if bytes_scanned >= MAX_FILTERED_HISTORY_SCAN_BYTES {
            loaded.scan_budget_exceeded = true;
            loaded.window_truncated = history_window_truncated;
            return Ok(loaded);
        }

        loaded.files_scanned += 1;
        let tail = match read_protected_audit_tail_located(&path).await {
            Ok(tail) => tail,
            Err(_) => {
                loaded.read_failures += 1;
                continue;
            }
        };
        bytes_scanned = bytes_scanned.saturating_add(tail.bytes.len());
        history_window_truncated |= tail.truncated;
        let content = match std::str::from_utf8(tail.bytes.as_slice()) {
            Ok(content) => content,
            Err(error) => {
                loaded.read_failures += 1;
                tracing::warn!(%error, "skipping non-UTF-8 audit history file");
                continue;
            }
        };

        for (start, text_end, _) in line_spans(content).into_iter().rev() {
            let line = &content[start..text_end];
            if line.trim().is_empty() {
                continue;
            }
            let probe = match serde_json::from_str::<AuditToolProbe<'_>>(line) {
                Ok(probe) => probe,
                Err(_) => {
                    loaded.malformed_records += 1;
                    tracing::warn!("Skipping malformed audit history record");
                    continue;
                }
            };
            if probe.tool_name != tool_name {
                continue;
            }
            match serde_json::from_str::<AuditEvent>(line) {
                Ok(event) => {
                    let event = crate::redaction::redact_audit_event(&event, redact_keys);
                    if event.tool_name != tool_name
                        || session_id.is_some_and(|expected| event.session_id != expected)
                    {
                        continue;
                    }
                    if !event.event_id.is_nil() && !seen_ids.insert(event.event_id) {
                        continue;
                    }
                    if loaded.events.len() >= limit {
                        loaded.exhausted = false;
                        loaded.window_truncated = history_window_truncated;
                        return Ok(loaded);
                    }
                    loaded.events.push(event);
                }
                Err(_) => {
                    loaded.malformed_records += 1;
                    tracing::warn!("Skipping malformed audit history record");
                }
            }
        }
    }

    loaded.exhausted = !history_window_truncated && !loaded.scan_budget_exceeded;
    loaded.window_truncated = history_window_truncated;
    Ok(loaded)
}

/// The audit files a history scan reads, by the name it shows and the path
/// it reads: every `audit-*.jsonl` file as before, plus each compressed day
/// (`audit-YYYY-MM-DD.jsonl.gz`) whose plain file is absent, under its
/// logical name. When both exist the plain file is the record.
fn listed_audit_days(entries: Vec<(String, PathBuf)>) -> Vec<(String, PathBuf)> {
    let plain: std::collections::HashSet<String> = entries
        .iter()
        .map(|(name, _)| name)
        .filter(|name| name.starts_with("audit-") && name.ends_with(".jsonl"))
        .cloned()
        .collect();
    let mut listed = Vec::new();
    for (name, path) in entries {
        if plain.contains(&name) {
            listed.push((name, path));
        } else if let Some(logical) = crate::audit_day_file::compressed_logical_name(&name)
            && !plain.contains(logical)
        {
            listed.push((logical.to_owned(), path));
        }
    }
    listed
}

impl AuditLogger {
    fn start_index(config: &AuditConfig) -> Option<Arc<crate::audit_index::AuditIndexWorker>> {
        match crate::audit_index::AuditIndexWorker::start(
            Path::new(&config.log_dir),
            config.retention_days,
            config.enabled && config.persist_enabled,
        ) {
            Ok(index) => index,
            Err(_) => {
                tracing::warn!(
                    "derived audit index startup unavailable; audit persistence unchanged"
                );
                None
            }
        }
    }

    /// Synthetic crash seam. Absent from production builds and carries no event.
    #[cfg(feature = "test-helpers")]
    pub fn set_post_write_hook(&self, hook: AuditPostWriteHook) {
        *self
            .post_write_hook
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(hook);
    }

    pub fn new(config: AuditConfig, redact_keys: Vec<String>) -> Self {
        Self {
            index: Mutex::new(Self::start_index(&config)),
            #[cfg(feature = "test-helpers")]
            post_write_hook: Mutex::new(None),
            config,
            redact_keys,
            last_cleanup_day: AtomicI64::new(0),
            cleanup_lock: tokio::sync::Mutex::new(()),
            durability_actor: OnceLock::new(),
            chain_writer: None,
            history_chain_writer: None,
            chain_init_error: None,
            drain_dispatcher: LogDrainDispatcher::empty(),
            drain_queue: Arc::new(AuditDrainQueue::new()),
        }
    }

    pub fn attach_error_store(&self, store: &Arc<Mutex<crate::observability::ErrorStore>>) {
        self.drain_queue.attach_error_store(store);
    }

    pub async fn flush_drains(&self) {
        self.drain_queue.flush().await;
    }

    pub fn dropped_drain_events(&self) -> u64 {
        self.drain_queue.dropped.load(Ordering::Acquire)
    }

    pub fn new_with_chain(
        config: AuditConfig,
        chain_config: AuditChainConfig,
        redact_keys: Vec<String>,
    ) -> Self {
        match Self::try_new_with_chain(config.clone(), chain_config, redact_keys.clone()) {
            Ok(logger) => logger,
            Err(error) => Self::with_chain_init_error(config, redact_keys, error),
        }
    }

    /// Fallible constructor for the full-event chain. Callers that need
    /// startup errors immediately should use this instead of the historical
    /// compatibility constructor [`Self::new_with_chain`].
    pub fn try_new_with_chain(
        config: AuditConfig,
        chain_config: AuditChainConfig,
        redact_keys: Vec<String>,
    ) -> Result<Self, AuditError> {
        let chain_writer = Self::build_chain_writer(
            &config,
            &chain_config,
            AuditChainRecordMode::FullEvent,
            None,
        )?;
        Ok(Self {
            index: Mutex::new(Self::start_index(&config)),
            #[cfg(feature = "test-helpers")]
            post_write_hook: Mutex::new(None),
            config,
            redact_keys,
            last_cleanup_day: AtomicI64::new(0),
            cleanup_lock: tokio::sync::Mutex::new(()),
            durability_actor: OnceLock::new(),
            chain_writer,
            history_chain_writer: None,
            chain_init_error: None,
            drain_dispatcher: LogDrainDispatcher::empty(),
            drain_queue: Arc::new(AuditDrainQueue::new()),
        })
    }

    /// Fallible constructor for the always-available baseline evidence chain.
    /// It writes `audit_chain_evidence.jsonl`, keeps only signed event digests,
    /// and never enables the paid daily JSONL history by itself.
    pub fn try_new_with_baseline_chain(
        config: AuditConfig,
        chain_config: AuditChainConfig,
        redact_keys: Vec<String>,
    ) -> Result<Self, AuditError> {
        Self::try_new_with_baseline_chain_and_drains(config, chain_config, redact_keys, Vec::new())
    }

    /// Compatibility constructor for callers that need the baseline chain
    /// and configured file drains but cannot yet return startup errors.
    pub fn new_with_baseline_chain_and_drains(
        config: AuditConfig,
        chain_config: AuditChainConfig,
        redact_keys: Vec<String>,
        drains: Vec<LogDrainConfig>,
    ) -> Self {
        match Self::try_new_with_baseline_chain_and_drains(
            config.clone(),
            chain_config,
            redact_keys.clone(),
            drains.clone(),
        ) {
            Ok(logger) => logger,
            Err(error) => {
                let drain_dispatcher =
                    LogDrainDispatcher::new(drains).with_relative_drain_base(&config.log_dir);
                Self {
                    index: Mutex::new(Self::start_index(&config)),
                    #[cfg(feature = "test-helpers")]
                    post_write_hook: Mutex::new(None),
                    config,
                    redact_keys,
                    last_cleanup_day: AtomicI64::new(0),
                    cleanup_lock: tokio::sync::Mutex::new(()),
                    durability_actor: OnceLock::new(),
                    chain_writer: None,
                    history_chain_writer: None,
                    chain_init_error: Some(error),
                    drain_dispatcher,
                    drain_queue: Arc::new(AuditDrainQueue::new()),
                }
            }
        }
    }

    /// Fallible baseline constructor that preserves the existing drain
    /// behavior used by the proxy pipeline.
    pub fn try_new_with_baseline_chain_and_drains(
        config: AuditConfig,
        chain_config: AuditChainConfig,
        redact_keys: Vec<String>,
        drains: Vec<LogDrainConfig>,
    ) -> Result<Self, AuditError> {
        Self::try_new_with_baseline_chain_and_drains_with_index_factory(
            config,
            chain_config,
            redact_keys,
            drains,
            Self::start_index,
        )
    }

    /// Runtime-managed construction: never starts an index from a request's
    /// potentially stale policy snapshot. The owner supplies current authority.
    pub fn try_new_with_baseline_chain_and_drains_with_index(
        config: AuditConfig,
        chain_config: AuditChainConfig,
        redact_keys: Vec<String>,
        drains: Vec<LogDrainConfig>,
        index: Option<Arc<crate::audit_index::AuditIndexWorker>>,
    ) -> Result<Self, AuditError> {
        Self::try_new_with_baseline_chain_and_drains_with_index_factory(
            config,
            chain_config,
            redact_keys,
            drains,
            |_| index,
        )
    }

    pub fn replace_index_worker(&self, index: Option<Arc<crate::audit_index::AuditIndexWorker>>) {
        *self.index.lock().unwrap_or_else(|error| error.into_inner()) = index;
    }

    fn try_new_with_baseline_chain_and_drains_with_index_factory(
        config: AuditConfig,
        chain_config: AuditChainConfig,
        redact_keys: Vec<String>,
        drains: Vec<LogDrainConfig>,
        index: impl FnOnce(&AuditConfig) -> Option<Arc<crate::audit_index::AuditIndexWorker>>,
    ) -> Result<Self, AuditError> {
        let chain_writer = Self::build_baseline_chain_writer(&config, &chain_config)?;
        let history_chain_writer =
            if config.enabled && config.persist_enabled && chain_config.enabled {
                Some(Arc::new(
                    AuditChainWriter::new(
                        &PathBuf::from(&config.log_dir).join("audit_chain.jsonl"),
                        chain_config.checkpoint_every,
                        crate::audit_keys::baseline_signing_key(
                            Path::new(&config.log_dir),
                            &chain_config.signing_key_path,
                        )
                        .map_err(|error| AuditError::ChainInit(error.to_string()))?,
                    )
                    .map_err(|error| Self::chain_writer_error(AuditChainName::History, error))?,
                ))
            } else {
                None
            };
        let drain_dispatcher =
            LogDrainDispatcher::new(drains).with_relative_drain_base(&config.log_dir);
        Ok(Self {
            index: Mutex::new(index(&config)),
            #[cfg(feature = "test-helpers")]
            post_write_hook: Mutex::new(None),
            config,
            redact_keys,
            last_cleanup_day: AtomicI64::new(0),
            cleanup_lock: tokio::sync::Mutex::new(()),
            durability_actor: OnceLock::new(),
            chain_writer,
            history_chain_writer,
            chain_init_error: None,
            drain_dispatcher,
            drain_queue: Arc::new(AuditDrainQueue::new()),
        })
    }

    pub fn new_with_chain_and_drains(
        config: AuditConfig,
        chain_config: AuditChainConfig,
        redact_keys: Vec<String>,
        drains: Vec<LogDrainConfig>,
    ) -> Self {
        match Self::try_new_with_chain_and_drains(
            config.clone(),
            chain_config,
            redact_keys.clone(),
            drains.clone(),
        ) {
            Ok(logger) => logger,
            Err(error) => {
                let drain_dispatcher =
                    LogDrainDispatcher::new(drains).with_relative_drain_base(&config.log_dir);
                Self {
                    index: Mutex::new(Self::start_index(&config)),
                    #[cfg(feature = "test-helpers")]
                    post_write_hook: Mutex::new(None),
                    config,
                    redact_keys,
                    last_cleanup_day: AtomicI64::new(0),
                    cleanup_lock: tokio::sync::Mutex::new(()),
                    durability_actor: OnceLock::new(),
                    chain_writer: None,
                    history_chain_writer: None,
                    chain_init_error: Some(error),
                    drain_dispatcher,
                    drain_queue: Arc::new(AuditDrainQueue::new()),
                }
            }
        }
    }

    pub fn try_new_with_chain_and_drains(
        config: AuditConfig,
        chain_config: AuditChainConfig,
        redact_keys: Vec<String>,
        drains: Vec<LogDrainConfig>,
    ) -> Result<Self, AuditError> {
        let chain_writer = Self::build_chain_writer(
            &config,
            &chain_config,
            AuditChainRecordMode::FullEvent,
            None,
        )?;
        let drain_dispatcher =
            LogDrainDispatcher::new(drains).with_relative_drain_base(&config.log_dir);
        Ok(Self {
            index: Mutex::new(Self::start_index(&config)),
            #[cfg(feature = "test-helpers")]
            post_write_hook: Mutex::new(None),
            config,
            redact_keys,
            last_cleanup_day: AtomicI64::new(0),
            cleanup_lock: tokio::sync::Mutex::new(()),
            durability_actor: OnceLock::new(),
            chain_writer,
            history_chain_writer: None,
            chain_init_error: None,
            drain_dispatcher,
            drain_queue: Arc::new(AuditDrainQueue::new()),
        })
    }

    fn with_chain_init_error(
        config: AuditConfig,
        redact_keys: Vec<String>,
        error: AuditError,
    ) -> Self {
        Self {
            index: Mutex::new(Self::start_index(&config)),
            #[cfg(feature = "test-helpers")]
            post_write_hook: Mutex::new(None),
            config,
            redact_keys,
            last_cleanup_day: AtomicI64::new(0),
            cleanup_lock: tokio::sync::Mutex::new(()),
            durability_actor: OnceLock::new(),
            chain_writer: None,
            history_chain_writer: None,
            chain_init_error: Some(error),
            drain_dispatcher: LogDrainDispatcher::empty(),
            drain_queue: Arc::new(AuditDrainQueue::new()),
        }
    }

    pub fn config(&self) -> &AuditConfig {
        &self.config
    }

    /// Read the public verification identity without creating or changing keys.
    pub fn baseline_verification_key(
        config: &AuditConfig,
        chain: &AuditChainConfig,
    ) -> Result<[u8; 32], AuditError> {
        crate::audit_keys::baseline_verification_key(
            Path::new(&config.log_dir),
            &chain.signing_key_path,
        )
        .map_err(|error| AuditError::ChainInit(error.to_string()))
    }

    pub async fn log(&self, event: &AuditEvent) -> Result<(), AuditError> {
        self.log_with_drain_errors(event).await.map(|_| ())
    }

    /// Persistence failures and external delivery failures have distinct outcomes.
    /// A failed drain must not make a successfully recorded audit appear unwritten.
    pub async fn log_with_drain_errors(
        &self,
        event: &AuditEvent,
    ) -> Result<Vec<LogDrainError>, AuditError> {
        let cap = audit_argument_cap(&crate::config::JudgeConfig::default());
        self.log_with_dispatcher(event, &self.drain_dispatcher, cap, "audit")
            .await
    }

    /// Use the delivery generation captured with the operation's config. The
    /// persistence logger can outlive credential rotations; it never owns or
    /// replaces this admitted snapshot. Selection and persistence gates remain
    /// those of this logger, and both destinations receive the same redacted event.
    /// Long argument strings are cut for the default judge budget; the proxy
    /// uses [`Self::log_with_prepared_logging_for_judge`] with its live one.
    pub async fn log_with_prepared_logging(
        &self,
        event: &AuditEvent,
        logging: &crate::logging_runtime::PreparedLogging,
        permitted_drains: &[LogDrainConfig],
    ) -> Result<Vec<LogDrainError>, AuditError> {
        self.log_with_prepared_logging_for_judge(
            event,
            logging,
            permitted_drains,
            &crate::config::JudgeConfig::default(),
        )
        .await
    }

    /// [`Self::log_with_prepared_logging`], cutting long argument strings at
    /// [`audit_argument_cap`] for the operation's own judge settings, so the
    /// row keeps every byte the judge could have been shown (#21654).
    pub async fn log_with_prepared_logging_for_judge(
        &self,
        event: &AuditEvent,
        logging: &crate::logging_runtime::PreparedLogging,
        permitted_drains: &[LogDrainConfig],
        judge: &crate::config::JudgeConfig,
    ) -> Result<Vec<LogDrainError>, AuditError> {
        self.log_with_prepared_logging_for_judge_and_source(
            event,
            logging,
            permitted_drains,
            judge,
            "audit",
        )
        .await
    }

    pub async fn log_with_prepared_logging_for_judge_and_source(
        &self,
        event: &AuditEvent,
        logging: &crate::logging_runtime::PreparedLogging,
        permitted_drains: &[LogDrainConfig],
        judge: &crate::config::JudgeConfig,
        source: &'static str,
    ) -> Result<Vec<LogDrainError>, AuditError> {
        self.log_with_prepared_logging_for_judge_and_source_to_store(
            event,
            logging,
            permitted_drains,
            judge,
            source,
            None,
        )
        .await
    }

    pub async fn log_with_prepared_logging_for_judge_and_source_to_store(
        &self,
        event: &AuditEvent,
        logging: &crate::logging_runtime::PreparedLogging,
        permitted_drains: &[LogDrainConfig],
        judge: &crate::config::JudgeConfig,
        source: &'static str,
        error_sink: Option<Arc<Mutex<crate::observability::ErrorStore>>>,
    ) -> Result<Vec<LogDrainError>, AuditError> {
        let dispatcher = logging.drains.restricted_to(permitted_drains);
        self.log_with_dispatcher_to_store(
            event,
            &dispatcher,
            audit_argument_cap(judge),
            source,
            error_sink,
        )
        .await
    }

    async fn log_with_dispatcher(
        &self,
        event: &AuditEvent,
        dispatcher: &LogDrainDispatcher,
        argument_cap: usize,
        source: &'static str,
    ) -> Result<Vec<LogDrainError>, AuditError> {
        self.log_with_dispatcher_to_store(event, dispatcher, argument_cap, source, None)
            .await
    }

    async fn log_with_dispatcher_to_store(
        &self,
        event: &AuditEvent,
        dispatcher: &LogDrainDispatcher,
        argument_cap: usize,
        source: &'static str,
        error_sink: Option<Arc<Mutex<crate::observability::ErrorStore>>>,
    ) -> Result<Vec<LogDrainError>, AuditError> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }
        if let Some(error) = &self.chain_init_error {
            return Err(error.clone());
        }
        if !self.should_log(event) {
            return Ok(Vec::new());
        }

        let mut event = crate::redaction::redact_audit_event(event, &self.redact_keys);
        // Before the chain entry, so the chain, the day file, the index and
        // the drains all carry the same row (#21654: whole-file writes made
        // rows of 1–3 MB that the restart replay could not restore). A row
        // already on disk is never rewritten. A call the judge was shown whole
        // is kept whole: the audit holds every byte the judge read (Reviewer
        // #21921 B1). The logger always writes `tool_args_cut` itself, so a
        // caller's value never reaches the row (review #21921 B2, review #21922).
        event.tool_args_cut = if judge_saw_whole_arguments(&event) {
            Vec::new()
        } else {
            cut_long_argument_strings(&mut event.tool_args_redacted, argument_cap)
        };

        let is_allow = event.final_action.eq_ignore_ascii_case("allow");
        let is_kill_or_approval = event.approval_state.is_some()
            || event.decision_source.to_ascii_lowercase().contains("kill")
            || event
                .decision_source
                .to_ascii_lowercase()
                .contains("approval")
            || event.final_action.to_ascii_lowercase().contains("approval");
        let immediate_flush = self.config.fail_closed || !is_allow || is_kill_or_approval;

        let actor = self
            .durability_actor
            .get_or_init(|| audit_durability_actor_for_dir(Path::new(&self.config.log_dir)));
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        actor
            .enqueue(AuditWriteJob {
                event: event.clone(),
                log_dir: PathBuf::from(&self.config.log_dir),
                persist_enabled: self.config.persist_enabled,
                immediate_flush,
                chain_writer: self.chain_writer.clone(),
                history_chain_writer: self.history_chain_writer.clone(),
                reply: reply_tx,
            })
            .await?;

        let daily_written = reply_rx
            .await
            .map_err(|_| AuditError::Io("audit durability worker did not reply".into()))??;

        if let Some((written_path, byte_offset, byte_len)) = daily_written {
            #[cfg(feature = "test-helpers")]
            {
                let hook = self
                    .post_write_hook
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .clone();
                if let Some(hook) = hook {
                    hook(&written_path, byte_offset, byte_len);
                }
            }
            let index = self
                .index
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone();
            if let Some(index) = index {
                index.notify_append(written_path, byte_offset, byte_len);
            }
        }

        if self.config.persist_enabled {
            self.maybe_cleanup().await;
        }
        Self::enqueue_to_drains(
            &self.drain_queue,
            &event,
            dispatcher,
            source,
            error_sink.map(DrainErrorSink::Strong),
        );

        Ok(Vec::new())
    }

    fn enqueue_to_drains(
        queue: &AuditDrainQueue,
        event: &AuditEvent,
        dispatcher: &LogDrainDispatcher,
        source: &'static str,
        error_store: Option<DrainErrorSink>,
    ) {
        if !dispatcher.has_enabled_drains() {
            return;
        }
        let Ok(value) = serde_json::to_value(event) else {
            let errors = vec![LogDrainError::Serialize(String::new())];
            if let Some(sink) = error_store.and_then(|s| s.upgrade()) {
                report_drain_failures(&sink, &errors, source);
            }
            if let Some(event) = drain_failure_event(&errors) {
                let _ = writeln!(std::io::stderr(), "{event}");
            }
            return;
        };
        queue.enqueue(value, dispatcher.clone(), error_store, source, false);
    }

    /// Whether the configured audit gates select this event for persistence.
    /// This is exposed for the runtime health wrapper so a filtered `Ok(())`
    /// is not mistaken for a successful write.
    pub fn should_log(&self, event: &AuditEvent) -> bool {
        let is_allow = event.final_action.to_lowercase().starts_with("allow");
        if !is_allow || is_security_relevant(event) {
            self.config.log_denied
        } else {
            self.config.log_allowed
        }
    }

    fn build_chain_writer(
        config: &AuditConfig,
        chain_config: &AuditChainConfig,
        mode: AuditChainRecordMode,
        file_name: Option<&str>,
    ) -> Result<Option<Arc<AuditChainWriter>>, AuditError> {
        if !chain_config.enabled {
            return Ok(None);
        }

        crate::sensitive_file::create_private_directory_tree(Path::new(&config.log_dir))
            .map_err(|error| AuditError::ChainInit(error.to_string()))?;
        let signing_key = if chain_config.signing_key_path.trim().is_empty() {
            crate::audit_keys::baseline_signing_key(
                Path::new(&config.log_dir),
                &chain_config.signing_key_path,
            )
            .map_err(|error| AuditError::ChainInit(error.to_string()))?
        } else {
            Self::load_signing_key(&chain_config.signing_key_path)?
        };
        let chain_path =
            PathBuf::from(&config.log_dir).join(file_name.unwrap_or("audit_chain.jsonl"));
        let writer = AuditChainWriter::new_with_mode(
            &chain_path,
            chain_config.checkpoint_every,
            signing_key,
            mode,
            (mode == AuditChainRecordMode::DigestOnly)
                .then_some(crate::audit_chain::DEFAULT_BASELINE_MAX_ENTRIES),
        )
        .map_err(|error| Self::chain_writer_error(AuditChainName::History, error))?;

        Ok(Some(Arc::new(writer)))
    }

    fn build_baseline_chain_writer(
        config: &AuditConfig,
        chain_config: &AuditChainConfig,
    ) -> Result<Option<Arc<AuditChainWriter>>, AuditError> {
        if !config.enabled {
            return Ok(None);
        }

        crate::sensitive_file::create_private_directory_tree(Path::new(&config.log_dir))
            .map_err(|error| AuditError::ChainInit(error.to_string()))?;
        // The baseline chain is always-on with the audit logger. Its key is a
        // required integrity dependency even when paid JSONL persistence is
        // disabled, so do not gate this path on chain_config.enabled.
        let signing_key = crate::audit_keys::baseline_signing_key(
            Path::new(&config.log_dir),
            &chain_config.signing_key_path,
        )
        .map_err(|error| AuditError::ChainInit(error.to_string()))?;
        let chain_path = PathBuf::from(&config.log_dir).join("audit_chain_evidence.jsonl");
        let writer = AuditChainWriter::new_with_mode(
            &chain_path,
            chain_config.checkpoint_every,
            signing_key,
            AuditChainRecordMode::DigestOnly,
            Some(crate::audit_chain::DEFAULT_BASELINE_MAX_ENTRIES),
        )
        .map_err(|error| Self::chain_writer_error(AuditChainName::Evidence, error))?;

        Ok(Some(Arc::new(writer)))
    }

    /// Turn a chain writer error into the operator-facing audit error. A
    /// signing key that does not match the chain becomes the refusal that
    /// names the chain, without the key material and without a path. A chain
    /// whose key change cannot be proved gets the hedged refusal.
    fn chain_writer_error(chain: AuditChainName, error: std::io::Error) -> AuditError {
        if crate::audit_chain::is_chain_key_mismatch_unproven(&error) {
            return AuditError::ChainInit(
                crate::audit_chain::chain_key_mismatch_unproven_message(chain).to_string(),
            );
        }
        if crate::audit_chain::is_chain_key_mismatch(&error) {
            return AuditError::ChainInit(
                crate::audit_chain::chain_key_mismatch_message(chain).to_string(),
            );
        }
        AuditError::ChainInit(error.to_string())
    }

    fn load_signing_key(path: &str) -> Result<SigningKey, AuditError> {
        if path.trim().is_empty() {
            return Err(AuditError::ChainInit(
                "audit_chain.signing_key_path must be set when audit_chain is enabled".into(),
            ));
        }

        let raw_key = crate::sensitive_file::read_sensitive_file_sync(Path::new(path), 32)
            .map_err(|error| AuditError::ChainInit(error.to_string()))?;
        let mut key_bytes: [u8; 32] = raw_key.as_slice().try_into().map_err(|_| {
            AuditError::ChainInit("audit chain signing key must be 32 bytes".into())
        })?;

        let signing_key = SigningKey::from_bytes(&key_bytes);
        key_bytes.zeroize();
        Ok(signing_key)
    }

    pub fn redact_value(value: serde_json::Value, redact_keys: &[String]) -> serde_json::Value {
        crate::redaction::redact_json(&value, redact_keys)
    }

    async fn maybe_cleanup(&self) {
        let today = Local::now().date_naive();
        let today_days = date_to_compact(today);

        if self.last_cleanup_day.load(Ordering::Relaxed) >= today_days {
            return;
        }

        let _guard = self.cleanup_lock.lock().await;

        if self.last_cleanup_day.load(Ordering::Relaxed) >= today_days {
            return;
        }

        match self.run_cleanup(today).await {
            Ok(()) => self.last_cleanup_day.store(today_days, Ordering::Relaxed),
            Err(error) => {
                let _ = writeln!(std::io::stderr(), "Audit cleanup error: {error}");
            }
        }
        // Compression never makes the cleanup fail or wait: a skipped day is
        // logged and retried by the next pass.
        self.spawn_compression(today);
    }

    /// Compression runs only where paid history persistence writes daily
    /// files; Free has none.
    fn compression_enabled(&self) -> bool {
        self.config.enabled && self.config.persist_enabled
    }

    /// Start the day's compression pass off the producer's path, at most one
    /// per audit directory at a time.
    fn spawn_compression(&self, today: NaiveDate) {
        if !self.compression_enabled() {
            return;
        }
        let dir = PathBuf::from(&self.config.log_dir);
        let Some(flight) = crate::audit_day_file::CompressionFlight::begin(&dir) else {
            return;
        };
        let days = self.config.compress_after_days;
        let _detached = tokio::task::spawn_blocking(move || {
            let _flight = flight;
            crate::audit_day_file::compress_days(&dir, today, days)
        });
    }

    /// Run the compression pass for `today` and wait for it.
    async fn compress_now(&self, today: NaiveDate) {
        if !self.compression_enabled() {
            return;
        }
        let dir = PathBuf::from(&self.config.log_dir);
        let days = self.config.compress_after_days;
        let _ = tokio::task::spawn_blocking(move || {
            crate::audit_day_file::compress_days(&dir, today, days)
        })
        .await;
    }

    async fn run_cleanup(&self, today: NaiveDate) -> Result<(), AuditError> {
        let cutoff = today - chrono::Duration::days(self.config.retention_days as i64);
        let today_str = today.format("%Y-%m-%d").to_string();

        let mut entries = tokio::fs::read_dir(&self.config.log_dir)
            .await
            .map_err(|e| AuditError::Io(e.to_string()))?;

        let mut first_error = None;
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|e| AuditError::Io(e.to_string()))?
        {
            let file_name = entry.file_name();
            let file_name = file_name.to_string_lossy();

            if !is_retained_audit_file(&file_name) {
                continue;
            }

            if file_name.contains(&today_str) {
                continue;
            }

            if let Some(date_str) = file_name.get(6..16)
                && let Ok(file_date) = NaiveDate::parse_from_str(date_str, "%Y-%m-%d")
                && file_date < cutoff
            {
                let path = entry.path();
                if let Err(error) = Self::remove_retained_file(&path).await
                    && first_error.is_none()
                {
                    first_error = Some(error);
                }
            }
        }

        first_error.map_or(Ok(()), Err)
    }

    /// Remove a retained audit file through the protected backend. Cleanup is
    /// allowed to be idempotent when a file disappeared concurrently, but a
    /// failed validation or native delete must remain visible to the caller.
    /// A post-delete durability failure is also reported, with the error state
    /// recording that the name is already absent.
    async fn remove_retained_file(path: &Path) -> Result<(), AuditError> {
        let result = crate::sensitive_file::remove_protected_file_async(path)
            .await
            .map(|_| ())
            .map_err(|error| {
                let state = match error.state() {
                    crate::sensitive_file::ProtectedRemoveState::NotRemoved => "was not removed",
                    crate::sensitive_file::ProtectedRemoveState::Removed => {
                        "was removed, but its durability could not be confirmed"
                    }
                    crate::sensitive_file::ProtectedRemoveState::Unknown => {
                        "removal state is unknown"
                    }
                };
                AuditError::Io(format!(
                    "retained audit file {} {state}: {error}",
                    path.display(),
                ))
            });
        if result.is_ok()
            && let Some(logical) = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| crate::audit_day_file::compressed_logical_name(n).unwrap_or(n))
            && let Ok(lock_path) = daily_lock_path(&path.with_file_name(logical))
        {
            let _ = crate::sensitive_file::remove_protected_file_async(&lock_path).await;
        }
        result
    }

    pub async fn force_cleanup(&self) -> Result<(), AuditError> {
        let today = Local::now().date_naive();
        let result = self.run_cleanup(today).await;
        self.compress_now(today).await;
        result
    }

    pub fn reset_cleanup_guard(&self) {
        self.last_cleanup_day.store(0, Ordering::Relaxed);
    }

    /// Run cleanup with an explicit date for deterministic testing.
    /// This is provided so integration tests can exercise retention logic
    /// without relying on the system clock.
    pub async fn cleanup_for_date(&self, today_str: &str) -> Result<(), AuditError> {
        let today = NaiveDate::parse_from_str(today_str, "%Y-%m-%d")
            .map_err(|e| AuditError::Io(e.to_string()))?;
        let cutoff = today - chrono::Duration::days(self.config.retention_days as i64);

        let mut entries = tokio::fs::read_dir(&self.config.log_dir)
            .await
            .map_err(|e| AuditError::Io(e.to_string()))?;

        let mut first_error = None;
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|e| AuditError::Io(e.to_string()))?
        {
            let file_name = entry.file_name();
            let file_name = file_name.to_string_lossy();

            if !is_retained_audit_file(&file_name) {
                continue;
            }

            if file_name.contains(today_str) {
                continue;
            }

            if let Some(date_str) = file_name.get(6..16)
                && let Ok(file_date) = NaiveDate::parse_from_str(date_str, "%Y-%m-%d")
                && file_date < cutoff
            {
                let path = entry.path();
                if let Err(error) = Self::remove_retained_file(&path).await
                    && first_error.is_none()
                {
                    first_error = Some(error);
                }
            }
        }

        // Compression for the same date, awaited so the result is
        // deterministic. It never changes the retention result.
        self.compress_now(today).await;
        first_error.map_or(Ok(()), Err)
    }
}

/// A file retention may remove: any `audit-*.jsonl` file as before, or a
/// compressed day (`audit-YYYY-MM-DD.jsonl.gz`). Today's file is never
/// removed, in either form.
fn is_retained_audit_file(name: &str) -> bool {
    (name.starts_with("audit-") && name.ends_with(".jsonl"))
        || crate::audit_day_file::compressed_logical_name(name).is_some()
}

/// Whether an allowed event is still persisted under `log_denied` (not
/// `log_allowed`). This single predicate gates both audit sinks: the
/// hash-chained JSONL log and drains here ([`AuditLogger::should_log`]) and
/// the proxy's dashboard audit store. An event whose enforcement differs
/// from its verdict (`enforced_outcome`, for example an allowed view of a
/// built-in item that was not delivered) is security relevant.
pub fn is_security_relevant(event: &AuditEvent) -> bool {
    !event.heuristic_result.eq_ignore_ascii_case("allow")
        || event.judge_result.is_some()
        || event.chain_result.is_some()
        || event.enforced_outcome.is_some()
}

const COMPONENT_LOG_QUEUE_CAPACITY: usize = 512;

enum ComponentLogCmd {
    Write {
        log_dir: PathBuf,
        date: NaiveDate,
        line: Vec<u8>,
        retention_days: Option<u32>,
        pruned: Arc<Mutex<Option<(NaiveDate, u32)>>>,
        error_store: std::sync::Weak<Mutex<crate::observability::ErrorStore>>,
        sync_ack: Option<std::sync::mpsc::SyncSender<()>>,
        async_ack: Option<tokio::sync::oneshot::Sender<()>>,
    },
    FlushSync(std::sync::mpsc::SyncSender<()>),
    FlushAsync(tokio::sync::oneshot::Sender<()>),
}

struct ComponentLogActor {
    tx: Mutex<Option<std::sync::mpsc::SyncSender<ComponentLogCmd>>>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl ComponentLogActor {
    fn spawn() -> Self {
        let (tx, rx) =
            std::sync::mpsc::sync_channel::<ComponentLogCmd>(COMPONENT_LOG_QUEUE_CAPACITY);
        let handle = std::thread::Builder::new()
            .name("mw-component-log".into())
            .spawn(move || Self::worker_loop(rx))
            .ok();
        Self {
            tx: Mutex::new(Some(tx)),
            thread: Mutex::new(handle),
        }
    }

    fn worker_loop(rx: std::sync::mpsc::Receiver<ComponentLogCmd>) {
        while let Ok(cmd) = rx.recv() {
            match cmd {
                ComponentLogCmd::Write {
                    log_dir,
                    date,
                    line,
                    retention_days,
                    pruned,
                    error_store,
                    sync_ack,
                    async_ack,
                } => {
                    let path = log_dir.join(format!("mw-{date}.jsonl"));
                    let written = crate::sensitive_file::create_private_directory_tree(&log_dir)
                        .and_then(|()| crate::sensitive_file::open_protected_file_for_append(&path))
                        .and_then(|file| {
                            let mut file = file.into_file();
                            file.write_all(&line)?;
                            file.flush()?;
                            file.sync_data()
                        });
                    match written {
                        Err(error) => {
                            record_component_error_to_store(
                                &error_store,
                                "component.persistence.failed",
                                &serde_json::json!({
                                    "data": {"error": crate::redaction::redact_text(&error.to_string())}
                                }),
                            );
                        }
                        Ok(()) => {
                            if let Some(retention_days) = retention_days {
                                let should_prune = {
                                    let mut guard =
                                        pruned.lock().unwrap_or_else(|e| e.into_inner());
                                    if *guard == Some((date, retention_days)) {
                                        false
                                    } else {
                                        *guard = Some((date, retention_days));
                                        true
                                    }
                                };
                                if should_prune {
                                    let (_removed, error) =
                                        prune_component_logs(&log_dir, date, retention_days);
                                    if let Some(error) = error {
                                        record_component_error_to_store(
                                            &error_store,
                                            "component.retention.failed",
                                            &serde_json::json!({
                                                "data": {"error": crate::redaction::redact_text(&error)}
                                            }),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    if let Some(ack) = sync_ack {
                        let _ = ack.send(());
                    }
                    if let Some(ack) = async_ack {
                        let _ = ack.send(());
                    }
                }
                ComponentLogCmd::FlushSync(ack) => {
                    let _ = ack.send(());
                }
                ComponentLogCmd::FlushAsync(ack) => {
                    let _ = ack.send(());
                }
            }
        }
    }

    #[allow(clippy::result_large_err)]
    fn try_send(
        &self,
        cmd: ComponentLogCmd,
    ) -> Result<(), std::sync::mpsc::TrySendError<ComponentLogCmd>> {
        let tx = self.tx.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match tx {
            Some(tx) => tx.try_send(cmd),
            None => Err(std::sync::mpsc::TrySendError::Disconnected(cmd)),
        }
    }

    #[allow(clippy::result_large_err)]
    fn send_blocking(
        &self,
        cmd: ComponentLogCmd,
    ) -> Result<(), std::sync::mpsc::SendError<ComponentLogCmd>> {
        let tx = self.tx.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match tx {
            Some(tx) => tx.send(cmd),
            None => Err(std::sync::mpsc::SendError(cmd)),
        }
    }
}

impl Drop for ComponentLogActor {
    fn drop(&mut self) {
        let _ = self.tx.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
    }
}

fn record_component_error_to_store(
    weak: &std::sync::Weak<Mutex<crate::observability::ErrorStore>>,
    event_type: &str,
    entry: &serde_json::Value,
) {
    use crate::observability::{ErrorCategory, ErrorReport, ErrorSeverity};
    if let Some(store) = weak.upgrade() {
        let message = format_internal_error_message(event_type, entry);
        store
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(
                ErrorReport::new(
                    ErrorCategory::InternalError,
                    ErrorSeverity::Error,
                    message,
                    String::new(),
                )
                .with_fingerprint(format!("component:{event_type}"))
                .with_metadata(entry.clone()),
            );
    }
}

/// A lightweight logger for system-level component events such as startup,
/// config reload, license heartbeat failures, and other non-audit operational
/// records. Writes to `mw-YYYY-MM-DD.jsonl` in the given directory via a
/// dedicated off-executor blocking actor so Tokio worker threads never perform
/// synchronous disk I/O or pruning (Antinomy #012 Bug 11).
pub struct ComponentLogger {
    logging: crate::logging_runtime::LoggingState,
    /// Change-gated emission state for [`ComponentLogger::log_event_on_change`].
    /// Plain `Mutex` suffices: the logger has no `Clone` derive, so every
    /// "clone" at the call sites is an `Arc<ComponentLogger>` and shares this
    /// map.
    state_gate: Mutex<HashMap<String, GateEntry>>,
    /// The day and retention of the last component-log prune: pruning runs at the first event of
    /// each day and again after `logging.retention_days` changes.
    pruned: Arc<Mutex<Option<(NaiveDate, u32)>>>,
    heartbeat_ttl: Duration,
    error_store: Arc<Mutex<std::sync::Weak<Mutex<crate::observability::ErrorStore>>>>,
    writer: OnceLock<ComponentLogActor>,
    drain_queue: Arc<AuditDrainQueue>,
}

impl Drop for ComponentLogger {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Whether `name` is a component log day file, exactly `mw-YYYY-MM-DD.jsonl`, and its date. The folder
/// is shared with audit history, failovers and session replay, so nothing else may match.
fn component_log_day(name: &str) -> Option<NaiveDate> {
    let date = name.strip_prefix("mw-")?.strip_suffix(".jsonl")?;
    if date.len() != 10 {
        return None;
    }
    NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()
}

/// Deletes component log day files older than `retention_days` before `today` (owner Worker/Settings-All
/// #2352: `logging.retention_days` must work); today's file always stays. As for audit history, 0 keeps
/// only today. Returns the removed file names and the first error.
fn prune_component_logs(
    dir: &Path,
    today: NaiveDate,
    retention_days: u32,
) -> (Vec<String>, Option<String>) {
    let cutoff = today - chrono::Duration::days(i64::from(retention_days));
    let mut removed = Vec::new();
    let mut first_error = None;
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return (removed, None),
        Err(error) => return (removed, Some(error.to_string())),
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(day) = component_log_day(&name) else {
            continue;
        };
        if day >= cutoff || day == today {
            continue;
        }
        match crate::sensitive_file::remove_protected_file(&entry.path()) {
            Ok(true) => removed.push(name),
            // Already gone: a concurrent pass or the person removed it.
            Ok(false) => {}
            Err(error) => {
                first_error.get_or_insert_with(|| error.to_string());
            }
        }
    }
    removed.sort();
    (removed, first_error)
}

impl ComponentLogger {
    /// Block until all previously queued component log writes have flushed to disk.
    pub fn flush(&self) {
        let Some(actor) = self.writer.get() else {
            return;
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        if actor.send_blocking(ComponentLogCmd::FlushSync(tx)).is_ok() {
            let _ = rx.recv();
        }
    }

    /// Asynchronously wait until all previously queued component log writes have flushed.
    pub async fn flush_async(&self) {
        let Some(actor) = self.writer.get() else {
            return;
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        if actor.try_send(ComponentLogCmd::FlushAsync(tx)).is_ok() {
            let _ = rx.await;
            return;
        }
        let Some(sender) = actor.tx.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return;
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let _ =
            tokio::task::spawn_blocking(move || sender.send(ComponentLogCmd::FlushAsync(tx))).await;
        let _ = rx.await;
    }

    /// Flush both the local component writer actor and the async external drain queue.
    pub async fn flush_drains(&self) {
        self.flush_async().await;
        self.drain_queue.flush().await;
    }
}
/// Default heartbeat interval for [`ComponentLogger::log_event_on_change`]:
/// an unchanged state re-emits a liveness row at most every 6 hours.
pub const DEFAULT_STATE_HEARTBEAT: Duration = Duration::from_secs(6 * 60 * 60);

/// Fixed capacity of the change-gate map — bounded by construction. An
/// evicted still-active key merely re-emits one `state_change` row on its
/// next call (acceptable; see the plan notes).
const STATE_GATE_MAX_KEYS: usize = 512;

struct GateEntry {
    fingerprint: serde_json::Value,
    /// When the CURRENT state began. Suppression never touches this; only a
    /// state change resets it. Drives `stable_for_secs`.
    window_started: Instant,
    /// When a row was last EMITTED for this key. Drives the heartbeat clock.
    last_emit: Instant,
}

impl ComponentLogger {
    /// Create a component logger with fixed local settings.
    pub fn new(log_dir: PathBuf) -> Self {
        Self::new_with_drains(log_dir, Vec::new(), Vec::new())
    }

    pub fn new_with_drains(
        log_dir: PathBuf,
        drains: Vec<LogDrainConfig>,
        redact_keys: Vec<String>,
    ) -> Self {
        Self::new_with_drains_and_policy(
            log_dir,
            drains,
            redact_keys,
            crate::egress_policy::EgressPolicy::strict_public(),
        )
    }

    pub fn new_with_drains_and_policy(
        log_dir: PathBuf,
        drains: Vec<LogDrainConfig>,
        redact_keys: Vec<String>,
        egress_policy: crate::egress_policy::EgressPolicy,
    ) -> Self {
        let drains_dispatcher = LogDrainDispatcher::new(drains)
            .with_egress_policy(egress_policy)
            .with_relative_drain_base(&log_dir);
        let prepared = crate::logging_runtime::PreparedLogging {
            log_dir: Some(log_dir),
            // Fixed local settings (tests, tools) never delete files on their own.
            retention_days: None,
            drains: drains_dispatcher,
            credentials: Arc::new(
                crate::log_drain_credentials::PreparedLogDrainCredentials::locked(),
            ),
            redact_keys,
        };
        Self::with_logging_state(crate::logging_runtime::LoggingState::new(prepared))
    }

    pub fn from_config(config: &ModelWardenConfig) -> Self {
        Self::with_logging_state(crate::logging_runtime::LoggingState::new(
            crate::logging_runtime::PreparedLogging::prepare_sync(config),
        ))
    }

    pub fn unavailable() -> Self {
        Self::with_logging_state(crate::logging_runtime::LoggingState::new(
            crate::logging_runtime::PreparedLogging::unavailable(),
        ))
    }

    pub fn with_logging_state(logging: crate::logging_runtime::LoggingState) -> Self {
        if let Some(log_dir) = &logging.snapshot().log_dir {
            let _ = crate::sensitive_file::create_private_directory_tree(log_dir);
        }
        Self {
            logging,
            state_gate: Mutex::new(HashMap::new()),
            pruned: Arc::new(Mutex::new(None)),
            heartbeat_ttl: DEFAULT_STATE_HEARTBEAT,
            error_store: Arc::new(Mutex::new(std::sync::Weak::new())),
            writer: OnceLock::new(),
            drain_queue: Arc::new(AuditDrainQueue::new()),
        }
    }

    pub fn logging_state(&self) -> crate::logging_runtime::LoggingState {
        self.logging.clone()
    }

    /// Publish only committed, policy-effective settings, while holding the
    /// config writer. Every subsequent event captures these settings once;
    /// events already recorded keep their original delivery settings.
    pub fn publish_config(&self, config: &ModelWardenConfig) {
        self.logging
            .publish(Arc::new(self.logging.snapshot().project_config(config)));
    }

    pub fn attach_error_store(&self, store: &Arc<Mutex<crate::observability::ErrorStore>>) {
        *self
            .error_store
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Arc::downgrade(store);
        self.drain_queue.attach_error_store(store);
    }

    /// Record an already sanitized operational report in the attached store.
    /// The result lets an outer request owner provide its own fallback without
    /// duplicating a report already delivered by a detached runtime task.
    pub fn record_error_report(&self, report: crate::observability::ErrorReport) -> bool {
        let store = self
            .error_store
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .upgrade();
        let Some(store) = store else {
            return false;
        };
        store
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(report);
        true
    }

    fn record_internal_error(&self, event_type: &str, entry: &serde_json::Value) {
        let weak = self
            .error_store
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        record_component_error_to_store(&weak, event_type, entry);
    }

    /// Test-only: shrink the heartbeat interval so gate tests run in
    /// milliseconds instead of hours.
    #[cfg(test)]
    pub(crate) fn set_test_heartbeat_ttl(&mut self, ttl: Duration) {
        self.heartbeat_ttl = ttl;
    }

    /// Log a component event. Inside a Tokio runtime this enqueues disk I/O
    /// non-blockingly onto the dedicated blocking actor (never blocking async
    /// worker threads); outside Tokio it waits for the write to land.
    pub fn log_event(&self, event_type: &str, data: &serde_json::Value) {
        let Some((log_dir, date, line, retention_days, entry, drains)) =
            self.prepare_component_event(event_type, data)
        else {
            return;
        };
        let error_store = self
            .error_store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let actor = self.writer.get_or_init(ComponentLogActor::spawn);
        let in_tokio = tokio::runtime::Handle::try_current().is_ok();
        if in_tokio {
            let cmd = ComponentLogCmd::Write {
                log_dir,
                date,
                line,
                retention_days,
                pruned: Arc::clone(&self.pruned),
                error_store,
                sync_ack: None,
                async_ack: None,
            };
            if actor.try_send(cmd).is_err() {
                self.record_internal_error(
                    "component.persistence.dropped",
                    &serde_json::json!({"data": {"error": "component log queue full"}}),
                );
            }
        } else {
            let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
            let cmd = ComponentLogCmd::Write {
                log_dir,
                date,
                line,
                retention_days,
                pruned: Arc::clone(&self.pruned),
                error_store,
                sync_ack: Some(ack_tx),
                async_ack: None,
            };
            if actor.send_blocking(cmd).is_ok() {
                let _ = ack_rx.recv();
            }
        }
        self.forward_component_to_drains(entry, drains);
    }

    /// Persist using one admitted snapshot off the Tokio executor and await
    /// all configured drains.
    pub async fn log_event_with_delivery(&self, event_type: &str, data: &serde_json::Value) {
        let Some((log_dir, date, line, retention_days, entry, drains)) =
            self.prepare_component_event(event_type, data)
        else {
            return;
        };
        let error_store = self
            .error_store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let actor = self.writer.get_or_init(ComponentLogActor::spawn);
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        let cmd = ComponentLogCmd::Write {
            log_dir,
            date,
            line,
            retention_days,
            pruned: Arc::clone(&self.pruned),
            error_store,
            sync_ack: None,
            async_ack: Some(ack_tx),
        };
        match actor.try_send(cmd) {
            Ok(()) => {
                let _ = ack_rx.await;
            }
            Err(std::sync::mpsc::TrySendError::Full(cmd)) => {
                let sender = actor.tx.lock().unwrap_or_else(|e| e.into_inner()).clone();
                if let Some(sender) = sender {
                    let _ = tokio::task::spawn_blocking(move || sender.send(cmd).is_ok()).await;
                    let _ = ack_rx.await;
                }
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {}
        }
        let errors = drains.dispatch(entry).await;
        let store = self
            .error_store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upgrade();
        if let Some(store) = store {
            report_drain_failures(&store, &errors, "component");
        }
        if let Some(event) = drain_failure_event(&errors) {
            let _ = writeln!(std::io::stderr(), "{event}");
        }
    }

    #[allow(clippy::type_complexity)]
    fn prepare_component_event(
        &self,
        event_type: &str,
        data: &serde_json::Value,
    ) -> Option<(
        PathBuf,
        NaiveDate,
        Vec<u8>,
        Option<u32>,
        serde_json::Value,
        LogDrainDispatcher,
    )> {
        let settings = self.logging.snapshot();
        let Some(log_dir) = settings.log_dir.clone() else {
            self.record_internal_error(
                "component.configuration.unavailable",
                &serde_json::json!({"data":{"error":"Logging settings have not been admitted."}}),
            );
            return None;
        };
        let date = Local::now().date_naive();
        let severity = crate::observability::event_severity::component_severity(event_type, data);

        let entry = serde_json::json!({
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "event": event_type,
            "level": severity.log_level(),
            "module": "component",
            "data": data,
        });
        let entry = AuditLogger::redact_value(entry, &settings.redact_keys);
        if severity.is_error() {
            self.record_internal_error(event_type, &entry);
        }

        let mut line = serde_json::to_vec(&entry).ok()?;
        line.push(b'\n');

        Some((
            log_dir.clone(),
            date,
            line,
            settings.retention_days,
            entry,
            settings.drains.clone(),
        ))
    }

    /// Change-gated emission for PERIODIC events whose payload is identical
    /// except for noise (e.g. a 30 s health probe's `latency_ms` jitter).
    ///
    /// `state` is the caller-chosen fingerprint of the MEANINGFUL fields
    /// (never latency/jitter). A row is written only when the state CHANGES
    /// (carrying `stable_for_secs` — how long the previous state held) or as
    /// a low-frequency heartbeat (`heartbeat: true`) once
    /// [`DEFAULT_STATE_HEARTBEAT`] has passed since the last EMITTED row.
    /// Suppressed calls write nowhere: no file, no drains — drain consumers
    /// keep their liveness proof via the heartbeats. This is intentional; do
    /// not "fix" it.
    ///
    /// Lock discipline: the gate decision happens under the state lock and
    /// the guard is dropped BEFORE `log_event` runs (no file I/O or drain
    /// dispatch while held). The heartbeat measures time since the last
    /// EMITTED row — suppression must never reset `window_started` or
    /// `last_emit`, or heartbeats silently stop firing.
    pub fn log_event_on_change(
        &self,
        key: &str,
        event_type: &str,
        state: &serde_json::Value,
        data: &serde_json::Value,
    ) {
        let now = Instant::now();
        let mut gate = self.state_gate.lock().unwrap_or_else(|error| {
            tracing::warn!("component state gate lock poisoned, recovering");
            error.into_inner()
        });
        let decision = match gate.get_mut(key) {
            None => {
                gate.insert(
                    key.to_string(),
                    GateEntry {
                        fingerprint: state.clone(),
                        window_started: now,
                        last_emit: now,
                    },
                );
                Self::evict_if_full(&mut gate);
                Some((true, false, 0u64))
            }
            Some(entry) => {
                if *state != entry.fingerprint {
                    let stable = now.duration_since(entry.window_started).as_secs();
                    *entry = GateEntry {
                        fingerprint: state.clone(),
                        window_started: now,
                        last_emit: now,
                    };
                    Some((true, false, stable))
                } else if now.duration_since(entry.last_emit) >= self.heartbeat_ttl {
                    let stable = now.duration_since(entry.window_started).as_secs();
                    entry.last_emit = now;
                    Some((false, true, stable))
                } else {
                    None
                }
            }
        };
        drop(gate);

        let Some((state_change, heartbeat, stable_for_secs)) = decision else {
            return;
        };
        let mut data = match data {
            serde_json::Value::Object(map) => serde_json::Value::Object(map.clone()),
            _ => serde_json::json!({}),
        };
        if let Some(map) = data.as_object_mut() {
            map.insert("state_change".into(), state_change.into());
            if heartbeat {
                map.insert("heartbeat".into(), true.into());
            }
            map.insert("stable_for_secs".into(), stable_for_secs.into());
        }
        self.log_event(event_type, &data);
    }

    /// Oldest-`window_started` eviction: the key silent the longest loses its
    /// slot; if it becomes active again it merely emits one extra
    /// `state_change` row.
    fn evict_if_full(gate: &mut HashMap<String, GateEntry>) {
        if gate.len() <= STATE_GATE_MAX_KEYS {
            return;
        }
        if let Some(oldest) = gate
            .iter()
            .min_by_key(|(_, entry)| entry.window_started)
            .map(|(key, _)| key.clone())
        {
            gate.remove(&oldest);
        }
    }

    /// The currently published local destination, absent before admission.
    pub fn log_dir(&self) -> Option<PathBuf> {
        self.logging.snapshot().log_dir.clone()
    }

    fn forward_component_to_drains(
        &self,
        entry: serde_json::Value,
        drain_dispatcher: LogDrainDispatcher,
    ) {
        if !drain_dispatcher.has_enabled_drains() {
            return;
        }
        let error_store = self
            .error_store
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        self.drain_queue.enqueue(
            entry,
            drain_dispatcher,
            Some(DrainErrorSink::Weak(error_store)),
            "component",
            false,
        );
    }
}

fn format_internal_error_message(event_type: &str, entry: &serde_json::Value) -> String {
    let data = entry.get("data");
    if let Some(message) = data
        .and_then(|d| d.get("message"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return message.to_owned();
    }
    let detail = data
        .and_then(|d| d.get("error"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let friendly = match event_type {
        "provider_auth.openai_oauth.resolve_failed" => {
            let credential_ref = data
                .and_then(|d| d.get("credential_ref"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let status = data
                .and_then(|d| d.get("status"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match (credential_ref, status) {
                (Some(cred), Some("reauth_required")) => {
                    format!("OpenAI OAuth credential '{cred}' requires re-authentication")
                }
                (Some(cred), Some(status)) => {
                    format!("OpenAI OAuth credential '{cred}' failed to resolve ({status})")
                }
                (Some(cred), None) => {
                    format!("OpenAI OAuth credential '{cred}' failed to resolve")
                }
                (None, Some("reauth_required")) => {
                    "OpenAI OAuth credential requires re-authentication".to_string()
                }
                (None, Some(status)) => {
                    format!("OpenAI OAuth credential failed to resolve ({status})")
                }
                (None, None) => "OpenAI OAuth credential failed to resolve".to_string(),
            }
        }
        "provider_auth.openai_oauth.login_failed" => "OpenAI OAuth login failed".to_string(),
        "provider_catalog.chatgpt.failed" => {
            let auth_required = data
                .and_then(|d| d.get("authentication_required"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let status_code = data
                .and_then(|d| d.get("status_code"))
                .and_then(serde_json::Value::as_u64);
            if auth_required {
                "ChatGPT model catalog refresh requires re-authentication".to_string()
            } else if let Some(code) = status_code {
                format!("ChatGPT model catalog refresh failed (HTTP {code})")
            } else {
                "ChatGPT model catalog refresh failed".to_string()
            }
        }
        "models_dev.import.failed" => match data
            .and_then(|d| d.get("stage"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(stage) => format!("Models.dev catalog import failed ({stage})"),
            None => "Models.dev catalog import failed".to_string(),
        },
        "component.configuration.unavailable" => {
            "Component logging configuration unavailable".to_string()
        }
        "component.persistence.failed" => "Component log write failed".to_string(),
        "component.retention.failed" => "Component log retention prune failed".to_string(),
        "license.persistence.failed" => "License state persistence failed".to_string(),
        "timeguard.persistence.failed" => "Timeguard state persistence failed".to_string(),
        _ => humanize_event_type(event_type),
    };

    match detail {
        Some(detail) => format!("{friendly}: {detail}"),
        None => friendly,
    }
}

fn humanize_event_type(event_type: &str) -> String {
    let words: Vec<&str> = event_type
        .split(['.', '_'])
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .collect();
    if words.is_empty() {
        return "Internal component error".to_string();
    }
    let joined = words.join(" ");
    let mut chars = joined.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => "Internal component error".to_string(),
    }
}

/// The chain whose signing key does not match, when an audit error says so.
///
/// The conflict says whether the key change is proved: a chain whose only
/// signed entry is its anchor cannot tell another key from an altered first
/// entry, and says so.
pub fn chain_key_mismatch_conflict(error: &AuditError) -> Option<ChainKeyConflict> {
    let AuditError::ChainInit(message) = error else {
        return None;
    };
    for chain in [AuditChainName::Evidence, AuditChainName::History] {
        if message == crate::audit_chain::chain_key_mismatch_message(chain) {
            return Some(ChainKeyConflict::KeyMismatch {
                chain,
                proven: true,
            });
        }
        if message == crate::audit_chain::chain_key_mismatch_unproven_message(chain) {
            return Some(ChainKeyConflict::KeyMismatch {
                chain,
                proven: false,
            });
        }
    }
    None
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum AuditError {
    #[error("IO error: {0}")]
    Io(String),
    #[error("Serialization error: {0}")]
    Serialize(String),
    #[error("Audit chain initialization error: {0}")]
    ChainInit(String),
    #[error("Audit chain append error: {0}")]
    ChainAppend(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn configured_audit_signing_key_uses_protected_bounded_read() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("audit-signing-key");
        let expected = [37_u8; 32];
        crate::sensitive_file::write_protected_file_sync(&path, &expected).unwrap();

        let loaded = AuditLogger::load_signing_key(path.to_str().unwrap()).unwrap();
        assert_eq!(loaded.to_bytes(), expected);
    }

    #[cfg(unix)]
    #[test]
    fn configured_audit_signing_key_rejects_permissive_file_and_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let permissive = directory.path().join("permissive-key");
        std::fs::write(&permissive, [41_u8; 32]).unwrap();
        std::fs::set_permissions(&permissive, std::fs::Permissions::from_mode(0o644)).unwrap();
        let permissive_bytes = std::fs::read(&permissive).unwrap();

        assert!(AuditLogger::load_signing_key(permissive.to_str().unwrap()).is_err());
        assert_eq!(std::fs::read(&permissive).unwrap(), permissive_bytes);

        let protected = directory.path().join("protected-key");
        crate::sensitive_file::write_protected_file_sync(&protected, &[43_u8; 32]).unwrap();
        let alias = directory.path().join("key-alias");
        symlink(&protected, &alias).unwrap();

        assert!(AuditLogger::load_signing_key(alias.to_str().unwrap()).is_err());
        assert!(
            std::fs::symlink_metadata(&alias)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read(&protected).unwrap(), [43_u8; 32]);
    }

    fn test_event(tool_name: &str) -> AuditEvent {
        AuditEvent {
            allocation_id: None,
            allocation_displaced_flag_reason: None,
            allocation_observation_status: None,
            event_id: uuid::Uuid::new_v4(),
            tool_name: tool_name.to_string(),
            ..Default::default()
        }
    }

    /// review #21929 row 3: every pointer the logger lists resolves, in the
    /// same row, to a cut object, and no other value is one.
    fn assert_pointers_name_cuts(args: &serde_json::Value, pointers: &[String]) {
        for pointer in pointers {
            let cut = args.pointer(pointer).unwrap_or_else(|| panic!("{pointer}"));
            assert_eq!(cut["truncated"], true, "{pointer}");
            assert!(cut["head"].is_string(), "{pointer}");
            assert!(cut["bytes"].is_u64(), "{pointer}");
            assert!(cut["sha256"].is_string(), "{pointer}");
        }
        let mut pending = vec![(args, String::new())];
        while let Some((value, at)) = pending.pop() {
            if value.get("truncated") == Some(&serde_json::Value::Bool(true))
                && value.get("sha256").is_some()
            {
                assert!(pointers.contains(&at), "{at} looks cut but is not listed");
                continue;
            }
            match value {
                serde_json::Value::Array(items) => pending.extend(
                    items
                        .iter()
                        .enumerate()
                        .map(|(i, v)| (v, format!("{at}/{i}"))),
                ),
                serde_json::Value::Object(fields) => pending.extend(fields.iter().map(|(k, v)| {
                    (
                        v,
                        format!("{at}/{}", k.replace('~', "~0").replace('/', "~1")),
                    )
                })),
                _ => {}
            }
        }
    }

    fn judge_with(budget: u32, part: u32) -> crate::config::JudgeConfig {
        crate::config::JudgeConfig {
            context_token_budget: budget,
            tool_part_truncation: part,
            ..Default::default()
        }
    }

    /// #21654 / review #21666 point 2: the cap is never below what the judge
    /// can be shown of one value: 4 bytes a token of the whole budget, or of
    /// the old part limit when that is larger, and at least 64 KiB.
    #[test]
    fn the_argument_cap_follows_the_judge_budget() {
        assert_eq!(
            audit_argument_cap(&crate::config::JudgeConfig::default()),
            128_000,
            "the shipped budget is 32,000 tokens"
        );
        assert_eq!(
            audit_argument_cap(&judge_with(4_000, 0)),
            AUDIT_ARGUMENT_MIN_BYTES
        );
        assert_eq!(audit_argument_cap(&judge_with(96_000, 0)), 384_000);
        assert_eq!(audit_argument_cap(&judge_with(1_000, 50_000)), 200_000);
        assert_eq!(
            audit_argument_cap(&judge_with(0, 0)),
            AUDIT_ARGUMENT_MIN_BYTES
        );
        assert_eq!(
            audit_argument_cap(&judge_with(u32::MAX, 0)),
            (u32::MAX as usize).saturating_mul(4)
        );
    }

    /// A long string becomes its head plus `truncated`, `bytes` and the
    /// digest of the whole string; the head ends on a character boundary.
    #[test]
    fn a_long_argument_string_keeps_its_head_length_and_digest() {
        use sha2::{Digest, Sha256};
        // 3-byte characters, so byte 100 falls inside one.
        let content = "€".repeat(1_000);
        let mut args = serde_json::json!({"path": "src/a.rs", "content": content.clone()});
        assert_eq!(cut_long_argument_strings(&mut args, 100), ["/content"]);
        assert_eq!(args["path"], "src/a.rs", "a short value is unchanged");
        let cut = &args["content"];
        assert_eq!(cut["truncated"], true);
        assert_eq!(cut["bytes"], 3_000);
        assert_eq!(
            cut["sha256"],
            format!("{:x}", Sha256::digest(content.as_bytes()))
        );
        let head = "€".repeat(33);
        assert_eq!(
            cut["head"], head,
            "99 bytes: the 100th is inside a character"
        );
        assert_eq!(cut_argument_head(cut), Some(head.as_str()));

        // review #21917: a real cut logged twice is unchanged, since every
        // string in it (the head, the 64-character digest) is within the cap.
        let before = args.clone();
        assert!(cut_long_argument_strings(&mut args, 100).is_empty());
        assert_eq!(args, before);

        // A string exactly at the cap is whole.
        let mut exact = serde_json::json!({"content": "x".repeat(10)});
        assert!(cut_long_argument_strings(&mut exact, 10).is_empty());
        assert_eq!(exact["content"], "x".repeat(10));
    }

    /// Nested objects and arrays are walked (an edit list, a patch inside an
    /// object), every long string in them is cut, and each cut is listed by
    /// its JSON Pointer (RFC 6901: `~` and `/` in a key are escaped).
    #[test]
    fn long_strings_at_any_depth_are_cut_and_listed() {
        let long = "y".repeat(100);
        let mut args = serde_json::json!({
            "edits": [
                {"old_string": "a", "new_string": long.clone()},
                {"old_string": long.clone(), "new_string": "b"},
            ],
            "meta": {"patch": {"text": long.clone()}},
            "a/b": long.clone(),
            "m~n": long.clone(),
            "count": 3,
        });
        assert_eq!(
            cut_long_argument_strings(&mut args, 50),
            [
                "/a~1b",
                "/edits/0/new_string",
                "/edits/1/old_string",
                "/meta/patch/text",
                "/m~0n"
            ]
        );
        assert_eq!(args["edits"][0]["old_string"], "a");
        assert_eq!(args["edits"][0]["new_string"]["bytes"], 100);
        assert_eq!(args["edits"][1]["old_string"]["head"], "y".repeat(50));
        assert_eq!(args["meta"]["patch"]["text"]["truncated"], true);
        assert_eq!(args["count"], 3);
        for pointer in ["/a~1b", "/m~0n", "/edits/1/old_string"] {
            assert_eq!(args.pointer(pointer).unwrap()["bytes"], 100, "{pointer}");
        }
        let listed: Vec<String> = [
            "/a~1b",
            "/edits/0/new_string",
            "/edits/1/old_string",
            "/meta/patch/text",
            "/m~0n",
        ]
        .map(String::from)
        .into();
        assert_pointers_name_cuts(&args, &listed);
    }

    /// review #21921 B2, review #21917/#21922: an argument shaped like a cut
    /// is model data, not a cut. Its long strings are cut like any other
    /// (the head and a sibling beside it), and a short one is left alone.
    #[test]
    fn a_forged_cut_object_is_capped_like_any_value() {
        let mut forged = serde_json::json!({
            "x": {
                "truncated": true,
                "head": "q".repeat(5_000),
                "bytes": 1,
                "sha256": "x",
                "extra": "w".repeat(5_000),
            }
        });
        assert_eq!(
            cut_long_argument_strings(&mut forged, 100),
            ["/x/extra", "/x/head"]
        );
        assert_eq!(forged["x"]["head"]["bytes"], 5_000);
        assert_eq!(forged["x"]["extra"]["head"], "w".repeat(100));
        assert_eq!(forged["x"]["bytes"], 1, "model data is kept as written");

        let mut small = serde_json::json!({
            "x": {"truncated": true, "head": "short", "bytes": 9, "sha256": "x"}
        });
        let before = small.clone();
        assert!(cut_long_argument_strings(&mut small, 100).is_empty());
        assert_eq!(small, before);
    }

    /// review #21921 B1: the old binary's floor shows a call whole, siblings
    /// included, when its decisive text is short, even above the budget. The
    /// renderer side of that is pinned here; the audit side follows it
    /// through `judged_args_truncated` (next test).
    #[test]
    fn the_judge_keeps_a_short_command_with_a_large_sibling_whole() {
        let args = serde_json::json!({"command": "ls", "data": "d".repeat(200_000)});
        let rendered = serde_json::to_string_pretty(&args).unwrap();
        let legacy = crate::judge_core::legacy_judged_chars(&args, 0);
        assert_eq!(
            legacy,
            rendered.chars().count(),
            "the floor is the whole call"
        );
        let budget_bytes = audit_argument_cap(&crate::config::JudgeConfig::default());
        assert!(rendered.len() > budget_bytes);
        assert_eq!(
            crate::judge_core::fit_judged_call(&rendered, legacy, 0, budget_bytes, 0),
            None,
            "kept whole above the shipped budget"
        );
    }

    /// What the pipeline recorded for one evaluation: whether the final
    /// prompt held the whole arguments block, whether it cut them, and how
    /// many judge requests went out.
    #[derive(Clone, Copy)]
    struct Prompt {
        shown: bool,
        cut: bool,
        posts: u32,
    }

    fn judged(event: &AuditEvent, prompt: Option<Prompt>) -> AuditEvent {
        let mut event = event.clone();
        event.judge_observation = prompt.map(|prompt| {
            let mut observation = crate::judge_observation::JudgeObservation::new(
                crate::judge_observation::EvaluationOrigin::Runtime,
            );
            observation.outbound_post_count = prompt.posts;
            observation.context = Some(crate::judge_observation::JudgeContextCounts {
                judged_args_shown: prompt.shown,
                judged_args_truncated: prompt.cut,
                ..Default::default()
            });
            observation
        });
        event
    }

    /// review #21921/#21949 B1 through the logger: only a call whose whole
    /// arguments were in a prompt that was sent is kept whole, so no byte
    /// the judge read is dropped. Arguments the prompt cut, arguments left
    /// out (`include_tool_args` off: `shown` false and not cut), a prompt
    /// never sent (0 requests), and a call no judge saw are cut at the cap.
    /// The logger writes `tool_args_cut` itself: a caller's value never
    /// reaches the row.
    #[tokio::test]
    async fn the_logger_keeps_whatever_the_judge_was_shown_whole() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let logger = AuditLogger::new(
            AuditConfig {
                enabled: true,
                retention_days: 2,
                compress_after_days: 7,
                log_dir: directory.path().to_string_lossy().into(),
                log_allowed: true,
                log_denied: true,
                persist_enabled: true,
                fail_closed: false,
            },
            vec![],
        );
        let mut call = test_event("bash");
        call.final_action = "Allow".into();
        call.heuristic_result = "flag:example".into();
        call.tool_args_redacted = serde_json::json!({"command": "ls", "data": "d".repeat(200_000)});
        call.tool_args_cut = vec!["/command".into()];
        let sent_whole = Prompt {
            shown: true,
            cut: false,
            posts: 1,
        };
        for event in [
            judged(&call, Some(sent_whole)),
            judged(
                &call,
                Some(Prompt {
                    shown: false,
                    cut: true,
                    ..sent_whole
                }),
            ),
            judged(
                &call,
                Some(Prompt {
                    shown: false,
                    ..sent_whole
                }),
            ),
            judged(
                &call,
                Some(Prompt {
                    posts: 0,
                    ..sent_whole
                }),
            ),
            judged(&call, None),
        ] {
            logger.log(&event).await.unwrap();
        }

        let day = directory
            .path()
            .join(format!("audit-{}.jsonl", Local::now().format("%Y-%m-%d")));
        let rows: Vec<serde_json::Value> = std::fs::read_to_string(&day)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0]["tool_args_redacted"], call.tool_args_redacted);
        assert!(
            rows[0].get("tool_args_cut").is_none(),
            "the caller's list is dropped"
        );
        for row in &rows[1..] {
            assert_eq!(row["tool_args_redacted"]["command"], "ls");
            assert_eq!(row["tool_args_redacted"]["data"]["bytes"], 200_000);
            assert_eq!(
                row["tool_args_redacted"]["data"]["head"]
                    .as_str()
                    .unwrap()
                    .len(),
                128_000
            );
            assert_eq!(row["tool_args_cut"], serde_json::json!(["/data"]));
            assert_pointers_name_cuts(&row["tool_args_redacted"], &["/data".into()]);
        }
    }

    /// End to end through the logger: a 3 MB `content` row is written with
    /// its head (the chain and the day file carry the same row, and the chain
    /// still verifies); the operation's own judge budget sets the head; a
    /// small row is written unchanged.
    #[tokio::test]
    async fn the_logger_cuts_a_whole_file_write_before_the_chain_and_the_day_file() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let key_path = directory.path().join("audit-chain.key");
        crate::sensitive_file::write_protected_file_sync(&key_path, &[7_u8; 32]).unwrap();
        let config = AuditConfig {
            enabled: true,
            retention_days: 2,
            compress_after_days: 7,
            log_dir: directory.path().to_string_lossy().into(),
            log_allowed: true,
            log_denied: true,
            persist_enabled: true,
            fail_closed: false,
        };
        let chain = AuditChainConfig {
            enabled: true,
            checkpoint_every: 1,
            signing_key_path: key_path.to_string_lossy().into(),
        };
        let logger = AuditLogger::new_with_chain(config.clone(), chain, vec![]);
        let content = "z".repeat(3_100_000);
        let mut big = test_event("write_file");
        big.final_action = "Allow".into();
        big.heuristic_result = "allow".into();
        big.tool_args_redacted = serde_json::json!({"path": "src/gen.rs", "content": content});
        let mut small = test_event("bash");
        small.final_action = "Allow".into();
        small.heuristic_result = "allow".into();
        small.tool_args_redacted = serde_json::json!({"command": "echo small"});

        logger.log(&big).await.unwrap();
        let logging = crate::logging_runtime::PreparedLogging::from_config(
            &crate::config::ModelWardenConfig::default_valid(),
        );
        logger
            .log_with_prepared_logging_for_judge(&big, &logging, &[], &judge_with(200_000, 0))
            .await
            .unwrap();
        logger.log(&small).await.unwrap();

        let day = directory
            .path()
            .join(format!("audit-{}.jsonl", Local::now().format("%Y-%m-%d")));
        let lines: Vec<serde_json::Value> = std::fs::read_to_string(&day)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 3);
        let shipped = &lines[0]["tool_args_redacted"]["content"];
        assert_eq!(shipped["bytes"], 3_100_000);
        assert_eq!(shipped["head"].as_str().unwrap().len(), 128_000);
        let roomy = &lines[1]["tool_args_redacted"]["content"];
        assert_eq!(
            roomy["head"].as_str().unwrap().len(),
            800_000,
            "a 200,000-token budget keeps 800,000 bytes"
        );
        assert_eq!(lines[0]["tool_args_redacted"]["path"], "src/gen.rs");
        for line in &lines[..2] {
            assert_eq!(line["tool_args_cut"], serde_json::json!(["/content"]));
            assert_pointers_name_cuts(&line["tool_args_redacted"], &["/content".into()]);
        }
        assert_eq!(
            lines[2]["tool_args_redacted"],
            serde_json::json!({"command": "echo small"})
        );
        assert!(lines[2].get("tool_args_cut").is_none());
        for line in &lines {
            assert!(serde_json::to_string(line).unwrap().len() < 1024 * 1024);
        }

        let chain_path = directory.path().join("audit_chain.jsonl");
        let chained: Vec<serde_json::Value> = std::fs::read_to_string(&chain_path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect();
        assert_eq!(chained.len(), 3);
        assert_eq!(
            chained[0]["event"]["tool_args_redacted"], lines[0]["tool_args_redacted"],
            "the chain holds the same cut row as the day file"
        );
        let public = SigningKey::from_bytes(&[7_u8; 32])
            .verifying_key()
            .to_bytes();
        let report = crate::audit_chain::ChainVerifier::verify(&chain_path, &public);
        assert!(report.valid, "{report:?}");
        assert_eq!(report.records_checked, 3);
    }

    /// review #21898 conditions 1, 2 and 4: the cut runs on the redacted
    /// value. A secret whose span crosses the cut never shows in part (the
    /// head holds its mask or the start of it), both for a mask shorter than
    /// the secret (an access key) and for one longer (a short bearer token);
    /// `sha256` and `bytes` describe the redacted string, never the raw one,
    /// since a raw hash would let anyone confirm a guess of the secret.
    #[tokio::test]
    async fn the_cut_hashes_and_measures_the_redacted_value_and_never_splits_a_secret() {
        use sha2::{Digest, Sha256};
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let config = AuditConfig {
            enabled: true,
            retention_days: 2,
            compress_after_days: 7,
            log_dir: directory.path().to_string_lossy().into(),
            log_allowed: true,
            log_denied: true,
            persist_enabled: true,
            fail_closed: false,
        };
        let logger = AuditLogger::new(config, vec![]);
        let cap = AUDIT_ARGUMENT_MIN_BYTES;
        let judge = judge_with(1_000, 0);
        assert_eq!(audit_argument_cap(&judge), cap);
        let tail = "b".repeat(1_000);
        // The key's 20 bytes start 8 before the cut; the argument redaction
        // masks it whole as `<redacted>`, 10 bytes.
        let key = concat!("AKIA", "IOSFODNN7EXAMPL3");
        let longer_secret = format!("{} {key} {tail}", "a".repeat(cap - 9));
        // The token's 5 bytes start 2 before the cut; its mask is 10.
        let shorter_secret = format!("{} Bearer ab12c {tail}", "a".repeat(cap - 10));
        let mut event = test_event("write_file");
        event.final_action = "Allow".into();
        event.heuristic_result = "allow".into();
        event.tool_args_redacted =
            serde_json::json!({"notes": longer_secret, "draft": shorter_secret});
        let logging = crate::logging_runtime::PreparedLogging::from_config(
            &crate::config::ModelWardenConfig::default_valid(),
        );
        logger
            .log_with_prepared_logging_for_judge(&event, &logging, &[], &judge)
            .await
            .unwrap();

        let day = directory
            .path()
            .join(format!("audit-{}.jsonl", Local::now().format("%Y-%m-%d")));
        let row: serde_json::Value =
            serde_json::from_str(std::fs::read_to_string(&day).unwrap().trim()).unwrap();
        let projected = crate::redaction::redact_audit_event(&event, &[]);
        for (field, raw, mask_start) in [
            ("notes", &longer_secret, "a <redacte"),
            ("draft", &shorter_secret, "Bearer <r"),
        ] {
            let cut = &row["tool_args_redacted"][field];
            let head = cut["head"].as_str().unwrap();
            assert_eq!(head.len(), cap, "{field}");
            assert!(
                head.ends_with(mask_start),
                "{field}: …{}",
                &head[cap - 20..]
            );
            for part in ["IOSF", "EXAMPL3", "ab12", "12c"] {
                assert!(!head.contains(part), "{field}: {part} in the head");
            }
            let redacted = projected.tool_args_redacted[field].as_str().unwrap();
            assert!(redacted.len() != raw.len() && !redacted.contains(key));
            assert_eq!(cut["bytes"], redacted.len(), "{field}: the redacted length");
            assert_eq!(
                cut["sha256"],
                format!("{:x}", Sha256::digest(redacted.as_bytes())),
                "{field}: the redacted digest"
            );
            assert_ne!(
                cut["sha256"],
                format!("{:x}", Sha256::digest(raw.as_bytes())),
                "{field}: never the raw digest"
            );
        }
    }

    /// An allowed row whose enforcement differs from its verdict (a stamped
    /// view of a built-in item) persists under `log_denied` even when allowed
    /// rows are not logged; a plain allowed row still follows `log_allowed`.
    #[test]
    fn enforced_outcome_makes_an_allowed_row_security_relevant() {
        let plain = AuditEvent {
            heuristic_result: "allow".into(),
            final_action: "Allow".into(),
            ..test_event("exec_command")
        };
        assert!(!is_security_relevant(&plain));
        for outcome in [
            crate::types::EnforcedOutcome::ItemNotDelivered,
            crate::types::EnforcedOutcome::RemovedUnparsable,
            crate::types::EnforcedOutcome::AskFoldedBuiltin,
            crate::types::EnforcedOutcome::PendingItemApproval,
        ] {
            let stamped = AuditEvent {
                enforced_outcome: Some(outcome),
                ..plain.clone()
            };
            assert!(is_security_relevant(&stamped), "{outcome:?}");
        }
    }

    /// Poisoning the store mutex must not turn every later operation into a
    /// panic: recovery via `into_inner` keeps the data intact.
    #[test]
    fn audit_store_lock_poisoning_recovers() {
        let store = InMemoryAuditStore::new(10);
        store.record_event(test_event("first"));

        // Poison the events mutex by panicking while holding its guard.
        let poison_result = catch_unwind(AssertUnwindSafe(|| {
            let _guard = store.events.lock().unwrap();
            panic!("deliberate panic to poison the audit store lock");
        }));
        assert!(poison_result.is_err(), "expected deliberate panic");

        // Subsequent operations succeed instead of panicking and data is intact.
        store.record_event(test_event("second"));
        assert_eq!(store.event_count(), 2);
        assert_eq!(store.events().len(), 2);

        let names: Vec<String> = store
            .get_events(0, 10)
            .into_iter()
            .map(|e| e.tool_name)
            .collect();
        assert_eq!(names, vec!["second".to_string(), "first".to_string()]);
    }

    /// `event_ids` reads the ids without the clone and redaction `events()` does; it must return exactly the ids
    /// `events()` returns, with redaction keys set (Logs speed, owner #2381).
    #[test]
    fn event_ids_are_the_ids_events_returns() {
        let store = InMemoryAuditStore::new(10);
        store.set_redact_keys(&["command".to_string(), "session_id".to_string()]);
        for name in ["first", "second", "third"] {
            store.record_event(test_event(name));
        }
        let from_events: std::collections::HashSet<String> = store
            .events()
            .into_iter()
            .map(|event| event.event_id.to_string())
            .collect();
        assert_eq!(from_events.len(), 3);
        assert_eq!(store.event_ids(), from_events);

        // `events_except` is `events()` minus the skipped ids, redacted the same way, in the same order.
        let all = store.events();
        let skip: std::collections::HashSet<String> = [all[1].event_id.to_string()].into();
        let expected: Vec<serde_json::Value> = all
            .iter()
            .filter(|event| !skip.contains(&event.event_id.to_string()))
            .map(|event| serde_json::to_value(event).unwrap())
            .collect();
        let except: Vec<serde_json::Value> = store
            .events_except(&skip)
            .iter()
            .map(|event| serde_json::to_value(event).unwrap())
            .collect();
        assert_eq!(except.len(), 2);
        assert_eq!(except, expected);
    }

    /// `events_for_traces` is the `events()` subset with those trace ids: same rows, same order, same redaction,
    /// byte for byte; the keys are set after recording, so the redaction is the read-time one. Unknown or no trace
    /// ids give nothing (Tracing join, Reviewer).
    #[test]
    fn events_for_traces_is_the_events_subset_of_those_traces() {
        let store = InMemoryAuditStore::new(10);
        for (name, trace) in [
            ("a1", Some(1)),
            ("untraced", None),
            ("b1", Some(2)),
            ("a2", Some(1)),
            ("c1", Some(3)),
            ("b2", Some(2)),
        ] {
            store.record_event(AuditEvent {
                trace_id: trace.map(uuid::Uuid::from_u128),
                tool_args_redacted: serde_json::json!({"command": format!("echo marker-{name}")}),
                ..test_event(name)
            });
        }
        store.set_redact_keys(&["command".to_string()]);
        let wanted: std::collections::HashSet<uuid::Uuid> =
            [uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2)].into();
        let expected: Vec<AuditEvent> = store
            .events()
            .into_iter()
            .filter(|event| event.trace_id.is_some_and(|id| wanted.contains(&id)))
            .collect();
        let joined = store.events_for_traces(&wanted);
        let names: Vec<&str> = joined
            .iter()
            .map(|event| event.tool_name.as_str())
            .collect();
        assert_eq!(names, ["a1", "b1", "a2", "b2"]);
        assert_eq!(
            serde_json::to_vec(&joined).unwrap(),
            serde_json::to_vec(&expected).unwrap()
        );
        assert!(
            !serde_json::to_string(&joined).unwrap().contains("marker-"),
            "redacted as events() redacts"
        );

        let every: std::collections::HashSet<uuid::Uuid> =
            (1..=3).map(uuid::Uuid::from_u128).collect();
        let traced: Vec<AuditEvent> = store
            .events()
            .into_iter()
            .filter(|event| event.trace_id.is_some())
            .collect();
        assert_eq!(
            serde_json::to_vec(&store.events_for_traces(&every)).unwrap(),
            serde_json::to_vec(&traced).unwrap()
        );
        assert!(
            store
                .events_for_traces(&[uuid::Uuid::from_u128(99)].into())
                .is_empty()
        );
        assert!(
            store
                .events_for_traces(&std::collections::HashSet::new())
                .is_empty()
        );
    }

    /// The stream's timestamp key (the dashboard's `event_unix_ts`): RFC 3339 to whole seconds, unparseable = 0.
    fn stream_history_key(event: &AuditEvent) -> i64 {
        chrono::DateTime::parse_from_rfc3339(&event.timestamp)
            .map(|stamp| stamp.timestamp())
            .unwrap_or(0)
    }

    /// The pre-change algorithm: clone everything, stable-sort by the key, keep the last `limit`.
    fn newest_slice_by_stable_sort(store: &InMemoryAuditStore, limit: usize) -> Vec<AuditEvent> {
        let mut all = store.events();
        all.sort_by_key(stream_history_key);
        let start = all.len().saturating_sub(limit);
        all.split_off(start)
    }

    /// `newest_events_by` is the old clone-sort-slice for every cutoff: interleaved timestamps, a multi-way tie at
    /// the cutoff and an unparseable timestamp. Limits 0/1/3/count/count+5 cover empty, one, a tie boundary,
    /// exactly all and more than all.
    #[test]
    fn newest_events_by_matches_the_stable_sort_tail() {
        let store = InMemoryAuditStore::new(32);
        let timestamps = [
            "2026-01-01T00:00:05Z",
            "2026-01-01T00:00:01Z",
            "not-a-timestamp",
            "2026-01-01T00:00:05Z",
            "2026-01-01T00:00:03Z",
            "2026-01-01T00:00:02Z",
            "2026-01-01T00:00:05Z",
            "2026-01-01T00:00:00Z",
        ];
        for (index, timestamp) in timestamps.into_iter().enumerate() {
            store.record_event(AuditEvent {
                timestamp: timestamp.to_string(),
                ..test_event(&format!("event-{index}"))
            });
        }
        let count = store.len();
        for limit in [0, 1, 3, count, count + 5] {
            let expected = newest_slice_by_stable_sort(&store, limit);
            let selected = store.newest_events_by(limit, stream_history_key);
            assert_eq!(
                selected
                    .iter()
                    .map(|event| event.event_id)
                    .collect::<Vec<_>>(),
                expected
                    .iter()
                    .map(|event| event.event_id)
                    .collect::<Vec<_>>(),
                "ids at limit {limit}"
            );
            assert_eq!(
                serde_json::to_vec(&selected).unwrap(),
                serde_json::to_vec(&expected).unwrap(),
                "bytes at limit {limit}"
            );
        }
    }

    /// The selected slice is redacted at read time, exactly as `events()` redacts the same slice; the key reads
    /// the stored (unredacted) timestamp, which redaction never changes.
    #[test]
    fn newest_events_by_redacts_the_selected_slice_like_events() {
        let store = InMemoryAuditStore::new(10);
        for (name, timestamp) in [
            ("oldest", "2026-01-01T00:00:01Z"),
            ("middle", "2026-01-01T00:00:02Z"),
            ("newest", "2026-01-01T00:00:03Z"),
        ] {
            store.record_event(AuditEvent {
                timestamp: timestamp.to_string(),
                tool_args_redacted: serde_json::json!({"command": format!("echo marker-{name}")}),
                ..test_event(name)
            });
        }
        store.set_redact_keys(&["command".to_string()]);
        let selected = store.newest_events_by(2, stream_history_key);
        let expected = newest_slice_by_stable_sort(&store, 2);
        assert_eq!(
            serde_json::to_vec(&selected).unwrap(),
            serde_json::to_vec(&expected).unwrap()
        );
        let names: Vec<&str> = selected
            .iter()
            .map(|event| event.tool_name.as_str())
            .collect();
        assert_eq!(names, ["middle", "newest"]);
        assert!(
            !serde_json::to_string(&selected)
                .unwrap()
                .contains("marker-")
        );
    }

    /// The pre-change page algorithm: clone and redact everything with `get_events` (reverse Vec order), filter,
    /// stable-sort newest first by `key` and truncate.
    fn newest_matching_slice_by_get_events<K: Ord>(
        store: &InMemoryAuditStore,
        limit: usize,
        key: impl Fn(&AuditEvent) -> K,
        mut keep: impl FnMut(&AuditEvent) -> bool,
    ) -> Vec<AuditEvent> {
        let mut all: Vec<AuditEvent> = store
            .get_events(0, store.len())
            .into_iter()
            .filter(|event| keep(event))
            .collect();
        all.sort_by_key(|event| std::cmp::Reverse(key(event)));
        all.truncate(limit);
        all
    }

    /// `newest_matching_by` is the old filter-after-redaction, stable-sort, truncate path for every cutoff:
    /// interleaved timestamps, a multi-way tie at the cutoff, an unparseable timestamp and a `keep` that rejects
    /// some events. Limits 0/1/3/count/count+5 cover empty, one, a tie boundary, exactly all and more than all.
    #[test]
    fn newest_matching_by_matches_filter_sort_and_truncate() {
        let store = InMemoryAuditStore::new(32);
        let rows = [
            ("2026-01-01T00:00:05Z", true),
            ("2026-01-01T00:00:01Z", false),
            ("not-a-timestamp", true),
            ("2026-01-01T00:00:05Z", false),
            ("2026-01-01T00:00:03Z", true),
            ("2026-01-01T00:00:05Z", true),
            ("2026-01-01T00:00:02Z", true),
            ("2026-01-01T00:00:05Z", true),
        ];
        for (index, (timestamp, keep)) in rows.into_iter().enumerate() {
            let name = if keep {
                format!("keep-{index}")
            } else {
                format!("drop-{index}")
            };
            store.record_event(AuditEvent {
                timestamp: timestamp.to_string(),
                ..test_event(&name)
            });
        }
        let count = store.len();
        fn keep_row(event: &AuditEvent) -> bool {
            event.tool_name.starts_with("keep")
        }
        for limit in [0, 1, 3, count, count + 5] {
            let expected =
                newest_matching_slice_by_get_events(&store, limit, stream_history_key, keep_row);
            let selected = store.newest_matching_by(limit, stream_history_key, keep_row);
            assert_eq!(
                selected
                    .iter()
                    .map(|event| event.event_id)
                    .collect::<Vec<_>>(),
                expected
                    .iter()
                    .map(|event| event.event_id)
                    .collect::<Vec<_>>(),
                "ids at limit {limit}"
            );
            assert_eq!(
                serde_json::to_vec(&selected).unwrap(),
                serde_json::to_vec(&expected).unwrap(),
                "bytes at limit {limit}"
            );
        }
    }

    /// `keep` sees the read-time redaction, exactly as filtering `events()` does today: a predicate on a value the
    /// configured key masks accepts the redacted value, not the stored one.
    #[test]
    fn newest_matching_by_filters_the_redacted_projection() {
        let store = InMemoryAuditStore::new(10);
        for (name, timestamp) in [
            ("oldest", "2026-01-01T00:00:01Z"),
            ("middle", "2026-01-01T00:00:02Z"),
            ("newest", "2026-01-01T00:00:03Z"),
        ] {
            store.record_event(AuditEvent {
                timestamp: timestamp.to_string(),
                tool_args_redacted: serde_json::json!({"command": format!("echo marker-{name}")}),
                ..test_event(name)
            });
        }
        store.set_redact_keys(&["command".to_string()]);
        let redacted_command = crate::redaction::redact_audit_event(
            &AuditEvent {
                tool_args_redacted: serde_json::json!({"command": "echo marker-sample"}),
                ..test_event("sample")
            },
            &["command".to_string()],
        )
        .tool_args_redacted["command"]
            .clone();
        assert_ne!(
            redacted_command,
            serde_json::json!("echo marker-sample"),
            "the test key must actually mask the value"
        );
        let mut observed: Vec<serde_json::Value> = Vec::new();
        let selected = store.newest_matching_by(2, stream_history_key, |event| {
            let value = event.tool_args_redacted["command"].clone();
            observed.push(value.clone());
            value == redacted_command
        });
        let expected =
            newest_matching_slice_by_get_events(&store, 2, stream_history_key, |event| {
                event.tool_args_redacted["command"] == redacted_command
            });
        assert_eq!(
            serde_json::to_vec(&selected).unwrap(),
            serde_json::to_vec(&expected).unwrap()
        );
        assert_eq!(observed.len(), 2);
        assert!(observed.iter().all(|value| value == &redacted_command));
        let names: Vec<&str> = selected
            .iter()
            .map(|event| event.tool_name.as_str())
            .collect();
        assert_eq!(names, ["newest", "middle"]);
        assert!(
            !serde_json::to_string(&selected)
                .unwrap()
                .contains("marker-")
        );
    }

    /// The id half of `newest_matching_with_ids` is every memory event, not only the selected `limit`; it matches
    /// `event_ids()` in the same state, and the wrapper returns the same rows with the ids dropped.
    #[test]
    fn newest_matching_with_ids_returns_every_memory_id() {
        let store = InMemoryAuditStore::new(10);
        for index in 0..6 {
            store.record_event(AuditEvent {
                timestamp: format!("2026-01-01T00:00:0{index}Z"),
                ..test_event(&format!("event-{index}"))
            });
        }
        let expected: std::collections::HashSet<uuid::Uuid> = store
            .event_ids()
            .into_iter()
            .map(|id| uuid::Uuid::parse_str(&id).expect("event id"))
            .collect();
        assert_eq!(expected.len(), 6, "more events than the limit");
        let (selected, ids) = store.newest_matching_with_ids(2, stream_history_key, |_| true);
        assert_eq!(selected.len(), 2);
        assert_eq!(ids, expected);
        assert_eq!(
            serde_json::to_vec(&selected).unwrap(),
            serde_json::to_vec(&store.newest_matching_by(2, stream_history_key, |_| true)).unwrap()
        );
    }

    /// The epoch changes only when the filtered key set changes; order-only differences and the
    /// per-request sync of the same set leave every stored slot current.
    #[test]
    fn set_redact_keys_bumps_only_on_a_real_set_change() {
        let store = InMemoryAuditStore::new(10);
        let epoch = |store: &InMemoryAuditStore| store.redaction.read().unwrap().epoch;
        let start = epoch(&store);
        store.set_redact_keys(&[]);
        assert_eq!(epoch(&store), start);
        store.set_redact_keys(&["command".to_string()]);
        let first = epoch(&store);
        assert_eq!(first, start + 1);
        store.set_redact_keys(&["command".to_string()]);
        assert_eq!(epoch(&store), first, "same set must not bump");
        store.set_redact_keys(&["command".to_string(), "token".to_string()]);
        let second = epoch(&store);
        assert_eq!(second, first + 1);
        store.set_redact_keys(&["token".to_string(), "command".to_string()]);
        assert_eq!(epoch(&store), second, "order-insensitive set must not bump");
        store.set_redact_keys(&["".to_string(), " ".to_string()]);
        assert_eq!(epoch(&store), second + 1, "empty set differs");
        store.set_redact_keys(&[]);
        assert_eq!(epoch(&store), second + 1, "same empty set must not bump");
    }

    fn raw_event(n: u128) -> AuditEvent {
        AuditEvent {
            event_id: uuid::Uuid::from_u128(n),
            trace_id: Some(uuid::Uuid::from_u128(n + 100)),
            timestamp: format!("2026-01-01T00:00:{n:02}Z"),
            tool_args_redacted: serde_json::json!({
                "command": format!("echo canary-command-{n}"),
                "token": format!("canary-token-{n}")
            }),
            ..test_event(&format!("event-{n}"))
        }
    }

    /// Every insert path stores `redact(raw, keys_at_insert)` and stamps the epoch used for it.
    #[test]
    fn only_redacted_copies_are_stored() {
        let keys = vec!["command".to_string(), "token".to_string()];
        for (path, insert) in [
            (
                "record_event",
                Box::new(|store: &InMemoryAuditStore, event: AuditEvent| store.record_event(event))
                    as Box<dyn Fn(&InMemoryAuditStore, AuditEvent)>,
            ),
            (
                "insert_many",
                Box::new(|store: &InMemoryAuditStore, event: AuditEvent| {
                    store.insert_many(vec![event])
                }),
            ),
            (
                "insert_historical",
                Box::new(|store: &InMemoryAuditStore, event: AuditEvent| {
                    store.insert_historical(vec![event])
                }),
            ),
        ] {
            let raw = raw_event(1);
            let expected = crate::redaction::redact_audit_event(&raw, &keys);
            let store = InMemoryAuditStore::new(10);
            store.set_redact_keys(&keys);
            let epoch = store.redaction.read().unwrap().epoch;
            insert(&store, raw);
            let stored = store.events.lock().unwrap();
            assert_eq!(stored.len(), 1, "{path}");
            assert_eq!(stored[0].epoch, epoch, "{path}");
            assert_eq!(
                serde_json::to_vec(&stored[0].event).unwrap(),
                serde_json::to_vec(&expected).unwrap(),
                "{path} did not store the redacted copy"
            );
        }
    }

    /// A real key change re-redacts every reader; a same-set sync bumps nothing.
    #[test]
    fn a_key_change_re_redacts_every_reader() {
        let keys_a = vec!["command".to_string()];
        let keys_b = vec!["command".to_string(), "token".to_string()];
        let store = InMemoryAuditStore::new(10);
        store.set_redact_keys(&keys_a);
        store.record_event(raw_event(1));
        let stored_under_a = store.events.lock().unwrap()[0].event.clone();
        store.set_redact_keys(&keys_b);
        let epoch_b = store.redaction.read().unwrap().epoch;
        let expected_b = crate::redaction::redact_audit_event(&stored_under_a, &keys_b);
        for (name, rows) in [
            ("events", store.events()),
            ("get_events", store.get_events(0, store.len())),
            (
                "newest_events_by",
                store.newest_events_by(10, stream_history_key),
            ),
            (
                "newest_matching_by",
                store.newest_matching_by(10, stream_history_key, |_| true),
            ),
            (
                "newest_matching_with_ids",
                store
                    .newest_matching_with_ids(10, stream_history_key, |_| true)
                    .0,
            ),
        ] {
            let text = serde_json::to_string(&rows).unwrap();
            assert!(!text.contains("canary-token"), "{name}: {text}");
            assert_eq!(
                serde_json::to_vec(&rows).unwrap(),
                serde_json::to_vec(std::slice::from_ref(&expected_b)).unwrap(),
                "{name} did not re-redact under the new keys"
            );
        }
        store.set_redact_keys(&["token".to_string(), "command".to_string()]);
        assert_eq!(
            store.redaction.read().unwrap().epoch,
            epoch_b,
            "reordered same set must not bump"
        );
        store.set_redact_keys(&keys_a);
        let epoch_a = store.redaction.read().unwrap().epoch;
        assert_eq!(epoch_a, epoch_b + 1, "going back to A is a real change");
        let expected_a = crate::redaction::redact_audit_event(&stored_under_a, &keys_a);
        for rows in [
            store.events(),
            store.get_events(0, store.len()),
            store.newest_events_by(10, stream_history_key),
            store.newest_matching_by(10, stream_history_key, |_| true),
        ] {
            assert_eq!(
                serde_json::to_vec(&rows).unwrap(),
                serde_json::to_vec(std::slice::from_ref(&expected_a)).unwrap()
            );
        }
    }

    fn assert_readers_match_old_projection(store: &InMemoryAuditStore, keys: &[String]) {
        let expected: Vec<AuditEvent> = store
            .events
            .lock()
            .unwrap()
            .iter()
            .map(|stored| crate::redaction::redact_audit_event(&stored.event, keys))
            .collect();
        let bytes = |rows: &[AuditEvent]| serde_json::to_vec(rows).unwrap();
        assert_eq!(bytes(&store.events()), bytes(&expected));
        let reversed: Vec<AuditEvent> = expected.iter().rev().cloned().collect();
        assert_eq!(
            bytes(&store.get_events(0, expected.len())),
            bytes(&reversed)
        );
        let mut ascending = expected.clone();
        ascending.sort_by_key(stream_history_key);
        assert_eq!(
            bytes(&store.newest_events_by(expected.len() + 5, stream_history_key)),
            bytes(&ascending)
        );
        let mut descending = expected.clone();
        descending.sort_by_key(|event| std::cmp::Reverse(stream_history_key(event)));
        assert_eq!(
            bytes(&store.newest_matching_by(expected.len() + 5, stream_history_key, |_| true)),
            bytes(&descending)
        );
        assert_eq!(
            bytes(
                &store
                    .newest_matching_with_ids(expected.len() + 5, stream_history_key, |_| true)
                    .0
            ),
            bytes(&descending)
        );
        let no_skip: std::collections::HashSet<String> = std::collections::HashSet::new();
        assert_eq!(bytes(&store.events_except(&no_skip)), bytes(&expected));
        let all_traces: std::collections::HashSet<uuid::Uuid> =
            expected.iter().filter_map(|event| event.trace_id).collect();
        assert_eq!(
            bytes(&store.events_for_traces(&all_traces)),
            bytes(&expected)
        );
    }

    /// Evicting past capacity removes slots and their epochs together; after a key change every
    /// reader still matches the old clone-all-then-redact projection byte for byte.
    #[test]
    fn eviction_keeps_readers_equal_to_the_old_projection() {
        let keys_a = vec!["command".to_string()];
        let keys_b = vec!["command".to_string(), "token".to_string()];
        let store = InMemoryAuditStore::new(4);
        store.set_redact_keys(&keys_a);
        for n in 0..6 {
            store.record_event(raw_event(n));
        }
        assert_eq!(store.len(), 4, "capacity evicted the oldest slots");
        assert_readers_match_old_projection(&store, &keys_a);
        store.set_redact_keys(&keys_b);
        assert_readers_match_old_projection(&store, &keys_b);
    }

    /// Hydration paths that take the same lock must also recover after poison.
    #[test]
    fn insert_many_and_historical_recover_after_poison() {
        let store = InMemoryAuditStore::new(10);
        store.record_event(test_event("existing"));

        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _guard = store.events.lock().unwrap();
            panic!("deliberate panic to poison the audit store lock");
        }));

        // A std Mutex stays poisoned; every later acquisition goes through
        // the recovery path, so both hydration methods run post-poison.
        store.insert_many(vec![test_event("bulk")]);
        assert_eq!(store.event_count(), 2);

        store.insert_historical(vec![test_event("older")]);
        assert_eq!(store.event_count(), 3);
        let names: Vec<String> = store.events().into_iter().map(|e| e.tool_name).collect();
        assert_eq!(
            names,
            vec![
                "older".to_string(),
                "existing".to_string(),
                "bulk".to_string()
            ]
        );
    }

    #[test]
    fn historical_store_insertions_are_projected_before_exposure() {
        let store = InMemoryAuditStore::new(10);
        let mut bulk = test_event("bulk");
        bulk.approval_token = Some("approval-synthetic-bearer".into());
        bulk.tool_args_redacted = serde_json::json!({
            "authorization": "synthetic-secret",
            "command": "echo safe"
        });
        let mut historical = test_event("historical");
        historical.approval_token = Some("approval-synthetic-historical".into());
        historical.judge_reasoning = Some("password=synthetic-reason".into());

        store.insert_many(vec![bulk]);
        store.insert_historical(vec![historical]);
        let serialized = serde_json::to_string(&store.events()).expect("store serializes");
        for secret in [
            "approval-synthetic-bearer",
            "approval-synthetic-historical",
            "synthetic-secret",
            "synthetic-reason",
        ] {
            assert!(
                !serialized.contains(secret),
                "leaked {secret}: {serialized}"
            );
        }
    }

    // === log_event_on_change (change-gated emission) ===

    /// A test path under the system temp dir (file or directory) that is
    /// removed when it is dropped, also when the test panics, so test runs
    /// leave nothing behind in /tmp.
    struct TempPath(std::path::PathBuf);

    impl std::ops::Deref for TempPath {
        type Target = std::path::PathBuf;

        fn deref(&self) -> &std::path::PathBuf {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for TempPath {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempPath {
        fn drop(&mut self) {
            if std::fs::remove_dir_all(&self.0).is_err() {
                let _ = std::fs::remove_file(&self.0);
            }
        }
    }

    fn gate_logger(name: &str) -> (ComponentLogger, TempPath) {
        #[cfg(target_os = "macos")]
        let parent = std::env::temp_dir().canonicalize().unwrap();
        #[cfg(not(target_os = "macos"))]
        let parent = std::env::temp_dir();
        let dir = TempPath(parent.join(format!(
            "mw-gate-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
        (ComponentLogger::new(dir.to_path_buf()), dir)
    }

    fn gate_rows(logger: &ComponentLogger, dir: &std::path::Path) -> Vec<serde_json::Value> {
        logger.flush();
        let mut rows = Vec::new();
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return rows,
            Err(error) => panic!("failed reading {dir:?}: {error}"),
        };
        for entry in entries {
            let entry = entry.unwrap();
            if !entry.file_name().to_string_lossy().ends_with(".jsonl") {
                continue;
            }
            for line in std::fs::read_to_string(entry.path()).unwrap().lines() {
                rows.push(serde_json::from_str(line).unwrap());
            }
        }
        rows
    }

    #[test]
    fn gate_first_call_emits_state_change_with_zero_stable() {
        let (logger, dir) = gate_logger("first");
        logger.log_event_on_change(
            "k",
            "probe.event",
            &serde_json::json!({"kind": "live", "model_count": 6}),
            &serde_json::json!({"latency_ms": 100}),
        );
        let rows = gate_rows(&logger, &dir);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["event"], "probe.event");
        assert_eq!(rows[0]["data"]["state_change"], true);
        assert_eq!(rows[0]["data"]["stable_for_secs"], 0);
        assert!(rows[0]["data"].get("heartbeat").is_none());
    }

    #[test]
    fn gate_same_state_suppresses_and_does_not_postpone_heartbeat() {
        let (mut logger, dir) = gate_logger("heartbeat");
        // Protected component-log writes include a durability sync. Leave
        // enough headroom that a loaded CI host cannot consume the heartbeat
        // interval while the first row is being persisted.
        logger.set_test_heartbeat_ttl(Duration::from_millis(1000));
        let state = serde_json::json!({"kind": "live", "model_count": 6});
        logger.log_event_on_change("k", "probe.event", &state, &serde_json::json!({}));
        // Suppressed same-state calls at intervals far below the TTL must
        // NOT reset the heartbeat clock.
        for _ in 0..4 {
            std::thread::sleep(Duration::from_millis(15));
            logger.log_event_on_change("k", "probe.event", &state, &serde_json::json!({}));
        }
        assert_eq!(
            gate_rows(&logger, &dir).len(),
            1,
            "same-state calls must suppress"
        );
        std::thread::sleep(Duration::from_millis(1050));
        logger.log_event_on_change("k", "probe.event", &state, &serde_json::json!({}));
        let rows = gate_rows(&logger, &dir);
        assert_eq!(rows.len(), 2, "heartbeat must fire at the TTL");
        assert_eq!(rows[1]["data"]["heartbeat"], true);
        assert_eq!(rows[1]["data"]["state_change"], false);
    }

    #[test]
    fn gate_state_change_reports_full_window_including_heartbeat_windows() {
        let (mut logger, dir) = gate_logger("window");
        logger.set_test_heartbeat_ttl(Duration::from_millis(50));
        let state = serde_json::json!({"kind": "live", "model_count": 6});
        logger.log_event_on_change("k", "probe.event", &state, &serde_json::json!({}));
        std::thread::sleep(Duration::from_millis(60));
        logger.log_event_on_change("k", "probe.event", &state, &serde_json::json!({}));
        // Heartbeat fired; window_started must be untouched, so the NEXT
        // state change reports the FULL time the state held.
        std::thread::sleep(Duration::from_millis(1100));
        logger.log_event_on_change(
            "k",
            "probe.event",
            &serde_json::json!({"kind": "live", "model_count": 7}),
            &serde_json::json!({}),
        );
        let rows = gate_rows(&logger, &dir);
        assert_eq!(rows.len(), 3);
        let stable: u64 = rows[2]["data"]["stable_for_secs"].as_u64().unwrap();
        assert!(
            stable >= 1,
            "stable_for_secs must span the full state window, got {stable}"
        );
    }

    #[test]
    fn gate_changed_state_emits_and_resets_window() {
        let (logger, dir) = gate_logger("change");
        let live = serde_json::json!({"kind": "live", "model_count": 6});
        logger.log_event_on_change("k", "probe.event", &live, &serde_json::json!({}));
        std::thread::sleep(Duration::from_millis(1100));
        logger.log_event_on_change(
            "k",
            "probe.event",
            &serde_json::json!({"kind": "failed", "status_code": 503, "authentication_required": false, "cache_expired": false}),
            &serde_json::json!({"status_code": 503}),
        );
        let rows = gate_rows(&logger, &dir);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1]["data"]["state_change"], true);
        assert!(rows[1]["data"]["stable_for_secs"].as_u64().unwrap() >= 1);
    }

    #[test]
    fn gate_eviction_reactivating_evicted_key_reemits_state_change() {
        let (logger, dir) = gate_logger("evict");
        let state = serde_json::json!({"kind": "live"});
        logger.log_event_on_change("a", "probe.event", &state, &serde_json::json!({}));
        for i in 0..(STATE_GATE_MAX_KEYS) {
            logger.log_event_on_change(
                &format!("key-{i}"),
                "probe.event",
                &state,
                &serde_json::json!({}),
            );
        }
        // "a" was the oldest window and got evicted; re-activating it emits
        // one spurious state_change row.
        logger.log_event_on_change("a", "probe.event", &state, &serde_json::json!({}));
        let a_rows: Vec<_> = gate_rows(&logger, &dir)
            .into_iter()
            .filter(|row| row["event"] == "probe.event")
            .collect();
        assert_eq!(a_rows.len(), STATE_GATE_MAX_KEYS + 2);
    }

    #[test]
    fn gate_rows_still_redacted() {
        let (_, dir) = gate_logger("redact");
        let logger =
            ComponentLogger::new_with_drains(dir.clone(), Vec::new(), vec!["secret".to_string()]);
        logger.log_event_on_change(
            "k",
            "probe.event",
            &serde_json::json!({"kind": "live"}),
            &serde_json::json!({"secret": "hunter2", "ok": true}),
        );
        let rows = gate_rows(&logger, &dir);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["data"]["secret"], "<redacted>");
        assert_eq!(rows[0]["data"]["ok"], true);
    }

    #[test]
    fn gate_lock_poisoning_recovers() {
        let (logger, dir) = gate_logger("poison");
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _guard = logger.state_gate.lock().unwrap();
            panic!("deliberate panic to poison the gate lock");
        }));
        logger.log_event_on_change(
            "k",
            "probe.event",
            &serde_json::json!({"kind": "live"}),
            &serde_json::json!({}),
        );
        assert_eq!(gate_rows(&logger, &dir).len(), 1);
    }

    /// Suppressed rows must reach NO drain: same-state calls inside the
    /// heartbeat window write nowhere, so the drain dispatcher sees only the
    /// first emission (plan §W1 "suppressed rows are written NOWHERE").
    #[test]
    fn gate_suppression_forwards_nothing_to_drains() {
        use crate::config::{LogDrainConfig, LogDrainKind};
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let drain_path = dir.path().join("gate-drain.jsonl");
        let log_dir = dir.path().join("logs");
        let drain_cfg = LogDrainConfig {
            credential_refs: Default::default(),
            enabled: true,
            name: "gate-suppression-drain".into(),
            kind: LogDrainKind::File,
            path: drain_path.to_string_lossy().to_string(),
            endpoint: String::new(),
            headers: Default::default(),
            timeout_ms: 2_000,
            max_payload_bytes: 262_144,
            include_terminal_identity: false,
        };
        let logger = ComponentLogger::new_with_drains(log_dir, vec![drain_cfg], Vec::new());
        let state = serde_json::json!({"kind": "live", "model_count": 6});

        // Runtime context so forward_component_to_drains can spawn dispatch
        // tasks; block_on + sleeps let the file-drain write land before the
        // assertions read it back.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            logger.log_event_on_change("k", "probe.event", &state, &serde_json::json!({"tick": 1}));
            logger.flush_drains().await;
            let drained = std::fs::read_to_string(&drain_path).unwrap_or_default();
            assert_eq!(
                drained.lines().count(),
                1,
                "the first (state_change) emit must reach the drain exactly once: {drained:?}"
            );

            // Same state again → suppressed → NO second drain event.
            logger.log_event_on_change("k", "probe.event", &state, &serde_json::json!({"tick": 2}));
            logger.flush_drains().await;
            let drained = std::fs::read_to_string(&drain_path).unwrap();
            assert_eq!(
                drained.lines().count(),
                1,
                "suppressed same-state call must not reach the drain: {drained:?}"
            );
        });
    }

    // Row 19: the retained-history lower bound is an instant, not text. The
    // stored stamp keeps its own offset and fraction digits, so the bound is
    // parsed once and every row's instant is compared with it.

    fn history_row(tool_name: &str, timestamp: &str) -> AuditEvent {
        AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            timestamp: timestamp.to_owned(),
            tool_name: tool_name.to_owned(),
            final_action: "Allow".to_owned(),
            ..Default::default()
        }
    }

    fn write_history_day(dir: &Path, day: NaiveDate, rows: &[AuditEvent]) {
        let mut bytes = Vec::new();
        for row in rows {
            bytes.extend_from_slice(serde_json::to_string(row).unwrap().as_bytes());
            bytes.push(b'\n');
        }
        crate::sensitive_file::write_protected_file_sync(
            &dir.join(format!("audit-{day}.jsonl")),
            &bytes,
        )
        .unwrap();
    }

    fn since_instant(text: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(text)
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    fn history_tool_names(events: &[AuditEvent]) -> Vec<String> {
        let mut names = events
            .iter()
            .map(|event| event.tool_name.clone())
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    #[tokio::test]
    async fn retained_history_since_bound_includes_the_stored_stamp_at_the_same_z_instant() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let day = Local::now().date_naive();
        write_history_day(
            dir.path(),
            day,
            &[
                history_row("before-bound", &format!("{day}T06:59:59+00:00")),
                history_row("at-bound", &format!("{day}T07:00:00+00:00")),
            ],
        );
        let loaded = load_audit_events_since_with_redact_keys(
            dir.path(),
            7,
            Some(since_instant(&format!("{day}T07:00:00Z"))),
            10,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(history_tool_names(&loaded), vec!["at-bound"]);
    }

    #[tokio::test]
    async fn retained_history_since_with_an_offset_selects_by_instant_not_by_text() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let day = Local::now().date_naive();
        write_history_day(
            dir.path(),
            day,
            &[
                history_row("just-before", &format!("{day}T06:59:59+00:00")),
                history_row("at-bound", &format!("{day}T07:00:00+00:00")),
                history_row("after-bound", &format!("{day}T07:30:00+00:00")),
            ],
        );
        // 09:00+02:00 is 07:00Z.
        let loaded = load_audit_events_since_with_redact_keys(
            dir.path(),
            7,
            Some(since_instant(&format!("{day}T09:00:00+02:00"))),
            10,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(history_tool_names(&loaded), vec!["after-bound", "at-bound"]);
    }

    #[tokio::test]
    async fn retained_history_since_excludes_an_unparseable_stored_stamp() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let day = Local::now().date_naive();
        write_history_day(
            dir.path(),
            day,
            &[
                history_row("parseable", &format!("{day}T07:00:00+00:00")),
                history_row("unparseable", "not-a-timestamp"),
            ],
        );
        let bounded = load_audit_events_since_with_redact_keys(
            dir.path(),
            7,
            Some(since_instant(&format!("{day}T07:00:00Z"))),
            10,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(history_tool_names(&bounded), vec!["parseable"]);
        let unbounded = load_audit_events_since_with_redact_keys(dir.path(), 7, None, 10, &[])
            .await
            .unwrap();
        assert_eq!(
            history_tool_names(&unbounded),
            vec!["parseable", "unparseable"]
        );
    }

    /// Day files are chosen by retention and the date filter, never by
    /// `since`: a bound of 11-01T01:00+02:00 is 10-31T23:00Z, so the 10-31 file
    /// still holds a qualifying event and must be read.
    #[tokio::test]
    async fn retained_history_since_keeps_a_previous_day_file_that_still_qualifies() {
        // Wide enough that the fixed 2026 day files stay inside retention
        // whenever the suite runs; this test is about the scan, not retention.
        const RETAIN_EVERYTHING: u32 = 3_650;
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let earlier = NaiveDate::from_ymd_opt(2026, 10, 31).unwrap();
        let later = NaiveDate::from_ymd_opt(2026, 11, 1).unwrap();
        write_history_day(
            dir.path(),
            earlier,
            &[
                history_row("previous-day-before-bound", "2026-10-31T22:30:00+00:00"),
                history_row("previous-day-at-bound", "2026-10-31T23:30:00+00:00"),
            ],
        );
        write_history_day(
            dir.path(),
            later,
            &[history_row("next-day", "2026-11-01T10:00:00+00:00")],
        );
        let loaded = load_audit_events_since_with_redact_keys(
            dir.path(),
            RETAIN_EVERYTHING,
            Some(since_instant("2026-11-01T01:00:00+02:00")),
            10,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(
            history_tool_names(&loaded),
            vec!["next-day", "previous-day-at-bound"]
        );
    }
}

#[cfg(test)]
mod observed_history_tests {
    use super::*;

    fn rows_for(events: &[AuditEvent]) -> Vec<String> {
        events
            .iter()
            .map(|event| serde_json::to_string(event).unwrap() + "\n")
            .collect()
    }

    fn events(count: u128) -> Vec<AuditEvent> {
        (1..=count)
            .map(|id| AuditEvent {
                event_id: uuid::Uuid::from_u128(id),
                timestamp: chrono::Utc::now().to_rfc3339(),
                tool_name: format!("observed-{id}"),
                ..Default::default()
            })
            .collect()
    }

    fn daily_name() -> String {
        format!(
            "audit-{}.jsonl",
            Local::now().date_naive().format("%Y-%m-%d")
        )
    }

    #[tokio::test]
    async fn observed_history_locates_returned_rows_and_digests_only_them() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let name = daily_name();
        let events = events(3);
        let rows = rows_for(&events);
        // The newest row is a partial append that has no newline yet.
        let mut bytes = rows[0].clone() + &rows[1];
        bytes.push_str(rows[2].trim_end_matches('\n'));
        crate::sensitive_file::write_protected_file_sync(&dir.path().join(&name), bytes.as_bytes())
            .unwrap();
        let mut budget = DailyObservationBudget::new(1 << 20, 16 << 20);
        let loaded = load_audit_history_observed(
            dir.path(),
            7,
            None,
            &[events[1].event_id],
            10,
            &[],
            &mut budget,
        )
        .await
        .unwrap();
        assert_eq!(
            loaded
                .events
                .iter()
                .map(|row| row.event.event_id.as_u128())
                .collect::<Vec<_>>(),
            vec![3, 1]
        );
        let newest = loaded.events[0].daily.as_ref().unwrap();
        assert_eq!(newest.facts, Err(DailyRowObservationError::IncompleteRow));
        let oldest = loaded.events[1].daily.as_ref().unwrap();
        assert_eq!(oldest.file_name, name);
        assert_eq!(oldest.byte_offset, 0);
        assert_eq!(oldest.byte_len, rows[0].len() as u64);
        let facts = oldest.facts.as_ref().unwrap();
        assert_eq!(facts.event_id, Some(events[0].event_id));
        assert_eq!(
            facts.digest,
            crate::audit_chain::canonical_event_digest(&serde_json::to_value(&events[0]).unwrap())
        );
        assert_eq!(
            budget.remaining_bytes(),
            (16 << 20) - rows[0].len(),
            "only the returned complete row was digested"
        );
        let typed = load_audit_history(dir.path(), 7, None, &[events[1].event_id], 10, &[])
            .await
            .unwrap();
        assert_eq!(
            typed
                .events
                .iter()
                .map(|event| event.event_id.as_u128())
                .collect::<Vec<_>>(),
            vec![3, 1],
            "the typed adapter is unchanged"
        );
    }

    #[tokio::test]
    async fn observed_history_keeps_rows_past_the_budget_visible() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let events = events(2);
        let rows = rows_for(&events);
        crate::sensitive_file::write_protected_file_sync(
            &dir.path().join(daily_name()),
            (rows[0].clone() + &rows[1]).as_bytes(),
        )
        .unwrap();
        let mut budget = DailyObservationBudget::new(1 << 20, rows[1].len());
        let loaded = load_audit_history_observed(dir.path(), 7, None, &[], 10, &[], &mut budget)
            .await
            .unwrap();
        assert_eq!(loaded.events.len(), 2);
        let newest = loaded.events[0].daily.as_ref().unwrap();
        assert!(newest.facts.is_ok());
        assert_eq!(newest.byte_offset, rows[0].len() as u64);
        assert_eq!(
            loaded.events[1].daily.as_ref().unwrap().facts,
            Err(DailyRowObservationError::BudgetExhausted)
        );
        assert!(budget.exhausted());

        let mut tiny_rows = DailyObservationBudget::new(8, 16 << 20);
        let loaded = load_audit_history_observed(dir.path(), 7, None, &[], 1, &[], &mut tiny_rows)
            .await
            .unwrap();
        assert_eq!(
            loaded.events[0].daily.as_ref().unwrap().facts,
            Err(DailyRowObservationError::Row(
                crate::audit_chain::RawEventRowError::TooLarge
            ))
        );
        assert!(
            !tiny_rows.exhausted(),
            "a per-row bound is not budget exhaustion"
        );
    }

    #[test]
    fn line_spans_match_str_lines_and_keep_terminators_in_the_row() {
        let content = "a\r\nb\n\nc";
        let spans = line_spans(content);
        assert_eq!(spans, vec![(0, 1, 3), (3, 4, 5), (5, 5, 6), (6, 7, 7)]);
        let texts: Vec<&str> = spans
            .iter()
            .map(|(start, end, _)| &content[*start..*end])
            .collect();
        assert_eq!(texts, content.lines().collect::<Vec<_>>());
        assert!(line_spans("").is_empty());
        assert_eq!(line_spans("x\n"), vec![(0, 1, 2)]);
    }
}

#[cfg(test)]
mod component_retention_tests {
    use super::*;

    fn touch(dir: &Path, name: &str) {
        crate::sensitive_file::write_protected_file_sync(&dir.join(name), b"{}\n").unwrap();
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn only_old_component_day_files_are_deleted() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let today = NaiveDate::from_ymd_opt(2026, 10, 25).unwrap();
        for name in [
            "mw-2026-10-25.jsonl",
            "mw-2026-10-18.jsonl",
            "mw-2026-10-17.jsonl",
            "mw-2026-09-01.jsonl",
            "audit-2026-09-01.jsonl",
            "audit-2026-09-01.jsonl.gz",
            "failovers-2026-09-01.jsonl",
            "mw-2026-09-01.jsonl.bak",
            "mw-notes.jsonl",
        ] {
            touch(dir.path(), name);
        }
        let (removed, error) = prune_component_logs(dir.path(), today, 7);
        assert!(error.is_none());
        // Exactly 7 days old stays; 8 days and older go. Nothing but component day files is touched.
        assert_eq!(removed, ["mw-2026-09-01.jsonl", "mw-2026-10-17.jsonl"]);
        assert_eq!(
            names(dir.path()),
            [
                "audit-2026-09-01.jsonl",
                "audit-2026-09-01.jsonl.gz",
                "failovers-2026-09-01.jsonl",
                "mw-2026-09-01.jsonl.bak",
                "mw-2026-10-18.jsonl",
                "mw-2026-10-25.jsonl",
                "mw-notes.jsonl",
            ]
        );
    }

    #[test]
    fn zero_keeps_only_today_and_a_missing_folder_is_no_error() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let today = NaiveDate::from_ymd_opt(2026, 10, 25).unwrap();
        touch(dir.path(), "mw-2026-10-25.jsonl");
        touch(dir.path(), "mw-2026-10-24.jsonl");
        let (removed, error) = prune_component_logs(dir.path(), today, 0);
        assert!(error.is_none());
        assert_eq!(removed, ["mw-2026-10-24.jsonl"]);
        let (removed, error) = prune_component_logs(&dir.path().join("absent"), today, 7);
        assert!(removed.is_empty() && error.is_none());
    }

    #[test]
    fn a_configured_logger_prunes_on_its_first_event_and_again_after_a_retention_change() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let today = Local::now().date_naive();
        let ten = format!("mw-{}.jsonl", today - chrono::Duration::days(10));
        let forty = format!("mw-{}.jsonl", today - chrono::Duration::days(40));
        touch(dir.path(), &ten);
        touch(dir.path(), &forty);
        let mut config = ModelWardenConfig::default_valid();
        config.logging.folder = dir.path().display().to_string();
        config.logging.retention_days = 30;
        let logger = ComponentLogger::from_config(&config);

        logger.log_event("test.retention", &serde_json::json!({}));
        logger.flush();
        assert!(!dir.path().join(&forty).exists(), "older than 30 days goes");
        assert!(dir.path().join(&ten).exists(), "within 30 days stays");
        assert!(dir.path().join(format!("mw-{today}.jsonl")).exists());

        // The same day and retention: one pass a day, not one per event.
        touch(dir.path(), &forty);
        logger.log_event("test.retention", &serde_json::json!({}));
        logger.flush();
        assert!(dir.path().join(&forty).exists());

        // A saved retention change prunes again at the next event.
        config.logging.retention_days = 5;
        logger.publish_config(&config);
        logger.log_event("test.retention", &serde_json::json!({}));
        logger.flush();
        assert!(!dir.path().join(&forty).exists());
        assert!(!dir.path().join(&ten).exists());

        // A logger with fixed local settings never deletes on its own.
        touch(dir.path(), &forty);
        let local = ComponentLogger::new(dir.path().to_path_buf());
        local.log_event("test.retention", &serde_json::json!({}));
        local.flush();
        assert!(dir.path().join(&forty).exists());
    }

    #[test]
    fn internal_error_reports_use_human_readable_messages_not_raw_event_keys() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let errors = Arc::new(Mutex::new(crate::observability::ErrorStore::new()));
        let logger = ComponentLogger::new(dir.path().to_path_buf());
        logger.attach_error_store(&errors);

        logger.log_event(
            "provider_auth.openai_oauth.resolve_failed",
            &serde_json::json!({
                "credential_ref": "chatgpt_free",
                "status": "reauth_required",
                "message": "OpenAI OAuth credential 'chatgpt_free' failed to resolve (reauth_required): token revoked",
            }),
        );
        logger.log_event(
            "provider_catalog.chatgpt.failed",
            &serde_json::json!({
                "authentication_required": true,
                "status_code": 401,
            }),
        );
        logger.log_event(
            "custom_subsystem.sync_failed",
            &serde_json::json!({
                "error": "remote peer disconnected",
            }),
        );

        let guard = errors.lock().unwrap();
        let reports = guard.all(0, 10);
        assert_eq!(reports.len(), 3);
        // Newest first
        assert_eq!(
            reports[0].fingerprint.as_deref(),
            Some("component:custom_subsystem.sync_failed")
        );
        assert!(
            !reports[0].message.contains("custom_subsystem.sync_failed"),
            "raw dotted key must not appear in message: {}",
            reports[0].message
        );
        assert!(reports[0].message.contains("remote peer disconnected"));

        assert_eq!(
            reports[1].fingerprint.as_deref(),
            Some("component:provider_catalog.chatgpt.failed")
        );
        assert!(
            !reports[1]
                .message
                .contains("provider_catalog.chatgpt.failed"),
            "raw dotted key must not appear in message: {}",
            reports[1].message
        );
        assert!(reports[1].message.contains("ChatGPT model catalog"));

        assert_eq!(
            reports[2].fingerprint.as_deref(),
            Some("component:provider_auth.openai_oauth.resolve_failed")
        );
        assert!(
            !reports[2]
                .message
                .contains("provider_auth.openai_oauth.resolve_failed"),
            "raw dotted key must not appear in message: {}",
            reports[2].message
        );
        assert!(
            reports[2]
                .message
                .contains("OpenAI OAuth credential 'chatgpt_free'")
        );
    }

    #[test]
    fn seeded_internal_error_message_formatter_never_emits_raw_dotted_keys() {
        let mut state: u64 = 0x5EED_0003_A0D1_7001u64;
        let mut next = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        let events = [
            "provider_auth.openai_oauth.resolve_failed",
            "provider_auth.openai_oauth.login_failed",
            "provider_catalog.chatgpt.failed",
            "models_dev.import.failed",
            "component.persistence.failed",
            "component.retention.failed",
            "component.configuration.unavailable",
            "license.persistence.failed",
            "timeguard.persistence.failed",
            "alpha_mod.beta_part.gamma_failed",
        ];
        for case in 0..64 {
            let event = events[(next() as usize) % events.len()];
            let data = match next() % 4 {
                0 => serde_json::json!({}),
                1 => serde_json::json!({"error": "upstream timeout"}),
                2 => serde_json::json!({"message": "Friendly operational message"}),
                _ => serde_json::json!({
                    "credential_ref": "chatgpt_free",
                    "status": "reauth_required",
                    "status_code": 401,
                    "authentication_required": true,
                }),
            };
            let entry = serde_json::json!({"event": event, "data": data});
            let msg = format_internal_error_message(event, &entry);
            assert!(
                !msg.trim().is_empty(),
                "seed=0x5EED_0003_A0D1_7001 case={case} empty message for {event}"
            );
            assert!(
                !msg.contains(event),
                "seed=0x5EED_0003_A0D1_7001 case={case} leaked raw event key {event:?} in {msg:?}"
            );
        }
    }

    #[tokio::test]
    async fn audit_drain_queue_flush_recovers_from_panicking_task_and_closed_worker() {
        // 1) A panicking spawned drain task must decrement pending via RAII Drop and unblock flush.
        let queue = AuditDrainQueue::new();
        let tx = queue.ensure_worker().unwrap();
        tx.send(AuditDrainJob::TestAction(Box::new(|| {
            panic!("synthetic drain worker panic");
        })))
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(2), queue.flush())
            .await
            .expect("flush hung after panicking drain task");
        assert_eq!(queue.pending.load(Ordering::Acquire), 0);

        // 2) Dropped/closed worker never leaves flush wedged when pending > 0.
        let wedged_queue = AuditDrainQueue::new();
        wedged_queue.pending.store(1, Ordering::Release);
        let start = Instant::now();
        wedged_queue
            .flush_with_timeout(Duration::from_millis(60))
            .await;
        assert!(start.elapsed() < Duration::from_secs(1));

        // 3) Closed receiver dropping queued AuditDrainJob::Dispatch releases its PendingDrainGuard.
        let drop_queue = AuditDrainQueue::new();
        {
            let guard = PendingDrainGuard::new(&drop_queue.pending, &drop_queue.drained);
            let job = AuditDrainJob::Dispatch {
                payload: serde_json::json!({}),
                dispatcher: Box::new(LogDrainDispatcher::empty()),
                error_store: None,
                source: "test",
                retry_transient: false,
                _guard: guard,
            };
            assert_eq!(drop_queue.pending.load(Ordering::Acquire), 1);
            drop(job);
        }
        assert_eq!(drop_queue.pending.load(Ordering::Acquire), 0);
        tokio::time::timeout(Duration::from_secs(1), drop_queue.flush())
            .await
            .expect("flush hung after queued job drop");
    }
}
