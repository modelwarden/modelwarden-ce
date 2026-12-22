//! Session replay store.
//!
//! A single daemon normally owns a log directory. Sidecars are opened with the
//! operating system's append semantics, so an individual serialized line is
//! never preceded by a userspace seek. Hydration skips torn lines left by an
//! interrupted or unusually short partial write.
//!
//! Persistence: when built via [`SessionReplayStore::persistent`], every
//! `append` also writes the entry as one JSONL line under
//! `{log_dir}/session-replay/session-replay-YYYY-MM-DD.jsonl` (best-effort;
//! I/O failures warn at most once per day). The sidecar directory + non-
//! `audit-` filenames keep it invisible to every flat `audit-*.jsonl` glob
//! consumer (audit hydration, load-more, retention pruning, replay scan,
//! search). Bodies arrive already redacted from the capture path; lines over
//! 256 KiB are truncated (bodies first, then tool-call arguments) with
//! `{"replay_truncated":true}` markers.

use crate::sensitive_file::{create_private_directory_tree, remove_protected_file};
use chrono::{Datelike, Local, NaiveDate};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc,
};
use uuid::Uuid;

use super::replay_reply;
use crate::config::session_replay::{DEFAULT_MAX_DISK_BYTES, DEFAULT_MAX_RECORD_BYTES};

const SIDECAR_DIR_NAME: &str = "session-replay";
const SIDECAR_FILE_PREFIX: &str = "session-replay-";
const SIDECAR_FILE_SUFFIX: &str = ".jsonl";
/// Per-entry sidecar cap ("Largest replay record", default 256 KiB, 0 = No limit): entries are serialized,
/// then bodies and finally tool-call arguments are replaced with truncation markers until the line fits.
/// Bounds worst-case daily files at roughly entries × cap.
const TRUNCATED_MARKER: &str = r#"{"replay_truncated":true}"#;
/// Prune-cutoff clamp: `retention_days` is user config and `NaiveDate`
/// arithmetic panics out-of-range; the clamp keeps a huge value from
/// preventing the proxy from booting.
const MAX_RETENTION_DAYS: u32 = 365_000;

mod disk;
pub mod history;
mod index;

#[cfg(test)]
mod storage_tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiskOperation {
    Read,
    Prune,
    Write,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ReplayDecision {
    Allow,
    Deny,
    Modified,
    JudgeUnavailable,
    Bypassed,
}

impl std::fmt::Display for ReplayDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Modified => "modified",
            Self::JudgeUnavailable => "judge_unavailable",
            Self::Bypassed => "bypassed",
        };
        f.write_str(label)
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct ReplayToolCall {
    pub name: String,
    pub arguments_redacted: serde_json::Value,
    pub decision: ReplayDecision,
    pub reason: Option<String>,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct ClientReplayCapture {
    pub wire_format: String,
    pub completion: String,
    pub response_bytes: u64,
    pub response_body_omitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_bypass_reason: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct ReplayEntry {
    pub id: Uuid,
    pub session_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<Uuid>,
    pub timestamp_ms: i64,
    pub endpoint: String,
    pub provider: String,
    pub model: String,
    pub request_body_redacted: serde_json::Value,
    pub response_body_redacted: serde_json::Value,
    pub tool_calls: Vec<ReplayToolCall>,
    pub status: String,
    pub latency_ms: u64,
    /// Wire format: e.g. "openai", "anthropic"
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub wire_format: String,
    /// Present only when capture observed the final client response boundary.
    /// Older entries retain their historical provider-side representation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_capture: Option<ClientReplayCapture>,
    /// Configured upstream provider entry name
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_provider_name: String,
    /// Model used upstream
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_model: String,
    /// Route key used for provider selection
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub route_model: String,
    /// How the served binding resolved the client's reasoning effort.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<super::ReasoningEffortResolution>,
}

/// Settings actually used by the store constructed at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayPersistenceSettings {
    pub directory: Option<PathBuf>,
    pub retention_days: u32,
    pub max_disk_bytes: u64,
    pub max_record_bytes: u64,
}

impl ReplayPersistenceSettings {
    pub fn pending_fields(
        &self,
        desired: &crate::config::session_replay::SessionReplayConfig,
        log_dir: &Path,
    ) -> Vec<&'static str> {
        let mut fields = Vec::new();
        // The record limit also bounds what is kept in memory, so it is active without persistence.
        if self.max_record_bytes != desired.max_record_bytes {
            fields.push("session_replay.max_record_bytes");
        }
        if self.directory.is_some() != desired.persist_enabled {
            fields.push("session_replay.persist_enabled");
        }
        // Inactive preferences do not affect the running store. Enabling
        // persistence applies its directory and retention together at restart.
        if desired.persist_enabled
            && let Some(directory) = &self.directory
        {
            if *directory != log_dir.join(SIDECAR_DIR_NAME) {
                fields.push("audit.log_dir");
            }
            if self.retention_days != desired.retention_days {
                fields.push("session_replay.retention_days");
            }
            if self.max_disk_bytes != desired.max_disk_bytes {
                fields.push("session_replay.max_disk_bytes");
            }
        }
        fields
    }
}

const REPLAY_ACTOR_QUEUE_CAPACITY: usize = 512;

fn effective_disk_budget(configured: u64) -> u64 {
    if configured == 0 {
        DEFAULT_MAX_DISK_BYTES
    } else {
        configured
    }
}

enum ReplayDiskCmd {
    Append {
        entry: Box<ReplayEntry>,
        max_record_bytes: u64,
        redact_keys: Vec<String>,
        dispatch: tracing::Dispatch,
        ack: Option<mpsc::SyncSender<()>>,
    },
    Reconfigure {
        dir: PathBuf,
        retention_days: u32,
        max_disk_bytes: u64,
    },
    Flush(mpsc::SyncSender<()>),
}

/// Owned persistence job returned by [`SessionReplayStore::append_in_memory`]
/// so callers can perform or enqueue sidecar disk persistence after dropping
/// `&mut SessionReplayStore` (and any enclosing `RwLock`).
pub struct ReplayDiskWriteJob {
    tx: mpsc::SyncSender<ReplayDiskCmd>,
    entry: Box<ReplayEntry>,
    max_record_bytes: u64,
    redact_keys: Vec<String>,
    dispatch: tracing::Dispatch,
    shared: Arc<ReplayDiskShared>,
}

impl ReplayDiskWriteJob {
    /// Deliver this job to the background persistence actor and wait until it
    /// has flushed and synced to disk.
    pub fn execute(self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        let cmd = ReplayDiskCmd::Append {
            entry: self.entry,
            max_record_bytes: self.max_record_bytes,
            redact_keys: self.redact_keys,
            dispatch: self.dispatch,
            ack: Some(ack_tx),
        };
        if self.tx.send(cmd).is_ok() {
            let _ = ack_rx.recv();
        }
    }

    /// Enqueue this job onto the bounded background persistence actor without
    /// blocking the Tokio async executor; sheds cleanly if the queue is full.
    fn enqueue_nonblocking(self) {
        let cmd = ReplayDiskCmd::Append {
            entry: self.entry,
            max_record_bytes: self.max_record_bytes,
            redact_keys: self.redact_keys,
            dispatch: self.dispatch,
            ack: None,
        };
        if self.tx.try_send(cmd).is_err() {
            self.shared.dropped_writes.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                "session replay: background writer queue full; shedding sidecar persistence for capture"
            );
        }
    }
}

struct ReplayDiskShared {
    disk_budget_refused: AtomicBool,
    dropped_writes: AtomicU64,
    #[cfg(test)]
    storage_failures: std::sync::Mutex<Vec<(DiskOperation, std::io::ErrorKind, String)>>,
}

impl ReplayDiskShared {
    fn new() -> Self {
        Self {
            disk_budget_refused: AtomicBool::new(false),
            dropped_writes: AtomicU64::new(0),
            #[cfg(test)]
            storage_failures: std::sync::Mutex::new(Vec::new()),
        }
    }
}

/// Bounded off-executor background writer for Tier-3 session replay sidecars
/// (Antinomy #012 Bug 9). Maintains a cached file inventory and byte totals so
/// steady-state appends never call `disk::inventory()` under the store lock.
struct ReplayDiskActor {
    tx: Option<mpsc::SyncSender<ReplayDiskCmd>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

struct ReplayActorState {
    dir: PathBuf,
    retention_days: u32,
    max_disk_bytes: u64,
    cached_inventory: Option<(NaiveDate, disk::Inventory)>,
    last_prune_day: Option<u32>,
    warn_day: Option<u32>,
    error_days: [Option<u32>; 3],
    shared: Arc<ReplayDiskShared>,
}

impl ReplayDiskActor {
    fn spawn(state: ReplayActorState) -> Self {
        let (tx, rx) = mpsc::sync_channel::<ReplayDiskCmd>(REPLAY_ACTOR_QUEUE_CAPACITY);
        let thread = std::thread::Builder::new()
            .name("mw-session-replay-disk".into())
            .spawn(move || Self::worker_loop(state, rx))
            .ok();
        Self {
            tx: Some(tx),
            thread,
        }
    }

    fn worker_loop(mut state: ReplayActorState, rx: mpsc::Receiver<ReplayDiskCmd>) {
        while let Ok(cmd) = rx.recv() {
            match cmd {
                ReplayDiskCmd::Append {
                    entry,
                    max_record_bytes,
                    redact_keys,
                    dispatch,
                    ack,
                } => {
                    tracing::dispatcher::with_default(&dispatch, || {
                        state.persist_entry(&entry, max_record_bytes, &redact_keys);
                    });
                    if let Some(ack) = ack {
                        let _ = ack.send(());
                    }
                }
                ReplayDiskCmd::Reconfigure {
                    dir,
                    retention_days,
                    max_disk_bytes,
                } => {
                    state.dir = dir;
                    state.retention_days = retention_days;
                    state.max_disk_bytes = max_disk_bytes;
                    state.cached_inventory = None;
                    state.last_prune_day = None;
                }
                ReplayDiskCmd::Flush(ack) => {
                    let _ = ack.send(());
                }
            }
        }
    }

    fn flush(&self) {
        if let Some(tx) = &self.tx {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            if tx.send(ReplayDiskCmd::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
        }
    }
}

impl Drop for ReplayDiskActor {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl ReplayActorState {
    fn persist_entry(
        &mut self,
        entry: &ReplayEntry,
        max_record_bytes: u64,
        redact_keys: &[String],
    ) {
        let today = Local::now().date_naive();
        let today_compact = SessionReplayStore::today_compact();
        let budget = effective_disk_budget(self.max_disk_bytes);
        if self.last_prune_day != Some(today_compact) {
            self.prune_directory(today);
            self.last_prune_day = Some(today_compact);
        }
        let line = SessionReplayStore::sidecar_line(entry, max_record_bytes, redact_keys);
        let mut record = line.into_bytes();
        record.push(b'\n');
        let bytes = record.len() as u64;

        let write = (|| -> std::io::Result<bool> {
            use std::io::Write as _;
            create_private_directory_tree(&self.dir)?;
            let needs_refresh = self
                .cached_inventory
                .as_ref()
                .is_none_or(|(day, _)| *day != today)
                || self.shared.disk_budget_refused.load(Ordering::Acquire);
            if needs_refresh {
                let inv = disk::inventory(&self.dir)?;
                self.cached_inventory = Some((today, inv));
            }
            let (_, inv) = self
                .cached_inventory
                .as_mut()
                .expect("cached inventory initialized");
            let path = disk::append_path(&self.dir, today, bytes, budget, &inv.files)?;
            if !disk::reserve(inv, today, budget, bytes, Some(&path))? {
                return Ok(false);
            }
            let mut file = disk::open_append(&path)?;
            file.write_all(&record)?;
            file.flush()?;
            file.sync_data()?;
            if let Some(existing) = inv.files.iter_mut().find(|f| f.path == path) {
                existing.bytes = existing.bytes.saturating_add(bytes);
            } else if let Some((date, sequence)) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(disk::parse_name)
            {
                inv.files.push(disk::Sidecar {
                    date,
                    sequence,
                    path,
                    bytes,
                });
                inv.files.sort_by(|a, b| {
                    (a.date, a.sequence, &a.path).cmp(&(b.date, b.sequence, &b.path))
                });
            }
            Ok(true)
        })();

        match write {
            Ok(true) => self
                .shared
                .disk_budget_refused
                .store(false, Ordering::Release),
            Ok(false) => {
                self.shared
                    .disk_budget_refused
                    .store(true, Ordering::Release);
                SessionReplayStore::warn_once(
                    &mut self.warn_day,
                    "session replay: disk budget prevented persistence; capture remains in memory",
                );
            }
            Err(error) => {
                self.cached_inventory = None;
                self.report_storage_error(DiskOperation::Write, &error);
            }
        }
    }

    fn prune_directory(&mut self, today: NaiveDate) {
        let budget = effective_disk_budget(self.max_disk_bytes);
        let result = (|| -> std::io::Result<(bool, disk::Inventory)> {
            let inventory = disk::inventory(&self.dir)?;
            if let Some(newest) = inventory.files.last() {
                self.prune_old_sidecars(&inventory.files, today, newest.date);
            }
            let mut retained = disk::inventory(&self.dir)?;
            let ok = disk::reserve(&mut retained, today, budget, 0, None)?;
            Ok((ok, retained))
        })();
        match result {
            Ok((true, retained)) => {
                self.cached_inventory = Some((today, retained));
            }
            Ok((false, retained)) => {
                self.cached_inventory = Some((today, retained));
                self.shared
                    .disk_budget_refused
                    .store(true, Ordering::Release);
                SessionReplayStore::warn_once(
                    &mut self.warn_day,
                    "session replay: disk budget could not be met without removing protected or unrelated history",
                );
            }
            Err(error) => {
                self.cached_inventory = None;
                self.report_storage_error(DiskOperation::Prune, &error);
            }
        }
    }

    fn prune_old_sidecars(
        &mut self,
        sidecars: &[disk::Sidecar],
        today: NaiveDate,
        newest_date: NaiveDate,
    ) {
        if newest_date > today {
            SessionReplayStore::warn_once(
                &mut self.warn_day,
                "session replay: newest sidecar is dated in the future; skipping retention prune",
            );
            return;
        }
        let retention = u64::from(self.retention_days.min(MAX_RETENTION_DAYS));
        let Some(cutoff) = today.checked_sub_days(chrono::Days::new(retention)) else {
            return;
        };
        for file in sidecars {
            let path = &file.path;
            if file.date < cutoff
                && let Err(error) = remove_protected_file(path)
            {
                let error = std::io::Error::new(error.kind(), error.to_string());
                self.report_storage_error(DiskOperation::Prune, &error);
            }
        }
    }

    fn report_storage_error(&mut self, operation: DiskOperation, error: &std::io::Error) {
        #[cfg(test)]
        self.shared
            .storage_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((operation, error.kind(), error.to_string()));
        let kind = error.kind();
        let today = SessionReplayStore::today_compact();
        let slot = &mut self.error_days[operation as usize];
        if *slot == Some(today) {
            return;
        }
        *slot = Some(today);
        match operation {
            DiskOperation::Read => {
                tracing::error!(error_kind = ?kind, "Replay retained history could not be read.")
            }
            DiskOperation::Prune => {
                tracing::error!(error_kind = ?kind, "Replay disk cleanup failed.")
            }
            DiskOperation::Write => {
                tracing::error!(error_kind = ?kind, "Replay disk write failed.")
            }
        }
    }
}

pub struct SessionReplayStore {
    /// A request-local handoff forwards evaluated metadata to a final-response
    /// capture without writing an intermediate or duplicate history entry.
    handoff: Option<Box<dyn Fn(ReplayEntry) + Send + Sync>>,
    inner: VecDeque<ReplayEntry>,
    max_capacity: usize,
    /// `Some` = write sidecars + hydrate at construction; `None` = pure
    /// in-memory (the historic behavior, used by tests and safe fallbacks).
    persist_dir: Option<PathBuf>,
    retention_days: u32,
    max_disk_bytes: u64,
    /// "Largest replay record" in bytes; 0 = No limit (see `with_record_limit`).
    max_record_bytes: u64,
    /// Configured redaction keys for a derived, assembled reply (built-in names and secret patterns always apply).
    redact_keys: Vec<String>,
    /// Compact yyyymmdd of the last persistence-warning emit (warn-once/day).
    warn_day: Option<u32>,
    error_days: [Option<u32>; 3],
    shared: Arc<ReplayDiskShared>,
    disk_actor: Option<ReplayDiskActor>,
    /// Corrupt history records skipped while hydrating, across every file read.
    #[cfg(test)]
    malformed_skipped: usize,
}

impl SessionReplayStore {
    pub fn new() -> Self {
        Self {
            handoff: None,
            inner: VecDeque::new(),
            max_capacity: 500,
            persist_dir: None,
            retention_days: 7,
            max_disk_bytes: DEFAULT_MAX_DISK_BYTES,
            max_record_bytes: DEFAULT_MAX_RECORD_BYTES,
            redact_keys: Vec::new(),
            warn_day: None,
            error_days: [None; 3],
            shared: Arc::new(ReplayDiskShared::new()),
            disk_actor: None,
            #[cfg(test)]
            malformed_skipped: 0,
        }
    }

    pub fn with_capacity(max_capacity: usize) -> Self {
        Self {
            handoff: None,
            inner: VecDeque::new(),
            max_capacity,
            persist_dir: None,
            retention_days: 7,
            max_disk_bytes: DEFAULT_MAX_DISK_BYTES,
            max_record_bytes: DEFAULT_MAX_RECORD_BYTES,
            redact_keys: Vec::new(),
            warn_day: None,
            error_days: [None; 3],
            shared: Arc::new(ReplayDiskShared::new()),
            disk_actor: None,
            #[cfg(test)]
            malformed_skipped: 0,
        }
    }

    /// Persisting store: hydrates the newest `max_capacity` entries from
    /// `{log_dir}/session-replay/` sidecars (pruning files older than
    /// `retention_days` first) and persists every subsequent `append` via a
    /// bounded background actor.
    pub fn persistent(log_dir: &Path, retention_days: u32) -> Self {
        Self::persistent_with_budget(log_dir, retention_days, DEFAULT_MAX_DISK_BYTES)
    }

    pub fn persistent_with_budget(
        log_dir: &Path,
        retention_days: u32,
        max_disk_bytes: u64,
    ) -> Self {
        let mut store = Self {
            handoff: None,
            inner: VecDeque::new(),
            max_capacity: 500,
            persist_dir: Some(log_dir.join(SIDECAR_DIR_NAME)),
            retention_days,
            max_disk_bytes,
            max_record_bytes: DEFAULT_MAX_RECORD_BYTES,
            redact_keys: Vec::new(),
            warn_day: None,
            error_days: [None; 3],
            shared: Arc::new(ReplayDiskShared::new()),
            disk_actor: None,
            #[cfg(test)]
            malformed_skipped: 0,
        };
        store.hydrate_and_prune();
        store
    }

    /// Block until all previously enqueued replay sidecar writes have flushed.
    pub fn flush_persistence(&self) {
        if let Some(actor) = &self.disk_actor {
            actor.flush();
        }
    }

    /// Number of sidecar writes shed under async queue backpressure.
    pub fn dropped_disk_writes(&self) -> u64 {
        self.shared.dropped_writes.load(Ordering::Relaxed)
    }

    /// Sets the "Largest replay record" (0 = No limit). Like retention it is fixed for the store's life,
    /// so a changed setting applies at the next restart.
    pub fn with_record_limit(mut self, max_record_bytes: u64) -> Self {
        self.max_record_bytes = max_record_bytes;
        self
    }

    /// The configured redaction keys an assembled reply is redacted with again before it reaches disk.
    pub fn with_redact_keys(mut self, redact_keys: Vec<String>) -> Self {
        self.redact_keys = redact_keys;
        self
    }

    /// Writers pass the live configured keys with each capture, so a changed
    /// key list reaches subsequent captures, sidecar persistence, and retained
    /// non-`client_capture` ring entries. Entries with `client_capture` set
    /// keep their in-memory payload byte-exact as originally captured (and are
    /// re-redacted when persisted to sidecars).
    pub fn use_redact_keys(&mut self, redact_keys: &[String]) {
        if self.redact_keys != redact_keys {
            self.redact_keys = redact_keys.to_vec();
            for entry in &mut self.inner {
                if entry.client_capture.is_some() {
                    continue;
                }
                entry.request_body_redacted =
                    crate::redaction::redact_json(&entry.request_body_redacted, &self.redact_keys);
                entry.response_body_redacted =
                    crate::redaction::redact_json(&entry.response_body_redacted, &self.redact_keys);
                for tool_call in &mut entry.tool_calls {
                    tool_call.arguments_redacted = crate::redaction::redact_json(
                        &tool_call.arguments_redacted,
                        &self.redact_keys,
                    );
                }
            }
        }
    }

    /// Hot-apply updated `session_replay` and `audit.log_dir` configuration at runtime.
    pub fn apply_runtime_config(
        &mut self,
        config: &crate::config::session_replay::SessionReplayConfig,
        log_dir: &Path,
    ) {
        let next_dir = if config.persist_enabled {
            Some(log_dir.join(SIDECAR_DIR_NAME))
        } else {
            None
        };
        let storage_changed = self.persist_dir != next_dir
            || self.retention_days != config.retention_days
            || self.max_disk_bytes != config.max_disk_bytes;
        self.persist_dir = next_dir;
        self.retention_days = config.retention_days;
        self.max_disk_bytes = config.max_disk_bytes;
        self.max_record_bytes = config.max_record_bytes;
        if storage_changed {
            match self.persist_dir.clone() {
                Some(dir) => {
                    if let Some(tx) = self.disk_actor.as_ref().and_then(|a| a.tx.as_ref()) {
                        let _ = tx.try_send(ReplayDiskCmd::Reconfigure {
                            dir,
                            retention_days: self.retention_days,
                            max_disk_bytes: self.max_disk_bytes,
                        });
                    } else {
                        self.disk_actor = Some(ReplayDiskActor::spawn(ReplayActorState {
                            dir,
                            retention_days: self.retention_days,
                            max_disk_bytes: self.max_disk_bytes,
                            cached_inventory: None,
                            last_prune_day: None,
                            warn_day: self.warn_day,
                            error_days: self.error_days,
                            shared: Arc::clone(&self.shared),
                        }));
                    }
                }
                None => {
                    if let Some(old_actor) = self.disk_actor.take() {
                        // Drop/join the disk worker off the lock holder's thread
                        // so hot reload never stalls the async executor (R16-B-2).
                        let _ = std::thread::Builder::new()
                            .name("mw-replay-drop".into())
                            .spawn(move || drop(old_actor));
                    }
                    self.shared
                        .disk_budget_refused
                        .store(false, Ordering::Release);
                }
            }
        }
    }

    /// The running "Largest replay record" in bytes; 0 = No limit.
    pub fn max_record_bytes(&self) -> u64 {
        self.max_record_bytes
    }

    pub fn is_persistent(&self) -> bool {
        self.persist_dir.is_some()
    }

    /// True while the disk budget keeps the newest captures off disk: a
    /// record larger than the budget, files in the Replay folder that are not
    /// Replay history, or history dated in the future.
    pub fn disk_budget_refused(&self) -> bool {
        self.shared.disk_budget_refused.load(Ordering::Acquire)
    }

    /// Every storage failure this store observed, oldest first — including the
    /// ones the once-a-day latches kept out of the log.
    #[cfg(test)]
    fn storage_failures(&self) -> Vec<(DiskOperation, std::io::ErrorKind, String)> {
        self.shared
            .storage_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Corrupt history records skipped while hydrating across every file read.
    #[cfg(test)]
    fn malformed_skipped(&self) -> usize {
        self.malformed_skipped
    }

    pub fn persistence_settings(&self) -> ReplayPersistenceSettings {
        ReplayPersistenceSettings {
            directory: self.persist_dir.clone(),
            retention_days: self.retention_days,
            max_disk_bytes: self.max_disk_bytes,
            max_record_bytes: self.max_record_bytes,
        }
    }

    /// Record an entry synchronously into memory and return an owned disk write job
    /// that can be run after dropping `&mut self` (and any enclosing `RwLock`).
    pub fn append_in_memory(&mut self, entry: ReplayEntry) -> Option<ReplayDiskWriteJob> {
        if let Some(handoff) = &self.handoff {
            handoff(entry);
            return None;
        }
        // Enforce `max_record_bytes` in memory when disk persistence is disabled
        // (R16-C-1) so oversized captures cannot blow up RAM without a store.
        let entry = if self.disk_actor.is_none() && self.max_record_bytes > 0 {
            Self::bound_entry_in_memory(entry, self.max_record_bytes, &self.redact_keys)
        } else {
            entry
        };
        if self.inner.len() >= self.max_capacity {
            self.inner.pop_front();
        }
        self.inner.push_back(entry.clone());
        let tx = self.disk_actor.as_ref()?.tx.as_ref()?.clone();
        Some(ReplayDiskWriteJob {
            tx,
            entry: Box::new(entry),
            max_record_bytes: self.max_record_bytes,
            redact_keys: self.redact_keys.clone(),
            dispatch: tracing::dispatcher::get_default(Clone::clone),
            shared: Arc::clone(&self.shared),
        })
    }

    fn bound_entry_in_memory(
        mut entry: ReplayEntry,
        max_record_bytes: u64,
        redact_keys: &[String],
    ) -> ReplayEntry {
        if max_record_bytes == 0 {
            return entry;
        }
        let limit = usize::try_from(max_record_bytes).unwrap_or(usize::MAX);
        let serialized_len = serde_json::to_vec(&entry).map(|v| v.len()).unwrap_or(0);
        if serialized_len <= limit {
            return entry;
        }
        let bounded = Self::sidecar_line(&entry, max_record_bytes, redact_keys);
        if let Ok(parsed) = serde_json::from_str::<ReplayEntry>(&bounded) {
            return parsed;
        }
        let marker: serde_json::Value =
            serde_json::from_str(TRUNCATED_MARKER).unwrap_or(serde_json::Value::Null);
        entry.request_body_redacted = marker.clone();
        entry.response_body_redacted = marker.clone();
        if let Some(capture) = &mut entry.client_capture {
            capture.response_body_omitted = true;
        }
        for tool_call in &mut entry.tool_calls {
            tool_call.arguments_redacted = marker.clone();
        }
        entry
    }

    /// Non-blocking async capture path: mutates only the in-memory ring under
    /// `store.write().await` and forwards sidecar persistence to the bounded
    /// background actor outside the lock.
    pub async fn append_async(
        store: &tokio::sync::RwLock<Self>,
        entry: ReplayEntry,
        redact_keys: &[String],
    ) {
        let job = {
            let mut guard = store.write().await;
            guard.use_redact_keys(redact_keys);
            guard.append_in_memory(entry)
        };
        if let Some(job) = job {
            if tokio::runtime::Handle::try_current().is_ok() {
                job.enqueue_nonblocking();
            } else {
                job.execute();
            }
        }
    }

    pub fn append(&mut self, entry: ReplayEntry) {
        if let Some(job) = self.append_in_memory(entry) {
            if tokio::runtime::Handle::try_current().is_ok() {
                job.enqueue_nonblocking();
            } else {
                job.execute();
            }
        }
    }

    pub fn list_sessions_owned(&self, start: usize, limit: usize) -> Vec<ReplayEntry> {
        self.inner
            .iter()
            .rev()
            .skip(start)
            .take(limit)
            .cloned()
            .collect()
    }

    /// This store must remain request-local; it neither retains nor persists
    /// intermediate entries. The receiver owns final publication.
    pub fn handoff(receiver: impl Fn(ReplayEntry) + Send + Sync + 'static) -> Self {
        let mut store = Self::with_capacity(1);
        store.handoff = Some(Box::new(receiver));
        store
    }

    pub fn is_handoff(&self) -> bool {
        self.handoff.is_some()
    }

    /// Brief owned snapshot; run its synchronous history operations outside
    /// the store lock and off the asynchronous executor, after entitlement checks.
    pub fn history_snapshot(&self) -> history::ReplayHistorySnapshot {
        history::ReplayHistorySnapshot::new(
            self.list_sessions_owned(0, self.len()),
            self.persist_dir.clone(),
        )
    }

    pub fn get_session_owned(&self, id: Uuid) -> Option<ReplayEntry> {
        self.inner.iter().find(|e| e.id == id).cloned()
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    fn today_compact() -> u32 {
        let today = Local::now().date_naive();
        (today.year() as u32) * 10_000 + (today.month0() + 1) * 100 + today.day()
    }

    #[cfg(test)]
    fn sidecar_path(dir: &Path, date: NaiveDate) -> PathBuf {
        dir.join(format!(
            "{SIDECAR_FILE_PREFIX}{}{SIDECAR_FILE_SUFFIX}",
            date.format("%Y-%m-%d")
        ))
    }

    /// Boot-time (constructor) hydration + retention prune. Spawns the bounded
    /// background writer actor with the hydrated inventory so live appends
    /// never scan the directory or do disk I/O under the store lock.
    fn hydrate_and_prune(&mut self) {
        let Some(dir) = self.persist_dir.clone() else {
            return;
        };
        let today = Local::now().date_naive();
        let today_compact = Self::today_compact();
        let mut actor_state = ReplayActorState {
            dir: dir.clone(),
            retention_days: self.retention_days,
            max_disk_bytes: self.max_disk_bytes,
            cached_inventory: None,
            last_prune_day: Some(today_compact),
            warn_day: self.warn_day,
            error_days: self.error_days,
            shared: Arc::clone(&self.shared),
        };
        actor_state.prune_directory(today);
        let inventory = match actor_state.cached_inventory.as_ref() {
            Some((_, inv)) => Some(inv.files.clone()),
            None => match disk::inventory(&dir) {
                Ok(inv) => {
                    let files = inv.files.clone();
                    actor_state.cached_inventory = Some((today, inv));
                    Some(files)
                }
                Err(error) => {
                    self.report_storage_error(DiskOperation::Read, &error);
                    None
                }
            },
        };
        if let Some(files) = inventory {
            let mut newest_first = Vec::new();
            for file in files.iter().rev() {
                // Keep only a bounded tail from each file, read backwards from EOF
                // so boot hydration never forward-scans multi-hundred-MiB sidecars.
                let remaining = self.max_capacity.saturating_sub(newest_first.len());
                if remaining == 0 {
                    break;
                }
                match disk::read_tail_entries(&file.path, remaining) {
                    Ok((tail_newest_first, summary)) => {
                        #[cfg(test)]
                        {
                            self.malformed_skipped += summary.malformed;
                        }
                        if summary.malformed > 0 {
                            Self::warn_once(
                                &mut self.warn_day,
                                "session replay: corrupt history records were skipped",
                            );
                        }
                        newest_first.extend(tail_newest_first);
                    }
                    Err(error) => self.report_storage_error(DiskOperation::Read, &error),
                }
            }
            self.inner = newest_first.into_iter().rev().collect();
        }
        actor_state.warn_day = self.warn_day;
        self.disk_actor = Some(ReplayDiskActor::spawn(actor_state));
    }

    /// Fits one record to the record limit (0 = No limit), keeping as much as fits, in this order:
    /// 1. the whole record;
    /// 2. the request and an assembled reply (derived, redacted again, bounded: see `replay_reply::assemble`);
    /// 3. the reply as stored, without the request;
    /// 4. an assembled reply without the request;
    /// 5. neither body, then neither tool-call arguments.
    ///
    /// Memory keeps the record exactly as captured, so a client capture's reply stays its byte-exact receipt there.
    /// After step 5 the bound practically holds; an oversized line is written anyway (best effort).
    fn sidecar_line(entry: &ReplayEntry, max_record_bytes: u64, redact_keys: &[String]) -> String {
        let limit = usize::try_from(max_record_bytes).unwrap_or(usize::MAX);
        let mut serialized = serde_json::to_string(entry).unwrap_or_default();
        if max_record_bytes == 0 || serialized.len() <= limit {
            return serialized;
        }
        let marker =
            || serde_json::from_str::<serde_json::Value>(TRUNCATED_MARKER).unwrap_or_default();
        let fits = |candidate: &ReplayEntry| {
            serde_json::to_string(candidate)
                .ok()
                .filter(|line| line.len() <= limit)
        };
        // The assembled reply may use what the rest of the record leaves of the limit.
        let with_assembled = |mut candidate: ReplayEntry| {
            candidate.response_body_redacted = marker();
            if let Some(capture) = &mut candidate.client_capture {
                capture.response_body_omitted = true;
            }
            let rest = serde_json::to_string(&candidate).ok()?.len();
            let room = limit
                .checked_sub(rest)?
                .saturating_add(TRUNCATED_MARKER.len());
            candidate.response_body_redacted =
                replay_reply::assemble(&entry.response_body_redacted, redact_keys, room)?;
            fits(&candidate)
        };
        if let Some(line) = with_assembled(entry.clone()) {
            return line;
        }
        let mut candidate = entry.clone();
        candidate.request_body_redacted = marker();
        if let Some(line) = fits(&candidate) {
            return line;
        }
        if let Some(line) = with_assembled(candidate.clone()) {
            return line;
        }
        candidate.response_body_redacted = marker();
        if let Some(capture) = &mut candidate.client_capture {
            capture.response_body_omitted = true;
        }
        serialized = serde_json::to_string(&candidate).unwrap_or_default();
        if serialized.len() > limit {
            for tool_call in &mut candidate.tool_calls {
                tool_call.arguments_redacted =
                    serde_json::from_str(TRUNCATED_MARKER).unwrap_or_default();
            }
            serialized = serde_json::to_string(&candidate).unwrap_or_default();
        }
        serialized
    }

    fn report_storage_error(&mut self, operation: DiskOperation, error: &std::io::Error) {
        #[cfg(test)]
        self.shared
            .storage_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((operation, error.kind(), error.to_string()));
        let kind = error.kind();
        let today = Self::today_compact();
        let slot = &mut self.error_days[operation as usize];
        if *slot == Some(today) {
            return;
        }
        *slot = Some(today);
        match operation {
            DiskOperation::Read => {
                tracing::error!(error_kind = ?kind, "Replay retained history could not be read.")
            }
            DiskOperation::Prune => {
                tracing::error!(error_kind = ?kind, "Replay disk cleanup failed.")
            }
            DiskOperation::Write => {
                tracing::error!(error_kind = ?kind, "Replay disk write failed.")
            }
        }
    }

    fn warn_once(warn_day: &mut Option<u32>, message: &str) {
        let today_compact = Self::today_compact();
        if *warn_day != Some(today_compact) {
            tracing::warn!("{message}");
            *warn_day = Some(today_compact);
        }
    }
}

impl Default for SessionReplayStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sensitive_file::create_private_directory;

    #[test]
    fn inactive_replay_preferences_only_require_restart_when_enabling() {
        use crate::config::session_replay::SessionReplayConfig;
        let active = SessionReplayStore::new().persistence_settings();
        let mut desired = SessionReplayConfig {
            persist_enabled: false,
            retention_days: 0,
            max_disk_bytes: DEFAULT_MAX_DISK_BYTES,
            max_record_bytes: DEFAULT_MAX_RECORD_BYTES,
        };
        assert!(
            active
                .pending_fields(&desired, Path::new("new-root"))
                .is_empty()
        );
        desired.persist_enabled = true;
        assert_eq!(
            active.pending_fields(&desired, Path::new("new-root")),
            vec!["session_replay.persist_enabled"]
        );
        let disk = ReplayPersistenceSettings {
            directory: Some(PathBuf::from("root/session-replay")),
            retention_days: 7,
            max_disk_bytes: DEFAULT_MAX_DISK_BYTES,
            max_record_bytes: DEFAULT_MAX_RECORD_BYTES,
        };
        desired.persist_enabled = false;
        assert_eq!(
            disk.pending_fields(&desired, Path::new("different")),
            vec!["session_replay.persist_enabled"]
        );
        desired.persist_enabled = true;
        desired.retention_days = 7;
        assert!(disk.pending_fields(&desired, Path::new("root")).is_empty());
    }

    #[test]
    fn a_changed_record_limit_waits_for_restart_with_or_without_persistence() {
        use crate::config::session_replay::SessionReplayConfig;
        let mut desired = SessionReplayConfig::default();
        let memory = SessionReplayStore::new().persistence_settings();
        assert!(
            memory
                .pending_fields(&desired, Path::new("root"))
                .is_empty()
        );
        desired.max_record_bytes = 0;
        assert_eq!(
            memory.pending_fields(&desired, Path::new("root")),
            vec!["session_replay.max_record_bytes"]
        );
        let running = SessionReplayStore::new()
            .with_record_limit(0)
            .persistence_settings();
        assert!(
            running
                .pending_fields(&desired, Path::new("root"))
                .is_empty()
        );
    }

    pub(super) fn sample_entry(id: u64) -> ReplayEntry {
        ReplayEntry {
            reasoning_effort: None,
            id: Uuid::from_u64_pair(0, id),
            session_id: format!("session_{}", id),
            trace_id: None,
            timestamp_ms: 1000 + id as i64,
            endpoint: "/v1/chat/completions".to_string(),
            provider: "openai".to_string(),
            model: "gpt-4".to_string(),
            client_capture: None,
            request_body_redacted: serde_json::json!({"messages": [{"role": "user", "content": "hello"}]}),
            response_body_redacted: serde_json::json!({"choices": [{"message": {"content": "hi"}}]}),
            tool_calls: vec![],
            status: "success".to_string(),
            latency_ms: 500 + id,
            wire_format: "openai".to_string(),
            upstream_provider_name: "my-openai".to_string(),
            upstream_model: "gpt-4".to_string(),
            route_model: "gpt-4".to_string(),
        }
    }

    fn sample_entry_with_tool_calls(id: u64) -> ReplayEntry {
        ReplayEntry {
            tool_calls: vec![
                ReplayToolCall {
                    name: "bash".to_string(),
                    arguments_redacted: serde_json::json!({"command": "ls"}),
                    decision: ReplayDecision::Allow,
                    reason: None,
                    latency_ms: 100,
                },
                ReplayToolCall {
                    name: "write_file".to_string(),
                    arguments_redacted: serde_json::json!({"path": "/tmp/test.txt"}),
                    decision: ReplayDecision::Deny,
                    reason: Some("path /tmp/test.txt is not in trusted directories".to_string()),
                    latency_ms: 50,
                },
            ],
            ..sample_entry(id)
        }
    }

    #[test]
    fn test_append_and_list() {
        let mut store = SessionReplayStore::new();
        store.append(sample_entry(1));
        store.append(sample_entry(2));
        store.append(sample_entry(3));

        let list = store.list_sessions_owned(0, 10);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].session_id, "session_3");
        assert_eq!(list[2].session_id, "session_1");
    }

    #[test]
    fn test_get_session() {
        let mut store = SessionReplayStore::new();
        let entry = sample_entry(42);
        let id = entry.id;
        store.append(entry);

        let retrieved = store.get_session_owned(id);
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().session_id, "session_42");
    }

    #[test]
    fn test_owned_accessors_clone_entries() {
        let mut store = SessionReplayStore::new();
        let entry = sample_entry_with_tool_calls(42);
        let id = entry.id;
        store.append(entry.clone());

        assert_eq!(store.get_session_owned(id), Some(entry.clone()));
        assert_eq!(store.list_sessions_owned(0, 10), vec![entry]);
    }

    #[test]
    fn test_get_nonexistent() {
        let store = SessionReplayStore::new();
        assert!(
            store
                .get_session_owned(Uuid::from_u64_pair(0, 999))
                .is_none()
        );
    }

    #[test]
    fn test_capacity_eviction() {
        let mut store = SessionReplayStore::with_capacity(2);
        let id1 = Uuid::from_u64_pair(0, 1);
        let id2 = Uuid::from_u64_pair(0, 2);
        let id3 = Uuid::from_u64_pair(0, 3);
        store.append(sample_entry(1));
        store.append(sample_entry(2));
        store.append(sample_entry(3));

        assert!(store.get_session_owned(id1).is_none());
        assert!(store.get_session_owned(id2).is_some());
        assert!(store.get_session_owned(id3).is_some());
    }

    #[test]
    fn test_empty_store() {
        let store = SessionReplayStore::new();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert!(store.list_sessions_owned(0, 10).is_empty());
    }

    #[test]
    fn test_tool_call_decision() {
        let mut store = SessionReplayStore::new();
        let entry = sample_entry_with_tool_calls(1);
        let id = entry.id;
        store.append(entry);

        let retrieved = store.get_session_owned(id).unwrap();
        assert_eq!(retrieved.tool_calls.len(), 2);
        assert_eq!(retrieved.tool_calls[0].decision, ReplayDecision::Allow);
        assert_eq!(retrieved.tool_calls[1].decision, ReplayDecision::Deny);
        assert_eq!(
            retrieved.tool_calls[1].reason.as_deref(),
            Some("path /tmp/test.txt is not in trusted directories")
        );
    }

    #[test]
    fn test_append_501_entries_evicts_oldest() {
        let mut store = SessionReplayStore::with_capacity(500);
        let first_id = Uuid::from_u64_pair(0, 1);
        let last_id = Uuid::from_u64_pair(0, 501);
        for i in 1..=501 {
            store.append(sample_entry(i));
        }
        assert_eq!(store.len(), 500);
        assert!(store.get_session_owned(first_id).is_none());
        assert!(store.get_session_owned(last_id).is_some());
    }

    #[test]
    fn test_entry_roundtrip_serialization() {
        let entry = sample_entry_with_tool_calls(1);
        let json = serde_json::to_value(&entry).unwrap();
        let deserialized: ReplayEntry = serde_json::from_value(json).unwrap();
        assert_eq!(deserialized.session_id, "session_1");
        assert_eq!(deserialized.tool_calls.len(), 2);
        assert_eq!(deserialized.tool_calls[0].decision, ReplayDecision::Allow);
        assert_eq!(deserialized.tool_calls[1].decision, ReplayDecision::Deny);
    }

    #[test]
    fn test_replay_display_matches_serde() {
        for (variant, expected) in [
            (ReplayDecision::Allow, "allow"),
            (ReplayDecision::Deny, "deny"),
            (ReplayDecision::Modified, "modified"),
            (ReplayDecision::JudgeUnavailable, "judge_unavailable"),
            (ReplayDecision::Bypassed, "bypassed"),
        ] {
            let display = variant.to_string();
            let serialized = serde_json::to_value(&variant).unwrap();
            let serde_str = serialized.as_str().unwrap().to_string();
            assert_eq!(display, expected, "Display mismatch for {variant:?}");
            assert_eq!(serde_str, expected, "Serde mismatch for {variant:?}");
            assert_eq!(display, serde_str, "Display != serde for {variant:?}");
        }
    }

    #[test]
    fn test_list_pagination() {
        let mut store = SessionReplayStore::new();
        for i in 1..=10 {
            store.append(sample_entry(i));
        }

        let page1 = store.list_sessions_owned(0, 3);
        assert_eq!(page1.len(), 3);
        assert_eq!(page1[0].session_id, "session_10");
        assert_eq!(page1[2].session_id, "session_8");

        let page2 = store.list_sessions_owned(3, 3);
        assert_eq!(page2.len(), 3);
        assert_eq!(page2[0].session_id, "session_7");
        assert_eq!(page2[2].session_id, "session_5");

        let page3 = store.list_sessions_owned(9, 5);
        assert_eq!(page3.len(), 1);
        assert_eq!(page3[0].session_id, "session_1");
    }

    // ── persistence ──────────────────────────────────────────────────────

    mod persist_tests {
        use super::*;
        use std::io::Write as _;

        struct Fixture {
            #[allow(dead_code)]
            dir: tempfile::TempDir,
            log_dir: std::path::PathBuf,
            sidecar_dir: std::path::PathBuf,
        }

        impl Fixture {
            fn new(tag: &str) -> Self {
                let dir = crate::sensitive_file::private_test_tempdir().expect("tempdir");
                let log_dir = dir.path().join(format!("logs-{tag}"));
                let sidecar_dir = log_dir.join("session-replay");
                create_private_directory(&log_dir).expect("create private log dir");
                Self {
                    dir,
                    log_dir,
                    sidecar_dir,
                }
            }

            fn sidecar_path(&self, date: NaiveDate) -> std::path::PathBuf {
                SessionReplayStore::sidecar_path(&self.sidecar_dir, date)
            }

            fn write_sidecar(&self, date: NaiveDate, lines: &[String]) {
                create_private_directory(&self.sidecar_dir).expect("create sidecar dir");
                let mut bytes = Vec::new();
                for line in lines {
                    writeln!(bytes, "{line}").expect("encode line");
                }
                crate::sensitive_file::write_protected_file_sync(&self.sidecar_path(date), &bytes)
                    .expect("protected sidecar fixture");
            }

            fn sidecar_line_count(&self) -> usize {
                let mut total = 0usize;
                if let Ok(read_dir) = std::fs::read_dir(&self.sidecar_dir) {
                    for entry in read_dir.flatten() {
                        if let Ok(content) = std::fs::read_to_string(entry.path()) {
                            total += content.lines().filter(|l| !l.trim().is_empty()).count();
                        }
                    }
                }
                total
            }
        }

        fn entry_at(id: u64, timestamp_ms: i64) -> ReplayEntry {
            ReplayEntry {
                timestamp_ms,
                ..sample_entry(id)
            }
        }

        #[test]
        fn new_store_writes_nothing_and_is_not_persistent() {
            let fixture = Fixture::new("noop");
            let mut store = SessionReplayStore::new();
            assert!(!store.is_persistent());
            store.append(sample_entry(1));
            store.append(sample_entry(2));
            assert!(
                !fixture.sidecar_dir.exists(),
                "in-memory store must not touch disk"
            );
        }

        #[test]
        fn is_persistent_flag_reflects_constructor() {
            let fixture = Fixture::new("flag");
            let store = SessionReplayStore::persistent(&fixture.log_dir, 7);
            assert!(store.is_persistent());
        }

        #[test]
        fn append_persists_lines_and_hydrate_roundtrips() {
            let fixture = Fixture::new("roundtrip");
            let mut store = SessionReplayStore::persistent(&fixture.log_dir, 7);
            store.append(entry_at(1, 1_000));
            store.append(entry_at(2, 2_000));
            store.append(entry_at(3, 3_000));
            assert_eq!(store.len(), 3);

            let expected: Vec<ReplayEntry> = store.list_sessions_owned(0, 10);
            let rehydrated = SessionReplayStore::persistent(&fixture.log_dir, 7);
            assert_eq!(rehydrated.len(), 3);
            assert_eq!(rehydrated.list_sessions_owned(0, 10), expected);
            assert_eq!(
                rehydrated.list_sessions_owned(0, 10)[0].session_id,
                "session_3"
            );
        }

        #[test]
        fn hydration_caps_at_max_capacity_keeping_newest() {
            let fixture = Fixture::new("cap");
            let mut store = SessionReplayStore::persistent(&fixture.log_dir, 7);
            for id in 1..=505u64 {
                store.append(entry_at(id, id as i64));
            }
            assert_eq!(store.len(), 500);
            let rehydrated = SessionReplayStore::persistent(&fixture.log_dir, 7);
            assert_eq!(
                rehydrated.len(),
                500,
                "disk keeps all 505 lines; memory loads newest 500"
            );
            assert!(
                rehydrated
                    .get_session_owned(Uuid::from_u64_pair(0, 1))
                    .is_none()
            );
            assert!(
                rehydrated
                    .get_session_owned(Uuid::from_u64_pair(0, 505))
                    .is_some()
            );
        }

        #[test]
        fn corrupt_lines_are_skipped_but_valid_neighbors_load() {
            let fixture = Fixture::new("corrupt");
            let today = Local::now().date_naive();
            let good1 = serde_json::to_string(&entry_at(1, 1_000)).unwrap();
            let good2 = serde_json::to_string(&entry_at(2, 2_000)).unwrap();
            fixture.write_sidecar(today, &[good1, "{not json".to_string(), good2]);
            let store = SessionReplayStore::persistent(&fixture.log_dir, 7);
            assert_eq!(store.len(), 2);
            assert_eq!(store.list_sessions_owned(0, 10)[0].session_id, "session_2");
        }

        #[test]
        fn retention_prune_deletes_only_expired_sidecars() {
            let fixture = Fixture::new("prune");
            let today = Local::now().date_naive();
            let expired_date = today - chrono::Duration::days(30);
            let kept_date = today - chrono::Duration::days(1);
            let expired = serde_json::to_string(&entry_at(1, 1_000)).unwrap();
            let kept = serde_json::to_string(&entry_at(2, 2_000)).unwrap();
            fixture.write_sidecar(expired_date, &[expired]);
            fixture.write_sidecar(kept_date, &[kept]);
            let store = SessionReplayStore::persistent(&fixture.log_dir, 7);
            assert!(
                !fixture.sidecar_path(expired_date).exists(),
                "expired sidecar pruned"
            );
            assert!(
                fixture.sidecar_path(kept_date).exists(),
                "recent sidecar kept"
            );
            assert_eq!(store.len(), 1);
            assert_eq!(store.list_sessions_owned(0, 10)[0].session_id, "session_2");
        }

        #[test]
        fn clock_ahead_guard_skips_prune() {
            let fixture = Fixture::new("clockahead");
            let today = Local::now().date_naive();
            let future_date = today + chrono::Duration::days(10);
            let expired_date = today - chrono::Duration::days(30);
            let future = serde_json::to_string(&entry_at(1, 1_000)).unwrap();
            let expired = serde_json::to_string(&entry_at(2, 2_000)).unwrap();
            fixture.write_sidecar(future_date, &[future]);
            fixture.write_sidecar(expired_date, &[expired]);
            let _store = SessionReplayStore::persistent(&fixture.log_dir, 7);
            assert!(
                fixture.sidecar_path(expired_date).exists(),
                "future-dated sidecar means the clock is behind; prune must be skipped"
            );
        }

        #[test]
        fn unparseable_sidecar_names_are_ignored_and_kept() {
            let fixture = Fixture::new("unparseable");
            let today = Local::now().date_naive();
            let good = serde_json::to_string(&entry_at(1, 1_000)).unwrap();
            fixture.write_sidecar(today, &[good]);
            let junk_path = fixture.sidecar_dir.join("session-replay-garbage.jsonl");
            std::fs::write(&junk_path, "whatever").unwrap();
            let store = SessionReplayStore::persistent(&fixture.log_dir, 7);
            assert_eq!(store.len(), 1, "unparseable file never hydrated");
            assert!(junk_path.exists(), "unparseable file never pruned");
        }

        #[test]
        fn oversize_body_persists_truncated_and_hydrates() {
            let fixture = Fixture::new("bigbody");
            let mut entry = entry_at(1, 1_000);
            entry.request_body_redacted = serde_json::json!({
                "messages": [{"role": "user", "content": "x".repeat(600 * 1024)}]
            });
            let id = entry.id;
            let original = entry.clone();
            let mut store = SessionReplayStore::persistent(&fixture.log_dir, 7);
            store.append(entry);

            // In-memory keeps the full entry; the sidecar line is truncated.
            assert_eq!(store.get_session_owned(id), Some(original));
            let rehydrated = SessionReplayStore::persistent(&fixture.log_dir, 7);
            let loaded = rehydrated.get_session_owned(id).expect("hydrated entry");
            assert_eq!(
                loaded.request_body_redacted,
                serde_json::json!({"replay_truncated": true})
            );
            assert_eq!(loaded.tool_calls.len(), 0);
        }

        #[test]
        fn oversize_tool_args_persist_truncated_after_pass_two() {
            let fixture = Fixture::new("bigargs");
            let mut entry = entry_at(1, 1_000);
            entry.tool_calls = vec![ReplayToolCall {
                name: "write_file".to_string(),
                arguments_redacted: serde_json::json!({"content": "y".repeat(600 * 1024)}),
                decision: ReplayDecision::Allow,
                reason: None,
                latency_ms: 5,
            }];
            let id = entry.id;
            let original = entry.clone();
            let mut store = SessionReplayStore::persistent(&fixture.log_dir, 7);
            store.append(entry);

            assert_eq!(store.get_session_owned(id), Some(original));
            let rehydrated = SessionReplayStore::persistent(&fixture.log_dir, 7);
            let loaded = rehydrated.get_session_owned(id).expect("hydrated entry");
            assert_eq!(
                loaded.tool_calls[0].arguments_redacted,
                serde_json::json!({"replay_truncated": true})
            );
            assert_eq!(loaded.tool_calls[0].name, "write_file");
            assert_eq!(loaded.tool_calls[0].decision, ReplayDecision::Allow);
        }

        #[test]
        fn huge_retention_days_does_not_panic_construction() {
            let fixture = Fixture::new("hugeretention");
            let mut store = SessionReplayStore::persistent(&fixture.log_dir, u32::MAX);
            store.append(entry_at(1, 1_000));
            assert_eq!(store.len(), 1);
            assert_eq!(fixture.sidecar_line_count(), 1);
        }

        #[test]
        fn zero_retention_keeps_only_today() {
            let fixture = Fixture::new("zeroretention");
            let today = Local::now().date_naive();
            let yesterday = today - chrono::Duration::days(1);
            let today_line = serde_json::to_string(&entry_at(1, 1_000)).unwrap();
            let yesterday_line = serde_json::to_string(&entry_at(2, 2_000)).unwrap();
            fixture.write_sidecar(today, &[today_line]);
            fixture.write_sidecar(yesterday, &[yesterday_line]);
            let store = SessionReplayStore::persistent(&fixture.log_dir, 0);
            assert!(
                !fixture.sidecar_path(yesterday).exists(),
                "yesterday pruned at retention 0"
            );
            assert!(
                fixture.sidecar_path(today).exists(),
                "today kept at retention 0"
            );
            assert_eq!(store.len(), 1);
        }

        #[test]
        fn missing_sidecar_dir_yields_empty_store() {
            let fixture = Fixture::new("missing");
            let store = SessionReplayStore::persistent(&fixture.log_dir, 7);
            assert!(store.is_empty());
            assert!(
                !fixture.sidecar_dir.exists(),
                "hydration must not create the dir"
            );
        }
    }

    #[test]
    fn wave5_r16_c1_append_in_memory_enforces_max_record_bytes() {
        let mut store = SessionReplayStore::with_capacity(4).with_record_limit(512);
        let mut entry = sample_entry(1);
        let id = entry.id;
        entry.request_body_redacted = serde_json::json!({ "blob": "x".repeat(4_096) });
        entry.response_body_redacted = serde_json::json!({ "blob": "y".repeat(4_096) });
        assert!(store.append_in_memory(entry).is_none());
        let stored = store.get_session_owned(id).expect("stored");
        let len = serde_json::to_vec(&stored).unwrap().len();
        assert!(len <= 512, "in-memory record exceeded limit: {len}");
    }

    #[test]
    fn r42_a4_use_redact_keys_re_redacts_non_receipt_entries_only() {
        let mut store = SessionReplayStore::with_capacity(4);
        let mut plain = sample_entry(1);
        let plain_id = plain.id;
        plain.request_body_redacted = serde_json::json!({ "custom_tok": "secret-val-1" });
        plain.response_body_redacted = serde_json::json!({ "custom_tok": "secret-val-2" });
        store.append_in_memory(plain);

        let mut receipt = sample_entry(2);
        let receipt_id = receipt.id;
        receipt.client_capture = Some(ClientReplayCapture {
            wire_format: "openai".into(),
            completion: "complete".into(),
            response_bytes: 28,
            response_body_omitted: false,
            safety_bypass_reason: None,
        });
        receipt.response_body_redacted = serde_json::json!({ "custom_tok": "exact-receipt" });
        store.append_in_memory(receipt);

        store.use_redact_keys(&["custom_tok".into()]);
        let stored_plain = store.get_session_owned(plain_id).expect("plain entry");
        assert!(
            !stored_plain
                .request_body_redacted
                .to_string()
                .contains("secret-val-1")
        );
        assert!(
            !stored_plain
                .response_body_redacted
                .to_string()
                .contains("secret-val-2")
        );
        let stored_receipt = store.get_session_owned(receipt_id).expect("receipt entry");
        assert_eq!(
            stored_receipt.response_body_redacted["custom_tok"],
            "exact-receipt"
        );
    }
}
