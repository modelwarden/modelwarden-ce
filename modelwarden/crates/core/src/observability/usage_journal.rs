//! Bounded, best-effort persistence for the usage records behind the Models and
//! Costs views: token usage, routed requests and failed-request counters.
//! One JSON object per line in `usage-YYYY-MM-DD.jsonl` beside the audit logs.
//! The file is **unsigned and not tamper-evident**; it is a local history aid,
//! never audit evidence. It carries numbers and allow-listed routing names only
//! — never prompts, bodies, credentials, endpoints, identities or error text.

use std::collections::HashSet;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Days, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

use crate::sensitive_file::{
    ProtectedFile, create_private_directory_tree, open_protected_file_for_append,
    remove_protected_file,
};

/// On-disk schema version of every line.
pub const JOURNAL_VERSION: u32 = 1;

/// Default retention in days; the effective value is capped at
/// [`MAX_RETENTION_DAYS`].
const DEFAULT_RETENTION_DAYS: u32 = 30;
/// The store's own history window; longer retention restores nothing more.
const MAX_RETENTION_DAYS: u32 = 30;
/// Every kept name is at most this many bytes of printable ASCII.
const MAX_NAME_BYTES: usize = 128;
/// The start marker's build label is at most this many printable bytes.
const MAX_BUILD_BYTES: usize = 64;
/// The writer's default line cap; a reader rejects a longer line before parsing.
const MAX_LINE_BYTES: usize = 4096;
/// The largest token count or gap `dropped` a reader accepts.
const MAX_COUNT: u64 = 1_000_000_000;
/// A value that is not in [`AllowedNames`].
const UNLISTED: &str = "<unlisted>";
/// A value that failed length, charset or redaction hygiene.
const INVALID: &str = "<invalid>";
/// Room reserved for the one `day_cap` gap line.
const DAY_CAP_GAP_RESERVE: u64 = 512;
/// How long the worker waits for the first line of a batch.
const BATCH_IDLE: Duration = Duration::from_millis(50);
/// Deadline for the test/checkpoint flush reply.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(30);

/// What a usage record's call was for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JournalPurpose {
    Request,
    Judge,
}

/// The fixed class of a failed client LLM request. Never text, status or body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmErrorClass {
    Timeout,
    Connect,
    #[serde(rename = "http_4xx")]
    Http4xx,
    #[serde(rename = "http_5xx")]
    Http5xx,
    Other,
}

/// Where a stored price came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoredPriceSource {
    Configured,
    Catalog,
    None,
}

/// A priced amount as it was priced when the record was written.
///
/// Storing the price freezes it: a later catalogue import, binding-model edit
/// or pricing-table edit no longer re-prices the record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredPrice {
    pub prompt_cost: f64,
    pub completion_cost: f64,
    pub cache_cost: f64,
    pub total_cost: f64,
    /// Exactly three ASCII uppercase letters; otherwise the price is dropped.
    pub currency: String,
    pub source: StoredPriceSource,
    /// The models.dev import time this price used, when it used the catalogue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_fetched_at: Option<String>,
    pub unpriced: bool,
    pub model_estimated: bool,
    pub cache_estimated: bool,
    pub cache_unpriced: bool,
    pub long_prompt_estimated: bool,
    pub incomplete_usage: bool,
}

impl StoredPrice {
    /// Validate what a producer supplies. Non-finite or negative costs and a
    /// currency that is not three ASCII uppercase letters drop the whole
    /// price; an unreadable catalogue stamp is omitted, keeping the price.
    pub fn from_parts(parts: StoredPriceParts) -> Option<Self> {
        let costs = [
            parts.prompt_cost,
            parts.completion_cost,
            parts.cache_cost,
            parts.total_cost,
        ];
        if costs
            .into_iter()
            .any(|value| !value.is_finite() || value < 0.0)
            || !valid_currency(&parts.currency)
        {
            return None;
        }
        Some(Self {
            prompt_cost: parts.prompt_cost,
            completion_cost: parts.completion_cost,
            cache_cost: parts.cache_cost,
            total_cost: parts.total_cost,
            currency: parts.currency,
            source: parts.source,
            catalog_fetched_at: parts
                .catalog_fetched_at
                .filter(|stamp| DateTime::parse_from_rfc3339(stamp).is_ok()),
            unpriced: parts.unpriced,
            model_estimated: parts.model_estimated,
            cache_estimated: parts.cache_estimated,
            cache_unpriced: parts.cache_unpriced,
            long_prompt_estimated: parts.long_prompt_estimated,
            incomplete_usage: parts.incomplete_usage,
        })
    }
}

/// The parts of a [`StoredPrice`]; see [`StoredPrice::from_parts`].
#[derive(Debug, Clone, PartialEq)]
pub struct StoredPriceParts {
    pub prompt_cost: f64,
    pub completion_cost: f64,
    pub cache_cost: f64,
    pub total_cost: f64,
    pub currency: String,
    pub source: StoredPriceSource,
    pub catalog_fetched_at: Option<String>,
    pub unpriced: bool,
    pub model_estimated: bool,
    pub cache_estimated: bool,
    pub cache_unpriced: bool,
    pub long_prompt_estimated: bool,
    pub incomplete_usage: bool,
}

impl Default for StoredPriceParts {
    fn default() -> Self {
        Self {
            prompt_cost: 0.0,
            completion_cost: 0.0,
            cache_cost: 0.0,
            total_cost: 0.0,
            currency: String::new(),
            source: StoredPriceSource::None,
            catalog_fetched_at: None,
            unpriced: true,
            model_estimated: false,
            cache_estimated: false,
            cache_unpriced: false,
            long_prompt_estimated: false,
            incomplete_usage: false,
        }
    }
}

fn valid_currency(currency: &str) -> bool {
    currency.len() == 3 && currency.bytes().all(|byte| byte.is_ascii_uppercase())
}

/// Why records are missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapReason {
    Overflow,
    WriteFailed,
    FileReplaced,
    Oversize,
    DayCap,
    UncleanStop,
}

/// One line of the journal; `kind` is the serialized tag.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JournalLine {
    Usage(UsageRecord),
    Routed(RoutedRecord),
    LlmError(LlmErrorRecord),
    Start(StartRecord),
    Stop(StopRecord),
    Gap(GapRecord),
}

/// Strictly allow-listed canonical agent harness labels persisted in the usage journal.
/// Raw User-Agent strings, client paths, or arbitrary custom headers are never persisted.
pub const ALLOWED_CLIENT_HARNESSES: [&str; 9] = [
    "claude-code",
    "codex",
    "antigravity",
    "opencode",
    "pi",
    "vibe",
    "zcode",
    "proxy",
    "<unlisted>",
];

/// Normalize an optional harness label to the strict lowercase ASCII allow-list (<= 32 bytes).
/// Non-empty labels outside the allow-list collapse to `"<unlisted>"`.
pub fn normalize_client_harness(raw: Option<&str>) -> Option<String> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty())?;
    let lower = trimmed.to_ascii_lowercase();
    let canonical = match lower.as_str() {
        "claude-code" | "claude code" | "claude_code" | "claude" | "claude-cli" | "claudecode" => {
            "claude-code"
        }
        "codex" => "codex",
        "antigravity" => "antigravity",
        "opencode" => "opencode",
        "pi" | "pi-coding-agent" => "pi",
        "vibe" | "mistral-vibe" => "vibe",
        "zcode" => "zcode",
        "proxy" => "proxy",
        "<unlisted>" | "unknown" => "<unlisted>",
        _ => "<unlisted>",
    };
    Some(canonical.to_string())
}

/// True iff `value` is a strict allow-listed harness label (lowercase ASCII, <= 32 bytes).
pub fn is_valid_client_harness(value: &str) -> bool {
    value.len() <= 32 && value.is_ascii() && ALLOWED_CLIENT_HARNESSES.contains(&value)
}

/// One `usage` line: the normalised token usage the proxy recorded.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageRecord {
    pub v: u32,
    pub id: String,
    pub at: i64,
    pub provider: String,
    pub route: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_model: Option<String>,
    pub purpose: JournalPurpose,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
    pub cache_creation_input_tokens: u32,
    pub cache_creation_1h_input_tokens: u32,
    pub cache_read_input_tokens: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_reported: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_reported: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_tokens_in_prompt: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_output_complete: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price: Option<StoredPrice>,
}

/// One `routed` line: a client request whose upstream response was selected.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutedRecord {
    pub v: u32,
    pub id: String,
    pub at: i64,
    pub provider: String,
    pub route: String,
    pub model: String,
}

/// One `llm_error` line: every binding failed. A class only, never text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmErrorRecord {
    pub v: u32,
    pub id: String,
    pub at: i64,
    pub binding: String,
    pub route: String,
    pub model: String,
    pub class: LlmErrorClass,
}

/// The `start` marker written when a writer begins a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StartRecord {
    pub v: u32,
    pub id: String,
    pub at: i64,
    pub build: String,
}

/// The `stop` marker written by a clean close.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StopRecord {
    pub v: u32,
    pub id: String,
    pub at: i64,
    pub clean: bool,
}

/// A `gap` marker: records are missing, and why.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GapRecord {
    pub v: u32,
    pub id: String,
    pub at: i64,
    pub reason: GapReason,
    pub dropped: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<i64>,
}

/// A `usage` record to journal. Its names are gated by [`AllowedNames`].
#[derive(Debug, Clone, PartialEq)]
pub struct UsageEvent {
    pub provider: String,
    pub route: String,
    pub upstream_model: Option<String>,
    pub purpose: JournalPurpose,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
    pub cache_creation_input_tokens: u32,
    pub cache_creation_1h_input_tokens: u32,
    pub cache_read_input_tokens: u32,
    pub reasoning_tokens: Option<u32>,
    pub client_harness: Option<String>,
    pub cache_read_reported: Option<bool>,
    pub cache_write_reported: Option<bool>,
    pub cache_tokens_in_prompt: Option<bool>,
    pub input_output_complete: Option<bool>,
    pub price: Option<StoredPrice>,
}

/// A `routed` record to journal: one selected upstream response.
#[derive(Debug, Clone, PartialEq)]
pub struct RoutedEvent {
    pub provider: String,
    pub route: String,
    pub model: String,
}

/// An `llm_error` record to journal: every binding failed.
#[derive(Debug, Clone, PartialEq)]
pub struct LlmErrorEvent {
    pub binding: String,
    pub route: String,
    pub model: String,
    pub class: LlmErrorClass,
}

/// What [`UsageJournal::record`] appends.
#[derive(Debug, Clone, PartialEq)]
pub enum JournalKind {
    Usage(UsageEvent),
    Routed(RoutedEvent),
    LlmError(LlmErrorEvent),
}

/// Routing names a journal may keep, filled from the resolved configuration
/// (never from client text). A name outside its set is written `<unlisted>`.
#[derive(Debug, Clone, Default)]
pub struct AllowedNames {
    pub bindings: HashSet<String>,
    pub routes: HashSet<String>,
    pub models: HashSet<String>,
}

impl AllowedNames {
    fn binding(&self, value: &str) -> String {
        self.sanitize(value, &self.bindings)
    }

    fn route(&self, value: &str) -> String {
        self.sanitize(value, &self.routes)
    }

    fn model(&self, value: &str) -> String {
        self.sanitize(value, &self.models)
    }

    /// Membership first, then [`sanitize_kept`]. Never truncates.
    fn sanitize(&self, value: &str, allowed: &HashSet<String>) -> String {
        if !allowed.contains(value) {
            return UNLISTED.to_string();
        }
        sanitize_kept(value)
    }
}

/// The one hygiene gate for a value already in the allow-list: 1..=128 bytes,
/// printable ASCII only, unchanged by the configured-secret redaction. The
/// value is written whole or replaced whole; no prefix can survive.
fn sanitize_kept(value: &str) -> String {
    let printable = !value.is_empty()
        && value.len() <= MAX_NAME_BYTES
        && value.bytes().all(|byte| (0x21..=0x7E).contains(&byte));
    if !printable || crate::redaction::redact_text(value) != value {
        return INVALID.to_string();
    }
    value.to_string()
}

/// The `start` marker's build label: at most 64 printable ASCII bytes.
fn sanitize_build(build: &str) -> String {
    let printable = !build.is_empty()
        && build.len() <= MAX_BUILD_BYTES
        && build.bytes().all(|byte| (0x21..=0x7E).contains(&byte));
    if printable {
        build.to_string()
    } else {
        INVALID.to_string()
    }
}

/// A fresh 128-bit record id as 32 lowercase hex characters.
fn mint_id() -> Option<String> {
    use std::fmt::Write as _;
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    let mut id = String::with_capacity(32);
    for byte in bytes {
        let _ = write!(id, "{byte:02x}");
    }
    Some(id)
}

/// Limits for one journal. Tests lower them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalPolicy {
    pub retention_days: u32,
    pub queue_capacity: usize,
    pub batch_max: usize,
    pub line_cap: usize,
    pub day_cap: u64,
}

impl Default for JournalPolicy {
    fn default() -> Self {
        Self {
            retention_days: DEFAULT_RETENTION_DAYS,
            queue_capacity: 4096,
            batch_max: 256,
            line_cap: MAX_LINE_BYTES,
            day_cap: 64 * 1024 * 1024,
        }
    }
}

impl JournalPolicy {
    /// Retention is `min(days, 30)`; `0` keeps today only.
    pub fn effective_retention_days(&self) -> u32 {
        self.retention_days.min(MAX_RETENTION_DAYS)
    }

    fn normalized(mut self) -> Self {
        self.queue_capacity = self.queue_capacity.max(1);
        self.batch_max = self.batch_max.max(1);
        self.line_cap = self.line_cap.max(1);
        self.day_cap = self.day_cap.max(1);
        self
    }
}

/// One serialised line and the record time that chooses its day file.
struct Pending {
    at: i64,
    bytes: Vec<u8>,
}

/// A control request. It travels on its own channel, so a full data queue can
/// never make a flush or close fail.
enum Control {
    Flush(SyncSender<Result<(), String>>),
    Close(SyncSender<Result<(), String>>),
}

#[derive(Default)]
struct Health {
    dropped: AtomicU64,
    oversize: AtomicU64,
    lost: AtomicU64,
    skipped_links: AtomicU64,
    failed: AtomicBool,
    closed: AtomicBool,
}

/// Times of records dropped since the last reported gap, where known.
#[derive(Default)]
struct GapWindows {
    dropped: Mutex<Option<(i64, i64)>>,
    oversize: Mutex<Option<(i64, i64)>>,
}

impl GapWindows {
    fn note(window: &Mutex<Option<(i64, i64)>>, at: i64) {
        let mut current = window.lock().unwrap_or_else(|error| error.into_inner());
        *current = Some(match *current {
            None => (at, at),
            Some((from, to)) => (from.min(at), to.max(at)),
        });
    }

    fn take(window: &Mutex<Option<(i64, i64)>>) -> Option<(i64, i64)> {
        window
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take()
    }
}

/// Test-only gate and fault injection for the worker.
#[cfg(test)]
#[derive(Default)]
struct TestHooks {
    paused: Mutex<bool>,
    wake: std::sync::Condvar,
    fail_next_write: AtomicBool,
}

#[cfg(test)]
impl TestHooks {
    fn pause(self: &Arc<Self>) -> PauseGuard {
        *self
            .paused
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = true;
        PauseGuard {
            hooks: self.clone(),
        }
    }

    fn wait_if_paused(&self) {
        let mut paused = self
            .paused
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        while *paused {
            paused = self
                .wake
                .wait(paused)
                .unwrap_or_else(|error| error.into_inner());
        }
    }

    fn fail_next_write(&self) {
        self.fail_next_write.store(true, Ordering::SeqCst);
    }

    fn take_write_failure(&self) -> bool {
        self.fail_next_write.swap(false, Ordering::SeqCst)
    }
}

#[cfg(test)]
struct PauseGuard {
    hooks: Arc<TestHooks>,
}

#[cfg(test)]
impl Drop for PauseGuard {
    fn drop(&mut self) {
        *self
            .hooks
            .paused
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = false;
        self.hooks.wake.notify_all();
    }
}

#[cfg(test)]
type Hooks = Arc<TestHooks>;
#[cfg(not(test))]
#[derive(Clone, Copy, Default)]
struct Hooks;

#[cfg(test)]
fn wait_paused(hooks: &Hooks) {
    hooks.wait_if_paused();
}

#[cfg(not(test))]
fn wait_paused(_hooks: &Hooks) {}

#[cfg(test)]
fn take_write_failure(hooks: &Hooks) -> bool {
    hooks.take_write_failure()
}

#[cfg(not(test))]
fn take_write_failure(_hooks: &Hooks) -> bool {
    false
}

/// A bounded, append-only usage journal.
pub struct UsageJournal {
    sender: SyncSender<Pending>,
    /// The unbounded control sender, behind a mutex so the journal stays
    /// `Sync` (a bare `mpsc::Sender` is not) and a full data queue can never
    /// block or fail a control request.
    control: Mutex<Sender<Control>>,
    health: Arc<Health>,
    windows: Arc<GapWindows>,
    policy: Arc<RwLock<JournalPolicy>>,
    names: Arc<RwLock<AllowedNames>>,
    #[cfg(test)]
    hooks: Hooks,
}

fn now_ms() -> i64 {
    crate::observability::trace::current_unix_ms()
}

fn zero_id() -> String {
    "0".repeat(32)
}

impl UsageJournal {
    /// Open the journal in `dir`, pruning first and writing a `start` marker.
    pub fn open(dir: PathBuf, policy: JournalPolicy, build: impl Into<String>) -> io::Result<Self> {
        Self::open_with_allowed_names(dir, policy, build, AllowedNames::default())
    }

    /// Open with the routing names a producer may keep.
    pub fn open_with_allowed_names(
        dir: PathBuf,
        policy: JournalPolicy,
        build: impl Into<String>,
        names: AllowedNames,
    ) -> io::Result<Self> {
        let policy = policy.normalized();
        let build = build.into();
        create_private_directory_tree(&dir)?;
        let prune = prune_expired(
            &dir,
            Utc::now().date_naive(),
            policy.effective_retention_days(),
        );
        if let Some(kind) = prune.first_error {
            tracing::warn!(?kind, "usage journal prune failed");
        }
        let (sender, receiver) = mpsc::sync_channel(policy.queue_capacity);
        let (control, control_rx) = mpsc::channel();
        let health = Arc::new(Health::default());
        health
            .skipped_links
            .fetch_add(prune.skipped_links, Ordering::Relaxed);
        let windows = Arc::new(GapWindows::default());
        let policy = Arc::new(RwLock::new(policy));
        let names = Arc::new(RwLock::new(names));
        #[cfg(test)]
        let hooks = Arc::new(TestHooks::default());
        #[cfg(not(test))]
        let hooks = Hooks;
        let worker_policy = policy.clone();
        let worker_health = health.clone();
        let worker_windows = windows.clone();
        #[cfg(test)]
        let worker_hooks = hooks.clone();
        #[cfg(not(test))]
        let worker_hooks = hooks;
        let worker_dir = dir.clone();
        std::thread::Builder::new()
            .name("usage-journal".into())
            .spawn(move || {
                run_worker(
                    receiver,
                    control_rx,
                    worker_dir,
                    worker_policy,
                    worker_health,
                    worker_windows,
                    worker_hooks,
                )
            })?;
        let journal = Self {
            sender,
            control: Mutex::new(control),
            health,
            windows,
            policy,
            names,
            #[cfg(test)]
            hooks,
        };
        journal.enqueue_marker(
            now_ms(),
            JournalLine::Start(StartRecord {
                v: JOURNAL_VERSION,
                id: mint_id().unwrap_or_else(zero_id),
                at: now_ms(),
                build: sanitize_build(&build),
            }),
        )?;
        Ok(journal)
    }

    fn enqueue_marker(&self, at: i64, line: JournalLine) -> io::Result<()> {
        let bytes = serde_json::to_vec(&line)
            .map_err(|error| io::Error::other(format!("journal marker encode failed: {error}")))?;
        self.sender
            .try_send(Pending { at, bytes })
            .map_err(|_| io::Error::other("usage journal queue unavailable at open"))
    }

    /// Append one record. Never blocks and does no disk I/O: it serialises a
    /// bounded line and `try_send`s it. After a close, records are dropped and
    /// counted.
    pub fn record(&self, kind: JournalKind, at_ms: i64) {
        if self.is_closed() {
            self.health.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some(id) = mint_id() else {
            self.health.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let encoded = {
            let names = self.names.read().unwrap_or_else(|error| error.into_inner());
            encode(&names, id, at_ms, kind)
        };
        let Some(bytes) = encoded else {
            self.health.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let line_cap = self
            .policy
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .line_cap;
        if bytes.len() + 1 > line_cap {
            self.health.oversize.fetch_add(1, Ordering::Relaxed);
            GapWindows::note(&self.windows.oversize, at_ms);
            return;
        }
        match self.sender.try_send(Pending { at: at_ms, bytes }) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(_)) => {
                self.health.dropped.fetch_add(1, Ordering::Relaxed);
                GapWindows::note(&self.windows.dropped, at_ms);
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                self.health.dropped.fetch_add(1, Ordering::Relaxed);
                self.health.failed.store(true, Ordering::Release);
                GapWindows::note(&self.windows.dropped, at_ms);
            }
        }
    }

    /// For tests and explicit checkpoints only, never a request path.
    pub fn flush(&self) -> io::Result<()> {
        if self.is_closed() {
            return Ok(());
        }
        let (reply, done) = mpsc::sync_channel(1);
        self.control
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .send(Control::Flush(reply))
            .map_err(|_| io::Error::other("usage journal writer is unavailable"))?;
        match done.recv_timeout(FLUSH_TIMEOUT) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(message)) => Err(io::Error::other(message)),
            Err(_) => Err(io::Error::other("usage journal flush timed out")),
        }
    }

    /// Drain everything queued, write `stop { clean: true }`, sync and join.
    /// A full queue never fails this call; only the deadline does.
    pub fn close(&self, deadline: Duration) -> io::Result<()> {
        if self.is_closed() {
            return Ok(());
        }
        self.health.closed.store(true, Ordering::Release);
        let (reply, done) = mpsc::sync_channel(1);
        self.control
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .send(Control::Close(reply))
            .map_err(|_| io::Error::other("usage journal writer is unavailable"))?;
        match done.recv_timeout(deadline) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(message)) => Err(io::Error::other(message)),
            Err(_) => Err(io::Error::other("usage journal close timed out")),
        }
    }

    pub fn dropped(&self) -> u64 {
        self.health.dropped.load(Ordering::Relaxed)
    }

    pub fn oversize(&self) -> u64 {
        self.health.oversize.load(Ordering::Relaxed)
    }

    pub fn lost(&self) -> u64 {
        self.health.lost.load(Ordering::Relaxed)
    }

    pub fn write_failed(&self) -> bool {
        self.health.failed.load(Ordering::Acquire)
    }

    pub fn is_closed(&self) -> bool {
        self.health.closed.load(Ordering::Acquire)
    }

    /// Day-named symlinks that retention refused to follow or remove.
    pub fn skipped_links(&self) -> u64 {
        self.health.skipped_links.load(Ordering::Relaxed)
    }

    /// Any drop, oversize, lost batch, skipped link or write failure so far.
    pub fn partial(&self) -> bool {
        self.dropped() > 0
            || self.oversize() > 0
            || self.lost() > 0
            || self.skipped_links() > 0
            || self.write_failed()
    }

    pub fn set_retention_days(&self, days: u32) {
        self.policy
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .retention_days = days;
    }

    pub fn set_allowed_names(&self, names: AllowedNames) {
        *self
            .names
            .write()
            .unwrap_or_else(|error| error.into_inner()) = names;
    }

    #[cfg(test)]
    fn test_hooks(&self) -> &Arc<TestHooks> {
        &self.hooks
    }
}

impl StoredPrice {
    /// Enforce the currency and finite-cost rules on a directly built value.
    pub(crate) fn sanitized(self) -> Option<Self> {
        let costs = [
            self.prompt_cost,
            self.completion_cost,
            self.cache_cost,
            self.total_cost,
        ];
        if costs
            .into_iter()
            .any(|value| !value.is_finite() || value < 0.0)
            || !valid_currency(&self.currency)
        {
            return None;
        }
        let mut price = self;
        price.catalog_fetched_at = price
            .catalog_fetched_at
            .filter(|stamp| DateTime::parse_from_rfc3339(stamp).is_ok());
        Some(price)
    }
}

/// Serialise one producer record, applying the allow-list gate.
fn encode(names: &AllowedNames, id: String, at: i64, kind: JournalKind) -> Option<Vec<u8>> {
    let line = match kind {
        JournalKind::Usage(event) => JournalLine::Usage(UsageRecord {
            v: JOURNAL_VERSION,
            id,
            at,
            provider: names.binding(&event.provider),
            route: names.route(&event.route),
            upstream_model: event.upstream_model.map(|model| names.model(&model)),
            purpose: event.purpose,
            prompt_tokens: event.prompt_tokens,
            completion_tokens: event.completion_tokens,
            total_tokens: event.total_tokens,
            cache_creation_input_tokens: event.cache_creation_input_tokens,
            cache_creation_1h_input_tokens: event.cache_creation_1h_input_tokens,
            cache_read_input_tokens: event.cache_read_input_tokens,
            reasoning_tokens: event.reasoning_tokens,
            client_harness: normalize_client_harness(event.client_harness.as_deref()),
            cache_read_reported: event.cache_read_reported,
            cache_write_reported: event.cache_write_reported,
            cache_tokens_in_prompt: event.cache_tokens_in_prompt,
            input_output_complete: event.input_output_complete,
            price: event.price.and_then(StoredPrice::sanitized),
        }),
        JournalKind::Routed(event) => JournalLine::Routed(RoutedRecord {
            v: JOURNAL_VERSION,
            id,
            at,
            provider: names.binding(&event.provider),
            route: names.route(&event.route),
            model: names.model(&event.model),
        }),
        JournalKind::LlmError(event) => JournalLine::LlmError(LlmErrorRecord {
            v: JOURNAL_VERSION,
            id,
            at,
            binding: names.binding(&event.binding),
            route: names.route(&event.route),
            model: names.model(&event.model),
            class: event.class,
        }),
    };
    serde_json::to_vec(&line).ok()
}

/// Why a journal line was rejected by [`parse_line`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// Longer than the writer's 4096-byte line cap.
    LineTooLong,
    /// Not UTF-8, not JSON, not a JSON object, or a field of the wrong type.
    Malformed,
    /// No `kind`, or a `kind` this reader does not know.
    UnknownKind,
    /// A top-level key (or a price key) that the record's kind never writes.
    UnknownField,
    /// A missing `v`, or `v != 1`.
    UnknownVersion,
    /// `id` is not 32 lowercase hexadecimal characters.
    BadId,
    /// `at` is outside the caller's inclusive epoch-millisecond window.
    AtOutOfRange,
    /// A name `sanitize_kept` would change, or a `build` `sanitize_build` would change.
    BadName,
    /// A token count or gap `dropped` above 1,000,000,000.
    CountTooLarge,
}

impl RejectReason {
    /// A stable coverage word; never a path, value or record content.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LineTooLong => "line_too_long",
            Self::Malformed => "malformed",
            Self::UnknownKind => "unknown_kind",
            Self::UnknownField => "unknown_field",
            Self::UnknownVersion => "unknown_version",
            Self::BadId => "bad_id",
            Self::AtOutOfRange => "at_out_of_range",
            Self::BadName => "bad_name",
            Self::CountTooLarge => "count_too_large",
        }
    }
}

/// Why a `usage` line carries no usable price.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnpricedReason {
    /// The record was written without a price.
    NotPricedAtRecord,
    /// The record's price was valid but recorded as unpriced: the pricing table
    /// had no price for the model then, so its zero costs are not a priced zero.
    UnpricedAtRecord,
    /// The record's price failed [`StoredPrice::sanitized`] and was discarded whole.
    InvalidPrice,
}

impl UnpricedReason {
    /// A stable coverage word; never a path, value or record content.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotPricedAtRecord => "not_priced_at_record",
            Self::UnpricedAtRecord => "unpriced_at_record",
            Self::InvalidPrice => "invalid_price",
        }
    }
}

/// The price state of a parsed `usage` line, as it was frozen at record time.
///
/// This is the only cost decision a caller may use. [`PriceState::Priced`] always
/// has `unpriced == false`; every other state means the record has no cost value
/// at all (its `UsageRecord.price` is `None`). The reader never reprices.
#[derive(Debug, Clone, PartialEq)]
pub enum PriceState {
    /// The stored price re-passed [`StoredPrice::sanitized`] and was priced.
    Priced(StoredPrice),
    /// The record has no usable price; the reader never reprices it.
    Unpriced(UnpricedReason),
}

/// One strictly parsed journal line.
///
/// `price` is `Some` only for a `usage` line; every other kind has no price.
/// When it is `Some`, it is the only cost decision a caller may use:
/// [`PriceState::Priced`] means the record's `price` field is `Some` and
/// `unpriced == false`; any [`PriceState::Unpriced`] means the record's `price`
/// field is `None`.
#[derive(Debug, Clone, PartialEq)]
pub struct ReadLine {
    pub line: JournalLine,
    pub price: Option<PriceState>,
}

/// The exact top-level keys each kind writes; `kind` is the tag, not a field.
fn kind_keys(kind: &str) -> Option<&'static [&'static str]> {
    Some(match kind {
        "usage" => &[
            "kind",
            "v",
            "id",
            "at",
            "provider",
            "route",
            "upstream_model",
            "purpose",
            "prompt_tokens",
            "completion_tokens",
            "total_tokens",
            "cache_creation_input_tokens",
            "cache_creation_1h_input_tokens",
            "cache_read_input_tokens",
            "reasoning_tokens",
            "client_harness",
            "cache_read_reported",
            "cache_write_reported",
            "cache_tokens_in_prompt",
            "input_output_complete",
            "price",
        ],
        "routed" => &["kind", "v", "id", "at", "provider", "route", "model"],
        "llm_error" => &[
            "kind", "v", "id", "at", "binding", "route", "model", "class",
        ],
        "start" => &["kind", "v", "id", "at", "build"],
        "stop" => &["kind", "v", "id", "at", "clean"],
        "gap" => &["kind", "v", "id", "at", "reason", "dropped", "from", "to"],
        _ => return None,
    })
}

/// The exact keys [`StoredPrice`] writes.
const PRICE_KEYS: &[&str] = &[
    "prompt_cost",
    "completion_cost",
    "cache_cost",
    "total_cost",
    "currency",
    "source",
    "catalog_fetched_at",
    "unpriced",
    "model_estimated",
    "cache_estimated",
    "cache_unpriced",
    "long_prompt_estimated",
    "incomplete_usage",
];

/// The name-bearing fields per kind; `start`'s build is checked separately.
fn kind_name_fields(kind: &str) -> &'static [&'static str] {
    match kind {
        "usage" => &["provider", "route", "upstream_model"],
        "routed" => &["provider", "route", "model"],
        "llm_error" => &["binding", "route", "model"],
        _ => &[],
    }
}

/// The bounded count fields per kind.
fn kind_count_fields(kind: &str) -> &'static [&'static str] {
    match kind {
        "usage" => &[
            "prompt_tokens",
            "completion_tokens",
            "total_tokens",
            "cache_creation_input_tokens",
            "cache_creation_1h_input_tokens",
            "cache_read_input_tokens",
            "reasoning_tokens",
        ],
        "gap" => &["dropped"],
        _ => &[],
    }
}

/// Strictly parse one journal line.
///
/// The journal is untrusted input: everything here is checked before a caller
/// may act on it. On success the caller gets the typed record and, for `usage`,
/// the price exactly as frozen at record time (`Priced`), or an explicit
/// `Unpriced` reason. The reader never computes or adjusts a price, and an
/// invalid stored price is discarded whole rather than clamped. A rejected
/// line is a gap in coverage, never something to repair or guess at.
///
/// Names are not checked against today's configuration: the allow-list was the
/// one in force at record time, so a later rename must not rewrite history
/// (design r5). Only the writer's own hygiene (`sanitize_kept`/`sanitize_build`)
/// is re-checked.
///
/// `at_window` is the caller's inclusive trust window in epoch milliseconds; a
/// record outside it is rejected rather than clamped.
pub fn parse_line(
    line: &[u8],
    at_window: std::ops::RangeInclusive<i64>,
) -> Result<ReadLine, RejectReason> {
    // Checked first, before any parse, so an oversized line never allocates.
    if line.len() > MAX_LINE_BYTES {
        return Err(RejectReason::LineTooLong);
    }
    let text = std::str::from_utf8(line).map_err(|_| RejectReason::Malformed)?;
    let mut value: serde_json::Value =
        serde_json::from_str(text).map_err(|_| RejectReason::Malformed)?;
    let Some(map) = value.as_object() else {
        return Err(RejectReason::Malformed);
    };

    let kind = match map.get("kind").and_then(serde_json::Value::as_str) {
        Some(kind) => kind,
        None => return Err(RejectReason::UnknownKind),
    };
    let Some(keys) = kind_keys(kind) else {
        return Err(RejectReason::UnknownKind);
    };

    // Version first: a future line may legitimately carry keys this reader does
    // not know, and must be reported as an unknown version, not a forged field.
    if map.get("v").and_then(serde_json::Value::as_u64) != Some(u64::from(JOURNAL_VERSION)) {
        return Err(RejectReason::UnknownVersion);
    }

    // Explicit key-set check: the writer's variants are internally tagged, so
    // `deny_unknown_fields` on the variant structs is not a reliable fit.
    for key in map.keys() {
        if !keys.contains(&key.as_str()) {
            return Err(RejectReason::UnknownField);
        }
    }

    let id = match map.get("id").and_then(serde_json::Value::as_str) {
        Some(id) => id,
        None => return Err(RejectReason::BadId),
    };
    let valid_id = id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !valid_id {
        return Err(RejectReason::BadId);
    }

    let at = match map.get("at").and_then(serde_json::Value::as_i64) {
        Some(at) => at,
        None => return Err(RejectReason::Malformed),
    };
    if !at_window.contains(&at) {
        return Err(RejectReason::AtOutOfRange);
    }

    for field in kind_name_fields(kind) {
        let Some(raw) = map.get(*field) else {
            continue;
        };
        let Some(name) = raw.as_str() else {
            return Err(RejectReason::Malformed);
        };
        if sanitize_kept(name) != name {
            return Err(RejectReason::BadName);
        }
    }
    if kind == "start"
        && let Some(raw) = map.get("build")
    {
        let Some(build) = raw.as_str() else {
            return Err(RejectReason::Malformed);
        };
        if sanitize_build(build) != build {
            return Err(RejectReason::BadName);
        }
    }

    for field in kind_count_fields(kind) {
        let Some(raw) = map.get(*field) else {
            continue;
        };
        if *field == "reasoning_tokens" && raw.is_null() {
            continue;
        }
        let Some(count) = raw.as_u64() else {
            return Err(RejectReason::Malformed);
        };
        if count > MAX_COUNT || (*field == "reasoning_tokens" && u32::try_from(count).is_err()) {
            return Err(RejectReason::CountTooLarge);
        }
    }
    if kind == "usage"
        && let Some(raw) = map.get("client_harness")
        && !raw.is_null()
    {
        let Some(harness) = raw.as_str() else {
            return Err(RejectReason::Malformed);
        };
        if !is_valid_client_harness(harness) {
            return Err(RejectReason::BadName);
        }
    }

    let price = if kind == "usage" {
        let stored = map.get("price").cloned();
        let state = match stored {
            None | Some(serde_json::Value::Null) => {
                PriceState::Unpriced(UnpricedReason::NotPricedAtRecord)
            }
            Some(serde_json::Value::Object(price_map)) => {
                for key in price_map.keys() {
                    if !PRICE_KEYS.contains(&key.as_str()) {
                        return Err(RejectReason::UnknownField);
                    }
                }
                match serde_json::from_value::<StoredPrice>(serde_json::Value::Object(price_map))
                    .ok()
                    .and_then(StoredPrice::sanitized)
                {
                    // `unpriced` is the record-time "no price for this model"
                    // flag; its zero costs are not a priced zero.
                    Some(price) if price.unpriced => {
                        PriceState::Unpriced(UnpricedReason::UnpricedAtRecord)
                    }
                    Some(price) => PriceState::Priced(price),
                    None => PriceState::Unpriced(UnpricedReason::InvalidPrice),
                }
            }
            Some(_) => PriceState::Unpriced(UnpricedReason::InvalidPrice),
        };
        Some(state)
    } else {
        None
    };

    // The price above is already decided. Keep the sanitized price on a valid
    // record (so it reads back equal to what was written); never let serde keep
    // an invalid or merely re-checked price, and never fail the whole line over
    // one.
    if kind == "usage"
        && let Some(map) = value.as_object_mut()
    {
        let replacement = match &price {
            Some(PriceState::Priced(price)) => {
                serde_json::to_value(price).unwrap_or(serde_json::Value::Null)
            }
            _ => serde_json::Value::Null,
        };
        map.insert("price".to_string(), replacement);
    }

    let line = serde_json::from_value::<JournalLine>(value).map_err(|_| RejectReason::Malformed)?;
    Ok(ReadLine { line, price })
}

fn marker_pending(at: i64, line: JournalLine) -> Pending {
    Pending {
        at,
        bytes: serde_json::to_vec(&line).unwrap_or_default(),
    }
}

fn gap_pending(
    reason: GapReason,
    dropped: u64,
    from: Option<i64>,
    to: Option<i64>,
    at: i64,
) -> Pending {
    marker_pending(
        at,
        JournalLine::Gap(GapRecord {
            v: JOURNAL_VERSION,
            id: mint_id().unwrap_or_else(zero_id),
            at,
            reason,
            dropped,
            from,
            to,
        }),
    )
}

fn stop_pending(at: i64) -> Pending {
    marker_pending(
        at,
        JournalLine::Stop(StopRecord {
            v: JOURNAL_VERSION,
            id: mint_id().unwrap_or_else(zero_id),
            at,
            clean: true,
        }),
    )
}

fn day_of_millis(at: i64) -> NaiveDate {
    DateTime::<Utc>::from_timestamp_millis(at)
        .map(|date_time| date_time.date_naive())
        .unwrap_or_else(|| Utc::now().date_naive())
}

fn day_file_name(day: NaiveDate) -> String {
    format!("usage-{}.jsonl", day.format("%Y-%m-%d"))
}

fn status(result: &io::Result<()>) -> Result<(), String> {
    result
        .as_ref()
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Counts dropped since the last reported gap, with the affected window.
fn take_gap(
    counter: &AtomicU64,
    reported: &mut u64,
    window: &Mutex<Option<(i64, i64)>>,
) -> Option<(u64, Option<i64>, Option<i64>)> {
    let total = counter.load(Ordering::Relaxed);
    if total <= *reported {
        return None;
    }
    let count = total - *reported;
    *reported = total;
    let window = GapWindows::take(window);
    Some((
        count,
        window.map(|(from, _)| from),
        window.map(|(_, to)| to),
    ))
}

fn drain_receiver(receiver: &Receiver<Pending>, batch: &mut Vec<Pending>) {
    while let Ok(item) = receiver.try_recv() {
        batch.push(item);
    }
}

/// The writer thread: batch, report gaps first, write/flush/sync, and reply to
/// flush/close. It owns the only file handles.
#[allow(clippy::too_many_arguments)]
fn run_worker(
    receiver: Receiver<Pending>,
    control: Receiver<Control>,
    dir: PathBuf,
    policy: Arc<RwLock<JournalPolicy>>,
    health: Arc<Health>,
    windows: Arc<GapWindows>,
    hooks: Hooks,
) {
    let mut writer = DayWriter::new(dir, policy.clone(), health.clone());
    // The channel size is fixed at open, independently of live retention.
    let queue_capacity = policy
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .queue_capacity;
    let mut reported_dropped = 0u64;
    let mut reported_oversize = 0u64;
    let mut pending_write_failed: Option<(u64, Option<i64>, Option<i64>)> = None;
    loop {
        wait_paused(&hooks);
        let mut batch: Vec<Pending> = Vec::new();
        let mut disconnected = false;
        match receiver.recv_timeout(BATCH_IDLE) {
            Ok(item) => batch.push(item),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => disconnected = true,
        }
        if !batch.is_empty() {
            let batch_max = policy
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .batch_max;
            while batch.len() < batch_max {
                match receiver.try_recv() {
                    Ok(item) => batch.push(item),
                    Err(_) => break,
                }
            }
        }
        // Checked again after collecting: a paused worker never writes the
        // batch it has already taken from the queue.
        wait_paused(&hooks);
        let mut controls = Vec::new();
        while let Ok(command) = control.try_recv() {
            controls.push(command);
        }
        let closing = controls
            .iter()
            .any(|command| matches!(command, Control::Close(_)));
        if closing {
            drain_receiver(&receiver, &mut batch);
        } else if !controls.is_empty() {
            // Data and controls use separate queues. A flush can arrive after
            // batch collection, or when batch_max left earlier records queued.
            // Take one queue's worth after observing the flush. FIFO ordering
            // covers every prior record without chasing concurrent producers.
            batch.extend(receiver.try_iter().take(queue_capacity));
        }
        let now = now_ms();
        let mut out: Vec<Pending> = Vec::new();
        if let Some((count, from, to)) = pending_write_failed.take() {
            out.push(gap_pending(
                GapReason::WriteFailed,
                count,
                from,
                to,
                from.unwrap_or(now),
            ));
        }
        if let Some((count, from, to)) =
            take_gap(&health.dropped, &mut reported_dropped, &windows.dropped)
        {
            out.push(gap_pending(
                GapReason::Overflow,
                count,
                from,
                to,
                from.unwrap_or(now),
            ));
        }
        if let Some((count, from, to)) =
            take_gap(&health.oversize, &mut reported_oversize, &windows.oversize)
        {
            out.push(gap_pending(
                GapReason::Oversize,
                count,
                from,
                to,
                from.unwrap_or(now),
            ));
        }
        out.append(&mut batch);
        if closing {
            out.push(stop_pending(now));
        }
        let result = if out.is_empty() {
            Ok(())
        } else {
            writer.write_batch(&out, &health, &hooks)
        };
        if let Err(error) = &result {
            let lost = out.len() as u64;
            let from = out.first().map(|pending| pending.at);
            let to = out.last().map(|pending| pending.at);
            health.lost.fetch_add(lost, Ordering::Relaxed);
            health.failed.store(true, Ordering::Release);
            pending_write_failed = Some((lost, from, to));
            writer.note_error(error);
        }
        let reply = status(&result);
        for command in controls {
            match command {
                Control::Flush(sender) => {
                    let _ = sender.send(reply.clone());
                }
                Control::Close(sender) => {
                    health.closed.store(true, Ordering::Release);
                    let _ = sender.send(reply.clone());
                }
            }
        }
        if closing || disconnected {
            break;
        }
    }
}

/// Owns the one open day file and its byte count.
struct DayWriter {
    dir: PathBuf,
    policy: Arc<RwLock<JournalPolicy>>,
    day: Option<NaiveDate>,
    path: Option<PathBuf>,
    handle: Option<ProtectedFile>,
    bytes: u64,
    day_capped: bool,
    last_prune_day: Option<NaiveDate>,
    last_error_day: Option<NaiveDate>,
    health: Arc<Health>,
}

impl DayWriter {
    fn new(dir: PathBuf, policy: Arc<RwLock<JournalPolicy>>, health: Arc<Health>) -> Self {
        Self {
            dir,
            policy,
            health,
            day: None,
            path: None,
            handle: None,
            bytes: 0,
            day_capped: false,
            last_prune_day: None,
            last_error_day: None,
        }
    }

    fn write_batch(
        &mut self,
        entries: &[Pending],
        health: &Health,
        hooks: &Hooks,
    ) -> io::Result<()> {
        if take_write_failure(hooks) {
            return Err(io::Error::other("usage journal injected write failure"));
        }
        if let Some(first) = entries.first() {
            self.prepare(first.at)?;
        }
        for entry in entries {
            self.write_line(entry, health)?;
        }
        if !entries.is_empty() {
            self.sync()?;
        }
        Ok(())
    }

    /// Roll to the record's day, or reopen when the held file was deleted or
    /// replaced underneath, so nothing is written silently into an unlinked
    /// inode.
    fn prepare(&mut self, at: i64) -> io::Result<()> {
        let day = day_of_millis(at);
        if self.day != Some(day) {
            return self.open_day(day);
        }
        let verdict = self
            .handle
            .as_ref()
            .zip(self.path.as_ref())
            .map(|(handle, path)| handle.names_current_path(path));
        match verdict {
            Some(Ok(true)) => Ok(()),
            Some(Ok(false)) => self.reopen_replaced(day),
            Some(Err(error)) if error.kind() == io::ErrorKind::NotFound => {
                self.reopen_replaced(day)
            }
            Some(Err(error)) => Err(error),
            None => self.open_day(day),
        }
    }

    fn reopen_replaced(&mut self, day: NaiveDate) -> io::Result<()> {
        self.open_day(day)?;
        self.write_gap(GapReason::FileReplaced, 0, None, None)
    }

    /// Open (or create) the day file protected, one long-lived append handle.
    fn open_day(&mut self, day: NaiveDate) -> io::Result<()> {
        let path = self.dir.join(day_file_name(day));
        let handle = open_protected_file_for_append(&path)?;
        let bytes = handle.file().metadata()?.len();
        self.day = Some(day);
        self.path = Some(path);
        self.handle = Some(handle);
        self.bytes = bytes;
        self.day_capped = false;
        self.prune_if_due(day);
        Ok(())
    }

    fn write_line(&mut self, pending: &Pending, health: &Health) -> io::Result<()> {
        let day = day_of_millis(pending.at);
        if self.day != Some(day) {
            self.open_day(day)?;
        }
        if self.day_capped {
            health.lost.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let line_bytes = pending.bytes.len() as u64 + 1;
        let day_cap = self
            .policy
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .day_cap;
        if self.bytes.saturating_add(line_bytes) > day_cap {
            let gap = gap_pending(
                GapReason::DayCap,
                1,
                Some(pending.at),
                Some(pending.at),
                pending.at,
            );
            let gap_bytes = gap.bytes.len() as u64 + 1;
            if self.bytes.saturating_add(gap_bytes) <= day_cap.saturating_add(DAY_CAP_GAP_RESERVE) {
                self.write_raw(&gap.bytes)?;
                self.bytes = self.bytes.saturating_add(gap_bytes);
            }
            self.day_capped = true;
            health.lost.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        self.write_raw(&pending.bytes)?;
        self.bytes = self.bytes.saturating_add(line_bytes);
        Ok(())
    }

    fn write_gap(
        &mut self,
        reason: GapReason,
        dropped: u64,
        from: Option<i64>,
        to: Option<i64>,
    ) -> io::Result<()> {
        let at = from.unwrap_or_else(now_ms);
        let pending = gap_pending(reason, dropped, from, to, at);
        self.write_raw(&pending.bytes)?;
        self.bytes = self.bytes.saturating_add(pending.bytes.len() as u64 + 1);
        Ok(())
    }

    fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Some(handle) = self.handle.as_ref() else {
            return Err(io::Error::other("usage journal has no open day file"));
        };
        let mut file = handle.file();
        file.write_all(bytes)?;
        file.write_all(b"\n")
    }

    /// One flush and one sync per batch.
    fn sync(&mut self) -> io::Result<()> {
        if let Some(handle) = self.handle.as_ref() {
            let mut file = handle.file();
            file.flush()?;
            file.sync_data()?;
        }
        Ok(())
    }

    fn prune_if_due(&mut self, day: NaiveDate) {
        // Guard against future-dated records or transient forward clock jumps
        // triggering premature expiration or poisoning `last_prune_day` (R39-B1).
        let today = Utc::now().date_naive();
        let effective_day = day.min(today);
        if self.last_prune_day == Some(effective_day) {
            return;
        }
        let retention = self
            .policy
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .effective_retention_days();
        let prune = prune_expired(&self.dir, effective_day, retention);
        self.health
            .skipped_links
            .fetch_add(prune.skipped_links, Ordering::Relaxed);
        if let Some(kind) = prune.first_error {
            tracing::warn!(?kind, "usage journal prune failed");
        }
        self.last_prune_day = Some(effective_day);
    }

    /// One error per UTC day: the io kind only, never a path or content.
    fn note_error(&mut self, error: &io::Error) {
        let today = Utc::now().date_naive();
        if self.last_error_day == Some(today) {
            return;
        }
        self.last_error_day = Some(today);
        tracing::error!(kind = ?error.kind(), "usage journal write failed");
    }
}

/// Whether `name` is exactly `usage-YYYY-MM-DD.jsonl`, and its day. The folder
/// is shared with audit history, failovers and session replay, so nothing else
/// may match: the name must round-trip to exactly what the writer creates
/// (chrono's `%Y` also accepts a sign and other non-canonical forms).
pub(crate) fn usage_journal_day(name: &str) -> Option<NaiveDate> {
    let date = name.strip_prefix("usage-")?.strip_suffix(".jsonl")?;
    if date.len() != 10 {
        return None;
    }
    let day = NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()?;
    (day_file_name(day) == name).then_some(day)
}

/// What one retention pass did. Errors are kept as io kinds only, so no path
/// or message reaches a log line.
#[derive(Debug, Default)]
struct PruneOutcome {
    removed: Vec<String>,
    skipped_links: u64,
    first_error: Option<io::ErrorKind>,
}

/// Delete expired day files. Only exact day names are considered, and files are
/// removed only through the protected backend. A day-named symlink is never
/// followed and never unlinked: it is skipped and counted, and coverage turns
/// partial, so retention can never delete outside the directory.
fn prune_expired(dir: &Path, today: NaiveDate, retention_days: u32) -> PruneOutcome {
    let cutoff = today
        .checked_sub_days(Days::new(u64::from(retention_days)))
        .unwrap_or(today);
    let mut outcome = PruneOutcome::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return outcome,
        Err(error) => {
            outcome.first_error = Some(error.kind());
            return outcome;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(day) = usage_journal_day(&name) else {
            continue;
        };
        if day >= cutoff || day == today {
            continue;
        }
        // `DirEntry::file_type` does not follow links.
        if entry
            .file_type()
            .map(|kind| kind.is_symlink())
            .unwrap_or(true)
        {
            outcome.skipped_links += 1;
            continue;
        }
        match remove_protected_file(&entry.path()) {
            Ok(true) => outcome.removed.push(name),
            Ok(false) => {}
            Err(error) => {
                if error.was_removed() {
                    outcome.removed.push(name);
                }
                outcome.first_error.get_or_insert(error.kind());
            }
        }
    }
    outcome.removed.sort();
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn temp_dir() -> tempfile::TempDir {
        crate::sensitive_file::private_test_tempdir().unwrap()
    }

    fn log_dir(temp: &tempfile::TempDir) -> PathBuf {
        temp.path().join("logs")
    }

    fn day_path(dir: &Path, at: i64) -> PathBuf {
        dir.join(day_file_name(day_of_millis(at)))
    }

    fn read_lines(path: &Path) -> Vec<Value> {
        let text = std::fs::read_to_string(path).unwrap();
        text.lines()
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn kinds(values: &[Value]) -> Vec<String> {
        values
            .iter()
            .map(|value| value["kind"].as_str().unwrap().to_string())
            .collect()
    }

    fn keys(value: &Value) -> Vec<String> {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    }

    fn names(bindings: &[&str], routes: &[&str], models: &[&str]) -> AllowedNames {
        AllowedNames {
            bindings: bindings.iter().map(|value| value.to_string()).collect(),
            routes: routes.iter().map(|value| value.to_string()).collect(),
            models: models.iter().map(|value| value.to_string()).collect(),
        }
    }

    fn all_named(values: &[&str]) -> AllowedNames {
        names(values, values, values)
    }

    fn policy() -> JournalPolicy {
        JournalPolicy::default()
    }

    fn open_named(dir: &Path, policy: JournalPolicy, allowed: AllowedNames) -> UsageJournal {
        UsageJournal::open_with_allowed_names(dir.to_path_buf(), policy, "test-build", allowed)
            .unwrap()
    }

    fn usage(provider: &str, route: &str, upstream: Option<&str>) -> JournalKind {
        JournalKind::Usage(UsageEvent {
            provider: provider.to_string(),
            route: route.to_string(),
            upstream_model: upstream.map(str::to_string),
            purpose: JournalPurpose::Request,
            prompt_tokens: 10,
            completion_tokens: 5,
            total_tokens: 15,
            cache_creation_input_tokens: 0,
            cache_creation_1h_input_tokens: 0,
            cache_read_input_tokens: 0,
            reasoning_tokens: None,
            client_harness: None,
            cache_read_reported: None,
            cache_write_reported: None,
            cache_tokens_in_prompt: None,
            input_output_complete: Some(true),
            price: None,
        })
    }

    fn routed(provider: &str, route: &str, model: &str) -> JournalKind {
        JournalKind::Routed(RoutedEvent {
            provider: provider.to_string(),
            route: route.to_string(),
            model: model.to_string(),
        })
    }

    fn llm_error(binding: &str, route: &str, model: &str, class: LlmErrorClass) -> JournalKind {
        JournalKind::LlmError(LlmErrorEvent {
            binding: binding.to_string(),
            route: route.to_string(),
            model: model.to_string(),
            class,
        })
    }

    fn encoded(kind: JournalKind, allowed: &AllowedNames) -> Value {
        let bytes = encode(allowed, "a".repeat(32), 1_700_000_000_000, kind).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn marker(value: Pending) -> Value {
        serde_json::from_slice(&value.bytes).unwrap()
    }

    #[test]
    fn round_trip_writes_start_records_and_stop_in_order() {
        let temp = temp_dir();
        let dir = log_dir(&temp);
        let journal = open_named(&dir, policy(), all_named(&["prov", "route", "model"]));
        let at = now_ms();
        journal.record(usage("prov", "route", Some("model")), at);
        journal.record(routed("prov", "route", "model"), at);
        journal.record(
            llm_error("prov", "route", "model", LlmErrorClass::Timeout),
            at,
        );
        journal.close(Duration::from_secs(5)).unwrap();
        let values = read_lines(&day_path(&dir, at));
        assert_eq!(
            kinds(&values),
            ["start", "usage", "routed", "llm_error", "stop"]
        );
        assert_eq!(values.last().unwrap()["clean"], Value::Bool(true));
    }

    /// review #7137: both cache shapes survive the file exactly. Gemini's cache
    /// read sits inside the prompt; Anthropic's (defect 8: input 17 + cache read
    /// 3968) sits beside it. A lost `cache_tokens_in_prompt` would change which
    /// rule prices the cache.
    #[test]
    fn both_cache_shapes_round_trip_exactly() {
        let temp = temp_dir();
        let dir = log_dir(&temp);
        let journal = open_named(&dir, policy(), all_named(&["prov", "route", "model"]));
        let at = now_ms();
        let shaped = |prompt: u32, cache_read: u32, inside: bool| {
            let JournalKind::Usage(mut event) = usage("prov", "route", Some("model")) else {
                unreachable!()
            };
            event.prompt_tokens = prompt;
            event.cache_read_input_tokens = cache_read;
            event.cache_tokens_in_prompt = Some(inside);
            event.total_tokens = prompt + event.completion_tokens;
            JournalKind::Usage(event)
        };
        journal.record(shaped(15_940, 11_904, true), at);
        journal.record(shaped(17, 3_968, false), at);
        journal.close(Duration::from_secs(5)).unwrap();
        let values = read_lines(&day_path(&dir, at));
        let usage: Vec<&Value> = values.iter().filter(|v| v["kind"] == "usage").collect();
        assert_eq!(usage.len(), 2);
        assert_eq!(usage[0]["prompt_tokens"], 15_940);
        assert_eq!(usage[0]["cache_read_input_tokens"], 11_904);
        assert_eq!(usage[0]["cache_tokens_in_prompt"], true);
        assert_eq!(usage[1]["prompt_tokens"], 17);
        assert_eq!(usage[1]["cache_read_input_tokens"], 3_968);
        assert_eq!(usage[1]["cache_tokens_in_prompt"], false);
    }

    #[test]
    fn each_kind_serialises_exactly_its_keys() {
        let allowed = all_named(&["prov", "route", "model"]);
        let mut none = match usage("prov", "route", None) {
            JournalKind::Usage(event) => event,
            _ => unreachable!(),
        };
        none.input_output_complete = None;
        let usage_none = encoded(JournalKind::Usage(none), &allowed);
        assert_eq!(
            keys(&usage_none),
            [
                "at",
                "cache_creation_1h_input_tokens",
                "cache_creation_input_tokens",
                "cache_read_input_tokens",
                "completion_tokens",
                "id",
                "kind",
                "prompt_tokens",
                "provider",
                "purpose",
                "route",
                "total_tokens",
                "v",
            ]
        );
        let mut full = match usage("prov", "route", Some("model")) {
            JournalKind::Usage(event) => event,
            _ => unreachable!(),
        };
        full.cache_tokens_in_prompt = Some(true);
        full.cache_read_reported = Some(true);
        full.cache_write_reported = Some(false);
        full.input_output_complete = Some(false);
        full.price = StoredPrice::from_parts(StoredPriceParts {
            currency: "USD".to_string(),
            ..Default::default()
        });
        let usage_full = encoded(JournalKind::Usage(full), &allowed);
        assert_eq!(
            keys(&usage_full),
            [
                "at",
                "cache_creation_1h_input_tokens",
                "cache_creation_input_tokens",
                "cache_read_input_tokens",
                "cache_read_reported",
                "cache_tokens_in_prompt",
                "cache_write_reported",
                "completion_tokens",
                "id",
                "input_output_complete",
                "kind",
                "price",
                "prompt_tokens",
                "provider",
                "purpose",
                "route",
                "total_tokens",
                "upstream_model",
                "v",
            ]
        );
        assert_eq!(
            keys(&encoded(routed("prov", "route", "model"), &allowed)),
            ["at", "id", "kind", "model", "provider", "route", "v"]
        );
        assert_eq!(
            keys(&encoded(
                llm_error("prov", "route", "model", LlmErrorClass::Other),
                &allowed
            )),
            [
                "at", "binding", "class", "id", "kind", "model", "route", "v"
            ]
        );
        assert_eq!(
            keys(&marker(marker_pending(
                5,
                JournalLine::Start(StartRecord {
                    v: JOURNAL_VERSION,
                    id: "a".repeat(32),
                    at: 5,
                    build: "b".to_string(),
                })
            ))),
            ["at", "build", "id", "kind", "v"]
        );
        assert_eq!(
            keys(&marker(stop_pending(5))),
            ["at", "clean", "id", "kind", "v"]
        );
        assert_eq!(
            keys(&marker(gap_pending(GapReason::Overflow, 2, None, None, 5))),
            ["at", "dropped", "id", "kind", "reason", "v"]
        );
        assert_eq!(
            keys(&marker(gap_pending(
                GapReason::Oversize,
                1,
                Some(1),
                Some(2),
                5
            ))),
            ["at", "dropped", "from", "id", "kind", "reason", "to", "v"]
        );
    }

    #[test]
    fn unlisted_names_become_unlisted_and_never_reach_the_file() {
        const CANARY: &str = "mwcanary7Q";
        let temp = temp_dir();
        let dir = log_dir(&temp);
        let journal = open_named(&dir, policy(), AllowedNames::default());
        let at = now_ms();
        journal.record(usage(CANARY, CANARY, Some(CANARY)), at);
        journal.record(routed(CANARY, CANARY, CANARY), at);
        journal.record(llm_error(CANARY, CANARY, CANARY, LlmErrorClass::Other), at);
        journal.flush().unwrap();
        let path = day_path(&dir, at);
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(CANARY), "the canary never reaches the file");
        let values = read_lines(&path);
        let usage_line = values
            .iter()
            .find(|value| value["kind"] == "usage")
            .unwrap();
        assert_eq!(usage_line["provider"], "<unlisted>");
        assert_eq!(usage_line["route"], "<unlisted>");
        assert_eq!(usage_line["upstream_model"], "<unlisted>");
        let routed_line = values
            .iter()
            .find(|value| value["kind"] == "routed")
            .unwrap();
        assert_eq!(routed_line["provider"], "<unlisted>");
        assert_eq!(routed_line["route"], "<unlisted>");
        assert_eq!(routed_line["model"], "<unlisted>");
        let error_line = values
            .iter()
            .find(|value| value["kind"] == "llm_error")
            .unwrap();
        assert_eq!(error_line["binding"], "<unlisted>");
        assert_eq!(error_line["route"], "<unlisted>");
        assert_eq!(error_line["model"], "<unlisted>");
    }

    #[test]
    fn kept_names_are_written_whole_or_invalid() {
        let key_shaped = concat!("sk", "-proj-abcdefghijklmnop");
        let long = "a".repeat(129);
        let spaced = "has space";
        let accented = "modèle";
        let allowed = all_named(&[key_shaped, long.as_str(), spaced, accented]);
        let temp = temp_dir();
        let dir = log_dir(&temp);
        let journal = open_named(&dir, policy(), allowed);
        let at = now_ms();
        journal.record(routed(key_shaped, spaced, long.as_str()), at);
        journal.record(usage(accented, "route", None), at);
        journal.flush().unwrap();
        let path = day_path(&dir, at);
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains(long.as_str()),
            "an over-long name is never truncated"
        );
        assert!(!raw.contains(&long[..128]), "not even its first 128 bytes");
        let values = read_lines(&path);
        let routed_line = values
            .iter()
            .find(|value| value["kind"] == "routed")
            .unwrap();
        assert_eq!(routed_line["provider"], "<invalid>");
        assert_eq!(routed_line["route"], "<invalid>");
        assert_eq!(routed_line["model"], "<invalid>");
        let usage_line = values
            .iter()
            .find(|value| value["kind"] == "usage")
            .unwrap();
        assert_eq!(usage_line["provider"], "<invalid>");
    }

    #[test]
    fn llm_error_serialises_only_its_five_values() {
        let temp = temp_dir();
        let dir = log_dir(&temp);
        let journal = open_named(&dir, policy(), all_named(&["binding", "route", "model"]));
        let at = now_ms();
        for class in [
            LlmErrorClass::Timeout,
            LlmErrorClass::Connect,
            LlmErrorClass::Http4xx,
            LlmErrorClass::Http5xx,
            LlmErrorClass::Other,
        ] {
            journal.record(llm_error("binding", "route", "model", class), at);
        }
        journal.flush().unwrap();
        let values = read_lines(&day_path(&dir, at));
        let classes: Vec<&str> = values
            .iter()
            .filter(|value| value["kind"] == "llm_error")
            .map(|value| value["class"].as_str().unwrap())
            .collect();
        assert_eq!(
            classes,
            ["timeout", "connect", "http_4xx", "http_5xx", "other"]
        );
        for value in values.iter().filter(|value| value["kind"] == "llm_error") {
            assert_eq!(
                keys(value),
                [
                    "at", "binding", "class", "id", "kind", "model", "route", "v"
                ]
            );
        }
    }

    fn day_back(today: NaiveDate, days: u64) -> NaiveDate {
        today.checked_sub_days(Days::new(days)).unwrap()
    }

    fn fixture(dir: &Path, day: NaiveDate, body: &[u8]) -> PathBuf {
        let path = dir.join(day_file_name(day));
        crate::sensitive_file::write_protected_file_sync(&path, body).unwrap();
        path
    }

    #[test]
    fn pruning_removes_only_expired_exact_day_names() {
        let temp = temp_dir();
        let dir = log_dir(&temp);
        create_private_directory_tree(&dir).unwrap();
        let today = Utc::now().date_naive();
        let old = day_back(today, 2);
        let old_path = fixture(&dir, old, b"{}\n");
        let backup = dir.join(format!("{}.bak", day_file_name(old)));
        crate::sensitive_file::write_protected_file_sync(&backup, b"{}\n").unwrap();
        let unpadded = dir.join("usage-2026-10-1.jsonl");
        crate::sensitive_file::write_protected_file_sync(&unpadded, b"{}\n").unwrap();
        let garbage = dir.join("usage-x.jsonl");
        crate::sensitive_file::write_protected_file_sync(&garbage, b"{}\n").unwrap();
        // review #7219: a signed year parses under chrono's `%Y` (year 26).
        let signed = dir.join("usage-+026-11-01.jsonl");
        crate::sensitive_file::write_protected_file_sync(&signed, b"{}\n").unwrap();
        let audit = dir.join(format!("audit-{}.jsonl", old.format("%Y-%m-%d")));
        crate::sensitive_file::write_protected_file_sync(&audit, b"{}\n").unwrap();
        let journal = open_named(
            &dir,
            JournalPolicy {
                retention_days: 1,
                ..policy()
            },
            AllowedNames::default(),
        );
        assert!(!old_path.exists(), "an expired exact day file is removed");
        assert!(backup.exists(), "a suffixed name is never touched");
        assert!(unpadded.exists(), "an unpadded date is never touched");
        assert!(garbage.exists(), "a non-day name is never touched");
        assert!(
            signed.exists(),
            "a name the writer would not create is never touched"
        );
        assert!(audit.exists(), "an audit file is never touched");
        journal.close(Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn retention_zero_keeps_only_today_and_ninety_acts_as_thirty() {
        let today = Utc::now().date_naive();
        let temp = temp_dir();
        let dir = log_dir(&temp);
        create_private_directory_tree(&dir).unwrap();
        let yesterday = fixture(&dir, day_back(today, 1), b"{}\n");
        let today_path = fixture(&dir, today, b"{}\n");
        let journal = open_named(
            &dir,
            JournalPolicy {
                retention_days: 0,
                ..policy()
            },
            AllowedNames::default(),
        );
        assert!(!yesterday.exists(), "0 keeps only today");
        assert!(today_path.exists());
        journal.close(Duration::from_secs(5)).unwrap();

        let temp = temp_dir();
        let dir = log_dir(&temp);
        create_private_directory_tree(&dir).unwrap();
        let expired = fixture(&dir, day_back(today, 40), b"{}\n");
        let kept = fixture(&dir, day_back(today, 20), b"{}\n");
        let journal = open_named(
            &dir,
            JournalPolicy {
                retention_days: 90,
                ..policy()
            },
            AllowedNames::default(),
        );
        assert!(!expired.exists(), "90 days acts as the 30-day cap");
        assert!(kept.exists());
        journal.close(Duration::from_secs(5)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn pruning_skips_a_day_named_symlink_and_reports_it() {
        use std::os::unix::fs::MetadataExt;
        let temp = temp_dir();
        let dir = log_dir(&temp);
        create_private_directory_tree(&dir).unwrap();
        let target = temp.path().join("outside.jsonl");
        crate::sensitive_file::write_protected_file_sync(&target, b"target\n").unwrap();
        let target_ino = std::fs::metadata(&target).unwrap().ino();
        let link = dir.join(day_file_name(day_back(Utc::now().date_naive(), 2)));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let journal = open_named(
            &dir,
            JournalPolicy {
                retention_days: 0,
                ..policy()
            },
            AllowedNames::default(),
        );
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the day-named link is neither followed nor removed"
        );
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"target\n",
            "the link target's bytes are unchanged"
        );
        assert_eq!(
            std::fs::metadata(&target).unwrap().ino(),
            target_ino,
            "the link target is the same inode"
        );
        assert_eq!(journal.skipped_links(), 1);
        assert!(journal.partial(), "a skipped link makes coverage partial");
        journal.close(Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn a_replaced_day_file_gets_a_gap_before_the_next_record() {
        let temp = temp_dir();
        let dir = log_dir(&temp);
        let journal = open_named(&dir, policy(), all_named(&["prov", "route", "model"]));
        let at = now_ms();
        journal.record(usage("prov", "route", Some("model")), at);
        journal.flush().unwrap();
        let path = day_path(&dir, at);
        let moved = dir.join("moved.jsonl");
        std::fs::rename(&path, &moved).unwrap();
        crate::sensitive_file::write_protected_file_sync(&path, b"").unwrap();
        journal.record(routed("prov", "route", "model"), at);
        journal.flush().unwrap();
        let values = read_lines(&path);
        let gap_position = values
            .iter()
            .position(|value| value["kind"] == "gap" && value["reason"] == "file_replaced")
            .expect("a file_replaced gap is written");
        let routed_position = values
            .iter()
            .position(|value| value["kind"] == "routed")
            .expect("the record is written");
        assert!(gap_position < routed_position);
        let moved_values = read_lines(&moved);
        assert!(
            !moved_values.iter().any(|value| value["kind"] == "routed"),
            "the moved file gained nothing"
        );
        journal.close(Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn an_oversize_line_is_dropped_and_gapped() {
        let temp = temp_dir();
        let dir = log_dir(&temp);
        let journal = open_named(
            &dir,
            JournalPolicy {
                line_cap: 200,
                ..policy()
            },
            all_named(&["prov", "route", "model"]),
        );
        let at = now_ms();
        journal.record(usage("prov", "route", Some("model")), at);
        journal.flush().unwrap();
        assert_eq!(journal.oversize(), 1);
        let values = read_lines(&day_path(&dir, at));
        assert!(values.iter().any(|value| {
            value["kind"] == "gap" && value["reason"] == "oversize" && value["dropped"] == 1
        }));
        assert!(!values.iter().any(|value| value["kind"] == "usage"));
        assert!(journal.partial());
        journal.close(Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn the_day_cap_stops_the_day_with_one_gap() {
        let temp = temp_dir();
        let dir = log_dir(&temp);
        let journal = open_named(
            &dir,
            JournalPolicy {
                day_cap: 800,
                ..policy()
            },
            all_named(&["prov", "route", "model"]),
        );
        let at = now_ms();
        for _ in 0..40 {
            journal.record(usage("prov", "route", Some("model")), at);
        }
        journal.flush().unwrap();
        let path = day_path(&dir, at);
        let size = std::fs::metadata(&path).unwrap().len();
        assert!(size <= 800 + 512, "the file stays within cap + reserve");
        let values = read_lines(&path);
        assert_eq!(
            values
                .iter()
                .filter(|value| value["kind"] == "gap" && value["reason"] == "day_cap")
                .count(),
            1
        );
        assert!(
            journal.lost() > 0,
            "the rest of the day is dropped and counted"
        );
        journal.close(Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn flush_includes_records_queued_after_batch_collection() {
        // Hold the worker at a second synchronous checkpoint. Reading the
        // file after the first reply then cannot race the *next* batch.
        const SEED: usize = 0x61f105;
        for batch_max in [1, 2, 5, 11] {
            let temp = temp_dir();
            let dir = log_dir(&temp);
            let count = batch_max + 1 + SEED % (batch_max + 3);
            let journal = open_named(
                &dir,
                JournalPolicy {
                    queue_capacity: count,
                    batch_max,
                    ..policy()
                },
                all_named(&["prov", "route", "model"]),
            );
            journal.flush().unwrap();
            let at = now_ms().div_euclid(86_400_000) * 86_400_000 + 1_000;
            let pause = journal.test_hooks().pause();
            for i in 0..count {
                journal.record(usage("prov", "route", Some("model")), at + i as i64);
            }
            assert_eq!(journal.dropped(), 0);
            let (first, ack) = mpsc::sync_channel(1);
            let (barrier, resume) = mpsc::sync_channel(0);
            {
                let control = journal.control.lock().unwrap();
                control.send(Control::Flush(first)).unwrap();
                control.send(Control::Flush(barrier)).unwrap();
            }
            drop(pause);
            ack.recv_timeout(FLUSH_TIMEOUT).unwrap().unwrap();
            let written = read_lines(&day_path(&dir, at))
                .into_iter()
                .filter(|v| v["kind"] == "usage")
                .count();
            resume.recv_timeout(FLUSH_TIMEOUT).unwrap().unwrap();
            journal.close(Duration::from_secs(5)).unwrap();
            assert_eq!(written, count, "seed {SEED:x} batch_max={batch_max}");
        }
    }

    #[test]
    fn a_full_queue_drops_and_reports_an_overflow_gap() {
        let temp = temp_dir();
        let dir = log_dir(&temp);
        let journal = open_named(
            &dir,
            JournalPolicy {
                queue_capacity: 2,
                batch_max: 2,
                ..policy()
            },
            all_named(&["prov", "route", "model"]),
        );
        journal.flush().unwrap();
        let at = now_ms();
        let guard = journal.test_hooks().pause();
        for _ in 0..20 {
            journal.record(routed("prov", "route", "model"), at);
        }
        let dropped = journal.dropped();
        assert!(
            dropped >= 16,
            "records beyond the queue are dropped: {dropped}"
        );
        assert!(journal.partial());
        drop(guard);
        journal.flush().unwrap();
        let values = read_lines(&day_path(&dir, at));
        let gap = values
            .iter()
            .find(|value| value["kind"] == "gap" && value["reason"] == "overflow")
            .expect("an overflow gap is written");
        assert_eq!(gap["dropped"].as_u64().unwrap(), dropped);
        journal.close(Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn a_write_failure_is_counted_and_gapped_on_the_next_batch() {
        let temp = temp_dir();
        let dir = log_dir(&temp);
        let journal = open_named(&dir, policy(), all_named(&["prov", "route", "model"]));
        let at = now_ms();
        journal.flush().unwrap();
        {
            let guard = journal.test_hooks().pause();
            journal.record(usage("prov", "route", Some("model")), at);
            journal.test_hooks().fail_next_write();
            drop(guard);
        }
        let _ = journal.flush();
        assert!(journal.write_failed(), "the injected write failed");
        assert_eq!(journal.lost(), 1, "the failed batch is counted lost");
        journal.record(routed("prov", "route", "model"), at);
        journal.flush().unwrap();
        let values = read_lines(&day_path(&dir, at));
        let gap_position = values
            .iter()
            .position(|value| value["kind"] == "gap" && value["reason"] == "write_failed")
            .expect("a write_failed gap is written");
        let record_position = values
            .iter()
            .position(|value| value["kind"] == "routed")
            .expect("the next record is written");
        assert!(gap_position < record_position);
        assert!(
            !values.iter().any(|value| value["kind"] == "usage"),
            "the lost record is absent"
        );
        journal.close(Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn close_with_a_full_queue_drains_and_stops() {
        let temp = temp_dir();
        let dir = log_dir(&temp);
        let journal = Arc::new(open_named(
            &dir,
            JournalPolicy {
                queue_capacity: 2,
                batch_max: 2,
                ..policy()
            },
            all_named(&["prov", "route", "model"]),
        ));
        journal.flush().unwrap();
        let at = now_ms();
        let guard = journal.test_hooks().pause();
        for _ in 0..10 {
            journal.record(routed("prov", "route", "model"), at);
        }
        let dropped_before = journal.dropped();
        assert!(dropped_before >= 4, "a full queue drops records");
        let close = std::thread::scope(|scope| {
            let handle = scope.spawn(|| journal.close(Duration::from_secs(5)));
            std::thread::sleep(Duration::from_millis(100));
            drop(guard);
            handle.join().unwrap()
        });
        assert!(close.is_ok(), "close survives a full queue: {close:?}");
        journal.record(routed("prov", "route", "model"), at);
        assert!(
            journal.dropped() > dropped_before,
            "a record after close is dropped and counted"
        );
        let values = read_lines(&day_path(&dir, at));
        assert_eq!(values.last().unwrap()["kind"], "stop");
        assert_eq!(values.last().unwrap()["clean"], true);
        let routed_count = values
            .iter()
            .filter(|value| value["kind"] == "routed")
            .count() as u64;
        assert_eq!(
            routed_count,
            10 - dropped_before,
            "every queued record is written and every dropped one counted"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_day_file_is_private_and_the_directory_is_owned_only() {
        use std::os::unix::fs::PermissionsExt;
        let temp = temp_dir();
        let dir = log_dir(&temp);
        let journal = open_named(&dir, policy(), all_named(&["prov"]));
        let at = now_ms();
        journal.record(routed("prov", "route", "model"), at);
        journal.close(Duration::from_secs(5)).unwrap();
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let file_mode = std::fs::metadata(day_path(&dir, at))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
    }

    #[test]
    fn ids_are_unique_and_lowercase_hex() {
        let temp = temp_dir();
        let dir = log_dir(&temp);
        let journal = open_named(&dir, policy(), all_named(&["prov"]));
        let at = now_ms();
        for _ in 0..1000 {
            journal.record(routed("prov", "route", "model"), at);
        }
        journal.close(Duration::from_secs(10)).unwrap();
        let values = read_lines(&day_path(&dir, at));
        let ids: Vec<String> = values
            .iter()
            .filter(|value| value["kind"] == "routed")
            .map(|value| value["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(ids.len(), 1000);
        let unique: HashSet<String> = ids.iter().cloned().collect();
        assert_eq!(unique.len(), 1000);
        for id in &ids {
            assert_eq!(id.len(), 32);
            assert!(
                id.bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            );
        }
    }

    #[test]
    fn a_price_needs_a_three_letter_uppercase_currency() {
        let priced = |currency: &str| {
            StoredPrice::from_parts(StoredPriceParts {
                currency: currency.to_string(),
                ..Default::default()
            })
        };
        assert!(priced("USD").is_some());
        assert!(priced("usd").is_none());
        assert!(priced("US").is_none());
        assert!(priced("US1").is_none());
        assert!(priced("EURO").is_none());
        let mut parts = StoredPriceParts {
            currency: "USD".to_string(),
            ..Default::default()
        };
        parts.catalog_fetched_at = Some("not a date".to_string());
        assert_eq!(
            StoredPrice::from_parts(parts).unwrap().catalog_fetched_at,
            None
        );
        let mut bad = StoredPriceParts {
            currency: "USD".to_string(),
            ..Default::default()
        };
        bad.total_cost = f64::NAN;
        assert!(StoredPrice::from_parts(bad).is_none());
    }

    fn bytes_of(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    fn price_json() -> Value {
        serde_json::json!({
            "prompt_cost": 0.1,
            "completion_cost": 0.2,
            "cache_cost": 0.0,
            "total_cost": 0.3,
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

    #[test]
    fn every_written_record_reads_back_equal() {
        const AT: i64 = 1_700_000_000_000;
        let window = AT..=AT;
        let allowed = all_named(&["prov", "route", "model"]);

        let mut priced = match usage("prov", "route", Some("model")) {
            JournalKind::Usage(event) => event,
            _ => unreachable!(),
        };
        let stored = StoredPrice::from_parts(StoredPriceParts {
            currency: "USD".to_string(),
            unpriced: false,
            ..Default::default()
        })
        .unwrap();
        priced.price = Some(stored.clone());

        let start = marker(marker_pending(
            AT,
            JournalLine::Start(StartRecord {
                v: JOURNAL_VERSION,
                id: "a".repeat(32),
                at: AT,
                build: "test-build".to_string(),
            }),
        ));
        let stop = marker(stop_pending(AT));
        let gap = marker(gap_pending(GapReason::Overflow, 2, Some(AT), Some(AT), AT));

        let cases = [
            (
                encoded(usage("prov", "route", Some("model")), &allowed),
                Some(PriceState::Unpriced(UnpricedReason::NotPricedAtRecord)),
            ),
            (
                encoded(JournalKind::Usage(priced), &allowed),
                Some(PriceState::Priced(stored)),
            ),
            (encoded(routed("prov", "route", "model"), &allowed), None),
            (
                encoded(
                    llm_error("prov", "route", "model", LlmErrorClass::Timeout),
                    &allowed,
                ),
                None,
            ),
            (start, None),
            (stop, None),
            (gap, None),
        ];

        for (value, expected_price) in cases {
            let expected: JournalLine = serde_json::from_value(value.clone()).unwrap();
            let read = parse_line(&bytes_of(&value), window.clone()).expect("written line parses");
            assert_eq!(read.line, expected);
            assert_eq!(read.price, expected_price);
        }
    }

    #[test]
    fn cache_report_presence_round_trips_and_legacy_absence_is_none() {
        const AT: i64 = 1_700_000_000_000;
        let allowed = all_named(&["prov", "route", "model"]);
        let mut event = match usage("prov", "route", Some("model")) {
            JournalKind::Usage(event) => event,
            _ => unreachable!(),
        };
        event.cache_read_reported = Some(true);
        event.cache_write_reported = Some(false);
        let value = encoded(JournalKind::Usage(event), &allowed);
        assert_eq!(value["cache_read_reported"], Value::Bool(true));
        assert_eq!(value["cache_write_reported"], Value::Bool(false));
        let read = parse_line(&bytes_of(&value), AT..=AT).expect("presence flags parse");
        let JournalLine::Usage(record) = read.line else {
            panic!("a usage line reads as usage");
        };
        assert_eq!(record.cache_read_reported, Some(true));
        assert_eq!(record.cache_write_reported, Some(false));

        let legacy = serde_json::json!({
            "kind": "usage",
            "v": JOURNAL_VERSION,
            "id": "a".repeat(32),
            "at": AT,
            "provider": "prov",
            "route": "route",
            "purpose": "request",
            "prompt_tokens": 10,
            "completion_tokens": 5,
            "total_tokens": 15,
            "cache_creation_input_tokens": 0,
            "cache_creation_1h_input_tokens": 0,
            "cache_read_input_tokens": 0,
            "cache_tokens_in_prompt": true,
            "input_output_complete": true
        });
        let read = parse_line(&bytes_of(&legacy), AT..=AT).expect("a legacy line parses");
        let JournalLine::Usage(record) = read.line else {
            panic!("a usage line reads as usage");
        };
        assert_eq!(record.cache_read_reported, None);
        assert_eq!(record.cache_write_reported, None);
        let serialized = serde_json::to_value(&record).unwrap();
        assert!(serialized.get("cache_read_reported").is_none());
        assert!(serialized.get("cache_write_reported").is_none());
    }

    #[test]
    fn a_forged_extra_field_is_rejected() {
        const AT: i64 = 1_700_000_000_000;
        let window = AT..=AT;
        let allowed = all_named(&["prov", "route", "model"]);

        let mut usage_value = encoded(usage("prov", "route", Some("model")), &allowed);
        usage_value
            .as_object_mut()
            .unwrap()
            .insert("prompt".to_string(), Value::String("canary".to_string()));
        assert_eq!(
            parse_line(&bytes_of(&usage_value), window.clone()),
            Err(RejectReason::UnknownField)
        );

        let mut routed_value = encoded(routed("prov", "route", "model"), &allowed);
        routed_value
            .as_object_mut()
            .unwrap()
            .insert("prompt".to_string(), Value::String("canary".to_string()));
        assert_eq!(
            parse_line(&bytes_of(&routed_value), window.clone()),
            Err(RejectReason::UnknownField)
        );

        let mut start_value = marker(marker_pending(
            AT,
            JournalLine::Start(StartRecord {
                v: JOURNAL_VERSION,
                id: "a".repeat(32),
                at: AT,
                build: "test-build".to_string(),
            }),
        ));
        start_value
            .as_object_mut()
            .unwrap()
            .insert("prompt".to_string(), Value::String("canary".to_string()));
        assert_eq!(
            parse_line(&bytes_of(&start_value), window),
            Err(RejectReason::UnknownField)
        );
    }

    #[test]
    fn an_unknown_version_or_kind_is_rejected() {
        const AT: i64 = 1_700_000_000_000;
        let window = AT..=AT;
        let allowed = all_named(&["prov", "route", "model"]);
        let base = encoded(usage("prov", "route", Some("model")), &allowed);

        let mut version = base.clone();
        version.as_object_mut().unwrap().insert(
            "v".to_string(),
            Value::Number(serde_json::Number::from(2u64)),
        );
        assert_eq!(
            parse_line(&bytes_of(&version), window.clone()),
            Err(RejectReason::UnknownVersion)
        );

        let mut kind = base;
        kind.as_object_mut()
            .unwrap()
            .insert("kind".to_string(), Value::String("mystery".to_string()));
        assert_eq!(
            parse_line(&bytes_of(&kind), window),
            Err(RejectReason::UnknownKind)
        );
    }

    #[test]
    fn a_bad_id_is_rejected() {
        const AT: i64 = 1_700_000_000_000;
        let window = AT..=AT;
        let allowed = all_named(&["prov", "route", "model"]);
        let base = encoded(usage("prov", "route", Some("model")), &allowed);

        for id in ["A".repeat(32), "a".repeat(31), "g".repeat(32)] {
            let mut value = base.clone();
            value
                .as_object_mut()
                .unwrap()
                .insert("id".to_string(), Value::String(id));
            assert_eq!(
                parse_line(&bytes_of(&value), window.clone()),
                Err(RejectReason::BadId)
            );
        }
    }

    #[test]
    fn an_at_outside_the_window_is_rejected() {
        const AT: i64 = 1_700_000_000_000;
        let window = (AT - 1)..=(AT + 1);
        let allowed = all_named(&["prov", "route", "model"]);
        let base = encoded(usage("prov", "route", Some("model")), &allowed);

        for at in [AT - 1, AT, AT + 1] {
            let mut value = base.clone();
            value
                .as_object_mut()
                .unwrap()
                .insert("at".to_string(), Value::Number(at.into()));
            assert!(
                parse_line(&bytes_of(&value), window.clone()).is_ok(),
                "{at}"
            );
        }
        for at in [AT - 2, AT + 2] {
            let mut value = base.clone();
            value
                .as_object_mut()
                .unwrap()
                .insert("at".to_string(), Value::Number(at.into()));
            assert_eq!(
                parse_line(&bytes_of(&value), window.clone()),
                Err(RejectReason::AtOutOfRange)
            );
        }
        let mut text_at = base;
        text_at
            .as_object_mut()
            .unwrap()
            .insert("at".to_string(), Value::String("now".to_string()));
        assert_eq!(
            parse_line(&bytes_of(&text_at), window),
            Err(RejectReason::Malformed)
        );
    }

    #[test]
    fn a_bad_name_is_rejected() {
        const AT: i64 = 1_700_000_000_000;
        let window = AT..=AT;
        let allowed = all_named(&["prov", "route", "model"]);
        let base = encoded(usage("prov", "route", Some("model")), &allowed);

        for name in [
            "has\ttab".to_string(),
            "a".repeat(129),
            concat!("sk", "-proj-abcdefghijklmnop").to_string(),
        ] {
            let mut value = base.clone();
            value
                .as_object_mut()
                .unwrap()
                .insert("provider".to_string(), Value::String(name));
            assert_eq!(
                parse_line(&bytes_of(&value), window.clone()),
                Err(RejectReason::BadName)
            );
        }

        let mut long_build = marker(marker_pending(
            AT,
            JournalLine::Start(StartRecord {
                v: JOURNAL_VERSION,
                id: "a".repeat(32),
                at: AT,
                build: "b".repeat(10),
            }),
        ));
        long_build
            .as_object_mut()
            .unwrap()
            .insert("build".to_string(), Value::String("b".repeat(65)));
        assert_eq!(
            parse_line(&bytes_of(&long_build), window),
            Err(RejectReason::BadName)
        );
    }

    #[test]
    fn a_count_over_the_bound_is_rejected() {
        const AT: i64 = 1_700_000_000_000;
        const OVER: u64 = 1_000_000_001;
        let window = AT..=AT;
        let allowed = all_named(&["prov", "route", "model"]);

        let mut usage_value = encoded(usage("prov", "route", Some("model")), &allowed);
        usage_value.as_object_mut().unwrap().insert(
            "prompt_tokens".to_string(),
            Value::Number(serde_json::Number::from(OVER)),
        );
        assert_eq!(
            parse_line(&bytes_of(&usage_value), window.clone()),
            Err(RejectReason::CountTooLarge)
        );

        let mut gap_value = marker(gap_pending(GapReason::Overflow, 1, Some(AT), Some(AT), AT));
        gap_value.as_object_mut().unwrap().insert(
            "dropped".to_string(),
            Value::Number(serde_json::Number::from(OVER)),
        );
        assert_eq!(
            parse_line(&bytes_of(&gap_value), window),
            Err(RejectReason::CountTooLarge)
        );
    }

    #[test]
    fn an_invalid_price_is_unpriced_never_clamped() {
        const AT: i64 = 1_700_000_000_000;
        let window = AT..=AT;
        let allowed = all_named(&["prov", "route", "model"]);
        let base = encoded(usage("prov", "route", Some("model")), &allowed);

        let invalid = [
            (
                "total_cost",
                Value::Number(serde_json::Number::from_f64(-1.0).unwrap()),
            ),
            ("currency", Value::String("usd".to_string())),
            ("currency", Value::String("USDX".to_string())),
        ];
        for (field, replacement) in invalid {
            let mut value = base.clone();
            let mut price = price_json();
            price
                .as_object_mut()
                .unwrap()
                .insert(field.to_string(), replacement);
            value
                .as_object_mut()
                .unwrap()
                .insert("price".to_string(), price);
            let read = parse_line(&bytes_of(&value), window.clone()).expect("line still parses");
            assert_eq!(
                read.price,
                Some(PriceState::Unpriced(UnpricedReason::InvalidPrice))
            );
            let JournalLine::Usage(record) = &read.line else {
                unreachable!("the fixture is a usage line");
            };
            assert!(record.price.is_none(), "no invalid price is retained");
        }
    }

    #[test]
    fn a_line_over_the_cap_or_not_an_object_is_rejected() {
        let window = i64::MIN..=i64::MAX;
        assert_eq!(
            parse_line(&vec![b'x'; MAX_LINE_BYTES + 1], window.clone()),
            Err(RejectReason::LineTooLong)
        );
        for line in [b"[]".as_slice(), b"\"x\"".as_slice(), &[0xff, 0xfe]] {
            assert_eq!(
                parse_line(line, window.clone()),
                Err(RejectReason::Malformed)
            );
        }
    }

    #[test]
    fn a_forged_extra_field_inside_the_price_is_rejected() {
        const AT: i64 = 1_700_000_000_000;
        let window = AT..=AT;
        let allowed = all_named(&["prov", "route", "model"]);
        let base = encoded(usage("prov", "route", Some("model")), &allowed);

        for (field, replacement) in [
            ("prompt", Value::String("canary".to_string())),
            (
                "base_url",
                Value::String("https://example.test".to_string()),
            ),
        ] {
            let mut value = base.clone();
            let mut price = price_json();
            price
                .as_object_mut()
                .unwrap()
                .insert(field.to_string(), replacement);
            value
                .as_object_mut()
                .unwrap()
                .insert("price".to_string(), price);
            assert_eq!(
                parse_line(&bytes_of(&value), window.clone()),
                Err(RejectReason::UnknownField),
                "a forged price key {field} is a schema violation"
            );
        }
    }

    #[test]
    fn a_price_recorded_as_unpriced_is_unpriced_at_record() {
        const AT: i64 = 1_700_000_000_000;
        let window = AT..=AT;
        let allowed = all_named(&["prov", "route", "model"]);
        let mut value = encoded(usage("prov", "route", Some("model")), &allowed);
        let mut price = price_json();
        price
            .as_object_mut()
            .unwrap()
            .insert("unpriced".to_string(), Value::Bool(true));
        value
            .as_object_mut()
            .unwrap()
            .insert("price".to_string(), price);

        let read = parse_line(&bytes_of(&value), window).expect("the line parses");
        assert_eq!(
            read.price,
            Some(PriceState::Unpriced(UnpricedReason::UnpricedAtRecord))
        );
        let JournalLine::Usage(record) = &read.line else {
            unreachable!("the fixture is a usage line");
        };
        assert!(record.price.is_none(), "no zero-priced value is retained");
    }

    #[test]
    fn the_record_keeps_a_price_only_when_priced() {
        const AT: i64 = 1_700_000_000_000;
        let window = AT..=AT;
        let allowed = all_named(&["prov", "route", "model"]);
        let base = encoded(usage("prov", "route", Some("model")), &allowed);

        let mut cases = vec![base.clone()];
        let mut valid = base.clone();
        valid
            .as_object_mut()
            .unwrap()
            .insert("price".to_string(), price_json());
        cases.push(valid);
        let mut flagged = base.clone();
        let mut flagged_price = price_json();
        flagged_price
            .as_object_mut()
            .unwrap()
            .insert("unpriced".to_string(), Value::Bool(true));
        flagged
            .as_object_mut()
            .unwrap()
            .insert("price".to_string(), flagged_price);
        cases.push(flagged);
        for (field, replacement) in [
            (
                "total_cost",
                Value::Number(serde_json::Number::from_f64(-1.0).unwrap()),
            ),
            ("currency", Value::String("usd".to_string())),
            ("currency", Value::String("USDX".to_string())),
        ] {
            let mut value = base.clone();
            let mut price = price_json();
            price
                .as_object_mut()
                .unwrap()
                .insert(field.to_string(), replacement);
            value
                .as_object_mut()
                .unwrap()
                .insert("price".to_string(), price);
            cases.push(value);
        }

        for value in cases {
            let read = parse_line(&bytes_of(&value), window.clone()).expect("the line parses");
            let JournalLine::Usage(record) = &read.line else {
                unreachable!("the fixtures are usage lines");
            };
            let state = read.price.as_ref().expect("usage has a price state");
            assert_eq!(
                record.price.is_some(),
                matches!(state, PriceState::Priced(_)),
                "price presence must follow the price state"
            );
            if let PriceState::Priced(price) = state {
                assert!(!price.unpriced, "Priced always has unpriced == false");
            }
        }
    }

    #[test]
    fn a_future_version_with_new_fields_is_unknown_version() {
        const AT: i64 = 1_700_000_000_000;
        let window = AT..=AT;
        let allowed = all_named(&["prov", "route", "model"]);
        let base = encoded(usage("prov", "route", Some("model")), &allowed);

        let mut future = base.clone();
        future.as_object_mut().unwrap().insert(
            "v".to_string(),
            Value::Number(serde_json::Number::from(2u64)),
        );
        future
            .as_object_mut()
            .unwrap()
            .insert("prompt".to_string(), Value::String("canary".to_string()));
        assert_eq!(
            parse_line(&bytes_of(&future), window.clone()),
            Err(RejectReason::UnknownVersion)
        );

        let mut forged = base;
        forged
            .as_object_mut()
            .unwrap()
            .insert("prompt".to_string(), Value::String("canary".to_string()));
        assert_eq!(
            parse_line(&bytes_of(&forged), window),
            Err(RejectReason::UnknownField)
        );
    }

    #[test]
    fn placeholder_names_read_back_equal() {
        const AT: i64 = 1_700_000_000_000;
        let window = AT..=AT;

        let unlisted = AllowedNames::default();
        let cases = [
            (
                encoded(usage("prov", "route", Some("model")), &unlisted),
                "<unlisted>",
            ),
            (
                encoded(routed("prov", "route", "model"), &unlisted),
                "<unlisted>",
            ),
        ];
        for (value, placeholder) in cases {
            assert_eq!(value["provider"], Value::String(placeholder.to_string()));
            let expected: JournalLine = serde_json::from_value(value.clone()).unwrap();
            let read = parse_line(&bytes_of(&value), window.clone()).expect("placeholders parse");
            assert_eq!(read.line, expected);
        }

        let allowed = all_named(&["has space"]);
        let cases = [
            (
                encoded(usage("has space", "has space", Some("has space")), &allowed),
                "<invalid>",
            ),
            (
                encoded(routed("has space", "has space", "has space"), &allowed),
                "<invalid>",
            ),
        ];
        for (value, placeholder) in cases {
            assert_eq!(value["provider"], Value::String(placeholder.to_string()));
            let expected: JournalLine = serde_json::from_value(value.clone()).unwrap();
            let read = parse_line(&bytes_of(&value), window.clone()).expect("placeholders parse");
            assert_eq!(read.line, expected);
        }
    }

    #[test]
    fn unpriced_reasons_have_stable_words() {
        assert_eq!(
            UnpricedReason::NotPricedAtRecord.as_str(),
            "not_priced_at_record"
        );
        assert_eq!(
            UnpricedReason::UnpricedAtRecord.as_str(),
            "unpriced_at_record"
        );
        assert_eq!(UnpricedReason::InvalidPrice.as_str(), "invalid_price");
    }

    #[test]
    fn prop_v1_backward_compat_and_client_harness_allowlist() {
        const SEED: u64 = 0x00A1_10C4_2026_1213;
        let mut s = SEED;
        let mut next = || -> u64 {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        // Old v1 usage record without reasoning_tokens or client_harness MUST parse cleanly.
        let v1_json = serde_json::json!({
            "kind": "usage",
            "v": 1,
            "id": zero_id(),
            "at": 1_797_200_000_000i64,
            "provider": "openai",
            "route": "gpt-5",
            "purpose": "request",
            "prompt_tokens": 120,
            "completion_tokens": 45,
            "total_tokens": 165,
            "cache_creation_input_tokens": 0,
            "cache_creation_1h_input_tokens": 0,
            "cache_read_input_tokens": 0,
        });
        let window = 1_797_000_000_000i64..=1_798_000_000_000i64;
        let parsed_v1 =
            parse_line(&bytes_of(&v1_json), window.clone()).expect("v1 line must parse");
        if let JournalLine::Usage(rec) = parsed_v1.line {
            assert_eq!(rec.reasoning_tokens, None);
            assert_eq!(rec.client_harness, None);
        } else {
            panic!("expected usage line");
        }

        // Every allow-list input + random untrusted strings must normalize safely <= 32 lowercase ASCII.
        for case in 0..256usize {
            let candidate = match (next() % 11) as usize {
                0..=8 => ALLOWED_CLIENT_HARNESSES[(next() % 9) as usize].to_string(),
                9 => "Claude-CLI".to_string(),
                _ => format!("Mozilla/5.0 Untrusted-{case}/secret-token-xyz"),
            };
            let normalized = normalize_client_harness(Some(&candidate))
                .unwrap_or_else(|| panic!("seed={SEED:#x} case={case}: non-empty dropped"));
            assert!(
                is_valid_client_harness(&normalized) && normalized.len() <= 32,
                "seed={SEED:#x} case={case}: invalid normalized harness {normalized:?}"
            );
            assert!(
                !normalized.contains("secret-token"),
                "seed={SEED:#x} case={case}: raw header leaked into harness {normalized:?}"
            );

            // Journal parse rejects non-allowlisted raw client_harness strings directly.
            let mut bad_line = v1_json.clone();
            bad_line["client_harness"] = serde_json::json!("EvilRawUserAgent/1.0");
            assert_eq!(
                parse_line(&bytes_of(&bad_line), window.clone()).unwrap_err(),
                RejectReason::BadName,
                "seed={SEED:#x} case={case}"
            );
        }
    }
}
