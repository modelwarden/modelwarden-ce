//! Shared audit logger lifetime across request pipelines, bounded repair
//! retries, and recording health independent of historical chain validity.
use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Condvar, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

use mw_core::audit::{AuditError, AuditLogger};
use mw_core::audit_index::{AuditIndexWorker, LOGS_DEFAULT_REDACT_KEYS};
use mw_core::config::{AuditChainConfig, AuditConfig, ModelWardenConfig};
use mw_core::logging_runtime::PreparedLogging;
use mw_core::observability::error_monitoring::{
    ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore,
};
use mw_core::types::AuditEvent;

const MAX_LOGGER_CACHE_ENTRIES: usize = 16;
const MAX_LOGGER_CACHE_OVERFLOW_INFLIGHT: usize = 32;
const MAX_INIT_WAITERS: usize = 128;
const ACTIVATE_BACKOFF_BASE: Duration = Duration::from_secs(1);
const ACTIVATE_BACKOFF_MAX: Duration = Duration::from_secs(30);

struct LoggerInitialization {
    result: OnceLock<Result<Arc<AuditLogger>, AuditError>>,
    notify: tokio::sync::Notify,
    waiters: AtomicUsize,
}

impl LoggerInitialization {
    fn new() -> Self {
        Self {
            result: OnceLock::new(),
            notify: tokio::sync::Notify::new(),
            waiters: AtomicUsize::new(0),
        }
    }
}

struct NotifyOnDrop<'a>(&'a tokio::sync::Notify);

impl Drop for NotifyOnDrop<'_> {
    fn drop(&mut self) {
        self.0.notify_waiters();
    }
}

struct WaiterGuard<'a>(&'a AtomicUsize);

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

enum CacheLookup {
    Hit(Result<Arc<AuditLogger>, AuditError>),
    Initializing(Arc<LoggerInitialization>),
    Miss,
}

/// Lightweight equality key for cached [`AuditLogger`] instances: compares
/// only the audit, audit-chain, and redaction-key configuration without
/// cloning the full [`ModelWardenConfig`] or running JSON serialization +
/// SHA-256 on every tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AuditLoggerKey {
    audit: AuditConfig,
    audit_chain: AuditChainConfig,
    redact_keys: Vec<String>,
}

impl AuditLoggerKey {
    fn from_config(config: &ModelWardenConfig) -> Self {
        Self {
            audit: config.audit.clone(),
            audit_chain: config.audit_chain.clone(),
            redact_keys: config.redact_keys.clone(),
        }
    }

    fn matches(&self, config: &ModelWardenConfig) -> bool {
        self.audit == config.audit
            && self.audit_chain == config.audit_chain
            && self.redact_keys == config.redact_keys
    }
}

enum CachedLogger {
    Initializing(Arc<LoggerInitialization>),
    Ready(Arc<AuditLogger>),
    Failed {
        error: AuditError,
        retry_after: Instant,
    },
}

type LoggerCache = VecDeque<(AuditLoggerKey, CachedLogger)>;
static LOGGERS: OnceLock<Mutex<LoggerCache>> = OnceLock::new();

#[cfg(test)]
fn fingerprint(config: &ModelWardenConfig) -> Result<AuditLoggerKey, AuditError> {
    Ok(AuditLoggerKey::from_config(config))
}

fn absolute_log_dir(raw: &str) -> io::Result<PathBuf> {
    let path = Path::new(raw);
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        std::path::absolute(path)
    }
}

#[derive(Default)]
struct IndexLifecycle {
    directory: Option<PathBuf>,
    enabled: bool,
    retention_days: u32,
    /// The Logs search's effective redaction keys; the index projects its
    /// Logs rows under them.
    logs_redact_keys: Vec<String>,
    worker: Option<Arc<AuditIndexWorker>>,
    retiring: Option<Arc<AuditIndexWorker>>,
    starting: Option<PendingStart>,
    reaping: bool,
    applied_epoch: u64,
    realized_epoch: u64,
    dirty: bool,
    closed: bool,
    done: bool,
    failed: bool,
    activate_failures: u32,
    activate_retry_after: Option<Instant>,
}
struct PendingStart {
    invalidated: Arc<AtomicBool>,
    worker: Option<Arc<AuditIndexWorker>>,
}
#[cfg(test)]
type BeforeActivateHook = Arc<dyn Fn(Arc<AuditIndexWorker>) + Send + Sync>;
#[derive(Default)]
struct LifecycleShared {
    latest_invoked: AtomicU64,
    state: Mutex<IndexLifecycle>,
    changed: Condvar,
    #[cfg(test)]
    before_activate: Mutex<Option<BeforeActivateHook>>,
}
#[derive(Default)]
struct LifecycleAuthority {
    shared: Arc<LifecycleShared>,
    coordinator: Mutex<Option<std::thread::JoinHandle<()>>>,
}
impl LifecycleAuthority {
    fn begin_observation(&self) -> u64 {
        self.shared.latest_invoked.fetch_add(1, Ordering::AcqRel) + 1
    }
    fn ensure_coordinator(&self) -> io::Result<()> {
        let mut thread = self
            .coordinator
            .lock()
            .map_err(|_| io::Error::other("audit index coordinator poisoned"))?;
        if let Some(existing) = thread.as_ref() {
            if !existing.is_finished() {
                return Ok(());
            }
            let closed = self
                .shared
                .state
                .lock()
                .map_err(|_| io::Error::other("audit index lifecycle poisoned"))?
                .closed;
            if closed {
                return Err(io::Error::other("audit index coordinator ended"));
            }
            if let Some(finished) = thread.take() {
                let _ = finished.join();
            }
            tracing::warn!("audit index coordinator exited unexpectedly; respawning");
        }
        let shared = self.shared.clone();
        *thread = Some(
            std::thread::Builder::new()
                .name("mw-audit-index-lifecycle".into())
                .spawn(move || coordinator_loop(shared))?,
        );
        Ok(())
    }
    fn signal_close(&self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.closed = true;
        state.dirty = true;
        if let Some(starting) = &state.starting {
            starting.invalidated.store(true, Ordering::Release);
            if let Some(worker) = &starting.worker {
                worker.request_stop();
            }
        }
        if let Some(worker) = state.worker.take() {
            worker.request_stop();
            debug_assert!(state.retiring.is_none());
            state.retiring = Some(worker);
        }
        self.shared.changed.notify_all();
    }
    #[cfg(test)]
    fn set_before_activate_hook(&self, hook: Option<BeforeActivateHook>) {
        *self
            .shared
            .before_activate
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = hook;
    }
    /// Tests wait for eventual retirement/activation off the publication path.
    #[cfg(test)]
    fn wait_reconciled(&self, epoch: u64, timeout: Duration) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| io::Error::other("audit index lifecycle poisoned"))?;
        while state.realized_epoch < epoch {
            if state.done {
                return Err(io::Error::other("audit index coordinator ended"));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "audit index reconciliation timed out",
                ));
            }
            state = self
                .shared
                .changed
                .wait_timeout(state, remaining)
                .map_err(|_| io::Error::other("audit index lifecycle poisoned"))?
                .0;
        }
        if state.failed {
            Err(io::Error::other("audit index coordinator unavailable"))
        } else {
            Ok(())
        }
    }
    #[cfg(test)]
    fn shutdown_coordinator(&self, timeout: Duration) -> io::Result<()> {
        self.signal_close();
        let deadline = Instant::now() + timeout;
        loop {
            let finished = {
                let thread = self
                    .coordinator
                    .lock()
                    .map_err(|_| io::Error::other("audit index coordinator poisoned"))?;
                thread.as_ref().is_none_or(|thread| thread.is_finished())
            };
            if finished {
                let thread = self
                    .coordinator
                    .lock()
                    .map_err(|_| io::Error::other("audit index coordinator poisoned"))?
                    .take();
                if let Some(thread) = thread {
                    thread
                        .join()
                        .map_err(|_| io::Error::other("audit index coordinator panicked"))?;
                }
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "audit index coordinator shutdown timed out",
                ));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}
impl Drop for LifecycleAuthority {
    fn drop(&mut self) {
        // Thread owns Shared only, not Authority. Signal and detach rather than
        // hanging Drop on an unreleased synthetic gate. Tests use bounded close.
        self.signal_close();
    }
}
static INDEX_LIFECYCLE: OnceLock<Arc<LifecycleAuthority>> = OnceLock::new();
#[cfg(test)]
tokio::task_local! { static TEST_LIFECYCLE_AUTHORITY: Arc<LifecycleAuthority>; }
fn lifecycle_authority() -> Arc<LifecycleAuthority> {
    #[cfg(test)]
    if let Ok(authority) = TEST_LIFECYCLE_AUTHORITY.try_with(Arc::clone) {
        return authority;
    }
    INDEX_LIFECYCLE
        .get_or_init(|| Arc::new(LifecycleAuthority::default()))
        .clone()
}

/// First effective-config observer action. This await publishes desired state
/// and signals cancellation only; starts/joins run on one independent coordinator.
/// Return does not mean SQLite closure: retirement completes asynchronously before
/// any successor can activate. No config/runtime mutex is held during a join.
struct DesiredIndex {
    directory: PathBuf,
    enabled: bool,
    retention_days: u32,
    logs_redact_keys: Vec<String>,
}
impl DesiredIndex {
    fn from_config(config: &ModelWardenConfig) -> io::Result<Self> {
        Ok(Self {
            directory: std::path::absolute(Path::new(&config.audit.log_dir))?,
            enabled: config.audit.enabled && config.audit.persist_enabled,
            retention_days: config.audit.retention_days,
            logs_redact_keys: logs_redact_keys(config),
        })
    }
}
/// The redaction keys the Logs search applies: the configured keys plus the
/// Logs defaults (the dashboard's `effective_redact_keys`; order and repeats
/// do not change what redaction does). The index's Logs projection must use
/// the same keys, or Logs reads fall back to the daily files.
fn logs_redact_keys(config: &ModelWardenConfig) -> Vec<String> {
    config
        .redact_keys
        .iter()
        .cloned()
        .chain(LOGS_DEFAULT_REDACT_KEYS.iter().map(|key| (*key).to_owned()))
        .collect()
}
pub(crate) async fn apply_effective_audit_lifecycle(
    config: &tokio::sync::RwLock<ModelWardenConfig>,
) -> io::Result<()> {
    let authority = lifecycle_authority();
    let (desired, epoch) = {
        // Read CURRENT effective authority and reserve its order together. A
        // captured old observer argument cannot republish an outdated paid gate.
        let current = config.read().await;
        let desired = DesiredIndex::from_config(&current)?;
        let epoch = authority.begin_observation();
        (desired, epoch)
    }; // Release config read BEFORE any state/coordinator work. No full clone.
    apply_desired_lifecycle_to_state(&authority, desired, epoch)
}
#[cfg(test)]
fn apply_effective_lifecycle_to_state(
    authority: &LifecycleAuthority,
    config: &ModelWardenConfig,
    epoch: u64,
) -> io::Result<()> {
    apply_desired_lifecycle_to_state(authority, DesiredIndex::from_config(config)?, epoch)
}
fn apply_desired_lifecycle_to_state(
    authority: &LifecycleAuthority,
    desired: DesiredIndex,
    epoch: u64,
) -> io::Result<()> {
    {
        let mut state = authority
            .shared
            .state
            .lock()
            .map_err(|_| io::Error::other("audit index lifecycle poisoned"))?;
        if state.closed {
            return Err(io::Error::other("audit index lifecycle closed"));
        }
        if epoch < authority.shared.latest_invoked.load(Ordering::Acquire)
            || epoch <= state.applied_epoch
        {
            return Ok(());
        }
        publish_desired(
            &mut state,
            desired.directory,
            desired.enabled,
            desired.retention_days,
            desired.logs_redact_keys,
            epoch,
        );
        authority.shared.changed.notify_all();
    }
    authority.ensure_coordinator()
}
fn publish_desired(
    state: &mut IndexLifecycle,
    directory: PathBuf,
    enabled: bool,
    retention_days: u32,
    logs_redact_keys: Vec<String>,
    epoch: u64,
) {
    let changed_directory = state.directory.as_ref() != Some(&directory);
    if !enabled || changed_directory {
        if let Some(starting) = &state.starting {
            starting.invalidated.store(true, Ordering::Release);
            if let Some(worker) = &starting.worker {
                worker.request_stop();
            }
        }
        if let Some(worker) = state.worker.take() {
            worker.request_stop(); // Atomic only: publication never waits on I/O.
            debug_assert!(state.retiring.is_none());
            state.retiring = Some(worker);
        }
    }
    let changed_config = changed_directory
        || state.enabled != enabled
        || state.retention_days != retention_days
        || state.logs_redact_keys != logs_redact_keys;
    state.directory = Some(directory);
    state.enabled = enabled;
    state.retention_days = retention_days;
    state.logs_redact_keys = logs_redact_keys;
    state.applied_epoch = epoch;
    state.failed = false;
    if changed_config {
        state.activate_failures = 0;
        state.activate_retry_after = None;
    }
    if let Some(worker) = state.worker.as_ref().filter(|worker| !worker.is_stopped()) {
        worker.set_retention_days(retention_days);
        // An equivalent key set changes nothing; another one rebuilds the
        // index on the worker's next pass.
        worker.set_logs_redact_keys(&state.logs_redact_keys);
    }
    state.dirty = true;
}

struct CoordinatorCompletion(Arc<LifecycleShared>);
impl Drop for CoordinatorCompletion {
    fn drop(&mut self) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.done = true;
        if let Some(worker) = &state.worker {
            worker.request_stop();
        }
        if let Some(starting) = &state.starting
            && let Some(worker) = &starting.worker
        {
            worker.request_stop();
        }
        self.0.changed.notify_all();
    }
}
fn coordinator_loop(shared: Arc<LifecycleShared>) {
    let _completion = CoordinatorCompletion(shared.clone());
    loop {
        let (retiring, closed) = {
            let mut state = shared
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            while !state.dirty && !state.closed {
                if let Some(retry_at) = state.activate_retry_after {
                    let now = Instant::now();
                    if now >= retry_at {
                        state.activate_retry_after = None;
                        break;
                    }
                    let (next, _) = shared
                        .changed
                        .wait_timeout(state, retry_at - now)
                        .unwrap_or_else(|error| error.into_inner());
                    state = next;
                } else {
                    state = shared
                        .changed
                        .wait(state)
                        .unwrap_or_else(|error| error.into_inner());
                }
            }
            state.dirty = false;
            let retiring = state.retiring.take();
            state.reaping = retiring.is_some();
            (retiring, state.closed)
        };
        if let Some(worker) = retiring {
            let failed = worker.stop_cancel_join().is_err(); // ALL state locks released.
            let mut state = shared
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.reaping = false;
            state.failed |= failed;
        }
        if closed {
            break;
        }
        let start = {
            let mut state = shared
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if state.closed || state.retiring.is_some() {
                state.dirty = true; // Reap the predecessor before any successor.
                None
            } else if shared.latest_invoked.load(Ordering::Acquire) != state.applied_epoch {
                None // Wait for the already invoked latest observer to publish.
            } else if state.enabled
                && state
                    .activate_retry_after
                    .is_none_or(|retry_at| Instant::now() >= retry_at)
                && state
                    .worker
                    .as_ref()
                    .is_none_or(|worker| worker.is_stopped())
            {
                state.activate_retry_after = None;
                state.worker = None;
                state.directory.clone().map(|directory| {
                    let invalidated = Arc::new(AtomicBool::new(false));
                    state.starting = Some(PendingStart {
                        invalidated: invalidated.clone(),
                        worker: None,
                    });
                    (directory, state.retention_days, invalidated)
                })
            } else {
                if state.retiring.is_none() && !state.reaping && state.starting.is_none() {
                    state.realized_epoch = state.applied_epoch;
                    shared.changed.notify_all();
                }
                None
            }
        };
        let Some((directory, retention, invalidated)) = start else {
            continue;
        };
        let result = AuditIndexWorker::start_paused(&directory, retention, true); // No state lock.
        match result {
            Ok(Some(worker)) => {
                {
                    let mut state = shared
                        .state
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    if let Some(starting) = state.starting.as_mut()
                        && Arc::ptr_eq(&starting.invalidated, &invalidated)
                    {
                        starting.worker = Some(worker.clone());
                    }
                    if invalidated.load(Ordering::Acquire) || state.closed {
                        worker.request_stop();
                    }
                }
                #[cfg(test)]
                {
                    let hook = shared
                        .before_activate
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .clone();
                    if let Some(hook) = hook {
                        hook(worker.clone());
                    } // Outside all state locks.
                }
                let (publish, activate_failed) = {
                    let mut state = shared
                        .state
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    let current = !state.closed
                        && state.enabled
                        && !invalidated.load(Ordering::Acquire)
                        && state.directory.as_ref() == Some(&directory)
                        && shared.latest_invoked.load(Ordering::Acquire) == state.applied_epoch;
                    state.starting = None;
                    if current {
                        worker.set_retention_days(state.retention_days);
                        // Before activation, so the first build uses them.
                        worker.set_logs_redact_keys(&state.logs_redact_keys);
                        state.worker = Some(worker.clone()); // Visible before arm, same short gate.
                        match worker.activate() {
                            Ok(()) => {
                                state.activate_failures = 0;
                                state.activate_retry_after = None;
                                state.realized_epoch = state.applied_epoch;
                                state.failed = false;
                                shared.changed.notify_all();
                                (true, false)
                            }
                            Err(error) => {
                                state.activate_failures = state.activate_failures.saturating_add(1);
                                let shift = state.activate_failures.saturating_sub(1).min(5);
                                let backoff = ACTIVATE_BACKOFF_BASE
                                    .saturating_mul(1u32 << shift)
                                    .min(ACTIVATE_BACKOFF_MAX);
                                state.activate_retry_after = Some(Instant::now() + backoff);
                                tracing::warn!(
                                    error_kind = ?error.kind(),
                                    failures = state.activate_failures,
                                    backoff_secs = backoff.as_secs(),
                                    "derived audit index activation failed; backing off before retry"
                                );
                                state.worker = None;
                                state.failed = true;
                                state.reaping = true;
                                (false, true)
                            }
                        }
                    } else {
                        worker.request_stop();
                        state.reaping = true;
                        (false, false)
                    }
                };
                if !publish {
                    let failed = worker.stop_cancel_join().is_err(); // No state/slot lock held by caller.
                    let mut state = shared
                        .state
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    state.reaping = false;
                    state.failed |= failed;
                    // On a current activate() failure, honor the bounded backoff
                    // instead of hot-requeueing immediately; stale cancellations
                    // still reconcile right away.
                    if !activate_failed {
                        state.dirty = true;
                    }
                    shared.changed.notify_all();
                }
            }
            Ok(None) | Err(_) => {
                let mut state = shared
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                let still_current = state.enabled
                    && state.directory.as_ref() == Some(&directory)
                    && !invalidated.load(Ordering::Acquire)
                    && shared.latest_invoked.load(Ordering::Acquire) == state.applied_epoch;
                state.starting = None;
                if still_current {
                    state.failed = true;
                    state.realized_epoch = state.applied_epoch;
                    tracing::warn!(
                        "derived audit index coordinator unavailable; audit persistence unchanged"
                    );
                } else {
                    state.dirty = true;
                }
                shared.changed.notify_all();
            }
        }
    }
}
fn current_index_for_key(
    authority: &LifecycleAuthority,
    audit: &AuditConfig,
    redact_keys: &[String],
    allow_bootstrap: bool,
) -> Option<Arc<AuditIndexWorker>> {
    let mut queued = false;
    let index = {
        let mut state = authority
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let latest = authority.shared.latest_invoked.load(Ordering::Acquire);
        if !state.closed
            && state.directory.is_none()
            && latest == 0
            && allow_bootstrap
            && let Ok(directory) = absolute_log_dir(&audit.log_dir)
        {
            let keys: Vec<String> = redact_keys
                .iter()
                .cloned()
                .chain(LOGS_DEFAULT_REDACT_KEYS.iter().map(|key| (*key).to_owned()))
                .collect();
            publish_desired(
                &mut state,
                directory,
                audit.enabled && audit.persist_enabled,
                audit.retention_days,
                keys,
                0,
            );
            queued = true;
            authority.shared.changed.notify_all();
        }
        if state.closed
            || state.done
            || latest != state.applied_epoch
            || !state.enabled
            || !audit.enabled
            || !audit.persist_enabled
            || absolute_log_dir(&audit.log_dir).ok().as_ref() != state.directory.as_ref()
        {
            None
        } else {
            state
                .worker
                .as_ref()
                .filter(|worker| !worker.is_stopped())
                .cloned()
        }
    };
    if queued && authority.ensure_coordinator().is_err() {
        tracing::warn!("derived audit index coordinator unavailable; audit persistence unchanged");
    }
    index
}

fn current_index_for_snapshot(
    authority: &LifecycleAuthority,
    config: &ModelWardenConfig,
    allow_bootstrap: bool,
) -> Option<Arc<AuditIndexWorker>> {
    current_index_for_key(
        authority,
        &config.audit,
        &config.redact_keys,
        allow_bootstrap,
    )
}

/// Fast synchronous lookup on the async request path: avoids cloning
/// `ModelWardenConfig` or spawning a blocking task whenever a ready (or
/// cooling-down failed) logger is already cached for `config`.
fn try_cached_logger(
    cache: &Mutex<LoggerCache>,
    authority: &LifecycleAuthority,
    config: &ModelWardenConfig,
) -> CacheLookup {
    let lookup = {
        let guard = match cache.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return CacheLookup::Hit(Err(AuditError::Io(
                    "audit logger cache lock poisoned".into(),
                )));
            }
        };
        guard
            .iter()
            .find(|(key, _)| key.matches(config))
            .map(|(_, entry)| match entry {
                CachedLogger::Ready(logger) => CacheLookup::Hit(Ok(logger.clone())),
                CachedLogger::Failed { error, retry_after } if Instant::now() < *retry_after => {
                    CacheLookup::Hit(Err(error.clone()))
                }
                CachedLogger::Initializing(init) => CacheLookup::Initializing(init.clone()),
                CachedLogger::Failed { .. } => CacheLookup::Miss,
            })
            .unwrap_or(CacheLookup::Miss)
    };
    match lookup {
        CacheLookup::Hit(Ok(logger)) => {
            let index = current_index_for_snapshot(authority, config, true);
            logger.replace_index_worker(index);
            CacheLookup::Hit(Ok(logger))
        }
        other => other,
    }
}

fn shared_logger_for_key(
    cache: &Mutex<LoggerCache>,
    authority: &LifecycleAuthority,
    key: AuditLoggerKey,
) -> Result<Arc<AuditLogger>, AuditError> {
    let index = current_index_for_key(authority, &key.audit, &key.redact_keys, true);
    let init_key = key.clone();
    let logger = shared_logger_with_key_initializer(cache, key.clone(), move || {
        AuditLogger::try_new_with_baseline_chain_and_drains_with_index(
            init_key.audit,
            init_key.audit_chain,
            init_key.redact_keys,
            Vec::new(),
            index,
        )
        .map(Arc::new)
    })?;
    logger.replace_index_worker(current_index_for_key(
        authority,
        &key.audit,
        &key.redact_keys,
        false,
    ));
    Ok(logger)
}

#[cfg(test)]
fn shared_logger_with_lifecycle(
    cache: &Mutex<LoggerCache>,
    authority: &LifecycleAuthority,
    config: &ModelWardenConfig,
) -> Result<Arc<AuditLogger>, AuditError> {
    shared_logger_with_lifecycle_and_initializer(cache, authority, config, |index| {
        AuditLogger::try_new_with_baseline_chain_and_drains_with_index(
            config.audit.clone(),
            config.audit_chain.clone(),
            config.redact_keys.clone(),
            Vec::new(),
            index,
        )
        .map(Arc::new)
    })
}
#[cfg(test)]
fn shared_logger_with_lifecycle_and_initializer(
    cache: &Mutex<LoggerCache>,
    authority: &LifecycleAuthority,
    config: &ModelWardenConfig,
    initialize: impl FnOnce(Option<Arc<AuditIndexWorker>>) -> Result<Arc<AuditLogger>, AuditError>,
) -> Result<Arc<AuditLogger>, AuditError> {
    // Hold authority only for current-handle selection/queued bootstrap. Chain/file cold
    // initialization and same-key waits keep the existing single-flight cache
    // behavior and never block an unrelated logger behind this mutex.
    let index = current_index_for_snapshot(authority, config, true);
    let logger = shared_logger_with_initializer(cache, config, || initialize(index))?;
    // The selected generation may have been retired during chain initialization.
    // Reattach current effective authority, never start from the stale request.
    logger.replace_index_worker(current_index_for_snapshot(authority, config, false));
    Ok(logger)
}

#[cfg(test)]
fn shared_logger_from_cache(
    cache: &Mutex<LoggerCache>,
    config: &ModelWardenConfig,
) -> Result<Arc<AuditLogger>, AuditError> {
    shared_logger_with_initializer(cache, config, || {
        AuditLogger::try_new_with_baseline_chain_and_drains(
            config.audit.clone(),
            config.audit_chain.clone(),
            config.redact_keys.clone(),
            Vec::new(),
        )
        .map(Arc::new)
    })
}

#[cfg(test)]
fn shared_logger_with_initializer(
    cache: &Mutex<LoggerCache>,
    config: &ModelWardenConfig,
    initialize: impl FnOnce() -> Result<Arc<AuditLogger>, AuditError>,
) -> Result<Arc<AuditLogger>, AuditError> {
    shared_logger_with_key_initializer(cache, AuditLoggerKey::from_config(config), initialize)
}

fn shared_logger_with_key_initializer(
    cache: &Mutex<LoggerCache>,
    key: AuditLoggerKey,
    initialize: impl FnOnce() -> Result<Arc<AuditLogger>, AuditError>,
) -> Result<Arc<AuditLogger>, AuditError> {
    let (initialization, is_initiator) = {
        let mut cache = cache
            .lock()
            .map_err(|_| AuditError::Io("audit logger cache lock poisoned".into()))?;
        let existing = cache.iter().position(|(cached_key, _)| *cached_key == key);
        if let Some(index) = existing {
            match &cache[index].1 {
                CachedLogger::Ready(logger) => return Ok(logger.clone()),
                CachedLogger::Failed { error, retry_after } if Instant::now() < *retry_after => {
                    return Err(error.clone());
                }
                CachedLogger::Initializing(initialization) => (initialization.clone(), false),
                _ => {
                    cache.remove(index);
                    let initialization = Arc::new(LoggerInitialization::new());
                    cache.push_back((
                        key.clone(),
                        CachedLogger::Initializing(initialization.clone()),
                    ));
                    (initialization, true)
                }
            }
        } else {
            if cache.len() >= MAX_LOGGER_CACHE_ENTRIES {
                // r27-aud-2: never evict in-flight Initializing entries; evict
                // only the oldest settled entry so coalescing cannot break.
                if let Some(evict_idx) = cache
                    .iter()
                    .position(|(_, entry)| !matches!(entry, CachedLogger::Initializing(_)))
                {
                    cache.remove(evict_idx);
                } else if cache.len() >= MAX_LOGGER_CACHE_OVERFLOW_INFLIGHT {
                    return Err(AuditError::Io(
                        "audit logger initialization cache saturated".into(),
                    ));
                }
            }
            let initialization = Arc::new(LoggerInitialization::new());
            cache.push_back((
                key.clone(),
                CachedLogger::Initializing(initialization.clone()),
            ));
            (initialization, true)
        }
    };
    // Cold key/file/chain work and same-key waits must not hold the global
    // cache mutex: an unrelated audit destination can be slow or unavailable.
    if is_initiator {
        let _notify = NotifyOnDrop(&initialization.notify);
        let result = initialization.result.get_or_init(initialize).clone();
        let mut cache = cache
            .lock()
            .map_err(|_| AuditError::Io("audit logger cache lock poisoned".into()))?;
        if let Some((_, slot)) = cache.iter_mut().find(|(cached_key, _)| *cached_key == key)
            && matches!(slot, CachedLogger::Initializing(current) if Arc::ptr_eq(current, &initialization))
        {
            *slot = match &result {
                Ok(logger) => CachedLogger::Ready(logger.clone()),
                Err(error) => CachedLogger::Failed {
                    error: error.clone(),
                    retry_after: Instant::now() + Duration::from_secs(1),
                },
            };
        }
        result
    } else {
        initialization.result.get_or_init(initialize).clone()
    }
}

/// Record an audit chain signing-key conflict with a fixed fingerprint. The
/// message names the chain and carries neither the key material nor a path.
///
/// The error store groups reports by their explicit fingerprint, so every
/// occurrence is one visible group instead of one visible error per event.
pub(crate) fn record_chain_key_conflict(
    store: &mut ErrorStore,
    conflict: mw_core::audit_chain::ChainKeyConflict,
) {
    let chain = conflict.chain();
    let (fingerprint, classification) = match conflict {
        // A proved and an unproved key change share the fingerprint: they are
        // the same failure for the chain, one of them only less certain.
        mw_core::audit_chain::ChainKeyConflict::KeyMismatch { .. } => {
            (chain.mismatch_fingerprint(), "audit_chain_key_mismatch")
        }
        mw_core::audit_chain::ChainKeyConflict::KeyUnreadable { .. } => {
            (chain.unreadable_fingerprint(), "audit_chain_key_unreadable")
        }
    };
    crate::error_capture::push_with_request_stack(
        store,
        ErrorReport::new(
            ErrorCategory::ConfigError,
            ErrorSeverity::Error,
            mw_core::audit_chain::chain_key_conflict_message(conflict).to_string(),
            String::new(),
        )
        .with_fingerprint(fingerprint)
        .with_metadata(serde_json::json!({
            "component": "audit",
            "classification": classification,
            "terminal": true,
        })),
    );
}

/// Report the audit chains the configured key cannot sign or read, once the
/// proxy starts. The error is visible before the first audit event, not only
/// after it.
pub(crate) fn record_startup_audit_chain_key_conflicts(
    config: &ModelWardenConfig,
    store: &mut ErrorStore,
) {
    for conflict in mw_core::audit_chain::conflicting_audit_chains(config) {
        record_chain_key_conflict(store, conflict);
    }
}

pub(crate) async fn flush_cached_drains() {
    let loggers: Vec<Arc<AuditLogger>> = {
        let Ok(cache) = LOGGERS.get_or_init(|| Mutex::new(VecDeque::new())).lock() else {
            return;
        };
        cache
            .iter()
            .filter_map(|(_, entry)| match entry {
                CachedLogger::Ready(logger) => Some(logger.clone()),
                _ => None,
            })
            .collect()
    };
    for logger in loggers {
        logger.flush_drains().await;
    }
}

#[cfg(test)]
pub(crate) async fn flush_cached_drains_for_test() {
    flush_cached_drains().await;
}

fn invalidate(config: &ModelWardenConfig, failed_logger: &Arc<AuditLogger>, error: &AuditError) {
    let Ok(mut cache) = LOGGERS.get_or_init(|| Mutex::new(VecDeque::new())).lock() else {
        return;
    };
    if let Some((_, entry)) = cache.iter_mut().find(|(key, _)| key.matches(config))
        && matches!(entry, CachedLogger::Ready(current) if Arc::ptr_eq(current, failed_logger))
    {
        *entry = CachedLogger::Failed {
            error: error.clone(),
            retry_after: Instant::now() + Duration::from_secs(1),
        };
    }
}

async fn record_delivery_results(
    config: &ModelWardenConfig,
    event: &AuditEvent,
    logging: &PreparedLogging,
    shared_error_sink: Option<&Arc<Mutex<ErrorStore>>>,
    source: &'static str,
) -> Result<Vec<mw_core::log_drains::LogDrainError>, AuditError> {
    if !config.audit.enabled {
        return Ok(Vec::new());
    }
    let shared_sink = shared_error_sink.cloned();
    let result = async {
        let cache = LOGGERS.get_or_init(|| Mutex::new(VecDeque::new()));
        let authority = lifecycle_authority();
        let logger = loop {
            match try_cached_logger(cache, &authority, config) {
                CacheLookup::Hit(ready) => break ready?,
                CacheLookup::Initializing(init) => {
                    // r27-aud-2: coalesce async waiters via Notify instead of
                    // consuming a spawn_blocking thread per concurrent event.
                    if let Some(ready) = init.result.get() {
                        break ready.clone()?;
                    }
                    let prev = init.waiters.fetch_add(1, Ordering::AcqRel);
                    let _waiter_guard = WaiterGuard(&init.waiters);
                    if prev >= MAX_INIT_WAITERS {
                        return Err(AuditError::Io(
                            "audit logger initialization waiters saturated".into(),
                        ));
                    }
                    let notified = init.notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if let Some(ready) = init.result.get() {
                        break ready.clone()?;
                    }
                    notified.await;
                }
                CacheLookup::Miss => {
                    // Cold miss: clone only the tiny audit config subset,
                    // never the entire `ModelWardenConfig`.
                    let key = AuditLoggerKey::from_config(config);
                    break tokio::task::spawn_blocking(move || {
                        shared_logger_for_key(cache, &authority, key)
                    })
                    .await
                    .map_err(|_| {
                        AuditError::Io("audit logger initialization task failed".into())
                    })??;
                }
            }
        };
        if !logger.should_log(event) {
            return Ok(None);
        }
        // The row keeps every argument byte the judge could be shown under
        // this operation's own judge settings (#21654).
        match logger
            .log_with_prepared_logging_for_judge_and_source_to_store(
                event,
                logging,
                &config.logging.drains,
                &config.judge,
                source,
                shared_sink,
            )
            .await
        {
            Ok(errors) => Ok(Some(errors)),
            Err(error) => {
                invalidate(config, &logger, &error);
                Err(error)
            }
        }
    }
    .await;
    match result {
        Ok(None) => Ok(Vec::new()),
        Ok(Some(errors)) => {
            mw_core::audit_health::record(std::path::Path::new(&config.audit.log_dir), false);
            Ok(errors)
        }
        Err(error) => {
            mw_core::audit_health::record(std::path::Path::new(&config.audit.log_dir), true);
            Err(error)
        }
    }
}

#[cfg(test)]
async fn record(config: &ModelWardenConfig, event: &AuditEvent) -> Result<(), AuditError> {
    record_delivery_results(
        config,
        event,
        &PreparedLogging::from_config(config),
        None,
        "audit",
    )
    .await
    .map(|_| ())
}

pub(crate) async fn record_with_shared_error_sink(
    config: &ModelWardenConfig,
    event: &AuditEvent,
    error_sink: Option<&Arc<Mutex<ErrorStore>>>,
    source: &'static str,
    logging: &PreparedLogging,
) -> Result<(), AuditError> {
    match record_delivery_results(config, event, logging, error_sink, source).await {
        Ok(errors) => {
            if let Some(sink) = error_sink {
                mw_core::log_drains::report_drain_failures(sink, &errors, source);
            }
            Ok(())
        }
        Err(error) => {
            if let Some(sink) = error_sink {
                push_record_error(sink, &error, event, source);
            }
            Err(error)
        }
    }
}

fn push_record_error(
    sink: &Mutex<ErrorStore>,
    error: &AuditError,
    event: &AuditEvent,
    source: &'static str,
) {
    if let Some(conflict) = mw_core::audit::chain_key_mismatch_conflict(error) {
        let mut store = sink.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        record_chain_key_conflict(&mut store, conflict);
    } else {
        let mut store = sink.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        crate::error_capture::push_with_request_stack(
            &mut store,
            ErrorReport::new(
                ErrorCategory::InternalError,
                ErrorSeverity::Error,
                format!("Failed to persist {source} audit event: {error}"),
                String::new(),
            )
            .with_fingerprint(format!("audit_persistence:{source}"))
            .with_metadata(serde_json::json!({
                "source": source,
                "event_id": event.event_id,
                "trace_id": event.trace_id,
                "decision_source": event.decision_source,
                "terminal": true,
            })),
        );
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn record_with_error_sink(
    config: &ModelWardenConfig,
    event: &AuditEvent,
    error_sink: Option<&Mutex<ErrorStore>>,
    source: &'static str,
    logging: &PreparedLogging,
) -> Result<(), AuditError> {
    match record_delivery_results(config, event, logging, None, source).await {
        Ok(errors) => {
            if let Some(sink) = error_sink {
                mw_core::log_drains::report_drain_failures(sink, &errors, source);
            }
            Ok(())
        }
        Err(error) => {
            if let Some(sink) = error_sink {
                push_record_error(sink, &error, event, source);
            }
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_leakage_audit_initialization_is_single_flight_without_blocking_other_keys() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        };
        let cache = Arc::new(Mutex::new(VecDeque::new()));
        let mut slow_config = ModelWardenConfig::default_valid();
        slow_config.audit.enabled = false;
        slow_config.audit.log_dir = "slow-fixture".into();
        let mut fast_config = slow_config.clone();
        fast_config.audit.log_dir = "fast-fixture".into();
        let starts = Arc::new(AtomicUsize::new(0));
        let (entered, arrival) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let worker_cache = cache.clone();
        let worker_config = slow_config.clone();
        let worker_starts = starts.clone();
        let slow = std::thread::spawn(move || {
            shared_logger_with_initializer(&worker_cache, &worker_config, || {
                worker_starts.fetch_add(1, Ordering::SeqCst);
                entered.send(()).unwrap();
                gate.recv().unwrap();
                AuditLogger::try_new_with_baseline_chain(
                    worker_config.audit.clone(),
                    worker_config.audit_chain.clone(),
                    Vec::new(),
                )
                .map(Arc::new)
            })
            .unwrap()
        });
        arrival.recv_timeout(Duration::from_secs(5)).unwrap();
        let second_cache = cache.clone();
        let second_starts = starts.clone();
        let second = std::thread::spawn(move || {
            shared_logger_with_initializer(&second_cache, &slow_config, || {
                second_starts.fetch_add(1, Ordering::SeqCst);
                panic!("a second same-key initializer must not execute")
            })
            .unwrap()
        });
        let fast_cache = cache.clone();
        let (ready, finished) = mpsc::channel();
        let fast = std::thread::spawn(move || {
            ready
                .send(shared_logger_from_cache(&fast_cache, &fast_config).is_ok())
                .unwrap();
        });
        let result = finished.recv_timeout(Duration::from_secs(1));
        release.send(()).unwrap();
        let first = slow.join().unwrap();
        let second = second.join().unwrap();
        fast.join().unwrap();
        assert!(
            result.unwrap(),
            "unrelated logger waited for the held initializer"
        );
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn logger_cache_never_evicts_inflight_initializing_entry() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        };
        let cache = Arc::new(Mutex::new(VecDeque::new()));
        let mut inflight_cfg = ModelWardenConfig::default_valid();
        inflight_cfg.audit.enabled = false;
        inflight_cfg.audit.log_dir = "inflight-0".into();

        let (entered, arrival) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let starts = Arc::new(AtomicUsize::new(0));
        let worker_cache = cache.clone();
        let worker_cfg = inflight_cfg.clone();
        let worker_starts = starts.clone();
        let initiator = std::thread::spawn(move || {
            shared_logger_with_initializer(&worker_cache, &worker_cfg, || {
                worker_starts.fetch_add(1, Ordering::SeqCst);
                entered.send(()).unwrap();
                gate.recv().unwrap();
                AuditLogger::try_new_with_baseline_chain(
                    worker_cfg.audit.clone(),
                    worker_cfg.audit_chain.clone(),
                    Vec::new(),
                )
                .map(Arc::new)
            })
            .unwrap()
        });
        arrival.recv_timeout(Duration::from_secs(5)).unwrap();

        // Fill past MAX_LOGGER_CACHE_ENTRIES with distinct settled keys.
        for i in 1..=MAX_LOGGER_CACHE_ENTRIES + 2 {
            let mut other = inflight_cfg.clone();
            other.audit.log_dir = format!("settled-{i}");
            let _ = shared_logger_from_cache(&cache, &other).unwrap();
        }

        // The original in-flight entry must still be pinned in the cache.
        {
            let guard = cache.lock().unwrap();
            let inflight_key = AuditLoggerKey::from_config(&inflight_cfg);
            assert!(
                guard
                    .iter()
                    .any(|(k, e)| *k == inflight_key && matches!(e, CachedLogger::Initializing(_))),
                "in-flight Initializing entry must not be evicted at cache cap"
            );
        }

        release.send(()).unwrap();
        let _ = initiator.join().unwrap();
        assert_eq!(starts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn drain_changes_reuse_the_persistence_logger_and_do_not_enter_its_cache_key() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = false;
        config.audit.log_dir = directory.path().display().to_string();
        let cache = Mutex::new(VecDeque::new());
        let initial = shared_logger_from_cache(&cache, &config).unwrap();
        let fingerprint_before = fingerprint(&config).unwrap();
        config.logging.drains = serde_json::from_value(serde_json::json!([{
            "name":"fixture", "kind":"http", "endpoint":"http://127.0.0.1:1/private?token=PRIVATE", "headers":{"Authorization":"Bearer FIRST"}
        }])).unwrap();
        let second = shared_logger_from_cache(&cache, &config).unwrap();
        assert_eq!(fingerprint_before, fingerprint(&config).unwrap());
        assert!(Arc::ptr_eq(&initial, &second));
        config.logging.drains[0]
            .headers
            .insert("Authorization".into(), "Bearer SECOND".into());
        config.logging.drains[0].enabled = false;
        assert!(Arc::ptr_eq(
            &initial,
            &shared_logger_from_cache(&cache, &config).unwrap()
        ));
        config.redact_keys.push("new-sensitive-key".into());
        assert_ne!(fingerprint_before, fingerprint(&config).unwrap());
    }

    #[tokio::test]
    async fn delivery_failure_reaches_errors_without_misreporting_audit_persistence() {
        use axum::{
            Json, Router,
            http::{HeaderMap, StatusCode},
            routing::post,
        };
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let receiver = received.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!(
            "http://{}/audit-destination-canary?key=audit-query-canary",
            listener.local_addr().unwrap()
        );
        let peer = tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new().route(
                    "/audit-destination-canary",
                    post(
                        move |headers: HeaderMap, Json(value): Json<serde_json::Value>| {
                            let receiver = receiver.clone();
                            async move {
                                let mut receiver = receiver.lock().unwrap();
                                receiver.push((headers, value));
                                if receiver.len() == 1 {
                                    StatusCode::BAD_GATEWAY
                                } else {
                                    StatusCode::NO_CONTENT
                                }
                            }
                        },
                    ),
                ),
            )
            .await
            .unwrap();
        });
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = true;
        config.audit.log_allowed = true;
        config.audit.log_dir = dir.path().join("audit").display().to_string();
        config.logging.folder = dir.path().join("logs").display().to_string();
        config.audit_chain.enabled = false;
        config.audit_chain.signing_key_path = dir.path().join("fixture-key").display().to_string();
        mw_core::sensitive_file::write_sensitive_file_async(
            std::path::Path::new(&config.audit_chain.signing_key_path),
            &[7u8; 32],
        )
        .await
        .unwrap();
        config.dashboard.password = "audit-drain-admin".into();
        config.egress.allow_loopback = true;
        config.logging.drains=serde_json::from_value(serde_json::json!([{"name":"audit-fixture","kind":"http","endpoint":endpoint,"headers":{"Authorization":"Bearer audit-header-canary"}}])).unwrap();
        let event = AuditEvent {
            allocation_id: None,
            allocation_displaced_flag_reason: None,
            allocation_observation_status: None,
            event_id: uuid::Uuid::new_v4(),
            final_action: "allow".into(),
            heuristic_result: "Allow".into(),
            ..Default::default()
        };
        let store = Arc::new(Mutex::new(ErrorStore::new()));
        record_with_shared_error_sink(
            &config,
            &event,
            Some(&store),
            "pipeline",
            &PreparedLogging::from_config(&config),
        )
        .await
        .unwrap();
        flush_cached_drains_for_test().await;
        let health = mw_core::audit_health::snapshot(std::path::Path::new(&config.audit.log_dir));
        assert!(!health.write_failed);
        assert_eq!(health.failed_writes, 0);
        assert!(health.last_success_at.is_some());
        {
            let store = store.lock().unwrap();
            assert_eq!(store.len(), 1);
            let reports = store.all(0, 10);
            assert_eq!(
                reports[0].metadata.as_ref().unwrap()["component"],
                "log_drains"
            );
            assert_eq!(reports[0].metadata.as_ref().unwrap()["source"], "pipeline");
            assert_eq!(
                reports[0].metadata.as_ref().unwrap()["classification"],
                "http_status"
            );
            assert!(
                !reports[0]
                    .fingerprint
                    .as_ref()
                    .unwrap()
                    .starts_with("audit_persistence:")
            );
        }
        let second = AuditEvent {
            allocation_id: None,
            allocation_displaced_flag_reason: None,
            allocation_observation_status: None,
            event_id: uuid::Uuid::new_v4(),
            ..event.clone()
        };
        record_with_shared_error_sink(
            &config,
            &second,
            Some(&store),
            "pipeline",
            &PreparedLogging::from_config(&config),
        )
        .await
        .unwrap();
        flush_cached_drains_for_test().await;
        assert_eq!(store.lock().unwrap().len(), 1);
        {
            let receipts = received.lock().unwrap();
            assert_eq!(receipts.len(), 2);
            for (headers, _) in receipts.iter() {
                assert_eq!(headers["authorization"], "Bearer audit-header-canary");
            }
            assert_eq!(receipts[0].1["event_id"], event.event_id.to_string());
            assert_eq!(receipts[1].1["event_id"], second.event_id.to_string());
        }
        let groups = store.lock().unwrap().grouped_list(0, 100);
        let text = serde_json::to_string(&groups).unwrap();
        assert!(text.contains("audit-fixture") && text.contains("HTTP response 502"));
        for canary in [
            "audit-destination-canary",
            "audit-query-canary",
            "audit-header-canary",
        ] {
            assert!(!text.contains(canary));
        }
        peer.abort();
    }

    #[tokio::test]
    async fn recording_failure_is_visible_and_repaired_storage_recovers() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = false;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = directory.path().to_string_lossy().into_owned();
        config.audit_chain.enabled = false;
        let path = directory.path().join("audit_chain_evidence.jsonl");
        mw_core::sensitive_file::create_private_directory(&path).unwrap();
        // Provision the same local identity before presenting invalid storage;
        // this fixture is synthetic and never touches a live audit directory.
        let key_path = directory.path().join("fixture-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, &[7u8; 32]).unwrap();
        config.audit_chain.signing_key_path = key_path.to_string_lossy().into_owned();
        let event = AuditEvent {
            final_action: "allow".into(),
            heuristic_result: "Allow".into(),
            ..AuditEvent::default()
        };
        assert!(record(&config, &event).await.is_err());
        let health = mw_core::audit_health::snapshot(directory.path());
        assert!(health.write_failed);
        assert_eq!(health.failed_writes, 1);
        // Keep storage broken for the second failed-record assertion. The
        // process-global cache can expire or evict this entry while unrelated
        // tests run; repaired storage may legitimately succeed in that case.
        assert!(record(&config, &event).await.is_err());
        std::fs::remove_dir(&path).unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        record(&config, &event).await.unwrap();
        let health = mw_core::audit_health::snapshot(directory.path());
        assert!(!health.write_failed);
        assert_eq!(health.failed_writes, 2);
        assert!(health.last_success_at.is_some());
        let key =
            AuditLogger::baseline_verification_key(&config.audit, &config.audit_chain).unwrap();
        let report = mw_core::audit_chain::ChainVerifier::verify(&path, &key);
        assert!(report.valid);
        assert_eq!(report.records_checked, 1);
    }

    /// #21654: the production record path cuts a long argument at the cap of
    /// the operation's own judge settings. The cached logger is keyed by the
    /// audit settings only, so one logger serves both budgets here and the
    /// head still follows each operation's budget.
    #[tokio::test]
    async fn the_record_path_cuts_long_arguments_for_the_live_judge_budget() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = true;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = directory.path().to_string_lossy().into_owned();
        config.audit_chain.enabled = false;
        let key_path = directory.path().join("fixture-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, &[7u8; 32]).unwrap();
        config.audit_chain.signing_key_path = key_path.to_string_lossy().into_owned();
        let event = AuditEvent {
            final_action: "allow".into(),
            heuristic_result: "Allow".into(),
            tool_name: "write_file".into(),
            tool_args_redacted: serde_json::json!({"content": "q".repeat(1_000_000)}),
            ..AuditEvent::default()
        };

        record(&config, &event).await.unwrap();
        let mut roomy = config.clone();
        roomy.judge.context_token_budget = 200_000;
        record(&roomy, &event).await.unwrap();

        let day = directory.path().join(format!(
            "audit-{}.jsonl",
            chrono::Local::now().format("%Y-%m-%d")
        ));
        let heads: Vec<usize> = std::fs::read_to_string(&day)
            .unwrap()
            .lines()
            .map(|line| {
                let row: serde_json::Value = serde_json::from_str(line).unwrap();
                assert_eq!(row["tool_args_redacted"]["content"]["bytes"], 1_000_000);
                assert_eq!(row["tool_args_cut"], serde_json::json!(["/content"]));
                row["tool_args_redacted"]["content"]["head"]
                    .as_str()
                    .unwrap()
                    .len()
            })
            .collect();
        assert_eq!(heads, vec![128_000, 800_000]);
    }

    /// The running-config-save fixtures below drive the production record path
    /// ([`record_delivery_results`]) through a cache the test owns, so another
    /// test's cached logger can neither satisfy nor evict this one.
    async fn record_through_cache(
        cache: &Arc<Mutex<LoggerCache>>,
        config: &ModelWardenConfig,
        event: &AuditEvent,
    ) -> Result<(), AuditError> {
        let snapshot = config.clone();
        let cache = cache.clone();
        let logger =
            tokio::task::spawn_blocking(move || shared_logger_from_cache(&cache, &snapshot))
                .await
                .map_err(|_| AuditError::Io("audit logger initialization task failed".into()))??;
        if !logger.should_log(event) {
            return Ok(());
        }
        logger
            .log_with_prepared_logging_for_judge(
                event,
                &PreparedLogging::from_config(config),
                &config.logging.drains,
                &config.judge,
            )
            .await
            .map(|_| ())
    }

    fn chain_event() -> AuditEvent {
        AuditEvent {
            final_action: "allow".into(),
            heuristic_result: "Allow".into(),
            ..AuditEvent::default()
        }
    }

    fn evidence_chain(directory: &Path) -> PathBuf {
        directory.join("audit_chain_evidence.jsonl")
    }

    #[tokio::test]
    async fn init_starter_config_initializes_missing_log_dir_and_signing_key_on_first_record() {
        let root = mw_core::sensitive_file::private_test_tempdir().unwrap();

        let free_dir = root.path().join("free-init").join("nested").join("audit");
        let free_cfg_path = root.path().join("free-init-config.json");
        let free_mgr = mw_core::config::ConfigManager::create_default_if_absent(&free_cfg_path)
            .await
            .unwrap();
        let mut free_init = free_mgr.get().await;
        free_init.audit.log_dir = free_dir.to_string_lossy().into_owned();
        let effective_free = crate::free_config::effective_config(&free_init);
        assert!(effective_free.audit_chain.enabled);
        assert_eq!(effective_free.audit_chain.signing_key_path, "");
        assert!(!free_dir.exists());

        let event = AuditEvent {
            final_action: "deny".into(),
            heuristic_result: "Block".into(),
            ..AuditEvent::default()
        };

        record(&effective_free, &event)
            .await
            .expect("cold --init startup on CE should initialize missing audit.log_dir and .audit-chain-signing-key");
        let free_key = free_dir.join(".audit-chain-signing-key");
        assert!(free_key.exists());
        assert!(
            !std::fs::read_to_string(evidence_chain(&free_dir))
                .unwrap()
                .trim()
                .is_empty()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&free_key).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let persisted_dir = root
            .path()
            .join("persisted-init")
            .join("nested")
            .join("audit");
        let persisted_cfg_path = root.path().join("persisted-init-config.json");
        let persisted_mgr =
            mw_core::config::ConfigManager::create_default_if_absent(&persisted_cfg_path)
                .await
                .unwrap();
        let mut persisted_init = persisted_mgr.get().await;
        persisted_init.audit.log_dir = persisted_dir.to_string_lossy().into_owned();
        assert!(!persisted_dir.exists());

        record(&persisted_init, &event)
            .await
            .expect("cold --init startup with audit persistence enabled should initialize missing audit.log_dir and .audit-chain-signing-key");
        let persisted_key = persisted_dir.join(".audit-chain-signing-key");
        assert!(persisted_key.exists());
        assert!(
            !std::fs::read_to_string(evidence_chain(&persisted_dir))
                .unwrap()
                .trim()
                .is_empty()
        );
        assert!(
            !std::fs::read_to_string(persisted_dir.join("audit_chain.jsonl"))
                .unwrap()
                .trim()
                .is_empty()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&persisted_key)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    /// A signing-key change that would break an existing chain is refused at
    /// the save paths, and when a mismatched key reaches the runtime anyway the
    /// failure is one named, visible error instead of an anonymous refusal.
    ///
    /// A new fingerprint builds a new [`AuditLogger`] through
    /// [`shared_logger_with_initializer`] while the previous logger, and its
    /// chain writer, stay cached; the live writer for that canonical chain
    /// path refuses the new signing key, and that refusal now names the chain.
    #[tokio::test]
    async fn a_new_signing_key_path_while_running_breaks_audit_writes() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let chain_path = evidence_chain(directory.path());
        let first_key = directory.path().join("fixture-key-a");
        let second_key = directory.path().join("fixture-key-b");
        mw_core::sensitive_file::write_sensitive_file_sync(&first_key, &[7u8; 32]).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&second_key, &[9u8; 32]).unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = false;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = directory.path().display().to_string();
        config.audit_chain.enabled = false;
        config.audit_chain.signing_key_path = first_key.display().to_string();
        let store = Mutex::new(ErrorStore::new());

        // One event under the key the chain is signed with.
        record_with_error_sink(
            &config,
            &chain_event(),
            Some(&store),
            "pipeline",
            &PreparedLogging::from_config(&config),
        )
        .await
        .unwrap();
        let records_under_a = std::fs::read(&chain_path).unwrap();

        // The operator saves a new key path; the proxy keeps running.
        config.audit_chain.signing_key_path = second_key.display().to_string();
        let error = record_with_error_sink(
            &config,
            &chain_event(),
            Some(&store),
            "pipeline",
            &PreparedLogging::from_config(&config),
        )
        .await
        .unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains(mw_core::audit_chain::chain_key_mismatch_message(
                mw_core::audit_chain::AuditChainName::Evidence
            )),
            "the refusal names the chain: {text}"
        );
        // The chain is untouched: the refused record was never appended.
        assert_eq!(std::fs::read(&chain_path).unwrap(), records_under_a);

        // The visible error is one group for the chain, not one visible error
        // per event: the store groups reports by their explicit fingerprint.
        let retried = record_with_error_sink(
            &config,
            &chain_event(),
            Some(&store),
            "pipeline",
            &PreparedLogging::from_config(&config),
        )
        .await
        .unwrap_err();
        assert_eq!(retried.to_string(), text);
        let (groups, count, fingerprint, message) = {
            let store = store.lock().unwrap();
            let grouped = store.grouped_list(0, 10);
            let first = grouped.first();
            (
                grouped.len(),
                first.map(|group| group.count).unwrap_or_default(),
                first.and_then(|group| group.fingerprint.clone()),
                first.map(|group| group.message.clone()).unwrap_or_default(),
            )
        };
        assert_eq!(
            groups, 1,
            "one visible group for the chain, not one per event"
        );
        assert_eq!(count, 2, "both failing events are in that one group");
        assert_eq!(
            fingerprint.as_deref(),
            Some("audit_chain_key_mismatch:evidence")
        );
        // No key material in the error text.
        let key_hex: String = [9u8; 32].iter().map(|byte| format!("{byte:02x}")).collect();
        let key_base64 = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode([9u8; 32])
        };
        assert!(!text.contains(&key_hex));
        assert!(!text.contains(&key_base64));
        assert!(!message.contains(&key_hex));
        assert!(!message.contains(&key_base64));

        // A cleared store shows the failure again: the report is not held
        // back by a process-global "already reported" set.
        {
            let mut store = store.lock().unwrap();
            *store = ErrorStore::new();
        }
        record_with_error_sink(
            &config,
            &chain_event(),
            Some(&store),
            "pipeline",
            &PreparedLogging::from_config(&config),
        )
        .await
        .unwrap_err();
        {
            let store = store.lock().unwrap();
            let grouped = store.grouped_list(0, 10);
            assert_eq!(grouped.len(), 1, "the failure is visible again");
            assert_eq!(
                grouped[0].fingerprint.as_deref(),
                Some("audit_chain_key_mismatch:evidence")
            );
        }
    }

    /// Item 6: the race backstop. The save check runs before the chain
    /// exists, so a chain that appears afterwards (here: the first audit
    /// event) is only caught by the load-time check. The event under the
    /// second key fails with the named key-mismatch error, the chain file
    /// stays byte-identical, and the chain still verifies under the first
    /// key.
    #[tokio::test]
    async fn a_chain_that_appears_after_the_save_check_still_refuses_the_new_key() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let chain_path = evidence_chain(directory.path());
        let first_key = directory.path().join("fixture-key-a");
        let second_key = directory.path().join("fixture-key-b");
        mw_core::sensitive_file::write_sensitive_file_sync(&first_key, &[7u8; 32]).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&second_key, &[9u8; 32]).unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = false;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = directory.path().display().to_string();
        config.audit_chain.enabled = false;
        config.audit_chain.signing_key_path = first_key.display().to_string();
        let store = Mutex::new(ErrorStore::new());

        // Step 1: the save check, with no chain yet: nothing to break.
        assert!(
            mw_core::audit_chain::conflicting_audit_chains(&config).is_empty(),
            "no chain exists yet, so the save check finds no conflict"
        );

        // Step 2: one event under the first key creates the evidence chain.
        record_with_error_sink(
            &config,
            &chain_event(),
            Some(&store),
            "pipeline",
            &PreparedLogging::from_config(&config),
        )
        .await
        .unwrap();
        let records_under_a = std::fs::read(&chain_path).unwrap();
        let first_verifying_key =
            AuditLogger::baseline_verification_key(&config.audit, &config.audit_chain).unwrap();

        // Step 3: the operator saves another key.
        config.audit_chain.signing_key_path = second_key.display().to_string();

        // Step 4: the next event cannot be written under the new key.
        let error = record_with_error_sink(
            &config,
            &chain_event(),
            Some(&store),
            "pipeline",
            &PreparedLogging::from_config(&config),
        )
        .await
        .unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains(mw_core::audit_chain::chain_key_mismatch_message(
                mw_core::audit_chain::AuditChainName::Evidence
            )),
            "the refusal names the chain: {text}"
        );
        // The visible error carries the fixed fingerprint of the chain.
        {
            let store = store.lock().unwrap();
            let grouped = store.grouped_list(0, 10);
            assert_eq!(grouped.len(), 1, "one visible group for the chain");
            assert_eq!(
                grouped[0].fingerprint.as_deref(),
                Some("audit_chain_key_mismatch:evidence")
            );
        }
        // Nothing was written under the second key.
        assert_eq!(
            std::fs::read(&chain_path).unwrap(),
            records_under_a,
            "the refused record was never appended"
        );
        // The chain still verifies under the key that signed it.
        let report = mw_core::audit_chain::ChainVerifier::verify(&chain_path, &first_verifying_key);
        assert!(report.valid);
        assert_eq!(report.records_checked, 1);
    }

    /// `mode` and `max_entries` are not config settings at all, so a running
    /// save cannot move them:
    /// - the record mode is fixed per chain file by the constructor the runtime
    ///   uses: `audit_chain_evidence.jsonl` is always `DigestOnly`
    ///   (`core/src/audit.rs:1679`), `audit_chain.jsonl` always `FullEvent`
    ///   (`core/src/audit.rs:1294`, `core/src/audit_chain.rs:182`);
    /// - `max_entries` is derived from that mode (`core/src/audit.rs:1648`):
    ///   `DEFAULT_BASELINE_MAX_ENTRIES` = 1024 for `DigestOnly`
    ///   (`core/src/audit_chain.rs:16`), `None` for `FullEvent`;
    /// - `AuditChainConfig` exposes only `enabled`, `checkpoint_every` and
    ///   `signing_key_path` (`core/src/config/security.rs:262`).
    ///
    /// What config does decide is which writers exist (`audit.enabled`,
    /// `audit.persist_enabled`, `audit_chain.enabled`). Turning the paid history
    /// chain on while running only adds a `FullEvent` writer to a path that had
    /// none, so it is adopted and the next record lands.
    #[tokio::test]
    async fn turning_the_history_chain_on_while_running_is_adopted_not_refused() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let evidence_path = evidence_chain(directory.path());
        let history_path = directory.path().join("audit_chain.jsonl");
        let key_path = directory.path().join("fixture-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, &[7u8; 32]).unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = false;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = directory.path().display().to_string();
        config.audit_chain.enabled = false;
        config.audit_chain.signing_key_path = key_path.display().to_string();
        let cache = Arc::new(Mutex::new(VecDeque::new()));

        record_through_cache(&cache, &config, &chain_event())
            .await
            .unwrap();
        assert!(!history_path.exists(), "paid history chain is off");

        // Same key, same cadence: only the set of writers changes.
        config.audit.persist_enabled = true;
        config.audit_chain.enabled = true;
        record_through_cache(&cache, &config, &chain_event())
            .await
            .unwrap();

        let verifying_key =
            AuditLogger::baseline_verification_key(&config.audit, &config.audit_chain).unwrap();
        let evidence = mw_core::audit_chain::ChainVerifier::verify(&evidence_path, &verifying_key);
        assert!(evidence.valid);
        assert_eq!(evidence.records_checked, 2);
        let history = mw_core::audit_chain::ChainVerifier::verify(&history_path, &verifying_key);
        assert!(history.valid);
        assert_eq!(history.records_checked, 1);
    }

    /// The writer registry does refuse a record-mode or retention-bound change
    /// for one canonical path (`core/src/audit_chain.rs:264` and `:280`), but no
    /// config field feeds either value (see the test above), so a running save
    /// cannot reach those branches. This pins the registry contract the fix must
    /// keep, and shows the two refusals exist only for callers that construct
    /// writers directly.
    #[test]
    fn a_mode_or_retention_bound_change_is_refused_for_one_chain_path() {
        use mw_core::audit_chain::{AuditChainWriter, DEFAULT_BASELINE_MAX_ENTRIES};
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("audit_chain_mismatch.jsonl");
        let key = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);
        let live = AuditChainWriter::new_digest_only(&path, key.clone()).unwrap();

        let mode = AuditChainWriter::new(&path, 1, key.clone())
            .err()
            .expect("a FullEvent writer must not join a DigestOnly chain");
        assert!(
            mode.to_string()
                .contains("audit chain record mode mismatch for")
        );
        let bound = AuditChainWriter::new_bounded_digest_only(&path, key.clone(), 16)
            .err()
            .expect("a smaller retention bound must not join the live writer");
        assert!(
            bound
                .to_string()
                .contains("audit chain retention bound mismatch for")
        );
        // The same mode, key and bound is shared instead of refused.
        let shared =
            AuditChainWriter::new_bounded_digest_only(&path, key, DEFAULT_BASELINE_MAX_ENTRIES)
                .unwrap();
        drop((live, shared));
    }

    /// Control: `checkpoint_every` is a chain setting a running save may change;
    /// the live writer adopts it for later entries
    /// (`core/src/audit_chain.rs:284`) and the next record lands on the existing
    /// chain.
    #[tokio::test]
    async fn changing_checkpoint_cadence_while_running_is_adopted_by_the_live_chain() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let chain_path = evidence_chain(directory.path());
        let key_path = directory.path().join("fixture-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, &[7u8; 32]).unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = false;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = directory.path().display().to_string();
        config.audit_chain.enabled = false;
        config.audit_chain.signing_key_path = key_path.display().to_string();
        assert_eq!(config.audit_chain.checkpoint_every, 100);
        let cache = Arc::new(Mutex::new(VecDeque::new()));

        record_through_cache(&cache, &config, &chain_event())
            .await
            .unwrap();
        let before = fingerprint(&config).unwrap();

        config.audit_chain.checkpoint_every = 3;
        assert_ne!(before, fingerprint(&config).unwrap());
        record_through_cache(&cache, &config, &chain_event())
            .await
            .unwrap();

        let verifying_key =
            AuditLogger::baseline_verification_key(&config.audit, &config.audit_chain).unwrap();
        let report = mw_core::audit_chain::ChainVerifier::verify(&chain_path, &verifying_key);
        assert!(report.valid);
        assert_eq!(
            report.records_checked, 2,
            "the adopted cadence must not restart the chain"
        );
    }

    fn chain_jsonl_names(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("audit_chain") && name.ends_with(".jsonl"))
            .collect();
        names.sort();
        names
    }

    /// Restart counterpart of the defect above. `load_state` validates the
    /// entries already on disk against the key the *current* config names
    /// (`core/src/audit_chain.rs:549`), and nothing moves an old chain aside
    /// or tolerates an earlier key, so a restart with a new
    /// `audit_chain.signing_key_path` cannot load the existing chain either:
    /// every audit write keeps failing after the restart.
    ///
    /// This asserts today's behaviour, not the intended one.
    #[tokio::test]
    async fn a_restart_with_a_new_signing_key_cannot_load_the_existing_chain() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let chain_path = evidence_chain(directory.path());
        let first_key = directory.path().join("fixture-key-a");
        let second_key = directory.path().join("fixture-key-b");
        mw_core::sensitive_file::write_sensitive_file_sync(&first_key, &[7u8; 32]).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&second_key, &[9u8; 32]).unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = false;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = directory.path().display().to_string();
        config.audit_chain.enabled = false;
        config.audit_chain.signing_key_path = first_key.display().to_string();
        let cache = Arc::new(Mutex::new(VecDeque::new()));

        record_through_cache(&cache, &config, &chain_event())
            .await
            .unwrap();
        record_through_cache(&cache, &config, &chain_event())
            .await
            .unwrap();
        let records_under_a = std::fs::read(&chain_path).unwrap();
        let first_verifying_key =
            AuditLogger::baseline_verification_key(&config.audit, &config.audit_chain).unwrap();
        let before = mw_core::audit_chain::ChainVerifier::verify(&chain_path, &first_verifying_key);
        assert!(before.valid);
        assert_eq!(before.records_checked, 2);

        // Restart on the new key: dropping the only cache drops both the loggers
        // and their chain writers, so the registry's weak entry for this path is
        // dead too and the next construction has to load the file from disk.
        drop(cache);
        config.audit_chain.signing_key_path = second_key.display().to_string();
        let restarted = Arc::new(Mutex::new(VecDeque::new()));
        let error = record_through_cache(&restarted, &config, &chain_event())
            .await
            .unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains(mw_core::audit_chain::chain_key_mismatch_message(
                mw_core::audit_chain::AuditChainName::Evidence
            )),
            "a restart with a mismatched key gives the same named refusal: {text}"
        );
        // No key material in the error text.
        let key_hex: String = [9u8; 32].iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(!text.contains(&key_hex));

        // The old records survive, nothing is rewritten, and no second chain is
        // started: the failed load happens before any write.
        assert_eq!(std::fs::read(&chain_path).unwrap(), records_under_a);
        assert_eq!(
            chain_jsonl_names(directory.path()),
            vec!["audit_chain_evidence.jsonl".to_string()]
        );
        let under_a =
            mw_core::audit_chain::ChainVerifier::verify(&chain_path, &first_verifying_key);
        assert!(under_a.valid);
        assert_eq!(under_a.records_checked, 2);
        let second_verifying_key =
            AuditLogger::baseline_verification_key(&config.audit, &config.audit_chain).unwrap();
        let under_b =
            mw_core::audit_chain::ChainVerifier::verify(&chain_path, &second_verifying_key);
        assert!(!under_b.valid);
        assert_eq!(under_b.first_invalid_seq, Some(1));

        // Going back to key A still works: the failed start left the chain
        // loadable and appendable rather than broken.
        drop(restarted);
        config.audit_chain.signing_key_path = first_key.display().to_string();
        let restored = Arc::new(Mutex::new(VecDeque::new()));
        record_through_cache(&restored, &config, &chain_event())
            .await
            .unwrap();
        let after = mw_core::audit_chain::ChainVerifier::verify(&chain_path, &first_verifying_key);
        assert!(after.valid);
        assert_eq!(after.records_checked, 3);
    }

    /// The paid history chain (`audit_chain.jsonl`, `FullEvent`) loads through
    /// the same `load_state` and behaves identically on a restart with a new
    /// key. Today the evidence chain is built first
    /// (`core/src/audit.rs:1290` before `:1291`), so it is the one whose error
    /// surfaces; this also builds the history writer directly to show it refuses
    /// the same way.
    #[tokio::test]
    async fn a_restart_with_a_new_signing_key_cannot_load_the_paid_history_chain() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let evidence_path = evidence_chain(directory.path());
        let history_path = directory.path().join("audit_chain.jsonl");
        let first_key = directory.path().join("fixture-key-a");
        let second_key = directory.path().join("fixture-key-b");
        mw_core::sensitive_file::write_sensitive_file_sync(&first_key, &[7u8; 32]).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&second_key, &[9u8; 32]).unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = true;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = directory.path().display().to_string();
        config.audit_chain.enabled = true;
        config.audit_chain.signing_key_path = first_key.display().to_string();
        let cache = Arc::new(Mutex::new(VecDeque::new()));

        record_through_cache(&cache, &config, &chain_event())
            .await
            .unwrap();
        record_through_cache(&cache, &config, &chain_event())
            .await
            .unwrap();
        let evidence_under_a = std::fs::read(&evidence_path).unwrap();
        let history_under_a = std::fs::read(&history_path).unwrap();
        let first_verifying_key =
            AuditLogger::baseline_verification_key(&config.audit, &config.audit_chain).unwrap();
        for path in [&evidence_path, &history_path] {
            let report = mw_core::audit_chain::ChainVerifier::verify(path, &first_verifying_key);
            assert!(report.valid);
            assert_eq!(report.records_checked, 2);
        }

        drop(cache);
        config.audit_chain.signing_key_path = second_key.display().to_string();
        let restarted = Arc::new(Mutex::new(VecDeque::new()));
        let error = record_through_cache(&restarted, &config, &chain_event())
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(mw_core::audit_chain::chain_key_mismatch_message(
                    mw_core::audit_chain::AuditChainName::Evidence
                )),
            "the evidence chain is built first, so its refusal is the visible one: {error}"
        );

        // Neither chain is rewritten and no second copy starts.
        assert_eq!(std::fs::read(&evidence_path).unwrap(), evidence_under_a);
        assert_eq!(std::fs::read(&history_path).unwrap(), history_under_a);
        assert_eq!(
            chain_jsonl_names(directory.path()),
            vec![
                "audit_chain.jsonl".to_string(),
                "audit_chain_evidence.jsonl".to_string()
            ]
        );
        let second_verifying_key =
            AuditLogger::baseline_verification_key(&config.audit, &config.audit_chain).unwrap();
        for path in [&evidence_path, &history_path] {
            let under_a = mw_core::audit_chain::ChainVerifier::verify(path, &first_verifying_key);
            assert!(under_a.valid);
            assert_eq!(under_a.records_checked, 2);
            let under_b = mw_core::audit_chain::ChainVerifier::verify(path, &second_verifying_key);
            assert!(!under_b.valid);
            assert_eq!(under_b.first_invalid_seq, Some(1));
        }
        // The history writer alone refuses key B in exactly the same way. The
        // history chain signs every Nth entry, so its anchor is the only
        // signed entry here: nothing can be cross-checked, and the writer
        // reports the unproved marker.
        let history_writer = mw_core::audit_chain::AuditChainWriter::new(
            &history_path,
            config.audit_chain.checkpoint_every,
            ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]),
        )
        .err()
        .expect("a FullEvent history chain must not load under a new key");
        // The live writer registry pins the verifying key directly, so a
        // mismatched key is proved and returns the mismatch marker.
        assert_eq!(
            history_writer.to_string(),
            mw_core::audit_chain::CHAIN_KEY_MISMATCH_MARKER,
            "the writer reports the internal marker; the logger names the chain"
        );
    }

    /// Edge 2: the key file's contents are replaced at the same path, with no
    /// configuration change. The running proxy keeps the key it already
    /// loaded, so the mismatch only shows when the writer is built again: the
    /// load-time check names the chain and the chain file stays byte-identical.
    #[tokio::test]
    async fn a_replaced_key_file_fails_when_the_writer_is_built_again() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let chain_path = evidence_chain(directory.path());
        let key_path = directory.path().join("fixture-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, &[7u8; 32]).unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = false;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = directory.path().display().to_string();
        config.audit_chain.enabled = false;
        config.audit_chain.signing_key_path = key_path.display().to_string();
        let cache = Arc::new(Mutex::new(VecDeque::new()));

        record_through_cache(&cache, &config, &chain_event())
            .await
            .unwrap();
        let records_under_a = std::fs::read(&chain_path).unwrap();

        // The key file is replaced at the same path with another key.
        std::fs::remove_file(&key_path).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, &[9u8; 32]).unwrap();

        // A restart builds the writer again, and the chain cannot be loaded.
        drop(cache);
        let restarted = Arc::new(Mutex::new(VecDeque::new()));
        let error = record_through_cache(&restarted, &config, &chain_event())
            .await
            .unwrap_err();
        // The chain holds one entry, so no later signed entry can cross-check
        // the anchor: the refusal hedges between another key and an altered
        // first entry.
        assert!(
            error
                .to_string()
                .contains(mw_core::audit_chain::chain_key_mismatch_unproven_message(
                    mw_core::audit_chain::AuditChainName::Evidence
                )),
            "{error}"
        );
        assert_eq!(
            std::fs::read(&chain_path).unwrap(),
            records_under_a,
            "a chain that cannot be loaded is never rewritten"
        );
    }

    /// Edge 5: a cold start with a mismatched key is visible before the first
    /// audit event. The startup check reports the chain by name, once, with the
    /// fixed fingerprint.
    #[tokio::test]
    async fn the_startup_check_reports_a_mismatched_chain_before_any_audit_event() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let chain_path = evidence_chain(directory.path());
        let first_key = directory.path().join("fixture-key-a");
        let second_key = directory.path().join("fixture-key-b");
        mw_core::sensitive_file::write_sensitive_file_sync(&first_key, &[7u8; 32]).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&second_key, &[9u8; 32]).unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = false;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = directory.path().display().to_string();
        config.audit_chain.enabled = false;
        config.audit_chain.signing_key_path = first_key.display().to_string();
        let cache = Arc::new(Mutex::new(VecDeque::new()));

        record_through_cache(&cache, &config, &chain_event())
            .await
            .unwrap();
        assert!(chain_path.exists());

        // The proxy is stopped and the configuration points at the other key.
        config.audit_chain.signing_key_path = second_key.display().to_string();
        let mut store = ErrorStore::new();
        record_startup_audit_chain_key_conflicts(&config, &mut store);
        let reports = store.all(0, 10);
        assert_eq!(
            reports.len(),
            1,
            "one visible error for the chain, before any audit event"
        );
        assert_eq!(
            reports[0].fingerprint.as_deref(),
            Some("audit_chain_key_mismatch:evidence")
        );
        assert!(
            reports[0]
                .message
                .contains("evidence audit chain is signed with a different key"),
            "{}",
            reports[0].message
        );
        // No key material in the visible error.
        let key_hex: String = [9u8; 32].iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(!reports[0].message.contains(&key_hex));
    }

    /// Edge 5 for a key that cannot be read: the chain exists and the
    /// configured key file is gone, so the chain cannot be continued. The
    /// startup check reports it under its own fingerprint, before any audit
    /// event.
    #[tokio::test]
    async fn the_startup_check_reports_an_unreadable_key_before_any_audit_event() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let chain_path = evidence_chain(directory.path());
        let key_path = directory.path().join("fixture-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, &[7u8; 32]).unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = false;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = directory.path().display().to_string();
        config.audit_chain.enabled = false;
        config.audit_chain.signing_key_path = key_path.display().to_string();
        let cache = Arc::new(Mutex::new(VecDeque::new()));

        record_through_cache(&cache, &config, &chain_event())
            .await
            .unwrap();
        assert!(chain_path.exists());

        // The key file is gone: the chain exists and cannot be signed again.
        std::fs::remove_file(&key_path).unwrap();
        let mut store = ErrorStore::new();
        record_startup_audit_chain_key_conflicts(&config, &mut store);
        let reports = store.all(0, 10);
        assert_eq!(
            reports.len(),
            1,
            "one visible error for the chain, before any audit event"
        );
        assert_eq!(
            reports[0].fingerprint.as_deref(),
            Some("audit_chain_key_unreadable:evidence")
        );
        assert!(
            reports[0]
                .message
                .contains("evidence audit chain can't be continued because the configured signing key can't be read"),
            "{}",
            reports[0].message
        );
        // The refusal names the chain and no path.
        assert!(!reports[0].message.contains('/'), "{}", reports[0].message);
        assert!(!reports[0].message.contains(&key_path.display().to_string()));
    }

    #[test]
    fn failed_logger_waits_for_its_retry_deadline_before_reopening_repaired_storage() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = false;
        config.audit.log_dir = directory.path().display().to_string();
        config.audit_chain.enabled = false;
        let path = directory.path().join("audit_chain_evidence.jsonl");
        mw_core::sensitive_file::create_private_directory(&path).unwrap();
        let key_path = directory.path().join("fixture-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, &[7u8; 32]).unwrap();
        config.audit_chain.signing_key_path = key_path.display().to_string();
        let cache = Mutex::new(VecDeque::new());
        assert!(shared_logger_from_cache(&cache, &config).is_err());
        let error = {
            let mut entries = cache.lock().unwrap();
            let CachedLogger::Failed { error, retry_after } = &mut entries[0].1 else {
                panic!("failed initialization must establish retry state");
            };
            // Set the local cached deadline explicitly. No wall-clock sleep,
            // process-global cache eviction or task scheduling is an oracle.
            *retry_after = Instant::now() + Duration::from_secs(3600);
            error.clone()
        };
        std::fs::remove_dir(&path).unwrap();
        assert!(
            matches!(shared_logger_from_cache(&cache, &config), Err(actual) if actual.to_string() == error.to_string())
        );
        assert!(
            !path.exists(),
            "unexpired retry state must not reopen storage"
        );
        {
            let mut entries = cache.lock().unwrap();
            let CachedLogger::Failed { retry_after, .. } = &mut entries[0].1 else {
                panic!("unexpired failure must stay cached");
            };
            *retry_after = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        }
        let recovered = shared_logger_from_cache(&cache, &config).unwrap();
        assert!(Arc::ptr_eq(
            &recovered,
            &shared_logger_from_cache(&cache, &config).unwrap()
        ));
    }

    #[tokio::test]
    async fn recording_failure_reaches_structured_error_sink_once() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = false;
        config.audit.log_allowed = true;
        config.audit.log_dir = directory.path().to_string_lossy().into_owned();
        config.audit_chain.enabled = false;
        mw_core::sensitive_file::create_private_directory(
            &directory.path().join("audit_chain_evidence.jsonl"),
        )
        .unwrap();
        let key_path = directory.path().join("fixture-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, &[7u8; 32]).unwrap();
        config.audit_chain.signing_key_path = key_path.to_string_lossy().into_owned();
        let event = AuditEvent {
            allocation_id: None,
            allocation_displaced_flag_reason: None,
            allocation_observation_status: None,
            event_id: uuid::Uuid::new_v4(),
            trace_id: Some(uuid::Uuid::new_v4()),
            final_action: "allow".into(),
            heuristic_result: "Allow".into(),
            decision_source: "pipeline".into(),
            ..AuditEvent::default()
        };
        let sink = Mutex::new(ErrorStore::new());

        assert!(
            record_with_error_sink(
                &config,
                &event,
                Some(&sink),
                "pipeline",
                &PreparedLogging::from_config(&config)
            )
            .await
            .is_err()
        );

        let store = sink.lock().unwrap();
        let reports = store.all(0, 10);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].category, ErrorCategory::InternalError);
        assert_eq!(reports[0].severity, ErrorSeverity::Error);
        assert_eq!(
            reports[0].fingerprint.as_deref(),
            Some("audit_persistence:pipeline")
        );
        assert_eq!(
            reports[0].metadata.as_ref().unwrap()["trace_id"],
            event.trace_id.unwrap().to_string()
        );
    }
}

#[cfg(test)]
mod lifecycle_contracts {
    use super::*;

    use rusqlite::Connection;
    use std::path::Path;
    fn observe(a: &LifecycleAuthority, c: &ModelWardenConfig) {
        let epoch = a.begin_observation();
        apply_effective_lifecycle_to_state(a, c, epoch).unwrap();
        a.wait_reconciled(epoch, Duration::from_secs(5)).unwrap();
    }
    fn acquire(
        cache: &Mutex<LoggerCache>,
        a: &LifecycleAuthority,
        c: &ModelWardenConfig,
    ) -> Result<Arc<AuditLogger>, AuditError> {
        observe(a, c);
        shared_logger_with_lifecycle(cache, a, c)
    }
    fn fixture() -> (tempfile::TempDir, ModelWardenConfig) {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut c = ModelWardenConfig::default_valid();
        c.audit.log_dir = dir.path().display().to_string();
        c.audit.enabled = true;
        c.audit.persist_enabled = true;
        c.audit.log_allowed = true;
        c.audit.retention_days = 90;
        c.audit_chain.enabled = false;
        c.audit_chain.signing_key_path =
            dir.path().join("fixture-signing-key").display().to_string();
        mw_core::sensitive_file::write_sensitive_file_sync(
            Path::new(&c.audit_chain.signing_key_path),
            &[7; 32],
        )
        .unwrap();
        (dir, c)
    }
    fn event(n: u128, date: chrono::NaiveDate) -> AuditEvent {
        AuditEvent {
            event_id: uuid::Uuid::from_u128(n),
            timestamp: format!("{date}T12:00:00Z"),
            session_id: "synthetic-session".into(),
            tool_name: "read_file".into(),
            tool_args_redacted: serde_json::json!({"path":"/synthetic/example.test"}),
            heuristic_result: "Allow".into(),
            final_action: "Allow".into(),
            risk_level: "low".into(),
            ..Default::default()
        }
    }
    fn append(dir: &Path, n: u128, date: chrono::NaiveDate) {
        use std::io::Write;
        let p = dir.join(format!("audit-{date}.jsonl"));
        let mut f = mw_core::sensitive_file::open_protected_file_for_append(&p)
            .unwrap()
            .into_file();
        writeln!(f, "{}", serde_json::to_string(&event(n, date)).unwrap()).unwrap();
        f.sync_data().unwrap();
    }
    fn db(dir: &Path) -> Connection {
        Connection::open_with_flags(
            dir.join("audit-index.sqlite3"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap()
    }
    fn count(dir: &Path) -> i64 {
        db(dir)
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
            .unwrap()
    }
    fn worker(dir: &Path, c: &ModelWardenConfig) -> Arc<AuditIndexWorker> {
        AuditIndexWorker::start(dir, c.audit.retention_days, true)
            .unwrap()
            .unwrap()
    }

    #[test]
    fn lifecycle_free_downgrade_stops_and_joins_existing_cached_worker() {
        let (d, mut c) = fixture();
        let today = chrono::Local::now().date_naive();
        append(d.path(), 1, today);
        let cache = Mutex::new(VecDeque::new());
        let authority = LifecycleAuthority::default();
        let paid = acquire(&cache, &authority, &c).unwrap();
        let w = worker(d.path(), &c);
        w.flush().unwrap();
        assert_eq!(count(d.path()), 1);
        c.audit.persist_enabled = false;
        let _free = acquire(&cache, &authority, &c).unwrap();
        assert!(
            w.flush().is_err(),
            "effective Free cache transition must retire the old worker, even while a paid logger Arc survives"
        );
        drop(paid);
        authority
            .shutdown_coordinator(Duration::from_secs(5))
            .unwrap();
    }

    #[test]
    fn lifecycle_free_downgrade_does_not_rebuild_or_insert_after_return() {
        let (d, mut c) = fixture();
        let today = chrono::Local::now().date_naive();
        append(d.path(), 1, today);
        let cache = Mutex::new(VecDeque::new());
        let authority = LifecycleAuthority::default();
        let _paid = acquire(&cache, &authority, &c).unwrap();
        let w = worker(d.path(), &c);
        w.flush().unwrap();
        assert_eq!(count(d.path()), 1);
        append(d.path(), 2, today);
        c.audit.persist_enabled = false;
        let _free = acquire(&cache, &authority, &c).unwrap();
        w.notify_append(d.path().join(format!("audit-{today}.jsonl")), 0, 1);
        let barrier = w.flush();
        assert_eq!(
            count(d.path()),
            1,
            "Free transition must cancel pending catchup, not flush it during shutdown"
        );
        assert!(
            barrier.is_err(),
            "old generation must be quiescent after effective Free"
        );
        let p = d.path().join("audit-index.sqlite3");
        drop(db(d.path()));
        mw_core::sensitive_file::write_sensitive_file_sync(&p, b"synthetic-corrupt-index").unwrap();
        let before = std::fs::read(&p).unwrap();
        let _free_again = acquire(&cache, &authority, &c).unwrap();
        std::thread::sleep(Duration::from_millis(1200));
        assert_eq!(
            std::fs::read(&p).unwrap(),
            before,
            "Free must not rebuild corrupt index"
        );
        assert!(
            d.path().join(format!("audit-{today}.jsonl")).exists(),
            "Free keeps retained source files"
        );
        authority
            .shutdown_coordinator(Duration::from_secs(5))
            .unwrap();
    }

    #[test]
    fn lifecycle_upgrade_catches_up_once_with_new_generation() {
        let (d, mut c) = fixture();
        let today = chrono::Local::now().date_naive();
        append(d.path(), 1, today);
        let cache = Mutex::new(VecDeque::new());
        let authority = LifecycleAuthority::default();
        let _old_logger = acquire(&cache, &authority, &c).unwrap();
        let old = worker(d.path(), &c);
        old.flush().unwrap();
        c.audit.persist_enabled = false;
        let _free = acquire(&cache, &authority, &c).unwrap();
        append(d.path(), 2, today);
        c.audit.persist_enabled = true;
        let _upgraded = acquire(&cache, &authority, &c).unwrap();
        let new = worker(d.path(), &c);
        assert!(
            !Arc::ptr_eq(&old, &new),
            "upgrade must replace canceled generation despite old logger/worker Arcs"
        );
        assert!(old.is_stopped());
        assert!(old.flush().is_err());
        new.flush().unwrap();
        assert_eq!(count(d.path()), 2);
        new.flush().unwrap();
        assert_eq!(count(d.path()), 2, "upgrade cursor catches up exactly once");
        new.shutdown().unwrap();
        authority
            .shutdown_coordinator(Duration::from_secs(5))
            .unwrap();
    }

    #[test]
    fn lifecycle_retention_change_updates_live_worker_without_full_rebuild() {
        let (d, mut c) = fixture();
        let today = chrono::Local::now().date_naive();
        append(d.path(), 1, today);
        append(d.path(), 2, today - chrono::Duration::days(10));
        c.audit.retention_days = 1;
        let cache = Mutex::new(VecDeque::new());
        let authority = LifecycleAuthority::default();
        let _first = acquire(&cache, &authority, &c).unwrap();
        let w = worker(d.path(), &c);
        w.flush().unwrap();
        assert_eq!(count(d.path()), 1);
        Connection::open(d.path().join("audit-index.sqlite3")).unwrap().execute_batch("CREATE TABLE lifecycle_sentinel(value TEXT);INSERT INTO lifecycle_sentinel VALUES('preserve');").unwrap();
        #[cfg(unix)]
        let before_inode = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(d.path().join("audit-index.sqlite3"))
                .unwrap()
                .ino()
        };
        c.audit.retention_days = 90;
        let _reload = acquire(&cache, &authority, &c).unwrap();
        let current = worker(d.path(), &c);
        assert!(
            Arc::ptr_eq(&w, &current),
            "retention reload must keep one existing generation"
        );
        current.flush().unwrap();
        assert_eq!(
            count(d.path()),
            2,
            "retention extension must catch up newly retained day"
        );
        assert_eq!(
            db(d.path())
                .query_row("SELECT value FROM lifecycle_sentinel", [], |r| r
                    .get::<_, String>(0))
                .unwrap(),
            "preserve",
            "retention update must not rebuild database"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                std::fs::metadata(d.path().join("audit-index.sqlite3"))
                    .unwrap()
                    .ino(),
                before_inode,
                "retention update must preserve database inode"
            );
        }
        current.shutdown().unwrap();
        authority
            .shutdown_coordinator(Duration::from_secs(5))
            .unwrap();
    }

    fn logs_redaction(dir: &Path) -> String {
        db(dir)
            .query_row(
                "SELECT logs_redaction FROM meta WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap()
    }

    /// P2b: the worker projects Logs rows under the Logs search's effective
    /// keys (configured plus defaults), from its first build and after a
    /// reload; an equivalent key set does not rebuild the index.
    #[test]
    fn lifecycle_logs_redact_keys_reach_the_worker_before_its_first_build_and_on_reload() {
        use mw_core::audit_index::logs_redaction_fingerprint;
        let effective = |configured: &[&str]| {
            configured
                .iter()
                .map(|key| (*key).to_owned())
                .chain(LOGS_DEFAULT_REDACT_KEYS.iter().map(|key| (*key).to_owned()))
                .collect::<Vec<_>>()
        };
        let (d, mut c) = fixture();
        let today = chrono::Local::now().date_naive();
        append(d.path(), 1, today);
        c.redact_keys = vec!["private_marker".into()];
        let cache = Mutex::new(VecDeque::new());
        let authority = LifecycleAuthority::default();
        let _first = acquire(&cache, &authority, &c).unwrap();
        let w = worker(d.path(), &c);
        w.flush().unwrap();
        assert_eq!(count(d.path()), 1);
        assert_eq!(
            logs_redaction(d.path()),
            logs_redaction_fingerprint(&effective(&["private_marker"])),
            "the first build uses the configured keys"
        );

        c.redact_keys = Vec::new();
        let _reload = acquire(&cache, &authority, &c).unwrap();
        let current = worker(d.path(), &c);
        assert!(Arc::ptr_eq(&w, &current), "one generation across reloads");
        current.flush().unwrap();
        assert_eq!(
            logs_redaction(d.path()),
            logs_redaction_fingerprint(&effective(&[])),
            "a key change rebuilds the Logs projection"
        );
        assert_eq!(count(d.path()), 1);

        Connection::open(d.path().join("audit-index.sqlite3"))
            .unwrap()
            .execute_batch("CREATE TABLE logs_keys_sentinel(value TEXT);")
            .unwrap();
        c.redact_keys = vec!["API_KEY".into()];
        let _same = acquire(&cache, &authority, &c).unwrap();
        current.flush().unwrap();
        assert!(
            db(d.path())
                .prepare("SELECT value FROM logs_keys_sentinel")
                .is_ok(),
            "an equivalent key set must not rebuild the index"
        );
        current.shutdown().unwrap();
        authority
            .shutdown_coordinator(Duration::from_secs(5))
            .unwrap();
    }

    #[test]
    fn lifecycle_reloads_keep_one_directory_worker_and_sixteen_cache_entries() {
        let (d, mut c) = fixture();
        let cache = Mutex::new(VecDeque::new());
        let authority = LifecycleAuthority::default();
        let _first = acquire(&cache, &authority, &c).unwrap();
        let first = worker(d.path(), &c);
        first.flush().unwrap();
        for i in 0..32 {
            c.redact_keys = vec![format!("synthetic-key-{i}")];
            let _logger = acquire(&cache, &authority, &c).unwrap();
            let current = worker(d.path(), &c);
            assert!(
                Arc::ptr_eq(&first, &current),
                "same directory must have one worker across logger cache keys"
            );
            assert!(cache.lock().unwrap().len() <= 16);
        }
        assert_eq!(cache.lock().unwrap().len(), 16);
        first.shutdown().unwrap();
        authority
            .shutdown_coordinator(Duration::from_secs(5))
            .unwrap();
    }
    #[test]
    fn lifecycle_idle_free_observer_is_quiescent_before_any_new_request() {
        let (d, mut c) = fixture();
        let today = chrono::Local::now().date_naive();
        append(d.path(), 1, today);
        let cache = Mutex::new(VecDeque::new());
        let authority = LifecycleAuthority::default();
        let _paid = acquire(&cache, &authority, &c).unwrap();
        let w = worker(d.path(), &c);
        w.flush().unwrap();
        c.audit.persist_enabled = false;
        observe(&authority, &c);
        assert!(
            w.is_stopped(),
            "idle effective observer must stop existing worker before return"
        );
        assert!(w.flush().is_err());
        let before = count(d.path());
        append(d.path(), 2, today);
        w.notify_append(d.path().join(format!("audit-{today}.jsonl")), 0, 1);
        std::thread::sleep(Duration::from_millis(1200));
        assert_eq!(
            count(d.path()),
            before,
            "retired idle worker must not index after observer return"
        );
        assert!(authority.shared.state.lock().unwrap().worker.is_none());
        authority
            .shutdown_coordinator(Duration::from_secs(5))
            .unwrap();
    }

    #[tokio::test]
    async fn lifecycle_stale_paid_request_cannot_resurrect_after_free() {
        let (d, paid) = fixture();
        let today = chrono::Local::now().date_naive();
        append(d.path(), 1, today);
        let cache = Mutex::new(VecDeque::new());
        let authority = LifecycleAuthority::default();
        let _initial = acquire(&cache, &authority, &paid).unwrap();
        let w = worker(d.path(), &paid);
        w.flush().unwrap();
        let mut free = paid.clone();
        free.audit.persist_enabled = false;
        observe(&authority, &free);
        let stale = shared_logger_with_lifecycle(&cache, &authority, &paid).unwrap();
        stale.log(&event(2, today)).await.unwrap();
        assert!(w.is_stopped());
        assert!(w.flush().is_err());
        assert!(
            authority.shared.state.lock().unwrap().worker.is_none(),
            "stale admitted paid config must not create a worker after effective Free"
        );
        std::thread::sleep(Duration::from_millis(1200));
        assert_eq!(
            count(d.path()),
            1,
            "stale paid request may append JSONL but cannot index during Free"
        );
        observe(&authority, &paid);
        let _upgrade = shared_logger_with_lifecycle(&cache, &authority, &paid).unwrap();
        let new = worker(d.path(), &paid);
        assert!(!Arc::ptr_eq(&w, &new));
        new.flush().unwrap();
        assert_eq!(
            count(d.path()),
            2,
            "upgrade catches up stale-request JSONL once"
        );
        assert!(w.is_stopped());
        new.stop_cancel_join().unwrap();
        authority
            .shutdown_coordinator(Duration::from_secs(5))
            .unwrap();
    }

    #[test]
    fn lifecycle_reverse_epoch_execution_keeps_newer_free_authority() {
        let (d, paid) = fixture();
        let today = chrono::Local::now().date_naive();
        append(d.path(), 1, today);
        let cache = Mutex::new(VecDeque::new());
        let authority = LifecycleAuthority::default();
        let _logger = acquire(&cache, &authority, &paid).unwrap();
        let w = worker(d.path(), &paid);
        w.flush().unwrap();
        let old_paid_epoch = authority.begin_observation();
        let free_epoch = authority.begin_observation();
        assert!(old_paid_epoch < free_epoch);
        let mut free = paid.clone();
        free.audit.persist_enabled = false;
        apply_effective_lifecycle_to_state(&authority, &free, free_epoch).unwrap();
        authority
            .wait_reconciled(free_epoch, Duration::from_secs(5))
            .unwrap();
        apply_effective_lifecycle_to_state(&authority, &paid, old_paid_epoch).unwrap();
        let _stale = shared_logger_with_lifecycle(&cache, &authority, &paid).unwrap();
        let state = authority.shared.state.lock().unwrap();
        assert_eq!(state.applied_epoch, free_epoch);
        assert!(!state.enabled);
        assert!(state.worker.is_none());
        drop(state);
        assert!(w.is_stopped());
        assert_eq!(count(d.path()), 1);
        authority
            .shutdown_coordinator(Duration::from_secs(5))
            .unwrap();
    }

    #[test]
    fn lifecycle_newer_invoked_but_not_applied_free_blocks_older_paid_job() {
        let (d, paid) = fixture();
        let authority = LifecycleAuthority::default();
        let old_paid_epoch = authority.begin_observation();
        let free_epoch = authority.begin_observation();
        apply_effective_lifecycle_to_state(&authority, &paid, old_paid_epoch).unwrap();
        assert!(
            !d.path().join("audit-index.sqlite3").exists(),
            "latest-invoked ordering must suppress stale paid startup before queued Free applies"
        );
        assert!(authority.shared.state.lock().unwrap().worker.is_none());
        let cache = Mutex::new(VecDeque::new());
        let _stale = shared_logger_with_lifecycle(&cache, &authority, &paid).unwrap();
        assert!(authority.shared.state.lock().unwrap().worker.is_none());
        let mut free = paid.clone();
        free.audit.persist_enabled = false;
        apply_effective_lifecycle_to_state(&authority, &free, free_epoch).unwrap();
        authority
            .wait_reconciled(free_epoch, Duration::from_secs(5))
            .unwrap();
        assert!(!d.path().join("audit-index.sqlite3").exists());
        authority
            .shutdown_coordinator(Duration::from_secs(5))
            .unwrap();
    }

    #[test]
    fn lifecycle_managed_initializer_does_not_block_unrelated_key_or_observer() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        };
        let (d, mut slow_cfg) = fixture();
        slow_cfg.audit.enabled = false;
        let mut fast_cfg = slow_cfg.clone();
        fast_cfg.audit.log_dir = d.path().join("fast").display().to_string();
        let cache = Arc::new(Mutex::new(VecDeque::new()));
        let authority = Arc::new(LifecycleAuthority::default());
        observe(&authority, &slow_cfg);
        let starts = Arc::new(AtomicUsize::new(0));
        let (entered, arrival) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let sc = cache.clone();
        let sa = authority.clone();
        let ss = starts.clone();
        let cfg = slow_cfg.clone();
        let slow = std::thread::spawn(move || {
            shared_logger_with_lifecycle_and_initializer(&sc, &sa, &cfg, |index| {
                ss.fetch_add(1, Ordering::SeqCst);
                entered.send(()).unwrap();
                gate.recv().unwrap();
                AuditLogger::try_new_with_baseline_chain_and_drains_with_index(
                    cfg.audit.clone(),
                    cfg.audit_chain.clone(),
                    vec![],
                    vec![],
                    index,
                )
                .map(Arc::new)
            })
            .unwrap()
        });
        arrival.recv_timeout(Duration::from_secs(5)).unwrap();
        let cc = cache.clone();
        let ca = authority.clone();
        let cs = starts.clone();
        let cfg = slow_cfg.clone();
        let same = std::thread::spawn(move || {
            shared_logger_with_lifecycle_and_initializer(&cc, &ca, &cfg, |_| {
                cs.fetch_add(1, Ordering::SeqCst);
                panic!("same-key initializer must not execute twice")
            })
            .unwrap()
        });
        let fc = cache.clone();
        let fa = authority.clone();
        let (done, finished) = mpsc::channel();
        let fast = std::thread::spawn(move || {
            done.send(shared_logger_with_lifecycle(&fc, &fa, &fast_cfg).is_ok())
                .unwrap();
        });
        let result = finished.recv_timeout(Duration::from_secs(1));
        let oa = authority.clone();
        let (odone, ofinished) = mpsc::channel();
        let observer = std::thread::spawn(move || {
            let epoch = oa.begin_observation();
            odone
                .send(apply_effective_lifecycle_to_state(&oa, &slow_cfg, epoch).is_ok())
                .unwrap();
        });
        let observer_result = ofinished.recv_timeout(Duration::from_secs(1));
        release.send(()).unwrap();
        let first = slow.join().unwrap();
        let second = same.join().unwrap();
        fast.join().unwrap();
        observer.join().unwrap();
        assert!(
            result.unwrap(),
            "unrelated managed logger blocked behind cold initializer/lifecycle gate"
        );
        assert!(
            observer_result.unwrap(),
            "effective observer blocked behind cold initializer"
        );
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert!(Arc::ptr_eq(&first, &second));
        authority
            .shutdown_coordinator(Duration::from_secs(5))
            .unwrap();
    }
    /// New publication-latency packet: controlled, releasable busy append gate.
    /// No child process and no indefinite wait; release and cleanup precede assertions.
    #[cfg(feature = "test-helpers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lifecycle_publication_does_not_wait_for_busy_index_join() {
        use std::sync::mpsc;
        struct ReleaseOnDrop(Option<mpsc::Sender<()>>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }
        let (directory, paid) = fixture();
        let today = chrono::Local::now().date_naive();
        append(directory.path(), 1, today);
        let authority = Arc::new(LifecycleAuthority::default());
        let config = Arc::new(tokio::sync::RwLock::new(paid.clone()));
        TEST_LIFECYCLE_AUTHORITY
            .scope(authority.clone(), apply_effective_audit_lifecycle(&config))
            .await
            .unwrap();
        authority
            .wait_reconciled(
                authority.shared.latest_invoked.load(Ordering::Acquire),
                Duration::from_secs(5),
            )
            .unwrap();
        let logger =
            shared_logger_with_lifecycle(&Mutex::new(VecDeque::new()), &authority, &paid).unwrap();
        let active = worker(directory.path(), &paid);
        active.flush().unwrap();
        let (entered, arrival) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let gate = Arc::new(Mutex::new(gate));
        logger.set_post_write_hook(Arc::new(move |_, _, _| {
            let _ = entered.send(());
            // Safety bound also releases this fixture if the test itself exits early.
            let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(5));
        }));
        let mut release_guard = ReleaseOnDrop(Some(release));
        let append_logger = logger.clone();
        let append_thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(append_logger.log(&event(2, today)))
        });
        let gate_entered = arrival.recv_timeout(Duration::from_secs(5)).is_ok();
        let (flush_started, flush_arrival) = mpsc::channel();
        let (flush_done, flush_receipt) = mpsc::channel();
        let flush_worker = active.clone();
        let flush_thread = std::thread::spawn(move || {
            let _ = flush_started.send(());
            let result = flush_worker.flush();
            let _ = flush_done.send(result.is_ok());
        });
        let flush_started = flush_arrival.recv_timeout(Duration::from_secs(2)).is_ok();
        let worker_was_busy = flush_receipt
            .recv_timeout(Duration::from_millis(100))
            .is_err();
        let mut free = paid.clone();
        free.audit.persist_enabled = false;
        let callback_authority = authority.clone();
        *config.write().await = free;
        let callback_config = config.clone();
        let mut observer = tokio::spawn(
            TEST_LIFECYCLE_AUTHORITY.scope(callback_authority, async move {
                apply_effective_audit_lifecycle(&callback_config).await
            }),
        );
        let started = Instant::now();
        let publication = tokio::time::timeout(Duration::from_millis(200), &mut observer).await;
        let publication_was_prompt = publication.is_ok();
        let elapsed = started.elapsed();
        let state_reader_was_responsive = authority.shared.state.try_lock().is_ok();
        let config_reader = tokio::time::timeout(Duration::from_millis(100), config.read()).await;
        let config_reader_was_responsive = config_reader
            .as_ref()
            .is_ok_and(|config| !config.audit.persist_enabled);
        drop(config_reader);
        let config_writer_was_responsive = config.try_write().is_ok();
        // Release on every measured outcome, then join ALL fixture work before assertions.
        if let Some(sender) = release_guard.0.take() {
            let _ = sender.send(());
        }
        let observer_cleanup = match publication {
            Ok(result) => result,
            Err(_) => tokio::time::timeout(Duration::from_secs(10), observer)
                .await
                .expect("released fixture observer must finish cleanup"),
        };
        let append_result = append_thread.join();
        let flush_result = flush_thread.join();
        let retirement = authority.wait_reconciled(
            authority.shared.latest_invoked.load(Ordering::Acquire),
            Duration::from_secs(5),
        );
        let stop_result = active.stop_cancel_join();
        let coordinator_cleanup = authority.shutdown_coordinator(Duration::from_secs(5));
        logger.set_post_write_hook(Arc::new(|_, _, _| {}));
        assert!(
            gate_entered && flush_started && worker_was_busy,
            "fixture must establish an actual pending worker flush behind its daily append lock"
        );
        assert!(
            observer_cleanup.is_ok_and(|result| result.is_ok()),
            "observer task must finish after fixture release"
        );
        assert!(
            append_result.is_ok() && flush_result.is_ok() && stop_result.is_ok(),
            "all owned work must be cleaned up before the latency assertion"
        );
        assert!(
            retirement.is_ok() && coordinator_cleanup.is_ok(),
            "eventual retirement and coordinator cleanup must finish after fixture release"
        );
        eprintln!(
            "publication_prompt={publication_was_prompt} state_reader_responsive={state_reader_was_responsive} elapsed={elapsed:?}; fixture released and joined"
        );
        assert!(
            publication_was_prompt,
            "publication awaited a busy worker join beyond 200 ms (observed {:?})",
            elapsed
        );
        assert!(
            config_reader_was_responsive && config_writer_was_responsive,
            "authoritative config readers/writers must remain responsive while worker retirement is pending"
        );
        assert!(
            state_reader_was_responsive,
            "lifecycle state reader blocked behind publication's worker join"
        );
    }
    fn start_gate(
        authority: &LifecycleAuthority,
    ) -> (
        std::sync::mpsc::Receiver<Arc<AuditIndexWorker>>,
        std::sync::mpsc::Sender<()>,
    ) {
        use std::sync::mpsc;
        let (entered, arrival) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let gate = Arc::new(Mutex::new(Some(gate)));
        authority.set_before_activate_hook(Some(Arc::new(move |worker| {
            let first_gate = gate.lock().unwrap().take();
            if let Some(gate) = first_gate {
                let _ = entered.send(worker);
                let _ = gate.recv_timeout(Duration::from_secs(5));
            }
        })));
        (arrival, release)
    }
    fn no_index_files(directory: &Path) -> bool {
        ["", "-wal", "-shm"].iter().all(|suffix| {
            !directory
                .join(format!("audit-index.sqlite3{suffix}"))
                .exists()
        })
    }

    #[test]
    fn lifecycle_busy_start_keeps_free_publication_and_state_readers_prompt() {
        let (directory, paid) = fixture();
        append(directory.path(), 1, chrono::Local::now().date_naive());
        let authority = LifecycleAuthority::default();
        let (arrival, release) = start_gate(&authority);
        let paid_epoch = authority.begin_observation();
        apply_effective_lifecycle_to_state(&authority, &paid, paid_epoch).unwrap();
        let pending = arrival.recv_timeout(Duration::from_secs(5));
        let mut free = paid.clone();
        free.audit.persist_enabled = false;
        let free_epoch = authority.begin_observation();
        let started = Instant::now();
        let publication = apply_effective_lifecycle_to_state(&authority, &free, free_epoch);
        let elapsed = started.elapsed();
        let responsive = authority.shared.state.try_lock().is_ok();
        let unarmed = no_index_files(directory.path());
        let cancelled = pending.as_ref().is_ok_and(|worker| worker.is_stopped());
        // Release all controlled work before asserting any outcome.
        let _ = release.send(());
        let reconciled = authority.wait_reconciled(free_epoch, Duration::from_secs(5));
        authority.set_before_activate_hook(None);
        let closed = authority.shutdown_coordinator(Duration::from_secs(5));
        assert!(
            pending.is_ok() && publication.is_ok() && reconciled.is_ok() && closed.is_ok(),
            "busy start fixture must be released and coordinator joined"
        );
        assert!(
            elapsed < Duration::from_millis(200),
            "Free publication waited for busy startup: {elapsed:?}"
        );
        assert!(
            responsive && unarmed && cancelled,
            "state remains readable, pending generation is cancelled, and stale startup creates no index files"
        );
        assert!(
            no_index_files(directory.path()),
            "cancelled paid startup must never arm during Free"
        );
    }

    #[test]
    fn lifecycle_free_then_paid_cannot_arm_a_pre_free_pending_start() {
        let (directory, paid) = fixture();
        append(directory.path(), 1, chrono::Local::now().date_naive());
        let authority = LifecycleAuthority::default();
        let (arrival, release) = start_gate(&authority);
        let first_epoch = authority.begin_observation();
        apply_effective_lifecycle_to_state(&authority, &paid, first_epoch).unwrap();
        let pending = arrival.recv_timeout(Duration::from_secs(5));
        let mut free = paid.clone();
        free.audit.persist_enabled = false;
        let free_epoch = authority.begin_observation();
        let started = Instant::now();
        let free_result = apply_effective_lifecycle_to_state(&authority, &free, free_epoch);
        let paid_epoch = authority.begin_observation();
        let paid_result = apply_effective_lifecycle_to_state(&authority, &paid, paid_epoch);
        let elapsed = started.elapsed();
        let responsive = authority.shared.state.try_lock().is_ok();
        let unarmed = no_index_files(directory.path());
        let old_stopped = pending.as_ref().is_ok_and(|worker| worker.is_stopped());
        let _ = release.send(());
        let reconciled = authority.wait_reconciled(paid_epoch, Duration::from_secs(5));
        let new = current_index_for_snapshot(&authority, &paid, false);
        let distinct = match (&pending, &new) {
            (Ok(old), Some(new)) => !Arc::ptr_eq(old, new),
            _ => false,
        };
        let caught_up = new.as_ref().map(|worker| worker.flush());
        let rows = if caught_up.as_ref().is_some_and(|result| result.is_ok()) {
            Some(count(directory.path()))
        } else {
            None
        };
        authority.set_before_activate_hook(None);
        let closed = authority.shutdown_coordinator(Duration::from_secs(5));
        assert!(
            free_result.is_ok() && paid_result.is_ok() && reconciled.is_ok() && closed.is_ok(),
            "all start fixture work must be released and joined"
        );
        assert!(
            elapsed < Duration::from_millis(200) && responsive,
            "Free and replacement paid publication must be prompt with responsive state readers"
        );
        assert!(
            unarmed && old_stopped && distinct,
            "the pre-Free unarmed generation stays cancelled; only a fresh generation can activate"
        );
        assert_eq!(
            rows,
            Some(1),
            "fresh paid generation catches up exactly once"
        );
    }
    /// Robustness coverage for future callers: this is not a reproduced production race.
    #[tokio::test]
    async fn lifecycle_authoritative_entry_uses_current_free_not_captured_paid_snapshot() {
        let (directory, paid) = fixture();
        let today = chrono::Local::now().date_naive();
        append(directory.path(), 1, today);
        let captured_paid = paid.clone();
        let mut free = paid;
        free.audit.persist_enabled = false;
        let current = tokio::sync::RwLock::new(free);
        let authority = Arc::new(LifecycleAuthority::default());
        TEST_LIFECYCLE_AUTHORITY
            .scope(authority.clone(), async {
                apply_effective_audit_lifecycle(&current).await.unwrap();
            })
            .await;
        authority
            .wait_reconciled(
                authority.shared.latest_invoked.load(Ordering::Acquire),
                Duration::from_secs(5),
            )
            .unwrap();
        let cache = Mutex::new(VecDeque::new());
        let _stale_request =
            shared_logger_with_lifecycle(&cache, &authority, &captured_paid).unwrap();
        let state = authority.shared.state.lock().unwrap();
        assert!(
            !state.enabled && state.worker.is_none(),
            "late caller must observe current authoritative Free, not its captured paid snapshot"
        );
        drop(state);
        assert!(no_index_files(directory.path()));
        assert!(
            directory
                .path()
                .join(format!("audit-{today}.jsonl"))
                .exists(),
            "Free keeps retained source files"
        );
        authority
            .shutdown_coordinator(Duration::from_secs(5))
            .unwrap();
    }

    /// Exercise the actual AppState callback with a controlled, releasable busy append gate.
    /// The controlled gate has a five-second safety bound and observer cleanup a ten-second deadline.
    /// Native thread joins after release have no hard time bound; this test claims no overall hard cleanup deadline.
    /// No child process; release and cleanup precede latency assertions.
    #[cfg(feature = "test-helpers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lifecycle_actual_callback_publication_remains_responsive_while_index_busy() {
        use std::sync::mpsc;
        struct ReleaseOnDrop(Option<mpsc::Sender<()>>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }
        let (directory, paid) = fixture();
        let today = chrono::Local::now().date_naive();
        append(directory.path(), 1, today);
        let authority = Arc::new(LifecycleAuthority::default());
        let mut paid = paid;
        paid.logging.folder = directory.path().join("component").display().to_string();
        paid.kill_switch.sentinel_path = directory.path().join("sentinel").display().to_string();
        paid.dashboard.config_file_path = None;
        paid.dashboard.interaction_log = None;
        paid.api_key_ref = None;
        paid.route.clear();
        paid.provider_accounts.clear();
        paid.logging.drains.clear();
        let config = Arc::new(tokio::sync::RwLock::new(paid.clone()));
        let state = crate::server::config_write_state(config, directory.path().join("config.json"));
        let applied = crate::config_application::callbacks(state.clone(), false).1;
        TEST_LIFECYCLE_AUTHORITY
            .scope(authority.clone(), async {
                apply_effective_audit_lifecycle(&state.config)
                    .await
                    .unwrap();
            })
            .await;
        authority
            .wait_reconciled(
                authority.shared.latest_invoked.load(Ordering::Acquire),
                Duration::from_secs(5),
            )
            .unwrap();
        let logger =
            shared_logger_with_lifecycle(&Mutex::new(VecDeque::new()), &authority, &paid).unwrap();
        let active = worker(directory.path(), &paid);
        active.flush().unwrap();
        let (entered, arrival) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let gate = Arc::new(Mutex::new(gate));
        logger.set_post_write_hook(Arc::new(move |_, _, _| {
            let _ = entered.send(());
            // Safety bound also releases this fixture if the test itself exits early.
            let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(5));
        }));
        let mut release_guard = ReleaseOnDrop(Some(release));
        let append_logger = logger.clone();
        let append_thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(append_logger.log(&event(2, today)))
        });
        let gate_entered = arrival.recv_timeout(Duration::from_secs(5)).is_ok();
        let (flush_started, flush_arrival) = mpsc::channel();
        let (flush_done, flush_receipt) = mpsc::channel();
        let flush_worker = active.clone();
        let flush_thread = std::thread::spawn(move || {
            let _ = flush_started.send(());
            let result = flush_worker.flush();
            let _ = flush_done.send(result.is_ok());
        });
        let flush_started = flush_arrival.recv_timeout(Duration::from_secs(2)).is_ok();
        let worker_was_busy = flush_receipt
            .recv_timeout(Duration::from_millis(100))
            .is_err();
        let mut free = paid.clone();
        free.audit.persist_enabled = false;
        let publication_epoch_before = authority.shared.latest_invoked.load(Ordering::Acquire);
        let callback_authority = authority.clone();
        let mut observer = tokio::spawn(TEST_LIFECYCLE_AUTHORITY.scope(
            callback_authority,
            async move {
                applied(free).await;
                Ok::<(), std::io::Error>(())
            },
        ));
        let started = Instant::now();
        let publication = tokio::time::timeout(Duration::from_millis(200), &mut observer).await;
        let publication_was_prompt = publication.is_ok();
        let elapsed = started.elapsed();
        let config_reader =
            tokio::time::timeout(Duration::from_millis(100), state.config.read()).await;
        let config_reader_was_responsive = config_reader.is_ok();
        let config_is_free = config_reader
            .as_ref()
            .is_ok_and(|config| !config.audit.persist_enabled);
        drop(config_reader);
        let (state_reader_was_responsive, authority_was_revoked) =
            match authority.shared.state.try_lock() {
                Ok(state) => (true, !state.enabled && state.worker.is_none()),
                Err(_) => (false, false),
            };
        let epoch_advanced =
            authority.shared.latest_invoked.load(Ordering::Acquire) > publication_epoch_before;
        let worker_was_stopped = active.is_stopped();
        // Release on every measured outcome, then join ALL fixture work before assertions.
        if let Some(sender) = release_guard.0.take() {
            let _ = sender.send(());
        }
        let observer_cleanup = match publication {
            Ok(result) => result,
            Err(_) => tokio::time::timeout(Duration::from_secs(10), observer)
                .await
                .expect("released fixture observer must finish cleanup"),
        };
        let append_result = append_thread.join();
        let flush_result = flush_thread.join();
        let stop_result = active.stop_cancel_join();
        let reconciled = authority.wait_reconciled(
            authority.shared.latest_invoked.load(Ordering::Acquire),
            Duration::from_secs(5),
        );
        let coordinator_cleanup = authority.shutdown_coordinator(Duration::from_secs(5));
        logger.set_post_write_hook(Arc::new(|_, _, _| {}));
        assert!(
            gate_entered && flush_started && worker_was_busy,
            "fixture must establish an actual pending worker flush behind its daily append lock"
        );
        assert!(
            observer_cleanup.is_ok_and(|result| result.is_ok()),
            "observer task must finish after fixture release"
        );
        assert!(
            append_result.as_ref().is_ok_and(|result| result.is_ok())
                && flush_result.is_ok()
                && stop_result.is_ok(),
            "all owned work must be cleaned up before the latency assertion"
        );
        assert!(
            publication_was_prompt,
            "publication awaited a busy worker join beyond 200 ms (observed {:?})",
            elapsed
        );
        assert!(
            config_reader_was_responsive && config_is_free,
            "actual config reader must return the effective Free snapshot promptly while the busy gate remains held"
        );
        assert!(
            reconciled.is_ok() && coordinator_cleanup.is_ok(),
            "eventual lifecycle cleanup must complete after release"
        );
        assert!(
            state_reader_was_responsive,
            "lifecycle state reader blocked behind publication's worker join"
        );
        assert!(
            epoch_advanced && authority_was_revoked && worker_was_stopped,
            "actual callback must revoke index authority and stop its worker before fixture release or cleanup"
        );
    }
}
