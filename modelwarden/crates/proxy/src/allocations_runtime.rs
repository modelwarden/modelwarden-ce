//! Serialized lifecycle and persistence for the local allocation sidecar.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex as StdMutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use chrono::{DateTime, Utc};
use mw_core::{
    allocations::{
        AllocationActivity, AllocationDocument, AllocationError, AllocationLearningInput,
        AllocationLearningResult, AllocationLoadReport, AllocationLookupSnapshot,
        AllocationMutation, AllocationMutationResult, AllocationObservation,
        AllocationObservationResult, AllocationRuntimeError, AllocationRuntimeSnapshot,
        AllocationStore, MAX_ALLOCATION_DOCUMENT_BYTES, PreparedAllocationUpdate,
    },
    config::AllocationsConfig,
    observability::{ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore},
};
use tokio::sync::{
    Mutex, Notify, OwnedMutexGuard, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock,
};

const SIDECAR_SUFFIX: &str = ".allocations.json";
#[cfg(not(test))]
const PERSISTENCE_INTERVAL: Duration = Duration::from_secs(5);
#[cfg(test)]
const PERSISTENCE_INTERVAL: Duration = Duration::from_millis(20);
/// How long `stop_and_flush` waits for admitted evaluations before it flushes
/// without them. Shorter than the server's final-state flush budget (10 s), so
/// the flush itself still runs within it.
#[cfg(not(test))]
const STOP_EVALUATION_WAIT: Duration = Duration::from_secs(5);
#[cfg(test)]
const STOP_EVALUATION_WAIT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailureOperation {
    Load,
    Commit,
    Persist,
    Observe,
    Expire,
    Learn,
    LearnCapacity,
}

#[derive(Debug)]
struct RuntimeState {
    ready: bool,
    activity: AllocationActivity,
    persisted_version: Option<u64>,
    dirty: bool,
    reported_failure: Option<(FailureOperation, u64)>,
    learning_header_seen: bool,
    headerless_learning_calls: u64,
}

struct Inner {
    store: AllocationStore,
    sidecar: Option<PathBuf>,
    error_store: Arc<StdMutex<ErrorStore>>,
    operation: Arc<Mutex<RuntimeState>>,
    /// One read guard per admitted evaluation, held for its whole scope.
    /// Only `stop_and_flush` and a disabling `prepare_config` take the write
    /// side, to wait for in-flight evaluations before their final flush.
    /// Lock order: `tickets` before `operation`; nothing takes `tickets`
    /// while holding `operation`, and a ticket holder never takes a second
    /// ticket.
    tickets: Arc<RwLock<()>>,
    writer_started: AtomicBool,
    stopped: AtomicBool,
    stop_notify: Arc<Notify>,
    #[cfg(test)]
    write_pause: StdMutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    #[cfg(test)]
    expiry_failure: StdMutex<Option<AllocationError>>,
}

/// Runtime owner for one router. Clones share one fresh store and one serialized
/// sidecar lifecycle; production does not use the process-global allocation store.
#[derive(Clone)]
pub struct AllocationsRuntime {
    inner: Arc<Inner>,
}

/// Acquire before the session gate and retain until that evaluation finishes.
/// The permit is an evaluation ticket, not the `operation` mutex (owner
/// #3535, fix 2): evaluations run concurrently, and publications, captures
/// and dashboard reads do not wait for an in-flight judge call. Each usage
/// method locks `operation` only for its synchronous update; its one await is
/// that lock, before any write, so cancellation cannot separate a committed
/// count from its dirty marker or require a detached observation queue.
/// Call the methods holding no config, policy or other publisher-side guard:
/// a publication holds `operation` while it takes those.
pub struct AllocationEvaluationPermit {
    runtime: AllocationsRuntime,
    _ticket: OwnedRwLockReadGuard<()>,
}

/// Two admission orders are valid:
/// - under the config writer, before reading request policy/config (chat,
///   messages and responses handlers);
/// - after releasing the writer, with no config or policy guard held, so a
///   wait behind a publication or persistence does not hold the writer (hook
///   gateway and MCP owner, owner #3535). `capture` compares the snapshot with
///   the admitted config by full equality, and the caller rechecks its
///   template generation; a publication in between makes it admit again.
///
/// Snapshot capture is synchronous under this guard, so it cannot reacquire the
/// allocation operation while a caller holds config or policy read guards.
pub struct AllocationRequestCaptureGuard {
    inner: Arc<Inner>,
    guard: OwnedMutexGuard<RuntimeState>,
}

/// One immutable allocation view admitted with a request's policy/config. Its
/// runtime handle supplies short evaluation permits; it owns no mutex guard.
#[derive(Clone)]
pub struct AllocationRequestView {
    snapshot: AllocationLookupSnapshot,
    runtime: AllocationsRuntime,
}

/// Admission failures still need a terminal request error report. Observation
/// failures have already been recorded by the runtime and must not be counted
/// again by a response encoder.
#[derive(Debug, Clone, Copy)]
pub(crate) enum AllocationFailure {
    Admission(AllocationRuntimeError),
    Observation,
    /// A separate owner process already recorded this rejected evaluation.
    OwnerReported,
    /// The standalone gateway could not obtain an owner's safe response.
    OwnerUnavailable,
    /// The IPC exchange with the local owner timed out while evaluating.
    OwnerTimedOut,
}

pub(crate) const ALLOCATION_UNAVAILABLE_MESSAGE: &str =
    "Allocation enforcement is unavailable. Restore allocation storage and retry.";

impl AllocationFailure {
    pub(crate) fn report(
        self,
        error_store: Option<&Arc<StdMutex<ErrorStore>>>,
        session_id: &str,
        trace_id: uuid::Uuid,
    ) {
        let (message, fingerprint, component, reason) = match self {
            Self::Admission(error) => (
                ALLOCATION_UNAVAILABLE_MESSAGE,
                "allocations.evaluation_unavailable",
                "allocations",
                serde_json::json!(error),
            ),
            Self::OwnerUnavailable => (
                crate::mcp_gateway::owner::UNAVAILABLE_MESSAGE,
                "mcp.owner.transport_unavailable",
                "mcp_gateway",
                serde_json::json!("owner_unavailable"),
            ),
            Self::OwnerTimedOut => (
                crate::mcp_gateway::owner::TIMEOUT_MESSAGE,
                "mcp.owner.evaluation_timeout",
                "mcp_gateway",
                serde_json::json!("owner_timed_out"),
            ),
            _ => return,
        };
        let Some(error_store) = error_store else {
            return;
        };
        error_store
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(
                ErrorReport::new(
                    ErrorCategory::InternalError,
                    ErrorSeverity::Error,
                    message.into(),
                    String::new(),
                )
                .with_fingerprint(fingerprint)
                .with_metadata(serde_json::json!({
                    "component": component,
                    "operation": "admission",
                    "terminal": true,
                    "reason": reason,
                    "session_id": (!session_id.is_empty()).then_some(session_id),
                    "trace_id": (!trace_id.is_nil()).then_some(trace_id),
                })),
            );
    }
}

impl AllocationRequestView {
    pub fn snapshot(&self) -> AllocationLookupSnapshot {
        self.snapshot.clone()
    }

    pub async fn begin_evaluation(
        &self,
    ) -> Result<AllocationEvaluationPermit, AllocationRuntimeError> {
        self.runtime.begin_evaluation().await
    }
}

impl AllocationRequestCaptureGuard {
    pub fn capture_view(
        &self,
        expected: &AllocationsConfig,
    ) -> Result<Option<AllocationRequestView>, AllocationRuntimeError> {
        Ok(self
            .capture(expected)?
            .map(|snapshot| AllocationRequestView {
                snapshot,
                runtime: AllocationsRuntime {
                    inner: self.inner.clone(),
                },
            }))
    }

    pub fn capture(
        &self,
        expected: &AllocationsConfig,
    ) -> Result<Option<AllocationLookupSnapshot>, AllocationRuntimeError> {
        if !expected.enabled {
            return Ok(None);
        }
        if self.inner.stopped.load(Ordering::Acquire) {
            return Err(AllocationRuntimeError::Stopped);
        }
        if !self.guard.ready {
            return Err(AllocationRuntimeError::NotReady);
        }
        let snapshot = self.inner.store.lookup_snapshot();
        if !snapshot.matches_config(expected) {
            return Err(AllocationRuntimeError::Unavailable);
        }
        Ok(Some(snapshot))
    }
}

/// Keeps allocation admission excluded while the caller publishes the matching
/// active config and pipeline. Dropping it does not roll back committed data.
/// After a disabling commit it also keeps new evaluation tickets out until the
/// publication ends.
pub struct AllocationPublicationGuard {
    _guard: OwnedMutexGuard<RuntimeState>,
    _tickets: Option<OwnedRwLockWriteGuard<()>>,
    version: u64,
}

impl AllocationPublicationGuard {
    pub fn version(&self) -> u64 {
        self.version
    }
}

/// Completed, eligible lookup activity. Excluded evaluations emit no event.
#[derive(Debug, Clone, Copy)]
pub(crate) enum AllocationActivityEvent {
    Hit { judge_call_saved: bool },
    Miss,
}

impl AllocationEvaluationPermit {
    /// The runtime state for one synchronous update. This is each method's
    /// only await, and it comes before any write.
    async fn state(&self) -> tokio::sync::MutexGuard<'_, RuntimeState> {
        self.runtime.inner.operation.lock().await
    }

    pub(crate) async fn record_activity(&mut self, event: AllocationActivityEvent) {
        let mut state = self.state().await;
        let activity = &mut state.activity;
        match event {
            AllocationActivityEvent::Hit { judge_call_saved } => {
                activity.hits = activity.hits.saturating_add(1);
                if judge_call_saved {
                    activity.judge_calls_saved = activity.judge_calls_saved.saturating_add(1);
                }
            }
            AllocationActivityEvent::Miss => {
                activity.misses = activity.misses.saturating_add(1);
            }
        }
    }

    /// Count real, eligible tool-call evaluations across all request pipelines.
    /// Warn once per runtime after 32 without an explicit client session header.
    pub(crate) async fn note_learning_session(&mut self, explicit: bool) {
        let mut state = self.state().await;
        if explicit {
            state.learning_header_seen = true;
        } else if !state.learning_header_seen {
            state.headerless_learning_calls = state.headerless_learning_calls.saturating_add(1);
            if state.headerless_learning_calls == 32 {
                tracing::warn!(
                    module = "allocations",
                    judge_eligible_calls = 32,
                    "Smart judge learning has received no explicit session headers; headerless clients cannot create learned allocations"
                );
            }
        }
    }

    /// Record a real judge result under the operation guard, excluded from
    /// publications and persistence. The core verifies the request view and
    /// hashes explicit session identifiers; no raw session or caller-controlled
    /// learning row reaches persistence. A view older than a config change or a
    /// promotion of its grant retires without mutation.
    pub async fn learn_from_judge(
        &mut self,
        view: &AllocationLookupSnapshot,
        input: AllocationLearningInput<'_>,
        now: DateTime<Utc>,
    ) -> Result<AllocationLearningResult, AllocationRuntimeError> {
        let mut state = self.state().await;
        match self.runtime.inner.store.learn_from_judge(view, input, now) {
            Ok(result) => {
                state.dirty |= result.changed;
                Ok(result)
            }
            Err(error) => {
                let version = self.runtime.inner.store.snapshot().version;
                report_failure(
                    &self.runtime.inner,
                    &mut state,
                    if error == AllocationError::Capacity {
                        FailureOperation::LearnCapacity
                    } else {
                        FailureOperation::Learn
                    },
                    version,
                    Some(allocation_error_reason(error)),
                );
                Err(error.into())
            }
        }
    }

    pub async fn observe_effective(
        &mut self,
        observation: AllocationObservation,
        displaced_flag_reason: Option<&str>,
    ) -> Result<AllocationObservationResult, AllocationRuntimeError> {
        let mut state = self.state().await;
        match self
            .runtime
            .inner
            .store
            .observe_effective(observation, displaced_flag_reason)
        {
            Ok(result) => {
                if matches!(result, AllocationObservationResult::Applied { .. }) {
                    state.dirty = true;
                }
                Ok(result)
            }
            Err(error) => {
                let version = self.runtime.inner.store.snapshot().version;
                report_failure(
                    &self.runtime.inner,
                    &mut state,
                    FailureOperation::Observe,
                    version,
                    Some(allocation_error_reason(error)),
                );
                Err(error.into())
            }
        }
    }
}

/// Validated allocation transition. The operation guard prevents API mutation,
/// persistence, or another transition until config persistence consumes this plan.
pub struct PreparedAllocationConfig {
    guard: OwnedMutexGuard<RuntimeState>,
    /// A disabling transition's ticket write side: no evaluation is in
    /// flight, and none starts until its publication ends.
    tickets: Option<OwnedRwLockWriteGuard<()>>,
    update: PreparedAllocationUpdate,
    before_document: AllocationDocument,
    load: LoadDisposition,
    load_report: Option<AllocationLoadReport>,
}

#[derive(Debug, Clone, Copy)]
enum LoadDisposition {
    None,
    MemoryOnly,
    Sidecar { needs_rewrite: bool },
}

enum LoadedBytes {
    Sensitive(mw_core::sensitive_file::SensitiveFileBytes),
    Empty(Vec<u8>),
}

impl LoadedBytes {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Sensitive(bytes) => bytes.as_slice(),
            Self::Empty(bytes) => bytes,
        }
    }
}

impl AllocationsRuntime {
    pub fn new(config_path: Option<PathBuf>, error_store: Arc<StdMutex<ErrorStore>>) -> Self {
        Self {
            inner: Arc::new(Inner {
                store: AllocationStore::default(),
                sidecar: config_path.as_deref().map(sidecar_path),
                error_store,
                operation: Arc::new(Mutex::new(RuntimeState {
                    ready: false,
                    activity: AllocationActivity::default(),
                    persisted_version: None,
                    dirty: false,
                    reported_failure: None,
                    learning_header_seen: false,
                    headerless_learning_calls: 0,
                })),
                tickets: Arc::new(RwLock::new(())),
                writer_started: AtomicBool::new(false),
                stopped: AtomicBool::new(false),
                stop_notify: Arc::new(Notify::new()),
                #[cfg(test)]
                write_pause: StdMutex::new(None),
                #[cfg(test)]
                expiry_failure: StdMutex::new(None),
            }),
        }
    }

    /// Pair an immutable view with the caller's request config. A publisher may
    /// be between store commit and request-config publication; never silently
    /// substitute a mismatched view or drop an enabled allocation Deny then.
    pub async fn capture_lookup_snapshot(
        &self,
        expected: &AllocationsConfig,
    ) -> Result<Option<AllocationLookupSnapshot>, AllocationRuntimeError> {
        if !expected.enabled {
            return Ok(None);
        }
        self.begin_request_capture().await.capture(expected)
    }

    /// Lock-only admission for request state capture, including disabled or
    /// uninitialized runtimes. Read policy/config only after acquiring this
    /// guard, call its synchronous capture method, and drop it before upstream
    /// work. The enabled case checks readiness, shutdown and config identity.
    pub async fn begin_request_capture(&self) -> AllocationRequestCaptureGuard {
        AllocationRequestCaptureGuard {
            inner: self.inner.clone(),
            guard: self.inner.operation.clone().lock_owned().await,
        }
    }

    /// Await this before the session gate, holding no config, policy or
    /// allocation guard, and never while holding another permit. Evaluations
    /// run concurrently: the permit is a ticket, and admission takes the
    /// operation guard only briefly, so it still waits for a publication,
    /// capture or persistence in progress. Once admitted, shutdown and a
    /// disabling config wait for this permit and flush its completed
    /// observations. An old request may still obtain a permit after a config
    /// change, and a config change no longer waits for an admitted permit:
    /// its observation ticket will retire if that grant is no longer current.
    pub async fn begin_evaluation(
        &self,
    ) -> Result<AllocationEvaluationPermit, AllocationRuntimeError> {
        // Checked first so a new evaluation never queues behind shutdown's
        // ticket wait.
        if self.inner.stopped.load(Ordering::Acquire) {
            return Err(AllocationRuntimeError::Stopped);
        }
        let ticket = self.inner.tickets.clone().read_owned().await;
        let state = self.inner.operation.lock().await;
        if self.inner.stopped.load(Ordering::Acquire) {
            return Err(AllocationRuntimeError::Stopped);
        }
        if !state.ready {
            return Err(AllocationRuntimeError::NotReady);
        }
        drop(state);
        Ok(AllocationEvaluationPermit {
            runtime: self.clone(),
            _ticket: ticket,
        })
    }

    /// Serialize a full publication that does not change the allocation
    /// sidecar, such as a license projection. This lock-only operation is also
    /// valid before allocation initialization or when allocations are disabled.
    /// It never waits for an admitted evaluation.
    pub async fn begin_publication(&self) -> AllocationPublicationGuard {
        let guard = self.inner.operation.clone().lock_owned().await;
        let version = self.inner.store.snapshot().version;
        AllocationPublicationGuard {
            _guard: guard,
            _tickets: None,
            version,
        }
    }

    /// Prepare startup or a later config transition without changing active data.
    /// A successful plan retains the operation guard until `commit_config`.
    /// Only a transition that disables an active store waits for admitted
    /// evaluations (the ticket write side), so it flushes their usage; any
    /// other transition proceeds while evaluations are in flight.
    pub async fn prepare_config(
        &self,
        config: AllocationsConfig,
        now: DateTime<Utc>,
    ) -> Result<PreparedAllocationConfig, AllocationRuntimeError> {
        if self.inner.stopped.load(Ordering::Acquire) {
            return Err(AllocationRuntimeError::Stopped);
        }
        let mut tickets = None;
        let (mut guard, before) = loop {
            let guard = self.inner.operation.clone().lock_owned().await;
            if self.inner.stopped.load(Ordering::Acquire) {
                return Err(AllocationRuntimeError::Stopped);
            }
            if !config.validate().is_empty() {
                return Err(AllocationError::InvalidEntry.into());
            }
            let before = self.inner.store.snapshot();
            let disabling = guard.ready && before.enabled && !config.enabled;
            if !disabling {
                tickets = None;
                break (guard, before);
            }
            if tickets.is_some() {
                break (guard, before);
            }
            // Lock order: tickets before operation. Wait for the admitted
            // evaluations without the operation guard, which their usage
            // updates take, then decide again.
            drop(guard);
            tickets = Some(self.inner.tickets.clone().write_owned().await);
        };

        if tickets.is_some() {
            guard = self.flush_owned(guard).await?;
        }

        let should_load = config.enabled && (!guard.ready || !before.enabled);
        let (loaded, disposition) = if should_load {
            match &self.inner.sidecar {
                None => (None, LoadDisposition::MemoryOnly),
                Some(path) => match mw_core::sensitive_file::read_sensitive_file_async(
                    path,
                    MAX_ALLOCATION_DOCUMENT_BYTES,
                )
                .await
                {
                    Ok(bytes) => (
                        Some(LoadedBytes::Sensitive(bytes)),
                        LoadDisposition::Sidecar {
                            needs_rewrite: false,
                        },
                    ),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => (
                        Some(LoadedBytes::Empty(
                            serde_json::to_vec(&AllocationDocument::default())
                                .map_err(|_| AllocationRuntimeError::TaskFailed)?,
                        )),
                        LoadDisposition::Sidecar {
                            needs_rewrite: true,
                        },
                    ),
                    Err(_) => {
                        report_failure(
                            &self.inner,
                            &mut guard,
                            FailureOperation::Load,
                            before.version,
                            Some("storage_read"),
                        );
                        return Err(AllocationRuntimeError::StorageRead);
                    }
                },
            }
        } else {
            (None, LoadDisposition::None)
        };

        let update = match self.inner.store.prepare_configuration(
            before.version,
            config,
            loaded.as_ref().map(LoadedBytes::as_slice),
            now,
        ) {
            Ok(update) => update,
            Err(error) => {
                if should_load {
                    report_failure(
                        &self.inner,
                        &mut guard,
                        FailureOperation::Load,
                        before.version,
                        Some(allocation_error_reason(error)),
                    );
                }
                return Err(error.into());
            }
        };
        let load_report = update.load_report().cloned();
        let disposition = match disposition {
            LoadDisposition::Sidecar { needs_rewrite } => LoadDisposition::Sidecar {
                needs_rewrite: needs_rewrite
                    || update
                        .load_report()
                        .is_some_and(|report| report.needs_rewrite),
            },
            other => other,
        };
        Ok(PreparedAllocationConfig {
            guard,
            tickets,
            update,
            before_document: before.document,
            load: disposition,
            load_report,
        })
    }

    /// Commit a plan prepared by this runtime. Call only after the raw config
    /// document has persisted and before publishing the active config snapshot.
    pub fn commit_config(
        &self,
        prepared: PreparedAllocationConfig,
    ) -> Result<u64, AllocationRuntimeError> {
        Ok(self.commit_config_retained(prepared)?.version())
    }

    /// Commit allocation state while retaining its operation guard. Config
    /// publishers release this only after the active config/pipeline swap.
    pub fn commit_config_retained(
        &self,
        mut prepared: PreparedAllocationConfig,
    ) -> Result<AllocationPublicationGuard, AllocationRuntimeError> {
        let version = match self.inner.store.commit_configuration(prepared.update) {
            Ok(version) => version,
            Err(error) => {
                let version = self.inner.store.snapshot().version;
                report_failure(
                    &self.inner,
                    &mut prepared.guard,
                    FailureOperation::Commit,
                    version,
                    Some(allocation_error_reason(error)),
                );
                return Err(AllocationRuntimeError::TaskFailed);
            }
        };
        let snapshot = self.inner.store.snapshot();
        prepared.guard.ready = true;
        if matches!(
            prepared.guard.reported_failure,
            Some((FailureOperation::Load, _)) | Some((FailureOperation::Commit, _))
        ) {
            prepared.guard.reported_failure = None;
        }
        match prepared.load {
            LoadDisposition::Sidecar { needs_rewrite } => {
                prepared.guard.dirty = needs_rewrite;
                prepared.guard.persisted_version = (!needs_rewrite).then_some(version);
            }
            LoadDisposition::MemoryOnly => {
                prepared.guard.dirty = false;
                prepared.guard.persisted_version = None;
            }
            LoadDisposition::None => {
                if snapshot.document != prepared.before_document {
                    prepared.guard.dirty = true;
                }
                if self.inner.sidecar.is_none() {
                    prepared.guard.persisted_version = None;
                } else if !prepared.guard.dirty
                    && (snapshot.enabled || prepared.guard.persisted_version.is_some())
                {
                    prepared.guard.persisted_version = Some(version);
                }
            }
        }
        if let Some(report) = prepared.load_report
            && (report.quarantined > 0
                || report.dropped_relearnable > 0
                || report.normalizer_migrated)
        {
            self.inner
                .error_store
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(
                    ErrorReport::new(
                        ErrorCategory::ConfigError,
                        ErrorSeverity::Warning,
                        "Allocation storage loaded with compatibility adjustments; review the allocation quarantine.".into(),
                        String::new(),
                    )
                    .with_fingerprint("allocations.load_adjusted")
                    .with_metadata(serde_json::json!({
                        "component": "allocations",
                        "operation": "load",
                        "terminal": false,
                        "quarantined": report.quarantined,
                        "dropped_relearnable": report.dropped_relearnable,
                        "normalizer_migrated": report.normalizer_migrated,
                    })),
                );
        }
        Ok(AllocationPublicationGuard {
            _guard: prepared.guard,
            _tickets: prepared.tickets,
            version,
        })
    }

    pub async fn snapshot(&self) -> AllocationRuntimeSnapshot {
        let state = self.inner.operation.lock().await;
        AllocationRuntimeSnapshot {
            snapshot: self.inner.store.snapshot(),
            activity: state.activity,
            ready: state.ready,
            persistence_configured: self.inner.sidecar.is_some(),
            persisted_version: state.persisted_version,
        }
    }

    pub async fn mutate(
        &self,
        expected: u64,
        mutation: AllocationMutation,
        now: DateTime<Utc>,
    ) -> Result<AllocationMutationResult, AllocationRuntimeError> {
        if self.inner.stopped.load(Ordering::Acquire) {
            return Err(AllocationRuntimeError::Stopped);
        }
        let mut state = self.inner.operation.lock().await;
        if self.inner.stopped.load(Ordering::Acquire) {
            return Err(AllocationRuntimeError::Stopped);
        }
        if !state.ready {
            return Err(AllocationRuntimeError::NotReady);
        }
        let result = self.inner.store.apply(expected, mutation, now)?;
        if result.changed {
            state.dirty = true;
        }
        Ok(result)
    }

    /// Start the one weak-owner persistence loop. Repeated starts create only a
    /// completed handle and never a second writer.
    pub fn start_persistence_writer(&self) -> tokio::task::JoinHandle<()> {
        if self.inner.stopped.load(Ordering::Acquire) {
            return tokio::spawn(async {});
        }
        if self.inner.writer_started.swap(true, Ordering::AcqRel) {
            return tokio::spawn(async {});
        }
        let weak = Arc::downgrade(&self.inner);
        let stop = self.inner.stop_notify.clone();
        tokio::spawn(async move {
            persistence_loop(weak, stop).await;
        })
    }

    /// Stop new writes and perform one final owned flush. Disabled, unready and
    /// memory-only runtimes perform no filesystem operation. The flush waits
    /// for admitted evaluations so their usage is included, for at most
    /// `STOP_EVALUATION_WAIT`. A request handler can outlive the bounded
    /// server drain (RESTART 75, 2026-10-27), so an evaluation still running
    /// then does not keep the committed usage of every other evaluation from
    /// being written; its later usage stays in memory only.
    pub async fn stop_and_flush(&self) -> Result<(), AllocationRuntimeError> {
        self.inner.stopped.store(true, Ordering::Release);
        // There is at most one writer. `notify_one` retains a permit if that
        // writer is between its stop check and registering the next wait.
        self.inner.stop_notify.notify_one();
        // Lock order: tickets before operation; the wait holds no operation
        // guard, which the admitted evaluations' usage updates take.
        let _tickets = match tokio::time::timeout(
            STOP_EVALUATION_WAIT,
            self.inner.tickets.clone().write_owned(),
        )
        .await
        {
            Ok(tickets) => Some(tickets),
            Err(_) => {
                tracing::warn!(
                    module = "allocations",
                    wait_ms = STOP_EVALUATION_WAIT.as_millis() as u64,
                    "Shutdown flushed saved decisions while an evaluation was still running; its usage is not saved"
                );
                None
            }
        };
        let guard = self.inner.operation.clone().lock_owned().await;
        self.maintain_owned(guard, Utc::now()).await
    }

    /// Retire expired learning streaks with the same serialization and coalesced
    /// writer as API edits and effective observations. A clean tick performs no
    /// document clone or filesystem write.
    async fn maintain_and_flush(&self, now: DateTime<Utc>) -> Result<(), AllocationRuntimeError> {
        let guard = self.inner.operation.clone().lock_owned().await;
        if self.inner.stopped.load(Ordering::Acquire) {
            return Ok(());
        }
        self.maintain_owned(guard, now).await
    }

    async fn maintain_owned(
        &self,
        mut guard: OwnedMutexGuard<RuntimeState>,
        now: DateTime<Utc>,
    ) -> Result<(), AllocationRuntimeError> {
        let expiry = self.expire_owned(&mut guard, now);
        // A failed sweep must not discard an earlier admitted edit or usage
        // update. Flush that dirty revision even when expiry cannot advance it.
        if let Err(error) = expiry {
            let reason = match error {
                AllocationRuntimeError::Invalid { error } => Some(allocation_error_reason(error)),
                _ => Some("task_failed"),
            };
            let runtime = self.clone();
            // Own the failure continuation as well as its write: cancelling
            // the waiter must not lose the operational error after persistence.
            // Only the exceptional path adds a task to the coalescing loop.
            return match tokio::spawn(async move {
                let mut guard = runtime.flush_owned(guard).await?;
                let version = runtime.inner.store.snapshot().version;
                report_failure(
                    &runtime.inner,
                    &mut guard,
                    FailureOperation::Expire,
                    version,
                    reason,
                );
                Err(error)
            })
            .await
            {
                Ok(result) => result,
                Err(_) => {
                    let mut guard = self.inner.operation.lock().await;
                    let version = self.inner.store.snapshot().version;
                    report_failure(
                        &self.inner,
                        &mut guard,
                        FailureOperation::Expire,
                        version,
                        Some("task_failed"),
                    );
                    Err(AllocationRuntimeError::TaskFailed)
                }
            };
        }
        let _guard = self.flush_owned(guard).await?;
        Ok(())
    }

    fn expire_owned(
        &self,
        state: &mut RuntimeState,
        now: DateTime<Utc>,
    ) -> Result<(), AllocationRuntimeError> {
        if !state.ready {
            return Ok(());
        }
        let sweep = || self.inner.store.expire_learning_streaks(now);
        #[cfg(test)]
        let result = self
            .inner
            .expiry_failure
            .lock()
            .unwrap()
            .map_or_else(sweep, Err);
        #[cfg(not(test))]
        let result = sweep();
        match result {
            Ok(changed) => {
                state.dirty |= changed != 0;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn flush_owned(
        &self,
        guard: OwnedMutexGuard<RuntimeState>,
    ) -> Result<OwnedMutexGuard<RuntimeState>, AllocationRuntimeError> {
        if !guard.ready || !guard.dirty || !self.inner.store.snapshot().enabled {
            return Ok(guard);
        }
        let Some(path) = self.inner.sidecar.clone() else {
            let mut guard = guard;
            guard.dirty = false;
            guard.persisted_version = None;
            return Ok(guard);
        };
        let runtime = self.clone();
        match tokio::spawn(async move { runtime.write_snapshot_owned(guard, path).await }).await {
            Ok(result) => result,
            Err(_) => {
                let mut state = self.inner.operation.lock().await;
                let version = self.inner.store.snapshot().version;
                report_failure(
                    &self.inner,
                    &mut state,
                    FailureOperation::Persist,
                    version,
                    Some("task_failed"),
                );
                Err(AllocationRuntimeError::TaskFailed)
            }
        }
    }

    async fn write_snapshot_owned(
        &self,
        mut guard: OwnedMutexGuard<RuntimeState>,
        path: PathBuf,
    ) -> Result<OwnedMutexGuard<RuntimeState>, AllocationRuntimeError> {
        let snapshot = self.inner.store.snapshot();
        let bytes = match serde_json::to_vec(&snapshot.document) {
            Ok(bytes) => bytes,
            Err(_) => {
                report_failure(
                    &self.inner,
                    &mut guard,
                    FailureOperation::Persist,
                    snapshot.version,
                    Some("serialize_failed"),
                );
                return Err(AllocationRuntimeError::StorageWrite);
            }
        };
        #[cfg(test)]
        self.pause_before_write().await;
        if mw_core::sensitive_file::write_sensitive_file_async(&path, &bytes)
            .await
            .is_err()
        {
            report_failure(
                &self.inner,
                &mut guard,
                FailureOperation::Persist,
                snapshot.version,
                Some("storage_write"),
            );
            return Err(AllocationRuntimeError::StorageWrite);
        }
        guard.persisted_version = Some(snapshot.version);
        guard.dirty = false;
        guard.reported_failure = None;
        Ok(guard)
    }

    #[cfg(test)]
    async fn pause_before_write(&self) {
        let pause = self
            .inner
            .write_pause
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if let Some((entered, release)) = pause {
            entered.notify_one();
            release.notified().await;
        }
    }
}

async fn persistence_loop(weak: Weak<Inner>, stop: Arc<Notify>) {
    let Some(initial) = weak.upgrade() else {
        return;
    };
    if initial.stopped.load(Ordering::Acquire) {
        return;
    }
    drop(initial);
    let start = tokio::time::Instant::now() + PERSISTENCE_INTERVAL;
    let mut interval = tokio::time::interval_at(start, PERSISTENCE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = stop.notified() => break,
            _ = interval.tick() => {
                let Some(inner) = weak.upgrade() else { break; };
                if inner.stopped.load(Ordering::Acquire) { break; }
                let runtime = AllocationsRuntime { inner };
                let _ = runtime.maintain_and_flush(Utc::now()).await;
            }
        }
    }
}

/// Read a store for a non-serving CLI query. This never writes, starts a task,
/// or mutates the process-global store.
pub async fn load_read_only(
    config_path: &Path,
    config: &AllocationsConfig,
    now: DateTime<Utc>,
) -> Result<AllocationStore, AllocationRuntimeError> {
    if !config.enabled {
        return AllocationStore::new(config.clone()).map_err(Into::into);
    }
    let store = AllocationStore::default();
    let path = sidecar_path(config_path);
    let loaded = match mw_core::sensitive_file::read_sensitive_file_async(
        &path,
        MAX_ALLOCATION_DOCUMENT_BYTES,
    )
    .await
    {
        Ok(bytes) => LoadedBytes::Sensitive(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => LoadedBytes::Empty(
            serde_json::to_vec(&AllocationDocument::default())
                .map_err(|_| AllocationRuntimeError::TaskFailed)?,
        ),
        Err(_) => return Err(AllocationRuntimeError::StorageRead),
    };
    let prepared = store.prepare_configuration(0, config.clone(), Some(loaded.as_slice()), now)?;
    store.commit_configuration(prepared)?;
    Ok(store)
}

/// `<config>.allocations.json`, retaining the original config extension.
pub fn sidecar_path(config_path: &Path) -> PathBuf {
    let mut path = config_path.as_os_str().to_os_string();
    path.push(SIDECAR_SUFFIX);
    PathBuf::from(path)
}

fn allocation_error_reason(error: AllocationError) -> &'static str {
    match error {
        AllocationError::Disabled => "Disabled",
        AllocationError::Conflict { .. } => "Conflict",
        AllocationError::NotFound => "NotFound",
        AllocationError::BoundExceeded => "BoundExceeded",
        AllocationError::InvalidEntry => "InvalidEntry",
        AllocationError::InvalidPattern => "InvalidPattern",
        AllocationError::InvalidTemplate => "InvalidTemplate",
        AllocationError::NonParameterizableEngine => "NonParameterizableEngine",
        AllocationError::HardSafetyFloor => "HardSafetyFloor",
        AllocationError::ScopeChange => "ScopeChange",
        AllocationError::Capacity => "Capacity",
        AllocationError::UnsupportedSchema => "UnsupportedSchema",
        AllocationError::InvalidDocument => "InvalidDocument",
        AllocationError::VersionExhausted => "VersionExhausted",
        AllocationError::CounterExhausted => "CounterExhausted",
    }
}

fn report_failure(
    inner: &Inner,
    state: &mut RuntimeState,
    operation: FailureOperation,
    version: u64,
    reason: Option<&'static str>,
) {
    if state.reported_failure == Some((operation, version)) {
        return;
    }
    state.reported_failure = Some((operation, version));
    let (category, message, fingerprint, operation_name) = match operation {
        FailureOperation::Load => (
            ErrorCategory::ConfigError,
            "Allocation storage could not be loaded; the existing file was preserved.",
            "allocations.load_failed",
            "load",
        ),
        FailureOperation::Commit => (
            ErrorCategory::InternalError,
            "Allocation configuration could not be activated; the previous runtime state was retained.",
            "allocations.commit_failed",
            "commit",
        ),
        FailureOperation::Persist => (
            ErrorCategory::InternalError,
            "Allocation changes could not be persisted; the active in-memory state was retained.",
            "allocations.persist_failed",
            "persist",
        ),
        FailureOperation::Observe => (
            ErrorCategory::InternalError,
            "Allocation usage could not be recorded; the existing entry was retained.",
            "allocations.observe_failed",
            "observe",
        ),
        FailureOperation::Expire => (
            ErrorCategory::InternalError,
            "Expired allocation learning streaks could not be cleared; the existing state was retained.",
            "allocations.expire_failed",
            "expire",
        ),
        FailureOperation::Learn => (
            ErrorCategory::InternalError,
            "The judge result could not update allocation learning; the existing state was retained.",
            "allocations.learn_failed",
            "learn",
        ),
        FailureOperation::LearnCapacity => (
            ErrorCategory::ConfigError,
            "Allocation learning has reached its configured capacity; existing entries were preserved.",
            "allocations.learn_capacity",
            "learn",
        ),
    };
    let mut metadata = serde_json::json!({
        "component": "allocations",
        "operation": operation_name,
        "terminal": !matches!(operation, FailureOperation::Learn | FailureOperation::LearnCapacity),
    });
    if let (Some(reason), Some(object)) = (reason, metadata.as_object_mut()) {
        object.insert("reason".into(), serde_json::Value::String(reason.into()));
    }
    inner
        .error_store
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(
            ErrorReport::new(
                category,
                if operation == FailureOperation::LearnCapacity {
                    ErrorSeverity::Warning
                } else {
                    ErrorSeverity::Error
                },
                message.into(),
                String::new(),
            )
            .with_fingerprint(fingerprint)
            .with_metadata(metadata),
        );
}

#[cfg(test)]
#[path = "allocations_runtime/tests.rs"]
mod tests;
