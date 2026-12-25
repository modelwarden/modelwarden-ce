//! Out-of-process server-side extension runner (Community Edition).
//!
//! Coordinates the four Community Edition extension hook points
//! (`pre_tool_evaluate`, `post_tool_result`, `stop_evaluate`, `audit_sink`) with strict process
//! isolation, unconditional pre-IPC redaction, fail-closed JSON-RPC parsing,
//! monotonic verdict tightening, core hard self-protection immunity,
//! hot-reloadable configuration, isolated per-hook async delivery queues,
//! bounded persistent stdio worker pools, and turn deduplication.
//!
//! Out-of-band remote approval bridges (`approval_notifier` + signed remote
//! callbacks) are Pro/Enterprise-only and stripped by `free_config::effective_config`.

pub mod context;
pub mod policy;
pub mod post_tool;
pub mod redact;
pub mod transport;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use mw_core::approvals::{ApprovalLifecycleEvent, DecisionRegistry};
use mw_core::config::{ExtensionHookConfig, ExtensionPoint, ExtensionsConfig, ModelWardenConfig};
use mw_core::dlp::DlpEngine;
use mw_core::observability::error_monitoring::{
    ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore,
};
use mw_core::types::{AuditEvent, ExtensionAnnotation, ToolCall};
use serde_json::{Value, json};
use tokio::sync::{Notify, mpsc};

use crate::dlp_runtime::DlpRuntime;

use self::context::{SessionHealthEvent, SessionHealthKind};
use self::policy::{
    CoreVerdict, LatticeVerdict, PostToolAction, ResolvedPreToolDecision, combine_post_tool_action,
    resolve_pre_tool_decision_structured,
};
use self::post_tool::PostToolResultOutcome;
use self::redact::{
    PreToolPayloadMeta, build_audit_sink_payload, build_post_tool_result_payload,
    build_pre_tool_evaluate_payload, build_session_health_payload, build_stop_evaluate_payload,
    redact_ipc_text,
};
use self::transport::{ExtensionTransportRuntime, HookRuntimeMetricsSnapshot, TransportError};

/// Bounded queue depth for off-critical-path `audit_sink` ingress fan-out.
pub const AUDIT_SINK_CHANNEL_CAPACITY: usize = 1024;
/// Bounded per-hook queue depth for isolated `audit_sink` delivery.
pub const AUDIT_SINK_HOOK_CHANNEL_CAPACITY: usize = 512;
/// Maximum byte length of extension-supplied reason/notice/block_reason text.
pub const MAX_EXTENSION_TEXT_BYTES: usize = 512;
/// Maximum byte length of extension error details written to `ErrorStore`.
const MAX_ERROR_STORE_TEXT_BYTES: usize = 1024;
/// Maximum entries kept in the `post_tool_result` turn-deduplication cache.
const MAX_POST_TOOL_DEDUPE_ENTRIES: usize = 4096;
/// Maximum total approximate bytes kept in the `post_tool_result` turn-deduplication cache (16 MiB).
const MAX_POST_TOOL_DEDUPE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone)]
struct RunnerSnapshot {
    extensions: ExtensionsConfig,
    redact_keys: Vec<String>,
    dlp_config: mw_core::config::DlpConfig,
}

enum AuditSinkJob {
    AuditEvent {
        event: Box<AuditEvent>,
        accessed_paths: Vec<String>,
        redact_keys: Vec<String>,
        enqueued_gen: u64,
    },
    SessionHealth {
        event: Box<SessionHealthEvent>,
        enqueued_gen: u64,
    },
}

struct PerHookAuditItem {
    payload: Arc<Value>,
    generation: u64,
}

/// Cached `post_tool_result` decision for historical turn deduplication.
#[derive(Debug, Clone)]
pub(crate) enum CachedPostToolEntry {
    Allow,
    Warn { notice: Option<String> },
    Redact { redacted_content: String },
}

type PostToolDedupeKey = (String, String, [u8; 32], u64);

#[derive(Default)]
struct PostToolDedupeInner {
    entries: HashMap<PostToolDedupeKey, (CachedPostToolEntry, usize)>,
    order: VecDeque<PostToolDedupeKey>,
    total_bytes: usize,
}

#[derive(Default)]
pub(crate) struct PostToolDedupeCache {
    inner: Mutex<PostToolDedupeInner>,
}

fn post_tool_entry_bytes(key: &PostToolDedupeKey, value: &CachedPostToolEntry) -> usize {
    let val_bytes = match value {
        CachedPostToolEntry::Allow => 0,
        CachedPostToolEntry::Warn { notice } => notice.as_deref().map_or(0, str::len),
        CachedPostToolEntry::Redact { redacted_content } => redacted_content.len(),
    };
    key.0
        .len()
        .saturating_add(key.1.len())
        .saturating_add(40)
        .saturating_add(val_bytes)
}

impl PostToolDedupeCache {
    pub(crate) fn get(&self, key: &PostToolDedupeKey) -> Option<CachedPostToolEntry> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .get(key)
            .map(|(entry, _)| entry.clone())
    }

    pub(crate) fn insert(&self, key: PostToolDedupeKey, value: CachedPostToolEntry) {
        let new_bytes = post_tool_entry_bytes(&key, &value);
        if new_bytes > MAX_POST_TOOL_DEDUPE_BYTES {
            // Never cache a single entry larger than the total cache byte cap.
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, old_bytes)) = inner.entries.remove(&key) {
            inner.total_bytes = inner.total_bytes.saturating_sub(old_bytes);
            inner.order.retain(|existing| existing != &key);
        }
        while inner.entries.len() >= MAX_POST_TOOL_DEDUPE_ENTRIES
            || inner.total_bytes.saturating_add(new_bytes) > MAX_POST_TOOL_DEDUPE_BYTES
        {
            if let Some(old_key) = inner.order.pop_front() {
                if let Some((_, old_bytes)) = inner.entries.remove(&old_key) {
                    inner.total_bytes = inner.total_bytes.saturating_sub(old_bytes);
                }
            } else {
                inner.entries.clear();
                inner.total_bytes = 0;
                break;
            }
        }
        inner.entries.insert(key.clone(), (value, new_bytes));
        inner.order.push_back(key);
        inner.total_bytes = inner.total_bytes.saturating_add(new_bytes);
    }

    pub(crate) fn clear(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.entries.clear();
        inner.order.clear();
        inner.total_bytes = 0;
    }

    #[cfg(test)]
    pub(crate) fn total_bytes(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_bytes
    }
}

/// Result of running all matching `pre_tool_evaluate` hooks for one tool call.
#[derive(Debug, Clone)]
pub struct PreToolRunOutcome {
    pub decision: ResolvedPreToolDecision,
    pub annotations: Vec<ExtensionAnnotation>,
    pub tightened_by: Option<String>,
}

/// Parsed fields returned by a `pre_tool_evaluate` extension hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPreToolResult {
    pub verdict: LatticeVerdict,
    pub reason: Option<String>,
    pub code: Option<String>,
    pub rule_id: Option<String>,
    pub tags: Vec<String>,
}

/// Parsed fields returned by a `post_tool_result` extension hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPostToolResult {
    pub action: PostToolAction,
    pub message: Option<String>,
    pub redacted_content: Option<String>,
    pub code: Option<String>,
    pub rule_id: Option<String>,
    pub tags: Vec<String>,
}

/// Parsed fields returned by a `stop_evaluate` extension hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStopEvaluateResult {
    pub action: mw_core::session_ledger::StopGuardAction,
    pub challenge: Option<String>,
    pub triggers: Vec<String>,
    pub code: Option<String>,
    pub rule_id: Option<String>,
    pub tags: Vec<String>,
}

/// Combined outcome of running all matching `stop_evaluate` extension hooks.
#[derive(Debug, Clone)]
pub struct StopEvaluateRunOutcome {
    pub action: mw_core::session_ledger::StopGuardAction,
    pub challenge: Option<String>,
    pub triggers: Vec<String>,
    pub annotations: Vec<ExtensionAnnotation>,
}

/// Shared, hot-reloadable runtime for all out-of-process server-side extensions.
pub struct ExtensionRunner {
    snapshot: RwLock<RunnerSnapshot>,
    hooks_generation: AtomicU64,
    dlp_runtime: Arc<DlpRuntime>,
    error_store: RwLock<Option<Arc<Mutex<ErrorStore>>>>,
    transport_runtime: Arc<ExtensionTransportRuntime>,
    has_audit_sinks: AtomicBool,
    audit_tx: mpsc::Sender<AuditSinkJob>,
    pending_audit_rx: Mutex<Option<mpsc::Receiver<AuditSinkJob>>>,
    dropped_audit_events: Arc<AtomicU64>,
    in_flight_audit_jobs: Arc<AtomicU64>,
    audit_idle_notify: Arc<Notify>,
    post_tool_dedupe: PostToolDedupeCache,
}

fn ce_sanitized_extensions(src: &ExtensionsConfig) -> ExtensionsConfig {
    let mut cfg = src.clone();
    cfg.hooks
        .retain(|h| h.point != ExtensionPoint::ApprovalNotifier);
    for hook in &mut cfg.hooks {
        hook.callback_secret_ref = None;
    }
    cfg
}

impl ExtensionRunner {
    /// Construct a new shared `ExtensionRunner` and spawn its off-critical-path
    /// `audit_sink` fan-out dispatcher when a Tokio runtime is active.
    pub fn new(
        config: &ModelWardenConfig,
        dlp_runtime: Arc<DlpRuntime>,
        error_store: Option<Arc<Mutex<ErrorStore>>>,
    ) -> Arc<Self> {
        let extensions = ce_sanitized_extensions(&config.extensions);
        let (audit_tx, audit_rx) = mpsc::channel(AUDIT_SINK_CHANNEL_CAPACITY);
        let has_audit_sinks = Self::has_active_hooks(&extensions, ExtensionPoint::AuditSink);
        let runner = Arc::new(Self {
            snapshot: RwLock::new(RunnerSnapshot {
                extensions: extensions.clone(),
                redact_keys: config.redact_keys.clone(),
                dlp_config: config.dlp.clone(),
            }),
            hooks_generation: AtomicU64::new(1),
            dlp_runtime,
            error_store: RwLock::new(error_store),
            transport_runtime: {
                let rt = Arc::new(ExtensionTransportRuntime::new());
                rt.reconcile_config(&extensions);
                rt
            },
            has_audit_sinks: AtomicBool::new(has_audit_sinks),
            audit_tx,
            pending_audit_rx: Mutex::new(Some(audit_rx)),
            dropped_audit_events: Arc::new(AtomicU64::new(0)),
            in_flight_audit_jobs: Arc::new(AtomicU64::new(0)),
            audit_idle_notify: Arc::new(Notify::new()),
            post_tool_dedupe: PostToolDedupeCache::default(),
        });
        runner.ensure_audit_worker_started();
        runner
    }

    /// Ensure the off-critical-path `audit_sink` fan-out dispatcher is running
    /// once a Tokio runtime is available (handles callers that construct the
    /// runner before entering an async runtime, such as standalone CLI MCP sessions).
    pub fn ensure_audit_worker_started(self: &Arc<Self>) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let rx = self
            .pending_audit_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(rx) = rx {
            Self::spawn_audit_dispatcher_on(Arc::clone(self), rx, &handle);
        }
    }

    /// Lightweight standalone runner (for direct unit tests without a full
    /// daemon `AppState`).
    pub fn ephemeral(config: &ModelWardenConfig) -> Self {
        Self::ephemeral_with_error_store(config, None)
    }

    /// Standalone fallback runner that preserves `ErrorStore` diagnostics so
    /// extension errors in ephemeral paths are never silently dropped.
    pub fn ephemeral_with_error_store(
        config: &ModelWardenConfig,
        error_store: Option<Arc<Mutex<ErrorStore>>>,
    ) -> Self {
        let extensions = ce_sanitized_extensions(&config.extensions);
        let (audit_tx, _rx) = mpsc::channel(16);
        let has_audit_sinks = Self::has_active_hooks(&extensions, ExtensionPoint::AuditSink);
        Self {
            snapshot: RwLock::new(RunnerSnapshot {
                extensions: extensions.clone(),
                redact_keys: config.redact_keys.clone(),
                dlp_config: config.dlp.clone(),
            }),
            hooks_generation: AtomicU64::new(1),
            dlp_runtime: Arc::new(DlpRuntime::new(&config.dlp)),
            error_store: RwLock::new(error_store),
            transport_runtime: {
                let rt = Arc::new(ExtensionTransportRuntime::new());
                rt.reconcile_config(&extensions);
                rt
            },
            has_audit_sinks: AtomicBool::new(has_audit_sinks),
            audit_tx,
            pending_audit_rx: Mutex::new(None),
            dropped_audit_events: Arc::new(AtomicU64::new(0)),
            in_flight_audit_jobs: Arc::new(AtomicU64::new(0)),
            audit_idle_notify: Arc::new(Notify::new()),
            post_tool_dedupe: PostToolDedupeCache::default(),
        }
    }

    /// Replace the error sink used for extension failures (keeps shared
    /// `Arc<ExtensionRunner>` instances synchronized when diagnostics attach).
    pub fn set_error_store(&self, error_store: Option<Arc<Mutex<ErrorStore>>>) {
        *self.error_store.write().unwrap_or_else(|e| e.into_inner()) = error_store;
    }

    /// Current config generation (bumped on every `apply_config` hot reload).
    pub(crate) fn hooks_generation(&self) -> u64 {
        self.hooks_generation.load(Ordering::Acquire)
    }

    pub(crate) fn post_tool_dedupe(&self) -> &PostToolDedupeCache {
        &self.post_tool_dedupe
    }

    fn has_active_hooks(cfg: &ExtensionsConfig, point: ExtensionPoint) -> bool {
        if point == ExtensionPoint::ApprovalNotifier {
            return false;
        }
        cfg.enabled && cfg.hooks.iter().any(|h| h.enabled && h.point == point)
    }

    /// Whether at least one enabled hook is currently active for `point`.
    pub fn has_enabled_hooks(&self, point: ExtensionPoint) -> bool {
        let guard = self.snapshot.read().unwrap_or_else(|e| e.into_inner());
        Self::has_active_hooks(&guard.extensions, point)
    }

    /// Look up an active enabled hook by `(point, normalized_name)` at delivery time.
    fn active_hook(
        &self,
        point: ExtensionPoint,
        hook_key: &str,
    ) -> Option<(ExtensionHookConfig, usize, u64)> {
        if point == ExtensionPoint::ApprovalNotifier {
            return None;
        }
        let guard = self.snapshot.read().unwrap_or_else(|e| e.into_inner());
        if !guard.extensions.enabled {
            return None;
        }
        let max_payload_bytes = guard.extensions.effective_max_payload_bytes();
        let default_timeout_ms = guard.extensions.effective_default_timeout_ms();
        guard
            .extensions
            .hooks
            .iter()
            .find(|h| h.enabled && h.point == point && h.normalized_name() == hook_key)
            .cloned()
            .map(|h| (h, max_payload_bytes, default_timeout_ms))
    }

    /// Hot-reload `extensions`, `redact_keys`, and DLP config atomically.
    ///
    /// Evicts stale pooled stdio workers and invalidates post-tool dedupe entries.
    pub fn apply_config(self: &Arc<Self>, config: &ModelWardenConfig) {
        let extensions = ce_sanitized_extensions(&config.extensions);
        {
            let mut guard = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
            guard.extensions = extensions.clone();
            guard.redact_keys = config.redact_keys.clone();
            guard.dlp_config = config.dlp.clone();
        }
        self.hooks_generation.fetch_add(1, Ordering::AcqRel);
        self.post_tool_dedupe.clear();
        self.transport_runtime.reconcile_config(&extensions);

        let has_sinks = Self::has_active_hooks(&extensions, ExtensionPoint::AuditSink);
        self.has_audit_sinks.store(has_sinks, Ordering::Release);
    }

    /// Number of audit/session-health events dropped due to `audit_sink`
    /// channel backpressure (proxy traffic is never stalled).
    pub fn dropped_audit_events(&self) -> u64 {
        self.dropped_audit_events.load(Ordering::Relaxed)
    }

    /// Wait up to `timeout` for in-flight / queued `audit_sink` events to drain
    /// (used for clean shutdown of standalone CLI MCP sessions).
    pub async fn flush_audit_sinks(&self, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.in_flight_audit_jobs.load(Ordering::Acquire) == 0 {
                return;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return;
            }
            let _ = tokio::time::timeout(remaining, self.audit_idle_notify.notified()).await;
        }
    }

    /// Observe resolved local approvals on [`DecisionRegistry`] so `audit_sink`
    /// hooks receive redacted `approval_wait` [`SessionHealthEvent`] telemetry.
    /// Never dispatches `approval_notifier` hooks (Pro/Enterprise-only).
    pub fn attach_approval_health_observer(self: &Arc<Self>, registry: Arc<DecisionRegistry>) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut rx = registry.subscribe_lifecycle();
        let runner = Arc::clone(self);
        handle.spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ApprovalLifecycleEvent::Pending(_)) => {}
                    Ok(ApprovalLifecycleEvent::Resolved {
                        view,
                        status,
                        decision_source: _,
                        attribution: _,
                    }) => {
                        let now_secs = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(view.created_at);
                        let wait_ms = (now_secs.saturating_sub(view.created_at).max(0) as u64)
                            .saturating_mul(1000);
                        runner.try_enqueue_session_health(SessionHealthEvent {
                            kind: SessionHealthKind::ApprovalWait,
                            session_id: view.session_id.clone(),
                            harness: view
                                .audit_context
                                .client_identity
                                .as_deref()
                                .map(|id| id.client.clone()),
                            client_context: view.audit_context.client_context.clone(),
                            provider: Some(view.audit_context.provider.clone()),
                            model: Some(view.audit_context.model.clone()),
                            detail: Some(format!("approval_{}", status.as_str())),
                            approval_wait_ms: Some(wait_ms),
                            timestamp: chrono::Utc::now().to_rfc3339(),
                        });
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    /// Enqueue an [`AuditEvent`] for asynchronous off-critical-path `audit_sink`
    /// delivery. Never blocks; counts dropped events on channel backpressure.
    pub fn try_enqueue_audit_event(&self, event: &AuditEvent, redact_keys: &[String]) {
        self.try_enqueue_audit_event_with_paths(event, Vec::new(), redact_keys);
    }

    /// Enqueue an [`AuditEvent`] along with untruncated canonical
    /// `accessed_paths` for off-critical-path `audit_sink` delivery.
    pub fn try_enqueue_audit_event_with_paths(
        &self,
        event: &AuditEvent,
        accessed_paths: Vec<String>,
        redact_keys: &[String],
    ) {
        if !self.has_audit_sinks.load(Ordering::Acquire) {
            return;
        }
        let job = AuditSinkJob::AuditEvent {
            event: Box::new(event.clone()),
            accessed_paths,
            redact_keys: redact_keys.to_vec(),
            enqueued_gen: self.hooks_generation(),
        };
        self.in_flight_audit_jobs.fetch_add(1, Ordering::AcqRel);
        if self.audit_tx.try_send(job).is_err() {
            self.finish_in_flight_audit_job();
            self.dropped_audit_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Enqueue a redacted [`SessionHealthEvent`] (`upstream_timeout`,
    /// `rate_limited`, `auth_expired`, `approval_wait`) for off-critical-path
    /// `audit_sink` delivery.
    pub fn try_enqueue_session_health(&self, event: SessionHealthEvent) {
        if !self.has_audit_sinks.load(Ordering::Acquire) {
            return;
        }
        self.in_flight_audit_jobs.fetch_add(1, Ordering::AcqRel);
        if self
            .audit_tx
            .try_send(AuditSinkJob::SessionHealth {
                event: Box::new(event),
                enqueued_gen: self.hooks_generation(),
            })
            .is_err()
        {
            self.finish_in_flight_audit_job();
            self.dropped_audit_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn finish_in_flight_audit_job(&self) {
        if self.in_flight_audit_jobs.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.audit_idle_notify.notify_waiters();
        }
    }

    /// Fast fan-out dispatcher that NEVER awaits slow hook I/O: each active
    /// `audit_sink` hook gets its own isolated bounded queue and worker task so
    /// one hung webhook can never head-of-line block sibling audit sinks!
    fn spawn_audit_dispatcher_on(
        runner: Arc<Self>,
        mut rx: mpsc::Receiver<AuditSinkJob>,
        handle: &tokio::runtime::Handle,
    ) {
        let rt_handle = handle.clone();
        handle.spawn(async move {
            let mut hook_queues: HashMap<String, mpsc::Sender<PerHookAuditItem>> = HashMap::new();
            while let Some(job) = rx.recv().await {
                let current_gen = runner.hooks_generation();
                let enqueued_gen = match &job {
                    AuditSinkJob::AuditEvent { enqueued_gen, .. }
                    | AuditSinkJob::SessionHealth { enqueued_gen, .. } => *enqueued_gen,
                };
                if enqueued_gen != current_gen {
                    // Drop payloads queued before a hot reload / transport replacement.
                    hook_queues.clear();
                    runner.finish_in_flight_audit_job();
                    runner.dropped_audit_events.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let snap = runner
                    .snapshot
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if !snap.extensions.enabled {
                    hook_queues.clear();
                    runner.finish_in_flight_audit_job();
                    continue;
                }
                let dlp = runner.dlp_runtime.for_config(&snap.dlp_config);

                let (tool_filter_subject, payload) = match job {
                    AuditSinkJob::AuditEvent {
                        event,
                        accessed_paths,
                        redact_keys,
                        ..
                    } => {
                        let effective_keys = if redact_keys.is_empty() {
                            &snap.redact_keys
                        } else {
                            &redact_keys
                        };
                        let payload =
                            build_audit_sink_payload(&event, &accessed_paths, effective_keys, &dlp);
                        (Some(event.tool_name), Arc::new(payload))
                    }
                    AuditSinkJob::SessionHealth { event: health, .. } => {
                        let payload =
                            build_session_health_payload(&health, &snap.redact_keys, &dlp);
                        (None, Arc::new(payload))
                    }
                };

                let active_sinks: Vec<&ExtensionHookConfig> = snap
                    .extensions
                    .hooks
                    .iter()
                    .filter(|h| h.enabled && h.point == ExtensionPoint::AuditSink)
                    .collect();
                let active_keys: HashSet<String> =
                    active_sinks.iter().map(|h| h.normalized_name()).collect();
                // Drop queues for removed/disabled hooks immediately.
                hook_queues.retain(|k, _| active_keys.contains(k));

                for hook in active_sinks {
                    if let Some(tool_name) = tool_filter_subject.as_deref()
                        && !hook.matches_tool(tool_name)
                    {
                        continue;
                    }
                    let key = hook.normalized_name();
                    let tx = hook_queues.entry(key.clone()).or_insert_with(|| {
                        let (htx, mut hrx) =
                            mpsc::channel::<PerHookAuditItem>(AUDIT_SINK_HOOK_CHANNEL_CAPACITY);
                        let worker_runner = Arc::clone(&runner);
                        let worker_key = key.clone();
                        rt_handle.spawn(async move {
                            while let Some(item) = hrx.recv().await {
                                // Drop stale payloads if config/transport reloaded after enqueue.
                                if item.generation != worker_runner.hooks_generation() {
                                    worker_runner
                                        .dropped_audit_events
                                        .fetch_add(1, Ordering::Relaxed);
                                    worker_runner.finish_in_flight_audit_job();
                                    continue;
                                }
                                // Resolve active hook config at send time (zero hot-reload leaks!).
                                if let Some((active, max_payload_bytes, default_timeout_ms)) =
                                    worker_runner
                                        .active_hook(ExtensionPoint::AuditSink, &worker_key)
                                {
                                    let timeout_ms =
                                        active.effective_timeout_ms(default_timeout_ms);
                                    if let Err(err) = worker_runner
                                        .transport_runtime
                                        .invoke_method(
                                            &active.name,
                                            &active.transport,
                                            ExtensionPoint::AuditSink.rpc_method(),
                                            (*item.payload).clone(),
                                            timeout_ms,
                                            max_payload_bytes,
                                        )
                                        .await
                                    {
                                        worker_runner.record_extension_error(
                                            &active.name,
                                            ExtensionPoint::AuditSink,
                                            &err,
                                        );
                                    }
                                }
                                worker_runner.finish_in_flight_audit_job();
                            }
                        });
                        htx
                    });
                    runner.in_flight_audit_jobs.fetch_add(1, Ordering::AcqRel);
                    if tx
                        .try_send(PerHookAuditItem {
                            payload: Arc::clone(&payload),
                            generation: current_gen,
                        })
                        .is_err()
                    {
                        runner.finish_in_flight_audit_job();
                        runner.dropped_audit_events.fetch_add(1, Ordering::Relaxed);
                    }
                }
                runner.finish_in_flight_audit_job();
            }
        });
    }

    /// Run all matching `pre_tool_evaluate` hooks monotonically against `core`.
    #[allow(clippy::too_many_arguments)]
    pub async fn evaluate_pre_tool(
        &self,
        trace_id: &str,
        session_id: &str,
        wire_format: &str,
        model: &str,
        tool_call: &ToolCall,
        core: &CoreVerdict,
        heuristic_result: &str,
        audit_only: bool,
        circuit_breaker_deny: bool,
        meta: &PreToolPayloadMeta<'_>,
    ) -> Option<PreToolRunOutcome> {
        let hooks = self.matching_hooks(ExtensionPoint::PreToolEvaluate, Some(&tool_call.name));
        if hooks.is_empty() {
            return None;
        }
        let snap = self
            .snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let dlp = self.dlp_runtime.for_config(&snap.dlp_config);
        let max_payload_bytes = snap.extensions.effective_max_payload_bytes();
        let default_timeout_ms = snap.extensions.effective_default_timeout_ms();

        let protected_lock = core.is_hard_self_protection();
        let mut current_core = core.clone();
        let mut final_decision = resolve_pre_tool_decision_structured(
            core,
            LatticeVerdict::Allow,
            None,
            None,
            None,
            "",
            audit_only,
            circuit_breaker_deny,
        );
        let mut annotations = Vec::new();
        let mut tightened_by: Option<String> = None;

        for hook in hooks {
            let payload = build_pre_tool_evaluate_payload(
                trace_id,
                session_id,
                wire_format,
                model,
                tool_call,
                current_core.lattice(),
                current_core.reason(),
                heuristic_result,
                protected_lock,
                audit_only,
                meta,
                &snap.redact_keys,
                &dlp,
            );
            let timeout_ms = hook.effective_timeout_ms(default_timeout_ms);
            let call_res = self
                .transport_runtime
                .invoke_method(
                    &hook.name,
                    &hook.transport,
                    ExtensionPoint::PreToolEvaluate.rpc_method(),
                    payload,
                    timeout_ms,
                    max_payload_bytes,
                )
                .await
                .and_then(|result| parse_pre_tool_result(&result));

            let ParsedPreToolResult {
                verdict: ext_verdict,
                reason: raw_reason,
                code: raw_code,
                rule_id: raw_rule_id,
                tags: raw_tags,
            } = match call_res {
                Ok(parsed) => parsed,
                Err(err) => {
                    self.record_extension_error(&hook.name, ExtensionPoint::PreToolEvaluate, &err);
                    let fallback = LatticeVerdict::from_on_error(hook.on_error);
                    // Safe public message — never leaks raw internal TransportError / URL / stderr!
                    let msg = format!(
                        "extension '{}' encountered a {} error; applied on_error={:?}",
                        hook.name,
                        err.safe_public_category(),
                        hook.on_error
                    );
                    ParsedPreToolResult {
                        verdict: fallback,
                        reason: Some(msg),
                        code: Some("extension_error".into()),
                        rule_id: None,
                        tags: vec!["extension_error".into()],
                    }
                }
            };

            let ext_reason = raw_reason
                .as_deref()
                .map(|s| sanitize_extension_return_text(s, &snap.redact_keys, &dlp))
                .filter(|s| !s.is_empty());
            let ext_code = raw_code
                .as_deref()
                .map(|s| sanitize_extension_return_text(s, &snap.redact_keys, &dlp))
                .filter(|s| !s.is_empty());
            let ext_rule_id = raw_rule_id
                .as_deref()
                .map(|s| sanitize_extension_return_text(s, &snap.redact_keys, &dlp))
                .filter(|s| !s.is_empty());
            let ext_tags: Vec<String> = raw_tags
                .iter()
                .map(|t| sanitize_extension_return_text(t, &snap.redact_keys, &dlp))
                .filter(|s| !s.is_empty())
                .collect();

            let step = resolve_pre_tool_decision_structured(
                &current_core,
                ext_verdict,
                ext_reason.as_deref(),
                ext_code.as_deref(),
                ext_rule_id.as_deref(),
                &hook.name,
                audit_only,
                circuit_breaker_deny,
            );

            if ext_verdict != LatticeVerdict::Allow
                || ext_reason.is_some()
                || ext_code.is_some()
                || ext_rule_id.is_some()
                || !ext_tags.is_empty()
            {
                annotations.push(ExtensionAnnotation {
                    extension: hook.name.clone(),
                    hook_point: ExtensionPoint::PreToolEvaluate.as_str().to_string(),
                    verdict: Some(ext_verdict.as_str().to_string()),
                    code: ext_code.clone(),
                    rule_id: ext_rule_id.clone(),
                    message: ext_reason.clone(),
                    tags: ext_tags,
                });
            }

            if step.tightened_by_extension && !protected_lock {
                tightened_by = Some(hook.name.clone());
                current_core = match step.policy_verdict {
                    LatticeVerdict::Allow => CoreVerdict::Allow,
                    LatticeVerdict::Flag => CoreVerdict::Flag(
                        ext_reason
                            .clone()
                            .unwrap_or_else(|| format!("flagged by extension '{}'", hook.name)),
                    ),
                    LatticeVerdict::Ask => CoreVerdict::Ask(
                        ext_reason
                            .clone()
                            .unwrap_or_else(|| format!("ask from extension '{}'", hook.name)),
                    ),
                    LatticeVerdict::Deny => {
                        let reason = match &step.enforced_action {
                            mw_core::types::FinalAction::Deny(r) => r.clone(),
                            _ => ext_reason
                                .clone()
                                .unwrap_or_else(|| format!("denied by extension '{}'", hook.name)),
                        };
                        CoreVerdict::Deny(reason)
                    }
                };
            }
            final_decision = step;
        }

        Some(PreToolRunOutcome {
            decision: final_decision,
            annotations,
            tightened_by,
        })
    }

    /// Run all matching `post_tool_result` hooks against tool result text.
    #[allow(clippy::too_many_arguments)]
    pub async fn evaluate_post_tool(
        &self,
        source: &str,
        session_id: &str,
        tool_name: &str,
        tool_call_id: Option<&str>,
        content: &str,
        is_error: bool,
    ) -> PostToolResultOutcome {
        let hooks = self.matching_hooks(ExtensionPoint::PostToolResult, Some(tool_name));
        if hooks.is_empty() {
            return PostToolResultOutcome::allow(content.to_string());
        }
        let snap = self
            .snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let dlp = self.dlp_runtime.for_config(&snap.dlp_config);
        let max_payload_bytes = snap.extensions.effective_max_payload_bytes();
        let default_timeout_ms = snap.extensions.effective_default_timeout_ms();

        let mut working_content = content.to_string();
        let mut combined_action = PostToolAction::Allow;
        let mut notices: Vec<String> = Vec::new();
        let mut block_reason: Option<String> = None;
        let mut decision_source: Option<String> = None;
        let mut annotations = Vec::new();

        for hook in hooks {
            let payload = build_post_tool_result_payload(
                source,
                session_id,
                tool_name,
                tool_call_id,
                &working_content,
                is_error,
                &snap.redact_keys,
                &dlp,
            );
            let timeout_ms = hook.effective_timeout_ms(default_timeout_ms);
            let call_res = self
                .transport_runtime
                .invoke_method(
                    &hook.name,
                    &hook.transport,
                    ExtensionPoint::PostToolResult.rpc_method(),
                    payload,
                    timeout_ms,
                    max_payload_bytes,
                )
                .await
                .and_then(|result| parse_post_tool_result(&result, max_payload_bytes));

            let ParsedPostToolResult {
                action,
                message: raw_message,
                redacted_content,
                code: raw_code,
                rule_id: raw_rule_id,
                tags: raw_tags,
            } = match call_res {
                Ok(parsed) => parsed,
                Err(err) => {
                    self.record_extension_error(&hook.name, ExtensionPoint::PostToolResult, &err);
                    let fallback = PostToolAction::from_on_error(hook.on_error);
                    // Safe model-visible message — never leaks raw TransportError / URL / stderr!
                    let msg = format!(
                        "extension '{}' encountered a {} error; applied on_error={:?}",
                        hook.name,
                        err.safe_public_category(),
                        hook.on_error
                    );
                    ParsedPostToolResult {
                        action: fallback,
                        message: Some(msg),
                        redacted_content: None,
                        code: Some("extension_error".into()),
                        rule_id: None,
                        tags: vec!["extension_error".into()],
                    }
                }
            };

            let message = raw_message
                .as_deref()
                .map(|s| sanitize_extension_return_text(s, &snap.redact_keys, &dlp))
                .filter(|s| !s.is_empty());
            let code = raw_code
                .as_deref()
                .map(|s| sanitize_extension_return_text(s, &snap.redact_keys, &dlp))
                .filter(|s| !s.is_empty());
            let rule_id = raw_rule_id
                .as_deref()
                .map(|s| sanitize_extension_return_text(s, &snap.redact_keys, &dlp))
                .filter(|s| !s.is_empty());
            let tags: Vec<String> = raw_tags
                .iter()
                .map(|t| sanitize_extension_return_text(t, &snap.redact_keys, &dlp))
                .filter(|s| !s.is_empty())
                .collect();

            if action != PostToolAction::Allow
                || message.is_some()
                || code.is_some()
                || rule_id.is_some()
                || !tags.is_empty()
            {
                annotations.push(ExtensionAnnotation {
                    extension: hook.name.clone(),
                    hook_point: ExtensionPoint::PostToolResult.as_str().to_string(),
                    verdict: Some(action.as_str().to_string()),
                    code,
                    rule_id,
                    message: message.clone(),
                    tags,
                });
            }

            if action == PostToolAction::Redact
                && let Some(new_text) = redacted_content
            {
                // Re-run DLP + configured redact_keys on extension-supplied
                // replacement content without collapsing formatting or
                // truncating valid multi-line tool output to 512 bytes (R14-A-1).
                working_content = redact_ipc_text(&new_text, &snap.redact_keys, &dlp);
            }
            if matches!(action, PostToolAction::Warn | PostToolAction::Redact) {
                let note = message
                    .as_deref()
                    .filter(|m| !m.trim().is_empty())
                    .unwrap_or("tool result flagged by extension");
                notices.push(format!("[ModelWarden Extension ({})] {note}", hook.name));
            }
            if action == PostToolAction::Block && block_reason.is_none() {
                block_reason = Some(
                    message
                        .clone()
                        .filter(|m| !m.trim().is_empty())
                        .unwrap_or_else(|| format!("blocked by extension '{}'", hook.name)),
                );
            }
            let next_action = combine_post_tool_action(combined_action, action);
            if next_action > combined_action {
                decision_source = Some(format!("extension:{}", hook.name));
            }
            combined_action = next_action;
        }

        PostToolResultOutcome {
            action: combined_action,
            content: working_content,
            notice: (!notices.is_empty()).then(|| notices.join("\n")),
            block_reason,
            decision_source,
            annotations,
        }
    }

    /// Return per-hook runtime metrics for `hook_name`.
    pub fn hook_metrics(&self, hook_name: &str) -> HookRuntimeMetricsSnapshot {
        self.transport_runtime.hook_metrics(hook_name)
    }

    /// Execute a synthetic dry-run test against one configured hook by name
    /// (backing `POST /admin/api/v1/extensions/{name}/test`).
    ///
    /// Never mutates `DecisionRegistry`, `AllocationStore`, or `AuditStore`.
    pub async fn test_hook(&self, hook_name: &str) -> Result<Value, &'static str> {
        let snap = self
            .snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(hook) = snap
            .extensions
            .hooks
            .iter()
            .find(|h| h.matches_name(hook_name))
            .cloned()
        else {
            return Err("extension_hook_not_found");
        };
        let dlp = self.dlp_runtime.for_config(&snap.dlp_config);
        let max_payload_bytes = snap.extensions.effective_max_payload_bytes();
        let default_timeout_ms = snap.extensions.effective_default_timeout_ms();
        let timeout_ms = hook.effective_timeout_ms(default_timeout_ms);

        let payload = match hook.point {
            ExtensionPoint::PreToolEvaluate => json!({
                "dry_run": true,
                "trace_id": "dry-run-trace",
                "session_id": "dry-run-session",
                "wire_format": "openai",
                "model": "dry-run",
                "harness": "dashboard_test",
                "action_kind": "other",
                "target_paths": [],
                "tool_call": {
                    "call_id": "dry-run-call",
                    "name": "echo",
                    "arguments": { "message": "modelwarden extension dry-run test" }
                },
                "core_verdict": "allow",
                "core_reason": null,
                "heuristic_result": "Allow",
                "protected_lock": false,
                "audit_only": false,
            }),
            ExtensionPoint::PostToolResult => json!({
                "dry_run": true,
                "source": "dry_run_test",
                "session_id": "dry-run-session",
                "tool_name": "echo",
                "tool_call_id": "dry-run-call",
                "content": "modelwarden extension dry-run tool result",
                "is_error": false,
            }),
            ExtensionPoint::StopEvaluate => json!({
                "dry_run": true,
                "client": "dashboard_test",
                "session_id": "dry-run-session",
                "user_prompt": "Dry-run completion check",
                "final_response": "All done.",
                "ledger": {
                    "client": "dashboard_test",
                    "session_id": "dry-run-session",
                    "task_epoch": 1,
                    "files_read": [],
                    "files_edited": [],
                    "tests_run": 0,
                    "tests_after_last_edit": 0,
                    "builds_after_last_edit": 0,
                    "failed_commands": 0,
                    "unresolved_failed_commands": 0,
                    "blocked_calls": 0,
                    "total_tool_calls": 0,
                    "bounces_used_in_task": 0,
                },
                "policy": {
                    "max_bounces": 1,
                    "require_verification_after_edits": true,
                    "flag_unresolved_failures": true,
                    "check_claim_contradictions": true,
                },
            }),
            ExtensionPoint::ApprovalNotifier => {
                return Err("extension_point_not_available_in_ce");
            }
            ExtensionPoint::AuditSink => json!({
                "dry_run": true,
                "event_type": "audit_event",
                "event": {
                    "session_id": "dry-run-session",
                    "tool_name": "echo",
                    "final_action": "Allow",
                    "risk_level": "low"
                },
                "accessed_paths": [],
                "decision": "allow",
                "rule_id": null,
                "duration_ms": 0,
                "harness": "dashboard_test",
                "session_id": "dry-run-session",
            }),
        };

        let started = Instant::now();
        let rpc_res = self
            .transport_runtime
            .invoke_method(
                &hook.name,
                &hook.transport,
                hook.point.rpc_method(),
                payload,
                timeout_ms,
                max_payload_bytes,
            )
            .await;
        let latency_ms = started.elapsed().as_millis() as u64;

        match rpc_res {
            Ok(result) => match hook.point {
                ExtensionPoint::PreToolEvaluate => match parse_pre_tool_result(&result) {
                    Ok(parsed) => Ok(json!({
                        "ok": true,
                        "hook": hook.name,
                        "point": hook.point.as_str(),
                        "latency_ms": latency_ms,
                        "parsed_verdict": parsed.verdict.as_str(),
                        "reason": parsed.reason.as_deref().map(|s| sanitize_extension_return_text(s, &snap.redact_keys, &dlp)),
                        "code": parsed.code.as_deref().map(|s| sanitize_extension_return_text(s, &snap.redact_keys, &dlp)),
                        "rule_id": parsed.rule_id.as_deref().map(|s| sanitize_extension_return_text(s, &snap.redact_keys, &dlp)),
                        "error": null,
                    })),
                    Err(err) => Ok(json!({
                        "ok": false,
                        "hook": hook.name,
                        "point": hook.point.as_str(),
                        "latency_ms": latency_ms,
                        "error": sanitize_error_for_store(&err.to_string(), &snap.redact_keys, &dlp),
                    })),
                },
                ExtensionPoint::PostToolResult => {
                    match parse_post_tool_result(&result, max_payload_bytes) {
                        Ok(parsed) => Ok(json!({
                            "ok": true,
                            "hook": hook.name,
                            "point": hook.point.as_str(),
                            "latency_ms": latency_ms,
                            "parsed_action": parsed.action.as_str(),
                            "message": parsed.message.as_deref().map(|s| sanitize_extension_return_text(s, &snap.redact_keys, &dlp)),
                            "error": null,
                        })),
                        Err(err) => Ok(json!({
                            "ok": false,
                            "hook": hook.name,
                            "point": hook.point.as_str(),
                            "latency_ms": latency_ms,
                            "error": sanitize_error_for_store(&err.to_string(), &snap.redact_keys, &dlp),
                        })),
                    }
                }
                ExtensionPoint::StopEvaluate => match parse_stop_evaluate_result(&result) {
                    Ok(parsed) => Ok(json!({
                        "ok": true,
                        "hook": hook.name,
                        "point": hook.point.as_str(),
                        "latency_ms": latency_ms,
                        "parsed_action": parsed.action.as_str(),
                        "challenge": parsed.challenge.as_deref().map(|s| sanitize_extension_return_text(s, &snap.redact_keys, &dlp)),
                        "triggers": parsed.triggers,
                        "error": null,
                    })),
                    Err(err) => Ok(json!({
                        "ok": false,
                        "hook": hook.name,
                        "point": hook.point.as_str(),
                        "latency_ms": latency_ms,
                        "error": sanitize_error_for_store(&err.to_string(), &snap.redact_keys, &dlp),
                    })),
                },
                ExtensionPoint::ApprovalNotifier | ExtensionPoint::AuditSink => Ok(json!({
                    "ok": true,
                    "hook": hook.name,
                    "point": hook.point.as_str(),
                    "latency_ms": latency_ms,
                    "error": null,
                })),
            },
            Err(err) => Ok(json!({
                "ok": false,
                "hook": hook.name,
                "point": hook.point.as_str(),
                "latency_ms": latency_ms,
                "error": sanitize_error_for_store(&err.to_string(), &snap.redact_keys, &dlp),
            })),
        }
    }

    fn matching_hooks(
        &self,
        point: ExtensionPoint,
        tool_name: Option<&str>,
    ) -> Vec<ExtensionHookConfig> {
        if point == ExtensionPoint::ApprovalNotifier {
            return Vec::new();
        }
        let guard = self.snapshot.read().unwrap_or_else(|e| e.into_inner());
        if !guard.extensions.enabled {
            return Vec::new();
        }
        guard
            .extensions
            .hooks
            .iter()
            .filter(|h| {
                h.enabled && h.point == point && tool_name.is_none_or(|name| h.matches_tool(name))
            })
            .cloned()
            .collect()
    }

    /// Record an extension failure or timeout in `ErrorStore` with canonical
    /// fingerprint `extension:<name>` and strictly redacted/length-capped text.
    pub fn record_extension_error(
        &self,
        hook_name: &str,
        point: ExtensionPoint,
        error: &TransportError,
    ) {
        let snap = self
            .snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let dlp = self.dlp_runtime.for_config(&snap.dlp_config);
        let safe_err = sanitize_error_for_store(&error.to_string(), &snap.redact_keys, &dlp);

        tracing::warn!(
            extension = hook_name,
            hook_point = point.as_str(),
            error = %safe_err,
            "server-side extension hook failed"
        );
        let es = self
            .error_store
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(es) = es else {
            return;
        };
        let severity = match error {
            TransportError::Timeout { .. } => ErrorSeverity::Warning,
            _ => ErrorSeverity::Error,
        };
        let mut store = es.lock().unwrap_or_else(|e| e.into_inner());
        crate::error_capture::push_with_request_stack(
            &mut store,
            ErrorReport::new(
                ErrorCategory::InternalError,
                severity,
                format!(
                    "Extension '{}' ({}) failed: {safe_err}",
                    hook_name,
                    point.as_str()
                ),
                String::new(),
            )
            .with_fingerprint(format!("extension:{hook_name}"))
            .with_metadata(json!({
                "extension": hook_name,
                "hook_point": point.as_str(),
                "error": safe_err,
                "category": error.safe_public_category(),
            })),
        );
    }

    /// Snapshot current `DlpEngine` for tests or direct redaction callers.
    pub fn dlp_engine(&self) -> Arc<DlpEngine> {
        let guard = self.snapshot.read().unwrap_or_else(|e| e.into_inner());
        self.dlp_runtime.for_config(&guard.dlp_config)
    }

    /// Run all enabled `stop_evaluate` extension hooks (`mw.extension.stop_evaluate.v1`)
    /// with unconditionally redacted prompt/response/ledger/edited-snippet payloads.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_stop_evaluate(
        &self,
        client: &str,
        session_id: &str,
        user_prompt: Option<&str>,
        final_response: &str,
        ledger: &mw_core::session_ledger::SessionLedgerSnapshot,
        policy: &mw_core::session_ledger::CompletionGatePolicy,
        sentinel_config: Option<&mw_core::session_ledger::SentinelAuditorConfig>,
        edited_snippets: &[String],
        client_context: Option<&mw_core::types::ClientContext>,
    ) -> StopEvaluateRunOutcome {
        use mw_core::session_ledger::StopGuardAction;

        let hooks = self.matching_hooks(ExtensionPoint::StopEvaluate, None);
        if hooks.is_empty() {
            return StopEvaluateRunOutcome {
                action: StopGuardAction::Allow,
                challenge: None,
                triggers: Vec::new(),
                annotations: Vec::new(),
            };
        }
        let snap = self
            .snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let dlp = self.dlp_runtime.for_config(&snap.dlp_config);
        let max_payload_bytes = snap.extensions.effective_max_payload_bytes();
        let default_timeout_ms = snap.extensions.effective_default_timeout_ms();
        let payload = build_stop_evaluate_payload(
            client,
            session_id,
            user_prompt,
            final_response,
            ledger,
            policy,
            sentinel_config,
            edited_snippets,
            client_context,
            &snap.redact_keys,
            &dlp,
        );

        let mut combined_action = StopGuardAction::Allow;
        let mut challenges: Vec<String> = Vec::new();
        let mut triggers: Vec<String> = Vec::new();
        let mut annotations: Vec<ExtensionAnnotation> = Vec::new();

        for hook in hooks {
            let timeout_ms = hook.effective_timeout_ms(default_timeout_ms);
            let rpc = self
                .transport_runtime
                .invoke_method(
                    &hook.name,
                    &hook.transport,
                    ExtensionPoint::StopEvaluate.rpc_method(),
                    payload.clone(),
                    timeout_ms,
                    max_payload_bytes,
                )
                .await;
            let parsed = match rpc {
                Ok(val) => parse_stop_evaluate_result(&val),
                Err(err) => Err(err),
            };
            match parsed {
                Ok(res) => {
                    let clean_challenge = res
                        .challenge
                        .as_deref()
                        .map(|s| sanitize_extension_return_text(s, &snap.redact_keys, &dlp))
                        .filter(|s| !s.is_empty());
                    if let Some(ref c) = clean_challenge {
                        challenges.push(c.clone());
                    }
                    for trig in res.triggers {
                        let clean = sanitize_extension_return_text(&trig, &snap.redact_keys, &dlp);
                        if !clean.is_empty() && !triggers.contains(&clean) {
                            triggers.push(clean);
                        }
                    }
                    let rank = |a: StopGuardAction| match a {
                        StopGuardAction::Allow => 0,
                        StopGuardAction::RecordReceipt => 1,
                        StopGuardAction::Bounce => 2,
                    };
                    if rank(res.action) > rank(combined_action) {
                        combined_action = res.action;
                    }
                    annotations.push(ExtensionAnnotation {
                        extension: hook.name.clone(),
                        hook_point: ExtensionPoint::StopEvaluate.as_str().to_string(),
                        verdict: Some(res.action.as_str().to_string()),
                        code: res
                            .code
                            .as_deref()
                            .map(|s| sanitize_extension_return_text(s, &snap.redact_keys, &dlp)),
                        rule_id: res
                            .rule_id
                            .as_deref()
                            .map(|s| sanitize_extension_return_text(s, &snap.redact_keys, &dlp)),
                        message: clean_challenge,
                        tags: res
                            .tags
                            .iter()
                            .map(|t| sanitize_extension_return_text(t, &snap.redact_keys, &dlp))
                            .collect(),
                    });
                }
                Err(err) => {
                    self.record_extension_error(&hook.name, ExtensionPoint::StopEvaluate, &err);
                    // Fail closed on `on_error: deny` so a broken stop guard cannot
                    // silently pass completion as a receipt.
                    let fallback = match hook.on_error {
                        mw_core::config::ExtensionOnError::Allow => StopGuardAction::Allow,
                        mw_core::config::ExtensionOnError::Flag => StopGuardAction::RecordReceipt,
                        mw_core::config::ExtensionOnError::Deny => StopGuardAction::Bounce,
                    };
                    if fallback == StopGuardAction::Bounce {
                        challenges.push(format!(
                            "stop_evaluate extension '{}' failed ({}); completion held fail-closed",
                            hook.name,
                            err.safe_public_category()
                        ));
                    }
                    let rank = |a: StopGuardAction| match a {
                        StopGuardAction::Allow => 0,
                        StopGuardAction::RecordReceipt => 1,
                        StopGuardAction::Bounce => 2,
                    };
                    if rank(fallback) > rank(combined_action) {
                        combined_action = fallback;
                    }
                    annotations.push(ExtensionAnnotation {
                        extension: hook.name.clone(),
                        hook_point: ExtensionPoint::StopEvaluate.as_str().to_string(),
                        verdict: Some(fallback.as_str().to_string()),
                        code: Some(err.safe_public_category().to_string()),
                        rule_id: None,
                        message: Some(format!(
                            "stop_evaluate extension error: {}",
                            err.safe_public_category()
                        )),
                        tags: vec!["extension_error".to_string()],
                    });
                }
            }
        }

        StopEvaluateRunOutcome {
            action: combined_action,
            challenge: (!challenges.is_empty()).then(|| challenges.join(" ")),
            triggers,
            annotations,
        }
    }
}

/// Redact, strip control chars, and length-cap extension-returned text
/// (`reason`, `notice`, `block_reason`, `code`, `rule_id`, `tags`).
pub fn sanitize_extension_return_text(
    raw: &str,
    redact_keys: &[String],
    dlp: &DlpEngine,
) -> String {
    let redacted = redact_ipc_text(raw, redact_keys, dlp);
    collapse_and_cap(&redacted, MAX_EXTENSION_TEXT_BYTES)
}

fn sanitize_error_for_store(raw: &str, redact_keys: &[String], dlp: &DlpEngine) -> String {
    let redacted = redact_ipc_text(raw, redact_keys, dlp);
    collapse_and_cap(&redacted, MAX_ERROR_STORE_TEXT_BYTES)
}

fn collapse_and_cap(input: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_bytes));
    let mut prev_space = false;
    let mut truncated = false;
    for ch in input.chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        if mapped == ' ' {
            if prev_space || out.is_empty() {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if out.len() + mapped.len_utf8() > max_bytes {
            truncated = true;
            break;
        }
        out.push(mapped);
    }
    let trimmed = out.trim_end();
    if truncated && max_bytes >= 3 {
        let limit = max_bytes - 3;
        let mut end = trimmed.len().min(limit);
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    } else {
        trimmed.to_string()
    }
}

/// Strictly parse a `pre_tool_evaluate` JSON-RPC `result` object.
///
/// Fails closed with `TransportError::InvalidResponse` whenever `result` is not
/// a JSON object or `"verdict"` (or `"action"`) is missing, non-string, or
/// unrecognized.
pub fn parse_pre_tool_result(result: &Value) -> Result<ParsedPreToolResult, TransportError> {
    let Some(obj) = result.as_object() else {
        return Err(TransportError::InvalidResponse(
            "pre_tool_evaluate result must be a JSON object".into(),
        ));
    };
    let raw_verdict = obj
        .get("verdict")
        .or_else(|| obj.get("action"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            TransportError::InvalidResponse(
                "pre_tool_evaluate result missing string 'verdict' field".into(),
            )
        })?;
    let verdict = LatticeVerdict::parse_str(raw_verdict).ok_or_else(|| {
        TransportError::InvalidResponse(format!(
            "unrecognized pre_tool_evaluate verdict '{}'",
            collapse_and_cap(raw_verdict, 64)
        ))
    })?;
    let reason = obj
        .get("reason")
        .or_else(|| obj.get("message"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let code = obj
        .get("code")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let rule_id = obj
        .get("rule_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let tags = obj
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .take(16)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Ok(ParsedPreToolResult {
        verdict,
        reason,
        code,
        rule_id,
        tags,
    })
}

/// Strictly parse a `post_tool_result` JSON-RPC `result` object.
///
/// Fails closed with `TransportError::InvalidResponse` whenever `result` is not
/// a JSON object, `"action"` (or `"verdict"`) is missing/non-string/unrecognized,
/// or `action == PostToolAction::Redact` lacks a string `"redacted_content"`.
pub fn parse_post_tool_result(
    result: &Value,
    max_payload_bytes: usize,
) -> Result<ParsedPostToolResult, TransportError> {
    let Some(obj) = result.as_object() else {
        return Err(TransportError::InvalidResponse(
            "post_tool_result result must be a JSON object".into(),
        ));
    };
    let raw_action = obj
        .get("action")
        .or_else(|| obj.get("verdict"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            TransportError::InvalidResponse(
                "post_tool_result result missing string 'action' field".into(),
            )
        })?;
    let action = PostToolAction::parse_str(raw_action).ok_or_else(|| {
        TransportError::InvalidResponse(format!(
            "unrecognized post_tool_result action '{}'",
            collapse_and_cap(raw_action, 64)
        ))
    })?;
    let message = obj
        .get("message")
        .or_else(|| obj.get("reason"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let redacted_content = obj
        .get("redacted_content")
        .and_then(Value::as_str)
        .map(|s| {
            if s.len() <= max_payload_bytes {
                s.to_string()
            } else {
                let mut end = max_payload_bytes;
                while end > 0 && !s.is_char_boundary(end) {
                    end -= 1;
                }
                s[..end].to_string()
            }
        });
    if action == PostToolAction::Redact && redacted_content.is_none() {
        return Err(TransportError::InvalidResponse(
            "post_tool_result action 'redact' requires a string 'redacted_content' field".into(),
        ));
    }
    let code = obj
        .get("code")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let rule_id = obj
        .get("rule_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let tags = obj
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .take(16)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Ok(ParsedPostToolResult {
        action,
        message,
        redacted_content,
        code,
        rule_id,
        tags,
    })
}

/// Strictly parse a `stop_evaluate` JSON-RPC `result` object.
pub fn parse_stop_evaluate_result(
    result: &Value,
) -> Result<ParsedStopEvaluateResult, TransportError> {
    let Some(obj) = result.as_object() else {
        return Err(TransportError::InvalidResponse(
            "stop_evaluate result must be a JSON object".into(),
        ));
    };
    let raw_action = obj
        .get("action")
        .or_else(|| obj.get("verdict"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            TransportError::InvalidResponse(
                "stop_evaluate result missing string 'action' field".into(),
            )
        })?;
    let action =
        mw_core::session_ledger::StopGuardAction::parse_str(raw_action).ok_or_else(|| {
            TransportError::InvalidResponse(format!(
                "unrecognized stop_evaluate action '{}'",
                collapse_and_cap(raw_action, 64)
            ))
        })?;
    let challenge = obj
        .get("challenge")
        .or_else(|| obj.get("message"))
        .or_else(|| obj.get("reason"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let triggers = obj
        .get("triggers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .take(16)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let code = obj
        .get("code")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let rule_id = obj
        .get("rule_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let tags = obj
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .take(16)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Ok(ParsedStopEvaluateResult {
        action,
        challenge,
        triggers,
        code,
        rule_id,
        tags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unknown_missing_and_non_string_extension_actions_fail_closed() {
        for bad in [
            json!({"verdict": "maybe_allow"}),
            json!({"action": "permit"}),
            json!({"verdict": 123}),
            json!({}),
        ] {
            assert!(
                matches!(
                    parse_pre_tool_result(&bad),
                    Err(TransportError::InvalidResponse(_))
                ),
                "pre_tool_evaluate must fail closed on {bad}"
            );
            assert!(
                matches!(
                    parse_post_tool_result(&bad, 4096),
                    Err(TransportError::InvalidResponse(_))
                ),
                "post_tool_result must fail closed on {bad}"
            );
        }

        // Known valid actions still parse as expected.
        assert_eq!(
            parse_pre_tool_result(&json!({"verdict": "allow"}))
                .expect("valid allow")
                .verdict,
            LatticeVerdict::Allow
        );
        assert_eq!(
            parse_post_tool_result(&json!({"action": "redact", "redacted_content": "x"}), 4096)
                .expect("valid redact")
                .action,
            PostToolAction::Redact
        );
    }

    #[test]
    fn post_tool_dedupe_cache_enforces_total_byte_cap() {
        let cache = PostToolDedupeCache::default();
        let chunk = "x".repeat(5 * 1024 * 1024);
        for idx in 0..4u8 {
            cache.insert(
                (format!("sess-{idx}"), "item".into(), [idx; 32], 1),
                CachedPostToolEntry::Redact {
                    redacted_content: chunk.clone(),
                },
            );
        }
        assert!(cache.total_bytes() <= MAX_POST_TOOL_DEDUPE_BYTES);
        assert!(
            cache
                .get(&("sess-0".into(), "item".into(), [0; 32], 1))
                .is_none(),
            "oldest large entry must be evicted under byte cap"
        );
        assert!(
            cache
                .get(&("sess-3".into(), "item".into(), [3; 32], 1))
                .is_some()
        );
        cache.insert(
            ("huge".into(), "item".into(), [9; 32], 1),
            CachedPostToolEntry::Redact {
                redacted_content: "y".repeat(MAX_POST_TOOL_DEDUPE_BYTES + 1),
            },
        );
        assert!(
            cache
                .get(&("huge".into(), "item".into(), [9; 32], 1))
                .is_none()
        );
        assert!(cache.total_bytes() <= MAX_POST_TOOL_DEDUPE_BYTES);
    }

    #[tokio::test]
    async fn stop_evaluate_on_error_deny_bounces_fail_closed() {
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.extensions.enabled = true;
        cfg.extensions.hooks.push(ExtensionHookConfig {
            name: "broken-stop".into(),
            enabled: true,
            point: ExtensionPoint::StopEvaluate,
            transport: mw_core::config::ExtensionTransport::Http {
                url: "http://public.example.test/stop".into(),
                headers_refs: std::collections::BTreeMap::new(),
            },
            timeout_ms: 500,
            on_error: mw_core::config::ExtensionOnError::Deny,
            tool_filter: vec![],
            callback_secret_ref: None,
            require_distinct_actor_session: false,
            expires_at: None,
            max_decisions_per_hour: None,
            deny_floored: None,
            allowed_workdirs: vec![],
            denied_paths: vec![],
            denied_target_sessions: vec![],
        });
        let runner = ExtensionRunner::ephemeral(&cfg);
        let ledger = mw_core::session_ledger::SessionLedgerSnapshot {
            client: "codex".into(),
            session_id: "sess-1".into(),
            task_epoch: 1,
            active_task_summary: None,
            files_read: vec![],
            files_edited: vec![],
            tests_run: 0,
            tests_after_last_edit: 0,
            builds_after_last_edit: 0,
            failed_commands: 0,
            unresolved_failed_commands: 0,
            blocked_calls: 0,
            total_tool_calls: 0,
            bounces_used_in_task: 0,
            recent_entries: vec![],
            completed_tasks: vec![],
            ongoing_owner_stops: vec![],
            context_telemetry: None,
            recent_edited_snippets: vec![],
        };
        let policy = mw_core::session_ledger::CompletionGatePolicy::default();
        let outcome = runner
            .run_stop_evaluate(
                "codex",
                "sess-1",
                Some("hi"),
                "done",
                &ledger,
                &policy,
                None,
                &[],
                None,
            )
            .await;
        assert_eq!(
            outcome.action,
            mw_core::session_ledger::StopGuardAction::Bounce
        );
        assert!(outcome.challenge.is_some());
    }

    #[tokio::test]
    async fn audit_dispatcher_drops_stale_generation_jobs() {
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.extensions.enabled = true;
        cfg.extensions.hooks.push(ExtensionHookConfig {
            name: "sink-a".into(),
            enabled: true,
            point: ExtensionPoint::AuditSink,
            transport: mw_core::config::ExtensionTransport::Http {
                url: "http://127.0.0.1:1/audit".into(),
                headers_refs: std::collections::BTreeMap::new(),
            },
            timeout_ms: 500,
            on_error: mw_core::config::ExtensionOnError::Flag,
            tool_filter: vec![],
            callback_secret_ref: None,
            require_distinct_actor_session: false,
            expires_at: None,
            max_decisions_per_hour: None,
            deny_floored: None,
            allowed_workdirs: vec![],
            denied_paths: vec![],
            denied_target_sessions: vec![],
        });
        let (tx, rx) = mpsc::channel(4);
        let mut runner_val = ExtensionRunner::ephemeral(&cfg);
        runner_val.audit_tx = tx;
        let runner = Arc::new(runner_val);
        // Enqueue at generation 1, then reload to generation 2 before starting dispatcher.
        runner.try_enqueue_audit_event(&AuditEvent::default(), &[]);
        runner.apply_config(&cfg);
        ExtensionRunner::spawn_audit_dispatcher_on(
            Arc::clone(&runner),
            rx,
            &tokio::runtime::Handle::current(),
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(runner.dropped_audit_events.load(Ordering::Relaxed) >= 1);
        assert_eq!(runner.in_flight_audit_jobs.load(Ordering::Acquire), 0);
    }
}
