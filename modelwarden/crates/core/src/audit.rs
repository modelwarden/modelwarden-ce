//! Free audit: live redacted events plus bounded signed evidence digests.
//! Full-event history, retained event readers, indexes and outbound drains are absent.
use crate::audit_chain::{
    AuditChainName, AuditChainRecordMode, AuditChainWriter, ChainKeyConflict,
};
use crate::config::{AuditChainConfig, AuditConfig, ModelWardenConfig};
use crate::types::AuditEvent;
use chrono::{Local, NaiveDate};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

pub struct AuditLogger {
    config: AuditConfig,
    redact_keys: Vec<String>,
    chain_writer: Option<Arc<AuditChainWriter>>,
    chain_init_error: Option<AuditError>,
}

impl AuditLogger {
    pub fn new(config: AuditConfig, redact_keys: Vec<String>) -> Self {
        Self::new_with_baseline_chain(config, AuditChainConfig::default(), redact_keys)
    }

    pub fn new_with_baseline_chain(
        config: AuditConfig,
        chain: AuditChainConfig,
        redact_keys: Vec<String>,
    ) -> Self {
        match Self::try_new_with_baseline_chain(config.clone(), chain, redact_keys.clone()) {
            Ok(logger) => logger,
            Err(error) => Self {
                config,
                redact_keys,
                chain_writer: None,
                chain_init_error: Some(error),
            },
        }
    }

    pub fn try_new_with_baseline_chain(
        config: AuditConfig,
        chain: AuditChainConfig,
        redact_keys: Vec<String>,
    ) -> Result<Self, AuditError> {
        let writer = Self::build_baseline_chain_writer(&config, &chain)?;
        Ok(Self {
            config,
            redact_keys,
            chain_writer: writer,
            chain_init_error: None,
        })
    }

    pub fn config(&self) -> &AuditConfig {
        &self.config
    }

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
        if let Some(error) = &self.chain_init_error {
            return Err(error.clone());
        }
        if !self.config.enabled || !self.should_log(event) {
            return Ok(());
        }
        let event = crate::redaction::redact_audit_event(event, &self.redact_keys);
        if let Some(writer) = &self.chain_writer {
            writer
                .append(&event)
                .map_err(|error| AuditError::ChainAppend(error.to_string()))?;
        }
        Ok(())
    }

    pub fn should_log(&self, event: &AuditEvent) -> bool {
        if !event.final_action.to_lowercase().starts_with("allow") || is_security_relevant(event) {
            self.config.log_denied
        } else {
            self.config.log_allowed
        }
    }

    pub fn redact_value(value: serde_json::Value, redact_keys: &[String]) -> serde_json::Value {
        crate::redaction::redact_json(&value, redact_keys)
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
        self.events
            .lock()
            .unwrap_or_else(|e| {
                tracing::warn!("audit store lock poisoned, recovering at event_ids");
                e.into_inner()
            })
            .iter()
            .map(|stored| stored.event.event_id.to_string())
            .collect()
    }

    /// `events()` without the events whose id is in `skip`; only the others are cloned and redacted.
    pub fn events_except(&self, skip: &std::collections::HashSet<String>) -> Vec<AuditEvent> {
        let (keys, epoch) = self.redaction_snapshot();
        let events: Vec<(AuditEvent, u64)> = self
            .events
            .lock()
            .unwrap_or_else(|e| {
                tracing::warn!("audit store lock poisoned, recovering at events_except");
                e.into_inner()
            })
            .iter()
            .filter(|stored| !skip.contains(&stored.event.event_id.to_string()))
            .map(|stored| (stored.event.clone(), stored.epoch))
            .collect();
        events
            .into_iter()
            .map(|(event, slot_epoch)| Self::project_stored(event, slot_epoch, &keys, epoch))
            .collect()
    }

    /// The `limit` newest events by `key`, returned oldest first (ascending
    /// key; equal keys keep their Vec order), redacted exactly as `events()`
    /// redacts them. Only the selected events are cloned and redacted, so this
    /// is the bounded alternative to sorting and slicing a cloned `events()`
    /// (Audit's live stream).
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

    /// The `limit` newest events by `key` that `keep` accepts, returned newest
    /// first (descending key; equal keys keep their later-Vec-position-first
    /// order, as `get_events` does), redacted as `events()` redacts them, plus
    /// every memory event id from the same lock hold. The lock covers one clone
    /// of every event (as `get_events`) and the id set; key computation, the
    /// key sort, redaction and filtering happen after it is released. Redaction
    /// and filtering stop at the `limit`th match, so unselected events are
    /// never projected (Audit's memory page).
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
}

pub fn is_security_relevant(event: &AuditEvent) -> bool {
    !event.heuristic_result.eq_ignore_ascii_case("allow")
        || event.judge_result.is_some()
        || event.chain_result.is_some()
        || event.enforced_outcome.is_some()
}

/// A lightweight, synchronous logger for system-level component events such as
/// startup, config reload, license heartbeat failures, and other non-audit
/// operational records.  Writes to `mw-YYYY-MM-DD.jsonl` in the given directory.
///
/// The component log is separate from the audit log because it records
/// infrastructure events rather than per-request tool-call evaluations.
pub struct ComponentLogger {
    logging: crate::logging_runtime::LoggingState,
    /// Change-gated emission state for [`ComponentLogger::log_event_on_change`].
    /// Plain `Mutex` suffices: the logger has no `Clone` derive, so every
    /// "clone" at the call sites is an `Arc<ComponentLogger>` and shares this
    /// map.
    state_gate: Mutex<HashMap<String, GateEntry>>,
    retired_judge_warnings: Arc<crate::config::retired_judge::RetiredJudgeWarningRegistry>,
    /// The day and retention of the last component-log prune: pruning runs at the first event of
    /// each day and again after `logging.retention_days` changes.
    pruned: Mutex<Option<(NaiveDate, u32)>>,
    heartbeat_ttl: Duration,
    error_store: Mutex<std::sync::Weak<Mutex<crate::observability::ErrorStore>>>,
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

/// Deletes component log day files older than `retention_days` before `today` (owner Reviewer/Settings-All
/// `logging.retention_days` must work); today's file always stays. As for audit
/// history, 0 keeps only today. Returns the removed file names and the first
/// error.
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
    fn prune_if_due(&self, dir: &Path, today: NaiveDate, retention_days: u32) {
        {
            let mut pruned = self
                .pruned
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if *pruned == Some((today, retention_days)) {
                return;
            }
            *pruned = Some((today, retention_days));
        }
        let (_removed, error) = prune_component_logs(dir, today, retention_days);
        if let Some(error) = error {
            self.record_internal_error(
                "component.retention.failed",
                &serde_json::json!({
                    "data": {"error": crate::redaction::redact_text(&error)}
                }),
            );
        }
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
    /// Create a logger for baseline local operational events.
    pub fn new(log_dir: PathBuf) -> Self {
        Self::with_local_settings(log_dir, Vec::new())
    }

    pub fn with_local_settings(log_dir: PathBuf, redact_keys: Vec<String>) -> Self {
        let prepared = crate::logging_runtime::PreparedLogging {
            log_dir: Some(log_dir),
            retention_days: None,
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
        Self::with_logging_state_and_warning_registry(logging, Arc::new(Default::default()))
    }

    pub fn with_logging_state_and_warning_registry(
        logging: crate::logging_runtime::LoggingState,
        registry: Arc<crate::config::retired_judge::RetiredJudgeWarningRegistry>,
    ) -> Self {
        if let Some(log_dir) = &logging.snapshot().log_dir {
            let _ = crate::sensitive_file::create_private_directory_tree(log_dir);
        }
        Self {
            logging,
            state_gate: Mutex::new(HashMap::new()),
            retired_judge_warnings: registry,
            pruned: Mutex::new(None),
            heartbeat_ttl: DEFAULT_STATE_HEARTBEAT,
            error_store: Mutex::new(std::sync::Weak::new()),
        }
    }

    pub fn retired_judge_warning_registry(
        &self,
    ) -> Arc<crate::config::retired_judge::RetiredJudgeWarningRegistry> {
        self.retired_judge_warnings.clone()
    }

    /// Reconcile only a successfully accepted raw-source document. No notifications.
    pub fn publish_retired_judge_warnings(
        &self,
        metadata: &crate::config::retired_judge::RetiredJudgeMetadata,
        alert_store: Option<&std::sync::RwLock<crate::observability::AlertStore>>,
    ) {
        let (active, cleared) = self.retired_judge_warnings.reconcile(metadata);
        // The tracker mutex is released before any store or logging operation.
        if let Some(store) = alert_store {
            let mut store = store.write().unwrap_or_else(|error| error.into_inner());
            let now = chrono::Utc::now().timestamp();
            for field in cleared {
                store.resolve_retired_judge_warning(field, now);
            }
            for field in &active {
                store.record_event(crate::observability::AlertEvent {
                    id: uuid::Uuid::new_v4().to_string(),
                    rule_id: field.warning_rule_id().into(),
                    rule_name: field.path().into(),
                    metric_type: crate::observability::AlertMetricType::ConfigChangeDetected,
                    metric_value: 0.0,
                    threshold: 0.0,
                    comparison: "Ignored".into(),
                    triggered_at: now,
                    resolved_at: None,
                    status: crate::observability::AlertStatus::Firing,
                    message: field.warning().into(),
                    subject: None,
                });
            }
        }
        for field in active {
            tracing::warn!("{}", field.warning());
            // An absent/disabled file logger remains absent; do not force it on.
            if self.logging.snapshot().log_dir.is_some() {
                self.log_event(
                    "config.judge.ignored_on_free",
                    &serde_json::json!({"message":field.warning(),"field":field.path()}),
                );
            }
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
        use crate::observability::{ErrorCategory, ErrorReport, ErrorSeverity};
        let store = self
            .error_store
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .upgrade();
        if let Some(store) = store {
            let detail = entry
                .get("data")
                .and_then(|data| data.get("error"))
                .and_then(serde_json::Value::as_str);
            let message = detail.map_or_else(
                || event_type.to_owned(),
                |detail| format!("{event_type}: {detail}"),
            );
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

    /// Record one redacted local operational event.
    pub fn log_event(&self, event_type: &str, data: &serde_json::Value) {
        self.persist_component_event(event_type, data);
    }

    pub async fn log_event_with_delivery(&self, event_type: &str, data: &serde_json::Value) {
        self.log_event(event_type, data);
    }

    fn persist_component_event(
        &self,
        event_type: &str,
        data: &serde_json::Value,
    ) -> Option<serde_json::Value> {
        use std::io::Write;

        let settings = self.logging.snapshot();
        let Some(log_dir) = &settings.log_dir else {
            self.record_internal_error(
                "component.configuration.unavailable",
                &serde_json::json!({"data":{"error":"Logging settings have not been admitted."}}),
            );
            return None;
        };
        let date = Local::now().date_naive();
        let path = log_dir.join(format!("mw-{date}.jsonl"));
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

        let written = crate::sensitive_file::create_private_directory_tree(log_dir)
            .and_then(|()| crate::sensitive_file::open_protected_file_for_append(&path))
            .and_then(|file| {
                let mut file = file.into_file();
                file.write_all(&line)?;
                file.flush()?;
                file.sync_data()
            });
        match written {
            Err(error) => self.record_internal_error(
                "component.persistence.failed",
                &serde_json::json!({
                    "data": {"error": crate::redaction::redact_text(&error.to_string())}
                }),
            ),
            Ok(()) => {
                if let Some(retention_days) = settings.retention_days {
                    self.prune_if_due(log_dir, date, retention_days);
                }
            }
        }
        Some(entry)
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
    let chain = AuditChainName::Evidence;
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
mod retired_judge_tests;
