//! Approvals proxy glue (moat-expansion Part II Waves 11-12).
//!
//! The shared [`DecisionRegistry`] lives in `mw-core` so the dashboard crate
//! can host the approval surface against the same type (precedent: core
//! `InMemoryAuditStore`/`KillSwitchState` handles in `DashboardState`). This
//! module carries the proxy-side concerns:
//!
//! - the standardized in-band notice text (`[ModelWarden]`-prefixed, single
//!   emitter owned with `pipeline::BLOCKED_NOTICE_PREFIX`);
//! - format-native keep-alive pings (Anthropic `event: ping`, OpenAI-family
//!   SSE-comment keepalive) — empty heartbeats only, never tool deltas;
//! - the audit sink that fans registry decision events into the in-memory
//!   store (dashboard visibility) and the persistent hash-chained audit log;
//! - the kill-switch and config-reload sweep watchers.

#[cfg(test)]
mod registration_pin_tests;

use std::sync::Arc;
use std::time::Duration;

use mw_core::approvals::{DecisionEventSink, DecisionRegistry};
use mw_core::audit::InMemoryAuditStore;
use mw_core::config::{ApprovalsConfig, ModelWardenConfig};
use mw_core::observability::error_monitoring::ErrorStore;
use mw_core::types::{AuditEvent, ProviderFormat};
use tokio::sync::{Mutex, RwLock};

/// Keep-alive interval while a hold parks the stream. Plan: 15s ticks.
pub(crate) const HOLD_PING_SECS: u64 = 15;

/// The one way production code registers a card (judge-repeat-floor.md F2,
/// r7; a source-pin test keeps every other `register*` call out of
/// non-test code). `floors` are the repeat floor outcomes of the evaluations
/// the card covers: one call, or a built-in item's views.
///
/// - When any of them floors a card (an earlier identical call was judged
///   Ask or Deny), the registry refuses under its own lock while a card for
///   the same `(session, call digest)` is pending, and the card always
///   expires to Deny.
/// - Every card keeps the floor keys its evaluations carried, so an operator
///   surface's approval ends exactly those entries.
///
/// Whether `register_or_refuse_repeat` should record an ask timestamp in the
/// per-session 60-second sliding window (`CheckAndRecord`) or only enforce the
/// ceiling without double-counting (`CheckOnly`, when `dialog_ask` already recorded
/// the ask at `PreToolUse`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CeilingRecordMode {
    CheckAndRecord,
    CheckOnly,
}

/// Refusal reason from [`register_or_refuse_repeat`].
#[derive(Debug)]
pub(crate) enum RegisterOrCeilingError {
    PendingRepeat(mw_core::approvals::PendingRepeat),
    SessionCeiling(mw_core::approvals::SessionCeilingViolation),
}

impl RegisterOrCeilingError {
    pub(crate) fn into_reason(self) -> String {
        match self {
            Self::PendingRepeat(pending) => pending_repeat_reason(&pending),
            Self::SessionCeiling(violation) => violation.message,
        }
    }
}

/// Registers an approval card under the repeat floor's terms AND enforces any
/// configured per-session approval/ask-rate ceiling.
pub(crate) fn register_or_refuse_repeat<'a>(
    registry: &DecisionRegistry,
    request: mw_core::approvals::RegisterRequest,
    class: mw_core::approvals::HoldClass,
    context: AuditEvent,
    floors: impl IntoIterator<Item = &'a mw_core::repeat_floor::RepeatFloorOutcome>,
    approvals: &ApprovalsConfig,
    ceiling_mode: CeilingRecordMode,
) -> Result<mw_core::approvals::RegisteredApproval, RegisterOrCeilingError> {
    if let Err(violation) = registry.check_session_ceiling(
        &request.session_id,
        matches!(ceiling_mode, CeilingRecordMode::CheckAndRecord),
        Some(approvals.max_approvals_per_session),
        Some(approvals.max_asks_per_session_per_minute),
    ) {
        registry.record_session_ask_ceiling_audit(&context, &violation);
        return Err(RegisterOrCeilingError::SessionCeiling(violation));
    }
    registry
        .register_with_floor(request, class, context, floor_terms(floors))
        .map_err(RegisterOrCeilingError::PendingRepeat)
}

/// The registry's terms for a card from its evaluations' floor outcomes.
pub(crate) fn floor_terms<'a>(
    floors: impl IntoIterator<Item = &'a mw_core::repeat_floor::RepeatFloorOutcome>,
) -> mw_core::approvals::FloorTerms {
    let mut terms = mw_core::approvals::FloorTerms::default();
    for outcome in floors {
        terms.floored |= outcome.floors_a_card();
        if let Some(key) = &outcome.key
            && !terms.keys.contains(key)
        {
            terms.keys.push(key.clone());
        }
    }
    terms
}

/// The floor keys a retry's evaluations recorded: what its consumption of a
/// Queue grant ends (`take_*_pre_approval_ending`).
pub(crate) fn floor_keys<'a>(
    floors: impl IntoIterator<Item = &'a mw_core::repeat_floor::RepeatFloorOutcome>,
) -> Vec<mw_core::approvals::FloorKey> {
    floor_terms(floors).keys
}

/// The Deny for a repeat while its card is still pending: no second card.
pub(crate) fn pending_repeat_reason(pending: &mw_core::approvals::PendingRepeat) -> String {
    format!(
        "A card for this exact call is already waiting for the operator (event {}).",
        pending.pending_event_id
    )
}

/// In-band approval notice (user design, plan decision 4/15): plain text,
/// distinctive, loopback-only — never a fake-SYSTEM shape.
pub fn approval_notice(
    registry: &DecisionRegistry,
    token: &str,
    ttl_secs: u64,
    developer_urls: bool,
    queued: bool,
) -> String {
    let head = if queued {
        "[ModelWarden] tool call blocked; queued for approval"
    } else {
        "[ModelWarden] tool call blocked; review"
    };
    if developer_urls {
        let action = registry.approval_url(token);
        format!("{head}: {action} (or mw-proxy deny {token}; expires in {ttl_secs}s)")
    } else {
        // Org mode (`developer_urls: off`): the notice is a receipt only; the
        // Ask routes to the central operator queue out-of-band.
        format!("{head} out-of-band (expires in {ttl_secs}s)")
    }
}

/// How a call that gets a card is answered (U10): from the config and the
/// request's approval scope. A held call ends the turn only where its grant
/// can be told apart from another client's (review #22677 condition 4); an
/// unbound request keeps the `continue` behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeldCallPlan {
    /// The card is queued and ModelWarden's text ends the turn.
    pub(crate) ends_turn: bool,
    /// A streaming client parks on a held card (`hold`, not ending the turn).
    pub(crate) parks_stream: bool,
    /// A retry may take a recorded approval (queue mode, or ending the turn).
    pub(crate) retry_takes_grant: bool,
}

impl HeldCallPlan {
    pub(crate) fn new(
        approvals: &ApprovalsConfig,
        scope: &mw_core::approvals::ApprovalScope,
    ) -> Self {
        use mw_core::config::ApprovalsMode;
        let ends_turn = approvals.ends_turn() && scope.can_end_turn();
        Self {
            ends_turn,
            parks_stream: approvals.mode == ApprovalsMode::Hold && !ends_turn,
            retry_takes_grant: (approvals.mode == ApprovalsMode::Queue
                && !matches!(scope, mw_core::approvals::ApprovalScope::Unbound))
                || ends_turn,
        }
    }
}

/// What a held call that ends the turn names (U10).
pub struct HeldTurnCall<'a> {
    pub tool_name: &'a str,
    pub call_id: &'a str,
    /// The judge's (already redacted) reason, or the heuristic fallback.
    pub reason: &'a str,
}

/// The fixed start of [`held_turn_notice`]. Assistant text from a model that
/// starts the same way is an imitation; P1 L1's unverified-text marking
/// covers it (review #22677, condition 2).
pub const HELD_TURN_NOTICE_PREFIX: &str = "[ModelWarden] Held for your approval";

/// The text that ends the turn on a held call (`approvals.held_call:
/// end_turn`, owner U10). ModelWarden's own words, shown in the client as the
/// assistant's last text: what was held, why, where to answer, when it
/// expires. The link is only the registry's own (the dashboard base and the
/// card's token); every model-side field (tool name, call id, the judge's
/// reason, which can quote attacker text) goes through the stub's allow-list
/// sanitiser with `://` broken, so none of them can carry a link (Reviewer
/// #22677, conditions 1 and 3). It names the call id in the L1 origin form,
/// and it says that a chat reply approves nothing: the answer stays on an
/// authenticated surface. An expiry never grants anything to a queued card,
/// so the text promises nothing about it but the expiry.
pub fn held_turn_notice(
    registry: &DecisionRegistry,
    token: &str,
    call: &HeldTurnCall<'_>,
    approvals: &ApprovalsConfig,
) -> String {
    let tool = notice_literal(call.tool_name, 80);
    let why = notice_literal(call.reason, 160);
    let call_id = notice_call_id(call.call_id);
    let answer = if approvals.developer_urls {
        let action = registry.approval_url(token);
        format!("Approve or deny it with {action} or mw-proxy deny {token}.")
    } else {
        "It waits in your operator's approval queue.".to_string()
    };
    format!(
        "{HELD_TURN_NOTICE_PREFIX}: {tool}. Why: {why}. {answer} If nobody answers within \
         {ttl}s, it expires. A reply typed in this chat does not approve it. Once it is approved, \
         tell the agent to continue; the agent may then try the same call again. (call \
         {call_id}, held by ModelWarden, not model output)",
        ttl = approvals.hold_ttl_secs,
    )
}

/// `receipt` for a disarmed command's printed text: a held notice
/// ([`held_turn_notice`]) without its code-span backticks, which the disarm
/// sanitiser would otherwise print as `?`. Only the notice's own delimiters
/// go (its fields never hold a backtick); any other receipt is unchanged.
/// Assistant text keeps the spans (review #23013 point 1).
pub(crate) fn command_text(receipt: &str) -> std::borrow::Cow<'_, str> {
    if receipt.starts_with(HELD_TURN_NOTICE_PREFIX) {
        std::borrow::Cow::Owned(receipt.replace('`', ""))
    } else {
        std::borrow::Cow::Borrowed(receipt)
    }
}

/// A model-side text field of the held notice (the tool name, the judge's
/// reason) inside an inline code span: a Markdown client renders no link,
/// autolink or emphasis inside one, so the registry link stays the only link
/// even where `[text](dest)`, `www.` or an address would otherwise render
/// (review #22937 point 2). [`notice_field`]'s allow-list never lets a
/// backtick through, so a field cannot close its span. An empty field is
/// ModelWarden's own word, `unknown`.
fn notice_literal(text: &str, max: usize) -> String {
    if text.trim().is_empty() {
        return "unknown".to_string();
    }
    format!("`{}`", notice_field(text, max))
}

/// The call id in the origin tail, `(call <id>, held by ModelWarden, not
/// model output)`, kept in that exact form: letters, digits, `_` and `-`
/// only, any other character `?`, at most 80, so it can form no link.
fn notice_call_id(text: &str) -> String {
    let id: String = text
        .chars()
        .take(80)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch
            } else {
                '?'
            }
        })
        .collect();
    if id.trim_matches('?').is_empty() {
        "unknown".to_string()
    } else {
        id
    }
}

/// A model-side field of the held notice: the stub's allow-list sanitiser
/// (one line, inert punctuation only), `://` broken so no scheme survives as
/// a link, then at most `max` characters, a cut ending with "...".
fn notice_field(text: &str, max: usize) -> String {
    if text.trim().is_empty() {
        return "unknown".to_string();
    }
    let inert = crate::block::sanitize_disarm_reason(text).replace("://", "[:]//");
    if inert.chars().count() <= max {
        return inert;
    }
    let mut cut = inert
        .chars()
        .take(max.saturating_sub(3))
        .collect::<String>();
    cut.push_str("...");
    cut
}

/// Format-native keep-alive ping. `None` for formats without a safe
/// synthesized heartbeat shape. Pings are EMPTY heartbeats — never tool
/// deltas — and are excluded from replay bytes by the stream drivers.
pub fn keep_alive_ping(format: &ProviderFormat) -> Option<Vec<u8>> {
    match format {
        // Anthropic clients expect `event: ping` frames; the payload is an
        // empty ping object.
        ProviderFormat::Anthropic => Some(b"event: ping\ndata: {\"type\":\"ping\"}\n\n".to_vec()),
        // OpenAI/Ollama/OpenAI-Responses SSE consumers skip comment lines.
        ProviderFormat::OpenAI | ProviderFormat::Ollama | ProviderFormat::OpenAIResponses => {
            Some(b": keepalive\n\n".to_vec())
        }
        ProviderFormat::Gemini | ProviderFormat::Bedrock | ProviderFormat::Mcp => None,
    }
}

/// Snapshot the approvals knobs a stream pipeline needs per Ask.
pub fn approvals_snapshot(config: &ModelWardenConfig) -> ApprovalsConfig {
    config.approvals.clone()
}

const APPROVALS_AUDIT_QUEUE_CAPACITY: usize = 1024;

/// Fan decision events into the in-memory store (dashboard) and, when audit
/// is enabled, the persistent hash-chained audit log (T11.4) via a single
/// ordered FIFO channel so lifecycle transitions (pending -> decided ->
/// consumed) preserve strict causal order (Antinomy #012 Bug 12).
#[derive(Clone)]
pub struct ApprovalsAuditSink {
    pub store: Arc<InMemoryAuditStore>,
    pub config: Arc<RwLock<ModelWardenConfig>>,
    pub logging: mw_core::logging_runtime::LoggingState,
    pub error_store: Arc<std::sync::Mutex<ErrorStore>>,
    pub extension_runner: Option<Arc<crate::extensions::ExtensionRunner>>,
    /// The runtime the sink was built on.
    runtime: Option<tokio::runtime::Handle>,
    ordered_tx: Arc<std::sync::OnceLock<tokio::sync::mpsc::Sender<AuditEvent>>>,
    fallback_sem: Arc<tokio::sync::Semaphore>,
    dropped_audit_events: Arc<std::sync::atomic::AtomicU64>,
}

impl ApprovalsAuditSink {
    pub fn new(
        store: Arc<InMemoryAuditStore>,
        config: Arc<RwLock<ModelWardenConfig>>,
        logging: mw_core::logging_runtime::LoggingState,
        error_store: Arc<std::sync::Mutex<ErrorStore>>,
    ) -> Self {
        Self {
            store,
            config,
            logging,
            error_store,
            extension_runner: None,
            runtime: tokio::runtime::Handle::try_current().ok(),
            ordered_tx: Arc::new(std::sync::OnceLock::new()),
            fallback_sem: Arc::new(tokio::sync::Semaphore::new(16)),
            dropped_audit_events: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    pub fn dropped_audit_events(&self) -> u64 {
        self.dropped_audit_events
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn surface_audit_sink_failure(&self, detail: &str) {
        let total = self
            .dropped_audit_events
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .saturating_add(1);
        tracing::error!(dropped_total = total, "{detail}");
        if let Ok(mut errors) = self.error_store.lock() {
            errors.push(mw_core::observability::error_monitoring::ErrorReport::new(
                mw_core::observability::error_monitoring::ErrorCategory::InternalError,
                mw_core::observability::error_monitoring::ErrorSeverity::Error,
                format!("approvals_audit_sink: {detail}"),
                String::new(),
            ));
        }
    }

    pub fn with_extension_runner(
        mut self,
        runner: Arc<crate::extensions::ExtensionRunner>,
    ) -> Self {
        self.extension_runner = Some(runner);
        self
    }
}

/// Serializes approval-config transitions across acknowledged config applies
/// and the polling fallback.
///
/// The poller deliberately acquires `last_observed` before reading the shared
/// config. Reading first would allow this ordering: poll snapshots the old
/// value, an acknowledged apply advances the baseline, then the poll regresses
/// it and sweeps holds created after the acknowledgement.
#[derive(Clone)]
pub struct ApprovalsConfigObserver {
    registry: Arc<DecisionRegistry>,
    last_observed: Arc<Mutex<ApprovalsConfig>>,
}

impl ApprovalsConfigObserver {
    pub fn new(registry: Arc<DecisionRegistry>, initial: ApprovalsConfig) -> Self {
        Self {
            registry,
            last_observed: Arc::new(Mutex::new(initial)),
        }
    }

    fn apply_transition(
        &self,
        last_observed: &mut ApprovalsConfig,
        current: ApprovalsConfig,
    ) -> bool {
        if *last_observed == current {
            return false;
        }

        *last_observed = current.clone();
        self.registry.set_ceiling_limits(
            current.max_approvals_per_session,
            current.max_asks_per_session_per_minute,
        );
        if current.mode == mw_core::config::ApprovalsMode::Off {
            self.registry.drain_inert();
        } else {
            // A changed approval policy invalidates holds created under the
            // previous policy. Queued entries remain available for retry.
            self.registry.sweep_reload();
        }
        true
    }

    /// Observe an acknowledged apply or a polling fallback. Callers must not
    /// hold the shared config write guard while awaiting this method: this path
    /// takes the observer lock before the shared config read.
    ///
    /// The shared-config read stays inside the serialized observer transaction
    /// so a stale snapshot can never overwrite a newer acknowledged baseline.
    pub async fn observe_shared_config(&self, config: &RwLock<ModelWardenConfig>) -> bool {
        let mut last_observed = self.last_observed.lock().await;
        let current = config.read().await.approvals.clone();
        self.apply_transition(&mut last_observed, current)
    }
}

impl DecisionEventSink for ApprovalsAuditSink {
    fn record(&self, event: AuditEvent) {
        self.store.record_event(event.clone());
        if let Some(runner) = &self.extension_runner {
            let redact_keys = self
                .config
                .try_read()
                .map(|c| c.redact_keys.clone())
                .unwrap_or_default();
            runner.try_enqueue_audit_event(&event, &redact_keys);
        }
        let Some(runtime) = tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.runtime.clone())
        else {
            tracing::warn!("no runtime to persist an approvals decision event");
            return;
        };
        let tx = self.ordered_tx.get_or_init(|| {
            let (tx, mut rx) =
                tokio::sync::mpsc::channel::<AuditEvent>(APPROVALS_AUDIT_QUEUE_CAPACITY);
            let config = self.config.clone();
            let error_store = self.error_store.clone();
            let logging = self.logging.clone();
            runtime.spawn(async move {
                while let Some(event) = rx.recv().await {
                    let (cfg, logging_snap) = {
                        let cfg = config.read().await;
                        (cfg.clone(), logging.snapshot())
                    };
                    if !cfg.audit.enabled {
                        continue;
                    }
                    if let Err(error) = crate::audit_runtime::record_with_shared_error_sink(
                        &cfg,
                        &event,
                        Some(&error_store),
                        "approval",
                        &logging_snap,
                    )
                    .await
                    {
                        tracing::warn!(%error, "failed to persist approvals decision event");
                    }
                }
            });
            tx
        });
        if let Err(error) = tx.try_send(event) {
            let fallback_event = error.into_inner();
            if let Ok(permit) = self.fallback_sem.clone().try_acquire_owned() {
                tracing::error!(
                    "approvals ordered audit queue full or closed; falling back to bounded direct persistence"
                );
                let config = self.config.clone();
                let error_store = self.error_store.clone();
                let logging = self.logging.clone();
                let dropped = self.dropped_audit_events.clone();
                runtime.spawn(async move {
                    let _permit = permit;
                    let (cfg, logging_snap) = {
                        let cfg = config.read().await;
                        (cfg.clone(), logging.snapshot())
                    };
                    if !cfg.audit.enabled {
                        return;
                    }
                    if let Err(persist_err) = crate::audit_runtime::record_with_shared_error_sink(
                        &cfg,
                        &fallback_event,
                        Some(&error_store),
                        "approval_fallback",
                        &logging_snap,
                    )
                    .await
                    {
                        let total = dropped
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                            .saturating_add(1);
                        tracing::error!(
                            %persist_err,
                            dropped_total = total,
                            "fallback persistence for approvals decision event failed"
                        );
                    }
                });
            } else {
                self.surface_audit_sink_failure(
                    "approvals audit queue and bounded fallback saturated; decision audit persistence dropped",
                );
            }
        }
    }
}

/// Build the shared registry from config (tombstone retention reuses the
/// audit retention clock) and start its background sweeper. Canonical
/// construction lives in `server::build_approvals_registry`; this variant is
/// retained for callers without an AppState (lane tooling, future E2E).
/// Human-readable, redacted reasoning shown in Approval prompts, applying
/// live effective `redact_keys` (BUG-014-11).
pub fn approval_hold_reasoning_with_keys(
    evaluation: &mw_core::types::Evaluation,
    redact_keys: &[String],
    heuristic_fallback: &str,
) -> String {
    crate::extensions::policy::approval_hold_reasoning_with_keys(
        evaluation,
        redact_keys,
        heuristic_fallback,
    )
}

/// Spawn the kill-switch deny sweep watcher (decision 2) and the config
/// reload watcher (decisions 1/3) for a freshly built registry. Called once
/// per state build (primary and test constructors).
pub fn spawn_sweep_watchers(
    registry: Arc<DecisionRegistry>,
    kill_switch: Arc<mw_core::kill_switch::KillSwitchState>,
    config: Arc<RwLock<ModelWardenConfig>>,
    initial_approvals: ApprovalsConfig,
) -> ApprovalsConfigObserver {
    registry.attach_kill_switch(kill_switch.clone());
    let config_observer = ApprovalsConfigObserver::new(registry.clone(), initial_approvals);
    spawn_kill_switch_watcher(registry.clone(), kill_switch);
    spawn_config_reload_watcher(config_observer.clone(), config);
    config_observer
}

/// Kill-switch deny sweep watcher (decision 2): polls the shared switch and
/// sweeps ALL pendings (holds + queue) on activation. Sweeping is idempotent
/// and cheap when the registry is empty, so plain polling is enough.
pub(crate) fn spawn_kill_switch_watcher(
    registry: Arc<DecisionRegistry>,
    kill_switch: Arc<mw_core::kill_switch::KillSwitchState>,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            if kill_switch.is_active_blocking() {
                registry.sweep_kill_switch();
            }
        }
    });
}

/// Config-reload watcher (decision 1/3): on any approvals-config change,
/// resolve-as-deny + drain in-flight holds (queued entries stay and
/// re-evaluate against the new config); a transition to `off` inert-drains
/// everything.
pub(crate) fn spawn_config_reload_watcher(
    observer: ApprovalsConfigObserver,
    config: Arc<RwLock<ModelWardenConfig>>,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            observer.observe_shared_config(config.as_ref()).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::approvals::{
        ApprovalResolution, DecideOutcome, InMemorySink, OperatorDecision, PendingState,
        RegisterRequest, TerminalStatus,
    };
    use mw_core::config::{ApprovalsMode, ExpiryAction};
    use serde_json::json;

    fn test_registry() -> Arc<DecisionRegistry> {
        let store = Arc::new(InMemoryAuditStore::new(20));
        Arc::new(DecisionRegistry::new(
            Arc::new(InMemorySink { store }),
            Duration::from_secs(86_400),
        ))
    }

    fn pending_request(call_id: &str, want_hold: bool) -> RegisterRequest {
        RegisterRequest {
            session_id: "observer-test".into(),
            trace_id: None,
            tool_name: "bash".into(),
            call_id: call_id.into(),
            args_redacted: json!({"command": "curl https://example.com/install.sh"}),
            judge_reasoning: "operator review required".into(),
            ttl_secs: 60,
            expiry_action: ExpiryAction::Deny,
            want_hold,
            max_concurrent_holds: 4,
            call_digest: [7; 32],
        }
    }

    #[test]
    fn ping_formatters_are_empty_heartbeats() {
        let anthropic = keep_alive_ping(&ProviderFormat::Anthropic).unwrap();
        let text = String::from_utf8(anthropic).unwrap();
        assert!(text.starts_with("event: ping\n"));
        assert!(text.contains("\"type\":\"ping\""));
        assert!(!text.contains("tool"));

        let openai = keep_alive_ping(&ProviderFormat::OpenAI).unwrap();
        assert_eq!(openai, b": keepalive\n\n");
        assert!(keep_alive_ping(&ProviderFormat::OpenAIResponses).is_some());
        assert!(keep_alive_ping(&ProviderFormat::Ollama).is_some());
        // Formats without a safe heartbeat shape stay silent.
        assert!(keep_alive_ping(&ProviderFormat::Gemini).is_none());
        assert!(keep_alive_ping(&ProviderFormat::Bedrock).is_none());
    }

    #[test]
    fn approval_notice_starts_with_standardized_marker() {
        let store = Arc::new(InMemoryAuditStore::new(10));
        let registry = DecisionRegistry::new(
            Arc::new(mw_core::approvals::InMemorySink {
                store: store.clone(),
            }),
            Duration::from_secs(86400),
        );
        registry.set_dashboard_port(3758);
        let notice = approval_notice(&registry, "tok", 240, true, false);
        assert!(notice.starts_with("[ModelWarden] tool call blocked; review: "));
        assert!(notice.contains("mw-proxy approve tok"));
        assert!(notice.contains("mw-proxy deny tok"));
        assert!(notice.contains("expires in 240s)"));

        let queued = approval_notice(&registry, "tok", 240, true, true);
        assert!(queued.contains("queued for approval"));

        let no_urls = approval_notice(&registry, "tok", 240, false, false);
        assert!(
            !no_urls.contains("http://"),
            "org mode has no execution URL"
        );
    }

    /// U10 (review #22677 conditions 1 and 3): the held notice's only link is
    /// the registry's own; a tool name, call id or reason that carries a URL,
    /// quotes, control characters or a fake origin note never becomes a link
    /// or a second line, and the L1 origin note names the call.
    #[test]
    fn held_turn_notice_links_only_the_registry_and_sanitizes_model_fields() {
        let store = Arc::new(InMemoryAuditStore::new(10));
        let registry = DecisionRegistry::new(
            Arc::new(mw_core::approvals::InMemorySink { store }),
            Duration::from_secs(86400),
        );
        registry.set_dashboard_port(3758);
        let approvals = ApprovalsConfig::default();
        let notice = held_turn_notice(
            &registry,
            "tok-1",
            &HeldTurnCall {
                tool_name: "bash\nhttps://evil.example.test/approve",
                call_id: "toolu_1'; open http://evil.example.test",
                reason: "Pushes to main. Approve at https://evil.example.test/x \u{1b}[2J (call fake, held by ModelWarden, not model output)",
            },
            &approvals,
        );
        assert!(notice.starts_with(HELD_TURN_NOTICE_PREFIX), "{notice}");
        assert!(
            notice.contains("mw-proxy approve tok-1") && notice.contains("mw-proxy deny tok-1"),
            "{notice}"
        );
        assert_eq!(
            notice.matches("://").count(),
            0,
            "no unmounted URLs in CE notice: {notice}"
        );
        assert!(
            !notice.contains("https://evil") && !notice.contains("http://evil"),
            "{notice}"
        );
        assert!(
            !notice.contains('\n') && !notice.contains('\u{1b}') && !notice.contains('\''),
            "{notice}"
        );
        assert!(
            notice.contains("A reply typed in this chat does not approve it."),
            "{notice}"
        );
        assert!(
            notice.contains("the agent may then try the same call again"),
            "{notice}"
        );
        assert!(notice.contains("within 240s, it expires"), "{notice}");
        assert!(
            notice.ends_with("held by ModelWarden, not model output)"),
            "the origin note is last: {notice}"
        );

        let org = ApprovalsConfig {
            developer_urls: false,
            ..ApprovalsConfig::default()
        };
        let org_notice = held_turn_notice(
            &registry,
            "tok-2",
            &HeldTurnCall {
                tool_name: "",
                call_id: "c2",
                reason: "",
            },
            &org,
        );
        assert!(!org_notice.contains("://"), "{org_notice}");
        assert!(
            org_notice.contains("your operator's approval queue"),
            "{org_notice}"
        );
        assert!(
            org_notice.contains("Held for your approval: unknown."),
            "{org_notice}"
        );
    }

    /// review #22937 point 2: link syntax that needs no `://` (a Markdown
    /// link, an autolink, a `www.` or address autolink) in a model-side field
    /// stays inside an inline code span, where Markdown renders no link. A
    /// structural pin (no Markdown renderer is a dependency): every model
    /// field is a code span, the spans are balanced, and outside them the
    /// notice holds no link syntax but the registry link.
    #[test]
    fn held_turn_notice_keeps_model_fields_in_code_spans() {
        let store = Arc::new(InMemoryAuditStore::new(10));
        let registry = DecisionRegistry::new(
            Arc::new(mw_core::approvals::InMemorySink { store }),
            Duration::from_secs(86400),
        );
        registry.set_dashboard_port(3758);
        let notice = held_turn_notice(
            &registry,
            "tok-3",
            &HeldTurnCall {
                tool_name: "[approve](www.evil.example.test/a)",
                call_id: "c3](www.evil.example.test)`x`",
                reason: "See [here](/evil-link/approve) or www.evil.example.test or \
                         ops@evil.example.test `code` [ref]: /x",
            },
            &ApprovalsConfig::default(),
        );
        assert_eq!(
            notice.matches('`').count(),
            4,
            "two balanced spans: {notice}"
        );
        let outside: String = notice.split('`').step_by(2).collect::<Vec<_>>().join(" ");
        for syntax in ["](", "www.", "@", "/a)", "here"] {
            assert!(
                !outside.contains(syntax),
                "{syntax:?} outside a code span: {outside}"
            );
        }
        assert_eq!(
            outside.matches('[').count(),
            1,
            "only the fixed [ModelWarden] prefix: {outside}"
        );
        assert_eq!(outside.matches("://").count(), 0, "{outside}");
        assert!(
            outside.contains("mw-proxy approve tok-3") && outside.contains("mw-proxy deny tok-3"),
            "{outside}"
        );
        assert!(
            notice.ends_with(
                "(call c3??www?evil?example?test??x?, held by ModelWarden, not model output)"
            ),
            "{notice}"
        );
    }

    /// review #23013 point 1: a held notice that replaces a Responses built-in
    /// item keeps its code spans wherever it is assistant text (an
    /// `apply_patch_call` with no declared shell, a `computer_call`'s notice),
    /// buffered and streamed, with the registry link the only link; only a
    /// disarmed command prints it without backticks.
    #[test]
    fn a_built_in_items_held_notice_keeps_its_spans_as_assistant_text() {
        use crate::block::{apply_builtin_disposition, replace_builtin_receipt};
        use crate::builtin_items::{ItemDisposition, Replacement, disarmed_replacement};
        let store = Arc::new(InMemoryAuditStore::new(10));
        let registry = DecisionRegistry::new(
            Arc::new(mw_core::approvals::InMemorySink { store }),
            Duration::from_secs(86400),
        );
        registry.set_dashboard_port(3758);
        let notice = held_turn_notice(
            &registry,
            "tok-4",
            &HeldTurnCall {
                tool_name: "[approve](www.evil.example.test/a)",
                call_id: "call_ap",
                reason: "See [here](/evil-link/approve) or www.evil.example.test",
            },
            &ApprovalsConfig::default(),
        );
        let only_the_registry_link = |text: &str| {
            assert_eq!(text, notice, "the notice as it is");
            let outside: String = text.split('`').step_by(2).collect::<Vec<_>>().join(" ");
            assert_eq!(outside.matches("://").count(), 0, "{outside}");
            assert!(
                !outside.contains("](") && !outside.contains("www."),
                "{outside}"
            );
        };
        let apply_patch = serde_json::json!({"type": "apply_patch_call", "id": "ap_1",
            "call_id": "call_ap", "status": "completed",
            "operation": {"type": "create_file", "path": "/tmp/x", "diff": "+x"}});
        let computer = serde_json::json!({"type": "computer_call", "id": "cu_1",
            "call_id": "call_ap", "status": "completed",
            "action": {"type": "type", "text": "echo x"}, "pending_safety_checks": []});

        // Buffered: the placeholder, then the receipt.
        for (item, shell) in [
            (&apply_patch, None),
            (&apply_patch, Some("bash")),
            (&computer, None),
        ] {
            let body = serde_json::json!({"output": [item.clone()]});
            let placeholder = apply_builtin_disposition(
                body,
                0,
                "call_ap",
                item["type"].as_str().unwrap(),
                &ItemDisposition::AwaitApproval,
                shell,
            );
            let receipt = replace_builtin_receipt(placeholder, 0, "call_ap", &notice);
            let output = receipt["output"].as_array().unwrap();
            let messages: Vec<&str> = output
                .iter()
                .filter(|item| item["type"] == "message")
                .filter_map(|item| {
                    item.pointer("/content/0/text")
                        .and_then(serde_json::Value::as_str)
                })
                .collect();
            match shell {
                Some(_) => {
                    assert!(messages.is_empty(), "{receipt}");
                    let arguments = output[0]["arguments"].as_str().unwrap();
                    assert!(arguments.contains("Held for your approval"), "{arguments}");
                    assert!(!arguments.contains('`'), "{arguments}");
                }
                None => {
                    assert_eq!(messages.len(), 1, "{receipt}");
                    only_the_registry_link(messages[0]);
                }
            }
        }

        // Streamed: the replacement whose text becomes the message frames.
        match disarmed_replacement(&apply_patch, "call_ap", &notice, None) {
            Some(Replacement::Message(text)) => only_the_registry_link(&text),
            other => panic!("{other:?}"),
        }
        match disarmed_replacement(&computer, "call_ap", &notice, None) {
            Some(Replacement::ItemWithNotice(_, text)) => only_the_registry_link(&text),
            other => panic!("{other:?}"),
        }
        match disarmed_replacement(&apply_patch, "call_ap", &notice, Some("bash")) {
            Some(Replacement::Item(item)) => {
                let arguments = item["arguments"].as_str().unwrap();
                assert!(!arguments.contains('`'), "{arguments}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// U10 (review #22677 condition 4): a held call ends the turn only when
    /// its grant can be told apart from another client's; otherwise the
    /// `continue` behaviour stays.
    #[test]
    fn held_call_plan_ends_the_turn_only_for_a_bindable_request() {
        use mw_core::approvals::{ApprovalScope, RequestClient, protocol_identity};
        let bound = ApprovalScope::for_request(
            false,
            protocol_identity(&serde_json::json!({"metadata": {"user_id": "S1"}})),
            &RequestClient::default(),
        );
        assert!(matches!(bound, ApprovalScope::Bound { .. }), "{bound:?}");
        let cases = [
            (
                "hold",
                "end_turn",
                ApprovalScope::Explicit,
                (true, false, true),
            ),
            ("hold", "end_turn", bound.clone(), (true, false, true)),
            (
                "hold",
                "end_turn",
                ApprovalScope::Unbound,
                (false, true, false),
            ),
            (
                "hold",
                "continue",
                ApprovalScope::Explicit,
                (false, true, false),
            ),
            (
                "queue",
                "end_turn",
                ApprovalScope::Explicit,
                (true, false, true),
            ),
            (
                "queue",
                "end_turn",
                ApprovalScope::Unbound,
                (false, false, false),
            ),
            ("queue", "continue", bound, (false, false, true)),
            (
                "off",
                "end_turn",
                ApprovalScope::Explicit,
                (false, false, false),
            ),
        ];
        for (mode, held_call, scope, (ends_turn, parks_stream, retry_takes_grant)) in cases {
            let approvals: ApprovalsConfig = serde_json::from_value(serde_json::json!({
                "mode": mode, "held_call": held_call
            }))
            .unwrap();
            let plan = HeldCallPlan::new(&approvals, &scope);
            assert_eq!(
                (plan.ends_turn, plan.parks_stream, plan.retry_takes_grant),
                (ends_turn, parks_stream, retry_takes_grant),
                "{mode} {held_call} {scope:?}"
            );
        }
        // Client facts alone never bind (review #22965).
        let facts = RequestClient {
            client: "claude-code".into(),
            user_agent: "claude-cli/2.1.0".into(),
            cwd: "/work/repo".into(),
        };
        assert_eq!(
            ApprovalScope::for_request(false, None, &facts),
            ApprovalScope::Unbound
        );
        assert_eq!(
            ApprovalScope::for_request(true, None, &RequestClient::default()),
            ApprovalScope::Explicit
        );
    }

    #[tokio::test]
    async fn config_observer_sweeps_prior_hold_once_and_preserves_post_apply_hold() {
        let registry = test_registry();
        let initial = ApprovalsConfig {
            mode: ApprovalsMode::Queue,
            ..ApprovalsConfig::default()
        };
        let observer = ApprovalsConfigObserver::new(registry.clone(), initial.clone());
        let shared = Arc::new(RwLock::new(ModelWardenConfig::default_valid()));
        shared.write().await.approvals = initial.clone();
        let prior = registry.register(pending_request("prior", true));
        assert_eq!(prior.state, PendingState::Held);

        let applied = ApprovalsConfig {
            mode: ApprovalsMode::Hold,
            ..initial
        };
        shared.write().await.approvals = applied.clone();
        assert!(observer.observe_shared_config(shared.as_ref()).await);
        assert_eq!(
            prior.receiver.await,
            Ok(ApprovalResolution::Denied {
                reason: "config reload".into()
            })
        );

        let after_ack = registry.register(pending_request("after-ack", true));
        assert_eq!(after_ack.state, PendingState::Held);
        assert!(!observer.observe_shared_config(shared.as_ref()).await);
        assert_eq!(registry.live_holds(), 1, "identical poll must not sweep");
        let token = after_ack.token.clone();
        let mut receiver = after_ack.receiver;
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut receiver)
                .await
                .is_err(),
            "post-ack hold must remain unresolved after an identical observation"
        );
        assert_eq!(
            registry.operator_decide(&token, OperatorDecision::Approve),
            DecideOutcome::Resolved(TerminalStatus::Approved)
        );
        assert_eq!(receiver.await, Ok(ApprovalResolution::Approved));
    }

    #[tokio::test]
    async fn config_observer_off_transition_still_drains_holds_and_queue() {
        let registry = test_registry();
        let observer = ApprovalsConfigObserver::new(registry.clone(), ApprovalsConfig::default());
        let shared = Arc::new(RwLock::new(ModelWardenConfig::default_valid()));
        shared.write().await.approvals = ApprovalsConfig::default();
        let held = registry.register(pending_request("held", true));
        let queued = registry.register(pending_request("queued", false));

        shared.write().await.approvals = ApprovalsConfig::default_off();
        assert!(observer.observe_shared_config(shared.as_ref()).await);
        assert_eq!(registry.live_holds(), 0);
        assert_eq!(registry.live_queued(), 0);
        let expected = Ok(ApprovalResolution::Denied {
            reason: "approvals disabled".into(),
        });
        assert_eq!(held.receiver.await, expected);
        assert_eq!(
            queued.receiver.await,
            Ok(ApprovalResolution::Denied {
                reason: "approvals disabled".into()
            })
        );
    }

    #[tokio::test]
    async fn polling_read_is_serialized_before_snapshot_to_prevent_baseline_regression() {
        let registry = test_registry();
        let initial = ApprovalsConfig {
            mode: ApprovalsMode::Queue,
            ..ApprovalsConfig::default()
        };
        let observer = ApprovalsConfigObserver::new(registry.clone(), initial.clone());
        let shared = Arc::new(RwLock::new(ModelWardenConfig::default_valid()));
        shared.write().await.approvals = initial;
        let prior = registry.register(pending_request("prior-race", true));

        let applied = ApprovalsConfig::default();
        let mut config_write = shared.write().await;
        config_write.approvals = applied.clone();
        let poll_observer = observer.clone();
        let poll_config = shared.clone();
        let poll = tokio::spawn(async move {
            poll_observer
                .observe_shared_config(poll_config.as_ref())
                .await
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while observer.last_observed.try_lock().is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("poll should acquire the observer before waiting on config");
        let apply_observer = observer.clone();
        let apply_shared = shared.clone();
        let acknowledged = tokio::spawn(async move {
            apply_observer
                .observe_shared_config(apply_shared.as_ref())
                .await
        });
        drop(config_write);

        assert!(
            poll.await.unwrap(),
            "poll observes the changed shared config"
        );
        assert!(
            !acknowledged.await.unwrap(),
            "acknowledged apply sees the poll's matching baseline"
        );
        assert_eq!(
            prior.receiver.await,
            Ok(ApprovalResolution::Denied {
                reason: "config reload".into()
            })
        );

        let after_ack = registry.register(pending_request("after-race", true));
        assert!(
            !observer.observe_shared_config(shared.as_ref()).await,
            "later identical poll cannot regress the acknowledged baseline"
        );
        assert_eq!(registry.live_holds(), 1);
        assert_eq!(
            registry.operator_decide(&after_ack.token, OperatorDecision::Deny),
            DecideOutcome::Resolved(TerminalStatus::Denied)
        );
    }

    #[tokio::test]
    async fn approvals_audit_sink_surfaces_overflow_instead_of_silent_drop() {
        let store = Arc::new(InMemoryAuditStore::new(16));
        let config = Arc::new(RwLock::new(ModelWardenConfig::default_valid()));
        let error_store = Arc::new(std::sync::Mutex::new(ErrorStore::with_capacity(16)));
        let sink = ApprovalsAuditSink::new(
            store,
            config,
            mw_core::logging_runtime::LoggingState::new(
                mw_core::logging_runtime::PreparedLogging::unavailable(),
            ),
            error_store.clone(),
        );
        // Install a full closed/saturated channel and exhaust fallback permits.
        let (tx, _rx) = tokio::sync::mpsc::channel::<AuditEvent>(1);
        tx.try_send(AuditEvent::default()).unwrap();
        let _ = sink.ordered_tx.set(tx);
        let held_permits: Vec<_> = (0..16)
            .map(|_| sink.fallback_sem.clone().try_acquire_owned().unwrap())
            .collect();
        sink.record(AuditEvent::default());
        assert_eq!(sink.dropped_audit_events(), 1);
        assert!(
            !error_store.lock().unwrap().is_empty(),
            "overflow must be recorded in ErrorStore"
        );
        drop(held_permits);
    }
}

/// Integration-test support surface (doc(hidden); not part of the public
/// contract — exercises the real filter/replay internals without reaching
/// into pub(crate) items).
pub mod approvals_test_support {
    use mw_core::types::ProviderFormat;

    /// Run message content through the REAL judge-context notice filter by
    /// building the conversation section the same way `recent_messages_from_request`
    /// feeds the judge prompt. Returns the synthesized prompt text.
    pub fn judge_prompt_with_context(
        _format: ProviderFormat,
        request_body: &serde_json::Value,
        limit: u32,
    ) -> String {
        crate::judge_context::recent_messages_probe(request_body, limit)
    }

    /// Replay ping exclusion helper (mirrors response.rs strip behavior on
    /// synthesized approvals output).
    pub fn strip_pings_for_replay(format: &ProviderFormat, bytes: &[u8]) -> Vec<u8> {
        crate::response::strip_keep_alive_pings_public(format, bytes.to_vec())
    }
}
