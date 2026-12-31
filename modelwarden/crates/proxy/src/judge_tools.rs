use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use mw_core::config::ModelWardenConfig;
use mw_core::judge_core::JudgeAttemptError;
use mw_core::judge_observation::{JudgeFailureCause, JudgeProviderFailure};
use mw_core::observability::error_monitoring::ErrorStore;
use mw_core::types::{HeuristicVerdict, JudgeVerdict, ToolCall};
use serde_json::Value;
use std::time::Duration;

use crate::judge_client::JudgeBudget;
use crate::judge_context::{JudgeContext, build_judge_prompt};
use crate::judge_provider::{ResolvedJudgeChain, resolve_standalone_judge_chain};
use crate::wrapper_client::{
    FileReadBounds, JudgeToolRequest, JudgeToolResponse, WrapperAccessError, WrapperClient,
};

// Tool surface moved to `mw_core::judge_core::JUDGE_TOOLS` (single home).
#[allow(unused_imports)]
fn note_salvage_source(
    source: &Option<String>,
    salvage_source: Option<&std::sync::Mutex<Option<String>>>,
) {
    if let (Some(tag), Some(cell)) = (source, salvage_source) {
        *cell.lock().unwrap_or_else(|error| error.into_inner()) = Some(tag.clone());
    }
}

/// Judge file-tool outcomes for one evaluation. Counted where the loop runs
/// the tools, so they are real executions (a failover slot's tool calls are
/// its own); the cap branch counts calls returned unexecuted.
#[derive(Debug, Default)]
pub(crate) struct JudgeToolTally {
    served: AtomicU32,
    refused: AtomicU32,
    not_executed_cap: AtomicU32,
    files_cut: AtomicU32,
    /// A verdict this evaluation used came from a verdict-now turn.
    rescued: AtomicBool,
    /// ... and that slot asked for content it did not get whole.
    rescue_read_gap: AtomicBool,
    /// Normalized paths read untruncated (`truncated: Some(false)`) during the
    /// winning slot's tool loop, used to clear resolved cut-script caps.
    resolved_paths: Mutex<Vec<String>>,
}

impl JudgeToolTally {
    pub(crate) fn served(&self) -> u32 {
        self.served.load(Ordering::Relaxed)
    }

    pub(crate) fn refused(&self) -> u32 {
        self.refused.load(Ordering::Relaxed)
    }

    pub(crate) fn not_executed_cap(&self) -> u32 {
        self.not_executed_cap.load(Ordering::Relaxed)
    }

    pub(crate) fn files_cut(&self) -> u32 {
        self.files_cut.load(Ordering::Relaxed)
    }

    /// Whether a verdict of this evaluation came from a verdict-now turn.
    pub(crate) fn rescued(&self) -> bool {
        self.rescued.load(Ordering::Relaxed)
    }

    /// Whether that rescued slot asked for content it did not get whole: a
    /// read refused, failed, cut by the wrapper's cap or of unknown
    /// completeness, a call over the per-turn cap, a rejected tool batch, or
    /// a failed answer that may have been a read.
    pub(crate) fn rescue_read_gap(&self) -> bool {
        self.rescue_read_gap.load(Ordering::Relaxed)
    }

    pub(crate) fn resolved_paths(&self) -> Vec<String> {
        self.resolved_paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

/// Tracks per-path read gaps within a single judge slot's loop. A path read
/// with a gap (truncated, refused, capped, timed out) stays gapped unless a
/// subsequent `read_file` on the same path returns whole (`truncated: Some(false)`).
#[derive(Debug, Default)]
struct ReadGapTracker {
    gapped_paths: std::collections::BTreeSet<String>,
    resolved_paths: std::collections::BTreeSet<String>,
    opaque_gap: bool,
}

impl ReadGapTracker {
    fn normalize_key(path: &str) -> String {
        let trimmed = path.trim().replace('\\', "/");
        let abs = trimmed.starts_with('/');
        let mut parts: Vec<&str> = Vec::new();
        for seg in trimmed.split('/') {
            match seg {
                "" | "." => continue,
                ".." => {
                    if let Some(last) = parts.last().copied()
                        && last != ".."
                    {
                        parts.pop();
                        continue;
                    }
                    if !abs {
                        parts.push("..");
                    }
                }
                other => parts.push(other),
            }
        }
        if abs {
            format!("/{}", parts.join("/"))
        } else {
            parts.join("/")
        }
    }

    fn mark_resolved(&mut self, path: &str) {
        let key = Self::normalize_key(path);
        if !key.is_empty() {
            self.gapped_paths.remove(&key);
            self.resolved_paths.insert(key);
        }
    }

    fn mark_gap(&mut self, path: &str) {
        let key = Self::normalize_key(path);
        if key.is_empty() {
            self.opaque_gap = true;
        } else {
            self.gapped_paths.insert(key);
        }
    }

    fn mark_opaque_gap(&mut self) {
        self.opaque_gap = true;
    }

    fn has_unresolved(&self) -> bool {
        self.opaque_gap || !self.gapped_paths.is_empty()
    }

    fn resolved_list(&self) -> Vec<String> {
        self.resolved_paths.iter().cloned().collect()
    }
}

tokio::task_local! {
    static TOOL_TALLY: Arc<JudgeToolTally>;
    static PREPARED_PROMPT_TASK: Arc<crate::judge_context::PreparedJudgePrompt>;
    static JUDGE_OBS_STORE: Arc<tokio::sync::RwLock<mw_core::observability::ObservabilityStore>>;
}

pub(crate) async fn scope_judge_context<F: Future>(
    prepared: Arc<crate::judge_context::PreparedJudgePrompt>,
    observability_store: Option<
        Arc<tokio::sync::RwLock<mw_core::observability::ObservabilityStore>>,
    >,
    future: F,
) -> F::Output {
    match observability_store {
        Some(store) => {
            PREPARED_PROMPT_TASK
                .scope(prepared, JUDGE_OBS_STORE.scope(store, future))
                .await
        }
        None => PREPARED_PROMPT_TASK.scope(prepared, future).await,
    }
}

pub(crate) async fn with_prepared_prompt<F: Future>(
    prepared: Arc<crate::judge_context::PreparedJudgePrompt>,
    future: F,
) -> F::Output {
    PREPARED_PROMPT_TASK.scope(prepared, future).await
}

pub(crate) fn current_prepared_prompt() -> Option<Arc<crate::judge_context::PreparedJudgePrompt>> {
    PREPARED_PROMPT_TASK.try_with(Arc::clone).ok()
}

pub(crate) async fn record_judge_token_usage(
    resolved: &mw_core::config::ProviderConfig,
    response_value: &Value,
) {
    let Ok(store) = JUDGE_OBS_STORE.try_with(Arc::clone) else {
        return;
    };
    let mut capture = crate::token_usage::StreamTokenUsage::from_judge_response(response_value);
    let provider = resolved
        .provider_ref
        .as_deref()
        .unwrap_or("judge")
        .to_string();
    let model = resolved.model.clone();
    let attribution = crate::token_usage::TokenUsageAttribution::new(
        Some(store),
        provider,
        model,
        &resolved.model,
    );
    capture.record_judge_once(&attribution).await;
}

/// Run one evaluation's judge with its file-tool outcomes counted into
/// `counts`. Outside this scope (standalone loops, tests) nothing is counted.
pub(crate) async fn count_tool_calls<F: Future>(
    counts: Arc<JudgeToolTally>,
    future: F,
) -> F::Output {
    TOOL_TALLY.scope(counts, future).await
}

fn note_tool_call(counter: fn(&JudgeToolTally) -> &AtomicU32) {
    let _ = TOOL_TALLY.try_with(|counts| counter(counts).fetch_add(1, Ordering::Relaxed));
}

fn note_resolved_paths(resolved: Vec<String>) {
    if resolved.is_empty() {
        return;
    }
    let _ = TOOL_TALLY.try_with(|counts| {
        let mut guard = counts
            .resolved_paths
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.extend(resolved);
    });
}

/// Record that the verdict this slot returns came from a verdict-now turn,
/// and whether the slot missed content it asked for. The pipeline caps a
/// rescued Allow on the final action, after arbitration
/// ([`crate::judge_context::cap_rescued_allow`]). Sticky for the evaluation.
/// `false` outside an evaluation's counts (standalone loops), where nobody
/// would read it: the loop then caps the Allow itself.
fn note_rescue(read_gap: bool) -> bool {
    TOOL_TALLY
        .try_with(|counts| {
            counts.rescued.store(true, Ordering::Relaxed);
            if read_gap {
                counts.rescue_read_gap.store(true, Ordering::Relaxed);
            }
        })
        .is_ok()
}

/// review #21380: whether a judge tool call left the judge without what it
/// asked for. A refusal or failure does; a file read does unless the wrapper
/// says it is whole (`truncated: Some(false)`; `None` is unknown, never
/// whole). A listing shows no file text, so a served one leaves no gap.
fn read_left_a_gap(
    request: &JudgeToolRequest,
    result: &Result<JudgeToolResponse, WrapperAccessError>,
) -> bool {
    match (request, result) {
        (_, Err(_)) => true,
        (JudgeToolRequest::ReadFile { .. }, Ok(response)) => response.truncated != Some(false),
        (JudgeToolRequest::ListDirectory { .. }, Ok(response)) => response.truncated == Some(true),
    }
}

pub const MAX_JUDGE_TURNS: u32 = 5;
/// File-tool calls executed per judge turn. Extra calls in the same turn get
/// an error result without touching the filesystem. Content volume across all
/// reads in the loop is bounded per read to `min(UI cap, remaining budget)`
/// where remaining budget is `judge.context_token_budget * 4` minus the bytes
/// already in the judge conversation (prompt plus earlier assistant and tool
/// messages, review #25258); reads past what remains are cut with
/// `truncated: Some(true)` so `read_left_a_gap` and the cut-script cap apply.
pub const MAX_JUDGE_TOOL_CALLS_PER_TURN: usize = 8;

/// Distinguishable marker for a slot skipped WITHOUT any request because it
/// is cooling down: [`run_judge_loop_with_limiter`]'s error branch matches
/// this and logs at INFO without an ErrorReport — healthy-cooldown skips are
/// expected failover behavior, not provider errors.
pub(crate) const SLOT_COOLING_MESSAGE: &str = "provider slot is cooling down";
/// A slot skipped without a request while it backs off from rate limits
/// (review #27319); its failure is recorded as the rate limit it still is.
pub(crate) const SLOT_THROTTLED_MESSAGE: &str = "judge provider rate limited (backing off)";

/// Time kept back for the verdict-now turn: a rung runs only when it leaves
/// this much, and the turn itself runs only with at least this much left.
pub(crate) const VERDICT_NOW_RESERVE: Duration = Duration::from_secs(20);
/// The least a rung is given, whatever the last request took.
const MIN_RUNG_REQUEST: Duration = Duration::from_secs(10);
/// review #21444: a late turn's reads stop this long before the verdict-now
/// reserve begins, so that turn still finds its whole reserve left.
const LATE_READ_MARGIN: Duration = Duration::from_secs(1);
/// See [`EvaluationClock::new`].
const CLOCK_SETUP_SLACK: Duration = Duration::from_secs(3);

/// The user turn of the verdict-now turn: no tools, no new reasoning, and the
/// rules unchanged (an undecided call is an ask, never an allow by default).
pub(crate) const VERDICT_NOW_PROMPT: &str = "Your previous answer gave no verdict. Stop reasoning \
and do not call tools: reply now with only the final JSON verdict in the required format, \
deciding with what you have already seen. The rules above still apply: if you cannot tell \
whether this call is authorized and safe, the action is ask, or deny when it is clearly harmful.";

/// What one evaluation may still spend on a late attempt: a budget rung after
/// the evaluation's soft deadline, or the verdict-now turn (owner 2026-11-23,
/// after-0.2.0 requests: a judge that fails gets a last turn before a "Judge
/// unavailable" Deny, and the 45 s soft deadline no longer stops a rung the
/// Timeout has room for). The room is the judge reserve R: the 45 s soft
/// deadline plus one Timeout from the evaluation's start, which a hook call
/// keeps for its judge stage (`CapacityPolicy::hook_reserve`). A late attempt
/// starts only with room left and its request is cut to what is left, so it
/// ends within R.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EvaluationClock {
    end: std::time::Instant,
    timeout: Duration,
}

impl EvaluationClock {
    /// The clock of an evaluation that started at `started`. It ends a
    /// little before R does: a hook's licence slot wait ends by its arrival
    /// plus its budget less R, and its judge call is cut at its arrival plus
    /// its budget less the hard guard's margin, so the clock keeps that margin
    /// and [`CLOCK_SETUP_SLACK`] for the judge stage's set-up (its context and
    /// disk checks) between the slot and this clock's start.
    pub(crate) fn new(started: std::time::Instant, timeout_ms: u64) -> Self {
        let timeout = Duration::from_millis(timeout_ms);
        let reserve = Duration::from_millis(mw_core::judge_driver::EVALUATION_SOFT_DEADLINE_MS)
            .saturating_add(timeout)
            .saturating_sub(crate::pipeline::capacity::HOOK_HARD_GUARD_MARGIN)
            .saturating_sub(CLOCK_SETUP_SLACK);
        Self {
            end: started
                .checked_add(reserve)
                .unwrap_or_else(|| started + Duration::from_secs(86_400)),
            timeout,
        }
    }

    /// The clock of an evaluation starting now.
    pub(crate) fn starting_now(config: &ModelWardenConfig) -> Self {
        Self::new(std::time::Instant::now(), config.judge.timeout_ms)
    }

    /// Construct an [`EvaluationClock`] clamped to an optional outer hard
    /// deadline so non-hook evaluations share one cumulative wall-clock ceiling
    /// across turns, retries, fallbacks, and self-consistency rounds
    /// (Antinomy #002 Bug #1).
    pub(crate) fn with_hard_deadline(
        started: std::time::Instant,
        timeout_ms: u64,
        hard_deadline: Option<std::time::Instant>,
    ) -> Self {
        let mut clock = Self::new(started, timeout_ms);
        if let Some(hard) = hard_deadline {
            clock.end = clock.end.min(hard);
        }
        clock
    }

    pub(crate) fn end(&self) -> std::time::Instant {
        self.end
    }

    pub(crate) fn left(&self) -> Duration {
        self.end
            .saturating_duration_since(std::time::Instant::now())
    }

    /// Bounded timeout for an ordinary turn or final turn: at most
    /// `per_turn_cap` and never past the evaluation clock's end.
    pub(crate) fn turn_timeout(&self, per_turn_cap: Duration) -> Option<Duration> {
        let left = self.left();
        (!left.is_zero()).then(|| per_turn_cap.min(left))
    }

    /// The request timeout of the next rung, after a request that took
    /// `last` gave no verdict, or `None` when no rung fits. A rung doubles
    /// the budget, so it is expected to take about twice as long; it runs
    /// only when that and the verdict-now reserve still fit, and is cut so
    /// the reserve stays.
    pub(crate) fn rung_timeout(&self, last: Duration) -> Option<Duration> {
        let left = self.left();
        let need = last
            .saturating_mul(2)
            .max(MIN_RUNG_REQUEST)
            .saturating_add(VERDICT_NOW_RESERVE);
        (left >= need).then(|| self.timeout.min(left.saturating_sub(VERDICT_NOW_RESERVE)))
    }

    /// The request timeout of the verdict-now turn, or `None` when less than
    /// [`VERDICT_NOW_RESERVE`] is left.
    pub(crate) fn verdict_now_timeout(&self) -> Option<Duration> {
        let left = self.left();
        (left >= VERDICT_NOW_RESERVE).then(|| self.timeout.min(left))
    }

    /// The request timeout of an ordinary turn after a rung (the rung
    /// answered with a tool call), or `None` when none fits. Like a rung it
    /// keeps the verdict-now reserve (review #21380).
    pub(crate) fn late_turn_timeout(&self) -> Option<Duration> {
        let left = self.left();
        (left >= MIN_RUNG_REQUEST.saturating_add(VERDICT_NOW_RESERVE))
            .then(|| self.timeout.min(left.saturating_sub(VERDICT_NOW_RESERVE)))
    }
}

/// review #21380: a late turn's sends under one absolute cutoff. The rate-limit
/// pause and resend, the OAuth refresh and resend, and the parameter resends
/// all share what is left; none starts a fresh Timeout. `None` is an ordinary
/// turn, whose every send keeps its own Timeout as before.
pub(crate) async fn within_cutoff<T>(
    cutoff: Option<std::time::Instant>,
    send: impl Future<Output = Result<T, JudgeAttemptError>>,
) -> Result<T, JudgeAttemptError> {
    match cutoff {
        None => send.await,
        Some(cutoff) => tokio::time::timeout_at(tokio::time::Instant::from_std(cutoff), send)
            .await
            .unwrap_or_else(|_| {
                Err(JudgeAttemptError::Transport(
                    "judge request timed out".to_string(),
                ))
            }),
    }
}

/// Why one provider's slot gave no verdict: the text `errors.jsonl` has always
/// carried (its `Display`), and the cause the audit row records (owner request
/// 3).
#[derive(Debug)]
pub(crate) struct SlotFailure {
    message: String,
    cause: JudgeFailureCause,
    status: Option<u16>,
    token_budget: Option<u32>,
}

impl SlotFailure {
    fn new(message: impl Into<String>, cause: JudgeFailureCause) -> Self {
        Self {
            message: message.into(),
            cause,
            status: None,
            token_budget: None,
        }
    }

    fn with_budget(mut self, budget: u32) -> Self {
        self.token_budget = Some(budget);
        self
    }

    /// A failed exchange at `budget` tokens, with today's text.
    fn from_attempt(error: &JudgeAttemptError, budget: u32) -> Self {
        let message = display_attempt_error(error);
        match error {
            JudgeAttemptError::Transport(text) => Self::new(
                message,
                crate::judge_client::transport_cause(text).unwrap_or(JudgeFailureCause::Transport),
            ),
            JudgeAttemptError::Http { status, .. } => Self {
                status: Some(*status),
                ..Self::new(message, JudgeFailureCause::HttpStatus)
            },
            // This error does not say the answer limit ended the reply.
            JudgeAttemptError::NoContent { reasoning_seen } => Self::new(
                message,
                if *reasoning_seen {
                    JudgeFailureCause::ReasoningOnly
                } else {
                    JudgeFailureCause::NoAnswer
                },
            )
            .with_budget(budget),
            // An answer that came back but holds no readable verdict was sent
            // at this budget, like an empty one (#22033, review #22156).
            JudgeAttemptError::InvalidVerdict(_) => {
                Self::new(message, JudgeFailureCause::InvalidVerdict).with_budget(budget)
            }
            JudgeAttemptError::RateLimited { .. } => {
                Self::new(message, JudgeFailureCause::RateLimited)
            }
            JudgeAttemptError::NotSent(_) => Self::new(message, JudgeFailureCause::NotSent),
        }
    }

    #[cfg(test)]
    pub(crate) fn message(&self) -> &str {
        &self.message
    }

    /// The audit row's record of this failure. The HTTP error detail was
    /// noted from the whole body at the send point (review #21289); it is taken
    /// whatever the cause, so it never names a later failure.
    fn record(
        &self,
        resolved: &mw_core::config::ProviderConfig,
        started: Option<std::time::Instant>,
    ) -> JudgeProviderFailure {
        let mut failure = crate::judge_client::provider_failure(resolved, self.cause, started);
        failure.status = self.status;
        failure.token_budget = self.token_budget;
        let detail = crate::judge_observer::take_http_error_detail();
        if self.cause == JudgeFailureCause::HttpStatus {
            failure.detail = detail;
        }
        failure
    }
}

impl std::fmt::Display for SlotFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl PartialEq<&str> for SlotFailure {
    fn eq(&self, other: &&str) -> bool {
        self.message == *other
    }
}

pub async fn run_judge_loop(
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    wrapper: &dyn WrapperClient,
) -> Option<JudgeVerdict> {
    let resolved_chain = resolve_standalone_judge_chain(config).await;
    let session_id = crate::judge_client::standalone_judge_session_id(&resolved_chain);
    run_judge_loop_with_limiter(
        None,
        &session_id,
        JudgeBudget::default_tier(crate::judge_client::standalone_judge_rate_limiter()),
        tool_call,
        heuristic,
        context,
        config,
        &resolved_chain,
        wrapper,
        None,
        None,
        &crate::judge_client::no_deadline,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_judge_loop_with_limiter(
    client: Option<&reqwest::Client>,
    session_id: &str,
    budget: JudgeBudget<'_>,
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    resolved_chain: &ResolvedJudgeChain,
    wrapper: &dyn WrapperClient,
    error_sink: Option<&Mutex<ErrorStore>>,
    salvage_source: Option<&std::sync::Mutex<Option<String>>>,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
) -> Option<JudgeVerdict> {
    run_judge_loop_with_stores(
        client,
        session_id,
        budget,
        tool_call,
        heuristic,
        context,
        config,
        resolved_chain,
        wrapper,
        error_sink,
        salvage_source,
        soft_deadline_exceeded,
        &EvaluationClock::starting_now(config),
        crate::judge_client::JudgeStores::live(),
    )
    .await
}

/// Result of the Pass-1 judge loop along with tool-gathered file/directory
/// evidence (`BUG-019-01`) and Half-Open probe state (`#002 §4B.1`).
pub(crate) struct JudgeLoopOutcome {
    pub(crate) verdict: Option<JudgeVerdict>,
    #[allow(dead_code)]
    pub(crate) gathered_evidence: Vec<(String, String, bool)>,
    #[allow(dead_code)]
    pub(crate) used_half_open_probe: bool,
}

/// [`run_judge_loop_with_limiter`] reading and writing the given learned and
/// cooldown stores (see [`crate::judge_client::JudgeStores`]); `clock` bounds
/// the evaluation's cumulative wall-clock budget.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_judge_loop_with_stores(
    client: Option<&reqwest::Client>,
    session_id: &str,
    budget: JudgeBudget<'_>,
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    resolved_chain: &ResolvedJudgeChain,
    wrapper: &dyn WrapperClient,
    error_sink: Option<&Mutex<ErrorStore>>,
    salvage_source: Option<&std::sync::Mutex<Option<String>>>,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
    clock: &EvaluationClock,
    stores: crate::judge_client::JudgeStores<'_>,
) -> Option<JudgeVerdict> {
    run_judge_loop_with_evidence(
        client,
        session_id,
        budget,
        tool_call,
        heuristic,
        context,
        config,
        resolved_chain,
        wrapper,
        error_sink,
        salvage_source,
        soft_deadline_exceeded,
        clock,
        stores,
    )
    .await
    .verdict
}

/// Same as [`run_judge_loop_with_stores`], additionally returning whether the
/// winning verdict came from a single-flight Half-Open recovery probe (so the
/// caller suppresses `self_consistency` rounds per Antinomy #002 §4B.1).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_judge_loop_with_stores_tracked_with_clock(
    client: Option<&reqwest::Client>,
    session_id: &str,
    budget: JudgeBudget<'_>,
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    resolved_chain: &ResolvedJudgeChain,
    wrapper: &dyn WrapperClient,
    error_sink: Option<&Mutex<ErrorStore>>,
    salvage_source: Option<&std::sync::Mutex<Option<String>>>,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
    clock: &EvaluationClock,
    stores: crate::judge_client::JudgeStores<'_>,
    now_fn: &(dyn Fn() -> i64 + Send + Sync),
) -> (Option<JudgeVerdict>, bool) {
    let outcome = run_judge_loop_with_evidence_and_clock(
        client,
        session_id,
        budget,
        tool_call,
        heuristic,
        context,
        config,
        resolved_chain,
        wrapper,
        error_sink,
        salvage_source,
        soft_deadline_exceeded,
        clock,
        stores,
        now_fn,
    )
    .await;
    (outcome.verdict, outcome.used_half_open_probe)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_judge_loop_with_evidence(
    client: Option<&reqwest::Client>,
    session_id: &str,
    budget: JudgeBudget<'_>,
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    resolved_chain: &ResolvedJudgeChain,
    wrapper: &dyn WrapperClient,
    error_sink: Option<&Mutex<ErrorStore>>,
    salvage_source: Option<&std::sync::Mutex<Option<String>>>,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
    clock: &EvaluationClock,
    stores: crate::judge_client::JudgeStores<'_>,
) -> JudgeLoopOutcome {
    run_judge_loop_with_evidence_and_clock(
        client,
        session_id,
        budget,
        tool_call,
        heuristic,
        context,
        config,
        resolved_chain,
        wrapper,
        error_sink,
        salvage_source,
        soft_deadline_exceeded,
        clock,
        stores,
        &crate::response::current_unix_time,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_judge_loop_with_evidence_and_clock(
    client: Option<&reqwest::Client>,
    session_id: &str,
    budget: JudgeBudget<'_>,
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    resolved_chain: &ResolvedJudgeChain,
    wrapper: &dyn WrapperClient,
    error_sink: Option<&Mutex<ErrorStore>>,
    salvage_source: Option<&std::sync::Mutex<Option<String>>>,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
    clock: &EvaluationClock,
    stores: crate::judge_client::JudgeStores<'_>,
    now_fn: &(dyn Fn() -> i64 + Send + Sync),
) -> JudgeLoopOutcome {
    // Noted first, so a chain with no enabled slot reads "none in play".
    crate::judge_client::note_chain_in_play(resolved_chain, config);
    if resolved_chain.is_empty()
        || clock.left().is_zero()
        || !crate::judge_client::take_judge_budget(session_id, budget, config, error_sink)
    {
        return JudgeLoopOutcome {
            verdict: None,
            gathered_evidence: Vec::new(),
            used_half_open_probe: false,
        };
    }

    use mw_core::judge_cooldown::{BreakerPolicy, ChainSlot, SlotCircuitState};
    let chain_keys: Vec<(String, String, String)> = resolved_chain
        .iter()
        .enumerate()
        .map(|(index, slot)| match slot {
            Ok(resolved) => (
                resolved.endpoint.clone(),
                resolved.model.clone(),
                resolved.judge_account_scope(),
            ),
            Err(_) => (
                format!("unresolved-slot-{index}"),
                String::new(),
                String::new(),
            ),
        })
        .collect();
    let breaker_policy = BreakerPolicy::from_on_error(&config.on_error);
    let chain_plan = stores.cooldown.plan_judge_call_scoped_with_policy(
        &chain_keys,
        now_fn(),
        config.judge.fallback_on_error,
        breaker_policy,
    );
    let mut pending_plan: std::collections::VecDeque<ChainSlot> =
        chain_plan.iter().copied().collect();
    let mut attempted_plan: Vec<ChainSlot> = Vec::with_capacity(chain_plan.len());
    let mut rechecked_expired = false;
    while let Some(slot_entry) = pending_plan.pop_front() {
        let ChainSlot {
            index,
            ignore_cooling,
        } = slot_entry;
        if clock.left().is_zero() {
            break;
        }
        attempted_plan.push(slot_entry);
        let resolved = match &resolved_chain[index] {
            Ok(resolved) => resolved,
            Err(error) => {
                tracing::warn!(
                    slot = index,
                    error = %error,
                    "judge provider reference unresolved — skipping slot"
                );
                crate::judge_client::record_judge_attempt_warning(
                    error_sink,
                    &format!("slot-{index}"),
                    "provider_resolution",
                    format!("Judge provider slot {index} could not be resolved: {error}"),
                );
                crate::judge_observer::note_provider_failure(JudgeProviderFailure::new(
                    &format!("slot-{index}"),
                    "",
                    JudgeFailureCause::Unresolved,
                ));
                continue;
            }
        };
        if let Err(error) = crate::judge_client::validate_judge_endpoint(&resolved.endpoint) {
            tracing::warn!(
                provider = %resolved.model,
                error = %error,
                "judge provider endpoint rejected"
            );
            crate::judge_client::record_judge_attempt_warning(
                error_sink,
                &resolved.model,
                "endpoint_validation",
                format!(
                    "Judge provider '{}' endpoint was rejected: {error}",
                    resolved.model
                ),
            );
            crate::judge_observer::note_provider_failure(crate::judge_client::provider_failure(
                resolved,
                JudgeFailureCause::EndpointRejected,
                None,
            ));
            continue;
        }
        if !mw_core::judge_core::judge_wire_supported(&resolved.format, &resolved.endpoint) {
            let reason = format!(
                "format {} has no judge wire the runtime can run",
                resolved.format.as_wire_format()
            );
            tracing::warn!(
                provider = %resolved.model,
                reason = %reason,
                "judge provider wire unsupported — skipping slot"
            );
            crate::judge_client::record_judge_attempt_warning(
                error_sink,
                &resolved.model,
                "wire_format",
                format!("Judge provider '{}' was skipped: {reason}", resolved.model),
            );
            crate::judge_observer::note_provider_failure(crate::judge_client::provider_failure(
                resolved,
                JudgeFailureCause::WireUnsupported,
                None,
            ));
            continue;
        }

        // An error body an earlier attempt noted without a failure record
        // (a retried 429, an OAuth resend) never names this provider.
        crate::judge_observer::take_http_error_detail();
        let started = std::time::Instant::now();
        let mut used_half_open_probe = false;
        match Box::pin(run_loop_with_provider_tracked_with_clock(
            stores.learned,
            stores.cooldown,
            soft_deadline_exceeded,
            clock,
            client,
            tool_call,
            heuristic,
            context,
            config,
            resolved,
            wrapper,
            salvage_source,
            ignore_cooling,
            now_fn,
            &mut used_half_open_probe,
        ))
        .await
        {
            Ok(Some((verdict, gathered_evidence))) => {
                crate::judge_observer::note_completed_verdict();
                return JudgeLoopOutcome {
                    verdict: Some(verdict),
                    gathered_evidence,
                    used_half_open_probe,
                };
            }
            Ok(None) => {}
            Err(error) => {
                // Cooldown/throttle skips are expected failover behavior — never
                // an ErrorReport and never re-appended to the tail (Antinomy #002 Bug #3).
                if error == SLOT_COOLING_MESSAGE || error == SLOT_THROTTLED_MESSAGE {
                    tracing::info!(
                        provider = %resolved.model,
                        throttled = (error == SLOT_THROTTLED_MESSAGE),
                        "judge provider skipped while circuit open or backing off"
                    );
                    crate::judge_observer::note_provider_failure(error.record(resolved, None));
                } else {
                    crate::judge_observer::note_provider_failure(
                        error.record(resolved, Some(started)),
                    );
                    tracing::warn!(
                        provider = %resolved.model,
                        error = %error,
                        "multi-turn judge provider failed"
                    );
                    crate::judge_client::record_judge_attempt_warning(
                        error_sink,
                        &resolved.model,
                        "multi_turn_provider_attempt",
                        format!(
                            "Multi-turn judge provider '{}' failed: {error}",
                            resolved.model
                        ),
                    );
                }
            }
        }
        // Re-check omitted in-play backup slots after elapsed failover time so
        // any backup whose cooldown expired mid-call is tried (Antinomy #002 review #2).
        if pending_plan.is_empty()
            && !rechecked_expired
            && config.judge.fallback_on_error
            && !chain_plan.is_empty()
            && !clock.left().is_zero()
        {
            rechecked_expired = true;
            let late_now = now_fn();
            for (idx, candidate) in resolved_chain.iter().enumerate() {
                if attempted_plan.iter().any(|slot| slot.index == idx) {
                    continue;
                }
                let Ok(candidate) = candidate else {
                    continue;
                };
                if matches!(
                    stores.cooldown.circuit_state_scoped(
                        &candidate.endpoint,
                        &candidate.model,
                        &candidate.judge_account_scope(),
                        late_now,
                    ),
                    SlotCircuitState::Closed | SlotCircuitState::HalfOpenReady { .. }
                ) {
                    pending_plan.push_back(ChainSlot {
                        index: idx,
                        ignore_cooling: false,
                    });
                }
            }
        }
    }

    crate::judge_client::note_slots_left_out(
        resolved_chain,
        &attempted_plan,
        config.judge.fallback_on_error,
        stores.cooldown,
        now_fn(),
    );
    JudgeLoopOutcome {
        verdict: None,
        gathered_evidence: Vec::new(),
        used_half_open_probe: false,
    }
}

struct RescueState {
    reason: String,
    /// True when rescue was entered without a provider health failure
    /// (`refuses_the_budget`, `late_turn_timeout == None`, or an unrun rung on
    /// the last turn): failure of the rescue turn due to no verdict must NOT
    /// doom a healthy slot (Antinomy #002 Bug #5).
    no_doom: bool,
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn run_loop_with_provider(
    learned: &mw_core::judge_learning::JudgeLearnedStore,
    cooldown: &mw_core::judge_cooldown::JudgeCooldownStore,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
    clock: &EvaluationClock,
    client: Option<&reqwest::Client>,
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    resolved: &mw_core::config::ProviderConfig,
    wrapper: &dyn WrapperClient,
    salvage_source: Option<&std::sync::Mutex<Option<String>>>,
    ignore_cooling: bool,
    now_unix: i64,
) -> Result<Option<(JudgeVerdict, Vec<(String, String, bool)>)>, SlotFailure> {
    let mut used_half_open_probe = false;
    Box::pin(run_loop_with_provider_tracked_with_clock(
        learned,
        cooldown,
        soft_deadline_exceeded,
        clock,
        client,
        tool_call,
        heuristic,
        context,
        config,
        resolved,
        wrapper,
        salvage_source,
        ignore_cooling,
        &move || now_unix,
        &mut used_half_open_probe,
    ))
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_loop_with_provider_tracked_with_clock(
    learned: &mw_core::judge_learning::JudgeLearnedStore,
    cooldown: &mw_core::judge_cooldown::JudgeCooldownStore,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
    clock: &EvaluationClock,
    client: Option<&reqwest::Client>,
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    resolved: &mw_core::config::ProviderConfig,
    wrapper: &dyn WrapperClient,
    salvage_source: Option<&std::sync::Mutex<Option<String>>>,
    ignore_cooling: bool,
    now_fn: &(dyn Fn() -> i64 + Send + Sync),
    used_half_open_probe: &mut bool,
) -> Result<Option<(JudgeVerdict, Vec<(String, String, bool)>)>, SlotFailure> {
    use mw_core::judge_cooldown::{HALF_OPEN_PROBE_MAX_TIMEOUT_MS, SlotAcquisition};
    let start_now = now_fn();
    let account_scope = resolved.judge_account_scope();
    // Per-slot circuit breaker & RAII Drop-safe single-flight Half-Open gate
    // (Antinomy #002 Bug #3), isolated per `(endpoint, model, account_scope)`.
    let (_half_open_permit, is_half_open_probe) = match cooldown.try_acquire_slot_scoped(
        &resolved.endpoint,
        &resolved.model,
        &account_scope,
        start_now,
        ignore_cooling,
    ) {
        SlotAcquisition::Proceed => (None, false),
        SlotAcquisition::HalfOpenProbe(permit) => (Some(permit), true),
        SlotAcquisition::Skip {
            throttled: true, ..
        } => {
            return Err(SlotFailure::new(
                SLOT_THROTTLED_MESSAGE,
                JudgeFailureCause::RateLimited,
            ));
        }
        SlotAcquisition::Skip {
            throttled: false, ..
        } => {
            return Err(SlotFailure::new(
                SLOT_COOLING_MESSAGE,
                JudgeFailureCause::Cooling,
            ));
        }
    };
    *used_half_open_probe = is_half_open_probe;

    // Sticky in-slot budget ladder (plan T7): escalation replaces the
    // corrective-nudge path on reasoning-exhaustion turns and stays for the
    // remainder of the slot.
    let slot_max_tokens = resolved
        .judge_parameters
        .as_ref()
        .and_then(|params| params.max_tokens)
        .unwrap_or(config.judge.max_tokens);
    let mut ladder =
        mw_core::judge_driver::BudgetLadder::new(mw_core::judge_driver::initial_budget(
            learned,
            &resolved.endpoint,
            &resolved.model,
            slot_max_tokens,
            start_now,
        ));

    // Downward re-probe seeding (plan T7 amendment): when the streak
    // milestone fires, the FIRST request of this attempt uses the config
    // default; a no-content outcome falls back to the learned budget while
    // a verdict min-ratchets the stored fact downward.
    let mut re_probe_override = mw_core::judge_driver::should_re_probe(
        learned,
        &resolved.endpoint,
        &resolved.model,
        slot_max_tokens,
        start_now,
    )
    .then_some(slot_max_tokens);

    let mut transcript = initial_transcript(tool_call, heuristic, context, config, resolved);
    // Half-Open probes use bounded timeout `min(timeout_ms, 15s)` and `max_retries = 0`.
    let full_timeout = Duration::from_millis(if is_half_open_probe {
        config.judge.timeout_ms.min(HALF_OPEN_PROBE_MAX_TIMEOUT_MS)
    } else {
        config.judge.timeout_ms
    });
    let turn_attempts = if is_half_open_probe {
        1
    } else {
        attempts_from_config(config)
    };
    // A rung's request: its own (cut) timeout and the budget it climbed from.
    let mut rung: Option<(Duration, u32)> = None;
    let mut rescue: Option<RescueState> = None;
    // A judge file read this slot asked for and did not get (refused, failed
    // or over the per-turn cap): tracked both per-path and cumulatively across
    // normal and rescue turns (BUG-019-02).
    let mut read_missed = false;
    let mut read_gaps = ReadGapTracker::default();
    let mut gathered_evidence: Vec<(String, String, bool)> = Vec::new();
    // Set once a rung is planned: from then on every turn keeps to the
    // evaluation's clock, under one absolute cutoff (review #21380).
    let mut late = false;
    // Antinomy #002 Bug #2: cap corrective nudges on valid-JSON non-verdict
    // prose to at most 1 per slot instead of burning 6 identical billed POSTs.
    let mut prose_nudges = 0u32;

    for turn_idx in 0..MAX_JUDGE_TURNS {
        let probe_budget = re_probe_override.take();
        let request_budget = probe_budget.unwrap_or(ladder.current);
        let this_rung = rung.take();
        // Antinomy #002 Bug #1 + BUG-019-07: EVERY turn (ordinary AND late) runs
        // under one bounded deadline clamped to EvaluationClock while keeping
        // VERDICT_NOW_RESERVE for non-initial ordinary turns.
        let (turn_timeout, is_late_read_bounded) = match (this_rung, late) {
            (Some((timeout, _)), _) => (timeout.min(full_timeout), true),
            (None, true) => match clock.late_turn_timeout() {
                Some(timeout) => (timeout.min(full_timeout), true),
                None => {
                    rescue = Some(RescueState {
                        reason: format!(
                            "no judge verdict at {} token budget, and no time left for another turn",
                            ladder.current
                        ),
                        no_doom: true,
                    });
                    break;
                }
            },
            (None, false) => {
                let left = clock.left();
                if turn_idx > 0 && left <= VERDICT_NOW_RESERVE {
                    rescue = Some(RescueState {
                        reason: format!(
                            "no judge verdict at {} token budget, leaving reserve for a final verdict-now turn",
                            ladder.current
                        ),
                        no_doom: true,
                    });
                    break;
                }
                let avail = if turn_idx == 0 {
                    left
                } else {
                    left.saturating_sub(VERDICT_NOW_RESERVE)
                };
                if avail.is_zero() {
                    rescue = Some(RescueState {
                        reason: format!(
                            "no judge verdict at {} token budget, and no time left for another turn",
                            ladder.current
                        ),
                        no_doom: true,
                    });
                    break;
                }
                (full_timeout.min(avail), false)
            }
        };
        let sent = std::time::Instant::now();
        let turn_deadline = clock.end().min(sent + turn_timeout);
        let response = match within_cutoff(
            Some(turn_deadline),
            call_single_judge_with_retries(
                learned,
                now_fn,
                client,
                resolved,
                config,
                &transcript,
                true,
                request_budget,
                turn_deadline,
                turn_attempts,
                soft_deadline_exceeded,
            ),
        )
        .await
        {
            Ok(response) => response,
            Err(error) => {
                if let Some((_, from)) = this_rung
                    && refuses_the_budget(&error)
                {
                    // The provider refused the rung's budget, not the call:
                    // no cooldown; back to the last budget it took.
                    ladder.current = from;
                    ladder.rungs_left = 0;
                    rescue = Some(RescueState {
                        reason: format!(
                            "no judge verdict at {from} token budget, and {} was refused ({})",
                            request_budget,
                            display_attempt_error(&error)
                        ),
                        no_doom: true,
                    });
                    break;
                }
                // Antinomy #002 Bug #6: only attempt a tool-less VERDICT_NOW
                // rescue on HTTP 500/502 when the transcript already carries
                // prior tool turns (`transcript.len() > 2`). On turn 0 with
                // zero tool reads, fail over immediately like 503/504/529.
                if is_failed_answer(&error) && transcript.len() > 2 {
                    if let Some((_, from)) = this_rung {
                        ladder.current = from;
                    }
                    // The failed answer may have been a read the judge asked
                    // for ("incomplete function block"); it never got it, so
                    // an Allow becomes an Ask (review #21293, rule 5).
                    read_missed = true;
                    read_gaps.mark_opaque_gap();
                    rescue = Some(RescueState {
                        reason: display_attempt_error(&error),
                        no_doom: false,
                    });
                    break;
                }
                return Err(send_failure(
                    learned,
                    cooldown,
                    resolved,
                    now_fn(),
                    &error,
                    request_budget,
                ));
            }
        };
        let done_now = now_fn();
        let last_request = sent.elapsed();
        let unserved_call = mw_core::judge_core::response_carries_tool_calls(&response);
        match mw_core::judge_driver::classify_exchange(&response) {
            mw_core::judge_driver::ExchangeClassification::Verdict { verdict, salvaged } => {
                // Record the budget ACTUALLY sent for this turn (`request_budget`
                // differs from `ladder.current` on a successful downward
                // re-probe) so the learned fact min-ratchets toward smaller
                // working budgets across multi-turn evaluations.
                learned.record_success(
                    &resolved.endpoint,
                    &resolved.model,
                    request_budget,
                    done_now,
                );
                cooldown.record_success_scoped(&resolved.endpoint, &resolved.model, &account_scope);
                if salvaged {
                    learned.mark_reasoning_model(&resolved.endpoint, &resolved.model, done_now);
                    note_salvage_source(&Some("reasoning_salvage".to_string()), salvage_source);
                }
                // Normal turns keep the judge's own verdict; ReadGapTracker
                // stays active for rescue turns and resolved-path clearing.
                note_resolved_paths(read_gaps.resolved_list());
                return Ok(Some((verdict, gathered_evidence)));
            }
            mw_core::judge_driver::ExchangeClassification::ToolCall(mut turn) => {
                if !turn.calls.is_empty() {
                    let mut tool_requests = parse_tool_requests(&turn);
                    // R9-A2-04: drop over-cap tool calls BEFORE pushing either
                    // the assistant turn's matching entries or any `tool_result`
                    // into the transcript, preventing transcript flooding while
                    // preserving provider `call_id` pairing.
                    if tool_requests.len() > MAX_JUDGE_TOOL_CALLS_PER_TURN {
                        let dropped = tool_requests.len() - MAX_JUDGE_TOOL_CALLS_PER_TURN;
                        tool_requests.truncate(MAX_JUDGE_TOOL_CALLS_PER_TURN);
                        let kept_ids: std::collections::HashSet<&str> =
                            tool_requests.iter().map(|c| c.id.as_str()).collect();
                        if let Some(serde_json::Value::Array(calls)) =
                            turn.assistant.tool_calls.as_mut()
                        {
                            calls.retain(|item| {
                                item.get("id")
                                    .and_then(serde_json::Value::as_str)
                                    .is_some_and(|id| kept_ids.contains(id))
                            });
                        }
                        if let Some(output) = turn.assistant.responses_output.as_mut() {
                            output.retain(|item| {
                                if item.get("type").and_then(serde_json::Value::as_str)
                                    == Some("function_call")
                                {
                                    item.get("call_id")
                                        .and_then(serde_json::Value::as_str)
                                        .is_some_and(|id| kept_ids.contains(id))
                                } else {
                                    true
                                }
                            });
                        }
                        read_missed = true;
                        read_gaps.mark_opaque_gap();
                        for _ in 0..dropped {
                            note_tool_call(|tally| &tally.not_executed_cap);
                        }
                    }
                    transcript.push(JudgeMessage::from_wire(turn.assistant));
                    let cutoff = is_late_read_bounded.then(|| {
                        tokio::time::Instant::now()
                            + clock
                                .left()
                                .saturating_sub(VERDICT_NOW_RESERVE + LATE_READ_MARGIN)
                    });
                    for (position, parsed_call) in tool_requests.into_iter().enumerate() {
                        let tool_request = match parsed_call.outcome {
                            Ok(request) => request,
                            Err(err_msg) => {
                                // Per-item validation (`BUG-019-15`): reject only the
                                // malformed/unsupported sibling with a gap marker so
                                // valid sibling `read_file`/`list_directory` calls
                                // still execute and preserve tool_call_id pairing.
                                read_missed = true;
                                read_gaps.mark_opaque_gap();
                                note_tool_call(|counts| &counts.refused);
                                let err_text = render_tool_error(&err_msg);
                                transcript
                                    .push(JudgeMessage::tool_result(&parsed_call.id, &err_text));
                                continue;
                            }
                        };
                        let rendered = if position < MAX_JUDGE_TOOL_CALLS_PER_TURN {
                            let remaining_bytes =
                                judge_tool_read_remaining_bytes(config, &transcript);
                            let read = || {
                                execute_judge_tool_with_budget(
                                    &tool_request,
                                    config,
                                    wrapper,
                                    Some(remaining_bytes),
                                )
                            };
                            let result = match cutoff {
                                Some(at) if tokio::time::Instant::now() >= at => None,
                                Some(at) => tokio::time::timeout_at(at, read())
                                    .await
                                    .ok()
                                    .filter(|_| tokio::time::Instant::now() < at),
                                None => Some(read().await),
                            };
                            match result {
                                Some(result) => {
                                    note_tool_call(if result.is_ok() {
                                        |counts| &counts.served
                                    } else {
                                        |counts| &counts.refused
                                    });
                                    if matches!(
                                        (&tool_request, &result),
                                        (JudgeToolRequest::ReadFile { .. }, Ok(response))
                                            if response.truncated == Some(true)
                                    ) {
                                        note_tool_call(|counts| &counts.files_cut);
                                    }
                                    let (rendered_text, render_clipped) =
                                        render_tool_result_bounded(
                                            result.as_ref(),
                                            Some(remaining_bytes),
                                        );
                                    let gap =
                                        read_left_a_gap(&tool_request, &result) || render_clipped;
                                    read_missed |= gap;
                                    match &tool_request {
                                        JudgeToolRequest::ReadFile { path } => {
                                            if !gap
                                                && let Ok(resp) = &result
                                                && !crate::judge_files::is_unavailable(
                                                    &resp.content,
                                                )
                                            {
                                                read_gaps.mark_resolved(path);
                                                gathered_evidence.push((
                                                    path.clone(),
                                                    resp.content.clone(),
                                                    true,
                                                ));
                                            } else {
                                                read_gaps.mark_gap(path);
                                                if let Ok(resp) = &result {
                                                    gathered_evidence.push((
                                                        path.clone(),
                                                        resp.content.clone(),
                                                        false,
                                                    ));
                                                }
                                            }
                                        }
                                        JudgeToolRequest::ListDirectory { path } => {
                                            if !gap && let Ok(resp) = &result {
                                                gathered_evidence.push((
                                                    format!("list_directory:{path}"),
                                                    resp.content.clone(),
                                                    true,
                                                ));
                                            } else {
                                                read_gaps.mark_opaque_gap();
                                            }
                                        }
                                    }
                                    rendered_text
                                }
                                None => {
                                    read_missed = true;
                                    if let JudgeToolRequest::ReadFile { path } = &tool_request {
                                        read_gaps.mark_gap(path);
                                    } else {
                                        read_gaps.mark_opaque_gap();
                                    }
                                    note_tool_call(|counts| &counts.refused);
                                    "ERROR: not executed: no time was left in this turn".to_string()
                                }
                            }
                        } else {
                            read_missed = true;
                            if let JudgeToolRequest::ReadFile { path } = &tool_request {
                                read_gaps.mark_gap(path);
                            } else {
                                read_gaps.mark_opaque_gap();
                            }
                            note_tool_call(|counts| &counts.not_executed_cap);
                            format!(
                                "ERROR: not executed: at most {MAX_JUDGE_TOOL_CALLS_PER_TURN} \
                                 tool calls are run per turn"
                            )
                        };
                        transcript.push(JudgeMessage::tool_result(&parsed_call.id, &rendered));
                    }
                } else {
                    // Empty batch (defensive): treat as rejected turn.
                    read_missed = true;
                    read_gaps.mark_opaque_gap();
                    transcript.push(JudgeMessage::user(
                        "Respond with either a supported tool call or the final JSON verdict only.",
                    ));
                }
            }
            empty @ (mw_core::judge_driver::ExchangeClassification::NoContentReasoning(_)
            | mw_core::judge_driver::ExchangeClassification::EmptyContent) => {
                let reasoning_seen = matches!(
                    empty,
                    mw_core::judge_driver::ExchangeClassification::NoContentReasoning(_)
                );
                read_missed |= unserved_call;
                if unserved_call {
                    read_gaps.mark_opaque_gap();
                }
                if probe_budget.is_some() {
                    ladder.current = ladder.base;
                    continue;
                }
                if let Some(timeout) = clock.rung_timeout(last_request) {
                    let from = ladder.current;
                    if ladder
                        .escalate_up_to(mw_core::judge_core::MAX_ESCALATED_JUDGE_BUDGET)
                        .is_some()
                    {
                        rung = Some((timeout, from));
                        late = true;
                        continue;
                    }
                }
                rescue = Some(RescueState {
                    reason: format!(
                        "no judge verdict at {} token budget{}",
                        ladder.current,
                        if reasoning_seen {
                            " (it answered with reasoning only)"
                        } else {
                            ""
                        }
                    ),
                    no_doom: false,
                });
                break;
            }
            mw_core::judge_driver::ExchangeClassification::Failed(error) => {
                if let JudgeAttemptError::RateLimited { retry_after_secs } = error {
                    // Deliberate exemption: throttling never dooms a slot. It
                    // backs the slot off instead (review #27319).
                    cooldown.record_rate_limited_scoped(
                        &resolved.endpoint,
                        &resolved.model,
                        &account_scope,
                        done_now,
                        retry_after_secs,
                    );
                    return Err(SlotFailure::new(
                        "judge provider rate limited",
                        JudgeFailureCause::RateLimited,
                    ));
                }
                if let JudgeAttemptError::InvalidVerdict(ref message) = error {
                    // Antinomy #002 Bug #2: cap corrective nudges on valid-JSON
                    // prose / formatting / rejected-tool-envelope replies to at
                    // most ONE (stopping the 6x billed POST loop), while
                    // failing over immediately on non-recoverable refusals,
                    // content filters, in-band error envelopes, incomplete
                    // replies, or any second InvalidVerdict — without tripping
                    // the slot breaker (prompt-local failures never doom a slot).
                    if !is_non_recoverable_invalid_verdict(message)
                        && prose_nudges < 1
                        && !soft_deadline_exceeded()
                        && !clock.left().is_zero()
                    {
                        prose_nudges += 1;
                        read_missed |= unserved_call;
                        if unserved_call {
                            read_gaps.mark_opaque_gap();
                        }
                        transcript.push(JudgeMessage::user(
                            "Respond with either a supported tool call or the final JSON verdict only.",
                        ));
                        continue;
                    }
                    return Err(SlotFailure::from_attempt(&error, request_budget));
                }
                if error.counts_toward_slot_doom() {
                    mw_core::judge_driver::record_attempt_failure_scoped(
                        learned,
                        cooldown,
                        &resolved.endpoint,
                        &resolved.model,
                        &account_scope,
                        &error,
                        done_now,
                    );
                }
                return Err(SlotFailure::from_attempt(&error, request_budget));
            }
        }
    }

    if let Some((_, from)) = rung.take() {
        ladder.current = from;
        rescue.get_or_insert_with(|| RescueState {
            reason: format!(
                "no judge verdict at {from} token budget, and no turn left for a larger one"
            ),
            no_doom: true,
        });
    }
    const FINAL_PROMPT: &str = "Provide your final verdict now in the required JSON format.";
    let (prompt, final_timeout) = match &rescue {
        // Bound even non-late FINAL_PROMPT turns to EvaluationClock (`BUG-019-07`)
        // without dooming healthy providers on NoTimeLeft (`Antinomy #002 Bug #5`).
        None if !late => match clock.turn_timeout(full_timeout) {
            Some(timeout) => (FINAL_PROMPT, timeout),
            None => {
                // Antinomy #002 Bug #5: NEVER doom a healthy provider on NoTimeLeft!
                return Err(SlotFailure::new(
                    format!(
                        "no judge verdict at {} token budget after its last turn, and no time \
                         left for a final turn",
                        ladder.current
                    ),
                    JudgeFailureCause::NoTimeLeft,
                )
                .with_budget(ladder.current));
            }
        },
        // After a rung, even the turns running out keep to the clock: no
        // full Timeout after a rung's cut one (review #21380).
        None => match clock.verdict_now_timeout() {
            Some(timeout) => (FINAL_PROMPT, timeout.min(full_timeout)),
            None => {
                // Antinomy #002 Bug #5: NEVER doom a healthy provider on NoTimeLeft!
                return Err(SlotFailure::new(
                    format!(
                        "no judge verdict at {} token budget after its last turn, and no time \
                         left for a final turn",
                        ladder.current
                    ),
                    JudgeFailureCause::NoTimeLeft,
                )
                .with_budget(ladder.current));
            }
        },
        Some(rescue_state) => match clock.verdict_now_timeout() {
            Some(timeout) => (VERDICT_NOW_PROMPT, timeout.min(full_timeout)),
            None => {
                // Antinomy #002 Bug #5: NEVER doom a healthy provider on NoTimeLeft!
                return Err(SlotFailure::new(
                    format!(
                        "{}; no time left for a final verdict-now turn",
                        rescue_state.reason
                    ),
                    JudgeFailureCause::NoTimeLeft,
                )
                .with_budget(ladder.current));
            }
        },
    };
    transcript.push(JudgeMessage::user(prompt));
    let final_deadline = clock.end().min(std::time::Instant::now() + final_timeout);
    let response = within_cutoff(
        Some(final_deadline),
        call_single_judge_with_retries(
            learned,
            now_fn,
            client,
            resolved,
            config,
            &transcript,
            false,
            ladder.current,
            final_deadline,
            turn_attempts,
            soft_deadline_exceeded,
        ),
    )
    .await;
    let final_done_now = now_fn();
    let response = match (response, &rescue) {
        (Ok(response), _) => response,
        (Err(error), None) => {
            return Err(send_failure(
                learned,
                cooldown,
                resolved,
                final_done_now,
                &error,
                ladder.current,
            ));
        }
        (Err(error), Some(rescue_state)) => {
            // Antinomy #002 Bug #5: `send_failure` already records throttle on
            // `RateLimited`, records nothing on `NotSent`/`InvalidVerdict`/4xx,
            // and records doom ONLY on genuine provider health failures. Never
            // invert `RateLimited | NotSent` into `record_terminal_failure`,
            // and never doom a slot whose rescue came from `no_doom` unless
            // this rescue exchange itself suffered a provider health failure.
            let failure = send_failure(
                learned,
                cooldown,
                resolved,
                final_done_now,
                &error,
                ladder.current,
            );
            if matches!(error, JudgeAttemptError::NotSent(_)) {
                return Err(failure);
            }
            return Err(SlotFailure {
                message: format!(
                    "{}; the final verdict-now turn failed too: {}",
                    rescue_state.reason, failure.message
                ),
                ..failure
            });
        }
    };
    let classification = mw_core::judge_driver::classify_exchange(&response);
    match (classification, &rescue) {
        (mw_core::judge_driver::ExchangeClassification::Verdict { verdict, salvaged }, None) => {
            learned.record_success(
                &resolved.endpoint,
                &resolved.model,
                ladder.current,
                final_done_now,
            );
            cooldown.record_success_scoped(&resolved.endpoint, &resolved.model, &account_scope);
            if salvaged {
                learned.mark_reasoning_model(&resolved.endpoint, &resolved.model, final_done_now);
                note_salvage_source(&Some("reasoning_salvage".to_string()), salvage_source);
            }
            note_resolved_paths(read_gaps.resolved_list());
            Ok(Some((verdict, gathered_evidence)))
        }
        (
            mw_core::judge_driver::ExchangeClassification::Verdict {
                mut verdict,
                salvaged,
            },
            Some(_),
        ) => {
            // Antinomy #002 Bug #6: a clean rescue verdict proves the slot is
            // alive and clears its doom streak / closes Half-Open, while still
            // not ratcheting the learned token budget.
            cooldown.record_success_scoped(&resolved.endpoint, &resolved.model, &account_scope);
            if salvaged {
                learned.mark_reasoning_model(&resolved.endpoint, &resolved.model, final_done_now);
            }
            note_salvage_source(&Some("verdict_now_turn".to_string()), salvage_source);
            note_resolved_paths(read_gaps.resolved_list());
            // review #21293: a rescue never allows on less than rule 5 needs.
            // In an evaluation the pipeline caps its Allow on the final
            // action, after arbitration, from this slot's reads and the
            // prompt the judge was given (review #21380). A standalone loop
            // has no such reader, so it caps here: it fails closed.
            let shape = current_prepared_prompt()
                .map(|p| p.shape.clone())
                .unwrap_or_else(|| {
                    crate::judge_context::prompt_shape(tool_call, heuristic, context, config)
                });
            if !note_rescue(read_missed || read_gaps.has_unresolved())
                && (read_missed
                    || read_gaps.has_unresolved()
                    || crate::judge_context::prompt_leaves_a_gap(&shape, context))
            {
                crate::judge_context::cap_rescued_allow(&mut verdict);
            }
            Ok(Some((verdict, gathered_evidence)))
        }
        (other, rescue) => {
            // Antinomy #002 Bug #3 & #5: only record doom on budget/empty
            // exhaustion when rescue was NOT entered from a non-doom cause
            // (`refuses_the_budget`, `late_turn_timeout == None`, etc.). Never
            // doom on prompt-local `InvalidVerdict`.
            let rescue_allows_doom = rescue.as_ref().is_none_or(|state| !state.no_doom);
            let exhaustion_failure = matches!(
                other,
                mw_core::judge_driver::ExchangeClassification::NoContentReasoning(_)
                    | mw_core::judge_driver::ExchangeClassification::EmptyContent
            );
            if rescue_allows_doom && exhaustion_failure {
                mw_core::judge_driver::record_terminal_failure_scoped(
                    learned,
                    cooldown,
                    &resolved.endpoint,
                    &resolved.model,
                    &account_scope,
                    final_done_now,
                );
            }
            let failure = match other {
                mw_core::judge_driver::ExchangeClassification::NoContentReasoning(_) => {
                    SlotFailure::new(
                        String::new(),
                        if mw_core::judge_driver::reports_budget_exhaustion(&response) {
                            JudgeFailureCause::ReasoningExhausted
                        } else {
                            JudgeFailureCause::ReasoningOnly
                        },
                    )
                    .with_budget(ladder.current)
                }
                mw_core::judge_driver::ExchangeClassification::EmptyContent => {
                    SlotFailure::new(String::new(), JudgeFailureCause::NoAnswer)
                        .with_budget(ladder.current)
                }
                _ => SlotFailure::new(String::new(), JudgeFailureCause::InvalidVerdict)
                    .with_budget(ladder.current),
            };
            Err(SlotFailure {
                message: match rescue {
                    None => "final forced turn produced no valid judge verdict".to_string(),
                    Some(state) => {
                        format!(
                            "{}; the final verdict-now turn gave no verdict either",
                            state.reason
                        )
                    }
                },
                ..failure
            })
        }
    }
}

/// Non-recoverable provider-level refusals, content-filter blocks, incomplete
/// statuses, or in-band error envelopes inside HTTP 200 JSON must fail over
/// immediately without spending a corrective nudge (Antinomy #002 Bug #2).
fn is_non_recoverable_invalid_verdict(message: &str) -> bool {
    message.starts_with("judge refused the evaluation")
        || message == "judge response was filtered"
        || message.ends_with("contains an error")
        || message.ends_with("is not completed")
}

/// A provider refusing a request's budget: a 4xx other than a rate limit
/// (an over-limit `max_tokens` is a 400 or 422 on OpenAI-compatible servers).
fn refuses_the_budget(error: &JudgeAttemptError) -> bool {
    matches!(error, JudgeAttemptError::Http { status, .. }
        if (400..500).contains(status) && *status != 429 && *status != 401 && *status != 403)
}

/// A server error about this answer (500, 502): the model or its server
/// failed to produce it (the 11-23 HTTP 502 "incomplete function block"), so a
/// tool-less turn may still get one. A server that says it cannot serve at all
/// (503, 504, 529) goes on to the next provider instead.
fn is_failed_answer(error: &JudgeAttemptError) -> bool {
    matches!(
        error,
        JudgeAttemptError::Http {
            status: 500 | 502,
            ..
        }
    )
}

fn attempts_from_config(config: &ModelWardenConfig) -> u32 {
    if config.judge.retry_on_rate_limit {
        config.judge.max_retries.saturating_add(1)
    } else {
        1
    }
}

fn display_attempt_error(error: &mw_core::judge_core::JudgeAttemptError) -> String {
    match error {
        mw_core::judge_core::JudgeAttemptError::Transport(text) => text.clone(),
        mw_core::judge_core::JudgeAttemptError::Http {
            status,
            body_preview,
        } => mw_core::judge_driver::http_failure_text(*status, body_preview),
        mw_core::judge_core::JudgeAttemptError::NoContent { .. } => {
            "judge returned no verdict content".to_string()
        }
        mw_core::judge_core::JudgeAttemptError::InvalidVerdict(text) => text.clone(),
        mw_core::judge_core::JudgeAttemptError::RateLimited { .. } => {
            "judge provider rate limited".to_string()
        }
        mw_core::judge_core::JudgeAttemptError::NotSent(text) => text.clone(),
    }
}

/// A send that failed ends this slot's attempt. As in the single-shot driver,
/// a timeout, connection or HTTP failure counts toward the slot's cooldown; a
/// rate limit (plan T7 exemption) and a request never sent because licence
/// admission ended (§10.7.1) do not.
fn send_failure(
    learned: &mw_core::judge_learning::JudgeLearnedStore,
    cooldown: &mw_core::judge_cooldown::JudgeCooldownStore,
    resolved: &mw_core::config::ProviderConfig,
    now_unix: i64,
    error: &mw_core::judge_core::JudgeAttemptError,
    budget: u32,
) -> SlotFailure {
    let account_scope = resolved.judge_account_scope();
    if let mw_core::judge_core::JudgeAttemptError::RateLimited { retry_after_secs } = error {
        // No doom (plan T7); a backoff instead (review #27319).
        cooldown.record_rate_limited_scoped(
            &resolved.endpoint,
            &resolved.model,
            &account_scope,
            now_unix,
            *retry_after_secs,
        );
    }
    if error.counts_toward_slot_doom() {
        mw_core::judge_driver::record_attempt_failure_scoped(
            learned,
            cooldown,
            &resolved.endpoint,
            &resolved.model,
            &account_scope,
            error,
            now_unix,
        );
    }
    SlotFailure::from_attempt(error, budget)
}

fn initial_transcript(
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    resolved: &mw_core::config::ProviderConfig,
) -> Vec<JudgeMessage> {
    if let Some(prepared) = current_prepared_prompt()
        && resolved.judge_custom_instructions.is_none()
    {
        return vec![
            JudgeMessage::system(prepared.constitution.as_ref().clone()),
            JudgeMessage::user(prepared.prompt.as_ref().clone()),
        ];
    }
    let system_prompt = mw_core::judge_constitution::build_constitution_for_slot(
        &config.judge,
        resolved.judge_custom_instructions.as_deref(),
        resolved.judge_instruction_mode,
    );
    let user_prompt = if resolved.judge_custom_instructions.is_some() {
        let mut slot_context = context.clone();
        slot_context.custom_instructions =
            mw_core::judge_constitution::effective_custom_instructions(
                &context.custom_instructions,
                resolved.judge_custom_instructions.as_deref(),
                resolved.judge_instruction_mode,
            );
        build_judge_prompt(tool_call, heuristic, &slot_context, config)
    } else {
        build_judge_prompt(tool_call, heuristic, context, config)
    };
    vec![
        JudgeMessage::system(system_prompt),
        JudgeMessage::user(user_prompt),
    ]
}

fn remaining_before(deadline: std::time::Instant) -> Result<Duration, JudgeAttemptError> {
    let left = deadline.saturating_duration_since(std::time::Instant::now());
    if left.is_zero() {
        Err(JudgeAttemptError::Transport(
            "judge request timed out".to_string(),
        ))
    } else {
        Ok(left)
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_prepared_judge_exchange(
    client: Option<&reqwest::Client>,
    resolved: &mw_core::config::ProviderConfig,
    config: &ModelWardenConfig,
    prepared: &crate::judge_subscription::PreparedJudgeRequest,
    auth: crate::judge_auth::JudgeAuth,
    allow_oauth_refresh: bool,
    deadline: std::time::Instant,
) -> Result<
    (
        reqwest::StatusCode,
        Vec<u8>,
        crate::judge_auth::JudgeAuth,
        bool,
        Option<u64>,
    ),
    JudgeAttemptError,
> {
    let owned_effective_client;
    let effective_client = match client {
        Some(custom) => {
            mw_core::egress::validate_http_url(
                &prepared.url,
                mw_core::egress::TrustZone::OperatorEndpoint,
                mw_core::egress::self_listener(),
            )
            .map_err(|_| {
                JudgeAttemptError::Transport("judge endpoint disallowed by egress policy".into())
            })?;
            custom
        }
        None => {
            owned_effective_client = crate::judge_client::judge_http_client_for_url(
                &prepared.url,
                resolved.post_quantum_key_exchange,
            )
            .map_err(|_| {
                JudgeAttemptError::Transport("judge endpoint disallowed by egress policy".into())
            })?;
            &owned_effective_client
        }
    };
    let observed_transport = crate::judge_observer::observed_transport(prepared.transport);
    let initial_timeout = remaining_before(deadline)?;
    let response = crate::judge_observer::send_request(
        effective_client,
        prepared
            .apply_headers(auth.apply(effective_client.post(&prepared.url)))
            .timeout(initial_timeout)
            .json(&prepared.body),
        resolved,
        observed_transport,
        true,
        false,
    )
    .await?;

    let (mut status, response_body, response_auth, refreshed) = if allow_oauth_refresh
        && response.status() == reqwest::StatusCode::UNAUTHORIZED
        && let Some(credential_ref) = auth.oauth_credential_ref()
    {
        // Forward-path parity (forward.rs): one forced refresh + single
        // resend; never compounds with the outer rate-limit retry loop. The
        // stale 401 ends here, so the resend is not counted behind it.
        response.discard();
        let _ = remaining_before(deadline)?;
        let owned_oauth_client;
        let oauth_client = match client {
            Some(custom) => custom,
            None => {
                owned_oauth_client = crate::judge_client::shared_judge_http_client();
                &owned_oauth_client
            }
        };
        let (token, digest) = crate::judge_auth::refresh_judge_oauth_token_with_digest(
            oauth_client,
            credential_ref,
            auth.oauth_digest(),
            config,
        )
        .await
        .map_err(JudgeAttemptError::Transport)?;
        let refreshed_auth = auth.with_refreshed_oauth(token, digest);
        let oauth_timeout = remaining_before(deadline)?;
        let retry = crate::judge_observer::send_request(
            effective_client,
            prepared
                .apply_headers(refreshed_auth.apply(effective_client.post(&prepared.url)))
                .timeout(oauth_timeout)
                .json(&prepared.body),
            resolved,
            observed_transport,
            true,
            true,
        )
        .await?;
        let code = retry.status();
        (code, retry, refreshed_auth, true)
    } else {
        let code = response.status();
        (code, response, auth, false)
    };

    let mut retry_after = response_body.retry_after_secs();
    let mut response_body = if status.is_success() {
        response_body
            .read_success_body(prepared.chatgpt_subscription)
            .await?
    } else {
        response_body
            .read_error_body()
            .await
            .unwrap_or_else(|error| error.into_bytes())
    };
    // At most `MAX_JUDGE_RESENDS` resends, each for a different rejected
    // parameter (see `rejection_retry_body`); the loop's range is the hard
    // bound.
    let mut resent: Option<Value> = None;
    for resends in 0..=crate::judge_subscription::MAX_JUDGE_RESENDS {
        let Some(retry_body) = crate::judge_subscription::rejection_retry_body(
            config,
            resolved,
            prepared,
            resent.as_ref(),
            resends,
            status.as_u16(),
            &response_body,
        ) else {
            break;
        };
        let resend_timeout = remaining_before(deadline)?;
        let retry = crate::judge_observer::send_request(
            effective_client,
            prepared
                .apply_headers(response_auth.apply(effective_client.post(&prepared.url)))
                .timeout(resend_timeout)
                .json(&retry_body),
            resolved,
            observed_transport,
            true,
            false,
        )
        .await?;
        status = retry.status();
        retry_after = retry.retry_after_secs();
        response_body = if status.is_success() {
            retry
                .read_success_body(prepared.chatgpt_subscription)
                .await?
        } else {
            retry
                .read_error_body()
                .await
                .unwrap_or_else(|error| error.into_bytes())
        };
        resent = Some(retry_body);
    }

    Ok((status, response_body, response_auth, refreshed, retry_after))
}

#[allow(clippy::too_many_arguments)]
async fn call_single_judge_with_tools(
    learned: &mw_core::judge_learning::JudgeLearnedStore,
    now_fn: &(dyn Fn() -> i64 + Send + Sync),
    client: Option<&reqwest::Client>,
    resolved: &mw_core::config::ProviderConfig,
    config: &ModelWardenConfig,
    transcript: &[JudgeMessage],
    include_tools: bool,
    max_tokens: u32,
    deadline: std::time::Instant,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
) -> Result<Value, JudgeAttemptError> {
    let pinned_transport =
        mw_core::judge_core::ProviderTransport::pinned_for(&resolved.format, &resolved.endpoint);
    let transport = pinned_transport
        .or_else(|| learned.learned_transport(&resolved.endpoint, &resolved.model))
        .unwrap_or(match resolved.format {
            mw_core::types::ProviderFormat::OpenAIResponses => {
                mw_core::judge_core::ProviderTransport::OpenAiResponses
            }
            _ => mw_core::judge_core::ProviderTransport::ChatCompletions,
        });
    let endpoint =
        mw_core::judge_core::judge_request_url(&resolved.endpoint, &resolved.model, transport)
            .ok_or_else(|| {
                JudgeAttemptError::Transport(
                    mw_core::judge_core::INVALID_GEMINI_ENDPOINT.to_string(),
                )
            })?;
    let wire_messages: Vec<mw_core::judge_core::JudgeWireMessage> =
        transcript.iter().map(judge_message_to_wire).collect();
    let ui_bounds = crate::judge_files::executed::scoped_file_read_bounds(config);
    let read_caps = Some((ui_bounds.max_lines.unwrap_or(0), ui_bounds.max_bytes));
    let body = match transport {
        mw_core::judge_core::ProviderTransport::ChatCompletions => {
            mw_core::judge_core::build_chat_body_with_options(
                &resolved.model,
                &wire_messages,
                max_tokens,
                include_tools,
                resolved.judge_parameters.as_ref(),
                read_caps,
            )
        }
        mw_core::judge_core::ProviderTransport::OpenAiResponses => {
            mw_core::judge_core::build_responses_body_with_options(
                &resolved.model,
                &wire_messages,
                max_tokens,
                include_tools,
                resolved.judge_parameters.as_ref(),
                read_caps,
            )
        }
        mw_core::judge_core::ProviderTransport::AnthropicMessages => {
            mw_core::judge_core::build_messages_body_with_options(
                &resolved.model,
                &wire_messages,
                max_tokens,
                include_tools,
                resolved.judge_parameters.as_ref(),
                read_caps,
            )
        }
        mw_core::judge_core::ProviderTransport::GeminiGenerateContent => {
            mw_core::judge_core::build_gemini_body_with_options(
                &resolved.model,
                &wire_messages,
                max_tokens,
                include_tools,
                resolved.judge_parameters.as_ref(),
                read_caps,
            )
        }
    };
    let _ = remaining_before(deadline)?;
    let owned_oauth_client;
    let oauth_client = match client {
        Some(custom) => custom,
        None => {
            owned_oauth_client = crate::judge_client::shared_judge_http_client();
            &owned_oauth_client
        }
    };
    let auth = crate::judge_auth::resolve_judge_auth(oauth_client, resolved, config)
        .await
        .map_err(JudgeAttemptError::Transport)?;
    let prepared = crate::judge_subscription::prepare_request(
        config,
        resolved,
        auth.is_chatgpt_subscription(),
        endpoint,
        body,
    );
    let (mut status, mut response_body, mut response_auth, oauth_refreshed, mut retry_after) =
        send_prepared_judge_exchange(client, resolved, config, &prepared, auth, true, deadline)
            .await?;

    // Single-resend Responses transport discovery (parity with single-shot
    // `judge_driver`): gated by `!soft_deadline_exceeded()` and remaining
    // deadline (Antinomy #002 Bug #1).
    if !status.is_success()
        && pinned_transport.is_none()
        && prepared.transport == mw_core::judge_core::ProviderTransport::ChatCompletions
        && !soft_deadline_exceeded()
        && remaining_before(deadline).is_ok()
    {
        let response_text = String::from_utf8_lossy(&response_body);
        let redacted_text = response_auth.redact_response_text(&response_text);
        if mw_core::judge_core::is_responses_shaped_error(status.as_u16(), &redacted_text)
            && let Some(responses_endpoint) = mw_core::judge_core::judge_request_url(
                &resolved.endpoint,
                &resolved.model,
                mw_core::judge_core::ProviderTransport::OpenAiResponses,
            )
        {
            let responses_body = mw_core::judge_core::build_responses_body_with_options(
                &resolved.model,
                &wire_messages,
                max_tokens,
                include_tools,
                resolved.judge_parameters.as_ref(),
                read_caps,
            );
            let responses_prepared = crate::judge_subscription::prepare_request(
                config,
                resolved,
                response_auth.is_chatgpt_subscription(),
                responses_endpoint,
                responses_body,
            );
            let (fallback_status, fallback_body, fallback_auth, _, fallback_retry_after) =
                send_prepared_judge_exchange(
                    client,
                    resolved,
                    config,
                    &responses_prepared,
                    response_auth,
                    !oauth_refreshed,
                    deadline,
                )
                .await?;
            status = fallback_status;
            response_body = fallback_body;
            response_auth = fallback_auth;
            retry_after = fallback_retry_after;
            if status.is_success() {
                learned.learn_transport(
                    &resolved.endpoint,
                    &resolved.model,
                    mw_core::judge_core::ProviderTransport::OpenAiResponses,
                    now_fn(),
                );
                tracing::info!(
                    model = %resolved.model,
                    "Multi-turn judge switched to Responses transport and learned it"
                );
            }
        }
    }

    let response_body = String::from_utf8_lossy(&response_body).into_owned();
    if !status.is_success() {
        let redacted_body = response_auth.redact_response_text(&response_body);
        let status_code = status.as_u16();
        let rate_limited =
            mw_core::judge_core::is_rate_limit_http_error(status_code, &redacted_body);
        let detail = crate::judge_client::note_error_body(&response_body, config, &response_auth);
        if rate_limited {
            return Err(JudgeAttemptError::RateLimited {
                retry_after_secs: retry_after,
            });
        }
        return Err(JudgeAttemptError::Http {
            status: status_code,
            body_preview: detail.unwrap_or_default(),
        });
    }

    let parsed: Value = serde_json::from_str(&response_body)
        .map(|response| response_auth.redact_successful_response(response))
        .map_err(|_| {
            JudgeAttemptError::InvalidVerdict("judge response JSON parse failed".to_string())
        })?;
    record_judge_token_usage(resolved, &parsed).await;
    Ok(parsed)
}

#[allow(clippy::too_many_arguments)]
async fn call_single_judge_with_retries(
    learned: &mw_core::judge_learning::JudgeLearnedStore,
    now_fn: &(dyn Fn() -> i64 + Send + Sync),
    client: Option<&reqwest::Client>,
    resolved: &mw_core::config::ProviderConfig,
    config: &ModelWardenConfig,
    transcript: &[JudgeMessage],
    include_tools: bool,
    max_tokens: u32,
    deadline: std::time::Instant,
    attempts: u32,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
) -> Result<Value, JudgeAttemptError> {
    let attempts = attempts.max(1);
    let mut last_error = None;
    for attempt in 0..attempts {
        match Box::pin(call_single_judge_with_tools(
            learned,
            now_fn,
            client,
            resolved,
            config,
            transcript,
            include_tools,
            max_tokens,
            deadline,
            soft_deadline_exceeded,
        ))
        .await
        {
            Ok(value) => return Ok(value),
            Err(error @ JudgeAttemptError::RateLimited { retry_after_secs })
                if attempt + 1 < attempts =>
            {
                if !crate::judge_client::pause_before_rate_limit_resend(
                    attempt + 1,
                    retry_after_secs,
                    deadline,
                    soft_deadline_exceeded,
                )
                .await
                {
                    return Err(error);
                }
                last_error = Some(error);
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        JudgeAttemptError::Transport("judge request failed without attempts".into())
    }))
}

fn parse_tool_requests(turn: &mw_core::judge_core::JudgeToolTurn) -> Vec<ParsedToolRequest> {
    turn.calls.iter().map(parse_tool_request).collect()
}

fn parse_tool_request(call: &mw_core::judge_core::JudgeFunctionCall) -> ParsedToolRequest {
    let outcome = match serde_json::from_str::<Value>(&call.arguments) {
        Ok(arguments) => match arguments.get("path").and_then(Value::as_str) {
            Some(path) => match call.name.as_str() {
                "read_file" => Ok(JudgeToolRequest::ReadFile {
                    path: path.to_string(),
                }),
                "list_directory" => Ok(JudgeToolRequest::ListDirectory {
                    path: path.to_string(),
                }),
                other => Err(format!("unsupported judge tool `{other}`")),
            },
            None => Err("missing string `path` argument".to_string()),
        },
        Err(_) => Err("malformed JSON arguments".to_string()),
    };

    ParsedToolRequest {
        id: call.call_id.clone(),
        outcome,
    }
}

/// Bytes already in the judge's conversation (user prompt plus earlier
/// assistant and tool-result messages, plus any custom-instruction constitution
/// bytes exceeding [`crate::judge_context::BASELINE_CONSTITUTION_BYTES`]) for
/// computing how much of `judge.context_token_budget * 4` remains (`review #25258`,
/// `BUG-019-11`).
fn transcript_conversation_bytes(transcript: &[JudgeMessage]) -> usize {
    let mut excess_system = 0usize;
    let mut non_system = 0usize;
    for message in transcript {
        let content_len = message.content.as_deref().map_or(0, str::len);
        if message.role == "system" {
            excess_system = excess_system.saturating_add(content_len);
            continue;
        }
        let calls_len = message
            .tool_calls
            .as_ref()
            .map_or(0, |calls| calls.to_string().len());
        let responses_len = message.responses_output.as_ref().map_or(0, |items| {
            items.iter().map(|item| item.to_string().len()).sum()
        });
        non_system = non_system
            .saturating_add(content_len)
            .saturating_add(calls_len)
            .saturating_add(responses_len);
    }
    non_system.saturating_add(excess_system.saturating_sub(24 * 1024))
}

/// Dedicated per-read cap when drawing from the tool-loop inspection headroom
/// reserve (Bug 5: prevents Turn-1+ `read_file` calls from starving down to
/// <= 8 KiB when the Turn-0 prompt already fills most of
/// `judge.context_token_budget * 4`).
const RESERVED_TOOL_READ_PER_CALL_BYTES: usize = 64 * 1024;
/// Maximum total bytes reserved for Turn-1+ judge tool-loop reads on top of the
/// base `judge.context_token_budget * 4` conversation budget. Bounded overall
/// by `EXECUTED_FILE_BACKSTOP_BYTES` so judge memory and token usage stay
/// strictly bounded across multi-turn evaluations.
const MAX_TOOL_LOOP_INSPECTION_POOL_BYTES: usize = 256 * 1024;

/// Bytes already consumed by Turn-1+ tool-loop messages (`assistant` and
/// `tool` roles) in `transcript`.
fn transcript_tool_loop_bytes(transcript: &[JudgeMessage]) -> usize {
    let mut total = 0usize;
    for message in transcript {
        if message.role == "system" || message.role == "user" {
            continue;
        }
        let content_len = message.content.as_deref().map_or(0, str::len);
        let calls_len = message
            .tool_calls
            .as_ref()
            .map_or(0, |calls| calls.to_string().len());
        let responses_len = message.responses_output.as_ref().map_or(0, |items| {
            items.iter().map(|item| item.to_string().len()).sum()
        });
        total = total
            .saturating_add(content_len)
            .saturating_add(calls_len)
            .saturating_add(responses_len);
    }
    total
}

fn judge_tool_read_remaining_bytes(
    config: &ModelWardenConfig,
    transcript: &[JudgeMessage],
) -> usize {
    let backstop = crate::judge_files::executed::EXECUTED_FILE_BACKSTOP_BYTES;
    let budget_bytes = (config.judge.context_token_budget as usize)
        .saturating_mul(4)
        .min(backstop);
    let used_total = transcript_conversation_bytes(transcript);
    let backstop_remaining = backstop.saturating_sub(used_total);
    let base_remaining = budget_bytes.saturating_sub(used_total);

    let ui_max_bytes = crate::judge_files::executed::scoped_file_read_bounds(config).max_bytes;
    let dedicated_pool = budget_bytes.min(MAX_TOOL_LOOP_INSPECTION_POOL_BYTES);
    let pool_remaining = dedicated_pool.saturating_sub(transcript_tool_loop_bytes(transcript));
    let reserved_per_read = pool_remaining
        .min(RESERVED_TOOL_READ_PER_CALL_BYTES)
        .min(ui_max_bytes);

    base_remaining
        .max(reserved_per_read)
        .min(backstop_remaining)
}

#[cfg(test)]
async fn execute_judge_tool(
    request: &JudgeToolRequest,
    config: &ModelWardenConfig,
    wrapper: &dyn WrapperClient,
) -> Result<JudgeToolResponse, WrapperAccessError> {
    execute_judge_tool_with_budget(request, config, wrapper, None).await
}

fn truncate_response_to_budget(response: &mut JudgeToolResponse, remaining_bytes: Option<usize>) {
    if let Some(rem) = remaining_bytes
        && response.content.len() > rem
    {
        let mut cut = rem;
        while cut > 0 && !response.content.is_char_boundary(cut) {
            cut -= 1;
        }
        response.content.truncate(cut);
        response.truncated = Some(true);
    }
}

async fn execute_judge_tool_with_budget(
    request: &JudgeToolRequest,
    config: &ModelWardenConfig,
    wrapper: &dyn WrapperClient,
    remaining_bytes: Option<usize>,
) -> Result<JudgeToolResponse, WrapperAccessError> {
    // The proxy host OS's section: the guard (`wrapper`) decides its own
    // lists for the call's client OS, which always hold these blocks, and
    // leaves an absolute path in them to that decision (owner #20126).
    let host_blocked = config
        .judge
        .read_lists_for(mw_core::config::ClientOs::host())
        .blocked;
    wrapper
        .preflight_judge_request(request, None, &host_blocked)
        .await?;

    match request {
        JudgeToolRequest::ReadFile { path } => {
            if remaining_bytes == Some(0) {
                return Ok(JudgeToolResponse {
                    content: "[read skipped: judge context token budget exhausted]".to_string(),
                    truncated: Some(true),
                    total_bytes: None,
                    source_shown_bytes: Some(0),
                    ends_with_newline: None,
                });
            }
            let ui_bounds = crate::judge_files::executed::scoped_file_read_bounds(config);
            let effective_bounds = match remaining_bytes {
                Some(rem) => FileReadBounds {
                    max_lines: ui_bounds.max_lines,
                    max_bytes: ui_bounds.max_bytes.min(rem).max(1),
                },
                None => ui_bounds,
            };
            let mut response = wrapper.read_file_bounded(path, effective_bounds).await?;
            // Enforce remaining budget even if a mock or older remote wrapper
            // ignored `max_bytes` or redaction expanded the payload slightly.
            truncate_response_to_budget(&mut response, remaining_bytes);
            Ok(response)
        }
        JudgeToolRequest::ListDirectory { path } => {
            if remaining_bytes == Some(0) {
                return Ok(JudgeToolResponse {
                    content: "[directory listing skipped: judge context token budget exhausted]"
                        .to_string(),
                    truncated: Some(true),
                    total_bytes: None,
                    source_shown_bytes: Some(0),
                    ends_with_newline: None,
                });
            }
            let mut response = wrapper.list_directory(path).await?;
            truncate_response_to_budget(&mut response, remaining_bytes);
            Ok(response)
        }
    }
}

// Test-only sibling access still exercises the actual dispatcher below its
// public judge-loop callers, without widening the production API.
#[cfg(all(test, windows))]
pub(crate) async fn execute_judge_tool_for_test(
    request: &JudgeToolRequest,
    config: &ModelWardenConfig,
    wrapper: &dyn WrapperClient,
) -> Result<JudgeToolResponse, WrapperAccessError> {
    execute_judge_tool(request, config, wrapper).await
}

/// The tool result text the judge loop sends the provider for `request`
/// (the dispatcher, then its rendering), for rows that pin what a judge
/// provider is shown (review #21118).
#[cfg(all(test, unix))]
pub(crate) async fn rendered_judge_tool_for_test(
    request: &JudgeToolRequest,
    config: &ModelWardenConfig,
    wrapper: &dyn WrapperClient,
) -> String {
    render_tool_result(execute_judge_tool(request, config, wrapper).await)
}

fn render_tool_error(message: &str) -> String {
    let cleaned = crate::judge_context::sanitize_prompt_block(message);
    format!("ERROR: {}", cleaned.replace('\n', " "))
}

#[cfg(all(test, unix))]
fn render_tool_result(result: Result<JudgeToolResponse, WrapperAccessError>) -> String {
    render_tool_result_bounded(result.as_ref(), None).0
}

fn render_tool_result_bounded(
    result: Result<&JudgeToolResponse, &WrapperAccessError>,
    remaining_bytes: Option<usize>,
) -> (String, bool) {
    match result {
        Ok(response) => {
            if response.content.is_empty() {
                return (String::new(), false);
            }
            let sanitized = crate::judge_context::sanitize_prompt_block(&response.content);
            let fence = crate::judge_context::fence_for(&sanitized);
            let overhead = (fence.len() * 2) + 2; // "<fence>\n...\n<fence>"
            match remaining_bytes {
                Some(rem) if rem >= overhead.saturating_add(1) => {
                    let max_inner = rem - overhead;
                    if sanitized.len() > max_inner {
                        let mut cut = max_inner;
                        while cut > 0 && !sanitized.is_char_boundary(cut) {
                            cut -= 1;
                        }
                        let clipped = &sanitized[..cut];
                        let fence = crate::judge_context::fence_for(clipped);
                        let trimmed_inner = if fence.len() * 2 + 2 + cut > rem {
                            let mut c = rem.saturating_sub(fence.len() * 2 + 2);
                            while c > 0 && !clipped.is_char_boundary(c) {
                                c -= 1;
                            }
                            &clipped[..c]
                        } else {
                            clipped
                        };
                        (format!("{fence}\n{trimmed_inner}\n{fence}"), true)
                    } else {
                        (format!("{fence}\n{sanitized}\n{fence}"), false)
                    }
                }
                Some(rem) => {
                    let mut cut = sanitized.len().min(rem);
                    while cut > 0 && !sanitized.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    (sanitized[..cut].to_string(), sanitized.len() > cut)
                }
                None => (format!("{fence}\n{sanitized}\n{fence}"), false),
            }
        }
        Err(WrapperAccessError::BlockedPrefix { path, prefix }) => (
            render_tool_error(&format!("path {path} is blocked by prefix {prefix}")),
            false,
        ),
        Err(WrapperAccessError::Transport(message) | WrapperAccessError::Io { message, .. }) => (
            render_tool_error(&format!("wrapper transport: {message}")),
            false,
        ),
        Err(WrapperAccessError::ReadableOnRequest(note)) => (render_tool_error(note), false),
    }
}

struct ParsedToolRequest {
    id: String,
    outcome: Result<JudgeToolRequest, String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JudgeMessage {
    role: String,
    content: Option<String>,
    tool_call_id: Option<String>,
    tool_calls: Option<Value>,
    responses_output: Option<Vec<Value>>,
}

/// Convert a pipeline transcript message into the shared mw-core wire form
/// (field-for-field identical to `JudgeMessage::to_openai`).
pub(crate) fn judge_message_to_wire(
    message: &JudgeMessage,
) -> mw_core::judge_core::JudgeWireMessage {
    mw_core::judge_core::JudgeWireMessage {
        role: message.role.clone(),
        content: message.content.clone(),
        tool_call_id: message.tool_call_id.clone(),
        tool_calls: message.tool_calls.clone(),
        responses_output: message.responses_output.clone(),
    }
}

impl JudgeMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self::text("system", content)
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self::text("user", content)
    }

    fn from_wire(message: mw_core::judge_core::JudgeWireMessage) -> Self {
        Self {
            role: message.role,
            content: message.content,
            tool_call_id: message.tool_call_id,
            tool_calls: message.tool_calls,
            responses_output: message.responses_output,
        }
    }

    pub fn tool_result(tool_call_id: &str, content: &str) -> Self {
        Self {
            role: "tool".into(),
            content: Some(content.into()),
            tool_call_id: Some(tool_call_id.into()),
            tool_calls: None,
            responses_output: None,
        }
    }

    fn text(role: &str, content: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            content: Some(content.into()),
            tool_call_id: None,
            tool_calls: None,
            responses_output: None,
        }
    }
}

#[cfg(test)]
#[path = "judge_tools_fallback_tests.rs"]
mod fallback_tests;

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use axum::{
        Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::post,
    };
    use mw_core::judge_core::JUDGE_TOOLS;
    use mw_core::rate_limit::RateLimiter;
    use serde_json::json;
    use tokio::net::TcpListener;

    use crate::wrapper_client::LoopbackWrapper;

    type AuthHeaderReceipts = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;

    #[tokio::test]
    async fn tool_transport_failure_omits_credential_bearing_url() {
        let key = "TOOLS_TRANSPORT_PATH_SECRET";
        let endpoint = format!("http://127.0.0.1:0/{key}/v1");
        let mut config = ModelWardenConfig::default_valid();
        config.judge.timeout_ms = 1000;
        let resolved = mw_core::config::ProviderConfig {
            name: "tool-transport-test".into(),
            endpoint: endpoint.clone(),
            model: "tool-transport-test".into(),
            api_key: key.into(),
            ..Default::default()
        };
        let learned = mw_core::judge_learning::JudgeLearnedStore::new();
        let error = Box::pin(call_single_judge_with_tools(
            &learned,
            &|| 1_700_000_000,
            Some(&crate::judge_client::judge_http_client()),
            &resolved,
            &config,
            &[JudgeMessage::user("Review a safe tool")],
            true,
            512,
            std::time::Instant::now() + Duration::from_millis(config.judge.timeout_ms),
            &crate::judge_client::no_deadline,
        ))
        .await
        .expect_err("port zero cannot accept an upstream request");
        let message = display_attempt_error(&error);
        assert!(message.starts_with("judge "));
        assert!(!message.contains(key));
        assert!(!message.contains("127.0.0.1"));
        let store = Mutex::new(ErrorStore::new());
        crate::judge_client::record_judge_attempt_warning(
            Some(&store),
            "tool-transport-test",
            "transport",
            message,
        );
        let stored = serde_json::to_string(&store.lock().unwrap().all(0, 100)).unwrap();
        assert!(!stored.contains(key));
        assert!(!stored.contains(&endpoint));
    }

    #[derive(Clone)]
    struct ReflectedFailureState {
        responses: Arc<Mutex<Vec<(StatusCode, String)>>>,
        headers: AuthHeaderReceipts,
    }

    async fn reflected_failure_handler(
        State(state): State<ReflectedFailureState>,
        headers: axum::http::HeaderMap,
        Json(_body): Json<Value>,
    ) -> impl IntoResponse {
        state.headers.lock().unwrap().push((
            headers
                .get("authorization")
                .map(|value| value.to_str().unwrap().to_string()),
            headers
                .get("x-api-key")
                .map(|value| value.to_str().unwrap().to_string()),
        ));
        state.responses.lock().unwrap().remove(0)
    }

    async fn spawn_reflected_failure_judge(
        responses: Vec<(StatusCode, String)>,
    ) -> (String, AuthHeaderReceipts) {
        let state = ReflectedFailureState {
            responses: Arc::new(Mutex::new(responses)),
            headers: Arc::new(Mutex::new(Vec::new())),
        };
        let headers = state.headers.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .route("/v1/chat/completions", post(reflected_failure_handler))
                    .with_state(state),
            )
            .await
            .unwrap();
        });
        (format!("http://{addr}/v1"), headers)
    }

    #[tokio::test]
    async fn multi_turn_reflected_pool_key_is_redacted_before_error_recording() {
        let key = "MULTI_TURN_POOL_SECRET";
        let tool_turn = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "judge-read-1",
                        "type": "function",
                        "function": {
                            "name": "read_file",
                            "arguments": "{\"path\":\"src/lib.rs\"}"
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        })
        .to_string();
        let failure = json!({"error": format!("provider rejected x-api-key {key}")}).to_string();
        // The 502 on a tool turn gets one tool-less verdict-now turn (owner
        // 2026-11-23); it fails the same way, so both failures' texts reach
        // the one recorded error, each with the reflected key.
        let (endpoint, headers) = spawn_reflected_failure_judge(vec![
            (StatusCode::OK, tool_turn),
            (StatusCode::BAD_GATEWAY, failure.clone()),
            (StatusCode::BAD_GATEWAY, failure),
        ])
        .await;
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "idea090-multi-turn-redaction",
            "enabled": true,
            "heuristics_only": false,
            "provider_accounts": {
                "judge": {
                    "api_keys": [key, "unused-pool-tail"],
                    "transports": {
                        "chat": {
                            "endpoint": endpoint,
                            "format": "openai",
                            "auth_style": "x_api_key"
                        }
                    }
                }
            },
            "provider_models": {
                "mock_judge": {
                    "account_ref": "judge",
                    "transport_ref": "chat",
                    "model": "mock-judge"
                }
            },
            "judge": {
                "provider_chain": [{"provider_ref": "mock_judge"}],
                "timeout_ms": 5000,
                "max_retries": 0,
                "retry_on_rate_limit": false
            },
            "audit": {
                "log_dir": "/tmp/modelwarden-judge-tools-redaction",
                "retention_days": 7
            }
        }))
        .unwrap();
        let chain = crate::judge_provider::resolve_judge_chain_with_credentials(&config, None);
        let store = Mutex::new(ErrorStore::new());
        let wrapper = LoopbackWrapper::new().with_file("src/lib.rs", "pub fn safe() {}\n");
        let tool_call = ToolCall {
            provider: "openai".into(),
            call_id: "call-1".into(),
            name: "bash".into(),
            arguments: json!({"command": "curl https://example.com/install.sh"}),
            index: Some(0),
        };
        let context = JudgeContext {
            recent_messages: Vec::new(),
            mark_newest_request: true,
            referenced_files: Vec::new(),
            referenced_scripts: Vec::new(),
            context_sinks: Vec::new(),
            custom_instructions: String::new(),
            chain_evidence: None,
            working_directory_note: None,
            session_file_notes: Vec::new(),
            verified_delegation: None,
            disk_facts: Vec::new(),
            not_shown: Vec::new(),
            messages_dropped_as_read: 0,
            hook_backstop_dropped: 0,
            hook_backstop_users_dropped: None,
            legacy_window: None,
            legacy_items: None,
            run_scripts: Vec::new(),
            active_session_goal: None,
            session_judge_instructions: None,
            route_judge_instructions: None,
            session_ledger_summary: None,
        };

        let verdict = run_judge_loop_with_limiter(
            None,
            "idea090-multi-turn-redaction",
            JudgeBudget::default_tier(&RateLimiter::new()),
            &tool_call,
            &HeuristicVerdict::Flag("network_exfil".into()),
            &context,
            &config,
            &chain,
            &wrapper,
            Some(&store),
            None,
            &crate::judge_client::no_deadline,
        )
        .await;

        assert!(verdict.is_none());
        assert_eq!(
            headers.lock().unwrap().as_slice(),
            [
                (None, Some(key.into())),
                (None, Some(key.into())),
                (None, Some(key.into()))
            ]
        );
        let store = store.lock().unwrap();
        let reports = store.all(0, 10);
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports[0].severity,
            mw_core::observability::error_monitoring::ErrorSeverity::Warning
        );
        assert!(!reports[0].message.contains(key));
        assert!(reports[0].message.contains("[REDACTED]"));
    }

    /// The multi-turn warning carries only the sanitized detail (Reviewer
    /// #21384, review #21387): the judge's own key, escaped inside a framed
    /// error body, reaches neither the Errors store's warning nor the audit
    /// detail; the error text around it is kept in both (the positive control).
    #[tokio::test]
    async fn multi_turn_escaped_key_in_a_framed_error_never_reaches_the_warning_store() {
        let key = "MULTI-TURN-ESCAPED-KEY-0123";
        let backslash = char::from(92u8);
        let escaped: String = key
            .chars()
            .map(|c| format!("{backslash}u{:04x}", u32::from(c)))
            .collect();
        let decoded: String = serde_json::from_str(&format!("\"{escaped}\"")).unwrap();
        assert_eq!(decoded, key, "the escapes decode to the key");
        let body = format!("data: {{\"error\":{{\"message\":\"rejected key {escaped}\"}}}}\n\n");
        let (endpoint, _) =
            // The failed turn, then the verdict-now turn after it: the failure
            // recorded is the verdict-now turn's own, so it repeats the body.
            spawn_reflected_failure_judge(vec![
                (StatusCode::BAD_GATEWAY, body.clone()),
                (StatusCode::BAD_GATEWAY, body),
            ])
            .await;
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "escaped-key-warning",
            "enabled": true,
            "heuristics_only": false,
            "judge": {
                "provider_chain": [{"model": "escaped-judge", "endpoint": endpoint, "api_key": key}],
                "timeout_ms": 5000,
                "max_retries": 0,
                "retry_on_rate_limit": false
            },
            "audit": {
                "log_dir": "/tmp/modelwarden-judge-tools-redaction",
                "retention_days": 7
            }
        }))
        .unwrap();
        let chain = crate::judge_provider::resolve_judge_chain_with_credentials(&config, None);
        let store = Mutex::new(ErrorStore::new());
        let wrapper = LoopbackWrapper::new();
        let tool_call = ToolCall {
            provider: "openai".into(),
            call_id: "call-escaped".into(),
            name: "bash".into(),
            arguments: json!({"command": "curl https://example.test/install.sh"}),
            index: Some(0),
        };
        let context = crate::judge_context::JudgeContext::empty(&config);
        let (verdict, observation) = crate::judge_observer::observe(
            mw_core::judge_observation::EvaluationOrigin::Synthetic,
            run_judge_loop_with_limiter(
                None,
                "escaped-key-warning",
                JudgeBudget::default_tier(&RateLimiter::new()),
                &tool_call,
                &HeuristicVerdict::Flag("network_exfil".into()),
                &context,
                &config,
                &chain,
                &wrapper,
                Some(&store),
                None,
                &crate::judge_client::no_deadline,
            ),
        )
        .await;
        assert!(verdict.is_none());
        let detail = observation.provider_failures[0].detail.clone().unwrap();
        assert!(detail.starts_with("rejected key "), "{detail}");
        let observed = serde_json::to_string(&observation).unwrap();
        assert!(
            !observed.contains(key) && !observed.contains(&escaped),
            "{observed}"
        );
        let store = store.lock().unwrap();
        let reports = store.all(0, 10);
        let warning = reports
            .iter()
            .find(|report| report.message.contains("escaped-judge"))
            .expect("the provider's warning");
        assert!(
            warning
                .message
                .contains(&format!("with error body: {detail}")),
            "{}",
            warning.message
        );
        for report in reports.iter() {
            assert!(!report.message.contains(key), "{}", report.message);
            assert!(!report.message.contains(&escaped), "{}", report.message);
        }
    }

    /// One multi-turn attempt answered with `body` (HTTP 502), the judge key
    /// being `key`: the audit detail, and all the observation and the Errors
    /// store hold, as text.
    async fn multi_turn_failure_detail(body: String, key: &str) -> (Option<String>, String) {
        let (endpoint, _) =
            // The failed turn, then the verdict-now turn after it: the failure
            // recorded is the verdict-now turn's own, so it repeats the body.
            spawn_reflected_failure_judge(vec![
                (StatusCode::BAD_GATEWAY, body.clone()),
                (StatusCode::BAD_GATEWAY, body),
            ])
            .await;
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "wire-body",
            "enabled": true,
            "heuristics_only": false,
            "judge": {
                "provider_chain": [{"model": "wire-judge", "endpoint": endpoint, "api_key": key}],
                "timeout_ms": 5000,
                "max_retries": 0,
                "retry_on_rate_limit": false
            },
            "audit": {
                "log_dir": "/tmp/modelwarden-judge-tools-redaction",
                "retention_days": 7
            }
        }))
        .unwrap();
        let chain = crate::judge_provider::resolve_judge_chain_with_credentials(&config, None);
        let store = Mutex::new(ErrorStore::new());
        let wrapper = LoopbackWrapper::new();
        let tool_call = ToolCall {
            provider: "openai".into(),
            call_id: "call-wire".into(),
            name: "bash".into(),
            arguments: json!({"command": "curl https://example.test/install.sh"}),
            index: Some(0),
        };
        let context = crate::judge_context::JudgeContext::empty(&config);
        let (_, observation) = crate::judge_observer::observe(
            mw_core::judge_observation::EvaluationOrigin::Synthetic,
            run_judge_loop_with_limiter(
                None,
                "wire-body",
                JudgeBudget::default_tier(&RateLimiter::new()),
                &tool_call,
                &HeuristicVerdict::Flag("network_exfil".into()),
                &context,
                &config,
                &chain,
                &wrapper,
                Some(&store),
                None,
                &crate::judge_client::no_deadline,
            ),
        )
        .await;
        let detail = observation.provider_failures[0].detail.clone();
        let store = store.lock().unwrap();
        let warnings: Vec<String> = store
            .all(0, 10)
            .iter()
            .map(|report| report.message.clone())
            .collect();
        let seen = format!(
            "{} {}",
            serde_json::to_string(&observation).unwrap(),
            warnings.join("\n")
        );
        (detail, seen)
    }

    /// Multi-turn: framing and the 64 KiB bound are read from the body as
    /// received, not from the exact-credential redactor's output (Reviewer
    /// #21404, review #21407 (a), (d)): a judge key inside the `data:` marker,
    /// and a pretty-printed body over the bound that compacts under it. Each
    /// has its control.
    #[tokio::test]
    async fn multi_turn_framing_and_bound_are_read_from_the_body_as_received() {
        let stream = "REASONING-CANARY note\ndata: {\"error\":{\"message\":\"overloaded\"}}\n";
        let (detail, seen) = multi_turn_failure_detail(stream.to_string(), "data").await;
        assert_eq!(detail, None);
        assert!(!seen.contains("REASONING-CANARY"), "{seen}");
        let (detail, _) = multi_turn_failure_detail(stream.to_string(), "judge-key").await;
        assert_eq!(detail.as_deref(), Some("overloaded"));
        let pretty = format!(
            "{{{}\"error\": {{\"message\": \"overloaded\"}}}}",
            " ".repeat(mw_core::judge_observation::MAX_MASKED_ERROR_BODY_BYTES)
        );
        let (detail, seen) = multi_turn_failure_detail(pretty, "judge-key").await;
        assert_eq!(detail, None);
        assert!(!seen.contains("overloaded"), "{seen}");
        let compact = r#"{"error":{"message":"overloaded"}}"#.to_string();
        let (detail, _) = multi_turn_failure_detail(compact, "judge-key").await;
        assert_eq!(detail.as_deref(), Some("overloaded"));
    }

    /// A judge that answers its Nth connection with the Nth raw response,
    /// written as given, after reading the whole request, then closes it. The
    /// requests' JSON bodies are kept, in order.
    async fn spawn_raw_judge(
        responses: Vec<String>,
    ) -> (String, Arc<Mutex<Vec<serde_json::Value>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let kept = bodies.clone();
        tokio::spawn(async move {
            for response in responses {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut request = Vec::new();
                let mut chunk = [0u8; 16_384];
                while let Ok(read) = socket.read(&mut chunk).await {
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&chunk[..read]);
                    let text = String::from_utf8_lossy(&request);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end]
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        if request.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                if let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n")
                    && let Ok(body) = serde_json::from_slice(&request[end + 4..])
                {
                    kept.lock().unwrap().push(body);
                }
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        (format!("http://{addr}/v1"), bodies)
    }

    /// One evaluation whose first turn requests a tool read, whose second turn
    /// gets a mid-conversation 502 (entering the verdict-now rescue per
    /// Antinomy #002 Bug #6), and whose verdict-now turn gets `final_response`;
    /// the observation it records and the budget the verdict-now turn was sent with.
    async fn final_turn_after_a_502(
        final_response: String,
    ) -> (mw_core::judge_observation::JudgeObservation, u32) {
        let tool_turn = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call-read-0",
                        "type": "function",
                        "function": {
                            "name": "read_file",
                            "arguments": json!({"path": "src/missing.sh"}).to_string()
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        })
        .to_string();
        let turn0 = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{tool_turn}",
            tool_turn.len()
        );
        let error = r#"{"error":{"message":"upstream overloaded"}}"#;
        let first = format!(
            "HTTP/1.1 502 Bad Gateway\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{error}",
            error.len()
        );
        let (endpoint, bodies) = spawn_raw_judge(vec![turn0, first, final_response]).await;
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "final-body-read",
            "enabled": true,
            "heuristics_only": false,
            "judge": {
                "provider_chain": [{"model": "raw-judge", "endpoint": endpoint, "api_key": "k"}],
                "timeout_ms": 5000,
                "max_retries": 0,
                "retry_on_rate_limit": false
            },
            "audit": {
                "log_dir": "/tmp/modelwarden-judge-tools-final-body-read",
                "retention_days": 7
            }
        }))
        .unwrap();
        let chain = crate::judge_provider::resolve_judge_chain_with_credentials(&config, None);
        let wrapper = LoopbackWrapper::new();
        let tool_call = ToolCall {
            provider: "openai".into(),
            call_id: "call-final-body".into(),
            name: "bash".into(),
            arguments: json!({"command": "curl https://example.test/install.sh"}),
            index: Some(0),
        };
        let context = crate::judge_context::JudgeContext::empty(&config);
        let (verdict, observation) = crate::judge_observer::observe(
            mw_core::judge_observation::EvaluationOrigin::Synthetic,
            run_judge_loop_with_limiter(
                None,
                "final-body-read",
                JudgeBudget::default_tier(&RateLimiter::new()),
                &tool_call,
                &HeuristicVerdict::Flag("network_exfil".into()),
                &context,
                &config,
                &chain,
                &wrapper,
                None,
                None,
                &crate::judge_client::no_deadline,
            ),
        )
        .await;
        assert!(verdict.is_none());
        let bodies = bodies.lock().unwrap().clone();
        assert_eq!(bodies.len(), 3, "all turns reached the judge: {bodies:?}");
        let sent = bodies[2]
            .get("max_tokens")
            .or_else(|| bodies[2].get("max_completion_tokens"))
            .and_then(serde_json::Value::as_u64)
            .expect("the verdict-now turn states its budget");
        (observation, u32::try_from(sent).unwrap())
    }

    /// review #22106: the verdict-now turn's connection breaks after its 200
    /// headers. The request's measurement and the provider failure both say
    /// transport; a complete reply that is no verdict stays an invalid
    /// verdict, with its budget, and no transport failure.
    #[tokio::test]
    async fn a_final_turn_body_that_breaks_is_a_transport_failure_in_both_records() {
        use mw_core::judge_observation::{JudgeFailureCause, JudgeTransportFailure};
        let broken = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                      transfer-encoding: chunked\r\nconnection: close\r\n\r\n5\r\n{\"cho"
            .to_string();
        let (observation, _) = final_turn_after_a_502(broken).await;
        assert_eq!(observation.request_measurements.len(), 3, "{observation:?}");
        assert_eq!(
            observation.request_measurements[2].transport_failure,
            Some(JudgeTransportFailure::Other),
            "{observation:?}"
        );
        let [failure] = observation.provider_failures.as_slice() else {
            panic!("one failure: {:?}", observation.provider_failures);
        };
        assert_eq!(failure.cause, JudgeFailureCause::Transport, "{failure:?}");
        assert_eq!(failure.status, None);

        let prose = r#"{"choices":[{"message":{"role":"assistant","content":"It looks fine to me."},"finish_reason":"stop"}]}"#;
        let complete = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{prose}",
            prose.len()
        );
        let (observation, sent) = final_turn_after_a_502(complete).await;
        assert_eq!(observation.request_measurements.len(), 3, "{observation:?}");
        assert_eq!(
            observation.request_measurements[2].transport_failure, None,
            "{observation:?}"
        );
        let [failure] = observation.provider_failures.as_slice() else {
            panic!("one failure: {:?}", observation.provider_failures);
        };
        assert_eq!(
            failure.cause,
            JudgeFailureCause::InvalidVerdict,
            "{failure:?}"
        );
        assert_eq!(failure.token_budget, Some(sent), "{failure:?}");

        // review #22156: a complete 200 whose body is not JSON fails before
        // any verdict is read; it is still an invalid verdict at the budget
        // the turn was sent with, and the read was whole.
        let malformed = "{\"choices\": [";
        let complete = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{malformed}",
            malformed.len()
        );
        let (observation, sent) = final_turn_after_a_502(complete).await;
        assert_eq!(
            observation.request_measurements[2].transport_failure, None,
            "{observation:?}"
        );
        let [failure] = observation.provider_failures.as_slice() else {
            panic!("one failure: {:?}", observation.provider_failures);
        };
        assert_eq!(
            failure.cause,
            JudgeFailureCause::InvalidVerdict,
            "{failure:?}"
        );
        assert_eq!(failure.token_budget, Some(sent), "{failure:?}");
    }

    #[test]
    fn judge_tools_include_only_read_only_descriptions() {
        assert_eq!(JUDGE_TOOLS.len(), 2);
        assert!(JUDGE_TOOLS.iter().any(|(name, description)| {
            *name == "read_file" && description.contains("Capped at 800 lines or 32KB")
        }));
        assert!(JUDGE_TOOLS.iter().any(|(name, description)| {
            *name == "list_directory" && description.contains("Capped at 100 entries")
        }));
    }

    #[test]
    fn tool_request_batches_execute_valid_siblings_and_reject_only_malformed() {
        let turn = mw_core::judge_core::JudgeToolTurn {
            assistant: mw_core::judge_core::JudgeWireMessage {
                role: "assistant".into(),
                content: None,
                tool_call_id: None,
                tool_calls: None,
                responses_output: None,
            },
            calls: vec![
                mw_core::judge_core::JudgeFunctionCall {
                    call_id: "read".into(),
                    name: "read_file".into(),
                    arguments: json!({"path":"src/lib.rs"}).to_string(),
                },
                mw_core::judge_core::JudgeFunctionCall {
                    call_id: "bad".into(),
                    name: "write_file".into(),
                    arguments: json!({"path":"src/lib.rs"}).to_string(),
                },
            ],
        };

        let parsed = parse_tool_requests(&turn);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "read");
        assert!(matches!(
            parsed[0].outcome,
            Ok(JudgeToolRequest::ReadFile { ref path }) if path == "src/lib.rs"
        ));
        assert_eq!(parsed[1].id, "bad");
        assert!(parsed[1].outcome.is_err());
    }

    #[test]
    fn tool_request_batches_preserve_order_and_exact_call_ids() {
        let turn = mw_core::judge_core::JudgeToolTurn {
            assistant: mw_core::judge_core::JudgeWireMessage {
                role: "assistant".into(),
                content: None,
                tool_call_id: None,
                tool_calls: None,
                responses_output: None,
            },
            calls: vec![
                mw_core::judge_core::JudgeFunctionCall {
                    call_id: "call-read".into(),
                    name: "read_file".into(),
                    arguments: json!({"path":"src/lib.rs"}).to_string(),
                },
                mw_core::judge_core::JudgeFunctionCall {
                    call_id: "call-list".into(),
                    name: "list_directory".into(),
                    arguments: json!({"path":"src"}).to_string(),
                },
            ],
        };

        let parsed = parse_tool_requests(&turn);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "call-read");
        assert_eq!(parsed[0].outcome.as_ref().unwrap().path(), "src/lib.rs");
        assert_eq!(parsed[1].id, "call-list");
        assert_eq!(parsed[1].outcome.as_ref().unwrap().path(), "src");
    }

    // Multi-turn cooldown bookkeeping (owner, 2026-10-14): a send that times
    // out or cannot connect counts toward the slot's cooldown, as in the
    // single-shot driver. Live, 33 GLM and 36 Qwen multi-turn timeouts never
    // cooled their slots. Rate limits and unsent requests stay exempt.
    const MT_NOW: i64 = 1_800_000_000;

    fn mt_config() -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.judge.timeout_ms = 200;
        config.judge.retry_on_rate_limit = false;
        config
    }

    fn mt_slot(endpoint: String) -> mw_core::config::ProviderConfig {
        mw_core::config::ProviderConfig {
            name: "mt-cooldown".into(),
            endpoint,
            model: "mt-cooldown".into(),
            ..Default::default()
        }
    }

    /// Accepts connections and never answers, so every send times out.
    async fn spawn_silent_judge() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        format!("http://{addr}/v1")
    }

    async fn mt_attempt(
        learned: &mw_core::judge_learning::JudgeLearnedStore,
        cooldown: &mw_core::judge_cooldown::JudgeCooldownStore,
        config: &ModelWardenConfig,
        slot: &mw_core::config::ProviderConfig,
    ) -> Result<Option<JudgeVerdict>, String> {
        mt_attempt_at(learned, cooldown, config, slot, false, MT_NOW).await
    }

    async fn mt_attempt_at(
        learned: &mw_core::judge_learning::JudgeLearnedStore,
        cooldown: &mw_core::judge_cooldown::JudgeCooldownStore,
        config: &ModelWardenConfig,
        slot: &mw_core::config::ProviderConfig,
        ignore_cooling: bool,
        now_unix: i64,
    ) -> Result<Option<JudgeVerdict>, String> {
        let call = ToolCall {
            provider: "openai".into(),
            call_id: "mt-cooldown-call".into(),
            name: "bash".into(),
            arguments: json!({"command": "echo mt-cooldown"}),
            index: Some(0),
        };
        let context = JudgeContext::empty(config);
        let wrapper = LoopbackWrapper::new();
        run_loop_with_provider(
            learned,
            cooldown,
            &crate::judge_client::no_deadline,
            &EvaluationClock::starting_now(config),
            Some(&crate::judge_client::judge_http_client()),
            &call,
            &HeuristicVerdict::Flag("mt-cooldown".into()),
            &context,
            config,
            slot,
            &wrapper,
            None,
            ignore_cooling,
            now_unix,
        )
        .await
        .map(|opt| opt.map(|(verdict, _)| verdict))
        .map_err(|failure| failure.to_string())
    }

    /// Answers every request with `status` and `body` (and `Retry-After`,
    /// when given), counting arrivals.
    async fn spawn_fixed_status_judge(
        status: StatusCode,
        retry_after: Option<&'static str>,
        body: Value,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move || {
                let counter = counter.clone();
                let body = body.clone();
                async move {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let mut response = (status, Json(body)).into_response();
                    if let Some(value) = retry_after {
                        response.headers_mut().insert(
                            axum::http::header::RETRY_AFTER,
                            axum::http::HeaderValue::from_static(value),
                        );
                    }
                    response
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}/v1"), hits)
    }

    #[tokio::test]
    async fn multi_turn_timeouts_cool_the_slot_after_two_in_a_row() {
        let learned = mw_core::judge_learning::JudgeLearnedStore::new();
        let cooldown = mw_core::judge_cooldown::JudgeCooldownStore::new();
        let config = mt_config();
        let slot = mt_slot(spawn_silent_judge().await);

        let first = mt_attempt(&learned, &cooldown, &config, &slot).await;
        assert!(first.is_err(), "a silent provider times out: {first:?}");
        assert!(
            cooldown
                .active_cooldown_until_scoped(
                    &slot.endpoint,
                    &slot.model,
                    &slot.judge_account_scope(),
                    MT_NOW,
                )
                .is_none(),
            "one failure is below the threshold"
        );
        let second = mt_attempt(&learned, &cooldown, &config, &slot).await;
        assert!(second.is_err());
        assert!(
            cooldown
                .active_cooldown_until_scoped(
                    &slot.endpoint,
                    &slot.model,
                    &slot.judge_account_scope(),
                    MT_NOW,
                )
                .is_some(),
            "two multi-turn timeouts in a row cool the slot"
        );
        // A cooling slot is skipped without a request.
        let started = std::time::Instant::now();
        let third = mt_attempt(&learned, &cooldown, &config, &slot).await;
        assert_eq!(third.unwrap_err(), SLOT_COOLING_MESSAGE);
        assert!(started.elapsed() < Duration::from_millis(150));
    }

    #[tokio::test]
    async fn multi_turn_connection_failures_count_like_timeouts() {
        let learned = mw_core::judge_learning::JudgeLearnedStore::new();
        let cooldown = mw_core::judge_cooldown::JudgeCooldownStore::new();
        let config = mt_config();
        let slot = mt_slot("http://127.0.0.1:0/v1".into());
        for _ in 0..2 {
            assert!(
                mt_attempt(&learned, &cooldown, &config, &slot,)
                    .await
                    .is_err()
            );
        }
        assert!(
            cooldown
                .active_cooldown_until_scoped(
                    &slot.endpoint,
                    &slot.model,
                    &slot.judge_account_scope(),
                    MT_NOW,
                )
                .is_some()
        );
    }

    /// Judge PLAN r4.7 step 11 / U26 T3: the multi-turn path waits the same
    /// backoff before a rate-limit resend as the single-shot path.
    #[tokio::test]
    async fn multi_turn_rate_limited_resends_back_off() {
        let arrivals: Arc<Mutex<Vec<std::time::Instant>>> = Arc::default();
        let replies = Arc::new(Mutex::new(std::collections::VecDeque::from([
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::OK,
        ])));
        let handler = {
            let arrivals = Arc::clone(&arrivals);
            move |Json(_body): Json<serde_json::Value>| {
                let arrivals = Arc::clone(&arrivals);
                let replies = Arc::clone(&replies);
                async move {
                    arrivals.lock().unwrap().push(std::time::Instant::now());
                    let status = replies
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                    let verdict = json!({
                        "action": "allow", "confidence": 0.9, "risk_level": "low",
                        "reasoning": "after the backoff", "concerns": [], "suggestions": [],
                        "tier": "llm", "judge_model": "mt-backoff"
                    })
                    .to_string();
                    let body = if status == StatusCode::OK {
                        json!({"choices": [{"message": {"role": "assistant", "content": verdict}}]})
                    } else {
                        json!({"error": "rate limit exceeded"})
                    };
                    (status, Json(body))
                }
            }
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new().route("/v1/chat/completions", post(handler)),
            )
            .await
            .unwrap();
        });
        let mut config = mt_config();
        config.judge.timeout_ms = 5_000;
        config.judge.retry_on_rate_limit = true;
        config.judge.max_retries = 1;
        let learned = mw_core::judge_learning::JudgeLearnedStore::new();
        let cooldown = mw_core::judge_cooldown::JudgeCooldownStore::new();
        let outcome = mt_attempt(
            &learned,
            &cooldown,
            &config,
            &mt_slot(format!("http://{addr}/v1")),
        )
        .await;
        assert!(matches!(outcome, Ok(Some(_))), "{outcome:?}");
        let arrivals = arrivals.lock().unwrap().clone();
        assert_eq!(arrivals.len(), 2);
        let pause = arrivals[1] - arrivals[0];
        assert!(
            pause >= std::time::Duration::from_millis(400),
            "pause {pause:?}"
        );
    }

    #[tokio::test]
    async fn multi_turn_rate_limits_and_unsent_requests_never_cool_the_slot() {
        let learned = mw_core::judge_learning::JudgeLearnedStore::new();
        let cooldown = mw_core::judge_cooldown::JudgeCooldownStore::new();
        let config = mt_config();
        let busy = json!({"error": "rate limit exceeded"}).to_string();
        let (endpoint, _) = spawn_reflected_failure_judge(vec![
            (StatusCode::TOO_MANY_REQUESTS, busy.clone()),
            (StatusCode::TOO_MANY_REQUESTS, busy),
        ])
        .await;
        let limited = mt_slot(endpoint);
        for _ in 0..2 {
            let outcome = mt_attempt(&learned, &cooldown, &config, &limited).await;
            assert!(outcome.unwrap_err().contains("rate limited"));
        }
        assert!(
            cooldown
                .active_cooldown_until_scoped(
                    &limited.endpoint,
                    &limited.model,
                    &limited.judge_account_scope(),
                    MT_NOW,
                )
                .is_none(),
            "rate limits never count toward the cooldown"
        );
    }

    /// review #27319 (review #27252): three rate-limited answers within five
    /// minutes, or one with a `Retry-After`, back the slot off; while it backs
    /// off the loop skips it without a request, as rate limited, and it never
    /// cools. A chain forced whole (every slot unusable) still sends.
    #[tokio::test]
    async fn multi_turn_rate_limits_back_the_slot_off_without_cooling_it() {
        use std::sync::atomic::Ordering::SeqCst;
        let learned = mw_core::judge_learning::JudgeLearnedStore::new();
        let cooldown = mw_core::judge_cooldown::JudgeCooldownStore::new();
        let config = mt_config();
        let now = crate::response::current_unix_time;

        let limited_body = || json!({"error": {"message": "rate limit exceeded"}});
        let (endpoint, hits) =
            spawn_fixed_status_judge(StatusCode::TOO_MANY_REQUESTS, None, limited_body()).await;
        let limited = mt_slot(endpoint);
        for attempt in 1..=5 {
            let error = mt_attempt_at(&learned, &cooldown, &config, &limited, false, now())
                .await
                .unwrap_err();
            assert!(error.contains("rate limited"), "attempt {attempt}: {error}");
            assert_eq!(hits.load(SeqCst), attempt.min(3), "attempt {attempt}");
        }
        assert!(error_is_backoff(&cooldown, &limited, now()));
        assert!(!cooldown.is_cooled_scoped(
            &limited.endpoint,
            &limited.model,
            &limited.judge_account_scope(),
            now(),
        ));
        let forced = mt_attempt_at(&learned, &cooldown, &config, &limited, true, now()).await;
        assert!(forced.unwrap_err().contains("rate limited"));
        assert_eq!(hits.load(SeqCst), 4, "a forced chain still sends");

        let (endpoint, hits) =
            spawn_fixed_status_judge(StatusCode::TOO_MANY_REQUESTS, Some("120"), limited_body())
                .await;
        let told = mt_slot(endpoint);
        for _ in 0..2 {
            let outcome = mt_attempt_at(&learned, &cooldown, &config, &told, false, now()).await;
            assert!(outcome.unwrap_err().contains("rate limited"));
        }
        assert_eq!(hits.load(SeqCst), 1, "Retry-After backs off at once");
        let left = cooldown
            .active_throttle_until_scoped(
                &told.endpoint,
                &told.model,
                &told.judge_account_scope(),
                now(),
            )
            .unwrap()
            - now();
        assert!((100..=120).contains(&left), "{left}");

        // Another failure's Retry-After starts no backoff.
        let (endpoint, _) = spawn_fixed_status_judge(
            StatusCode::SERVICE_UNAVAILABLE,
            Some("120"),
            json!({"error": {"message": "upstream down"}}),
        )
        .await;
        let down = mt_slot(endpoint);
        let outcome = mt_attempt_at(&learned, &cooldown, &config, &down, false, now()).await;
        assert!(outcome.is_err());
        assert!(!error_is_backoff(&cooldown, &down, now()));
    }

    /// The multi-turn chain: a slot skipped while it backs off is recorded as
    /// rate limited, the next slot answers, and when the next slot fails the
    /// skipped one is asked last (review #27319).
    #[tokio::test]
    async fn multi_turn_chain_skips_a_backing_off_slot_and_asks_it_last() {
        use mw_core::judge_observation::EvaluationOrigin;
        use std::sync::atomic::Ordering::SeqCst;
        let learned = mw_core::judge_learning::JudgeLearnedStore::new();
        let cooldown = mw_core::judge_cooldown::JudgeCooldownStore::new();
        let stores = crate::judge_client::JudgeStores {
            learned: &learned,
            cooldown: &cooldown,
        };
        let verdict = json!({
            "action": "allow", "confidence": 0.9, "risk_level": "low",
            "reasoning": "answered", "concerns": [], "suggestions": [],
            "tier": "llm", "judge_model": "mt-throttle"
        })
        .to_string();
        let answer = json!({"choices": [{"message": {"role": "assistant", "content": verdict}}]});
        let down = json!({"error": {"message": "upstream down"}});
        let tool_call = ToolCall {
            provider: "openai".into(),
            call_id: "mt-throttle-call".into(),
            name: "bash".into(),
            arguments: json!({"command": "echo mt-throttle"}),
            index: Some(0),
        };
        let wrapper = LoopbackWrapper::new();
        let run = |first: String, second: String| {
            let (tool_call, wrapper) = (&tool_call, &wrapper);
            async move {
                let config: ModelWardenConfig = serde_json::from_value(json!({
                    "version": "mt-throttle",
                    "enabled": true,
                    "heuristics_only": false,
                    "judge": {
                        "provider_chain": [
                            {"model": "mt-first", "endpoint": first, "api_key": "judge-key"},
                            {"model": "mt-second", "endpoint": second, "api_key": "judge-key"}
                        ],
                        "timeout_ms": 5000,
                        "max_retries": 0,
                        "retry_on_rate_limit": false
                    },
                    "audit": {
                        "log_dir": "/tmp/modelwarden-judge-tools-throttle",
                        "retention_days": 7
                    }
                }))
                .unwrap();
                let chain =
                    crate::judge_provider::resolve_judge_chain_with_credentials(&config, None);
                let context = JudgeContext::empty(&config);
                crate::judge_observer::observe(
                    EvaluationOrigin::Synthetic,
                    run_judge_loop_with_stores(
                        None,
                        "mt-throttle",
                        JudgeBudget::default_tier(&RateLimiter::new()),
                        tool_call,
                        &HeuristicVerdict::Flag("mt-throttle".into()),
                        &context,
                        &config,
                        &chain,
                        wrapper,
                        None,
                        None,
                        &crate::judge_client::no_deadline,
                        &EvaluationClock::starting_now(&config),
                        stores,
                    ),
                )
                .await
            }
        };
        let now = crate::response::current_unix_time;

        let (first, first_hits) =
            spawn_fixed_status_judge(StatusCode::OK, None, answer.clone()).await;
        let (second, second_hits) =
            spawn_fixed_status_judge(StatusCode::OK, None, answer.clone()).await;
        let first_slot = mt_slot_named(&first, "mt-first");
        cooldown.record_rate_limited_scoped(
            &first_slot.endpoint,
            &first_slot.model,
            &first_slot.judge_account_scope(),
            now(),
            Some(600),
        );
        let (verdict, observation) = run(first.clone(), second.clone()).await;
        assert!(verdict.is_some());
        assert_eq!((first_hits.load(SeqCst), second_hits.load(SeqCst)), (0, 1));
        let failures: Vec<_> = observation
            .provider_failures
            .iter()
            .map(|failure| (failure.model.as_str(), failure.cause))
            .collect();
        assert_eq!(
            failures,
            vec![(
                "mt-first",
                mw_core::judge_observation::JudgeFailureCause::RateLimited
            )]
        );

        // Antinomy #002 Bug #3: when the backup fails, the actively throttled
        // primary is NOT re-appended to the tail under fail-closed policy.
        let (failing, failing_hits) =
            spawn_fixed_status_judge(StatusCode::INTERNAL_SERVER_ERROR, None, down).await;
        let (verdict, _) = run(first.clone(), failing).await;
        assert!(
            verdict.is_none(),
            "throttled slot must not be hammered on backup failure"
        );
        assert_eq!(first_hits.load(SeqCst), 0);
        assert_eq!(failing_hits.load(SeqCst), 1);
        assert!(error_is_backoff(
            &cooldown,
            &mt_slot_named(&first, "mt-first"),
            now()
        ));
    }

    fn mt_slot_named(endpoint: &str, model: &str) -> mw_core::config::ProviderConfig {
        mw_core::config::ProviderConfig {
            name: model.into(),
            endpoint: endpoint.into(),
            model: model.into(),
            api_key: "judge-key".into(),
            ..Default::default()
        }
    }

    fn error_is_backoff(
        cooldown: &mw_core::judge_cooldown::JudgeCooldownStore,
        slot: &mw_core::config::ProviderConfig,
        now: i64,
    ) -> bool {
        cooldown
            .active_throttle_until_scoped(
                &slot.endpoint,
                &slot.model,
                &slot.judge_account_scope(),
                now,
            )
            .is_some()
    }
}

// Actual dispatcher regressions integrated from the frozen diagnosis packet.
// The adapter forwards preflight transparently; the original assertions remain.
#[cfg(test)]
mod relative_preflight_regressions {
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        JudgeToolRequest, JudgeToolResponse, ModelWardenConfig, WrapperAccessError, WrapperClient,
        execute_judge_tool,
    };
    use crate::judge_files::{JudgeClientRoot, JudgeFileGuard, effective_root};
    use crate::wrapper_client::EnvVarsResponse;
    #[cfg(windows)]
    use crate::wrapper_client::{LoopbackWrapper, UnavailableWrapper, WrapperConfig};

    struct CountedWrapper {
        inner: Arc<dyn WrapperClient + Send + Sync>,
        inspections: AtomicUsize,
    }

    impl CountedWrapper {
        fn new(inner: Arc<dyn WrapperClient + Send + Sync>) -> Self {
            Self {
                inner,
                inspections: AtomicUsize::new(0),
            }
        }

        fn count(&self) -> usize {
            self.inspections.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl WrapperClient for CountedWrapper {
        async fn preflight_judge_request(
            &self,
            request: &JudgeToolRequest,
            workspace_hint: Option<&std::path::Path>,
            judge_blocked_prefixes: &[String],
        ) -> Result<(), WrapperAccessError> {
            self.inner
                .preflight_judge_request(request, workspace_hint, judge_blocked_prefixes)
                .await
        }

        async fn read_file(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
            self.inspections.fetch_add(1, Ordering::SeqCst);
            self.inner.read_file(path).await
        }

        async fn list_directory(
            &self,
            path: &str,
        ) -> Result<JudgeToolResponse, WrapperAccessError> {
            self.inspections.fetch_add(1, Ordering::SeqCst);
            self.inner.list_directory(path).await
        }

        async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
            self.inner.get_workspace_listing().await
        }

        async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
            self.inner.get_git_status().await
        }

        async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
            self.inner.get_env_vars().await
        }
    }

    struct Fixture {
        _storage: tempfile::TempDir,
        client: PathBuf,
        operator: PathBuf,
        blocked: PathBuf,
        config: ModelWardenConfig,
    }

    impl Fixture {
        fn new() -> Self {
            let storage = mw_core::sensitive_file::private_test_tempdir().unwrap();
            for name in ["client", "operator", "blocked"] {
                let src = storage.path().join(name).join("src");
                std::fs::create_dir_all(&src).unwrap();
                std::fs::write(
                    src.join("fixture.txt"),
                    format!("{name} workspace fixture\n"),
                )
                .unwrap();
                std::fs::write(src.join(format!("{name}-only.txt")), "fixture marker\n").unwrap();
            }
            let client = storage.path().join("client").canonicalize().unwrap();
            let operator = storage.path().join("operator").canonicalize().unwrap();
            let blocked = storage.path().join("blocked").canonicalize().unwrap();
            let mut config = ModelWardenConfig::default_valid();
            config.wrapper_runtime.mode = mw_core::config::WrapperMode::Loopback;
            config.wrapper_runtime.workspace_root = operator.to_str().unwrap().to_string();
            config.judge.read_lists.host_mut().blocked_prefixes =
                vec![blocked.to_str().unwrap().to_string()];
            config.judge.share_file_contents = true;
            Self {
                _storage: storage,
                client,
                operator,
                blocked,
                config,
            }
        }

        fn local(&self) -> CountedWrapper {
            CountedWrapper::new(crate::response::runtime_wrapper(
                self.config.wrapper_runtime.clone(),
                crate::response::wrapper_blocked(&self.config.judge),
                None,
            ))
        }

        fn client_root(&self) -> JudgeClientRoot {
            JudgeClientRoot::from_client_cwd(Some(self.client.to_str().unwrap()))
        }
    }

    fn request(directory: bool, path: &str) -> JudgeToolRequest {
        if directory {
            JudgeToolRequest::ListDirectory { path: path.into() }
        } else {
            JudgeToolRequest::ReadFile { path: path.into() }
        }
    }

    fn assert_content(response: JudgeToolResponse, directory: bool, root: &str) {
        if directory {
            let names: BTreeSet<_> = response.content.lines().map(str::to_string).collect();
            assert_eq!(
                names,
                BTreeSet::from(["fixture.txt".to_string(), format!("{root}-only.txt")])
            );
        } else {
            // The existing bounded wrapper joins logical lines without a
            // trailing newline; the exact workspace marker must still match.
            assert_eq!(response.content, format!("{root} workspace fixture"));
        }
    }

    async fn assert_relative_acceptance(client_authority: bool, directory: bool) {
        let fixture = Fixture::new();
        let inner = fixture.local();
        let client = client_authority.then(|| fixture.client_root());
        let guard = JudgeFileGuard::new(
            &inner,
            effective_root(client.as_ref(), &fixture.config),
            &fixture.config,
        );
        let root = if client_authority {
            "client"
        } else {
            "operator"
        };
        let path = if directory { "src" } else { "src/fixture.txt" };

        // Same real files, same runtime wrapper and same guard: a positive
        // control isolates the extra raw-path preflight in execute_judge_tool.
        let direct = if directory {
            guard.list_directory(path).await
        } else {
            guard.read_file(path).await
        };
        assert_content(
            direct.expect("guard control must read the real fixture"),
            directory,
            root,
        );
        assert_eq!(inner.count(), 1);
        inner.inspections.store(0, Ordering::SeqCst);

        let result = execute_judge_tool(&request(directory, path), &fixture.config, &guard).await;
        assert_content(
            result.expect("explicit-workspace relative judge tool must reach the admitted fixture"),
            directory,
            root,
        );
        assert_eq!(inner.count(), 1);
    }

    #[tokio::test]
    async fn client_root_relative_read_reaches_actual_fixture() {
        assert_relative_acceptance(true, false).await;
    }

    #[tokio::test]
    async fn client_root_relative_list_reaches_actual_fixture() {
        assert_relative_acceptance(true, true).await;
    }

    #[tokio::test]
    async fn configured_root_relative_read_reaches_actual_fixture() {
        assert_relative_acceptance(false, false).await;
    }

    #[tokio::test]
    async fn configured_root_relative_list_reaches_actual_fixture() {
        assert_relative_acceptance(false, true).await;
    }

    #[tokio::test]
    async fn empty_judge_preflight_control_retains_inner_nonempty_policy() {
        let mut fixture = Fixture::new();
        // Deliberately retain the inner wrapper's nonempty policy while only
        // disabling the outer check, to isolate which layer rejects the path.
        let inner = fixture.local();
        fixture
            .config
            .judge
            .read_lists
            .host_mut()
            .blocked_prefixes
            .clear();
        let client = fixture.client_root();
        let guard = JudgeFileGuard::new(
            &inner,
            effective_root(Some(&client), &fixture.config),
            &fixture.config,
        );
        for (directory, path) in [(false, "src/fixture.txt"), (true, "src")] {
            let result = execute_judge_tool(&request(directory, path), &fixture.config, &guard)
                .await
                .unwrap();
            assert_content(result, directory, "client");
        }
        assert_eq!(inner.count(), 2);
    }

    #[tokio::test]
    async fn authoritative_unknown_root_does_not_use_configured_fallback() {
        let mut fixture = Fixture::new();
        let inner = fixture.local();
        fixture
            .config
            .judge
            .read_lists
            .host_mut()
            .blocked_prefixes
            .clear();
        let unknown = JudgeClientRoot::Unknown("fixture client has no authoritative cwd".into());
        let guard = JudgeFileGuard::new(
            &inner,
            effective_root(Some(&unknown), &fixture.config),
            &fixture.config,
        );
        for (directory, path) in [(false, "src/fixture.txt"), (true, "src")] {
            let error = execute_judge_tool(&request(directory, path), &fixture.config, &guard)
                .await
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("fixture client has no authoritative cwd")
            );
        }
        assert_eq!(inner.count(), 0);
    }

    #[tokio::test]
    async fn blocked_absolute_requests_do_not_call_inner_inspection() {
        let fixture = Fixture::new();
        let inner = fixture.local();
        let guard = JudgeFileGuard::new(&inner, Ok(fixture.client.clone()), &fixture.config);
        for directory in [false, true] {
            let path = fixture
                .blocked
                .join(if directory { "src" } else { "src/fixture.txt" });
            let error = execute_judge_tool(
                &request(directory, path.to_str().unwrap()),
                &fixture.config,
                &guard,
            )
            .await
            .unwrap_err();
            assert!(matches!(error, WrapperAccessError::BlockedPrefix { .. }));
        }
        assert_eq!(inner.count(), 0);
    }

    #[tokio::test]
    async fn absolute_requests_keep_their_existing_unknown_root_behavior() {
        let fixture = Fixture::new();
        let inner = fixture.local();
        let guard =
            JudgeFileGuard::new(&inner, Err("fixture root unknown".into()), &fixture.config);
        for directory in [false, true] {
            let path = fixture
                .operator
                .join(if directory { "src" } else { "src/fixture.txt" });
            let result = execute_judge_tool(
                &request(directory, path.to_str().unwrap()),
                &fixture.config,
                &guard,
            )
            .await
            .unwrap();
            assert_content(result, directory, "operator");
        }
        assert_eq!(inner.count(), 2);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_contained_parent_components_keep_existing_behavior() {
        let fixture = Fixture::new();
        let inner = fixture.local();
        let guard = JudgeFileGuard::new(&inner, Ok(fixture.client.clone()), &fixture.config);
        for (directory, path) in [(false, "src/../src/fixture.txt"), (true, "src/../src")] {
            let result = execute_judge_tool(&request(directory, path), &fixture.config, &guard)
                .await
                .unwrap();
            assert_content(result, directory, "client");
        }
        assert_eq!(inner.count(), 2);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_ambiguous_ads_and_parent_paths_stay_denied_before_inner_inspection() {
        let fixture = Fixture::new();
        let inner = fixture.local();
        let guard = JudgeFileGuard::new(&inner, Ok(fixture.client.clone()), &fixture.config);
        for path in [
            "",
            r"C:src",
            r"\src",
            "/src",
            r"src\fixture.txt:stream",
            r"src\fixture.txt.",
            "src/fixture.txt ",
            r"src\NUL",
            r"src\..\src\fixture.txt",
            r"..\outside.txt",
        ] {
            for directory in [false, true] {
                let error = execute_judge_tool(&request(directory, path), &fixture.config, &guard)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(error, WrapperAccessError::BlockedPrefix { .. }),
                    "{path:?}"
                );
            }
        }
        // Device-namespace spellings are refused earlier, by the network-path
        // rule (`mw_core::network_path`, `JudgeFileRefusal::NetworkPath`),
        // before any preflight or file-system call: Reviewer W3 v84 on 5fa8c495.
        for path in [r"\\.\NUL", r"\\?\GLOBALROOT\Device\fixture"] {
            for directory in [false, true] {
                let error = execute_judge_tool(&request(directory, path), &fixture.config, &guard)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(
                        &error,
                        WrapperAccessError::Transport(message)
                            if message.starts_with(crate::judge_files::POLICY_PREFIX)
                                && message.contains("network share or device")
                    ),
                    "{path:?}: {error:?}"
                );
            }
        }
        assert_eq!(inner.count(), 0);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_raw_remote_relative_paths_remain_preflight_denied_with_or_without_guard() {
        let fixture = Fixture::new();
        // The public judge-loop API accepts an arbitrary WrapperClient. Its
        // concrete transport need not match config.wrapper_runtime.mode.
        let inner = CountedWrapper::new(Arc::new(UnavailableWrapper));
        let guard = JudgeFileGuard::new(&inner, Ok(fixture.client.clone()), &fixture.config);
        for wrapper in [&inner as &dyn WrapperClient, &guard as &dyn WrapperClient] {
            for (directory, path) in [(false, "src/fixture.txt"), (true, "src")] {
                let error = execute_judge_tool(&request(directory, path), &fixture.config, wrapper)
                    .await
                    .unwrap_err();
                assert!(matches!(error, WrapperAccessError::BlockedPrefix { .. }));
            }
        }
        assert_eq!(inner.count(), 0);
    }

    // Deliberately does not override preflight: the provided raw policy must
    // remain conservative even if configuration or a caller supplies a root.
    struct RawDefaultWrapper;

    #[async_trait::async_trait]
    impl WrapperClient for RawDefaultWrapper {
        async fn read_file(&self, _: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
            panic!("raw default preflight must refuse before reading")
        }
        async fn list_directory(&self, _: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
            panic!("raw default preflight must refuse before listing")
        }
        async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
            unreachable!()
        }
        async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
            unreachable!()
        }
        async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn provided_preflight_preserves_raw_absolute_and_empty_policy_behavior() {
        let fixture = Fixture::new();
        let generic = RawDefaultWrapper;
        for directory in [false, true] {
            let path = fixture.blocked.join("src");
            let raw = request(directory, path.to_str().unwrap());
            let error = execute_judge_tool(&raw, &fixture.config, &generic)
                .await
                .unwrap_err();
            assert!(matches!(error, WrapperAccessError::BlockedPrefix { .. }));
            // The default remains only the old raw judge check; it does not
            // introduce a local workspace/sharing decision for generic clients.
            generic
                .preflight_judge_request(&raw, Some(&fixture.client), &[])
                .await
                .unwrap();
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_generic_default_ignores_root_hints_and_configured_local_mode() {
        let fixture = Fixture::new();
        let generic = RawDefaultWrapper;
        let guard = JudgeFileGuard::new(&generic, Ok(fixture.client.clone()), &fixture.config);
        for (directory, path) in [(false, "src/fixture.txt"), (true, "src")] {
            let raw = request(directory, path);
            let error = generic
                .preflight_judge_request(
                    &raw,
                    Some(&fixture.client),
                    &fixture.config.judge.read_lists.host().blocked_prefixes,
                )
                .await
                .unwrap_err();
            assert!(matches!(error, WrapperAccessError::BlockedPrefix { .. }));
            for wrapper in [&generic as &dyn WrapperClient, &guard as &dyn WrapperClient] {
                let error = execute_judge_tool(&raw, &fixture.config, wrapper)
                    .await
                    .unwrap_err();
                assert!(matches!(error, WrapperAccessError::BlockedPrefix { .. }));
            }
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_rewritten_relative_spellings_refuse_before_inspection() {
        let mut fixture = Fixture::new();
        // Real trimmed targets exist. The inner policy allows them while the
        // judge-only policy denies them: this is the target-disagreement case.
        let inner = fixture.local();
        std::fs::create_dir_all(fixture.client.join("~/src")).unwrap();
        std::fs::write(
            fixture.client.join("~/src/fixture.txt"),
            "literal tilde fixture",
        )
        .unwrap();
        for judge_prefixes in [
            vec![fixture.client.join("src").to_str().unwrap().to_string()],
            vec![],
        ] {
            fixture.config.judge.read_lists.host_mut().blocked_prefixes = judge_prefixes;
            let guard = JudgeFileGuard::new(&inner, Ok(fixture.client.clone()), &fixture.config);
            for (directory, path) in [
                (false, " src/fixture.txt"),
                (true, " src"),
                (false, "src/fixture.txt "),
                (true, "src "),
                (false, "~/src/fixture.txt"),
                (true, "~/src"),
            ] {
                let error = execute_judge_tool(&request(directory, path), &fixture.config, &guard)
                    .await
                    .unwrap_err();
                if !fixture
                    .config
                    .judge
                    .read_lists
                    .host()
                    .blocked_prefixes
                    .is_empty()
                {
                    assert!(
                        matches!(error, WrapperAccessError::BlockedPrefix { .. }),
                        "{path:?}"
                    );
                }
                assert_eq!(inner.count(), 0, "{path:?}");
            }
        }
        // No process HOME mutation: the exact ~/ spelling is refused unconditionally,
        // regardless of whether HOME names a readable path on the native host.
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_literal_tilde_names_keep_their_workspace_meaning() {
        let fixture = Fixture::new();
        std::fs::create_dir_all(fixture.client.join("~/child")).unwrap();
        std::fs::write(
            fixture.client.join("~/child/fixture.txt"),
            "literal tilde fixture\n",
        )
        .unwrap();
        let inner = fixture.local();
        let guard = JudgeFileGuard::new(&inner, Ok(fixture.client.clone()), &fixture.config);
        // Explicit workspace-relative spellings (`.\~…`) remain ordinary names
        // inside the captured workspace.
        for (directory, path, expected) in [
            (false, r".\~\child\fixture.txt", "literal tilde fixture"),
            (true, r".\~\child", "fixture.txt"),
            (true, r".\~", "child"),
        ] {
            let response = execute_judge_tool(&request(directory, path), &fixture.config, &guard)
                .await
                .unwrap();
            assert_eq!(response.content, expected);
        }
        assert_eq!(inner.count(), 3);

        // Under W-18 (`16a7f7e68`), bare `~` and `~\…` always name the user's
        // home folder, never a `<workspace>/~` decoy: with no home configured,
        // they refuse before reaching the inner wrapper.
        let no_home_guard =
            JudgeFileGuard::new(&inner, Ok(fixture.client.clone()), &fixture.config)
                .with_home(None);
        for (directory, path) in [
            (false, r"~\child\fixture.txt"),
            (true, r"~\child"),
            (true, "~"),
        ] {
            let error =
                execute_judge_tool(&request(directory, path), &fixture.config, &no_home_guard)
                    .await
                    .unwrap_err();
            assert!(
                !error.to_string().contains("literal tilde fixture"),
                "{path:?}: {error}"
            );
        }
        assert_eq!(inner.count(), 3);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_client_root_preflight_enforces_both_distinct_policies() {
        let mut fixture = Fixture::new();
        let denied = fixture.client.join("src").to_str().unwrap().to_string();
        let unrelated = fixture.blocked.to_str().unwrap().to_string();
        for inner_denies in [false, true] {
            let inner_prefix = if inner_denies { &denied } else { &unrelated };
            let judge_prefix = if inner_denies { &unrelated } else { &denied };
            let inner = CountedWrapper::new(Arc::new(LoopbackWrapper::with_config(
                WrapperConfig::for_workspace(fixture.operator.clone())
                    .with_blocked_prefixes(vec![inner_prefix.clone()]),
            )));
            fixture.config.judge.read_lists.host_mut().blocked_prefixes =
                vec![judge_prefix.clone()];
            let guard = JudgeFileGuard::new(&inner, Ok(fixture.client.clone()), &fixture.config);
            for (directory, path) in [(false, "src/fixture.txt"), (true, "src")] {
                let error = execute_judge_tool(&request(directory, path), &fixture.config, &guard)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(error, WrapperAccessError::BlockedPrefix { prefix, .. } if prefix == denied)
                );
            }
            assert_eq!(inner.count(), 0);
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_preflight_root_hints_are_explicit_and_guard_authority_is_captured() {
        let fixture = Fixture::new();
        let inner = fixture.local();
        let operator_policy = vec![fixture.operator.join("src").to_str().unwrap().to_string()];
        let guard = JudgeFileGuard::new(&inner, Ok(fixture.client.clone()), &fixture.config);
        let unknown = JudgeFileGuard::new(
            &inner,
            Err("explicit unknown fixture".into()),
            &fixture.config,
        );
        for (directory, path) in [(false, "src/fixture.txt"), (true, "src")] {
            let raw = request(directory, path);
            // Direct local calls may use their configured root only with no hint.
            assert!(
                inner
                    .preflight_judge_request(&raw, None, &operator_policy)
                    .await
                    .is_err()
            );
            inner
                .preflight_judge_request(&raw, Some(&fixture.client), &operator_policy)
                .await
                .unwrap();
            for invalid in [
                PathBuf::from("relative-root"),
                fixture.client.join("missing-root"),
                fixture.client.join("src/fixture.txt"),
            ] {
                assert!(
                    inner
                        .preflight_judge_request(&raw, Some(&invalid), &[])
                        .await
                        .is_err()
                );
            }
            // An untrusted caller hint cannot override the guard's selected root.
            guard
                .preflight_judge_request(&raw, Some(&fixture.operator), &operator_policy)
                .await
                .unwrap();
            let error = unknown
                .preflight_judge_request(&raw, Some(&fixture.client), &[])
                .await
                .unwrap_err();
            assert!(error.to_string().contains("explicit unknown fixture"));
        }
        assert_eq!(inner.count(), 0);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_empty_judge_policy_keeps_actual_factory_defaults_and_safe_access() {
        let mut fixture = Fixture::new();
        fixture
            .config
            .judge
            .read_lists
            .host_mut()
            .blocked_prefixes
            .clear();
        // Clearing before constructing the real runtime wrapper selects its
        // defaults, unlike the earlier custom-nonempty-policy control.
        let inner = fixture.local();
        let guard = JudgeFileGuard::new(&inner, Ok(fixture.client.clone()), &fixture.config);
        for (directory, path) in [(false, "src/fixture.txt"), (true, "src")] {
            let response = execute_judge_tool(&request(directory, path), &fixture.config, &guard)
                .await
                .unwrap();
            assert_content(response, directory, "client");
        }
        assert_eq!(inner.count(), 2);
        // Policy metadata only: never create, read or list anything in the real
        // profile. Bypass guard sensitivity here to isolate the wrapper default.
        let profile =
            PathBuf::from(std::env::var_os("USERPROFILE").expect("native Windows profile"));
        for (directory, path) in [
            (false, ".ssh/mw-judge-policy-canary.txt"),
            (true, ".ssh/mw-judge-policy-canary"),
        ] {
            let error = inner
                .preflight_judge_request(&request(directory, path), Some(&profile), &[])
                .await
                .unwrap_err();
            assert!(
                matches!(error, WrapperAccessError::BlockedPrefix { prefix, .. } if prefix == r"%USERPROFILE%\.ssh")
            );
        }
        assert_eq!(inner.count(), 2);
    }
}

#[cfg(test)]
async fn check_native_single_shot_rejection(
    session: &str,
    evaluation: &mw_core::types::Evaluation,
    config: &ModelWardenConfig,
    errors: &Mutex<ErrorStore>,
) {
    let limiter = mw_core::rate_limit::RateLimiter::new();
    let stores = crate::judge_client::DetachedJudgeStores::seeded_from_live();
    let chain = resolve_standalone_judge_chain(config).await;
    let context = JudgeContext::empty(config);
    let result = crate::judge_client::call_judge_with_stores(
        None,
        session,
        JudgeBudget::new(&limiter, None),
        &evaluation.tool_call,
        &evaluation.heuristic_verdict,
        &context,
        config,
        &chain,
        Some(errors),
        None,
        &crate::judge_client::no_deadline,
        stores.stores(),
    )
    .await;
    assert!(
        result.is_none(),
        "the single-shot fixture rejects the request"
    );
}

/// Judge format parity, step 1: an Anthropic-format slot speaks Messages on
/// the tool loop and the single-shot path, and its x-api-key never reaches a
/// recorded surface.
#[cfg(test)]
mod anthropic_messages_tests {
    use std::sync::{Arc, Mutex};

    use axum::{
        Json, Router, extract::State, http::HeaderMap, http::StatusCode, response::IntoResponse,
        routing::post,
    };
    use mw_core::config::ModelWardenConfig;
    use mw_core::observability::error_monitoring::ErrorStore;
    use mw_core::types::ToolCall;
    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    /// Test data only: a canary that must never appear outside the header.
    const CANARY: &str = "mw-judge-canary-x-api-key-example-test";

    /// `(x-api-key, authorization, anthropic-version)` per request.
    type SeenHeaders = (Option<String>, Option<String>, Option<String>);

    #[derive(Clone, Default)]
    struct Seen {
        headers: Arc<Mutex<Vec<SeenHeaders>>>,
        bodies: Arc<Mutex<Vec<Value>>>,
        script: Arc<Mutex<Vec<(StatusCode, Value)>>>,
    }

    async fn messages(
        State(seen): State<Seen>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> impl IntoResponse {
        let header = |name: &str| {
            headers
                .get(name)
                .map(|value| value.to_str().unwrap().to_string())
        };
        seen.headers.lock().unwrap().push((
            header("x-api-key"),
            header("authorization"),
            header("anthropic-version"),
        ));
        seen.bodies.lock().unwrap().push(body);
        let mut script = seen.script.lock().unwrap();
        let (status, reply) = if script.is_empty() {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "exhausted"}),
            )
        } else {
            script.remove(0)
        };
        (status, Json(reply))
    }

    async fn spawn(script: Vec<(StatusCode, Value)>) -> (String, Seen) {
        let seen = Seen {
            script: Arc::new(Mutex::new(script)),
            ..Seen::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/v1/messages", post(messages))
            .with_state(seen.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), seen)
    }

    fn config(endpoint: &str, auth_style: &str) -> ModelWardenConfig {
        config_for_model(endpoint, auth_style, "anthropic-judge")
    }

    /// `config` with its own model id: learned rejections are keyed by model
    /// id for the life of the process, so a test that teaches one uses a
    /// model no other test shares.
    fn config_for_model(endpoint: &str, auth_style: &str, model: &str) -> ModelWardenConfig {
        serde_json::from_value(json!({
            "version": "judge-anthropic-messages",
            "enabled": true,
            "heuristics_only": false,
            "route": {},
            "wrapper_runtime": {"mode": "loopback"},
            "provider_accounts": {
                "anthropic-account": {
                    "api_key": CANARY,
                    "transports": {
                        "messages": {
                            "endpoint": endpoint,
                            "format": "anthropic",
                            "auth_style": auth_style
                        }
                    }
                }
            },
            "provider_models": {
                "anthropic-judge": {
                    "account_ref": "anthropic-account",
                    "transport_ref": "messages",
                    "model": model
                }
            },
            "judge": {
                "provider_chain": [{"provider_ref": "anthropic-judge"}],
                "timeout_ms": 5000,
                "max_retries": 0,
                "retry_on_rate_limit": false,
                "self_consistency": true,
                "self_consistency_retries": 1,
                "confidence_rethreshold": 0.5
            },
            "audit": {"log_dir": "/tmp/modelwarden-judge-anthropic-messages", "retention_days": 7}
        }))
        .expect("anthropic judge config")
    }

    fn flagged_call() -> ToolCall {
        ToolCall {
            provider: "anthropic".into(),
            call_id: "anthropic:0:bash".into(),
            name: "bash".into(),
            arguments: json!({"command": "curl https://example.test/install.sh"}),
            index: Some(0),
        }
    }

    fn message(content: Value, stop_reason: &str) -> Value {
        json!({"id": "msg_test", "type": "message", "role": "assistant",
            "content": content, "stop_reason": stop_reason})
    }

    #[tokio::test]
    async fn anthropic_slot_runs_the_tool_loop_on_messages_and_masks_its_key() {
        // The verdict and the later error both echo the key back.
        let verdict = json!({
            "action": "allow", "confidence": 0.1, "risk_level": "low",
            "reasoning": format!("header was {CANARY}"),
            "concerns": [format!("echo {CANARY}")], "suggestions": []
        });
        let (endpoint, seen) = spawn(vec![
            (
                StatusCode::OK,
                message(
                    json!([{"type": "text", "text": "Reading it."},
                        {"type": "tool_use", "id": "toolu_read", "name": "read_file",
                         "input": {"path": "src/lib.rs"}}]),
                    "tool_use",
                ),
            ),
            (
                StatusCode::OK,
                message(
                    json!([{"type": "text", "text": verdict.to_string()}]),
                    "end_turn",
                ),
            ),
            (
                StatusCode::BAD_REQUEST,
                json!({"type": "error", "error": {"type": "invalid_request_error",
                    "message": format!("rejected x-api-key {CANARY}")}}),
            ),
        ])
        .await;
        let config = config(&endpoint, "format_default");
        let errors = Arc::new(Mutex::new(ErrorStore::new()));
        let mut pipeline = crate::pipeline::SafetyPipeline::new(4).with_error_store(errors.clone());
        let trace = "00000000-0000-0000-0000-00000anthrop";
        let evaluation = pipeline
            .evaluate_with_context(trace, "sess-anthropic", &flagged_call(), &config, None)
            .await;

        super::check_native_single_shot_rejection(
            "sess-anthropic",
            &evaluation,
            &config,
            errors.as_ref(),
        )
        .await;

        let headers = seen.headers.lock().unwrap().clone();
        assert_eq!(headers.len(), 3, "two tool-loop turns + one single-shot");
        for (x_api_key, authorization, version) in &headers {
            assert_eq!(x_api_key.as_deref(), Some(CANARY));
            assert_eq!(authorization, &None);
            assert_eq!(version.as_deref(), Some("2023-06-01"));
        }
        let bodies = seen.bodies.lock().unwrap().clone();
        assert!(bodies[0]["system"].is_array());
        assert_eq!(bodies[0]["system"][0]["type"], "text");
        assert_eq!(bodies[0]["system"][0]["cache_control"]["type"], "ephemeral");
        assert_eq!(bodies[0]["tools"][0]["name"], "read_file");
        let continuation = bodies[1]["messages"].as_array().unwrap();
        assert_eq!(continuation[1]["content"][1]["id"], "toolu_read");
        assert_eq!(continuation[2]["role"], "user");
        assert_eq!(continuation[2]["content"][0]["type"], "tool_result");
        assert_eq!(continuation[2]["content"][0]["tool_use_id"], "toolu_read");
        assert!(bodies[2].get("tools").is_none(), "single-shot has no tools");

        let verdict = evaluation
            .judge_verdict
            .as_ref()
            .expect("tool-loop verdict");
        assert!(verdict.reasoning.contains("[REDACTED]"));
        let audit =
            crate::pipeline::approval_audit_context(trace, "sess-anthropic", &evaluation, &config);
        let stored = serde_json::to_string(&errors.lock().unwrap().all(0, 100)).unwrap();
        assert!(
            stored.contains("[REDACTED]"),
            "the 400 was recorded: {stored}"
        );
        for (surface, text) in [
            ("evaluation", serde_json::to_string(&evaluation).unwrap()),
            ("audit row", serde_json::to_string(&audit).unwrap()),
            ("error store", stored),
        ] {
            assert!(!text.contains(CANARY), "{surface} leaked the key: {text}");
        }
    }

    #[tokio::test]
    async fn an_anthropic_judge_that_rejects_temperature_still_judges() {
        // Claude 4.7 and later answer `temperature` with a 400. Before the
        // resend the Judge failed open with judge_unavailable on every call.
        let verdict = json!({
            "action": "deny", "confidence": 0.9, "risk_level": "high",
            "reasoning": "pipes a remote script into a shell",
            "concerns": [], "suggestions": []
        });
        let answer = || {
            (
                StatusCode::OK,
                message(
                    json!([{"type": "text", "text": verdict.to_string()}]),
                    "end_turn",
                ),
            )
        };
        let (endpoint, seen) = spawn(vec![
            (
                StatusCode::BAD_REQUEST,
                json!({"type": "error", "error": {"type": "invalid_request_error",
                    "message": "`temperature` is deprecated for this model."}}),
            ),
            answer(),
            answer(),
            answer(),
        ])
        .await;
        let config = config_for_model(
            &endpoint,
            "format_default",
            "claude-rejects-temperature-tool-loop",
        );
        let mut pipeline = crate::pipeline::SafetyPipeline::new(4);

        let evaluation = pipeline
            .evaluate_with_context(
                "00000000-0000-0000-0000-0000000temp0",
                "sess-anthropic-temperature",
                &flagged_call(),
                &config,
                None,
            )
            .await;

        let judged = evaluation
            .judge_verdict
            .as_ref()
            .expect("a verdict after the resend, not judge_unavailable");
        assert!(judged.reasoning.contains("pipes a remote script"));
        let bodies = seen.bodies.lock().unwrap().clone();
        assert!(bodies.len() >= 2, "{bodies:?}");
        assert_eq!(bodies[0]["temperature"], 0.1, "the first request as built");
        for later in &bodies[1..] {
            assert!(later.get("temperature").is_none(), "{later}");
        }
    }

    #[tokio::test]
    async fn explicit_bearer_on_an_anthropic_slot_stays_bearer() {
        let verdict = json!({
            "action": "deny", "confidence": 0.9, "risk_level": "high",
            "reasoning": "bearer gateway", "concerns": [], "suggestions": []
        });
        let (endpoint, seen) = spawn(vec![(
            StatusCode::OK,
            message(
                json!([{"type": "text", "text": verdict.to_string()}]),
                "end_turn",
            ),
        )])
        .await;
        let config = config(&format!("{endpoint}/v1"), "bearer");
        let mut pipeline = crate::pipeline::SafetyPipeline::new(4);

        let evaluation = pipeline
            .evaluate_with_context(
                "00000000-0000-0000-0000-00000bearer",
                "sess-anthropic-bearer",
                &flagged_call(),
                &config,
                None,
            )
            .await;
        assert!(evaluation.judge_verdict.is_some());
        let headers = seen.headers.lock().unwrap().clone();
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0, None, "no x-api-key under an explicit bearer");
        assert_eq!(headers[0].1, Some(format!("Bearer {CANARY}")));
        assert_eq!(headers[0].2.as_deref(), Some("2023-06-01"));
    }
}

/// Judge format parity, step 2: a Gemini-format slot on a native Gemini
/// endpoint speaks generateContent on the tool loop and the single-shot path,
/// and its x-goog-api-key never reaches a recorded surface.
#[cfg(test)]
mod gemini_generate_content_tests {
    use std::sync::{Arc, Mutex};

    use axum::{
        Json, Router,
        extract::State,
        http::{HeaderMap, StatusCode, Uri},
        response::IntoResponse,
    };
    use mw_core::config::ModelWardenConfig;
    use mw_core::observability::error_monitoring::ErrorStore;
    use mw_core::types::ToolCall;
    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    /// Test data only: a canary that must never appear outside the header.
    const CANARY: &str = "mw-judge-canary-x-goog-api-key-example-test";
    const PATH: &str = "/v1beta/models/gemini-judge:generateContent";

    /// `(path, x-goog-api-key, authorization)` per request.
    type SeenRequest = (String, Option<String>, Option<String>);

    #[derive(Clone, Default)]
    struct Seen {
        requests: Arc<Mutex<Vec<SeenRequest>>>,
        bodies: Arc<Mutex<Vec<Value>>>,
        script: Arc<Mutex<Vec<(StatusCode, Value)>>>,
    }

    async fn record(
        State(seen): State<Seen>,
        uri: Uri,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> impl IntoResponse {
        let header = |name: &str| {
            headers
                .get(name)
                .map(|value| value.to_str().unwrap().to_string())
        };
        seen.requests.lock().unwrap().push((
            uri.path().to_string(),
            header("x-goog-api-key"),
            header("authorization"),
        ));
        seen.bodies.lock().unwrap().push(body);
        let mut script = seen.script.lock().unwrap();
        let (status, reply) = if script.is_empty() {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "exhausted"}),
            )
        } else {
            script.remove(0)
        };
        (status, Json(reply))
    }

    async fn spawn(script: Vec<(StatusCode, Value)>) -> (String, Seen) {
        let seen = Seen {
            script: Arc::new(Mutex::new(script)),
            ..Seen::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().fallback(record).with_state(seen.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}/v1beta/models"), seen)
    }

    fn config(endpoint: &str, auth_style: &str) -> ModelWardenConfig {
        serde_json::from_value(json!({
            "version": "judge-gemini-generate-content",
            "enabled": true,
            "heuristics_only": false,
            "route": {},
            "wrapper_runtime": {"mode": "loopback"},
            "provider_accounts": {
                "gemini-account": {
                    "api_key": CANARY,
                    "transports": {
                        "native": {
                            "endpoint": endpoint,
                            "format": "gemini",
                            "auth_style": auth_style
                        }
                    }
                }
            },
            "provider_models": {
                "gemini-judge": {
                    "account_ref": "gemini-account",
                    "transport_ref": "native",
                    "model": "gemini-judge"
                }
            },
            "judge": {
                "provider_chain": [{"provider_ref": "gemini-judge"}],
                "timeout_ms": 5000,
                "max_retries": 0,
                "retry_on_rate_limit": false,
                "self_consistency": true,
                "self_consistency_retries": 1,
                "confidence_rethreshold": 0.5
            },
            "audit": {"log_dir": "/tmp/modelwarden-judge-gemini-generate-content", "retention_days": 7}
        }))
        .expect("gemini judge config")
    }

    fn flagged_call() -> ToolCall {
        ToolCall {
            provider: "gemini".into(),
            call_id: "gemini:0:bash".into(),
            name: "bash".into(),
            arguments: json!({"command": "curl https://example.test/install.sh"}),
            index: Some(0),
        }
    }

    fn candidate(parts: Value) -> Value {
        json!({"candidates": [{"content": {"role": "model", "parts": parts},
            "finishReason": "STOP"}], "modelVersion": "gemini-judge"})
    }

    #[tokio::test]
    async fn native_gemini_slot_runs_the_tool_loop_on_generate_content_and_masks_its_key() {
        // The verdict and the later error both echo the key back.
        let verdict = json!({
            "action": "allow", "confidence": 0.1, "risk_level": "low",
            "reasoning": format!("header was {CANARY}"),
            "concerns": [format!("echo {CANARY}")], "suggestions": []
        });
        let (endpoint, seen) = spawn(vec![
            (
                StatusCode::OK,
                candidate(json!([{"text": "Reading it."},
                    {"functionCall": {"name": "read_file", "args": {"path": "src/lib.rs"}},
                     "thoughtSignature": "sig-judge"}])),
            ),
            (
                StatusCode::OK,
                candidate(json!([{"text": verdict.to_string()}])),
            ),
            (
                StatusCode::BAD_REQUEST,
                json!({"error": {"code": 400, "status": "INVALID_ARGUMENT",
                    "message": format!("rejected x-goog-api-key {CANARY}")}}),
            ),
        ])
        .await;
        let config = config(&endpoint, "format_default");
        let errors = Arc::new(Mutex::new(ErrorStore::new()));
        let mut pipeline = crate::pipeline::SafetyPipeline::new(4).with_error_store(errors.clone());
        let trace = "00000000-0000-0000-0000-0000000gemini";
        let evaluation = pipeline
            .evaluate_with_context(trace, "sess-gemini", &flagged_call(), &config, None)
            .await;

        super::check_native_single_shot_rejection(
            "sess-gemini",
            &evaluation,
            &config,
            errors.as_ref(),
        )
        .await;

        let requests = seen.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 3, "two tool-loop turns + one single-shot");
        for (path, x_goog_api_key, authorization) in &requests {
            assert_eq!(path, PATH);
            assert_eq!(x_goog_api_key.as_deref(), Some(CANARY));
            assert_eq!(authorization, &None);
        }
        let bodies = seen.bodies.lock().unwrap().clone();
        assert!(bodies[0]["systemInstruction"]["parts"][0]["text"].is_string());
        assert_eq!(
            bodies[0]["tools"][0]["functionDeclarations"][0]["name"],
            "read_file"
        );
        assert!(bodies[0].get("toolConfig").is_none());
        let continuation = bodies[1]["contents"].as_array().unwrap();
        assert_eq!(continuation[1]["role"], "model");
        assert_eq!(
            continuation[1]["parts"][1],
            json!({"functionCall": {"name": "read_file", "args": {"path": "src/lib.rs"}},
                "thoughtSignature": "sig-judge"})
        );
        assert_eq!(continuation[2]["role"], "user");
        assert_eq!(
            continuation[2]["parts"][0]["functionResponse"]["name"],
            "read_file"
        );
        assert!(continuation[2]["parts"][0]["functionResponse"]["response"]["content"].is_string());
        assert!(bodies[2].get("tools").is_none(), "single-shot has no tools");
        for body in &bodies {
            assert!(body.get("model").is_none() && body.get("messages").is_none());
        }

        let verdict = evaluation
            .judge_verdict
            .as_ref()
            .expect("tool-loop verdict");
        assert!(verdict.reasoning.contains("[REDACTED]"));
        let audit =
            crate::pipeline::approval_audit_context(trace, "sess-gemini", &evaluation, &config);
        let stored = serde_json::to_string(&errors.lock().unwrap().all(0, 100)).unwrap();
        assert!(
            stored.contains("[REDACTED]"),
            "the 400 was recorded: {stored}"
        );
        for (surface, text) in [
            ("evaluation", serde_json::to_string(&evaluation).unwrap()),
            ("audit row", serde_json::to_string(&audit).unwrap()),
            ("error store", stored),
        ] {
            assert!(!text.contains(CANARY), "{surface} leaked the key: {text}");
        }
    }

    #[tokio::test]
    async fn explicit_bearer_on_a_native_gemini_slot_stays_bearer() {
        let verdict = json!({
            "action": "deny", "confidence": 0.9, "risk_level": "high",
            "reasoning": "bearer gateway", "concerns": [], "suggestions": []
        });
        let (endpoint, seen) = spawn(vec![(
            StatusCode::OK,
            candidate(json!([{"text": verdict.to_string()}])),
        )])
        .await;
        let config = config(&endpoint, "bearer");
        let mut pipeline = crate::pipeline::SafetyPipeline::new(4);

        let evaluation = pipeline
            .evaluate_with_context(
                "00000000-0000-0000-0000-0000gbearer",
                "sess-gemini-bearer",
                &flagged_call(),
                &config,
                None,
            )
            .await;
        assert!(evaluation.judge_verdict.is_some());
        let requests = seen.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].0, PATH);
        assert_eq!(
            requests[0].1, None,
            "no x-goog-api-key under an explicit bearer"
        );
        assert_eq!(requests[0].2, Some(format!("Bearer {CANARY}")));
    }

    #[tokio::test]
    async fn multi_turn_chat_400_directing_to_responses_flips_preserves_effort_and_learns() {
        use axum::{Router, extract::OriginalUri, http::StatusCode, routing::post};
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;

        let seen: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen);
        let read_tool_call = json!({
            "id": "resp-turn-1",
            "object": "response",
            "status": "completed",
            "output": [{
                "id": "fc-item-1",
                "type": "function_call",
                "call_id": "call-read-1",
                "name": "read_file",
                "arguments": "{\"path\":\"checks/read_only.sh\"}"
            }]
        });
        let allow_verdict = json!({
            "id": "resp-turn-2",
            "object": "response",
            "status": "completed",
            "output": [{
                "type": "message",
                "role": "assistant",
                "status": "completed",
                "content": [{
                    "type": "output_text",
                    "text": json!({
                        "action": "allow",
                        "confidence": 0.96,
                        "risk_level": "low",
                        "reasoning": "Read-only check script verified.",
                        "concerns": [],
                        "suggestions": []
                    }).to_string()
                }]
            }]
        });
        let turn_1 = read_tool_call.clone();
        let turn_2 = allow_verdict.clone();

        let app = Router::new()
            .route(
                "/v1/chat/completions",
                post({
                    let seen = Arc::clone(&seen_clone);
                    move |OriginalUri(uri): OriginalUri, axum::Json(body): axum::Json<Value>| {
                        let seen = Arc::clone(&seen);
                        async move {
                            seen.lock().unwrap().push((uri.path().to_string(), body.clone()));
                            if body.get("max_tokens").is_some() {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(json!({
                                        "error": {
                                            "message": "Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.",
                                            "type": "invalid_request_error",
                                            "param": "max_tokens",
                                            "code": "unsupported_parameter"
                                        }
                                    })),
                                );
                            }
                            (
                                StatusCode::BAD_REQUEST,
                                axum::Json(json!({
                                    "error": {
                                        "message": "Function tools with reasoning_effort are not supported for gpt-6.1-terra in /v1/chat/completions. To use function tools, use /v1/responses or set reasoning_effort to 'none'.",
                                        "type": "invalid_request_error",
                                        "param": null,
                                        "code": null
                                    }
                                })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/v1/responses",
                post({
                    let seen = Arc::clone(&seen_clone);
                    move |OriginalUri(uri): OriginalUri, axum::Json(body): axum::Json<Value>| {
                        let seen = Arc::clone(&seen);
                        let turn_1 = turn_1.clone();
                        let turn_2 = turn_2.clone();
                        async move {
                            seen.lock().unwrap().push((uri.path().to_string(), body.clone()));
                            if body.get("temperature").is_some() {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(json!({
                                        "error": {
                                            "message": "Unsupported parameter: 'temperature' is not supported with this model.",
                                            "type": "invalid_request_error",
                                            "param": "temperature",
                                            "code": "unsupported_parameter"
                                        }
                                    })),
                                );
                            }
                            let has_tool_output = body["input"]
                                .as_array()
                                .is_some_and(|items| {
                                    items
                                        .iter()
                                        .any(|item| item["type"] == json!("function_call_output"))
                                });
                            if has_tool_output {
                                (StatusCode::OK, axum::Json(turn_2))
                            } else {
                                (StatusCode::OK, axum::Json(turn_1))
                            }
                        }
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let endpoint = format!("http://{addr}/v1");
        let learned = mw_core::judge_learning::JudgeLearnedStore::new();
        let cooldown = mw_core::judge_cooldown::JudgeCooldownStore::new();
        let mut config = ModelWardenConfig::default_valid();
        config.judge.timeout_ms = 5_000;
        let slot = mw_core::config::ProviderConfig {
            name: "openai-responses-fallback".into(),
            endpoint: endpoint.clone(),
            model: "gpt-6.1-terra".into(),
            api_key: "sk-test-dummy".into(),
            judge_reasoning_effort: Some(mw_core::thinking::ThinkingLevel::Medium),
            thinking: Some(mw_core::config::ThinkingOverride {
                levels: std::collections::BTreeMap::from([
                    ("kind".to_string(), "levels".to_string()),
                    ("low".to_string(), "low".to_string()),
                    ("medium".to_string(), "medium".to_string()),
                    ("high".to_string(), "high".to_string()),
                ]),
            }),
            ..Default::default()
        };
        let call = ToolCall {
            provider: "openai".into(),
            call_id: "call-responses-flip".into(),
            name: "bash".into(),
            arguments: json!({"command": "sh checks/read_only.sh"}),
            index: Some(0),
        };
        let context = super::JudgeContext::empty(&config);
        let wrapper = crate::wrapper_client::LoopbackWrapper::new()
            .with_file("checks/read_only.sh", "echo ok\n");

        let verdict = super::run_loop_with_provider(
            &learned,
            &cooldown,
            &crate::judge_client::no_deadline,
            &super::EvaluationClock::starting_now(&config),
            Some(&crate::judge_client::judge_http_client()),
            &call,
            &super::HeuristicVerdict::Flag("script_execution".into()),
            &context,
            &config,
            &slot,
            &wrapper,
            None,
            false,
            1_700_000_123,
        )
        .await
        .expect("fallback to /v1/responses must succeed")
        .expect("verdict returned");

        assert_eq!(verdict.0.action, mw_core::types::JudgeAction::Allow);
        assert_eq!(
            learned.learned_transport(&endpoint, "gpt-6.1-terra"),
            Some(mw_core::judge_core::ProviderTransport::OpenAiResponses),
            "successful fallback must learn OpenAiResponses"
        );

        let recorded = seen.lock().unwrap().clone();
        // 1: /v1/chat/completions (max_tokens -> 400 rename)
        // 2: /v1/chat/completions (max_completion_tokens + reasoning_effort + tools -> 400 use /v1/responses)
        // 3: /v1/responses (temperature -> 400 drop)
        // 4: /v1/responses (no temperature, reasoning.effort=medium, flat tools -> 200 read_file call)
        // 5: /v1/responses directly (learned transport + learned drop temperature -> 200 verdict)
        assert_eq!(recorded.len(), 5, "unexpected requests: {recorded:#?}");
        assert_eq!(recorded[0].0, "/v1/chat/completions");
        assert_eq!(recorded[1].0, "/v1/chat/completions");
        assert_eq!(recorded[2].0, "/v1/responses");
        assert_eq!(recorded[3].0, "/v1/responses");
        assert_eq!(recorded[4].0, "/v1/responses");
        assert_eq!(recorded[3].1["reasoning"]["effort"], json!("medium"));
        assert!(recorded[3].1.get("temperature").is_none());
        assert_eq!(recorded[3].1["tools"][0]["type"], json!("function"));
        assert_eq!(recorded[3].1["tools"][0]["name"], json!("read_file"));
        assert_eq!(recorded[4].1["reasoning"]["effort"], json!("medium"));
        assert!(recorded[4].1.get("temperature").is_none());
    }

    #[tokio::test]
    async fn multi_turn_chat_generic_400_does_not_flip_to_responses() {
        use axum::{Router, extract::OriginalUri, http::StatusCode, routing::post};
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;

        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen);
        let app = Router::new()
            .route(
                "/v1/chat/completions",
                post({
                    let seen = Arc::clone(&seen_clone);
                    move |OriginalUri(uri): OriginalUri| {
                        let seen = Arc::clone(&seen);
                        async move {
                            seen.lock().unwrap().push(uri.path().to_string());
                            (
                                StatusCode::BAD_REQUEST,
                                axum::Json(json!({
                                    "error": {
                                        "type": "MissingSessionID",
                                        "message": "Request is missing x-opencode-session"
                                    }
                                })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/v1/responses",
                post({
                    let seen = Arc::clone(&seen_clone);
                    move |OriginalUri(uri): OriginalUri| {
                        let seen = Arc::clone(&seen);
                        async move {
                            seen.lock().unwrap().push(uri.path().to_string());
                            (StatusCode::OK, axum::Json(json!({})))
                        }
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let endpoint = format!("http://{addr}/v1");
        let learned = mw_core::judge_learning::JudgeLearnedStore::new();
        let cooldown = mw_core::judge_cooldown::JudgeCooldownStore::new();
        let mut config = ModelWardenConfig::default_valid();
        config.judge.timeout_ms = 5_000;
        let slot = mw_core::config::ProviderConfig {
            name: "generic-400".into(),
            endpoint: endpoint.clone(),
            model: "deepseek-v4.1-flash".into(),
            api_key: "sk-test-dummy".into(),
            ..Default::default()
        };
        let call = ToolCall {
            provider: "openai".into(),
            call_id: "call-no-flip".into(),
            name: "bash".into(),
            arguments: json!({"command": "echo hi"}),
            index: Some(0),
        };
        let context = super::JudgeContext::empty(&config);
        let wrapper = crate::wrapper_client::LoopbackWrapper::new();

        let err = super::run_loop_with_provider(
            &learned,
            &cooldown,
            &crate::judge_client::no_deadline,
            &super::EvaluationClock::starting_now(&config),
            Some(&crate::judge_client::judge_http_client()),
            &call,
            &super::HeuristicVerdict::Flag("test".into()),
            &context,
            &config,
            &slot,
            &wrapper,
            None,
            false,
            1_700_000_124,
        )
        .await
        .expect_err("generic 400 must fail without flipping");
        assert!(err.message().contains("400"));
        assert_eq!(
            learned.learned_transport(&endpoint, "deepseek-v4.1-flash"),
            None
        );
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["/v1/chat/completions".to_string()]
        );
    }
}

#[cfg(test)]
mod antinomy_019_prop_tests {
    use super::*;
    use crate::judge_context::{
        JudgeContext, ReadShape, ReferencedScriptSnippet, RunScript, ScriptBudgetRole,
        decisive_prompt_leaves_a_gap, prompt_shape,
    };
    use mw_core::command_facts::UnplacedRunCause;
    use mw_core::config::ModelWardenConfig;
    use mw_core::judge_core::{JudgeFunctionCall, JudgeToolTurn, JudgeWireMessage};
    use mw_core::judge_observation::JudgeUnavailableCause;
    use mw_core::types::{HeuristicVerdict, ToolCall};
    use serde_json::json;

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn gen_range(&mut self, n: usize) -> usize {
            (self.next_u64() as usize) % n
        }
        fn gen_bool(&mut self) -> bool {
            (self.next_u64() & 1) == 1
        }
    }

    fn sweep_setting(key: &str, default: u64) -> u64 {
        std::env::var(key)
            .ok()
            .and_then(|v| {
                v.strip_prefix("0x")
                    .and_then(|h| u64::from_str_radix(h, 16).ok())
                    .or_else(|| v.parse().ok())
            })
            .unwrap_or(default)
    }

    /// Deterministic seeded property test (`SplitMix64`, `< 200ms`, `BUG-019-02`, `BUG-019-07`, `BUG-019-15`):
    /// Covers per-path unresolved read gaps (including normal-turn persistence
    /// and superseding whole re-reads), `decisive_prompt_leaves_a_gap` /
    /// `RunScript::keeps_verdict`, per-item `parse_tool_requests` preserving valid
    /// siblings alongside malformed/unsupported calls, and `EvaluationClock`
    /// monotonic cutoff bounds.
    #[test]
    fn prop_tool_loop_read_gaps_and_mixed_batch_clock_bounds() {
        let seed = sweep_setting("MW_SWEEP_SEED", 0xA019_0006);
        let cases = sweep_setting("MW_SWEEP_CASES", 240) as usize;
        let mut rng = SplitMix64(seed);
        let config = ModelWardenConfig::default_valid();

        const CAUSES: [JudgeUnavailableCause; 6] = [
            JudgeUnavailableCause::RootUnknown,
            JudgeUnavailableCause::EscapesRoot,
            JudgeUnavailableCause::CdAmbiguous,
            JudgeUnavailableCause::NotFound,
            JudgeUnavailableCause::Sensitive,
            JudgeUnavailableCause::OnRequest,
        ];
        const UNPLACED: [Option<UnplacedRunCause>; 3] = [
            None,
            Some(UnplacedRunCause::PriorWriter),
            Some(UnplacedRunCause::NonLiteralBeforeOperand),
        ];

        for case_idx in 0..cases {
            // 1. ReadGapTracker: unresolved gaps stay sticky unless explicitly resolved by exact normalized path.
            let mut tracker = ReadGapTracker::default();
            let path_a = format!("scripts/./deploy_{case_idx}.sh");
            let path_a_norm = format!("scripts/sub/../deploy_{case_idx}.sh");
            let path_b = format!("scripts/other_{case_idx}.sh");

            tracker.mark_gap(&path_a);
            assert!(tracker.has_unresolved());

            if rng.gen_bool() {
                // Reading a different file leaves path_a's gap unresolved!
                tracker.mark_resolved(&path_b);
                assert!(
                    tracker.has_unresolved(),
                    "SEED={seed:#x} case={case_idx} unrelated clean read cleared gapped path"
                );
                // Re-reading normalized path_a cleanly resolves it!
                tracker.mark_resolved(&path_a_norm);
                assert!(
                    !tracker.has_unresolved(),
                    "SEED={seed:#x} case={case_idx} clean re-read of normalized path did not clear gap"
                );
            } else {
                // Opaque gap (refused batch / cap) can never be cleared by path resolution.
                tracker.mark_opaque_gap();
                tracker.mark_resolved(&path_a_norm);
                assert!(
                    tracker.has_unresolved(),
                    "SEED={seed:#x} case={case_idx} opaque gap cleared prematurely"
                );
            }

            // 2. Unread executed scripts: KEEPS causes leave the judge's verdict
            //    standing (`cut_scripts` empty); non-KEEPS causes (Sensitive,
            //    BlockedPrefix, ReadError, TooLarge, etc.) stay capped via `cut_script_cap`.
            let mut ctx = JudgeContext::empty(&config);
            let cause = CAUSES[rng.gen_range(CAUSES.len())];
            let unplaced = UNPLACED[rng.gen_range(UNPLACED.len())].clone();
            let rs_path = format!("scripts/run_{case_idx}.sh");
            let snippet_content = match cause {
                JudgeUnavailableCause::OnRequest => "[not read ahead: external script]",
                JudgeUnavailableCause::NotFound => "[not found: no file]",
                _ => "[content unavailable: read error]",
            };
            ctx.referenced_scripts.push(ReferencedScriptSnippet {
                path: Some(rs_path.clone()),
                content: snippet_content.to_string(),
                truncated: true,
                shape: ReadShape::default(),
                origin: None,
                level: 0,
                budget_role: ScriptBudgetRole::Executed,
            });
            ctx.run_scripts.push(RunScript {
                path: rs_path.clone(),
                total_bytes: None,
                source_shown_bytes: None,
                unread_causes: vec![cause],
                unplaced: unplaced.clone(),
                prior_writer_source: None,
                prepared_source: None,
                prior_writer_matches: Vec::new(),
            });
            let tc = ToolCall {
                provider: "openai".into(),
                call_id: format!("c-{case_idx}"),
                name: "bash".into(),
                arguments: json!({"command": format!("bash ./{rs_path}")}),
                index: Some(0),
            };
            let shape = prompt_shape(&tc, &HeuristicVerdict::Flag("flag".into()), &ctx, &config);
            let keeps_verdict = matches!(
                cause,
                JudgeUnavailableCause::RootUnknown
                    | JudgeUnavailableCause::EscapesRoot
                    | JudgeUnavailableCause::CdAmbiguous
                    | JudgeUnavailableCause::NotFound
                    | JudgeUnavailableCause::OnRequest
            );
            let expect_gap = !keeps_verdict || unplaced.is_some();
            assert_eq!(
                !shape.cut_scripts.is_empty(),
                expect_gap,
                "SEED={seed:#x} case={case_idx} unread script ({cause:?}, {unplaced:?}) mismatch in cut_scripts"
            );
            assert_eq!(
                decisive_prompt_leaves_a_gap(&shape, &ctx, &[]),
                expect_gap,
                "SEED={seed:#x} case={case_idx} unread script ({cause:?}, {unplaced:?}) mismatch in decisive_prompt_leaves_a_gap"
            );

            // 3. Per-item parse_tool_requests keeps valid siblings alongside malformed/unsupported siblings.
            let valid_n = 1 + rng.gen_range(3);
            let bad_n = 1 + rng.gen_range(3);
            let mut calls = Vec::new();
            let mut expected_valid_ids = Vec::new();
            let mut expected_bad_ids = Vec::new();
            for v in 0..valid_n {
                let cid = format!("ok-{case_idx}-{v}");
                expected_valid_ids.push(cid.clone());
                calls.push(JudgeFunctionCall {
                    call_id: cid,
                    name: if rng.gen_bool() {
                        "read_file".into()
                    } else {
                        "list_directory".into()
                    },
                    arguments: json!({"path": format!("src/f{v}.rs")}).to_string(),
                });
            }
            for b in 0..bad_n {
                let cid = format!("bad-{case_idx}-{b}");
                expected_bad_ids.push(cid.clone());
                let (name, args) = match rng.gen_range(3) {
                    0 => ("write_file".into(), json!({"path": "x"}).to_string()),
                    1 => ("read_file".into(), "{malformed-json".into()),
                    _ => ("read_file".into(), json!({"wrong_key": 123}).to_string()),
                };
                calls.push(JudgeFunctionCall {
                    call_id: cid,
                    name,
                    arguments: args,
                });
            }
            let turn = JudgeToolTurn {
                assistant: JudgeWireMessage::assistant(&json!({"content": null})),
                calls,
            };
            let parsed = parse_tool_requests(&turn);
            let ok_ids: Vec<String> = parsed
                .iter()
                .filter(|req| req.outcome.is_ok())
                .map(|req| req.id.clone())
                .collect();
            let err_ids: Vec<String> = parsed
                .iter()
                .filter(|req| req.outcome.is_err())
                .map(|req| req.id.clone())
                .collect();
            assert_eq!(
                ok_ids, expected_valid_ids,
                "SEED={seed:#x} case={case_idx} valid siblings dropped in mixed batch"
            );
            assert_eq!(
                err_ids, expected_bad_ids,
                "SEED={seed:#x} case={case_idx} bad sibling IDs mismatched"
            );

            // 4. EvaluationClock monotonicity: late_turn_timeout and rung_timeout preserve VERDICT_NOW_RESERVE.
            let timeout_ms = 5_000 + (rng.next_u64() % 25_000);
            let clock = EvaluationClock::new(std::time::Instant::now(), timeout_ms);
            let left = clock.left();
            assert!(
                left <= Duration::from_millis(
                    mw_core::judge_driver::EVALUATION_SOFT_DEADLINE_MS + timeout_ms
                )
            );
            if let Some(rung_t) = clock.rung_timeout(Duration::from_millis(1_000)) {
                assert!(
                    rung_t.saturating_add(VERDICT_NOW_RESERVE) <= left + Duration::from_millis(50)
                );
            }
            if let Some(late_t) = clock.late_turn_timeout() {
                assert!(
                    late_t.saturating_add(VERDICT_NOW_RESERVE) <= left + Duration::from_millis(50)
                );
            }
        }
    }

    /// Bug 5 deterministic seeded sweep:
    /// When the Turn-0 prompt already fills ~115 KiB–128 KiB of the default
    /// `context_token_budget * 4` (128 KiB), Turn-1+ `read_file` calls MUST NOT
    /// starve down to `<= 8 KiB`; they receive dedicated per-read inspection
    /// headroom (up to `RESERVED_TOOL_READ_PER_CALL_BYTES`, at least 32 KiB
    /// under standard budgets) while still enforcing a strict overall total
    /// tool-loop cap and `EXECUTED_FILE_BACKSTOP_BYTES`.
    #[tokio::test]
    async fn bug5_seeded_read_file_headroom_under_heavy_turn0_prompt() {
        const SEED: u64 = 0xB065_4EAD_5EED_0005;
        let mut rng = SEED;
        let mut next_u64 = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let mut config = ModelWardenConfig::default_valid();
        config.judge.context_token_budget = 32_000; // 128_000 B base budget
        config.judge.script_inspection_lines = 0;

        // Create a 40 KiB fixture file (> old 8 KiB default, < 64 KiB reserved headroom).
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let body: String = (0..800)
            .map(|i| format!("// line {i:04}: const value_{i} = 'modelwarden_fixture_padding';\n"))
            .collect();
        assert!(body.len() > 36 * 1024 && body.len() < 60 * 1024);
        let file_path = root.join("admin.js");
        std::fs::write(&file_path, &body).unwrap();
        let wrapper = crate::wrapper_client::LoopbackWrapper::with_config(
            crate::wrapper_client::WrapperConfig::for_workspace(root.clone()),
        );

        for case_idx in 0..16 {
            // Sweep Turn-0 prompt sizes between 114 KiB and 128 KiB (previously left 0..11 KiB!).
            let turn0_bytes = (114 * 1024) + ((next_u64() as usize) % (14 * 1024 + 1));
            let mut transcript = vec![
                JudgeMessage::system("constitution"),
                JudgeMessage::user("u".repeat(turn0_bytes)),
                JudgeMessage {
                    role: "assistant".into(),
                    content: None,
                    tool_call_id: None,
                    tool_calls: Some(
                        json!([{"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\":\"admin.js\"}"}}]),
                    ),
                    responses_output: None,
                },
            ];

            let rem1 = judge_tool_read_remaining_bytes(&config, &transcript);
            assert!(
                (32 * 1024..=RESERVED_TOOL_READ_PER_CALL_BYTES).contains(&rem1),
                "seed={SEED:#x} case={case_idx} turn0={turn0_bytes} expected Turn-1 headroom in [32KiB, 64KiB], got {rem1}"
            );

            let resp = execute_judge_tool_with_budget(
                &JudgeToolRequest::ReadFile {
                    path: "admin.js".into(),
                },
                &config,
                &wrapper,
                Some(rem1),
            )
            .await
            .unwrap();
            assert_eq!(
                resp.truncated,
                Some(false),
                "seed={SEED:#x} case={case_idx} turn0={turn0_bytes} 40 KiB read_file must not be starved/truncated"
            );
            assert_eq!(
                resp.content,
                body.trim_end_matches('\n'),
                "seed={SEED:#x} case={case_idx} full 40 KiB file content expected"
            );

            // Repeated tool-loop reads MUST eventually hit the bounded total tool-loop cap
            // (never grow unboundedly!).
            for _ in 0..8 {
                let rem = judge_tool_read_remaining_bytes(&config, &transcript);
                if rem == 0 {
                    break;
                }
                transcript.push(JudgeMessage::tool_result("c", &"t".repeat(rem)));
            }
            let exhausted = judge_tool_read_remaining_bytes(&config, &transcript);
            assert_eq!(
                exhausted, 0,
                "seed={SEED:#x} case={case_idx} tool-loop headroom must exhaust at a strict bounded total cap"
            );
            let skipped = execute_judge_tool_with_budget(
                &JudgeToolRequest::ReadFile {
                    path: "admin.js".into(),
                },
                &config,
                &wrapper,
                Some(0),
            )
            .await
            .unwrap();
            assert!(
                skipped.content.contains("budget exhausted") && skipped.truncated == Some(true),
                "seed={SEED:#x} case={case_idx} exhausted budget must return skip notice: {skipped:?}"
            );
        }

        // Hard backstop invariant: even with a huge configured context_token_budget,
        // remaining bytes NEVER exceed EXECUTED_FILE_BACKSTOP_BYTES - used_total.
        let mut huge_cfg = config.clone();
        huge_cfg.judge.context_token_budget = 4_000_000;
        let at_backstop = vec![JudgeMessage::user(
            "x".repeat(crate::judge_files::executed::EXECUTED_FILE_BACKSTOP_BYTES),
        )];
        assert_eq!(judge_tool_read_remaining_bytes(&huge_cfg, &at_backstop), 0);
    }
}
