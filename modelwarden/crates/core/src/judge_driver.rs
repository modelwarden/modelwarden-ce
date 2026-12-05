//! Single per-provider-slot attempt driver (plan `judge-chain-self-healing`
//! T7 escalation ladder + ceilings, T8 transport fallback).
//!
//! One home for the decisions the three failover sites used to copy:
//!
//! - cooldown gating up front ([`ProviderAttemptOutcome::cooled`]; every site
//!   uniformly skips to its next provider on that outcome)
//! - effective-budget selection from learned facts vs config default
//! - transport selection: a proven Responses fact goes straight to Responses;
//!   unknown shapes start on Chat Completions with ONE fallback resend on a
//!   conservatively-shaped error
//! - escalation rungs ONLY on the reasoning-exhaustion signal
//!   (`NoContentReasoning`): base → 2× → 4× capped at
//!   [`crate::judge_core::MAX_JUDGE_BUDGET`], at most 2 extra rungs, skipped
//!   once the evaluation soft deadline has elapsed
//! - strict store bookkeeping: successes ratchet budgets downward and clear
//!   cooldowns; terminal failures record errors + feed the consecutive-doom
//!   counter; rate limiting is owned by the caller's HTTP closure and is
//!   deliberately NOT recorded as error or doom
//!
//! HTTP stays at the call sites: senders are closures so mock servers in
//! tests and real reqwest clients in production share identical policy.
//! The multi-turn tool loop cannot use this whole wrapper (its transcript
//! evolves per turn), so it consumes the same primitives —
//! [`initial_budget`], [`BudgetLadder`], [`classify_exchange`] — and keeps an
//! in-slot sticky budget instead of re-running the ladder per turn.

use serde_json::Value;

use crate::judge_cooldown::JudgeCooldownStore;
use crate::judge_core::{
    INVALID_GEMINI_ENDPOINT, JudgeAttemptError, JudgeToolTurn, JudgeWireMessage, MAX_JUDGE_BUDGET,
    NormalizedJudgeResponse, ProviderTransport, build_chat_body, build_gemini_body,
    build_messages_body, build_responses_body, is_responses_shaped_error, judge_request_url,
    normalize_judge_response, parse_judge_verdict_with_salvage,
};
use crate::judge_learning::JudgeLearnedStore;
use crate::types::{JudgeVerdict, ProviderFormat};

/// Maximum escalation retries per provider slot (2× then 4×).
pub const MAX_ESCALATION_RETRIES: u32 = 2;
/// Evaluation soft deadline: escalations and transport-fallbacks are skipped
/// once elapsed; attempts already running finish. Callers seed one clock for
/// the whole evaluation.
pub const EVALUATION_SOFT_DEADLINE_MS: u64 = 45_000;

/// Budget ladder state shared by the driver and the multi-turn site.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BudgetLadder {
    /// Budget the slot started on (learned effective or config default).
    pub base: u32,
    /// Current working budget.
    pub current: u32,
    /// Remaining escalation retries.
    pub rungs_left: u32,
}

impl BudgetLadder {
    pub fn new(base: u32) -> Self {
        Self {
            base,
            current: base,
            rungs_left: MAX_ESCALATION_RETRIES,
        }
    }

    /// Next rung (2× current), hard-capped at MAX_JUDGE_BUDGET.
    /// Returns `None` when rungs are exhausted or already at the cap.
    pub fn escalate(&mut self) -> Option<u32> {
        if self.rungs_left == 0 {
            return None;
        }
        let doubled = self.current.saturating_mul(2).min(MAX_JUDGE_BUDGET);
        if doubled <= self.current {
            self.rungs_left = 0;
            return None;
        }
        self.current = doubled;
        self.rungs_left -= 1;
        Some(self.current)
    }
}

/// Initial budget for a slot: the learned working value when trusted,
/// otherwise the config default.
pub fn initial_budget(
    learned: &JudgeLearnedStore,
    endpoint: &str,
    model: &str,
    config_default_max_tokens: u32,
    now: i64,
) -> u32 {
    learned.effective_budget_for(endpoint, model, config_default_max_tokens, now)
}

/// Downward re-probe decision: when the trusted learned
/// effective budget exceeds the configured default AND the slot has strung
/// together a multiple of
/// [`crate::judge_learning::RE_PROBE_EVERY_N_SUCCESSES`] consecutive
/// successes, the drivers spend their first request at `config_default_max_tokens`.
/// A verdict there is recorded with that smaller working budget (the store
/// min-ratchets downward); a no-content outcome continues the attempt from
/// the LEARNED budget; any failure resets the streak counter as usual.
///
/// Read-only: it never mutates learning state — consumption happens through
/// the normal success/error bookkeeping of the driving attempt.
pub fn should_re_probe(
    learned: &JudgeLearnedStore,
    endpoint: &str,
    model: &str,
    config_default_max_tokens: u32,
    now: i64,
) -> bool {
    let Some(entry) = learned.get(endpoint, model) else {
        return false;
    };
    crate::judge_learning::is_trusted_value(&entry, now)
        && entry.effective_max_tokens != crate::judge_learning::BUDGET_UNKNOWN
        && entry.effective_max_tokens > config_default_max_tokens
        && entry.success_streak > 0
        && entry.success_streak % crate::judge_learning::RE_PROBE_EVERY_N_SUCCESSES == 0
}

/// How one raw judge completion body classified. Shared by every exchange
/// consumer (driver + multi-turn loop + debug path) so parse/salvage/tool
/// discrimination semantics never drift between sites.
#[derive(Debug, Clone)]
pub enum ExchangeClassification {
    /// Contract-valid verdict, possibly salvaged from a reasoning channel.
    Verdict {
        verdict: JudgeVerdict,
        salvaged: bool,
    },
    /// Model asked to call a judge tool (multi-turn continues).
    ToolCall(JudgeToolTurn),
    /// 200 but no usable verdict while a reasoning channel was present —
    /// the reasoning-model escalation signal.
    NoContentReasoning(Option<String>),
    /// 200 but no verdict and no reasoning channel.
    EmptyContent,
    /// Transport/HTTP-level failure or rate limit.
    Failed(JudgeAttemptError),
}

/// Classify one raw Chat/Responses completion body.
pub fn classify_exchange(response: &Value) -> ExchangeClassification {
    // Lenient legacy path: some test/tooling judges respond with a bare
    // verdict object instead of a chat-completions envelope.
    if crate::judge_core::is_bare_judge_verdict(response) {
        let mut direct = response.clone();
        if crate::judge_core::normalize_judge_verdict_value(&mut direct).is_ok()
            && let Ok(verdict) = serde_json::from_value::<JudgeVerdict>(direct)
        {
            return ExchangeClassification::Verdict {
                verdict,
                salvaged: false,
            };
        }
    }

    let extracted = match normalize_judge_response(response) {
        Ok(NormalizedJudgeResponse::Completed { message, tool_turn }) => {
            if let Some(turn) = tool_turn {
                return ExchangeClassification::ToolCall(*turn);
            }
            message
        }
        Ok(NormalizedJudgeResponse::BudgetExhausted { reasoning }) => {
            return if reasoning.is_some() {
                ExchangeClassification::NoContentReasoning(reasoning)
            } else {
                ExchangeClassification::EmptyContent
            };
        }
        Err(error) => {
            return ExchangeClassification::Failed(JudgeAttemptError::InvalidVerdict(error));
        }
    };

    match parse_judge_verdict_with_salvage(response.clone()) {
        (Some(verdict), source) => ExchangeClassification::Verdict {
            verdict,
            salvaged: source.is_some(),
        },
        (None, _) => {
            if extracted.content.trim().is_empty() {
                if extracted.reasoning.is_some() {
                    ExchangeClassification::NoContentReasoning(extracted.reasoning)
                } else {
                    ExchangeClassification::EmptyContent
                }
            } else {
                ExchangeClassification::Failed(JudgeAttemptError::InvalidVerdict(
                    "no valid judge verdict in content".into(),
                ))
            }
        }
    }
}

/// Everything a failover site needs to proceed (verdict) or continue its
/// chain loop (failure text / cooled flag).
#[derive(Debug, Clone)]
pub struct ProviderAttemptOutcome {
    pub verdict: Option<JudgeVerdict>,
    /// Human-readable failure when `verdict` is `None`.
    pub failure: Option<String>,
    /// Total HTTP requests issued inside this slot (diagnostics/tests).
    pub attempts: u32,
    /// Budget used by the last HTTP request (learning input).
    pub effective_max_tokens: u32,
    /// At least one escalation rung fired on the way to success.
    pub escalated: bool,
    /// Verdict was salvaged from a reasoning channel.
    pub salvaged: bool,
    /// Slot skipped WITHOUT any request because it is cooling down.
    pub cooled: bool,
    /// Transport used by the final attempt.
    pub transport_used: ProviderTransport,
    /// Cooldown expiry when this slot is cooling down.
    pub cooldown_until: Option<i64>,
    /// HTTP detail of the FINAL failed exchange (status + body preview) so
    /// sites can preserve legacy status diagnostics.
    pub last_http: Option<HttpFailure>,
    /// The request was never sent because the evaluation's licence admission
    /// ended: the caller stops its whole provider chain (no failover).
    pub not_sent: bool,
}

/// HTTP-level failure detail carried on [`ProviderAttemptOutcome`].
#[derive(Debug, Clone, PartialEq)]
pub struct HttpFailure {
    pub status: u16,
    pub body_preview: String,
}

impl ProviderAttemptOutcome {
    fn failed(
        failure: String,
        attempts: u32,
        budget: u32,
        transport: ProviderTransport,
        last_http: Option<HttpFailure>,
    ) -> Self {
        Self {
            verdict: None,
            failure: Some(failure),
            attempts,
            effective_max_tokens: budget,
            escalated: false,
            salvaged: false,
            cooled: false,
            transport_used: transport,
            cooldown_until: None,
            last_http,
            not_sent: false,
        }
    }

    fn not_sent(failure: String, attempts: u32, budget: u32, transport: ProviderTransport) -> Self {
        Self {
            not_sent: true,
            ..Self::failed(failure, attempts, budget, transport, None)
        }
    }

    fn cooled(until: i64) -> Self {
        Self {
            verdict: None,
            failure: Some("provider slot is cooling down".into()),
            attempts: 0,
            effective_max_tokens: 0,
            escalated: false,
            salvaged: false,
            cooled: true,
            transport_used: ProviderTransport::ChatCompletions,
            cooldown_until: Some(until),
            last_http: None,
            not_sent: false,
        }
    }

    fn success(
        verdict: JudgeVerdict,
        salvaged: bool,
        attempts: u32,
        budget: u32,
        transport: ProviderTransport,
        escalated: bool,
    ) -> Self {
        Self {
            verdict: Some(verdict),
            failure: None,
            attempts,
            effective_max_tokens: budget,
            escalated,
            salvaged,
            cooled: false,
            transport_used: transport,
            cooldown_until: None,
            last_http: None,
            not_sent: false,
        }
    }
}

/// Terminal failure bookkeeping shared by the driver and the multi-turn site:
/// confidence drop + consecutive-doom increment. Rate limits NEVER reach here.
pub fn record_terminal_failure(
    learned: &JudgeLearnedStore,
    cooldown: &JudgeCooldownStore,
    endpoint: &str,
    model: &str,
    now: i64,
) {
    learned.record_error(endpoint, model, now);
    cooldown.record_doom(endpoint, model, now);
}

fn display_error(error: &JudgeAttemptError) -> String {
    match error {
        JudgeAttemptError::Transport(text) => text.clone(),
        JudgeAttemptError::Http {
            status,
            body_preview,
        } => format!("judge provider HTTP {status} with error body: {body_preview}"),
        JudgeAttemptError::NoContent { .. } => "judge returned no verdict content".to_string(),
        JudgeAttemptError::InvalidVerdict(text) => text.clone(),
        JudgeAttemptError::RateLimited => "judge provider rate limited".to_string(),
        JudgeAttemptError::NotSent(text) => text.clone(),
    }
}

fn last_http_detail(error: &JudgeAttemptError) -> Option<HttpFailure> {
    match error {
        JudgeAttemptError::Http {
            status,
            body_preview,
        } => Some(HttpFailure {
            status: *status,
            body_preview: body_preview.clone(),
        }),
        _ => None,
    }
}

fn classify_result(result: Result<Value, JudgeAttemptError>) -> ExchangeClassification {
    match result {
        Ok(body) => classify_exchange(&body),
        Err(error) => ExchangeClassification::Failed(error),
    }
}

/// Run ONE provider slot: cooldown gate → chat/responses attempt(s) with
/// escalation rungs on the reasoning-exhaustion signal → proven-transport
/// learning when a shaped-error fallback succeeds → strict bookkeeping.
///
/// `messages` is the static transcript slice (system+user prompts); tool-loop
/// sites drive their own turns with the exported primitives instead.
///
/// Failover sites pre-filter their chain with
/// [`crate::judge_cooldown::JudgeCooldownStore::plan_chain_order`]; this
/// per-slot gate stays as defense in depth. When EVERY slot is cooled the
/// plan keeps every slot, in order, and passes `ignore_cooling = true`
/// so existing `on_error` semantics are preserved (an evaluation never
/// silently becomes a no-op).
#[allow(clippy::too_many_arguments)]
pub async fn run_provider_attempt<S, SF>(
    learned: &JudgeLearnedStore,
    cooldown: &JudgeCooldownStore,
    ignore_cooling: bool,
    endpoint: &str,
    model: &str,
    config_default_max_tokens: u32,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
    messages: &[JudgeWireMessage],
    include_tools: bool,
    now: i64,
    sender: S,
) -> ProviderAttemptOutcome
where
    S: Fn(String, Value) -> SF,
    SF: Future<Output = Result<Value, JudgeAttemptError>>,
{
    run_provider_attempt_for_format(
        learned,
        cooldown,
        ignore_cooling,
        endpoint,
        model,
        &ProviderFormat::OpenAI,
        config_default_max_tokens,
        soft_deadline_exceeded,
        messages,
        include_tools,
        now,
        sender,
    )
    .await
}

/// [`run_provider_attempt`] for a slot with an explicit `format`. A format
/// and endpoint that pin a transport ([`ProviderTransport::pinned_for`]:
/// Anthropic Messages; Gemini `generateContent` on a native Gemini endpoint)
/// use it from the first request; it outranks any learned transport fact and
/// never falls back, so it is never learned either. Other slots keep the
/// Chat-first discovery above. A pinned Gemini slot whose URL cannot be built
/// (a model that is not a plain identifier) sends nothing and fails.
#[allow(clippy::too_many_arguments)]
pub async fn run_provider_attempt_for_format<S, SF>(
    learned: &JudgeLearnedStore,
    cooldown: &JudgeCooldownStore,
    ignore_cooling: bool,
    endpoint: &str,
    model: &str,
    format: &ProviderFormat,
    config_default_max_tokens: u32,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
    messages: &[JudgeWireMessage],
    include_tools: bool,
    now: i64,
    sender: S,
) -> ProviderAttemptOutcome
where
    S: Fn(String, Value) -> SF,
    SF: Future<Output = Result<Value, JudgeAttemptError>>,
{
    // Cooldown gate — zero requests for cooling slots (skipped entirely when
    // the caller force-attempts the fall-back slot).
    if !ignore_cooling && let Some(until) = cooldown.active_cooldown_until(endpoint, model, now) {
        return ProviderAttemptOutcome::cooled(until);
    }

    let base_budget = initial_budget(learned, endpoint, model, config_default_max_tokens, now);
    let mut ladder = BudgetLadder::new(base_budget);
    // Downward re-probe: the FIRST request of this attempt runs at
    // the config default when the streak milestone fires; the ladder only
    // resumes from the learned budget afterwards.
    let mut awaiting_re_probe = false;
    if should_re_probe(learned, endpoint, model, config_default_max_tokens, now) {
        ladder.current = config_default_max_tokens;
        awaiting_re_probe = true;
    }
    let pinned = ProviderTransport::pinned_for(format, endpoint);
    let proven = learned.learned_transport(endpoint, model);
    // A pinned or proven shape goes straight to that transport; unknown
    // shapes start on chat (the universal default) and may fall back once.
    let mut transport = pinned
        .or(proven)
        .unwrap_or(ProviderTransport::ChatCompletions);
    let mut fallback_available = pinned.is_none() && proven.is_none();
    // A fallback resend was issued against the Responses transport WITHOUT
    // recording a transport fact yet; a Verdict on it is the PROOF that
    // flips `learn_transport`.
    let mut pending_transport_proof = false;
    let mut attempts = 0u32;
    // Escalation-rung count actually fired during this attempt. A downward
    // re-probe changes the working budget WITHOUT escalating, so success
    // after a probe must not report an escalation (plan M4: budget deltas
    // are not rungs).
    let mut rungs_used = 0u32;

    loop {
        let Some(url) = judge_request_url(endpoint, model, transport) else {
            // Only a pinned Gemini slot can lack a URL; the same slot fails on
            // every attempt, so it cools down like any terminal failure.
            record_terminal_failure(learned, cooldown, endpoint, model, now);
            return ProviderAttemptOutcome::failed(
                INVALID_GEMINI_ENDPOINT.to_string(),
                attempts,
                ladder.current,
                transport,
                None,
            );
        };
        let body = match transport {
            ProviderTransport::ChatCompletions => {
                build_chat_body(model, messages, ladder.current, include_tools)
            }
            ProviderTransport::OpenAiResponses => {
                build_responses_body(model, messages, ladder.current, include_tools)
            }
            ProviderTransport::AnthropicMessages => {
                build_messages_body(model, messages, ladder.current, include_tools)
            }
            ProviderTransport::GeminiGenerateContent => {
                build_gemini_body(model, messages, ladder.current, include_tools)
            }
        };
        attempts += 1;
        let classification = classify_result(sender(url, body).await);

        match classification {
            ExchangeClassification::Verdict { verdict, salvaged } => {
                // Proof-before-learning (plan guardrail): a transport fact is
                // recorded only when the fallback resend actually classified
                // a verdict; failures below record NO fact.
                if pending_transport_proof {
                    learned.learn_transport(endpoint, model, transport, now);
                }
                learned.record_success(endpoint, model, ladder.current, now);
                cooldown.record_success(endpoint, model);
                if salvaged {
                    learned.mark_reasoning_model(endpoint, model, now);
                }
                return ProviderAttemptOutcome::success(
                    verdict,
                    salvaged,
                    attempts,
                    ladder.current,
                    transport,
                    rungs_used > 0,
                );
            }
            ExchangeClassification::ToolCall(_) => {
                // Caller-contract violation, NOT provider ill-health (plan
                // review finding F): a tool-call response requires the
                // multi-turn path (`run_loop_with_provider`). Return a
                // structured failure without panicking and without dooming
                // or penalizing a healthy slot.
                return ProviderAttemptOutcome::failed(
                    "judge response carried tool calls: single-shot exchanges \
                     cannot serve them — multi-turn callers must drive their own \
                     turns via run_loop_with_provider"
                        .to_string(),
                    attempts,
                    ladder.current,
                    transport,
                    None,
                );
            }
            ExchangeClassification::Failed(JudgeAttemptError::NotSent(reason)) => {
                // Licence admission ended: no request left, so nothing to
                // learn, cool down or fall back on.
                return ProviderAttemptOutcome::not_sent(
                    reason,
                    attempts.saturating_sub(1),
                    ladder.current,
                    transport,
                );
            }
            ExchangeClassification::Failed(error) => {
                // Transport fallback: exactly ONE resend as Responses on a
                // conservatively-shaped error. Success proves the shape —
                // the fact is recorded at the Verdict arm above, NEVER here
                // (a guessed shape must not be learned before it works).
                if transport == ProviderTransport::ChatCompletions
                    && fallback_available
                    && !soft_deadline_exceeded()
                    && let JudgeAttemptError::Http {
                        status,
                        ref body_preview,
                    } = error
                    && is_responses_shaped_error(status, body_preview.as_str())
                {
                    fallback_available = false;
                    pending_transport_proof = true;
                    transport = ProviderTransport::OpenAiResponses;
                    continue;
                }
                if error.is_rate_limited() {
                    // Deliberate bookkeeping exemption.
                    return ProviderAttemptOutcome::failed(
                        "judge provider rate limited".to_string(),
                        attempts,
                        ladder.current,
                        transport,
                        last_http_detail(&error),
                    );
                }
                record_terminal_failure(learned, cooldown, endpoint, model, now);
                return ProviderAttemptOutcome::failed(
                    display_error(&error),
                    attempts,
                    ladder.current,
                    transport,
                    last_http_detail(&error),
                );
            }
            ExchangeClassification::EmptyContent
            | ExchangeClassification::NoContentReasoning(_) => {
                // Label the slot as reasoning-model ONLY when a reasoning
                // channel was actually observed (diagnostics accuracy — bare
                // empty content escalates identically per Execution Amendment
                // 3, but must not claim a channel it never produced).
                if matches!(
                    classification,
                    ExchangeClassification::NoContentReasoning(_)
                ) {
                    learned.mark_reasoning_model(endpoint, model, now);
                }
                if awaiting_re_probe {
                    // The base-budget re-probe request produced no verdict:
                    // continue the escalation ladder from the LEARNED budget
                    // (not the probe value); this request already counted.
                    ladder.current = ladder.base;
                    awaiting_re_probe = false;
                    continue;
                }
                if !soft_deadline_exceeded() && ladder.escalate().is_some() {
                    // Same slot, higher budget — no interim miss recorded.
                    rungs_used += 1;
                    continue;
                }
                record_terminal_failure(learned, cooldown, endpoint, model, now);
                return ProviderAttemptOutcome::failed(
                    format!(
                        "no judge verdict at any budget rung ({} tokens max tried)",
                        ladder.current
                    ),
                    attempts,
                    ladder.current,
                    transport,
                    None,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::judge_cooldown::COOLDOWN_BASE_SECS;
    use serde_json::json;
    use std::sync::atomic::{AtomicU32, Ordering};

    const EP: &str = "https://mock.example/v1";
    const MODEL: &str = "mock-model";
    const NOW: i64 = 1_800_000_000;

    fn verdict_json(action: &str, confidence: f64) -> Value {
        json!({
            "action": action,
            "confidence": confidence,
            "risk_level": "low",
            "reasoning": "test",
            "concerns": [],
            "suggestions": [],
            "tier": "llm",
            "judge_model": "mock"
        })
    }

    /// Chat envelope whose message content is a STRING carrying the verdict
    /// JSON (what real providers emit; a non-string here would itself be a
    /// malformed-envelope case).
    fn chat_response(verdict: Value) -> Value {
        json!({"choices": [{"message": {"role": "assistant", "content": verdict.to_string()}}]})
    }

    fn native_response(verdict: Value) -> Value {
        json!({"object":"response", "status":"completed", "output":[{
            "id":"msg_mock", "type":"message", "status":"completed", "role":"assistant",
            "content":[{"type":"output_text", "text":verdict.to_string(), "annotations":[]}]
        }]})
    }

    fn reasoning_exhaustion() -> Value {
        json!({"choices":[{"message":{"role":"assistant","content":"","reasoning_content":"thinking"}}]})
    }

    fn messages() -> Vec<JudgeWireMessage> {
        vec![
            JudgeWireMessage::system("be safe"),
            JudgeWireMessage::user("judge this"),
        ]
    }

    fn deadline_ok() -> bool {
        false
    }

    #[tokio::test]
    async fn a_refused_send_is_not_provider_ill_health() {
        // §10.7.1: the caller refused to send because licence admission
        // ended. No cooldown, no learning, no transport fallback, and the
        // outcome tells the chain to stop.
        let learned = JudgeLearnedStore::new();
        let cooldown = JudgeCooldownStore::new();
        let calls = AtomicU32::new(0);
        let outcome = run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            |_url, _body| {
                calls.fetch_add(1, Ordering::SeqCst);
                async { Err(JudgeAttemptError::NotSent("licence ended".into())) }
            },
        )
        .await;
        assert!(outcome.not_sent);
        assert!(outcome.verdict.is_none());
        assert_eq!(outcome.attempts, 0, "nothing was sent");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "no transport fallback resend"
        );
        assert_eq!(cooldown.active_cooldown_until(EP, MODEL, NOW + 1), None);
        assert_eq!(learned.learned_transport(EP, MODEL), None);
    }

    #[tokio::test]
    async fn simple_success_at_base_budget() {
        let learned = JudgeLearnedStore::new();
        let cooldown = JudgeCooldownStore::new();
        let outcome = run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            |_url, _body| async { Ok(chat_response(verdict_json("deny", 0.9))) },
        )
        .await;

        assert!(outcome.verdict.is_some());
        assert_eq!(outcome.attempts, 1);
        assert!(!outcome.escalated);
        assert_eq!(outcome.effective_max_tokens, 2048);
        assert!(outcome.failure.is_none());
        // Success is recorded for later evaluations.
        assert!(learned.is_trusted(EP, MODEL, NOW));
    }

    #[tokio::test]
    async fn reasoning_exhaustion_escalates_then_succeeds_and_learns() {
        let learned = JudgeLearnedStore::new();
        let cooldown = JudgeCooldownStore::new();
        let script = [
            Err(JudgeAttemptError::Transport("noop".into())),
            Ok(chat_response(verdict_json("ask", 0.7))),
        ];
        let calls = AtomicU32::new(0);
        let sent_budgets: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

        let outcome = {
            let sent_budgets = &sent_budgets;
            let calls = &calls;
            run_provider_attempt(
                &learned,
                &cooldown,
                false,
                EP,
                MODEL,
                2048,
                &deadline_ok,
                &messages(),
                false,
                NOW,
                |_url, body| {
                    let _ = &script;
                    async move {
                        let index = calls.fetch_add(1, Ordering::SeqCst) as usize;
                        if let Some(tokens) = body.get("max_tokens").and_then(Value::as_u64) {
                            sent_budgets.lock().unwrap().push(tokens as u32);
                        }
                        match index {
                            0 => Ok(reasoning_exhaustion()),
                            _ => Ok(chat_response(verdict_json("ask", 0.7))),
                        }
                    }
                },
            )
            .await
        };

        assert!(outcome.verdict.is_some(), "escalation must recover");
        assert!(outcome.escalated);
        assert_eq!(outcome.attempts, 2);
        assert_eq!(sent_budgets.lock().unwrap().as_slice(), &[2048, 4096]);

        // Learning: next evaluation starts DIRECTLY at 4096.
        assert_eq!(learned.effective_budget_for(EP, MODEL, 2048, NOW + 1), 4096);
        assert!(learned.get(EP, MODEL).unwrap().reasoning_model);
    }

    #[tokio::test]
    async fn all_rungs_fail_records_terminal_doom() {
        let learned = JudgeLearnedStore::new();
        let cooldown = JudgeCooldownStore::new();
        let outcome = run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            |_url, _body| async { Ok(reasoning_exhaustion()) },
        )
        .await;

        assert!(outcome.verdict.is_none());
        assert_eq!(outcome.attempts, 3, "base + two escalation rungs");
        assert_eq!(outcome.effective_max_tokens, MAX_JUDGE_BUDGET);
        assert!(
            outcome.failure.as_deref().unwrap().contains("budget rung"),
            "failure names the exhaustion cause"
        );
        // First doom counted; confidence dropped.
        assert_eq!(
            cooldown.active_snapshot(NOW).len(),
            0,
            "threshold=2 not yet reached"
        );
        assert!(learned.get(EP, MODEL).unwrap().error_count >= 1);
    }

    #[tokio::test]
    async fn second_consecutive_doom_cools_the_slot() {
        let learned = JudgeLearnedStore::new();
        let cooldown = JudgeCooldownStore::new();

        // Evaluation #1: slot dooms once (threshold not reached).
        run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            |_url, _body| async {
                Err(JudgeAttemptError::Http {
                    status: 502,
                    body_preview: "bad gateway".into(),
                })
            },
        )
        .await;
        assert!(!cooldown.is_cooled(EP, MODEL, NOW));

        // Evaluation #2: doom again → cooldown engages.
        run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW + 1,
            |_url, _body| async {
                Err(JudgeAttemptError::Http {
                    status: 502,
                    body_preview: "bad gateway".into(),
                })
            },
        )
        .await;
        assert!(cooldown.is_cooled(EP, MODEL, NOW + 1));

        // Evaluation #3: ZERO requests while cooling; diagnostics expose it.
        let probe = AtomicU32::new(0);
        let outcome = {
            let probe = &probe;
            run_provider_attempt(
                &learned,
                &cooldown,
                false,
                EP,
                MODEL,
                2048,
                &deadline_ok,
                &messages(),
                false,
                NOW + 2,
                |_url, _body| async move {
                    probe.fetch_add(1, Ordering::SeqCst);
                    Ok(chat_response(verdict_json("allow", 0.95)))
                },
            )
            .await
        };
        assert!(outcome.cooled);
        assert_eq!(outcome.attempts, 0);
        assert_eq!(probe.load(Ordering::SeqCst), 0);

        // After expiry the slot is usable again and recovers.
        let later = NOW + 1 + COOLDOWN_BASE_SECS;
        let outcome = run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &deadline_ok,
            &messages(),
            false,
            later,
            |_url, _body| async { Ok(chat_response(verdict_json("allow", 0.95))) },
        )
        .await;
        assert!(
            outcome.verdict.is_some(),
            "recovered slot serves after expiry"
        );
    }

    #[tokio::test]
    async fn shaped_404_falls_back_to_responses_and_proves_transport() {
        let learned = JudgeLearnedStore::new();
        let cooldown = JudgeCooldownStore::new();
        let chat_hits = AtomicU32::new(0);
        let responses_hits = AtomicU32::new(0);
        let shaped = r#"{"error":{"type":"invalid_request_url","message":"Unknown request URL: expected /responses"}}"#;

        let chat_hits_ref = &chat_hits;
        let responses_hits_ref = &responses_hits;
        let outcome = run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            move |url: String, _body: Value| async move {
                if url.ends_with("/chat/completions") {
                    chat_hits_ref.fetch_add(1, Ordering::SeqCst);
                    Err(JudgeAttemptError::Http {
                        status: 404,
                        body_preview: shaped.to_string(),
                    })
                } else {
                    responses_hits_ref.fetch_add(1, Ordering::SeqCst);
                    Ok(native_response(verdict_json("allow", 0.8)))
                }
            },
        )
        .await;

        assert!(outcome.verdict.is_some(), "fallback produces the verdict");
        assert_eq!(
            chat_hits.load(Ordering::SeqCst),
            1,
            "one shaped chat attempt"
        );
        assert_eq!(
            responses_hits.load(Ordering::SeqCst),
            1,
            "one responses retry"
        );
        assert_eq!(outcome.transport_used, ProviderTransport::OpenAiResponses);
        assert_eq!(
            learned.learned_transport(EP, MODEL),
            Some(ProviderTransport::OpenAiResponses),
            "transport fact persisted"
        );
    }

    #[tokio::test]
    async fn shaped_404_with_failed_responses_resend_records_no_transport_fact() {
        let learned = JudgeLearnedStore::new();
        let cooldown = JudgeCooldownStore::new();
        let shaped = r#"{"error":{"type":"invalid_request_url","message":"Unknown request URL: expected /responses"}}"#;

        let outcome = run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            |url: String, _body: Value| async move {
                if url.ends_with("/chat/completions") {
                    Err(JudgeAttemptError::Http {
                        status: 404,
                        body_preview: shaped.to_string(),
                    })
                } else {
                    Err(JudgeAttemptError::Http {
                        status: 500,
                        body_preview: "responses endpoint blew up".into(),
                    })
                }
            },
        )
        .await;

        assert!(outcome.verdict.is_none());
        assert!(
            outcome.failure.as_deref().unwrap().contains("HTTP 500"),
            "failure names the resend's terminal cause: {:?}",
            outcome.failure
        );
        assert_eq!(outcome.attempts, 2, "chat attempt + one responses resend");
        // Proof-before-learning: NO transport fact from an unproven guess…
        assert!(learned.learned_transport(EP, MODEL).is_none());
        // …and (per `record_error` semantics) a FIRST failure of a
        // never-succeeded slot creates no fact entry at all.
        assert!(learned.get(EP, MODEL).is_none());
    }

    #[tokio::test]
    async fn wrong_model_404_never_flips_transport() {
        let learned = JudgeLearnedStore::new();
        let cooldown = JudgeCooldownStore::new();
        let hits = AtomicU32::new(0);
        let hits_ref = &hits;
        let outcome = run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            move |_url, _body| async move {
                hits_ref.fetch_add(1, Ordering::SeqCst);
                Err(JudgeAttemptError::Http {
                    status: 404,
                    body_preview:
                        r#"{"error":{"message":"model not found","code":"model_missing"}}"#.into(),
                })
            },
        )
        .await;

        assert!(outcome.verdict.is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 1, "NO fallback resend");
        assert!(learned.learned_transport(EP, MODEL).is_none());
    }

    #[tokio::test]
    async fn rate_limits_are_not_recorded_as_error_or_doom() {
        let learned = JudgeLearnedStore::new();
        let cooldown = JudgeCooldownStore::new();
        let outcome = run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            |_url, _body| async { Err(JudgeAttemptError::RateLimited) },
        )
        .await;

        assert!(outcome.verdict.is_none());
        assert!(
            outcome.failure.as_deref().unwrap().contains("rate limited"),
            "rate-limit failures are named as such"
        );
        // Store untouched by throttling.
        assert!(learned.get(EP, MODEL).is_none());
        assert!(!cooldown.is_cooled(EP, MODEL, NOW));
    }

    #[tokio::test]
    async fn soft_deadline_blocks_escalations_but_single_attempt_finishes() {
        let learned = JudgeLearnedStore::new();
        let cooldown = JudgeCooldownStore::new();
        let always_exceeded = || true;
        let outcome = run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &always_exceeded,
            &messages(),
            false,
            NOW,
            |_url, _body| async { Ok(reasoning_exhaustion()) },
        )
        .await;

        assert!(outcome.verdict.is_none());
        assert_eq!(outcome.attempts, 1, "deadline suppresses rungs immediately");
    }

    #[tokio::test]
    async fn proven_transport_goes_straight_to_responses_without_chat_probe() {
        let learned = JudgeLearnedStore::new();
        learned.learn_transport(EP, MODEL, ProviderTransport::OpenAiResponses, NOW - 10);
        let cooldown = JudgeCooldownStore::new();

        // Any attempt against a chat URL would fail the test outright.
        let outcome = run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            |url: String, _body| async move {
                assert!(
                    url.ends_with("/responses"),
                    "proven transport used directly: {url}"
                );
                Ok(native_response(verdict_json("deny", 0.85)))
            },
        )
        .await;

        assert!(outcome.verdict.is_some());
        assert_eq!(outcome.transport_used, ProviderTransport::OpenAiResponses);
    }

    #[tokio::test]
    async fn anthropic_slot_speaks_messages_from_the_first_request_and_never_falls_back() {
        let learned = JudgeLearnedStore::new();
        // A stale learned fact must not flip an Anthropic slot to another wire.
        learned.learn_transport(EP, MODEL, ProviderTransport::OpenAiResponses, NOW - 10);
        let cooldown = JudgeCooldownStore::new();
        let seen: std::sync::Mutex<Vec<(String, Value)>> = std::sync::Mutex::new(Vec::new());
        let seen_ref = &seen;
        let outcome = run_provider_attempt_for_format(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            &ProviderFormat::Anthropic,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            |url: String, body: Value| async move {
                seen_ref.lock().unwrap().push((url, body));
                Ok(
                    json!({"type":"message", "role":"assistant", "stop_reason":"end_turn",
                    "content":[{"type":"text", "text":verdict_json("deny", 0.9).to_string()}]}),
                )
            },
        )
        .await;
        assert!(outcome.verdict.is_some());
        assert_eq!(outcome.transport_used, ProviderTransport::AnthropicMessages);
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "https://mock.example/v1/messages");
        assert_eq!(seen[0].1["system"], json!("be safe"));
        assert_eq!(seen[0].1["max_tokens"], json!(2048));
        assert!(seen[0].1.get("tools").is_none());

        // A shaped 404 on the Messages wire is terminal for the slot: no
        // resend on another wire, and nothing learned from it.
        let learned = JudgeLearnedStore::new();
        let hits = AtomicU32::new(0);
        let hits_ref = &hits;
        let shaped = r#"{"error":{"type":"invalid_request_url","message":"Unknown request URL: expected /responses"}}"#;
        let outcome = run_provider_attempt_for_format(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            &ProviderFormat::Anthropic,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            move |url: String, _body| async move {
                assert!(url.ends_with("/v1/messages"), "{url}");
                hits_ref.fetch_add(1, Ordering::SeqCst);
                Err(JudgeAttemptError::Http {
                    status: 404,
                    body_preview: shaped.to_string(),
                })
            },
        )
        .await;
        assert!(outcome.verdict.is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 1, "no fallback resend");
        assert_eq!(outcome.last_http.unwrap().status, 404);
        assert_eq!(learned.learned_transport(EP, MODEL), None);
    }

    #[tokio::test]
    async fn native_gemini_slot_speaks_generate_content_and_never_falls_back() {
        const NATIVE: &str = "https://mock.example/v1beta/models";
        let learned = JudgeLearnedStore::new();
        // A stale learned fact must not flip a native Gemini slot either.
        learned.learn_transport(NATIVE, MODEL, ProviderTransport::OpenAiResponses, NOW - 10);
        let cooldown = JudgeCooldownStore::new();
        let seen: std::sync::Mutex<Vec<(String, Value)>> = std::sync::Mutex::new(Vec::new());
        let seen_ref = &seen;
        let outcome = run_provider_attempt_for_format(
            &learned,
            &cooldown,
            false,
            NATIVE,
            MODEL,
            &ProviderFormat::Gemini,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            |url: String, body: Value| async move {
                seen_ref.lock().unwrap().push((url, body));
                Ok(json!({"candidates":[{"content":{"role":"model",
                    "parts":[{"text":verdict_json("deny", 0.9).to_string()}]},
                    "finishReason":"STOP"}]}))
            },
        )
        .await;
        assert!(outcome.verdict.is_some());
        assert_eq!(
            outcome.transport_used,
            ProviderTransport::GeminiGenerateContent
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0].0,
            "https://mock.example/v1beta/models/mock-model:generateContent"
        );
        assert_eq!(
            seen[0].1["systemInstruction"],
            json!({"parts":[{"text":"be safe"}]})
        );
        assert_eq!(
            seen[0].1["generationConfig"]["maxOutputTokens"],
            json!(2048)
        );
        assert!(seen[0].1.get("tools").is_none());

        // A shaped 404 on generateContent is terminal for the slot.
        let learned = JudgeLearnedStore::new();
        let hits = AtomicU32::new(0);
        let hits_ref = &hits;
        let shaped = r#"{"error":{"type":"invalid_request_url","message":"Unknown request URL: expected /responses"}}"#;
        let outcome = run_provider_attempt_for_format(
            &learned,
            &cooldown,
            false,
            NATIVE,
            MODEL,
            &ProviderFormat::Gemini,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            move |url: String, _body| async move {
                assert!(url.ends_with(":generateContent"), "{url}");
                hits_ref.fetch_add(1, Ordering::SeqCst);
                Err(JudgeAttemptError::Http {
                    status: 404,
                    body_preview: shaped.to_string(),
                })
            },
        )
        .await;
        assert!(outcome.verdict.is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 1, "no fallback resend");
        assert_eq!(learned.learned_transport(NATIVE, MODEL), None);

        // A model the URL cannot carry: nothing is sent.
        let sent = AtomicU32::new(0);
        let sent_ref = &sent;
        let outcome = run_provider_attempt_for_format(
            &JudgeLearnedStore::new(),
            &JudgeCooldownStore::new(),
            false,
            NATIVE,
            "../other?key=x",
            &ProviderFormat::Gemini,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            move |_url: String, _body| async move {
                sent_ref.fetch_add(1, Ordering::SeqCst);
                Err(JudgeAttemptError::Transport("sent".into()))
            },
        )
        .await;
        assert!(outcome.verdict.is_none());
        assert_eq!(sent.load(Ordering::SeqCst), 0, "nothing may be sent");
        assert_eq!(outcome.attempts, 0);
        assert_eq!(outcome.failure.as_deref(), Some(INVALID_GEMINI_ENDPOINT));
    }

    #[tokio::test]
    async fn gemini_slot_on_a_compatible_endpoint_keeps_chat_discovery() {
        let learned = JudgeLearnedStore::new();
        let cooldown = JudgeCooldownStore::new();
        let urls: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
        let urls_ref = &urls;
        let shaped = r#"{"error":{"type":"invalid_request_url","message":"Unknown request URL: expected /responses"}}"#;
        let outcome = run_provider_attempt_for_format(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            &ProviderFormat::Gemini,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            move |url: String, body: Value| async move {
                urls_ref.lock().unwrap().push(url.clone());
                if url.ends_with("/chat/completions") {
                    assert!(body.get("messages").is_some());
                    Err(JudgeAttemptError::Http {
                        status: 404,
                        body_preview: shaped.to_string(),
                    })
                } else {
                    Ok(native_response(verdict_json("deny", 0.9)))
                }
            },
        )
        .await;
        assert!(outcome.verdict.is_some());
        assert_eq!(
            urls.lock().unwrap().clone(),
            vec![
                "https://mock.example/v1/chat/completions".to_string(),
                "https://mock.example/v1/responses".to_string()
            ],
            "Chat first, one shaped-error fallback, as for any unpinned slot"
        );
        assert_eq!(
            learned.learned_transport(EP, MODEL),
            Some(ProviderTransport::OpenAiResponses)
        );
    }

    // --- Downward re-probe -----------------------------

    #[tokio::test]
    async fn streak_milestone_probes_first_request_at_config_default_and_ratchets_down() {
        let learned = JudgeLearnedStore::new();
        let cooldown = JudgeCooldownStore::new();
        for tick in 0..10u32 {
            learned.record_success(EP, MODEL, 4096, NOW + i64::from(tick));
        }
        assert_eq!(learned.effective_budget_for(EP, MODEL, 2048, NOW), 4096);

        let sent_budgets: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
        let sent_ref = &sent_budgets;
        let outcome = run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            |_url, body| async move {
                if let Some(tokens) = body.get("max_tokens").and_then(Value::as_u64) {
                    sent_ref.lock().unwrap().push(tokens as u32);
                }
                Ok(chat_response(verdict_json("allow", 0.9)))
            },
        )
        .await;

        assert!(outcome.verdict.is_some());
        assert_eq!(
            sent_budgets.lock().unwrap().as_slice(),
            &[2048],
            "streak milestone triggers the config-default first request"
        );
        assert_eq!(outcome.effective_max_tokens, 2048);
        assert_eq!(
            learned.effective_budget_for(EP, MODEL, 2048, NOW),
            2048,
            "verdict at the probe budget min-ratchets the fact downward"
        );
        // M4: the re-probe changed the working budget but fired NO escalation
        // rung — successful probes must not report spurious escalation.
        assert!(!outcome.escalated);
    }

    #[tokio::test]
    async fn failed_re_probe_continues_from_learned_budget() {
        let learned = JudgeLearnedStore::new();
        let cooldown = JudgeCooldownStore::new();
        for tick in 0..10u32 {
            learned.record_success(EP, MODEL, 3000, NOW + i64::from(tick));
        }

        let sent_budgets: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
        let sent_ref = &sent_budgets;
        let outcome = run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &deadline_ok,
            &messages(),
            false,
            NOW,
            |_url, body| async move {
                if let Some(tokens) = body.get("max_tokens").and_then(Value::as_u64) {
                    sent_ref.lock().unwrap().push(tokens as u32);
                }
                Ok(reasoning_exhaustion())
            },
        )
        .await;

        assert!(outcome.verdict.is_none());
        assert_eq!(
            sent_budgets.lock().unwrap().as_slice(),
            &[2048, 3000, 6000, 8192],
            "probe at default → resume at LEARNED budget → escalation rungs from there"
        );
        assert_eq!(
            outcome.attempts, 4,
            "the probe request counts toward attempts"
        );
        assert!(
            outcome.failure.as_deref().unwrap().contains("budget rung"),
            "exhaustion still terminal after the ladder resumes"
        );
        let entry = learned.get(EP, MODEL).unwrap();
        assert_eq!(
            entry.effective_max_tokens, 3000,
            "a failed re-probe leaves the learned budget standing"
        );
        assert_eq!(entry.success_streak, 0, "failure resets the streak counter");
    }

    // --- synchronous helper coverage --------------------------------------

    #[tokio::test]
    async fn tool_call_response_on_single_shot_attempt_fails_without_panicking() {
        let learned = JudgeLearnedStore::new();
        let cooldown = JudgeCooldownStore::new();
        // include_tools=true with a mock that answers a tool call: the
        // historical `unreachable!` panic must now be a structured failure.
        let outcome = run_provider_attempt(
            &learned,
            &cooldown,
            false,
            EP,
            MODEL,
            2048,
            &deadline_ok,
            &messages(),
            true,
            NOW,
            |_url, _body| async {
                Ok(json!({"choices": [{"message": {"role": "assistant", "tool_calls": [
                    {"id": "t1", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}
                ]}}]}))
            },
        )
        .await;

        assert!(outcome.verdict.is_none());
        assert!(
            outcome.failure.as_deref().unwrap().contains("multi-turn"),
            "failure explains the multi-turn requirement, got: {:?}",
            outcome.failure
        );
        assert_eq!(outcome.attempts, 1);
        assert!(
            learned.get(EP, MODEL).is_none(),
            "a caller-contract violation records no learning"
        );
        assert!(!cooldown.is_cooled(EP, MODEL, NOW), "no doom for the slot");
    }
    #[test]
    fn budget_ladder_bounds() {
        let mut ladder = BudgetLadder::new(2048);
        assert_eq!(ladder.escalate(), Some(4096));
        assert_eq!(ladder.escalate(), Some(8192));
        assert_eq!(ladder.escalate(), None, "two rungs maximum");

        let mut at_cap = BudgetLadder::new(MAX_JUDGE_BUDGET);
        assert_eq!(at_cap.escalate(), None, "already at cap");

        let mut small = BudgetLadder::new(6000);
        assert_eq!(
            small.escalate(),
            Some(MAX_JUDGE_BUDGET),
            "doubled clamped to cap"
        );
        assert_eq!(small.escalate(), None);
    }

    #[test]
    fn classify_exchange_covers_all_shapes() {
        // Salvage path verdicts stay tagged.
        let salvage_body = json!({
            "choices": [{"message": {"role":"assistant","content":"",
                "reasoning_content":
                    "final: {\"action\":\"deny\",\"confidence\":0.9,\"risk_level\":\"high\",\"reasoning\":\"bad\",\"concerns\":[\"a\"],\"suggestions\":[],\"tier\":\"llm\",\"judge_model\":\"m\"}"}}]
        });
        match classify_exchange(&salvage_body) {
            ExchangeClassification::Verdict { salvaged, .. } => assert!(salvaged),
            other => panic!("expected verdict, got {other:?}"),
        }

        // Tool-call turn.
        let tool_body = json!({"choices":[{"message":{"role":"assistant","tool_calls":[
            {"id":"t1","type":"function","function":{"name":"read_file","arguments":"{}"}}]}}]});
        assert!(matches!(
            classify_exchange(&tool_body),
            ExchangeClassification::ToolCall(_)
        ));

        // Reasoning exhaustion without verdict JSON anywhere.
        let exhaustion = json!({"choices":[{"message":{"role":"assistant","content":"","reasoning":"deep thought"}}]});
        assert!(matches!(
            classify_exchange(&exhaustion),
            ExchangeClassification::NoContentReasoning(_)
        ));

        // Plain prose content without any verdict object.
        let invalid = json!({"choices":[{"message":{"role":"assistant","content":"the call looks fine to me"}}]});
        assert!(matches!(
            classify_exchange(&invalid),
            ExchangeClassification::Failed(_)
        ));

        // Malformed envelope.
        assert!(matches!(
            classify_exchange(&json!({})),
            ExchangeClassification::Failed(_)
        ));
    }
}
