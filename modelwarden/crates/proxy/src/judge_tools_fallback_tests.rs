//! Rows for a judge that gives no verdict (owner 2026-11-23, after-0.2.0
//! "Judge unavailable hides its cause" and request 5; reviewer's grant on
//! `worker/judge-unavailable-020`). The live cases were one-slot chains, so the
//! rescue that matters is the verdict-now turn on the same slot:
//! - qwen gave no verdict at 2048 after 72 s, the 45 s soft deadline stopped
//!   the next rung, and nothing else ran;
//! - qwen gave no verdict at 16384, above the 8192 ceiling;
//! - an HTTP 502 "incomplete function block" ended the slot.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::post};
use mw_core::config::ModelWardenConfig;
use mw_core::types::{HeuristicVerdict, JudgeAction, ToolCall};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use super::{
    EvaluationClock, SlotFailure, VERDICT_NOW_PROMPT, VERDICT_NOW_RESERVE, run_loop_with_provider,
};
use crate::judge_context::JudgeContext;
use crate::wrapper_client::LoopbackWrapper;
use mw_core::judge_observation::JudgeFailureCause;

const NOW: i64 = 1_800_000_000;

#[derive(Clone, Default)]
struct Seen {
    bodies: Arc<Mutex<Vec<Value>>>,
    script: Arc<Mutex<Vec<(StatusCode, Value)>>>,
    /// How long each reply waits, in order; none left: at once.
    delays: Arc<Mutex<Vec<Duration>>>,
}

async fn chat(State(seen): State<Seen>, Json(body): Json<Value>) -> impl IntoResponse {
    seen.bodies.lock().unwrap().push(body);
    let delay = {
        let mut delays = seen.delays.lock().unwrap();
        if delays.is_empty() {
            Duration::ZERO
        } else {
            delays.remove(0)
        }
    };
    // The reply is taken on arrival, so a request cut while it waits never
    // hands its reply to the next one.
    let (status, reply) = {
        let mut script = seen.script.lock().unwrap();
        if script.is_empty() {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "script exhausted"}),
            )
        } else {
            script.remove(0)
        }
    };
    tokio::time::sleep(delay).await;
    (status, Json(reply))
}

/// A judge answering `script` in order; its base URL (`…/v1`) and requests.
async fn spawn(script: Vec<(StatusCode, Value)>) -> (String, Seen) {
    let seen = Seen {
        script: Arc::new(Mutex::new(script)),
        ..Seen::default()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .with_state(seen.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/v1"), seen)
}

fn verdict(action: &str) -> (StatusCode, Value) {
    let content = json!({
        "action": action,
        "confidence": 0.7,
        "risk_level": "medium",
        "reasoning": "decided on what was shown",
        "concerns": [],
        "suggestions": [],
        "tier": "llm",
        "judge_model": "fallback-judge"
    })
    .to_string();
    (
        StatusCode::OK,
        json!({"choices": [{"message": {"role": "assistant", "content": content}}]}),
    )
}

/// The reasoning-exhaustion shape: a reasoning channel and no content.
fn exhausted() -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({"choices": [{
            "message": {"role": "assistant", "content": "", "reasoning_content": "thinking..."},
            "finish_reason": "length"
        }]}),
    )
}

/// The 11-23 HTTP 502 body shape (its reasoning left out).
fn tool_contract_502() -> (StatusCode, Value) {
    (
        StatusCode::BAD_GATEWAY,
        json!({"error": {
            "message": "incomplete function block",
            "type": "model_output_error",
            "code": "tool_contract_not_fulfilled"
        }}),
    )
}

fn budget_refused() -> (StatusCode, Value) {
    (
        StatusCode::BAD_REQUEST,
        json!({"error": {"message": "max_tokens is too large for this model"}}),
    )
}

fn read_request(path: &str) -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({"choices": [{
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "judge-read-1",
                    "type": "function",
                    "function": {"name": "read_file", "arguments": json!({"path": path}).to_string()}
                }]
            },
            "finish_reason": "tool_calls"
        }]}),
    )
}

fn config(max_tokens: u32) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.judge.timeout_ms = 5_000;
    config.judge.max_tokens = max_tokens;
    config.judge.retry_on_rate_limit = false;
    config
}

fn slot(endpoint: String) -> mw_core::config::ProviderConfig {
    mw_core::config::ProviderConfig {
        name: "fallback-judge".into(),
        endpoint,
        model: "fallback-judge".into(),
        ..Default::default()
    }
}

fn call() -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "fallback-call".into(),
        name: "bash".into(),
        arguments: json!({"command": "echo fallback"}),
        index: Some(0),
    }
}

struct Attempt {
    learned: mw_core::judge_learning::JudgeLearnedStore,
    cooldown: mw_core::judge_cooldown::JudgeCooldownStore,
    salvage: std::sync::Mutex<Option<String>>,
}

impl Attempt {
    fn new() -> Self {
        Self {
            learned: mw_core::judge_learning::JudgeLearnedStore::new(),
            cooldown: mw_core::judge_cooldown::JudgeCooldownStore::new(),
            salvage: std::sync::Mutex::new(None),
        }
    }

    /// One slot's attempt. `past_soft_deadline` stands for an evaluation
    /// already past its 45 s soft deadline, which used to stop every rung.
    async fn run(
        &self,
        config: &ModelWardenConfig,
        slot: &mw_core::config::ProviderConfig,
        clock: &EvaluationClock,
        past_soft_deadline: bool,
    ) -> Result<Option<mw_core::types::JudgeVerdict>, String> {
        let context = JudgeContext::empty(config);
        self.run_with(
            config,
            slot,
            clock,
            past_soft_deadline,
            &context,
            &LoopbackWrapper::new(),
        )
        .await
    }

    async fn run_with(
        &self,
        config: &ModelWardenConfig,
        slot: &mw_core::config::ProviderConfig,
        clock: &EvaluationClock,
        past_soft_deadline: bool,
        context: &JudgeContext,
        wrapper: &dyn crate::wrapper_client::WrapperClient,
    ) -> Result<Option<mw_core::types::JudgeVerdict>, String> {
        self.run_slot(config, slot, clock, past_soft_deadline, context, wrapper)
            .await
            .map_err(|failure| failure.message().to_string())
    }

    /// [`Self::run_with`] with the slot's failure as recorded: its text and
    /// the cause the audit row carries (Reviewer `SlotFailure`, owner request 3).
    async fn run_slot(
        &self,
        config: &ModelWardenConfig,
        slot: &mw_core::config::ProviderConfig,
        clock: &EvaluationClock,
        past_soft_deadline: bool,
        context: &JudgeContext,
        wrapper: &dyn crate::wrapper_client::WrapperClient,
    ) -> Result<Option<mw_core::types::JudgeVerdict>, SlotFailure> {
        let soft = move || past_soft_deadline;
        run_loop_with_provider(
            &self.learned,
            &self.cooldown,
            &soft,
            clock,
            Some(&crate::judge_client::judge_http_client()),
            &call(),
            &HeuristicVerdict::Flag("fallback".into()),
            context,
            config,
            slot,
            wrapper,
            Some(&self.salvage),
            false,
            NOW,
        )
        .await
        .map(|opt| opt.map(|(verdict, _)| verdict))
    }

    fn cooled(&self, slot: &mw_core::config::ProviderConfig) -> bool {
        // Two terminal failures in a row cool a slot (DOOM_THRESHOLD); one
        // more recorded here shows whether the attempt recorded one.
        let scope = slot.judge_account_scope();
        mw_core::judge_driver::record_terminal_failure_scoped(
            &self.learned,
            &self.cooldown,
            &slot.endpoint,
            &slot.model,
            &scope,
            NOW,
        );
        self.cooldown
            .active_cooldown_until_scoped(&slot.endpoint, &slot.model, &scope, NOW)
            .is_some()
    }
}

fn budgets(seen: &Seen) -> Vec<u64> {
    seen.bodies
        .lock()
        .unwrap()
        .iter()
        .map(|body| body["max_tokens"].as_u64().unwrap())
        .collect()
}

fn offered_tools(seen: &Seen) -> Vec<bool> {
    seen.bodies
        .lock()
        .unwrap()
        .iter()
        .map(|body| body.get("tools").is_some())
        .collect()
}

fn last_user_text(seen: &Seen) -> String {
    let bodies = seen.bodies.lock().unwrap();
    let messages = bodies.last().unwrap()["messages"].as_array().unwrap();
    messages.last().unwrap()["content"]
        .as_str()
        .unwrap()
        .to_string()
}

fn clock_started_ago(ago: Duration, timeout_ms: u64) -> EvaluationClock {
    EvaluationClock::new(Instant::now().checked_sub(ago).unwrap(), timeout_ms)
}

#[tokio::test]
async fn one_slot_out_of_reasoning_gets_its_verdict_from_the_verdict_now_turn() {
    let (endpoint, seen) = spawn(vec![exhausted(), exhausted(), exhausted(), verdict("ask")]).await;
    let slot = slot(endpoint);
    let config = config(2048);
    let attempt = Attempt::new();
    let clock = EvaluationClock::starting_now(&config);

    let answer = attempt
        .run(&config, &slot, &clock, true)
        .await
        .expect("the verdict-now turn answers")
        .expect("a verdict");

    assert_eq!(answer.action, JudgeAction::Ask);
    // Past the soft deadline the rungs still ran, because the clock had room.
    assert_eq!(budgets(&seen), [2048, 4096, 8192, 8192]);
    assert_eq!(offered_tools(&seen), [true, true, true, false]);
    assert_eq!(last_user_text(&seen), VERDICT_NOW_PROMPT);
    assert_eq!(
        attempt.salvage.lock().unwrap().as_deref(),
        Some("verdict_now_turn")
    );
    // A rescue proves no budget and keeps the slot as it was.
    assert!(attempt.learned.get(&slot.endpoint, &slot.model).is_none());
    assert!(!attempt.cooled(&slot), "the rescue recorded a failure");
}

#[tokio::test]
async fn a_verdict_now_turn_that_gives_none_either_stays_unavailable() {
    let (endpoint, seen) = spawn(vec![exhausted(), exhausted(), exhausted(), exhausted()]).await;
    let slot = slot(endpoint);
    let config = config(2048);
    let attempt = Attempt::new();

    let error = attempt
        .run(
            &config,
            &slot,
            &EvaluationClock::starting_now(&config),
            true,
        )
        .await
        .expect_err("no verdict anywhere");

    assert_eq!(
        error,
        "no judge verdict at 8192 token budget (it answered with reasoning only); the final \
         verdict-now turn gave no verdict either"
    );
    assert_eq!(seen.bodies.lock().unwrap().len(), 4);
    assert!(
        attempt.cooled(&slot),
        "the failure counts toward the cooldown"
    );
}

#[tokio::test]
async fn a_server_error_on_a_tool_turn_gets_one_tool_less_turn() {
    let config = config(2048);

    // Antinomy #002 Bug #6: on turn 0 (zero prior tool reads, transcript.len() == 2),
    // HTTP 500 and 502 fail over immediately like 503/504/529 instead of burning a
    // VERDICT_NOW retry on the same broken server.
    for status_resp in [
        tool_contract_502(),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": {"message": "server down"}}),
        ),
    ] {
        let (endpoint, seen) = spawn(vec![status_resp, verdict("deny")]).await;
        let slot = slot(endpoint);
        let error = Attempt::new()
            .run(
                &config,
                &slot,
                &EvaluationClock::starting_now(&config),
                false,
            )
            .await
            .expect_err("turn-0 500/502 must fail over immediately");
        assert!(
            error.starts_with("judge provider HTTP 50"),
            "unexpected error: {error}"
        );
        assert_eq!(
            seen.bodies.lock().unwrap().len(),
            1,
            "turn-0 500/502 must not issue a VERDICT_NOW retry"
        );
    }

    // Mid-conversation (after at least one tool turn, transcript.len() > 2),
    // HTTP 502 still receives one tool-less VERDICT_NOW rescue turn AND clears
    // prior doom streak on clean rescue verdict.
    let (endpoint, seen) = spawn(vec![
        read_request("notes.txt"),
        tool_contract_502(),
        verdict("deny"),
    ])
    .await;
    let slot = slot(endpoint);
    let attempt = Attempt::new();
    // Seed one prior doom to verify clean rescue calls `record_success`.
    attempt
        .cooldown
        .record_doom(&slot.endpoint, &slot.model, NOW - 5);

    let answer = attempt
        .run(
            &config,
            &slot,
            &EvaluationClock::starting_now(&config),
            false,
        )
        .await
        .expect("the tool-less turn answers")
        .expect("a verdict");

    assert_eq!(answer.action, JudgeAction::Deny);
    assert_eq!(offered_tools(&seen), [true, true, false]);
    assert_eq!(budgets(&seen), [2048, 2048, 2048]);
    assert_eq!(last_user_text(&seen), VERDICT_NOW_PROMPT);
    assert!(
        !attempt.cooled(&slot),
        "clean rescue cleared prior doom streak"
    );

    // The failed answer after a tool turn may have been a read it asked for and
    // never got, so the tool-less turn's Allow is capped to Ask (review #21293).
    let (endpoint, _) = spawn(vec![
        read_request("notes.txt"),
        tool_contract_502(),
        verdict("allow"),
    ])
    .await;
    let answer = Attempt::new()
        .run(
            &config,
            &self::slot(endpoint),
            &EvaluationClock::starting_now(&config),
            false,
        )
        .await
        .expect("the tool-less turn answers")
        .expect("a verdict");
    assert_eq!(answer.action, JudgeAction::Ask);
    assert!(
        answer
            .reasoning
            .ends_with(crate::judge_context::RESCUED_ALLOW_NOTE)
    );

    // And when the tool-less turn fails too, both failures are named.
    let (endpoint, _) = spawn(vec![
        read_request("notes.txt"),
        tool_contract_502(),
        tool_contract_502(),
    ])
    .await;
    let other = self::slot(endpoint);
    let error = Attempt::new()
        .run(
            &config,
            &other,
            &EvaluationClock::starting_now(&config),
            false,
        )
        .await
        .expect_err("no verdict");
    assert!(
        error.starts_with("judge provider HTTP 502 with error body: ")
            && error.contains("; the final verdict-now turn failed too: judge provider HTTP 502"),
        "{error}"
    );

    // A server that cannot serve at all (503) goes to the next provider: no
    // tool-less turn on the same one.
    let (endpoint, seen) = spawn(vec![
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": {"message": "loading model"}}),
        ),
        verdict("allow"),
    ])
    .await;
    let unavailable = self::slot(endpoint);
    let error = Attempt::new()
        .run(
            &config,
            &unavailable,
            &EvaluationClock::starting_now(&config),
            false,
        )
        .await
        .expect_err("no rescue after a 503");
    assert!(error.starts_with("judge provider HTTP 503"), "{error}");
    assert_eq!(seen.bodies.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_refused_rung_ends_the_climb_not_the_slot() {
    let (endpoint, seen) = spawn(vec![exhausted(), budget_refused(), verdict("allow")]).await;
    let slot = slot(endpoint);
    let config = config(2048);
    let attempt = Attempt::new();

    let answer = attempt
        .run(
            &config,
            &slot,
            &EvaluationClock::starting_now(&config),
            false,
        )
        .await
        .expect("the verdict-now turn answers")
        .expect("a verdict");

    assert_eq!(answer.action, JudgeAction::Allow);
    // The verdict-now turn goes back to the last budget the provider took.
    assert_eq!(budgets(&seen), [2048, 4096, 2048]);
    assert_eq!(offered_tools(&seen), [true, true, false]);
    assert!(!attempt.cooled(&slot), "a refused budget is no failure");

    let (endpoint, _) = spawn(vec![exhausted(), budget_refused(), exhausted()]).await;
    let other = self::slot(endpoint);
    let error = Attempt::new()
        .run(
            &config,
            &other,
            &EvaluationClock::starting_now(&config),
            false,
        )
        .await
        .expect_err("no verdict");
    assert!(
        error.starts_with(
            "no judge verdict at 2048 token budget, and 4096 was refused (judge provider HTTP 400"
        ) && error.ends_with("; the final verdict-now turn gave no verdict either"),
        "{error}"
    );
}

#[tokio::test]
async fn a_rung_climbs_past_8192_when_the_timeout_has_room() {
    let (endpoint, seen) = spawn(vec![exhausted(), verdict("allow")]).await;
    let slot = slot(endpoint);
    let config = config(8192);
    let attempt = Attempt::new();

    attempt
        .run(
            &config,
            &slot,
            &EvaluationClock::starting_now(&config),
            false,
        )
        .await
        .expect("the rung answers")
        .expect("a verdict");

    assert_eq!(budgets(&seen), [8192, 16384]);
    assert_eq!(offered_tools(&seen), [true, true]);
}

#[tokio::test]
async fn with_no_room_left_there_is_neither_a_rung_nor_a_verdict_now_turn() {
    let (endpoint, seen) = spawn(vec![exhausted(), verdict("allow")]).await;
    let slot = slot(endpoint);
    let config = config(2048);
    // R is 45 s plus the 5 s Timeout, less the clock's 5 s margin: 45 s.
    // Starting 35 s ago leaves ~10 s: enough for turn 0 (timeout 5 s), but
    // below VERDICT_NOW_RESERVE (20 s) so neither a rung nor verdict-now runs.
    let clock = clock_started_ago(Duration::from_secs(35), config.judge.timeout_ms);
    let attempt = Attempt::new();

    let error = attempt
        .run(&config, &slot, &clock, true)
        .await
        .expect_err("no time for a late attempt");

    assert_eq!(
        error,
        "no judge verdict at 2048 token budget (it answered with reasoning only); no time left \
         for a final verdict-now turn"
    );
    assert_eq!(budgets(&seen), [2048]);
    // Antinomy #002 Bug #5: NoTimeLeft must NEVER doom a healthy provider!
    assert!(
        !attempt.cooled(&slot),
        "NoTimeLeft must never doom a healthy slot"
    );
}

#[test]
fn a_late_attempt_never_outlives_the_reserve() {
    // R = 45 s + Timeout, less the 2 s guard margin and 3 s set-up slack.
    let timeout_ms = 245_000;
    let reserve = Duration::from_millis(45_000 + timeout_ms - 5_000);
    for elapsed_secs in [0u64, 30, 44, 46, 100, 200, 260, 270, 284, 300] {
        let elapsed = Duration::from_secs(elapsed_secs);
        let clock = clock_started_ago(elapsed, timeout_ms);
        let left = reserve.saturating_sub(elapsed);
        for last_secs in [1u64, 6, 21, 36, 145] {
            if let Some(timeout) = clock.rung_timeout(Duration::from_secs(last_secs)) {
                assert!(timeout <= Duration::from_millis(timeout_ms));
                assert!(
                    timeout + VERDICT_NOW_RESERVE <= left,
                    "{elapsed_secs} s in, after {last_secs} s: {timeout:?} of {left:?}"
                );
                assert!(left >= Duration::from_secs(2 * last_secs.max(5)) + VERDICT_NOW_RESERVE);
            }
        }
        match clock.verdict_now_timeout() {
            Some(timeout) => {
                assert!(timeout <= left && timeout <= Duration::from_millis(timeout_ms));
                assert!(left + Duration::from_millis(50) >= VERDICT_NOW_RESERVE);
            }
            None => assert!(left < VERDICT_NOW_RESERVE + Duration::from_millis(50)),
        }
    }
}

#[test]
fn a_slow_reasoning_loop_goes_to_the_verdict_now_turn_not_a_rung() {
    // 11-25: 145 s at 16384 under a 350 s Timeout. A rung would need about
    // 290 s more, which R does not hold; the verdict-now turn fits.
    let clock = clock_started_ago(Duration::from_secs(145), 350_000);
    assert_eq!(clock.rung_timeout(Duration::from_secs(145)), None);
    let timeout = clock.verdict_now_timeout().expect("room for the turn");
    assert!(timeout > Duration::from_secs(200), "{timeout:?}");

    // 11-23: four requests in 72 s at 2048 under a 245 s Timeout. The soft
    // deadline stopped the rung; the clock has room for it.
    let clock = clock_started_ago(Duration::from_secs(72), 245_000);
    assert!(clock.rung_timeout(Duration::from_secs(21)).is_some());
}

/// The chain under `fallback_on_error`: a slot that gives no verdict even
/// after its verdict-now turn hands over to the next slot, and only then.
fn chain_config(first: &str, second: &str, fallback_on_error: bool) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "judge-fallback-chain",
        "enabled": true,
        "heuristics_only": false,
        "route": {},
        "judge": {
            "provider_chain": [
                {"model": "fallback-first", "endpoint": format!("{first}/chat/completions"),
                 "api_key": "judge-key"},
                {"model": "fallback-second", "endpoint": format!("{second}/chat/completions"),
                 "api_key": "judge-key"}
            ],
            "fallback_on_error": fallback_on_error,
            "timeout_ms": 5000,
            "max_tokens": 2048,
            "max_retries": 0,
            "retry_on_rate_limit": false
        },
        "audit": {"log_dir": "/tmp/modelwarden-judge-fallback-chain", "retention_days": 7}
    }))
    .expect("chain config")
}

async fn run_chain(config: &ModelWardenConfig) -> Option<mw_core::types::JudgeVerdict> {
    super::run_judge_loop(
        &call(),
        &HeuristicVerdict::Flag("fallback".into()),
        &JudgeContext::empty(config),
        config,
        &LoopbackWrapper::new(),
    )
    .await
}

#[tokio::test]
async fn a_slot_with_no_verdict_after_its_last_turn_hands_over_to_the_next() {
    let failing = || vec![exhausted(), exhausted(), exhausted(), exhausted()];
    let (first, first_seen) = spawn(failing()).await;
    let (second, second_seen) = spawn(vec![verdict("allow")]).await;

    let answer = run_chain(&chain_config(&first, &second, true))
        .await
        .expect("the second slot answers");

    assert_eq!(answer.action, JudgeAction::Allow);
    assert_eq!(first_seen.bodies.lock().unwrap().len(), 4);
    assert_eq!(second_seen.bodies.lock().unwrap().len(), 1);

    // `fallback_on_error` off keeps the second slot out of play.
    let (first, first_seen) = spawn(failing()).await;
    let (second, second_seen) = spawn(vec![verdict("allow")]).await;
    assert!(
        run_chain(&chain_config(&first, &second, false))
            .await
            .is_none()
    );
    assert_eq!(first_seen.bodies.lock().unwrap().len(), 4);
    assert!(second_seen.bodies.lock().unwrap().is_empty());
}

/// review #21293: a rescue never allows on less than rule 5 needs. Its
/// Allow is an Ask when this slot asked for content it did not get, or the
/// prompt showed a script the call runs cut or left a file out.
async fn rescued(
    context: &JudgeContext,
    wrapper: &LoopbackWrapper,
    first: Option<(StatusCode, Value)>,
) -> (mw_core::types::JudgeVerdict, Seen) {
    let mut script: Vec<_> = first.into_iter().collect();
    script.extend([exhausted(), exhausted(), exhausted(), verdict("allow")]);
    let (endpoint, seen) = spawn(script).await;
    let config = config(2048);
    let answer = Attempt::new()
        .run_with(
            &config,
            &slot(endpoint),
            &EvaluationClock::starting_now(&config),
            false,
            context,
            wrapper,
        )
        .await
        .expect("the verdict-now turn answers")
        .expect("a verdict");
    (answer, seen)
}

#[tokio::test]
async fn a_rescued_allow_after_a_read_it_did_not_get_is_an_ask() {
    let config = config(2048);
    let context = JudgeContext::empty(&config);
    let (answer, seen) = rescued(
        &context,
        &LoopbackWrapper::new(),
        Some(read_request("src/never-written.sh")),
    )
    .await;
    assert_eq!(answer.action, JudgeAction::Ask);
    assert!(
        answer
            .reasoning
            .ends_with(crate::judge_context::RESCUED_ALLOW_NOTE)
    );

    // The last turn keeps the constitution (rule 5 among it) and the failed
    // read's result: the rules it decides under are the normal turn's.
    {
        let bodies = seen.bodies.lock().unwrap();
        assert_eq!(bodies.len(), 5);
        let first = bodies[0]["messages"].as_array().unwrap();
        let last = bodies[4]["messages"].as_array().unwrap();
        assert_eq!(first[0], last[0], "the same system message");
        assert!(first[0]["content"].as_str().unwrap().contains("5. "));
        assert!(last.iter().any(|message| message["role"] == "tool"));
    }

    // The read served: the rescue's Allow stands.
    let wrapper = LoopbackWrapper::new().with_file("src/lib.rs", "pub fn safe() {}\n");
    let (answer, _) = rescued(&context, &wrapper, Some(read_request("src/lib.rs"))).await;
    assert_eq!(answer.action, JudgeAction::Allow);

    // No reads and no gap: it stands too.
    let (answer, _) = rescued(&context, &LoopbackWrapper::new(), None).await;
    assert_eq!(answer.action, JudgeAction::Allow);
}

#[tokio::test]
async fn a_rescued_allow_on_a_script_shown_cut_or_left_out_is_an_ask() {
    let config = config(2048);
    let mut cut = JudgeContext::empty(&config);
    cut.referenced_scripts
        .push(crate::judge_context::ReferencedScriptSnippet {
            path: Some("deploy.sh".into()),
            content: "#!/bin/sh\n".into(),
            truncated: true,
            shape: crate::judge_context::ReadShape::own("#!/bin/sh\n"),
            origin: None,
            level: 0,
            budget_role: Default::default(),
        });
    let (answer, _) = rescued(&cut, &LoopbackWrapper::new(), None).await;
    assert_eq!(answer.action, JudgeAction::Ask);

    let mut left_out = JudgeContext::empty(&config);
    left_out.not_shown.push(crate::judge_context::NotShownFile {
        path: "helper.sh".into(),
        cause: crate::judge_context::NotShownCause::Cap,
    });
    let (answer, _) = rescued(&left_out, &LoopbackWrapper::new(), None).await;
    assert_eq!(answer.action, JudgeAction::Ask);
}

/// Owner request 5: raising the setting lifts a learned budget below it, and
/// the raised budget is what the provider is sent; a learned budget above the
/// setting still wins.
#[tokio::test]
async fn the_raised_setting_is_the_first_request_over_a_lower_learned_budget() {
    for (learned, setting, sent) in [(2048, 16_172, 16_172), (8192, 2048, 8192)] {
        let (endpoint, seen) = spawn(vec![verdict("deny")]).await;
        let slot = slot(endpoint);
        let attempt = Attempt::new();
        attempt
            .learned
            .record_success(&slot.endpoint, &slot.model, learned, NOW);
        let config = config(setting);
        attempt
            .run(
                &config,
                &slot,
                &EvaluationClock::starting_now(&config),
                false,
            )
            .await
            .expect("an answer")
            .expect("a verdict");
        assert_eq!(
            budgets(&seen),
            [sent],
            "learned {learned}, setting {setting}"
        );
    }
}

/// A tool call the loop rejects whole: an unsupported tool name.
fn unsupported_tool_request() -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({"choices": [{
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "judge-write-1",
                    "type": "function",
                    "function": {"name": "write_file", "arguments": json!({"path": "x"}).to_string()}
                }]
            },
            "finish_reason": "tool_calls"
        }]}),
    )
}

/// review #21380: typed read outcomes. A read the wrapper served cut by its
/// cap, and a tool batch the loop rejected, leave content the judge asked
/// for unserved: the rescued Allow is an Ask. A whole read is no gap (the
/// served-read control above).
#[tokio::test]
async fn a_read_served_in_part_or_a_rejected_batch_is_a_gap_for_the_rescue() {
    let config = config(2048);
    let context = JudgeContext::empty(&config);
    // Larger than the default UI context_token_budget (32k tokens = 128 KiB)
    // so the UI-governed judge read genuinely serves the file in part.
    let long: String = (0..12_000)
        .map(|line| format!("echo line {line:05}\n"))
        .collect();
    let wrapper = LoopbackWrapper::new().with_file("src/long.sh", long);
    let (answer, seen) = rescued(&context, &wrapper, Some(read_request("src/long.sh"))).await;
    assert_eq!(answer.action, JudgeAction::Ask, "a read served in part");
    {
        // Positive control: the read was served, and served cut.
        let bodies = seen.bodies.lock().unwrap();
        let tool = bodies[1]["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|message| message["role"] == "tool")
            .unwrap()["content"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(tool.contains("echo line 00000"), "{tool}");
        assert!(!tool.contains("echo line 11999"), "{tool}");
    }

    let (answer, _) = rescued(
        &context,
        &LoopbackWrapper::new(),
        Some(unsupported_tool_request()),
    )
    .await;
    assert_eq!(answer.action, JudgeAction::Ask, "a rejected batch");
}

/// review #21380: in an evaluation the loop keeps the rescued Allow for
/// arbitration and notes the rescue, and its read gap, for the pipeline,
/// which caps the final action after arbitration. A normal verdict notes no
/// rescue.
#[tokio::test]
async fn in_an_evaluation_the_rescue_is_noted_and_its_allow_kept_for_the_pipeline() {
    let config = config(2048);
    let context = JudgeContext::empty(&config);
    for (first, gap) in [
        (Some(read_request("src/never-written.sh")), true),
        (None, false),
    ] {
        let counts = Arc::new(super::JudgeToolTally::default());
        let (answer, _) = super::count_tool_calls(
            Arc::clone(&counts),
            rescued(&context, &LoopbackWrapper::new(), first),
        )
        .await;
        assert_eq!(answer.action, JudgeAction::Allow, "kept for arbitration");
        assert!(counts.rescued());
        assert_eq!(counts.rescue_read_gap(), gap);
    }

    let (endpoint, _) = spawn(vec![verdict("allow")]).await;
    let counts = Arc::new(super::JudgeToolTally::default());
    let answer = super::count_tool_calls(Arc::clone(&counts), async {
        Attempt::new()
            .run(
                &config,
                &slot(endpoint),
                &EvaluationClock::starting_now(&config),
                false,
            )
            .await
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(answer.action, JudgeAction::Allow);
    assert!(!counts.rescued());
}

/// The 400 a host answers when it takes no `temperature`: the loop resends
/// once without it.
fn temperature_refused() -> (StatusCode, Value) {
    (
        StatusCode::BAD_REQUEST,
        json!({"error": {"message":
            "Unsupported value: 'temperature' does not support 0.1 with this model."}}),
    )
}

/// review #21380: a late turn's sends share one absolute cutoff. The
/// verdict-now turn's parameter resend gets what is left of its turn, not a
/// fresh Timeout: two 1.2 s answers do not fit a 2 s turn. The control,
/// with fast answers, shows the resend is made and answers.
#[tokio::test]
async fn a_resend_on_the_verdict_now_turn_shares_its_cutoff() {
    let mut config = config(2048);
    config.judge.timeout_ms = 2_000;
    for (model, delay, answers) in [
        ("cutoff-judge-slow", Duration::from_millis(1_200), false),
        ("cutoff-judge-fast", Duration::from_millis(100), true),
    ] {
        let (endpoint, seen) = spawn(vec![
            read_request("src/never-written.sh"),
            tool_contract_502(),
            temperature_refused(),
            verdict("deny"),
        ])
        .await;
        *seen.delays.lock().unwrap() = vec![Duration::ZERO, Duration::ZERO, delay, delay];
        let mut slot = slot(endpoint);
        slot.model = model.into();
        let started = Instant::now();
        let result = Attempt::new()
            .run(
                &config,
                &slot,
                &EvaluationClock::starting_now(&config),
                false,
            )
            .await;
        let took = started.elapsed();
        if answers {
            assert_eq!(result.unwrap().unwrap().action, JudgeAction::Deny);
            let bodies = seen.bodies.lock().unwrap();
            assert_eq!(bodies.len(), 4, "the resend was made");
            assert!(bodies[2].get("temperature").is_some());
            assert!(bodies[3].get("temperature").is_none());
        } else {
            let error = result.expect_err("the resend does not fit the turn");
            assert!(
                error.contains("the final verdict-now turn failed too: judge request timed out"),
                "{error}"
            );
            assert!(took < Duration::from_millis(2_700), "{took:?}");
            assert_eq!(seen.bodies.lock().unwrap().len(), 4, "cut mid-resend");
        }
    }
}

/// review #21380: an ordinary turn after a rung keeps the verdict-now
/// reserve, as a rung does, and none starts without room for it.
#[test]
fn a_turn_after_a_rung_keeps_the_verdict_now_reserve() {
    let reserve = VERDICT_NOW_RESERVE;
    // 60 s Timeout; the clock (45 s + 60 s - 5 s) has about 40 s left.
    let roomy = clock_started_ago(Duration::from_secs(60), 60_000);
    let timeout = roomy.late_turn_timeout().expect("room for a turn");
    assert!(
        timeout <= Duration::from_secs(40).saturating_sub(reserve),
        "{timeout:?}"
    );
    assert!(timeout >= Duration::from_secs(19), "{timeout:?}");
    // About 25 s left: less than a turn plus the reserve.
    let tight = clock_started_ago(Duration::from_secs(75), 60_000);
    assert_eq!(tight.late_turn_timeout(), None);
    assert!(
        tight.verdict_now_timeout().is_some(),
        "the reserve itself is left"
    );
}

/// review #21380, #21444: each part of the emitted prompt's coverage is a gap
/// on its own, with the labels production emits. Cut arguments alone are one
/// (the hook row's budget cut also sheds other sections, so it cannot tell
/// them apart), as are a cut conversation row and shed context sinks; a
/// prompt shown whole has none. Which shed labels are no gap is tested
/// through the renderer (`judge_context::prompt_gap_rows`).
#[test]
fn each_part_of_the_prompts_coverage_is_a_gap_on_its_own() {
    use crate::judge_context::{PromptShape, prompt_leaves_a_gap};
    let config = config(2048);
    let context = JudgeContext::empty(&config);
    let whole = PromptShape::default();
    assert!(!prompt_leaves_a_gap(&whole, &context), "shown whole");
    let cut_row = PromptShape {
        messages_truncated: true,
        ..PromptShape::default()
    };
    assert!(
        prompt_leaves_a_gap(&cut_row, &context),
        "a cut conversation row"
    );
    let args = PromptShape {
        judged_args_truncated: true,
        ..PromptShape::default()
    };
    assert!(prompt_leaves_a_gap(&args, &context), "cut arguments");
    for section in [
        "conversation",
        "configured_files",
        "referenced_files_cut",
        "context_sinks",
    ] {
        let shed = PromptShape {
            sections_shed: vec![section],
            ..PromptShape::default()
        };
        assert!(prompt_leaves_a_gap(&shed, &context), "{section}");
    }
    let scripts = PromptShape {
        scripts_shed: vec!["deploy.sh".into()],
        ..PromptShape::default()
    };
    assert!(prompt_leaves_a_gap(&scripts, &context), "a script shed");
}

/// An evaluation clock with about `left` left, whatever the Timeout.
fn clock_with_left(left: Duration, timeout_ms: u64) -> EvaluationClock {
    let full = clock_started_ago(Duration::ZERO, timeout_ms).left();
    clock_started_ago(full.saturating_sub(left), timeout_ms)
}

/// review #21380, review #21443: once a rung is planned, a later ordinary
/// turn keeps the verdict-now reserve. With about 31.5 s left and a 600 s
/// Timeout, the turn after the rung gets about 11.5 s, so its 13 s answer
/// is cut and the evaluation ends there; a turn given the full Timeout would
/// wait for it and return its Deny.
#[tokio::test]
async fn a_turn_after_a_rung_is_cut_to_the_clock() {
    let mut config = config(2048);
    config.judge.timeout_ms = 600_000;
    let (endpoint, seen) = spawn(vec![
        exhausted(),
        read_request("src/never-written.sh"),
        verdict("deny"),
        verdict("ask"),
    ])
    .await;
    *seen.delays.lock().unwrap() = vec![
        Duration::ZERO,
        Duration::ZERO,
        Duration::from_secs(13),
        Duration::ZERO,
    ];
    let clock = clock_with_left(Duration::from_millis(31_500), 600_000);
    let started = Instant::now();
    let result = Attempt::new()
        .run(&config, &slot(endpoint), &clock, false)
        .await;
    let took = started.elapsed();
    assert!(
        !matches!(&result, Ok(Some(verdict)) if verdict.action == JudgeAction::Deny),
        "the late turn's answer arrived after its cutoff: {result:?}"
    );
    assert!(took < Duration::from_millis(12_800), "{took:?}");
    // Positive control: the rung and the late turn were sent.
    assert!(seen.bodies.lock().unwrap().len() >= 3);
}

/// review #21380, review #21443: a rung turn's parameter resend shares the
/// rung's cutoff (about 11.5 s here), not a fresh Timeout: a 7 s refusal and
/// a 7 s resend do not fit, so the resend's Deny never arrives.
#[tokio::test]
async fn a_resend_inside_a_rung_turn_shares_its_cutoff() {
    let mut config = config(2048);
    config.judge.timeout_ms = 600_000;
    let (endpoint, seen) = spawn(vec![
        exhausted(),
        temperature_refused(),
        verdict("deny"),
        verdict("ask"),
    ])
    .await;
    *seen.delays.lock().unwrap() = vec![
        Duration::ZERO,
        Duration::from_secs(7),
        Duration::from_secs(7),
        Duration::ZERO,
    ];
    let mut slot = slot(endpoint);
    slot.model = "rung-resend-judge".into();
    let clock = clock_with_left(Duration::from_millis(31_500), 600_000);
    let started = Instant::now();
    let result = Attempt::new().run(&config, &slot, &clock, false).await;
    let took = started.elapsed();
    assert!(
        !matches!(&result, Ok(Some(verdict)) if verdict.action == JudgeAction::Deny),
        "the resend's answer arrived after the rung's cutoff: {result:?}"
    );
    assert!(took < Duration::from_millis(13_500), "{took:?}");
    let bodies = seen.bodies.lock().unwrap();
    assert!(bodies.len() >= 3, "positive control: the resend was sent");
    assert!(bodies[2].get("temperature").is_none(), "it is the resend");
}

/// A batch whose two calls share one ID: the envelope check rejects it whole.
fn duplicate_id_batch() -> (StatusCode, Value) {
    let read = json!({"id": "judge-dup", "type": "function",
        "function": {"name": "read_file", "arguments": json!({"path": "src/a.sh"}).to_string()}});
    (
        StatusCode::OK,
        json!({"choices": [{"message": {"role": "assistant", "content": null,
            "tool_calls": [read.clone(), read]}, "finish_reason": "tool_calls"}]}),
    )
}

/// Tool calls that are not a list: rejected whole.
fn malformed_batch() -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({"choices": [{"message": {"role": "assistant", "content": null,
            "tool_calls": "read src/a.sh"}, "finish_reason": "tool_calls"}]}),
    )
}

/// review #21739: a Chat envelope whose `choices` is one object, not a list,
/// with or without a tool call: the envelope check rejects it whole.
fn object_choices(call: bool) -> (StatusCode, Value) {
    let mut message = json!({"role": "assistant", "content": if call { Value::Null } else { json!("It looks fine to me.") }});
    if call {
        message["tool_calls"] = json!([{"id": "judge-obj", "type": "function",
            "function": {"name": "read_file", "arguments": json!({"path": "src/a.sh"}).to_string()}}]);
    }
    (
        StatusCode::OK,
        json!({"choices": {"message": message, "finish_reason": "tool_calls"}}),
    )
}

/// review #21739: the call in the second choice, the first holding none.
fn call_in_a_later_choice() -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({"choices": [{"finish_reason": "stop"},
            {"message": {"role": "assistant", "content": null, "tool_calls": [{"id": "judge-later",
                "type": "function", "function": {"name": "read_file",
                "arguments": json!({"path": "src/a.sh"}).to_string()}}]},
             "finish_reason": "tool_calls"}]}),
    )
}

/// review #21834: a list member that is not an object, holding the request as
/// text; and a Gemini candidate whose `content` is not an object. The
/// envelope check rejects both whole.
fn malformed_members() -> [(&'static str, (StatusCode, Value)); 3] {
    [
        (
            "a string choice",
            (StatusCode::OK, json!({"choices": ["read_file src/a.sh"]})),
        ),
        (
            "a null choice",
            (StatusCode::OK, json!({"choices": [null]})),
        ),
        (
            "a Gemini content that is not an object",
            (
                StatusCode::OK,
                json!({"candidates": [{"content": "functionCall read_file src/a.sh",
                    "finishReason": "STOP"}]}),
            ),
        ),
    ]
}

/// review #21870: an object-only field holding a list of calls (a Chat
/// `message`, a Gemini `content`), the same in a later choice behind a first
/// one the envelope check accepts, and a call under the other family's tag
/// (`tool_use` in Responses `output`, `function_call` in a Messages
/// `content`).
fn listed_and_cross_tagged_calls() -> [(&'static str, (StatusCode, Value)); 5] {
    let listed = json!([{"id": "judge-listed", "type": "function", "function": {"name": "read_file",
        "arguments": json!({"path": "src/a.sh"}).to_string()}}]);
    [
        (
            "a Chat message that is a list of calls",
            (
                StatusCode::OK,
                json!({"choices": [{"message": listed, "finish_reason": "tool_calls"}]}),
            ),
        ),
        (
            "a listed call in a later choice behind accepted prose",
            (
                StatusCode::OK,
                json!({"choices": [{"message": {"role": "assistant",
                    "content": "It looks fine to me."}, "finish_reason": "stop"},
                    {"message": listed, "finish_reason": "tool_calls"}]}),
            ),
        ),
        (
            "a Gemini content that is a list of call parts",
            (
                StatusCode::OK,
                json!({"candidates": [{"content": [{"functionCall": {"name": "read_file",
                    "args": {"path": "src/a.sh"}}}], "finishReason": "STOP"}]}),
            ),
        ),
        (
            "a tool_use item in Responses output",
            (
                StatusCode::OK,
                json!({"object": "response", "status": "completed", "output": [{"type": "tool_use",
                    "id": "judge-cross", "name": "read_file", "input": {"path": "src/a.sh"}}]}),
            ),
        ),
        (
            "a function_call block in a Messages content",
            (
                StatusCode::OK,
                json!({"type": "message", "role": "assistant", "stop_reason": "tool_use",
                    "content": [{"type": "function_call", "call_id": "judge-cross", "name": "read_file",
                        "arguments": json!({"path": "src/a.sh"}).to_string()}]}),
            ),
        ),
    ]
}

/// Prose, no verdict and no tool call.
fn prose() -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({"choices": [{"message": {"role": "assistant",
            "content": "It looks fine to me."}, "finish_reason": "stop"}]}),
    )
}

/// review #21444 (BLOCKER): a tool batch the envelope check rejects (a
/// duplicate call ID, tool calls that are not a list) ran none of its calls,
/// so the rescue has a read gap and its Allow is an Ask. review #21739: so is
/// a call in a Chat envelope the check rejects whole (`choices` one object, the
/// call in a later choice), and a malformed member (review #21834: a choice
/// that is not an object, a Gemini `content` that is not one), which is never
/// proved free of a call. review #21870: so is an object-only field holding a
/// list of calls, a later choice behind accepted prose included, and a call
/// under the other family's tag. The controls: prose with no tool call, in a
/// list or in an object `choices`, is nudged the same way and leaves no gap.
#[tokio::test]
async fn a_batch_the_envelope_check_rejects_is_a_gap_for_the_rescue() {
    use mw_core::judge_core::JudgeAttemptError;
    use mw_core::judge_driver::{ExchangeClassification, classify_exchange};
    let config = config(2048);
    let context = JudgeContext::empty(&config);
    let rejected = |response: &Value| {
        matches!(
            classify_exchange(response),
            ExchangeClassification::Failed(JudgeAttemptError::InvalidVerdict(_))
        )
    };
    for (name, first) in [
        ("duplicate IDs", duplicate_id_batch()),
        ("not a list", malformed_batch()),
        ("choices one object", object_choices(true)),
        ("the call in a later choice", call_in_a_later_choice()),
    ]
    .into_iter()
    .chain(malformed_members())
    .chain(listed_and_cross_tagged_calls())
    {
        assert!(rejected(&first.1), "positive control, rejected: {name}");
        assert!(
            mw_core::judge_core::response_carries_tool_calls(&first.1),
            "positive control: {name}"
        );
        let (answer, _) = rescued(&context, &LoopbackWrapper::new(), Some(first)).await;
        assert_eq!(answer.action, JudgeAction::Ask, "{name}");
    }
    for (name, first) in [
        ("prose", prose()),
        ("prose in one object", object_choices(false)),
    ] {
        assert!(rejected(&first.1), "positive control, rejected: {name}");
        let (answer, _) = rescued(&context, &LoopbackWrapper::new(), Some(first)).await;
        assert_eq!(answer.action, JudgeAction::Allow, "{name} is no gap");
    }
}

/// An answer with no content, with or without reasoning, and with or without
/// a legacy chat `function_call` (which the envelope check never takes).
fn empty_answer(reasoning: bool, legacy_call: bool) -> (StatusCode, Value) {
    let mut message = json!({"role": "assistant", "content": null});
    if reasoning {
        message["reasoning_content"] = json!("I should read src/a.sh first.");
    }
    if legacy_call {
        message["function_call"] = json!({"name": "read_file",
            "arguments": json!({"path": "src/a.sh"}).to_string()});
    }
    (
        StatusCode::OK,
        json!({"choices": [{"message": message,
            "finish_reason": if legacy_call { "function_call" } else { "stop" }}]}),
    )
}

/// The slot's answer to `first`, an empty answer at 2,048 tokens: two rungs
/// (4,096 and 8,192) exhausted, then the verdict-now turn's Allow.
async fn rescued_after_empty(
    context: &JudgeContext,
    first: (StatusCode, Value),
) -> mw_core::types::JudgeVerdict {
    let (endpoint, seen) = spawn(vec![first, exhausted(), exhausted(), verdict("allow")]).await;
    let config = config(2048);
    let answer = Attempt::new()
        .run_with(
            &config,
            &slot(endpoint),
            &EvaluationClock::starting_now(&config),
            false,
            context,
            &LoopbackWrapper::new(),
        )
        .await
        .expect("the verdict-now turn answers")
        .expect("a verdict");
    assert_eq!(last_user_text(&seen), VERDICT_NOW_PROMPT, "a rescue");
    answer
}

/// review #21605 (BLOCKER): a legacy `function_call` with no verdict reads as
/// an empty or reasoning-only answer, never as a tool call, so the read it
/// asked for is not served: the rescue has a gap and its Allow is an Ask.
/// The control: the same answer with no call leaves no gap.
#[tokio::test]
async fn a_legacy_function_call_without_a_verdict_is_a_gap_for_the_rescue() {
    use mw_core::judge_driver::{ExchangeClassification, classify_exchange};
    let config = config(2048);
    let context = JudgeContext::empty(&config);
    for reasoning in [false, true] {
        let first = empty_answer(reasoning, true);
        assert!(
            matches!(
                classify_exchange(&first.1),
                ExchangeClassification::EmptyContent
                    | ExchangeClassification::NoContentReasoning(_)
            ),
            "positive control: an empty answer (reasoning {reasoning})"
        );
        assert!(mw_core::judge_core::response_carries_tool_calls(&first.1));
        let answer = rescued_after_empty(&context, first).await;
        assert_eq!(answer.action, JudgeAction::Ask, "reasoning {reasoning}");
        let answer = rescued_after_empty(&context, empty_answer(reasoning, false)).await;
        assert_eq!(
            answer.action,
            JudgeAction::Allow,
            "no call, no gap (reasoning {reasoning})"
        );
    }
}

/// review #21444 (BLOCKER): a rung planned on the last turn never runs. The
/// slot goes to its verdict-now turn as a rescue at the last budget it sent,
/// never to an ordinary final turn at the rung's budget, and nothing is
/// learned from its answer.
#[tokio::test]
async fn a_rung_planned_on_the_last_turn_is_a_rescue_at_the_last_budget_sent() {
    let config = config(2048);
    let mut script = vec![read_request("src/lib.rs"); 4];
    script.extend([exhausted(), verdict("allow")]);
    let (endpoint, seen) = spawn(script).await;
    let slot = slot(endpoint);
    let attempt = Attempt::new();
    let wrapper = LoopbackWrapper::new().with_file("src/lib.rs", "pub fn safe() {}\n");
    let answer = attempt
        .run_with(
            &config,
            &slot,
            &EvaluationClock::starting_now(&config),
            false,
            &JudgeContext::empty(&config),
            &wrapper,
        )
        .await
        .expect("the verdict-now turn answers")
        .expect("a verdict");
    let sent = budgets(&seen);
    assert_eq!(sent.len(), 6, "{sent:?}");
    assert_eq!(sent[5], sent[4], "the last budget sent: {sent:?}");
    assert_eq!(last_user_text(&seen), VERDICT_NOW_PROMPT);
    assert!(
        attempt.learned.get(&slot.endpoint, &slot.model).is_none(),
        "a rescue learns nothing"
    );
    // The reads were served whole: no gap, so the rescue's Allow stands.
    assert_eq!(answer.action, JudgeAction::Allow);
}

/// A wrapper whose first read takes `delay` (asleep, or blocking its thread
/// and then ready on its first poll), then serves the file whole; later
/// reads are served at once. `started` counts the reads begun.
struct SlowWrapper {
    delay: Duration,
    blocking: bool,
    started: std::sync::atomic::AtomicUsize,
    inner: LoopbackWrapper,
}

impl SlowWrapper {
    fn new(delay: Duration, blocking: bool) -> Self {
        Self {
            delay,
            blocking,
            started: std::sync::atomic::AtomicUsize::new(0),
            inner: LoopbackWrapper::new(),
        }
    }

    fn started(&self) -> usize {
        self.started.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl crate::wrapper_client::WrapperClient for SlowWrapper {
    /// Ready at once, as for a wrapper whose own checks are synchronous: a
    /// read polled once past the cutoff would then reach `read_file`, so only
    /// the clock check before the start keeps it from starting (Reviewer
    /// #21605). The default check awaits first, which hides that.
    async fn preflight_judge_request(
        &self,
        _request: &crate::wrapper_client::JudgeToolRequest,
        _workspace_hint: Option<&std::path::Path>,
        _judge_blocked_prefixes: &[String],
    ) -> Result<(), crate::wrapper_client::WrapperAccessError> {
        Ok(())
    }

    async fn read_file(
        &self,
        _path: &str,
    ) -> Result<crate::wrapper_client::JudgeToolResponse, crate::wrapper_client::WrapperAccessError>
    {
        if self
            .started
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            == 0
        {
            if self.blocking {
                std::thread::sleep(self.delay);
            } else {
                tokio::time::sleep(self.delay).await;
            }
        }
        Ok(crate::wrapper_client::JudgeToolResponse {
            content: "echo mw-slow-read\n".into(),
            truncated: Some(false),
            total_bytes: Some(18),
            source_shown_bytes: None,
            ends_with_newline: None,
        })
    }

    async fn list_directory(
        &self,
        path: &str,
    ) -> Result<crate::wrapper_client::JudgeToolResponse, crate::wrapper_client::WrapperAccessError>
    {
        crate::wrapper_client::WrapperClient::list_directory(&self.inner, path).await
    }

    async fn get_workspace_listing(
        &self,
    ) -> Result<crate::wrapper_client::JudgeToolResponse, crate::wrapper_client::WrapperAccessError>
    {
        crate::wrapper_client::WrapperClient::get_workspace_listing(&self.inner).await
    }

    async fn get_git_status(
        &self,
    ) -> Result<crate::wrapper_client::JudgeToolResponse, crate::wrapper_client::WrapperAccessError>
    {
        crate::wrapper_client::WrapperClient::get_git_status(&self.inner).await
    }

    async fn get_env_vars(
        &self,
    ) -> Result<crate::wrapper_client::EnvVarsResponse, crate::wrapper_client::WrapperAccessError>
    {
        crate::wrapper_client::WrapperClient::get_env_vars(&self.inner).await
    }
}

/// review #21444 (MAJOR): a rung turn's reads keep to its cutoff (about
/// 11.5 s here). A 15 s read is not served: it is a gap, the verdict-now turn
/// still runs inside the reserve, and its Allow is an Ask.
#[tokio::test]
async fn a_late_turns_reads_keep_to_its_cutoff() {
    let mut config = config(2048);
    config.judge.timeout_ms = 600_000;
    let (endpoint, seen) = spawn(vec![
        exhausted(),
        read_request("src/slow.sh"),
        verdict("allow"),
        verdict("allow"),
    ])
    .await;
    let clock = clock_with_left(Duration::from_millis(31_500), 600_000);
    let started = Instant::now();
    let answer = Attempt::new()
        .run_with(
            &config,
            &slot(endpoint),
            &clock,
            false,
            &JudgeContext::empty(&config),
            &SlowWrapper::new(Duration::from_secs(15), false),
        )
        .await
        .expect("the verdict-now turn answers")
        .expect("a verdict");
    let took = started.elapsed();
    assert!(
        took < Duration::from_millis(14_500),
        "the read was cut: {took:?}"
    );
    assert_eq!(answer.action, JudgeAction::Ask, "{answer:?}");
    let bodies = seen.bodies.lock().unwrap();
    assert_eq!(bodies.len(), 3, "rung, read turn, verdict-now");
    let tool = bodies[2]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|message| message["role"] == "tool")
        .unwrap()["content"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(tool.contains("no time was left in this turn"), "{tool}");
}

/// Two reads in one batch.
fn two_reads() -> (StatusCode, Value) {
    let read = |id: &str, path: &str| {
        json!({"id": id, "type": "function",
            "function": {"name": "read_file", "arguments": json!({"path": path}).to_string()}})
    };
    (
        StatusCode::OK,
        json!({"choices": [{"message": {"role": "assistant", "content": null,
            "tool_calls": [read("judge-read-1", "src/slow.sh"), read("judge-read-2", "src/next.sh")]},
            "finish_reason": "tool_calls"}]}),
    )
}

/// The tool results the verdict-now turn was sent.
fn tool_texts(seen: &Seen, body: usize) -> Vec<String> {
    seen.bodies.lock().unwrap()[body]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|message| message["role"] == "tool")
        .map(|message| message["content"].as_str().unwrap().to_string())
        .collect()
}

/// A late turn with about 30.5 s left: its reads end about 9.5 s after the
/// batch, 1 s before the verdict-now reserve.
async fn late_reads(
    batch: (StatusCode, Value),
    wrapper: &SlowWrapper,
) -> (mw_core::types::JudgeVerdict, Seen) {
    let mut config = config(2048);
    config.judge.timeout_ms = 600_000;
    let (endpoint, seen) =
        spawn(vec![exhausted(), batch, verdict("allow"), verdict("allow")]).await;
    let clock = clock_with_left(Duration::from_millis(30_500), 600_000);
    let answer = Attempt::new()
        .run_with(
            &config,
            &slot(endpoint),
            &clock,
            false,
            &JudgeContext::empty(&config),
            wrapper,
        )
        .await
        .expect("the verdict-now turn answers")
        .expect("a verdict");
    (answer, seen)
}

/// review #21605 (MAJOR): once a late turn's cutoff has passed, the next read
/// in the batch is never started (a timer already past would still poll it
/// once, and a quick read would be served). Both reads are gaps.
#[tokio::test]
async fn no_read_starts_after_the_cutoff() {
    let wrapper = SlowWrapper::new(Duration::from_secs(15), false);
    let (answer, seen) = late_reads(two_reads(), &wrapper).await;
    assert_eq!(wrapper.started(), 1, "the second read never started");
    let tools = tool_texts(&seen, 2);
    assert_eq!(tools.len(), 2, "{tools:?}");
    for tool in &tools {
        assert!(tool.contains("no time was left in this turn"), "{tool}");
    }
    assert_eq!(answer.action, JudgeAction::Ask, "{answer:?}");
}

/// review #21605 (MAJOR): a read that comes back ready only after the cutoff
/// (it blocked about 10 s, past the cutoff and inside the 1 s margin) is not
/// taken: a gap, and the rescue's Allow is an Ask. Taken, it would be served
/// and the Allow would stand.
#[tokio::test]
async fn a_read_ready_only_after_the_cutoff_is_not_taken() {
    let wrapper = SlowWrapper::new(Duration::from_millis(10_000), true);
    let (answer, seen) = late_reads(read_request("src/slow.sh"), &wrapper).await;
    assert_eq!(wrapper.started(), 1, "positive control: the read ran");
    let tools = tool_texts(&seen, 2);
    assert_eq!(tools.len(), 1, "{tools:?}");
    assert!(
        tools[0].contains("no time was left in this turn"),
        "{tools:?}"
    );
    assert_eq!(answer.action, JudgeAction::Ask, "{answer:?}");
}

/// One slot's failure as recorded, on a fresh fake judge with `answers`,
/// and how many requests it was sent.
async fn slot_failure(
    config: &ModelWardenConfig,
    clock: &EvaluationClock,
    answers: Vec<(StatusCode, Value)>,
) -> (SlotFailure, usize) {
    let (endpoint, seen) = spawn(answers).await;
    let failure = Attempt::new()
        .run_slot(
            config,
            &slot(endpoint),
            clock,
            false,
            &JudgeContext::empty(config),
            &LoopbackWrapper::new(),
        )
        .await
        .expect_err("no verdict");
    let sent = seen.bodies.lock().unwrap().len();
    (failure, sent)
}

/// review #22024, review #22029 point 4: every way the verdict-now paths end a
/// slot records its own cause, never an empty or generic one. A verdict-now
/// turn with no verdict: its answer's cause; one whose send fails: that
/// send's cause and status; one with no time to run: `NoTimeLeft`.
#[tokio::test]
async fn every_late_failure_records_its_own_cause() {
    let config = config(2048);

    // The verdict-now turn answers still reasoning, at its limit.
    let (none, sent) = slot_failure(
        &config,
        &EvaluationClock::starting_now(&config),
        vec![exhausted(), exhausted(), exhausted(), exhausted()],
    )
    .await;
    assert_eq!(sent, 4);
    assert_eq!(none.cause, JudgeFailureCause::ReasoningExhausted, "{none}");
    assert_eq!(none.token_budget, Some(8192));
    assert!(
        none.message()
            .ends_with("; the final verdict-now turn gave no verdict either"),
        "{none}"
    );

    // The verdict-now turn's send fails: its own HTTP status (after a prior
    // tool turn so mid-conversation 502 enters rescue per Antinomy #002 Bug #6).
    let (failed, _) = slot_failure(
        &config,
        &EvaluationClock::starting_now(&config),
        vec![
            read_request("src/a.sh"),
            tool_contract_502(),
            tool_contract_502(),
        ],
    )
    .await;
    assert_eq!(failed.cause, JudgeFailureCause::HttpStatus, "{failed}");
    assert_eq!(failed.status, Some(502));
    assert!(
        failed
            .message()
            .contains("; the final verdict-now turn failed too: judge provider HTTP 502"),
        "{failed}"
    );

    // review #22077: the verdict-now turn's own status, never the failed
    // turn's before it.
    let (late, sent) = slot_failure(
        &config,
        &EvaluationClock::starting_now(&config),
        vec![
            read_request("src/a.sh"),
            tool_contract_502(),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": {"message": "late refusal"}}),
            ),
        ],
    )
    .await;
    assert_eq!(sent, 3);
    assert_eq!(late.cause, JudgeFailureCause::HttpStatus, "{late}");
    assert_eq!(late.status, Some(500));
    assert!(
        late.message()
            .contains("; the final verdict-now turn failed too: judge provider HTTP 500"),
        "{late}"
    );

    // review #22034: the verdict-now turn's send runs out its cut request
    // (a 2 s Timeout, a 3 s answer): `Timeout`, the likeliest late failure.
    let mut short = self::config(2048);
    short.judge.timeout_ms = 2_000;
    let (endpoint, seen) = spawn(vec![
        read_request("src/a.sh"),
        tool_contract_502(),
        verdict("deny"),
    ])
    .await;
    *seen.delays.lock().unwrap() = vec![Duration::ZERO, Duration::ZERO, Duration::from_secs(3)];
    let timed_out = Attempt::new()
        .run_slot(
            &short,
            &slot(endpoint),
            &EvaluationClock::starting_now(&short),
            false,
            &JudgeContext::empty(&short),
            &LoopbackWrapper::new(),
        )
        .await
        .expect_err("the verdict-now turn times out");
    assert_eq!(timed_out.cause, JudgeFailureCause::Timeout, "{timed_out}");
    assert!(
        timed_out
            .message()
            .contains("; the final verdict-now turn failed too: judge request timed out"),
        "{timed_out}"
    );

    // About 15 s left: no rung fits (it needs 10 s and the 20 s reserve),
    // and the verdict-now turn needs its 20 s, so neither runs.
    let (skipped, sent) = slot_failure(
        &config,
        &clock_with_left(Duration::from_secs(15), config.judge.timeout_ms),
        vec![exhausted(), verdict("allow")],
    )
    .await;
    assert_eq!(sent, 1, "one request only");
    assert_eq!(skipped.cause, JudgeFailureCause::NoTimeLeft, "{skipped}");
    assert_eq!(skipped.token_budget, Some(2048));
    assert!(
        skipped
            .message()
            .ends_with("; no time left for a final verdict-now turn"),
        "{skipped}"
    );
}

/// Antinomy #002 Bug #2: repeated prose caps corrective nudges at 1 (2 POSTs,
/// never 6), non-recoverable refusals fail over in 1 POST, and neither trips
/// the per-slot circuit breaker.
#[tokio::test]
async fn antinomy_002_bug2_prose_capped_at_one_nudge_and_refusal_fails_in_one_post() {
    let config = config(2048);

    // Repeated valid-JSON prose -> 1 nudge -> 2 POSTs total (never 6), no doom.
    let (endpoint, seen) = spawn(vec![prose(), prose(), prose(), prose(), prose(), prose()]).await;
    let slot_prose = slot(endpoint);
    let attempt = Attempt::new();
    let failure = attempt
        .run_slot(
            &config,
            &slot_prose,
            &EvaluationClock::starting_now(&config),
            false,
            &JudgeContext::empty(&config),
            &LoopbackWrapper::new(),
        )
        .await
        .expect_err("second prose fails over");
    assert_eq!(failure.cause, JudgeFailureCause::InvalidVerdict);
    assert_eq!(
        seen.bodies.lock().unwrap().len(),
        2,
        "prose must stop after 1 corrective nudge (2 POSTs, not 6)"
    );
    assert_eq!(
        attempt.cooldown.circuit_state_scoped(
            &slot_prose.endpoint,
            &slot_prose.model,
            &slot_prose.judge_account_scope(),
            NOW
        ),
        mw_core::judge_cooldown::SlotCircuitState::Closed
    );

    // Non-recoverable safety refusal -> fails over in 1 POST immediately, no doom.
    let refusal = (
        StatusCode::OK,
        json!({"choices": [{"message": {"role": "assistant", "content": null,
            "refusal": "I cannot assist with this request"}, "finish_reason": "stop"}]}),
    );
    let (endpoint, seen) = spawn(vec![refusal.clone(), refusal]).await;
    let slot_refusal = slot(endpoint);
    let attempt = Attempt::new();
    let failure = attempt
        .run_slot(
            &config,
            &slot_refusal,
            &EvaluationClock::starting_now(&config),
            false,
            &JudgeContext::empty(&config),
            &LoopbackWrapper::new(),
        )
        .await
        .expect_err("refusal fails over immediately");
    assert_eq!(failure.cause, JudgeFailureCause::InvalidVerdict);
    assert_eq!(
        seen.bodies.lock().unwrap().len(),
        1,
        "refusal must fail over in 1 POST without nudging"
    );
    assert_eq!(
        attempt.cooldown.circuit_state_scoped(
            &slot_refusal.endpoint,
            &slot_refusal.model,
            &slot_refusal.judge_account_scope(),
            NOW
        ),
        mw_core::judge_cooldown::SlotCircuitState::Closed
    );
}

/// Antinomy #002 Bug #5: VERDICT_NOW rescue failing with 429 (`RateLimited`),
/// rescue entered from `refuses_the_budget` (400 on escalated rung), and
/// `NoTimeLeft` on a healthy provider MUST NEVER call `record_terminal_failure`.
#[tokio::test]
async fn antinomy_002_bug5_rescue_429_refused_budget_and_no_time_left_never_doom_slot() {
    let config = config(2048);

    // 1. Rescue fails with HTTP 429 -> throttle backoff, NEVER doom streak.
    let rate_limit_429 = (
        StatusCode::TOO_MANY_REQUESTS,
        json!({"error": {"message": "rate limit exceeded", "code": "rate_limit_exceeded"}}),
    );
    let (endpoint, _) = spawn(vec![
        read_request("src/a.sh"),
        tool_contract_502(),
        rate_limit_429,
    ])
    .await;
    let slot_a = slot(endpoint);
    let attempt = Attempt::new();
    // Pre-seed 1 prior doom (so an inverted doom call would trip Open) and
    // THROTTLE_STREAK - 1 prior 429s (so the rescue 429 opens throttle backoff).
    let slot_a_scope = slot_a.judge_account_scope();
    attempt
        .cooldown
        .record_doom_scoped(&slot_a.endpoint, &slot_a.model, &slot_a_scope, NOW);
    for _ in 0..(mw_core::judge_cooldown::THROTTLE_STREAK - 1) {
        attempt.cooldown.record_rate_limited_scoped(
            &slot_a.endpoint,
            &slot_a.model,
            &slot_a_scope,
            NOW,
            None,
        );
    }
    let failure = attempt
        .run_slot(
            &config,
            &slot_a,
            &EvaluationClock::starting_now(&config),
            false,
            &JudgeContext::empty(&config),
            &LoopbackWrapper::new(),
        )
        .await
        .expect_err("rescue 429 fails slot");
    assert_eq!(failure.cause, JudgeFailureCause::RateLimited);
    assert!(
        attempt
            .cooldown
            .active_throttle_until_scoped(&slot_a.endpoint, &slot_a.model, &slot_a_scope, NOW)
            .is_some(),
        "rescue 429 must record throttle backoff"
    );
    assert!(
        attempt
            .cooldown
            .active_cooldown_until_scoped(&slot_a.endpoint, &slot_a.model, &slot_a_scope, NOW)
            .is_none(),
        "rescue 429 must never trip doom cooldown"
    );

    // 2. Rescue entered from `refuses_the_budget` (400 on escalated rung)
    // ending without a verdict -> `no_doom: true` prevents tripping the breaker.
    let budget_400 = (
        StatusCode::BAD_REQUEST,
        json!({"error": {"message": "max_tokens exceeds model limit"}}),
    );
    let (endpoint, _) = spawn(vec![exhausted(), budget_400, exhausted()]).await;
    let slot_b = slot(endpoint);
    let slot_b_scope = slot_b.judge_account_scope();
    let attempt = Attempt::new();
    // Pre-load 1 failure so another doom call would open the breaker.
    attempt
        .cooldown
        .record_doom_scoped(&slot_b.endpoint, &slot_b.model, &slot_b_scope, NOW);
    let _ = attempt
        .run_slot(
            &config,
            &slot_b,
            &EvaluationClock::starting_now(&config),
            false,
            &JudgeContext::empty(&config),
            &LoopbackWrapper::new(),
        )
        .await
        .expect_err("rescue ends without verdict");
    assert_eq!(
        attempt
            .cooldown
            .circuit_state_scoped(&slot_b.endpoint, &slot_b.model, &slot_b_scope, NOW),
        mw_core::judge_cooldown::SlotCircuitState::Closed,
        "refuses_the_budget rescue exhaustion must not trip doom"
    );

    // 3. `NoTimeLeft` after healthy 200-OK exhaustion -> NEVER dooms slot.
    let (endpoint, _) = spawn(vec![exhausted(), verdict("allow")]).await;
    let slot_c = slot(endpoint);
    let slot_c_scope = slot_c.judge_account_scope();
    let attempt = Attempt::new();
    attempt
        .cooldown
        .record_doom_scoped(&slot_c.endpoint, &slot_c.model, &slot_c_scope, NOW);
    let skipped = attempt
        .run_slot(
            &config,
            &slot_c,
            &clock_with_left(Duration::from_secs(15), config.judge.timeout_ms),
            false,
            &JudgeContext::empty(&config),
            &LoopbackWrapper::new(),
        )
        .await
        .expect_err("no time left");
    assert_eq!(skipped.cause, JudgeFailureCause::NoTimeLeft);
    assert_eq!(
        attempt
            .cooldown
            .circuit_state_scoped(&slot_c.endpoint, &slot_c.model, &slot_c_scope, NOW),
        mw_core::judge_cooldown::SlotCircuitState::Closed,
        "NoTimeLeft on healthy provider must never trip doom"
    );
}

/// Antinomy #002 Bug #6: turn-0 HTTP 500/502 fails over immediately in 1 POST
/// to the backup slot without burning a `VERDICT_NOW` retry on the broken
/// server; mid-conversation 502 rescues and clears prior failure streak via
/// `cooldown.record_success`.
#[tokio::test]
async fn antinomy_002_bug6_turn0_500_502_fails_over_immediately_and_rescue_clears_streak() {
    for (status, label) in [
        (StatusCode::INTERNAL_SERVER_ERROR, "500"),
        (StatusCode::BAD_GATEWAY, "502"),
    ] {
        let (first, first_seen) = spawn(vec![
            (status, json!({"error": {"message": "server down"}})),
            verdict("allow"),
        ])
        .await;
        let (second, second_seen) = spawn(vec![verdict("deny")]).await;
        let answer = run_chain(&chain_config(&first, &second, true))
            .await
            .expect("backup slot answers");
        assert_eq!(answer.action, JudgeAction::Deny, "turn-0 {label}");
        assert_eq!(
            first_seen.bodies.lock().unwrap().len(),
            1,
            "turn-0 {label} must fail over after 1 POST without VERDICT_NOW retry"
        );
        assert_eq!(second_seen.bodies.lock().unwrap().len(), 1);
    }

    // Mid-conversation 502 -> VERDICT_NOW succeeds -> clears prior doom streak.
    let (endpoint, seen) = spawn(vec![
        read_request("src/a.sh"),
        tool_contract_502(),
        verdict("deny"),
    ])
    .await;
    let slot_r = slot(endpoint);
    let slot_r_scope = slot_r.judge_account_scope();
    let config = config(2048);
    let attempt = Attempt::new();
    attempt
        .cooldown
        .record_doom_scoped(&slot_r.endpoint, &slot_r.model, &slot_r_scope, NOW);
    let answer = attempt
        .run_slot(
            &config,
            &slot_r,
            &EvaluationClock::starting_now(&config),
            false,
            &JudgeContext::empty(&config),
            &LoopbackWrapper::new(),
        )
        .await
        .expect("mid-conversation 502 rescues")
        .expect("verdict");
    assert_eq!(answer.action, JudgeAction::Deny);
    assert_eq!(seen.bodies.lock().unwrap().len(), 3);
    // One subsequent failure should NOT open the breaker because rescue
    // cleared the prior streak (`record_success` reset streak to 0; threshold=2).
    attempt
        .cooldown
        .record_doom_scoped(&slot_r.endpoint, &slot_r.model, &slot_r_scope, NOW);
    assert_eq!(
        attempt
            .cooldown
            .circuit_state_scoped(&slot_r.endpoint, &slot_r.model, &slot_r_scope, NOW),
        mw_core::judge_cooldown::SlotCircuitState::Closed,
        "clean rescue must have cleared prior failure streak via record_success"
    );
}

/// Antinomy #002 review defect #2 (multi-turn path): after a simulated 30s
/// timeout on slot 0, slot 0 opens anchored at the post-timeout clock (T + 30s),
/// AND a backup slot whose cooldown expired while slot 0 timed out IS tried.
#[tokio::test]
async fn antinomy_002_defect2_multiturn_fresh_clock_opens_slot0_and_probes_expired_backup() {
    use axum::{Router, routing::post};
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

    let base_t = NOW;
    let sim_clock = Arc::new(AtomicI64::new(base_t));
    let slot0_clock = Arc::clone(&sim_clock);
    let slot0_hits = Arc::new(AtomicUsize::new(0));
    let slot0_hits_h = Arc::clone(&slot0_hits);
    let app0 = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let clock = Arc::clone(&slot0_clock);
            let hits = Arc::clone(&slot0_hits_h);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                clock.fetch_add(30, Ordering::SeqCst);
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    axum::Json(json!({"error": {"message": "slow timeout"}})),
                )
            }
        }),
    );
    let l0 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr0 = l0.local_addr().unwrap();
    let t0 = tokio::spawn(async move {
        let _ = axum::serve(l0, app0).await;
    });
    let ep0 = format!("http://{addr0}/v1");
    let (ep1, ep1_seen) = spawn(vec![verdict("deny")]).await;

    let cfg = chain_config(&ep0, &ep1, true);
    let chain = crate::judge_provider::resolve_judge_chain_with_credentials(&cfg, None);
    let learned = mw_core::judge_learning::JudgeLearnedStore::new();
    let cooldown = mw_core::judge_cooldown::JudgeCooldownStore::new();
    let slot0_resolved = chain[0].as_ref().unwrap();
    let slot1_resolved = chain[1].as_ref().unwrap();

    let slot0_scope = slot0_resolved.judge_account_scope();
    let slot1_scope = slot1_resolved.judge_account_scope();

    // Pre-seed slot 0 with 1 prior doom so this failure trips it Open.
    cooldown.record_doom_scoped(
        &slot0_resolved.endpoint,
        &slot0_resolved.model,
        &slot0_scope,
        base_t,
    );
    // Pre-seed slot 1 Open at `base_t - 5` so it is Open at T=base_t and
    // transitions to HalfOpenReady by T=base_t+30s while slot 0 fails.
    cooldown.record_doom_scoped(
        &slot1_resolved.endpoint,
        &slot1_resolved.model,
        &slot1_scope,
        base_t - 5,
    );
    let backup_until = cooldown
        .record_doom_scoped(
            &slot1_resolved.endpoint,
            &slot1_resolved.model,
            &slot1_scope,
            base_t - 5,
        )
        .expect("backup opens");
    assert!(backup_until > base_t);
    assert!(backup_until <= base_t + 30);

    let clock_ref = Arc::clone(&sim_clock);
    let (answer, used_half_open) = super::run_judge_loop_with_stores_tracked_with_clock(
        Some(&crate::judge_client::judge_http_client()),
        "defect2-mt-fresh-clock",
        crate::judge_client::JudgeBudget::default_tier(&mw_core::rate_limit::RateLimiter::new()),
        &call(),
        &HeuristicVerdict::Flag("fallback".into()),
        &JudgeContext::empty(&cfg),
        &cfg,
        &chain,
        &LoopbackWrapper::new(),
        None,
        None,
        &crate::judge_client::no_deadline,
        &EvaluationClock::starting_now(&cfg),
        crate::judge_client::JudgeStores {
            learned: &learned,
            cooldown: &cooldown,
        },
        &move || clock_ref.load(Ordering::SeqCst),
    )
    .await;

    t0.abort();
    let finished_t = sim_clock.load(Ordering::SeqCst);
    assert_eq!(finished_t, base_t + 30);
    assert_eq!(slot0_hits.load(Ordering::SeqCst), 1);

    // 1. Slot 0 remains Open for the full ~15s AFTER completion (`finished_t`).
    let slot0_until = cooldown
        .active_cooldown_until_scoped(
            &slot0_resolved.endpoint,
            &slot0_resolved.model,
            &slot0_scope,
            finished_t,
        )
        .expect("slot 0 must remain Open after slow timeout completes");
    assert!(slot0_until >= finished_t + 13, "slot0_until={slot0_until}");

    // 2. Backup slot 1 expired mid-call, was probed via Half-Open, and answered!
    assert_eq!(
        answer.expect("expired backup answers").action,
        JudgeAction::Deny
    );
    assert!(
        used_half_open,
        "expired backup was probed in Half-Open state"
    );
    assert_eq!(ep1_seen.bodies.lock().unwrap().len(), 1);
}
