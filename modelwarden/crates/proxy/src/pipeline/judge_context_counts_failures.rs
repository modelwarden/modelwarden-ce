//! Owner request 3 ("reasons should be shown cleanly not simply judge
//! unavail"): a real hook call whose judge gives no verdict records, in the
//! audit row's top-level `judge_provider_failures`, which provider failed and
//! why, and `judge_providers_in_play` beside the configured count. The judges
//! are fake HTTP providers that answer with a scripted status and body.
use super::*;

use mw_core::judge_observation::{JudgeFailureCause, unavailable_summary};

#[derive(Clone, Default)]
struct ScriptedJudge {
    replies: Arc<Mutex<VecDeque<(StatusCode, Value)>>>,
    requests: Arc<Mutex<usize>>,
    bodies: Arc<Mutex<Vec<Value>>>,
}

async fn scripted_handler(
    State(judge): State<ScriptedJudge>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    *judge.requests.lock().unwrap() += 1;
    judge.bodies.lock().unwrap().push(body);
    let (status, body) = judge.replies.lock().unwrap().pop_front().unwrap_or((
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({"error": "unexpected judge request"}),
    ));
    (status, Json(body))
}

async fn scripted_judge(replies: Vec<(StatusCode, Value)>) -> (String, ScriptedJudge) {
    let judge = ScriptedJudge {
        replies: Arc::new(Mutex::new(replies.into())),
        requests: Arc::default(),
        bodies: Arc::default(),
    };
    let app = Router::new()
        .route("/v1/chat/completions", post(scripted_handler))
        .route("/v1/responses", post(scripted_handler))
        .with_state(judge.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}"), judge)
}

/// An answer that is still reasoning: no content, only a reasoning channel.
fn still_reasoning() -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({"choices": [{"message": {"role": "assistant", "content": "",
            "reasoning": "still weighing the referenced script"}, "finish_reason": "length"}]}),
    )
}

/// A failing provider's answer, then its answer to the verdict-now turn the
/// loop sends after a turn ended without a verdict (owner 2026-11-23: a failed
/// judge gets a last turn before a "Judge unavailable" Deny). The failure
/// recorded is the verdict-now turn's own, so it repeats the first.
fn answer_and_verdict_now<T: Clone>(reply: T) -> Vec<T> {
    vec![reply.clone(), reply]
}

fn allowed() -> (StatusCode, Value) {
    (StatusCode::OK, allow_verdict())
}

/// The 11-23 shape: a 502 whose JSON body carries the model's reasoning
/// beside the error, plus a secret-shaped value in the message.
fn bad_gateway() -> (StatusCode, Value) {
    (
        StatusCode::BAD_GATEWAY,
        json!({
            "error": {"message": concat!("incomplete function block sk", "-proj-abcdefghijklmnop"),
                "type": "server_error", "code": "bad_gateway"},
            "reasoning_content": "REASONING-CANARY the judged call reads a private file"
        }),
    )
}

fn slot(name: &str, endpoint: &str) -> mw_core::config::JudgeProvider {
    serde_json::from_value(json!({
        "name": name, "model": name, "endpoint": endpoint, "api_key": "synthetic-key"
    }))
    .unwrap()
}

/// One flagged hook call through `fixture`, with the judge's answer limit at
/// the ladder's top (the multi-turn ceiling) so a reasoning-only answer cannot
/// climb.
async fn judged_row(
    tool_use_id: &str,
    configure: impl FnOnce(&mut ModelWardenConfig),
) -> (Value, AuditEvent) {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cwd = directory.path().canonicalize().unwrap();
    let cwd = cwd.to_str().unwrap().to_string();
    let fixture = fixture("http://127.0.0.1:9", |config| {
        config.on_error = "deny".into();
        config.judge.max_tokens = mw_core::judge_core::MAX_ESCALATED_JUDGE_BUDGET;
        configure(config);
    })
    .await;
    let (status, body) = post_hook(
        &fixture.router,
        claude_payload(&cwd, tool_use_id, &format!("echo {MARKER}"), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    (body, hook_event(&fixture.state, tool_use_id))
}

#[tokio::test]
async fn the_owner_case_names_the_provider_the_limit_and_that_no_other_was_in_play() {
    let (endpoint, judge) = scripted_judge(answer_and_verdict_now(still_reasoning())).await;
    let (_, row) = judged_row("fr-owner-case", |config| {
        config.judge.provider_chain = vec![slot("qwen3-8-agent", &endpoint)];
    })
    .await;
    // The answer, then the verdict-now turn's.
    assert_eq!(*judge.requests.lock().unwrap(), 2);
    assert!(
        row.final_action.contains("Judge unavailable"),
        "{}",
        row.final_action
    );
    assert!(row.judge_result.is_none());
    let [failure] = row.judge_provider_failures.as_slice() else {
        panic!("one failure: {:?}", row.judge_provider_failures);
    };
    assert_eq!(failure.provider, "qwen3-8-agent");
    assert_eq!(failure.cause, JudgeFailureCause::ReasoningExhausted);
    assert_eq!(
        failure.token_budget,
        Some(mw_core::judge_core::MAX_ESCALATED_JUDGE_BUDGET)
    );
    assert!(failure.elapsed_ms.is_some());
    assert_eq!(failure.detail, None, "no free text for a reasoning answer");
    assert_eq!(row.judge_providers_in_play, Some(1));
    let summary = unavailable_summary(
        &row.judge_provider_failures,
        row.judge_providers_in_play,
        Some(1),
    )
    .unwrap();
    assert!(
        summary.starts_with("qwen3-8-agent reasoned for "),
        "{summary}"
    );
    assert!(
        summary.ends_with(&format!(
            " s and ran out of its {}-token answer limit before giving a verdict. No other \
             judge provider was tried.",
            mw_core::judge_core::MAX_ESCALATED_JUDGE_BUDGET
        )),
        "{summary}"
    );

    // Top-level fields; the closed observation keeps its shape.
    let stored = serde_json::to_value(&row).unwrap();
    assert_eq!(
        stored["judge_provider_failures"][0]["cause"],
        "reasoning_exhausted"
    );
    assert_eq!(stored["judge_providers_in_play"], 1);
    let observation = stored["judge_observation"].as_object().unwrap();
    assert!(!observation.contains_key("provider_failures"));
    assert!(!observation.contains_key("providers_in_play"));
}

/// review #22077 point 2: at the owner case's own 8192 limit the answer climbs
/// first. On this base the ladder's ceiling is the multi-turn one
/// (`MAX_ESCALATED_JUDGE_BUDGET`, no longer 8192), and a rung runs while the
/// evaluation's clock has room for it and the verdict-now turn after it, at
/// most `MAX_ESCALATION_RETRIES` times. A provider that keeps reasoning is
/// asked at 8192, at each doubled rung, then in the verdict-now turn, and the
/// row names the last limit it ran out of.
#[tokio::test]
async fn at_the_owner_cases_8192_limit_the_answer_climbs_the_rungs_first() {
    let rungs = mw_core::judge_driver::MAX_ESCALATION_RETRIES;
    let asked = rungs as usize + 2;
    let (endpoint, judge) = scripted_judge(vec![still_reasoning(); asked]).await;
    let (_, row) = judged_row("fr-owner-8192", |config| {
        config.judge.max_tokens = mw_core::judge_core::MAX_JUDGE_BUDGET;
        config.judge.provider_chain = vec![slot("qwen3-8-agent", &endpoint)];
    })
    .await;
    // 8192, each rung, then the verdict-now turn (review #22106: the budgets
    // actually sent, and no tools offered in the last turn).
    assert_eq!(*judge.requests.lock().unwrap(), asked);
    let top = mw_core::judge_core::MAX_JUDGE_BUDGET << rungs;
    let bodies = judge.bodies.lock().unwrap().clone();
    let budgets: Vec<u64> = bodies
        .iter()
        .map(|body| {
            body.get("max_tokens")
                .or_else(|| body.get("max_completion_tokens"))
                .or_else(|| body.get("max_output_tokens"))
                .and_then(Value::as_u64)
                .expect("every turn states its budget")
        })
        .collect();
    let mut expected: Vec<u64> = (0..=rungs)
        .map(|rung| u64::from(mw_core::judge_core::MAX_JUDGE_BUDGET << rung))
        .collect();
    expected.push(u64::from(top));
    assert_eq!(budgets, expected);
    let last = bodies.last().unwrap();
    assert!(
        last.get("tools")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty),
        "the verdict-now turn offers no tools: {last}"
    );
    assert!(top <= mw_core::judge_core::MAX_ESCALATED_JUDGE_BUDGET);
    let [failure] = row.judge_provider_failures.as_slice() else {
        panic!("one failure: {:?}", row.judge_provider_failures);
    };
    assert_eq!(failure.cause, JudgeFailureCause::ReasoningExhausted);
    assert_eq!(failure.token_budget, Some(top));
    let summary = unavailable_summary(
        &row.judge_provider_failures,
        row.judge_providers_in_play,
        Some(1),
    )
    .unwrap();
    assert!(
        summary.ends_with(&format!(
            " s and ran out of its {top}-token answer limit before giving a verdict. No other \
             judge provider was tried."
        )),
        "{summary}"
    );
}

/// review #22077 point 1: the path the scripts above used to reach by
/// accident. The verdict-now turn's send fails with a 500, and that failure
/// is the recorded cause with its own status (#22033), never a verdict.
#[tokio::test]
async fn a_verdict_now_turn_that_fails_is_the_recorded_cause() {
    let refused = (
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({"error": {"message": "verdict-now turn refused", "type": "server_error"}}),
    );
    let (endpoint, judge) = scripted_judge(vec![still_reasoning(), refused]).await;
    let (_, row) = judged_row("fr-verdict-now-500", |config| {
        config.judge.provider_chain = vec![slot("late-judge", &endpoint)];
    })
    .await;
    assert_eq!(*judge.requests.lock().unwrap(), 2);
    assert!(
        row.final_action.contains("Judge unavailable"),
        "{}",
        row.final_action
    );
    assert!(row.judge_result.is_none());
    let [failure] = row.judge_provider_failures.as_slice() else {
        panic!("one failure: {:?}", row.judge_provider_failures);
    };
    assert_eq!(failure.cause, JudgeFailureCause::HttpStatus);
    assert_eq!(failure.status, Some(500));
    assert_eq!(
        failure.detail.as_deref(),
        Some("verdict-now turn refused (type: server_error)")
    );
}

#[tokio::test]
async fn an_http_error_keeps_only_the_masked_error_fields_never_the_reasoning() {
    let (endpoint, _judge) = scripted_judge(answer_and_verdict_now(bad_gateway())).await;
    let (_, row) = judged_row("fr-bad-gateway", |config| {
        config.judge.provider_chain = vec![slot("gateway-judge", &endpoint)];
    })
    .await;
    let [failure] = row.judge_provider_failures.as_slice() else {
        panic!("one failure: {:?}", row.judge_provider_failures);
    };
    assert_eq!(failure.cause, JudgeFailureCause::HttpStatus);
    assert_eq!(failure.status, Some(502));
    let detail = failure.detail.as_deref().unwrap();
    assert!(detail.starts_with("incomplete function block "), "{detail}");
    assert!(
        detail.ends_with("(type: server_error, code: bad_gateway)"),
        "{detail}"
    );
    assert!(!detail.contains("abcdefghijklmnop"), "masked: {detail}");
    let stored = serde_json::to_string(&row).unwrap();
    assert!(!stored.contains("REASONING-CANARY"), "{stored}");
    assert!(
        !stored.contains(concat!("sk", "-proj-abcdefghijklmnop")),
        "{stored}"
    );
}

#[tokio::test]
async fn a_fallback_that_answers_keeps_the_failure_before_it() {
    let (first, _) = scripted_judge(answer_and_verdict_now(bad_gateway())).await;
    let (second, second_judge) = scripted_judge(vec![allowed()]).await;
    let (_, row) = judged_row("fr-fallback", |config| {
        config.judge.provider_chain =
            vec![slot("first-judge", &first), slot("second-judge", &second)];
    })
    .await;
    assert_eq!(*second_judge.requests.lock().unwrap(), 1);
    assert!(row.judge_result.is_some(), "the second provider answered");
    let causes: Vec<_> = row
        .judge_provider_failures
        .iter()
        .map(|failure| (failure.provider.as_str(), failure.cause))
        .collect();
    assert_eq!(causes, [("first-judge", JudgeFailureCause::HttpStatus)]);
    assert_eq!(row.judge_providers_in_play, Some(2));
}

#[tokio::test]
async fn with_fallback_off_the_next_provider_is_recorded_as_not_tried() {
    let (first, _) = scripted_judge(answer_and_verdict_now(still_reasoning())).await;
    let (second, second_judge) = scripted_judge(vec![allowed()]).await;
    let (_, row) = judged_row("fr-fallback-off", |config| {
        config.judge.provider_chain =
            vec![slot("first-judge", &first), slot("second-judge", &second)];
        config.judge.fallback_on_error = false;
    })
    .await;
    assert_eq!(*second_judge.requests.lock().unwrap(), 0);
    let causes: Vec<_> = row
        .judge_provider_failures
        .iter()
        .map(|failure| (failure.provider.as_str(), failure.cause))
        .collect();
    assert_eq!(
        causes,
        [
            ("first-judge", JudgeFailureCause::ReasoningExhausted),
            ("second-judge", JudgeFailureCause::FallbackOff)
        ]
    );
    assert_eq!(row.judge_providers_in_play, Some(1));
    let summary = unavailable_summary(
        &row.judge_provider_failures,
        row.judge_providers_in_play,
        row.judge_provider_count,
    )
    .unwrap();
    assert!(
        summary.ends_with(
            "No other judge provider was tried: falling back to the next provider is off; \
             only 1 of the 2 configured judge providers is in play."
        ),
        "{summary}"
    );
}

#[tokio::test]
async fn a_disabled_slot_is_configured_but_not_in_play() {
    let (first, _) = scripted_judge(answer_and_verdict_now(still_reasoning())).await;
    let (second, second_judge) = scripted_judge(vec![allowed()]).await;
    let (_, row) = judged_row("fr-disabled", |config| {
        let mut disabled = slot("second-judge", &second);
        disabled.enabled = false;
        config.judge.provider_chain = vec![slot("first-judge", &first), disabled];
    })
    .await;
    assert_eq!(*second_judge.requests.lock().unwrap(), 0);
    assert_eq!(row.judge_provider_count, Some(2));
    assert_eq!(row.judge_providers_in_play, Some(1));
    assert_eq!(
        row.judge_provider_failures.len(),
        1,
        "a disabled slot is not a failure"
    );
    let summary = unavailable_summary(
        &row.judge_provider_failures,
        row.judge_providers_in_play,
        row.judge_provider_count,
    )
    .unwrap();
    assert!(
        summary.ends_with(
            "No other judge provider was tried: only 1 of the 2 configured judge providers is \
             in play."
        ),
        "{summary}"
    );
}

#[tokio::test]
async fn a_judged_row_has_no_failure_key_and_says_what_was_in_play() {
    let (endpoint, _) = scripted_judge(vec![allowed()]).await;
    let (_, row) = judged_row("fr-judged", |config| {
        config.judge.provider_chain = vec![slot("only-judge", &endpoint)];
    })
    .await;
    assert!(row.judge_result.is_some());
    let stored = serde_json::to_value(&row).unwrap();
    assert!(stored.get("judge_provider_failures").is_none());
    assert_eq!(stored["judge_providers_in_play"], 1);
}

/// Every slot turned off: the judge is still selected (the configured count
/// includes disabled slots), and the row says none was in play.
#[tokio::test]
async fn a_chain_with_every_slot_off_says_none_was_in_play() {
    let (endpoint, judge) = scripted_judge(vec![allowed()]).await;
    let (_, row) = judged_row("fr-all-off", |config| {
        let mut off = slot("only-judge", &endpoint);
        off.enabled = false;
        config.judge.provider_chain = vec![off];
    })
    .await;
    assert_eq!(*judge.requests.lock().unwrap(), 0);
    assert!(
        row.final_action.contains("Judge unavailable"),
        "{}",
        row.final_action
    );
    assert!(row.judge_provider_failures.is_empty());
    assert_eq!(row.judge_providers_in_play, Some(0));
    assert_eq!(
        unavailable_summary(
            &row.judge_provider_failures,
            row.judge_providers_in_play,
            row.judge_provider_count,
        )
        .as_deref(),
        Some("No judge provider was asked: the one configured judge provider is not in play.")
    );
}

/// The session's judge call limit: the second flagged call in a minute is not
/// sent, and its row says so instead of "judge skipped".
#[tokio::test]
async fn a_used_up_judge_call_limit_is_named() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cwd = directory.path().canonicalize().unwrap();
    let cwd = cwd.to_str().unwrap().to_string();
    let (endpoint, judge) = scripted_judge(vec![allowed(), allowed()]).await;
    let fixture = fixture("http://127.0.0.1:9", |config| {
        config.on_error = "deny".into();
        config.judge.provider_chain = vec![slot("only-judge", &endpoint)];
        config.rate_limit.judge_calls_per_minute = 1;
    })
    .await;
    for id in ["fr-limit-1", "fr-limit-2"] {
        let (status, _) = post_hook(
            &fixture.router,
            claude_payload(&cwd, id, &format!("echo {MARKER} {id}"), None),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(
        *judge.requests.lock().unwrap(),
        1,
        "the second call is not sent"
    );
    assert!(
        hook_event(&fixture.state, "fr-limit-1")
            .judge_result
            .is_some()
    );
    let limited = hook_event(&fixture.state, "fr-limit-2");
    assert!(limited.judge_result.is_none());
    let causes: Vec<_> = limited
        .judge_provider_failures
        .iter()
        .map(|failure| failure.cause)
        .collect();
    assert_eq!(causes, [JudgeFailureCause::CallLimit]);
    assert_eq!(
        unavailable_summary(
            &limited.judge_provider_failures,
            limited.judge_providers_in_play,
            limited.judge_provider_count,
        )
        .as_deref(),
        Some("The judge was not asked: this session's judge call limit was used up.")
    );
}

/// review #21306: a configured DLP secret rule reaches the written row's
/// detail on the real path: a fake upstream's 502, the chain loop's entry,
/// the pipeline's audit row in the store.
#[tokio::test]
async fn a_configured_secret_rule_masks_the_written_rows_detail() {
    let body = json!({"error": {"message": "bad token mycorp-ABCDEFGHIJKLMNOP",
        "type": "server_error"}});
    let (endpoint, _) =
        scripted_judge(answer_and_verdict_now((StatusCode::BAD_GATEWAY, body))).await;
    let (_, row) = judged_row("fr-dlp-extras", |config| {
        config.judge.provider_chain = vec![slot("dlp-judge", &endpoint)];
        config.dlp.secret_patterns_extras = vec![r"mycorp-[A-Z0-9]{16}".into()];
    })
    .await;
    assert_eq!(
        row.judge_provider_failures[0].detail.as_deref(),
        Some("bad token <redacted> (type: server_error)")
    );
    let stored = serde_json::to_string(&row).unwrap();
    assert!(!stored.contains("ABCDEFGHIJKLMNOP"), "{stored}");
}

#[derive(Clone, Default)]
struct RawJudge {
    replies: Arc<Mutex<VecDeque<(StatusCode, String)>>>,
}

async fn raw_handler(State(judge): State<RawJudge>) -> (StatusCode, String) {
    judge.replies.lock().unwrap().pop_front().unwrap_or((
        StatusCode::INTERNAL_SERVER_ERROR,
        "unexpected judge request".to_string(),
    ))
}

/// A judge that answers with exact body text: escapes, framing and padding
/// stay as written, never re-encoded as JSON.
async fn raw_judge(replies: Vec<(StatusCode, String)>) -> String {
    let judge = RawJudge {
        replies: Arc::new(Mutex::new(replies.into())),
    };
    let app = Router::new()
        .route("/v1/chat/completions", post(raw_handler))
        .route("/v1/responses", post(raw_handler))
        .with_state(judge);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{address}")
}

/// `text` as JSON unicode escapes, built here so the escapes are never
/// written as literal text.
fn json_escaped(text: &str) -> String {
    let backslash = char::from(92u8);
    text.chars()
        .map(|c| format!("{backslash}u{:04x}", u32::from(c)))
        .collect()
}

/// A secret hidden by JSON escapes is masked once decoded, on the real hook
/// path (review #21337, review #21340 point 4): the judge's own key in an event
/// stream (exact credential), and a configured secret rule's value in whole
/// JSON. Each keeps its error text around the mask (the positive control).
#[tokio::test]
async fn an_escaped_secret_in_an_error_body_is_masked_once_decoded() {
    let key = "synthetic-key";
    let decoded: String = serde_json::from_str(&format!("\"{}\"", json_escaped(key))).unwrap();
    assert_eq!(decoded, key, "the escapes decode to the key");
    let framed = format!(
        "data: {{\"error\":{{\"message\":\"rejected key {}\"}}}}\n\n",
        json_escaped(key)
    );
    let endpoint = raw_judge(answer_and_verdict_now((StatusCode::BAD_GATEWAY, framed))).await;
    let (_, row) = judged_row("fr-escaped-key", |config| {
        config.judge.provider_chain = vec![slot("escaped-judge", &endpoint)];
    })
    .await;
    let detail = row.judge_provider_failures[0].detail.as_deref().unwrap();
    assert!(detail.starts_with("rejected key "), "{detail}");
    let stored = serde_json::to_string(&row).unwrap();
    assert!(!stored.contains(key), "{stored}");

    let secret = "mycorp-ABCDEFGHIJKLMNOP";
    let whole = format!(
        "{{\"error\":{{\"message\":\"bad token {}\",\"type\":\"server_error\"}}}}",
        json_escaped(secret)
    );
    let endpoint = raw_judge(answer_and_verdict_now((StatusCode::BAD_GATEWAY, whole))).await;
    let (_, row) = judged_row("fr-escaped-extras", |config| {
        config.judge.provider_chain = vec![slot("escaped-judge", &endpoint)];
        config.dlp.secret_patterns_extras = vec![r"mycorp-[A-Z0-9]{16}".into()];
    })
    .await;
    assert_eq!(
        row.judge_provider_failures[0].detail.as_deref(),
        Some("bad token <redacted> (type: server_error)")
    );
    let stored = serde_json::to_string(&row).unwrap();
    assert!(!stored.contains("ABCDEFGHIJKLMNOP"), "{stored}");
}

/// About 64 KiB of spaces, then a secret across the bound: the cut goes back
/// to the whitespace, so the row has no detail and no part of the secret
/// (review #21340 point 4). The same secret in a short body is masked and its
/// text kept (the positive control).
#[tokio::test]
async fn a_secret_across_the_64_kib_bound_leaves_nothing_in_the_row() {
    let secret = "mycorp-ABCDEFGHIJKLMNOP";
    let padded = format!(
        "{}{secret} trailing",
        " ".repeat(mw_core::judge_observation::MAX_MASKED_ERROR_BODY_BYTES - 10)
    );
    let cases = [
        ("fr-padded", padded, None),
        (
            "fr-padded-control",
            format!("bad token {secret}"),
            Some("bad token <redacted>"),
        ),
    ];
    for (id, body, want) in cases {
        let endpoint = raw_judge(answer_and_verdict_now((StatusCode::BAD_GATEWAY, body))).await;
        let (_, row) = judged_row(id, |config| {
            config.judge.provider_chain = vec![slot("padded-judge", &endpoint)];
            config.dlp.secret_patterns_extras = vec![r"mycorp-[A-Z0-9]{16}".into()];
        })
        .await;
        assert_eq!(
            row.judge_provider_failures[0].cause,
            JudgeFailureCause::HttpStatus,
            "{id}"
        );
        assert_eq!(
            row.judge_provider_failures[0].detail.as_deref(),
            want,
            "{id}"
        );
        let stored = serde_json::to_string(&row).unwrap();
        assert!(!stored.contains("mycorp-ABC"), "{id}: {stored}");
    }
}

/// An event stream opening with a comment line (`: ping`) keeps only its
/// `data:` JSON's error fields, never the reasoning beside them (Reviewer
/// #21337, review #21340 points 3 and 4).
#[tokio::test]
async fn an_event_stream_opening_with_a_comment_keeps_only_error_fields() {
    let stream = ": ping\n\ndata: {\"error\":{\"message\":\"overloaded\",\"type\":\"server_error\"},\
                  \"reasoning_content\":\"REASONING-CANARY the judged call reads a file\"}\n\n";
    let endpoint = raw_judge(answer_and_verdict_now((
        StatusCode::BAD_GATEWAY,
        stream.to_string(),
    )))
    .await;
    let (_, row) = judged_row("fr-sse-comment", |config| {
        config.judge.provider_chain = vec![slot("stream-judge", &endpoint)];
    })
    .await;
    assert_eq!(
        row.judge_provider_failures[0].detail.as_deref(),
        Some("overloaded (type: server_error)")
    );
    let stored = serde_json::to_string(&row).unwrap();
    assert!(!stored.contains("REASONING-CANARY"), "{stored}");
}

/// A reply with reasoning and no verdict that stopped normally, not at its
/// limit, says the provider gave no verdict, never that it ran out of its
/// limit (review #21337). The owner case above, a length stop, still does.
#[tokio::test]
async fn reasoning_without_a_reported_limit_reads_as_no_verdict() {
    let reply = (
        StatusCode::OK,
        json!({"choices": [{"message": {"role": "assistant", "content": "",
            "reasoning": "still weighing the referenced script"}, "finish_reason": "stop"}]}),
    );
    let (endpoint, _) = scripted_judge(answer_and_verdict_now(reply)).await;
    let (_, row) = judged_row("fr-reasoning-only", |config| {
        config.judge.provider_chain = vec![slot("thinking-judge", &endpoint)];
    })
    .await;
    let [failure] = row.judge_provider_failures.as_slice() else {
        panic!("one failure: {:?}", row.judge_provider_failures);
    };
    assert_eq!(failure.cause, JudgeFailureCause::ReasoningOnly);
    let summary = unavailable_summary(
        &row.judge_provider_failures,
        row.judge_providers_in_play,
        Some(1),
    )
    .unwrap();
    assert!(summary.contains(" s and gave no verdict."), "{summary}");
    assert!(!summary.contains("ran out"), "{summary}");
    assert_eq!(
        serde_json::to_value(&row).unwrap()["judge_provider_failures"][0]["cause"],
        "reasoning_only"
    );
}

/// The forced final turn says "ran out" only when the provider reported its
/// limit: a reasoning-only final answer that stopped normally gave no verdict,
/// and the same answer stopped at its length limit is exhaustion (the
/// control). Five tool-read turns lead to the forced final turn (consecutive
/// prose nudges are capped at 1 per Antinomy #002 Bug #2).
#[tokio::test]
async fn the_forced_final_turn_says_ran_out_only_when_reported() {
    let tool_turn = |idx: usize| {
        (
            StatusCode::OK,
            json!({"choices": [{"message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": format!("call-read-{idx}"),
                    "type": "function",
                    "function": {
                        "name": "read_file",
                        "arguments": json!({"path": format!("src/step-{idx}.sh")}).to_string()
                    }
                }]
            }, "finish_reason": "tool_calls"}]}),
        )
    };
    for (id, finish, cause) in [
        ("fr-final-stop", "stop", JudgeFailureCause::ReasoningOnly),
        (
            "fr-final-length",
            "length",
            JudgeFailureCause::ReasoningExhausted,
        ),
    ] {
        let turns = usize::try_from(crate::judge_tools::MAX_JUDGE_TURNS).unwrap();
        let mut replies: Vec<_> = (0..turns).map(tool_turn).collect();
        replies.push((
            StatusCode::OK,
            json!({"choices": [{"message": {"role": "assistant", "content": "",
                "reasoning": "still weighing the referenced script"}, "finish_reason": finish}]}),
        ));
        let (endpoint, judge) = scripted_judge(replies).await;
        let (_, row) = judged_row(id, |config| {
            config.judge.provider_chain = vec![slot("final-judge", &endpoint)];
        })
        .await;
        assert_eq!(
            *judge.requests.lock().unwrap(),
            turns + 1,
            "{id}: the forced turn ran"
        );
        let [failure] = row.judge_provider_failures.as_slice() else {
            panic!("{id}: one failure: {:?}", row.judge_provider_failures);
        };
        assert_eq!(failure.cause, cause, "{id}");
    }
}

/// The rate-limit signal is read from the answer before display masking: a
/// configured secret rule that masks the words "rate limit" does not turn a
/// rate-limited answer into an HTTP error (review #21337).
#[tokio::test]
async fn a_rate_limit_is_read_from_the_unmasked_answer() {
    let body = json!({"error": {"message": "rate limit exceeded, slow down"}});
    let (endpoint, judge) = scripted_judge(vec![(StatusCode::BAD_REQUEST, body)]).await;
    let (_, row) = judged_row("fr-rate-limit-masked", |config| {
        config.judge.provider_chain = vec![slot("busy-judge", &endpoint)];
        config.judge.retry_on_rate_limit = false;
        config.dlp.secret_patterns_extras = vec![r"rate limit exceeded".into()];
    })
    .await;
    assert_eq!(*judge.requests.lock().unwrap(), 1);
    assert_eq!(
        row.judge_provider_failures[0].cause,
        JudgeFailureCause::RateLimited
    );
}
