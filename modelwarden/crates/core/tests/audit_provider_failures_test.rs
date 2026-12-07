//! Owner request 3 ("reasons should be shown cleanly not simply judge
//! unavail"), storage and wording.
//!
//! Why each judge provider gave no verdict is stored in the optional top-level
//! audit fields `judge_provider_failures` and `judge_providers_in_play`, beside
//! the closed `judge_observation`, as `judge_request_measurements` is: a binary
//! from before them reads the whole row and ignores only them; the chain
//! verifies the stored rows; a cause written by a later version reads as
//! `unknown`. The one free text, an HTTP error's detail, is masked as a whole
//! before it is cut, and keeps only a JSON error's message, type and code
//! (review #21289).

use ed25519_dalek::SigningKey;
use mw_core::audit_chain::{AuditChainWriter, ChainVerifier};
use mw_core::judge_observation::{
    EvaluationOrigin, JudgeFailureCause, JudgeObservation, JudgeProviderFailure,
    MAX_FAILURE_DETAIL_CHARS, MAX_MASKED_ERROR_BODY_BYTES, http_error_detail, unavailable_summary,
};
use mw_core::types::AuditEvent;
use serde_json::{Value, json};

const FAILURES: &str = "judge_provider_failures";
const IN_PLAY: &str = "judge_providers_in_play";

fn failure(provider: &str, cause: JudgeFailureCause) -> JudgeProviderFailure {
    JudgeProviderFailure::new(provider, provider, cause)
}

fn owner_case() -> JudgeProviderFailure {
    let mut failure = JudgeProviderFailure::new(
        "localhost_qwen3-8-agent",
        "qwen3-8-agent",
        JudgeFailureCause::ReasoningExhausted,
    );
    failure.token_budget = Some(2048);
    failure.elapsed_ms = Some(35_200);
    failure
}

fn bad_gateway() -> JudgeProviderFailure {
    let mut failure = failure("minimax", JudgeFailureCause::HttpStatus);
    failure.status = Some(502);
    failure.elapsed_ms = Some(900);
    failure.detail = Some("incomplete function block (type: server_error)".into());
    failure
}

fn event() -> AuditEvent {
    let mut observation = JudgeObservation::new(EvaluationOrigin::Runtime);
    observation.outbound_post_count = 1;
    AuditEvent {
        tool_name: "bash".into(),
        final_action: "Deny: [Judge unavailable] Judge unavailable for flagged call: marker".into(),
        judge_provider_failures: vec![owner_case(), bad_gateway()],
        judge_providers_in_play: Some(1),
        judge_provider_count: Some(8),
        judge_observation: Some(observation),
        ..AuditEvent::default()
    }
}

/// An older binary's reader ignores only the two new top-level keys, and the
/// closed observation carries neither.
#[test]
fn an_older_reader_reads_the_whole_row_and_ignores_only_the_new_fields() {
    let row = serde_json::to_value(event()).unwrap();
    assert_eq!(row[FAILURES][0]["cause"], "reasoning_exhausted");
    assert_eq!(row[FAILURES][0]["token_budget"], 2048);
    assert_eq!(row[FAILURES][1]["status"], 502);
    assert_eq!(row[IN_PLAY], 1);
    let nested = row["judge_observation"].as_object().unwrap();
    assert!(!nested.contains_key("provider_failures"));
    assert!(!nested.contains_key("providers_in_play"));
    let closed: JudgeObservation =
        serde_json::from_value(row["judge_observation"].clone()).expect("closed schema");
    assert_eq!(
        serde_json::to_value(&closed).unwrap(),
        row["judge_observation"]
    );

    let mut older_view = row.clone();
    let object = older_view.as_object_mut().unwrap();
    for (index, key) in [FAILURES, IN_PLAY].into_iter().enumerate() {
        let moved = object.remove(key).unwrap();
        object.insert(format!("a_field_from_a_newer_binary_{index}"), moved);
    }
    let read: AuditEvent = serde_json::from_value(older_view).expect("the whole row is read");
    assert!(read.judge_provider_failures.is_empty());
    assert_eq!(read.judge_providers_in_play, None);
    let mut expected = row.clone();
    expected.as_object_mut().unwrap().remove(FAILURES);
    expected.as_object_mut().unwrap().remove(IN_PLAY);
    assert_eq!(serde_json::to_value(&read).unwrap(), expected);
}

#[test]
fn a_newer_reader_recovers_the_failures() {
    let read: AuditEvent = serde_json::from_value(serde_json::to_value(event()).unwrap()).unwrap();
    assert_eq!(
        read.judge_provider_failures,
        vec![owner_case(), bad_gateway()]
    );
    assert_eq!(read.judge_providers_in_play, Some(1));
}

#[test]
fn a_row_without_failures_has_no_failure_key() {
    let row = serde_json::to_value(AuditEvent::default()).unwrap();
    assert!(row.get(FAILURES).is_none());
    assert!(row.get(IN_PLAY).is_none());
}

/// After a rollback this binary still reads a later version's row: a cause it
/// does not know reads as `unknown`, an entry field it does not know is
/// ignored, and the chain verifies the stored JSON.
#[test]
fn a_later_versions_row_still_reads_and_verifies() {
    let mut later = serde_json::to_value(event()).unwrap();
    later[FAILURES][0]["cause"] = json!("a_cause_from_a_later_version");
    later[FAILURES][0]["final_turn"] = json!(true);
    let read: AuditEvent = serde_json::from_value(later.clone()).expect("the whole row is read");
    assert_eq!(
        read.judge_provider_failures[0].cause,
        JudgeFailureCause::Unknown
    );
    assert_eq!(read.judge_provider_failures[0].token_budget, Some(2048));
    assert_eq!(read.judge_provider_failures[1], bad_gateway());
    assert_eq!(
        read.judge_provider_failures[0].plain(),
        "failed (a reason this version can't name)"
    );

    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = directory.path().join("audit_chain.jsonl");
    let key = SigningKey::from_bytes(&[37u8; 32]);
    let writer = AuditChainWriter::new(&path, 1, key.clone()).unwrap();
    let first = event();
    let mut second = event();
    second.judge_provider_failures[0].token_budget = Some(4096);
    let entry = writer.append(&first).unwrap();
    writer.append(&second).unwrap();
    writer.append(&later).unwrap();
    assert!(entry.matches_event(&first));
    assert!(!entry.matches_event(&second), "the failures are bound");
    let report = ChainVerifier::verify(&path, &key.verifying_key().to_bytes());
    assert!(report.valid, "{report:?}");
    assert_eq!(report.records_checked, 3);
}

/// The audit projection masks the failure record's free texts like every
/// other text in the row.
#[test]
fn the_audit_projection_masks_the_failure_texts() {
    let mut event = event();
    event.judge_provider_failures[1].provider = concat!("sk", "-proj-abcdefghijklmnop").into();
    // A key-shaped model name is masked like the observation's.
    event.judge_provider_failures[1].model = concat!("gh", "p_qrstuvwxyzabcdef").into();
    event.judge_provider_failures[1].detail =
        Some(concat!("upstream said token=sk", "-proj-abcdefghijklmnop").into());
    let projected = mw_core::redaction::redact_audit_event(&event, &[]);
    let text = serde_json::to_string(&projected.judge_provider_failures).unwrap();
    assert!(!text.contains("abcdefghijklmnop"), "{text}");
    assert!(!text.contains("qrstuvwxyzabcdef"), "{text}");
    assert_eq!(
        projected.judge_provider_failures[0],
        owner_case(),
        "plain text is kept"
    );
}

fn mask(text: &str) -> String {
    mw_core::redaction::redact_text_with_keys(text, &[])
}

#[test]
fn a_json_error_body_gives_only_its_message_type_and_code() {
    let body = json!({
        "error": {"message": "incomplete function block", "type": "server_error",
            "code": 502, "param": "PARAM-CANARY"},
        "reasoning_content": "REASONING-CANARY the call reads a private file"
    })
    .to_string();
    assert_eq!(
        http_error_detail(&body, mask).as_deref(),
        Some("incomplete function block (type: server_error, code: 502)")
    );
    // The error as a plain string, a top-level message, and Gemini's array.
    assert_eq!(
        http_error_detail(r#"{"error":"model overloaded","trace":"CANARY"}"#, mask).as_deref(),
        Some("model overloaded")
    );
    assert_eq!(
        http_error_detail(r#"{"message":"bad key","detail":"CANARY"}"#, mask).as_deref(),
        Some("bad key")
    );
    assert_eq!(
        http_error_detail(r#"[{"error":{"code":503,"message":"unavailable"}}]"#, mask).as_deref(),
        Some("unavailable (code: 503)")
    );
    // No error fields, a body cut mid-JSON, or blank: nothing, never the body.
    assert_eq!(http_error_detail(r#"{"reasoning":"CANARY"}"#, mask), None);
    assert_eq!(
        http_error_detail(r#"{"error":{"message":"cut here","reasoning":"CANA"#, mask),
        None
    );
    assert_eq!(http_error_detail("   ", mask), None);
}

#[test]
fn a_secret_in_the_error_message_is_masked() {
    let body = json!({"error": {"message": concat!("invalid key sk", "-proj-abcdefghijklmnop")}})
        .to_string();
    let detail = http_error_detail(&body, mask).unwrap();
    assert!(detail.starts_with("invalid key "), "{detail}");
    assert!(!detail.contains("abcdefghijklmnop"), "{detail}");
}

/// Plain text keeps its first characters; the whole text is masked before the
/// cut, so a secret across the cut leaves no prefix (a cut-then-mask order
/// would leave `sk-proj-ab…` unmasked).
#[test]
fn plain_text_is_masked_whole_then_cut() {
    let body = format!(
        concat!("{} sk-p", "roj-abcdefghijklmnopqrstuvwxyz rest"),
        "a".repeat(MAX_FAILURE_DETAIL_CHARS - 9)
    );
    let detail = http_error_detail(&body, mask).unwrap();
    assert_eq!(
        detail.chars().count(),
        MAX_FAILURE_DETAIL_CHARS + 1,
        "cut, then '…'"
    );
    assert!(detail.ends_with('…'));
    assert!(!detail.contains("sk-proj"), "{detail}");
    assert_eq!(
        http_error_detail("<html>502 Bad Gateway</html>", mask).as_deref(),
        Some("<html>502 Bad Gateway</html>")
    );
}

/// A body up to 64 KiB is masked whole; a longer one gives no detail and never
/// reaches the mask, since a configured rule can match across any cut (Reviewer
/// #21384, review #21387).
#[test]
fn a_body_over_64_kib_gives_no_detail() {
    let seen = std::cell::RefCell::new(Vec::<usize>::new());
    let watch = |text: &str| {
        seen.borrow_mut().push(text.len());
        text.to_string()
    };
    let at_bound = "é".repeat(MAX_MASKED_ERROR_BODY_BYTES / 2);
    assert_eq!(at_bound.len(), MAX_MASKED_ERROR_BODY_BYTES);
    assert!(http_error_detail(&at_bound, watch).is_some());
    assert_eq!(
        seen.borrow()[0],
        MAX_MASKED_ERROR_BODY_BYTES,
        "masked whole"
    );
    seen.borrow_mut().clear();
    let over = format!("{at_bound} ");
    assert_eq!(http_error_detail(&over, watch), None);
    assert!(seen.borrow().is_empty(), "the mask never saw it");
}

/// The framing is read from the body before any mask and kept: a mask that
/// removes a `data:` marker or a JSON brace never turns a structured body into
/// plain text whose prefix is kept (review #21384). The identity mask is the
/// positive control.
#[test]
fn the_framing_is_read_before_the_mask() {
    let stream = "REASONING-CANARY note\ndata: {\"error\":{\"message\":\"reset\"}}\n";
    let eats_marker = |text: &str| text.replace("data:", "[x]");
    assert_eq!(http_error_detail(stream, eats_marker), None);
    assert_eq!(
        http_error_detail(stream, |text: &str| text.to_string()).as_deref(),
        Some("reset")
    );
    let json = r#"{"error":{"message":"m"},"reasoning_content":"REASONING-CANARY"}"#;
    let eats_brace = |text: &str| text.replace('{', "(");
    assert_eq!(http_error_detail(json, eats_brace), None);
    assert_eq!(
        http_error_detail(json, |text: &str| text.to_string()).as_deref(),
        Some("m")
    );
    // Text before JSON is split where the unmasked body's JSON starts, so a
    // mask that eats the braces cannot pull the JSON into the kept text.
    let prefixed = format!("upstream: {json}");
    assert_eq!(
        http_error_detail(&prefixed, eats_brace).as_deref(),
        Some("upstream:")
    );
    assert_eq!(
        http_error_detail(&prefixed, |text: &str| text.to_string()).as_deref(),
        Some("upstream: m")
    );
}

/// A decoded number is masked like a string (review #21384). `41111e11` decodes
/// to digits the raw text never shows, so only the per-field mask can see them.
#[test]
fn a_decoded_number_is_masked() {
    let body = r#"{"error":{"message":"declined","code":41111e11}}"#;
    let digits = |text: &str| text.replace("4111100000", "<redacted>");
    let detail = http_error_detail(body, digits).unwrap();
    assert!(detail.starts_with("declined (code: <redacted>"), "{detail}");
    assert!(!detail.contains("4111100000"), "{detail}");
    let control = http_error_detail(body, |text: &str| text.to_string()).unwrap();
    assert!(control.contains("4111100000"), "{control}");
}

/// Text before JSON is split where the unmasked body's JSON starts, and both
/// parts are read from the whole masked body; when masking the parts apart
/// does not give exactly that body (a match runs across the split), there is
/// no detail at all (review #21404, review #21407).
#[test]
fn a_match_across_the_text_split_gives_no_detail() {
    let body = r#"key AB{"error":"denied"}"#;
    let across = |text: &str| text.replace("AB{", "<redacted>{");
    assert_eq!(http_error_detail(body, across), None);
    assert_eq!(
        http_error_detail(body, |text: &str| text.to_string()).as_deref(),
        Some("key AB denied")
    );
    // The kept text comes from the masked body: a secret in it is masked.
    let secret = concat!(
        r#"token sk-p"#,
        r#"roj-abcdefghijklmnopqrstuvwxyz {"error":"denied"}"#
    );
    let detail = http_error_detail(secret, mask).unwrap();
    assert!(detail.starts_with("token "), "{detail}");
    assert!(detail.ends_with(" denied"), "{detail}");
    assert!(!detail.contains("abcdefghijklmnop"), "{detail}");
}

/// A rule that spans the split removes, in the whole-body pass, the head of a
/// kept field; masking the JSON part alone would miss it and restore that
/// head. With the split not kept there is no detail, so the tail never shows
/// (review #21404, review #21407 (d)).
#[test]
fn a_rule_across_the_split_never_restores_a_field() {
    let body = r#"note X{"error":"SECRETPART rest"}"#;
    let across = |text: &str| text.replace(r#"X{"error":"SECRETPART"#, "<redacted>");
    assert_eq!(across(body), "note <redacted> rest\"}");
    assert_eq!(http_error_detail(body, across), None);
    assert_eq!(
        http_error_detail(body, |text: &str| text.to_string()).as_deref(),
        Some("note X SECRETPART rest")
    );
}

/// A key escaped in JSON that is nested in a field stays escaped after one
/// decode, so neither mask pass reads it; the exact-credential redactor
/// decodes nested JSON strings, the detail does not. Such a field is never
/// shown, a `\u` and a `\/` escape alike (advisor check on review #21404).
#[test]
fn a_key_escaped_in_json_nested_in_a_field_never_shows() {
    let key = "ABCD/EFGH";
    let exact = |text: &str| text.replace(key, "[REDACTED]");
    let backslash = char::from(92u8);
    let message = |hidden: &str| format!("upstream said {{\"key\":\"{hidden}\"}}");
    let body = |hidden: &str| {
        json!({"error": {"message": message(hidden), "type": "upstream_error"}}).to_string()
    };
    for hidden in [
        format!("{backslash}u0041BCD/EFGH"),
        format!("ABCD{backslash}/EFGH"),
    ] {
        let detail = http_error_detail(&body(&hidden), exact).unwrap();
        assert_eq!(detail, "type: upstream_error", "{hidden}");
    }
    // Control: the key unescaped is masked and the message kept.
    assert_eq!(
        http_error_detail(&body(key), exact).as_deref(),
        Some(r#"upstream said {"key":"[REDACTED]"} (type: upstream_error)"#)
    );
}

/// The whole body and each decoded field are masked before anything is
/// trimmed, so a rule that includes edge whitespace still matches (Reviewer
/// #21404, review #21407 (c)). The field's spaces are JSON escapes, so only
/// the decoded-field pass can see them.
#[test]
fn a_rule_with_edge_whitespace_still_matches() {
    let spaced = |text: &str| text.replace(" SECRET ", "<redacted>");
    let detail = http_error_detail(" SECRET tail", spaced).unwrap();
    assert_eq!(detail, "<redacted>tail");
    let space = format!("{}u0020", char::from(92u8));
    let field = format!(r#"{{"error":{{"message":"{space}SECRET{space}x"}}}}"#);
    assert!(!field.contains(" SECRET "), "the raw body hides the spaces");
    assert_eq!(
        http_error_detail(&field, spaced).as_deref(),
        Some("<redacted>x")
    );
    assert_eq!(
        http_error_detail(&field, |text: &str| text.to_string()).as_deref(),
        Some("SECRET x")
    );
}

#[test]
fn the_owner_case_reads_in_plain_words() {
    assert_eq!(
        unavailable_summary(&[owner_case()], Some(1), Some(8)).unwrap(),
        "localhost_qwen3-8-agent reasoned for 36 s and ran out of its 2048-token answer limit \
         before giving a verdict. No other judge provider was tried: only 1 of the 8 configured \
         judge providers is in play."
    );
    // Name and model both shown when the name does not say the model.
    let mut renamed = owner_case();
    renamed.provider = "local".into();
    assert!(
        renamed
            .sentence()
            .starts_with("local (qwen3-8-agent) reasoned for 36 s")
    );
}

#[test]
fn the_summary_says_whether_another_provider_was_tried() {
    assert_eq!(
        unavailable_summary(&[owner_case(), bad_gateway()], Some(2), Some(2)).unwrap(),
        "localhost_qwen3-8-agent reasoned for 36 s and ran out of its 2048-token answer limit \
         before giving a verdict. 1 other judge provider failed too."
    );
    let mut timeout = failure("luna", JudgeFailureCause::Timeout);
    timeout.elapsed_ms = Some(245_000);
    assert_eq!(
        unavailable_summary(
            &[timeout, failure("minimax", JudgeFailureCause::Cooling)],
            Some(2),
            Some(2)
        )
        .unwrap(),
        "luna timed out after 245 s. No other judge provider was tried: 1 was cooling down after \
         earlier failures."
    );
    assert_eq!(
        unavailable_summary(&[bad_gateway()], Some(1), Some(1)).unwrap(),
        "minimax answered with HTTP 502 after 1 s. No other judge provider was tried."
    );
    assert_eq!(unavailable_summary(&[], Some(1), Some(1)), None);
}

#[test]
fn when_no_provider_was_asked_the_summary_says_why() {
    assert_eq!(
        unavailable_summary(
            &[JudgeProviderFailure::new(
                "",
                "",
                JudgeFailureCause::CallLimit
            )],
            Some(2),
            Some(2)
        )
        .unwrap(),
        "The judge was not asked: this session's judge call limit was used up."
    );
    assert_eq!(
        unavailable_summary(
            &[
                failure("minimax", JudgeFailureCause::Cooling),
                failure("luna", JudgeFailureCause::Cooling)
            ],
            Some(2),
            Some(2)
        )
        .unwrap(),
        "minimax was skipped: it is cooling down after earlier failures. 1 other judge provider \
         was not asked either."
    );
}

/// Every cause has its own sentence, and `was_asked` splits the skips from
/// the providers that were sent a request.
#[test]
fn every_cause_reads_in_plain_words() {
    let asked = [
        JudgeFailureCause::ReasoningExhausted,
        JudgeFailureCause::ReasoningOnly,
        JudgeFailureCause::NoAnswer,
        JudgeFailureCause::HttpStatus,
        JudgeFailureCause::Timeout,
        JudgeFailureCause::Connect,
        JudgeFailureCause::Transport,
        JudgeFailureCause::RateLimited,
        JudgeFailureCause::InvalidVerdict,
        JudgeFailureCause::HookDeadline,
        JudgeFailureCause::NoTimeLeft,
        JudgeFailureCause::Unknown,
    ];
    let skipped = [
        JudgeFailureCause::Cooling,
        JudgeFailureCause::FallbackOff,
        JudgeFailureCause::Unresolved,
        JudgeFailureCause::EndpointRejected,
        JudgeFailureCause::WireUnsupported,
        JudgeFailureCause::NotSent,
        JudgeFailureCause::CallLimit,
    ];
    let mut sentences = std::collections::BTreeSet::new();
    for cause in asked.into_iter().chain(skipped) {
        let plain = failure("p", cause).plain();
        assert!(
            !plain.is_empty() && !plain.contains('{'),
            "{cause:?}: {plain}"
        );
        assert!(sentences.insert(plain), "{cause:?} shares its sentence");
        assert_eq!(cause.was_asked(), asked.contains(&cause), "{cause:?}");
    }
    let labels: Vec<Value> = skipped
        .iter()
        .map(|cause| serde_json::to_value(cause).unwrap())
        .collect();
    assert_eq!(
        labels,
        [
            "cooling",
            "fallback_off",
            "unresolved",
            "endpoint_rejected",
            "wire_unsupported",
            "not_sent",
            "call_limit"
        ]
    );
}

/// A framed or prefixed error body is JSON too: only its error fields are
/// kept, never the reasoning beside them (an event stream's `data:` line, a
/// text prefix before the JSON).
#[test]
fn a_framed_or_prefixed_error_body_keeps_only_its_error_fields() {
    let stream = "event: error\ndata: {\"error\":{\"message\":\"stream reset\",\"type\":\"server_error\"},\
                  \"reasoning_content\":\"REASONING-CANARY\"}\n\n";
    assert_eq!(
        http_error_detail(stream, mask).as_deref(),
        Some("stream reset (type: server_error)")
    );
    let bare = "data: {\"reasoning_content\":\"REASONING-CANARY\"}\n\n";
    assert_eq!(http_error_detail(bare, mask), None);
    assert_eq!(
        http_error_detail("data: REASONING-CANARY plain", mask),
        None
    );
    let prefixed = "upstream error: {\"error\":{\"message\":\"bad gateway\",\"code\":502},\
                    \"reasoning_content\":\"REASONING-CANARY\"} trailing REASONING-CANARY";
    assert_eq!(
        http_error_detail(prefixed, mask).as_deref(),
        Some("upstream error: bad gateway (code: 502)")
    );
    let broken = "upstream error: {\"reasoning_content\":\"REASONING-CANARY";
    assert_eq!(
        http_error_detail(broken, mask).as_deref(),
        Some("upstream error:")
    );
    assert_eq!(http_error_detail("{\"a\":1} REASONING-CANARY", mask), None);
}

/// Nothing failed because no provider was in play: the summary says so.
#[test]
fn with_no_provider_in_play_the_summary_says_none_was_asked() {
    assert_eq!(
        unavailable_summary(&[], Some(0), Some(8)).as_deref(),
        Some("No judge provider was asked: none of the 8 configured judge providers is in play.")
    );
    assert_eq!(
        unavailable_summary(&[], Some(0), Some(1)).as_deref(),
        Some("No judge provider was asked: the one configured judge provider is not in play.")
    );
    assert_eq!(
        unavailable_summary(&[], Some(0), None).as_deref(),
        Some("No judge provider was asked: none is in play.")
    );
    assert_eq!(unavailable_summary(&[], Some(1), Some(1)), None);
    assert_eq!(unavailable_summary(&[], None, Some(8)), None);
}

/// The time reads as how long the provider took, never as when it gave up.
#[test]
fn the_time_reads_as_how_long_the_provider_took() {
    let mut exhausted = owner_case();
    exhausted.elapsed_ms = None;
    assert_eq!(
        exhausted.plain(),
        "ran out of its 2048-token answer limit while still reasoning, before giving a verdict"
    );
    let mut empty = failure("p", JudgeFailureCause::NoAnswer);
    empty.token_budget = Some(8192);
    empty.elapsed_ms = Some(2_001);
    assert_eq!(
        empty.plain(),
        "answered after 3 s without a verdict, within its 8192-token answer limit"
    );
    // Reasoning with no verdict, without a reported limit: never "ran out"
    // (review #21337).
    let mut reasoning = failure("p", JudgeFailureCause::ReasoningOnly);
    reasoning.token_budget = Some(2048);
    reasoning.elapsed_ms = Some(36_000);
    assert_eq!(reasoning.plain(), "reasoned for 36 s and gave no verdict");
    reasoning.elapsed_ms = None;
    assert_eq!(
        reasoning.plain(),
        "answered with reasoning only, without a verdict"
    );
}

/// A secret straddling the 64 KiB bound never shows, not even its head: a
/// body over the bound gives no detail and never reaches the mask (Reviewer
/// #21384, review #21387; #21340 cut back to whitespace, which a rule spanning
/// whitespace could still split). Spaces, words, an unbroken run and JSON.
#[test]
fn a_secret_across_the_64_kib_cut_never_shows() {
    let secret = concat!("sk-p", "roj-abcdefghijklmnopqrstuvwxyz");
    let seen = std::cell::RefCell::new(String::new());
    let watch = |text: &str| {
        seen.borrow_mut().push_str(text);
        mask(text)
    };
    // Spaces up to just before the bound, then a secret across it.
    let spaced = format!("{}{secret}", " ".repeat(MAX_MASKED_ERROR_BODY_BYTES - 10));
    assert_eq!(http_error_detail(&spaced, watch), None);
    assert!(
        !seen.borrow().contains("sk-proj"),
        "the head reached the mask"
    );
    // Words, then a secret across the bound: no detail at all (#21384).
    let worded = format!(
        "{} {secret}",
        "word ".repeat(MAX_MASKED_ERROR_BODY_BYTES / 5 - 3)
    );
    assert_eq!(http_error_detail(&worded, mask), None);
    // An unbroken run over the bound: nothing.
    let unbroken = format!("{}{secret}", "x".repeat(MAX_MASKED_ERROR_BODY_BYTES - 10));
    assert_eq!(http_error_detail(&unbroken, mask), None);
    let json = format!(
        r#"{{"error":{{"message":"m"}},"pad":"{}","key":"{secret}"}}"#,
        "x".repeat(MAX_MASKED_ERROR_BODY_BYTES - 40)
    );
    assert_eq!(http_error_detail(&json, mask), None);
}

/// `text` as JSON unicode escapes, built here so the escapes are never
/// written as literal text.
fn json_escaped(text: &str) -> String {
    let backslash = char::from(92u8);
    text.chars()
        .map(|c| format!("{backslash}u{:04x}", u32::from(c)))
        .collect()
}

/// A secret hidden by JSON escapes passes the whole-body mask, so each kept
/// field is masked again once decoded (review #21337, review #21340): whole
/// JSON, an event stream, and text before JSON.
#[test]
fn a_secret_escaped_in_json_is_masked_after_decoding() {
    let secret = concat!("sk-p", "roj-abcdefghijklmnopqrstuvwxyz");
    let escaped = json_escaped(secret);
    // Positive controls: the escapes decode to the secret, and the raw text
    // does not contain it, so the whole-body mask can't see it.
    let decoded: String = serde_json::from_str(&format!("\"{escaped}\"")).unwrap();
    assert_eq!(decoded, secret);
    assert!(!escaped.contains("sk-proj"));
    let message =
        format!(r#"{{"error":{{"message":"invalid key {escaped}","type":"{escaped}"}}}}"#);
    let bodies = [
        message.clone(),
        format!(": ping\n\ndata: {message}\n\n"),
        format!("upstream {escaped}: {message}"),
        format!(r#"{{"error":"bad key {escaped}"}}"#),
    ];
    for body in &bodies {
        let detail = http_error_detail(body, mask).expect(body);
        assert!(
            !detail.contains("abcdefghijklmnop"),
            "decoded secret shown: {detail}"
        );
        // Nor its escaped form, which a reader could decode (review #21384):
        // text before JSON that holds one is dropped, its fields kept.
        assert!(!detail.contains(&escaped), "escaped secret shown: {detail}");
    }
    assert!(
        http_error_detail(&bodies[2], mask)
            .unwrap()
            .starts_with("invalid key "),
        "the fields after the dropped text stay"
    );
    // Control: without the per-field mask the decoded secret would show.
    let unmasked = http_error_detail(&bodies[0], |text: &str| text.to_string()).unwrap();
    assert!(unmasked.contains(secret), "{unmasked}");
}

/// An event stream may open with a comment line (`: ping`): it is still a
/// stream, so only its `data:` JSON's error fields are kept, never text.
#[test]
fn an_event_stream_opening_with_a_comment_keeps_only_error_fields() {
    let stream = ": ping\n\ndata: {\"error\":{\"message\":\"overloaded\"},\
                  \"reasoning_content\":\"REASONING-CANARY\"}\n\n";
    assert_eq!(
        http_error_detail(stream, mask).as_deref(),
        Some("overloaded")
    );
    let text_only = ": ping\n\nREASONING-CANARY in plain text\n";
    assert_eq!(http_error_detail(text_only, mask), None);
    // Text with a `data:` line further down is a stream too: no prefix text.
    let late = "REASONING-CANARY prefix\ndata: {\"error\":{\"message\":\"reset\"}}\n";
    assert_eq!(http_error_detail(late, mask).as_deref(), Some("reset"));
}
