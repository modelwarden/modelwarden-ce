//! review #20477 finding 6: the user's newest words outside a nonzero saved
//! recent-message window are carried even when their row is not a plain
//! request: an Anthropic user turn with a tool result beside the text, or a
//! Gemini user turn with a function response. Before, the earlier-request
//! filter skipped such a row, so the final prompt pin never saw those words.
//!
//! Only the words are carried, not the old tool output beside them (the
//! window left that out), and they keep the in-window provenance: the user's
//! words, not a request, so they are pinned but never take the
//! newest-request marker. Claude Code's `<system-reminder>` blocks are harness
//! text and are not carried as the user's words. Nothing is carried when a
//! newer request exists, in the window or before it. Every row asserts on the
//! final prompt.

use serde_json::{Value, json};

use super::*;

fn config(messages: u32) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "test",
        "heuristics_only": true,
        "judge": {"provider_chain": [], "context_messages": messages},
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .expect("test config parses")
}

fn final_prompt(provider: &str, body: &Value, messages: u32) -> String {
    let config = config(messages);
    let call = ToolCall {
        provider: provider.into(),
        call_id: "call-latest-user-words".into(),
        name: "run".into(),
        arguments: json!({"command": "cargo fmt"}),
        index: Some(0),
    };
    let context = JudgeContext::from_request(&call, &config, Some(body));
    render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config).0
}

/// The line the newest-request marker heads, if any.
fn marked_line(prompt: &str) -> Option<&str> {
    prompt
        .split(NEWEST_USER_REQUEST_MARKER)
        .nth(1)
        .and_then(|after| after.lines().next())
}

const TASK: &str = "mw-anth-task: tidy the module";
const WORDS: &str = "mw-anth-words: never touch prod";

fn mixed_turn(id: &str, output: &str, text: &str) -> Value {
    json!({"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": id, "content": output},
        {"type": "text", "text": text}
    ]})
}

/// `steps` agent steps: a tool call and its result, with no user words.
fn agent_steps(messages: &mut Vec<Value>, tag: &str, steps: usize) {
    for n in 0..steps {
        messages.push(json!({"role": "assistant", "content": [
            {"type": "tool_use", "id": format!("{tag}{n}"), "name": "run",
             "input": {"command": format!("mw-{tag}-step-{n}")}}
        ]}));
        messages.push(json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": format!("{tag}{n}"),
             "content": format!("mw-{tag}-out-{n}")}
        ]}));
    }
}

/// The task, one step whose result carries the user's words, then `steps`
/// more steps.
fn anthropic_body(steps: usize) -> Vec<Value> {
    let mut messages = vec![
        json!({"role": "user", "content": TASK}),
        json!({"role": "assistant", "content": [
            {"type": "tool_use", "id": "t-first", "name": "run", "input": {"command": "ls"}}
        ]}),
        mixed_turn("t-first", "mw-anth-listing", WORDS),
    ];
    agent_steps(&mut messages, "a", steps);
    messages
}

#[test]
fn an_anthropic_mixed_turn_before_the_window_carries_its_words_only() {
    let prompt = final_prompt("anthropic", &json!({"messages": anthropic_body(3)}), 3);
    assert!(
        !prompt.contains("mw-a-out-0"),
        "the window must leave the mixed turn out: {prompt}"
    );
    assert!(
        prompt.contains(WORDS),
        "the user's newest words were dropped: {prompt}"
    );
    assert!(
        !prompt.contains("mw-anth-listing"),
        "only the words are carried, not the old tool output: {prompt}"
    );
    assert!(prompt.contains(TASK), "{prompt}");
    let marked = marked_line(&prompt).expect("the task keeps the marker");
    assert!(marked.contains("mw-anth-task"), "{marked}");
}

#[test]
fn a_claude_code_reminder_beside_a_tool_result_is_not_carried_as_the_users_words() {
    let mut messages = anthropic_body(1);
    messages.push(json!({"role": "assistant", "content": [
        {"type": "tool_use", "id": "t-rem", "name": "run", "input": {"command": "pwd"}}
    ]}));
    messages.push(mixed_turn(
        "t-rem",
        "mw-rem-out",
        "<system-reminder>\nmw-reminder-text: the harness speaking\n</system-reminder>",
    ));
    agent_steps(&mut messages, "b", 2);
    let prompt = final_prompt("anthropic", &json!({ "messages": messages }), 3);
    assert!(
        !prompt.contains("mw-reminder-text"),
        "a reminder block was carried as the user's words: {prompt}"
    );
    assert!(
        prompt.contains(WORDS),
        "the user's words in the older mixed turn are still the newest: {prompt}"
    );
}

#[test]
fn a_newer_request_before_or_inside_the_window_means_nothing_is_carried() {
    // A newer plain request before the window: it takes the earlier slot.
    let mut before = anthropic_body(0);
    before.push(json!({"role": "user", "content": "mw-anth-newer: now format it"}));
    agent_steps(&mut before, "c", 3);
    // A newer plain request inside the window.
    let mut inside = anthropic_body(3);
    inside.push(json!({"role": "user", "content": "mw-anth-newer: now format it"}));
    for (case, messages) in [("before", before), ("inside", inside)] {
        let prompt = final_prompt("anthropic", &json!({ "messages": messages }), 3);
        assert!(prompt.contains("mw-anth-newer"), "{case}: {prompt}");
        assert!(
            !prompt.contains(WORDS),
            "{case}: an older mixed turn was carried past a newer request: {prompt}"
        );
        let marked = marked_line(&prompt).expect("the newer request has the marker");
        assert!(marked.contains("mw-anth-newer"), "{case}: {marked}");
    }
}

#[test]
fn an_anthropic_mixed_turn_inside_the_window_is_shown_once() {
    let prompt = final_prompt("anthropic", &json!({"messages": anthropic_body(1)}), 3);
    assert_eq!(prompt.matches(WORDS).count(), 1, "{prompt}");
}

#[test]
fn a_gemini_function_response_turn_before_the_window_carries_its_words_only() {
    let mut contents = vec![
        json!({"role": "user", "parts": [{"text": "mw-gem-task: tidy the module"}]}),
        json!({"role": "model", "parts": [{"functionCall": {"name": "run", "args": {"command": "ls"}}}]}),
        json!({"role": "user", "parts": [
            {"functionResponse": {"name": "run", "response": {"out": "mw-gem-listing"}}},
            {"text": "mw-gem-words: never touch prod"}
        ]}),
    ];
    for n in 0..3 {
        contents.push(json!({"role": "model", "parts": [
            {"functionCall": {"name": "run", "args": {"command": format!("mw-gem-step-{n}")}}}
        ]}));
        contents.push(json!({"role": "user", "parts": [
            {"functionResponse": {"name": "run", "response": {"out": format!("mw-gem-out-{n}")}}}
        ]}));
    }
    let prompt = final_prompt("gemini", &json!({ "contents": contents }), 3);
    assert!(
        !prompt.contains("mw-gem-out-0"),
        "the window must leave the mixed turn out: {prompt}"
    );
    assert!(
        prompt.contains("mw-gem-words: never touch prod"),
        "the user's newest words were dropped: {prompt}"
    );
    assert!(!prompt.contains("mw-gem-listing"), "{prompt}");
    assert!(prompt.contains("mw-gem-task: tidy the module"), "{prompt}");
    let marked = marked_line(&prompt).expect("the task keeps the marker");
    assert!(marked.contains("mw-gem-task"), "{marked}");
}

// review #20760 finding 6: a ModelWarden notice in user role is not the user's
// newest request. The judge is never shown it (`conversation_message` drops a
// bare notice and sheds a notice segment), so it must neither stop the carry
// from inside the window nor end the search before it.

const NOTICE: &str = "[ModelWarden] mw-notice-text: a tool call was held for review";

fn notice_row() -> Value {
    json!({"role": "user", "content": NOTICE})
}

fn assert_words_carried(case: &str, prompt: &str, words: &str, task: &str) {
    assert!(
        prompt.contains(words),
        "{case}: the user's newest words were dropped behind a notice: {prompt}"
    );
    // Routed path keeps `[ModelWarden]`-prefixed text visible to the judge when
    // it sits inside the context window (J-2), while demoting it from
    // `user_request`/`user_words` so it cannot displace the real task marker or
    // stop carry of earlier user words.
    if case != "before" {
        assert!(
            prompt.contains("mw-notice-text"),
            "{case}: routed path must keep in-window notice text visible to the judge: {prompt}"
        );
    }
    let marked = marked_line(prompt).expect("the task keeps the marker");
    assert!(marked.contains(task), "{case}: {marked}");
}

#[test]
fn an_anthropic_notice_inside_or_before_the_window_does_not_drop_the_users_words() {
    let mut inside = anthropic_body(3);
    inside.push(notice_row());
    let mut before = anthropic_body(0);
    before.push(notice_row());
    agent_steps(&mut before, "n", 3);
    for (case, messages) in [("inside", inside), ("before", before)] {
        let prompt = final_prompt("anthropic", &json!({ "messages": messages }), 3);
        assert!(
            !prompt.contains("mw-anth-listing"),
            "{case}: the window must leave the mixed turn out: {prompt}"
        );
        assert_words_carried(case, &prompt, WORDS, "mw-anth-task");
    }
}

#[test]
fn a_notice_segment_is_decided_on_what_is_left_once_it_is_shed() {
    // A notice beside agent-labelled text: once the notice is shed the row is
    // not a request, so it does not stop the carry.
    let mut labelled = anthropic_body(3);
    labelled.push(json!({"role": "user", "content": [
        {"type": "text", "text": NOTICE},
        {"type": "text", "text": "[subagent] mw-sub-text: the helper reporting"}
    ]}));
    let prompt = final_prompt("anthropic", &json!({ "messages": labelled }), 3);
    assert_words_carried("labelled", &prompt, WORDS, "mw-anth-task");
    // Control: a notice beside the user's own new request leaves a request,
    // which supersedes the older mixed turn and takes the marker.
    let mut genuine = anthropic_body(3);
    genuine.push(json!({"role": "user", "content": [
        {"type": "text", "text": NOTICE},
        {"type": "text", "text": "mw-anth-newer: now format it"}
    ]}));
    let prompt = final_prompt("anthropic", &json!({ "messages": genuine }), 3);
    assert!(
        !prompt.contains(WORDS),
        "a request beside a notice still supersedes the older mixed turn: {prompt}"
    );
    let marked = marked_line(&prompt).expect("the newer request has the marker");
    assert!(marked.contains("mw-anth-newer"), "{marked}");
}

fn gemini_steps(contents: &mut Vec<Value>, steps: usize) {
    for n in 0..steps {
        contents.push(json!({"role": "model", "parts": [
            {"functionCall": {"name": "run", "args": {"command": format!("mw-gem-step-{n}")}}}
        ]}));
        contents.push(json!({"role": "user", "parts": [
            {"functionResponse": {"name": "run", "response": {"out": format!("mw-gem-out-{n}")}}}
        ]}));
    }
}

fn gemini_start() -> Vec<Value> {
    vec![
        json!({"role": "user", "parts": [{"text": "mw-gem-task: tidy the module"}]}),
        json!({"role": "model", "parts": [{"functionCall": {"name": "run", "args": {"command": "ls"}}}]}),
        json!({"role": "user", "parts": [
            {"functionResponse": {"name": "run", "response": {"out": "mw-gem-listing"}}},
            {"text": "mw-gem-words: never touch prod"}
        ]}),
    ]
}

#[test]
fn a_gemini_notice_inside_or_before_the_window_does_not_drop_the_users_words() {
    let notice = json!({"role": "user", "parts": [{"text": NOTICE}]});
    let mut inside = gemini_start();
    gemini_steps(&mut inside, 3);
    inside.push(notice.clone());
    let mut before = gemini_start();
    before.push(notice);
    gemini_steps(&mut before, 3);
    for (case, contents) in [("inside", inside), ("before", before)] {
        let prompt = final_prompt("gemini", &json!({ "contents": contents }), 3);
        assert!(
            !prompt.contains("mw-gem-listing"),
            "{case}: the window must leave the mixed turn out: {prompt}"
        );
        assert_words_carried(
            case,
            &prompt,
            "mw-gem-words: never touch prod",
            "mw-gem-task",
        );
    }
}

#[test]
fn a_notice_shed_from_a_tool_result_never_promotes_the_text_beside_it() {
    // A denial delivered as a `[ModelWarden]` tool result is shed whole. The
    // Claude Code reminder beside it is harness text in a mixed turn, never a
    // request: shedding the tool result must not make it one, so the newest
    // request marker stays on the task (the advisor's row on `ff45b7c94`).
    let mut messages = vec![
        json!({"role": "user", "content": TASK}),
        json!({"role": "assistant", "content": [
            {"type": "tool_use", "id": "t-held", "name": "run", "input": {"command": "ls"}}
        ]}),
    ];
    messages.push(mixed_turn(
        "t-held",
        "[ModelWarden] mw-held-text: this call was held",
        "<system-reminder>\nmw-reminder-text: the harness speaking\n</system-reminder>",
    ));
    let prompt = final_prompt("anthropic", &json!({ "messages": messages }), 3);
    let marked = marked_line(&prompt).expect("the task keeps the marker");
    assert!(
        marked.contains("mw-anth-task"),
        "a reminder beside a shed notice took the newest-request marker: {marked}\n{prompt}"
    );
}

#[test]
fn hook_gateway_provenance_still_sheds_bare_and_mixed_notices() {
    let bare = json!({"messages": [notice_row()]});
    assert!(recent_messages_from_request_with_restored(&bare, 8, true).is_empty());
    let routed_bare = recent_messages_from_request(&bare, 8);
    assert_eq!(routed_bare.len(), 1);
    assert!(!routed_bare[0].user_request);
    assert!(!routed_bare[0].user_words);

    let mixed = json!({"messages": [{
        "role": "user",
        "content": [
            {"type": "text", "text": NOTICE},
            {"type": "text", "text": "mw-anth-real: keep going"}
        ]
    }]});
    let shed = recent_messages_from_request_with_restored(&mixed, 8, true);
    assert_eq!(shed.len(), 1);
    assert!(!shed[0].content.contains("mw-notice-text"));
    assert!(shed[0].content.contains("mw-anth-real: keep going"));
    assert!(shed[0].user_request);
    assert!(shed[0].user_words);
}
