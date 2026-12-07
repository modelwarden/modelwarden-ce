//! review #21444 (the ruling on #21443): what the prompt the judge was given
//! leaves out, read from the shape the renderer itself returns, never from a
//! hand-built shape. Older assistant rows shed and a proved duplicate inline
//! copy are no gap; a user row left out (by the budget or the hook's
//! backstop), a conversation row cut, and context sinks shed are. Every row
//! renders a real request.

use serde_json::{Value, json};

use super::*;

fn config(budget: u32) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "test",
        "heuristics_only": true,
        "judge": {"provider_chain": [], "context_token_budget": budget},
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .expect("test config parses")
}

fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "hook:claude-code".into(),
        call_id: "call-prompt-gap".into(),
        name: "Bash".into(),
        arguments: json!({"command": command}),
        index: Some(0),
    }
}

/// `n` turns: a user request of `user` bytes and a reply of `reply` bytes
/// each, then the newest request.
fn conversation(n: usize, user: usize, reply: usize) -> Vec<Value> {
    let mut messages = Vec::new();
    for turn in 0..n {
        messages.push(json!({"role": "user",
            "content": format!("mw-req-{turn} {}", "u".repeat(user))}));
        messages.push(json!({"role": "assistant",
            "content": format!("mw-reply-{turn} {}", "r".repeat(reply))}));
    }
    messages.push(json!({"role": "user", "content": "mw-newest: run the check"}));
    messages
}

fn render(body: &Value, budget: u32) -> (JudgeContext, String, PromptShape) {
    let config = config(budget);
    let call = call("cargo fmt --check");
    let context = JudgeContext::from_request(&call, &config, Some(body));
    let (prompt, shape) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    (context, prompt, shape)
}

/// Older assistant rows shed to fit, every user row kept: no gap.
#[test]
fn older_assistant_rows_shed_are_no_gap() {
    let body = json!({"messages": conversation(20, 10, 1_500)});
    let (context, prompt, shape) = render(&body, 4_000);
    // Positive control: older rows shed, and nothing but them and the call's
    // own inline copy (exempt; its own row is below).
    assert!(
        shape.sections_shed.contains(&OLDER_MESSAGES_LABEL),
        "{shape:?}"
    );
    assert!(
        shape
            .sections_shed
            .iter()
            .all(|label| [OLDER_MESSAGES_LABEL, INLINE_COPY_LABEL].contains(label)),
        "{shape:?}"
    );
    for turn in 0..20 {
        assert!(
            prompt.contains(&format!("mw-req-{turn} ")),
            "request {turn} kept"
        );
    }
    assert!(!shape.user_rows_omitted && !shape.messages_truncated);
    assert!(!prompt_leaves_a_gap(&shape, &context));
}

/// The same label when a user row went too: a gap.
#[test]
fn a_user_row_left_out_is_a_gap() {
    let body = json!({"messages": conversation(20, 1_500, 1_500)});
    let (context, prompt, shape) = render(&body, 4_000);
    assert!(
        (0..20).any(|turn| !prompt.contains(&format!("mw-req-{turn} "))),
        "positive control: a request left out"
    );
    assert!(shape.user_rows_omitted, "{shape:?}");
    assert!(prompt_leaves_a_gap(&shape, &context));
}

/// The hook's backstop: no gap when it says it dropped only assistant rows;
/// a gap when it dropped a user row or did not say.
#[test]
fn the_backstop_is_a_gap_unless_it_kept_every_user_row() {
    for (backstop, gap) in [
        (
            json!({"messages_dropped": 3, "user_messages_dropped": 0}),
            false,
        ),
        (
            json!({"messages_dropped": 3, "user_messages_dropped": 1}),
            true,
        ),
        (json!({"messages_dropped": 3}), true),
    ] {
        let mut body = json!({"messages": conversation(1, 10, 10)});
        body[HOOK_BACKSTOP_KEY] = backstop.clone();
        let (context, _, shape) = render(&body, 32_000);
        assert!(
            shape.sections_shed.contains(&HOOK_BACKSTOP_SHED_LABEL),
            "positive control: {shape:?}"
        );
        assert_eq!(prompt_leaves_a_gap(&shape, &context), gap, "{backstop}");
    }
}

/// A conversation row shown cut is a gap: one long message is cut to a fair
/// share instead of shedding the conversation (the renderer's own fixture
/// shape, `a_long_message_is_cut_instead_of_shedding_the_conversation`).
#[test]
fn a_cut_conversation_row_is_a_gap() {
    let config = config(4_000);
    let call = call("cargo fmt --check");
    let mut context = JudgeContext::from_request(&call, &config, Some(&json!({"messages": []})));
    context.recent_messages = vec![
        ConversationMessage {
            role: "developer".into(),
            content: "d".repeat(40_000),
            user_request: false,
            user_words: false,
        },
        ConversationMessage {
            role: "user".into(),
            content: "mw-fit-request: list the files".into(),
            user_request: true,
            user_words: false,
        },
        ConversationMessage {
            role: "tool".into(),
            content: "o".repeat(30_000),
            user_request: false,
            user_words: false,
        },
    ];
    let (prompt, shape) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert!(prompt.contains(MESSAGES_TRUNCATED_NOTE), "positive control");
    assert!(shape.messages_truncated, "{shape:?}");
    assert!(prompt_leaves_a_gap(&shape, &context));
}

/// Context sinks can hold facts found nowhere else, so shedding them is a
/// gap; with room for them there is none.
#[test]
fn shed_context_sinks_are_a_gap() {
    let body = json!({"messages": conversation(1, 10, 10)});
    for (budget, gap) in [(4_000, true), (32_000, false)] {
        let config = config(budget);
        let call = call("cargo fmt --check");
        let mut context = JudgeContext::from_request(&call, &config, Some(&body));
        context.context_sinks = vec![ContextSinkSummary {
            name: "workspace".into(),
            summary_placeholder: "[workspace facts]".into(),
            redacted_text: Some(format!("mw-sink {}", "s".repeat(30_000))),
        }];
        let (_, shape) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
        assert_eq!(
            shape.sections_shed.contains(&"context_sinks"),
            gap,
            "positive control at {budget}: {shape:?}"
        );
        assert_eq!(prompt_leaves_a_gap(&shape, &context), gap, "{budget}");
    }
}

/// The inline copy left out to fit repeats the Arguments, shown whole: a
/// proved duplicate, no gap.
#[test]
fn a_shed_inline_copy_of_whole_arguments_is_no_gap() {
    let command = format!(
        "python3 -I - '{}' <<'PY'\nimport sys\nprint('mw-inline-end')\nPY",
        "x".repeat(123_771)
    );
    let call = ToolCall {
        provider: "openai".into(),
        call_id: "call-inline-gap".into(),
        name: "exec_command".into(),
        arguments: json!({ "cmd": command }),
        index: Some(0),
    };
    let config = config(60_000);
    let context = JudgeContext::from_request(&call, &config, Some(&json!({"messages": []})));
    let (_, shape) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert_eq!(shape.sections_shed, [INLINE_COPY_LABEL], "positive control");
    assert!(!shape.judged_args_truncated);
    assert!(!prompt_leaves_a_gap(&shape, &context));
}
