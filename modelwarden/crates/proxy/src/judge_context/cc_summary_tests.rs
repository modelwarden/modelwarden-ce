//! Ask `8efca5bf` (2026-11-09, reviewer's session; review #13278, Ledger #13279):
//! after Claude Code compacts a session it sends the summary as a `user`
//! message that starts with a fixed header, and the judge read that summary as
//! "the user's latest message", taking its last "next step" as the whole scope
//! of what the user allowed. The header is Claude Code's own text (client
//! 2.1.319, both the summary and the Remote Control variant), so it joins pi's
//! surveyed summary prefixes: the summary stays visible as context, labelled,
//! and never takes the newest-request marker. The same labeller serves the
//! routed body and the hook gateway's messages.

use serde_json::{Value, json};

use super::{JudgeContext, build_judge_prompt, recent_messages_from_request};
use mw_core::config::ModelWardenConfig;
use mw_core::types::{HeuristicVerdict, ToolCall};

const CC_HEADER: &str = "This session is being continued from a previous conversation that ran out of context. The summary below covers the earlier portion of the conversation.";
const CC_REMOTE_HEADER: &str = "This session is being continued from a previous conversation that ran out of context. The summary of that conversation is not included here.";
const SUMMARY_BODY: &str = "Summary:\n1. Primary request: mwfp-orig-task\n9. Optional next step: mwfp-one-line-fix, then stop on a new denial.";
const NEXT_WORDS: &str = "mwfp-go: write the red pins next";

fn config() -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "test",
        "heuristics_only": true,
        "judge": {"provider_chain": []},
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .unwrap()
}

fn tool_call() -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "cc-summary".into(),
        name: "Bash".into(),
        arguments: json!({"command": "cat X"}),
        index: None,
    }
}

fn tool_round(round: usize) -> Vec<Value> {
    vec![
        json!({
            "role": "assistant",
            "content": null,
            "tool_calls": [{
                "id": format!("call_{round}"),
                "type": "function",
                "function": {"name": "bash", "arguments": "{\"command\":\"cat X\"}"},
            }],
        }),
        json!({
            "role": "tool",
            "tool_call_id": format!("call_{round}"),
            "content": format!("output {round}"),
        }),
    ]
}

/// A body whose first `user` message is the summary under `header`, then two
/// tool rounds, then `after` (when given) as the user's own next message.
fn body(header: &str, after: Option<&str>) -> Value {
    let mut messages = vec![
        json!({"role": "system", "content": "You are Claude Code."}),
        json!({"role": "user", "content": format!("{header}\n\n{SUMMARY_BODY}")}),
    ];
    for round in 0..2 {
        messages.extend(tool_round(round));
    }
    if let Some(after) = after {
        messages.push(json!({"role": "user", "content": after}));
        messages.extend(tool_round(2));
    }
    json!({ "messages": messages })
}

fn prompt(body: &Value) -> String {
    let config = config();
    let mut context = JudgeContext::empty(&config);
    context.recent_messages = recent_messages_from_request(body, 32);
    context.mark_newest_request = true;
    build_judge_prompt(&tool_call(), &HeuristicVerdict::Allow, &context, &config)
}

fn marked_line(prompt: &str) -> Option<&str> {
    let lines: Vec<&str> = prompt.lines().collect();
    let at = lines
        .iter()
        .position(|line| *line == "[newest user request]")?;
    lines.get(at + 1).copied()
}

#[test]
fn a_claude_code_continuation_summary_is_labelled_and_never_marked() {
    for header in [CC_HEADER, CC_REMOTE_HEADER] {
        let prompt = prompt(&body(header, None));
        assert!(
            marked_line(&prompt).is_none(),
            "a continuation summary is not the user's request\n{prompt}"
        );
        assert!(
            prompt.contains("[compacted conversation summary, not the user's words] "),
            "the summary is labelled, not dropped\n{prompt}"
        );
        assert!(
            prompt.contains("mwfp-one-line-fix"),
            "and its text stays visible as context\n{prompt}"
        );
    }
}

#[test]
fn the_users_own_words_after_the_summary_keep_the_marker() {
    let prompt = prompt(&body(CC_HEADER, Some(NEXT_WORDS)));
    assert!(
        marked_line(&prompt).is_some_and(|line| line.contains(NEXT_WORDS)),
        "the user's own next words are the newest request\n{prompt}"
    );
    assert!(
        prompt.contains("[compacted conversation summary, not the user's words] "),
        "{prompt}"
    );
}

/// Ledger #13287: the summary quotes the user's earlier words, an approval
/// among them. Inside the one labelled turn it is the summary's text, never a
/// separate user message and never the marked request.
#[test]
fn an_approval_quoted_inside_the_summary_is_not_a_request() {
    let summary = format!(
        "{CC_HEADER}\n\nAll user messages:\n- \"mwfp-approval: yes, go ahead and run it\"\n{SUMMARY_BODY}"
    );
    let body = json!({"messages": [
        {"role": "system", "content": "You are Claude Code."},
        {"role": "user", "content": summary},
    ]});
    let prompt = prompt(&body);
    assert!(marked_line(&prompt).is_none(), "{prompt}");
    let labelled = prompt
        .lines()
        .position(|line| line.contains("[compacted conversation summary, not the user's words] "))
        .expect("the summary is labelled");
    let approval = prompt
        .lines()
        .position(|line| line.contains("mwfp-approval"))
        .expect("the quoted approval stays visible");
    assert!(
        approval > labelled,
        "the quoted approval sits inside the labelled summary\n{prompt}"
    );
}

/// review #13304 (c): Claude Code sends consecutive user turns as one message
/// with several text blocks. The summary block alone is labelled; the user's
/// own typed prompt after it, in the same message, is the newest request, with
/// or without a reminder block in front of the summary.
#[test]
fn only_the_summary_block_is_labelled_and_the_typed_prompt_keeps_the_marker() {
    let reminder =
        json!({"type": "text", "text": "<system-reminder>mwfp-reminder</system-reminder>"});
    let summary = json!({"type": "text", "text": format!("{CC_HEADER}\n\n{SUMMARY_BODY}")});
    let typed = json!({"type": "text", "text": NEXT_WORDS});
    for blocks in [
        vec![reminder.clone(), summary.clone(), typed.clone()],
        vec![summary.clone(), typed.clone()],
    ] {
        let body = json!({"messages": [
            {"role": "user", "content": blocks},
        ]});
        let prompt = prompt(&body);
        assert!(
            marked_line(&prompt).is_some_and(|line| line.contains(NEXT_WORDS)),
            "the typed prompt is the newest request\n{prompt}"
        );
        assert!(
            prompt.contains("[compacted conversation summary, not the user's words] "),
            "the summary block is labelled\n{prompt}"
        );
        assert!(prompt.contains("mwfp-one-line-fix"), "{prompt}");
    }
}

/// The client's continuation instruction in its own block after the summary
/// stays with the labelled summary; it is never the newest request.
#[test]
fn the_continuation_instruction_block_stays_with_the_summary() {
    let summary = json!({"type": "text", "text": format!("{CC_HEADER}\n\n{SUMMARY_BODY}")});
    let instruction = json!({"type": "text", "text": "Continue the conversation from where it left off without asking the user any further questions. mwfp-instruction"});
    let typed = json!({"type": "text", "text": NEXT_WORDS});
    let alone = json!({"messages": [
        {"role": "user", "content": [summary.clone(), instruction.clone()]},
    ]});
    let prompt_alone = prompt(&alone);
    assert!(
        marked_line(&prompt_alone).is_none(),
        "the instruction is not a request\n{prompt_alone}"
    );
    assert!(prompt_alone.contains("mwfp-instruction"), "{prompt_alone}");
    let with_typed = json!({"messages": [
        {"role": "user", "content": [summary, instruction, typed]},
    ]});
    let prompt_typed = prompt(&with_typed);
    let marked = marked_line(&prompt_typed).unwrap_or_default();
    assert!(
        marked.contains(NEXT_WORDS) && !marked.contains("mwfp-instruction"),
        "{prompt_typed}"
    );
}

/// N11 kept: a summary header after the user's own block (pasted or attached
/// text) labels nothing, and the user's message stays the request.
#[test]
fn a_header_after_the_users_own_block_labels_nothing() {
    let body = json!({"messages": [
        {"role": "user", "content": [
            {"type": "text", "text": NEXT_WORDS},
            {"type": "text", "text": format!("{CC_HEADER}\n\n{SUMMARY_BODY}")},
        ]},
    ]});
    let prompt = prompt(&body);
    assert!(
        marked_line(&prompt).is_some_and(|line| line.contains(NEXT_WORDS)),
        "{prompt}"
    );
    assert!(
        !prompt.contains("[compacted conversation summary, not the user's words] "),
        "{prompt}"
    );
}

/// Start-anchored: a user who quotes the header inside a sentence is still the
/// user, and keeps the marker.
#[test]
fn a_user_quoting_the_header_mid_sentence_is_still_the_user() {
    let words = format!("mwfp-quote: what does \"{CC_HEADER}\" mean?");
    let body = json!({"messages": [
        {"role": "system", "content": "You are Claude Code."},
        {"role": "user", "content": words},
    ]});
    let prompt = prompt(&body);
    assert!(
        marked_line(&prompt).is_some_and(|line| line.contains("mwfp-quote")),
        "{prompt}"
    );
}

fn prompt_in_window(body: &Value, window: u32) -> String {
    let config = config();
    let mut context = JudgeContext::empty(&config);
    context.recent_messages = recent_messages_from_request(body, window);
    context.mark_newest_request = true;
    build_judge_prompt(&tool_call(), &HeuristicVerdict::Allow, &context, &config)
}

/// review #13349: Claude Code's auto-compaction sends `[reminder…, summary(,
/// continue)]` with no typed prompt after it. The reminder blocks split off
/// the summary are harness text, never the user's words: inside the window or
/// out of it, they take neither an earlier-request slot nor the marker, and
/// they stay visible, inside the labelled summary.
#[test]
fn the_reminders_before_a_summary_are_never_a_request() {
    let reminder =
        json!({"type": "text", "text": "<system-reminder>mwfp-reminder</system-reminder>"});
    let summary = json!({"type": "text", "text": format!("{CC_HEADER}\n\n{SUMMARY_BODY}")});
    let instruction = json!({"type": "text", "text": "Continue the conversation from where it left off without asking the user any further questions."});
    for blocks in [
        vec![reminder.clone(), summary.clone()],
        vec![reminder.clone(), summary.clone(), instruction.clone()],
    ] {
        for earlier in [false, true] {
            let mut messages = vec![json!({"role": "system", "content": "You are Claude Code."})];
            if earlier {
                messages.push(
                    json!({"role": "user", "content": "mwfp-earlier-request: fix the parser"}),
                );
                messages.extend(tool_round(9));
            }
            messages.push(json!({"role": "user", "content": blocks.clone()}));
            for round in 0..4 {
                messages.extend(tool_round(round));
            }
            let body = json!({ "messages": messages });
            for window in [4, 32] {
                let recent = recent_messages_from_request(&body, window);
                assert!(
                    !recent
                        .iter()
                        .any(|message| message.user_request
                            && message.content.contains("mwfp-reminder")),
                    "window {window}, earlier {earlier}: {recent:?}"
                );
                let prompt = prompt_in_window(&body, window);
                assert!(
                    marked_line(&prompt).is_none_or(|line| !line.contains("mwfp-reminder")),
                    "window {window}, earlier {earlier}\n{prompt}"
                );
                if !earlier {
                    assert!(marked_line(&prompt).is_none(), "window {window}\n{prompt}");
                } else {
                    assert!(
                        prompt.contains("mwfp-earlier-request"),
                        "window {window}\n{prompt}"
                    );
                }
                assert!(
                    prompt.contains("mwfp-reminder"),
                    "window {window}\n{prompt}"
                );
                assert!(
                    prompt.contains("[compacted conversation summary, not the user's words] "),
                    "window {window}\n{prompt}"
                );
            }
        }
    }
}
