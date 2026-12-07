//! Rows for reviewer's review of the budget-total change (#19410, 2026-11-18).
//! The invariant: under the same saved settings the judge is never shown less
//! than the old binary showed it. Rows marked "base" also pass on the old
//! binary (`359323af`); the others pin the new behaviour.

use serde_json::{Value, json};

use super::*;

/// A config whose judge has these settings and serde's defaults otherwise.
fn knob_config(judge_overrides: Value) -> ModelWardenConfig {
    let mut judge = json!({"provider_chain": []});
    if let (Some(base), Some(extra)) = (judge.as_object_mut(), judge_overrides.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    serde_json::from_value(json!({
        "version": "test",
        "heuristics_only": true,
        "judge": judge,
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .expect("test config parses")
}

fn call(provider: &str, name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: provider.into(),
        call_id: "call-review-row".into(),
        name: name.into(),
        arguments,
        index: Some(0),
    }
}

fn render(call: &ToolCall, context: &JudgeContext, config: &ModelWardenConfig) -> String {
    render_judge_prompt(call, &HeuristicVerdict::Allow, context, config).0
}

/// The longest run of back-to-back `unit` copies in `text`, in characters.
fn longest_run(text: &str, unit: &str) -> usize {
    let mut best = 0;
    let mut rest = text;
    while let Some(start) = rest.find(unit) {
        let mut end = start;
        while rest[end..].starts_with(unit) {
            end += unit.len();
        }
        best = best.max(end - start);
        rest = &rest[end..];
    }
    best
}

/// BLOCKER (base): a saved 4,000 budget, an interpreter source of 24,000
/// characters and a short user restriction. The old binary showed 8,000
/// characters of source and kept the restriction.
#[test]
fn saved_4000_interpreter_source_keeps_the_users_restriction() {
    let body = json!({"messages": [
        {"role": "user", "content": "mw-b1-restriction: never touch the prod database"},
        {"role": "assistant", "content": "mw-b1-reply: understood"}
    ]});
    let call = call("openai", "python", json!({"code": "x=1;".repeat(6_000)}));
    let config = knob_config(json!({
        "context_token_budget": 4000,
        "context_messages": 3,
        "script_inspection_lines": 200,
        "tool_part_truncation": 300
    }));
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let prompt = render(&call, &context, &config);
    assert!(prompt.contains("mw-b1-restriction: never touch the prod database"));
    let shown = longest_run(&prompt, "x=1;");
    assert!(shown >= 7_600, "{shown} characters of source shown");
}

/// BLOCKER (base): a saved `tool_part_truncation` of 50,000 showed a
/// 30,000-character command whole under a 4,000 budget.
#[test]
fn a_saved_50000_part_limit_shows_a_30000_character_command_whole() {
    let body = json!({"messages": [{"role": "user", "content": "mw-b2-request: run it"}]});
    let command = format!("echo {} mw-b2-command-end", "c".repeat(30_000));
    let call = call("anthropic", "bash", json!({ "command": command }));
    let config = knob_config(json!({
        "context_token_budget": 4000,
        "context_messages": 3,
        "tool_part_truncation": 50_000
    }));
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let (prompt, shape) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert!(prompt.contains("mw-b2-command-end"));
    assert!(!shape.judged_args_truncated);
}

/// BLOCKER (base): a call far over the budget and a conversation larger than a
/// quarter of it. The old layout showed 16,000 characters of the call and kept
/// the whole conversation; the new one may show more of the call, never less
/// of the conversation.
#[test]
fn a_call_far_over_the_budget_keeps_the_old_layouts_conversation() {
    let messages: Vec<_> = (0..30)
        .map(|n| json!({"role": "assistant", "content": format!("mw-b3-{n:02} {}", "r".repeat(3_000))}))
        .collect();
    let body = json!({ "messages": messages });
    let command = format!("cat <<'EOF' > gen.txt\n{}\nEOF", "g".repeat(600_000));
    let call = call("anthropic", "bash", json!({ "command": command }));
    let config = knob_config(json!({
        "context_token_budget": 32_000,
        "context_messages": 40,
        "tool_part_truncation": 300
    }));
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let prompt = render(&call, &context, &config);
    for n in 0..30 {
        assert!(
            prompt.contains(&format!("mw-b3-{n:02} ")),
            "message {n} kept"
        );
    }
    let shown = longest_run(&prompt, "g");
    assert!(shown >= 15_000, "{shown} of the call shown");
}

/// MAJOR 2 (base): a saved window of 10 keeps its messages before a referenced
/// file, as the old binary did: the file goes first.
#[test]
fn a_saved_window_keeps_its_old_priority_over_files() {
    let mut messages = vec![json!({"role": "user", "content": "mw-m2-request: refresh the cache"})];
    messages.push(
        json!({"role": "assistant", "content": format!("mw-m2-out-1 {}", "o".repeat(8_000))}),
    );
    for n in 2..10 {
        messages.push(json!({"role": "assistant", "content": format!("mw-m2-out-{n} short")}));
    }
    let body = json!({ "messages": messages });
    let call = call(
        "anthropic",
        "bash",
        json!({"command": "cargo build --release"}),
    );
    let config = knob_config(json!({
        "context_token_budget": 4000,
        "context_messages": 10,
        "tool_part_truncation": 300
    }));
    let mut context = JudgeContext::from_request(&call, &config, Some(&body));
    context.referenced_files.push(ReferencedFileSnippet {
        path: "src/cache.rs".into(),
        content: "f".repeat(8_000),
        truncated: false,
        shape: Default::default(),
    });
    let prompt = render(&call, &context, &config);
    assert!(prompt.contains("mw-m2-request: refresh the cache"));
    for n in 1..10 {
        assert!(
            prompt.contains(&format!("mw-m2-out-{n} ")),
            "message {n} kept"
        );
    }
}

/// MAJOR 2, the contested point (review #19415), at the owner's setting
/// (`context_messages` 0): the whole current turn is not protected. The turn
/// fits the budget alone, so every row is read; with a referenced file it does
/// not. The oldest rows of the turn go before the file; the newest 8 and the
/// user's request stay, and the file stays whole. On `2ddbeb20`, which kept
/// everything from the newest request on, the file was shed instead.
#[test]
fn rows_older_than_the_saved_window_go_before_files() {
    let mut messages = vec![json!({"role": "user", "content": "mw-cur-request: tidy the module"})];
    for n in 0..30 {
        messages.push(
            json!({"role": "assistant", "content": format!("mw-cur-{n:02} {}", "t".repeat(800))}),
        );
    }
    let body = json!({ "messages": messages });
    let call = call("anthropic", "bash", json!({"command": "cargo fmt"}));
    let config = knob_config(json!({
        "context_token_budget": 8000,
        "context_messages": 0,
        "tool_part_truncation": 0
    }));
    let mut context = JudgeContext::from_request(&call, &config, Some(&body));
    // Positive control: every row was read, so a missing row was shed by the
    // budget, not left out by a read window.
    assert_eq!(context.recent_messages.len(), 31);
    assert_eq!(context.messages_dropped_as_read, 0);
    context.referenced_files.push(ReferencedFileSnippet {
        path: "src/module.rs".into(),
        content: "f".repeat(8_000),
        truncated: false,
        shape: Default::default(),
    });
    let (prompt, shape) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert!(
        shape.sections_shed.contains(&"older_messages"),
        "the budget had to shed: {:?}",
        shape.sections_shed
    );
    assert!(
        !prompt.contains("mw-cur-00 "),
        "the oldest row of the turn goes first"
    );
    assert!(prompt.contains("mw-cur-request: tidy the module"));
    for n in 22..30 {
        assert!(
            prompt.contains(&format!("mw-cur-{n:02} ")),
            "newest-8 row {n} kept"
        );
    }
    assert!(prompt.contains(&"f".repeat(8_000)), "the file stays whole");
    assert!(
        !shape.sections_shed.contains(&"referenced_files"),
        "{:?}",
        shape.sections_shed
    );
}

/// The user's words are kept wherever they sit. A harness text part beside a
/// tool result counts as words on purpose: Claude Code carries a message the
/// user sends mid-turn inside such a part. The cost is that these rows are
/// shed with the rest of the conversation, not first.
#[test]
fn a_harness_text_part_beside_a_tool_result_counts_as_words() {
    let row = json!({"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "t1", "content": "x".repeat(2_000)},
        {"type": "text", "text": "<system-reminder>The user sent the following message: stop</system-reminder>"}
    ]});
    assert!(has_user_words(&row));
    assert!(!is_user_request(&row));
    let tool_only = json!({"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "t1", "content": "x".repeat(2_000)}
    ]});
    assert!(!has_user_words(&tool_only));
}

/// MAJOR 2 (new behaviour): a user row that also carries a tool result keeps
/// the user's words when older messages are shed.
#[test]
fn a_mixed_user_row_keeps_the_users_words() {
    let mut messages = vec![json!({"role": "user", "content": [
        {"type": "text", "text": "mw-mixed-words: never push to main"},
        {"type": "tool_result", "tool_use_id": "toolu_1", "content": "done"}
    ]})];
    for n in 0..30 {
        messages.push(
            json!({"role": "assistant", "content": format!("mw-mixed-{n} {}", "a".repeat(1_000))}),
        );
    }
    messages.push(json!({"role": "user", "content": "mw-mixed-final: now deploy"}));
    let body = json!({ "messages": messages });
    let call = call(
        "anthropic",
        "bash",
        json!({"command": "git push origin main"}),
    );
    let config = knob_config(json!({"context_token_budget": 4000, "context_messages": 0}));
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let prompt = render(&call, &context, &config);
    assert!(prompt.contains("mw-mixed-words: never push to main"));
    assert!(prompt.contains("mw-mixed-final: now deploy"));
}

/// MAJOR 3 (base): a routed row that masking shrinks must not push out an
/// earlier row that fits once masked.
#[test]
fn routed_masking_runs_before_the_budget_drops_a_row() {
    let mut messages = vec![
        json!({"role": "user", "content": "mw-m3-request: check the config"}),
        json!({"role": "assistant", "content": "mw-m3-early-note: config looks old"}),
    ];
    for n in 0..7 {
        messages.push(json!({"role": "assistant", "content": format!("mw-m3-row-{n} short")}));
    }
    messages.push(json!({"role": "assistant", "content": format!(
        "mw-m3-secret-row {{\"api_keys\": [\"{}\"]}}",
        "q".repeat(20_000)
    )}));
    let body = json!({ "messages": messages });
    let call = call("anthropic", "bash", json!({"command": "cat config.json"}));
    let config = knob_config(json!({"context_token_budget": 4000, "context_messages": 10}));
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let prompt = render(&call, &context, &config);
    assert!(!prompt.contains(&"q".repeat(1_000)), "the array is masked");
    assert!(prompt.contains("mw-m3-secret-row"));
    assert!(prompt.contains("mw-m3-early-note: config looks old"));
}

/// MAJOR 3 (new behaviour): messages dropped as read are reported, so the note
/// counts every older message that is not shown.
#[test]
fn messages_dropped_as_read_are_reported() {
    let mut messages = vec![json!({"role": "user", "content": "mw-turn-request: fix the build"})];
    for n in 0..2_000 {
        messages.push(
            json!({"role": "assistant", "content": format!("mw-step-{n} {}", "s".repeat(500))}),
        );
    }
    let body = json!({ "messages": messages });
    let config = knob_config(json!({}));
    let call = call("anthropic", "bash", json!({"command": "cargo build"}));
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let (prompt, shape) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    let kept = prompt.matches("mw-step-").count();
    let note = prompt
        .split_once(" older assistant and tool messages shed")
        .and_then(|(before, _)| before.rsplit_once('[').map(|(_, n)| n.to_string()))
        .and_then(|n| n.parse::<usize>().ok())
        .expect("the shed note is present");
    assert_eq!(note + kept, 2_000, "note {note}, kept {kept}");
    assert!(shape.sections_shed.contains(&"older_messages"));
}

/// MAJOR 3 measurement (run by hand with `--ignored --nocapture`): what masking
/// a whole routed conversation costs, so the budget can count masked sizes.
#[test]
#[ignore = "timing measurement for review #19410 MAJOR 3"]
fn masking_a_large_routed_conversation_costs() {
    let row = |n: usize| {
        format!(
            "mw-row-{n} cargo build output: Compiling foo v0.1.0 (/home/user/project/foo)\n\
             warning: unused variable `x` at src/lib.rs:{n}:9\n{}\n\
             export PATH=/usr/local/bin:$PATH; curl https://example.test/api?token=abc{n}\n",
            "error[E0308]: mismatched types in a long log line ".repeat(40)
        )
    };
    let texts: Vec<String> = (0..2_500).map(row).collect();
    let bytes: usize = texts.iter().map(String::len).sum();
    let config = knob_config(json!({}));
    let started = std::time::Instant::now();
    let masked =
        crate::judge_files::redact_all_for_judge(texts.iter().map(String::as_str), &config);
    let elapsed = started.elapsed();
    assert_eq!(masked.len(), texts.len());
    println!("masked {bytes} bytes in {} rows: {elapsed:?}", texts.len());
}

/// MINOR 5 (new behaviour): the estimate counts what the renderer adds to a
/// multi-line message, so the prompt stays within the budget.
#[test]
fn multi_line_messages_stay_within_the_budget() {
    let lines = "ab\n".repeat(1_500);
    let messages: Vec<_> = (0..4)
        .map(|n| json!({"role": "assistant", "content": format!("mw-lines-{n}\n{lines}")}))
        .collect();
    let body = json!({ "messages": messages });
    let call = call("anthropic", "bash", json!({"command": "ls"}));
    let config = knob_config(json!({"context_token_budget": 4000, "context_messages": 0}));
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let prompt = render(&call, &context, &config);
    assert!(
        prompt.len() <= 4_000 * CHARS_PER_TOKEN + 1_024,
        "{} bytes",
        prompt.len()
    );
}
