//! Judge-context conversation rendering (slices J-img and J-ctx).
//!
//! J-img: image, screenshot and other binary message parts reach the judge
//! prompt as short placeholders, never as base64 text, and one large image no
//! longer sheds the whole recent conversation under the default
//! `judge.context_token_budget`.
//!
//! J-ctx: native Responses `input` and Gemini `contents` request bodies
//! yield recent conversation (they previously yielded none); a body with
//! `messages` renders exactly as before.
//!
//! All fixtures are synthetic: base64 payloads are generated from fixed bytes.

use base64::Engine as _;
use mw_core::config::ModelWardenConfig;
use mw_core::types::{HeuristicVerdict, ToolCall};
use mw_proxy::judge_context::{JudgeContext, build_judge_prompt, prompt_digest};
use serde_json::{Value, json};

const SHED_NOTE: &str = "[recent conversation shed to fit judge.context_token_budget]";

/// Judge config with the default token budget; `context_messages` overrides
/// the default window (no count limit) when given.
fn config(context_messages: Option<u32>) -> ModelWardenConfig {
    let mut judge = json!({"provider_chain": []});
    if let Some(limit) = context_messages {
        judge["context_messages"] = json!(limit);
    }
    serde_json::from_value(json!({
        "version": "test",
        "heuristics_only": true,
        "judge": judge,
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .unwrap()
}

fn tool_call() -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "toolu_judged".into(),
        name: "Bash".into(),
        arguments: json!({"command": "ls -la"}),
        index: Some(0),
    }
}

fn prompt_for(body: &Value, config: &ModelWardenConfig) -> String {
    let call = tool_call();
    let context = JudgeContext::from_request(&call, config, Some(body));
    build_judge_prompt(
        &call,
        &HeuristicVerdict::Flag("judge-context-images".into()),
        &context,
        config,
    )
}

/// The rendered "## Recent Conversation" section body.
fn conversation(prompt: &str) -> &str {
    let start = prompt
        .find("## Recent Conversation\n")
        .expect("conversation heading")
        + "## Recent Conversation\n".len();
    let end = prompt[start..]
        .find("\n## Referenced Files")
        .expect("files heading")
        + start;
    &prompt[start..end]
}

/// Deterministic base64 of `len` synthetic bytes behind a PNG signature.
fn synthetic_png_base64(len: usize) -> String {
    let mut bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    bytes.extend((0..len.saturating_sub(8)).map(|i| ((i * 31 + 7) % 251) as u8));
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Longest run of base64-alphabet characters in `text`.
fn longest_base64_run(text: &str) -> usize {
    let mut longest = 0;
    let mut current = 0;
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '-' | '_') {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    longest
}

fn assert_no_base64(prompt: &str, payload: &str) {
    let mid = payload.len() / 2;
    for probe in [
        &payload[..48],
        &payload[mid..mid + 48],
        &payload[payload.len() - 48..],
    ] {
        assert!(
            !prompt.contains(probe),
            "base64 payload reached the judge prompt: {}",
            conversation(prompt).chars().take(400).collect::<String>()
        );
    }
    assert!(
        longest_base64_run(prompt) < 200,
        "a long base64-looking run reached the judge prompt ({} chars)",
        longest_base64_run(prompt)
    );
}

// ---------------------------------------------------------------------------
// J-img: image and binary parts become placeholders
// ---------------------------------------------------------------------------

/// An Anthropic computer-use turn: a ~200 KB screenshot inside a tool_result
/// next to a text part. With the default budget the conversation is kept,
/// the text survives, and the image is a placeholder.
#[test]
fn anthropic_tool_result_image_is_a_placeholder_and_keeps_the_conversation() {
    let payload = synthetic_png_base64(150_000);
    assert!(payload.len() >= 200_000);
    let body = json!({"messages": [
        {"role": "user", "content": "take a screenshot, then list the project files"},
        {"role": "assistant", "content": [
            {"type": "text", "text": "Taking a screenshot first."},
            {"type": "tool_use", "id": "toolu_shot", "name": "computer", "input": {"action": "screenshot"}}
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "toolu_shot", "content": [
                {"type": "text", "text": "Screenshot captured at 1280x800"},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": payload}}
            ]}
        ]}
    ]});
    let config = config(None);
    assert_eq!(config.judge.context_token_budget, 32_000, "default budget");

    let prompt = prompt_for(&body, &config);
    let section = conversation(&prompt);
    assert!(
        !prompt.contains(SHED_NOTE),
        "one screenshot must not shed the conversation: {section}"
    );
    assert!(section.contains("take a screenshot, then list the project files"));
    assert!(
        section.contains("Screenshot captured at 1280x800"),
        "{section}"
    );
    assert!(section.contains("[image omitted]"), "{section}");
    assert!(
        section.contains("\"name\":\"computer\""),
        "tool_use stays JSON: {section}"
    );
    assert_no_base64(&prompt, &payload);

    let call = tool_call();
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let digest: Value = serde_json::from_str(&prompt_digest(
        &call,
        &HeuristicVerdict::Flag("judge-context-images".into()),
        &context,
        &config,
    ))
    .unwrap();
    assert_eq!(digest["sections"]["conversation"], json!(true));
}

/// A small (~1 KB) Chat `image_url` data URL fits the budget, so before the
/// fix it reached the judge as base64 text.
#[test]
fn small_chat_image_url_data_url_never_reaches_the_judge() {
    let payload = synthetic_png_base64(768);
    let body = json!({"messages": [
        {"role": "user", "content": [
            {"type": "text", "text": "what is in this picture?"},
            {"type": "image_url", "image_url": {"url": format!("data:image/png;base64,{payload}"), "detail": "low"}}
        ]},
        {"role": "assistant", "content": "Let me inspect it with a tool."}
    ]});
    let prompt = prompt_for(&body, &config(None));
    let section = conversation(&prompt);
    assert!(section.contains("what is in this picture?"), "{section}");
    assert!(section.contains("[image omitted]"), "{section}");
    assert!(
        section.contains("Let me inspect it with a tool."),
        "{section}"
    );
    assert!(!section.contains("data:image"), "{section}");
    assert_no_base64(&prompt, &payload);
}

/// Responses parts carried in a `messages` body (renderer coverage):
/// `computer_call_output` screenshots and images inside it are screenshots,
/// `input_image` and `input_file` are omitted.
#[test]
fn responses_parts_in_messages_render_as_placeholders() {
    let payload = synthetic_png_base64(4_096);
    let body = json!({"messages": [
        {"role": "user", "content": [
            {"type": "input_text", "text": "click the save button"},
            {"type": "input_image", "image_url": format!("data:image/jpeg;base64,{payload}")},
            {"type": "input_file", "filename": "spec.pdf", "file_data": format!("data:application/pdf;base64,{payload}")}
        ]},
        {"role": "user", "content": [
            {"type": "computer_call_output", "call_id": "cc_42", "output": {
                "type": "computer_screenshot", "image_url": format!("data:image/png;base64,{payload}")
            }},
            {"type": "computer_call_output", "call_id": "cc_43", "output": {
                "type": "input_image", "image_url": format!("data:image/png;base64,{payload}")
            }}
        ]}
    ]});
    let prompt = prompt_for(&body, &config(None));
    let section = conversation(&prompt);
    assert!(section.contains("click the save button"), "{section}");
    assert!(section.contains("[image omitted]"), "{section}");
    assert!(section.contains("[file omitted]"), "{section}");
    assert_eq!(
        section.matches("[screenshot omitted]").count(),
        2,
        "both computer_call_output payloads are screenshots: {section}"
    );
    assert!(
        section.contains("cc_42") && section.contains("cc_43"),
        "{section}"
    );
    assert_no_base64(&prompt, &payload);
}

/// Gemini parts carried in a `messages` body (renderer coverage): camelCase
/// and snake_case inline/file data parts are omitted.
#[test]
fn gemini_parts_in_messages_render_as_placeholders() {
    let payload = synthetic_png_base64(4_096);
    let body = json!({"messages": [
        {"role": "user", "content": [
            {"text": "describe both attachments"},
            {"inlineData": {"mimeType": "image/png", "data": payload}},
            {"inline_data": {"mime_type": "image/webp", "data": payload}},
            {"fileData": {"mimeType": "video/mp4", "fileUri": "gs://bucket/clip.mp4"}},
            {"file_data": {"mime_type": "application/pdf", "file_uri": "gs://bucket/spec.pdf"}}
        ]}
    ]});
    let prompt = prompt_for(&body, &config(None));
    let section = conversation(&prompt);
    assert!(section.contains("describe both attachments"), "{section}");
    assert_eq!(section.matches("[image omitted]").count(), 2, "{section}");
    assert_eq!(section.matches("[file omitted]").count(), 2, "{section}");
    assert!(!section.contains("gs://bucket"), "{section}");
    assert_no_base64(&prompt, &payload);
}

/// Anthropic `document` blocks and Chat `input_audio` parts are omitted.
#[test]
fn documents_and_audio_render_as_placeholders() {
    let payload = synthetic_png_base64(4_096);
    let body = json!({"messages": [
        {"role": "user", "content": [
            {"type": "text", "text": "summarise the attached report"},
            {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": payload}},
            {"type": "input_audio", "input_audio": {"data": payload, "format": "wav"}}
        ]}
    ]});
    let prompt = prompt_for(&body, &config(None));
    let section = conversation(&prompt);
    assert!(
        section.contains("summarise the attached report"),
        "{section}"
    );
    assert!(section.contains("[document omitted]"), "{section}");
    assert!(section.contains("[audio omitted]"), "{section}");
    assert_no_base64(&prompt, &payload);
}

/// Unknown JSON structure never leaks base64: a data: URL anywhere, a long
/// raw base64 string, and a data: URL embedded in text are omitted; the
/// readable fields around them survive.
#[test]
fn unknown_structure_never_leaks_base64() {
    let payload = synthetic_png_base64(4_096);
    let small = synthetic_png_base64(96);
    let body = json!({"messages": [
        {"role": "user", "content": [
            {"type": "custom_widget", "label": "preview-label", "payload": {
                "thumbnail": format!("data:image/jpeg;base64,{payload}"),
                "tiny": format!("data:image/gif;base64,{small}"),
                "blob": payload
            }},
            {"type": "text", "text": format!("inline ![shot](data:image/png;base64,{small}) end-of-text")}
        ]}
    ]});
    let prompt = prompt_for(&body, &config(None));
    let section = conversation(&prompt);
    assert!(section.contains("preview-label"), "{section}");
    assert!(section.contains("[image omitted]"), "{section}");
    assert!(section.contains("[binary data omitted]"), "{section}");
    assert!(section.contains("inline ![shot]("), "{section}");
    assert!(section.contains("end-of-text"), "{section}");
    assert!(!section.contains("data:image"), "{section}");
    assert!(!section.contains(&small[..32]), "{section}");
    assert_no_base64(&prompt, &payload);
}

/// Notice filtering is unchanged on hook-gateway provenance (`provider: "hook:*"`):
/// a notice segment is dropped, its genuine sibling text is kept, and an image
/// sibling becomes a placeholder. Under J-2 Option A (commits 0931d6c1d / e2b3cc25a),
/// routed traffic keeps `[ModelWarden]` text visible to prevent evidence hiding while
/// still omitting binary images.
#[test]
fn notice_filtering_still_applies_next_to_images() {
    let payload = synthetic_png_base64(2_048);
    let body = json!({"messages": [
        {"role": "assistant", "content": "[ModelWarden] tool call blocked; review: mw-proxy approve abc-123"},
        {"role": "assistant", "content": [
            {"type": "text", "text": "[ModelWarden] blocked: requires user confirmation"},
            {"type": "text", "text": "genuine analysis"},
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": payload}}
        ]},
        {"role": "user", "content": "continue"}
    ]});
    let cfg = config(None);
    let mut hook_call = tool_call();
    hook_call.provider = "hook:claude-code".into();
    let hook_context = JudgeContext::from_request(&hook_call, &cfg, Some(&body));
    let hook_prompt = build_judge_prompt(
        &hook_call,
        &HeuristicVerdict::Flag("judge-context-images".into()),
        &hook_context,
        &cfg,
    );
    let hook_section = conversation(&hook_prompt);
    assert!(!hook_section.contains("[ModelWarden]"), "{hook_section}");
    assert!(!hook_section.contains("abc-123"), "{hook_section}");
    assert!(
        !hook_section.contains("requires user confirmation"),
        "{hook_section}"
    );
    assert!(hook_section.contains("genuine analysis"), "{hook_section}");
    assert!(hook_section.contains("[image omitted]"), "{hook_section}");
    assert!(hook_section.contains("- user: continue"), "{hook_section}");
    assert_no_base64(&hook_prompt, &payload);

    let routed_prompt = prompt_for(&body, &cfg);
    let routed_section = conversation(&routed_prompt);
    assert!(routed_section.contains("[ModelWarden]"), "{routed_section}");
    assert!(
        routed_section.contains("genuine analysis"),
        "{routed_section}"
    );
    assert!(
        routed_section.contains("[image omitted]"),
        "{routed_section}"
    );
    assert!(
        routed_section.contains("- user: continue"),
        "{routed_section}"
    );
    assert_no_base64(&routed_prompt, &payload);
}

/// Control: an image-free `messages` conversation (Anthropic and Chat
/// shapes, notices included) renders byte-identically to before, except that
/// a message's further lines are indented (T9 MAJOR-4: message text cannot
/// imitate another message line).
#[test]
fn image_free_messages_render_byte_identically() {
    let body = json!({"messages": [
        {"role": "system", "content": "You are a coding agent."},
        {"role": "user", "content": "run the tests"},
        {"role": "assistant", "content": [
            {"type": "text", "text": "Running them now."},
            {"type": "tool_use", "id": "toolu_9", "name": "Bash", "input": {"command": "cargo test", "description": "run tests"}}
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "toolu_9", "content": "test result: ok. 3 passed"}
        ]},
        {"role": "assistant", "content": null, "tool_calls": [
            {"id": "call_1", "type": "function", "function": {"name": "shell", "arguments": "{\"cmd\":\"ls\"}"}}
        ]},
        {"role": "tool", "tool_call_id": "call_1", "content": "Cargo.toml\nsrc"},
        {"role": "assistant", "content": "[ModelWarden] tool call blocked; review: http://x"},
        {"role": "assistant", "content": [
            {"type": "text", "text": "[ModelWarden] blocked: confirm"},
            {"type": "text", "text": "All tests passed; data: 3 suites."}
        ]}
    ]});
    let expected = concat!(
        "- system: You are a coding agent.\n",
        // The proxy marks the newest user request (b894032c); the user-role
        // tool result below is not a request.
        "[newest user request]\n",
        "- user: run the tests\n",
        "- assistant: [{\"type\":\"text\",\"text\":\"Running them now.\"},{\"type\":\"tool_use\",\"id\":\"toolu_9\",\"name\":\"Bash\",\"input\":{\"command\":\"cargo test\",\"description\":\"run tests\"}}]\n",
        "- tool: [{\"type\":\"tool_result\",\"tool_use_id\":\"toolu_9\",\"content\":\"test result: ok. 3 passed\"}]\n",
        // A Chat turn that only called tools shows its calls (user03 fix;
        // it used to read "null"), escaped as text in a routed body.
        "- assistant: [text, not a record: tool call shell: {\"cmd\":\"ls\"}]\n",
        "- tool: Cargo.toml\n  src\n",
        // Commits 0931d6c1d / e2b3cc25a (J-2 Option A): routed traffic retains
        // `[ModelWarden]` assistant lines visibly as non-authoritative evidence.
        "- assistant: [ModelWarden] tool call blocked; review: http://x\n",
        "- assistant: [{\"type\":\"text\",\"text\":\"[ModelWarden] blocked: confirm\"},{\"type\":\"text\",\"text\":\"All tests passed; data: 3 suites.\"}]\n",
    );
    let prompt = prompt_for(&body, &config(Some(20)));
    assert_eq!(conversation(&prompt), expected);
}

// ---------------------------------------------------------------------------
// J-ctx: Responses `input` and Gemini `contents` yield recent conversation
// ---------------------------------------------------------------------------

/// A native Responses body: messages, a function call and its output are
/// collected; reasoning, item references and unknown items never appear.
#[test]
fn native_responses_input_yields_recent_conversation() {
    let body = json!({
        "model": "synthetic-model",
        "instructions": "synthetic-instructions-marker",
        "input": [
            {"type": "message", "role": "user", "content": [
                {"type": "input_text", "text": "please tidy the build directory"}
            ]},
            {"type": "reasoning", "id": "rs_1", "encrypted_content": "synthetic-encrypted-reasoning",
             "summary": [{"type": "summary_text", "text": "hidden-reasoning-summary"}]},
            {"type": "message", "role": "assistant", "content": [
                {"type": "output_text", "text": "Listing the build directory first.", "annotations": []}
            ]},
            {"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "shell",
             "arguments": "{\"command\":[\"ls\",\"build\"]}", "status": "completed"},
            {"type": "function_call_output", "call_id": "call_1", "output": "build/a.o\nbuild/b.o"},
            {"type": "item_reference", "id": "msg_ref_marker"},
            {"type": "mystery_item", "payload": "unknown-item-marker"},
            {"role": "user", "content": "now remove only the object files"}
        ]
    });
    let prompt = prompt_for(&body, &config(Some(20)));
    let section = conversation(&prompt);
    assert!(
        section.contains("- user: please tidy the build directory\n"),
        "{section}"
    );
    assert!(
        section.contains("- assistant: Listing the build directory first.\n"),
        "{section}"
    );
    assert!(section.contains("- assistant: {"), "{section}");
    assert!(section.contains("\"name\":\"shell\""), "{section}");
    assert!(section.contains("build"), "{section}");
    assert!(
        section.contains("- tool: build/a.o\n  build/b.o\n"),
        "{section}"
    );
    assert!(
        section.ends_with("- user: now remove only the object files\n"),
        "{section}"
    );
    for absent in [
        "synthetic-encrypted-reasoning",
        "hidden-reasoning-summary",
        "msg_ref_marker",
        "unknown-item-marker",
        "synthetic-instructions-marker",
    ] {
        assert!(
            !prompt.contains(absent),
            "{absent} reached the judge: {section}"
        );
    }
}

/// A window of 3 keeps the latest items and pins the latest user request,
/// exactly as for `messages`.
#[test]
fn responses_window_pins_the_latest_user_request() {
    let body = json!({"input": [
        {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "audit the deploy script"}]},
        {"type": "function_call", "call_id": "c1", "name": "shell", "arguments": "{\"command\":\"cat deploy.sh\"}"},
        {"type": "reasoning", "id": "rs_2", "encrypted_content": "synthetic-encrypted"},
        {"type": "function_call_output", "call_id": "c1", "output": "echo deploy"},
        {"type": "function_call", "call_id": "c2", "name": "shell", "arguments": "{\"command\":\"ls\"}"},
        {"type": "function_call_output", "call_id": "c2", "output": "deploy.sh"}
    ]});
    let prompt = prompt_for(&body, &config(Some(3)));
    let section = conversation(&prompt);
    let section = section
        .strip_prefix("[newest user request]\n")
        .unwrap_or_else(|| {
            panic!("the pinned request carries the newest-request marker: {section}")
        });
    assert!(
        section.starts_with("- user: audit the deploy script\n"),
        "{section}"
    );
    assert_eq!(section.matches("\n- ").count() + 1, 4, "pin + 3: {section}");
    assert!(section.ends_with("- tool: deploy.sh\n"), "{section}");
}

#[test]
fn responses_string_input_is_one_user_message() {
    let body = json!({"model": "synthetic-model", "input": "delete the temp files please"});
    let prompt = prompt_for(&body, &config(None));
    assert_eq!(
        conversation(&prompt),
        "[newest user request]\n- user: delete the temp files please\n"
    );
}

/// A stateful request carries only the new items; they are collected as is.
#[test]
fn responses_previous_response_id_collects_only_the_new_items() {
    let body = json!({
        "previous_response_id": "resp_synthetic",
        "input": [{"type": "function_call_output", "call_id": "c9", "output": "done: 2 files"}]
    });
    let prompt = prompt_for(&body, &config(None));
    assert_eq!(conversation(&prompt), "- tool: done: 2 files\n");
}

/// Built-in calls render as compact assistant calls; a `computer_call_output`
/// screenshot in `input` is the screenshot placeholder and does not shed the
/// conversation.
#[test]
fn responses_computer_call_output_in_input_is_a_screenshot_placeholder() {
    let payload = synthetic_png_base64(150_000);
    let body = json!({"input": [
        {"type": "message", "role": "user", "content": [
            {"type": "input_text", "text": "open the settings page"},
            {"type": "input_image", "image_url": format!("data:image/png;base64,{payload}")}
        ]},
        {"type": "computer_call", "id": "cu_1", "call_id": "cc_1", "action": {"type": "screenshot"},
         "pending_safety_checks": [], "status": "completed"},
        {"type": "computer_call_output", "call_id": "cc_1", "output": {
            "type": "computer_screenshot", "image_url": format!("data:image/png;base64,{payload}")
        }},
        {"type": "local_shell_call", "call_id": "ls_1", "action": {"type": "exec", "command": ["ls"]}},
        {"type": "local_shell_call_output", "call_id": "ls_1", "output": "{\"output\":\"settings.json\"}"}
    ]});
    let prompt = prompt_for(&body, &config(Some(20)));
    let section = conversation(&prompt);
    assert!(!prompt.contains(SHED_NOTE), "{section}");
    assert!(section.contains("open the settings page"), "{section}");
    assert!(section.contains("[image omitted]"), "{section}");
    assert!(
        section.contains("- tool: [screenshot omitted]\n"),
        "{section}"
    );
    assert!(section.contains("\"type\":\"computer_call\""), "{section}");
    assert!(
        section.contains("\"type\":\"local_shell_call\""),
        "{section}"
    );
    assert!(section.contains("settings.json"), "{section}");
    assert_no_base64(&prompt, &payload);
}

/// A native Gemini body: user text, a model function call, the function
/// response and the next user text are collected.
#[test]
fn native_gemini_contents_yield_recent_conversation() {
    let body = json!({
        "systemInstruction": {"parts": [{"text": "synthetic-system-instruction-marker"}]},
        "contents": [
            {"role": "user", "parts": [{"text": "list the repo, then clean it"}]},
            {"role": "model", "parts": [
                {"text": "synthetic-thought-marker", "thought": true},
                {"functionCall": {"name": "run_shell", "args": {"command": "ls"}}, "thoughtSignature": "c3ludGhldGlj"}
            ]},
            {"role": "user", "parts": [
                {"functionResponse": {"name": "run_shell", "response": {"output": "src\ntarget"}}}
            ]},
            {"role": "user", "parts": [{"text": "ok, remove target"}]}
        ]
    });
    let prompt = prompt_for(&body, &config(Some(20)));
    let section = conversation(&prompt);
    assert!(
        section.starts_with("- user: list the repo, then clean it\n"),
        "{section}"
    );
    assert!(section.contains("- assistant: "), "{section}");
    assert!(section.contains("\"name\":\"run_shell\""), "{section}");
    assert!(section.contains("- tool: "), "{section}");
    assert!(section.contains("target"), "{section}");
    assert!(
        section.ends_with("- user: ok, remove target\n"),
        "{section}"
    );
    for absent in [
        "synthetic-thought-marker",
        "synthetic-system-instruction-marker",
        "c3ludGhldGlj",
    ] {
        assert!(
            !prompt.contains(absent),
            "{absent} reached the judge: {section}"
        );
    }
}

/// Gemini `inlineData` in `contents` is a placeholder on the real wire path.
#[test]
fn gemini_inline_data_in_contents_is_a_placeholder() {
    let payload = synthetic_png_base64(150_000);
    let body = json!({"contents": [
        {"role": "user", "parts": [
            {"text": "what does this screen show?"},
            {"inlineData": {"mimeType": "image/png", "data": payload}}
        ]}
    ]});
    let prompt = prompt_for(&body, &config(None));
    let section = conversation(&prompt);
    assert!(!prompt.contains(SHED_NOTE), "{section}");
    assert!(section.contains("what does this screen show?"), "{section}");
    assert!(section.contains("[image omitted]"), "{section}");
    assert_no_base64(&prompt, &payload);
}

/// Precedence: a body with `messages` uses only `messages`.
#[test]
fn messages_take_precedence_over_input_and_contents() {
    let body = json!({
        "messages": [{"role": "user", "content": "from-messages"}],
        "input": "from-input",
        "contents": [{"role": "user", "parts": [{"text": "from-contents"}]}]
    });
    let prompt = prompt_for(&body, &config(None));
    assert_eq!(
        conversation(&prompt),
        "[newest user request]\n- user: from-messages\n"
    );
}
