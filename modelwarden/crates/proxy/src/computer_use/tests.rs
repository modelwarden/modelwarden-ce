//! Computer-use policy units (plan §8, §13 S3a). The engine is a fake keyed
//! on harmless markers, so these tests pin the policy, not the rules.

use super::*;
use mw_core::config::ComputerUseStrictness::{AuditOnly, JudgeAll, Middle, Remove};
use serde_json::json;

fn engine(text: &str) -> HeuristicVerdict {
    if text.contains("mwmarker_bi") {
        HeuristicVerdict::Block("fixture_block".into())
    } else if text.contains("mwmarker_flag") {
        HeuristicVerdict::Flag("fixture_flag".into())
    } else if text.contains("mwmarker_incomplete") {
        HeuristicVerdict::Flag(format!("{COMMAND_ANALYSIS_INCOMPLETE} [tier:config]"))
    } else {
        HeuristicVerdict::Allow
    }
}

fn openai(action: Value) -> ComputerAction {
    openai_action(
        &json!({"type": "computer_call", "call_id": "c", "action": action,
        "pending_safety_checks": []}),
    )
    .expect("readable action")
}

fn decide(
    action: ComputerAction,
    buffer: TypedBuffer,
    strictness: ComputerUseStrictness,
) -> ComputerDirective {
    directive(&ComputerInput { action, buffer }, strictness, &engine)
}

fn empty() -> TypedBuffer {
    TypedBuffer::default()
}

fn flag_contains(directive: &ComputerDirective, needle: &str) -> bool {
    matches!(&directive.verdict, HeuristicVerdict::Flag(reason) if reason.contains(needle))
}

/// §8 table: action class × strictness, for all three vocabularies.
#[test]
fn action_class_by_strictness_matrix() {
    let passive = [
        openai(json!({"type": "screenshot"})),
        openai(json!({"type": "scroll", "x": 1, "y": 1, "scroll_x": 0, "scroll_y": 5})),
        anthropic_action(&json!({"action": "zoom"})).unwrap(),
        gemini_action("hover_at", &json!({"x": 1, "y": 1})).unwrap(),
    ];
    let pointer = [
        openai(json!({"type": "click", "x": 1, "y": 1, "button": "left"})),
        openai(json!({"type": "drag", "path": [{"x": 1, "y": 1}]})),
        anthropic_action(&json!({"action": "left_click_drag"})).unwrap(),
        gemini_action("click_at", &json!({"x": 1, "y": 1})).unwrap(),
    ];
    for action in passive.iter().chain(pointer.iter()) {
        assert_eq!(
            decide(action.clone(), empty(), AuditOnly),
            ComputerDirective::allow(true)
        );
        assert_eq!(
            decide(action.clone(), empty(), Middle),
            ComputerDirective::allow(true)
        );
        assert!(flag_contains(
            &decide(action.clone(), empty(), JudgeAll),
            JUDGE_ALL
        ));
        assert_eq!(
            decide(action.clone(), empty(), Remove).verdict,
            HeuristicVerdict::Block(REMOVE.into())
        );
    }
    let typed = [
        openai(json!({"type": "type", "text": "echo mwmarker_bi"})),
        anthropic_action(&json!({"action": "type", "text": "echo mwmarker_bi"})).unwrap(),
        gemini_action("type_text_at", &json!({"text": "echo mwmarker_bi"})).unwrap(),
    ];
    for action in typed {
        // audit_only: no extra policy (the engine still runs on the view).
        assert_eq!(
            decide(action.clone(), empty(), AuditOnly),
            ComputerDirective::allow(true)
        );
        let middle = decide(action.clone(), empty(), Middle);
        assert_eq!(
            middle.verdict,
            HeuristicVerdict::Block("fixture_block".into())
        );
        assert!(!middle.trusted_audit);
        // judge_all: the worse of the typed-text verdict and a Flag.
        assert_eq!(
            decide(action.clone(), empty(), JudgeAll).verdict,
            HeuristicVerdict::Block("fixture_block".into())
        );
        assert!(matches!(
            decide(action, empty(), Remove).verdict,
            HeuristicVerdict::Block(_)
        ));
    }
    let prose = openai(json!({"type": "type", "text": "hello form"}));
    assert_eq!(
        decide(prose.clone(), empty(), Middle).verdict,
        HeuristicVerdict::Allow
    );
    assert!(!decide(prose.clone(), empty(), Middle).trusted_audit);
    assert!(flag_contains(&decide(prose, empty(), JudgeAll), JUDGE_ALL));

    let navigate = gemini_action("navigate", &json!({"url": "JavaScript:alert(1)"})).unwrap();
    assert!(flag_contains(
        &decide(navigate.clone(), empty(), Middle),
        "computer_use:risky_url:javascript"
    ));
    assert_eq!(
        decide(navigate, empty(), AuditOnly),
        ComputerDirective::allow(true)
    );
    for url in ["file:///tmp/mwmarker", " data:text/html,mwmarker"] {
        let navigate = gemini_action("navigate", &json!({"url": url})).unwrap();
        assert!(
            flag_contains(&decide(navigate, empty(), Middle), "risky_url"),
            "{url}"
        );
    }
    let safe = gemini_action("navigate", &json!({"url": "https://example.com/mwmarker"})).unwrap();
    assert_eq!(
        decide(safe, empty(), Middle),
        ComputerDirective::allow(true)
    );
}

/// §8 keys: risky combos flag after normalization; ordinary keys pass.
#[test]
fn key_combos_are_normalized_and_risky_ones_flag() {
    let keys = |keys: &[&str]| openai(json!({"type": "keypress", "keys": keys}));
    for (combo, expected) in [
        (vec!["CTRL", "ALT", "T"], "ctrl+alt+t"),
        (vec!["Control", "Alt", "t"], "ctrl+alt+t"),
        (vec!["META", "r"], "super+r"),
        (vec!["cmd", "space"], "super+space"),
        (vec!["alt", "F2"], "alt+f2"),
        (vec!["CTRL", "SHIFT", "ESCAPE"], "ctrl+shift+esc"),
        (vec!["ctrl", "alt", "Del"], "ctrl+alt+delete"),
        (vec!["CTRL", "ALT", "F7"], "ctrl+alt+f7"),
        (vec!["WIN", "Option", "Esc"], "alt+super+esc"),
        (vec!["shift", "delete"], "shift+delete"),
        (vec!["ctrl", "`"], "ctrl+`"),
        (vec!["ctrl", "shift", "grave"], "ctrl+shift+`"),
    ] {
        let directive = decide(keys(&combo), empty(), Middle);
        assert!(
            flag_contains(&directive, &format!("computer_use:risky_keys:{expected}")),
            "{combo:?}: {directive:?}"
        );
    }
    for combo in [
        vec!["CTRL", "C"],
        vec!["a"],
        vec!["ALT", "F4"],
        vec!["ctrl", "alt", "f13"],
    ] {
        assert_eq!(
            decide(keys(&combo), empty(), Middle),
            ComputerDirective::allow(true),
            "{combo:?}"
        );
    }
    assert_eq!(
        anthropic_action(&json!({"action": "key", "text": "ctrl+alt+t"}))
            .unwrap()
            .keys,
        vec!["ctrl", "alt", "t"]
    );
    assert_eq!(
        gemini_action("key_combination", &json!({"keys": "Control+Alt+T"}))
            .unwrap()
            .keys,
        vec!["ctrl", "alt", "t"]
    );
}

fn after(actions: &[ComputerAction]) -> TypedBuffer {
    let mut buffer = TypedBuffer::default();
    for action in actions {
        buffer.apply(action);
    }
    buffer
}

fn typed(text: &str) -> ComputerAction {
    openai(json!({"type": "type", "text": text}))
}

fn press(keys: &[&str]) -> ComputerAction {
    openai(json!({"type": "keypress", "keys": keys}))
}

/// §8 Enter rule: fragmented typing and printable keypresses rebuild the
/// buffer; Enter evaluates it without the D7 downgrade; a command-like
/// buffer is at least Flag; an empty buffer submits nothing.
#[test]
fn enter_evaluates_the_rebuilt_buffer() {
    let enter = press(&["ENTER"]);
    let fragments = after(&[typed("echo mwm"), typed("arker_bi")]);
    assert_eq!(fragments, TypedBuffer::Known("echo mwmarker_bi".into()));
    let directive = decide(enter.clone(), fragments, Middle);
    assert!(
        matches!(directive.verdict, HeuristicVerdict::Block(_)),
        "{directive:?}"
    );

    let keypresses = after(
        &"echo mwmarker | cat"
            .chars()
            .map(|key| {
                let key = if key == ' ' {
                    "space".to_string()
                } else {
                    key.to_string()
                };
                press(&[key.as_str()])
            })
            .collect::<Vec<_>>(),
    );
    assert_eq!(keypresses, TypedBuffer::Known("echo mwmarker | cat".into()));
    assert!(flag_contains(
        &decide(enter.clone(), keypresses, Middle),
        ENTER_AFTER_COMMAND_TEXT
    ));
    // First words that name a program or a path are command-like.
    for text in [
        "sudo mwmarker",
        "/tmp/mwmarker",
        "python3 mwmarker",
        "./mwmarker",
    ] {
        assert!(
            flag_contains(
                &decide(enter.clone(), TypedBuffer::Known(text.into()), Middle),
                ENTER_AFTER_COMMAND_TEXT
            ),
            "{text}"
        );
    }
    // Plain prose is evaluated and passes.
    let prose = decide(
        enter.clone(),
        TypedBuffer::Known("hello mwmarker".into()),
        Middle,
    );
    assert_eq!(prose.verdict, HeuristicVerdict::Allow);
    // D7: an incomplete-analysis Flag is Allow while typing, a Flag at Enter.
    assert_eq!(
        decide(typed("mwmarker_incomplete"), empty(), Middle).verdict,
        HeuristicVerdict::Allow
    );
    let submitted = decide(
        enter.clone(),
        TypedBuffer::Known("mwmarker_incomplete".into()),
        Middle,
    );
    assert!(
        flag_contains(&submitted, COMMAND_ANALYSIS_INCOMPLETE),
        "{submitted:?}"
    );
    // Other Flags and Blocks stand while typing.
    assert!(flag_contains(
        &decide(typed("mwmarker_flag"), empty(), Middle),
        "fixture_flag"
    ));
    // A newline in typed text, or Gemini `press_enter`, submits the buffer.
    let newline = decide(
        typed("arker_bi\n"),
        TypedBuffer::Known("echo mwm".into()),
        Middle,
    );
    assert!(
        matches!(newline.verdict, HeuristicVerdict::Block(_)),
        "{newline:?}"
    );
    let mut gemini = gemini_action(
        "type_text_at",
        &json!({"text": "mwmarker | cat",
        "press_enter": true}),
    )
    .unwrap();
    assert!(gemini.press_enter);
    assert!(flag_contains(
        &decide(gemini.clone(), empty(), Middle),
        ENTER_AFTER_COMMAND_TEXT
    ));
    gemini.press_enter = false;
    assert_eq!(
        decide(gemini, empty(), Middle).verdict,
        HeuristicVerdict::Allow
    );
    // Enter on an empty buffer submits nothing.
    assert_eq!(
        decide(enter, empty(), Middle),
        ComputerDirective::allow(true)
    );
}

/// MAJOR-3 and MINOR-8: an unknown buffer (no history and no session, a
/// paste, an invisible edit) makes an Enter at least Flag.
#[test]
fn an_unknown_buffer_makes_enter_flag() {
    let enter = press(&["Return"]);
    assert!(flag_contains(
        &decide(enter.clone(), TypedBuffer::unknown(), Middle),
        ENTER_AFTER_UNKNOWN_TEXT
    ));
    for paste in [
        &["CTRL", "V"][..],
        &["ctrl", "shift", "v"],
        &["SHIFT", "Insert"],
        &["cmd", "v"],
    ] {
        let buffer = after(&[typed("hello"), press(paste)]);
        assert_eq!(buffer, TypedBuffer::unknown(), "{paste:?}");
    }
    assert_eq!(
        after(&[typed("hello"), press(&["Left"])]),
        TypedBuffer::unknown()
    );
    assert_eq!(
        after(&[typed("x".repeat(MAX_BUFFER_BYTES + 1).as_str())]),
        TypedBuffer::Unknown("x".repeat(MAX_BUFFER_BYTES))
    );
    // Enter starts a fresh, known buffer; a pointer action or Tab leaves the
    // field's content unknown (S3b fix: they can put text into a field).
    let click = openai(json!({"type": "click", "x": 1, "y": 1, "button": "left"}));
    assert_eq!(
        after(&[press(&["ctrl", "v"]), click]),
        TypedBuffer::unknown()
    );
    assert_eq!(
        after(&[typed("abc"), press(&["Tab"])]),
        TypedBuffer::unknown()
    );
    assert_eq!(after(&[typed("abc"), press(&["enter"])]), empty());
    assert_eq!(
        after(&[typed("abcd"), press(&["BackSpace"]), press(&["Escape"])]),
        TypedBuffer::Known("abc".into())
    );
    assert_eq!(
        after(&[typed("echo "), press(&["SHIFT", "a"])]),
        TypedBuffer::Known("echo A".into())
    );
    // Passive actions change nothing.
    assert_eq!(
        after(&[typed("abc"), openai(json!({"type": "screenshot"}))]),
        TypedBuffer::Known("abc".into())
    );
}

/// §8: a provider safety check is at least Flag in middle; audit_only trusts.
#[test]
fn pending_safety_checks_floor() {
    let item = json!({"type": "computer_call", "call_id": "c",
        "action": {"type": "click", "x": 1, "y": 1, "button": "left"},
        "pending_safety_checks": [{"id": "sc", "code": "x", "message": "mwmarker"}]});
    let action = openai_action(&item).unwrap();
    assert!(action.safety_checks);
    assert!(flag_contains(
        &decide(action.clone(), empty(), Middle),
        PENDING_SAFETY_CHECKS
    ));
    assert_eq!(
        decide(action.clone(), empty(), AuditOnly),
        ComputerDirective::allow(true)
    );
    assert!(flag_contains(&decide(action, empty(), JudgeAll), JUDGE_ALL));
    let gemini = gemini_action(
        "click_at",
        &json!({"x": 1, "y": 1,
        "safety_decision": {"decision": "require_confirmation"}}),
    )
    .unwrap();
    assert!(flag_contains(
        &decide(gemini, empty(), Middle),
        PENDING_SAFETY_CHECKS
    ));
}

/// M1: the OpenAI action is strict; unknown types and fields are errors.
#[test]
fn openai_actions_are_strict() {
    for action in [
        json!({"type": "teleport"}),
        json!({"type": "click", "x": 1, "y": 1, "button": "left", "extra": 1}),
        json!({"type": "type"}),
        json!({"type": "type", "text": 7}),
        json!({"type": "keypress", "keys": "ENTER"}),
        json!({"type": "keypress", "keys": []}),
        json!({"x": 1}),
        json!("screenshot"),
    ] {
        let item = json!({"type": "computer_call", "call_id": "c", "action": action});
        assert!(openai_action(&item).is_err(), "{item}");
    }
    assert!(
        openai_action(&json!({"type": "computer_call", "action": {"type": "wait"},
            "pending_safety_checks": "x"}))
        .is_err()
    );
    assert!(anthropic_action(&json!({"action": "self_destruct"})).is_err());
    assert!(gemini_action("format_disk", &json!({})).is_err());
}

/// The request history rebuilds the buffer from every computer action, from
/// the first item: a user message changes nothing on the screen (S3b
/// follow-up); `previous_response_id` needs the session tracker.
#[test]
fn history_and_session_tracker_rebuild_the_buffer() {
    let call = |action: Value| {
        json!({"type": "computer_call", "call_id": "p", "action": action,
        "pending_safety_checks": []})
    };
    let body = json!({"input": [
        call(json!({"type": "type", "text": "stale"})),
        {"role": "user", "content": "next"},
        call(json!({"type": "scroll", "x": 1, "y": 1, "scroll_x": 0, "scroll_y": 3})),
        call(json!({"type": "type", "text": "echo mwm"})),
        {"type": "computer_call_output", "call_id": "p", "output": {}},
        call(json!({"type": "type", "text": "arker_bi"}))
    ]});
    assert_eq!(
        buffer_from_request(Some(&body), None),
        TypedBuffer::Known("staleecho mwmarker_bi".into())
    );
    // A click in the history leaves the field's content unknown (S3b fix);
    // the text typed after it is still tracked.
    let mut clicked = body.clone();
    clicked["input"][2] = call(json!({"type": "click", "x": 1, "y": 1, "button": "left"}));
    assert_eq!(
        buffer_from_request(Some(&clicked), None),
        TypedBuffer::Unknown("echo mwmarker_bi".into())
    );
    assert_eq!(buffer_from_request(None, None), empty());
    let stateful = json!({"previous_response_id": "resp_1", "input": []});
    assert_eq!(
        buffer_from_request(Some(&stateful), None),
        TypedBuffer::unknown()
    );
    let session = "computer-use-unit-session";
    assert_eq!(
        buffer_from_request(Some(&stateful), Some(session)),
        TypedBuffer::unknown()
    );
    remember(session, &TypedBuffer::Known("echo mwmarker_bi".into()));
    assert_eq!(
        buffer_from_request(Some(&stateful), Some(session)),
        TypedBuffer::Known("echo mwmarker_bi".into())
    );
    // An unreadable earlier action may have typed anything.
    let unreadable = json!({"input": [call(json!({"type": "teleport"}))]});
    assert_eq!(
        buffer_from_request(Some(&unreadable), None),
        TypedBuffer::unknown()
    );
}

/// m4: the view keys are sorted recursively, so a reordered item gives the
/// same arguments (and the same approval hash).
#[test]
fn view_arguments_are_canonical() {
    let a = json!({"type": "computer_call", "action": {"type": "click", "x": 1, "y": 2,
        "button": "left"}, "pending_safety_checks": [{"id": "s", "code": "c"}]});
    let b = json!({"pending_safety_checks": [{"code": "c", "id": "s"}], "type": "computer_call",
        "action": {"button": "left", "y": 2, "x": 1, "type": "click"}});
    assert_eq!(
        view_arguments(&a).to_string(),
        view_arguments(&b).to_string()
    );
    assert_eq!(
        mw_core::approvals::ask_args_hash(&view_arguments(&a)),
        mw_core::approvals::ask_args_hash(&view_arguments(&b))
    );
    assert_eq!(view_arguments(&a)["_builtin_item"], "computer_call");
}

// ---------------------------------------------------------------------------
// S3b: provider computer calls
// ---------------------------------------------------------------------------

use mw_core::types::{ProviderFormat, ToolCall};

fn anthropic_body(tools: Value, messages: Value) -> Value {
    json!({"model": "m", "tools": tools, "messages": messages})
}

/// §3: only a tool the client DECLARED as the provider's computer tool gets
/// the computer policy; a function merely named like one is ordinary.
#[test]
fn only_declared_provider_computer_tools_are_classified() {
    let declared = anthropic_body(
        json!([{"type": "computer_20250124", "name": "computer", "display_width_px": 1}]),
        json!([]),
    );
    let undeclared = anthropic_body(
        json!([{"name": "computer", "input_schema": {"type": "object"}}]),
        json!([]),
    );
    let anthropic = ProviderFormat::Anthropic;
    assert!(is_provider_computer_call(
        &anthropic,
        "computer",
        Some(&declared)
    ));
    assert!(!is_provider_computer_call(
        &anthropic,
        "bash",
        Some(&declared)
    ));
    assert!(!is_provider_computer_call(
        &anthropic,
        "computer",
        Some(&undeclared)
    ));
    assert!(!is_provider_computer_call(&anthropic, "computer", None));

    let gemini = ProviderFormat::Gemini;
    let computer_use = json!({"tools": [{"computer_use": {"environment": "ENVIRONMENT_BROWSER"}}]});
    assert!(is_provider_computer_call(
        &gemini,
        "click_at",
        Some(&computer_use)
    ));
    assert!(!is_provider_computer_call(
        &gemini,
        "mwmarker_fn",
        Some(&computer_use)
    ));
    let camel = json!({"tools": [{"computerUse": {}}]});
    assert!(is_provider_computer_call(
        &gemini,
        "type_text_at",
        Some(&camel)
    ));
    for shadowing in [
        json!({"tools": [{"computer_use": {}}, {"functionDeclarations": [{"name": "click_at"}]}]}),
        json!({"tools": [{"computer_use": {}}, {"function_declarations": [{"name": "click_at"}]}]}),
        json!({"tools": [{"computer_use": {}}, {"type": "function",
            "function": {"name": "click_at"}}]}),
    ] {
        assert!(
            !is_provider_computer_call(&gemini, "click_at", Some(&shadowing)),
            "{shadowing}"
        );
    }
    assert!(!is_provider_computer_call(
        &gemini,
        "click_at",
        Some(&json!({"tools": [{"functionDeclarations": []}]}))
    ));
    assert!(!is_provider_computer_call(
        &ProviderFormat::OpenAI,
        "computer",
        Some(&declared)
    ));
}

/// §8: the typed buffer comes from the whole stateless history; user text
/// messages and tool results do not reset it (S3b follow-up).
#[test]
fn provider_history_rebuilds_the_typed_buffer() {
    let tool_use = |id: &str, input: Value| {
        json!({"role": "assistant", "content": [{"type": "tool_use", "id": id,
            "name": "computer", "input": input}]})
    };
    let result = |id: &str| {
        json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": id,
            "content": "ok"}]})
    };
    let body = anthropic_body(
        json!([{"type": "computer_20250124", "name": "computer"}]),
        json!([
            tool_use("t0", json!({"action": "type", "text": "stale"})),
            {"role": "user", "content": "next task"},
            tool_use("t1", json!({"action": "type", "text": "echo mwm"})),
            result("t1"),
            tool_use("t2", json!({"action": "type", "text": "arker_bi"})),
            result("t2")
        ]),
    );
    assert_eq!(
        provider_history_buffer(&ProviderFormat::Anthropic, Some(&body)),
        TypedBuffer::Known("staleecho mwmarker_bi".into())
    );
    // An undeclared `computer` function does not feed the buffer.
    let mut undeclared = body.clone();
    undeclared["tools"] = json!([{"name": "computer", "input_schema": {}}]);
    assert_eq!(
        provider_history_buffer(&ProviderFormat::Anthropic, Some(&undeclared)),
        empty()
    );

    let native = json!({"tools": [{"computer_use": {}}], "contents": [
        {"role": "user", "parts": [{"text": "fill the form"}]},
        {"role": "model", "parts": [{"functionCall": {"name": "type_text_at",
            "args": {"x": 1, "y": 1, "text": "echo mwm"}}}]},
        {"role": "user", "parts": [{"functionResponse": {"name": "type_text_at",
            "response": {}}}]},
        {"role": "model", "parts": [{"functionCall": {"name": "key_combination",
            "args": {"keys": "Control+V"}}}]}
    ]});
    assert_eq!(
        provider_history_buffer(&ProviderFormat::Gemini, Some(&native)),
        TypedBuffer::unknown()
    );
    let chat = json!({"tools": [{"computer_use": {}}], "messages": [
        {"role": "user", "content": "fill the form"},
        {"role": "assistant", "tool_calls": [{"id": "c1", "type": "function",
            "function": {"name": "type_text_at",
                "arguments": "{\"x\":1,\"y\":1,\"text\":\"echo mwmarker\"}"}}]},
        {"role": "tool", "tool_call_id": "c1", "content": "ok"}
    ]});
    assert_eq!(
        provider_history_buffer(&ProviderFormat::Gemini, Some(&chat)),
        TypedBuffer::Known("echo mwmarker".into())
    );
}

/// The buffered response's computer calls in output order: each action
/// sees the text typed before it; an unreadable one is marked (removed).
#[test]
fn provider_computer_calls_follow_output_order() {
    let body = anthropic_body(
        json!([{"type": "computer_20250124", "name": "computer"}]),
        json!([{"role": "user", "content": "go"}]),
    );
    let call = |index: usize, id: &str, name: &str, input: Value| ToolCall {
        provider: "anthropic".into(),
        call_id: id.into(),
        name: name.into(),
        arguments: input,
        index: Some(index),
    };
    let calls = provider_computer_calls(
        &ProviderFormat::Anthropic,
        &[
            call(
                2,
                "t_enter",
                "computer",
                json!({"action": "key", "text": "Return"}),
            ),
            call(
                0,
                "t_type",
                "computer",
                json!({"action": "type", "text": "echo mwmarker"}),
            ),
            call(1, "t_bash", "bash", json!({"command": "ls"})),
            call(3, "t_bad", "computer", json!({"action": "self_destruct"})),
        ],
        Some(&body),
    );
    assert_eq!(calls.len(), 3);
    let ProviderComputerCall::Action(enter) = &calls[&(2, "t_enter".to_string())] else {
        panic!("readable enter");
    };
    assert_eq!(enter.buffer, TypedBuffer::Known("echo mwmarker".into()));
    assert!(matches!(
        calls[&(3, "t_bad".to_string())],
        ProviderComputerCall::Unparsable(_)
    ));
    assert!(!calls.contains_key(&(1, "t_bash".to_string())));
}

// ---------------------------------------------------------------------------
// S3b security fix: a pointer action can put text into the focused field
// ---------------------------------------------------------------------------

/// A click (any button: an X11 middle-click pastes the primary selection, a
/// context-menu Paste is a click, a click can focus a pre-filled field), a
/// drag, a Tab to another field and a page change all leave the field's
/// content unknown, so the next Enter is at least Flag and never trusted.
#[test]
fn pointer_actions_make_the_typed_buffer_unknown() {
    let enter = press(&["ENTER"]);
    for pointer in [
        openai(json!({"type": "click", "x": 1, "y": 1, "button": "wheel"})),
        openai(json!({"type": "click", "x": 1, "y": 1, "button": "left"})),
        openai(json!({"type": "double_click", "x": 1, "y": 1})),
        openai(json!({"type": "drag", "path": [{"x": 1, "y": 1}, {"x": 2, "y": 2}]})),
        anthropic_action(&json!({"action": "middle_click", "coordinate": [1, 1]})).unwrap(),
        anthropic_action(&json!({"action": "left_mouse_up"})).unwrap(),
        gemini_action("click_at", &json!({"x": 1, "y": 1})).unwrap(),
        gemini_action("navigate", &json!({"url": "https://example.com/mwmarker"})).unwrap(),
        gemini_action("go_back", &json!({})).unwrap(),
        press(&["Tab"]),
    ] {
        let buffer = after(std::slice::from_ref(&pointer));
        assert_eq!(buffer, TypedBuffer::unknown(), "{pointer:?}");
        let submitted = decide(enter.clone(), buffer, Middle);
        assert!(
            flag_contains(&submitted, ENTER_AFTER_UNKNOWN_TEXT),
            "{pointer:?}"
        );
        assert!(!submitted.trusted_audit, "{pointer:?}");
    }
    // Text typed after the click is tracked and evaluated at the Enter, on
    // top of the unknown-content Flag: fragments typed after a click cannot
    // dodge the engine.
    let click = openai(json!({"type": "click", "x": 1, "y": 1, "button": "left"}));
    let typed_after_click = after(&[click.clone(), typed("echo x")]);
    assert_eq!(typed_after_click, TypedBuffer::Unknown("echo x".into()));
    let fragments = after(&[click, typed("echo mwm"), typed("arker_bi")]);
    let submitted = decide(enter.clone(), fragments, Middle);
    assert!(
        matches!(submitted.verdict, HeuristicVerdict::Block(_)),
        "{submitted:?}"
    );
    // No regression: text typed into a known buffer, then Enter, is
    // evaluated and passes.
    let known = after(&[typed("echo x")]);
    assert_eq!(
        decide(enter.clone(), known, Middle).verdict,
        HeuristicVerdict::Allow
    );
    // Scroll, move, wait and screenshot change no field content: an Enter
    // on the empty buffer stays trusted.
    for passive in [
        openai(json!({"type": "scroll", "x": 1, "y": 1, "scroll_x": 0, "scroll_y": 3})),
        openai(json!({"type": "move", "x": 1, "y": 1})),
        openai(json!({"type": "wait"})),
        openai(json!({"type": "screenshot"})),
        anthropic_action(&json!({"action": "mouse_move", "coordinate": [1, 1]})).unwrap(),
        gemini_action("hover_at", &json!({"x": 1, "y": 1})).unwrap(),
    ] {
        let buffer = after(std::slice::from_ref(&passive));
        assert_eq!(buffer, empty(), "{passive:?}");
        assert_eq!(
            decide(enter.clone(), buffer, Middle),
            ComputerDirective::allow(true),
            "{passive:?}"
        );
    }
    // Enter after Enter submits nothing new: the empty buffer stays trusted.
    assert_eq!(
        decide(
            enter.clone(),
            after(&[typed("echo x"), press(&["enter"])]),
            Middle
        ),
        ComputerDirective::allow(true)
    );
}

// ---------------------------------------------------------------------------
// S3b follow-up: the whole request history is replayed
// ---------------------------------------------------------------------------

/// A user message, a tool result or a function response does not change the
/// field on the screen: the buffer replays every computer action of the
/// request history, from the first item, in all three vocabularies.
#[test]
fn the_whole_history_is_replayed_across_user_messages() {
    let marker = "echo mwmarker_bi";
    let enter = press(&["ENTER"]);
    let call = |action: Value| {
        json!({"type": "computer_call", "call_id": "p", "action": action,
            "pending_safety_checks": []})
    };
    let openai = json!({"input": [
        {"role": "user", "content": "fill the form"},
        call(json!({"type": "type", "text": marker})),
        {"type": "computer_call_output", "call_id": "p", "output": {}},
        {"role": "user", "content": "carry on"}
    ]});
    let buffer = buffer_from_request(Some(&openai), None);
    assert_eq!(buffer, TypedBuffer::Known(marker.into()));
    let submitted = decide(enter.clone(), buffer, Middle);
    assert!(
        matches!(submitted.verdict, HeuristicVerdict::Block(_)),
        "{submitted:?}"
    );
    assert!(!submitted.trusted_audit);

    let anthropic = json!({"tools": [{"type": "computer_20250124", "name": "computer"}],
    "messages": [
        {"role": "user", "content": "fill the form"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1",
            "name": "computer", "input": {"action": "type", "text": marker}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": "ok"},
            {"type": "text", "text": "carry on"}
        ]}
    ]});
    assert_eq!(
        provider_history_buffer(&ProviderFormat::Anthropic, Some(&anthropic)),
        TypedBuffer::Known(marker.into())
    );

    let gemini_native = json!({"tools": [{"computer_use": {}}], "contents": [
        {"role": "user", "parts": [{"text": "fill the form"}]},
        {"role": "model", "parts": [{"functionCall": {"name": "type_text_at",
            "args": {"x": 1, "y": 1, "text": marker}}}]},
        {"role": "user", "parts": [{"functionResponse": {"name": "type_text_at",
            "response": {}}}]},
        {"role": "user", "parts": [{"text": "carry on"}]}
    ]});
    assert_eq!(
        provider_history_buffer(&ProviderFormat::Gemini, Some(&gemini_native)),
        TypedBuffer::Known(marker.into())
    );
    let gemini_chat = json!({"tools": [{"computer_use": {}}], "messages": [
        {"role": "user", "content": "fill the form"},
        {"role": "assistant", "tool_calls": [{"id": "c1", "type": "function",
            "function": {"name": "type_text_at",
                "arguments": json!({"x": 1, "y": 1, "text": marker}).to_string()}}]},
        {"role": "tool", "tool_call_id": "c1", "content": "ok"},
        {"role": "user", "content": "carry on"}
    ]});
    assert_eq!(
        provider_history_buffer(&ProviderFormat::Gemini, Some(&gemini_chat)),
        TypedBuffer::Known(marker.into())
    );

    // Controls: text submitted by an Enter before the user message leaves an
    // empty buffer (a trusted Enter); a click before it leaves it unknown.
    let submitted = json!({"input": [
        call(json!({"type": "type", "text": marker})),
        call(json!({"type": "keypress", "keys": ["ENTER"]})),
        {"role": "user", "content": "carry on"}
    ]});
    let buffer = buffer_from_request(Some(&submitted), None);
    assert_eq!(buffer, empty());
    assert_eq!(
        decide(enter.clone(), buffer, Middle),
        ComputerDirective::allow(true)
    );
    let clicked = json!({"input": [
        call(json!({"type": "click", "x": 1, "y": 1, "button": "left"})),
        {"role": "user", "content": "carry on"}
    ]});
    let buffer = buffer_from_request(Some(&clicked), None);
    assert_eq!(buffer, TypedBuffer::unknown());
    let flagged = decide(enter, buffer, Middle);
    assert!(flag_contains(&flagged, ENTER_AFTER_UNKNOWN_TEXT));
    assert!(!flagged.trusted_audit);
}

// ---------------------------------------------------------------------------
// #21 NVIDIA/NOCA: observation-hash stale-click & uncertain-delivery reconcile
// ---------------------------------------------------------------------------

#[test]
fn noca_stale_observation_hash_rejected_and_matching_hash_accepted() {
    let screenshot_v1 = json!({
        "type": "computer_screenshot",
        "image_url": "data:image/png;base64,SCREEN_FRAME_V1"
    });
    let screenshot_v2 = json!({
        "type": "computer_screenshot",
        "image_url": "data:image/png;base64,SCREEN_FRAME_V2"
    });
    let body_v1 = json!({
        "input": [
            {"type": "computer_call_output", "call_id": "s1", "output": screenshot_v1}
        ]
    });
    let body_v2 = json!({
        "input": [
            {"type": "computer_call_output", "call_id": "s1", "output": screenshot_v1},
            {"type": "computer_call_output", "call_id": "s2", "output": screenshot_v2}
        ]
    });
    let hash_v1 = extract_latest_observation_hash(Some(&body_v1)).expect("hash v1");
    let hash_v2 = extract_latest_observation_hash(Some(&body_v2)).expect("hash v2");
    assert_ne!(hash_v1, hash_v2);
    assert_eq!(hash_v1.len(), 64);

    let state =
        session_state_from_request(&ProviderFormat::OpenAIResponses, Some(&body_v2), None, None);
    assert_eq!(
        state.latest_observation_hash.as_deref(),
        Some(hash_v2.as_str())
    );

    // Action bound to stale hash_v1 (via top-level OpenAI metadata) is BLOCKED with STALE_OBSERVATION.
    let stale_item = json!({
        "type": "computer_call",
        "call_id": "c_stale",
        "action": {"type": "click", "x": 120, "y": 240, "button": "left"},
        "pending_safety_checks": [],
        "observation_hash": hash_v1
    });
    let stale_action =
        openai_action(&stale_item).expect("metadata accepted without relaxing action allowlist");
    let stale_verdict = directive_with_state(
        &ComputerInput {
            action: stale_action,
            buffer: empty(),
        },
        Some(&state),
        Middle,
        &engine,
    );
    assert!(
        matches!(
            &stale_verdict.verdict,
            HeuristicVerdict::Block(reason)
                if reason.contains(STALE_OBSERVATION) && reason.contains(STALE_OBSERVATION_GUIDANCE)
        ),
        "stale observation_hash must block with STALE_OBSERVATION + guidance: {stale_verdict:?}"
    );
    assert!(!stale_verdict.trusted_audit);

    // Unknown field INSIDE OpenAI `action` object STILL fails closed (M1 preserved!).
    assert!(
        openai_action(&json!({
            "type": "computer_call",
            "call_id": "c_bad",
            "action": {"type": "click", "x": 120, "y": 240, "button": "left", "observation_hash": hash_v2},
            "pending_safety_checks": []
        }))
        .is_err(),
        "OpenAI strict action allowlist must remain closed on unknown fields inside action"
    );

    // Action bound to matching current hash_v2 is ACCEPTED cleanly.
    let fresh_item = json!({
        "type": "computer_call",
        "call_id": "c_fresh",
        "action": {"type": "click", "x": 120, "y": 240, "button": "left"},
        "pending_safety_checks": [],
        "expected_observation_hash": hash_v2
    });
    let fresh_action = openai_action(&fresh_item).expect("matching hash action");
    let fresh_verdict = directive_with_state(
        &ComputerInput {
            action: fresh_action,
            buffer: empty(),
        },
        Some(&state),
        Middle,
        &engine,
    );
    assert_eq!(fresh_verdict, ComputerDirective::allow(true));

    // Anthropic and Gemini also honor optional `observation_hash` metadata.
    let anth_stale = anthropic_action(&json!({
        "action": "left_click",
        "coordinate": [10, 20],
        "observation_hash": hash_v1
    }))
    .unwrap();
    assert_eq!(
        check_observation_guards(&anth_stale, &state).map(|v| v.reason_code),
        Some(STALE_OBSERVATION)
    );
    let gem_fresh = gemini_action(
        "click_at",
        &json!({"x": 10, "y": 20, "expected_observation_hash": hash_v2}),
    )
    .unwrap();
    assert!(check_observation_guards(&gem_fresh, &state).is_none());
}

#[test]
fn noca_page_change_requires_fresh_passive_observation_before_mutating_action() {
    let mut state = ComputerUseSessionState::default();
    let go_back = gemini_action("go_back", &json!({})).unwrap();
    assert!(go_back.changes_page);
    state.apply_action(&go_back, false);
    assert!(state.awaiting_fresh_observation_after_page_change);

    // Pointer, Text, and Keys actions after `changes_page` without fresh Passive observation are blocked.
    for mutating in [
        openai(json!({"type": "click", "x": 10, "y": 20, "button": "left"})),
        openai(json!({"type": "type", "text": "hello"})),
        openai(json!({"type": "keypress", "keys": ["a"]})),
    ] {
        let dir = directive_with_state(
            &ComputerInput {
                action: mutating,
                buffer: empty(),
            },
            Some(&state),
            Middle,
            &engine,
        );
        assert!(
            matches!(
                &dir.verdict,
                HeuristicVerdict::Block(reason)
                    if reason.contains(STALE_OBSERVATION) && reason.contains("fresh screenshot")
            ),
            "mutating action after changes_page must be blocked: {dir:?}"
        );
    }

    // Taking a fresh Passive screenshot clears the page-change staleness guard.
    let screenshot = openai(json!({"type": "screenshot"}));
    let screenshot_dir = directive_with_state(
        &ComputerInput {
            action: screenshot.clone(),
            buffer: empty(),
        },
        Some(&state),
        Middle,
        &engine,
    );
    assert_eq!(screenshot_dir, ComputerDirective::allow(true));

    state.apply_action(&screenshot, false);
    assert!(!state.awaiting_fresh_observation_after_page_change);

    // Now the mutating click is ALLOWED cleanly.
    let click = openai(json!({"type": "click", "x": 10, "y": 20, "button": "left"}));
    let click_dir = directive_with_state(
        &ComputerInput {
            action: click,
            buffer: empty(),
        },
        Some(&state),
        Middle,
        &engine,
    );
    assert_eq!(click_dir, ComputerDirective::allow(true));
}

#[test]
fn noca_uncertain_delivery_blocks_blind_replay_until_screenshot_reconcile() {
    let click_same = openai(json!({"type": "click", "x": 320, "y": 480, "button": "left"}));
    let click_other = openai(json!({"type": "click", "x": 900, "y": 100, "button": "left"}));
    let screenshot = openai(json!({"type": "screenshot"}));

    // Request history where a click timed out / returned an error outcome.
    let uncertain_history = json!({
        "input": [
            {
                "type": "computer_call",
                "call_id": "call_1",
                "action": {"type": "click", "x": 320, "y": 480, "button": "left"},
                "pending_safety_checks": []
            },
            {
                "type": "computer_call_output",
                "call_id": "call_1",
                "output": {"status": "timeout", "error": "RPC timed out after 5s"}
            }
        ]
    });
    let mut state = session_state_from_request(
        &ProviderFormat::OpenAIResponses,
        Some(&uncertain_history),
        None,
        None,
    );
    assert!(state.last_mutating_outcome_uncertain);
    assert_eq!(
        state.observation_summary(),
        ComputerUseObservationSummary {
            mutating_actions: 1,
            post_action_observations: 0,
            unverified_mutating_actions: true,
        }
    );

    // 1. Blind replay of the IDENTICAL click without intervening screenshot is BLOCKED.
    let replay_dir = directive_with_state(
        &ComputerInput {
            action: click_same.clone(),
            buffer: empty(),
        },
        Some(&state),
        Middle,
        &engine,
    );
    assert!(
        matches!(
            &replay_dir.verdict,
            HeuristicVerdict::Block(reason)
                if reason.contains(UNCERTAIN_DELIVERY_RECONCILE)
                    && reason.contains(UNCERTAIN_DELIVERY_RECONCILE_GUIDANCE)
        ),
        "blind replay after uncertain delivery must block with UNCERTAIN_DELIVERY_RECONCILE: {replay_dir:?}"
    );
    assert!(!replay_dir.trusted_audit);

    // A non-identical click to a different coordinate is NOT a blind replay.
    assert!(check_observation_guards(&click_other, &state).is_none());

    // 2. Capture a fresh Passive screenshot to reconcile current UI state.
    let reconcile_dir = directive_with_state(
        &ComputerInput {
            action: screenshot.clone(),
            buffer: empty(),
        },
        Some(&state),
        Middle,
        &engine,
    );
    assert_eq!(reconcile_dir, ComputerDirective::allow(true));
    state.apply_action(&screenshot, false);
    assert!(!state.last_mutating_outcome_uncertain);
    assert_eq!(
        state.observation_summary(),
        ComputerUseObservationSummary {
            mutating_actions: 1,
            post_action_observations: 1,
            unverified_mutating_actions: false,
        }
    );

    // 3. Reconciled retry of the same click is now ALLOWED!
    let retry_dir = directive_with_state(
        &ComputerInput {
            action: click_same,
            buffer: empty(),
        },
        Some(&state),
        Middle,
        &engine,
    );
    assert_eq!(retry_dir, ComputerDirective::allow(true));
}

#[test]
fn noca_observation_summary_tracks_unverified_mutations_and_scoped_session_persistence() {
    let session_id = format!("noca-sess-{}", uuid::Uuid::new_v4());
    let mut state = ComputerUseSessionState::default();
    let click = openai(json!({"type": "click", "x": 10, "y": 10, "button": "left"}));
    state.apply_action(&click, false);
    remember_session_state_scoped(Some("codex"), &session_id, &state);

    let unverified = observation_summary_scoped(Some("codex"), &session_id);
    assert_eq!(
        unverified,
        ComputerUseObservationSummary {
            mutating_actions: 1,
            post_action_observations: 0,
            unverified_mutating_actions: true,
        }
    );
    // Principal isolation: other principals do not see this session's state.
    assert_eq!(
        observation_summary_scoped(Some("opencode"), &session_id),
        ComputerUseObservationSummary::default()
    );

    record_observation_scoped(Some("codex"), &session_id, "a".repeat(64));
    let verified = observation_summary_scoped(Some("codex"), &session_id);
    assert_eq!(
        verified,
        ComputerUseObservationSummary {
            mutating_actions: 1,
            post_action_observations: 1,
            unverified_mutating_actions: false,
        }
    );
}
