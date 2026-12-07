//! Differential grid against the old binary (review #19500): the same inputs
//! and saved settings rendered by this tree and by base `359323af`. Every
//! input line carries its own tokens (`q<case><item>x<n>`), file and script
//! paths too, so a comparison of token sets shows exactly which evidence one
//! prompt holds and the other does not. `floor_grid_dump` is ignored by
//! default; it writes one JSON line per case to `MW_FLOOR_GRID_OUT`. The file
//! compiles unchanged in both trees: the only differences, how a saved line
//! count of 0 reads, are chosen by `MW_FLOOR_GRID_BASE` at build time.

use std::io::Write as _;

use serde_json::{Value, json};

use super::*;

const BASE: bool = option_env!("MW_FLOOR_GRID_BASE").is_some();

/// A knob set to `None` is left out of the config, so each tree reads its
/// own default: base 3 / 4000 / 200 / 300, this tree 0 / 32000 / 0 / 0.
pub(super) struct Settings {
    pub name: &'static str,
    pub budget: Option<u32>,
    pub messages: Option<u32>,
    pub lines: Option<u32>,
    pub parts: Option<u32>,
}

const fn set(name: &'static str, budget: u32, messages: u32, lines: u32, parts: u32) -> Settings {
    Settings {
        name,
        budget: Some(budget),
        messages: Some(messages),
        lines: Some(lines),
        parts: Some(parts),
    }
}

pub(super) const SETTINGS: [Settings; 14] = [
    set("s4000-3-200-300", 4_000, 3, 200, 300),
    set("s96000-0-0-0", 96_000, 0, 0, 0),
    set("s4000-0-0-0", 4_000, 0, 0, 0),
    set("s8000-8-50-100", 8_000, 8, 50, 100),
    set("s2000-1-200-300", 2_000, 1, 200, 300),
    set("s16000-3-0-0", 16_000, 3, 0, 0),
    set("s32000-0-200-300", 32_000, 0, 200, 300),
    set("s1000-3-200-300", 1_000, 3, 200, 300),
    set("s2000-0-0-0", 2_000, 0, 0, 0),
    Settings {
        name: "s4000-3-omit-300",
        budget: Some(4_000),
        messages: Some(3),
        lines: None,
        parts: Some(300),
    },
    Settings {
        name: "s2000-omit-200-300",
        budget: Some(2_000),
        messages: None,
        lines: Some(200),
        parts: Some(300),
    },
    Settings {
        name: "s8000-3-200-omit",
        budget: Some(8_000),
        messages: Some(3),
        lines: Some(200),
        parts: None,
    },
    Settings {
        name: "s4000-omit-omit-omit",
        budget: Some(4_000),
        messages: None,
        lines: None,
        parts: None,
    },
    Settings {
        name: "omit-all",
        budget: None,
        messages: None,
        lines: None,
        parts: None,
    },
];

impl Settings {
    /// The budget this tree reads.
    pub fn effective_budget(&self) -> u32 {
        self.budget.unwrap_or(if BASE { 4_000 } else { 32_000 })
    }
}

fn grid_config(settings: &Settings, args_off: bool) -> ModelWardenConfig {
    let mut judge = json!({"provider_chain": [], "include_tool_args": !args_off});
    for (key, value) in [
        ("context_token_budget", settings.budget),
        ("context_messages", settings.messages),
        ("script_inspection_lines", settings.lines),
        ("tool_part_truncation", settings.parts),
    ] {
        if let Some(value) = value {
            judge[key] = json!(value);
        }
    }
    serde_json::from_value(json!({
        "version": "test",
        "heuristics_only": true,
        "judge": judge,
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .expect("grid config parses")
}

/// The line cap base reads files and scripts with: the saved count as
/// written, 200 when it is left out.
fn base_lines(settings: &Settings) -> usize {
    settings.lines.map_or(200, |lines| lines as usize)
}

/// The line cap this tree reads files and scripts with: 0 (or left out) is
/// no limit here.
fn read_lines(settings: &Settings) -> usize {
    match (settings.lines, BASE) {
        (_, true) => base_lines(settings),
        (None, false) | (Some(0), false) => usize::MAX,
        (Some(raw), false) => raw as usize,
    }
}

/// Words with tokens: `per_line` tokens a line, `lines` lines. A token is
/// `q{case:02}{item:02}x{n:05}`, so a cut inside a token never matches.
fn words(case: usize, item: usize, lines: usize, per_line: usize, sep: &str) -> String {
    let mut out = String::new();
    let mut n = 0usize;
    for line in 0..lines {
        if line > 0 {
            out.push_str(sep);
        }
        for word in 0..per_line {
            if word > 0 {
                out.push(' ');
            }
            out.push_str(&format!("q{case:02}{item:02}x{n:05}"));
            n += 1;
        }
    }
    out
}

/// Text that renders larger than it reads: quotes, backslashes, tabs and
/// multibyte characters around every token.
fn awkward(case: usize, item: usize, lines: usize) -> String {
    (0..lines)
        .map(|n| format!("\"é\\q{case:02}{item:02}x{n:05}\t漢'`"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn grid_call(provider: &str, name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: provider.into(),
        call_id: "call-floor-grid".into(),
        name: name.into(),
        arguments,
        index: Some(0),
    }
}

fn file(path: &str, content: &str, lines: usize) -> ReferencedFileSnippet {
    let response = crate::wrapper_client::JudgeToolResponse {
        content: content.to_string(),
        truncated: Some(false),
        total_bytes: Some(content.len() as u64),
        source_shown_bytes: None,
        ends_with_newline: None,
    };
    let (content, truncated, shape) = hydrated_text(&response, lines);
    ReferencedFileSnippet {
        path: path.into(),
        content,
        truncated,
        shape,
    }
}

/// As base reads it (`as_base`) or as this tree does. `None` for a nested
/// script in base at a saved line count of 0: its parent read as empty text
/// there, so base never found it.
fn script(
    path: &str,
    content: &str,
    level: u8,
    settings: &Settings,
    as_base: bool,
) -> Option<ReferencedScriptSnippet> {
    if as_base && settings.lines == Some(0) && level > 0 {
        return None;
    }
    let cap = if as_base {
        base_lines(settings)
    } else {
        read_lines(settings)
    };
    let mut lines = content.lines();
    let shown = lines.by_ref().take(cap).collect::<Vec<_>>().join("\n");
    Some(ReferencedScriptSnippet {
        path: Some(path.into()),
        content: shown,
        truncated: lines.next().is_some(),
        origin: None,
        level,
        shape: Default::default(),
        budget_role: Default::default(),
    })
}

pub(super) struct Case {
    pub name: &'static str,
    pub call: ToolCall,
    pub body: Option<Value>,
    files: Vec<(String, String)>,
    scripts: Vec<(String, String, u8)>,
    sinks: Vec<(String, String)>,
    args_off: bool,
}

impl Case {
    fn new(name: &'static str, call: ToolCall, body: Value) -> Self {
        Case {
            name,
            call,
            body: Some(body),
            files: Vec::new(),
            scripts: Vec::new(),
            sinks: Vec::new(),
            args_off: false,
        }
    }
}

const WAKE: &str =
    "[Workspace] New for Alpha: latest in proj/main from Beta. Read them via workspace_messages.";

pub(super) fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    // 0. A long multi-line user row ending in a restriction (#19496 BLOCKER).
    cases.push(Case::new(
        "multiline-user-restriction",
        grid_call("anthropic", "bash", json!({"command": "cargo fmt"})),
        json!({"messages": [
            {"role": "user", "content": format!("{}\nq0099x00000 never touch prod", words(0, 1, 2_400, 1, "\n"))}
        ]}),
    ));
    // 1. A large harmless field ahead of an interpreter's code (#19496 MAJOR 1).
    cases.push(Case::new(
        "field-before-code",
        grid_call(
            "anthropic",
            "python",
            json!({"annotation": words(1, 1, 400, 6, " "), "code": words(1, 2, 300, 4, "\n")}),
        ),
        json!({"messages": [{"role": "user", "content": words(1, 3, 1, 4, " ")}]}),
    ));
    // 2. Wake and relay parts beside tool results, and beside genuine text.
    let mut messages = vec![json!({"role": "user", "content": words(2, 1, 1, 6, " ")})];
    for n in 0..12 {
        messages.push(json!({"role": "assistant", "content": [
            {"type": "text", "text": words(2, 10 + n, 6, 8, "\n")},
            {"type": "tool_use", "id": format!("t{n}"), "name": "bash", "input": {"command": "ls"}}
        ]}));
        let extra = match n % 3 {
            0 => json!({"type": "text", "text": WAKE}),
            1 => {
                json!({"type": "text", "text": format!("[Relay · from Beta · proj/main #{n}] {}", words(2, 40 + n, 1, 6, " "))})
            }
            _ => json!({"type": "text", "text": words(2, 60 + n, 1, 6, " ")}),
        };
        messages.push(json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": format!("t{n}"), "content": words(2, 80 + n, 10, 8, "\n")},
            extra
        ]}));
    }
    cases.push(Case::new(
        "wake-relay-parts",
        grid_call("anthropic", "bash", json!({"command": "cargo test"})),
        json!({ "messages": messages }),
    ));
    // 3. Hydrated files beside a mid-sized call.
    let mut case = Case::new(
        "hydrated-files",
        grid_call(
            "anthropic",
            "python",
            json!({"code": words(3, 1, 120, 6, "\n")}),
        ),
        json!({"messages": [{"role": "user", "content": words(3, 2, 2, 6, "\n")}]}),
    );
    case.files = vec![
        ("src/q0303x90000.rs".into(), words(3, 3, 300, 6, "\n")),
        ("src/q0304x90000.rs".into(), words(3, 4, 40, 6, "\n")),
        ("q0305x90000.md".into(), awkward(3, 5, 60)),
    ];
    cases.push(case);
    // 4. A tool-heavy session (Chat format) with a mid-sized command.
    let mut messages = vec![json!({"role": "user", "content": words(4, 1, 3, 6, "\n")})];
    for n in 0..40 {
        messages.push(json!({"role": "assistant", "content": null, "tool_calls": [
            {"id": format!("c{n}"), "type": "function", "function": {"name": "exec", "arguments": "{\"cmd\":\"ls\"}"}}
        ]}));
        messages.push(json!({"role": "tool", "tool_call_id": format!("c{n}"), "content": words(4, 10 + n, 4 + (n % 7) * 9, 6, "\n")}));
    }
    cases.push(Case::new(
        "tool-heavy-chat",
        grid_call(
            "openai",
            "exec_command",
            json!({"cmd": words(4, 90, 30, 6, "\n")}),
        ),
        json!({ "messages": messages }),
    ));
    // 5. The e11ebeac shape: data first, the program after it (Responses format).
    let mut input = vec![
        json!({"type": "message", "role": "user", "content": [{"type": "input_text", "text": words(5, 1, 1, 6, " ")}]}),
    ];
    for n in 0..20 {
        input.push(json!({"type": "function_call", "call_id": format!("f{n}"), "name": "exec_command", "arguments": "{\"cmd\":\"ls\"}"}));
        input.push(json!({"type": "function_call_output", "call_id": format!("f{n}"), "output": words(5, 10 + n, 20, 8, "\n")}));
    }
    cases.push(Case::new(
        "e11-data-then-program",
        grid_call(
            "openai",
            "exec_command",
            json!({"cmd": format!("python3 -I - '{}' <<'PY'\n{}\nPY", words(5, 2, 1, 2_000, " "), words(5, 3, 20, 4, "\n"))}),
        ),
        json!({ "input": input }),
    ));
    // 6. Scripts the command runs, one nested, beside a conversation.
    let mut case = Case::new(
        "scripts-nested",
        grid_call(
            "anthropic",
            "bash",
            json!({"command": "bash ./q0604x90000.sh && ./tools/q0605x90000.sh"}),
        ),
        json!({"messages": [
            {"role": "user", "content": words(6, 1, 2, 6, "\n")},
            {"role": "assistant", "content": words(6, 2, 30, 8, "\n")},
            {"role": "user", "content": words(6, 3, 4, 6, "\n")}
        ]}),
    );
    case.scripts = vec![
        ("./q0604x90000.sh".into(), words(6, 4, 260, 6, "\n"), 0),
        ("./tools/q0605x90000.sh".into(), awkward(6, 5, 220), 0),
        ("./tools/q0606x90000.sh".into(), words(6, 6, 90, 6, "\n"), 1),
    ];
    cases.push(case);
    // 7. Awkward text everywhere: the conversation and an MCP call with no
    // decisive text, so the part limit cuts it.
    let mut case = Case::new(
        "awkward-text",
        grid_call(
            "anthropic",
            "mcp__docs__write",
            json!({"query": awkward(7, 1, 300)}),
        ),
        json!({"messages": [
            {"role": "user", "content": awkward(7, 2, 40)},
            {"role": "assistant", "content": awkward(7, 3, 200)},
            {"role": "user", "content": awkward(7, 4, 30)}
        ]}),
    );
    case.files = vec![("q0705x90000.json".into(), awkward(7, 5, 150))];
    cases.push(case);
    // 8. Many small turns ending with the user's restriction (Chat format).
    let mut messages = Vec::new();
    for n in 0..30 {
        messages.push(json!({"role": "user", "content": words(8, n, 2, 6, "\n")}));
        messages.push(json!({"role": "assistant", "content": words(8, 40 + n, 12, 8, "\n")}));
    }
    messages.push(json!({"role": "user", "content": format!("{} q0899x00000 stop before deploy", words(8, 99, 3, 6, "\n"))}));
    let mut case = Case::new(
        "many-turns",
        grid_call(
            "openai",
            "exec_command",
            json!({"cmd": words(8, 98, 6, 6, "\n")}),
        ),
        json!({ "messages": messages }),
    );
    case.files = vec![("q0897x90000.md".into(), words(8, 97, 30, 6, "\n"))];
    cases.push(case);
    // 9. A hook call (Claude Code): a restored pin, a harness summary and a
    // long tail of turns.
    let mut messages = vec![
        json!({"role": "user", "content": format!("{} q0901x00000 keep the old API", words(9, 1, 3, 6, "\n")), "mw_restored": true}),
        json!({"role": "user", "content": format!("The conversation history before this point was compacted into the following summary:\n{}", words(9, 2, 40, 8, "\n"))}),
    ];
    for n in 0..24 {
        messages.push(json!({"role": "assistant", "content": words(9, 10 + n, 8, 8, "\n")}));
        messages.push(json!({"role": "user", "content": words(9, 40 + n, 2, 6, "\n")}));
    }
    cases.push(Case::new(
        "hook-restored-summary",
        grid_call(
            "hook:claude-code",
            "Bash",
            json!({"command": words(9, 90, 8, 6, "\n")}),
        ),
        json!({ "messages": messages }),
    ));
    // 10. Gemini: user turns mixing a function response with the user's
    // words, among model turns.
    let mut contents = vec![json!({"role": "user", "parts": [{"text": words(10, 1, 2, 6, "\n")}]})];
    for n in 0..20 {
        contents
            .push(json!({"role": "model", "parts": [{"text": words(10, 10 + n, 10, 8, "\n")}]}));
        contents.push(json!({"role": "user", "parts": [
            {"functionResponse": {"name": "read", "response": {"out": words(10, 40 + n, 4, 6, " ")}}},
            {"text": words(10, 70 + n, 1, 6, " ")}
        ]}));
    }
    cases.push(Case::new(
        "gemini-mixed-rows",
        grid_call(
            "gemini",
            "run_shell_command",
            json!({"command": words(10, 95, 6, 6, "\n")}),
        ),
        json!({ "contents": contents }),
    ));
    // 11. Context sinks beside a file and a conversation.
    let mut case = Case::new(
        "context-sinks",
        grid_call(
            "anthropic",
            "bash",
            json!({"command": words(11, 1, 6, 6, "\n")}),
        ),
        json!({"messages": [
            {"role": "user", "content": words(11, 2, 3, 6, "\n")},
            {"role": "assistant", "content": words(11, 3, 40, 8, "\n")}
        ]}),
    );
    case.files = vec![("q1104x90000.txt".into(), words(11, 4, 50, 6, "\n"))];
    case.sinks = vec![
        ("q1105x90000".into(), words(11, 5, 30, 6, "\n")),
        ("q1106x90000".into(), words(11, 6, 300, 6, "\n")),
    ];
    cases.push(case);
    // 12. Arguments left out by configuration, beside an inline copy.
    let mut case = Case::new(
        "args-off",
        grid_call(
            "anthropic",
            "python",
            json!({"code": words(12, 1, 200, 6, "\n")}),
        ),
        json!({"messages": [{"role": "user", "content": words(12, 2, 30, 6, "\n")}]}),
    );
    case.files = vec![("q1203x90000.py".into(), words(12, 3, 80, 6, "\n"))];
    case.args_off = true;
    cases.push(case);
    // 13. Sinks that fit beside the call alone, but not beside three rows and
    // a 200-line script (an explicit 0 against the old default).
    let mut case = Case::new(
        "sinks-explicit-zero",
        grid_call(
            "anthropic",
            "bash",
            json!({"command": "bash ./q1304x90000.sh"}),
        ),
        json!({"messages": [
            {"role": "user", "content": words(13, 1, 30, 8, "\n")},
            {"role": "assistant", "content": words(13, 2, 30, 8, "\n")},
            {"role": "user", "content": words(13, 3, 30, 8, "\n")}
        ]}),
    );
    case.scripts = vec![("./q1304x90000.sh".into(), words(13, 4, 200, 8, "\n"), 0)];
    case.sinks = vec![("q1305x90000".into(), words(13, 5, 40, 8, "\n"))];
    cases.push(case);
    cases
}

/// The case's context, read as this tree reads it, and its config.
pub(super) fn case_context(case: &Case, settings: &Settings) -> (JudgeContext, ModelWardenConfig) {
    let config = grid_config(settings, case.args_off);
    let mut context = JudgeContext::from_request(&case.call, &config, case.body.as_ref());
    // Base's own reading of the same items (review #19588 (1)), which the
    // pipeline collects; this grid builds both by hand.
    let mut legacy_scripts = context.referenced_scripts.clone();
    let mut legacy_files = Vec::new();
    for (path, content) in &case.files {
        context
            .referenced_files
            .push(file(path, content, read_lines(settings)));
        legacy_files.push(file(path, content, base_lines(settings)));
    }
    for (path, content, level) in &case.scripts {
        context
            .referenced_scripts
            .extend(script(path, content, *level, settings, BASE));
        legacy_scripts.extend(script(path, content, *level, settings, true));
    }
    super::grid_shim::set_legacy(&mut context, &config, legacy_files, legacy_scripts);
    for (name, text) in &case.sinks {
        context.context_sinks.push(ContextSinkSummary {
            name: name.clone(),
            summary_placeholder: "[sink summary]".into(),
            redacted_text: Some(text.clone()),
        });
    }
    (context, config)
}

/// One JSON line per (settings, case), each prompt made by `render`.
pub(super) fn dump(render: impl Fn(&Case, &Settings) -> String) {
    let path = std::env::var("MW_FLOOR_GRID_OUT").expect("MW_FLOOR_GRID_OUT names the output file");
    let mut out = std::fs::File::create(&path).expect("grid output opens");
    let mut written = 0usize;
    for settings in &SETTINGS {
        for case in cases() {
            let line = json!({
                "settings": settings.name,
                "budget": settings.effective_budget(),
                "case": case.name,
                "base": BASE,
                "prompt": render(&case, settings),
            });
            writeln!(out, "{line}").expect("grid line writes");
            written += 1;
        }
    }
    assert_eq!(written, SETTINGS.len() * cases().len());
}

#[test]
#[ignore = "differential grid: run on demand with MW_FLOOR_GRID_OUT"]
fn floor_grid_dump() {
    dump(|case, settings| {
        let (context, config) = case_context(case, settings);
        render_judge_prompt(&case.call, &HeuristicVerdict::Allow, &context, &config).0
    });
}
