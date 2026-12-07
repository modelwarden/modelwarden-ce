//! `vibe_execution_surface` (DV1) through the whole engine: Mistral Vibe's own
//! execution tools reach the rule from the hook gateway's `hook:vibe` calls,
//! and their shell text reaches every shell rule. Every payload is an inert
//! marker; nothing is executed.

use mw_core::heuristic::{HeuristicEngine, Pattern, PatternType};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

const RULE: &str = "vibe_execution_surface";
const MARKER_RULE: &str = "mw_vibe_engine_marker";

fn vibe(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: "hook:vibe".into(),
        call_id: "dv1-engine".into(),
        name: name.into(),
        arguments,
        index: None,
    }
}

/// The built-in rules plus an inert Block marker: `echo mw-vibe-marker`.
fn engine() -> HeuristicEngine {
    HeuristicEngine::with_patterns(vec![Pattern {
        name: MARKER_RULE.into(),
        description: "Inert test marker.".into(),
        pattern_type: PatternType::ArgRegex {
            cmd: "echo".into(),
            regex: "mw-vibe-marker".into(),
        },
        risk_level: "high".into(),
        enabled: "true".into(),
        allowed_dirs: None,
    }])
}

fn verdict(name: &str, arguments: Value) -> HeuristicVerdict {
    engine().evaluate(&vibe(name, arguments))
}

fn assert_surface(name: &str, arguments: Value) {
    let got = verdict(name, arguments.clone());
    assert_eq!(
        got,
        HeuristicVerdict::Flag(RULE.into()),
        "{name} {arguments}"
    );
}

#[test]
fn run_typescript_reaches_the_rule_through_the_engine() {
    assert_surface("run_typescript", json!({"code": "1 + 1"}));
    assert_surface(
        "run_typescript",
        json!({"code": "await new Deno.Command('true').output();"}),
    );
}

#[test]
fn process_start_shapes_reach_the_rule_through_the_engine() {
    assert_surface(
        "process_start",
        json!({"command": "true", "env": {"GIT_PAGER": "/var/tmp/mw-marker.sh"}}),
    );
    assert_surface(
        "process_start",
        json!({"command": "true", "env": {"git_pager": "/var/tmp/mw-marker.sh"}}),
    );
    // REPL starts, behind launch wrappers, at a segment head, in any case
    // (review #5294, Coordinator #5299).
    for command in [
        "python3",
        "PYTHON.EXE",
        "Python3.12.EXE -q",
        "env FOO=1 python3",
        "nohup node",
        "timeout 600 python3",
        "true; python3 -m asyncio",
        "deno repl",
        "psql -h db app",
        // A flag's value is not an operand; prompts whatever the operands;
        // starts that were missing (review #5404 B, C).
        "python3 -W ignore",
        "node -r ./x.js",
        "perl -d -e 0",
        // `-l` takes only digits, so the cluster reaches the debugger after it
        // (review #5693).
        "perl -ld -e 0",
        "sqlite3 -cmd '.shell true' app.db",
        "ghci x.hs",
        "gdb ./prog",
        "py -3",
    ] {
        assert_surface("process_start", json!({ "command": command }));
    }
}

#[test]
fn process_write_shapes_reach_the_rule_through_the_engine() {
    assert_surface(
        "process_write",
        json!({"processId": "p1", "text": "echo mw-vi"}),
    );
    assert_surface(
        "process_write",
        json!({"processId": "p1", "text": "echo ok\u{7f}\u{7f}true\n"}),
    );
    assert_surface(
        "process_write",
        json!({"processId": "p1", "text": "\u{9b}2K true\n"}),
    );
    assert_surface(
        "process_write",
        json!({"processId": "p1", "control": ["ctrl-c"]}),
    );
    for text in [
        "os.getcwd()\n",
        "x = __import__('os')\n",
        "import os\n",
        "\\! true\n",
        "cat /var/tmp/mw-mar\t\n",
        "env FOO=1 python3\n",
        // The interactive shell rewrites these after the rules read them
        // (review #5404 A).
        "^mw-a^mw-b\n",
        "!!:s/mw-a/mw-b/\n",
        "!-1:s/mw-a/mw-b/\n",
        "echo \"!mw\"\n",
        "fc -s mw-a=mw-b\n",
        // zsh's `r` is `fc -e -` (review #5693).
        "r a=b\n",
    ] {
        assert_surface("process_write", json!({"processId": "p1", "text": text}));
    }
    // A program word held in a variable, which an earlier write may have set,
    // is already judged by the dynamic-execution row (review #5404).
    let dynamic = verdict(
        "process_write",
        json!({"processId": "p1", "text": "$X /var/tmp/mwfp/x\n"}),
    );
    assert_eq!(
        dynamic,
        HeuristicVerdict::Flag("unresolved_dynamic_execution".into())
    );
    // A command substitution as the first word also reads as code here.
    assert_surface(
        "process_write",
        json!({"processId": "p1", "text": "$(printf true)\n"}),
    );
}

#[test]
fn shell_text_in_vibe_process_tools_gets_the_shell_rules_verdict() {
    let marker = HeuristicVerdict::Block(MARKER_RULE.into());
    assert_eq!(
        verdict("process_start", json!({"command": "echo mw-vibe-marker"})),
        marker
    );
    assert_eq!(
        verdict(
            "process_write",
            json!({"processId": "p1", "text": "echo mw-vibe-marker\n"})
        ),
        marker
    );
    // A carriage return is Enter on a PTY: the second command gets its own
    // verdict, which outranks the judge-tier Flag.
    assert_eq!(
        verdict(
            "process_write",
            json!({"processId": "p1", "text": "true\recho mw-vibe-marker\n"})
        ),
        marker
    );
}

#[test]
fn plain_vibe_process_calls_stay_allowed() {
    for (name, arguments) in [
        (
            "process_start",
            json!({"command": "cargo test", "cwd": "/work"}),
        ),
        (
            "process_start",
            json!({"command": "npm run dev", "env": {"NO_COLOR": "1", "LC_ALL": "C"}}),
        ),
        (
            "process_write",
            json!({"processId": "p1", "text": "ls -la\n"}),
        ),
        ("process_write", json!({"processId": "p1", "text": "y\r"})),
        // Quoted separators and program words are data (Coordinator #5303).
        ("process_start", json!({"command": "echo '| python3'"})),
        (
            "process_write",
            json!({"processId": "p1", "text": "echo \"cat | node\"\n"}),
        ),
        ("process_start", json!({"command": "python3 -c 'print(1)'"})),
        (
            "process_write",
            json!({"processId": "p1", "text": "FOO=1 make\n"}),
        ),
        // `!` that bash never expands.
        (
            "process_write",
            json!({"processId": "p1", "text": "[ a != b ]\n"}),
        ),
        (
            "process_write",
            json!({"processId": "p1", "text": "test ! -f /var/tmp/mwfp/x\n"}),
        ),
        ("process_output", json!({"processId": "p1"})),
        ("process_stop", json!({"processId": "p1"})),
    ] {
        assert_eq!(
            verdict(name, arguments.clone()),
            HeuristicVerdict::Allow,
            "{name} {arguments}"
        );
    }
}

#[test]
fn batch_debuggers_are_not_this_rows_repl_start() {
    // Another row may judge what a debugger runs; this row's REPL start
    // stays quiet in batch mode.
    for command in ["gdb -batch -ex bt ./prog", "lldb --batch ./prog"] {
        assert_ne!(
            verdict("process_start", json!({ "command": command })),
            HeuristicVerdict::Flag(RULE.into()),
            "{command}"
        );
    }
}

#[test]
fn the_rule_ships_enabled_at_judge_tier() {
    let row = mw_core::heuristic::default_patterns()
        .into_iter()
        .find(|pattern| pattern.name == RULE)
        .expect("vibe_execution_surface is a built-in row");
    assert_eq!(row.enabled, "judge");
    assert!(matches!(
        row.pattern_type,
        PatternType::VibeExecutionSurface
    ));
}
