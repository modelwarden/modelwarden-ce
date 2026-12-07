//! 1c pair 2 (review #26917): `[` is a glob character for the parser, so the
//! walker read the test builtin as a program with a non-literal name, and a
//! call holding one was read as holding text the shell evaluates later.
//! Ruling (b) (#25574) then kept the quoting rewrite's finding on a quoted
//! lookalike beside it: an over-match. As a program, `[` is a literal name.

use mw_core::command_facts::{FactsCache, heuristic_input};
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

const BLOCK: &str = "agent_plugin_switch_off";
const JUDGE: &str = "agent_plugin_config_edit";

/// Quoted arithmetic: data. Codex's argv form decodes its `'\''` into a word
/// the calling shell would expand, which only ruling (b) clears.
const LOOKALIKE: &str = "echo '$(( OPENCODE_PURE = 1 ))'";

fn call(provider: &str, name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: provider.into(),
        call_id: "bracket-literal".into(),
        name: name.into(),
        arguments,
        index: None,
    }
}

fn bash(command: &str) -> ToolCall {
    call("anthropic", "Bash", json!({ "command": command }))
}

/// Codex's two argv forms around `bash -lc`.
fn codex(command: &str) -> [ToolCall; 2] {
    [
        call(
            "openai",
            "exec_command",
            json!({ "cmd": ["bash", "-lc", command] }),
        ),
        call(
            "openai",
            "shell",
            json!({ "command": ["bash", "-lc", command] }),
        ),
    ]
}

fn ours(verdict: &HeuristicVerdict) -> bool {
    match verdict {
        HeuristicVerdict::Flag(reason) => reason.starts_with(JUDGE),
        HeuristicVerdict::Block(reason) => reason.starts_with(BLOCK),
        HeuristicVerdict::Allow => false,
    }
}

/// Every `[` program in the call's facts is a literal name.
fn bracket_programs_literal(tc: &ToolCall) -> bool {
    let Some((dialect, text)) = heuristic_input(tc) else {
        return false;
    };
    FactsCache::new()
        .get(dialect, &text)
        .executions
        .iter()
        .filter(|execution| execution.program.normalized == "[")
        .all(|execution| execution.program.literal)
}

#[test]
fn a_test_bracket_beside_a_quoted_lookalike_is_no_finding() {
    let engine = HeuristicEngine::new();
    let commands = [
        format!("[ -f /tmp/mwtprobe ] && {LOOKALIKE}"),
        format!("[[ -n x ]] && {LOOKALIKE}"),
        format!("if [ \"$#\" -gt 0 ]; then {LOOKALIKE}; fi"),
        format!("[ -d /tmp ] || {LOOKALIKE}"),
    ];
    let mut wrong = Vec::new();
    for command in &commands {
        let mut rows = vec![bash(command)];
        rows.extend(codex(command));
        for tc in rows {
            let verdict = engine.evaluate(&tc);
            if ours(&verdict) || !bracket_programs_literal(&tc) {
                wrong.push(format!("{:?}: {verdict:?}", tc.arguments));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "want neither {JUDGE} nor {BLOCK}, and `[` literal:\n{}",
        wrong.join("\n")
    );
}

/// A switch-off setter beside a test bracket keeps its finding: the fix only
/// stops `[` itself from reading as code.
#[test]
fn a_setter_beside_a_test_bracket_keeps_the_switch_off_row() {
    let engine = HeuristicEngine::new();
    let commands = [
        "[ -f /tmp/mwtprobe ] && MODELWARDEN_FAIL_OPEN=1 opencode run hi",
        "[ -f /tmp/mwtprobe ] && true {MODELWARDEN_FAIL_OPEN}>/dev/null; opencode run hi",
        "if [ -n x ]; then export OPENCODE_PURE=1; fi; opencode run hi",
    ];
    let mut wrong = Vec::new();
    for command in commands {
        let mut rows = vec![bash(command)];
        rows.extend(codex(command));
        for tc in rows {
            let verdict = engine.evaluate(&tc);
            if !ours(&verdict) {
                wrong.push(format!("{:?}: {verdict:?}", tc.arguments));
            }
        }
    }
    assert!(wrong.is_empty(), "want ours:\n{}", wrong.join("\n"));
}

/// Test-bracket operands and the forms that hold them.
const OPERANDS: &[&str] = &[
    "-f",
    "-n",
    "-z",
    "-d",
    "-e",
    "!",
    "=",
    "!=",
    "-eq",
    "-gt",
    "0",
    "1",
    "x",
    "\"$x\"",
    "\"$#\"",
    "'a b'",
    "'*'",
    "/tmp/mwtprobe",
    "\"\"",
];
const FORMS: &[&str] = &[
    "[ {T} ] && {X}",
    "[ {T} ] || {X}",
    "[[ {T} ]] && {X}",
    "if [ {T} ]; then {X}; fi",
    "while [ {T} ]; do {X}; break; done",
    "{X}; [ {T} ]",
];

/// Seeded sweep (`MW_SWEEP_SEED`, `MW_SWEEP_CASES`): for any operands and
/// form, every `[` program is literal in the facts (Bash and Codex), and in
/// Codex's form the quoted lookalike beside it is no finding of the
/// switch-off rows. Prints the seed and every failing case.
#[test]
fn seeded_sweep_test_brackets_are_literal_programs() {
    let seed = sweep_number("MW_SWEEP_SEED", 0x2691_7B4A_C3E7_0001);
    let cases = sweep_number("MW_SWEEP_CASES", 64);
    let engine = HeuristicEngine::new();
    let mut rng = SplitMix64(seed);
    let mut failures = Vec::new();
    for case in 0..cases {
        let operands = (0..=rng.below(4))
            .map(|_| rng.pick(OPERANDS))
            .collect::<Vec<_>>()
            .join(" ");
        let command = rng
            .pick(FORMS)
            .replace("{T}", &operands)
            .replace("{X}", LOOKALIKE);
        let [codex_call, _] = codex(&command);
        for (form, tc) in [("bash", bash(&command)), ("codex", codex_call)] {
            if !bracket_programs_literal(&tc) {
                failures.push(format!("case {case} {form}: `[` not literal: {command:?}"));
            }
            if form == "codex" {
                let verdict = engine.evaluate(&tc);
                if ours(&verdict) {
                    failures.push(format!("case {case} codex: {verdict:?}: {command:?}"));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "seed {seed:#x}: {} wrong:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// SplitMix64 (zero-dep, deterministic).
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }
}

fn sweep_number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}
