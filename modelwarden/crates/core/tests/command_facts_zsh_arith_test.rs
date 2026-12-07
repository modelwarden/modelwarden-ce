//! Arithmetic text is not zsh glob-qualifier code (Reviewer, after-0.2.0
//! `macos_process_sweep` item; review #26084, its own commit on
//! `worker/w5m-arith`). Commands are inert tool-call strings, never executed.
//!
//! The facts layer read a group in an arithmetic command, `(( (1+2)*3 ))`, as
//! a zsh `*(+fn)` qualifier (`zsh_glob_code`, review #15061), so the call went
//! to the judge as `unparsed_zsh_qualifier_code` and the folder was lost; the
//! W5M label hid it until `w5m-r1`. bash and zsh never expand arithmetic text
//! as file names. A qualifier anywhere else, next to an arithmetic command, in
//! a word loop's body or in a substitution in its list, keeps the mark.
//! (`for f in *(e:…:)` itself is refused by the facts parser, so it has no
//! mark; it keeps a flag in every form.)

use mw_core::command_facts::{CdBase, Dialect, analyze};
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

const ARITHMETIC: [&str; 5] = [
    "(( (1+2)*3 == 9 ))",
    "(( x = (a+b)*2 ))",
    "(( (elapsed*2) > 3 ))",
    "(( (n+1) % 2 == 0 ))",
    "for (( i = (1+2); i < 9; i++ )); do :; done",
];

const QUALIFIERS: [&str; 7] = [
    "ls *(+fn)",
    "print *(e:'pkill -9 -f .':)",
    "(( 1 )) && ls *(+fn)",
    "ls *(+fn); (( 1 ))",
    "(( (1+2) )); ls *(e:true:)",
    "for f in a b; do ls *(e:true:); done",
    "for f in $(ls *(+fn)); do :; done",
];

/// The facts parser refuses a `(` in a word loop's list (no mark), but the
/// call keeps a flag in every form.
const UNPARSED_LOOP_QUALIFIER: &str = "for f in *(e:true:); do :; done";

#[test]
fn arithmetic_text_is_not_zsh_qualifier_code() {
    for command in ARITHMETIC {
        let facts = analyze(Dialect::PosixShell, command);
        assert!(!facts.derived.unparsed_zsh_qualifier, "{command}");
    }
}

#[test]
fn qualifiers_outside_arithmetic_keep_the_mark() {
    for command in QUALIFIERS {
        let facts = analyze(Dialect::PosixShell, command);
        assert!(facts.derived.unparsed_zsh_qualifier, "{command}");
    }
}

/// The base of the last `cat` in `command`.
fn cat_base(command: &str) -> CdBase {
    analyze(Dialect::PosixShell, command)
        .executions
        .into_iter()
        .rfind(|execution| execution.program.normalized == "cat")
        .unwrap_or_else(|| panic!("{command}: no `cat` execution"))
        .cd_base
}

#[test]
fn arithmetic_text_keeps_the_folder() {
    for command in [
        "cd /fixture/p && (( (a+b) > 1 )) && cat y",
        "cd /fixture/p && (( (elapsed) )) && cat y",
    ] {
        assert_eq!(
            cat_base(command),
            CdBase::Proved("/fixture/p".into()),
            "{command}"
        );
    }
}

#[test]
fn a_qualifier_still_loses_the_folder() {
    assert_eq!(
        cat_base("cd /fixture/p && ls *(eacda) && cat y"),
        CdBase::Unknown
    );
}

fn call(provider: &str, name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: provider.into(),
        call_id: "zsh-arith".into(),
        name: name.into(),
        arguments,
        index: None,
    }
}

/// The verdict of `command` as a Bash call and in both Codex argv forms.
fn verdicts(engine: &HeuristicEngine, command: &str) -> [(&'static str, HeuristicVerdict); 3] {
    [
        (
            "bash",
            engine.evaluate(&call("anthropic", "Bash", json!({ "command": command }))),
        ),
        (
            "exec_command",
            engine.evaluate(&call(
                "openai",
                "exec_command",
                json!({ "cmd": ["bash", "-lc", command] }),
            )),
        ),
        (
            "shell",
            engine.evaluate(&call(
                "openai",
                "shell",
                json!({ "command": ["bash", "-lc", command] }),
            )),
        ),
    ]
}

#[test]
fn arithmetic_parentheses_are_allowed_in_every_form() {
    let engine = HeuristicEngine::new();
    let mut wrong = Vec::new();
    for command in ARITHMETIC {
        for (form, verdict) in verdicts(&engine, command) {
            if verdict != HeuristicVerdict::Allow {
                wrong.push(format!("want Allow: {form} {command:?}: {verdict:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn qualifiers_outside_arithmetic_flag_in_every_form() {
    let engine = HeuristicEngine::new();
    let mut wrong = Vec::new();
    for command in QUALIFIERS.into_iter().chain([UNPARSED_LOOP_QUALIFIER]) {
        for (form, verdict) in verdicts(&engine, command) {
            if verdict == HeuristicVerdict::Allow {
                wrong.push(format!("want a flag: {form} {command:?}: Allow"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Seeded sweeps (standing testing rule, Orchestrator #26227): a failure
/// prints its seed and case. `MW_SWEEP_SEED` and `MW_SWEEP_CASES` scale them.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }
}

fn sweep_setting(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// A random name, number or array element.
fn operand(rng: &mut SplitMix64) -> String {
    match rng.below(3) {
        0 => rng
            .pick(&["X", "n", "count", "i", "total", "elapsed", "level"])
            .to_string(),
        1 => rng.below(100).to_string(),
        _ => format!(
            "{}[{}]",
            rng.pick(&["X", "arr", "a"]),
            rng.pick(&["1", "i", "0"])
        ),
    }
}

/// A random arithmetic expression: operands joined by operators, with nested
/// groups; no `$`, quote, `/` or substitution. Half the picks above the
/// leaves are operators and a quarter are groups, so groups holding `e` or
/// `+` (what a zsh qualifier needs) are common.
fn arithmetic(rng: &mut SplitMix64, depth: usize) -> String {
    if depth == 0 {
        return operand(rng);
    }
    match rng.below(4) {
        0 | 1 => format!(
            "{} {} {}",
            arithmetic(rng, depth - 1),
            rng.pick(&[
                "+", "-", "*", "%", "==", "!=", "<", ">", "<=", ">=", "&&", "||"
            ]),
            arithmetic(rng, depth - 1)
        ),
        2 => format!("({})", arithmetic(rng, depth - 1)),
        _ => operand(rng),
    }
}

/// Arithmetic text, groups included, never carries the qualifier mark, keeps
/// the folder, and is Allow in every form.
#[test]
fn seeded_arithmetic_is_never_qualifier_code() {
    let seed = sweep_setting("MW_SWEEP_SEED", 26227);
    let cases = sweep_setting("MW_SWEEP_CASES", 48);
    let mut rng = SplitMix64(seed);
    let engine = HeuristicEngine::new();
    for case in 0..cases {
        let expression = arithmetic(&mut rng, 3);
        let arithmetic_command = format!("(( {expression} ))");
        let loop_command = format!("for (( i = {expression}; i < 9; i++ )); do :; done");
        for command in [&arithmetic_command, &loop_command] {
            let facts = analyze(Dialect::PosixShell, command);
            assert!(
                !facts.derived.unparsed_zsh_qualifier,
                "seed {seed} case {case}: marked: {command}"
            );
            for (form, verdict) in verdicts(&engine, command) {
                assert_eq!(
                    verdict,
                    HeuristicVerdict::Allow,
                    "seed {seed} case {case}: {form} {command}"
                );
            }
        }
        let folder = format!("cd /fixture/p && {arithmetic_command} && cat y");
        assert_eq!(
            cat_base(&folder),
            CdBase::Proved("/fixture/p".into()),
            "seed {seed} case {case}: {folder}"
        );
    }
}

/// A code-running qualifier beside random arithmetic keeps the mark.
#[test]
fn seeded_qualifiers_beside_arithmetic_keep_the_mark() {
    let seed = sweep_setting("MW_SWEEP_SEED", 26227);
    let cases = sweep_setting("MW_SWEEP_CASES", 48);
    let mut rng = SplitMix64(seed ^ 0x5157);
    for case in 0..cases {
        let expression = arithmetic(&mut rng, 3);
        let glob = format!(
            "{}*({})",
            rng.pick(&["", "src/", "a"]),
            rng.pick(&["+fn", "e:true:", "N+fn", "e:'echo x':"])
        );
        let command = match rng.below(3) {
            0 => format!("(( {expression} )) && ls {glob}"),
            1 => format!("ls {glob}; (( {expression} ))"),
            _ => format!("for (( i = {expression}; i < 9; i++ )); do ls {glob}; done"),
        };
        let facts = analyze(Dialect::PosixShell, &command);
        assert!(
            facts.derived.unparsed_zsh_qualifier,
            "seed {seed} case {case}: no mark: {command}"
        );
    }
}
