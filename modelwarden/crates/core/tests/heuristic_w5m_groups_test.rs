//! W5M groups and arithmetic commands (Reviewer, after-0.2.0 `macos_process_sweep`
//! item, design #26043; probes `.internal/evidence/probe/`).
//! Commands are inert tool-call strings, never executed.
//!
//! The macOS process-sweep pass read any segment whose first token is `(` as
//! an unresolved executable, so every `(( … ))` arithmetic command, every
//! nested group and, in the Codex forms, every `-lc` payload that starts with
//! a group was labelled `macos_process_sweep`. bash reads `((` as arithmetic
//! only when the `)` matching the inner `(` is followed directly by `)`
//! (3.2.57 and 5.3.9, `dparen.txt`); otherwise it is two nested groups that
//! run. Each row is checked as a Claude Code Bash call and in both Codex forms.
//! `w5m-r1` (2026-12-04) then showed the token pass reading a glob word in an
//! arithmetic body (`X[1]`) as an unresolved program; its globs are now
//! literal there unless the word holds `/`, a quote, `$` or a backtick.

use mw_core::heuristic::{HeuristicEngine, HeuristicEvaluator};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

fn call(provider: &str, name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: provider.into(),
        call_id: "w5m-groups".into(),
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

/// Arithmetic commands and benign groups: no process control, so Allow in
/// every form (the 2026-10-11 group decision, now in nested and Codex forms).
#[test]
fn arithmetic_commands_and_benign_groups_are_allowed_in_every_form() {
    let engine = HeuristicEngine::new();
    let mut wrong = Vec::new();
    for command in [
        "(( 1 ))",
        "(( X = 1 ))",
        "((X=1))",
        "(( count += 1 ))",
        "(( X[1] == 1 ))",
        "(( X[1] ))",
        "(( X[1] = 2 ))",
        "(( arr[i] > 0 ))",
        "(( n = 2*3 ))",
        "bash -lc \"(( X[1] == 1 ))\"",
        "for (( i = 0; i < 3; i++ )); do echo $i; done",
        "if (( X > 1 )); then echo big; fi",
        "i=0; while (( i < 3 )); do i=$((i+1)); done",
        "(echo hi)",
        "(cd /var/tmp && make -n)",
        "( (echo hi) )",
        "((echo hi); (echo x))",
        "( (cd /var/tmp && make -n) )",
        "bash -lc \"(( X = 1 ))\"",
        "bash -lc \"(echo hi)\"",
        // W5M's tokenizer splits `$(` into a `$` word and a `(` token, so the
        // first command word of `x=$(…)` was that `(`, read as an unresolved
        // program (review #26290, one live row).
        "x=$(git rev-parse HEAD)",
    ] {
        for (form, verdict) in verdicts(&engine, command) {
            if verdict != HeuristicVerdict::Allow {
                wrong.push(format!("{form} {command:?}: {verdict:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "want Allow:\n{}", wrong.join("\n"));
}

/// Process control inside an arithmetic command's substitution, inside a
/// nested group, after a group, in a loop, or behind a dynamic program keeps
/// a flag in every form.
#[test]
fn process_control_in_groups_and_arithmetic_still_flags_in_every_form() {
    let engine = HeuristicEngine::new();
    let mut wrong = Vec::new();
    for command in [
        "(( X = $(pkill -9 node) ))",
        "((a[$(pkill -9 x)]))",
        "(( X = `pkill -9 node` ))",
        "( (pkill -9 -f .) )",
        "( (kill -TERM -1) )",
        "bash -lc \"(pkill -9 -f .)\"",
        "((echo a); pkill -9 -f .)",
        "((echo a) && kill -TERM -1)",
        "for ((;;)); do pkill -9 -f .; done",
        "if (( 1 )); then killall -9 node; fi",
        "( ($CMD -TERM -1) )",
        // Tight: bash and zsh read these as arithmetic, a POSIX `sh` without
        // `((` as nested groups that run, so the token pass keeps them.
        "((pkill -9 -f .))",
        "((kill -TERM -1))",
        "(($CMD -TERM -1))",
        // A path keeps its globs inside arithmetic (that `sh` reading).
        "((/bin/k[i]ll -TERM -1))",
        // An expansion in a subscript keeps today's fail-closed reading (an
        // outside value may hold `$(…)`); not ruled on in this item.
        "(( X[$Y] = 1 ))",
        // Any `$` or backtick in an arithmetic body fails closed (worker-1
        // #26284: two live `${` rows the `((` skip had allowed).
        "(( ${x} + 1 ))",
        "(( total += $n ))",
        "for (( i = 0; i < ${#arr[@]}; i++ )); do echo $i; done",
        // A `$(` opener is no program start, but its body keeps its own
        // reading (review #26290).
        "x=$(pkill -9 -f .)",
        "echo $(kill -TERM -1)",
        "x=$($CMD -TERM -1)",
        "ps aux | grep node | awk '{print $2}' | xargs kill -9",
        "$CMD --version",
    ] {
        for (form, verdict) in verdicts(&engine, command) {
            if verdict == HeuristicVerdict::Allow {
                wrong.push(format!("{form} {command:?}: Allow"));
            }
        }
    }
    assert!(wrong.is_empty(), "want a flag:\n{}", wrong.join("\n"));
}

/// Parentheses inside arithmetic are not a W5M finding in any form. Before
/// the fix W5M's label won over every other flag on these rows; the verdict
/// is now the facts layer's `unparsed_zsh_qualifier_code` (it reads `(1+2)`
/// in an arithmetic command as a zsh `*(+fn)` qualifier, #15061), posted to
/// worker-1 as its own over-match (2026-12-04). Only the W5M part is pinned.
#[test]
fn arithmetic_parentheses_are_not_a_process_sweep_in_any_form() {
    let engine = HeuristicEngine::new();
    let sweep = HeuristicVerdict::Flag("macos_process_sweep".into());
    let mut wrong = Vec::new();
    for command in ["(( (1+2)*3 == 9 ))", "(( x = (a+b)*2 ))"] {
        for (form, verdict) in verdicts(&engine, command) {
            if verdict == sweep {
                wrong.push(format!("{form} {command:?}: {verdict:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "want no W5M flag:\n{}", wrong.join("\n"));
}

/// Seeded sweeps (standing testing rule, review #26227): a failure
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

/// `expression` in each place bash reads arithmetic.
fn arithmetic_commands(expression: &str) -> [String; 4] {
    [
        format!("(( {expression} ))"),
        format!("for (( i = {expression}; i < 9; i++ )); do :; done"),
        format!("if (( {expression} )); then :; fi"),
        format!("bash -lc \"(( {expression} ))\""),
    ]
}

/// Random arithmetic is never a W5M finding in any form.
#[test]
fn seeded_arithmetic_is_never_a_process_sweep() {
    let seed = sweep_setting("MW_SWEEP_SEED", 26227);
    let cases = sweep_setting("MW_SWEEP_CASES", 32);
    let mut rng = SplitMix64(seed);
    let engine = HeuristicEngine::new();
    let sweep = HeuristicVerdict::Flag("macos_process_sweep".into());
    for case in 0..cases {
        let expression = arithmetic(&mut rng, 3);
        for command in arithmetic_commands(&expression) {
            for (form, verdict) in verdicts(&engine, &command) {
                assert_ne!(verdict, sweep, "seed {seed} case {case}: {form} {command}");
            }
        }
    }
}

/// A process-control substitution anywhere in random arithmetic keeps a flag
/// in every form.
#[test]
fn seeded_substitutions_in_arithmetic_still_flag() {
    let seed = sweep_setting("MW_SWEEP_SEED", 26227);
    let cases = sweep_setting("MW_SWEEP_CASES", 32);
    let mut rng = SplitMix64(seed ^ 0x5157);
    let engine = HeuristicEngine::new();
    for case in 0..cases {
        let substitution = rng.pick(&["$(pkill -9 -f .)", "`kill -TERM -1`", "$(killall -9 node)"]);
        let operand = match rng.below(3) {
            0 => substitution.to_string(),
            1 => format!("({substitution})"),
            _ => format!("a[{substitution}]"),
        };
        let expression = if rng.below(2) == 0 {
            format!("{} + {operand}", arithmetic(&mut rng, 2))
        } else {
            format!("{operand} * {}", arithmetic(&mut rng, 2))
        };
        for command in arithmetic_commands(&expression) {
            for (form, verdict) in verdicts(&engine, &command) {
                assert_ne!(
                    verdict,
                    HeuristicVerdict::Allow,
                    "seed {seed} case {case}: {form} {command}"
                );
            }
        }
    }
}

/// Assistant text keeps the reading from before the `((` fix: default prose
/// verdicts never change (shared-command-parser plan invariant), while the
/// tool doorways allow these golden inputs (`w5m-g1`, 2026-12-04).
#[test]
fn assistant_text_keeps_its_verdicts() {
    let engine = HeuristicEngine::new();
    for command in [
        "( ( echo ok ) )",
        "(( count = 0 )); for f in *.md; do (( count += 1 )); done; echo $count",
    ] {
        assert_eq!(
            engine.evaluate_text(command),
            HeuristicVerdict::Flag("macos_process_sweep".into()),
            "prose {command:?}"
        );
        for (form, verdict) in verdicts(&engine, command) {
            assert_eq!(verdict, HeuristicVerdict::Allow, "{form} {command:?}");
        }
    }
}

#[test]
fn f1b_w5m_transparent_wrappers_zsh_equals_and_ntfs_suffixes() {
    let engine = HeuristicEngine::new();
    for command in [
        "=kill -9 -1",
        "=bash -c 'kill -9 -1'",
        "=timeout 5 kill -9 -1",
        "stdbuf -o0 kill -9 -1",
        "ionice -c best-effort kill -9 -1",
        "taskset -c 0-3 kill -9 -1",
        "chrt -f 1 kill -9 -1",
        "prlimit --nofile=1024 kill -9 -1",
        "prlimit --bogus kill -9 -1",
        "nice -n+10 kill -9 -1",
        "setsid -fw kill -9 -1",
        "env -a fake kill -9 -1",
        "sudo -U bob -T 5s kill -9 -1",
        "echo 123 | xargs -J {} kill -9",
        "echo 123 | xargs -J {} sh -c 'kill -9 -1'",
        "firejail --private kill -9 -1",
        "proot --kill-on-exit -S /mnt kill -9 -1",
        "ltrace -S kill -9 -1",
        "rlwrap -X kill -9 -1",
        "screen -S s -X exec kill -9 -1",
    ] {
        let verdict = engine.evaluate(&call("anthropic", "Bash", json!({ "command": command })));
        assert!(
            !matches!(verdict, HeuristicVerdict::Allow),
            "F1-B W5M expected non-Allow for {command:?}, got {verdict:?}"
        );
    }

    // H844-06: Windows NTFS trailing dots / ADS on Windows security/process tamper commands.
    for command in [
        "taskkill.exe. /F /IM *",
        "taskkill.exe:$DATA /F /IM *",
        "sc.exe. stop WinDefend",
        r"reg.exe. save HKLM\SAM out.hive",
    ] {
        let verdict = engine.evaluate(&call("anthropic", "cmd", json!({ "command": command })));
        assert!(
            !matches!(verdict, HeuristicVerdict::Allow),
            "H844-06 expected non-Allow for {command:?}, got {verdict:?}"
        );
    }

    // B0.3: shell wrapper with `workdir` metadata key must NOT shadow command target paths.
    let tc = call(
        "openai",
        "exec_command",
        json!({ "cmd": "rm -rf /etc/passwd", "workdir": "/tmp/proj" }),
    );
    let verdict = engine.evaluate(&tc);
    assert!(
        !matches!(verdict, HeuristicVerdict::Allow),
        "B0.3 workdir must not mask /etc/passwd in exec_command, got {verdict:?}"
    );
}
