//! Orchestrator #26391 item 7 (Reviewer; reviewer's note; probes
//! `.internal/evidence/probe/`). Commands are inert tool-call
//! strings, never executed; the proxy's names are composed from parts.
//!
//! Item 7: a shell given a script file inside an argument command
//! (`echo x | xargs bash b.sh`, `find . -exec bash b.sh ';'`, `watch -x`,
//! `trap`) was a heuristic Allow, never judged, while `bash b.sh` alone is
//! `unresolved_script_execution`. W5M's text pass reads a shell's script only
//! at command position; the command facts place this one, so the
//! `script_file_execution` vote now counts it (`x79-p1`: 18 rows).
//!

use mw_core::command_facts::{Dialect, analyze};
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

const SCRIPT_FILE: &str = "script_file_execution";

fn call(provider: &str, name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: provider.into(),
        call_id: "x79".into(),
        name: name.into(),
        arguments,
        index: None,
    }
}

fn bash(command: &str) -> ToolCall {
    call("anthropic", "Bash", json!({ "command": command }))
}

/// The Bash form, then Codex's `exec_command` and `shell` forms.
fn verdicts(engine: &HeuristicEngine, command: &str) -> Vec<(&'static str, HeuristicVerdict)> {
    vec![
        ("bash", engine.evaluate(&bash(command))),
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

fn flag(reason: &str) -> HeuristicVerdict {
    HeuristicVerdict::Flag(reason.into())
}

// ------------------------------------------------------------------ item 7

/// `x79-p1`'s Allow rows: a shell's literal script operand behind `xargs`,
/// `find -exec`/`-execdir`/`-ok`, a direct wrapper inside them, `watch` and
/// `trap`.
const SHELL_SCRIPT_CARRIED: &[&str] = &[
    "echo x | xargs bash b.sh",
    "xargs -0 sh b.sh < list.txt",
    "find . -name '*.txt' -exec bash b.sh {} ';'",
    "find . -exec bash b.sh ';'",
    "find . -name '*.txt' -execdir sh b.sh {} +",
    "find . -ok bash b.sh ';'",
    "echo x | xargs -I{} bash b.sh {}",
    "echo x | xargs bash ./scripts/b.sh",
    "ls | xargs -n1 bash scripts/build.sh",
    "echo x | xargs nice bash b.sh",
    "echo x | xargs env bash b.sh",
    "timeout 10 xargs bash b.sh < list.txt",
    "echo x | xargs bash -c 'bash b.sh'",
    "echo x | xargs zsh b.zsh",
    "echo x | xargs bash -x b.sh",
    "echo x | xargs bash -o pipefail deploy",
    "watch -n 5 bash b.sh",
    "watch -x bash b.sh",
    "trap 'bash b.sh' EXIT",
];

#[test]
fn a_shell_script_inside_an_argument_command_is_judged() {
    let engine = HeuristicEngine::new();
    for command in SHELL_SCRIPT_CARRIED {
        for (form, verdict) in verdicts(&engine, command) {
            if form == "bash" {
                assert_eq!(verdict, flag(SCRIPT_FILE), "{form} {command:?}");
            } else {
                assert_ne!(verdict, HeuristicVerdict::Allow, "{form} {command:?}");
            }
        }
    }
    // Already flagged by another reason in the Bash form; the Codex forms
    // were Allow (`x79-p1`, X04).
    let piped = "printf 'a' | xargs -0 sh b.sh";
    for (form, verdict) in verdicts(&engine, piped) {
        assert_ne!(verdict, HeuristicVerdict::Allow, "{form} {piped:?}");
    }
}

/// A shell that runs no script file there keeps its reading: inline code, a
/// parse-only check (the `bash -n` rule), other programs under the same
/// carriers, and a shell at command position (W5M's, unchanged).
#[test]
fn shells_that_run_no_script_file_keep_their_reading() {
    let engine = HeuristicEngine::new();
    for command in [
        "echo x | xargs bash -n b.sh",
        "echo x | xargs sh -c 'echo \"$1\"' _",
        "echo x | xargs echo",
        "find . -name '*.rs' -exec grep -l foo {} +",
        "find . -type f -exec wc -l {} ';'",
        "git ls-files '*.sh' | xargs shellcheck",
        "find . -name '*.sh' -exec shellcheck {} +",
        "bash -n b.sh",
    ] {
        assert_eq!(
            engine.evaluate(&bash(command)),
            HeuristicVerdict::Allow,
            "bash {command:?}"
        );
    }
    assert_eq!(
        engine.evaluate(&bash("bash b.sh")),
        flag("unresolved_script_execution")
    );
    assert_eq!(
        engine.evaluate(&bash("echo x | xargs python3 tools/report.py")),
        flag(SCRIPT_FILE)
    );
}

/// The Judge is told which file and which shell: the script is listed as not
/// read in advance, by its interpreter, and only named (an argument
/// command's file is never shown up front, review #13137 (i)).
#[test]
fn the_carried_script_is_named_with_its_shell() {
    let runs = mw_core::heuristic::unrecorded_local_script_runs(&analyze(
        Dialect::PosixShell,
        "echo x | xargs bash scripts/b.sh",
    ));
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert_eq!(runs[0].path, "scripts/b.sh");
    assert_eq!(runs[0].interpreter.as_deref(), Some("bash"));
    assert!(!runs[0].placed_by_spelling);
    // `-o` takes a value: the script is the word after it.
    let runs = mw_core::heuristic::unrecorded_local_script_runs(&analyze(
        Dialect::PosixShell,
        "echo x | xargs bash -o pipefail scripts/b.sh",
    ));
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert_eq!(runs[0].path, "scripts/b.sh");
}

/// Item 7's scope: a shell at command position stays W5M's. With W5M's row
/// switched off, `bash scripts/b.sh` never becomes a script-file run here,
/// while the same shell inside `xargs` still is.
#[test]
fn a_shell_at_command_position_stays_w5ms() {
    let w5m_off = HeuristicEngine::with_patterns(
        mw_core::heuristic::default_patterns()
            .into_iter()
            // W5M reports `unresolved_script_execution` through this row.
            .filter(|row| row.name == "macos_process_sweep")
            .map(|mut row| {
                row.enabled = "false".into();
                row
            })
            .collect(),
    );
    assert_ne!(
        w5m_off.evaluate(&bash("bash scripts/b.sh")),
        flag(SCRIPT_FILE)
    );
    assert_eq!(
        w5m_off.evaluate(&bash("echo x | xargs bash scripts/b.sh")),
        flag(SCRIPT_FILE)
    );
}

// ---------------------------------------------------------- seeded sweeps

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

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[(self.next() % items.len() as u64) as usize]
    }
}

fn sweep_setting(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

const CARRIERS: &[&str] = &[
    "echo x | xargs {}",
    "xargs -0 {} < list.txt",
    "ls | xargs -n1 {}",
    "find . -name '*.txt' -exec {} ';'",
    "find . -execdir {} +",
    "watch -x {}",
    "echo x | xargs nice {}",
    "echo x | xargs env {}",
];
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh"];
const OPTIONS: &[&str] = &["", "-x ", "-e ", "-u ", "-o pipefail ", "-eu "];
const SCRIPTS: &[&str] = &["b.sh", "./scripts/b.sh", "tools/run.bash", "deploy"];

/// Invariant (item 7): a shell given a literal script file inside an argument
/// command is never a heuristic Allow; the same shell given inline code or a
/// parse-only check never raises `script_file_execution`.
#[test]
fn seeded_sweep_carried_shell_scripts() {
    let engine = HeuristicEngine::new();
    let seed = sweep_setting("MW_SWEEP_SEED", 0x79_0007);
    let mut rng = SplitMix64(seed);
    for case in 0..sweep_setting("MW_SWEEP_CASES", 96) {
        let carrier = rng.pick(CARRIERS);
        let inner = format!(
            "{} {}{}",
            rng.pick(SHELLS),
            rng.pick(OPTIONS),
            rng.pick(SCRIPTS)
        );
        let runs = carrier.replace("{}", &inner);
        assert_ne!(
            engine.evaluate(&bash(&runs)),
            HeuristicVerdict::Allow,
            "seed {seed:#x} case {case}: {runs:?}"
        );
        let inert = match rng.next() % 2 {
            0 => format!("{} -n {}", rng.pick(SHELLS), rng.pick(SCRIPTS)),
            _ => format!("{} -c 'echo ok'", rng.pick(SHELLS)),
        };
        let inert = carrier.replace("{}", &inert);
        assert_ne!(
            engine.evaluate(&bash(&inert)),
            flag(SCRIPT_FILE),
            "seed {seed:#x} case {case}: {inert:?}"
        );
    }
}
