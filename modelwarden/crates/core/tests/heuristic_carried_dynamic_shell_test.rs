//! Orchestrator #26650 (review #26645; review #26651, #26744): a shell inside
//! an argument command whose script is named only at run time —
//! `find … -exec bash {} ';'`, `echo b.sh | xargs bash` — was a heuristic
//! Allow, never judged, while `bash "$f"` at command position is W5M's
//! `unresolved_script_execution`. It is now the same reason, through W5M's
//! own row, so its `enabled` and the reason's tier apply. Live and replay
//! counts: 0 new judge calls, 0 Asks (every such call was already judged).
//! Commands are inert tool-call strings, never executed.

use std::collections::BTreeMap;

use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::{HeuristicEngine, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

const UNRESOLVED: &str = "unresolved_script_execution";

fn call(provider: &str, name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: provider.into(),
        call_id: "dynamic-carrier".into(),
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

const DYNAMIC: &[&str] = &[
    "find scripts -name '*.sh' -exec bash {} ';'",
    "find . -name '*.sh' -exec sh {} +",
    "find . -name '*.sh' -execdir bash {} ';'",
    "find . -name '*.sh' -ok bash {} ';'",
    "find . -name '*.sh' -exec bash -e {} ';'",
    "echo b.sh | xargs bash",
    "echo b.sh | xargs -n1 sh",
    "echo b.sh | xargs -I{} bash {}",
    "printf 'a.sh' | xargs -0 bash -x",
    // After `--` with nothing more, the appended item is the script.
    "echo b.sh | xargs bash --",
    // Reviewer (Orchestrator #26877): clusters shells read apart; bash and dash
    // still run the script after `-oe errexit`.
    "find . -name '*.sh' -exec bash -oe errexit {} ';'",
    "find . -name '*.sh' -exec sh -ox errexit {} ';'",
    "echo b.sh | xargs bash -oe errexit",
    "echo b.sh | xargs bash -Oe extglob",
    "echo b.sh | xargs zsh -onounset",
    "echo b.sh | xargs zsh -oerrexit",
    "find . -name '*.sh' -exec bash +ox errexit {} ';'",
];

#[test]
fn a_shell_script_named_at_run_time_is_unresolved() {
    let engine = HeuristicEngine::new();
    for command in DYNAMIC {
        for (form, verdict) in verdicts(&engine, command) {
            if form == "bash" {
                assert_eq!(verdict, flag(UNRESOLVED), "{form} {command:?}");
            } else {
                assert_ne!(verdict, HeuristicVerdict::Allow, "{form} {command:?}");
            }
        }
    }
}

/// Inline code, a parse-only check, other programs, a literal script (item
/// 7's) and a shell with nothing appended keep their readings.
#[test]
fn shells_that_name_no_run_time_script_keep_their_reading() {
    let engine = HeuristicEngine::new();
    for command in [
        "find . -name '*.sh' -exec bash -n {} ';'",
        "find . -name '*.sh' -exec bash -c 'echo \"$1\"' _ {} ';'",
        "echo x | xargs bash -c 'echo ok'",
        "find . -name '*.rs' -exec grep -l foo {} +",
        "echo x | xargs echo",
        "watch -n 5 date",
    ] {
        assert_eq!(
            engine.evaluate(&bash(command)),
            HeuristicVerdict::Allow,
            "bash {command:?}"
        );
    }
    // Only `xargs` appends the item: under any other carrier a shell with no
    // operand reads stdin and runs no script file.
    for command in [
        "find . -name '*.sh' -exec bash ';'",
        "watch -n 5 bash",
        "trap bash EXIT",
        "flock /var/tmp/x.lock bash",
    ] {
        assert_ne!(
            engine.evaluate(&bash(command)),
            flag(UNRESOLVED),
            "bash {command:?}"
        );
    }
    assert_eq!(
        engine.evaluate(&bash("echo x | xargs bash b.sh")),
        flag("script_file_execution")
    );
    // A literal replace string (`-I %`) reads as a literal script word, so
    // item 7 judges it as a script file; never an Allow.
    assert_ne!(
        engine.evaluate(&bash("echo b.sh | xargs -I % bash %")),
        HeuristicVerdict::Allow
    );
}

/// W5M's row decides: switched off, the vote is off; its reason's tier
/// applies.
#[test]
fn w5ms_row_and_tier_apply() {
    let off = HeuristicEngine::with_patterns(
        default_patterns()
            .into_iter()
            .filter(|row| row.name == "macos_process_sweep")
            .map(|mut row| {
                row.enabled = "false".into();
                row
            })
            .collect(),
    );
    assert_eq!(
        off.evaluate(&bash("echo b.sh | xargs bash")),
        HeuristicVerdict::Allow
    );
    let mut tiers = BTreeMap::new();
    tiers.insert(UNRESOLVED.to_string(), PatternTier::Block);
    let block = HeuristicEngine::with_tier_overrides(tiers);
    assert!(
        matches!(
            block.evaluate(&bash("echo b.sh | xargs bash")),
            HeuristicVerdict::Block(ref reason) if reason.starts_with(UNRESOLVED)
        ),
        "{:?}",
        block.evaluate(&bash("echo b.sh | xargs bash"))
    );
}

// ---------------------------------------------------------- seeded sweep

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

/// `{S}` is the shell and its options; each form names the script at run
/// time.
const FORMS: &[&str] = &[
    "find . -name '*.sh' -exec {S} {} ';'",
    "find . -name '*.sh' -exec {S} {} +",
    "find . -name '*.sh' -execdir {S} {} ';'",
    "ls | xargs {S}",
    "ls | xargs -n1 {S}",
    "ls | xargs -I{} {S} {}",
];
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh"];
const OPTIONS: &[&str] = &[
    "",
    " -x",
    " -e",
    " -u",
    " -eu",
    " -o pipefail",
    " -eo pipefail",
    " -oe errexit",
    " -ox errexit",
    " -onounset",
];

/// Invariant: a shell whose script an argument command names at run time is
/// never a heuristic Allow; the same shell given inline code or `-n` never
/// raises `unresolved_script_execution`.
#[test]
fn seeded_sweep_run_time_scripts_are_unresolved() {
    let engine = HeuristicEngine::new();
    let seed = sweep_setting("MW_SWEEP_SEED", 0x2665_0001);
    let mut rng = SplitMix64(seed);
    for case in 0..sweep_setting("MW_SWEEP_CASES", 96) {
        let form = rng.pick(FORMS);
        let shell = rng.pick(SHELLS);
        let runs = form.replace("{S}", &format!("{shell}{}", rng.pick(OPTIONS)));
        assert_ne!(
            engine.evaluate(&bash(&runs)),
            HeuristicVerdict::Allow,
            "seed {seed:#x} case {case}: {runs:?}"
        );
        let inert = match rng.next() % 2 {
            0 => format!("{shell} -n"),
            _ => format!("{shell} -c 'echo ok'"),
        };
        let inert = form.replace("{S}", &inert);
        assert_ne!(
            engine.evaluate(&bash(&inert)),
            flag(UNRESOLVED),
            "seed {seed:#x} case {case}: {inert:?}"
        );
    }
}
