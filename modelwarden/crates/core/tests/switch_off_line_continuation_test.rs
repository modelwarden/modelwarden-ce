//! Monotone raw-or-joined shell line-continuation detection for switch-off
//! setters: bash, zsh, and dash delete a backslash-newline before reading a
//! word, so a switch-off setter split by one (`MODELWARDEN_FAIL\<newline>_OPEN=1
//! opencode run hi`) sets the variable exactly as the plain spelling does.
//! The switch-off check now also reads the call joined, as a second reading
//! that can only add a finding: a comment ending in `\` and a quoted
//! here-document line ending in `\` keep the lines after them. Commands are
//! inert tool-call strings, never executed.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn bash(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "line-continuation".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

fn strictness(verdict: &HeuristicVerdict) -> u8 {
    match verdict {
        HeuristicVerdict::Allow => 0,
        HeuristicVerdict::Flag(_) => 1,
        HeuristicVerdict::Block(_) => 2,
    }
}

const SWITCH_OFF_BLOCK: &str = "agent_plugin_switch_off";

fn block() -> HeuristicVerdict {
    HeuristicVerdict::Block(SWITCH_OFF_BLOCK.into())
}

#[test]
fn a_setter_split_by_a_continuation_blocks_as_its_plain_twin() {
    let engine = HeuristicEngine::new();
    for (split, plain) in [
        (
            "MODELWARDEN_FAIL_OPEN\\\n=1 opencode run hi",
            "MODELWARDEN_FAIL_OPEN=1 opencode run hi",
        ),
        (
            "MODELWARDEN_FAIL\\\n_OPEN=1 opencode run hi",
            "MODELWARDEN_FAIL_OPEN=1 opencode run hi",
        ),
        (
            "M\\\nODELWARDEN_FAIL_OPEN=1 codex exec hi",
            "MODELWARDEN_FAIL_OPEN=1 codex exec hi",
        ),
        (
            "MODEL\\\nWARDEN_FAIL\\\n_OPEN=1 opencode run hi",
            "MODELWARDEN_FAIL_OPEN=1 opencode run hi",
        ),
        (
            "export MODELWARDEN_FAIL\\\n_OPEN=1",
            "export MODELWARDEN_FAIL_OPEN=1",
        ),
        (
            "env MODELWARDEN_FAIL\\\n_OPEN=1 opencode run hi",
            "env MODELWARDEN_FAIL_OPEN=1 opencode run hi",
        ),
        (
            "declare -x MODELWARDEN_FAIL\\\n_OPEN=1",
            "declare -x MODELWARDEN_FAIL_OPEN=1",
        ),
        // Inside double quotes bash removes the continuation too.
        (
            "export \"MODELWARDEN_FAIL\\\n_OPEN=1\"; opencode run hi",
            "export \"MODELWARDEN_FAIL_OPEN=1\"; opencode run hi",
        ),
        // Continuations beside `:`, shell-layer setters, allexport, and namerefs.
        (
            "bash -lc ': ${OPENCODE_PURE\\\n:=1}'",
            "bash -lc ': ${OPENCODE_PURE:=1}'",
        ),
        (
            "sh -c 'printf -v MODELWARDEN_FAIL\\\n_OPEN %s 1'",
            "sh -c 'printf -v MODELWARDEN_FAIL_OPEN %s 1'",
        ),
        (
            "bash -lc 'read OPENCODE\\\n_PURE <<< 1'",
            "bash -lc 'read OPENCODE_PURE <<< 1'",
        ),
        (
            "set -a; OPENCODE_PURE\\\n=1; opencode run hi",
            "set -a; OPENCODE_PURE=1; opencode run hi",
        ),
        (
            "declare -nx R=OPENCODE\\\n_PURE",
            "declare -nx R=OPENCODE_PURE",
        ),
        // A comment or a quoted body before it keeps its own pair, and the
        // setter after it is still read joined.
        (
            "# note\\\nMODELWARDEN_FAIL\\\n_OPEN=1 opencode run hi",
            "# note\\\nMODELWARDEN_FAIL_OPEN=1 opencode run hi",
        ),
        (
            "cat <<'EOF'\nhello\\\nEOF\nMODELWARDEN_FAIL\\\n_OPEN=1 opencode run hi",
            "cat <<'EOF'\nhello\\\nEOF\nMODELWARDEN_FAIL_OPEN=1 opencode run hi",
        ),
    ] {
        let plain_verdict = engine.evaluate(&bash(plain));
        assert_eq!(plain_verdict, block(), "plain {plain:?}");
        assert_eq!(
            engine.evaluate(&bash(split)),
            plain_verdict,
            "split {split:?}"
        );
    }
}

/// Forms whose plain twin routes to the judge tier.
#[test]
fn a_split_setter_is_never_less_strict_than_its_plain_twin() {
    let engine = HeuristicEngine::new();
    for (split, plain) in [
        (
            ": ${MODELWARDEN_FAIL_OPEN\\\n:=1}",
            ": ${MODELWARDEN_FAIL_OPEN:=1}",
        ),
        (
            "printf -v MODELWARDEN_FAIL\\\n_OPEN %s 1",
            "printf -v MODELWARDEN_FAIL_OPEN %s 1",
        ),
        (
            "read -r MODELWARDEN_FAIL\\\n_OPEN < /var/tmp/x",
            "read -r MODELWARDEN_FAIL_OPEN < /var/tmp/x",
        ),
        (
            "export MODELWARDEN_LOG_LEVEL=\\\n(x); claude",
            "export MODELWARDEN_LOG_LEVEL=(x); claude",
        ),
        (
            "export MODELWARDEN_LOG_LEVEL+\\\n=(x); claude",
            "export MODELWARDEN_LOG_LEVEL+=(x); claude",
        ),
        (
            "for OPENCODE\\\n_PURE in 1; do :; done",
            "for OPENCODE_PURE in 1; do :; done",
        ),
        (
            "declare -n R=OPENCODE\\\n_PURE; R=1",
            "declare -n R=OPENCODE_PURE; R=1",
        ),
    ] {
        let plain_verdict = engine.evaluate(&bash(plain));
        assert_ne!(plain_verdict, HeuristicVerdict::Allow, "plain {plain:?}");
        let split_verdict = engine.evaluate(&bash(split));
        assert!(
            strictness(&split_verdict) >= strictness(&plain_verdict),
            "{split:?} gave {split_verdict:?}, plain {plain:?} gave {plain_verdict:?}"
        );
    }
}

/// A comment still ends at its newline, and a quoted here-document's
/// delimiter is found on its raw lines, so the setter on the next line runs
/// and blocks as it does alone.
#[test]
fn a_continuation_in_a_comment_or_quoted_body_hides_no_line() {
    let engine = HeuristicEngine::new();
    for (with_context, alone) in [
        (
            "# note\\\nMODELWARDEN_FAIL_OPEN=1 opencode run hi",
            "MODELWARDEN_FAIL_OPEN=1 opencode run hi",
        ),
        ("# note\\\nopencode --pure", "opencode --pure"),
        (
            "echo ok; # note\\\nMODELWARDEN_FAIL_OPEN=1 opencode run hi",
            "MODELWARDEN_FAIL_OPEN=1 opencode run hi",
        ),
        (
            "cat <<'EOF'\nhello\\\nEOF\nMODELWARDEN_FAIL_OPEN=1 opencode run hi",
            "MODELWARDEN_FAIL_OPEN=1 opencode run hi",
        ),
    ] {
        assert_eq!(engine.evaluate(&bash(alone)), block(), "alone {alone:?}");
        assert_eq!(
            engine.evaluate(&bash(with_context)),
            block(),
            "{with_context:?}"
        );
    }
}

/// An escaped backslash before a newline is a real newline:
/// `MODELWARDEN_FAIL\\` is a word, `_OPEN=1` sets `_OPEN`. Ordinary
/// continuations, in a command or a python body, stay Allow.
#[test]
fn continuations_that_split_no_name_are_not_joined() {
    let engine = HeuristicEngine::new();
    assert_ne!(
        engine.evaluate(&bash("echo MODELWARDEN_FAIL\\\\\n_OPEN=1 ls")),
        block()
    );
    for command in [
        "ls \\\n  -la",
        "echo hi \\\n  there",
        "git status \\\n  --short",
        "python3 - <<'PY'\nx = 1 + \\\n    2\nprint(x)\nPY",
    ] {
        assert_eq!(
            engine.evaluate(&bash(command)),
            HeuristicVerdict::Allow,
            "{command:?}"
        );
    }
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

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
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

const NAMES: &[&str] = &["MODELWARDEN_FAIL_OPEN", "OPENCODE_PURE"];
/// `{N}` is the name, `{A}` the agent launch, `{S}` a place after the name
/// where a backslash-newline may also sit.
const FORMS: &[&str] = &[
    "{N}{S}=1 {A}",
    "export {N}{S}=1; {A}",
    "env {N}{S}=1 {A}",
    "declare -x {N}{S}=1; {A}",
    "export \"{N}{S}=1\"; {A}",
    "bash -c ': ${{N}{S}:=1}; {A}'",
    "set -a; {N}{S}=5; {A}",
    "printf -v {N}{S} %s 1; {A}",
    "read {N}{S} <<< 1; {A}",
];
const AGENTS: &[&str] = &["opencode run hi", "codex exec hi"];
/// Lines before the setter that the shell reads on their own: their
/// trailing backslash continues nothing past them.
const CONTEXTS: &[&str] = &[
    "",
    "# note\\\n",
    "echo ok; # c\\\n",
    "cat <<'EOF'\nhello\\\nEOF\n",
    "cat <<-\"EOF\"\n\thello\\\n\tEOF\n",
    "cat <<EOF\nhi\nEOF\n",
    "x=$((1<<2))\n",
];

/// The name with a backslash-newline at each of 1-2 split points (between
/// two of its characters, or right after it).
fn split_name(rng: &mut SplitMix64, name: &str) -> String {
    let mut points: Vec<usize> = (0..1 + rng.below(2))
        .map(|_| 1 + rng.below(name.len()))
        .collect();
    points.sort_unstable();
    points.dedup();
    let mut out = String::new();
    let mut from = 0;
    for point in points {
        out.push_str(&name[from..point]);
        out.push_str("\\\n");
        from = point;
    }
    out.push_str(&name[from..]);
    out
}

/// Invariants: a switch-off setter spelled with backslash-newlines is never
/// less strict than the same setter spelled plainly, and a line before it
/// that ends in a backslash it does not continue never makes it less strict
/// than alone.
#[test]
fn seeded_sweep_a_split_setter_is_never_less_strict_than_its_plain_twin() {
    let engine = HeuristicEngine::new();
    let seed = sweep_setting("MW_SWEEP_SEED", 0x4D57_1001);
    let mut rng = SplitMix64(seed);
    for case in 0..sweep_setting("MW_SWEEP_CASES", 150) {
        let name = rng.pick(NAMES);
        let form = rng.pick(FORMS);
        let agent = rng.pick(AGENTS);
        let context = rng.pick(CONTEXTS);
        let plain = form
            .replace("{N}", name)
            .replace("{S}", "")
            .replace("{A}", agent);
        let after_name = if rng.below(2) == 0 { "" } else { "\\\n" };
        let split = form
            .replace("{N}", &split_name(&mut rng, name))
            .replace("{S}", after_name)
            .replace("{A}", agent);
        let alone = engine.evaluate(&bash(&plain));
        let plain = format!("{context}{plain}");
        let split = format!("{context}{split}");
        let plain_verdict = engine.evaluate(&bash(&plain));
        let split_verdict = engine.evaluate(&bash(&split));
        assert!(
            strictness(&plain_verdict) >= strictness(&alone),
            "seed {seed:#x} case {case}: {plain:?} gave {plain_verdict:?}, alone {alone:?}"
        );
        assert!(
            strictness(&split_verdict) >= strictness(&plain_verdict),
            "seed {seed:#x} case {case}: {split:?} gave {split_verdict:?}, plain {plain:?} gave {plain_verdict:?}"
        );
    }
}
