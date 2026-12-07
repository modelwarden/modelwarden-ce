//! review #27202 (review #27189, event `c32ff3d8`): an exit-only trap set in this shell runs once the
//! shell is done, after every later command, so what its text removes or writes cannot change a script
//! a later command runs. Measured on bash 5.3, bash 3.2, dash and zsh
//! (`.internal/evidence/probe/`): a top-level `EXIT`/`0` trap runs at the end;
//! one set in a subshell, a pipeline stage, a backgrounded list or a substitution runs when that child
//! ends, and zsh runs one set in a function when the function returns. Those, and every other signal,
//! still count as earlier removals and writes.

use mw_core::command_facts::{Dialect, analyze};

/// The unplaced runs' causes, sorted, as text.
fn causes(command: &str) -> Vec<String> {
    let mut causes: Vec<String> = analyze(Dialect::PosixShell, command)
        .unplaced_runs()
        .iter()
        .map(|run| format!("{}:{:?}", run.path, run.cause))
        .collect();
    causes.sort();
    causes
}

#[test]
fn an_exit_trap_in_this_shell_removes_or_writes_nothing_a_later_run_runs() {
    for command in [
        "S=$(mktemp -d); trap 'rm -r -- \"$S\"' EXIT; bash run.sh",
        "trap 'rm -f run.sh' EXIT; bash run.sh",
        "trap 'rm -rf \"$T\"' 0; sh run.sh",
        "trap 'rm -rf \"$T\"' SIGEXIT; sh run.sh",
        "trap -- 'rm -r -- \"$S\"' EXIT; bash run.sh",
        "{ trap 'rm -r -- \"$S\"' EXIT; }; bash run.sh",
        "if true; then trap 'rm -r -- \"$S\"' EXIT; fi; bash run.sh",
        "S=$(mktemp -d) && trap 'rm -r -- \"$S\"' EXIT && bash run.sh",
        "S=$(mktemp -d)\ntrap 'rm -r -- \"$S\"' EXIT\nbash run.sh",
        "trap 'echo x > run.sh' EXIT; bash run.sh",
        "command trap 'rm -f run.sh' EXIT; bash run.sh",
    ] {
        assert_eq!(causes(command), Vec::<String>::new(), "{command:?}");
    }
}

#[test]
fn a_trap_that_runs_earlier_still_counts_as_an_earlier_removal_or_write() {
    for command in [
        "rm -r -- \"$S\"; bash run.sh",
        "trap 'rm -r -- \"$S\"' INT; bash run.sh",
        "trap 'rm -r -- \"$S\"' EXIT INT; bash run.sh",
        "trap 'rm -r -- \"$S\"' DEBUG; bash run.sh",
        "trap 'rm -r -- \"$S\"' \"$SIG\"; bash run.sh",
        "( trap 'rm -r -- \"$S\"' EXIT; true ); bash run.sh",
        "trap 'rm -r -- \"$S\"' EXIT | cat; bash run.sh",
        "trap 'rm -r -- \"$S\"' EXIT & bash run.sh",
        "true && trap 'rm -r -- \"$S\"' EXIT & bash run.sh",
        "trap 'rm -f run.sh' EXIT && true & bash run.sh",
        "f() { trap 'rm -r -- \"$S\"' EXIT; }; f; bash run.sh",
        "bash -c 'trap \"rm -r -- run.sh\" EXIT'; bash run.sh",
        "x=$(trap 'rm -r -- \"$S\"' EXIT); bash run.sh",
        "eval \"trap 'rm -f run.sh' EXIT\"; bash run.sh",
        "trap 'echo x > run.sh' INT; bash run.sh",
        "echo y > run.sh; trap 'rm -r -- \"$S\"' EXIT; bash run.sh",
    ] {
        assert_ne!(causes(command), Vec::<String>::new(), "{command:?}");
    }
}

/// SplitMix64, the shared seeded generator shape.
struct Rng(u64);

impl Rng {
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

/// What a trap's text does: each removes or writes what the runner runs, or may.
const ACTIONS: &[&str] = &[
    "rm -r -- \"$S\"",
    "rm -f run.sh",
    "rm -rf *",
    "unlink run.sh",
    "rmdir \"$D\"",
    "echo x > run.sh",
    ": > run.sh",
];
const EXIT_SIGNALS: &[&str] = &["EXIT", "0", "SIGEXIT", "EXIT 0"];
const OTHER_SIGNALS: &[&str] = &[
    "INT", "TERM", "DEBUG", "ERR", "RETURN", "EXIT INT", "HUP EXIT", "\"$SIG\"",
];
/// `{}` is the trap command. The first five run it in this shell.
const IN_THIS_SHELL: &[&str] = &[
    "{}",
    "{ {}; }",
    "if true; then {}; fi",
    "for i in 1; do {}; done",
    "case x in x) {};; esac",
];
const ELSEWHERE: &[&str] = &[
    "( {} )",
    "{} | cat",
    "x=$({})",
    "f() { {}; }; f",
    "true && {} &",
];
const PREFIXES: &[&str] = &[
    "",
    "S=$(mktemp -d); ",
    "set -e; ",
    "echo y > run.sh; ",
    "cd /w && ",
];
const SEPARATORS: &[&str] = &["; ", " && ", "\n"];
const RUNNERS: &[&str] = &["bash run.sh", "sh run.sh", "dash run.sh"];

#[test]
fn seeded_sweep_an_exit_trap_defers_only_in_this_shell() {
    let seed: u64 = 0x2720_2001;
    let mut rng = Rng(seed);
    let (mut deferred, mut kept, mut counted) = (0, 0, 0);
    for case in 0..400 {
        let action = rng.pick(ACTIONS);
        let exit_only = rng.next().is_multiple_of(2);
        let signal = rng.pick(if exit_only {
            EXIT_SIGNALS
        } else {
            OTHER_SIGNALS
        });
        let here = rng.next().is_multiple_of(2);
        let placement = rng.pick(if here { IN_THIS_SHELL } else { ELSEWHERE });
        let prefix = rng.pick(PREFIXES);
        let separator = rng.pick(SEPARATORS);
        let runner = rng.pick(RUNNERS);
        let trap = format!("trap '{}' {signal}", action.replace('\'', ""));
        let set = placement.replace("{}", &trap);
        // A backgrounded list ends at its `&`: the runner follows it directly.
        let joint = if set.ends_with('&') { " " } else { separator };
        let command = format!("{prefix}{set}{joint}{runner}");
        let got = causes(&command);
        if exit_only && here {
            deferred += 1;
            let without = causes(&format!("{prefix}{runner}"));
            assert_eq!(
                got, without,
                "seed {seed:#x} case {case}: an exit trap in this shell changed the run: {command:?}"
            );
        } else {
            kept += 1;
            // The same action run directly where the trap is set: a trap that
            // runs earlier must be at least as strict as that.
            let direct = placement.replace("{}", action);
            let joint = if direct.ends_with('&') {
                " "
            } else {
                separator
            };
            let direct = causes(&format!("{prefix}{direct}{joint}{runner}"));
            if !direct.is_empty() {
                counted += 1;
                assert_ne!(
                    got,
                    Vec::<String>::new(),
                    "seed {seed:#x} case {case}: a trap that runs earlier was dropped: {command:?}"
                );
            }
        }
    }
    assert!(
        deferred > 50 && kept > 150 && counted > 100,
        "seed {seed:#x}: deferred {deferred}, kept {kept}, counted {counted}"
    );
}
