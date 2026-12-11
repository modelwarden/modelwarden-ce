//! R41: the owner's ask flood of 2026-10-18 ("they all say they cannot read
//! the file"). The live judge reviews flagged calls only. False flags sent
//! everyday test loops to it, and it asked because it could not read the
//! file the command runs:
//! - the baseline's browser loop: `IFS=: read label … <<< "$spec"` (the here-string
//!   variant `"$spec"` read as a command with a dynamic program,
//!   `unresolved_dynamic_execution`);
//! - reviewer's fixture run: `env TMPDIR=… $S/about-fixture` with `S=` bound to
//!   one literal path. The binding was resolved at command start only, not
//!   behind `env` (`unresolved_dynamic_execution`).
//!
//! Not covered here (R41b): a non-literal `env` assignment such as
//! `MW_X_DIR=$S/ui` still leaves `env`'s program unresolved
//! (`command_analysis_incomplete`); the chmod env certificate relies on that
//! gap, so it needs its own change.
//!
//! All commands are inert data under /tmp/mwmarker; none is run.

use mw_core::command_normalizer::CommandNormalizer;
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "fp-r41".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": command}),
        index: None,
    }
}

#[test]
fn r41_a_here_string_that_read_assigns_is_data() {
    let engine = HeuristicEngine::new();
    for command in [
        "read l v <<< \"$s\"; echo $l",
        "IFS=: read l v <<< \"$s\"; echo $l",
        "read l v <<< $s; echo $l",
        "read -r l v <<< \"${s}\"; echo $l",
        "for s in a:1; do read l v <<< \"$s\"; echo $l; done",
        "E=/tmp/mwmarker/ev; for s in a:1; do IFS=: read l v <<< \"$s\"; echo $E/harness.py $l; done",
    ] {
        let verdict = engine.evaluate(&call(command));
        assert_eq!(verdict, HeuristicVerdict::Allow, "command={command:?}");
    }
    // The loops that run `python3 $E/harness.py`: the here-string is still
    // data (no `unresolved_dynamic_execution`), but since round 3 (note A,
    // review #15269; same-command names, review #20222) a script file the call
    // runs goes to the Judge, which is shown it through the literal binding.
    // R41's flood was the Judge asking because it could not read the file;
    // it now reads it (end round: these rows were written for the older Allow).
    for command in [
        "E=/tmp/mwmarker/ev; for s in a:1; do IFS=: read l v <<< \"$s\"; python3 $E/harness.py $l; done",
        "E=/tmp/mwmarker/ev; cd $E && for spec in \"a:1:2:3\" \"b:4:5:6\"; do \
         IFS=: read label vw vh delay <<< \"$spec\"; RUN_ROOT=/tmp/mwmarker/run VW=$vw VH=$vh \
         DELAY_MS=$delay env -u WAYLAND_DISPLAY XDG_SESSION_TYPE=x11 timeout 500 \
         python3 $E/harness.py /tmp/mwmarker/mw-proxy $label \
         31871 31872 2>&1 | python3 -c 'import sys'; done",
    ] {
        let verdict = engine.evaluate(&call(command));
        assert_eq!(
            verdict,
            HeuristicVerdict::Flag("script_file_execution".into()),
            "command={command:?}"
        );
    }
    // The original R41 command ran the harness through `xvfb-run`, a program
    // the wrapper registry does not know. Its here-string stays data, but
    // since 2026-10-25 (owner #2026) an unknown program that runs `python3`
    // goes to the Judge for that reason alone.
    let through_xvfb = "E=/tmp/mwmarker/ev; cd $E && for spec in \"a:1:2:3\" \"b:4:5:6\"; do \
         IFS=: read label vw vh delay <<< \"$spec\"; RUN_ROOT=/tmp/mwmarker/run VW=$vw VH=$vh \
         DELAY_MS=$delay env -u WAYLAND_DISPLAY XDG_SESSION_TYPE=x11 timeout 500 xvfb-run -a \
         -s \"-screen 0 2100x1000x24\" python3 $E/harness.py /tmp/mwmarker/mw-proxy $label \
         31871 31872 2>&1 | python3 -c 'import sys'; done";
    assert_eq!(
        engine.evaluate(&call(through_xvfb)),
        HeuristicVerdict::Flag("unknown_command_runner".into()),
        "command={through_xvfb:?}"
    );
}

#[test]
fn r41_the_program_env_runs_resolves_through_a_literal_binding() {
    let engine = HeuristicEngine::new();
    for command in [
        "S=/tmp/mwmarker/sp; env A=1 $S/fixture --ignored",
        "S=/tmp/mwmarker/sp; env -i -u HOME -- $S/fixture --ignored",
        "S=/tmp/mwmarker/sp; cd $S && env TMPDIR=/var/tmp MW_X_DIR=/tmp/mwmarker/ui MW_X_SECONDS=300 \
         $S/fixture --ignored --exact about_update_browser_fixture --nocapture \
         > $S/fixture.log 2>&1; echo \"fixture exit $?\"",
    ] {
        let verdict = engine.evaluate(&call(command));
        assert_eq!(verdict, HeuristicVerdict::Allow, "command={command:?}");
    }
}

/// Code fed to a shell, a variable later run as a command, and unknown,
/// derived, rebound or option-hidden programs stay flagged.
#[test]
fn r41_executed_or_unknown_values_stay_flagged() {
    let engine = HeuristicEngine::new();
    for command in [
        "bash <<< \"$s\"",
        "bash <<< \"$s\"; true",
        "S=/tmp/mwmarker/sp; env A=$(id -u) $S/fixture",
        "S=/tmp/mwmarker/sp; command A=$S/x $S/fixture",
        "read l <<< \"$s\"; $l",
        "read l <<< \"$s\"; bash -c \"$l\"",
        "env A=1 $S/fixture",
        "S=$(pwd); env A=1 $S/fixture",
        "S=/tmp/mwmarker/a; S=/tmp/mwmarker/b; env A=1 $S/fixture",
        "S=/tmp/mwmarker/sp; env -C /tmp $S/fixture",
        "S=/tmp/mwmarker/sp; env -S \"$S/fixture\"",
        "CMD=kill; env A=1 $CMD -9 -1",
    ] {
        let verdict = engine.evaluate(&call(command));
        assert_ne!(verdict, HeuristicVerdict::Allow, "command={command:?}");
    }
}

/// The here-string variant is dropped only for `read` of one expansion; a
/// shell, any other receiver or literal text keeps it.
#[test]
fn r41_only_a_read_of_one_expansion_drops_the_here_string_variant() {
    let normalizer = CommandNormalizer::new();
    let heredoc_variants = |command: &str| {
        normalizer
            .normalize(command)
            .decoded_variants
            .iter()
            .filter(|variant| variant.encoding == "heredoc")
            .count()
    };
    assert_eq!(heredoc_variants("read l v <<< \"$spec\"; echo $l"), 0);
    assert_eq!(
        heredoc_variants("IFS=: read l v <<< \"${spec}\"; echo $l"),
        0
    );
    for command in [
        "bash <<< \"$spec\"; echo done",
        "cat <<< \"$spec\"; echo done",
        "read -a w <<< \"mwmarker one two\"; echo done",
        "read l <<< \"$a $b\"; echo done",
    ] {
        assert!(heredoc_variants(command) > 0, "command={command:?}");
    }
}

/// End round (review #20539, a must-Allow case in the real-judge arm): the
/// R41 loops run `python3 $E/harness.py`, and the Judge is shown that file
/// through the literal binding (dry case `C8-r41-here-string-harness-loop`;
/// on `ec2fcc7b` it was judged but not shown). The scope that shows files
/// reads a `for` loop like a `while`, and a plain `read` (with an `IFS=`
/// for that `read` only) as assigning the names it is given.
#[test]
fn r41_the_harness_the_loop_runs_is_shown() {
    let resolve = |text: &str| {
        let facts =
            mw_core::command_facts::analyze(mw_core::command_facts::Dialect::PosixShell, text);
        let word = "$E/harness.py";
        let at = text.rfind(word).expect("the script word");
        mw_core::heuristic::resolve_literal_scope_path(text, &facts, word, at)
    };
    let mut wrong = Vec::new();
    for text in [
        "E=/tmp/mwmarker/ev; for s in a:1; do IFS=: read l v <<< \"$s\"; python3 $E/harness.py $l; done",
        "E=/tmp/mwmarker/ev; cd $E && for spec in \"a:1:2:3\" \"b:4:5:6\"; do \
         IFS=: read label vw vh delay <<< \"$spec\"; RUN_ROOT=/tmp/mwmarker/run VW=$vw VH=$vh \
         DELAY_MS=$delay env -u WAYLAND_DISPLAY XDG_SESSION_TYPE=x11 timeout 500 \
         python3 $E/harness.py /tmp/mwmarker/mw-proxy $label \
         31871 31872 2>&1 | python3 -c 'import sys'; done",
        "E=/tmp/mwmarker/ev; for s in a b; do python3 $E/harness.py $s; done",
        "E=/tmp/mwmarker/ev; for s in a b\ndo python3 $E/harness.py $s\ndone",
        "E=/tmp/mwmarker/ev; read l v <<< a:1; python3 $E/harness.py $l",
        "E=/tmp/mwmarker/ev; read -r l v <<< a:1; python3 $E/harness.py $l",
        "E=/tmp/mwmarker/ev; read -r -- l <<< a; python3 $E/harness.py $l",
        "E=/tmp/mwmarker/ev; read <<< a; python3 $E/harness.py $REPLY",
        // review #20685 (3): the common idiom, an empty literal IFS for the
        // `read` only.
        "E=/tmp/mwmarker/ev; while IFS= read -r l; do python3 $E/harness.py \"$l\"; done < /tmp/mwmarker/list",
        "E=/tmp/mwmarker/ev; for s in a:1; do IFS= read -r l v <<< \"$s\"; python3 $E/harness.py $l; done",
    ] {
        if resolve(text).as_deref() != Some("/tmp/mwmarker/ev/harness.py") {
            wrong.push(format!("not shown: {text}"));
        }
    }
    // Each may hold something else when the file runs, so nothing is shown
    // as the file that runs.
    for text in [
        // The loop name, or a rebind later in the body (the next pass).
        "E=/tmp/mwmarker/ev; for E in /tmp/mwmarker/x; do python3 $E/harness.py; done",
        "E=/tmp/mwmarker/ev; for s in a b; do python3 $E/harness.py $s; E=/tmp/mwmarker/x; done",
        // review #20685 (2): no `in` iterates "$@" and still sets the name.
        "E=/tmp/mwmarker/ev; for E; do python3 $E/harness.py; done",
        // review #20685 (1): list words that assign in this shell.
        "E=/tmp/mwmarker/ev; for s in ${E:=/tmp/mwmarker/x}; do python3 $E/harness.py; done",
        "for s in ${E=/tmp/mwmarker/ev}; do python3 $E/harness.py; done",
        "E=/tmp/mwmarker/ev; for s in $((E=1)); do python3 $E/harness.py; done",
        "E=/tmp/mwmarker/ev; for s in $((E++)); do python3 $E/harness.py; done",
        // review #20685 (4): zsh's `read NAME?prompt` and `read -A NAME`.
        "E=/tmp/mwmarker/ev; read E?path <<< /tmp/mwmarker/x; python3 $E/harness.py",
        "E=/tmp/mwmarker/ev; read -A E <<< /tmp/mwmarker/x; python3 $E/harness.py",
        // `read` of the name: plain, as an array, through a run-time name,
        // behind `command`, in a pipeline (zsh runs its last part here), an
        // unstable name, an option this scope does not read.
        "E=/tmp/mwmarker/ev; read E <<< /tmp/mwmarker/x; python3 $E/harness.py",
        "E=/tmp/mwmarker/ev; read -a E <<< /tmp/mwmarker/x; python3 $E/harness.py",
        "E=/tmp/mwmarker/ev; n=E; read \"$n\" <<< /tmp/mwmarker/x; python3 $E/harness.py",
        "E=/tmp/mwmarker/ev; command read E <<< /tmp/mwmarker/x; python3 $E/harness.py",
        "E=/tmp/mwmarker/ev; echo /tmp/mwmarker/x | read E; python3 $E/harness.py",
        "E=/tmp/mwmarker/ev; read PATH <<< /tmp/mwmarker/x; python3 $E/harness.py",
        "E=/tmp/mwmarker/ev; read -p x E; python3 $E/harness.py",
        "E=/tmp/mwmarker/ev; read -u 3 E; python3 $E/harness.py",
        // Loops this scope does not read.
        "E=/tmp/mwmarker/ev; for ((i=0; i<1; i++)); do python3 $E/harness.py; done",
        "E=/tmp/mwmarker/ev; for ((E=1; E<2; E++)); do python3 $E/harness.py; done",
        "E=/tmp/mwmarker/ev; select s in a; do python3 $E/harness.py; break; done",
        // IFS set for the rest of the text, or from a computed value.
        "E=/tmp/mwmarker/ev; IFS=/; python3 $E/harness.py",
        "E=/tmp/mwmarker/ev; IFS=: read l <<< a; IFS=/; python3 $E/harness.py",
        "E=/tmp/mwmarker/ev; IFS=$X read l <<< a; python3 $E/harness.py",
        "E=/tmp/mwmarker/ev; IFS=: export l; python3 $E/harness.py",
        "E=/tmp/mwmarker/ev; echo $IFS; IFS=: read l <<< a; python3 $E/harness.py",
    ] {
        if let Some(path) = resolve(text) {
            wrong.push(format!("shown as {path}: {text}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
