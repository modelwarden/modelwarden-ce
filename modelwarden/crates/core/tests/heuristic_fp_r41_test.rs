//! The owner's ask flood of 2026-10-18 ("they all say they cannot read the
//! file"). The live judge reviews flagged calls only. False flags sent everyday
//! test loops to it, and it asked because it could not read the file the
//! command runs:
//! - a browser loop: `IFS=: read label … <<< "$spec"` (the here-string
//!   variant `"$spec"` read as a command with a dynamic program,
//!   `unresolved_dynamic_execution`);
//! - a fixture run: `env TMPDIR=… $S/about-fixture` with `S=` bound to
//!   one literal path. The binding was resolved at command start only, not
//!   behind `env` (`unresolved_dynamic_execution`).
//!
//! Not covered here: a non-literal `env` assignment such as `MW_X_DIR=$S/ui`
//! still leaves `env`'s program unresolved (`command_analysis_incomplete`); the
//! chmod env certificate relies on that gap, so it needs its own change.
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
        "E=/tmp/mwmarker/ev; for s in a:1; do IFS=: read l v <<< \"$s\"; python3 $E/harness.py $l; done",
        "E=/tmp/mwmarker/ev; cd $E && for spec in \"a:1:2:3\" \"b:4:5:6\"; do \
         IFS=: read label vw vh delay <<< \"$spec\"; RUN_ROOT=/tmp/mwmarker/run VW=$vw VH=$vh \
         DELAY_MS=$delay env -u WAYLAND_DISPLAY XDG_SESSION_TYPE=x11 timeout 500 \
         python3 $E/harness.py /tmp/mwmarker/mw-proxy $label \
         31871 31872 2>&1 | python3 -c 'import sys'; done",
    ] {
        let verdict = engine.evaluate(&call(command));
        assert_eq!(verdict, HeuristicVerdict::Allow, "command={command:?}");
    }
    // The original R41 command ran the harness through `xvfb-run`, a program
    // the wrapper registry does not know. Its here-string stays data, but since
    // 2026-10-25 an unknown program that runs `python3` goes to the Judge for
    // that reason alone.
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
