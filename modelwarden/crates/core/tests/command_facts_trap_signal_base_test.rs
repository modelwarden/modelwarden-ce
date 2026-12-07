//! F5 (review #16359; review #16356, #16394): a trap's text runs in this shell,
//! and its signals say when. EXIT, `0` and zsh's SIGEXIT run once the shell
//! is done, so a later `cd X &&` still proves X. DEBUG runs before each later
//! command, ERR and ZERR after a failure, RETURN after a function or `source`,
//! and a signal at any time, so after such a trap moves the folder no later
//! `cd X &&` proves one (measured in bash 5.3.9, zsh 5.9 and dash 0.5.12:
//! fn-steer-probe-20261115d.txt).
use mw_core::command_facts::{CdBase, Dialect, analyze};

/// The base of the last execution of `program` in `command`.
fn base_of(command: &str, program: &str) -> CdBase {
    analyze(Dialect::PosixShell, command)
        .executions
        .into_iter()
        .rfind(|execution| execution.program.normalized == program)
        .unwrap_or_else(|| panic!("{command}: no `{program}` execution"))
        .cd_base
}

#[test]
fn a_trap_that_runs_again_leaves_no_later_folder_proved() {
    for command in [
        // Each was `Proved("/fixture/x")` before F5.
        "trap 'cd sub' DEBUG; cd /fixture/x && cat f",
        "trap -- 'cd sub' DEBUG; cd /fixture/x && cat f",
        "trap 'cd sub' ERR; false; cd /fixture/x && cat f",
        "trap 'cd sub' ZERR; false; cd /fixture/x && cat f",
        "trap 'cd sub' RETURN; g() { :; }; g; cd /fixture/x && cat f",
        "trap 'cd sub' INT; cd /fixture/x && cat f",
        // EXIT with another signal: the other one can come between.
        "trap 'cd sub' EXIT INT; cd /fixture/x && cat f",
        "trap 'cd sub' INT EXIT; cd /fixture/x && cat f",
        // A signal word that isn't literal may be any signal.
        "s=DEBUG; trap 'cd sub' $s; cd /fixture/x && cat f",
        "trap 'cd sub' ${s}EXIT; cd /fixture/x && cat f",
        // bash takes a lower-case name too; it isn't read, so it counts as
        // a trap that runs again. Conservative on purpose: reading case is a
        // decision of its own (review #16696 (2)).
        "trap 'cd sub' exit; cd /fixture/x && cat f",
        "trap 'cd sub' sigexit; cd /fixture/x && cat f",
        // A function the trap calls, by a signal that runs again; ERR fires
        // in the middle of the line in bash (review #16696 (1)).
        "f() { cd sub; }; trap f INT; cd /fixture/x && cat f",
        "f() { cd sub; }; trap f EXIT ERR; cd /fixture/x && cat f",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
    }
}

#[test]
fn a_trap_that_runs_once_the_shell_is_done_keeps_a_later_folder() {
    let proved = CdBase::Proved("/fixture/x".into());
    for command in [
        "trap 'cd sub' EXIT; cd /fixture/x && cat f",
        "trap -- 'cd sub' EXIT; cd /fixture/x && cat f",
        "trap 'cd sub' 0; cd /fixture/x && cat f",
        "trap 'cd sub' SIGEXIT; cd /fixture/x && cat f",
        "trap \"cd sub\" 'EXIT'; cd /fixture/x && cat f",
        "trap 'cd sub' EXIT 0; cd /fixture/x && cat f",
        // A trap whose text moves nothing.
        "trap 'echo hi' DEBUG; cd /fixture/x && cat f",
        // F5 changes fix F here: a function an EXIT trap calls runs after the
        // line (fn-steer-probe-20261115d: bash, zsh and dash stay on top;
        // review #16696).
        "f() { cd sub; }; trap f EXIT; cd /fixture/x && cat f",
        // `--` ends the options; it is no signal word (review #16696 (3)).
        "f() { cd sub; }; trap -- f EXIT; cd /fixture/x && cat f",
    ] {
        assert_eq!(base_of(command, "cat"), proved, "{command}");
    }
    // review #16695, review #16699: the trap's function runs at exit, wherever
    // the line left the shell, so its body takes nothing from where the trap
    // was set, nor from the start (mutants f5m8, f5m9).
    for command in [
        "f() { cd sub; wc g; }; trap f EXIT; cd /fixture/x && cat f; cd /fixture/y",
        "f() { wc g; }; trap f EXIT; cd /fixture/x && cat f; cd /fixture/y",
    ] {
        assert_eq!(base_of(command, "cat"), proved, "{command}");
        assert_eq!(base_of(command, "wc"), CdBase::Unknown, "{command}");
    }
}

#[test]
fn an_exit_trap_still_loses_the_folder_where_it_stands() {
    for command in [
        // Unchanged: the folder is lost where any moving trap is set.
        "cd /fixture/x && trap 'cd sub' EXIT && cat f",
        "cd /fixture/x && trap 'cd sub' 0 && cat f",
        // zsh runs an EXIT trap set in a function when the function
        // returns; fix F's call rule loses the folder at the call.
        "f() { trap 'cd sub' EXIT; }; cd /fixture/x && f && cat f",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
    }
    // The cd-only list is gone after any trap that moves the folder.
    for command in [
        "trap 'cd sub' EXIT; cd /fixture/x && cat f",
        "trap 'cd sub' DEBUG; cd /fixture/x && cat f",
    ] {
        assert_eq!(
            analyze(Dialect::PosixShell, command).only_cd_targets,
            None,
            "{command}"
        );
    }
}
