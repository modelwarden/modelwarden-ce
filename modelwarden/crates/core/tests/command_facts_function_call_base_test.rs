//! Fix F (review #16318, review #16308 (a)): a word that names a function the
//! command defines runs that function in this shell, and the walker reads no
//! call, so the folder after it is not known. A definition used to clear the
//! folder only where it stood: a `cd X &&` after it proved a folder the call
//! then left (measured in bash 5.3.9, zsh 5.9 and dash 0.5.12:
//! `fn_steer_probe.py`, reviewer's `a_function_folder_probe.py`).
use mw_core::command_facts::{CdBase, Completeness, Dialect, analyze};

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
fn a_call_of_a_defined_function_loses_the_folder() {
    for command in [
        // Each was `Proved("/fixture/x")` before fix F.
        "f() { cd sub; }; cd /fixture/x && f && cat f",
        "f() { builtin cd sub; }; cd /fixture/x && f && cat f",
        "f() { cd /fixture/y; }; cd /fixture/x && f && cat f",
        "if true; then f() { cd sub; }; fi; cd /fixture/x && f && cat f",
        "eval 'f() { cd sub; }'; cd /fixture/x && f && cat f",
        // A body that moves nothing too, until item 3 reads the body.
        "f() { echo hi; }; cd /fixture/x && f && cat f",
        // Spelled or reached another way.
        "f() { cd sub; }; cd /fixture/x && 'f' && cat f",
        "f() { cd sub; }; cd /fixture/x && time f && cat f",
        "nice() { cd sub; }; cd /fixture/x && nice cat f",
        // Review: the other definition syntax, and calls in a brace group,
        // an `if` condition and zsh's in-shell last pipeline stage.
        "function f { cd sub; }; cd /fixture/x && f && cat f",
        "f() { cd sub; }; cd /fixture/x && { f; } && cat f",
        "f() { cd sub; }; cd /fixture/x && if f; then cat f; fi",
        "f() { cd sub; }; cd /fixture/x && true | f && cat f",
        // Review 2: a call through `eval` is this shell's.
        "f() { cd sub; }; cd /fixture/x && eval f && cat f",
        // Review 2 (review #16496): a literal `eval` that defines the function
        // later in a loop; in round 2 `f` runs, and `cat` runs in
        // /fixture/x/sub. Pinned, though not by the names read before the
        // walk alone: any `eval` in a loop body already leaves the loop
        // Unknown (D-10; f_loop_probe.sh). The trap rows of the next test
        // isolate those names (run-f mutants m12, m13).
        "cd /fixture/x && for i in 1 2; do f && cat f; eval 'f() { cd sub; }'; done",
        "cd /fixture/x && for i in 1 2; do f && cat f; command eval 'f() { cd sub; }'; done",
        "cd /fixture/x && for i in 1 2; do f && cat f; builtin eval 'f() { cd sub; }'; done",
        // A text `eval` can't read may define and call anything.
        "cd /fixture/x && eval \"$x\" && cat f",
        // Review 3 (review #16938): zsh runs the command after `noglob`,
        // `nocorrect` and `repeat N` in this shell, and `emulate … -c TEXT`
        // runs TEXT here (zsh 5.9 moves: fn-steer-probe-20261116h2).
        "f() { cd sub; }; cd /fixture/x && noglob f && cat f",
        "f() { cd sub; }; cd /fixture/x && nocorrect f && cat f",
        "f() { cd sub; }; cd /fixture/x && noglob nocorrect f && cat f",
        "f() { cd sub; }; cd /fixture/x && repeat 1 f && cat f",
        "f() { cd sub; }; cd /fixture/x && emulate zsh -c f && cat f",
        // A command word built at run time may name the function.
        "f() { cd sub; }; c=f; cd /fixture/x && noglob $c && cat f",
        "f() { cd sub; }; c=f; cd /fixture/x && repeat 1 $c && cat f",
        "f() { cd sub; }; t=f; cd /fixture/x && emulate zsh -c \"$t\" && cat f",
        "f() { cd sub; }; o=-c; cd /fixture/x && emulate zsh $o f && cat f",
        "f() { cd sub; }; c=f; cd /fixture/x && noglob nocorrect $c && cat f",
        // A function `emulate`'s text defines: its names are read before the
        // walk, as an `eval`'s are.
        "emulate zsh -c 'g() { cd sub; }'; cd /fixture/x && g && cat f",
        // Reversing review F4's 11-10 choice (review #16938): these move zsh.
        "cd /fixture/x && repeat 1 cd sub && cat f",
        "cd /fixture/x && emulate sh -c 'cd sub' && cat f",
        // An alias runs its value where its name is a later line's command
        // word (dash, and bash with `expand_aliases`, move).
        "alias g=f; f() { cd sub; }\ncd /fixture/x && g && cat f",
        "alias g='cd sub'\ncd /fixture/x && g && cat f",
        "builtin alias g='cd sub'\ncd /fixture/x && g && cat f",
        // Review 4 (review #16984, review #16989; fn-steer-probe-20261116i):
        // `alias` behind `command -p` (dash moved); zsh's `repeat N do … done`;
        // bash's `mapfile -C`/`readarray -C` run their callback text and
        // `jobs -x` its command in this shell (bash moved), so any `-C` or
        // `-x`, or a word built at run time that may be one, loses the folder.
        "command -p alias g='cd sub'\ncd /fixture/x && g && cat f",
        // Review 5: `alias` behind `time` (bash with `expand_aliases` moved).
        "time alias g='cd sub'\ncd /fixture/x && g && cat f",
        // Review 6: an alias's value is unread text, so after its call a
        // function body doesn't run in the starting folder for sure.
        "alias g='cd /fixture/y'\ng\nh() { cat z; }; h",
        "cd /fixture/x && repeat 1 do cd sub; done && cat f",
        "f() { cd sub; }; cd /fixture/x && mapfile -C f -c 1 <<<a && cat f",
        "f() { cd sub; }; cd /fixture/x && readarray -C f -c 1 <<<a && cat f",
        "cd /fixture/x && mapfile -C \"true; cd sub; :\" -c 1 <<<a && cat f",
        "cd /fixture/x && readarray -C \"x=1; cd sub; :\" -c 1 <<<a && cat f",
        "cd /fixture/x && mapfile -tC g -c 1 <<<a && cat f",
        "cd /fixture/x && mapfile $o g -c 1 <<<a && cat f",
        "f() { cd sub; }; cd /fixture/x && jobs -x f && cat f",
        "cd /fixture/x && jobs -x cd sub && cat f",
        "cd /fixture/x && jobs -x eval 'cd sub' && cat f",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
    }
    // Review 6: the `cd` in an alias's value is listed nowhere, so its call
    // leaves no cd-only list; review 7: called from a trap's text too.
    for command in [
        "alias g='cd /fixture/y'\ng",
        "alias g='cd /fixture/y'\ntrap g DEBUG\ncd /fixture/x && cat f",
    ] {
        assert_eq!(
            analyze(Dialect::PosixShell, command).only_cd_targets,
            None,
            "{command}"
        );
    }
}

/// Review of fix F: a function the shell runs with no call word of its own.
/// bash and zsh run a DEBUG trap's function in this shell before each later
/// command, and zsh runs `TRAPDEBUG` the same way (fn-steer-probe-20261115b).
#[test]
fn a_function_the_shell_runs_by_itself_loses_the_folder() {
    for command in [
        // Lost where the trap is set, and no later `cd X &&` proves one.
        "f() { cd sub; }; cd /fixture/x && trap f DEBUG && cat f",
        "f() { cd sub; }; trap f DEBUG; cd /fixture/x && cat f",
        "trap f DEBUG; f() { cd sub; }; cd /fixture/x && cat f",
        "f() { cd sub; }; trap 'f' DEBUG; cd /fixture/x && cat f",
        "TRAPDEBUG() { cd sub; }; cd /fixture/x && cat f",
        "chpwd() { :; }; cd /fixture/x && cat f",
        // A name that isn't literal may be `cd`: zsh defines `cd` from
        // `n=cd; $n() { :; }` (fn-steer-probe-20261115c.txt).
        "n=cd; $n() { :; }; cd /fixture/x && cat f",
        // Review 2: `eval`'s text runs in this shell, so a trap set inside it
        // is this shell's (fn-steer-probe-20261115f: bash and zsh move).
        "f() { cd sub; }; eval 'trap f DEBUG'; cd /fixture/x && cat f",
        "eval 'f() { cd sub; }; trap f DEBUG'; cd /fixture/x && cat f",
        // A function a trap's own text defines and calls: its names come
        // from that text's walk, not the eval pre-scan (run-e mutant m5).
        "trap 'f() { cd sub; }; f' DEBUG; cd /fixture/x && cat f",
        // `command eval` and `builtin eval` are the same `eval` (review #16496).
        "f() { cd sub; }; command eval 'trap f DEBUG'; cd /fixture/x && cat f",
        "f() { cd sub; }; builtin eval 'trap f DEBUG'; cd /fixture/x && cat f",
        // A trap read before the `eval` that defines its function: the trap
        // runs `f` before `cat`, so the names of a literal `eval` (also
        // `command eval`, `builtin eval`) are read before the walk (run-f
        // survivors m12, m13; f_loop_probe.sh 2: Proved with fix F off).
        "trap f DEBUG; eval 'f() { cd sub; }'; cd /fixture/x && cat f",
        "trap f DEBUG; command eval 'f() { cd sub; }'; cd /fixture/x && cat f",
        "trap f DEBUG; builtin eval 'f() { cd sub; }'; cd /fixture/x && cat f",
        // Review 3 (review #16938): the `eval` may stand after any word
        // (bash and zsh move after `time eval`, zsh after `noglob eval`).
        "trap f DEBUG; time eval 'f() { cd sub; }'; cd /fixture/x && cat f",
        "trap f DEBUG; noglob eval 'f() { cd sub; }'; cd /fixture/x && cat f",
        // Review 3: `add-zsh-hook chpwd f` runs `f` after each `cd` (zsh 5.9
        // moves, guarded probe), so it redefines `cd` as the hook arrays do.
        "f() { cd sub; }; autoload -Uz add-zsh-hook; add-zsh-hook chpwd f; cd /fixture/x && cat f",
        "f() { cd sub; }; noglob add-zsh-hook chpwd f; cd /fixture/x && cat f",
        // Review 4: a trap set behind a modifier runs before each later
        // command (zsh moved), so `cd` is redefined; and the names of an
        // `eval` behind `jobs -x` are read before the walk.
        "f() { cd sub; }; noglob trap f DEBUG; cd /fixture/x && cat f",
        "f() { cd sub; }; repeat 1 trap f DEBUG; cd /fixture/x && cat f",
        "trap f DEBUG; jobs -x eval 'f() { cd sub; }'; cd /fixture/x && cat f",
        // Review 5 (fn-steer-probe-20261116j): zsh runs `zsh_directory_name`
        // and `zsh_directory_name_functions` from inside a `~[…]` expansion,
        // and bash 5.3 runs a funsub in `PS4` before each traced command.
        "zsh_directory_name() { cd sub; }; cd /fixture/x && cat f",
        "f() { cd sub; }; zsh_directory_name_functions=(f); cd /fixture/x && cat f",
        "set -x; PS4='${ cd sub; }'; cd /fixture/x && cat f",
        "set -x; export PS4='${ cd sub; }'; cd /fixture/x && cat f",
        // Review 6: by `+=` too, and a value built at run time may hold one.
        "set -x; PS4+='${ cd sub; }'; cd /fixture/x && cat f",
        "set -x; declare PS4+='${ cd sub; }'; cd /fixture/x && cat f",
        "p=x; set -x; PS4=$p; cd /fixture/x && cat f",
        // Review 7: a quoted name in a declaration word; review 8: with a
        // value built at run time.
        "set -x; declare 'PS4'='${ cd sub; }'; cd /fixture/x && cat f",
        "p=x; set -x; export \"PS4\"=$p; cd /fixture/x && cat f",
        // Review 9: an escaped name, literal or not.
        "p=x; set -x; export P\\S4=$p; cd /fixture/x && cat f",
        "p=x; set -x; export $'PS4'=$p; cd /fixture/x && cat f",
        "set -x; declare P\\S4='${ cd sub; }'; cd /fixture/x && cat f",
        // Review 2: zsh runs `chpwd_functions` after each `cd` in `zsh -c`,
        // set whole, by `+=` or by subscript (same run); the hook arrays
        // redefine `cd`, as the hook names do.
        "f() { cd sub; }; chpwd_functions=(f); cd /fixture/x && cat f",
        "f() { cd sub; }; chpwd_functions[1]=f; cd /fixture/x && cat f",
        "f() { cd sub; }; typeset chpwd_functions[1]=f; cd /fixture/x && cat f",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
    }
    // `function $n { … }` (zsh defines `cd` from it too) is no definition the
    // parser reads: the facts are not Complete, and the showing readers
    // want Complete facts.
    // `chpwd_functions+=(f)` and `typeset -a chpwd_functions=(f)` (zsh runs
    // it after the `cd`, measured) are no assignments the facts parser reads:
    // a `(` after a word is a parse gap, so the facts are not Complete either.
    for command in [
        "n=cd; function $n { :; }; cd /fixture/x && cat f",
        "f() { cd sub; }; chpwd_functions+=(f); cd /fixture/x && cat f",
        "f() { cd sub; }; typeset -a chpwd_functions=(f); cd /fixture/x && cat f",
    ] {
        let facts = analyze(Dialect::PosixShell, command);
        assert_ne!(facts.completeness, Completeness::Complete, "{command}");
    }
}

#[test]
fn a_function_named_cd_replaces_it() {
    for command in [
        "cd() { :; }; cd /fixture/x && cat f",
        "cd() { :; }; cd /fixture/x; cat f",
        "chdir() { :; }; chdir /fixture/x && cat f",
        "pushd() { :; }; cd /fixture/x && pushd /fixture/y && cat f",
        "popd() { :; }; cd /fixture/x && popd && cat f",
        // Conservative on purpose: the names are read before the walk, so a
        // `cd` ahead of the definition loses its folder too.
        "cd /fixture/x && cat f; cd() { :; }",
        // Review 3 (review #16938): an alias named `cd`, or one built at run
        // time, may replace it.
        "alias cd=f; f() { command cd sub; }\ncd /fixture/x && cat f",
        "alias \"$a\"\ncd /fixture/x && cat f",
        // Review 4: also behind `command --`.
        "command -- alias cd=f; f() { command cd sub; }\ncd /fixture/x && cat f",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
        assert_eq!(
            analyze(Dialect::PosixShell, command).only_cd_targets,
            None,
            "{command}"
        );
    }
}

#[test]
fn a_word_that_calls_no_defined_function_keeps_its_base() {
    let proved = CdBase::Proved("/fixture/x".into());
    for command in [
        "cd /fixture/x && cat f",
        // Another name, the name as an argument, a path.
        "f() { cd sub; }; cd /fixture/x && g && cat f",
        "f() { cd sub; }; cd /fixture/x && echo f && cat f",
        "f() { cd sub; }; cd /fixture/x && ./f && cat f",
        // Defined and called in another shell.
        "cd /fixture/x && sh -c 'f() { cd sub; }; f' && cat f",
        // A word another program runs is a program, never this shell's
        // function.
        "f() { cd sub; }; cd /fixture/x && ssh host f && cat f",
        "f() { cd sub; }; cd /fixture/x && find . -exec f \\; && cat f",
        // Review: a call in a subshell or a substitution moves only that.
        "f() { cd sub; }; cd /fixture/x && (f) && cat f",
        "f() { cd sub; }; cd /fixture/x && echo $(f) && cat f",
        "f() { cd sub; }; cd /fixture/x && cat <(f) && cat f",
        // A new shell doesn't have this one's functions.
        "f() { cd sub; }; cd /fixture/x && bash -c f && cat f",
        "f() { cd sub; }; cd /fixture/x && bash <<'EOF' && cat f\nf\nEOF",
        // Review 2: `eval` is read through, but another shell inside it
        // still stops the call.
        "f() { cd sub; }; bash -c 'eval f'; cd /fixture/x && cat f",
        "f() { cd sub; }; eval 'bash -c f'; cd /fixture/x && cat f",
        "f() { cd sub; }; cd /fixture/x && echo f | bash && cat f",
        // A function that is never called moves nothing.
        "cd /fixture/x && cat f; f() { cd sub; }",
        // The control of the trap-before-`eval` rows: a trap that calls a
        // name nothing defines, and the `eval` alone, keep the folder.
        "trap g DEBUG; eval 'f() { cd sub; }'; cd /fixture/x && cat f",
        "eval 'f() { cd sub; }'; cd /fixture/x && cat f",
        // Review 3's controls: a modifier before a name nothing defines, an
        // argument built at run time (data, never a call), a `repeat` that
        // doesn't move, an `emulate` that runs no text, an alias listing or
        // an alias used nowhere, and `add-zsh-hook` loaded but not called.
        "f() { cd sub; }; cd /fixture/x && noglob g && cat f",
        "f() { cd sub; }; cd /fixture/x && noglob echo $x && cat f",
        "cd /fixture/x && repeat 1 echo hi && cat f",
        "cd /fixture/x && emulate -LR zsh && cat f",
        "alias\ncd /fixture/x && cat f",
        "alias g=f\ncd /fixture/x && h && cat f",
        "autoload -Uz add-zsh-hook; cd /fixture/x && cat f",
        // Review 4's controls: `mapfile` with no `-C` (`-c` is its count),
        // and `jobs` with no `-x`.
        "f() { cd sub; }; cd /fixture/x && mapfile -t lines && cat f",
        "cd /fixture/x && mapfile -c 1 lines && cat f",
        "cd /fixture/x && jobs -l && cat f",
        // Review 5's control: a `PS4` with no funsub.
        "set -x; PS4='+ '; cd /fixture/x && cat f",
        // A trap set in another shell runs there, never in this one (run-b
        // mutants m4a, m4e, m4f, m4g).
        "f() { cd sub; }; ssh host 'trap f DEBUG'; cd /fixture/x && cat f",
        "f() { cd sub; }; bash -c 'trap f DEBUG'; cd /fixture/x && cat f",
        "f() { cd sub; }; bash <<'EOF'; cd /fixture/x && cat f\ntrap f DEBUG\nEOF",
        "f() { cd sub; }; echo 'trap f DEBUG' | bash; cd /fixture/x && cat f",
    ] {
        assert_eq!(base_of(command, "cat"), proved, "{command}");
    }
}

/// Review 4 (review #16984): the name pre-scan reads a text inside a text no
/// deeper than the walk does; past that it gives up (`cd` may be anything),
/// and a long chain finishes instead of recursing once per word.
#[test]
fn the_name_pre_scan_stops_at_the_walks_depth() {
    // At the cap: sixteen nested texts are read, and none defines anything.
    let at = format!("{}true; cd /fixture/x && cat f", "eval ".repeat(16));
    assert_eq!(base_of(&at, "cat"), CdBase::Proved("/fixture/x".into()));
    for depth in [17, 2_000] {
        let past = format!("{}true; cd /fixture/x && cat f", "eval ".repeat(depth));
        assert_eq!(base_of(&past, "cat"), CdBase::Unknown, "{depth}");
        assert_eq!(
            analyze(Dialect::PosixShell, &past).only_cd_targets,
            None,
            "{depth}"
        );
    }
    // zsh's `repeat 1 { cd sub; }` moved zsh: the facts parser reads no
    // command in a brace group after words, so those facts are not Complete,
    // and the readers that show a folder want Complete facts.
    let brace = "cd /fixture/x && repeat 1 { cd sub; } && cat f";
    assert_ne!(
        analyze(Dialect::PosixShell, brace).completeness,
        Completeness::Complete
    );
}

#[test]
fn the_cd_only_list_and_the_body_rule_are_unchanged() {
    // The body's own `cd` targets were listed where it was walked; the
    // list's answer doesn't depend on the order of the calls.
    assert_eq!(
        analyze(
            Dialect::PosixShell,
            "f() { cd /fixture/y; }; cd /fixture/x && f && cat f"
        )
        .only_cd_targets,
        Some(vec!["/fixture/y".to_string(), "/fixture/x".to_string()])
    );
    // A body runs in the starting folder when nothing can move it, called
    // or not (Reviewer, Ledger #13175).
    for command in ["f() { cat y; }; f", "f() { cat y; }; f; f"] {
        assert_eq!(base_of(command, "cat"), CdBase::Start, "{command}");
    }
}
