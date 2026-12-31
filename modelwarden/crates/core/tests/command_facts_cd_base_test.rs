//! D-10 (PLAN judge-e2e §0a step 9, owner #12565): the folder each execution
//! runs in, from syntax only; nothing is looked up. `Proved` follows a
//! literal `cd X &&`; `Assumed` a literal `cd X` before `;`, a newline, `||`
//! or `&` (usable only through W-02's checks); `Unknown` when the folder
//! can't be known.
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

fn proved(dir: &str) -> CdBase {
    CdBase::Proved(dir.into())
}

fn assumed(dir: &str) -> CdBase {
    CdBase::Assumed(dir.into())
}

/// Round 3, B (review #15545 condition 1, review #15496, measured in bash,
/// `bash --posix`, zsh and dash): a `cd` inside a group. A subshell's `cd`
/// never moves the outer folder. A brace group's `cd` runs in this shell, so
/// the outer `cd` never holds after it. A first pipeline stage runs in a
/// subshell in all four shells, so the outer folder still holds; a last
/// stage runs here in zsh only, so neither folder holds after it.
#[test]
fn a_cd_inside_a_group_never_lends_the_wrong_folder() {
    let folder = |base: &CdBase| match base {
        CdBase::Proved(dir) | CdBase::Assumed(dir) | CdBase::AssumedAfterChanges(dir) => {
            Some(dir.clone())
        }
        _ => None,
    };
    for (command, allowed) in [
        (
            "cd /fixture/a && ( cd /fixture/b ); bash x.sh",
            &[Some("/fixture/a"), None][..],
        ),
        (
            "cd /fixture/a; { cd /fixture/b; }; bash x.sh",
            &[Some("/fixture/b"), None][..],
        ),
        (
            "cd /fixture/a; { cd /fixture/b; } | cat; bash x.sh",
            &[Some("/fixture/a"), None][..],
        ),
        (
            "cd /fixture/a; true | { cd /fixture/b; }; bash x.sh",
            &[None][..],
        ),
        // Round 3 (review #15560, review #15561): a file a brace group runs
        // after its own `cd` joins that folder or nothing.
        (
            "cd /fixture/a; { cd /fixture/b; bash x.sh; }",
            &[Some("/fixture/b"), None][..],
        ),
        (
            "cd /fixture/a && { cd /fixture/b && bash x.sh; } | cat",
            &[Some("/fixture/b"), None][..],
        ),
        // review #15565 (measured in four shells): a `cd` inside a group run in
        // the background never moves the folder of what follows.
        (
            "cd /fixture/a; { cd /fixture/b; } & bash x.sh",
            &[Some("/fixture/a"), None][..],
        ),
    ] {
        let base = base_of(command, "bash");
        println!("{command} -> {base:?}");
        assert!(
            allowed.contains(&folder(&base).as_deref()),
            "{command}: {base:?}"
        );
    }
    let base = base_of(
        "cd /fixture/a; { cd /fixture/b; }; python3 rel.py",
        "python3",
    );
    assert!(
        [Some("/fixture/b"), None].contains(&folder(&base).as_deref()),
        "{base:?}"
    );
}

#[test]
fn a_literal_cd_and_proves_the_folder_of_what_follows() {
    for (command, base) in [
        ("cat y", CdBase::Start),
        ("cd /fixture/p/other && cat y", proved("/fixture/p/other")),
        ("cd ./sub && cat y", proved("./sub")),
        ("cd .. && cat y", proved("..")),
        ("cd ../.. && cat y", proved("../..")),
        (
            "cd /fixture/p; cd /fixture/q && cat y",
            proved("/fixture/q"),
        ),
        ("cd /fixture/p && cat x && cat y", proved("/fixture/p")),
        // `&&` is existence-free: an earlier writer does not matter.
        ("touch y; cd /fixture/p && cat y", proved("/fixture/p")),
        ("bash -c 'cd /fixture/p && cat y'", proved("/fixture/p")),
    ] {
        assert_eq!(base_of(command, "cat"), base, "{command}");
    }
}

#[test]
fn a_literal_cd_from_the_start_that_proves_nothing_is_assumed() {
    for (command, base) in [
        ("cd /fixture/p; cat y", assumed("/fixture/p")),
        ("cd /fixture/p\ncat y", assumed("/fixture/p")),
        ("cd /fixture/p || exit 1; cat y", assumed("/fixture/p")),
        ("cd ./sub; cat y", assumed("./sub")),
        // The rest of a list after a proved cd runs there only if it worked.
        ("cd /fixture/p && ls; cat y", assumed("/fixture/p")),
        // After the failure arm of `||`: the cd worked, or the arm ran in
        // the starting folder.
        ("cd /fixture/p || cat x && cat y", assumed("/fixture/p")),
        (
            "set -e; set +e; cd /fixture/p; echo go; cat y",
            assumed("/fixture/p"),
        ),
        // The reader's own output redirection is not an earlier part.
        ("cd /fixture/p; cat y > out.txt", assumed("/fixture/p")),
    ] {
        assert_eq!(base_of(command, "cat"), base, "{command}");
    }
    assert_eq!(
        base_of("cd /fixture/p; python3 - <<'EOF'\nprint(1)\nEOF", "python3"),
        assumed("/fixture/p")
    );
}

/// D-10: a part before the `cd` that may change files makes the assumed
/// folder unavailable: it could decide whether that `cd` succeeds.
#[test]
fn a_change_before_the_cd_leaves_the_folder_unknown() {
    for command in [
        "touch y; cd /fixture/p; cat y",
        "echo x > y; cd /fixture/p; cat y",
        "python3 w.py; cd /fixture/p; cat y",
        "touch z; cd /fixture/p; touch y; cat y",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
    }
}

/// Round 2 (review #15034, the phase-9 follow-up): a part after the `cd`
/// that may change files no longer loses the folder. Only inert parts come
/// before the `cd`, so it succeeds when the folder can be entered (the
/// consumer checks that now), and what follows runs there as after
/// `cd X &&`. The base says so, apart from `Assumed`; the consumer keeps
/// W-02's comparison with the starting folder's same-named file (review of
/// round 2 item 1).
#[test]
fn a_change_after_the_cd_keeps_the_folder_as_assumed_after_changes() {
    for command in [
        "cd /fixture/p; mv /fixture/q /fixture/p/y; cat y",
        "cd /fixture/p; echo x > y; cat y",
        "cd /fixture/p; cp a y; cat y",
        "cd /fixture/p; echo x >> y; cat y",
        "cd /fixture/p; python3 - <<'EOF'\nopen('o', 'w').write('1')\nEOF\ncat y",
        "cd /fixture/p && touch z; cat y",
        "set -e; set +e; cd /fixture/p; make; cat y",
    ] {
        assert_eq!(
            base_of(command, "cat"),
            CdBase::AssumedAfterChanges("/fixture/p".into()),
            "{command}"
        );
    }
    // The writer itself still has only inert parts before it.
    assert_eq!(
        base_of("cd /fixture/p; echo x > y; cat y", "echo"),
        assumed("/fixture/p")
    );
}

/// Round 2: anything that may move the folder still loses it, whatever
/// came before; so does a second `cd` that is not from the starting folder.
#[test]
fn a_folder_mover_after_the_cd_still_loses_the_folder() {
    for command in [
        "cd /fixture/p; touch z; cd /fixture/q; cat y",
        "cd /fixture/p; touch z; cd ./q; cat y",
        "cd /fixture/p; touch z; eval \"$X\"; cat y",
        "cd /fixture/p; touch z; source ./env.sh; cat y",
        "cd /fixture/p; touch z; pushd /fixture/q; cat y",
        "cd /fixture/p; touch z; \"$M\" /fixture/x; cat y",
        "cd /fixture/p; f() { cd /fixture/q; }; touch z; f; cat y",
        "cd /fixture/p; touch z; builtin cd /fixture/q; cat y",
        // A changing part that may run in this shell, read or not, could
        // move it: a builtin or keyword, or a program word that is not
        // literal (F4's `jobs -x cd`).
        "cd /fixture/p; touch z; jobs -x cd /fixture/q; cat y",
        "cd /fixture/p; jobs -x cd /fixture/q; cat y",
        "cd /fixture/p; touch z; command cd /fixture/q; cat y",
        "cd /fixture/p; exec 3> log; cat y",
        "cd /fixture/p; read v; cat y",
        "cd /fixture/p; chdir /fixture/q; cat y",
        "cd /fixture/p; touch z; $RUN /fixture/q; cat y",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
    }
    // A program spelled as a path never runs in this shell.
    assert_eq!(
        base_of("cd /fixture/p; /usr/bin/python3 w.py; cat y", "cat"),
        CdBase::AssumedAfterChanges("/fixture/p".into())
    );
}

/// Review of round 2 item 1 (2026-11-11): a `cd` that may not run, or that
/// a later part may undo in this shell, never gives `AssumedAfterChanges`.
/// Each row gave `AssumedAfterChanges("/fixture/p")` at e0d265cd. Measured
/// in bash 5.3.9, zsh 5.9 and dash: each leaves the shell in the start
/// folder or another one.
#[test]
fn a_cd_that_may_not_run_or_is_undone_never_holds_after_changes() {
    for command in [
        // F1: an and-or list gates the cd.
        "false && cd /fixture/p; touch z; cat y",
        "[ -f .mwfp-flag ] && cd /fixture/p; touch z; cat y",
        "test -d /fixture/p/.git && cd /fixture/p; mkdir -p o; cat y",
        "true || cd /fixture/p; touch z; cat y",
        "set -e; false && cd /fixture/p; touch z; cat y",
        "false && { cd /fixture/p; }; touch z; cat y",
        // F1b: a sibling branch runs only when the branch with the cd did not.
        "if [ -f .mwfp-flag ]; then cd /fixture/p; else touch z; cat y; fi",
        "if false; then cd /fixture/p; elif true; then touch z; cat y; fi",
        "case $MWFP_MODE in p) cd /fixture/p;; *) touch z; cat y;; esac",
        "if cd /fixture/p </var/tmp/mwfp-missing; then :; else touch z; cat y; fi",
        "for d in; do cd /fixture/p; done; touch z; cat y",
        "while false; do cd /fixture/p; done; touch z; cat y",
        // F2: the cd's own redirection fails, so the cd is skipped.
        "cd /fixture/p </var/tmp/mwfp-missing; touch z; cat y",
        "cd /fixture/p <&9; touch z; cat y",
        "cd /fixture/p >&9; touch z; cat y",
        "cd /fixture/p 2>&9; touch z; cat y",
        "cd /fixture/p <\"$MWFP_UNSET\"; touch z; cat y",
        "CDPATH=/fixture/q cd /fixture/p; touch z; cat y",
        // F3: zsh's `-` precommand runs a builtin in this shell.
        "cd /fixture/p; - emulate sh -c 'cd /fixture/q'; cat y",
        "cd /fixture/p; - trap 'cd /fixture/q' DEBUG; cat y",
        "cd /fixture/p; - noglob emulate sh -c 'cd /fixture/q'; cat y",
        // F4: bash 5.3 funsub/valsub and zsh's `e` glob qualifier run in this shell.
        "cd /fixture/p; : ${ cd /fixture/q; }; touch z; cat y",
        "cd /fixture/p; : ${| cd /fixture/q; }; touch z; cat y",
        "cd /fixture/p; V=${ cd /fixture/q; }; touch z; cat y",
        "cd /fixture/p; : \"${ cd /fixture/q; }\"; touch z; cat y",
        "cd /fixture/p; : *(Ne:'cd /fixture/q':); touch z; cat y",
        "cd /fixture/p; : *(+mover); touch z; cat y",
    ] {
        let base = base_of(command, "cat");
        assert!(
            !matches!(base, CdBase::AssumedAfterChanges(_)),
            "{command}: {base:?}"
        );
    }
    // Inside one branch, a cd with reads after it in the same branch is
    // still not used across changes (fail-closed: the branch may not run).
    assert_eq!(
        base_of("if true; then cd /fixture/p; touch z; cat y; fi", "cat"),
        CdBase::Unknown
    );
    // What still holds: an unconditional bare cd, with ordinary programs,
    // a substitution or a plain parameter expansion after it.
    for command in [
        "cd /fixture/p; touch z; cat y",
        "true; cd /fixture/p; touch z; cat y",
        "false && true; cd /fixture/p; touch z; cat y",
        "cd /fixture/p; out=$(python3 gen.py); touch z; cat y",
        "cd /fixture/p; touch \"${NAME}\" z; cat y",
        "cd /fixture/p; touch z; cat y | grep -e x",
    ] {
        assert_eq!(
            base_of(command, "cat"),
            CdBase::AssumedAfterChanges("/fixture/p".into()),
            "{command}"
        );
    }
}

/// The same in-shell movers after a proved `cd X &&` (pre-existing, review
/// F3 and F4): `Proved("/fixture/p")` at e0d265cd.
#[test]
fn an_in_shell_mover_after_a_proved_cd_loses_the_folder() {
    for command in [
        "cd /fixture/p && - emulate sh -c 'cd /fixture/q' && cat y",
        "cd /fixture/p && - ls && cat y",
        "cd /fixture/p && : ${ cd /fixture/q; } && cat y",
        "cd /fixture/p && : *(Ne:'cd /fixture/q':) && cat y",
        "cd /fixture/p && : ${| cd /fixture/q; } && cat y",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
    }
    // The funsub body is walked: its own executions have no known folder.
    assert_eq!(
        base_of("cd /fixture/p && : ${ touch y; } && cat y", "touch"),
        CdBase::Unknown
    );
}

/// The facts stay complete for these (a gap would make the proxy read the
/// starting folder's file instead).
#[test]
fn in_shell_movers_are_not_turned_into_gaps() {
    for command in [
        "cd /fixture/p; - emulate sh -c 'cd /fixture/q'; cat y",
        "cd /fixture/p; : ${ cd /fixture/q; }; touch z; cat y",
        "cd /fixture/p; : *(Ne:'cd /fixture/q':); touch z; cat y",
    ] {
        let facts = analyze(Dialect::PosixShell, command);
        assert_eq!(
            facts.completeness,
            mw_core::command_facts::Completeness::Complete,
            "{command}"
        );
    }
}

/// review #15050: a wrapper that starts its child in another folder or root
/// leaves the child's folder unknown, for the starting folder too (`env -C
/// /q cat y` reads /q/y, not the start's y).
#[test]
fn a_wrapper_that_sets_the_childs_folder_makes_it_unknown() {
    for command in [
        "env -C /fixture/q cat y",
        "env --chdir=/fixture/q cat y",
        "env --chdir /fixture/q cat y",
        "env -i -C /fixture/q cat y",
        "env -iC/fixture/q cat y",
        "env -C /fixture/q A=1 cat y",
        "sudo -D /fixture/q cat y",
        "sudo --chdir=/fixture/q cat y",
        "sudo -i cat y",
        "sudo -iu root cat y",
        "sudo --login cat y",
        "sudo -R /fixture/q cat y",
        "sudo --chroot=/fixture/q cat y",
        "su - root -c 'cat y'",
        "su -l root -c 'cat y'",
        "su --login root -c 'cat y'",
        "runuser -l root -c 'cat y'",
        "pkexec cat y",
        "systemd-run cat y",
        "systemd-run --user --wait cat y",
        "systemd-run --scope --working-directory=/fixture/q cat y",
        "systemd-run --scope -p WorkingDirectory=/fixture/q cat y",
        "chroot /fixture/q cat y",
        "chroot --skip-chdir /fixture/q cat y",
        "nsenter -t 1 -m cat y",
        "unshare --wd=/fixture/q cat y",
        "unshare -w /fixture/q cat y",
        "unshare -R /fixture/q cat y",
        "unshare --root=/fixture/q cat y",
        // Later hops and nested text under it too.
        "env -C /fixture/q nice cat y",
        "sudo -i bash -c 'cat y'",
        "env -C /fixture/q sh -c 'cd /fixture/p && cat y'",
        // After a proved cd as well.
        "cd /fixture/p && env -C /fixture/q cat y",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
    }
    // Wrappers that keep the folder, and the child's own options, keep it.
    for (command, program) in [
        ("env -i cat y", "cat"),
        ("env A=1 cat y", "cat"),
        ("sudo cat y", "cat"),
        ("sudo -u root cat y", "cat"),
        ("sudo -s cat y", "cat"),
        ("sudo sed -i s/a/b/ y", "sed"),
        ("env ls -C y", "ls"),
        ("pkexec --keep-cwd cat y", "cat"),
        ("systemd-run --scope cat y", "cat"),
        ("systemd-run -d cat y", "cat"),
        ("systemd-run --same-dir cat y", "cat"),
        ("unshare -m cat y", "cat"),
        ("nice -n 5 cat y", "cat"),
        ("env -C /fixture/q true; cat y", "cat"),
    ] {
        assert_eq!(base_of(command, program), CdBase::Start, "{command}");
    }
}

/// Reviewer, review #13175: a function body in a command where nothing can move
/// the folder runs in the starting one, as it did before D-10.
#[test]
fn a_function_body_runs_in_the_starting_folder_when_nothing_moves_it() {
    for command in [
        "f() { cat y; }",
        "f() { cat y; }; f",
        "run() { echo x; cat y; }; run a; run b",
        "f() { cat y; } && f | head",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Start, "{command}");
    }
    // Another host's or a wrapper's payload stays unknown inside it.
    for command in [
        "f() { ssh host cat y; }; f",
        r"f() { find . -exec cat {} \; ; }; f",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
    }
}

#[test]
fn a_folder_that_cannot_be_known_is_unknown() {
    for command in [
        "cd foo && cat y",
        "cd foo; cat y",
        "cd $V && cat y",
        "cd \"$V\"; cat y",
        "cd - && cat y",
        "cd && cat y",
        "cd ~/p && cat y",
        "cd ~user/p && cat y",
        "cd $(git rev-parse --show-toplevel) && cat y",
        "cd /fixture/p/../q && cat y",
        "pushd /fixture/p && cat y",
        // A function body runs where it is called: unknown once anything
        // in the command may move the folder, its own body included.
        "f() { cat y; }; cd /fixture/p && f",
        "f() { cd /fixture/p && cat y; }; f",
        "f() { cat y; }; g() { cd /fixture/p; }; g; f",
        "f() { cat y; }; pushd /fixture/p; f",
        "f() { cat y; }; source ./env.sh; f",
        "f() { cat y; }; eval \"$X\"; f",
        // review #13196 (1), Coordinator #13193: a program word the facts
        // can't resolve may be `cd`.
        "\"$M\" /fixture/x; cat y",
        "\"$M\" /fixture/x && cat y",
        "M=cd; f() { cat y; }; \"$M\" /fixture/other; f",
        "trap 'cd /fixture/x' DEBUG; cat y",
        r"find . -name x -exec cat {} \;",
        "for d in a b; do cat y; cd /fixture/p; done",
        "ssh host cat y",
        // Coordinator #13125 and Reviewer: an assumed folder needs the one
        // other folder to be the starting one; here there are more.
        "cd /fixture/p; cd ./b; cat y",
        "cd /fixture/p && cd ./b && cat y",
        "cd /fixture/p; cd ./q && cat y",
        "cd /fixture/p; cd /fixture/q; cat y",
        "cd /fixture/a; cd /fixture/p && ls; cat y",
        "cd /fixture/p && cd /fixture/q; cat y",
        // A failure arm after something already moved the folder.
        "cd /fixture/a && cd /fixture/p || cat y",
        // A failure arm that moves the folder itself.
        "cd /fixture/p || cd /fixture/q; cat y",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
    }
}

#[test]
fn a_cd_in_a_subshell_or_child_shell_does_not_leak() {
    for command in [
        "(cd /fixture/p && ls); cat y",
        "(cd /fixture/p; ls); cat y",
        "bash -c 'cd /fixture/p; true'; cat y",
        "for d in a b; do cat y; done",
        "if true; then cat y; fi",
        // Coordinator #13125: a background job's cd never moves the parent,
        // and the failure arm of `cd X ||` runs where the cd failed.
        "cd /fixture/p & cat y",
        "cd /fixture/p && ls & cat y",
        "cd /fixture/p || cat y",
        "cd /fixture/p || cat x || cat y",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Start, "{command}");
    }
    // Inside the background job the cd still holds.
    assert_eq!(
        base_of("cd /fixture/p && ls & cat y", "ls"),
        proved("/fixture/p")
    );
    // A command substitution never lends the parent its folder.
    let base = base_of("echo $(cd /fixture/p; pwd); cat y", "cat");
    assert_ne!(base, assumed("/fixture/p"));
    assert_ne!(base, proved("/fixture/p"));
}

/// 2026-11-10 repair (review #14556): the whole-command answer a consumer
/// uses to tell a command whose `cd`s all name the starting folder. `Some`
/// only when every command that can move the folder is a `cd` with one
/// literal absolute operand, wherever it stands.
#[test]
fn the_cd_targets_are_listed_only_when_nothing_else_can_move_the_folder() {
    let targets = |command: &str| analyze(Dialect::PosixShell, command).only_cd_targets;
    let some = |list: &[&str]| Some(list.iter().map(|target| target.to_string()).collect());
    for (command, expected) in [
        ("cat y", some(&[])),
        ("cd /fixture/p; cat y", some(&["/fixture/p"])),
        ("cd /fixture/p && touch x; cat y", some(&["/fixture/p"])),
        (
            "cd /fixture/p; cd /fixture/q; cat y",
            some(&["/fixture/p", "/fixture/q"]),
        ),
        ("ls; set -e; cd /fixture/p; cat y", some(&["/fixture/p"])),
        // A part that may change files before a `cd` does not unlist it
        // (review #14665): the list says which folders the `cd`s name, and the
        // consumer's pairing test says what that is worth.
        ("touch x; cd /fixture/p; cat y", some(&["/fixture/p"])),
        (
            "cd /fixture/p; touch x; cd /fixture/q; cat y",
            some(&["/fixture/p", "/fixture/q"]),
        ),
        // A function body counts, wherever it is called.
        ("f() { cd /fixture/q; }; f; cat y", some(&["/fixture/q"])),
        // A trap's payload that moves the folder runs at any later point:
        // no answer (review #13196 (1) already loses the folder there).
        ("trap 'cd /fixture/q' EXIT; cat y", None),
        // A subshell's `cd` is listed too: the answer is about the text.
        ("(cd /fixture/q); cat y", some(&["/fixture/q"])),
        // Anything else that can move the folder gives no answer.
        ("cd other; cat y", None),
        ("cd ./sub; cat y", None),
        ("cd ..; cat y", None),
        ("cd; cat y", None),
        ("cd -; cat y", None),
        ("cd ~; cat y", None),
        ("cd $V; cat y", None),
        ("cd -P /fixture/p; cat y", None),
        ("cd /fixture/p /fixture/q; cat y", None),
        ("cd /fixture/p/a/../b; cat y", None),
        ("pushd /fixture/p; cat y", None),
        ("popd; cat y", None),
        ("builtin cd /fixture/p; cat y", None),
        ("eval \"$E\"; cat y", None),
        ("source ./env.sh; cat y", None),
        ("\"$M\" /fixture/p; cat y", None),
        ("alias cd=true; cat y", None),
        // zsh, measured 2026-11-10: `chdir` is `cd`, and a precommand
        // modifier runs the `cd` after it in this shell.
        ("chdir /fixture/p; cat y", None),
        ("noglob cd /fixture/p; cat y", None),
        ("nocorrect cd /fixture/p; cat y", None),
        ("- cd /fixture/p; cat y", None),
        ("noglob chdir /fixture/p; cat y", None),
        ("noglob builtin cd /fixture/p; cat y", None),
    ] {
        assert_eq!(targets(command), expected, "{command}");
    }
}

/// zsh's other ways to change the folder no longer leave the next command
/// in the starting folder (measured in zsh 5.9, 2026-11-10: each of these
/// moves the shell).
#[test]
fn zshs_chdir_and_a_cd_behind_a_precommand_modifier_lose_the_folder() {
    for command in [
        "chdir /fixture/p; cat y",
        "noglob cd /fixture/p; cat y",
        "nocorrect cd /fixture/p; cat y",
        "- cd /fixture/p; cat y",
        "noglob pushd /fixture/p; cat y",
        // Review F5: every entry of the modifier list has a row.
        "noglob eval 'cd /fixture/p'; cat y",
        "nocorrect source ./x.sh; cat y",
        "- . ./x.sh; cat y",
        "noglob command cd /fixture/p; cat y",
        "noglob popd; cat y",
        "noglob builtin cd /fixture/p; cat y",
        "noglob chdir /fixture/p; cat y",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
    }
    // A modifier before a command that can't move the folder changes nothing.
    assert_eq!(base_of("noglob ls *.txt; cat y", "cat"), CdBase::Start);
    assert_eq!(base_of("nocorrect make all; cat y", "cat"), CdBase::Start);
}

/// review #14629 (1), (2) and (4), measured in bash 5.3.9 and zsh 5.9: `set`
/// beyond its plain options can make a later `cd` fail; an assignment to
/// `functions`, the alias tables, `BASH_ALIASES` or `POSIXLY_CORRECT` changes
/// what `cd` runs; zsh runs a pipeline's last stage in this shell. Each loses
/// the folder, before or after the `cd`.
#[test]
fn what_can_make_a_cd_fail_or_land_elsewhere_loses_the_folder() {
    let mut rows: Vec<String> = [
        "set -r; cd /fixture/p; cat y",
        "set -o restricted; cd /fixture/p; cat y",
        "set -P; cd /fixture/p; cat y",
        "set $OPTS; cd /fixture/p; cat y",
        "functions[cd]=:; cd /fixture/p; cat y",
        "functions=(cd :); cd /fixture/p; cat y",
        "aliases[cd]=:; cd /fixture/p; cat y",
        "BASH_ALIASES[cd]=:; cd /fixture/p; cat y",
        "POSIXLY_CORRECT=1; cd /fixture/p; cat y",
        "export POSIXLY_CORRECT=1; cd /fixture/p; cat y",
        "typeset -A functions; cd /fixture/p; cat y",
        "cd /fixture/p; functions[cd]=:; cat y",
        // A proved `cd` too: `cd` may no longer be the builtin.
        "functions[cd]=:; cd /fixture/p && cat y",
        "set -r; cd /fixture/p && cat y",
        // Delta review D2: a declaration whose word is not literal names
        // the variable in its raw text (measured: each sends a later `cd`
        // elsewhere).
        "typeset functions[cd]=x; cd /fixture/p; cat y",
        "typeset functions[cd]=x; cd /fixture/p && cat y",
        "declare BASH_ALIASES[cd]=x; cd /fixture/p; cat y",
        "declare BASH_ALIASES[cd]=x; cd /fixture/p && cat y",
        "export POSIXLY_CORRECT=$V; cd /fixture/p; cat y",
        "export POSIXLY_CORRECT=$V; cd /fixture/p && cat y",
        // `+=` (measured: it turns posix mode on too).
        "POSIXLY_CORRECT+=1; cd /fixture/p && cat y",
    ]
    .map(str::to_string)
    .to_vec();
    // Every listed name, through a literal declaration, and every
    // declaration builtin.
    for name in [
        "functions",
        "dis_functions",
        "options",
        "aliases",
        "galiases",
        "saliases",
        "dis_aliases",
        "dis_galiases",
        "dis_saliases",
        "BASH_ALIASES",
        "POSIXLY_CORRECT",
    ] {
        rows.push(format!("typeset '{name}=x'; cd /fixture/p && cat y"));
    }
    for builtin in [
        "export", "declare", "typeset", "local", "readonly", "integer", "float",
    ] {
        rows.push(format!(
            "{builtin} POSIXLY_CORRECT=1; cd /fixture/p && cat y"
        ));
    }
    let mut wrong = Vec::new();
    for command in &rows {
        let base = base_of(command, "cat");
        let targets = analyze(Dialect::PosixShell, command).only_cd_targets;
        if base != CdBase::Unknown || targets.is_some() {
            wrong.push(format!("{command}: {base:?}, {targets:?}"));
        }
    }
    // The last stage's `cd` is still listed; the folder after it is unknown,
    // also when an assumed folder came before it (zsh).
    for command in [
        "true | cd /fixture/p; cat y",
        "cd /fixture/p; true | cd /fixture/q; cat y",
    ] {
        let base = base_of(command, "cat");
        if base != CdBase::Unknown {
            wrong.push(format!("{command}: {base:?}"));
        }
    }
    // Controls: the plain options, positional parameters, and a `cd` in a
    // stage that runs in a subshell in both shells, or inside a subshell or
    // child shell in the last stage (delta review D1, measured: neither
    // shell moves).
    for (command, expected) in [
        ("set -e; cd /fixture/p; cat y", proved("/fixture/p")),
        ("set -e; cd /fixture/p; make; cat y", proved("/fixture/p")),
        (
            "set -e; cd /fixture/p; echo go; cat y",
            proved("/fixture/p"),
        ),
        (
            "set -e; true && set +e; cd /fixture/p; cat y",
            assumed("/fixture/p"),
        ),
        (
            "false && set -e; cd /fixture/p; cat y",
            assumed("/fixture/p"),
        ),
        (
            "set -euo pipefail; cd /fixture/p; cat y",
            proved("/fixture/p"),
        ),
        ("set +x; cd /fixture/p; cat y", assumed("/fixture/p")),
        ("set -- a -r; cd /fixture/p; cat y", assumed("/fixture/p")),
        ("cd /fixture/p | true; cat y", CdBase::Start),
        ("true | (cd /fixture/q && ls); cat y", CdBase::Start),
        ("true | sh -c 'cd /fixture/q'; cat y", CdBase::Start),
    ] {
        let base = base_of(command, "cat");
        if base != expected {
            wrong.push(format!("{command}: {base:?}, expected {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Review F4: `cd`, `chdir`, `pushd` or `popd` as an argument, or as the
/// first word of one (`jobs -x cd X`, `mapfile -C 'cd X'`), takes the command
/// off the cd-only list. It changes no folder answer.
#[test]
fn an_argument_naming_a_folder_mover_unlists_the_command_only() {
    let mut wrong = Vec::new();
    for command in [
        "jobs -x cd /fixture/p; cat y",
        "jobs -x chdir /fixture/p; cat y",
        "jobs -x pushd /fixture/p; cat y",
        "jobs -x popd; cat y",
        "mapfile -C 'cd /fixture/p' -c 1 a < f; cat y",
        "echo cd; cat y",
    ] {
        let targets = analyze(Dialect::PosixShell, command).only_cd_targets;
        if targets.is_some() {
            wrong.push(format!("{command}: {targets:?}"));
        }
    }
    for (command, expected) in [
        ("echo cd; cat y", CdBase::Start),
        ("cd /fixture/p; grep cd y; cat y", assumed("/fixture/p")),
    ] {
        let base = base_of(command, "cat");
        if base != expected {
            wrong.push(format!("{command}: {base:?}, expected {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Landing-2 review L10 and the zsh glob-code scanner (review #15061): a
/// `(` group holding `e` or `+` runs code in zsh only when it is unquoted.
/// zsh 5.9 runs `r9_m*.py(eXtrueX)` and `(eatruea)`, so any `e` counts. Text
/// in quotes, a substitution, arithmetic, a parameter expansion and an
/// array's own parentheses keep the folder.
#[test]
fn only_unquoted_zsh_glob_code_loses_the_folder() {
    for command in [
        "cd /fixture/p && ls *(eXcdX) && cat y",
        "cd /fixture/p && ls *(eacda) && cat y",
        "cd /fixture/p && ls *(+mover) && cat y",
        "cd /fixture/p && ls x*(#qe:cd:) && cat y",
        "cd /fixture/p && echo \"$(echo 'a\"b')\"*(e:'cd /fixture/q':) && cat y",
        "cd /fixture/p && echo \"$(( 1 ))\"*(e:'cd /fixture/q':) && cat y",
        "cd /fixture/p && echo \"a\"*(Ne:'cd /fixture/q':) && cat y",
        "cd /fixture/p && A=(*(eXcdX)) && cat y",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
    }
    for command in [
        "cd /fixture/p && git commit -m \"fix: $NAME (see the edge case)\" && cat y",
        "cd /fixture/p && echo \"$n files (see the log)\" && cat y",
        "cd /fixture/p && echo '*(e:cd /fixture/q:)' && cat y",
        "cd /fixture/p && echo \"*(e:cd /fixture/q:)\" && cat y",
        "cd /fixture/p && echo $(( (a+b) * 2 )) && cat y",
        "cd /fixture/p && echo \"pid: $(python3 -c \"print(open('x').read())\")\" && cat y",
        "cd /fixture/p && A=(src/one src/free) && cat y",
        "cd /fixture/p && echo ${x:-(see)} && cat y",
    ] {
        assert_eq!(base_of(command, "cat"), proved("/fixture/p"), "{command}");
    }
}

/// Landing-2 review (2026-11-11), L5 and L6: a `cd` whose effect is thrown
/// away (a subshell, substitution, process substitution, background list,
/// pipeline stage, child shell or heredoc substitution) never lends its
/// "surely runs" flag or its folder to what follows. Each first-loop row gave
/// `AssumedAfterChanges(..)` at 7050fd9d by trace; bash, zsh and dash leave
/// the shell in the start folder (REVIEW-landing2 probe log).
#[test]
fn a_discarded_cd_never_holds_a_folder_after_changes() {
    for command in [
        "[ -f .mwfp-flag ] && cd /fixture/p; (cd /fixture/q); touch z; cat y",
        "false && cd /fixture/p; : $(cd /fixture/q); touch z; cat y",
        "true || cd /fixture/p; : `cd /fixture/q`; touch z; cat y",
        "[ -f .mwfp-flag ] && cd /fixture/p; cat <(cd /fixture/q); touch z; cat y",
        "[ -f .mwfp-flag ] && cd /fixture/p; cd /fixture/q & touch z; cat y",
        "[ -f .mwfp-flag ] && cd /fixture/p; cd /fixture/q && true & touch z; cat y",
        "[ -f .mwfp-flag ] && cd /fixture/p; (cd /fixture/q) | cat; touch z; cat y",
        "[ -f .mwfp-flag ] && cd /fixture/p; cd /fixture/q | cat; touch z; cat y",
        // A stage that holds a list: its cd sets the flag inside the stage.
        "[ -f .mwfp-flag ] && cd /fixture/p; { cd /fixture/q; } | cat; touch z; cat y",
        "[ -f .mwfp-flag ] && cd /fixture/p; sh -c 'cd /fixture/q'; touch z; cat y",
        "cd /fixture/p </var/tmp/mwfp-missing; (cd /fixture/q); touch z; cat y",
        "cd /fixture/p <&9; : $(cd /fixture/q); touch z; cat y",
        // L6: no gate at all; the cd only ever ran in a substitution.
        "cat <<EOF\n$(cd /fixture/q)\nEOF\ntouch z; cat y",
    ] {
        let base = base_of(command, "cat");
        assert!(
            !matches!(base, CdBase::AssumedAfterChanges(_)),
            "{command}: {base:?}"
        );
    }
    // L6 without a change: the shell is in the start folder.
    let base = base_of("cat <<EOF\n$(cd /fixture/q)\nEOF\ncat y", "cat");
    assert!(
        !matches!(base, CdBase::Assumed(_) | CdBase::AssumedAfterChanges(_)),
        "{base:?}"
    );
    // A cd that ran in this shell still holds after a discarded one.
    for command in [
        "cd /fixture/p; (cd /fixture/q); touch z; cat y",
        "cd /fixture/p; : $(cd /fixture/q); touch z; cat y",
        "cd /fixture/p; cd /fixture/q & touch z; cat y",
        // A child shell's cd (after `sh` ended the inert run) never clears
        // the flag of the cd that ran here.
        "cd /fixture/p; sh -c 'cd /fixture/q'; touch z; cat y",
        "cd /fixture/p; sh <<EOF\ncd /fixture/q\nEOF\ntouch z; cat y",
    ] {
        assert_eq!(
            base_of(command, "cat"),
            CdBase::AssumedAfterChanges("/fixture/p".into()),
            "{command}"
        );
    }
}

/// Landing-2 review L1: bash 5.3 expands a builtin's heredoc in this shell,
/// so a funsub in the body moves it (probe: `cd ./a && : <<EOF && cat h1` /
/// `${ cd ../b; }` / `EOF` read b/h1). Any unquoted body with a funsub loses
/// the folder; its commands are executions; the facts stay complete.
#[test]
fn a_funsub_in_a_heredoc_body_loses_the_folder() {
    for command in [
        "cd /fixture/p && : <<EOF && cat y\n${ cd /fixture/q; }\nEOF",
        "cd /fixture/p && echo <<EOF && cat y\n${| cd /fixture/q; }\nEOF",
        "cd /fixture/p && : <<-EOF && cat y\n\tx ${ cd /fixture/q; } x\n\tEOF",
        "cd /fixture/p && : <<EOF && cat y\n${X:-${ cd /fixture/q; }}\nEOF",
        "cd /fixture/p && : <<EOF && cat y\n'${ cd /fixture/q; }'\nEOF",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
    }
    let base = base_of(
        "cd /fixture/p; touch z; : <<EOF\n${ cd /fixture/q; }\nEOF\ncat y",
        "cat",
    );
    assert!(!matches!(base, CdBase::AssumedAfterChanges(_)), "{base:?}");
    assert_eq!(
        base_of(
            "cd /fixture/p && : <<EOF && cat y\n${ touch w; }\nEOF",
            "touch"
        ),
        CdBase::Unknown
    );
    let facts = analyze(
        Dialect::PosixShell,
        "cd /fixture/p && : <<EOF && cat y\n${ cd /fixture/q; }\nEOF",
    );
    assert_eq!(
        facts.completeness,
        mw_core::command_facts::Completeness::Complete
    );
    // A quoted delimiter expands nothing; a plain parameter, a substitution
    // or prose in parentheses in a body moves nothing.
    for command in [
        "cd /fixture/p && : <<'EOF' && cat y\n${ cd /fixture/q; }\nEOF",
        "cd /fixture/p && cat <<EOF && cat y\n${HOME} $(pwd) (see the notes)\nEOF",
    ] {
        assert_eq!(base_of(command, "cat"), proved("/fixture/p"), "{command}");
    }
}

/// Landing-2 review L2, L7, L8, L9: more forms that start the child in
/// another folder. Each kept `Start` at 7050fd9d.
#[test]
fn more_wrapper_forms_that_start_the_child_elsewhere() {
    for (command, program) in [
        ("env -S '-C /fixture/q cat y'", "cat"),
        ("env -S -i -C /fixture/q cat y", "cat"),
        ("env --split-string='-C /fixture/q cat y'", "cat"),
        ("env -S '-C /fixture/q bash run.sh'", "bash"),
        ("env -S '-i --chdir=/fixture/q cat y'", "cat"),
        ("systemd-run -pKillMode=mixed cat y", "cat"),
        ("systemd-run -ubuild-docs cat y", "cat"),
        (
            "systemd-run --user -pStandardOutput=journal --wait cat y",
            "cat",
        ),
        ("su -c 'cat y' -l mwuser", "cat"),
        ("su -c 'cat y' - mwuser", "cat"),
        ("runuser mwuser -c 'cat y' --login", "cat"),
        ("ruby -C /fixture/q x.rb", "ruby"),
        ("ruby -C/fixture/q x.rb", "ruby"),
        ("ruby -wC /fixture/q x.rb", "ruby"),
        ("ruby -x/fixture/q x.rb", "ruby"),
        ("perl -x/fixture/q x.pl", "perl"),
    ] {
        assert_eq!(base_of(command, program), CdBase::Unknown, "{command}");
    }
    for (command, program) in [
        ("env -S 'cat y'", "cat"),
        ("env -S '-i cat y'", "cat"),
        ("systemd-run -d -t cat y", "cat"),
        ("systemd-run -dt cat y", "cat"),
        ("su -c 'cat y' mwuser", "cat"),
        ("ruby x.rb", "ruby"),
        ("ruby -w x.rb", "ruby"),
        ("perl x.pl", "perl"),
    ] {
        assert_eq!(base_of(command, program), CdBase::Start, "{command}");
    }
}

/// U28 W1 (review #16226; Reviewer probe 1, `sample-u28-20261115/probe1b.log`):
/// PowerShell's folder movers, as a Windows client's POSIX-named tool may
/// send them. The walker doesn't resolve them, so the folder after one is
/// unknown and the command is not a `cd`-only one. At `20a4e3b1` each gave
/// `Start` and `Some([])`: the starting folder's file, shown as the
/// command's.
#[test]
fn powershell_folder_movers_lose_the_folder() {
    for command in [
        "sl /fixture/x; cat f",
        "sl C:\\x; cat f",
        "Set-Location /fixture/x; cat f",
        "set-location /fixture/x && cat f",
        "SL /fixture/x; cat f",
        "Push-Location /fixture/x; cat f",
        "Pop-Location; cat f",
        "'Microsoft.PowerShell.Management\\Set-Location' /fixture/x; cat f",
        "Microsoft.PowerShell.Management\\Set-Location /fixture/x; cat f",
        "cd /fixture/a && sl /fixture/x; cat f",
        "cd /fixture/a; Set-Location /fixture/x; cat f",
        // Review of W1 (a): a wrapper and a brace group reach it too.
        "command sl /fixture/x; cat f",
        "{ Set-Location /fixture/x; }; cat f",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Unknown, "{command}");
        assert_eq!(
            analyze(Dialect::PosixShell, command).only_cd_targets,
            None,
            "{command}"
        );
    }
    // A word that only contains a mover's name is not one.
    for command in [
        "slx /fixture/x; cat f",
        "echo Set-Location; cat f",
        "Set-Locationx /fixture/x; cat f",
        "Pop-Locations; cat f",
    ] {
        assert_eq!(base_of(command, "cat"), CdBase::Start, "{command}");
    }
}
