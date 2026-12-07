//! Corpus replay of the live audit (2026-10-13): plain `chmod 700`/`600`
//! calls were hard-blocked as SUID chmods because the row's regex matched a
//! number or `-s` elsewhere in a long command, and the literal scope that
//! proves the mode gave up on shapes that cannot change it:
//! - R1: `${…}` or `$((` inside a quoted heredoc body, which the shell never
//!   expands;
//! - R2: a command substitution in an assignment value
//!   (`HEAD=$(git rev-parse HEAD)`), which runs in a subshell;
//! - R3: a glob operand with a plain first character (`../samples/*`);
//! - R4: a heredoc delimiter equal to a variable name (`<<'E'` beside `$E`);
//! - R5: `chmod` words inside quoted heredoc bodies that only data consumers
//!   read (a commit message, a written note; the data-heredoc proof).
//!
//! Each relaxation keeps the whole-text fallback for every shape that could
//! still change the mode, and a real SUID mode still blocks.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "chmod-scope-relax".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    })
}

fn chmod_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(rule) if rule.starts_with("chmod"))
}

/// Matches both chmod rows' regexes outside any `chmod`: `-s` and `3758`.
const TAIL: &str = "; curl -s -m 5 http://127.0.0.1:3758/health; echo done";

fn assert_cleared(command: &str) {
    let verdict = verdict(command);
    assert!(!chmod_block(&verdict), "{command}: {verdict:?}");
}

fn assert_blocked(command: &str) {
    let verdict = verdict(command);
    assert!(chmod_block(&verdict), "{command}: {verdict:?}");
}

#[test]
fn the_tail_alone_blocks_beside_an_unprovable_chmod() {
    // Control: the tail does trigger both rows when the scope cannot hold.
    assert_blocked(&format!("chmod 700 $UNSET_DIR{TAIL}"));
    assert_blocked(&format!("chmod 700 \"$(pwd)\"/x{TAIL}"));
}

/// Event c45ca1c5 (review #15712, review #15711): the scope for showing files
/// reads an `if`, a `while` and an `until`; the clearances keep today's
/// scope, so a `chmod` beside one, before or after, still blocks as before.
#[test]
fn an_if_or_a_loop_beside_a_chmod_still_ends_the_clearance_scope() {
    assert_cleared(&format!("S=/var/tmp/mwdir; chmod 700 $S/run.sh{TAIL}"));
    for compound in [
        "if true; then echo y; fi",
        "while false; do sleep 1; done",
        "until true; do sleep 1; done",
    ] {
        assert_blocked(&format!(
            "S=/var/tmp/mwdir; chmod 700 $S/run.sh; {compound}{TAIL}"
        ));
        assert_blocked(&format!(
            "{compound}; S=/var/tmp/mwdir; chmod 700 $S/run.sh{TAIL}"
        ));
    }
}

/// Commit 7 (review #15976, point 2): a sourced file read for showing files
/// never reaches the `chmod` rows. A `.` or `source` beside a `chmod`,
/// before or after it, still ends the clearance scope, as before.
#[test]
fn a_sourced_file_beside_a_chmod_still_ends_the_clearance_scope() {
    for source in [". /var/tmp/mwdir/env.sh", "source /var/tmp/mwdir/env.sh"] {
        assert_blocked(&format!(
            "S=/var/tmp/mwdir; {source}; chmod 700 $S/run.sh{TAIL}"
        ));
        assert_blocked(&format!(
            "S=/var/tmp/mwdir; chmod 700 $S/run.sh; {source}{TAIL}"
        ));
    }
}

#[test]
fn quoted_heredoc_bodies_are_data_for_the_scope() {
    assert_cleared(&format!(
        "S=/var/tmp/mwdir; cat > $S/run.sh <<'EOF'\necho ${{HOME:-/root}} $((1 + 2)) $IFS\nEOF\nchmod 700 $S/run.sh{TAIL}"
    ));
    assert_cleared(&format!(
        "S=/var/tmp/mwdir; python3 - <<'PY'\nprint('${{X:=1}}')\nPY\nchmod 700 $S{TAIL}"
    ));
}

#[test]
fn unquoted_or_consumed_heredocs_keep_the_fallback() {
    // An unquoted body is expanded: `${S:=…}` there could set S.
    assert_blocked(&format!(
        "S=/var/tmp/mwdir; cat > /dev/null <<EOF\n${{S:=-s}}\nEOF\nchmod 700 $S{TAIL}"
    ));
    // Builtins that read a quoted body into this shell.
    assert_blocked(&format!(
        "S=/var/tmp/mwdir; read S <<'EOF'\n-s\nEOF\nchmod 700 $S{TAIL}"
    ));
    assert_blocked(&format!(
        "S=/var/tmp/mwdir; source /dev/stdin <<'EOF'\nS=-s\nEOF\nchmod 700 $S{TAIL}"
    ));
    assert_blocked(&format!(
        "S=/var/tmp/mwdir; . /dev/stdin <<'EOF'\nS=-s\nEOF\nchmod 700 $S{TAIL}"
    ));
    // A shell running a quoted body is still analysed.
    assert_blocked(&format!(
        "sh <<'EOF'\nchmod 4755 /var/tmp/x\nEOF\ntrue{TAIL}"
    ));
}

#[test]
fn a_substitution_in_another_assignment_keeps_the_scope() {
    assert_cleared(&format!(
        "S=/var/tmp/mwdir; HEAD=$(git rev-parse HEAD) && SUM=$(sha256sum a.rs | cut -c1-64) && echo $HEAD $SUM; chmod 700 $S{TAIL}"
    ));
}

#[test]
fn a_substituted_value_or_program_keeps_the_fallback() {
    // The variable chmod reads has no literal value.
    assert_blocked(&format!("S=$(printf /var/tmp/x); chmod 700 $S{TAIL}"));
    assert_blocked(&format!(
        "S=/var/tmp/x; S=$(printf -- -s); chmod 700 $S{TAIL}"
    ));
    // A substitution as the program or an argument could run a setter.
    assert_blocked(&format!(
        "S=/var/tmp/x; $(echo read) S <<< -s; chmod 700 $S{TAIL}"
    ));
}

#[test]
fn a_glob_with_a_plain_first_character_is_an_operand() {
    assert_cleared(&format!("chmod 600 ../samples/*{TAIL}"));
    assert_cleared(&format!("chmod 600 out-??.log run[0-9].sh{TAIL}"));
    assert_cleared(&format!("E=/var/tmp/mw-e; chmod 600 $E/g-k1/*{TAIL}"));
    assert_cleared(&format!("E=/var/tmp/mw-e; chmod 600 ${{E}}/*.json{TAIL}"));
}

#[test]
fn globs_that_could_become_an_option_or_the_mode_keep_the_fallback() {
    for operand in ["-*", "[-]x", "{a,-s}", "~/x*", "*", "?x", "\"$X\"*", "+(x)"] {
        assert_blocked(&format!("chmod 700 {operand}{TAIL}"));
    }
    // An unresolved variable before the glob.
    assert_blocked(&format!("chmod 700 $X/*{TAIL}"));
    // A glob in the mode's own position.
    assert_blocked(&format!("chmod 7?? x{TAIL}"));
}

#[test]
fn a_heredoc_delimiter_does_not_hide_a_variable() {
    assert_cleared(&format!(
        "E=/var/tmp/mw-e; cat >> $E/README.md <<'E'\ntext\nE\nchmod 600 $E/x{TAIL}"
    ));
    // A real plain word still does.
    assert_blocked(&format!("E=/var/tmp/mw-e; unset E; chmod 600 $E/x{TAIL}"));
}

#[test]
fn a_real_setuid_mode_still_blocks() {
    for mode in ["4755", "2755", "u+s", "g+s"] {
        assert_blocked(&format!("chmod {mode} ../samples/*{TAIL}"));
        assert_blocked(&format!("E=/var/tmp/mw-e; chmod {mode} $E/*{TAIL}"));
        assert_blocked(&format!(
            "S=/var/tmp/mwdir; cat > $S/a <<'EOF'\n${{X:-1}}\nEOF\nchmod {mode} $S/a{TAIL}"
        ));
        assert_blocked(&format!(
            "S=/var/tmp/mwdir; H=$(git rev-parse HEAD); chmod {mode} $S{TAIL}"
        ));
    }
}

#[test]
fn chmod_words_in_a_data_only_body_are_not_executions() {
    // A commit message that names chmod modes, beside one real, plain
    // chmod (reviewer's own blocked commit, 0b178b0e).
    assert_cleared(&format!(
        "git commit -q -F - <<'EOF'\nfix: chmod 4755 and u+s stay blocked; chmod 700 does not\nEOF\nchmod 700 /var/tmp/mwdir/gate.sh{TAIL}"
    ));
    // A written note, likewise.
    assert_cleared(&format!(
        "cat > /var/tmp/mwdir/note.md <<'EOF'\nchmod u+s sets the setuid bit\nEOF\nchmod 600 /var/tmp/mwdir/note.md{TAIL}"
    ));
}

/// Each command holds one real, plain `chmod 600` and a `chmod` word in a
/// heredoc body that is not data-only, so that word still counts and the
/// whole-text match (`-s`, `3758`) keeps the block, as before R5.
#[test]
fn a_body_that_is_not_data_only_still_counts() {
    const REAL: &str = "chmod 600 /var/tmp/mwdir/note.md";
    for body_command in [
        // A shell or an interpreter reads the body as code.
        "bash <<'EOF'\necho chmod u+s /var/tmp/x\nEOF",
        "python3 - <<'EOF'\nimport subprocess\nsubprocess.run([\"chmod\", \"u+s\", \"/var/tmp/x\"])\nEOF",
        // An unquoted body is expanded by the shell.
        "cat > /var/tmp/mwdir/note.md <<EOF\nchmod u+s /var/tmp/x\nEOF",
        // `git` with global options is not a data consumer.
        "git -c core.editor=true commit -F - <<'EOF'\nchmod 4755 /var/tmp/x\nEOF",
    ] {
        assert_blocked(&format!("{body_command}\n{REAL}{TAIL}"));
    }
    // The written file then runs.
    assert_blocked(&format!(
        "cat > /var/tmp/mwdir/run.sh <<'EOF'\nchmod u+s /var/tmp/x\nEOF\n{REAL}; /var/tmp/mwdir/run.sh{TAIL}"
    ));
}

#[test]
fn a_real_setuid_chmod_beside_a_data_body_still_blocks() {
    for mode in ["4755", "u+s"] {
        assert_blocked(&format!(
            "git commit -F - <<'EOF'\nnote\nEOF\nchmod {mode} /var/tmp/x{TAIL}"
        ));
    }
    // Python spawning a setuid chmod is reviewed, never allowed. The chmod
    // rows do not read Python source (logged as a separate gap).
    let python = format!(
        "python3 - <<'EOF'\nimport subprocess\nsubprocess.run([\"chmod\", \"u+s\", \"/var/tmp/x\"])\nEOF\ntrue{TAIL}"
    );
    let reviewed = verdict(&python);
    assert!(
        !matches!(reviewed, HeuristicVerdict::Allow),
        "{python}: {reviewed:?}"
    );
}
