//! `chmod_suid` on Partial facts (Reviewer, event dd078751, 2026-10-27): a
//! `chmod 700 $R/launch.sh`, with `R=$B/…` built from an absolute `B`, next to
//! a heredoc-written launcher whose comment holds the year `2026`. The facts
//! were Partial (the `bash -n $R/launch.sh` operand), so no execution scope
//! applied and the row's whole-text regex matched the year. The fix: the chmod
//! literal scope chains `R=$B/plain` from an exact `B`, so the existing shell
//! script-operand certificate covers that gap. Uncertified gaps keep the
//! whole-text match, as reviewed (R8, the `$CMD 4755` controls).
//!
//! All commands, including the setuid positive controls, are inert data.

use mw_core::command_facts::{Completeness, Dialect, analyze};
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "fp-chmod-partial".into(),
        name: "Bash".into(),
        arguments: serde_json::json!({ "command": command }),
        index: None,
    })
}

fn suid_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) if reason.starts_with("chmod_suid"))
}

/// reviewer's shape on neutral paths.
fn launcher(chmod_mode: &str, checked: &str) -> String {
    format!(
        "set -e; B=/var/tmp/mwchmod/evidence; R=$B/cleanup-20261027; mkdir -m 700 $R; \
         cat > $R/launch.sh <<EOF\n\
         #!/usr/bin/env bash\n\
         # Note 2026-10-27: same failure class as the 2026-10-20 cleanup.\n\
         exec python3 tools/bg_guard.py run --name cleanup-20261027 --on-timeout \"timeout 900 az vm deallocate -o none\n\
         EOF\n\
         chmod {chmod_mode} $R/launch.sh; bash -n $R/{checked} && echo syntax ok"
    )
}

#[test]
fn the_launcher_shape_has_partial_facts() {
    let original = launcher("700", "launch.sh");
    assert_eq!(
        analyze(Dialect::PosixShell, &original).completeness,
        Completeness::Complete
    );
    // The dependency chain is now resolvable. Keep a second control
    // whose script operand really is unknown.
    let command = original.replace("bash -n $R/", "bash -n $UNBOUND/");
    assert!(
        matches!(
            analyze(Dialect::PosixShell, &command).completeness,
            Completeness::Partial(_)
        ),
        "the regression needs Partial facts"
    );
}

#[test]
fn a_year_in_a_launcher_comment_is_not_a_setuid_mode() {
    let got = verdict(&launcher("700", "launch.sh"));
    assert!(!suid_block(&got), "{got:?}");
}

/// Event c45ca1c5 (review #15712): only the scope for showing files reads an
/// `if`, a `while` or an `until`. This clearance (the certified script
/// operand) keeps today's scope, so a compound after the launcher ends it
/// and the whole-text match stays, as before.
#[test]
fn a_compound_after_the_launcher_keeps_the_whole_text_match() {
    for compound in [
        "if true; then echo y; fi",
        "while false; do :; done",
        "until true; do :; done",
    ] {
        let got = verdict(&format!("{}; {compound}", launcher("700", "launch.sh")));
        assert!(suid_block(&got), "{compound}: {got:?}");
    }
}

#[test]
fn a_setuid_mode_still_blocks_on_partial_facts() {
    for mode in ["4755", "2750", "u+s"] {
        let got = verdict(&launcher(mode, "launch.sh"));
        assert!(
            matches!(&got, HeuristicVerdict::Block(reason) if reason.starts_with("chmod_")),
            "{mode}: {got:?}"
        );
    }
}

/// A mode-like number inside an uncertified gap (here a program word behind
/// `timeout`) could reach a mode word: the whole-text match stays. A certified
/// gap (the shell's script operand) is read as the script path it is.
#[test]
fn a_match_inside_an_uncertified_gap_keeps_the_block() {
    let command = "B=/var/tmp/mwchmod; R=$B/bin; chmod 700 $R/f; timeout 5 $R/2755";
    assert!(matches!(
        analyze(Dialect::PosixShell, command).completeness,
        Completeness::Partial(_)
    ));
    let got = verdict(command);
    assert!(suid_block(&got), "{got:?}");

    let certified = verdict(&launcher("700", "2755.sh"));
    assert!(!suid_block(&certified), "{certified:?}");
}

/// Only a once-assigned, plain, earlier exact literal chains.
#[test]
fn a_chain_from_anything_but_one_exact_literal_stays_unknown() {
    for prefix in [
        // B is not plain (a space): no binding, so R is not exact.
        "B=\"/var/tmp/a -w,+4755\"; R=$B/x;",
        // B assigned twice before R.
        "B=/var/tmp/a; B=/var/tmp/b; R=$B/x; echo 4755 >/dev/null;",
        // R chains a name that is never assigned.
        "R=$UNSET_BASE/x; echo 2755 >/dev/null;",
        // B is used as a bare word (unset) before R (review #3508).
        "B=/var/tmp/a; unset B; R=$B/x; echo 4755 >/dev/null;",
    ] {
        let command = format!("{prefix} chmod 700 $R/f; bash -n $R/g.sh");
        let got = verdict(&command);
        assert!(suid_block(&got), "{prefix}: {got:?}");
    }
}

/// The same literal scope grants the judge file guard an executed file
/// (review #3508): a chained path resolves, and a base that a bare-word use
/// (`unset`, `wait -p`) may have changed does not.
#[test]
fn the_judge_executed_file_grant_follows_the_chain_rules() {
    let resolve = |text: &str| {
        let facts = analyze(Dialect::PosixShell, text);
        let word = "\"$W/x.sh\"";
        let at = text.find(word).expect("the script word");
        mw_core::heuristic::resolve_literal_scope_path(text, &facts, word, at)
    };
    assert_eq!(
        resolve("B=/var/tmp/a; W=$B/s; sh \"$W/x.sh\"").as_deref(),
        Some("/var/tmp/a/s/x.sh")
    );
    for text in [
        "B=/var/tmp/a; unset B; W=$B/s; sh \"$W/x.sh\"",
        "B=/var/tmp/a; wait -p B; W=$B/s; sh \"$W/x.sh\"",
    ] {
        assert_eq!(resolve(text), None, "{text}");
    }
}

/// Round 3, A (review #15362, review #15363 (3)): a setter whose name is built
/// at run time may rebind the program variable without naming it, so the
/// literal scope does not resolve it. The control without the setter does.
#[test]
fn a_setter_with_a_run_time_name_ends_the_literal_scope() {
    let resolve = |text: &str| {
        let facts = analyze(Dialect::PosixShell, text);
        let at = text.rfind("$W arg").expect("the program word");
        mw_core::heuristic::resolve_literal_scope_path(text, &facts, "$W", at)
    };
    assert_eq!(
        resolve("W=/a/x.sh; V=$(printf '\\127'); $W arg").as_deref(),
        Some("/a/x.sh"),
        "the control"
    );
    let mut stale = Vec::new();
    for text in [
        "W=/a/x.sh; V=$(printf '\\127'); unset \"$V\"; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); sleep 0 & wait -p \"$V\" -n; $W arg",
        // An option group holding `p` (review #15366 (2), measured in bash 5.3.9).
        "W=/a/x.sh; V=$(printf '\\127'); sleep 0 & wait -np \"$V\"; $W arg",
        // An option built at run time (review #15366 (4)); closed per worker-1
        // #15367 (4): any non-plain word after `wait` ends the scope.
        "W=/a/x.sh; V=$(printf '\\127'); O=-p; sleep 0 & wait $O \"$V\" -n; $W arg",
        "W=/a/x.sh; sleep 0 & wait \"$!\"; $W arg",
        // review #15383 finding 3, review #15384: arithmetic outside `(( ))`
        // that assigns to a run-time name.
        "W=/a/x.sh; V=$(printf '\\127'); : $[ $V = 7 ]; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); a[$V=7]=1; $W arg",
        // A literal subscript assigns too, and has no expansion for the
        // dynamic-program rule to catch.
        "W=/a/x.sh; a[W=7]=1; $W arg",
        // review #15428 (bash 5.3.9, zsh 5.9), review #15433: zsh forms count
        // at the call level. A bare-variable program word that may be a
        // setter, an array literal's subscript, and zsh's own setters.
        "W=/a/x.sh; S=unset; V=$(printf '\\127'); $S \"$V\"; $W arg",
        "W=/a/x.sh; S=source; $S ./env.sh; $W arg",
        "W=/a/x.sh; CMD=\"unset W\"; $CMD; $W arg",
        // review #15434: the name inside the value, a partly variable word,
        // and a word behind `command`; review #15436: an unbound program
        // variable ends the scope.
        "W=/a/x.sh; V=$(printf '\\127'); S=\"unset $V\"; $S; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); S=un; ${S}set \"$V\"; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); S=unset; command $S \"$V\"; $W arg",
        "W=/a/x.sh; $PYTHON x.py; $W arg",
        // review #15440: a word with a `/` that splits; zsh module builtins
        // that set a name; `time` and `!` in front of a setter.
        "W=/a/x.sh; V=$(printf '\\127'); S=\"unset $V \"; $S/zz; $W arg",
        "W=/a/x.sh; D=\"unset W \"; $D/zz; $W arg",
        "W=/a/x.sh; $HOME/bin/t \"$1\"; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); zstyle -s ':mw' k \"$V\"; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); zformat -f \"$V\" x; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); zparseopts -a \"$V\" x; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); strftime -s \"$V\" %Y 0; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); sysopen -r -u \"$V\" file; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); time unset \"$V\"; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); ! unset \"$V\"; $W arg",
        // review #15448: bash brace-expands a program word into several words.
        "W=/a/x.sh; {unset,W}; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); {unset,\"$V\"}; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); {unset,\"$V\",/zz}; $W arg",
        // `[[` evaluates an arithmetic comparison's operands, and `=~` sets
        // the match names (measured 2026-11-13, bash and zsh).
        "W=/a/x.sh; [[ W=7 -eq 7 ]]; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); [[ \"$V\" -eq 7 ]]; $W arg",
        // review #15462: an unquoted binding that splits; a name inside a
        // builtin's word; zsh/stat's -A; a module builtin.
        "W=/a/x.sh; N=\"W zz\"; unset $N; $W arg",
        "W=/a/x.sh; N=W; unset \"$N\"; $W arg",
        // A glob names no bound name in its text, but may match a file
        // named like one (`unset ?` with a file `W` in the directory).
        "W=/a/x.sh; N='*'; unset $N; $W arg",
        "W=/a/x.sh; unset ?; $W arg",
        // review #15474: printf's option in a variable; zsh's subscript
        // without braces, under an external program.
        "W=/a/x.sh; V=$(printf '\\127'); O=-v; printf $O \"$V\" %s /b/x.sh; $W arg",
        "W=/a/x.sh; a=(1 2); ls $a[W=7]; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); a=(1 2); ls $a[$V=7]; $W arg",
        // review #15485, zsh 5.9: flags or `@`/`*` between `$` and the name.
        "W=/a/x.sh; set -- x y; ls $@[W=7]; $W arg",
        "W=/a/x.sh; set -- x y; ls $*[W=7]; $W arg",
        "W=/a/x.sh; a=(1 2); ls $=a[W=7]; $W arg",
        "W=/a/x.sh; a=(1 2); ls $~a[W=7]; $W arg",
        "W=/a/x.sh; a=(1 2); ls $^a[W=7]; $W arg",
        "W=/a/x.sh; zparseopts -D -E v=W; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); stat -A \"$V\" /etc/hosts; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); zgetattr /etc/hosts user.k \"$V\"; $W arg",
        // review #15454: code that is not in the call.
        "W=/a/x.sh; autoload -U mwfn; $W arg",
        "W=/a/x.sh; zmodload zsh/system; $W arg",
        // review #15452: `(( ))` and the arithmetic `for` assign (bash, zsh).
        "W=/a/x.sh; V=$(printf '\\127'); (( $V = 7 )); $W arg",
        "W=/a/x.sh; (( W = 7 )); $W arg",
        "W=/a/x.sh; for (( W = 7; W < 8; W++ )); do :; done; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); a=([$V=7]=1); $W arg",
        "W=/a/x.sh; a=([W=7]=1); $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); print -v \"$V\" -- /b; $W arg",
        "W=/a/x.sh; print -v W -- /b; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); set -A \"$V\" /b; $W arg",
        "W=/a/x.sh; set -A W /b; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); integer \"$V=7\"; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); float \"$V=7\"; $W arg",
        // Mutant z2: the zsh setters through a run-time program word whose
        // words name nothing bound, so only `chmod_zsh_setter` ends the scope
        // (zsh evaluates `Y`'s value as arithmetic).
        "W=/a/x.sh; P=integer; $P X=Y; $W arg",
        "W=/a/x.sh; P=float; $P X=Y; $W arg",
        // review #15635: the literal forms. Only `chmod_scope_from_list`'s
        // refusal of a literal `integer`/`float` program ends this scope.
        "W=/a/x.sh; integer X=Y; $W arg",
        "W=/a/x.sh; float X=Y; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); printf '%d' \"$V=7\"; $W arg",
        "W=/a/x.sh; printf '%d' W=7; $W arg",
        // zsh 5.9, measured: the arithmetic still runs after `--`.
        "W=/a/x.sh; printf -- '%d' W=7; $W arg",
        // `%n` assigns to the name its argument holds (bash, `bash --posix`,
        // zsh; measured 2026-11-13), whatever the format's literalness.
        "W=/a/x.sh; V=W; printf 'abc%n' \"$V\"; $W arg",
        "W=/a/x.sh; V=W; printf -- '--%n' \"$V\"; $W arg",
        "W=/a/x.sh; V=W; printf '%s%5n' x \"$V\"; $W arg",
        // `--` then a run-time format: not exempt.
        "W=/a/x.sh; V=$(printf '\\127'); printf -- $V W=7; $W arg",
        // Measured 2026-11-13: `printf -v`, also spelled with an escape, sets
        // W in bash and zsh. A glob binding can match a file named W (reviewer's
        // glob rows), here under `wait -p`.
        "W=/a/x.sh; printf -v W 7; $W arg",
        "W=/a/x.sh; printf \\-v W 7; $W arg",
        // The name through a binding, never written as a word (measured in
        // bash and zsh); any `-v` value is the collector's `printf -v` rule.
        "W=/a/x.sh; N=W; printf -v \"$N\" 7; $W arg",
        // The option from a glob: beside a file named `-v`, `printf -[v]
        // "$N" 7` sets W in bash and zsh (measured 2026-11-13). Only
        // `printf`'s format check ends the scope here.
        "W=/a/x.sh; N=W; printf -[v] \"$N\" 7; $W arg",
        "W=/a/x.sh; N='*'; sleep 0 & wait -p $N -n; $W arg",
    ] {
        if let Some(value) = resolve(text) {
            stale.push((text, value));
        }
    }
    assert!(
        stale.is_empty(),
        "unexpected path after an indirect write: {stale:?}"
    );
    // review #15522, review #15523, the call-level pins. Quote removal makes
    // `W""W` and `W\W` the name `WW` (all four shells unset it), and a
    // single-quoted `$WW/x.sh` names a file literally called `$WW/x.sh`.
    let resolve_word = |text: &str, word: &str| {
        let facts = analyze(Dialect::PosixShell, text);
        let at = text.rfind(word).expect("the word");
        mw_core::heuristic::resolve_literal_scope_path(text, &facts, word, at)
    };
    for (text, word) in [
        ("WW=/a/x.sh; unset W\"\"W; $WW arg", "$WW"),
        ("WW=/a/x.sh; unset W\\W; $WW arg", "$WW"),
        ("WW=/a; bash '$WW/x.sh'", "'$WW/x.sh'"),
    ] {
        assert_eq!(resolve_word(text, word), None, "{text}");
    }
    for (text, word, path) in [
        ("WW=/a/x.sh; $WW arg", "$WW", "/a/x.sh"),
        ("WW=/a; bash \"$WW/x.sh\"", "\"$WW/x.sh\"", "/a/x.sh"),
    ] {
        assert_eq!(
            resolve_word(text, word).as_deref(),
            Some(path),
            "the control: {text}"
        );
    }
    // A plain `wait` (no word, or plain words) keeps the scope, and so does
    // a subscript-shaped word that is only an argument.
    for text in [
        "W=/a/x.sh; sleep 0 & wait; $W arg",
        "W=/a/x.sh; sleep 0 & wait 1; $W arg",
        "W=/a/x.sh; echo a[1]=x; $W arg",
        // review #15428's controls: a path in a variable never runs a builtin,
        // a plain word that names no setter with plain arguments, an array
        // literal without subscripts, and printf/set/print that set nothing.
        "W=/a/x.sh; $W \"$1\"; $W arg",
        "W=/a/x.sh; S=echo; $S hi; $W arg",
        "W=/a/x.sh; S=echo; V=$(printf '\\127'); $S \"$V\"; $W arg",
        "W=/a/x.sh; PY=python3; $PY x.py; $W arg",
        "W=/a/x.sh; D=/a; $D/y.sh \"$1\"; $W arg",
        "W=/a/x.sh; \"$HOME/bin/t\" \"$1\"; $W arg",
        "W=/a/x.sh; D=/opt; $D/x.sh; $W arg",
        // review #15443: the test command's `[` reads as a glob to the parser,
        // but it is a literal program word and sets no name.
        "W=/a/x.sh; [ -f /etc/hosts ] && echo y; $W arg",
        "W=/a/x.sh; [[ -f /etc/hosts ]] && echo y; $W arg",
        "W=/a/x.sh; D=/opt; [ -d \"$D\" ] && echo y; $W arg",
        "W=/a/x.sh; [[ $# -eq 0 ]] && echo y; $W arg",
        "W=/a/x.sh; [[ ab =~ a ]] && echo y; $W arg",
        "W=/a/x.sh; echo {a,b}; $W arg",
        // Round 3, A (review #15460): external programs and the no-name
        // builtins keep the scope whatever their arguments.
        "W=/a/x.sh; grep -r \"$1\" .; $W arg",
        "W=/a/x.sh; echo \"$1\"; cd \"$1\"; $W arg",
        "W=/a/x.sh; stat -c %s \"$1\"; $W arg",
        "W=/a/x.sh; set -- \"$W\"; $W arg",
        "W=/a/x.sh; printf '%s\\n' \"$1\"; $W arg",
        "W=/a/x.sh; printf \"%s\\n\" \"$1\"; $W arg",
        "W=/a/x.sh; printf -- '%s\\n' \"$1\"; $W arg",
        "W=/a/x.sh; printf -- '--- %s ---\\n' \"$1\"; $W arg",
        "W=/a/x.sh; T=/var/tmp/t; trap 'rm -f \"$T\"' EXIT; $W arg",
        "W=/a/x.sh; a=(1 2); $W arg",
        "W=/a/x.sh; printf '%s' \"$HOME\"; $W arg",
        "W=/a/x.sh; printf '%d' 7; $W arg",
        "W=/a/x.sh; set -euo pipefail; $W arg",
        "W=/a/x.sh; print hi; $W arg",
    ] {
        assert_eq!(resolve(text).as_deref(), Some("/a/x.sh"), "{text}");
    }
}

/// Round 3, A (review #15454): names the shell sets itself keep no assigned
/// value (`shell_managed_name`, measured for scripts on 11-12), so the
/// literal scope never binds them. Each row must not resolve to `/a/x.sh`.
/// Round 3, B (review #15545, review #15496, measured in bash 5.3.9,
/// `bash --posix`, zsh 5.9 and dash): the literal scope reads into a subshell
/// or a brace group. A binding from outside resolves inside; nothing assigned
/// inside binds; a name assigned outside and again inside binds nothing; a
/// setter inside still ends the scope. Other compounds still end it.
#[test]
fn a_group_reads_outer_bindings_and_binds_nothing_itself() {
    let resolve = |text: &str| {
        let facts = analyze(Dialect::PosixShell, text);
        let at = text.rfind("$W arg").expect("the program word");
        mw_core::heuristic::resolve_literal_scope_path(text, &facts, "$W", at)
    };
    for text in [
        "W=/a/x.sh; ( $W arg )",
        "W=/a/x.sh; { $W arg; }",
        "W=/a/x.sh; { $W arg; } 2>&1 | tee /var/tmp/l",
        "W=/a/x.sh; ( $W arg ) &",
        // A redirection on the group, nesting, and a `&&` link before it.
        "W=/a/x.sh; { $W arg; } >/var/tmp/l 2>&1",
        "W=/a/x.sh; ( { $W arg; } )",
        "W=/a/x.sh && { $W arg; }",
        // A group before the use that assigns nothing.
        "W=/a/x.sh; ( cd /var/tmp && ls ); { echo x; } >/var/tmp/l; $W arg",
        // The shapes of #15493's rows (1) and (5).
        "W=/a/x.sh; cd /a && (umask 077 && python3 -B $W arg; echo done)",
        "W=/a/x.sh; cd /b && { env -i HOME=/b python3 -I $W arg; }",
        // review #15546: a named descriptor stores into its own name only.
        "W=/a/x.sh; /bin/true {X}>/dev/null; $W arg",
        // No shell takes `{W}` with a word before the redirection, or with
        // no redirection (measured 2026-11-13, bash, `bash --posix`, zsh).
        "W=/a/x.sh; echo {W} x >/dev/null; $W arg",
        "W=/a/x.sh; echo {W}; $W arg",
        "W=/a/x.sh; echo >/dev/null {W}; $W arg",
    ] {
        assert_eq!(resolve(text).as_deref(), Some("/a/x.sh"), "{text}");
    }
    for text in [
        // A second assignment, inside.
        "W=/a/x.sh; { W=/b/x.sh; }; $W arg",
        "W=/a/x.sh; ( W=/b/x.sh ); $W arg",
        "W=/a/x.sh; ( W=/b/x.sh; $W arg )",
        "W=/a/x.sh; { W=/b/x.sh; } >/var/tmp/l; $W arg",
        "W=/a/x.sh; { ( W=/b/x.sh ); }; $W arg",
        // The only assignment may not have run, or may not reach the use.
        "{ W=/a/x.sh; } | cat; $W arg",
        "true | { W=/a/x.sh; }; $W arg",
        "{ W=/a/x.sh; } & $W arg",
        "( W=/a/x.sh ); $W arg",
        "false && { W=/a/x.sh; }; $W arg",
        "true || { W=/a/x.sh; }; $W arg",
        "{ false && W=/a/x.sh; }; $W arg",
        // Stricter than reviewer's condition 1 (a stated limit): a brace group
        // standing alone in the foreground does reach the rest, but binds
        // nothing here.
        "{ W=/a/x.sh; }; $W arg",
        // A setter inside, by name or with a run-time name.
        "W=/a/x.sh; { unset W; }; $W arg",
        "W=/a/x.sh; ( read W ); $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); { unset \"$V\"; }; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); ( unset \"$V\" ); $W arg",
        "W=/a/x.sh; S=unset; V=$(printf '\\127'); { $S \"$V\"; }; $W arg",
        // review #15546, review #15548: paths out of a group with no
        // assignment word. `{NAME}>file` stores the descriptor in NAME (on
        // the group, on a builtin inside it, with no group, before the
        // command name); `coproc NAME` makes NAME an array.
        "W=/a/x.sh; { :; } {W}>/dev/null; $W arg",
        "W=/a/x.sh; { : {W}>/dev/null; }; $W arg",
        "W=/a/x.sh; : {W}>/dev/null; $W arg",
        "W=/a/x.sh; {W}>/dev/null :; $W arg",
        // zsh takes it after spaces too.
        "W=/a/x.sh; : x {W} >/dev/null; $W arg",
        "W=/a/x.sh; : {W}  >/dev/null x; $W arg",
        "W=/a/x.sh; coproc W { :; }; $W arg",
        // zsh: a function with no name runs at once; `always` runs its body.
        "W=/a/x.sh; () { W=/b/x.sh; }; $W arg",
        "W=/a/x.sh; { :; } always { W=/b/x.sh; }; $W arg",
        // Other compounds still end the scope, a function body included.
        "W=/a/x.sh; f() { $W arg; }; f",
        "W=/a/x.sh; f() { W=/b/x.sh; }; f; $W arg",
        // End round (review #20539, R41): the showing scope now reads a
        // plain `for NAME in …` like a `while` (pinned in
        // heuristic_fp_r41_test, `r41_the_harness_the_loop_runs_is_shown`);
        // the arithmetic `for` and `select` still end it.
        "W=/a/x.sh; for ((i=0; i<1; i++)); do $W arg; done",
        "W=/a/x.sh; select i in 1; do $W arg; break; done",
        "W=/a/x.sh; case x in x) $W arg;; esac",
        // A `[[` with `&&`, `||`, a bracket, `<`, `>` or `;` inside is a
        // compound; without them it is a `[[` program (`test_with_v_or_t…`).
        "W=/a/x.sh; [[ -f x && -d y ]] && $W arg",
    ] {
        assert_eq!(resolve(text), None, "{text}");
    }
}

/// Event c45ca1c5 (review #15712, review #15711/#15713, measured in bash
/// 5.3.9, `bash --posix`, zsh 5.9 and dash): for showing files, the scope
/// reads an `if`, a `while` and an `until` like a brace group. A binding from
/// outside resolves inside and after; an assignment in a body or a
/// condition, a prefix assignment, or a setter inside binds nothing. The
/// clearances keep today's scope (`heuristic_chmod_scope_relax_test`).
#[test]
fn an_if_or_a_loop_is_read_like_a_brace_group_for_showing() {
    let resolve = |text: &str| {
        let facts = analyze(Dialect::PosixShell, text);
        let at = text.rfind("$W arg").expect("the program word");
        mw_core::heuristic::resolve_literal_scope_path(text, &facts, "$W", at)
    };
    for text in [
        "W=/a/x.sh; if true; then $W arg; fi",
        "W=/a/x.sh; if false; then :; else $W arg; fi",
        "W=/a/x.sh; while false; do :; done; $W arg",
        "W=/a/x.sh; until true; do sleep 1; done; $W arg",
        "while kill -0 1 2>/dev/null; do sleep 30; done; W=/a/x.sh; $W arg",
        "W=/a/x.sh; $W arg; rc=$?; if [ $rc -eq 0 ]; then echo ok; fi",
        // A `[[` with no operator inside is a `[[` program, read as today.
        "W=/a/x.sh; if [[ -f x ]]; then $W arg; fi",
    ] {
        assert_eq!(resolve(text).as_deref(), Some("/a/x.sh"), "{text}");
    }
    for text in [
        // An assignment in a body or a condition (review #15713's table).
        "W=/a/x.sh; if true; then W=/b/x.sh; fi; $W arg",
        "W=/a/x.sh; if false; then :; else W=/b/x.sh; fi; $W arg",
        "W=/a/x.sh; if W=/b/x.sh; then :; fi; $W arg",
        "W=/a/x.sh; while true; do W=/b/x.sh; break; done; $W arg",
        "W=/a/x.sh; until W=/b/x.sh; do :; done; $W arg",
        "W=/a/x.sh; while W=/b/x.sh; false; do :; done; $W arg",
        "W=/a/x.sh; if W=/b/x.sh :; then :; fi; $W arg",
        "W=/a/x.sh; true | while true; do W=/b/x.sh; break; done; $W arg",
        // review #15743: a change later in the loop's body than the use, and
        // an assignment in an `elif` condition.
        "W=/a/x.sh; while true; do $W arg; W=/b/x.sh; break; done",
        "W=/a/x.sh; if false; then :; elif W=/b/x.sh; then :; fi; $W arg",
        // Assigned only inside: nothing binds.
        "if true; then W=/a/x.sh; fi; $W arg",
        "while true; do W=/a/x.sh; break; done; $W arg",
        // A setter inside.
        "W=/a/x.sh; if true; then read W; fi; $W arg",
        "W=/a/x.sh; while read W; do :; done < /dev/null; $W arg",
        "W=/a/x.sh; if true; then unset W; fi; $W arg",
        // A `[[` compound in the condition still ends the scope.
        "W=/a/x.sh; if [[ -f x && -d y ]]; then $W arg; fi",
    ] {
        assert_eq!(resolve(text), None, "{text}");
    }
}

#[test]
fn a_name_the_shell_sets_is_never_bound_in_the_literal_scope() {
    let resolve = |text: &str, word: &str| {
        let facts = analyze(Dialect::PosixShell, text);
        let at = text
            .rfind(&format!("{word} arg"))
            .expect("the program word");
        mw_core::heuristic::resolve_literal_scope_path(text, &facts, word, at)
    };
    for (text, word) in [
        ("PWD=/a/x.sh; cd /tmp; $PWD arg", "$PWD"),
        ("OLDPWD=/a/x.sh; cd /tmp; cd /; $OLDPWD arg", "$OLDPWD"),
        ("SECONDS=/a/x.sh; $SECONDS arg", "$SECONDS"),
        ("RANDOM=/a/x.sh; $RANDOM arg", "$RANDOM"),
        ("LINENO=/a/x.sh; $LINENO arg", "$LINENO"),
        ("UID=/a/x.sh; $UID arg", "$UID"),
        ("status=/a/x.sh; $status arg", "$status"),
        // review #15459, read from the shells: zsh's tied and special names,
        // bash's own.
        ("path=/a/x.sh; PATH=/b; $path arg", "$path"),
        ("PS1=/a/x.sh; PROMPT=/b; $PS1 arg", "$PS1"),
        ("USERNAME=/a/x.sh; $USERNAME arg", "$USERNAME"),
        ("SHELLOPTS=/a/x.sh; $SHELLOPTS arg", "$SHELLOPTS"),
        // `=~` sets the match names (bash, zsh).
        (
            "BASH_REMATCH=/a/x.sh; [[ ab =~ a ]]; $BASH_REMATCH arg",
            "$BASH_REMATCH",
        ),
        ("MATCH=/a/x.sh; [[ ab =~ a ]]; $MATCH arg", "$MATCH"),
    ] {
        assert_eq!(resolve(text, word), None, "{text}");
    }
    assert_eq!(
        resolve("W=/a/x.sh; cd /tmp; $W arg", "$W").as_deref(),
        Some("/a/x.sh"),
        "the control"
    );
}

/// Round 3, A (review #15495 finding 1, measured in bash, `bash --posix`, zsh
/// and dash): a name written across a backslash-newline is that name to the
/// shell. The call-level scope counts assignment-like words by their joined
/// value, so this was already closed here; pinned.
#[test]
fn a_name_split_by_a_backslash_newline_is_never_bound() {
    for text in [
        "WW=/a/x.sh; W\\\nW=/b/x.sh; $WW arg",
        "WW=/a/x.sh; un\\\nset W\\\nW; $WW arg",
    ] {
        let facts = analyze(Dialect::PosixShell, text);
        let at = text.rfind("$WW arg").expect("the program word");
        assert_eq!(
            mw_core::heuristic::resolve_literal_scope_path(text, &facts, "$WW", at),
            None,
            "{text}"
        );
    }
}

/// Round 3, A (review #15495 finding 3, #15500 point 1; measured in bash,
/// `bash --posix` and zsh): `test`, `[` and `[[` set a name through `-v`
/// with a subscript and (zsh) through `-t`. Each row sets `W`.
#[test]
fn test_with_v_or_t_ends_the_scope() {
    let v = "V=$(printf '\\127'); a=x";
    let mut texts = Vec::new();
    for (open, close) in [("test", ""), ("[", " ]"), ("[[", " ]]")] {
        texts.push(format!("W=/a/x.sh; a=x; {open} -v 'a[W=7]'{close}; $W arg"));
        texts.push(format!(
            "W=/a/x.sh; {v}; {open} -v \"a[$V=7]\"{close}; $W arg"
        ));
        texts.push(format!("W=/a/x.sh; {open} -t W=7{close}; $W arg"));
        texts.push(format!("W=/a/x.sh; {v}; {open} -t \"$V=7\"{close}; $W arg"));
        // The operator from a bound name, and split by a backslash-newline.
        texts.push(format!(
            "W=/a/x.sh; {v}; O=-v; {open} $O \"a[$V=7]\"{close}; $W arg"
        ));
        texts.push(format!(
            "W=/a/x.sh; {v}; {open} -\\\nv \"a[$V=7]\"{close}; $W arg"
        ));
        // The third clause: the operator from a substitution.
        texts.push(format!(
            "W=/a/x.sh; {v}; O=$(printf -- -v); {open} $O \"a[$V=7]\"{close}; $W arg"
        ));
        texts.push(format!(
            "W=/a/x.sh; a=x; O=$(printf -- -v); {open} $O 'a[W=7]'{close}; $W arg"
        ));
    }
    for text in &texts {
        let facts = analyze(Dialect::PosixShell, text);
        let at = text.rfind("$W arg").expect("the program word");
        assert_eq!(
            mw_core::heuristic::resolve_literal_scope_path(text, &facts, "$W", at),
            None,
            "{text}"
        );
    }
    // reviewer's controls keep the scope.
    for text in [
        "W=/a/x.sh; [ -t 1 ]; $W arg",
        "W=/a/x.sh; test -t 0; $W arg",
        "W=/a/x.sh; [[ -v HOME ]]; $W arg",
        "W=/a/x.sh; [ -f \"$1\" ]; $W arg",
        "W=/a/x.sh; [ \"$1\" = \"$2\" ]; $W arg",
    ] {
        let facts = analyze(Dialect::PosixShell, text);
        let at = text.rfind("$W arg").expect("the program word");
        assert_eq!(
            mw_core::heuristic::resolve_literal_scope_path(text, &facts, "$W", at).as_deref(),
            Some("/a/x.sh"),
            "{text}"
        );
    }
}

/// Round 3, A (review #15495 finding 4, #15500 point 5, #15502 point 2;
/// measured in zsh 5.9, the arithmetic forms in bash and dash too): zsh
/// subscripts the special parameters, and a backslash-newline between `$` and
/// what follows is removed before the word is read. Each row assigns `W`.
#[test]
fn a_special_subscript_or_a_split_expansion_ends_the_scope() {
    for text in [
        "W=/a/x.sh; ls $?[W=7]; $W arg",
        "W=/a/x.sh; ls $![W=7]; $W arg",
        "W=/a/x.sh; ls $-[W=7]; $W arg",
        "W=/a/x.sh; ls $#[W=7]; $W arg",
        "W=/a/x.sh; ls $$[W=7]; $W arg",
        "W=/a/x.sh; : $\\\n((W=7)); $W arg",
        "W=/a/x.sh; : $\\\n[W=7]; $W arg",
        "W=/a/x.sh; a=x; : $\\\n{a[W=7]}; $W arg",
        "W=/a/x.sh; : $\\\n{W::=7}; $W arg",
        "W=/a/x.sh; a=(1 2); ls $a\\\n[W=7]; $W arg",
        "W=/a/x.sh; : $\\\n{W::=/b/x.sh}; $W arg",
        "W=/a/x.sh; ls $\\\n{W::=/b/x.sh}; $W arg",
        "W=/a/x.sh; : ${W::=/b/x.sh}; $W arg",
        // review #15495: the `%n` format in two quoted pieces.
        "W=/a/x.sh; V=W; printf '%'\"n\" \"$V\"; $W arg",
    ] {
        let facts = analyze(Dialect::PosixShell, text);
        let at = text.rfind("$W arg").expect("the program word");
        assert_eq!(
            mw_core::heuristic::resolve_literal_scope_path(text, &facts, "$W", at),
            None,
            "{text}"
        );
    }
    // Controls: a special parameter without a subscript, or a word after it.
    for text in [
        "W=/a/x.sh; echo $?; $W arg",
        "W=/a/x.sh; echo $? [ok]; $W arg",
    ] {
        let facts = analyze(Dialect::PosixShell, text);
        let at = text.rfind("$W arg").expect("the program word");
        assert_eq!(
            mw_core::heuristic::resolve_literal_scope_path(text, &facts, "$W", at).as_deref(),
            Some("/a/x.sh"),
            "{text}"
        );
    }
}

/// Round 3, A (review #15500 point 1, measured in bash, `bash --posix` and
/// zsh): a backslash-newline inside `[[`, inside an arithmetic operator, or
/// inside `unset` is joined by the shell, so each row still sets the name `V`
/// holds (`W`). The rules compare the joined text.
#[test]
fn a_backslash_newline_inside_a_setter_still_ends_the_scope() {
    for text in [
        "W=/a/x.sh; V=$(printf '\\127'); [[ \"$V=7\" -e\\\nq 7 ]]; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); [\\\n[ \"$V=7\" -eq 7 ]]; $W arg",
        "W=/a/x.sh; V=$(printf '\\127'); un\\\nset \"$V\"; $W arg",
    ] {
        let facts = analyze(Dialect::PosixShell, text);
        let at = text.rfind("$W arg").expect("the program word");
        assert_eq!(
            mw_core::heuristic::resolve_literal_scope_path(text, &facts, "$W", at),
            None,
            "{text}"
        );
    }
    // Controls: the same shapes on a number literal bind.
    for text in [
        "W=/a/x.sh; [[ 7 -e\\\nq 7 ]]; $W arg",
        "W=/a/x.sh; [\\\n[ 7 -eq 7 ]]; $W arg",
    ] {
        let facts = analyze(Dialect::PosixShell, text);
        let at = text.rfind("$W arg").expect("the program word");
        assert_eq!(
            mw_core::heuristic::resolve_literal_scope_path(text, &facts, "$W", at).as_deref(),
            Some("/a/x.sh"),
            "{text}"
        );
    }
}

/// review #15977 (measured in bash 5.3.9, zsh 5.9 and dash 0.5.12), pinned
/// unchanged before commit 7 reads a sourced file (review #15981 point 3): at
/// the top level, a second assignment to the name ends the binding in any
/// position (a prefix, either part of a pipeline, the same value again), and
/// so does `unset`. Another name's prefix is the control.
#[test]
fn only_a_proven_second_assignment_replaces_the_path_at_the_top_level() {
    let resolve = |text: &str| {
        let facts = analyze(Dialect::PosixShell, text);
        let at = text.rfind("$W arg").expect("the program word");
        mw_core::heuristic::resolve_literal_scope_path(text, &facts, "$W", at)
    };
    assert_eq!(
        resolve("W=/a/x.sh; W=/b/x.sh; $W arg").as_deref(),
        Some("/b/x.sh")
    );
    assert_eq!(
        resolve("W=/a/x.sh; W=/a/x.sh; $W arg").as_deref(),
        Some("/a/x.sh")
    );
    for text in [
        "W=/a/x.sh; test -d . && W=/b/x.sh; $W arg",
        "W=/a/x.sh; W=/b/x.sh true; $W arg",
        "W=/a/x.sh; W=/b/x.sh :; $W arg",
        "W=/a/x.sh; W=/b/x.sh | true; $W arg",
        "W=/a/x.sh; true | W=/b/x.sh; $W arg",
        "W=/a/x.sh; W=/b/x.sh echo; $W arg",
        "W=/a/x.sh; unset W; $W arg",
        "W=/a/x.sh; W=$UNKNOWN; $W arg",
    ] {
        assert_eq!(resolve(text), None, "{text}");
    }
    assert_eq!(
        resolve("W=/a/x.sh; X=/b true; $W arg").as_deref(),
        Some("/a/x.sh")
    );
}
