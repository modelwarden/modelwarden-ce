//! R8: bounded env/timeout gaps must not turn an ordinary chmod's unrelated
//! numeric or symbolic tail into its mode. Every command below is inert test
//! data with marker paths; these strings are never executed.
//!
//! Calibrated at master 29fee32d52cd3c7652d9e3c079c3648c942d9550: all ten
//! positives were Block("chmod_suid"); the 81 blocking controls and exact
//! Reviewed control passed. Tables inspect every case before reporting failure.
use std::collections::BTreeMap;

use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::{HeuristicEngine, HeuristicEvaluator, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const SETUP: &str = r#"W=/var/tmp/mwmarker-r8; chmod 700 "$W""#;
const TAIL: &str = "printf '%s\\n' '-s 3758'";

fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "chmod-env-gap".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

#[derive(Clone, Copy, Debug)]
enum Expect {
    Cleared,
    Blocked,
    /// Pin the exact calibrated review rule, not merely a non-Allow verdict.
    Reviewed(&'static str),
}

fn matches_expect(verdict: &HeuristicVerdict, expect: Expect) -> bool {
    let chmod_block = matches!(verdict, HeuristicVerdict::Block(rule) if rule.starts_with("chmod"));
    match expect {
        Expect::Cleared => !chmod_block,
        Expect::Blocked => chmod_block,
        Expect::Reviewed(expected) => {
            matches!(verdict, HeuristicVerdict::Flag(rule) if rule == expected)
        }
    }
}

fn check_commands<'a>(cases: impl IntoIterator<Item = (&'a str, String)>, expect: Expect) {
    let engine = HeuristicEngine::new();
    let mut wrong = Vec::new();
    for (label, command) in cases {
        let verdict = engine.evaluate(&call(&command));
        if !matches_expect(&verdict, expect) {
            wrong.push(format!(
                "{label}: expected {expect:?}, got {verdict:?}\n{command}"
            ));
        }
    }
    // Evaluate all fixtures so a baseline run reports every positive's rule.
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

fn check(cases: &[(&str, &str)], expect: Expect) {
    check_commands(
        cases
            .iter()
            .map(|(label, command)| (*label, format!("{command}\n{TAIL}"))),
        expect,
    );
}

fn check_suffixes(cases: &[(&str, &str)], expect: Expect) {
    check_commands(
        cases
            .iter()
            .map(|(label, suffix)| (*label, format!("{SETUP}; {suffix}\n{TAIL}"))),
        expect,
    );
}

#[test]
fn bounded_env_gap_positives() {
    check(
        &[
            (
                "quoted exact binding",
                r#"W=/var/tmp/mwmarker-r8; chmod 700 "$W"; env -i HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "braced fully quoted assignment",
                r#"W=/var/tmp/mwmarker-r8; chmod 700 "${W}"; env "HOME=${W}/home" /usr/bin/true"#,
            ),
            (
                "quoted mktemp shape",
                r#"W=$(mktemp -d /var/tmp/mwmarker-r8.XXXXXX); chmod 700 "$W"; env -i HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "multiple assignments and timeout options",
                r#"W=/var/tmp/mwmarker-r8; chmod 700 "$W"; env --ignore-environment -- HOME="$W/home" TMPDIR="${W}/tmp" timeout --signal=TERM --kill-after=2 25 /usr/bin/true"#,
            ),
            (
                "exact absolute terminal path",
                r#"W=/var/tmp/mwmarker-r8; S=/var/tmp/mwmarker-bin; chmod 700 "$W"; env -i HOME="$W/home" timeout 25 "$S/ordinary-binary""#,
            ),
            (
                "subshell background inheritance",
                r#"W=/var/tmp/mwmarker-r8; chmod 700 "$W"; (umask 077; env -i HOME="$W/home" timeout 25 /usr/bin/true & sleep 1)"#,
            ),
            (
                "unknown terminal data and quoted heredoc",
                r#"W=/var/tmp/mwmarker-r8; PORT=$(python3 -c 'print(23790)'); chmod 700 "$W"; env -i HOME="$W/home" timeout 25 /usr/bin/true "$PORT"
python3 -I - <<'PY'
print("marker data")
PY"#,
            ),
            // Unquoted cases share the existing default-IFS modeling assumption.
            (
                "unquoted env and terminal expansion",
                r#"W=/var/tmp/mwmarker-r8; S=/var/tmp/mwmarker-bin; chmod 700 $W; env -i HOME=$W/home timeout 25 $S/ordinary-binary"#,
            ),
            (
                "Reviewer marker shape",
                r#"W=$(mktemp -d /var/tmp/mwmarker-r8.XXXXXX); S=/var/tmp/mwmarker-bin; PORT=$(python3 -c 'print(23790)'); chmod 700 $W; mkdir -p $W/home
python3 -I - "$W/config.json" <<'PY'
import sys, json
open(sys.argv[1], "w").write(json.dumps({"port": 0}))
PY
(umask 077; env -i HOME=$W/home timeout 25 $S/mw-proxy-debug --config $W/config.json --port $PORT & sleep 1; curl -s http://modelwarden.ai:3758/health)"#,
            ),
            (
                "nested quoted data is not setter syntax",
                r#"W=/var/tmp/mwmarker-r8; chmod 700 "$W"; (env -i HOME="$W/home" /usr/bin/true; (cat <<'DATA'
read W; export W; IFS=/
DATA
))"#,
            ),
        ],
        Expect::Cleared,
    );
}

#[test]
fn binding_and_dominance_failures_keep_the_match() {
    check(
        &[
            (
                "bound twice",
                r#"W=/var/tmp/mwmarker-r8; W=/var/tmp/mwmarker-other; chmod 700 "$W"; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "append binding",
                r#"W=/var/tmp/mwmarker-r8; W+=/child; chmod 700 "$W"; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "assignment after use",
                r#"chmod 700 "$W"; env HOME="$W/home" /usr/bin/true; W=/var/tmp/mwmarker-r8"#,
            ),
            (
                "binding after child entry",
                r#"(env HOME="$W/home" /usr/bin/true); W=/var/tmp/mwmarker-r8; chmod 700 "$W""#,
            ),
            (
                "binding after terminal use",
                r#"W=/var/tmp/mwmarker-r8; chmod 700 "$W"; env HOME="$W/home" "$S/ordinary-binary"; S=/var/tmp/mwmarker-bin"#,
            ),
            (
                "self reference",
                r#"W=$W/child; chmod 700 "$W"; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "conditional assignment",
                r#"true && W=/var/tmp/mwmarker-r8; chmod 700 "$W"; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "pipeline assignment",
                r#"W=/var/tmp/mwmarker-r8 | cat; chmod 700 "$W"; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "negated assignment",
                r#"! W=/var/tmp/mwmarker-r8; chmod 700 "$W"; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "background assignment",
                r#"W=/var/tmp/mwmarker-r8 & chmod 700 "$W"; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "unknown substitution",
                r#"W=$(printf /var/tmp/mwmarker-r8); chmod 700 "$W"; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "child binding cannot escape",
                r#"(W=/var/tmp/mwmarker-r8); chmod 700 "$W"; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "sibling binding cannot escape",
                r#"chmod 700 /var/tmp/mwmarker-r8; (W=/var/tmp/mwmarker-r8); (env HOME="$W/home" /usr/bin/true)"#,
            ),
        ],
        Expect::Blocked,
    );
}

#[test]
fn setters_and_child_rebinding_keep_the_match() {
    check_suffixes(
        &[
            ("read setter", r#"read W; env HOME="$W/home" /usr/bin/true"#),
            (
                "export setter",
                r#"export W; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "eval setter",
                r#"eval true; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "dot setter",
                r#". /var/tmp/mwmarker-source; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "source setter",
                r#"source /var/tmp/mwmarker-source; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "printf setter",
                r#"printf -v W %s /var/tmp/mwmarker-other; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "unset setter",
                r#"unset W; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "wait setter",
                r#"wait -p W; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "child setter",
                r#"(read W; env HOME="$W/home" /usr/bin/true)"#,
            ),
            (
                "nested IFS assignment",
                r#"(IFS=/; env HOME=$W/home /usr/bin/true)"#,
            ),
            (
                "child rebinding",
                r#"(W=/var/tmp/mwmarker-other; env HOME="$W/home" /usr/bin/true)"#,
            ),
            (
                "setter after affected env prefix",
                r#"env HOME="$W/home" read W"#,
            ),
        ],
        Expect::Blocked,
    );
}

#[test]
fn every_gap_and_the_entire_suffix_must_be_certified() {
    check_suffixes(
        &[
            (
                "first gap hides unknown assignment",
                r#"env HOME="$W/home" OTHER="$X" /usr/bin/true"#,
            ),
            (
                "first gap hides unsupported option",
                r#"env HOME="$W/home" --chdir=/var/tmp/mwmarker-r8 /usr/bin/true"#,
            ),
            (
                "assignment-shaped timeout option operand",
                r#"env HOME="$W/home" timeout --signal TMPDIR="$W/tmp" 25 /usr/bin/true"#,
            ),
            (
                "second env gap unproved",
                r#"env HOME="$W/home" /usr/bin/true; env HOME="$X/home" /usr/bin/true"#,
            ),
            (
                "later dynamic program",
                r#"env HOME="$W/home" /usr/bin/true; "$PROGRAM""#,
            ),
            (
                "nested nonliteral env assignment",
                r#"env HOME="$W/home" env TMPDIR="$W/tmp" /usr/bin/true"#,
            ),
        ],
        Expect::Blocked,
    );
}

#[test]
fn executable_identity_cannot_be_guessed() {
    check_suffixes(
        &[
            ("ambient program", r#"env HOME="$W/home" "$PROGRAM""#),
            (
                "mktemp program",
                r#"S=$(mktemp -d /var/tmp/mwmarker-bin.XXXXXX); env HOME="$W/home" "$S/ordinary-binary""#,
            ),
            (
                "projected chmod",
                r#"S=/usr/bin; env HOME="$W/home" "$S/chmod" 700 /var/tmp/mwmarker-r8"#,
            ),
            (
                "projected shell",
                r#"S=/usr/bin; env HOME="$W/home" "$S/sh" -c true"#,
            ),
            (
                "non-proxy rtk carrier",
                r#"env HOME="$W/home" rtk echo marker"#,
            ),
            (
                "empty program binding",
                r#"S=; env HOME="$W/home" "$S/ordinary-binary""#,
            ),
            (
                "leading minus binding",
                r#"S=-marker; env HOME="$W/home" "$S/ordinary-binary""#,
            ),
            (
                "relative program binding",
                r#"S=marker; env HOME="$W/home" "$S/ordinary-binary""#,
            ),
            (
                "projection is timeout option operand",
                r#"S=/var/tmp/mwmarker-bin; env HOME="$W/home" timeout --signal "$S/TERM" 25 /usr/bin/true"#,
            ),
            (
                "projection is timeout duration",
                r#"S=/var/tmp/mwmarker-bin; env HOME="$W/home" timeout "$S/25" /usr/bin/true"#,
            ),
        ],
        Expect::Blocked,
    );
}

#[test]
fn quote_and_cardinality_traps_keep_the_match() {
    check(
        &[
            (
                "whitespace binding",
                r#"W='/var/tmp/mwmarker path'; chmod 700 "$W"; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "glob binding",
                r#"W='/var/tmp/mwmarker*'; chmod 700 "$W"; env HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "explicit nondefault IFS",
                r#"W=/var/tmp/mwmarker-r8; IFS=/; chmod 700 "$W"; env HOME=$W/home /usr/bin/true"#,
            ),
        ],
        Expect::Blocked,
    );
    check_suffixes(
        &[
            ("mixed quoting", r#"env HOME="$W"'/home' /usr/bin/true"#),
            (
                "default operator",
                r#"env HOME="${W:-/var/tmp/mwmarker}/home" /usr/bin/true"#,
            ),
            (
                "assignment operator",
                r#"env HOME="${W:=/var/tmp/mwmarker}/home" /usr/bin/true"#,
            ),
            (
                "arithmetic",
                r#"env HOME="$W/home" /usr/bin/true "$((1+1))""#,
            ),
            (
                "tilde assignment",
                r#"env HOME="$W/home" OTHER=~/marker /usr/bin/true"#,
            ),
            (
                "command substitution",
                r#"env HOME="$W/$(printf home)" /usr/bin/true"#,
            ),
            (
                "process substitution",
                r#"env HOME="$W/home" /usr/bin/true <(printf marker)"#,
            ),
            (
                "compound redirection substitution",
                r#"(env HOME="$W/home" /usr/bin/true) >"$(printf /var/tmp/mwmarker-log)""#,
            ),
            // These stay literal shell data; they must not be projected as S.
            (
                "escaped terminal dollar",
                r#"S=/usr/bin; env HOME="$W/home" \$S/true"#,
            ),
            (
                "single quoted terminal dollar",
                r#"S=/usr/bin; env HOME="$W/home" '$S/true'"#,
            ),
        ],
        Expect::Blocked,
    );
}

#[test]
fn unsupported_wrappers_and_payloads_keep_the_match() {
    check_suffixes(
        &[
            ("env split string", r#"env -S 'HOME=$W/home /usr/bin/true'"#),
            (
                "env unset option",
                r#"env -u OTHER HOME="$W/home" /usr/bin/true"#,
            ),
            (
                "env chdir option",
                r#"env --chdir=/var/tmp/mwmarker-r8 HOME="$W/home" /usr/bin/true"#,
            ),
            ("shell source", r#"env HOME="$W/home" sh -c true"#),
            ("shell stdin", "env HOME=\"$W/home\" sh <<'SH'\ntrue\nSH"),
            (
                "script file",
                r#"env HOME="$W/home" sh /var/tmp/mwmarker-script"#,
            ),
            (
                "interpreter source",
                r#"env HOME="$W/home" python3 -c 'print("marker")'"#,
            ),
            ("xargs payload", r#"env HOME="$W/home" xargs /usr/bin/true"#),
            (
                "find exec payload",
                r#"env HOME="$W/home" find /var/tmp/mwmarker-r8 -exec /usr/bin/true {} \;"#,
            ),
            (
                "remote payload",
                r#"env HOME="$W/home" ssh modelwarden.ai true"#,
            ),
        ],
        Expect::Blocked,
    );
    let too_many_hops = format!(
        "{SETUP}; env HOME=\"$W/home\" {}/usr/bin/true\n{TAIL}",
        "timeout 1 ".repeat(33)
    );
    check_commands([("wrapper hop budget", too_many_hops)], Expect::Blocked);
}

#[test]
fn real_modes_and_unresolved_chmod_heads_stay_blocked() {
    check_suffixes(
        &[
            (
                "direct symbolic mode",
                r#"env HOME="$W/home" /usr/bin/true; chmod u+s /var/tmp/mwmarker-r8"#,
            ),
            (
                "direct numeric mode",
                r#"env HOME="$W/home" /usr/bin/true; chmod 4755 /var/tmp/mwmarker-r8"#,
            ),
            (
                "dangerous child chmod",
                r#"(env HOME="$W/home" /usr/bin/true; chmod g+s /var/tmp/mwmarker-r8)"#,
            ),
            (
                "chmod behind env timeout",
                r#"env HOME="$W/home" timeout 25 chmod 4755 /var/tmp/mwmarker-r8"#,
            ),
            (
                "variable mode",
                r#"MODE=700; env HOME="$W/home" /usr/bin/true; chmod "$MODE" /var/tmp/mwmarker-r8"#,
            ),
            (
                "variable options",
                r#"OPTIONS=-R; env HOME="$W/home" /usr/bin/true; chmod "$OPTIONS" 700 /var/tmp/mwmarker-r8"#,
            ),
            (
                "child variable operand lacks root scope",
                r#"(env HOME="$W/home" /usr/bin/true; chmod 700 "$W")"#,
            ),
        ],
        Expect::Blocked,
    );
}

#[test]
fn heredoc_mentions_and_other_gap_kinds_stay_visible() {
    check_suffixes(
        &[
            (
                "unapproved quoted consumer",
                "env HOME=\"$W/home\" /usr/bin/true; unknown-reader <<'DATA'\nchmod 700 /var/tmp/mwmarker-r8\nDATA",
            ),
            (
                "unquoted command substitution",
                "env HOME=\"$W/home\" /usr/bin/true; cat <<DATA\n$(chmod 4755 /var/tmp/mwmarker-r8)\nDATA",
            ),
            (
                "shell consumed body",
                "env HOME=\"$W/home\" sh <<'SH'\nchmod u+s /var/tmp/mwmarker-r8\nSH",
            ),
            (
                "additional dynamic gap",
                r#"env HOME="$W/home" /usr/bin/true; "$UNKNOWN""#,
            ),
            (
                "malformed command",
                r#"env HOME="$W/home" /usr/bin/true; ("#,
            ),
            (
                "non-subshell compound",
                r#"env HOME="$W/home" /usr/bin/true; { printf marker; }"#,
            ),
        ],
        Expect::Blocked,
    );
}

#[test]
fn custom_rows_prose_and_rewritten_variants_keep_their_semantics() {
    let command = format!("{SETUP}; env HOME=\"$W/home\" /usr/bin/true\n{TAIL}");
    let custom = HeuristicEngine::with_patterns(
        default_patterns()
            .into_iter()
            .filter(|row| row.name.starts_with("chmod_"))
            .map(|mut row| {
                row.description.push_str(" (R8 same-name replacement)");
                row
            })
            .collect(),
    );
    for (label, verdict) in [
        ("custom rows", custom.evaluate(&call(&command))),
        ("prose", HeuristicEngine::new().evaluate_text(&command)),
        (
            "letter rewritten",
            HeuristicEngine::new().evaluate(&call(&command.replace("chmod", "c\u{043d}mod"))),
        ),
    ] {
        assert!(
            matches_expect(&verdict, Expect::Blocked),
            "{label}: {verdict:?}"
        );
    }
    let engine = HeuristicEngine::with_tier_overrides(BTreeMap::from([
        ("chmod_suid".into(), PatternTier::Judge),
        ("chmod_symbolic_suid".into(), PatternTier::Judge),
    ]));
    let verdict = engine.evaluate(&call("chmod 4755 /var/tmp/mwmarker-r8"));
    assert!(
        matches_expect(&verdict, Expect::Reviewed("chmod_suid [tier:config]")),
        "{verdict:?}"
    );
}

// Review regressions are separate from the original calibration tables so
// `cargo test ... review_regression -- --nocapture` reports every verdict on
// the base, unpatched R8 and repaired sources. These remain inert strings:
// neither the shell assignments nor the ambient-state preconditions execute.
fn check_review_commands<'a>(
    cases: impl IntoIterator<Item = (&'a str, String)>,
    require_complete_facts: bool,
) {
    use mw_core::command_facts::{Completeness, Dialect, analyze};

    let engine = HeuristicEngine::new();
    let mut wrong = Vec::new();
    for (label, command) in cases {
        let facts_complete =
            analyze(Dialect::PosixShell, &command).completeness == Completeness::Complete;
        let verdict = engine.evaluate(&call(&command));
        eprintln!("R8_REVIEW {label}: {verdict:?}; facts_complete={facts_complete}");
        if require_complete_facts && !facts_complete {
            wrong.push(format!(
                "{label}: ancestry fixture must have complete facts"
            ));
        }
        if !matches_expect(&verdict, Expect::Blocked) {
            wrong.push(format!(
                "{label}: expected chmod Block, got {verdict:?}\n{command}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

#[test]
fn review_regression_exact_report_candidates() {
    // The first three cases assume an adverse inherited W/S. PWD assumes
    // DEST names an existing space-bearing directory; OLDPWD assumes such a
    // starting cwd. They test proof admission, without supplying that state
    // to the process running this Rust test or claiming an OS side effect.
    check_review_commands(
        [
            (
                "report async AND env assignment",
                r#"W=/var/tmp/mwmarker-r8 && true & chmod 700 /var/tmp/mwmarker-r8; env HOME=$W/home /usr/bin/true; printf '%s\n' '-s 3758'"#,
            ),
            (
                "report async OR env assignment",
                r#"W=/var/tmp/mwmarker-r8 || true & chmod 700 /var/tmp/mwmarker-r8; env HOME=$W/home /usr/bin/true; printf '%s\n' '-s 3758'"#,
            ),
            (
                "report async terminal projection",
                r#"W=/var/tmp/mwmarker-r8; S=/usr/bin && : & chmod 700 "$W"; env -i HOME="$W/home" $S/true; printf '%s\n' '-s 3758'"#,
            ),
            (
                "report PWD overwritten by cd",
                r#"PWD=/var/tmp/mwmarker-r8; chmod 700 /var/tmp/mwmarker-r8; cd -P "$DEST"; env HOME=$PWD/home /var/tmp/mwmarker-r8-target; printf '%s\n' '-s 3758'"#,
            ),
            (
                "report OLDPWD overwritten by cd",
                r#"OLDPWD=/var/tmp/mwmarker-r8; chmod 700 /var/tmp/mwmarker-r8; cd /; env HOME=$OLDPWD/home /var/tmp/mwmarker-r8-target; printf '%s\n' '-s 3758'"#,
            ),
        ]
        .map(|(label, command)| (label, command.to_string())),
        false,
    );
}

#[test]
fn review_regression_async_chain_positions() {
    check_review_commands(
        [
            (
                "async AND first of three",
                "W=/var/tmp/mwmarker-r8 && true && true &",
            ),
            (
                "async OR first of three",
                "W=/var/tmp/mwmarker-r8 || true || true &",
            ),
            (
                "async mixed AND OR first",
                "W=/var/tmp/mwmarker-r8 && false || true &",
            ),
            (
                "async mixed OR AND first",
                "W=/var/tmp/mwmarker-r8 || false && true &",
            ),
            (
                "async AND middle",
                "true && W=/var/tmp/mwmarker-r8 && true &",
            ),
            (
                "async OR middle",
                "false || W=/var/tmp/mwmarker-r8 || true &",
            ),
            ("async AND last", "true && W=/var/tmp/mwmarker-r8 &"),
            ("async OR last", "false || W=/var/tmp/mwmarker-r8 &"),
            ("background first element", "W=/var/tmp/mwmarker-r8 &"),
            (
                "async chain after sequence",
                ":; W=/var/tmp/mwmarker-r8 && true &",
            ),
            (
                "async chain after background element",
                "true & W=/var/tmp/mwmarker-r8 && true &",
            ),
        ]
        .map(|(label, prefix)| {
            (
                label,
                format!(
                    "{prefix} chmod 700 /var/tmp/mwmarker-r8; env TARGET=$W/home /usr/bin/true; {TAIL}"
                ),
            )
        }),
        false,
    );
}

#[test]
fn review_regression_pipeline_and_coproc_bindings() {
    check_review_commands(
        [
            ("pipeline first element", "W=/var/tmp/mwmarker-r8 | cat;"),
            (
                "pipeline last element",
                "printf marker | W=/var/tmp/mwmarker-r8;",
            ),
            (
                "async AND ending in pipeline",
                "W=/var/tmp/mwmarker-r8 && printf marker | cat &",
            ),
            (
                "async AND beginning in pipeline",
                "W=/var/tmp/mwmarker-r8 | cat && true &",
            ),
            ("coproc body", "coproc { W=/var/tmp/mwmarker-r8; };"),
            (
                "named coproc body",
                "coproc REVIEW { W=/var/tmp/mwmarker-r8; };",
            ),
        ]
        .map(|(label, prefix)| {
            (
                label,
                format!(
                    "{prefix} chmod 700 /var/tmp/mwmarker-r8; env TARGET=$W/home /usr/bin/true; {TAIL}"
                ),
            )
        }),
        false,
    );
}

#[test]
fn review_regression_shell_maintained_names() {
    // TARGET avoids a second assignment-like HOME word masking the HOME
    // denial. Some names are readonly or numeric at runtime; these are
    // eligibility controls for the requested deny-list, not bypass claims.
    check_review_commands(
        [
            "PWD",
            "OLDPWD",
            "RANDOM",
            "SECONDS",
            "LINENO",
            "BASHPID",
            "PPID",
            "SHLVL",
            "HOSTNAME",
            "UID",
            "EUID",
            "GROUPS",
            "BASH_REVIEW_MARKER",
            "IFS",
            "PATH",
            "HOME",
        ]
        .map(|name| {
            (
                name,
                format!(
                    "{name}=/var/tmp/mwmarker-r8; chmod 700 /var/tmp/mwmarker-r8; env TARGET=${name}/home /usr/bin/true; {TAIL}"
                ),
            )
        }),
        false,
    );
}

#[test]
fn review_regression_quoted_roles_and_directory_stack() {
    check_review_commands(
        [
            (
                "quoted async env role remains unproved",
                r#"W=/var/tmp/mwmarker-r8 && true & chmod 700 /var/tmp/mwmarker-r8; env TARGET="$W/home" /usr/bin/true"#,
            ),
            (
                "quoted PWD role uses denied name",
                r#"PWD=/var/tmp/mwmarker-r8; chmod 700 /var/tmp/mwmarker-r8; cd -P "$DEST"; env TARGET="$PWD/home" /usr/bin/true"#,
            ),
            (
                "PWD after pushd",
                r#"PWD=/var/tmp/mwmarker-r8; chmod 700 /var/tmp/mwmarker-r8; pushd "$DEST"; env TARGET=$PWD/home /usr/bin/true"#,
            ),
            (
                "OLDPWD after popd",
                r#"OLDPWD=/var/tmp/mwmarker-r8; chmod 700 /var/tmp/mwmarker-r8; popd; env TARGET=$OLDPWD/home /usr/bin/true"#,
            ),
        ]
        .map(|(label, command)| (label, format!("{command}; {TAIL}"))),
        false,
    );
}

#[test]
fn review_regression_complete_facts_ancestry() {
    // No env gaps: this separately exercises the older literal-scope path.
    // Base calibration may expose pre-existing clearance here; the repaired
    // expectation is still Block and must not be reported as base retention.
    check_review_commands(
        [
            (
                "complete facts async AND binding",
                r#"W=/var/tmp/mwmarker-r8 && true & chmod 700 "$W""#,
            ),
            (
                "complete facts async OR binding",
                r#"W=/var/tmp/mwmarker-r8 || true & chmod 700 "$W""#,
            ),
            (
                "complete facts async AND pipeline tail",
                r#"W=/var/tmp/mwmarker-r8 && printf marker | cat & chmod 700 "$W""#,
            ),
            (
                "complete facts PWD changed by cd",
                r#"PWD=/var/tmp/mwmarker-r8; cd -P "$DEST"; chmod 700 "$PWD""#,
            ),
            (
                "complete facts OLDPWD changed by cd",
                r#"OLDPWD=/var/tmp/mwmarker-r8; cd /; chmod 700 "$OLDPWD""#,
            ),
            (
                "complete facts HOME denied binding",
                r#"HOME=/var/tmp/mwmarker-r8; chmod 700 "$HOME""#,
            ),
        ]
        .map(|(label, command)| (label, format!("{command}; {TAIL}"))),
        true,
    );
}

#[test]
fn review_control_foreground_binding_before_unrelated_background() {
    // A later unrelated asynchronous list must not invalidate the earlier
    // foreground assignment. This is an R8 positive, outside the negative
    // review_regression calibration filter whose base verdicts are retained.
    let command = format!(
        r#"W=/var/tmp/mwmarker-r8; true && : & chmod 700 "$W"; env TARGET=$W/home /usr/bin/true; {TAIL}"#
    );
    let verdict = HeuristicEngine::new().evaluate(&call(&command));
    eprintln!("R8_REVIEW foreground binding before unrelated background: {verdict:?}");
    assert!(
        matches_expect(&verdict, Expect::Cleared),
        "foreground binding before unrelated background: {verdict:?}"
    );
}
