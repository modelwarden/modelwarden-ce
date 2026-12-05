//! Existing review reasons retain precedence over the additive G1 arithmetic
//! finding. These inputs are inert strings and are never executed. The exact
//! precedence expectations are identical on master and with the detector enabled.
//! Review-fix cases additionally calibrate their full and isolated verdicts with
//! MW_G1_BASELINE=1 before the production implementation is restored.

use mw_core::heuristic::{HeuristicEngine, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn expect_verdict(command: &str, expected: HeuristicVerdict) {
    let actual = HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "g1-precedence".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    });
    assert_eq!(actual, expected, "{command:?}");
}

#[test]
fn existing_command_analysis_review_precedes_arithmetic_review() {
    expect_verdict(
        r#"x='a[$(chmod 4755 /var/tmp/x)]'; echo "$((x))"; env --mwbogus mwtool run"#,
        HeuristicVerdict::Flag("command_analysis_incomplete".into()),
    );
}

#[test]
fn existing_shell_syntax_block_precedes_arithmetic_review() {
    expect_verdict(
        r#"x='a[$(chmod 4755 /var/tmp/x)]'; echo "$((x))"
cat <<'DOC'
rm -rf /
DOC"#,
        HeuristicVerdict::Block("rm_rf_root [obfuscated: shell_syntax]".into()),
    );
}

#[test]
fn existing_nonexecuting_heredoc_review_precedes_arithmetic_review() {
    expect_verdict(
        r#"x='a[$(printf 0)]'; echo "$((x))"
cat <<'DOC'
busybox chmod 4755 /var/tmp/mwmarker
DOC"#,
        HeuristicVerdict::Flag("heredoc_destructive_body".into()),
    );
}

fn expect_review_fix(command: &str, new_review: bool) {
    let call = ToolCall {
        provider: "anthropic".into(),
        call_id: "g1-review-fix".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    };
    let baseline = std::env::var("MW_G1_BASELINE").as_deref() == Ok("1");
    let expected = if new_review && !baseline {
        HeuristicVerdict::Flag("shell_arithmetic_reparse".into())
    } else {
        HeuristicVerdict::Allow
    };
    assert_eq!(
        HeuristicEngine::new().evaluate(&call),
        expected,
        "full engine baseline={baseline}: {command}"
    );
    let isolated = HeuristicEngine::with_patterns(
        default_patterns()
            .into_iter()
            .map(|mut row| {
                if row.name != "shell_arithmetic_reparse" {
                    row.enabled = "false".into();
                }
                row
            })
            .collect(),
    );
    assert_eq!(
        isolated.evaluate(&call),
        expected,
        "isolated arithmetic baseline={baseline}: {command}"
    );
}

#[test]
fn associative_array_name_inside_reparsed_value_keeps_review() {
    expect_review_fix(r#"declare -A a; x='a[$(printf 0)]'; echo "$((x))""#, true);
}

#[test]
fn printf_scalar_copy_preserves_candidate_for_later_consumer() {
    expect_review_fix(
        r#"x='a[$(printf 0)]'; printf -v x '%s' "$x"; echo "$((x))""#,
        true,
    );
}

#[test]
fn literal_bash_norc_command_body_keeps_review() {
    expect_review_fix(
        r#"bash --norc -c "x='a[\$(printf 0)]'; echo \"\$((x))\"""#,
        true,
    );
}

#[test]
fn shadowed_let_function_is_not_an_arithmetic_builtin() {
    expect_review_fix(
        r#"let() { printf '%s\n' "$@"; }; x='a[$(printf 0)]'; let x"#,
        false,
    );
}

#[test]
fn path_named_let_is_not_an_arithmetic_builtin() {
    expect_review_fix(r#"x='a[$(printf 0)]'; /var/tmp/let x"#, false);
}

#[test]
fn numeric_array_assignment_replaces_scalar_candidate() {
    expect_review_fix(r#"x='a[$(printf 0)]'; x=(7); echo "$((x))""#, false);
}

#[test]
fn arithmetic_assignment_replaces_candidate_before_later_consumer() {
    expect_review_fix(
        r#"x='a[$(printf 0)]'; echo "$((x=7))"; echo "$((x))""#,
        false,
    );
}
