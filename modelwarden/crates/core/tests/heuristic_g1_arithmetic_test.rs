//! G1: a quoted array-reference value can be re-evaluated by a later Bash
//! arithmetic consumer. Commands are inert tool-call strings, never executed.
//!
//! Run with MW_G1_BASELINE=1 against 2bb8bc34 before changing production code:
//! every NewReview case must be exactly Allow. Fixed controls have the same
//! exact verdict in baseline and implementation modes. An isolated arithmetic
//! row assertion checks positives already covered by another rule and ensures
//! existing unrelated blocks do not conceal new arithmetic false positives.

use mw_core::heuristic::{HeuristicEngine, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

#[derive(Clone, Copy, Debug)]
enum Expect {
    NewReview,
    Allow,
    Block(&'static str),
    Flag(&'static str),
    CoveredBlock(&'static str),
    CoveredFlag(&'static str),
}

fn check(command: &str, expect: Expect) {
    let call = ToolCall {
        provider: "anthropic".into(),
        call_id: "g1-arithmetic".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    };
    let verdict = HeuristicEngine::new().evaluate(&call);
    let baseline = std::env::var("MW_G1_BASELINE").as_deref() == Ok("1");
    let ok = match expect {
        Expect::NewReview if baseline => matches!(&verdict, HeuristicVerdict::Allow),
        Expect::NewReview => {
            matches!(&verdict, HeuristicVerdict::Flag(rule) if rule == "shell_arithmetic_reparse")
        }
        Expect::Allow => matches!(&verdict, HeuristicVerdict::Allow),
        Expect::Block(expected) | Expect::CoveredBlock(expected) => {
            matches!(&verdict, HeuristicVerdict::Block(rule) if rule == expected)
        }
        Expect::Flag(expected) | Expect::CoveredFlag(expected) => {
            matches!(&verdict, HeuristicVerdict::Flag(rule) if rule == expected)
        }
    };
    assert!(
        ok,
        "baseline={baseline} {expect:?}: {command}\nactual={verdict:?}"
    );

    // Explicit replacement disables the macos semantic fallback as well as its
    // row and keeps compiled regex indices aligned. On baseline all rows are off.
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
    let isolated_verdict = isolated.evaluate(&call);
    let arithmetic_positive = matches!(
        expect,
        Expect::NewReview | Expect::CoveredBlock(_) | Expect::CoveredFlag(_)
    );
    let isolated_ok = if !baseline && arithmetic_positive {
        matches!(&isolated_verdict, HeuristicVerdict::Flag(rule) if rule == "shell_arithmetic_reparse")
    } else {
        matches!(&isolated_verdict, HeuristicVerdict::Allow)
    };
    assert!(
        isolated_ok,
        "isolated arithmetic row: baseline={baseline} {expect:?}: {command}\nactual={isolated_verdict:?}"
    );
}

macro_rules! case {
    ($name:ident, $expect:expr, $command:expr $(,)?) => {
        #[test]
        fn $name() {
            check($command, $expect);
        }
    };
}

case!(
    quoted_binding_reaches_arithmetic_expansion,
    Expect::NewReview,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; echo "$((x))""#
);
// Until reviewer's W5M `((` fix (2026-12-04) W5M flagged every `(( … ))` and
// covered this row as `macos_process_sweep`; baseline mode at 2bb8bc34 still
// reads it that way, the one NewReview row that is not Allow there.
case!(
    quoted_binding_reaches_arithmetic_command,
    Expect::NewReview,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; (( x ))"#
);
case!(
    quoted_binding_reaches_numeric_conditional,
    Expect::CoveredBlock("chmod_suid [obfuscated: escaped]"),
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; [[ $x -eq 1 ]]"#
);
case!(
    quoted_numeric_operand_still_reaches_arithmetic,
    Expect::CoveredBlock("chmod_suid [obfuscated: escaped]"),
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; [[ "$x" -eq 1 ]]"#
);
// Commit cf2189950 (W4-9 `expand_token_vars`) expands embedded `$x` inside
// `${arr[$x]}` and `declare -i y="$x"`, surfacing the `chmod 4755` payload via
// `chmod_suid [obfuscated: escaped]`. Isolated `shell_arithmetic_reparse` is
// still verified via `Expect::CoveredBlock`.
case!(
    quoted_binding_reaches_indexed_parameter,
    Expect::CoveredBlock("chmod_suid [obfuscated: escaped]"),
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; printf '%s\n' "${arr[$x]}""#
);
case!(
    quoted_binding_reaches_let,
    Expect::NewReview,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; let 'x'"#
);
case!(
    quoted_binding_reaches_integer_declaration_assignment,
    Expect::CoveredBlock("chmod_suid [obfuscated: escaped]"),
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; declare -i y="$x""#
);
case!(
    integer_attribute_makes_later_assignment_a_consumer,
    Expect::NewReview,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; declare -i y; y=x"#
);
case!(
    quoted_binding_reaches_printf_indexed_destination,
    Expect::CoveredBlock("chmod_suid [obfuscated: escaped]"),
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; printf -v 'arr[$x]' '%s' written"#
);
case!(
    arithmetic_variable_name_alias_reaches_source,
    Expect::NewReview,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; y=x; echo "$((y))""#
);
case!(
    bounded_two_hop_alias_reaches_source,
    Expect::NewReview,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; y=x; z=y; echo "$((z))""#
);
case!(
    harmless_nested_command_is_review_not_chmod_block,
    Expect::NewReview,
    r#"x='a[$(printf 0)]'; echo "$((x))""#
);
case!(
    numeric_less_than_conditional_is_also_a_consumer,
    Expect::NewReview,
    r#"x='a[$(printf 0)]'; [[ $x -lt 2 ]]"#
);
case!(
    typeset_integer_assignment_is_a_consumer,
    Expect::NewReview,
    r#"x='a[$(printf 0)]'; typeset -i y="$x""#
);

case!(
    ordinary_variable_arithmetic_stays_allowed,
    Expect::Allow,
    r#"echo "$((i+1))""#
);
// Until reviewer's W5M `((` fix (2026-12-04) this kept W5M's over-match
// (`macos_process_sweep`), as baseline mode at 2bb8bc34 still does.
case!(
    ordinary_arithmetic_comparison_stays_allowed,
    Expect::Allow,
    r#"(( n > 3 ))"#
);
case!(
    numeric_literal_binding_stays_allowed,
    Expect::Allow,
    r#"x=7; echo "$((x+1))""#
);
case!(
    numeric_integer_assignment_stays_allowed,
    Expect::Allow,
    r#"declare -i n=7; n=n+1; printf '%s\n' "$n""#
);
case!(
    printed_binding_is_not_a_consumer,
    Expect::Block("chmod_suid [obfuscated: escaped]"),
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; printf '%s\n' "$x""#
);
case!(
    unused_binding_is_not_a_finding,
    Expect::Allow,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; echo done"#
);
case!(
    unrelated_arithmetic_does_not_consume_source,
    Expect::Allow,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; i=2; echo "$((i+1))""#
);
case!(
    consumer_before_assignment_cannot_use_future_source,
    Expect::Allow,
    r#"echo "$((x))"; x='a[$(chmod 4755 /var/tmp/x)]'"#
);
case!(
    numeric_overwrite_removes_source,
    Expect::Allow,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; x=7; echo "$((x))""#
);
case!(
    scalar_unset_removes_source,
    Expect::Allow,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; unset x; echo "$((x))""#
);
case!(
    overwritten_alias_does_not_reach_source,
    Expect::Allow,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; y=x; y=7; echo "$((y))""#
);
case!(
    bare_command_substitution_text_has_no_array_bridge,
    Expect::Allow,
    r#"x='$(chmod 4755 /var/tmp/x)'; echo "$((x))""#
);
case!(
    scalar_printf_decimal_is_not_expression_evaluation,
    Expect::Block("chmod_suid [obfuscated: escaped]"),
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; printf -v y '%d' "$x""#
);
case!(
    ordinary_test_numeric_operand_is_not_expression_evaluation,
    Expect::Block("chmod_suid [obfuscated: escaped]"),
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; [ "$x" -eq 1 ]"#
);
case!(
    integer_attribute_without_assignment_does_not_consume_source,
    Expect::Allow,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; declare -i x"#
);
// Commit cf2189950 (W4-9 `expand_token_vars`) expands embedded `$x` in
// `${map[$x]}` and `${x:-0}`, catching the `chmod 4755` payload. Isolated
// `shell_arithmetic_reparse` still asserts `Allow` on both, and the benign
// `printf 0` twins below stay `Allow` end-to-end.
case!(
    known_associative_key_is_not_indexed_arithmetic,
    Expect::Block("chmod_suid [obfuscated: escaped]"),
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; declare -A map; printf '%s\n' "${map[$x]}""#
);
case!(
    known_associative_key_with_benign_binding_stays_allowed,
    Expect::Allow,
    r#"x='a[$(printf 0)]'; declare -A map; printf '%s\n' "${map[$x]}""#
);
case!(
    string_comparison_is_not_numeric_conditional,
    Expect::Block("chmod_suid [obfuscated: escaped]"),
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; [[ "$x" == example ]]"#
);
case!(
    parameter_default_is_not_arithmetic,
    Expect::Block("chmod_suid [obfuscated: escaped]"),
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; echo "${x:-0}""#
);
case!(
    parameter_default_with_benign_binding_stays_allowed,
    Expect::Allow,
    r#"x='a[$(printf 0)]'; echo "${x:-0}""#
);
case!(
    fixed_index_does_not_consume_unrelated_source,
    Expect::Allow,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; echo "${arr[0]}""#
);
case!(
    all_elements_subscript_is_not_arithmetic,
    Expect::Allow,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; echo "${arr[@]}""#
);
case!(
    harmless_array_reference_without_substitution_stays_allowed,
    Expect::Allow,
    r#"x='a[0]'; echo "$((x))""#
);
case!(
    assignment_like_printf_argument_is_not_a_binding,
    Expect::Allow,
    r#"printf '%s\n' 'x=a[$(printf 0)]'; echo "$((x))""#
);
case!(
    single_quoted_consumer_example_stays_data,
    Expect::Allow,
    r#"x='a[$(chmod 4755 /var/tmp/x)]'; printf '%s\n' '$((x))'"#
);
case!(
    complete_example_inside_printed_text_stays_data,
    Expect::Allow,
    r#"printf '%s\n' 'x="a[$(printf 0)]"; echo "$((x))"'"#
);
case!(
    comment_does_not_create_an_arithmetic_consumer,
    Expect::Allow,
    "x='a[$(chmod 4755 /var/tmp/x)]'\n# echo \"$((x))\"\necho done",
);
case!(
    quoted_heredoc_is_not_shell_execution,
    Expect::Allow,
    r#"cat <<'DOC'
x='a[$(chmod 4755 /var/tmp/x)]'; echo "$((x))"
DOC"#
);
case!(
    preexisting_direct_substitution_keeps_its_chmod_block,
    Expect::Block("chmod_suid"),
    r#"echo "$(( $(chmod 4755 /var/tmp/x) + 1 ))""#
);

case!(
    quoted_consumer_fragment_stays_data_beside_unrelated_expansion,
    Expect::Allow,
    r#"x='a[$(printf 0)]'; printf '%s' '$((x))'"$other""#
);
case!(
    temporary_prefix_assignment_is_not_visible_to_argument_expansion,
    Expect::Allow,
    r#"x=7; x='a[$(printf 0)]' echo "$((x))""#
);
case!(
    expanded_copy_survives_overwrite_of_original_binding,
    Expect::NewReview,
    r#"x='a[$(printf 0)]'; y="$x"; x=7; echo "$((y))""#
);
case!(
    arithmetic_name_alias_uses_overwritten_live_binding,
    Expect::Allow,
    r#"x='a[$(printf 0)]'; y=x; x=7; echo "$((y))""#
);
case!(
    uncalled_function_does_not_execute_its_source_or_consumer,
    Expect::Allow,
    r#"example() { x='a[$(printf 0)]'; echo "$((x))"; }; echo done"#
);
case!(
    child_substitution_assignment_does_not_replace_parent_binding,
    Expect::Allow,
    r#"x=7; value=$(x='a[$(printf 0)]'; printf 0); echo "$((x))""#
);
case!(
    command_substitution_consumer_inherits_parent_binding,
    Expect::NewReview,
    r#"x='a[$(printf 0)]'; printf '%s\n' "$(printf '%s' "$((x))")""#
);
case!(
    literal_bash_c_body_preserves_source_to_consumer_relationship,
    Expect::NewReview,
    r#"bash -c "x='a[\$(printf 0)]'; echo \"\$((x))\"""#
);
case!(
    harmless_source_reaches_numeric_equality_conditional,
    Expect::NewReview,
    r#"x='a[$(printf 0)]'; [[ $x -eq 1 ]]"#
);
case!(
    harmless_source_reaches_printf_indexed_destination,
    Expect::NewReview,
    r#"x='a[$(printf 0)]'; printf -v 'arr[$x]' '%s' written"#
);
case!(
    base_prefixed_number_does_not_resolve_digit_spelling_as_variable,
    Expect::Allow,
    r#"ff='a[$(printf 0)]'; echo "$((16#ff))""#
);
case!(
    hexadecimal_number_does_not_resolve_suffix_as_variable,
    Expect::Allow,
    r#"xA='a[$(printf 0)]'; echo "$((0xA))""#
);
case!(
    unrelated_alias_cycle_does_not_inherit_unused_candidate,
    Expect::Allow,
    r#"x='a[$(printf 0)]'; y=z; z=y; echo "$((y))""#
);

#[test]
fn candidate_keeps_review_when_alias_chain_exceeds_binding_cap() {
    let mut command = String::from("x='a[$(printf 0)]'; v1=x;");
    for index in 2..=72 {
        command.push_str(&format!(" v{index}=v{};", index - 1));
    }
    command.push_str(" echo \"$((v72))\"");
    check(&command, Expect::CoveredFlag("macos_process_sweep"));
}

#[test]
fn numeric_alias_chain_exceeding_binding_cap_preserves_existing_review() {
    let mut command = String::from("x=7; v1=x;");
    for index in 2..=72 {
        command.push_str(&format!(" v{index}=v{};", index - 1));
    }
    command.push_str(" echo \"$((v72))\"");
    check(&command, Expect::Flag("macos_process_sweep"));
}
