//! G1 policy and dialect boundaries. Inputs are previously baselined inert
//! strings from heuristic_g1_arithmetic_test; no shell processes are launched.

use std::collections::BTreeMap;

use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::{HeuristicEngine, Pattern, PatternType, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const ROW: &str = "shell_arithmetic_reparse";
const CANDIDATE: &str = r#"x='a[$(chmod 4755 /var/tmp/x)]'; echo "$((x))""#;

fn baseline() -> bool {
    std::env::var("MW_G1_BASELINE").as_deref() == Ok("1")
}

fn call(provider: &str, name: &str, key: &str, text: &str) -> ToolCall {
    ToolCall {
        provider: provider.into(),
        call_id: "g1-policy".into(),
        name: name.into(),
        arguments: json!({ key: text }),
        index: None,
    }
}

fn candidate() -> ToolCall {
    call("anthropic", "Bash", "command", CANDIDATE)
}

fn row() -> Option<Pattern> {
    default_patterns().into_iter().find(|row| row.name == ROW)
}

fn isolated() -> HeuristicEngine {
    HeuristicEngine::with_patterns(
        default_patterns()
            .into_iter()
            .map(|mut row| {
                if row.name != ROW {
                    row.enabled = "false".into();
                }
                row
            })
            .collect(),
    )
}

fn tier_engine(tier: PatternTier) -> HeuristicEngine {
    HeuristicEngine::with_tier_overrides(BTreeMap::from([(ROW.into(), tier)]))
}

fn expected_review() -> HeuristicVerdict {
    if baseline() {
        HeuristicVerdict::Allow
    } else {
        HeuristicVerdict::Flag(ROW.into())
    }
}

#[test]
fn default_row_requires_review_without_hard_blocking() {
    assert_eq!(
        HeuristicEngine::new().evaluate(&candidate()),
        expected_review()
    );
}

#[test]
fn disabled_same_name_row_suppresses_arithmetic_finding() {
    let replacements = row()
        .map(|mut row| {
            row.enabled = "false".into();
            row
        })
        .into_iter()
        .collect();
    assert_eq!(
        HeuristicEngine::with_patterns(replacements).evaluate(&candidate()),
        HeuristicVerdict::Allow
    );
}

#[test]
fn off_tier_suppresses_arithmetic_finding() {
    assert_eq!(
        tier_engine(PatternTier::Off).evaluate(&candidate()),
        HeuristicVerdict::Allow
    );
}

#[test]
fn block_tier_promotes_only_the_matched_arithmetic_row() {
    let expected = if baseline() {
        HeuristicVerdict::Allow
    } else {
        HeuristicVerdict::Block(format!("{ROW} [tier:config]"))
    };
    assert_eq!(
        tier_engine(PatternTier::Block).evaluate(&candidate()),
        expected
    );
}

#[test]
fn judge_tier_retains_review() {
    assert_eq!(
        tier_engine(PatternTier::Judge).evaluate(&candidate()),
        expected_review()
    );
}

#[test]
fn row_kind_and_review_default_round_trip() {
    let rows: Vec<Pattern> = default_patterns()
        .into_iter()
        .filter(|row| row.name == ROW)
        .collect();
    if baseline() {
        assert!(rows.is_empty(), "the baseline has no arithmetic row");
        return;
    }
    assert_eq!(rows.len(), 1, "exactly one built-in arithmetic row");
    assert_eq!(rows[0].enabled, "judge");
    assert!(!rows[0].description.is_empty());
    let encoded = serde_json::to_value(&rows[0]).expect("serialize arithmetic row");
    assert_eq!(encoded["pattern_type"], json!("ShellArithmeticReparse"));
    let decoded: Pattern = serde_json::from_value(encoded.clone()).expect("deserialize row");
    assert_eq!(serde_json::to_value(&decoded).unwrap(), encoded);
    assert_eq!(
        HeuristicEngine::with_patterns(vec![decoded]).evaluate(&candidate()),
        HeuristicVerdict::Flag(ROW.into())
    );
}

#[test]
fn same_name_custom_matcher_keeps_its_own_semantics() {
    let replacements = row()
        .map(|mut row| {
            row.pattern_type = PatternType::CommandMatch(vec!["g1_never_called".into()]);
            row
        })
        .into_iter()
        .collect();
    assert_eq!(
        HeuristicEngine::with_patterns(replacements).evaluate(&candidate()),
        HeuristicVerdict::Allow
    );
}

#[test]
fn non_shell_and_prose_doorways_do_not_run_arithmetic_analysis() {
    let engine = isolated();
    for (provider, name) in [
        ("anthropic", "python3"),
        ("anthropic", "node"),
        ("anthropic", "pwsh"),
        ("anthropic", "cmd"),
        ("anthropic", "fish"),
        ("anthropic", "Read"),
        ("text_content", "bash"),
    ] {
        assert_eq!(
            engine.evaluate(&call(provider, name, "command", CANDIDATE)),
            HeuristicVerdict::Allow,
            "provider={provider} name={name}"
        );
    }
}

#[test]
fn file_content_containing_shell_example_stays_outside_arithmetic_analysis() {
    let engine = isolated();
    for name in ["write_file", "str_replace_editor"] {
        let call = ToolCall {
            arguments: json!({ "path": "/var/tmp/g1-notes.txt", "content": CANDIDATE }),
            ..call("anthropic", name, "content", CANDIDATE)
        };
        assert_eq!(engine.evaluate(&call), HeuristicVerdict::Allow, "{name}");
    }
}

#[test]
fn existing_hard_block_wins_over_arithmetic_review() {
    let call = call(
        "anthropic",
        "Bash",
        "command",
        r#"x='a[$(chmod 4755 /var/tmp/x)]'; [[ $x -eq 1 ]]"#,
    );
    assert_eq!(
        HeuristicEngine::new().evaluate(&call),
        HeuristicVerdict::Block("chmod_suid [obfuscated: escaped]".into())
    );
}

#[test]
fn existing_first_flag_is_preserved() {
    let engine = HeuristicEngine::new();
    // Alone, `(( x ))` is flagged by the arithmetic review only: W5M no longer
    // reads an arithmetic command as a group (Reviewer, 2026-12-04).
    let arithmetic_only = r#"x='a[$(chmod 4755 /var/tmp/x)]'; (( x ))"#;
    assert_eq!(
        engine.evaluate(&call("anthropic", "Bash", "command", arithmetic_only)),
        HeuristicVerdict::Flag("shell_arithmetic_reparse".into())
    );
    // An ordinary flag in the same call keeps its reason.
    let with_sweep = format!("{arithmetic_only}; $cmd -TERM -1");
    assert_eq!(
        engine.evaluate(&call("anthropic", "Bash", "command", &with_sweep)),
        HeuristicVerdict::Flag("macos_process_sweep".into())
    );
}
