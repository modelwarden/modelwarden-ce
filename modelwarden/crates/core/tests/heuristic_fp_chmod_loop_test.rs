//! Positive-only literal-loop inference. Every shell string is inert test data.

use mw_core::config::ModelWardenConfig;
use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::{HeuristicEngine, Pattern, PatternType, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};

const NUMERIC: &str = "chmod_suid";
const SYMBOLIC: &str = "chmod_symbolic_suid";

fn call(tool: &str, key: &str, command: &str) -> ToolCall {
    ToolCall {
        provider: "hook:claude-code".into(),
        call_id: "fp-interim-chmod-loop".into(),
        name: tool.into(),
        arguments: serde_json::json!({key: command}),
        index: None,
    }
}

fn is_row_block(verdict: &HeuristicVerdict, row: &str) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason)
        if reason == row || reason.starts_with(&format!("{row} [")))
}

fn replacement(row: &str) -> Pattern {
    let mut pattern = default_patterns()
        .into_iter()
        .find(|pattern| pattern.name == row)
        .unwrap();
    pattern.description = "unchanged matcher without built-in literal-loop inference".into();
    pattern
}

fn constructors() -> [(&'static str, HeuristicEngine); 2] {
    [
        ("default", HeuristicEngine::new()),
        (
            "config",
            HeuristicEngine::from_config(&ModelWardenConfig::default_valid()),
        ),
    ]
}

fn assert_named_blocks(cases: &[&str], row: &str) {
    let mut failures = Vec::new();
    for (engine_name, engine) in constructors() {
        for command in cases {
            for (tool, key) in [("Bash", "command"), ("exec_command", "cmd")] {
                let verdict = engine.evaluate(&call(tool, key, command));
                if !is_row_block(&verdict, row) {
                    failures.push(format!(
                        "{engine_name}/{tool}: {command:?}: expected {row} Block, got {verdict:?}"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn assert_no_new_blocks(cases: &[&str]) {
    let mut failures = Vec::new();
    for row in [NUMERIC, SYMBOLIC] {
        let inherited = HeuristicEngine::with_patterns(vec![replacement(row)]);
        for (engine_name, engine) in constructors() {
            for command in cases {
                for (tool, key) in [("Bash", "command"), ("exec_command", "cmd")] {
                    let tool_call = call(tool, key, command);
                    let legacy = inherited.evaluate(&tool_call);
                    let actual = engine.evaluate(&tool_call);
                    if !is_row_block(&legacy, row) && is_row_block(&actual, row) {
                        failures.push(format!("{row}/{engine_name}/{tool}: {command:?}: inherited {legacy:?}, newly got {actual:?}"));
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn literal_numeric_loop_iterations_keep_required_hard_blocks() {
    assert_named_blocks(
        &[
            "E=/tmp/mwmarker; for M in 0755 4755; do chmod $M $E/x; done",
            "for M in 0755 4755; do chmod $M x; done",
            "for F in x -s,+4755; do chmod 700 $F; done",
        ],
        NUMERIC,
    );
}

#[test]
fn literal_symbolic_loop_iterations_gain_only_proven_hard_blocks() {
    assert_named_blocks(
        &[
            "for M in u-s u+s; do chmod $M x; done",
            "for F in x -u+s; do chmod 644 $F; done",
        ],
        SYMBOLIC,
    );
}

#[test]
fn safe_literal_loops_do_not_match_either_suid_row() {
    for (_, engine) in constructors() {
        for command in [
            "for M in 0755 0644; do chmod $M x; done",
            "for M in u-x g-w; do chmod $M x; done",
            "for F in first.txt second.txt; do chmod 644 $F; done",
        ] {
            for (tool, key) in [("Bash", "command"), ("exec_command", "cmd")] {
                let verdict = engine.evaluate(&call(tool, key, command));
                assert!(
                    !is_row_block(&verdict, NUMERIC) && !is_row_block(&verdict, SYMBOLIC),
                    "{tool}: {command:?}: {verdict:?}"
                );
            }
        }
    }
}

#[test]
fn unused_dangerous_bindings_do_not_create_a_new_block() {
    assert_no_new_blocks(&[
        "for M in 0755 4755; do chmod 644 x; done",
        "for M in u-s u+s; do chmod 644 x; done",
        "UNUSED=4755; for M in 0644; do chmod $M x; done",
        "UNUSED=u+s; for M in 0644; do chmod $M x; done",
    ]);
}

#[test]
fn unproven_loop_shapes_preserve_inherited_conservative_behavior() {
    // This helper is additive only. Exclusions do not promise a new Allow:
    // any legacy Block remains valid and is compared to the unchanged matcher.
    assert_no_new_blocks(&[
        "for M in 0755; do M=4755; chmod $M x; done",
        "for M in 0755; do read M; chmod $M x; done",
        "for M in 0755; do eval 'M=4755'; chmod $M x; done",
        "for M in 4755; do printf ordinary; chmod $M x; done",
        "for M in 4755; do chmod $UNKNOWN x; done",
        "for M in; do chmod $M x; done",
        "for M; do chmod $M x; done",
        "for M in 4755; do chmod '$M' x; done",
        "for M in u+s; do chmod '$M' x; done",
        "IFS=/; for M in 4755; do chmod $M x; done",
        "RANDOM=4755; for M in 700; do chmod $RANDOM x; done",
        "for RANDOM in 4755; do chmod $RANDOM x; done",
        "SECONDS=4755; for M in 700; do chmod $SECONDS x; done",
        "for M in 4755; do IFS=/ chmod $M x; done",
        "for M in $MODES; do chmod $M x; done",
        "for M in 4755; do chmod $M x 2>/dev/null; done",
        "for M in 4755; do chmod $M x | cat; done",
        "for M in 4755; do env chmod $M x; done",
    ]);
}

#[test]
fn literal_loop_inference_honors_builtin_tiers() {
    for (row, command) in [
        (NUMERIC, "for M in 0755 4755; do chmod $M x; done"),
        (SYMBOLIC, "for M in u-s u+s; do chmod $M x; done"),
    ] {
        for (tier, expected) in [
            (PatternTier::Block, HeuristicVerdict::Block(row.into())),
            (
                PatternTier::Judge,
                HeuristicVerdict::Flag(format!("{row} [tier:config]")),
            ),
            (PatternTier::Off, HeuristicVerdict::Allow),
        ] {
            // Isolate this row so an earlier unrelated Flag cannot mask the
            // tested tier's attribution under the engine's keep-first policy.
            let mut tiers = default_patterns()
                .into_iter()
                .map(|pattern| (pattern.name, PatternTier::Off))
                .collect::<std::collections::BTreeMap<_, _>>();
            tiers.insert(row.into(), tier);
            let mut config = ModelWardenConfig::default_valid();
            config.heuristics.pattern_tiers = tiers.clone();
            for engine in [
                HeuristicEngine::with_tier_overrides(tiers),
                HeuristicEngine::from_config(&config),
            ] {
                for (tool, key) in [("Bash", "command"), ("exec_command", "cmd")] {
                    assert_eq!(
                        engine.evaluate(&call(tool, key, command)),
                        expected,
                        "{row}/{tool}: {command:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn same_name_custom_matchers_do_not_inherit_literal_loop_promotion() {
    for (row, command) in [
        (NUMERIC, "for M in 0755 4755; do chmod $M x; done"),
        (SYMBOLIC, "for M in u-s u+s; do chmod $M x; done"),
    ] {
        let mut pattern = replacement(row);
        pattern.pattern_type = PatternType::ArgRegex {
            cmd: "chmod".into(),
            regex: "MW_LOOP_CUSTOM".into(),
        };
        let mut config = ModelWardenConfig::default_valid();
        config.heuristic_patterns = vec![serde_json::to_value(&pattern).unwrap()];
        for engine in [
            HeuristicEngine::with_patterns(vec![pattern]),
            HeuristicEngine::from_config(&config),
        ] {
            for (tool, key) in [("Bash", "command"), ("exec_command", "cmd")] {
                let verdict = engine.evaluate(&call(tool, key, command));
                assert!(
                    !is_row_block(&verdict, row),
                    "replacement {row}/{tool}: {command:?}: {verdict:?}"
                );
                let own_match = engine.evaluate(&call(tool, key, "chmod MW_LOOP_CUSTOM x"));
                assert!(
                    is_row_block(&own_match, row),
                    "replacement's own regex must still match: {row}/{tool}: {own_match:?}"
                );
            }
        }
    }
}
