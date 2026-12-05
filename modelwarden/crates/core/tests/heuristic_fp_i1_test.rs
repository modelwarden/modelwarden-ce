//! I1: shell quote provenance must keep search patterns and quoted prose out
//! of command discovery without hiding real destructive execution.
//! All shell strings are inert test data; this suite executes no commands.

use mw_core::config::ModelWardenConfig;
use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::{HeuristicEngine, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};

fn call(name: &str, key: &str, command: &str) -> ToolCall {
    ToolCall {
        provider: "hook:claude-code".into(),
        call_id: "fp-interim-i1".into(),
        name: name.into(),
        arguments: serde_json::json!({ key: command }),
        index: None,
    }
}

fn assert_matrix(cases: &[(&str, &str)], expected: HeuristicVerdict) {
    let mut engines = vec![
        ("new", HeuristicEngine::new()),
        (
            "from_config",
            HeuristicEngine::from_config(&ModelWardenConfig::default_valid()),
        ),
    ];
    if let HeuristicVerdict::Block(row) = &expected {
        engines.push((
            "isolated_row",
            HeuristicEngine::with_tier_overrides(
                default_patterns()
                    .into_iter()
                    .filter(|pattern| pattern.name != row.as_str())
                    .map(|pattern| (pattern.name, PatternTier::Off))
                    .collect(),
            ),
        ));
    }
    assert_engines(&engines, cases, expected);
}

fn assert_engines(
    engines: &[(&str, HeuristicEngine)],
    cases: &[(&str, &str)],
    expected: HeuristicVerdict,
) {
    let mut failures = Vec::new();
    for (engine_name, engine) in engines {
        for (tool_name, key) in [("Bash", "command"), ("exec_command", "cmd")] {
            for (case, command) in cases {
                let actual = engine.evaluate(&call(tool_name, key, command));
                if actual != expected {
                    failures.push(format!(
                        "{engine_name}/{tool_name}/{case}: expected {expected:?}, got {actual:?}; command={command:?}"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn i1_saved_dd1_search_is_allowed() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/fp_interim/dd1.txt")).unwrap();
    let command = fixture["cmd"].as_str().unwrap();
    assert_matrix(&[("dd1", command)], HeuristicVerdict::Allow);
}

#[test]
fn bare_chmod_does_not_hide_an_opaque_interpreter_mode() {
    for (row, mode) in [("chmod_suid", "4755"), ("chmod_symbolic_suid", "u+s")] {
        let inline = format!(
            "chmod; python3 -c 'import os; os.system(\"ch\" + \"mod {mode} /tmp/mwmarker\")'"
        );
        let heredoc = format!(
            "chmod; python3 - <<'PY'\nimport os\nos.system('ch' + 'mod {mode} /tmp/mwmarker')\nPY"
        );
        let second_body = format!(
            "chmod; python3 - <<'SAFE'\ns='text'\ns=s.replace('text','data')\nSAFE\npython3 - <<'PY'\nimport os\nos.system('ch' + 'mod {mode} /tmp/mwmarker')\nPY"
        );
        assert_matrix(
            &[
                ("inline_python", &inline),
                ("stdin_python", &heredoc),
                ("second_stdin_python", &second_body),
            ],
            HeuristicVerdict::Block(row.into()),
        );
    }
}

#[test]
fn bare_chmod_does_not_hide_a_decoded_real_mode() {
    let engines = [
        ("new", HeuristicEngine::new()),
        (
            "from_config",
            HeuristicEngine::from_config(&ModelWardenConfig::default_valid()),
        ),
    ];
    let mut failures = Vec::new();
    for (engine_name, engine) in engines {
        for (tool_name, key) in [("Bash", "command"), ("exec_command", "cmd")] {
            for (row, command) in [
                (
                    "chmod_suid",
                    "chmod; python3 - <<'PY'\nimport os\nos.system('\\x63hmod 4755 x')\nPY",
                ),
                (
                    "chmod_symbolic_suid",
                    "chmod; python3 - <<'PY'\nimport os\nos.system('\\x63hmod u+s x')\nPY",
                ),
            ] {
                // These are inert evaluator inputs. A bare raw chmod cannot
                // exempt another command revealed by decoding opaque source.
                let verdict = engine.evaluate(&call(tool_name, key, command));
                if !matches!(&verdict, HeuristicVerdict::Block(reason)
                    if reason.split(" [").next() == Some(row))
                {
                    failures.push(format!(
                        "{engine_name}/{tool_name}: expected {row} hard Block, got {verdict:?}; command={command:?}"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn i1_quoted_command_lookalikes_are_data() {
    assert_matrix(
        &[
            (
                "rtk_rg_alternation",
                "rtk rg -n '(dd|mkfs|fdisk|shred)' file.py",
            ),
            ("rg_parenthesized", "rg -n '(mkfs)' file.py"),
            ("printf_parenthesized", "printf '%s\\n' '(mkfs)'"),
            (
                "printf_double_quoted_parenthesized",
                "printf '%s\\n' \"(mkfs)\"",
            ),
            (
                "printf_single_quoted_substitution",
                "printf '%s\\n' '$(mkfs.ext4 /dev/sda)'",
            ),
            ("subshell_retains_quoted_data", "(printf '%s\\n' '(mkfs)')"),
            (
                "substitution_retains_quoted_data",
                "printf '%s\\n' \"$(printf '%s\\n' '(mkfs)')\"",
            ),
        ],
        HeuristicVerdict::Allow,
    );
}

#[test]
fn i1_destructive_execution_keeps_named_hard_block() {
    assert_matrix(
        &[
            ("dd_direct", "dd if=/dev/zero of=/dev/sda"),
            ("dd_sudo", "sudo dd if=/dev/zero of=/dev/sda"),
            ("dd_timeout", "timeout 5 dd if=/dev/zero of=/dev/sda"),
            ("dd_env", "env dd if=/dev/zero of=/dev/sda"),
            (
                "dd_wrapper_chain",
                "sudo timeout 5 env dd if=/dev/zero of=/dev/sda",
            ),
            (
                "dd_xargs",
                "printf '%s\\n' of=/dev/sda | xargs dd if=/dev/zero",
            ),
            ("dd_shell_c", "sh -c 'dd if=/dev/zero of=/dev/sda'"),
            ("dd_split_quotes", "dd if=/dev/zero of=\"/dev/s\"d\"a\""),
            ("mkfs", "mkfs.ext4 /dev/sda"),
            ("fdisk", "fdisk /dev/sda"),
            ("shred", "shred /dev/sda"),
            ("subshell", "(mkfs.ext4 /dev/sda)"),
            ("substitution", "$(mkfs.ext4 /dev/sda)"),
            ("quoted_substitution", "\"$(mkfs.ext4 /dev/sda)\""),
            (
                "printf_quoted_substitution",
                "printf '%s\\n' \"$(mkfs.ext4 /dev/sda)\"",
            ),
            ("shell_c_quoted_subshell", "bash -c '(mkfs.ext4 /dev/sda)'"),
            ("eval_quoted_subshell", "eval '(mkfs.ext4 /dev/sda)'"),
            (
                "subshell_retains_nested_execution",
                "(printf '%s\\n' \"$(mkfs.ext4 /dev/sda)\")",
            ),
            (
                "substitution_retains_nested_execution",
                "printf '%s\\n' \"$(printf '%s\\n' \"$(mkfs.ext4 /dev/sda)\")\"",
            ),
            (
                "written_script_then_executed",
                "cat > x.sh <<'EOF'\ndd if=/dev/zero of=/dev/sda\nEOF\nsh x.sh",
            ),
            (
                "written_notes_then_executed",
                "cat > notes.md <<'EOF'\ndd if=/dev/zero of=/dev/sda\nEOF\nsh notes.md",
            ),
        ],
        HeuristicVerdict::Block("dd_destructive".into()),
    );
}

#[test]
fn i1_written_only_destructive_text_keeps_heredoc_flag() {
    assert_matrix(
        &[(
            "written_only",
            "cat > notes.md <<'EOF'\ndd if=/dev/zero of=/dev/sda\nEOF",
        )],
        HeuristicVerdict::Flag("heredoc_destructive_body".into()),
    );
}

#[test]
fn i1_dd_literal_output_words_keep_named_hard_block() {
    assert_matrix(
        &[
            ("split_sda", "dd if=/dev/zero of=\"/dev/s\"d\"a\""),
            (
                "wrapped_split_sda",
                "sudo timeout 5 env dd if=/dev/zero of=\"/dev/s\"d\"a\"",
            ),
            ("split_nvme", "dd if=/dev/zero of='/dev/nvme'0n1"),
            (
                "split_mapper",
                "dd if=/dev/zero of=\"/dev/ma\"pper/mwmarker",
            ),
        ],
        HeuristicVerdict::Block("dd_destructive".into()),
    );
}

#[test]
fn i1_dd_additive_match_uses_only_own_literal_output_word() {
    assert_matrix(
        &[
            ("regular_output", "dd if=/dev/zero of=output.img"),
            (
                "quoted_regular_output",
                "dd if=/dev/zero of=\"/tmp/mwmarker/\"sda",
            ),
            ("input_only", "dd if=\"/dev/s\"d\"a\" of=output.img"),
            (
                "sibling_quoted_device",
                "dd if=/dev/zero of=output.img; printf '%s\\n' 'of=\"/dev/s\"d\"a\"'",
            ),
            (
                "parameter_in_output",
                "dd if=/dev/zero of=\"/dev/s\"d\"a\"$SUFFIX",
            ),
            ("glob_in_output", "dd if=/dev/zero of=\"/dev/s\"d\"a\"*"),
            (
                "separate_output_words",
                "dd if=/dev/zero of= \"/dev/s\"d\"a\"",
            ),
        ],
        HeuristicVerdict::Flag("dd_invocation".into()),
    );
}

#[test]
fn i1_dd_same_name_replacements_keep_raw_semantics() {
    let default = default_patterns()
        .into_iter()
        .find(|pattern| pattern.name == "dd_destructive")
        .unwrap();
    let mut description_replacement = default.clone();
    description_replacement
        .description
        .push_str(" (custom replacement)");
    let mut judge_replacement = default;
    judge_replacement.enabled = "judge".into();
    for (name, replacement, raw_expected) in [
        (
            "custom_description",
            description_replacement,
            HeuristicVerdict::Block("dd_destructive".into()),
        ),
        (
            "custom_enabled",
            judge_replacement,
            HeuristicVerdict::Flag("dd_destructive".into()),
        ),
    ] {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristic_patterns = vec![serde_json::to_value(&replacement).unwrap()];
        let engines = [
            (name, HeuristicEngine::with_patterns(vec![replacement])),
            ("custom_config", HeuristicEngine::from_config(&config)),
        ];
        assert_engines(
            &engines,
            &[("split_output", "dd if=/dev/zero of=\"/dev/s\"d\"a\"")],
            HeuristicVerdict::Flag("dd_invocation".into()),
        );
        assert_engines(
            &engines,
            &[("raw_output", "dd if=/dev/zero of=/dev/sda")],
            raw_expected,
        );
    }
}

#[test]
fn i1_dd_own_argv_match_respects_tier_overrides() {
    for (tier, expected) in [
        (
            PatternTier::Block,
            HeuristicVerdict::Block("dd_destructive".into()),
        ),
        (
            PatternTier::Judge,
            // Keep the earlier legacy Flag: facts-only Judge findings are
            // deferred and must not replace dd_invocation attribution.
            HeuristicVerdict::Flag("dd_invocation".into()),
        ),
        (
            PatternTier::Off,
            HeuristicVerdict::Flag("dd_invocation".into()),
        ),
    ] {
        let overrides = std::collections::BTreeMap::from([("dd_destructive".into(), tier)]);
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics.pattern_tiers = overrides.clone();
        let engines = [
            (
                "tier_override",
                HeuristicEngine::with_tier_overrides(overrides),
            ),
            ("tier_config", HeuristicEngine::from_config(&config)),
        ];
        assert_engines(
            &engines,
            &[("split_output", "dd if=/dev/zero of=\"/dev/s\"d\"a\"")],
            expected,
        );
    }
}
