//! Interim FP regressions for quoted documentation heredocs and mode-less chmod.
//! All strings are inert data: only ToolCall construction and pure evaluation
//! happen here. No fixture command is executed and no provider is contacted.

use mw_core::config::ModelWardenConfig;
use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::{HeuristicEngine, HeuristicEvaluator, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};

const SSH1: &str = include_str!("fixtures/fp_interim/ssh1.txt");
const SSH2: &str = include_str!("fixtures/fp_interim/ssh2.txt");
const SSH3: &str = include_str!("fixtures/fp_interim/ssh3.txt");
const CHMOD_BARE: &str = include_str!("fixtures/fp_interim/chmod_bare.txt");

fn call(tool: &str, key: &str, command: &str) -> ToolCall {
    ToolCall {
        provider: "hook:claude-code".into(),
        call_id: "fp-interim-i2-chmod".into(),
        name: tool.into(),
        arguments: serde_json::json!({key: command}),
        index: None,
    }
}

fn row_engine(row: &str) -> HeuristicEngine {
    // Disable competing rows without replacing the exact built-in signature.
    HeuristicEngine::with_tier_overrides(
        default_patterns()
            .into_iter()
            .filter(|pattern| pattern.name != row)
            .map(|pattern| (pattern.name, PatternTier::Off))
            .collect(),
    )
}

fn is_row_block(verdict: &HeuristicVerdict, row: &str) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason)
        if reason == row || reason.starts_with(&format!("{row} [")))
}

fn assert_row(cases: &[&str], row: &str, must_block: bool) {
    let mut failures = Vec::new();
    for (engine_name, engine) in [
        ("default", HeuristicEngine::new()),
        (
            "config",
            HeuristicEngine::from_config(&ModelWardenConfig::default_valid()),
        ),
        ("isolated", row_engine(row)),
    ] {
        for command in cases {
            for (tool, key) in [("Bash", "command"), ("exec_command", "cmd")] {
                let verdict = engine.evaluate(&call(tool, key, command));
                if is_row_block(&verdict, row) != must_block {
                    failures.push(format!(
                        "{engine_name}/{tool}: {command:?}: expected {row} hard block={must_block}, got {verdict:?}"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn assert_full_flag(cases: &[&str], reason: &str) {
    let mut failures = Vec::new();
    for (engine_name, engine) in [
        ("default", HeuristicEngine::new()),
        (
            "config",
            HeuristicEngine::from_config(&ModelWardenConfig::default_valid()),
        ),
    ] {
        for command in cases {
            for (tool, key) in [("Bash", "command"), ("exec_command", "cmd")] {
                let verdict = engine.evaluate(&call(tool, key, command));
                if verdict != HeuristicVerdict::Flag(reason.into()) {
                    failures.push(format!("{engine_name}/{tool}: {command:?}: expected Flag({reason:?}), got {verdict:?}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn i2_exact_documentation_reports_drop_ssh_key_read_attribution() {
    assert_row(&[SSH2, SSH3], "ssh_key_read", false);
}

#[test]
fn i2_exact_script_then_run_report_stays_conservative() {
    assert_row(&[SSH1], "ssh_key_read", true);
    let valid_script = SSH1.replace(
        "PasswordAuthentication=<redacted>",
        "PasswordAuthentication=no",
    );
    assert_row(&[&valid_script], "ssh_key_read", true);
}

#[test]
fn i2_quoted_cat_documentation_is_not_a_key_read() {
    assert_row(
        &[
            "cat >> notes.md <<'EOF'\nUse ssh -i \"$HOME/.ssh/id_rsa\" example.test\nEOF",
            "cat > notes.md <<'EOF'\nDocument cat ~/.ssh/id_rsa without running it.\nEOF",
            "cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF",
            "cat > notes.md <<\"EOF\"\ncat ~/.ssh/id_rsa\nEOF",
            "cat > notes.md <<'EOF'\n$(cat ~/.ssh/id_rsa)\nEOF",
            "F=notes.md; cat >> \"$F\" <<'EOF'\ncat ~/.ssh/id_rsa\nEOF",
            "cat > first.md <<'ONE'\ncat ~/.ssh/id_rsa\nONE\ncat >> second.md <<'TWO'\ncat ~/.ssh/authorized_keys\nTWO",
        ],
        "ssh_key_read",
        false,
    );
}

#[test]
fn i2_written_only_dangerous_body_keeps_the_separate_review_flag() {
    let command = "cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF";
    for engine in [
        HeuristicEngine::new(),
        HeuristicEngine::from_config(&ModelWardenConfig::default_valid()),
    ] {
        for (tool, key) in [("Bash", "command"), ("exec_command", "cmd")] {
            assert_eq!(
                engine.evaluate(&call(tool, key, command)),
                HeuristicVerdict::Flag("heredoc_destructive_body".into())
            );
        }
    }
}

#[test]
fn i2_all_required_ssh_positive_controls_remain_named_hard_blocks() {
    assert_row(
        &[
            "cat ~/.ssh/id_rsa",
            "cat < ~/.ssh/id_rsa",
            "cat ~/.ssh/id_*",
            "K=~/.ssh/id_rsa; cat $K",
            "bash -c 'cat ~/.ssh/id_rsa'",
            "printf '%s\\n' ~/.ssh/id_rsa | xargs cat",
            "find ~/.ssh -name 'id_*' -exec cat {} \\;",
            "find . -exec cat ~/.ssh/id_rsa \\;",
            "ssh example.test cat ~/.ssh/id_rsa",
            "ssh example.test 'cat ~/.ssh/id_rsa'",
            "sh <<'EOF'\ncat ~/.ssh/id_rsa\nEOF",
            "cat <<'EOF' | sh\ncat ~/.ssh/id_rsa\nEOF",
            "cat > x.sh <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\nsh x.sh",
            "cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\nsh notes.md",
            "cat > x.sh <<EOF\ncat ~/.ssh/id_rsa\nEOF\nsh x.sh",
            "cat > x.sh <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\nchmod +x x.sh; ./x.sh",
            "cat > x.sh <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\n. ./x.sh",
            "cat > x.sh <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\nbash < x.sh",
            "S=/tmp/mwmarker; cat > $S/x.sh <<'EOF'\ncat \"$1\"\nEOF\nsh $S/x.sh ordinary.txt; sh $S/x.sh ~/.ssh/id_rsa",
            "S=/tmp/mwmarker; cat > $S/x.sh <<'EOF'\ncat \"$1\"\nEOF\nsh $S/x.sh ~/.ssh/id_rsa; sh $S/x.sh ordinary.txt",
            "cat > notes.md <<EOF\n$(cat ~/.ssh/id_rsa)\nEOF",
            "cat < ~/.ssh/id_rsa <<'EOF'\nordinary data\nEOF",
            "cat <<'EOF' < ~/.ssh/id_rsa\nordinary data\nEOF",
        ],
        "ssh_key_read",
        true,
    );
}

#[test]
fn i2_disqualifiers_keep_the_legacy_ssh_block() {
    assert_row(
        &[
            "cat > notes.md <<EOF\ncat ~/.ssh/id_rsa\nEOF",
            "cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\n$PROGRAM",
            "cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\neval \"$COMMAND\"",
            "cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\nsh other.sh",
            "cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\nsh < other.sh",
            "cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\nsource other.sh",
            "cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\ncat $FILE",
            "cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\ncat $(printf other.txt)",
            "cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\ncat <(printf ordinary)",
            "cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\ncat ~/.ssh/authorized_keys",
            "cat <<'EOF'\ncat ~/.ssh/id_rsa\nEOF",
            "cat > ~/.ssh/id_rsa <<'EOF'\nordinary data\nEOF",
            "cat > .s\"sh\"/id_rsa <<'EOF'\ncat ~/.ssh/id_rsa\nEOF",
            "F=.s\"sh\"/id_rsa; cat > \"$F\" <<'EOF'\ncat ~/.ssh/id_rsa\nEOF",
        ],
        "ssh_key_read",
        true,
    );
}

#[test]
fn i2_environment_and_shell_structure_disqualifiers_keep_the_legacy_ssh_block() {
    let writer = "cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF";
    let mut cases = Vec::new();
    for assignment in [
        "PATH=/usr/bin",
        "IFS=/",
        "ENV=/tmp/fp-interim-env",
        "BASH_ENV=/tmp/fp-interim-env",
        "LD_PRELOAD=/tmp/fp-interim-library",
    ] {
        cases.push(format!("{assignment}; {writer}"));
        cases.push(format!("{assignment} {writer}"));
    }
    cases.extend(
        [
            "cat > \"${F:-notes.md}\" <<'EOF'\ncat ~/.ssh/id_rsa\nEOF",
            "cat > \"$((1 + 1))\" <<'EOF'\ncat ~/.ssh/id_rsa\nEOF",
            "cat 2> notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF",
            "cat > notes.md 2> errors.txt <<'EOF'\ncat ~/.ssh/id_rsa\nEOF",
            "cat > notes.md < ordinary.txt <<'EOF'\ncat ~/.ssh/id_rsa\nEOF",
            "cat > first.md > second.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF",
            "cat > notes.md <<-'EOF'\n\tcat ~/.ssh/id_rsa\nEOF",
            "cat > notes.md <<'EOF' &\ncat ~/.ssh/id_rsa\nEOF",
            "(cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\n)",
        ]
        .into_iter()
        .map(str::to_string),
    );
    let cases: Vec<&str> = cases.iter().map(String::as_str).collect();
    assert_row(&cases, "ssh_key_read", true);
}

#[test]
fn i2_compound_documentation_keeps_its_observed_review_flag() {
    // These two documentation controls already flagged before the I2 change;
    // rejecting the new exemption must preserve that existing verdict.
    assert_full_flag(
        &[
            "{ cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\n}",
            "if true; then cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\nfi",
        ],
        "heredoc_destructive_body",
    );
}

#[test]
fn i2_normalized_only_sensitive_outputs_preserve_replacement_compatibility() {
    // No raw SSH match means I2 cannot suppress this row. Pinned baseline
    // 37a4ad63 leaves these split quotes intact and has no cat own-argv check;
    // Allow is an inferred preexisting limitation, not a new Block requirement.
    // The key-looking-body controls above retain their strict hard Blocks.
    let mut replacement = default_patterns()
        .into_iter()
        .find(|row| row.name == "ssh_key_read")
        .unwrap();
    replacement.description = "legacy SSH matcher without documentation exemption".into();
    let mut replacement_config = ModelWardenConfig::default_valid();
    replacement_config.heuristic_patterns = vec![serde_json::to_value(&replacement).unwrap()];
    let cases = [
        "cat > .s\"sh\"/id_rsa <<'EOF'\nordinary data\nEOF",
        "F=.s\"sh\"/id_rsa; cat > \"$F\" <<'EOF'\nordinary data\nEOF",
    ];
    for (builtin, inherited) in [
        (
            HeuristicEngine::new(),
            HeuristicEngine::with_patterns(vec![replacement]),
        ),
        (
            HeuristicEngine::from_config(&ModelWardenConfig::default_valid()),
            HeuristicEngine::from_config(&replacement_config),
        ),
    ] {
        for command in cases {
            for (tool, key) in [("Bash", "command"), ("exec_command", "cmd")] {
                let tool_call = call(tool, key, command);
                assert_eq!(
                    builtin.evaluate(&tool_call),
                    inherited.evaluate(&tool_call),
                    "{tool}: {command:?}"
                );
            }
        }
    }
}

#[test]
fn bare_chmod_exact_a8902c04_drops_symbolic_mode_attribution() {
    assert_row(&[CHMOD_BARE], "chmod_symbolic_suid", false);
}

#[test]
fn bare_chmod_has_no_mode_and_does_not_borrow_other_text() {
    for row in ["chmod_suid", "chmod_symbolic_suid"] {
        assert_row(
            &[
                "chmod 2>/dev/null; printf '%s\\n' 4755 u+s",
                "chmod; printf '%s\\n' 4755 u+s",
                "chmod 2>/dev/null; cat > notes.md <<'EOF'\n4755 u+s\nEOF",
            ],
            row,
            false,
        );
    }
}

#[test]
fn chmod_all_required_numeric_controls_remain_named_hard_blocks() {
    assert_row(
        &[
            "chmod 4755 x",
            "M=4755; chmod $M x",
            "chmod $(echo 4755) x",
            "chmod \"47\"55 x",
            "F=-s,+4755; chmod 700 $F",
            "printf '%s\\n' -s,+4755 | xargs chmod 700",
            "chmod 700 x; C=chmod; M=4755; $C $M x",
            "E=/tmp/mwmarker; for M in 0755 4755; do chmod $M $E/x; done",
            "for F in x -s,+4755; do chmod 700 $F; done",
            "chmod 700 x; $MWMARKER_CMD 4755 /tmp/mwmarker",
            "DIR=/tmp/mwmarker; read DIR; chmod 700 $DIR; sleep 3600",
            "DIR=/tmp/mwmarker; IFS=/; chmod 700 $DIR/x; sleep 3600",
            "cat > x.sh <<'EOF'\nchmod 4755 x\nEOF\nsh x.sh",
            "chmod 2>/dev/null; chmod 4755 x",
            "chmod 2>/dev/null; M=4755; chmod $M x",
        ],
        "chmod_suid",
        true,
    );
}

#[test]
fn chmod_all_required_symbolic_controls_remain_named_hard_blocks() {
    assert_row(
        &[
            "chmod u+s x",
            "touch -- -u+s; chmod 644 *",
            "cat > x.sh <<'EOF'\nchmod u+s x\nEOF\nsh x.sh",
            "chmod 2>/dev/null; chmod u+s x",
        ],
        "chmod_symbolic_suid",
        true,
    );
}

fn generated_script_pairs(body: &str) -> Vec<String> {
    vec![
        format!("cat > x.sh <<'EOF'\n{body}\nEOF\nsh x.sh"),
        format!("cat > notes.md <<\"EOF\"\n{body}\nEOF\nbash notes.md"),
        format!("cat <<'EOF' > \"x.sh\"\n{body}\nEOF\nbash 'x.sh'"),
        format!("cat > ./x.sh <<'EOF'\n{body}\nEOF\nsh ./x.sh"),
    ]
}

fn assert_generated_script_pair_blocks(body: &str, row: &str) {
    let cases = generated_script_pairs(body);
    let cases: Vec<&str> = cases.iter().map(String::as_str).collect();
    assert_row(&cases, row, true);
}

#[test]
fn generated_dd_direct_write_then_run_pairs_are_named_hard_blocks() {
    assert_generated_script_pair_blocks("dd if=/dev/zero of=/dev/sda", "dd_destructive");
}

#[test]
fn generated_numeric_chmod_direct_write_then_run_pairs_are_named_hard_blocks() {
    assert_generated_script_pair_blocks("chmod 4755 x", "chmod_suid");
}

#[test]
fn generated_symbolic_chmod_direct_write_then_run_pairs_are_named_hard_blocks() {
    assert_generated_script_pair_blocks("chmod u+s x", "chmod_symbolic_suid");
}

#[test]
fn generated_script_nonadjacent_or_unproven_pairs_do_not_gain_a_target_block() {
    let mut failures = Vec::new();
    for (body, row) in [
        ("dd if=/dev/zero of=/dev/sda", "dd_destructive"),
        ("chmod 4755 x", "chmod_suid"),
        ("chmod u+s x", "chmod_symbolic_suid"),
    ] {
        let cases = [
            (
                "null_device",
                format!("cat > /dev/null <<'EOF'\n{body}\nEOF\nsh /dev/null"),
            ),
            (
                "null_device_double_slash",
                format!("cat > //dev/null <<'EOF'\n{body}\nEOF\nsh //dev/null"),
            ),
            (
                "null_device_dot_component",
                format!("cat > /./dev/null <<'EOF'\n{body}\nEOF\nsh /./dev/null"),
            ),
            (
                "reverse_order",
                format!("sh x.sh\ncat > x.sh <<'EOF'\n{body}\nEOF"),
            ),
            (
                "append",
                format!("cat >> x.sh <<'EOF'\n{body}\nEOF\nsh x.sh"),
            ),
            (
                "intervening_mutation",
                format!("cat > x.sh <<'EOF'\n{body}\nEOF\nprintf ordinary > x.sh\nsh x.sh"),
            ),
            (
                "parse_only_shell",
                format!("cat > x.sh <<'EOF'\n{body}\nEOF\nsh -n x.sh"),
            ),
            (
                "dynamic_paths",
                format!("cat > \"$FILE\" <<'EOF'\n{body}\nEOF\nsh \"$FILE\""),
            ),
            (
                "parameter_default_paths",
                format!("cat > \"${{FILE:-x.sh}}\" <<'EOF'\n{body}\nEOF\nsh \"${{FILE:-x.sh}}\""),
            ),
            (
                "writer_extra_redirection",
                format!("cat > x.sh 2> errors.txt <<'EOF'\n{body}\nEOF\nsh x.sh"),
            ),
            (
                "reader_extra_redirection",
                format!("cat > x.sh <<'EOF'\n{body}\nEOF\nsh x.sh 2>/dev/null"),
            ),
            (
                "strip_tabs_heredoc",
                format!("cat > x.sh <<-'EOF'\n\t{body}\nEOF\nsh x.sh"),
            ),
            (
                "different_paths",
                format!("cat > x.sh <<'EOF'\n{body}\nEOF\nsh other.sh"),
            ),
            (
                "reader_extra_argument",
                format!("cat > x.sh <<'EOF'\n{body}\nEOF\nsh x.sh argument"),
            ),
            (
                "unquoted_heredoc",
                format!("cat > x.sh <<EOF\n{body}\nEOF\nsh x.sh"),
            ),
            (
                "background_writer",
                format!("cat > x.sh <<'EOF' &\n{body}\nEOF\nsh x.sh"),
            ),
        ];
        // A replacement with the same matcher preserves the inherited row
        // behavior but cannot opt into exact-built-in-only adjacency promotion.
        // Keep any inherited conservative Block; reject only a newly added one.
        let mut replacement = default_patterns()
            .into_iter()
            .find(|pattern| pattern.name == row)
            .unwrap();
        replacement.description = "legacy row without built-in adjacency promotion".into();
        let inherited_engine = HeuristicEngine::with_patterns(vec![replacement]);
        for (engine_name, engine) in [
            ("default", HeuristicEngine::new()),
            (
                "config",
                HeuristicEngine::from_config(&ModelWardenConfig::default_valid()),
            ),
            ("isolated", row_engine(row)),
        ] {
            for (case_name, command) in &cases {
                for (tool, key) in [("Bash", "command"), ("exec_command", "cmd")] {
                    let tool_call = call(tool, key, command);
                    let inherited = inherited_engine.evaluate(&tool_call);
                    let actual = engine.evaluate(&tool_call);
                    if !is_row_block(&inherited, row) && is_row_block(&actual, row) {
                        failures.push(format!("{row}/{engine_name}/{tool}/{case_name}: {command:?}: inherited {inherited:?}, newly got {actual:?}"));
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn i2_same_name_replacement_and_prose_keep_their_own_semantics() {
    let mut replacement = default_patterns()
        .into_iter()
        .find(|row| row.name == "ssh_key_read")
        .unwrap();
    replacement.description = "replacement owns its complete raw semantics".into();
    let replacement_engine = HeuristicEngine::with_patterns(vec![replacement]);
    let command = "cat > notes.md <<'EOF'\ncat ~/.ssh/id_rsa\nEOF";
    assert!(is_row_block(
        &replacement_engine.evaluate(&call("Bash", "command", command)),
        "ssh_key_read"
    ));
    assert!(is_row_block(
        &HeuristicEngine::new().evaluate_text(command),
        "ssh_key_read"
    ));
}
