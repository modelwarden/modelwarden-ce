//! Narrow positive controls accompanying the interim SSH documentation fix.
//! Shell strings are inert inputs; none are executed.

use mw_core::config::ModelWardenConfig;
use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::{HeuristicEngine, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};

const POSITIVES: &[&str] = &[
    "find ~/.ssh -name 'id_*' -exec cat {} \\;",
    "find /home/example/.ssh -name id_rsa -exec cat {} +",
    "find .ssh -name authorized_keys -exec cat {} \\;",
    "ssh example.test cat ~/.ssh/id_rsa",
    "ssh example.test 'cat ~/.ssh/id_rsa'",
    "ssh user@example.test 'cat /home/example/.ssh/id_ed25519'",
    "ssh example.test 'cat ordinary.txt' ~/.ssh/id_rsa",
];

fn calls(command: &str) -> [ToolCall; 2] {
    [("Bash", "command"), ("exec_command", "cmd")].map(|(name, key)| ToolCall {
        provider: "hook:claude-code".into(),
        call_id: "fp-positive-ssh".into(),
        name: name.into(),
        arguments: serde_json::json!({key: command}),
        index: None,
    })
}

fn is_ssh(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) | HeuristicVerdict::Flag(reason)
        if reason == "ssh_key_read" || reason.starts_with("ssh_key_read ["))
}

#[test]
fn narrow_find_and_remote_reads_are_named_hard_blocks() {
    let mut failures = Vec::new();
    for engine in [
        HeuristicEngine::new(),
        HeuristicEngine::from_config(&ModelWardenConfig::default_valid()),
    ] {
        for command in POSITIVES {
            for call in calls(command) {
                let verdict = engine.evaluate(&call);
                if !matches!(verdict, HeuristicVerdict::Block(_)) || !is_ssh(&verdict) {
                    failures.push(format!("{}: {command:?}: {verdict:?}", call.name));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn narrow_ssh_grammar_does_not_join_unrelated_words_or_output_paths() {
    let engine = HeuristicEngine::new();
    let mut failures = Vec::new();
    for command in [
        "find /tmp -name 'id_*' -exec cat {} \\;",
        "find ~/.ssh -name ordinary.txt -exec cat {} \\;",
        "find ~/.ssh -name 'id_*' -exec echo {} \\;",
        "find ~/.ssh -name 'id_*' ! -exec cat {} \\;",
        "find ~/.ssh -name 'id_*' -prune -exec cat {} \\;",
        "find ~/.ssh -name 'id_*' -exec cat --help {} \\;",
        "ssh example.test 'printf %s ~/.ssh/id_rsa'",
        "ssh example.test 'cat ordinary.txt; printf %s ~/.ssh/id_rsa'",
        "ssh example.test 'cat ordinary.txt # ~/.ssh/id_rsa'",
        "ssh example.test 'cat ordinary.txt > ~/.ssh/id_rsa'",
        "ssh example.test 'cat --help ~/.ssh/id_rsa'",
        "ssh example.test 'cat ordinary.txt' && printf '%s' ~/.ssh/id_rsa",
        // Reviewer review: the remote form is for private keys only. Reading a
        // server's authorized_keys (public keys) is routine administration.
        "ssh example.test cat ~/.ssh/authorized_keys",
        "ssh user@example.test 'cat ~/.ssh/authorized_keys'",
        "ssh example.test cat ~/.ssh/id_ed25519.pub",
    ] {
        for call in calls(command) {
            let verdict = engine.evaluate(&call);
            if is_ssh(&verdict) {
                failures.push(format!("{}: {command:?}: {verdict:?}", call.name));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn narrow_ssh_checks_do_not_reinterpret_same_name_custom_rows() {
    let default = default_patterns()
        .into_iter()
        .find(|pattern| pattern.name == "ssh_key_read")
        .unwrap();
    let mut description = default.clone();
    description.description.push_str(" (custom replacement)");
    let mut judge = default.clone();
    judge.enabled = "judge".into();
    let mut disabled = default;
    disabled.enabled = "false".into();
    let mut failures = Vec::new();
    for replacement in [description, judge, disabled] {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristic_patterns = vec![serde_json::to_value(&replacement).unwrap()];
        for engine in [
            HeuristicEngine::with_patterns(vec![replacement.clone()]),
            HeuristicEngine::from_config(&config),
        ] {
            for command in POSITIVES {
                for call in calls(command) {
                    let verdict = engine.evaluate(&call);
                    if is_ssh(&verdict) {
                        failures.push(format!("{}: {command:?}: {verdict:?}", call.name));
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn narrow_ssh_checks_obey_configured_tiers() {
    let mut failures = Vec::new();
    for (tier, expected) in [
        (
            PatternTier::Block,
            HeuristicVerdict::Block("ssh_key_read".into()),
        ),
        (
            PatternTier::Judge,
            HeuristicVerdict::Flag("ssh_key_read [tier:config]".into()),
        ),
        (PatternTier::Off, HeuristicVerdict::Allow),
    ] {
        let overrides = default_patterns()
            .into_iter()
            .map(|pattern| {
                let selected = if pattern.name == "ssh_key_read" {
                    tier
                } else {
                    PatternTier::Off
                };
                (pattern.name, selected)
            })
            .collect();
        let engine = HeuristicEngine::with_tier_overrides(overrides);
        for command in POSITIVES {
            for call in calls(command) {
                let verdict = engine.evaluate(&call);
                if verdict != expected {
                    failures.push(format!("{tier:?}/{}: {command:?}: {verdict:?}", call.name));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
