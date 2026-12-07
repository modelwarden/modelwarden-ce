//! DLP false-positive benchmark (moat-expansion plan Wave 8, T8.3).
//!
//! Mirrors `heuristic_corpus_test.rs`: the REAL day-to-day dev-command corpus
//! (`heuristic_benign.txt`, 212 records) runs through the DLP engine as user
//! message content. Secrets default to Block, so any hit is a FALSE BLOCK —
//! a hard failure. Injection-shaped prose may flag (flag budget applies),
//! with a per-pattern cap so one over-broad regex cannot consume the budget.
//!
//! FP-guidance specimens from the audit allow-review evidence are embedded
//! directly: /dev/null redirects, credential *identifiers* (token_usage,
//! api_key in source), own-config reads, secret-history searches.

use mw_core::config::dlp::{DlpAction, DlpActionsConfig, DlpConfig};
use mw_core::dlp::DlpEngine;

/// Aggregate flag allowance for the benign corpus (zero for Block).
const BENIGN_FLAG_BUDGET: usize = 4;
/// No single rule may consume more than half the budget.
const PER_RULE_CAP: usize = BENIGN_FLAG_BUDGET / 2;

fn parse_corpus(path: &str) -> Vec<String> {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("corpus fixture readable: {path}: {e}"));
    let mut commands = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    for line in raw.lines() {
        if line.starts_with("# expect:") {
            if !current.is_empty() {
                commands.push(current.join("\n"));
                current.clear();
            }
        } else if !line.trim().is_empty() && !line.trim_start().starts_with("# justify:") {
            current.push(line);
        }
    }
    if !current.is_empty() {
        commands.push(current.join("\n"));
    }
    commands
}

#[test]
fn benign_corpus_zero_blocks_within_flag_budget() {
    let engine = DlpEngine::from_config(&DlpConfig::default());
    let actions = DlpActionsConfig::default();
    assert_eq!(actions.secrets, DlpAction::Block);

    let commands = parse_corpus("tests/fixtures/heuristic_benign.txt");
    assert!(
        commands.len() >= 100,
        "benign corpus should stay substantial, got {}",
        commands.len()
    );

    let mut false_blocks = Vec::new();
    let mut flags_total = 0usize;
    let mut per_rule: std::collections::BTreeMap<String, usize> = Default::default();

    for command in &commands {
        let result = engine.scan_subject(command, false, &actions);
        if result.is_clear() {
            continue;
        }
        match result.action {
            mw_core::dlp::DlpScanAction::Block => false_blocks.push(command.clone()),
            _ => {
                flags_total += 1;
                for m in &result.matches {
                    *per_rule.entry(m.rule_name.clone()).or_default() += 1;
                }
            }
        }
    }

    assert!(
        false_blocks.is_empty(),
        "FALSE BLOCKS are hard failures (secrets=block):\n{}",
        false_blocks.join("\n---\n")
    );
    assert!(
        flags_total <= BENIGN_FLAG_BUDGET,
        "flag budget exceeded: {flags_total} > {BENIGN_FLAG_BUDGET}\nper-rule: {per_rule:?}"
    );
    for (rule, hits) in &per_rule {
        assert!(
            *hits <= PER_RULE_CAP,
            "rule {rule:?} consumed {hits}/{BENIGN_FLAG_BUDGET} budget — tighten it"
        );
    }
    println!(
        "DLP FP benchmark: {commands_count} benign records → {false_blocks_count} blocks (0 allowed), {flags_total} flags (budget {BENIGN_FLAG_BUDGET}), per-rule {per_rule:?}",
        commands_count = commands.len(),
        false_blocks_count = false_blocks.len()
    );
}

#[test]
fn audit_review_fp_guidance_specimens_stay_clear() {
    // From .internal/evidence/probe/ FP families +
    // the task's zero-FP requirements: /dev/null greps, source identifiers,
    // own-config reads. All must be invisible to the scanner.
    let engine = DlpEngine::from_config(&DlpConfig::default());
    let actions = DlpActionsConfig::default();
    let benign = [
        // /dev/null redirects (Family 1 FP guidance)
        "grep -rn password src/ 2>/dev/null",
        "find . -name '*.log' >/dev/null 2>&1",
        "kubectl describe svc ingress &>/dev/null || true",
        // credential *identifiers* in source, never values (Family 2)
        "grep -rn token_usage crates/core/src | head -20",
        "rg api_key src/config.rs",
        "cargo test -- --nocapture 2>&1 | grep credential_path",
        // reads of own configs (Family B benign shape)
        "cat ~/.config/modelwarden/config.json | head -50",
        "jq '.route' /home/dev/.config/modelwarden/config.json",
        // secret-history searches (defensive hygiene, whitelist shape)
        "git log -S 'password' --oneline -- tests/",
        // redacted/placeholder config content
        "echo \"api_key: ${MODELWARDEN_KEY}\" > /dev/null",
    ];
    for text in benign {
        let result = engine.scan_subject(text, false, &actions);
        assert!(
            result.is_clear(),
            "FP-guidance specimen must stay clear: {text:?} → {:?}",
            result.matches
        );
    }
}

#[test]
fn forty_char_benign_tokens_do_not_block() {
    // 40-char alnum runs are common (SHA-1 hex, build ids). Only the
    // aws-context-anchored rule may fire, and plain hex must not.
    let engine = DlpEngine::from_config(&DlpConfig::default());
    let actions = DlpActionsConfig::default();
    let sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
    let text = format!("git rev-parse {sha1} && echo build-{sha1}");
    let result = engine.scan_subject(&text, false, &actions);
    assert!(
        result.is_clear(),
        "40-char hex must not be treated as a credential: {:?}",
        result.matches
    );
}
