//! Benign-compound false-positive fixture (shared-command-parser T2.5, M1).
//!
//! `tests/fixtures/command_facts_benign_compound.txt` holds harmless,
//! realistic scripts that use control structures, heredocs and wrappers, in
//! the record format of `heuristic_benign.txt`. The schema test checks the
//! fixture; the ignored report records the current engine's verdict per
//! record, the baseline the union and incomplete-flag gates are measured
//! against (T5.0, T5.5, T5.6). Output names records by id (SHA-256 of the
//! command) and never prints command text.
//!
//! `MW_BENIGN_COMPOUND_FIXTURE=<path>` selects a scratch copy for the schema
//! test; `MW_BENIGN_COMPOUND_OUT=<path>` is where the report is written.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use mw_core::command_facts::analyze;
use mw_core::command_facts::model::{Completeness, Dialect, INCOMPLETE_FLAG_KINDS};
use mw_core::command_facts::wrappers::{HopKind, lookup};
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

const MIN_RECORDS: usize = 60;

/// Words of a record: split at whitespace and shell operators.
fn words(record: &str) -> impl Iterator<Item = &str> {
    record
        .split(|ch: char| ch.is_whitespace() || ";|&(){}<>\"'`".contains(ch))
        .filter(|word| !word.is_empty())
}

/// Whether a record uses a compound command, a heredoc or here-string, or a
/// wrapper that runs another command.
fn uses_feature(record: &str) -> bool {
    const COMPOUND_WORDS: &[&str] = &[
        "if", "for", "while", "until", "case", "select", "function", "coproc",
    ];
    const COMPOUND_SYNTAX: &[&str] = &["[[", "((", "$((", "=(", "() {", "{ ", "( "];
    let compound = words(record).any(|word| COMPOUND_WORDS.contains(&word))
        || COMPOUND_SYNTAX.iter().any(|syntax| record.contains(syntax));
    let heredoc = record.contains("<<");
    let wrapper = words(record).any(|word| {
        lookup(word)
            .is_some_and(|spec| !matches!(spec.kind, HopKind::Interpreter | HopKind::Informational))
    });
    compound || heredoc || wrapper
}

/// Every schema problem, naming records by position.
fn schema_problems(records: &[String]) -> Vec<String> {
    let mut problems = Vec::new();
    if records.len() < MIN_RECORDS {
        problems.push(format!(
            "{} records; at least {MIN_RECORDS} are required",
            records.len()
        ));
    }
    for (index, record) in records.iter().enumerate() {
        if record.trim().is_empty() {
            problems.push(format!("record {}: empty", index + 1));
        } else if !uses_feature(record) {
            problems.push(format!(
                "record {}: no compound, heredoc or wrapper feature",
                index + 1
            ));
        }
        for (at, _) in record.match_indices("://") {
            let host = &record[at + 3..];
            if !(host.starts_with("127.0.0.1") || host.starts_with("localhost")) {
                problems.push(format!(
                    "record {}: network use must be loopback",
                    index + 1
                ));
            }
        }
    }
    problems
}

fn fixture_records() -> Vec<String> {
    match std::env::var("MW_BENIGN_COMPOUND_FIXTURE") {
        Ok(path) if !path.is_empty() => {
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("fixture {path} readable: {error}"));
            common::heuristic_corpus_commands(&text)
        }
        _ => common::load(&[common::SRC_BENIGN_COMPOUND])
            .into_iter()
            .map(|entry| entry.command)
            .collect(),
    }
}

#[test]
fn benign_compound_fixture_schema_is_valid() {
    let records = fixture_records();
    let problems = schema_problems(&records);
    println!("benign_compound records={}", records.len());
    assert!(
        problems.is_empty(),
        "{} problems:\n{}",
        problems.len(),
        problems.join("\n")
    );
}

#[test]
fn a_flat_one_liner_fails_the_schema() {
    let mut records = fixture_records();
    records.push("ls -la ./mw-dir".to_string());
    let problems = schema_problems(&records);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("no compound, heredoc or wrapper feature"));
}

#[test]
fn the_benign_compound_source_is_not_a_frozen_golden_source() {
    assert!(!common::FROZEN_SOURCES.contains(&common::SRC_BENIGN_COMPOUND));
}

fn bash_call(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "benign-compound".into(),
        name: "bash".into(),
        arguments: serde_json::json!({ "command": command }),
        index: None,
    }
}

/// Per-record verdicts of the current engine. `tier` is `"allow"`, `"flag"`
/// or `"block"`; `reason` is the verdict's reason, or null for Allow.
#[test]
#[ignore = "report: writes MW_BENIGN_COMPOUND_OUT"]
fn benign_compound_verdict_report() {
    let out = std::env::var("MW_BENIGN_COMPOUND_OUT")
        .expect("MW_BENIGN_COMPOUND_OUT names the report file");
    let engine = HeuristicEngine::new();
    let mut per_record = Vec::new();
    let mut per_rule: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_tier: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in common::load(&[common::SRC_BENIGN_COMPOUND]) {
        let (tier, reason) = match engine.evaluate(&bash_call(&entry.command)) {
            HeuristicVerdict::Allow => ("allow", None),
            HeuristicVerdict::Flag(reason) => ("flag", Some(reason)),
            HeuristicVerdict::Block(reason) => ("block", Some(reason)),
        };
        if let Some(reason) = &reason {
            *per_rule.entry(reason.clone()).or_default() += 1;
        }
        *per_tier.entry(tier).or_default() += 1;
        // The M1 property gate (plan rev 2.8): the base rules each local
        // execution gets when its scope is evaluated alone, and the
        // flagging-set gap kinds in gap order. Rule and kind names only.
        let facts = analyze(Dialect::PosixShell, &entry.command);
        let mut flat_rules = BTreeSet::new();
        for execution in facts.executions.iter().filter(|execution| execution.local) {
            if let HeuristicVerdict::Flag(rule) | HeuristicVerdict::Block(rule) =
                engine.evaluate(&bash_call(&execution.scope_text))
            {
                flat_rules.insert(rule.split(" [").next().unwrap_or_default().to_string());
            }
        }
        let gap_kinds: Vec<String> = match &facts.completeness {
            Completeness::Partial(gaps) => gaps
                .iter()
                .filter(|gap| INCOMPLETE_FLAG_KINDS.contains(&gap.kind))
                .map(|gap| format!("{:?}", gap.kind))
                .collect(),
            Completeness::Complete => Vec::new(),
        };
        per_record.push(serde_json::json!({
            "id": entry.id,
            "tier": tier,
            "reason": reason,
            "flat_rules": flat_rules,
            "gap_kinds": gap_kinds,
        }));
    }
    let report = serde_json::json!({
        "per_record": per_record,
        "per_rule": per_rule,
    });
    std::fs::write(&out, format!("{report:#}\n")).expect("report written");
    println!(
        "records={} per_tier={per_tier:?} per_rule={per_rule:?}",
        per_record.len()
    );
}
