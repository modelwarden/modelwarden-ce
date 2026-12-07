//! Incomplete-rate and union projection over the in-repo corpora
//! (shared-command-parser T4.1). Aggregates only: the report names sources,
//! gap kinds and rule names, never command text.
//!
//! Per corpus source, over `PosixShell` inputs (all of them are analysed as
//! a `bash` tool's command):
//! - `total`, `partial_share`, `partial_by_kind`;
//! - `projected_incomplete_flags`: inputs the D7 rule would flag, i.e. the
//!   current verdict is `Allow` and the raw facts are `Partial` with a gap
//!   kind in the default flagging set; total and per kind;
//! - `projected_union_strengthenings`: per built-in rule, inputs whose verdict
//!   the D8 union would strengthen. Projection: an execution the legacy view
//!   does not see flat (found inside a compound, substitution, command
//!   string, script or behind a wrapper hop) is evaluated as if written flat
//!   (its `scope_text`); a stronger verdict than the input's is counted for
//!   that rule. Matches of rows with `allowed_dirs` where the execution has
//!   no literal operand are counted separately as conservative;
//! - `work_units_p50`/`work_units_p99`.
//!
//! `MW_FACTS_METRICS_OUT=<path>` is where the report is written.

mod common;

use std::collections::BTreeMap;

use mw_core::command_facts::{CommandFacts, Completeness, Dialect, ExecContext, GapKind, analyze};
use mw_core::heuristic::{HeuristicEngine, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

/// The D7 default flagging set (U3(b), decisions.md).
const FLAGGING_KINDS: &[GapKind] = &[
    GapKind::UnsupportedSyntax,
    GapKind::IncompleteWrapper,
    GapKind::UnresolvedCommandString,
    GapKind::UnknownStdinScript,
    GapKind::Malformed,
    GapKind::Budget,
];

fn tag(source: &str) -> &'static str {
    match source {
        common::SRC_HEURISTIC_BENIGN => "benign",
        common::SRC_HEURISTIC_ADVERSARIAL => "adversarial",
        common::SRC_DIFFERENTIAL => "differential",
        common::SRC_BENIGN_COMPOUND => "benign_compound",
        common::SRC_BASH_SYNTAX => "bash_syntax",
        common::SRC_BENIGN_UNPARSEABLE => "benign_unparseable",
        common::SRC_PROBES => "probes",
        common::SRC_MARKERS => "markers",
        other => panic!("unknown source {other}"),
    }
}

fn bash_call(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "facts-metrics".into(),
        name: "bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

fn strength(verdict: &HeuristicVerdict) -> u8 {
    match verdict {
        HeuristicVerdict::Allow => 0,
        HeuristicVerdict::Flag(_) => 1,
        HeuristicVerdict::Block(_) => 2,
    }
}

/// The rule name of a verdict reason, without suffixes.
fn rule(verdict: &HeuristicVerdict) -> Option<String> {
    let reason = match verdict {
        HeuristicVerdict::Allow => return None,
        HeuristicVerdict::Flag(reason) | HeuristicVerdict::Block(reason) => reason,
    };
    let reason = reason.split(" [").next().unwrap_or(reason);
    Some(reason.to_string())
}

fn gaps(facts: &CommandFacts) -> Vec<GapKind> {
    match &facts.completeness {
        Completeness::Complete => Vec::new(),
        Completeness::Partial(gaps) => gaps.iter().map(|gap| gap.kind).collect(),
    }
}

fn percentile(sorted: &[u64], quantile: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    sorted[((sorted.len() - 1) as f64 * quantile).round() as usize]
}

/// Aggregates for one source's inputs analysed as `dialect`.
fn source_metrics(
    commands: &[&str],
    dialect: &Dialect,
    engine: &HeuristicEngine,
    allowed_dirs_rules: &[String],
) -> Value {
    let mut total = 0usize;
    let mut partial = 0usize;
    let mut partial_by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut incomplete_by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut incomplete_total = 0usize;
    let mut union: BTreeMap<String, usize> = BTreeMap::new();
    let mut union_conservative: BTreeMap<String, usize> = BTreeMap::new();
    let mut work = Vec::new();
    for command in commands {
        let facts = analyze(dialect.clone(), command);
        if facts.dialect != Dialect::PosixShell {
            continue;
        }
        total += 1;
        work.push(facts.work_units);
        let kinds = gaps(&facts);
        if !kinds.is_empty() {
            partial += 1;
            let mut seen = kinds.clone();
            seen.sort_by_key(|kind| format!("{kind:?}"));
            seen.dedup();
            for kind in &seen {
                *partial_by_kind.entry(format!("{kind:?}")).or_default() += 1;
            }
        }
        let verdict = engine.evaluate(&bash_call(command));
        // D7: last resort, only on an Allow verdict, raw facts only.
        if verdict == HeuristicVerdict::Allow
            && let Some(first) = kinds.iter().find(|kind| FLAGGING_KINDS.contains(kind))
        {
            incomplete_total += 1;
            *incomplete_by_kind.entry(format!("{first:?}")).or_default() += 1;
        }
        // D8 projection: executions the legacy flat view does not see.
        let mut best: Option<(u8, String, bool)> = None;
        for execution in facts.executions.iter().filter(|execution| execution.local) {
            let flat = execution.context == [ExecContext::TopLevel]
                || execution.context == [ExecContext::TopLevel, ExecContext::PipelineStage];
            if flat && execution.via.is_empty() {
                continue;
            }
            let projected = engine.evaluate(&bash_call(&execution.scope_text));
            if strength(&projected) <= strength(&verdict) {
                continue;
            }
            let Some(name) = rule(&projected) else {
                continue;
            };
            let conservative = allowed_dirs_rules.contains(&name)
                && !execution
                    .argv
                    .iter()
                    .any(|arg| !arg.starts_with('-') && !arg.contains('$'));
            let candidate = (strength(&projected), name, conservative);
            if best.as_ref().is_none_or(|current| candidate.0 > current.0) {
                best = Some(candidate);
            }
        }
        if let Some((_, name, conservative)) = best {
            let bucket = if conservative {
                &mut union_conservative
            } else {
                &mut union
            };
            *bucket.entry(name).or_default() += 1;
        }
    }
    work.sort_unstable();
    json!({
        "total": total,
        "partial_share": if total == 0 { 0.0 } else { partial as f64 / total as f64 },
        "partial_by_kind": partial_by_kind,
        "projected_incomplete_flags": {
            "total": incomplete_total,
            "per_kind": incomplete_by_kind,
        },
        "projected_union_strengthenings": {
            "total": union.values().sum::<usize>(),
            "per_rule": union,
            "conservative_allowed_dirs": union_conservative,
        },
        "work_units_p50": percentile(&work, 0.50),
        "work_units_p99": percentile(&work, 0.99),
    })
}

fn allowed_dirs_rules() -> Vec<String> {
    default_patterns()
        .into_iter()
        .filter(|pattern| pattern.allowed_dirs.is_some())
        .map(|pattern| pattern.name)
        .collect()
}

#[test]
#[ignore = "report: writes MW_FACTS_METRICS_OUT"]
fn facts_metrics_report() {
    let out = std::env::var("MW_FACTS_METRICS_OUT").expect("MW_FACTS_METRICS_OUT");
    let engine = HeuristicEngine::new();
    let allowed_dirs = allowed_dirs_rules();
    let mut sources: Vec<&'static str> = common::FROZEN_SOURCES.to_vec();
    sources.push(common::SRC_BENIGN_COMPOUND);
    let mut report = serde_json::Map::new();
    for source in sources {
        // Each source on its own, so inputs shared between sources count
        // in every source that holds them.
        let entries = common::load(&[source]);
        let commands: Vec<&str> = entries.iter().map(|entry| entry.command.as_str()).collect();
        report.insert(
            tag(source).to_string(),
            source_metrics(&commands, &Dialect::PosixShell, &engine, &allowed_dirs),
        );
    }
    let report = Value::Object(report);
    std::fs::write(&out, format!("{report:#}\n")).expect("metrics written");
    for (source, metrics) in report.as_object().expect("object") {
        println!(
            "{source}: total={} partial_share={:.3} incomplete={} union={} conservative={}",
            metrics["total"],
            metrics["partial_share"].as_f64().unwrap_or_default(),
            metrics["projected_incomplete_flags"]["total"],
            metrics["projected_union_strengthenings"]["total"],
            metrics["projected_union_strengthenings"]["conservative_allowed_dirs"]
        );
    }
}

#[test]
fn a_non_shell_input_set_reports_no_shell_inputs() {
    let engine = HeuristicEngine::new();
    let commands = ["mwmarkercmd --go", "if true; then mwmarkertwo; fi"];
    for dialect in [
        Dialect::Prose,
        Dialect::PowerShell,
        Dialect::InterpreterSource("python".to_string()),
    ] {
        let metrics = source_metrics(&commands, &dialect, &engine, &[]);
        assert_eq!(metrics["total"], 0, "{dialect:?}");
        assert_eq!(metrics["projected_incomplete_flags"]["total"], 0);
        assert_eq!(metrics["projected_union_strengthenings"]["total"], 0);
    }
    let shell = source_metrics(&commands, &Dialect::PosixShell, &engine, &[]);
    assert_eq!(shell["total"], 2);
}
