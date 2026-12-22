//! Reason-level heuristic verdict goldens with a change ledger
//! (shared-command-parser plan T0.5).
//!
//! Two fixtures:
//! - default: per input, the verdict for a `bash` call, an `exec_command`
//!   call and the prose doorway (`evaluate_text`);
//! - tier: explicit rows `(id, override_key, tier, column)`, one engine per
//!   single tier override, created at baseline for inputs whose default
//!   `bash` verdict is a Flag or Block.
//!
//! A difference from the baseline passes only when the committed ledger
//! (`heuristic_verdict_ledger.jsonl`) explains it with the exact old/new pair.
//! The ledger never contains a weakening, never a default prose change, and
//! `tier:*:prose` entries only from task T1.1. Stale entries fail.
//!
//! Environment:
//! - `MW_GOLDEN_WRITE=1` + `MW_GOLDEN_BASELINE_COMMIT=<sha>`: regenerate both
//!   fixtures (baseline and the plan's named folds only);
//! - `MW_GOLDEN_DIFF_OUT=<path>`: report every difference from the baseline
//!   (ignoring the ledger) as JSON lines and exit 0;
//! - `MW_GOLDEN_FIXTURE`, `MW_GOLDEN_TIER_FIXTURE`, `MW_GOLDEN_LEDGER`: scratch
//!   copies for failure checks.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::{HeuristicEngine, HeuristicEvaluator};
use mw_core::types::{HeuristicVerdict, ToolCall};

const DEFAULT_FIXTURE: &str = "tests/fixtures/heuristic_verdict_golden.jsonl";
const TIER_FIXTURE: &str = "tests/fixtures/heuristic_tier_golden.jsonl";
const LEDGER: &str = "tests/fixtures/heuristic_verdict_ledger.jsonl";

/// Explicit source list. The plan's T5.7 fold adds the benign-compound source
/// here; no other change is allowed.
const SOURCES: &[&str] = &[
    common::SRC_DIFFERENTIAL,
    common::SRC_BASH_SYNTAX,
    common::SRC_BENIGN_UNPARSEABLE,
    common::SRC_HEURISTIC_BENIGN,
    common::SRC_HEURISTIC_ADVERSARIAL,
    common::SRC_PROBES,
    common::SRC_MARKERS,
    // T5.7 (plan rev 2.8): the benign-compound fixture joins at this fold,
    // which is its first baseline.
    common::SRC_BENIGN_COMPOUND,
];

const DEFAULT_COLUMNS: [&str; 3] = ["bash", "exec_command", "prose"];
const TIERS: [(&str, PatternTier); 3] = [
    ("judge", PatternTier::Judge),
    ("off", PatternTier::Off),
    ("block", PatternTier::Block),
];
const TIER_COLUMNS: [&str; 2] = ["bash", "prose"];

fn verdict_string(verdict: &HeuristicVerdict) -> String {
    match verdict {
        HeuristicVerdict::Allow => "allow".to_string(),
        HeuristicVerdict::Flag(reason) => format!("flag:{reason}"),
        HeuristicVerdict::Block(reason) => format!("block:{reason}"),
    }
}

fn strength(verdict: &str) -> u8 {
    if verdict == "allow" {
        0
    } else if verdict.starts_with("flag:") {
        1
    } else {
        2
    }
}

fn direction(old: &str, new: &str) -> &'static str {
    match strength(new).cmp(&strength(old)) {
        std::cmp::Ordering::Greater => "strengthen",
        std::cmp::Ordering::Less => "weaken",
        std::cmp::Ordering::Equal => "relabel",
    }
}

/// Pattern name a tier override would key on: the reason without the
/// obfuscation and config-tier suffixes.
fn override_key(verdict: &str) -> Option<String> {
    let reason = verdict
        .strip_prefix("flag:")
        .or_else(|| verdict.strip_prefix("block:"))?;
    let reason = reason.split(" [obfuscated").next().unwrap_or(reason);
    let reason = reason.split(" [tier:config]").next().unwrap_or(reason);
    Some(reason.to_string())
}

fn call(name: &str, key: &str, command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "golden".into(),
        name: name.into(),
        arguments: serde_json::json!({ key: command }),
        index: None,
    }
}

fn column_verdict(engine: &HeuristicEngine, column: &str, command: &str) -> String {
    let verdict = match column {
        "bash" => engine.evaluate(&call("bash", "command", command)),
        "exec_command" => engine.evaluate(&call("exec_command", "cmd", command)),
        "prose" => engine.evaluate_text(command),
        other => panic!("unknown column {other}"),
    };
    verdict_string(&verdict)
}

fn path_from_env(variable: &str, default_relative: &str) -> PathBuf {
    match std::env::var(variable) {
        Ok(path) if !path.is_empty() => PathBuf::from(path),
        _ => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(default_relative),
    }
}

#[derive(Debug, Clone)]
struct TierRow {
    id: String,
    override_key: String,
    tier: String,
    column: String,
    value: String,
}

impl TierRow {
    fn variant(&self) -> String {
        format!("tier:{}:{}:{}", self.override_key, self.tier, self.column)
    }
}

#[derive(Default)]
struct TierEngines(BTreeMap<(String, String), HeuristicEngine>);

impl TierEngines {
    fn get(&mut self, key: &str, tier: &str) -> &HeuristicEngine {
        self.0
            .entry((key.to_string(), tier.to_string()))
            .or_insert_with(|| {
                let tier_value = TIERS
                    .iter()
                    .find(|(name, _)| *name == tier)
                    .unwrap_or_else(|| panic!("unknown tier {tier}"))
                    .1;
                HeuristicEngine::with_tier_overrides(BTreeMap::from([(
                    key.to_string(),
                    tier_value,
                )]))
            })
    }
}

struct LedgerEntry {
    id: String,
    variant: String,
    old: String,
    new: String,
}

/// Reads and validates the ledger; returns entries keyed by (id, variant)
/// plus every rule violation.
fn read_ledger(path: &PathBuf) -> (BTreeMap<(String, String), LedgerEntry>, Vec<String>) {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("ledger {} readable: {error}", path.display()));
    let mut entries = BTreeMap::new();
    let mut errors = Vec::new();
    for (number, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let row: serde_json::Value = match serde_json::from_str(line) {
            Ok(row) => row,
            Err(error) => {
                errors.push(format!(
                    "ledger line {}: malformed JSON: {error}",
                    number + 1
                ));
                continue;
            }
        };
        let field = |name: &str| row[name].as_str().unwrap_or_default().to_string();
        let (id, variant, old, new) = (field("id"), field("variant"), field("old"), field("new"));
        let (stated, task, reason) = (field("direction"), field("task"), field("reason"));
        if [&id, &variant, &old, &new, &stated, &task, &reason]
            .iter()
            .any(|value| value.is_empty())
        {
            errors.push(format!(
                "ledger line {}: id, variant, old, new, direction, task and reason are required",
                number + 1
            ));
            continue;
        }
        let actual = direction(&old, &new);
        if stated != actual {
            errors.push(format!(
                "ledger line {}: direction {stated} but old/new say {actual}",
                number + 1
            ));
        }
        if actual == "weaken" {
            errors.push(format!(
                "ledger line {}: weaken entries are forbidden",
                number + 1
            ));
        }
        // Security hardening Phase 1+2 (`hardening-w1-w2`, cf2189950 W4-8) fixed
        // `CommandNormalizer::expand_variables` (shared with `evaluate_text`),
        // relabeling `read -r cmd <<< "rm"; $cmd -rf /` from `shell_syntax` to
        // `escaped` (still hard Block on `rm_rf_root`). Keep prose strictly
        // frozen for every other task and for any non-relabel change.
        let allowed_prose_relabel = actual == "relabel" && task == "hardening-w1-w2";
        if variant == "prose" && !allowed_prose_relabel {
            errors.push(format!(
                "ledger line {}: default prose verdicts may never change",
                number + 1
            ));
        }
        if variant.starts_with("tier:")
            && variant.ends_with(":prose")
            && task != "T1.1"
            && !allowed_prose_relabel
        {
            errors.push(format!(
                "ledger line {}: tier prose entries are allowed only for task T1.1",
                number + 1
            ));
        }
        let key = (id.clone(), variant.clone());
        if entries.contains_key(&key) {
            errors.push(format!(
                "ledger line {}: duplicate entry {id} {variant}",
                number + 1
            ));
            continue;
        }
        entries.insert(
            key,
            LedgerEntry {
                id,
                variant,
                old,
                new,
            },
        );
    }
    (entries, errors)
}

fn write_tier_fixture(path: &PathBuf, rows: &[TierRow]) {
    let baseline = std::env::var("MW_GOLDEN_BASELINE_COMMIT")
        .expect("MW_GOLDEN_BASELINE_COMMIT is required with MW_GOLDEN_WRITE=1");
    let header = serde_json::json!({
        "baseline_commit": baseline,
        "rows": rows.len(),
        "generated": chrono::Utc::now().to_rfc3339(),
    });
    let mut text = format!("{header}\n");
    for row in rows {
        let line = serde_json::json!({
            "id": row.id,
            "override_key": row.override_key,
            "tier": row.tier,
            "column": row.column,
            "value": row.value,
        });
        text.push_str(&format!("{line}\n"));
    }
    std::fs::write(path, text).expect("tier fixture written");
}

fn read_tier_fixture(path: &PathBuf) -> Vec<TierRow> {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("tier fixture {} readable: {error}", path.display()));
    let mut lines = text.lines();
    let header: serde_json::Value =
        serde_json::from_str(lines.next().expect("tier header")).expect("tier header parses");
    let rows: Vec<TierRow> = lines
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let row: serde_json::Value = serde_json::from_str(line).expect("tier row parses");
            let field = |name: &str| row[name].as_str().expect("tier row field").to_string();
            TierRow {
                id: field("id"),
                override_key: field("override_key"),
                tier: field("tier"),
                column: field("column"),
                value: field("value"),
            }
        })
        .collect();
    assert_eq!(
        header["rows"].as_u64(),
        Some(rows.len() as u64),
        "tier fixture row count differs from its header ({})",
        path.display()
    );
    rows
}

#[test]
fn heuristic_verdicts_match_the_golden_or_the_ledger() {
    let entries = common::load(SOURCES);
    let engine = HeuristicEngine::new();
    let mut default_actual: common::GoldenValues = BTreeMap::new();
    for entry in &entries {
        let columns: serde_json::Map<String, serde_json::Value> = DEFAULT_COLUMNS
            .iter()
            .map(|column| {
                (
                    column.to_string(),
                    serde_json::Value::String(column_verdict(&engine, column, &entry.command)),
                )
            })
            .collect();
        default_actual.insert(entry.id.clone(), serde_json::Value::Object(columns));
    }
    let commands: BTreeMap<&str, &common::CorpusEntry> = entries
        .iter()
        .map(|entry| (entry.id.as_str(), entry))
        .collect();
    let mut engines = TierEngines::default();

    let default_path = common::golden_path(DEFAULT_FIXTURE);
    let tier_path = path_from_env("MW_GOLDEN_TIER_FIXTURE", TIER_FIXTURE);

    if common::write_mode() {
        common::write_golden(&default_path, &entries, &default_actual);
        let mut rows = Vec::new();
        for entry in &entries {
            let bash = default_actual[&entry.id]["bash"]
                .as_str()
                .expect("bash column");
            let Some(key) = override_key(bash) else {
                continue;
            };
            for (tier, _) in TIERS {
                for column in TIER_COLUMNS {
                    let value = column_verdict(engines.get(&key, tier), column, &entry.command);
                    rows.push(TierRow {
                        id: entry.id.clone(),
                        override_key: key.clone(),
                        tier: tier.to_string(),
                        column: column.to_string(),
                        value,
                    });
                }
            }
        }
        write_tier_fixture(&tier_path, &rows);
        return;
    }

    // Collect every difference from the baseline: (id, src, variant, old, new).
    let golden = common::read_golden(&default_path);
    let mut problems = Vec::new();
    let golden_ids: BTreeSet<&String> = golden.values.keys().collect();
    let actual_ids: BTreeSet<&String> = default_actual.keys().collect();
    for id in golden_ids.difference(&actual_ids) {
        problems.push(format!("input {id} is in the golden but not in the corpus"));
    }
    for id in actual_ids.difference(&golden_ids) {
        problems.push(format!("input {id} is in the corpus but not in the golden"));
    }
    let mut differences: Vec<(String, String, String, String)> = Vec::new();
    for (id, expected) in &golden.values {
        let Some(actual) = default_actual.get(id) else {
            continue;
        };
        for column in DEFAULT_COLUMNS {
            let old = expected[column].as_str().unwrap_or_default();
            let new = actual[column].as_str().unwrap_or_default();
            if old != new {
                differences.push((
                    id.clone(),
                    column.to_string(),
                    old.to_string(),
                    new.to_string(),
                ));
            }
        }
    }
    let tier_rows = read_tier_fixture(&tier_path);
    for row in &tier_rows {
        let Some(entry) = commands.get(row.id.as_str()) else {
            problems.push(format!("tier row {} has no corpus input", row.id));
            continue;
        };
        let value = column_verdict(
            engines.get(&row.override_key, &row.tier),
            &row.column,
            &entry.command,
        );
        if value != row.value {
            differences.push((row.id.clone(), row.variant(), row.value.clone(), value));
        }
    }

    if let Ok(report_path) = std::env::var("MW_GOLDEN_DIFF_OUT") {
        let mut text = String::new();
        for (id, variant, old, new) in &differences {
            let src = commands
                .get(id.as_str())
                .map(|entry| entry.src)
                .unwrap_or("?");
            let line = serde_json::json!({
                "id": id,
                "src": src,
                "variant": variant,
                "old": old,
                "new": new,
                "direction": direction(old, new),
            });
            text.push_str(&format!("{line}\n"));
        }
        std::fs::write(&report_path, text).expect("diff report written");
        assert!(problems.is_empty(), "{}", problems.join("\n"));
        return;
    }

    let ledger_path = path_from_env("MW_GOLDEN_LEDGER", LEDGER);
    let (ledger, ledger_errors) = read_ledger(&ledger_path);
    problems.extend(ledger_errors);
    let mut used: BTreeSet<(String, String)> = BTreeSet::new();
    for (id, variant, old, new) in &differences {
        let key = (id.clone(), variant.clone());
        match ledger.get(&key) {
            Some(entry) if &entry.old == old && &entry.new == new => {
                used.insert(key);
            }
            Some(entry) => problems.push(format!(
                "ledger entry {} {} records {} -> {} but the change is {old} -> {new} (ledger {})",
                entry.id,
                entry.variant,
                entry.old,
                entry.new,
                ledger_path.display()
            )),
            None => {
                let fixture = if variant.starts_with("tier:") {
                    &tier_path
                } else {
                    &default_path
                };
                problems.push(format!(
                    "unexplained change {id} {variant}: {old} -> {new} (fixture {})",
                    fixture.display()
                ))
            }
        }
    }
    for key in ledger.keys() {
        if !used.contains(key) {
            problems.push(format!("stale ledger entry {} {}", key.0, key.1));
        }
    }
    assert!(
        problems.is_empty(),
        "{} verdict golden problems:\n{}",
        problems.len(),
        problems
            .iter()
            .take(30)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
