//! Shared shell-command corpus and golden-file helpers for the
//! shared-command-parser plan (T0.3–T0.5).
//!
//! Each test binary uses only part of this module.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

pub const SRC_DIFFERENTIAL: &str = "differential";
pub const SRC_BASH_SYNTAX: &str = "bash_syntax";
pub const SRC_BENIGN_UNPARSEABLE: &str = "benign_unparseable";
pub const SRC_HEURISTIC_BENIGN: &str = "heuristic_benign";
pub const SRC_HEURISTIC_ADVERSARIAL: &str = "heuristic_adversarial";
pub const SRC_PROBES: &str = "probes";
pub const SRC_MARKERS: &str = "markers";
/// Harmless compound, heredoc and wrapper scripts (shared-command-parser
/// T2.5). Not a frozen source: the verdict golden adds it only at the T5.7
/// fold.
pub const SRC_BENIGN_COMPOUND: &str = "benign_compound";

/// Sources of the frozen goldens. Golden tests select sources from an
/// explicit list, so a source added later never leaks into a frozen golden.
pub const FROZEN_SOURCES: &[&str] = &[
    SRC_DIFFERENTIAL,
    SRC_BASH_SYNTAX,
    SRC_BENIGN_UNPARSEABLE,
    SRC_HEURISTIC_BENIGN,
    SRC_HEURISTIC_ADVERSARIAL,
    SRC_PROBES,
    SRC_MARKERS,
];

#[derive(Debug, Clone)]
pub struct CorpusEntry {
    /// SHA-256 of the command text.
    pub id: String,
    /// First source the command was loaded from.
    pub src: &'static str,
    /// Later sources that contain the same command.
    pub also_in: Vec<&'static str>,
    pub command: String,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn json_commands(text: &str) -> Vec<String> {
    let value: serde_json::Value = serde_json::from_str(text).expect("corpus JSON parses");
    value
        .as_array()
        .expect("corpus JSON is an array")
        .iter()
        .map(|item| match item {
            serde_json::Value::String(command) => command.clone(),
            other => other["command"]
                .as_str()
                .expect("corpus record has a command")
                .to_string(),
        })
        .collect()
}

/// Same record format as `heuristic_corpus_test.rs`: `# expect:` lines start a
/// record; `# justify:` lines are dropped; leading blank lines are collapsed.
pub fn heuristic_corpus_commands(text: &str) -> Vec<String> {
    let raw = text.replace('\r', "");
    let mut records = Vec::new();
    let mut current: Option<Vec<String>> = None;
    for line in raw.lines() {
        if line.starts_with("# expect:") {
            if let Some(payload) = current.take() {
                records.push(payload.join("\n"));
            }
            current = Some(Vec::new());
        } else if let Some(payload) = current.as_mut() {
            if line.trim().is_empty() && payload.last().map(|l| l.is_empty()).unwrap_or(true) {
                continue;
            }
            if !line.trim_start().starts_with("# justify:") {
                payload.push(line.to_string());
            }
        }
    }
    if let Some(payload) = current.take() {
        records.push(payload.join("\n"));
    }
    records
}

fn probe_inputs() -> serde_json::Value {
    serde_json::from_str(include_str!("../fixtures/shell_probe_inputs.json"))
        .expect("probe inputs parse")
}

fn source_commands(src: &str) -> Vec<String> {
    match src {
        SRC_DIFFERENTIAL => {
            json_commands(include_str!("../../src/parser_differential/corpus.json"))
        }
        SRC_BASH_SYNTAX => json_commands(include_str!("../fixtures/command_ast_bash_syntax.json")),
        SRC_BENIGN_UNPARSEABLE => json_commands(include_str!(
            "../fixtures/command_ast_benign_unparseable.json"
        )),
        SRC_HEURISTIC_BENIGN => {
            heuristic_corpus_commands(include_str!("../fixtures/heuristic_benign.txt"))
        }
        SRC_HEURISTIC_ADVERSARIAL => {
            heuristic_corpus_commands(include_str!("../fixtures/heuristic_adversarial.txt"))
        }
        SRC_PROBES => probe_inputs()["probes"]
            .as_array()
            .expect("probes array")
            .iter()
            .map(|probe| {
                probe["command"]
                    .as_str()
                    .expect("probe command")
                    .to_string()
            })
            .collect(),
        SRC_BENIGN_COMPOUND => heuristic_corpus_commands(include_str!(
            "../fixtures/command_facts_benign_compound.txt"
        )),
        SRC_MARKERS => probe_inputs()["markers"]
            .as_array()
            .expect("markers array")
            .iter()
            .map(|marker| {
                marker["command"]
                    .as_str()
                    .expect("marker command")
                    .to_string()
            })
            .collect(),
        other => panic!("unknown corpus source {other:?}"),
    }
}

/// Loads the listed sources in order, deduplicated by command text.
pub fn load(sources: &[&'static str]) -> Vec<CorpusEntry> {
    let mut entries: Vec<CorpusEntry> = Vec::new();
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    for &src in sources {
        for command in source_commands(src) {
            match index.get(&command) {
                Some(&at) => {
                    let entry = &mut entries[at];
                    if entry.src != src && !entry.also_in.contains(&src) {
                        entry.also_in.push(src);
                    }
                }
                None => {
                    index.insert(command.clone(), entries.len());
                    entries.push(CorpusEntry {
                        id: sha256_hex(command.as_bytes()),
                        src,
                        also_in: Vec::new(),
                        command,
                    });
                }
            }
        }
    }
    entries
}

pub fn per_source_counts(entries: &[CorpusEntry]) -> BTreeMap<&'static str, usize> {
    let mut counts = BTreeMap::new();
    for entry in entries {
        *counts.entry(entry.src).or_insert(0) += 1;
    }
    counts
}

/// `MW_GOLDEN_WRITE=1` regenerates a golden instead of comparing.
pub fn write_mode() -> bool {
    std::env::var("MW_GOLDEN_WRITE").is_ok_and(|value| value == "1")
}

/// Crate-relative fixture path, or `MW_GOLDEN_FIXTURE` for a scratch copy.
pub fn golden_path(default_relative: &str) -> PathBuf {
    match std::env::var("MW_GOLDEN_FIXTURE") {
        Ok(path) if !path.is_empty() => PathBuf::from(path),
        _ => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(default_relative),
    }
}

/// One golden line per entry, keyed by id.
pub type GoldenValues = BTreeMap<String, serde_json::Value>;

pub fn write_golden(path: &PathBuf, entries: &[CorpusEntry], values: &GoldenValues) {
    let baseline = std::env::var("MW_GOLDEN_BASELINE_COMMIT")
        .expect("MW_GOLDEN_BASELINE_COMMIT is required with MW_GOLDEN_WRITE=1");
    let header = serde_json::json!({
        "baseline_commit": baseline,
        "inputs": entries.len(),
        "per_source": per_source_counts(entries),
        "generated": chrono::Utc::now().to_rfc3339(),
    });
    let mut text = format!("{header}\n");
    for entry in entries {
        let line = serde_json::json!({
            "id": entry.id,
            "src": entry.src,
            "also_in": entry.also_in,
            "value": values[&entry.id],
        });
        text.push_str(&format!("{line}\n"));
    }
    std::fs::write(path, text).expect("golden fixture written");
}

pub struct Golden {
    pub header: serde_json::Value,
    pub values: GoldenValues,
}

pub fn read_golden(path: &PathBuf) -> Golden {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("golden fixture {} readable: {error}", path.display()));
    let mut lines = text.lines();
    let header: serde_json::Value =
        serde_json::from_str(lines.next().expect("golden header line")).expect("golden header");
    let mut values = GoldenValues::new();
    for line in lines.filter(|line| !line.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line).expect("golden row");
        let id = row["id"].as_str().expect("golden row id").to_string();
        let previous = values.insert(id.clone(), row["value"].clone());
        assert!(previous.is_none(), "duplicate golden id {id}");
    }
    Golden { header, values }
}

/// Compares actual values with a golden and returns one message per
/// difference (missing, extra or changed id).
pub fn diff_values(expected: &GoldenValues, actual: &GoldenValues) -> Vec<String> {
    let mut differences = Vec::new();
    for (id, value) in expected {
        match actual.get(id) {
            None => differences.push(format!("missing input {id}")),
            Some(found) if found != value => {
                differences.push(format!("changed {id}: golden {value} actual {found}"))
            }
            Some(_) => {}
        }
    }
    for id in actual.keys() {
        if !expected.contains_key(id) {
            differences.push(format!("new input {id}"));
        }
    }
    differences
}

/// Writes or compares a digest-only golden (strict parser, allocations).
pub fn check_or_write(default_relative: &str, entries: &[CorpusEntry], actual: GoldenValues) {
    let path = golden_path(default_relative);
    if write_mode() {
        write_golden(&path, entries, &actual);
        return;
    }
    let golden = read_golden(&path);
    assert_eq!(
        golden.header["inputs"].as_u64(),
        Some(entries.len() as u64),
        "golden input count differs from the corpus ({})",
        path.display()
    );
    let differences = diff_values(&golden.values, &actual);
    assert!(
        differences.is_empty(),
        "{} golden differences in {}:\n{}",
        differences.len(),
        path.display(),
        differences
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
