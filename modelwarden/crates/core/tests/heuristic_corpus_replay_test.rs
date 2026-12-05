//! Corpus replay for heuristic changes (ignored; run on request). Writes one
//! verdict per line of a JSONL corpus of `{provider, name, arguments}` calls,
//! so a rule change can be diffed against the verdicts before it. The corpus
//! stays outside the repository (it is built from a private audit log).
//!
//! `MW_REPLAY_CORPUS=<corpus.jsonl> MW_REPLAY_OUT=<verdicts.tsv>
//!  cargo test -p mw-core --release --test heuristic_corpus_replay_test -- --ignored`
//!
//! `MW_REPLAY_PROTECTED_CONFIG=<config.json>` registers that install's
//! files for `modelwarden_protected_file`.
//!
//! `MW_REPLAY_EXPLAIN=<index>,<index>,…` also writes, for those rows only,
//! the command facts' gaps (kind and text) and `chmod` executions to
//! `<verdicts.tsv>.explain`, to show why a scoped rule fell back to its
//! whole-text match.
use mw_core::command_facts::{Completeness, analyze, heuristic_input};
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::ToolCall;
use std::io::{BufRead, Write};

#[test]
#[ignore = "needs MW_REPLAY_CORPUS and MW_REPLAY_OUT"]
fn replay_corpus() {
    let corpus = std::env::var("MW_REPLAY_CORPUS").expect("MW_REPLAY_CORPUS");
    let output = std::env::var("MW_REPLAY_OUT").expect("MW_REPLAY_OUT");
    // `MW_REPLAY_PROTECTED_CONFIG=<config.json>` registers that install's
    // files (client.json beside it) for `modelwarden_protected_file`, as the
    // proxy does at start; without it the row matches nothing.
    let engine = match std::env::var_os("MW_REPLAY_PROTECTED_CONFIG") {
        Some(config) => {
            let config = std::path::PathBuf::from(config);
            let discovery = config.with_file_name("client.json");
            let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
            HeuristicEngine::new().with_protected_files(
                mw_core::protected_files::ProtectedFiles::for_install(
                    &config,
                    &discovery,
                    home.as_deref(),
                ),
            )
        }
        None => HeuristicEngine::new(),
    };
    let reader = std::io::BufReader::new(std::fs::File::open(corpus).unwrap());
    let explain: std::collections::BTreeSet<usize> = std::env::var("MW_REPLAY_EXPLAIN")
        .unwrap_or_default()
        .split(',')
        .filter_map(|index| index.trim().parse().ok())
        .collect();
    let mut explained = (!explain.is_empty()).then(|| {
        std::io::BufWriter::new(std::fs::File::create(format!("{output}.explain")).unwrap())
    });
    let mut out = std::io::BufWriter::new(std::fs::File::create(output).unwrap());
    for (index, line) in reader.lines().enumerate() {
        let row: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
        let call = ToolCall {
            provider: row["provider"].as_str().unwrap_or("anthropic").into(),
            call_id: format!("replay-{index}"),
            name: row["name"].as_str().unwrap_or_default().into(),
            arguments: row["arguments"].clone(),
            index: None,
        };
        writeln!(out, "{index}\t{:?}", engine.evaluate(&call)).unwrap();
        if let Some(explained) = explained.as_mut().filter(|_| explain.contains(&index)) {
            explain_row(explained, index, &call);
        }
    }
}

fn explain_row(out: &mut impl Write, index: usize, call: &ToolCall) {
    let Some((dialect, text)) = heuristic_input(call) else {
        writeln!(out, "{index}\tno heuristic input").unwrap();
        return;
    };
    let facts = analyze(dialect, &text);
    match &facts.completeness {
        Completeness::Complete => writeln!(out, "{index}\tcomplete").unwrap(),
        Completeness::Partial(gaps) => {
            for gap in gaps {
                let at = gap
                    .span
                    .and_then(|span| gap.at_text.get(span.start..span.end))
                    .unwrap_or("?");
                let at: String = at.chars().take(120).collect();
                writeln!(out, "{index}\tgap {:?}\t{at:?}", gap.kind).unwrap();
            }
        }
    }
    for execution in facts
        .executions
        .iter()
        .filter(|execution| execution.program.normalized == "chmod")
    {
        writeln!(
            out,
            "{index}\tchmod local={} argv={:?} context={:?}",
            execution.local, execution.argv, execution.context
        )
        .unwrap();
    }
}
