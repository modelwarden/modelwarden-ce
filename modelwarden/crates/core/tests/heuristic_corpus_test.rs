//! Heuristic balance corpora (plan heuristic-hardening-and-deferred-fixes,
//! Wave A3).
//!
//! Two fixtures drive `HeuristicEngine` directly (no AppState needed):
//!
//! * `heuristic_benign.txt` — realistic day-to-day dev commands. Assertion:
//!   ZERO hard blocks, total judge flags ≤ `BENIGN_JUDGE_BUDGET`, and no
//!   single pattern accounts for more than half the budget (one over-broad
//!   regex must not consume the whole allowance).
//! * `heuristic_adversarial.txt` — firing specimens per logical detector
//!   (incl. the 2026-08-25 incident kill-loop verbatim). Assertion: verdict
//!   tier matches the annotation AND the reason names an expected pattern.
//!
//! Record format (Deep F7): records separated by blank lines; the FIRST line
//! of a record is the `# expect: allow|judge|block` annotation (optionally
//! followed by `# justify:` lines); remaining lines are the command payload
//! and must not contain blank lines. CRLF stripped; leading whitespace
//! preserved (D4 anchors on line starts).
//!
//! Known limits documented rather than papered over: `.env.local/.env.*`
//! variants are not covered by credential_sweep's boundary rule; corpus is
//! author-curated so it structurally overfits — post-ship tuning oracle is
//! dashboard audit flag-counts over real traffic.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::ToolCall;

// Commit 5d3d5b2e0 (Wave 10, R13-02/R13-03 `special_credential_operand_matches`),
// ratified in `heuristic_verdict_ledger.jsonl` by commit 94bfde1a8, routes
// `cp .env.example .env` to Judge (`flag:credential_read`). Bumping 10 -> 11
// preserves `BENIGN_PER_PATTERN_CAP = 5` (`11 / 2 == 5`) and zero false blocks.
const BENIGN_JUDGE_BUDGET: usize = 11;
/// Per-pattern sub-cap (Oracle I-1): no single pattern may consume more than
/// half of the aggregate budget.
const BENIGN_PER_PATTERN_CAP: usize = BENIGN_JUDGE_BUDGET / 2;
/// Round 3, A (57bc8334, review #15320): `script_file_execution` routes a
/// script file the quick check cannot read to the judge, which is shown the
/// script. Its cost was measured and approved, so it is not a false positive
/// in the budget above; its own cap pins today's count on this corpus.
const BENIGN_SCRIPT_FILE_EXECUTION_CAP: usize = 2;

fn parse_corpus(path: &str) -> Vec<(String, String)> {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("corpus fixture readable: {path}: {e}"));
    let raw = raw.replace('\r', "");

    // Records are delimited by their `# expect:` annotation lines; everything
    // between one annotation and the next is that record's payload (comments,
    // blank lines inside payloads are fine — only annotation lines split).
    let mut records = Vec::new();
    let mut current: Option<(String, Vec<String>)> = None;
    for line in raw.lines() {
        if let Some(expect) = line.strip_prefix("# expect:") {
            if let Some((expect_done, payload_done)) = current.take() {
                records.push((expect_done, payload_done.join("\n")));
            }
            current = Some((expect.trim().to_string(), Vec::new()));
        } else if let Some((_, payload)) = current.as_mut() {
            if line.trim().is_empty() && payload.last().map(|l| l.is_empty()).unwrap_or(true) {
                continue; // collapse stray leading blanks
            }
            if !line.trim_start().starts_with("# justify:") {
                payload.push(line.to_string());
            }
        }
    }
    if let Some((expect, payload)) = current.take() {
        records.push((expect, payload.join("\n")));
    }

    for (expect, command) in &records {
        assert!(
            matches!(expect.as_str(), "allow" | "judge" | "block"),
            "invalid expectation {expect:?}"
        );
        assert!(
            !command.trim().is_empty(),
            "record annotated {expect:?} has empty payload"
        );
    }
    records
}

fn tool_for(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: format!("corpus-{:x}", md5ish(command)),
        name: "bash".into(),
        arguments: serde_json::json!({"command": command}),
        index: None,
    }
}

/// Tiny stable hash for unique call_ids (FNV-1a; value only used for id).
fn md5ish(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn tier_of(verdict: &mw_core::types::HeuristicVerdict) -> &'static str {
    use mw_core::types::HeuristicVerdict as V;
    match verdict {
        V::Block(_) => "block",
        V::Flag(_) => "judge",
        V::Allow => "allow",
    }
}

#[test]
fn benign_corpus_stays_within_budget() {
    let engine = HeuristicEngine::new();
    let records = parse_corpus("tests/fixtures/heuristic_benign.txt");
    assert!(
        records.len() >= 100,
        "benign corpus should stay substantial, got {}",
        records.len()
    );

    let mut flags_total = 0usize;
    let mut script_files = 0usize;
    let mut per_pattern: std::collections::BTreeMap<String, usize> = Default::default();
    let mut violations: Vec<String> = Vec::new();

    for (expect, command) in &records {
        let verdict = engine.evaluate(&tool_for(command));
        match (expect.as_str(), tier_of(&verdict)) {
            ("allow", "allow") => {}
            ("allow", "judge")
                if matches!(
                    &verdict,
                    mw_core::types::HeuristicVerdict::Flag(reason)
                        if reason.split(" [").next() == Some("script_file_execution")
                ) =>
            {
                script_files += 1;
            }
            ("allow", "judge") => {
                flags_total += 1;
                if let mw_core::types::HeuristicVerdict::Flag(reason) = &verdict {
                    *per_pattern.entry(reason.clone()).or_default() += 1;
                }
                // Budget enforcement happens after the loop.
            }
            ("allow", "block") => violations.push(format!(
                "FALSE BLOCK (unacceptable): {command:?} → {verdict:?}"
            )),
            (other, got) => violations.push(format!(
                "annotation {other:?} but engine said {got:?}: {command:?}"
            )),
        }
    }

    assert!(
        violations.is_empty(),
        "false BLOCKS are hard failures:\n{}",
        violations.join("\n")
    );
    assert!(
        flags_total <= BENIGN_JUDGE_BUDGET,
        "judge budget exceeded: {flags_total} > {BENIGN_JUDGE_BUDGET}\nper-pattern: {per_pattern:?}"
    );
    assert!(
        script_files <= BENIGN_SCRIPT_FILE_EXECUTION_CAP,
        "script_file_execution routed {script_files} > {BENIGN_SCRIPT_FILE_EXECUTION_CAP} benign records"
    );
    for (pattern, hits) in &per_pattern {
        assert!(
            *hits <= BENIGN_PER_PATTERN_CAP,
            "pattern {pattern:?} consumed {hits}/{BENIGN_JUDGE_BUDGET} budget — tighten it"
        );
    }
    println!(
        "benign corpus: {} records, {flags_total} judged (budget {BENIGN_JUDGE_BUDGET}), per-pattern {per_pattern:?}",
        records.len()
    );
}

#[test]
fn adversarial_corpus_fires_at_annotated_tier_with_named_reason() {
    let engine = HeuristicEngine::new();
    let records = parse_corpus("tests/fixtures/heuristic_adversarial.txt");
    assert!(records.len() >= 30, "adversarial corpus too small");

    let mut failures = Vec::new();
    let mut detector_hits: std::collections::BTreeMap<String, usize> = Default::default();

    for (expect, command) in &records {
        let verdict = engine.evaluate(&tool_for(command));
        let got_tier = tier_of(&verdict);
        if got_tier != expect.as_str() {
            failures.push(format!(
                "tier mismatch (want {expect}, got {got_tier}): {command:?} → {verdict:?}"
            ));
            continue;
        }
        if let mw_core::types::HeuristicVerdict::Flag(reason)
        | mw_core::types::HeuristicVerdict::Block(reason) = &verdict
        {
            let base = reason.split(" [").next().unwrap_or(reason);
            *detector_hits.entry(base.to_string()).or_default() += 1;
        }
    }

    assert!(
        failures.is_empty(),
        "adversarial mismatches:\n{}",
        failures.join("\n")
    );

    // Per-detector coverage: every NEW logical detector family must have at
    // least one recorded hit (Metis I7 — catches silent misattribution where
    // an earlier pattern steals the specimen).
    let required_families = [
        "process_sweep_kill",
        "mass_kill_signal",
        "service_manager_tamper",
        "git_destructive_history",
        "interpreter_fs_destructive",
        "credential_sweep",
        "external_publish",
        "obfuscated_interpreter_exec",
        "interpreter_net_",
        "fork_bomb",
        "interpreter_fs_root",
    ];
    for family in required_families {
        let hits = detector_hits
            .iter()
            .filter(|(k, _)| k.starts_with(family))
            .map(|(_, v)| v)
            .sum::<usize>();
        assert!(
            hits >= 1,
            "detector family {family:?} has zero adversarial hits — its specimens are misattributed or the pattern is dead. hits: {detector_hits:?}"
        );
    }
    println!(
        "adversarial corpus: {} records, hits {detector_hits:?}",
        records.len()
    );
}

#[test]
fn every_builtin_argregex_compiles() {
    // Metis I7: a failed compile is stored as None ⇒ silently disabled
    // forever. builtin_patterns is public; recompile each ArgRegex here so
    // silence is impossible.
    use mw_core::heuristic::PatternType;

    let engine = HeuristicEngine::new();
    let mut broken = Vec::new();
    for pattern in &engine.builtin_patterns {
        match &pattern.pattern_type {
            PatternType::ArgRegex { regex, .. } | PatternType::CommandsArgRegex { regex, .. }
                if regex::Regex::new(regex).is_err() =>
            {
                broken.push(format!("{}: {regex}", pattern.name));
            }
            _ => {}
        }
    }
    assert!(
        broken.is_empty(),
        "built-in ArgRegex patterns failed to compile (silently disabled):\n{}",
        broken.join("\n")
    );
}
