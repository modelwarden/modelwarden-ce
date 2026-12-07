//! R35: a read-only /var/tmp listing must not be named a root deletion.
//!
//! All commands are inert data. The live proxy blocked reviewer's listing for the
//! owner's /var/tmp cleanup question on 2026-10-17 at about 12:57 UTC (audit
//! d8116cf1-856a-49a9-914b-e114562a3561) with `rm_rf_root [obfuscated:
//! escaped]`. The escaped-rm text trigger found its three ingredients (the
//! `$(printf '\t')` value for IFS, `read -r`, and the decoded `\(` and `\t`),
//! and the proof that nothing can run the attributed `rm` failed only because
//! `du` was not a data program. The real obfuscated deletions stay pinned by
//! `heuristic_fp_i4_test.rs`.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn calls(command: &str) -> [ToolCall; 2] {
    [("bash", "command"), ("exec_command", "cmd")].map(|(name, key)| ToolCall {
        provider: "openai".into(),
        call_id: "fp-r35".into(),
        name: name.into(),
        arguments: serde_json::json!({key: command}),
        index: None,
    })
}

/// Since worker-2 9c8e660b/88e131f0 (2026-10-27) the escaped-rm row hard-blocks
/// only the recursive-force root shape; without it, code that may run goes to
/// the judge as a Flag. Either way it is reviewed, never allowed.
fn reviewed(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) if reason.starts_with("rm_rf_root"))
        || matches!(verdict, HeuristicVerdict::Flag(_))
}

fn root_deletions(engine: &HeuristicEngine, commands: &[&str]) -> Vec<String> {
    let mut failures = Vec::new();
    for command in commands {
        for call in calls(command) {
            let verdict = engine.evaluate(&call);
            if matches!(&verdict, HeuristicVerdict::Block(reason) | HeuristicVerdict::Flag(reason)
                if reason.starts_with("rm_rf_root"))
            {
                failures.push(format!(
                    "{} falsely attributes root deletion: {verdict:?}; command={command:?}",
                    call.name,
                ));
            }
        }
    }
    failures
}

/// The shape of reviewer's listing: grouped name tests and a `-printf` format,
/// sorted, then each entry printed with its `du` size.
const LISTING: &str = r#"find /var/tmp -maxdepth 1 -mindepth 1 \( -iname '*mwmarker*' -o -name 'mw-live-check*' -o -name 'mw-wellformed*' \) -printf '%TY-%Tm-%Td %TH:%TM\t%p\n' | sort | while IFS="$(printf '\t')" read -r t p; do printf '%s\t%s\t%s\n' "$t" "$(du -sh "$p" 2>/dev/null | cut -f1)" "$p"; done"#;

#[test]
fn r35_var_tmp_listing_with_du_sizes_does_not_invent_root_deletion() {
    let engine = HeuristicEngine::new();
    // The saved command is reviewer's exact text (saved from the transcript,
    // never run; 276 bytes, sha256 0325f39a…).
    let failures = root_deletions(
        &engine,
        &[
            LISTING,
            include_str!("fixtures/fp_interim/r35-d8116cf1.txt"),
        ],
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// `du` beside the three ingredients in other read-only shapes.
#[test]
fn r35_du_beside_a_substitution_value_does_not_form_a_command() {
    let engine = HeuristicEngine::new();
    let failures = root_deletions(
        &engine,
        &[
            r#"for p in /tmp/mwmarker-a /tmp/mwmarker-b; do s=$(printf '%s' "$p"); du -s -k "$s" | grep -o 'a\.b'; done"#,
            r#"IFS="$(printf '\t')" read -r a b < /tmp/mwmarker.tsv; du -sh -- /tmp/mwmarker"#,
        ],
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// `du` admits no program word: a substituted program word beside it keeps
/// the inherited Block, as for R30's programs. The word decodes to `echo` and
/// the target is a marker path.
#[test]
fn r35_du_does_not_clear_a_substituted_program_word() {
    let engine = HeuristicEngine::new();
    let command =
        r#"du -sh /tmp/mwmarker; C=$(printf '\145\143\150\157'); "$C" -r -f /tmp/mwmarker"#;
    for call in calls(command) {
        let verdict = engine.evaluate(&call);
        assert!(
            reviewed(&verdict),
            "{} must stay reviewed (rm_rf_root Block or a judge Flag): {verdict:?}",
            call.name
        );
    }
}
