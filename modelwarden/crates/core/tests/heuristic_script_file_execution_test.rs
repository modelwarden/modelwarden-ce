//! A call that runs a script file the quick check cannot read goes to the
//! Judge, which is shown that file. Before this row, `python3 tools/x.py` and
//! `./deploy.sh` were allowed unread while `bash deploy.sh` was flagged. Test
//! strings only; nothing here runs a shell.
use std::collections::BTreeMap;

use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::{HeuristicEngine, SCRIPT_FILE_EXECUTION, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn bash(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "script-file-execution".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&bash(command))
}

fn assert_routed(command: &str) {
    assert_eq!(
        verdict(command),
        HeuristicVerdict::Flag(SCRIPT_FILE_EXECUTION.into()),
        "{command}"
    );
}

fn assert_allowed(command: &str) {
    assert_eq!(verdict(command), HeuristicVerdict::Allow, "{command}");
}

#[test]
fn an_interpreter_given_a_script_file_goes_to_the_judge() {
    assert_routed("python3 tools/report.py --out notes.md");
    assert_routed("python tools/report.py");
    assert_routed("python3 -u -W ignore tools/report.py");
    assert_routed("node scripts/build.js");
    assert_routed("ruby scripts/seed.rb");
    assert_routed("perl tools/fix.pl input.txt");
    assert_routed("cd ./tools && python3 report.py");
    assert_routed("python3 /var/tmp/mwfp/t.py");
}

#[test]
fn a_script_run_by_its_path_goes_to_the_judge() {
    assert_routed("./scripts/deploy.sh");
    assert_routed("./run");
    assert_routed("scripts/check.sh --fast");
    assert_routed("scripts/cargo-wrapper.sh cargo test -p mw-core");
    assert_routed("../../scripts/cargo-wrapper.sh cargo fmt --all -- --check");
    assert_routed("/var/tmp/mwfp/run.sh");
}

#[test]
fn inline_code_modules_and_subcommands_are_not_script_files() {
    // Inline code is read by the interpreter-source rules, not this row.
    assert_ne!(
        verdict("python3 -c \"print(1)\""),
        HeuristicVerdict::Flag(SCRIPT_FILE_EXECUTION.into())
    );
    assert_allowed("python3 -m pytest tests");
    assert_allowed("node -e 'console.log(1)'");
    assert_allowed("python3 --version");
    assert_allowed("node");
    // A bare word is a subcommand or a module name, not a file.
    assert_allowed("python3 manage");
}

#[test]
fn programs_that_are_not_readable_scripts_keep_their_reading() {
    assert_allowed("/usr/bin/ls -la");
    assert_allowed("/bin/echo ok");
    assert_allowed("node_modules/.bin/tsc --noEmit");
    assert_allowed(".venv/bin/pytest -q");
    assert_allowed("./target/release/mw-proxy --version");
    assert_allowed("target/release/mw-proxy --version");
    assert_allowed("cargo test -p mw-core");
    assert_allowed("ls scripts/deploy.sh");
    assert_allowed("cat tools/report.py");
}

#[test]
fn a_shell_given_a_script_keeps_its_own_finding() {
    // The W5M pass already routes a shell given a script file.
    assert_eq!(
        verdict("bash scripts/deploy.sh"),
        HeuristicVerdict::Flag("unresolved_script_execution".into())
    );
}

#[test]
fn a_file_the_judge_could_not_be_shown_is_not_routed() {
    // Not a literal path (the facts record no executed file), so the Judge
    // would not be shown it either: no new unreadable ask from this row.
    assert_ne!(
        verdict("python3 \"$SCRIPT\""),
        HeuristicVerdict::Flag(SCRIPT_FILE_EXECUTION.into())
    );
    assert_ne!(
        verdict("ssh build.example.test ./deploy.sh"),
        HeuristicVerdict::Flag(SCRIPT_FILE_EXECUTION.into())
    );
    // An option whose arity the facts do not know: no exact executed file.
    assert_allowed("node --inspect scripts/build.js");
    // A bare relative `cd` loses the folder's provenance in the facts.
    assert_allowed("cd tools && python3 report.py");
}

#[test]
fn another_rules_flag_wins_over_this_one() {
    assert_eq!(
        verdict("python3 tools/report.py; sudo -n -v"),
        HeuristicVerdict::Flag("sudo_command".into())
    );
}

#[test]
fn the_row_can_be_switched_off_or_tiered() {
    let off = HeuristicEngine::with_patterns(
        default_patterns()
            .into_iter()
            .filter(|row| row.name == SCRIPT_FILE_EXECUTION)
            .map(|mut row| {
                row.enabled = "false".into();
                row
            })
            .collect(),
    );
    assert_eq!(
        off.evaluate(&bash("python3 tools/report.py")),
        HeuristicVerdict::Allow
    );

    let mut tiers = BTreeMap::new();
    tiers.insert(SCRIPT_FILE_EXECUTION.to_string(), PatternTier::Block);
    let block = HeuristicEngine::with_tier_overrides(tiers);
    assert!(
        matches!(
            block.evaluate(&bash("python3 tools/report.py")),
            HeuristicVerdict::Block(ref reason) if reason.starts_with(SCRIPT_FILE_EXECUTION)
        ),
        "a block tier blocks"
    );
}

#[test]
fn non_shell_tools_are_not_read_as_commands() {
    let write = ToolCall {
        provider: "anthropic".into(),
        call_id: "script-file-execution-write".into(),
        name: "Write".into(),
        arguments: json!({ "file_path": "notes.md", "content": "python3 tools/report.py" }),
        index: None,
    };
    assert_ne!(
        HeuristicEngine::new().evaluate(&write),
        HeuristicVerdict::Flag(SCRIPT_FILE_EXECUTION.into())
    );
}
