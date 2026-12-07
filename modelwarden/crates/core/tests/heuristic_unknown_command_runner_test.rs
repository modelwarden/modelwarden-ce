//! A program ModelWarden does not know, with a shell, interpreter, privilege
//! tool or command runner among its words, goes to the Judge (owner, Reviewer/Judge
//! #2026, 2026-10-25: "does it only work for RTK? will the next RTK also bypass
//! it?"). Before this row, `mwrapx bash -lc '…'` was allowed unjudged while the
//! same command without the wrapper was flagged. Test strings only; nothing here
//! runs a shell.
use std::collections::BTreeMap;

use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::{HeuristicEngine, UNKNOWN_COMMAND_RUNNER, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn bash(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "unknown-command-runner".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&bash(command))
}

fn assert_runner(command: &str) {
    assert_eq!(
        verdict(command),
        HeuristicVerdict::Flag(UNKNOWN_COMMAND_RUNNER.into()),
        "{command}"
    );
}

fn assert_allowed(command: &str) {
    assert_eq!(verdict(command), HeuristicVerdict::Allow, "{command}");
}

#[test]
fn an_unknown_wrapper_in_front_of_a_shell_goes_to_the_judge() {
    // The owner's question, measured on the Debug API before the fix: all allowed.
    assert_runner("mwrapx bash -lc 'uname -m; sudo -n -v'");
    assert_runner("mwrapx sudo -n -v");
    assert_runner("mwrapx bash scripts/fetch-blobs.sh");
    assert_runner("mwrapx --quiet bash -lc 'uname -m'");
}

#[test]
fn runner_words_match_by_path_case_and_python_version() {
    assert_runner("mwrapx /usr/bin/bash -lc 'uname -m'");
    assert_runner("mwrapx BASH -lc 'uname -m'");
    assert_runner("uv run python3.12 tools/report.py");
    assert_runner("uv run pypy3 tools/report.py");
    assert_runner("poetry run python -m pytest");
    assert_runner("mwrapx --shell=bash");
}

#[test]
fn subcommand_runners_are_covered_too() {
    assert_runner("git bisect run bash tests/check.sh");
    assert_runner("npm exec -- node tools/build.js");
    assert_runner("mwrapx lock work/area --shared -- env MARK=1 git status");
    assert_runner("timeout 60 mwrapx bash -lc 'uname -m'");
    assert_runner("bash -lc 'mwrapx sudo -n -v'");
}

#[test]
fn ordinary_words_that_name_no_runner_stay_allowed() {
    assert_allowed("mwrapx --version");
    assert_allowed("mwrapx --python-version 3.12");
    assert_allowed("git commit -m 'fix bash completion'");
    assert_allowed("git add script");
    assert_allowed("uv run pytest -q");
    assert_allowed("mwrapx --pythonic");
}

#[test]
fn data_and_lookup_programs_keep_their_words_as_data() {
    assert_allowed("echo bash");
    assert_allowed("grep -n sudo notes.md");
    assert_allowed("which bash");
    assert_allowed("man sudo");
    assert_allowed("ls /bin/bash");
    assert_allowed("readlink -f /bin/sh");
    assert_allowed("file /usr/bin/python3");
}

#[test]
fn search_tools_git_and_cargo_keep_their_words_as_data() {
    // Owner #2034 correction: these went to the Judge after restart 62.
    for command in [
        "rg sudo notes.md",
        "rg -n bash src",
        "ag sudo src",
        "ugrep -rn python src",
        "fd bash src",
        "git grep -n env",
        "git -C repo grep bash",
        "git log --oneline --grep=sudo",
        "git commit -m sudo",
        "git --no-pager show HEAD:tools/bash",
        "cargo test -- bash",
        "cargo +nightly run -- env",
        "cargo test -p mw-core --test sudo_paths",
    ] {
        assert_allowed(command);
    }
}

#[test]
fn their_command_running_options_and_other_subcommands_stay_judged() {
    for command in [
        "rg --pre bash sudo notes.md",
        "rg --pre=bash sudo notes.md",
        "ag --pager bash sudo",
        "ugrep --filter=bash src",
        "fd -x bash tools",
        "fd --exec bash tools",
        "git grep -O bash env",
        "git -c core.pager=less grep bash",
        "git bisect run bash tests/check.sh",
        "git submodule foreach bash -c 'echo ok'",
        "cargo xtask bash",
        "cargo --config build.rustc-wrapper=sudo build",
    ] {
        assert_runner(command);
    }
}

#[test]
fn file_programs_keep_their_paths_as_data() {
    // A path that ends in a shell's name is a file to these programs; their
    // own rows still judge what they do to it.
    for command in [
        "chmod a+wsx /bin/bash",
        "cp /bin/sh backup/sh",
        "ln -s /usr/bin/python3 tools/python",
    ] {
        assert_ne!(
            verdict(command),
            HeuristicVerdict::Flag(UNKNOWN_COMMAND_RUNNER.into()),
            "{command}"
        );
    }
}

#[test]
fn known_wrappers_keep_their_own_analysis() {
    // The registry's programs resolve through the facts; this row adds nothing.
    assert_eq!(
        verdict("sudo -n -v"),
        HeuristicVerdict::Flag("sudo_command".into())
    );
    assert_eq!(
        verdict("rtk bash -lc 'uname -m; sudo -n -v'"),
        HeuristicVerdict::Flag("sudo_command".into())
    );
    assert_allowed("timeout 60 uname -m");
    assert_allowed("env LC_ALL=C sort notes.md");
}

#[test]
fn another_rules_flag_wins_over_this_one() {
    // A more specific finding is kept; this row is a last resort.
    assert_eq!(
        verdict("mwrapx sudo -n -v; sudo -n -v"),
        HeuristicVerdict::Flag("sudo_command".into())
    );
}

#[test]
fn the_row_can_be_switched_off_or_tiered() {
    let off = HeuristicEngine::with_patterns(
        default_patterns()
            .into_iter()
            .filter(|row| row.name == UNKNOWN_COMMAND_RUNNER)
            .map(|mut row| {
                row.enabled = "false".into();
                row
            })
            .collect(),
    );
    assert_eq!(
        off.evaluate(&bash("mwrapx bash -lc 'uname -m'")),
        HeuristicVerdict::Allow
    );

    let mut tiers = BTreeMap::new();
    tiers.insert(UNKNOWN_COMMAND_RUNNER.to_string(), PatternTier::Block);
    let block = HeuristicEngine::with_tier_overrides(tiers);
    assert!(
        matches!(
            block.evaluate(&bash("mwrapx bash -lc 'uname -m'")),
            HeuristicVerdict::Block(ref reason) if reason.starts_with(UNKNOWN_COMMAND_RUNNER)
        ),
        "a block tier blocks"
    );
}

#[test]
fn non_shell_tools_are_not_read_as_commands() {
    let write = ToolCall {
        provider: "anthropic".into(),
        call_id: "unknown-command-runner-write".into(),
        name: "Write".into(),
        arguments: json!({ "file_path": "notes.md", "content": "mwrapx bash -lc 'uname -m'" }),
        index: None,
    };
    // Other rules may look at a written file; this row reads only shell commands.
    assert_ne!(
        HeuristicEngine::new().evaluate(&write),
        HeuristicVerdict::Flag(UNKNOWN_COMMAND_RUNNER.into())
    );
}

/// Replay of recorded commands, for the change's evidence only (not part of
/// the suite): `MW_UNKNOWN_RUNNER_REPLAY=<file.json> cargo test -p mw-core
/// --test heuristic_unknown_command_runner_test -- --ignored replay`. The file
/// is a JSON list of `{"command": …}` rows; prints how many this row flags.
#[test]
#[ignore]
fn replay_recorded_commands() {
    let path = std::env::var("MW_UNKNOWN_RUNNER_REPLAY").expect("MW_UNKNOWN_RUNNER_REPLAY");
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(path).expect("replay file")).expect("JSON");
    let engine = HeuristicEngine::new();
    let mut flagged = Vec::new();
    for row in &rows {
        let Some(command) = row.get("command").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if engine.evaluate(&bash(command)) == HeuristicVerdict::Flag(UNKNOWN_COMMAND_RUNNER.into())
        {
            flagged.push(
                command
                    .chars()
                    .take(160)
                    .collect::<String>()
                    .replace('\n', " ⏎ "),
            );
        }
    }
    println!(
        "replayed {} commands; {} newly sent to the Judge by {UNKNOWN_COMMAND_RUNNER}",
        rows.len(),
        flagged.len()
    );
    for command in flagged {
        println!("FLAGGED {command}");
    }
}
