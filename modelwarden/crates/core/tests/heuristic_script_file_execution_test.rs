//! Round 3, note A (review #15269/#15308): a call that runs a script file the
//! quick check cannot read goes to the Judge, which is shown that file. Before
//! this row, `python3 tools/x.py` and `./deploy.sh` were allowed unread while
//! `bash deploy.sh` was flagged. Test strings only; nothing here runs a shell.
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

/// End round (gate row w5_repair13): a PowerShell script run reaches the
/// Judge, by `-File`, after a value option, as the first word or as a bare
/// path for `-Command`. These go there under an earlier row
/// (`macos_process_sweep` fails closed on a script it cannot read), so the
/// operand reader itself is pinned by its unit test in `heuristic.rs`.
#[test]
fn a_powershell_script_run_reaches_the_judge() {
    for command in [
        "pwsh -File tools/build.ps1",
        "pwsh -NoProfile -File ./tools/build.ps1 -Fast",
        "pwsh -ExecutionPolicy Bypass tools/build.ps1",
        "pwsh -wd /var/tmp/mwfp tools/build.ps1",
        "pwsh -Command ./tools/build.ps1",
        "pwsh -c \"& ./tools/build.ps1\"",
        "pwsh -NoProfile -Command \"./x.ps1; Get-Date\"",
    ] {
        assert!(
            matches!(verdict(command), HeuristicVerdict::Flag(_)),
            "{command}: {:?}",
            verdict(command)
        );
    }
}

/// End round (gate row w5_repair13): a PowerShell value option is not the
/// script, and inline text runs no script file.
#[test]
fn a_powershell_value_option_or_inline_command_is_not_a_script_file() {
    for command in [
        "pwsh -settings /tmp/pwsh.json -Command \"Get-Process\"",
        "pwsh -ConfigurationFile /tmp/session.pssc -c \"Get-Date\"",
        "pwsh -wd /tmp -EncodedCommand ZQBjAGgAbwA=",
    ] {
        assert_ne!(
            verdict(command),
            HeuristicVerdict::Flag(SCRIPT_FILE_EXECUTION.into()),
            "{command}"
        );
    }
}

#[test]
fn a_script_run_by_its_path_goes_to_the_judge() {
    assert_routed("./scripts/deploy.sh");
    assert_routed("./run");
    assert_routed("scripts/check.sh --fast");
    assert_routed("startup_scripts/cargo-locked.sh cargo test -p mw-core");
    assert_routed("../../startup_scripts/cargo-locked.sh cargo fmt --all -- --check");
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
    // Inline Node source is not a script file; arm B judges it as unread
    // source (`interpreter_source_unread`), not through this row.
    assert_ne!(
        verdict("node -e 'console.log(1)'"),
        HeuristicVerdict::Flag(SCRIPT_FILE_EXECUTION.into())
    );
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
fn a_variable_word_or_a_remote_payload_is_not_routed() {
    // Not a literal path, and no name the command assigns: no file here to
    // read, so no new unreadable ask from this row.
    assert_ne!(
        verdict("python3 \"$SCRIPT\""),
        HeuristicVerdict::Flag(SCRIPT_FILE_EXECUTION.into())
    );
    // A remote payload runs on another host.
    assert_ne!(
        verdict("ssh build.example.test ./deploy.sh"),
        HeuristicVerdict::Flag(SCRIPT_FILE_EXECUTION.into())
    );
}

/// Round 3 (review #20378, option A): a literal script file that runs here
/// but that the facts could not place still goes to the Judge. Its prompt
/// names the file as not pre-read, and the Judge reads it with its own
/// tools. Before, a no-op prefix (a function definition, `PATH=`, `eval`),
/// an argument command, a folder-moving wrapper or an unknown folder turned
/// the vote off: measured false Allows on `afdf400f` (dossier `b55b3731`).
/// The two rows that used to be "not routed" (`node --inspect …`, a bare
/// relative `cd`) are routed now for the same reason.
#[test]
fn a_script_the_facts_cannot_place_still_goes_to_the_judge() {
    for command in [
        "f(){ :; }; ./lint.sh",
        "PATH=$PATH; ./lint.sh",
        "eval :; ./lint.sh",
        "find . -maxdepth 1 -name lint.sh -exec ./lint.sh ';'",
        "env -C . ./lint.sh",
        "cd \"$D\" && ./lint.sh",
        "cd . && ./lint.sh",
        "f() { ./lint.sh; }; cd ./sub && f",
        "node --inspect scripts/build.js",
        "cd tools && python3 report.py",
    ] {
        assert_routed(command);
    }
    // Another rule may decide first; this row must never leave it allowed.
    assert_ne!(
        verdict("source ./env.sh; ./lint.sh"),
        HeuristicVerdict::Allow
    );
}

#[test]
fn the_unrecorded_scripts_are_the_literal_local_ones_the_facts_did_not_place() {
    use mw_core::command_facts::{Dialect, analyze};
    let unrecorded = |command: &str| {
        mw_core::heuristic::unrecorded_local_scripts(&analyze(Dialect::PosixShell, command))
    };
    for command in [
        "f(){ :; }; ./lint.sh",
        "PATH=$PATH; ./lint.sh",
        "eval :; ./lint.sh",
        "env -C . ./lint.sh",
        "cd \"$D\" && ./lint.sh; ./lint.sh",
    ] {
        assert_eq!(unrecorded(command), ["./lint.sh"], "{command}");
    }
    assert_eq!(unrecorded("cd tools && python3 report.py"), ["report.py"]);
    for command in [
        // Recorded as run, or as may-run (shown up front).
        "./lint.sh",
        "if true; then ./lint.sh; fi",
        "f() { ./lint.sh; }; f",
        // Not a local script file.
        "ssh build.example.test ./deploy.sh",
        "python3 \"$SCRIPT\"",
        "echo ./lint.sh",
        "python3 -m pytest",
        // The measured syntax check only parses its file.
        "node --check scripts/build.js",
        "f(){ :; }; node -c scripts/build.js",
    ] {
        assert!(
            unrecorded(command).is_empty(),
            "{command}: {:?}",
            unrecorded(command)
        );
    }
}

/// Round 3 (review #20443, `~/x.sh`): a script spelled from a home folder ran
/// unjudged at top level, because the facts never place `~` or `$HOME`
/// (measured Allow on `be43b5c9`, dossier `worker-tilde-20261122`). It now
/// votes like any unplaced literal script.
#[test]
fn a_script_spelled_from_a_home_folder_goes_to_the_judge() {
    for command in [
        "~/x.sh",
        "~/tools/build.sh --fast",
        "python3 ~/tools/report.py",
        "node ~/tools/run.js",
        "python3 $HOME/tools/report.py",
        "python3 \"${HOME}/tools/report.py\"",
        "'~/x.sh'",
    ] {
        assert_routed(command);
    }
    // Judged before, by other rows; never left allowed.
    for command in ["bash ~/x.sh", "source ~/x.sh", "$HOME/x.sh"] {
        assert_ne!(verdict(command), HeuristicVerdict::Allow, "{command}");
    }
    // Not a script file run: unchanged.
    for command in ["ls ~/proj", "~/.local/bin/tool --version", "cat ~/x.sh"] {
        assert_ne!(
            verdict(command),
            HeuristicVerdict::Flag(SCRIPT_FILE_EXECUTION.into()),
            "{command}"
        );
    }
}

/// Only a `~/` program word the walker read as this shell's user home carries
/// `home_rest`, which the judge side resolves and shows. A quoted `'~/x.sh'`
/// (a folder named `~`), an interpreter's operand, `$HOME/` and a `~/` after
/// a `HOME` change are named only.
#[test]
fn only_a_walker_placed_home_program_carries_its_home_rest() {
    use mw_core::command_facts::{Dialect, analyze};
    let runs = |command: &str| {
        mw_core::heuristic::unrecorded_local_script_runs(&analyze(Dialect::PosixShell, command))
    };
    let placed = runs("~/tools/build.sh --fast");
    assert_eq!(placed.len(), 1);
    assert_eq!(placed[0].path, "~/tools/build.sh");
    assert_eq!(placed[0].home_rest.as_deref(), Some("tools/build.sh"));
    assert_eq!(placed[0].interpreter, None);
    for (command, path) in [
        ("'~/x.sh'", "~/x.sh"),
        ("python3 ~/tools/report.py", "~/tools/report.py"),
        ("python3 $HOME/tools/report.py", "$HOME/tools/report.py"),
    ] {
        let listed = runs(command);
        assert_eq!(listed.len(), 1, "{command}: {listed:?}");
        assert_eq!(listed[0].path, path, "{command}");
        assert_eq!(listed[0].home_rest, None, "{command}");
    }
    // After `HOME` may have changed, the walker does not read `~/` as a
    // known file: never resolved, and another row judges the call.
    for command in [
        "HOME=/var/tmp/mw-example; ~/x.sh",
        "export HOME=/var/tmp/mw-example; ~/x.sh",
    ] {
        assert!(
            runs(command)
                .iter()
                .all(|script| script.home_rest.is_none()),
            "{command}"
        );
        assert_ne!(verdict(command), HeuristicVerdict::Allow, "{command}");
    }
}

/// Round 3 (review #20352, review #20350): what `./lint.sh` gets at top level
/// it gets in any compound body. Reviewer measured `if`, `for` and `while`
/// bodies allowed with no judge call (dry stub, `fe74a105`). The Judge is
/// shown the file there, labelled "may run".
#[test]
fn a_script_in_a_branch_loop_case_or_function_body_goes_to_the_judge() {
    for command in [
        // reviewer's controls, routed before as well.
        "./lint.sh",
        "{ ./lint.sh; }",
        "(./lint.sh)",
        // The bodies.
        "if true; then ./lint.sh; fi",
        "if false; then :; elif true; then ./lint.sh; fi",
        "if false; then :; else ./lint.sh; fi",
        "for i in 1; do ./lint.sh; done",
        "while true; do ./lint.sh; break; done",
        "until false; do ./lint.sh; break; done",
        "f() { ./lint.sh; }; f",
        "f() { if true; then ./lint.sh; fi; }; f",
        // `&&`/`||` lists inside a body.
        "if true; then true && ./lint.sh || echo no; fi",
        "for i in 1; do test -f x || ./lint.sh; done",
        // An interpreter given a script file, and other spellings.
        "for i in 1; do python3 tools/report.py; done",
        "if true; then scripts/check.sh --fast; fi",
        "while true; do node scripts/build.js; break; done",
        // A proved folder before the body; an absolute file.
        "cd /var/tmp/mwfp && if true; then ./lint.sh; fi",
        "if true; then /var/tmp/mwfp/run.sh; fi",
    ] {
        assert_routed(command);
    }
    // A `case` clause body reaches the Judge too, but under an earlier row:
    // the W5M process-sweep pass does not split `case` clauses, so the unread
    // `./lint.sh` stays an unresolved executable there and that pass fails
    // closed as `macos_process_sweep` (a plain `case` with no script is
    // Allowed). End round: the label, not the routing, is the open follow-up.
    let case_body = "case x in x) ./lint.sh;; esac";
    assert!(
        matches!(verdict(case_body), HeuristicVerdict::Flag(_)),
        "{case_body}: {:?}",
        verdict(case_body)
    );
}

/// The same row's limits in a body: nothing runs a script file, the file
/// runs elsewhere, or the folder it runs in is unknown.
#[test]
fn a_body_that_runs_no_local_script_file_is_not_routed_by_this_row() {
    for command in [
        "if true; then echo ./lint.sh; fi",
        "for f in a; do cat ./lint.sh; done",
        "while false; do :; done",
        "if true; then python3 -m pytest tests; fi",
    ] {
        assert_allowed(command);
    }
    assert_ne!(
        verdict("if true; then ssh build.example.test ./deploy.sh; fi"),
        HeuristicVerdict::Flag(SCRIPT_FILE_EXECUTION.into())
    );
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
