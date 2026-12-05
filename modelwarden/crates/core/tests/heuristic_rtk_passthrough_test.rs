//! `rtk <command>` runs the command: the heuristic sees the program behind
//! RTK's global options, builtins, carriers and passthrough (security finding,
//! 2026-10-24). Test strings only; nothing here runs a shell.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn bash(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "rtk-passthrough".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&bash(command))
}

fn assert_flag(command: &str, reason: &str) {
    assert_eq!(
        verdict(command),
        HeuristicVerdict::Flag(reason.into()),
        "{command}"
    );
}

#[test]
fn rtk_bash_shell_strings_reach_the_wrapped_program() {
    assert_flag("bash -lc 'uname -m; sudo -n -v'", "sudo_command");
    assert_flag("rtk bash -lc 'uname -m; sudo -n -v'", "sudo_command");
    assert_flag("rtk --ultra-compact bash -lc 'sudo -n -v'", "sudo_command");
}

#[test]
fn rtk_bash_script_files_match_the_unwrapped_verdict() {
    assert_flag("bash scripts/fetch-blobs.sh", "unresolved_script_execution");
    assert_flag(
        "rtk bash scripts/fetch-blobs.sh",
        "unresolved_script_execution",
    );
}

#[test]
fn rtk_run_decodes_its_shell_string() {
    assert_flag("rtk run 'sudo -n -v'", "sudo_command");
}

#[test]
fn rtk_run_string_matches_sh_c() {
    let payload = "pkill -f example-marker";
    assert_eq!(
        verdict(&format!("rtk run {payload:?}")),
        verdict(&format!("sh -c {payload:?}")),
        "the W5M text pass must follow sh -c for rtk run"
    );
    for command in [
        "rtk test pkill -f example-marker",
        "rtk run -c 'pkill -f example-marker'",
    ] {
        assert_eq!(
            verdict(command),
            verdict("sh -c 'pkill -f example-marker'"),
            "{command}"
        );
    }
    assert_eq!(verdict("rtk run \"echo ok\""), HeuristicVerdict::Allow);
}

#[test]
fn rtk_joined_carriers_run_a_shell_string() {
    for command in [
        "rtk test echo 'ok;' sudo -n -v",
        "rtk summary echo 'ok;' sudo -n -v",
        "rtk err echo 'ok;' sudo -n -v",
        "rtk run echo 'ok;' sudo -n -v",
    ] {
        assert_flag(command, "sudo_command");
    }
}

#[test]
fn rtk_run_options_select_the_shell_string() {
    for command in [
        "rtk run -c 'sudo -n -v'",
        "rtk run --command 'sudo -n -v'",
        "rtk run --ultra-compact 'sudo -n -v'",
        "rtk run -- 'sudo -n -v'",
    ] {
        assert_flag(command, "sudo_command");
    }
}

#[test]
fn rtk_proxy_keeps_argv_and_semicolons_as_data() {
    assert_eq!(
        verdict("rtk proxy echo 'ok;' sudo -n -v"),
        verdict("echo 'ok;' sudo -n -v")
    );
}

#[test]
fn rtk_run_incomplete_forms_are_not_allowed() {
    for command in [
        "rtk run -c",
        "rtk run -c 'echo a' echo b",
        "rtk run --command='echo a'",
        "rtk run -c 'echo a' -c 'echo b'",
    ] {
        assert!(
            !matches!(verdict(command), HeuristicVerdict::Allow),
            "{command}"
        );
    }
}

#[test]
fn rtk_joined_carriers_allow_benign_commands() {
    for command in [
        "rtk test cargo test",
        "rtk summary cargo test",
        "rtk err cargo build",
        "rtk run 'echo ok'",
        "rtk run -c 'echo ok'",
        "rtk test echo a --skip-env",
    ] {
        assert_eq!(verdict(command), HeuristicVerdict::Allow, "{command}");
    }
}

#[test]
fn rtk_carriers_reach_the_wrapped_program() {
    assert_flag("rtk err sudo -n -v", "sudo_command");
    assert_flag("rtk proxy sudo -n -v", "sudo_command");
}

#[test]
fn an_unknown_rtk_option_is_not_allowed() {
    for command in [
        "rtk --unknown-flag bash -lc 'echo hi'",
        "rtk -u bash -lc 'echo hi'",
    ] {
        assert!(
            !matches!(verdict(command), HeuristicVerdict::Allow),
            "unknown rtk options must fail closed: {command}"
        );
    }
}

#[test]
fn rtk_builtins_and_benign_passthroughs_stay_allowed() {
    for command in [
        "rtk gain",
        "rtk git status",
        "rtk ls -la",
        "rtk cargo test",
        "rtk rg -n foo src",
        "rtk env FIXTURE=1 ./a.sh",
    ] {
        assert_eq!(verdict(command), HeuristicVerdict::Allow, "{command}");
    }
}
