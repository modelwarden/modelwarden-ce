//! Dialect and name resolution (shared-command-parser plan T2.3).

use mw_core::command_facts::dialect::{Dialect, for_chains, for_heuristic};
use mw_core::wrapper_tools::{WRAPPER_TOOLS, extract_wrapped_command};

#[test]
fn every_wrapper_tool_has_an_explicit_dialect() {
    let missing: Vec<&str> = WRAPPER_TOOLS
        .iter()
        .copied()
        .filter(|tool| for_heuristic("openai", tool) == Dialect::NotWrapped)
        .collect();
    assert!(
        missing.is_empty(),
        "wrapper tools without a dialect: {missing:?}"
    );
}

#[test]
fn gates_map_names_as_the_plan_table_says() {
    let unsupported = |name: &str| Dialect::UnsupportedShell(name.to_string());
    let cases: Vec<(&str, &str, Dialect, Dialect)> = vec![
        ("text_content", "bash", Dialect::Prose, Dialect::Prose),
        (
            "mcp:srv",
            "srv:shell",
            Dialect::PosixShell,
            Dialect::PosixShell,
        ),
        (
            "hook:claude",
            "mcp__srv__bash",
            Dialect::NotWrapped,
            Dialect::PosixShell,
        ),
        (
            "openai",
            "myserver:shell",
            Dialect::NotWrapped,
            Dialect::PosixShell,
        ),
        (
            "simulation",
            "bash",
            Dialect::PosixShell,
            Dialect::PosixShell,
        ),
        ("openai", "tcsh", unsupported("tcsh"), unsupported("tcsh")),
        ("openai", "fish", unsupported("fish"), unsupported("fish")),
        (
            "openai",
            "nix-shell",
            unsupported("nix-shell"),
            unsupported("nix-shell"),
        ),
        ("openai", "guix", unsupported("guix"), unsupported("guix")),
    ];
    for (provider, name, heuristic, chains) in cases {
        assert_eq!(
            for_heuristic(provider, name),
            heuristic,
            "heuristic {provider} {name}"
        );
        assert_eq!(
            for_chains(provider, name),
            chains,
            "chains {provider} {name}"
        );
    }
}

#[test]
fn non_shell_tools_map_to_their_dialect() {
    for (name, expected) in [
        ("python3", Dialect::InterpreterSource("python3".into())),
        ("node", Dialect::InterpreterSource("node".into())),
        ("php", Dialect::InterpreterSource("php".into())),
        ("lua", Dialect::InterpreterSource("lua".into())),
        ("pwsh", Dialect::PowerShell),
        ("cmd", Dialect::WindowsCmd),
        ("str_replace_editor", Dialect::Editor),
    ] {
        assert_eq!(for_heuristic("openai", name), expected, "{name}");
        assert_eq!(for_chains("openai", name), expected, "{name}");
    }
    assert_eq!(for_heuristic("openai", "mwtool"), Dialect::NotWrapped);
}

/// Copy of `tool_chains::base_tool_name` (tool_chains.rs:545).
fn base_tool_name(name: &str) -> Option<&str> {
    if let Some(rest) = name.strip_prefix("mcp__") {
        return rest
            .split_once("__")
            .map(|(_, tool)| tool)
            .filter(|tool| !tool.is_empty());
    }
    name.rsplit_once(':')
        .map(|(_, tool)| tool)
        .filter(|tool| !tool.is_empty())
}

const POSIX_SHELL_TOOLS: &[&str] = &[
    "bash",
    "sh",
    "shell",
    "zsh",
    "ksh",
    "dash",
    "ash",
    "mksh",
    "busybox",
    "execute",
    "execute_command",
    "executebash",
    "exec_command",
    "functions.exec_command",
    "run",
    "run_command",
    "runcommand",
    "shell_exec",
    "shell_command",
    "send_command_input",
    "terminal",
    "monitor",
    "process_start",
    "process_write",
];

#[test]
fn for_chains_agrees_with_classify_extraction() {
    let providers = [
        "openai",
        "anthropic",
        "mcp:srv",
        "hook:claude",
        "simulation",
    ];
    let mut names: Vec<String> = Vec::new();
    for tool in WRAPPER_TOOLS
        .iter()
        .chain(&["mwtool", "Read", "write_file"])
    {
        names.push(tool.to_string());
        names.push(format!("srv:{tool}"));
        names.push(format!("mcp__srv__{tool}"));
        names.push(tool.to_ascii_uppercase());
    }
    let arguments = serde_json::json!({ "command": "mwmarkercmd --go" });
    for provider in providers {
        for name in &names {
            let dialect = for_chains(provider, name);
            // (i) classify's extraction: raw name, then base_tool_name.
            let raw = extract_wrapped_command(name, &arguments).map(|_| name.as_str());
            let extracted_name = raw.or_else(|| {
                base_tool_name(name)
                    .filter(|base| extract_wrapped_command(base, &arguments).is_some())
            });
            assert_eq!(
                extracted_name.is_some(),
                !matches!(dialect, Dialect::NotWrapped | Dialect::Prose),
                "(i) {provider} {name}: {dialect:?}"
            );
            // (ii) PosixShell iff the extracted tool name is a POSIX-shell tool.
            let posix = extracted_name.is_some_and(|tool| {
                POSIX_SHELL_TOOLS
                    .iter()
                    .any(|posix| posix.eq_ignore_ascii_case(tool))
            });
            assert_eq!(
                dialect == Dialect::PosixShell,
                posix,
                "(ii) {provider} {name}"
            );
        }
        // (iii) prose regardless of extraction.
    }
    for name in &names {
        assert_eq!(
            for_chains("text_content", name),
            Dialect::Prose,
            "(iii) {name}"
        );
    }
}
