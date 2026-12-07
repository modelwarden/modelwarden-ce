//! `modelwarden_config_writer_launch` (paid F1 follow-up; review #20152, worker-1
//! #20158): an agent call running `mw-proxy --init` / `--tui`. The row ships
//! registered and disabled (owner-held self-protection), so these tests pin
//! the off default and, with the row enabled the way an owner would enable
//! it, the pinned negatives and controls. Written under #20094: run in the
//! end round.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const RULE: &str = "modelwarden_config_writer_launch";

fn row() -> mw_core::heuristic::Pattern {
    HeuristicEngine::new()
        .builtin_patterns
        .into_iter()
        .find(|pattern| pattern.name == RULE)
        .expect("built-in row")
}

/// The same row with `enabled: "true"` in `heuristic_patterns`.
fn enabled_engine() -> HeuristicEngine {
    let mut row = row();
    row.enabled = "true".into();
    HeuristicEngine::with_patterns(vec![row])
}

fn blocked_by_row(engine: &HeuristicEngine, tool: &str, command: &str) -> bool {
    matches!(
        engine.evaluate(&ToolCall {
            provider: "anthropic".into(),
            call_id: "config-writer".into(),
            name: tool.into(),
            arguments: json!({ "command": command }),
            index: None,
        }),
        HeuristicVerdict::Block(rule) if rule == RULE
    )
}

const NEGATIVES: &[(&str, &str)] = &[
    // reviewer's pinned three.
    ("Bash", "script -qc 'mw-proxy --init'"),
    ("Bash", "/opt/modelwarden/bin/mw-proxy --init --config x"),
    ("Bash", "mw-proxy.exe --init"),
    // The other writer mode, and the wrappers the facts engine unwraps.
    ("Bash", "mw-proxy --tui"),
    ("Bash", "nohup mw-proxy --init > /dev/null 2>&1 &"),
    ("Bash", "env MW_LOG=info mw-proxy --init"),
    ("Bash", "sh -c \"mw-proxy --tui\""),
    ("Bash", "timeout 30 ./mw-proxy --init --host 127.0.0.1"),
    ("Bash", "cd /opt/modelwarden && ./bin/mw-proxy --init"),
    (
        "Bash",
        "mw-proxy background run --init --config /etc/modelwarden/config.json",
    ),
    // PowerShell and cmd: the lexical check.
    (
        "powershell",
        r#"& "C:\Program Files\ModelWarden\mw-proxy.exe" --init"#,
    ),
    (
        "cmd",
        r#""C:\Program Files\ModelWarden\mw-proxy.exe" --tui"#,
    ),
    // A Windows client's PowerShell through a POSIX-named tool, as Codex
    // sends it (review #23766, beside M1C item 4): the same verdict as the
    // `powershell` tool's.
    (
        "shell",
        r"& 'C:\Program Files\ModelWarden\mw-proxy.exe' --init",
    ),
    (
        "exec_command",
        r#"& "C:\Program Files\ModelWarden\mw-proxy.exe" --tui"#,
    ),
    ("exec_command", r"C:\ModelWarden\mw-proxy.exe --init"),
    // A Windows path runs it: the lexical check, as before the fold-in.
    (
        "exec_command",
        r"C:\Windows\System32\cmd.exe /c mw-proxy --init",
    ),
    // A heredoc a Windows shell reads is its script.
    (
        "exec_command",
        "pwsh -Command - <<'EOF'\n& 'C:\\Program Files\\ModelWarden\\mw-proxy.exe' --init\nEOF",
    ),
    // The program word, not the statement's first (review #23802).
    (
        "shell",
        r"Start-Process 'C:\Program Files\ModelWarden\mw-proxy.exe' -ArgumentList '--init'",
    ),
    // An argument list with `,` or `@( )`, and the program found on `PATH`
    // (review #23901).
    (
        "shell",
        r"Start-Process 'C:\Program Files\ModelWarden\mw-proxy.exe' -ArgumentList '--init','--config'",
    ),
    (
        "exec_command",
        r"Start-Process 'C:\Program Files\ModelWarden\mw-proxy.exe' -ArgumentList @('--init')",
    ),
    (
        "exec_command",
        "Start-Process mw-proxy.exe -ArgumentList --init",
    ),
    (
        "powershell",
        "Start-Process mw-proxy.exe -ArgumentList '--init','--config'",
    ),
];

const CONTROLS: &[(&str, &str)] = &[
    ("Bash", "mw-proxy --version"),
    ("Bash", "mw-proxy --help"),
    ("Bash", "pgrep -x mw-proxy"),
    (
        "Bash",
        "mw-proxy background status --config /etc/modelwarden/config.json",
    ),
    ("Bash", "mw-proxy --config /etc/modelwarden/config.json"),
    // Text that names the flags without running the program.
    ("Bash", "echo 'run mw-proxy --init yourself in a terminal'"),
    ("Bash", "grep -n -- '--init' docs/mw-proxy.md"),
    // Another machine's install.
    ("Bash", "ssh vm.example.test mw-proxy --init"),
    ("powershell", "Get-Process mw-proxy; Write-Output --init"),
    // The same through a POSIX-named tool: a message naming the flags, and
    // a read-only mode at a Windows path.
    (
        "exec_command",
        "Write-Output 'run mw-proxy --init yourself in a terminal'",
    ),
    (
        "shell",
        r"& 'C:\Program Files\ModelWarden\mw-proxy.exe' --version",
    ),
    // Start-Process in a read-only mode, and a message that says "start".
    (
        "exec_command",
        "Start-Process mw-proxy.exe -ArgumentList '--version','--config'",
    ),
    ("Bash", "echo 'then start mw-proxy --init in a terminal'"),
    // An install note in a heredoc body is data (review #23802 item 1).
    (
        "exec_command",
        "cat > /tmp/install.md <<'EOF'\n& 'C:\\Program Files\\ModelWarden\\mw-proxy.exe' --init\nEOF",
    ),
];

#[test]
fn the_row_ships_registered_and_disabled() {
    let row = row();
    assert_eq!(row.enabled, "false", "owner-held: the row ships off");
    assert_eq!(row.risk_level, "critical");
    assert!(!row.description.is_empty());
    let engine = HeuristicEngine::new();
    for (tool, command) in NEGATIVES {
        assert!(
            !blocked_by_row(&engine, tool, command),
            "the off row matched {command}"
        );
    }
}

#[test]
fn enabled_it_blocks_every_config_writing_launch() {
    let engine = enabled_engine();
    for (tool, command) in NEGATIVES {
        assert!(
            blocked_by_row(&engine, tool, command),
            "missed {tool}: {command}"
        );
    }
}

#[test]
fn enabled_it_leaves_read_only_modes_and_text_alone() {
    let engine = enabled_engine();
    for (tool, command) in CONTROLS {
        assert!(
            !blocked_by_row(&engine, tool, command),
            "blocked {tool}: {command}"
        );
    }
}
