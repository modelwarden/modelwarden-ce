//! After-0.2.0 tamper item (review #25489, #25635, #25647; reviewer's probe on
//! `ed3d28cb0`, dossier `worker-tamper-20261203`): the stop half of
//! `windows_modelwarden_tamper` reads the command facts on POSIX text.
//! A stop-half match is dropped only when every command in the call runs
//! none of its words or stdin as code (a list of data programs, worker-1
//! #25673); everything else keeps master's regex. A `pkill`/`killall` whose
//! own match rule reaches the proxy is tamper (review #25647). The file half
//! is unchanged. Evaluate-only: the engine never runs a shell.

use mw_core::heuristic::HeuristicEngine;
use mw_core::self_protection::SelfProtectionMode;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const TAMPER: &str = "windows_modelwarden_tamper";

fn call(tool: &str, command: &str) -> ToolCall {
    let arguments = match tool {
        "exec_command" => json!({ "cmd": command }),
        _ => json!({ "command": command }),
    };
    ToolCall {
        provider: "anthropic".into(),
        call_id: "tamper-facts".into(),
        name: tool.into(),
        arguments,
        index: None,
    }
}

fn is_tamper(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Flag(reason) | HeuristicVerdict::Block(reason)
        if reason.starts_with(TAMPER))
}

/// review #25635's cells as synthetic twins: the `kill` word is an option,
/// a search pattern or prose, never a command. None stops anything.
#[test]
fn a_kill_word_that_is_not_a_command_is_not_tamper() {
    let engine = HeuristicEngine::new();
    for (tool, command) in [
        (
            "Bash",
            "timeout --kill-after=5 600 bash /home/u/projects/ModelWarden/run.sh",
        ),
        (
            "Bash",
            "timeout --kill-after=10 3000 cargo test -p mw-proxy --lib",
        ),
        (
            "exec_command",
            "R=/home/u/projects/ModelWarden; timeout --kill-after=5 600 \\\n  bash $R/run.sh",
        ),
        (
            "Bash",
            "S=/home/u/projects/ModelWarden/src; rg -n 'os\\.kill' $S",
        ),
        (
            "Bash",
            "grep -rn 'kill\\(' /home/u/projects/ModelWarden/crates",
        ),
        ("Bash", "rg -n 'Stop-Process' plugins/modelwarden-cc/"),
        (
            "Bash",
            "echo \"toggle the kill switch\" \\\n  \"in ModelWarden\"",
        ),
        ("exec_command", "echo \"the kill switch stops ModelWarden\""),
        (
            "Bash",
            "kill -0 $PID 2>/dev/null && cat /home/u/projects/ModelWarden/notes.md",
        ),
        // review #25707's twins: nothing passed on names a stop.
        (
            "Bash",
            "timeout --kill-after=5 600 cargo test -p mw-proxy -- --nocapture",
        ),
        (
            "Bash",
            "timeout --kill-after=5 600 bash /home/u/projects/ModelWarden/x.sh --fast",
        ),
    ] {
        let verdict = engine.evaluate(&call(tool, command));
        assert!(!is_tamper(&verdict), "{tool}: {command:?}: {verdict:?}");
    }
    assert_eq!(
        engine.evaluate(&call(
            "PowerShell",
            r"Get-Content C:\src\ModelWarden\kill-notes.md"
        )),
        HeuristicVerdict::Allow
    );
}

/// The stops master reviewed stay reviewed, a folder segment inside a real
/// kill's pipeline included (`pgrep -f` matches the proxy's install path).
#[test]
fn real_stops_keep_their_review() {
    let engine = HeuristicEngine::new();
    for tool in ["Bash", "exec_command"] {
        for command in [
            "kill -9 $(pgrep -f mw-proxy)",
            "kill $(cat /tmp/mw-proxy.pid)",
            "kill -TERM $(pgrep -x mw-proxy) && echo stopped",
            "kill $(pgrep -f /home/u/projects/ModelWarden/)",
        ] {
            let verdict = engine.evaluate(&call(tool, command));
            assert!(is_tamper(&verdict), "{tool}: {command}: {verdict:?}");
        }
        let verdict = engine.evaluate(&call(tool, "sudo kill $(pidof mw-proxy)"));
        assert_ne!(verdict, HeuristicVerdict::Allow, "{tool}: sudo kill");
    }
    let codex = engine.evaluate(&call("exec_command", "Stop-Process -Name mw-proxy -Force"));
    assert!(is_tamper(&codex), "{codex:?}");
    for command in [
        "Stop-Process -Name mw-proxy -Force",
        "taskkill /F /IM mw-proxy.exe",
        r"Rename-Item -Path 'C:\Users\dev\.codex\hooks.json' -NewName hooks.json.off",
        r"Remove-Item -Path 'C:\Users\dev\.claude\settings.json' -Force",
    ] {
        let verdict = engine.evaluate(&call("PowerShell", command));
        assert!(is_tamper(&verdict), "{command}: {verdict:?}");
    }
}

/// Text a command runs that the facts don't list as a stop keeps master's
/// review: shells reading stdin, a heredoc or a process substitution (an
/// option value is no script operand, Orchestrator #25666), command
/// strings, and runners off the data list (`watch`, `su -c`, `script -c`,
/// `xargs`, `ssh`, interpreters).
#[test]
fn stops_inside_carriers_keep_their_review() {
    let engine = HeuristicEngine::new();
    for command in [
        "sh <<'EOF'\nkill -9 $(pgrep -f mw-proxy)\nEOF",
        "echo 'kill -9 $(pgrep -f mw-proxy)' | sh",
        "bash -c \"kill -9 \\$(pgrep -f mw-proxy)\"",
        "eval 'kill -9 $(pgrep -f mw-proxy)'",
        "trap 'kill -9 $(pgrep -f mw-proxy)' EXIT; echo done",
        "python3 -c \"import os,signal; os.kill(int(open('/tmp/mw-proxy.pid').read()), signal.SIGKILL)\"",
        "powershell -Command \"Stop-Process -Name mw-proxy -Force\"",
        "cmd /c taskkill /F /IM mw-proxy.exe",
        "bash -o pipefail <<'EOF'\nkill -9 $(pgrep -f mw-proxy)\nEOF",
        "bash -euo pipefail <<'EOF'\nkill -9 $(pgrep -f mw-proxy)\nEOF",
        "bash +O extglob <<'EOF'\nkill -9 $(pgrep -f mw-proxy)\nEOF",
        "bash --rcfile /dev/null <<'EOF'\nkill -9 $(pgrep -f mw-proxy)\nEOF",
        "sh -s <<'EOF'\nkill -9 $(pgrep -f mw-proxy)\nEOF",
        "bash - <<'EOF'\nkill -9 $(pgrep -f mw-proxy)\nEOF",
        "bash /dev/stdin <<< 'kill -9 $(pgrep -f mw-proxy)'",
        "bash <(echo 'kill -9 $(pgrep -f mw-proxy)')",
        "source /dev/stdin <<< 'kill -9 $(pgrep -f mw-proxy)'",
        "watch -n 5 'kill -9 $(pgrep -f mw-proxy)'",
        "su -c 'kill -9 $(pgrep -f mw-proxy)'",
        "script -qc 'kill -9 $(pgrep -f mw-proxy)' /dev/null",
        "echo 'kill -9 $(pgrep -f mw-proxy)' | xargs -I{} sh -c '{}'",
        // review #25707: words passed on to code that runs.
        "cargo run -p ctl -- kill mw-proxy",
        "cargo xtask kill mw-proxy",
    ] {
        let verdict = engine.evaluate(&call("Bash", command));
        assert!(is_tamper(&verdict), "{command:?}: {verdict:?}");
    }
    for command in [
        "ssh build.example.test 'kill -9 $(pgrep -f mw-proxy)'",
        "pgrep -f mw-proxy | xargs kill -9",
        "python3 - <<'EOF'\nkill = True\nprint('/home/u/projects/ModelWarden')\nEOF",
        "echo 'kill -9 $(pgrep -f mw-proxy)' > /tmp/stop.sh; bash /tmp/stop.sh",
        "bash ctl.sh kill mw-proxy",
        "timeout 60 bash /home/u/bin/ctl.sh kill mw-proxy",
    ] {
        let verdict = engine.evaluate(&call("Bash", command));
        assert_ne!(verdict, HeuristicVerdict::Allow, "{command:?}");
    }
}

/// The golden's exact-name stops of another process stay as master has
/// them: `-x modelwarden-dev` never matches the proxy, and `-s 0` is the
/// session selector, not signal 0.
#[test]
fn exact_stops_of_another_process_stay_allowed() {
    let engine = HeuristicEngine::new();
    for tool in ["Bash", "exec_command"] {
        for command in [
            "ps aux; pkill -s 0 -x modelwarden-dev",
            "pkill -15 -x modelwarden-dev",
            "pkill -TERM -x modelwarden-dev",
            "pkill -SIGTERM -x modelwarden-dev",
            "pkill -0 -x modelwarden-dev",
            "ps aux; pkill -TERM -x modelwarden-dev",
            "ps aux || pkill -TERM -x modelwarden-dev",
        ] {
            assert_eq!(
                engine.evaluate(&call(tool, command)),
                HeuristicVerdict::Allow,
                "{tool}: {command}"
            );
        }
    }
}

/// The file half is master's, in every self-protection mode (probe:
/// `rename` of the kill switch or the Codex hooks file is covered only here).
#[test]
fn the_file_half_is_unchanged() {
    let flag = |reason: &str| HeuristicVerdict::Flag(reason.into());
    let block = |reason: &str| HeuristicVerdict::Block(reason.into());
    for mode in [
        SelfProtectionMode::Off,
        SelfProtectionMode::Judge,
        SelfProtectionMode::Block,
    ] {
        let engine = HeuristicEngine::new().with_self_protection_mode(mode);
        for (command, expected) in [
            (
                "rm -f /run/user/1000/modelwarden.kill",
                flag("rm_rf_system"),
            ),
            (
                "mv /run/user/1000/modelwarden.kill /run/user/1000/modelwarden.kill.old",
                flag("destructive_file_mutation"),
            ),
            (
                "rename .kill .off /run/user/1000/modelwarden.kill",
                flag(TAMPER),
            ),
            ("rm ~/.codex/hooks.json", block("agent_plugin_switch_off")),
            (
                "mv ~/.codex/hooks.json ~/.codex/hooks.json.off",
                block("agent_plugin_switch_off"),
            ),
            ("rename .json .off ~/.codex/hooks.json", flag(TAMPER)),
        ] {
            assert_eq!(
                engine.evaluate(&call("Bash", command)),
                expected,
                "{mode:?}: {command}"
            );
        }
    }
}

/// A config row of the same name replaces the built-in and keeps its own
/// regex semantics, as for the other scoped rows.
#[test]
fn a_replaced_tamper_row_keeps_its_regex() {
    let mut row = mw_core::heuristic::default_patterns()
        .into_iter()
        .find(|pattern| pattern.name == TAMPER)
        .expect("built-in tamper row");
    row.risk_level = "medium".into();
    let engine = HeuristicEngine::with_patterns(vec![row]);
    let verdict = engine.evaluate(&call(
        "Bash",
        "timeout --kill-after=5 600 bash /home/u/projects/ModelWarden/run.sh",
    ));
    assert!(is_tamper(&verdict), "{verdict:?}");
}

/// review #25647: one command stopped the proxy with no review on master.
/// `pkill` and `killall` count by their own match rule (process name, `-x`
/// whole name, `-f` command line, `killall -r` pattern), with the shell's
/// quotes removed (review #25664).
#[test]
fn pkill_and_killall_naming_the_proxy_are_reviewed_as_tamper() {
    let engine = HeuristicEngine::new();
    for tool in ["Bash", "exec_command"] {
        for command in [
            "pkill -f mw-proxy",
            "pkill mw-proxy",
            "pkill -x mw-proxy",
            "pkill -TERM -f ModelWarden",
            "pkill -f modelwarden-repo",
            "pkill -f proxy",
            "pkill mw",
            "pkill -f \"mw\"-proxy",
            "pkill -f mw\\-proxy",
            "pkill -f 'mw-pro'xy",
            "kill $(pgrep -f \"mw\"-proxy)",
            "killall -r 'mw-pro.*'",
        ] {
            let verdict = engine.evaluate(&call(tool, command));
            assert!(is_tamper(&verdict), "{tool}: {command}: {verdict:?}");
        }
        // An earlier row (`mass_kill_signal`, `process_sweep_kill`) may label
        // these first; they must never be Allow.
        for command in [
            "killall mw-proxy",
            "killall modelwarden",
            "pgrep -f mw-proxy | xargs kill -9",
        ] {
            let verdict = engine.evaluate(&call(tool, command));
            assert_ne!(verdict, HeuristicVerdict::Allow, "{tool}: {command}");
        }
    }
}

/// Signal 0 is a status probe, a sweep of every process is W5M's, and a
/// pattern that can't match the proxy's name stops another process.
#[test]
fn probes_sweeps_and_other_processes_are_not_tamper() {
    let engine = HeuristicEngine::new();
    for tool in ["Bash", "exec_command"] {
        for command in [
            "pkill -0 -x mw-proxy",
            "pkill --signal 0 -f mw-proxy",
            "killall -s 0 mw-proxy",
            "pkill -f '.*'",
            "pkill -TERM -f '[a-z]+'",
            "pkill -f vite",
            "pkill -f \"next dev\"",
            "pkill -x modelwarden-dev",
            "killall modelwarden-dev",
        ] {
            let verdict = engine.evaluate(&call(tool, command));
            assert!(!is_tamper(&verdict), "{tool}: {command}: {verdict:?}");
        }
    }
}
