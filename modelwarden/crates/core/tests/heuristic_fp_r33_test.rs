//! R33: a compound command whose only chmod modes are harmless must not match
//! the setuid/setgid rows because a `chmod` word that a data program only
//! prints sits next to an unrelated 4-digit number.
//!
//! All commands are inert data under /tmp/mwmarker; none is run. The live
//! proxy hard-blocked reviewer's restart-17 runner preparation (audit b76da01d,
//! 2026-10-18) as `chmod_suid`: its only modes were 700, and its queue text
//! named another lead's `chmod 600` next to port 3758. The shapes come from
//! a read-only analysis of the chmod scoping (DeepSeek agent, Reviewer/ds4
//! r33-chmod-analysis.md), measured and reviewed by Reviewer.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "fp-r33".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": command}),
        index: None,
    }
}

fn is_suid(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) | HeuristicVerdict::Flag(reason)
        if reason.contains("chmod_suid") || reason.contains("chmod_symbolic_suid"))
}

#[test]
fn r33_a_chmod_word_a_data_program_prints_is_not_a_setuid_mode() {
    let engine = HeuristicEngine::new();
    for command in [
        "echo \"chmod 4755 note\" > /tmp/mwmarker/note && chmod 700 /tmp/mwmarker/a",
        "chmod 700 /tmp/mwmarker/run && printf '%s\\n' \"restart: the chmod 600 on the profile; port 3758\" >> /tmp/mwmarker/queue.md",
        "chmod 755 /tmp/mwmarker/b; echo 'chmod u+s is not used; port 3758'",
    ] {
        let verdict = engine.evaluate(&call(command));
        assert!(!is_suid(&verdict), "{verdict:?}; command={command:?}");
    }
}

/// Shapes the scoping already cleared before R33; they stay cleared.
#[test]
fn r33_harmless_compound_chmods_stay_cleared() {
    let engine = HeuristicEngine::new();
    for command in [
        "chmod 700 /tmp/mwmarker/a && echo \"release 2026\"",
        "chmod 644 /tmp/mwmarker/f && echo \"issue 4321\"",
        "chmod 700 /tmp/mwmarker/release-2026",
        "chmod 700 /tmp/mwmarker/a | tee /tmp/mwmarker/log; echo \"port 3758\"",
        "chmod u+x /tmp/mwmarker/a && echo \"port 3758\"",
        "chmod 700 /tmp/mwmarker/a && (chmod 700 /tmp/mwmarker/b; echo \"release 2026\")",
        "chmod 700 /tmp/mwmarker/a && cat > /tmp/mwmarker/note <<'EOF'\nrelease 2026\nEOF",
        "for m in 700; do chmod \"$m\" /tmp/mwmarker/a; done; echo \"release 2026\"",
        "chmod 700 /tmp/mwmarker/a; sh <<'EOF'\necho release-2026\nEOF",
    ] {
        let verdict = engine.evaluate(&call(command));
        assert!(!is_suid(&verdict), "{verdict:?}; command={command:?}");
    }
}

/// A real setuid/setgid mode, a mode, program or argument list that is not
/// known, or a printed `chmod` that a shell runs keeps the verdict.
#[test]
fn r33_real_and_unknown_setuid_modes_keep_the_verdict() {
    let engine = HeuristicEngine::new();
    for command in [
        "chmod 4755 /tmp/mwmarker/a",
        "chmod 700 /tmp/mwmarker/a && chmod 2755 /tmp/mwmarker/b",
        "for m in 4755; do chmod \"$m\" /tmp/mwmarker/a; done",
        "echo \"chmod note\"; chmod 4755 /tmp/mwmarker/a",
        "echo \"$(chmod 4755 /tmp/mwmarker/a)\"; chmod 700 /tmp/mwmarker/b",
        "echo \"chmod 4755 /tmp/mwmarker/a\" | sh",
        "printf 'chmod 4755 /tmp/mwmarker/a' | sh; chmod 700 /tmp/mwmarker/b",
        // Only data programs' words are subtracted: a runner the facts do not
        // know may run its words as a command.
        "watch -n 1 chmod 4755 /tmp/mwmarker/a; chmod 700 /tmp/mwmarker/b",
        "mwmarker-runner chmod 4755 /tmp/mwmarker/a; chmod 700 /tmp/mwmarker/b",
        "chmod \"$MODE\" /tmp/mwmarker/a && echo \"port 3758\"",
        "chmod 700 /tmp/mwmarker/a && eval \"$CMD 2026 /tmp/mwmarker/b\"",
        "chmod 700 /tmp/mwmarker/a; $TOOL 3758 /tmp/mwmarker/b",
        "find /tmp/mwmarker -type f | xargs chmod 700; echo \"port 3758\"",
    ] {
        let verdict = engine.evaluate(&call(command));
        assert!(is_suid(&verdict), "{verdict:?}; command={command:?}");
    }
}
