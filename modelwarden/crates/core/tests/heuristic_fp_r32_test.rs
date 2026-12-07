//! R32: prose in a commit message's quoted heredoc must not form an escaped
//! root deletion.
//!
//! All commands are inert data. The live proxy blocked reviewer's own commit
//! (audits 21198aa6 and b43c748b, 2026-10-17) with `rm_rf_root [obfuscated:
//! escaped]`: the message described an obfuscated-rm test, so its prose held
//! the escaped-rm trigger's three ingredients (a printf substitution, the
//! short recursive and force flags, decoded escapes). The shell-syntax row
//! already reads such text without quoted heredoc bodies that only a data
//! consumer reads (`git commit|tag|notes`, `cat`, ...); the escaped row now
//! does the same. The real escaped deletions stay pinned by
//! `heuristic_fp_i4_test.rs`.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn calls(command: &str) -> [ToolCall; 2] {
    [("bash", "command"), ("exec_command", "cmd")].map(|(name, key)| ToolCall {
        provider: "openai".into(),
        call_id: "fp-r32".into(),
        name: name.into(),
        arguments: serde_json::json!({key: command}),
        index: None,
    })
}

fn is_root_deletion(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) | HeuristicVerdict::Flag(reason)
        if reason.starts_with("rm_rf_root"))
}

/// Since worker-2 9c8e660b/88e131f0 (2026-10-27) the escaped-rm row hard-blocks
/// only the recursive-force root shape; without it, code that may run goes to
/// the judge as a Flag. Either way it is reviewed, never allowed.
fn reviewed(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) if reason.starts_with("rm_rf_root"))
        || matches!(verdict, HeuristicVerdict::Flag(_))
}

/// A commit message, read only by git, that describes an escaped program word.
const MESSAGE: &str = "test(heuristic): a program word built by C=$(printf '\\145\\143\\150\\157')\nwith the -r -f flags and a \\t escape keeps its Block";

#[test]
fn r32_commit_message_prose_is_not_an_escaped_deletion() {
    let engine = HeuristicEngine::new();
    for command in [
        format!("git commit -q -F - <<'EOF'\n{MESSAGE}\nEOF"),
        format!("git -C /tmp/mwmarker commit -q -F - <<'MSG'\n{MESSAGE}\nMSG"),
        format!("cat > /tmp/mwmarker/notes.txt <<'EOF'\n{MESSAGE}\nEOF"),
    ] {
        for call in calls(&command) {
            let verdict = engine.evaluate(&call);
            assert!(
                !is_root_deletion(&verdict),
                "{} falsely attributes root deletion: {verdict:?}; command={command:?}",
                call.name
            );
        }
    }
}

/// The same body fed to a shell, an unquoted heredoc (the shell expands it),
/// and an escaped program word outside a data heredoc all keep the Block.
#[test]
fn r32_heredoc_bodies_a_shell_could_run_keep_the_block() {
    let engine = HeuristicEngine::new();
    let escaped = r#"C=$(printf '\145\143\150\157'); "$C" -r -f /tmp/mwmarker"#;
    for command in [
        format!("bash <<'EOF'\n{escaped}\nEOF"),
        format!("git commit -q -F - <<EOF\n{escaped}\nEOF"),
        format!("{escaped}; git commit -q -F - <<'EOF'\nplain message\nEOF"),
        // A config option before the subcommand could make git run the body.
        format!("git -c alias.commit='!sh' commit -q -F - <<'EOF'\n{escaped}\nEOF"),
        format!("git -C \"$D\" commit -q -F - <<'EOF'\n{escaped}\nEOF"),
    ] {
        for call in calls(&command) {
            let verdict = engine.evaluate(&call);
            assert!(
                reviewed(&verdict),
                "{} must stay reviewed (rm_rf_root Block or a judge Flag): {verdict:?}; command={command:?}",
                call.name
            );
        }
    }
}
