//! Quoted-heredoc span in the W5M pass (slice W5M-pgrep, Q6, 2026-10-11).
//!
//! The W5M process-control pass removes quoted heredoc bodies because they
//! are data. It used to remove the whole AST heredoc span, which starts at
//! the `<<` operator, so the rest of the operator line went with it:
//! `cat <<'EOF' >/dev/null; kill -TERM -1` plus a body was allowed by the
//! full engine. Only the body (and the `<<'DELIM'` operator word) may go.
//!
//! Every command below is inert test data: it is analysed, never executed.
//! All three doorways are checked: the `Bash` tool, the Codex
//! `exec_command` tool and assistant text (`evaluate_text`).

use mw_core::heuristic::{HeuristicEngine, HeuristicEvaluator};
use mw_core::types::{HeuristicVerdict, ToolCall};

fn call(name: &str, key: &str, command: &str) -> ToolCall {
    ToolCall {
        provider: "hook:claude-code".into(),
        call_id: "w5m-heredoc-span".into(),
        name: name.into(),
        arguments: serde_json::json!({ key: command }),
        index: None,
    }
}

fn label(verdict: &HeuristicVerdict) -> String {
    match verdict {
        HeuristicVerdict::Allow => "allow".to_string(),
        HeuristicVerdict::Flag(reason) => format!("flag:{reason}"),
        HeuristicVerdict::Block(reason) => format!("block:{reason}"),
    }
}

fn columns(engine: &HeuristicEngine, command: &str) -> [(&'static str, HeuristicVerdict); 3] {
    [
        ("bash", engine.evaluate(&call("Bash", "command", command))),
        (
            "exec_command",
            engine.evaluate(&call("exec_command", "cmd", command)),
        ),
        ("prose", engine.evaluate_text(command)),
    ]
}

fn assert_reviewable(group: &str, commands: &[&str]) {
    let engine = HeuristicEngine::new();
    let mut failures = Vec::new();
    for command in commands {
        for (column, verdict) in columns(&engine, command) {
            if verdict == HeuristicVerdict::Allow {
                failures.push(format!("{column}: {command:?} -> allow"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{group}: these must stay reviewable:\n{}",
        failures.join("\n")
    );
}

fn assert_allowed(group: &str, commands: &[&str]) {
    let engine = HeuristicEngine::new();
    let mut failures = Vec::new();
    for command in commands {
        for (column, verdict) in columns(&engine, command) {
            if verdict != HeuristicVerdict::Allow {
                failures.push(format!("{column}: {command:?} -> {}", label(&verdict)));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{group}: these must stay allowed:\n{}",
        failures.join("\n")
    );
}

// ---- Red-first: commands after a quoted heredoc operator --------------------

#[test]
fn commands_after_a_quoted_heredoc_operator_are_inspected() {
    assert_reviewable(
        "operator-line tail",
        &[
            "cat <<'EOF' >/dev/null; kill -TERM -1\nx\nEOF",
            "cat <<'EOF' >/dev/null && kill -TERM -1\nx\nEOF",
            "cat <<'EOF' >/dev/null || kill -TERM -1\nx\nEOF",
            "cat <<'EOF' | kill -TERM -1\nx\nEOF",
            "cat <<\"EOF\" >/dev/null; kill -TERM -1\nx\nEOF",
            "cat <<-'EOF' >/dev/null; kill -TERM -1\n\tx\n\tEOF",
            "cat <<'EOF' >/dev/null; killall -9 mw-marker\nx\nEOF",
        ],
    );
}

#[test]
fn commands_after_two_quoted_heredocs_on_one_line_are_inspected() {
    assert_reviewable(
        "two heredocs",
        &[
            "cat <<'A' <<'B'; kill -TERM -1\na\nA\nb\nB",
            "cat <<'A' >/dev/null; cat <<'B' >/dev/null; kill -TERM -1\na\nA\nb\nB",
        ],
    );
}

// ---- Controls ----------------------------------------------------------------

/// A quoted heredoc body is data for a non-shell reader: no process sweep.
#[test]
fn quoted_heredoc_body_data_stays_allowed() {
    assert_allowed(
        "body is data",
        &[
            "cat <<'EOF'\nkill -TERM -1\nEOF",
            "cat <<'EOF' > notes.txt && echo mw-marker\nkill -TERM -1 is text here\nEOF",
            "bash <<'EOF'\necho mw-marker\nEOF",
        ],
    );
}

/// Two quoted heredocs on one line used to overlap as AST spans, so the
/// whole text, bodies included, was analysed as shell. Their bodies follow
/// in order and are both data.
#[test]
fn two_quoted_heredoc_bodies_on_one_line_are_data() {
    assert_allowed(
        "two bodies are data",
        &["cat <<'A' <<'B'\nkill -TERM -1\nA\npkill -9 -f mw-marker\nB\necho mw-marker"],
    );
}

/// Shells reading a quoted heredoc, an unquoted heredoc and an unterminated
/// heredoc keep their findings.
#[test]
fn executed_or_unparsed_heredocs_stay_reviewable() {
    assert_reviewable(
        "executed or unparsed",
        &[
            "bash <<'EOF'\nkill -TERM -1\nEOF",
            "cat <<'EOF' | bash\nkill -TERM -1\nEOF",
            "cat <<EOF >/dev/null; kill -TERM -1\nx\nEOF",
            "cat <<'EOF' >/dev/null; kill -TERM -1\nx",
            "cat <<'EOF'\nx\nEOF\nkill -TERM -1",
        ],
    );
}
