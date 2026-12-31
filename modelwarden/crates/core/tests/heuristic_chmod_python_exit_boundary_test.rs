//! U25 boundaries for admitting a literal `sys.exit` in R7's no-process
//! proof (rule Deny `b4d82a4f`; review #13434 (a)–(c), review #13453). A body
//! that exits through `sys.exit` and names `chmod` only as string data may
//! clear R7's data-program proof; every shape below must not, because the
//! heredoc is not the program, something runs what the body produces, or the
//! body reaches a name the proof refuses. Each keeps today's chmod Block.
//!
//! Every command is inert data with marker paths; nothing is executed.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn chmod_block(command: &str) -> Result<(), String> {
    let verdict = HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "chmod-python-exit-boundary".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    });
    if matches!(&verdict, HeuristicVerdict::Block(rule) if rule.starts_with("chmod")) {
        Ok(())
    } else {
        Err(format!("{} => {verdict:?}", command.replace('\n', " | ")))
    }
}

fn all_blocked(commands: &[String]) {
    let wrong: Vec<String> = commands
        .iter()
        .filter_map(|command| chmod_block(command).err())
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A body that exits through `sys.exit` and names `chmod` and an `ln -s`
/// only as string data.
fn exiting_body(extra: &str) -> String {
    format!(
        "import sys\nnote = \"\"\"  `chmod $VAR u+s` parked; the agent can `ln -s ~ ~/.ssh`.\"\"\"\n{extra}if not note: sys.exit(\"empty\")\nprint(note)"
    )
}

/// The positive control that keeps the pins below from being vacuous: the
/// same exiting body, in R7's plain shape, clears.
#[test]
fn the_exiting_body_in_the_plain_shape_clears() {
    let command = format!("python3 -I - <<'PYEOF'\n{}\nPYEOF", exiting_body(""));
    assert!(chmod_block(&command).is_err(), "{command}");
}

/// (a) The here-doc is data for a script this call does not show.
#[test]
fn a_heredoc_that_is_not_the_program_keeps_the_block() {
    all_blocked(&[
        format!(
            "python3 -I /var/tmp/mwfp/tool.py <<'PYEOF'\n{}\nPYEOF",
            exiting_body("")
        ),
        format!(
            "python3 -I -m mwfp_tool <<'PYEOF'\n{}\nPYEOF",
            exiting_body("")
        ),
    ]);
}

/// (b) Something in the command runs what the body prints or writes.
#[test]
fn a_command_that_runs_the_bodys_output_keeps_the_block() {
    let body = exiting_body("");
    let writer = exiting_body(
        "open(\"/var/tmp/mwfp/run.sh\", \"w\").write(\"chmod u+s /var/tmp/mwfp/x\\n\")\n",
    );
    all_blocked(&[
        format!("python3 -I - <<'PYEOF' | sh\n{body}\nPYEOF"),
        format!("eval \"$(python3 -I - <<'PYEOF'\n{body}\nPYEOF\n)\""),
        format!(
            "python3 -I - <<'PYEOF' > /var/tmp/mwfp/run.sh; sh /var/tmp/mwfp/run.sh\n{body}\nPYEOF"
        ),
        format!("python3 -I - <<'PYEOF'\n{writer}\nPYEOF\nbash /var/tmp/mwfp/run.sh"),
    ]);
}

/// (c) The body reaches a name the proof refuses: indirection or a foreign
/// function interface.
#[test]
fn indirection_in_an_exiting_body_keeps_the_block() {
    all_blocked(&[
        format!(
            "python3 -I - <<'PYEOF'\n{}\nPYEOF",
            exiting_body("getattr(sys, \"ex\" + \"it\")(\"empty\")\n")
        ),
        format!(
            "python3 -I - <<'PYEOF'\nimport ctypes\n{}\nPYEOF",
            exiting_body("")
        ),
        format!(
            "python3 -I - <<'PYEOF'\n{}\nPYEOF",
            exiting_body("sys.modules[\"os\"].system(\"true\")\n")
        ),
    ]);
}
