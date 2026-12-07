//! Item 14: the reduced inert P3 pin (audit `397f9434`, Worker, and `06332856`,
//! Worker). A call that writes a script with a quoted heredoc whose body holds a
//! four-digit number (`2026`), then `chmod 755 $S` (an expansion operand), then
//! `bash $S`.
//!
//! Today that is `Block("chmod_suid")` by design: the owner-reviewed P3 keeps
//! the whole-text match when a `chmod` operand is an expansion, because an
//! unresolved operand may be an option such as `--reference=…`. This pin
//! documents today's verdict, so a later precision change has to flip it
//! deliberately.
//!
//! The controls pin the same text without the `chmod` (C3a) and with a literal
//! operand (C3b): both are `Flag("unresolved_script_execution")` today — the
//! script the heredoc writes is run as a file the engine cannot read — and
//! neither is a `chmod_suid` block.
//!
//! Every command below is inert data. Paths are `/var/tmp/mwfp/…` only.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "fp-chmod-p3".into(),
        name: "Bash".into(),
        arguments: serde_json::json!({ "command": command }),
        index: None,
    })
}

/// The verdict is exactly `Block(row)`: no prefix and no `Flag`.
fn assert_block_exact(command: &str, row: &str) {
    let got = verdict(command);
    assert_eq!(got, HeuristicVerdict::Block(row.to_string()), "{command}");
}

/// The verdict is exactly `Flag(reason)`.
fn assert_flag_exact(command: &str, reason: &str) {
    let got = verdict(command);
    assert_eq!(got, HeuristicVerdict::Flag(reason.to_string()), "{command}");
}

const P3A: &str = r#"S=/var/tmp/mwfp/s.sh; cat > $S <<'EOF'
# release 2026
echo hi
EOF
chmod 755 $S; bash $S"#;

const P3B: &str = r#"S=/var/tmp/mwfp/s.sh; cat > $S <<'EOF'
# release 2026
echo hi
EOF
chmod 755 "$S"; bash $S"#;

const C3A: &str = r#"S=/var/tmp/mwfp/s.sh; cat > $S <<'EOF'
# release 2026
echo hi
EOF
bash $S"#;

const C3B: &str = r#"S=/var/tmp/mwfp/s.sh; cat > $S <<'EOF'
# release 2026
echo hi
EOF
chmod 755 /var/tmp/mwfp/s.sh; bash /var/tmp/mwfp/s.sh"#;

#[test]
fn p3a_an_expansion_operand_after_a_quoted_heredoc_blocks_as_chmod_suid() {
    assert_block_exact(P3A, "chmod_suid");
}

#[test]
fn p3b_a_quoted_expansion_operand_after_a_quoted_heredoc_blocks_as_chmod_suid() {
    assert_block_exact(P3B, "chmod_suid");
}

#[test]
fn c3a_the_same_text_without_the_chmod_is_not_a_chmod_block() {
    assert_flag_exact(C3A, "unresolved_script_execution");
}

#[test]
fn c3b_a_literal_operand_after_a_quoted_heredoc_is_not_a_chmod_block() {
    assert_flag_exact(C3B, "unresolved_script_execution");
}
