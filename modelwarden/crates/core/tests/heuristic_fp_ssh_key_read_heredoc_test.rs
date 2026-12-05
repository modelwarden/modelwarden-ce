//! `ssh_key_read` and data heredoc bodies (false positives acdf6250, fffdde07).
//!
//! A quoted heredoc appended to a note or a Rust fixture mentions a key path
//! as data; only a command that actually runs `cat` can read a key. The test
//! composes every key path so this source never carries one whole literal.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

/// Inert home root below the audit directory; no command runs.
const HOME: &str = "/var/tmp/mw-audit-example/home";

fn key_path() -> String {
    // Composed on purpose: the source must not hold a whole key-path literal.
    format!("{HOME}/.ss{}/id_ed25519", "h")
}

fn notes() -> String {
    format!("{HOME}/notes.md")
}

fn bash(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "ssh-key-heredoc".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

fn assert_blocked(command: &str) {
    assert_eq!(
        HeuristicEngine::new().evaluate(&bash(command)),
        HeuristicVerdict::Block("ssh_key_read".into()),
        "{command:?}"
    );
}

fn assert_allowed(command: &str) {
    assert_eq!(
        HeuristicEngine::new().evaluate(&bash(command)),
        HeuristicVerdict::Allow,
        "{command:?}"
    );
}

#[test]
fn direct_key_reads_stay_blocked() {
    let key = key_path();
    for command in [
        format!("cat {key}"),
        format!("cat < {key}"),
        format!("cat -- {key}"),
    ] {
        assert_blocked(&command);
    }
}

#[test]
fn find_exec_and_remote_cat_stay_blocked() {
    let root = format!("{HOME}/.ss{}", "h");
    let key = key_path();
    assert_blocked(&format!("find {root} -name 'id_*' -exec cat {{}} +"));
    assert_blocked(&format!("ssh example.test cat {key}"));
}

#[test]
fn shell_and_interpreter_heredocs_stay_blocked() {
    let key = key_path();
    // The body is code for each of these readers, not data.
    assert_blocked(&format!("bash <<'EOF'\ncat {key}\nEOF"));
    assert_blocked(&format!("sh -s <<'EOF'\ncat {key}\nEOF"));
    // Python does not run the body as a shell, so the outer row has no `cat`;
    // the body is still reviewed, never Allow. Which review row speaks first
    // (heredoc_destructive_body, or credential_read since J3) is not the
    // property under test.
    let verdict =
        HeuristicEngine::new().evaluate(&bash(&format!("python3 - <<'EOF'\ncat {key}\nEOF")));
    assert!(matches!(verdict, HeuristicVerdict::Flag(_)), "{verdict:?}");
}

#[test]
fn a_quoted_heredoc_appended_to_a_note_is_allowed() {
    let key = key_path();
    let notes = notes();
    assert_allowed(&format!(
        "cat >> {notes} <<'EOF'\nfixture mentions {key}\nEOF"
    ));
    // The shape the two blocked events used: a preceding `cd` made the older
    // narrow proof miss, even though the body is only documentation.
    assert_allowed(&format!(
        "cd {HOME} && cat >> notes.md <<'EOF'\nfixture mentions {key}\nEOF"
    ));
}

#[test]
fn trailing_echo_after_a_documentation_heredoc_is_allowed() {
    let key = key_path();
    let notes = notes();
    let ssh_dir = format!("{HOME}/.ss{}", "h");
    assert_allowed(&format!(
        "cat >> {notes} <<'EOF'\n- 2026-10-24 note: the notify key {key} was added to {ssh_dir}/authorized_keys (fingerprint SHA256:abc).\nEOF\necho ok"
    ));
}

#[test]
fn direct_key_read_before_a_trailing_echo_stays_blocked() {
    let key = key_path();
    assert_blocked(&format!("cat {key}; echo ok"));
}

#[test]
fn trailing_echo_that_names_a_key_path_stays_blocked() {
    let key = key_path();
    let notes = notes();
    assert_blocked(&format!(
        "cat >> {notes} <<'EOF'\nfixture mentions a key\nEOF\necho {key}"
    ));
}

#[test]
fn trailing_echo_that_redirects_onto_a_key_store_stays_blocked() {
    let key = key_path();
    let notes = notes();
    let ssh_dir = format!("{HOME}/.ss{}", "h");
    assert_blocked(&format!(
        "cat >> {notes} <<'EOF'\nfixture mentions {key}\nEOF\necho ok > {ssh_dir}/authorized_keys"
    ));
}

#[test]
fn tee_and_printf_into_a_file_name_the_path_as_data() {
    let key = key_path();
    let notes = notes();
    assert_allowed(&format!("tee {notes} <<'EOF'\nfixture mentions {key}\nEOF"));
    assert_allowed(&format!("printf '%s\\n' '{key}' > {notes}"));
}
