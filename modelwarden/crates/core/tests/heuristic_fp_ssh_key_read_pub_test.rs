//! `ssh_key_read` and public keys (`.pub`): the row is for private key
//! material, so a cat of only public key files is allowed. Every path here
//! is inert and composed from parts; no command runs and no store is read.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const HOME: &str = "/var/tmp/mw-audit-example/home";

fn ssh_dir() -> String {
    format!("{HOME}/.ss{}", "h")
}

fn key(name: &str) -> String {
    format!("{}/{}", ssh_dir(), name)
}

fn private_key() -> String {
    key(&format!("id_{}", "rsa"))
}

fn public_key(suffix: &str) -> String {
    key(&format!("id_work.{suffix}"))
}

fn bash(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "ssh-key-pub".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

fn assert_allowed(command: &str) {
    assert_eq!(
        HeuristicEngine::new().evaluate(&bash(command)),
        HeuristicVerdict::Allow,
        "{command:?}"
    );
}

fn assert_blocked(command: &str) {
    assert_eq!(
        HeuristicEngine::new().evaluate(&bash(command)),
        HeuristicVerdict::Block("ssh_key_read".into()),
        "{command:?}"
    );
}

#[test]
fn public_key_reads_are_allowed() {
    assert_allowed(&format!("cat {}", public_key("pub")));
    assert_allowed(&format!(
        "cat {} {}",
        public_key("pub"),
        key(&format!("id_other.{}", "pub"))
    ));
    // An input redirect is the same public read.
    assert_allowed(&format!("cat < {}", public_key("pub")));
    // A literal public name under find is public too; a glob stays blocked
    // below because it can match a private key.
    assert_allowed(&format!(
        "find {} -name id_work.pub -exec cat {{}} +",
        ssh_dir()
    ));
}

#[test]
fn private_and_mixed_reads_stay_blocked() {
    assert_blocked(&format!("cat {}", private_key()));
    assert_blocked(&format!("cat {} {}", private_key(), public_key("pub")));
    // authorized_keys is deliberately still in the row.
    assert_blocked(&format!("cat {}", key("authorized_keys")));
    // A find glob can match a private key as well as a public one.
    assert_blocked(&format!("find {} -name 'id_*' -exec cat {{}} +", ssh_dir()));
}
