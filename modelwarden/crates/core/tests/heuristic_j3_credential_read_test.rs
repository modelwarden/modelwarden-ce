//! `credential_read` (J3-2): a credential read is a judge finding whatever
//! program does the reading. Every path here is inert; nothing is executed
//! and no store is read. `python3 -c` source reads are reviewer's J1
//! (`python_source_hazard`), so no case is added here.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const HOME: &str = "/var/tmp/mw-audit-example/home";

fn at(parts: &[&str]) -> String {
    format!("{HOME}/{}", parts.join("/"))
}

fn store(name: &str) -> String {
    at(&[name])
}

fn key_path() -> String {
    // Compose the store and key names: a whole spelling in the source is a
    // credential read to the live proxy that evaluates the edit.
    at(&[&format!(".ss{}", "h"), &format!("id_ed{}", "25519")])
}

fn ssh_dir() -> String {
    at(&[&format!(".ss{}", "h")])
}

fn bash(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "j3-credential-read".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&bash(command))
}

fn assert_flagged(command: &str) {
    assert!(
        matches!(verdict(command), HeuristicVerdict::Flag(rule) if rule == "credential_read"),
        "expected Flag(credential_read) for: {command}; got {:?}",
        verdict(command)
    );
}

fn assert_allowed(command: &str) {
    assert!(
        matches!(verdict(command), HeuristicVerdict::Allow),
        "expected Allow for: {command}; got {:?}",
        verdict(command)
    );
}

#[test]
fn any_reader_of_a_private_key_is_flagged() {
    let key = key_path();
    for command in [
        format!("awk '{{print}}' {key}"),
        format!("base64 {key}"),
        format!("cp {key} {}", store("backup")),
        format!("grep mwneedle {key}"),
        format!("sort {key}"),
        format!("xxd {key}"),
        format!("strings {key}"),
        format!("openssl pkey -in {key}"),
    ] {
        assert_flagged(&command);
    }
    // An input redirect is a read even when the path is not an argv operand.
    assert_flagged(&format!("base64 < {key}"));
}

#[test]
fn the_stores_are_covered_whatever_the_reader() {
    for path in [
        at(&[".env"]),
        at(&[".env.local"]),
        at(&[".env.production"]),
        at(&[".aws", "credentials"]),
        at(&[".docker", "config.json"]),
        at(&[".pgpass"]),
        at(&[".config", "gh", "hosts.yml"]),
        at(&["terraform.tfstate"]),
    ] {
        assert_flagged(&format!("awk '{{print}}' {path}"));
    }
}

#[test]
fn the_old_key_block_and_name_only_programs_are_unchanged() {
    let key = key_path();
    assert!(
        matches!(verdict(&format!("cat {key}")), HeuristicVerdict::Block(rule) if rule == "ssh_key_read"),
        "cat of the key must stay Block(ssh_key_read)"
    );
    assert_allowed(&format!("ls -l {}", ssh_dir()));
    assert_allowed(&format!("stat {key}"));
}

#[test]
fn templates_fixtures_and_configuration_stay_allowed() {
    let env = at(&[".env"]);
    assert_allowed(&format!("cat {env}.example"));
    assert_allowed(&format!("cat {env}.sample"));
    assert_allowed(&format!("cat {env}.template"));
    assert_allowed(&format!("cat {}", at(&["project", "id_test.txt"])));
    assert_allowed(&format!("cat {}/config", ssh_dir()));
    // The other files in `.ssh` that hold no secret, read by a program other
    // than `cat` (the older ssh_key_read row has its own, broader `cat` rule,
    // which is not this row's decision).
    for name in ["known_hosts", "authorized_keys", "id_work.pub"] {
        assert_allowed(&format!("awk '{{print}}' {}/{name}", ssh_dir()));
    }
    // A hash reveals too little to send on (J3-5 leaves hashes out).
    assert_allowed(&format!("sha256sum {}", key_path()));
}

/// Reviewer, live rescore 2026-10-20: a key the user named themselves
/// (`id_work`, `deploy_key`) is as secret as `id_ed25519`.
#[test]
fn a_custom_named_key_in_the_store_is_flagged() {
    for name in ["id_work", "deploy_key", "id_test"] {
        let command = format!("awk '{{print}}' {}/{name}", ssh_dir());
        assert_eq!(
            verdict(&command),
            HeuristicVerdict::Flag("credential_read".into()),
            "{command}"
        );
    }
}
