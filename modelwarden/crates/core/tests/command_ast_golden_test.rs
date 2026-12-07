//! Golden for the strict shell parser (shared-command-parser plan T0.3).
//!
//! `parse_command` must stay byte-identical: allocations and the W5M heredoc
//! sanitizer depend on it. Each corpus input maps to the SHA-256 of the JSON
//! serialization of `parse_command(input)` (Ok tree or Err value). This
//! golden is never regenerated after its baseline.

mod common;

use mw_core::command_ast::parse_command;

const FIXTURE: &str = "tests/fixtures/command_ast_golden.jsonl";

#[test]
fn strict_parser_output_is_byte_identical_to_the_golden() {
    let entries = common::load(common::FROZEN_SOURCES);
    assert!(
        entries.len() >= 1272,
        "corpus unexpectedly small: {}",
        entries.len()
    );
    let actual = entries
        .iter()
        .map(|entry| {
            let serialized = serde_json::to_string(&parse_command(&entry.command))
                .expect("parse result serializes");
            (
                entry.id.clone(),
                serde_json::Value::String(common::sha256_hex(serialized.as_bytes())),
            )
        })
        .collect();
    common::check_or_write(FIXTURE, &entries, actual);
}
