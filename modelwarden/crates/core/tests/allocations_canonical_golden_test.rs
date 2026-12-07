//! Golden for allocation canonicalization (shared-command-parser plan T0.4).
//!
//! Allocations must stay byte-identical while the command-facts layer is
//! built beside the strict parser. Each corpus input maps to the digest (or
//! error name) of every public allocation entry point that parses commands.
//! This golden is never regenerated after its baseline.

mod common;

use mw_core::allocations::seed::distributable_seed_pattern;
use mw_core::allocations::{
    AllocationKind, canonicalize_command, canonicalize_pattern, hard_safety_floor,
    is_execution_engine,
};

const FIXTURE: &str = "tests/fixtures/allocations_canonical_golden.jsonl";

fn summarize<T: std::fmt::Debug, E: std::fmt::Debug>(result: Result<T, E>) -> String {
    match result {
        Ok(value) => format!("ok:{}", common::sha256_hex(format!("{value:?}").as_bytes())),
        Err(error) => format!("err:{error:?}"),
    }
}

#[test]
fn allocation_canonicalization_is_byte_identical_to_the_golden() {
    let entries = common::load(common::FROZEN_SOURCES);
    let actual = entries
        .iter()
        .map(|entry| {
            let command = entry.command.as_str();
            let value = serde_json::json!({
                "canonicalize_command": summarize(canonicalize_command(command)),
                "canonicalize_pattern_template":
                    summarize(canonicalize_pattern(command, AllocationKind::Template)),
                "hard_safety_floor_exact":
                    summarize(hard_safety_floor(command, AllocationKind::Exact)),
                "is_execution_engine_exact":
                    summarize(is_execution_engine(command, AllocationKind::Exact)),
                "seed_pattern_exact":
                    summarize(distributable_seed_pattern(command, AllocationKind::Exact)),
                "seed_pattern_template":
                    summarize(distributable_seed_pattern(command, AllocationKind::Template)),
            });
            (entry.id.clone(), value)
        })
        .collect();
    common::check_or_write(FIXTURE, &entries, actual);
}
