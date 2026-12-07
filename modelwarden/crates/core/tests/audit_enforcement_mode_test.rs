//! U1 of the judge plan (PLAN r4.6): the audit row's `enforcement_mode`.
//!
//! The field records which mode an evaluation ran under (`session:audit`,
//! `session:heuristics_only`, `session:offline`, `global:audit`; absent =
//! enforced normally). It is optional and skipped when absent, so a row
//! written before it keeps its exact canonical form and digest: stored day
//! files and their hash chains are untouched.
//!
//! The first two tests use only JSON and public APIs that exist before the
//! field, so they compile and pass on both sides of the change (the guard).

use mw_core::audit_chain::canonical_event_digest;
use mw_core::types::AuditEvent;
use serde_json::{Value, json};

/// A row in the shape the proxy writes today: every field it commonly fills,
/// including nested judge observation data, and no `enforcement_mode`.
fn old_row() -> Value {
    json!({
        "timestamp": "2026-11-08T10:20:58.123456789+00:00",
        "event_id": "0b1c2d3e-4f50-4a61-8b72-9c8d7e6f5a41",
        "trace_id": "6a7b8c9d-0e1f-4a2b-8c3d-4e5f6a7b8c9d",
        "session_id": "u1-guard-session",
        "call_id": "call_u1_guard",
        "tool_name": "bash",
        "tool_args_redacted": {"command": "echo mwmarker-u1"},
        "args_hash": 6_845_120_973_u64,
        "provider": "openai",
        "model": "fixture-model",
        "wire_format": "openai",
        "heuristic_result": "Flag(network_exfil)",
        "judge_result": "Ask",
        "judge_reasoning": "fixture reasoning",
        "judge_confidence": 0.8,
        "judge_model": "fixture-judge",
        "judge_provider_name": "fixture-provider",
        "judge_latency_ms": 1234,
        "judge_attempt_count": 1,
        "judge_provider_count": 1,
        "decision_source": "judge",
        "judge_routing_reason": "flagged",
        "final_action": "Ask: fixture reasoning",
        "risk_level": "medium",
        "latency_ms": 1300
    })
}

/// Deserialize a stored row into the current `AuditEvent` and back.
fn round_trip(row: &Value) -> Value {
    let event: AuditEvent = serde_json::from_value(row.clone()).expect("row deserializes");
    serde_json::to_value(&event).expect("event serializes")
}

/// Guard: a row without `enforcement_mode` writes no such key, so its
/// canonical form, and the digest a chain entry binds, are unchanged.
#[test]
fn a_row_without_the_mode_keeps_its_canonical_digest() {
    let row = old_row();
    let again = round_trip(&row);
    assert!(again.get("enforcement_mode").is_none(), "{again}");
    assert_eq!(
        canonical_event_digest(&round_trip(&again)),
        canonical_event_digest(&again),
        "a second round trip changes nothing"
    );
}

/// Guard: an older reader (this struct before the field) and the current one
/// agree on every key of an old row they both keep.
#[test]
fn an_old_rows_kept_keys_survive_the_round_trip_unchanged() {
    let row = old_row();
    let again = round_trip(&row);
    for (key, value) in again.as_object().expect("object") {
        if let Some(original) = row.get(key) {
            assert_eq!(value, original, "key {key} changed");
        }
    }
}

/// A row with the mode writes it under its own key, and it round-trips.
#[test]
fn a_row_with_the_mode_writes_and_reads_it_back() {
    for mode in [
        "session:audit",
        "session:heuristics_only",
        "session:offline",
        "global:audit",
    ] {
        let mut row = old_row();
        row["enforcement_mode"] = json!(mode);
        let event: AuditEvent = serde_json::from_value(row.clone()).expect("row deserializes");
        assert_eq!(event.enforcement_mode.as_deref(), Some(mode));
        let again = serde_json::to_value(&event).expect("event serializes");
        assert_eq!(again["enforcement_mode"], json!(mode));
        assert_ne!(
            canonical_event_digest(&again),
            canonical_event_digest(&round_trip(&old_row())),
            "the mode is part of the row's digest"
        );
    }
}

/// An event built without the mode (every writer before the resolver fills
/// it) serializes without the key.
#[test]
fn an_event_without_the_mode_serializes_without_the_key() {
    let event = AuditEvent::default();
    assert!(event.enforcement_mode.is_none());
    let value = serde_json::to_value(&event).expect("event serializes");
    assert!(value.get("enforcement_mode").is_none(), "{value}");
}

/// Evidence check over a real day file, run by hand before and after the
/// field (`MW_U1_DAY_FILE=<path> cargo test … -- --ignored --nocapture`).
/// Read-only. Every row that deserializes is round-tripped; none may gain an
/// `enforcement_mode` key, and the combined digest of all round-tripped rows
/// must be identical on both sides of the change. Prints counts and that one
/// digest only, never row content.
#[test]
#[ignore = "evidence check over a real audit day file; needs MW_U1_DAY_FILE"]
fn a_real_day_files_rows_round_trip_to_the_same_digests() {
    let path = std::env::var("MW_U1_DAY_FILE").expect("MW_U1_DAY_FILE names a day file");
    let text = std::fs::read_to_string(&path).expect("day file is readable");
    let (mut kept, mut skipped) = (0usize, 0usize);
    let mut digests = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            skipped += 1;
            continue;
        };
        let Ok(event) = serde_json::from_value::<AuditEvent>(row) else {
            skipped += 1;
            continue;
        };
        let again = serde_json::to_value(&event).expect("event serializes");
        assert!(
            again.get("enforcement_mode").is_none(),
            "an old row gained enforcement_mode"
        );
        digests.push(Value::String(canonical_event_digest(&again)));
        kept += 1;
    }
    println!(
        "u1-day-file rows_round_tripped={kept} rows_skipped={skipped} combined_digest={}",
        canonical_event_digest(&Value::Array(digests))
    );
}
