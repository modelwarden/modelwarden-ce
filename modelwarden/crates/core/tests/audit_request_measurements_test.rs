//! Judge PLAN r4.7 §0a step 11 / U26 T4, storage (Coordinator #12856).
//!
//! Each judge POST's measurements (elapsed time, a fixed failure label, the
//! slot's in-flight count) are stored in an optional top-level audit field,
//! `judge_request_measurements`, joined to `judge_observation.requests` by the
//! POST `sequence`. The nested observation keeps its closed schema exactly, so
//! a binary from before this field reads the whole row and ignores only the
//! measurements; the chain verifies the stored rows; a newer binary reads the
//! measurements back.

use ed25519_dalek::SigningKey;
use mw_core::audit_chain::{AuditChainWriter, ChainVerifier};
use mw_core::judge_observation::{
    EvaluationOrigin, JudgeObservation, JudgeProviderIdentity, JudgeRequestMeasurement,
    JudgeRequestObservation, JudgeRequestOutcome, JudgeTransport, JudgeTransportFailure,
};
use mw_core::types::AuditEvent;
use serde_json::Value;

const NEW_FIELD: &str = "judge_request_measurements";

fn request(sequence: u32, status: Option<u16>) -> JudgeRequestObservation {
    JudgeRequestObservation {
        sequence,
        provider: JudgeProviderIdentity {
            name: "fixture-judge".into(),
            model: "fixture-model".into(),
            endpoint_origin: "http://127.0.0.1:12345".into(),
            transport: JudgeTransport::ChatCompletions,
        },
        self_consistency_round: 0,
        multi_turn: false,
        oauth_resend: false,
        outcome: if status.is_some() {
            JudgeRequestOutcome::ResponseHeaders
        } else {
            JudgeRequestOutcome::TransportError
        },
        status,
    }
}

fn measurements() -> Vec<JudgeRequestMeasurement> {
    vec![
        JudgeRequestMeasurement {
            sequence: 1,
            headers_ms: None,
            elapsed_ms: Some(30_000),
            transport_failure: Some(JudgeTransportFailure::Timeout),
            in_flight_same_slot: Some(1),
        },
        JudgeRequestMeasurement {
            sequence: 2,
            headers_ms: Some(900),
            elapsed_ms: Some(4_300),
            transport_failure: None,
            in_flight_same_slot: Some(0),
        },
    ]
}

fn event() -> AuditEvent {
    let mut observation = JudgeObservation::new(EvaluationOrigin::Runtime);
    observation.outbound_post_count = 2;
    observation.response_observed_count = 1;
    observation.requests = vec![request(1, None), request(2, Some(200))];
    observation.request_measurements = measurements();
    AuditEvent {
        tool_name: "bash".into(),
        final_action: "Allow".into(),
        judge_request_measurements: observation.request_measurements.clone(),
        judge_observation: Some(observation),
        ..AuditEvent::default()
    }
}

/// An older binary's reader: the nested observation is the closed schema it
/// already knows, and the top level ignores a key it does not know, so the
/// whole row is read with only the measurements left out.
#[test]
fn an_older_reader_reads_the_whole_row_and_ignores_only_the_measurements() {
    let row = serde_json::to_value(event()).unwrap();
    assert_eq!(
        row[NEW_FIELD],
        serde_json::to_value(measurements()).unwrap()
    );

    let nested: JudgeObservation =
        serde_json::from_value(row["judge_observation"].clone()).expect("closed schema");
    assert_eq!(
        serde_json::to_value(&nested).unwrap(),
        row["judge_observation"],
        "the nested observation is unchanged"
    );
    for request in row["judge_observation"]["requests"].as_array().unwrap() {
        for key in [
            "headers_ms",
            "elapsed_ms",
            "transport_failure",
            "in_flight_same_slot",
        ] {
            assert!(
                request.get(key).is_none(),
                "{key} stays out of the closed record"
            );
        }
    }

    // Present the measurements under a name this binary does not know, as an
    // older binary sees `judge_request_measurements`.
    let mut older_view = row.clone();
    let object = older_view.as_object_mut().unwrap();
    let moved = object.remove(NEW_FIELD).unwrap();
    object.insert("a_field_from_a_newer_binary".into(), moved);
    let read: AuditEvent = serde_json::from_value(older_view).expect("the whole row is read");
    assert!(read.judge_request_measurements.is_empty());
    let mut expected = row.clone();
    expected.as_object_mut().unwrap().remove(NEW_FIELD);
    assert_eq!(
        serde_json::to_value(&read).unwrap(),
        expected,
        "everything but the measurements is read back"
    );
}

/// A newer binary (after a re-upgrade) reads the measurements back, joined to
/// the requests by sequence.
#[test]
fn a_newer_reader_recovers_the_measurements() {
    let row = serde_json::to_value(event()).unwrap();
    let read: AuditEvent = serde_json::from_value(row).unwrap();
    assert_eq!(read.judge_request_measurements, measurements());
    let sequences: Vec<u32> = read
        .judge_observation
        .unwrap()
        .requests
        .iter()
        .map(|request| request.sequence)
        .collect();
    let measured: Vec<u32> = read
        .judge_request_measurements
        .iter()
        .map(|measurement| measurement.sequence)
        .collect();
    assert_eq!(sequences, measured);
}

/// A row with no judge POSTs carries no measurement key at all.
#[test]
fn a_row_without_posts_has_no_measurement_key() {
    let row = serde_json::to_value(AuditEvent::default()).unwrap();
    assert!(row.get(NEW_FIELD).is_none());
    let read: AuditEvent = serde_json::from_value(row).unwrap();
    assert!(read.judge_request_measurements.is_empty());
}

/// The audit chain binds and verifies the stored rows, measurements included.
#[test]
fn the_chain_verifies_rows_that_carry_measurements() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = directory.path().join("audit_chain.jsonl");
    let key = SigningKey::from_bytes(&[73u8; 32]);
    let writer = AuditChainWriter::new(&path, 1, key.clone()).unwrap();
    let first = event();
    let mut second = event();
    second.judge_request_measurements[0].elapsed_ms = Some(29_999);
    let entry = writer.append(&first).unwrap();
    writer.append(&second).unwrap();
    assert!(entry.matches_event(&first));
    assert!(!entry.matches_event(&second), "the measurements are bound");

    let report = ChainVerifier::verify(&path, &key.verifying_key().to_bytes());
    assert!(report.valid, "{report:?}");
    assert_eq!(report.records_checked, 2);

    let text = std::fs::read_to_string(&path).unwrap();
    let rows: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        rows.iter().all(|row| row.to_string().contains(NEW_FIELD)),
        "the stored rows carry the field"
    );
}

/// review #12988: after a rollback, this binary must still read a row written
/// by a later version: a measurement with a field it does not know and a
/// failure label it does not know. The whole row is read and every known
/// field is intact.
#[test]
fn a_row_from_a_later_measurement_version_still_reads() {
    let mut row = serde_json::to_value(event()).unwrap();
    row[NEW_FIELD][0]["queued_ms"] = serde_json::json!(120);
    row[NEW_FIELD][1]["transport_failure"] = serde_json::json!("dns_failure");
    let read: AuditEvent = serde_json::from_value(row).expect("the whole row is read");
    assert_eq!(read.tool_name, "bash");
    assert_eq!(read.final_action, "Allow");
    assert_eq!(read.judge_request_measurements.len(), 2);
    let first = &read.judge_request_measurements[0];
    assert_eq!(first.sequence, 1);
    assert_eq!(first.elapsed_ms, Some(30_000));
    assert_eq!(
        first.transport_failure,
        Some(JudgeTransportFailure::Timeout)
    );
    assert_eq!(first.in_flight_same_slot, Some(1));
    let second = &read.judge_request_measurements[1];
    assert_eq!(second.sequence, 2);
    assert_eq!(second.headers_ms, Some(900));
    assert_eq!(second.elapsed_ms, Some(4_300));
    assert!(
        !matches!(
            second.transport_failure,
            None | Some(JudgeTransportFailure::Timeout)
                | Some(JudgeTransportFailure::Connect)
                | Some(JudgeTransportFailure::Other)
                | Some(JudgeTransportFailure::Cancelled)
        ),
        "{second:?}"
    );
    assert_eq!(
        read.judge_observation.as_ref().map(|o| o.requests.len()),
        Some(2)
    );
}

/// Coordinator #13003: the chain binds and verifies a row written by a later
/// version (a measurement field and a label this binary does not know), and
/// this binary still reads that stored row as an `AuditEvent`. The chain
/// hashes the stored JSON, not this binary's typed view of it.
#[test]
fn the_chain_verifies_a_later_versions_row_and_it_still_reads() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = directory.path().join("audit_chain.jsonl");
    let key = SigningKey::from_bytes(&[91u8; 32]);
    let writer = AuditChainWriter::new(&path, 1, key.clone()).unwrap();
    let mut later = serde_json::to_value(event()).unwrap();
    later[NEW_FIELD][0]["queued_ms"] = serde_json::json!(120);
    later[NEW_FIELD][1]["transport_failure"] = serde_json::json!("dns_failure");
    let entry = writer.append(&later).unwrap();
    assert!(entry.matches_event(&later));

    let report = ChainVerifier::verify(&path, &key.verifying_key().to_bytes());
    assert!(report.valid, "{report:?}");
    assert_eq!(report.records_checked, 1);

    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("queued_ms") && text.contains("dns_failure"));
    let stored: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    let stored_event = stored
        .get("event")
        .cloned()
        .unwrap_or_else(|| stored.clone());
    let read: AuditEvent =
        serde_json::from_value(stored_event).expect("the stored later row still reads");
    assert_eq!(read.judge_request_measurements.len(), 2);
    assert_eq!(read.judge_request_measurements[0].elapsed_ms, Some(30_000));
}
