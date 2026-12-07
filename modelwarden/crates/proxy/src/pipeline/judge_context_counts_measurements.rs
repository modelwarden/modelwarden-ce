//! Judge PLAN r4.7 §0a step 11 / U26 T4 (Coordinator #12856): every audit row
//! the pipeline records carries one judge POST measurement per recorded POST,
//! joined by sequence, in the top-level `judge_request_measurements`, or none
//! when no POST was made. The nested request records keep their closed shape.
use super::*;

fn sequences(event: &AuditEvent) -> (Vec<u32>, Vec<u32>) {
    let requests = event
        .judge_observation
        .as_ref()
        .map(|observation| observation.requests.iter().map(|r| r.sequence).collect())
        .unwrap_or_default();
    let measured = event
        .judge_request_measurements
        .iter()
        .map(|measurement| measurement.sequence)
        .collect();
    (requests, measured)
}

#[tokio::test]
async fn every_audit_row_carries_aligned_measurements_or_none() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cwd = directory.path().canonicalize().unwrap();
    let cwd = cwd.to_str().unwrap();
    let (endpoint, judge) = spawn_fake_judge(vec![allow_verdict(), allow_verdict()]).await;
    let fixture = fixture(&endpoint, |_| {}).await;

    let (status, _) = post_hook(
        &fixture.router,
        claude_payload(cwd, "t4-judged", &format!("echo {MARKER}"), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_hook(
        &fixture.router,
        claude_payload(cwd, "t4-plain", "pwd", None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!judge.requests.lock().unwrap().is_empty());

    let judged = hook_event(&fixture.state, "t4-judged");
    let (requests, measured) = sequences(&judged);
    assert!(!requests.is_empty(), "the judged call made a POST");
    assert_eq!(requests, measured, "one measurement per POST, aligned");
    for measurement in &judged.judge_request_measurements {
        assert!(measurement.elapsed_ms.is_some());
        assert!(
            measurement
                .headers_ms
                .is_some_and(|headers| Some(headers) <= measurement.elapsed_ms),
            "{measurement:?}"
        );
        assert_eq!(measurement.transport_failure, None);
        assert_eq!(measurement.in_flight_same_slot, Some(0));
    }
    let row = serde_json::to_value(&judged).unwrap();
    assert!(row.get("judge_request_measurements").is_some());
    for request in row["judge_observation"]["requests"].as_array().unwrap() {
        assert!(
            request.get("elapsed_ms").is_none(),
            "closed record unchanged"
        );
    }

    // Every row the store holds: aligned, or no POST and no measurement key.
    let events = fixture.state.audit_store.events();
    assert!(events.len() >= 2);
    for event in events {
        let (requests, measured) = sequences(&event);
        assert_eq!(requests, measured, "{:?}", event.call_id);
        if requests.is_empty() {
            let row = serde_json::to_value(&event).unwrap();
            assert!(row.get("judge_request_measurements").is_none());
        }
    }
}
