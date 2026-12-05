//! Native buffered request progress and coherent source admission.

use super::*;
use std::time::Duration;

#[tokio::test]
async fn a_live_hook_judge_does_not_hold_an_unrelated_buffered_request() {
    const HOOK_MARKER: &str = "free-hook-judge-fixture";
    let mut judge = crate::pipeline::gated_http_judge::spawn().await;
    let world = World::new(false, |config| {
        judge.configure(config);
        config.heuristic_patterns.push(json!({
            "name": "free_hook_judge_fixture",
            "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": HOOK_MARKER}},
            "risk_level": "high",
            "description": "Inert hook Judge fixture.",
            "enabled": "judge",
            "allowed_dirs": null
        }));
    })
    .await;
    let request = Request::builder()
        .method("POST")
        .uri("/v1/hooks/tool-call")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({
            "client": "claude-code",
            "session_id": "native-hook-in-flight",
            "tool_use_id": "toolu_native_hook_waiting",
            "tool_name": "Bash",
            "tool_input": {"command": format!("echo {HOOK_MARKER}"), "description": "Inert fixture"},
            "cwd": "/tmp",
            "permission_mode": "default"
        }).to_string()))
        .unwrap();
    let router = world.build.router.clone();
    let hook = tokio::spawn(async move { router.oneshot(request).await.unwrap() });

    let prompt = judge.arrival().await;
    assert!(prompt.contains(HOOK_MARKER), "{prompt}");
    assert_eq!(judge.in_flight(), 1);
    let buffered = tokio::time::timeout(
        Duration::from_secs(10),
        world.call(Some("native-buffered-neighbor"), false),
    )
    .await
    .expect("the unflagged native buffered call must finish");
    assert!(buffered.contains("behavioral-fixture-1.txt"), "{buffered}");
    assert_eq!(judge.in_flight(), 1);
    assert!(!hook.is_finished());

    judge.release(1);
    let response = tokio::time::timeout(Duration::from_secs(10), hook)
        .await
        .expect("the released hook must finish")
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let verdict: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(verdict["decision"], "none", "{verdict}");
    assert_eq!(judge.high_water(), 1);
}

#[tokio::test]
async fn buffered_request_waits_for_the_matching_config_and_template() {
    const BLOCKED: &str = "free-buffered-admission-fixture";
    let world = World::new(false, |_| {}).await;
    let state = &world.build.state;
    let generation = state.pipeline_templates.current().generation();

    // Match the publication lock order before polling the actual request.
    let writer = state.config_write_lock.lock().await;
    let request = world.call(Some("native-buffered-paired"), false);
    tokio::pin!(request);
    assert!(futures::poll!(request.as_mut()).is_pending());
    assert!(world.receiver.0.lock().unwrap().is_empty());
    {
        let mut current = state.config.write().await;
        let mut candidate = current.clone();
        candidate.heuristic_patterns.push(json!({
            "name": BLOCKED,
            "pattern_type": {"ArgRegex": {
                "cmd": "read_file",
                "regex": "behavioral-fixture-1[.]txt"
            }},
            "risk_level": "critical",
            "description": BLOCKED,
            "enabled": "true",
            "allowed_dirs": null
        }));
        crate::config_application::replace_pipeline_for_config(state, &candidate);
        *current = candidate;
    }
    assert_eq!(
        state.pipeline_templates.current().generation(),
        generation + 1
    );
    drop(writer);

    let wire = tokio::time::timeout(Duration::from_secs(10), request)
        .await
        .expect("the request must run after publication");
    assert!(!wire.contains("behavioral-fixture-1.txt"), "{wire}");
    assert_eq!(world.receiver.0.lock().unwrap().len(), 1);
    let events = world.build.audit_store.get_events(0, 10);
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.session_id, "native-buffered-paired");
    assert!(event.final_action.starts_with("Deny"), "{event:?}");
    assert!(event.heuristic_result.starts_with("block:"), "{event:?}");
    assert!(event.heuristic_result.contains(BLOCKED), "{event:?}");
    assert!(world.build.error_store.lock().unwrap().is_empty());
}
