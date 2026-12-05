//! S2 (hook site): a hook waits for the single Free Judge slot within its
//! request budget. A capacity timeout denies the call without counting toward
//! the session denial limit. The audit skip reason retains the
//! `license_capacity_timeout` wire code.

use std::sync::Arc;
use std::time::Duration;

use axum::{
    Router,
    body::Body,
    extract::DefaultBodyLimit,
    http::{Request, StatusCode, header},
    routing::post,
};
use mw_core::config::ModelWardenConfig;
use mw_core::types::{LICENSE_CAPACITY_TIMEOUT, LicenseCapacityOutcome};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tower::ServiceExt;

use crate::server::AppState;

const SESSION: &str = "5d0c7a4e-1b2f-4c3d-8e9f-0a1b2c3d4e5f";
const MARKER: &str = "mw-capacity-hook-marker";

struct Fixture {
    state: AppState,
    router: Router,
    _directory: tempfile::TempDir,
}

async fn fixture(configure: impl FnOnce(&mut ModelWardenConfig)) -> Fixture {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = false;
    config.audit.log_allowed = true;
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.kill_switch.enabled = false;
    config.on_error = "allow".into();
    config.heuristic_patterns = vec![json!({
        "name": "mw_capacity_hook_marker",
        "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": MARKER}},
        "risk_level": "high",
        "description": "Inert test marker that sends the call to the judge.",
        "enabled": "judge",
        "allowed_dirs": null
    })];
    config.judge.provider_chain = vec![
        serde_json::from_value(json!({
            "name": "capacity-judge", "model": "capacity-model",
            "endpoint": "http://127.0.0.1:9", "api_key": "synthetic-capacity-key"
        }))
        .unwrap(),
    ];
    config.loop_prevention.max_denials_per_session = 2;
    config.loop_prevention.drop_connection_on_denial_limit = true;
    configure(&mut config);
    let path = directory.path().join("config.json");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let mut state = crate::server::config_write_state(Arc::new(RwLock::new(config)), path);
    let effective = state.config.read().await.clone();
    // Test-scaled budget: a hook's slot wait ends 200 ms after its arrival.
    state.hook_budget = crate::pipeline::capacity::HookBudget {
        budget: Duration::from_millis(1_200),
        reserve: Some(Duration::from_millis(1_000)),
        margin: Duration::from_millis(100),
    };
    crate::pipeline::template::install_for_test(
        &state,
        &effective,
        crate::pipeline::template::TemplateParts {
            judge_concurrency: Some(state.judge_concurrency.clone()),
            ..crate::pipeline::template::TemplateParts::test_stores(&state)
        },
    )
    .await;
    let router = Router::new()
        .route(
            "/v1/hooks/tool-call",
            post(crate::hook_gateway::handle_hook_tool_call),
        )
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(state.clone());
    Fixture {
        state,
        router,
        _directory: directory,
    }
}

async fn post_hook(router: &Router, tool_use_id: &str, command: &str) -> (StatusCode, Value) {
    let payload = json!({
        "client": "claude-code",
        "session_id": SESSION,
        "tool_use_id": tool_use_id,
        "tool_name": "Bash",
        "tool_input": {"command": command, "description": "capacity hook test"},
        "cwd": "/tmp",
        "permission_mode": "default"
    });
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/hooks/tool-call")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn capacity_denials_do_not_count_toward_the_session_denial_limit() {
    let fixture = fixture(|_| {}).await;
    let _held = fixture
        .state
        .judge_concurrency
        .try_acquire_detailed()
        .expect("the Free fixture's only slot is free");
    // The limit is 2 strikes: a third counted denial would drop the session.
    for attempt in 1..=4 {
        let (status, verdict) = post_hook(
            &fixture.router,
            &format!("capacity-hook-{attempt}"),
            &format!("echo {MARKER}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "attempt {attempt}: {verdict}");
        assert_eq!(verdict["decision"], "deny", "attempt {attempt}: {verdict}");
        let reason = verdict["reason"].as_str().unwrap_or_default();
        assert!(
            reason.contains("[Judge capacity full]"),
            "attempt {attempt}: {verdict}"
        );
        assert!(!reason.contains("Judge unavailable"), "{verdict}");
    }
    assert!(
        !fixture
            .state
            .session_denial_tracker
            .is_dropped(SESSION, true)
    );
    let event = fixture
        .state
        .audit_store
        .events()
        .into_iter()
        .find(|event| event.call_id.as_deref() == Some("capacity-hook-4"))
        .expect("the fourth hook was evaluated");
    assert_eq!(
        event.license_capacity_outcome,
        Some(LicenseCapacityOutcome::Timeout)
    );
    assert_eq!(
        event.judge_skip_reason.as_deref(),
        Some(LICENSE_CAPACITY_TIMEOUT)
    );
}

/// Contrast: ordinary denials of the same session still reach the limit.
#[tokio::test]
async fn ordinary_hook_denials_still_reach_the_session_denial_limit() {
    let fixture = fixture(|config| {
        config.heuristic_patterns = vec![json!({
            "name": "mw_capacity_hook_block",
            "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": MARKER}},
            "risk_level": "high",
            "description": "Inert test marker that blocks the call.",
            "enabled": "true",
            "allowed_dirs": null
        })];
    })
    .await;
    for attempt in 1..=2 {
        let (_, verdict) = post_hook(
            &fixture.router,
            &format!("blocked-hook-{attempt}"),
            &format!("echo {MARKER}"),
        )
        .await;
        assert_eq!(verdict["decision"], "deny", "{verdict}");
    }
    assert!(
        fixture
            .state
            .session_denial_tracker
            .is_dropped(SESSION, true)
    );
}
