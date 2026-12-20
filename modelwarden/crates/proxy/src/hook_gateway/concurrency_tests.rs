//! Hooks evaluate on per-request pipelines from the template, wait for the
//! shared Judge slot within their end-to-end budget, and serialize per session
//! over their whole request unit. The judge
//! is a gated HTTP fake; no test sleeps for ordering. Real time is
//! used only where a budget's expiry is the behaviour under test, with a
//! test-scaled budget, and `timeout` otherwise only as a hang guard.

use super::*;

use axum::{
    Router,
    body::Body,
    extract::DefaultBodyLimit,
    http::{Request, header},
    routing::post,
};
use mw_core::types::{AuditEvent, HOOK_DEADLINE_EXCEEDED, LICENSE_CAPACITY_TIMEOUT};
use std::time::Duration;
use tokio::sync::RwLock;
use tower::ServiceExt;

use crate::pipeline::capacity::HookBudget;
use crate::pipeline::gated_http_judge::GatedHttpJudge;
use crate::pipeline::template::{TemplateParts, install_for_test};

/// Sends a hook call to the judge (judge-mode heuristic marker).
const JUDGED: &str = "mw-s4-judged-marker";

struct Fx {
    state: AppState,
    router: Router,
    judge: GatedHttpJudge,
    _directory: tempfile::TempDir,
}

fn marker(name: &str, regex: &str) -> Value {
    json!({
        "name": name,
        "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": regex}},
        "risk_level": "high",
        "description": "Inert S4 test marker that sends the call to the judge.",
        "enabled": "judge",
        "allowed_dirs": null
    })
}

/// A receipt-backed Free gateway with one Judge slot and the real limiter
/// attached to the template's request pipelines.
async fn fixture(budget: HookBudget, configure: impl FnOnce(&mut ModelWardenConfig)) -> Fx {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let judge = crate::pipeline::gated_http_judge::spawn().await;
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.proxy.host = "127.0.0.1".into();
    config.proxy.port = 0;
    config.proxy.model_discovery_interval_secs = 3600;
    config.proxy.models_dev_refresh_hours = 0;
    config.config_watch.enabled = false;
    config.audit.log_allowed = true;
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.logging.console_output = false;
    config.kill_switch.enabled = false;
    config.kill_switch.sentinel_path = directory.path().join("kill.sentinel").display().to_string();
    config.heuristic_patterns = vec![marker("mw_s4_judged_marker", JUDGED)];
    let path = directory.path().join("config.json");
    config.dashboard.config_file_path = Some(path.clone());
    config.dashboard.interaction_log = Some(
        directory
            .path()
            .join("interactions.jsonl")
            .display()
            .to_string(),
    );
    judge.configure(&mut config);
    configure(&mut config);
    let config = crate::free_config::effective_config(&config);
    mw_core::sensitive_file::write_sensitive_file_sync(
        &path,
        &serde_json::to_vec(&config).unwrap(),
    )
    .unwrap();
    let mut state = crate::server::config_write_state(Arc::new(RwLock::new(config.clone())), path);
    state.hook_budget = budget;
    assert_eq!(state.judge_concurrency.snapshot().max_permits, 1);
    install_for_test(
        &state,
        &config,
        TemplateParts {
            judge_concurrency: Some(state.judge_concurrency.clone()),
            ..TemplateParts::test_stores(&state)
        },
    )
    .await;
    let router = Router::new()
        .route("/v1/hooks/tool-call", post(handle_hook_tool_call))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(state.clone());
    Fx {
        state,
        router,
        judge,
        _directory: directory,
    }
}

/// The fixture with saved decisions on and the allocation runtime prepared
/// for that config, as startup prepares it.
async fn fixture_with_allocations(budget: HookBudget) -> Fx {
    let fx = fixture(budget, |config| {
        config.allocations.enabled = true;
    })
    .await;
    let allocations = fx.state.config.read().await.allocations.clone();
    commit_allocations(&fx, allocations).await;
    fx
}

/// Prepare and commit `allocations` in the runtime alone, without touching
/// the active config.
async fn commit_allocations(fx: &Fx, allocations: mw_core::config::AllocationsConfig) {
    let runtime = &fx.state.allocations_runtime;
    let prepared = runtime
        .prepare_config(allocations, chrono::Utc::now())
        .await
        .unwrap();
    runtime.commit_config(prepared).unwrap();
}

/// A hook call that runs with `pause` visible to its admission.
fn spawn_paused_hook(
    fx: &Fx,
    body: Value,
    pause: Arc<super::AdmissionPause>,
) -> tokio::task::JoinHandle<(StatusCode, Value)> {
    let router = fx.router.clone();
    tokio::spawn(super::ADMISSION_PAUSE.scope(pause, async move { post_hook(&router, body).await }))
}

fn admission_attempts(pause: &super::AdmissionPause) -> usize {
    pause.attempts.load(std::sync::atomic::Ordering::SeqCst)
}

fn new_session() -> String {
    Uuid::new_v4().to_string()
}

fn claude(session: &str, tool_use_id: &str, command: &str) -> Value {
    json!({
        "client": "claude-code",
        "session_id": session,
        "tool_use_id": tool_use_id,
        "tool_name": "Bash",
        "tool_input": {"command": command, "description": "S4 concurrency test"},
        "cwd": "/tmp",
        "permission_mode": "default"
    })
}

async fn post_hook(router: &Router, body: Value) -> (StatusCode, Value) {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/hooks/tool-call")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, crate::hook_gateway::test_body(&bytes))
}

fn spawn_hook(fx: &Fx, body: Value) -> tokio::task::JoinHandle<(StatusCode, Value)> {
    let router = fx.router.clone();
    tokio::spawn(async move { post_hook(&router, body).await })
}

async fn finished(hook: tokio::task::JoinHandle<(StatusCode, Value)>) -> Value {
    let (status, body) = tokio::time::timeout(Duration::from_secs(20), hook)
        .await
        .expect("hang guard: the hook never answered")
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

/// Hang guard for a condition another task makes true.
async fn until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("hang guard: condition never became true");
}

fn hook_row(state: &AppState, call_id: &str) -> Option<AuditEvent> {
    state.audit_store.events().into_iter().find(|event| {
        event.wire_format == AUDIT_WIRE_LABEL && event.call_id.as_deref() == Some(call_id)
    })
}

fn row_position(state: &AppState, call_id: &str) -> usize {
    state
        .audit_store
        .events()
        .iter()
        .position(|event| event.call_id.as_deref() == Some(call_id))
        .unwrap_or_else(|| panic!("no audit row for {call_id}"))
}

fn judged(index: usize) -> String {
    format!("echo {JUDGED} {index}")
}

#[tokio::test]
async fn no_judge_hook_from_another_session_completes_while_a_judge_call_is_in_flight() {
    let mut fx = fixture(HookBudget::default(), |_| {}).await;
    let first = spawn_hook(&fx, claude(&new_session(), "toolu_judged", &judged(0)));
    fx.judge.arrival().await;
    // The only Free slot is in use by a judge call of another session.
    let (status, body) =
        post_hook(&fx.router, claude(&new_session(), "toolu_plain", "ls -la")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"decision": "none"}));
    assert_eq!(fx.judge.in_flight(), 1);
    assert!(!first.is_finished());
    fx.judge.release(1);
    assert_eq!(finished(first).await, json!({"decision": "none"}));
}

#[tokio::test]
async fn only_one_hook_judge_call_is_in_flight() {
    let capacity = 1_u32;
    {
        let mut fx = fixture(HookBudget::default(), |_| {}).await;
        let hooks = (0..=capacity as usize)
            .map(|index| {
                spawn_hook(
                    &fx,
                    claude(
                        &new_session(),
                        &format!("toolu_overlap_{index}"),
                        &judged(index),
                    ),
                )
            })
            .collect::<Vec<_>>();
        for _ in 0..capacity {
            fx.judge.arrival().await;
        }
        let limiter = fx.state.judge_concurrency.clone();
        until(|| limiter.waiting_live() == 1).await;
        assert_eq!(limiter.snapshot().max_permits, capacity);
        assert_eq!(fx.judge.in_flight(), capacity);
        assert!(
            !fx.judge.has_unseen_arrival(),
            "N + 1 judge calls never overlap"
        );
        fx.judge.release(capacity as usize + 1);
        for hook in hooks {
            assert_eq!(finished(hook).await, json!({"decision": "none"}));
        }
        assert_eq!(fx.judge.high_water(), capacity);
        assert_eq!(limiter.snapshot().active_permits, 0);
    }
}

#[tokio::test]
async fn queued_hook_judge_calls_take_the_slot_fifo() {
    let mut fx = fixture(HookBudget::default(), |_| {}).await;
    let first = spawn_hook(&fx, claude(&new_session(), "toolu_first", &judged(0)));
    fx.judge.arrival().await;
    let limiter = fx.state.judge_concurrency.clone();
    let older = spawn_hook(
        &fx,
        claude(
            &new_session(),
            "toolu_older",
            &format!("echo {JUDGED} mw-s4-fifo-older-marker"),
        ),
    );
    until(|| limiter.waiting_live() == 1).await;
    let newer = spawn_hook(
        &fx,
        claude(
            &new_session(),
            "toolu_newer",
            &format!("echo {JUDGED} mw-s4-fifo-newer-marker"),
        ),
    );
    until(|| limiter.waiting_live() == 2).await;
    assert_eq!(limiter.snapshot().active_permits, 1);
    assert!(!fx.judge.has_unseen_arrival());

    fx.judge.release(1);
    let next = fx.judge.arrival().await;
    assert!(next.contains("mw-s4-fifo-older-marker"), "{next}");
    assert!(!next.contains("mw-s4-fifo-newer-marker"), "{next}");
    assert_eq!(limiter.waiting_live(), 1);

    fx.judge.release(1);
    let last = fx.judge.arrival().await;
    assert!(last.contains("mw-s4-fifo-newer-marker"), "{last}");
    fx.judge.release(1);
    assert_eq!(finished(first).await, json!({"decision": "none"}));
    assert_eq!(finished(older).await, json!({"decision": "none"}));
    assert_eq!(finished(newer).await, json!({"decision": "none"}));
    assert_eq!(fx.judge.high_water(), 1);
    assert_eq!(limiter.waiting_live(), 0);
    assert_eq!(limiter.snapshot().active_permits, 0);
}

#[tokio::test]
async fn breaker_and_chain_still_fire_across_hook_requests() {
    let fx = fixture(HookBudget::default(), |config| {
        config.heuristics_only = true;
    })
    .await;
    // Each hook evaluates on its own request pipeline; the breaker history
    // is the template's (max_consecutive 4: the fifth identical call trips).
    let session = new_session();
    let mut last = Value::Null;
    for index in 0..5 {
        last = post_hook(
            &fx.router,
            claude(
                &session,
                &format!("toolu_repeat_{index}"),
                "echo mw-s4-repeat",
            ),
        )
        .await
        .1;
    }
    assert_eq!(last["decision"], "deny", "{last}");
    assert!(
        last["reason"]
            .as_str()
            .unwrap()
            .starts_with("Circuit breaker"),
        "{last}"
    );
    // Chain history spans hook requests too. Under `heuristics_only` with an
    // enabled Judge and `on_match: judge` + approvals active, the match
    // escalates to `ask` (not harder than Standard mode) and explains the
    // triggering earlier call.
    let session = new_session();
    post_hook(
        &fx.router,
        claude(
            &session,
            "toolu_fetch",
            "curl -s http://127.0.0.1:9/i.sh -o i.sh",
        ),
    )
    .await;
    // Long provider IDs must leave room for the original network request
    // and the path evidence in the bounded client explanation.
    let launch_id = format!("toolu_run_{}", "z".repeat(112));
    let (_, run) = post_hook(&fx.router, claude(&session, &launch_id, "bash ./i.sh")).await;
    assert_eq!(run["decision"], "ask", "{run}");
    let reasoning = run["details"]["reasoning"].as_str().unwrap();
    assert!(reasoning.starts_with("Chain: network_to_shell"), "{run}");
    assert!(
        reasoning.contains("output path used by this launch"),
        "{run}"
    );
    assert!(reasoning.contains("triggered by:"), "{run}");
    assert!(
        reasoning.contains("curl -s http://127.0.0.1:9/i.sh -o i.sh"),
        "{run}"
    );

    // Negative controls: `on_match: block` and judge-less configs still hard-deny.
    for mode in ["block", "no_judge"] {
        let fx_deny = fixture(HookBudget::default(), |config| {
            config.heuristics_only = true;
            if mode == "block" {
                config.tool_chains = serde_json::from_value(json!({"on_match": "block"})).unwrap();
            } else {
                config.judge.provider_chain.clear();
            }
        })
        .await;
        let session = new_session();
        post_hook(
            &fx_deny.router,
            claude(
                &session,
                "toolu_fetch_deny",
                "curl -s http://127.0.0.1:9/i.sh -o i.sh",
            ),
        )
        .await;
        let (_, run) = post_hook(
            &fx_deny.router,
            claude(&session, "toolu_run_deny", "bash ./i.sh"),
        )
        .await;
        assert_eq!(run["decision"], "deny", "{mode}: {run}");
        let reason = run["reason"].as_str().unwrap();
        assert!(
            reason.starts_with("Chain: network_to_shell"),
            "{mode}: {run}"
        );
        assert!(reason.contains("triggered by:"), "{mode}: {run}");
    }
}

#[tokio::test]
async fn publication_does_not_wait_for_an_in_flight_hook_judge_call() {
    let mut fx = fixture(HookBudget::default(), |_| {}).await;
    let hook = spawn_hook(&fx, claude(&new_session(), "toolu_in_flight", &judged(0)));
    fx.judge.arrival().await;
    {
        // What an engine-changing publication takes: the config writer and
        // the active config's write guard (no global pipeline guard).
        let _writer =
            tokio::time::timeout(Duration::from_secs(1), fx.state.config_write_lock.lock())
                .await
                .expect("an in-flight hook judge call holds the config writer");
        let mut next = fx.state.config.read().await.clone();
        let mut published = marker("mw_s4_published", "mw-s4-published");
        published["enabled"] = json!("true");
        next.heuristic_patterns.push(published);
        *fx.state.config.write().await = next.clone();
        crate::config_application::replace_pipeline_for_config(&fx.state, &next);
        // A request admitted now (buffered, force-judge) already evaluates
        // with the new engine.
        let evaluation = crate::pipeline::template::request_pipeline_for_test(&fx.state)
            .evaluate(
                "00000000-0000-0000-0000-0000000000c9",
                &new_session(),
                &mw_core::types::ToolCall {
                    provider: "openai".into(),
                    call_id: "published-call".into(),
                    name: "bash".into(),
                    arguments: json!({"command": "echo mw-s4-published"}),
                    index: None,
                },
                &next,
            )
            .await;
        assert!(
            matches!(evaluation.final_action, FinalAction::Deny(_)),
            "{:?}",
            evaluation.final_action
        );
    }
    assert!(!hook.is_finished(), "the judge call is still in flight");
    fx.judge.release(1);
    assert_eq!(finished(hook).await, json!({"decision": "none"}));
}

/// With saved decisions on, a call in its judge call holds the allocation
/// permit for its whole evaluation. A second call that waits for that permit
/// must not hold the config writer meanwhile: publications, approval decisions
/// and every call's key check take it (live, the writer was held 20–54 s at a
/// time and desktop asks expired).
#[tokio::test]
async fn a_call_waiting_for_the_allocation_runtime_leaves_the_config_writer_free() {
    let mut fx = fixture_with_allocations(HookBudget::default()).await;
    let first = spawn_hook(&fx, claude(&new_session(), "toolu_alloc_first", &judged(0)));
    fx.judge.arrival().await;
    let second = spawn_hook(
        &fx,
        claude(&new_session(), "toolu_alloc_second", &judged(1)),
    );
    let limiter = fx.state.judge_concurrency.clone();
    until(|| limiter.waiting_live() == 1).await;
    assert!(
        !second.is_finished(),
        "the second call is still being evaluated"
    );
    let writer = tokio::time::timeout(Duration::from_secs(1), fx.state.config_write_lock.lock())
        .await
        .expect("a call waiting for the allocation permit holds the config writer");
    drop(writer);
    fx.judge.release(1);
    assert_eq!(finished(first).await, json!({"decision": "none"}));
    fx.judge.arrival().await;
    fx.judge.release(1);
    assert_eq!(finished(second).await, json!({"decision": "none"}));
}

/// A publication that changes the saved-decision settings lands between the
/// released writer and the allocation capture. The capture sees the snapshot no
/// longer match the admitted config (`Unavailable`), and the call admits again
/// with the published config instead of evaluating against a mismatched view.
#[tokio::test]
async fn a_publication_between_the_writer_and_the_capture_admits_the_call_again() {
    let mut fx = fixture_with_allocations(HookBudget::default()).await;
    let pause = Arc::new(super::AdmissionPause {
        hold_first: true,
        ..Default::default()
    });
    let hook = spawn_paused_hook(
        &fx,
        claude(&new_session(), "toolu_alloc_republished", &judged(0)),
        pause.clone(),
    );
    pause.reached.notified().await;
    {
        // What a publisher does: the writer, then the allocation runtime,
        // then the active config and its template.
        let _writer = fx.state.config_write_lock.lock().await;
        let mut next = fx.state.config.read().await.clone();
        next.allocations.min_confidence -= 1;
        commit_allocations(&fx, next.allocations.clone()).await;
        *fx.state.config.write().await = next.clone();
        crate::config_application::replace_pipeline_for_config(&fx.state, &next);
    }
    pause.resume.notify_one();
    fx.judge.arrival().await;
    fx.judge.release(1);
    assert_eq!(finished(hook).await, json!({"decision": "none"}));
    assert_eq!(
        admission_attempts(&pause),
        2,
        "the first capture saw the published saved-decision settings and the call admitted again"
    );
    let errors = fx.state.error_store.lock().unwrap();
    assert!(
        errors.all(0, 50).is_empty(),
        "a retried admission reports nothing: {:?}",
        errors.all(0, 50)
    );
}

/// The retry is bounded: a snapshot that never matches the active config
/// still fails after the admission attempts, with today's answer.
#[tokio::test]
async fn a_capture_that_never_matches_fails_after_the_admission_attempts() {
    let fx = fixture_with_allocations(HookBudget::default()).await;
    let mut other = fx.state.config.read().await.allocations.clone();
    other.min_confidence -= 1;
    commit_allocations(&fx, other).await;
    let pause = Arc::new(super::AdmissionPause::default());
    let (status, body) = spawn_paused_hook(
        &fx,
        claude(&new_session(), "toolu_alloc_mismatch", "ls -la"),
        pause.clone(),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        body["error"]["message"],
        "ModelWarden allocation admission is unavailable"
    );
    assert_eq!(
        admission_attempts(&pause),
        super::PIPELINE_ADMISSION_ATTEMPTS
    );
}

/// Only the config-identity mismatch retries: a runtime that is not ready
/// fails at the first attempt.
#[tokio::test]
async fn an_unready_allocation_runtime_fails_without_retrying() {
    let fx = fixture(HookBudget::default(), |config| {
        config.allocations.enabled = true;
    })
    .await;
    let pause = Arc::new(super::AdmissionPause::default());
    let (status, body) = spawn_paused_hook(
        &fx,
        claude(&new_session(), "toolu_alloc_unready", "ls -la"),
        pause.clone(),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(admission_attempts(&pause), 1);
}

/// The saved-decisions wait ends with the hook budget, like the session gate
/// wait, with its own fingerprint and no audit row. Since fix 2 an evaluation
/// in its judge call no longer holds the saved-decisions lock; a publication in
/// progress still does, so it is the holder here.
#[tokio::test]
async fn a_saved_decisions_wait_ends_with_the_hook_budget() {
    // Test-scaled: budget 1.5 s, reserve 1 s, so the wait ends 500 ms after
    // arrival.
    let budget = HookBudget {
        budget: Duration::from_millis(1_500),
        reserve: Some(Duration::from_millis(1_000)),
        margin: Duration::from_millis(100),
    };
    let fx = fixture_with_allocations(budget).await;
    let holder = fx.state.allocations_runtime.begin_publication().await;
    let started = std::time::Instant::now();
    let (status, body) = post_hook(
        &fx.router,
        claude(&new_session(), "toolu_alloc_wait", &judged(1)),
    )
    .await;
    assert!(
        started.elapsed() < budget.budget,
        "answered within the budget"
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    let reason = body["reason"].as_str().unwrap();
    assert!(reason.starts_with("[Judge deadline]"), "{reason}");
    let row = hook_row(&fx.state, "toolu_alloc_wait")
        .expect("a saved-decisions wait denial writes its own audit row");
    assert_eq!(
        row.decision_source,
        crate::hook_gateway::ADMISSION_REFUSED_SOURCE
    );
    assert_eq!(row.final_action, format!("Deny ({reason})"));
    {
        let errors = fx.state.error_store.lock().unwrap();
        assert!(errors.all(0, 50).iter().any(|error| {
            error.fingerprint.as_deref() == Some("hook_admission:allocation_wait_timeout")
        }));
    }
    drop(holder);
    assert_eq!(
        fx.judge.in_flight(),
        0,
        "the waiting call never reached the judge"
    );
}

/// Fix 2: a publication that turns saved decisions off waits for the calls
/// already being evaluated, so it can flush their usage. A new call's permit
/// waits behind it, and that wait also ends with the hook budget, with the
/// saved-decisions fingerprint and no audit row. The disable completes once
/// the call in flight has finished.
#[tokio::test]
async fn a_permit_wait_behind_a_disabling_publication_ends_with_the_hook_budget() {
    // Test-scaled as above: the wait ends 500 ms after arrival.
    let budget = HookBudget {
        budget: Duration::from_millis(1_500),
        reserve: Some(Duration::from_millis(1_000)),
        margin: Duration::from_millis(100),
    };
    let mut fx = fixture_with_allocations(budget).await;
    let holder = spawn_hook(
        &fx,
        claude(&new_session(), "toolu_disable_holder", &judged(0)),
    );
    fx.judge.arrival().await;
    let mut disabled = fx.state.config.read().await.allocations.clone();
    disabled.enabled = false;
    let runtime = fx.state.allocations_runtime.clone();
    let disabling = tokio::spawn(async move {
        runtime
            .prepare_config(disabled, chrono::Utc::now())
            .await
            .map(drop)
    });
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
    assert!(
        !disabling.is_finished(),
        "the disable waits for the call in flight"
    );
    let started = std::time::Instant::now();
    let (status, body) = post_hook(
        &fx.router,
        claude(&new_session(), "toolu_disable_wait", &judged(1)),
    )
    .await;
    assert!(
        started.elapsed() < budget.budget,
        "answered within the budget"
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    let reason = body["reason"].as_str().unwrap();
    assert!(reason.starts_with("[Judge deadline]"), "{reason}");
    let row = hook_row(&fx.state, "toolu_disable_wait")
        .expect("a permit wait denial writes its own audit row");
    assert_eq!(
        row.decision_source,
        crate::hook_gateway::ADMISSION_REFUSED_SOURCE
    );
    assert_eq!(
        row.judge_skip_reason.as_deref(),
        Some(mw_core::types::HOOK_DEADLINE_EXCEEDED)
    );
    {
        let errors = fx.state.error_store.lock().unwrap();
        assert!(errors.all(0, 50).iter().any(|error| {
            error.fingerprint.as_deref() == Some("hook_admission:allocation_wait_timeout")
        }));
    }
    fx.judge.release(1);
    assert_eq!(finished(holder).await, json!({"decision": "none"}));
    tokio::time::timeout(Duration::from_secs(5), disabling)
        .await
        .expect("the disable never completed after the call in flight finished")
        .unwrap()
        .unwrap();
}

/// With saved decisions on, judged hooks of different sessions each hold their
/// own evaluation ticket. Free has one Judge slot, so the N + 1st waits for
/// that slot; the separate no-Judge progress control below detects
/// serialization behind the saved-decisions lock.
#[tokio::test]
async fn only_one_hook_judge_call_is_in_flight_with_saved_decisions() {
    let capacity = 1_u32;
    let mut fx = fixture_with_allocations(HookBudget::default()).await;
    assert!(fx.state.config.read().await.allocations.enabled);
    assert!(fx.state.allocations_runtime.snapshot().await.ready);
    let hooks = (0..=capacity as usize)
        .map(|index| {
            spawn_hook(
                &fx,
                claude(
                    &new_session(),
                    &format!("toolu_saved_overlap_{index}"),
                    &judged(index),
                ),
            )
        })
        .collect::<Vec<_>>();
    for _ in 0..capacity {
        fx.judge.arrival().await;
    }
    let limiter = fx.state.judge_concurrency.clone();
    until(|| limiter.waiting_live() == 1).await;
    assert_eq!(limiter.snapshot().max_permits, capacity);
    assert_eq!(fx.judge.in_flight(), capacity);
    assert!(
        !fx.judge.has_unseen_arrival(),
        "N + 1 judge calls never overlap"
    );
    fx.judge.release(capacity as usize + 1);
    for hook in hooks {
        assert_eq!(finished(hook).await, json!({"decision": "none"}));
    }
    assert_eq!(fx.judge.high_water(), capacity);
    assert_eq!(limiter.snapshot().active_permits, 0);
    // Every call looked up its saved decisions under a permit.
    let activity = fx.state.allocations_runtime.snapshot().await.activity;
    assert_eq!(activity.misses, u64::from(capacity) + 1, "{activity:?}");
}

/// The saved-decisions variant of
/// `publication_does_not_wait_for_an_in_flight_hook_judge_call`. A publication
/// (the config writer, then the allocation publication guard, then the active
/// config and its template) and the dashboard's saved-decisions read complete
/// while a hook's judge call is in flight.
#[tokio::test]
async fn publication_does_not_wait_for_an_in_flight_hook_judge_call_with_saved_decisions() {
    let mut fx = fixture_with_allocations(HookBudget::default()).await;
    let hook = spawn_hook(
        &fx,
        claude(&new_session(), "toolu_saved_in_flight", &judged(0)),
    );
    fx.judge.arrival().await;
    tokio::time::timeout(Duration::from_secs(1), async {
        let _writer = fx.state.config_write_lock.lock().await;
        let publication = fx.state.allocations_runtime.begin_publication().await;
        let mut next = fx.state.config.read().await.clone();
        let mut published = marker("mw_s4_published", "mw-s4-published");
        published["enabled"] = json!("true");
        next.heuristic_patterns.push(published);
        *fx.state.config.write().await = next.clone();
        crate::config_application::replace_pipeline_for_config(&fx.state, &next);
        drop(publication);
        fx.state.allocations_runtime.snapshot().await;
    })
    .await
    .expect("a publication waited for an in-flight hook judge call with saved decisions on");
    assert!(!hook.is_finished(), "the judge call is still in flight");
    fx.judge.release(1);
    assert_eq!(finished(hook).await, json!({"decision": "none"}));
    assert_eq!(
        fx.state
            .allocations_runtime
            .snapshot()
            .await
            .activity
            .misses,
        1
    );
}

#[tokio::test]
async fn same_session_hooks_wait_for_the_whole_earlier_unit() {
    // The second call is benign and needs no Judge slot, so its wait proves
    // that the whole earlier request unit still owns this session's gate.
    let mut fx = fixture(HookBudget::default(), |_| {}).await;
    let session = new_session();
    let first = spawn_hook(&fx, claude(&session, "toolu_earlier", &judged(0)));
    fx.judge.arrival().await;
    let mut second = spawn_hook(&fx, claude(&session, "toolu_later", "ls -la"));
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut second)
            .await
            .is_err(),
        "a call of the same session waits for the earlier unit, judge call included"
    );
    let limiter = fx.state.judge_concurrency.clone();
    assert_eq!(
        limiter.waiting_live(),
        0,
        "it waits for its session, not for a slot"
    );
    fx.judge.release(1);
    assert_eq!(finished(first).await, json!({"decision": "none"}));
    assert_eq!(finished(second).await, json!({"decision": "none"}));
    assert!(
        row_position(&fx.state, "toolu_earlier") < row_position(&fx.state, "toolu_later"),
        "the later call was evaluated after the earlier unit ended"
    );
    // Another session never waits for it (control).
    let other = spawn_hook(&fx, claude(&session, "toolu_again", &judged(1)));
    fx.judge.arrival().await;
    let (_, body) = post_hook(&fx.router, claude(&new_session(), "toolu_other", "ls -la")).await;
    assert_eq!(body, json!({"decision": "none"}));
    fx.judge.release(1);
    finished(other).await;
}

#[tokio::test]
async fn hook_answers_within_budget_when_queued_for_a_slot() {
    // Test-scaled: budget 1.5 s, reserve 1 s, so a slot wait ends 500 ms
    // after arrival with the capacity Deny.
    let budget = HookBudget {
        budget: Duration::from_millis(1_500),
        reserve: Some(Duration::from_millis(1_000)),
        margin: Duration::from_millis(100),
    };
    let mut fx = fixture(budget, |_| {}).await;
    let holder = spawn_hook(&fx, claude(&new_session(), "toolu_holder", &judged(0)));
    fx.judge.arrival().await;
    let started = std::time::Instant::now();
    let (status, body) = post_hook(
        &fx.router,
        claude(&new_session(), "toolu_queued_out", &judged(1)),
    )
    .await;
    assert!(
        started.elapsed() < budget.budget,
        "answered within the budget"
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    let reason = body["reason"].as_str().unwrap();
    assert!(reason.starts_with("[Judge capacity full]"), "{reason}");
    assert!(!reason.contains("Judge unavailable"), "{reason}");
    let row = hook_row(&fx.state, "toolu_queued_out").expect("the call was evaluated");
    assert_eq!(
        row.judge_skip_reason.as_deref(),
        Some(LICENSE_CAPACITY_TIMEOUT)
    );
    let end_to_end = row.admission_wait_ms.unwrap() + row.latency_ms;
    assert!(
        end_to_end <= budget.budget.as_millis() as u64,
        "hook end to end {end_to_end} ms"
    );
    fx.judge.release(1);
    finished(holder).await;
}

#[tokio::test]
async fn hook_answers_within_budget_when_the_judge_is_slow() {
    // Test-scaled: the hard judge guard ends 2100 ms after arrival; the gated
    // judge never answers. The 900 ms margin is deliberately larger than CPU
    // jitter under a full-workspace test run (the earlier 300 ms margin failed
    // once under load); every assertion is unchanged.
    let budget = HookBudget {
        budget: Duration::from_millis(3_000),
        reserve: Some(Duration::from_millis(1_500)),
        margin: Duration::from_millis(900),
    };
    let fx = fixture(budget, |_| {}).await;
    let started = std::time::Instant::now();
    let (status, body) = post_hook(
        &fx.router,
        claude(&new_session(), "toolu_slow_judge", &judged(0)),
    )
    .await;
    assert!(
        started.elapsed() < budget.budget,
        "answered within the budget"
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    let reason = body["reason"].as_str().unwrap();
    assert!(reason.starts_with("[Judge deadline]"), "{reason}");
    let row = hook_row(&fx.state, "toolu_slow_judge").expect("the call was evaluated");
    assert_eq!(
        row.judge_skip_reason.as_deref(),
        Some(HOOK_DEADLINE_EXCEEDED)
    );
    let end_to_end = row.admission_wait_ms.unwrap() + row.latency_ms;
    assert!(
        end_to_end <= budget.budget.as_millis() as u64,
        "hook end to end {end_to_end} ms"
    );
    assert_eq!(fx.state.judge_concurrency.snapshot().active_permits, 0);
}

#[tokio::test]
async fn hook_gate_wait_is_bounded_by_the_budget() {
    // Test-scaled: the session gate wait ends 300 ms after arrival.
    let budget = HookBudget {
        budget: Duration::from_millis(600),
        reserve: Some(Duration::from_millis(300)),
        margin: Duration::from_millis(100),
    };
    let fx = fixture(budget, |_| {}).await;
    let session = new_session();
    let earlier_unit = fx
        .state
        .pipeline_templates
        .current()
        .session_gates()
        .gate(&session)
        .lock_owned()
        .await;
    let started = std::time::Instant::now();
    let (status, body) = post_hook(&fx.router, claude(&session, "toolu_gate_wait", "ls -la")).await;
    assert!(
        started.elapsed() < budget.budget,
        "answered within the budget"
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    let reason = body["reason"].as_str().unwrap_or_default();
    assert!(
        reason.starts_with("[Judge deadline] Not evaluated: waited ")
            && reason.contains("for an earlier call of this session"),
        "unexpected session wait reason: {body}"
    );
    let row = hook_row(&fx.state, "toolu_gate_wait")
        .expect("an admission refusal writes its own audit row");
    assert_eq!(
        row.decision_source,
        crate::hook_gateway::ADMISSION_REFUSED_SOURCE
    );
    assert_eq!(
        row.judge_skip_reason.as_deref(),
        Some(mw_core::types::HOOK_DEADLINE_EXCEEDED)
    );
    let errors = fx.state.error_store.lock().unwrap();
    assert!(
        errors.all(0, 50).iter().any(
            |error| error.fingerprint.as_deref() == Some("hook_admission:session_wait_timeout")
        )
    );
    drop(errors);
    drop(earlier_unit);
}

#[tokio::test]
async fn cancelled_hooks_leave_no_queue_entry_and_no_gate() {
    let mut fx = fixture(HookBudget::default(), |_| {}).await;
    let limiter = fx.state.judge_concurrency.clone();
    // Queued for a slot, then the client goes away.
    let holder = spawn_hook(
        &fx,
        claude(&new_session(), "toolu_cancel_holder", &judged(0)),
    );
    fx.judge.arrival().await;
    let queued_session = new_session();
    let queued = spawn_hook(
        &fx,
        claude(&queued_session, "toolu_cancel_queued", &judged(1)),
    );
    until(|| limiter.waiting_live() == 1).await;
    queued.abort();
    let _ = queued.await;
    assert_eq!(limiter.waiting_live(), 0);
    assert_eq!(limiter.snapshot().active_permits, 1);
    let gates = fx
        .state
        .pipeline_templates
        .current()
        .session_gates()
        .clone();
    assert!(
        gates.gate(&queued_session).try_lock().is_ok(),
        "its session gate was released"
    );
    // Parked at its session gate, then the client goes away.
    let parked_session = new_session();
    let earlier_unit = gates.gate(&parked_session).lock_owned().await;
    let parked = spawn_hook(
        &fx,
        claude(&parked_session, "toolu_cancel_parked", "ls -la"),
    );
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    parked.abort();
    let _ = parked.await;
    drop(earlier_unit);
    assert!(gates.gate(&parked_session).try_lock().is_ok());
    assert!(hook_row(&fx.state, "toolu_cancel_parked").is_none());
    fx.judge.release(1);
    finished(holder).await;
    assert_eq!(limiter.snapshot().active_permits, 0);
}

/// Contrast: a judge that fails stays "judge unavailable"; it is not a
/// licence-capacity outcome.
#[tokio::test]
async fn hook_judge_failure_is_still_judge_unavailable() {
    let fx = fixture(HookBudget::default(), |_| {}).await;
    fx.judge.respond_500(true);
    fx.judge.release(4);
    let (status, _) = post_hook(
        &fx.router,
        claude(&new_session(), "toolu_judge_500", &judged(0)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let row = hook_row(&fx.state, "toolu_judge_500").expect("the call was evaluated");
    assert_eq!(row.judge_skip_reason.as_deref(), Some("judge_unavailable"));
    assert!(row.license_capacity_outcome.is_none());
    assert_eq!(fx.state.judge_concurrency.snapshot().active_permits, 0);
}

/// A Codex `apply_patch` is one request unit: every view of the
/// patch (the call and one per file) is evaluated under the session gate, so
/// a later call of the same session is evaluated only after the patch's last
/// view was recorded. The system-path write (`write_system_path`, a judge-tier
/// flag) holds the unit at the gated judge. Nothing is ever written.
#[tokio::test]
async fn codex_patch_views_stay_atomic_per_session() {
    let mut fx = fixture(HookBudget::default(), |_| {}).await;
    let session = new_session();
    let codex = |tool: &str, input: Value, id: &str| {
        json!({
            "client": "codex", "session_id": session, "tool_name": tool,
            "tool_input": input, "tool_use_id": id, "cwd": "/tmp",
            "permission_mode": "default", "turn_id": "turn-1", "model": "gpt-5.5"
        })
    };
    let patch = "*** Begin Patch\n*** Add File: notes.txt\n+hello\n\
                 *** Add File: /etc/mwmarker_s4.conf\n+mwmarker setting\n*** End Patch\n";
    let unit = spawn_hook(
        &fx,
        codex("apply_patch", json!({"command": patch}), "call_patch_unit"),
    );
    fx.judge.arrival().await;
    let mut later = spawn_hook(
        &fx,
        codex("Bash", json!({"command": "ls -la"}), "call_after_patch"),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut later)
            .await
            .is_err(),
        "a call of the same session waits for every view of the patch"
    );
    fx.judge.release(8);
    finished(unit).await;
    finished(later).await;
    let rows = fx
        .state
        .audit_store
        .events()
        .into_iter()
        .filter(|row| row.session_id == session)
        .collect::<Vec<_>>();
    let patch_rows = rows
        .iter()
        .filter(|row| row.call_id.as_deref() == Some("call_patch_unit"))
        .count();
    assert!(patch_rows >= 2, "one row per patch view: {rows:?}");
    let later_position = rows
        .iter()
        .position(|row| row.call_id.as_deref() == Some("call_after_patch"))
        .unwrap_or_else(|| panic!("no row for the later call: {rows:?}"));
    assert_eq!(
        later_position,
        rows.len() - 1,
        "every view of the patch was recorded before the later call: {rows:?}"
    );
}

#[tokio::test]
async fn saved_decisions_no_judge_hook_progresses_while_the_free_judge_slot_is_held() {
    let mut fx = fixture_with_allocations(HookBudget::default()).await;
    assert!(fx.state.config.read().await.allocations.enabled);
    assert!(fx.state.allocations_runtime.snapshot().await.ready);
    let limiter = fx.state.judge_concurrency.clone();
    let holder = spawn_hook(
        &fx,
        claude(&new_session(), "toolu_saved_plain_holder", &judged(0)),
    );
    fx.judge.arrival().await;
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(20),
        post_hook(
            &fx.router,
            claude(&new_session(), "toolu_saved_plain_progress", "ls -la"),
        ),
    )
    .await
    .expect("a no-Judge hook waited for another session's allocation ticket");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"decision": "none"}));
    assert!(!holder.is_finished());
    assert_eq!(fx.judge.in_flight(), 1);
    assert_eq!(limiter.waiting_live(), 0);
    assert!(!fx.judge.has_unseen_arrival());
    assert_eq!(
        fx.state
            .allocations_runtime
            .snapshot()
            .await
            .activity
            .misses,
        1,
        "only the completed no-Judge lookup contributes while the holder is unfinished"
    );
    fx.judge.release(1);
    assert_eq!(finished(holder).await, json!({"decision": "none"}));
    assert_eq!(
        fx.state
            .allocations_runtime
            .snapshot()
            .await
            .activity
            .misses,
        2
    );
    assert_eq!(fx.judge.high_water(), 1);
    assert_eq!(limiter.snapshot().active_permits, 0);
}

#[tokio::test]
async fn cancelled_hooks_with_saved_decisions_release_their_evaluation_ticket() {
    let mut fx = fixture_with_allocations(HookBudget::default()).await;
    assert!(fx.state.config.read().await.allocations.enabled);
    assert!(fx.state.allocations_runtime.snapshot().await.ready);
    let limiter = fx.state.judge_concurrency.clone();
    let holder = spawn_hook(
        &fx,
        claude(&new_session(), "toolu_saved_cancel_holder", &judged(0)),
    );
    fx.judge.arrival().await;
    let cancelled_session = new_session();
    let queued = spawn_hook(
        &fx,
        claude(&cancelled_session, "toolu_saved_cancel_queued", &judged(1)),
    );
    until(|| limiter.waiting_live() == 1).await;
    queued.abort();
    let cancelled = queued.await.expect_err("the queued hook was cancelled");
    assert!(cancelled.is_cancelled());
    assert_eq!(limiter.waiting_live(), 0);
    assert_eq!(limiter.snapshot().active_permits, 1);
    let gates = fx
        .state
        .pipeline_templates
        .current()
        .session_gates()
        .clone();
    assert!(
        gates.gate(&cancelled_session).try_lock().is_ok(),
        "the cancelled call released its session gate"
    );
    assert!(hook_row(&fx.state, "toolu_saved_cancel_queued").is_none());
    assert!(!fx.judge.has_unseen_arrival());
    fx.judge.release(1);
    assert_eq!(finished(holder).await, json!({"decision": "none"}));
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(20),
        post_hook(
            &fx.router,
            claude(&cancelled_session, "toolu_saved_cancel_after", "ls -la"),
        ),
    )
    .await
    .expect("the cancelled session did not admit a later benign call");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"decision": "none"}));
    assert!(hook_row(&fx.state, "toolu_saved_cancel_queued").is_none());
    let mut disabled = fx.state.config.read().await.allocations.clone();
    disabled.enabled = false;
    let prepared = tokio::time::timeout(
        Duration::from_secs(20),
        fx.state
            .allocations_runtime
            .prepare_config(disabled, chrono::Utc::now()),
    )
    .await
    .expect("a cancelled hook retained its allocation evaluation ticket")
    .unwrap();
    // This probes ticket drainage without publishing a different config.
    drop(prepared);
    // Preparation awaited its owned write; finish the runtime's final owned
    // flush before this test returns to normal private-directory cleanup.
    tokio::time::timeout(
        Duration::from_secs(20),
        fx.state.allocations_runtime.stop_and_flush(),
    )
    .await
    .expect("allocation shutdown flush did not finish before fixture cleanup")
    .unwrap();
    assert_eq!(limiter.waiting_live(), 0);
    assert_eq!(limiter.snapshot().active_permits, 0);
}

#[tokio::test]
async fn saved_decisions_wait_does_not_false_deny_at_zero_when_budget_below_reserve() {
    // When judge.timeout_ms causes reserve R >= budget B, B - R saturates to 0.
    // The 250 ms saved-decisions floor prevents false denials at t=0 on brief
    // in-process contention while still failing promptly on prolonged holds.
    let budget = HookBudget {
        budget: Duration::from_millis(400),
        reserve: Some(Duration::from_millis(600)),
        margin: Duration::from_millis(50),
    };
    let fx = fixture_with_allocations(budget).await;
    let holder = fx.state.allocations_runtime.begin_publication().await;
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        drop(holder);
    });
    let (status, body) = post_hook(
        &fx.router,
        claude(&new_session(), "toolu_conc001_benign", "ls -la"),
    )
    .await;
    release.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["decision"], "none",
        "brief saved-decisions contention must not false-deny benign call: {body}"
    );
    {
        let errors = fx.state.error_store.lock().unwrap();
        assert!(
            !errors.all(0, 50).iter().any(|error| {
                error.fingerprint.as_deref() == Some("hook_admission:allocation_wait_timeout")
            }),
            "must not record allocation_wait_timeout on brief contention"
        );
    }

    // Upper-bound side of the floor: a publication held past the 250 ms floor
    // must still deny promptly with allocation_wait_timeout well before B.
    let long_budget = HookBudget {
        budget: Duration::from_millis(1_500),
        reserve: Some(Duration::from_millis(2_000)),
        margin: Duration::from_millis(50),
    };
    let fx_long = fixture_with_allocations(long_budget).await;
    let long_holder = fx_long.state.allocations_runtime.begin_publication().await;
    let started = std::time::Instant::now();
    let (long_status, long_body) = post_hook(
        &fx_long.router,
        claude(&new_session(), "toolu_conc001_long_hold", "ls -la"),
    )
    .await;
    let elapsed = started.elapsed();
    drop(long_holder);
    assert_eq!(long_status, StatusCode::OK);
    assert_eq!(long_body["decision"], "deny", "{long_body}");
    assert!(
        elapsed < Duration::from_millis(1_000),
        "long publication must fail near the 250 ms floor, not grow into B ({elapsed:?})"
    );
    {
        let long_errors = fx_long.state.error_store.lock().unwrap();
        assert!(
            long_errors.all(0, 50).iter().any(|error| {
                error.fingerprint.as_deref() == Some("hook_admission:allocation_wait_timeout")
            }),
            "expected allocation_wait_timeout when publication exceeds the 250 ms floor"
        );
    }
    tokio::time::timeout(
        Duration::from_secs(20),
        fx.state.allocations_runtime.stop_and_flush(),
    )
    .await
    .unwrap()
    .unwrap();
    tokio::time::timeout(
        Duration::from_secs(20),
        fx_long.state.allocations_runtime.stop_and_flush(),
    )
    .await
    .unwrap()
    .unwrap();
}

/// When `judge.timeout_ms` makes `B <= R`, raw `B - R` saturates to 0 ms and
/// would false-deny parallel heuristic-Allow calls behind a short sibling hold.
/// The 250 ms burst floor lets a brief 25 ms hold clear cleanly while a stalled
/// holder past the floor still denies promptly with `session_wait_timeout` and
/// remains strike-neutral.
#[tokio::test]
async fn session_gate_wait_does_not_false_deny_at_zero_when_budget_below_reserve() {
    let budget = HookBudget {
        budget: crate::pipeline::capacity::HOOK_END_TO_END_BUDGET,
        reserve: None,
        margin: crate::pipeline::capacity::HOOK_HARD_GUARD_MARGIN,
    };
    let fx = fixture(budget, |config| {
        // R = 45 s + 350 s = 395 s > B = 240 s, so raw B - R saturates to 0 ms.
        config.judge.timeout_ms = 350_000;
    })
    .await;
    let gates = fx
        .state
        .pipeline_templates
        .current()
        .session_gates()
        .clone();

    // Side 1: a brief 25 ms session hold is waited out and the call answers `none`.
    let burst_session = new_session();
    let holder = gates.gate(&burst_session).lock_owned().await;
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        drop(holder);
    });
    let (status, body) = post_hook(
        &fx.router,
        claude(&burst_session, "toolu_conc002_burst", "ls -la"),
    )
    .await;
    release.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["decision"], "none",
        "brief session contention must not false-deny benign call: {body}"
    );
    {
        let errors = fx.state.error_store.lock().unwrap();
        assert!(
            !errors.all(0, 50).iter().any(|error| {
                error.fingerprint.as_deref() == Some("hook_admission:session_wait_timeout")
            }),
            "must not record session_wait_timeout on brief contention"
        );
    }

    // Side 2: a stalled earlier call held past the 250 ms floor still denies promptly.
    let stall_session = new_session();
    let stall_holder = gates.gate(&stall_session).lock_owned().await;
    let stall_started = std::time::Instant::now();
    let (stall_status, stall_body) = post_hook(
        &fx.router,
        claude(&stall_session, "toolu_conc002_stall", "ls -la"),
    )
    .await;
    let stall_elapsed = stall_started.elapsed();
    drop(stall_holder);
    assert_eq!(stall_status, StatusCode::OK, "{stall_body}");
    assert_eq!(stall_body["decision"], "deny", "{stall_body}");
    let stall_reason = stall_body["reason"].as_str().unwrap_or_default();
    assert!(
        stall_reason.starts_with("[Judge deadline] Not evaluated: waited ")
            && stall_reason.contains("for an earlier call of this session"),
        "unexpected session wait reason: {stall_body}"
    );
    assert!(
        stall_elapsed < Duration::from_millis(1_000),
        "must fail near the 250 ms floor, not wait for B = 240 s ({stall_elapsed:?})"
    );
    assert_eq!(
        fx.state
            .session_denial_tracker
            .consecutive_denials(&stall_session),
        0,
        "an admission refusal must not count toward the session denial limit"
    );
    let errors = fx.state.error_store.lock().unwrap();
    assert!(
        errors.all(0, 50).iter().any(|error| {
            error.fingerprint.as_deref() == Some("hook_admission:session_wait_timeout")
        }),
        "expected session_wait_timeout when an earlier call stalls past the floor"
    );
}
