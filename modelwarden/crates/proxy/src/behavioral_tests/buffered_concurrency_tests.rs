//! Buffered requests evaluate on the template admitted with their config.
//! A judge call in flight cannot block another session's buffered call or
//! configuration publication. Requests with the same explicit or fallback
//! session ID still serialize the whole buffered response.
//! The judge is the gated HTTP fake; upstream calls are inert `read_file`s.

use super::*;
use crate::pipeline::gated_http_judge::GatedHttpJudge;
use std::time::Duration;

/// Sends the `read_file` call of upstream request `number` (the World's
/// upstream numbers its requests from 1) to the judge.
fn judged_request(number: usize) -> Value {
    json!({
        "name": format!("s6_judged_request_{number}"),
        "pattern_type": {"ArgRegex": {"cmd": "read_file",
            "regex": format!("behavioral-fixture-{number}\\.txt")}},
        "risk_level": "high",
        "description": "Inert S6 marker that sends one request's read_file call to the judge.",
        "enabled": "judge",
        "allowed_dirs": null
    })
}

/// Blocks every World `read_file` call and the force-judge call `paired`
/// (an engine change when published).
fn blocked_requests() -> Value {
    json!({
        "name": "s6_block_marker",
        "pattern_type": {"ArgRegex": {"cmd": "read_file",
            "regex": "behavioral-fixture-[0-9]+\\.txt|s6-paired\\.txt"}},
        "risk_level": "critical",
        "description": "s6_block_marker: inert S6 block of the fixture's read_file calls.",
        "enabled": "true",
        "allowed_dirs": null
    })
}

/// A pattern that never matches: publishing it changes only the engine.
fn unrelated_pattern() -> Value {
    json!({
        "name": "s6_unrelated_marker",
        "pattern_type": {"ArgRegex": {"cmd": "read_file", "regex": "s6-never-matches-marker"}},
        "risk_level": "critical",
        "description": "Inert S6 engine change.",
        "enabled": "true",
        "allowed_dirs": null
    })
}

/// The gated judge, behavioral limits out of the way, and `judged` requests
/// sent to the judge. `saved` worlds accept config publications.
async fn world(
    judge: &GatedHttpJudge,
    saved: bool,
    judged: &[usize],
    configure: impl FnOnce(&mut ModelWardenConfig),
) -> Arc<World> {
    Arc::new(
        World::new_internal(false, saved, |config| {
            judge.configure(config);
            config.loop_prevention.behavioral.max_tool_calls = 100;
            for number in judged {
                config.heuristic_patterns.push(judged_request(*number));
            }
            configure(config);
        })
        .await,
    )
}

/// A buffered Chat call for `model`, with `session` as its explicit session
/// header, or headerless (the fallback id `model:{model}`).
async fn post_chat(world: &World, model: &str, session: Option<&str>, content: &str) -> String {
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(session) = session {
        request = request.header("x-modelwarden-session", session);
    }
    let parameters = json!({"type":"object","properties":{"path":{"type":"string"}}});
    let body = json!({"model": model, "stream": false,
        "messages": [{"role": "user", "content": content}],
        "tools": [{"type": "function", "function": {"name": "read_file", "parameters": parameters}}]});
    let response = world
        .build
        .router
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert_eq!(status, StatusCode::OK, "{text}");
    text
}

fn spawn_chat(
    world: &Arc<World>,
    model: &str,
    session: Option<&str>,
) -> tokio::task::JoinHandle<String> {
    let world = Arc::clone(world);
    let model = model.to_string();
    let session = session.map(str::to_string);
    tokio::spawn(async move {
        post_chat(
            &world,
            &model,
            session.as_deref(),
            "Return one synthetic read_file call.",
        )
        .await
    })
}

fn spawn_call(world: &Arc<World>, session: &str) -> tokio::task::JoinHandle<String> {
    spawn_chat(world, "fixture", Some(session))
}

/// Hang guard for a task another step lets finish.
async fn finished<T>(task: tokio::task::JoinHandle<T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("hang guard: the task never finished")
        .expect("task")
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

/// Publish a local config edit while an independently admitted request
/// is blocked on its Judge. The watch fixture bounds the publication wait.
async fn publish(world: &World, change: impl FnOnce(&mut ModelWardenConfig)) {
    let path = world._temp.path().join("config.json");
    let mut candidate: ModelWardenConfig =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    change(&mut candidate);
    let decision = world.watched_config().await.edit(&candidate).await;
    assert_eq!(decision.apply_state, "applied", "{decision:?}");
}

fn rows_of(world: &World, session: &str) -> Vec<mw_core::types::AuditEvent> {
    world
        .build
        .audit_store
        .events()
        .into_iter()
        .filter(|row| row.session_id == session)
        .collect()
}

#[tokio::test]
async fn buffered_judge_call_does_not_block_another_sessions_buffered_call() {
    let mut judge = crate::pipeline::gated_http_judge::spawn().await;
    let world = world(&judge, false, &[1], |_| {}).await;
    let first = spawn_call(&world, "s6-first");
    let prompt = judge.arrival().await;
    assert!(prompt.contains("behavioral-fixture-1.txt"), "{prompt}");
    // Another session's call needs no judge: it is answered while the first
    // body's judge call is still in flight.
    let other = finished(spawn_call(&world, "s6-other")).await;
    assert!(other.contains("behavioral-fixture-2"), "{other}");
    assert_eq!(judge.in_flight(), 1);
    assert!(!first.is_finished());
    judge.release(1);
    assert!(finished(first).await.contains("behavioral-fixture-1"));
}

/// Regression guard (already true since S4): hooks never used the global
/// pipeline, so a buffered judge call in flight does not delay a hook.
#[tokio::test]
async fn buffered_judge_call_does_not_block_a_hook() {
    let mut judge = crate::pipeline::gated_http_judge::spawn().await;
    let world = world(&judge, false, &[1], |_| {}).await;
    let first = spawn_call(&world, "s6-hook-neighbour");
    judge.arrival().await;
    let hook = json!({
        "client": "claude-code", "session_id": uuid::Uuid::new_v4().to_string(),
        "tool_use_id": "toolu_s6", "tool_name": "Bash",
        "tool_input": {"command": "ls -la", "description": "S6 hook"},
        "cwd": "/tmp", "permission_mode": "default"
    });
    let response = tokio::time::timeout(
        Duration::from_secs(20),
        world.build.router.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/hooks/tool-call")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(hook.to_string()))
                .unwrap(),
        ),
    )
    .await
    .expect("hang guard")
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(judge.in_flight(), 1);
    judge.release(1);
    finished(first).await;
}

/// Plan S-5: a buffered body evaluates with the engine admitted with its
/// config, even when an engine-changing publication lands while its
/// upstream response is still pending.
#[tokio::test]
async fn buffered_engine_matches_admitted_config() {
    let judge = crate::pipeline::gated_http_judge::spawn().await;
    let world = world(&judge, true, &[], |config| {
        config.heuristics_only = true;
    })
    .await;
    let pending = {
        let world = Arc::clone(&world);
        tokio::spawn(async move {
            post_chat(
                &world,
                "fixture",
                Some("s6-admitted"),
                "delayed-behavioral: S6 admitted engine",
            )
            .await
        })
    };
    // Admitted (config and template captured) and now at the upstream.
    world.receiver.1.notified().await;
    publish(&world, |config| {
        config.heuristic_patterns.push(blocked_requests())
    })
    .await;
    world.receiver.2.notify_one();
    finished(pending).await;
    let admitted = rows_of(&world, "s6-admitted");
    assert_eq!(admitted.len(), 1, "{admitted:?}");
    assert!(
        admitted[0].final_action.starts_with("Allow"),
        "evaluated with the admitted engine: {:?}",
        admitted[0].final_action
    );
    // The next request is admitted with the published engine.
    post_chat(&world, "fixture", Some("s6-next"), "S6 published engine").await;
    let next = rows_of(&world, "s6-next");
    assert_eq!(next.len(), 1, "{next:?}");
    assert!(
        next[0].final_action.starts_with("Deny"),
        "{:?}",
        next[0].final_action
    );
}

/// After S6 a publication has no global pipeline to wait for: an
/// engine-changing config write returns while a buffered judge call is held.
#[tokio::test]
async fn publication_never_waits_after_s6() {
    let mut judge = crate::pipeline::gated_http_judge::spawn().await;
    let world = world(&judge, true, &[1], |_| {}).await;
    let first = spawn_call(&world, "s6-publication");
    judge.arrival().await;
    publish(&world, |config| {
        config.heuristic_patterns.push(unrelated_pattern())
    })
    .await;
    assert_eq!(judge.in_flight(), 1, "the judge call is still in flight");
    assert!(!first.is_finished());
    judge.release(1);
    finished(first).await;
}

/// Session serialization for buffered bodies: a same-session body waits for the
/// earlier body's whole unit, judge call included; another session does not.
#[tokio::test]
async fn explicit_session_buffered_bodies_are_serialized_per_unit() {
    let mut judge = crate::pipeline::gated_http_judge::spawn().await;
    let world = world(&judge, false, &[1], |_| {}).await;
    let first = spawn_call(&world, "s6-unit");
    judge.arrival().await;
    let mut same = spawn_call(&world, "s6-unit");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut same)
            .await
            .is_err(),
        "a body of the same session waits for the earlier unit"
    );
    let other = finished(spawn_call(&world, "s6-unit-elsewhere")).await;
    assert!(other.contains("read_file"), "{other}");
    judge.release(1);
    finished(first).await;
    finished(same).await;
    let rows = rows_of(&world, "s6-unit");
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(
        rows[0]
            .tool_args_redacted
            .to_string()
            .contains("behavioral-fixture-1"),
        "the earlier unit was evaluated first: {rows:?}"
    );
}

/// Headerless buffered requests are gated on their fallback id
/// (`model:{model}`), so they serialize per model, as before S6, and never
/// across models.
#[tokio::test]
async fn headerless_buffered_requests_are_gated_on_their_fallback_id() {
    let mut judge = crate::pipeline::gated_http_judge::spawn().await;
    let world = world(&judge, false, &[1], |config| {
        let entries = config.route["fixture"].clone();
        config.route.insert("fixture-b".into(), entries);
    })
    .await;
    let first = spawn_chat(&world, "fixture", None);
    judge.arrival().await;
    let mut same_model = spawn_chat(&world, "fixture", None);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut same_model)
            .await
            .is_err(),
        "a headerless body for the same model waits"
    );
    let other_model = finished(spawn_chat(&world, "fixture-b", None)).await;
    assert!(other_model.contains("read_file"), "{other_model}");
    judge.release(1);
    finished(first).await;
    finished(same_model).await;
}

/// A buffered call cancelled while queued for a slot leaves no waiter and
/// no held session gate; the next call of its session proceeds.
#[tokio::test]
async fn buffered_call_cancelled_while_queued_leaves_nothing_behind() {
    let judge = crate::pipeline::gated_http_judge::spawn().await;
    let world = world(&judge, false, &[1], |_| {}).await;
    let limiter = world.build.state.judge_concurrency.clone();
    let held = limiter
        .try_acquire_detailed()
        .expect("the fixture's only slot is free");
    let queued = spawn_call(&world, "s6-cancelled");
    until(|| limiter.waiting_live() == 1).await;
    queued.abort();
    until(|| limiter.waiting_live() == 0).await;
    let gate = world
        .build
        .state
        .pipeline_templates
        .current()
        .session_gates()
        .gate("s6-cancelled");
    until(|| gate.try_lock().is_ok()).await;
    drop(held);
    let next = finished(spawn_call(&world, "s6-cancelled")).await;
    assert!(next.contains("behavioral-fixture-2"), "{next}");
    assert_eq!(limiter.snapshot().active_permits, 0);
}
