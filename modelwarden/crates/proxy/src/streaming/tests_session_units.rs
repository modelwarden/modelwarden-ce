//! S9b on the production router: native streams and bridged streams evaluate on
//! request pipelines from the admitted template, so the circuit breaker,
//! tool-chain history and the per-session judge budget span responses; an
//! explicit-session stream takes the session gate for each finalized item (its
//! judge call included), never across upstream I/O. Every tool
//! call is inert: it is only evaluated, never run. The judge is the gated HTTP
//! fake; no sleeps order anything.

use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{Request, StatusCode, Uri, header},
    response::Response,
    routing::post,
};
use mw_core::config::ModelWardenConfig;
use serde_json::{Value, json};
use tokio::sync::{Notify, RwLock};
use tower::ServiceExt;

/// A response path: (client endpoint, model). `fixture` routes to a Chat
/// upstream, `fixture-responses` to a Responses upstream; a Chat client on
/// `fixture-responses` is bridged.
#[derive(Clone, Copy, Debug)]
enum Path {
    NativeChat,
    NativeResponses,
    Bridge,
}

const PATHS: [Path; 3] = [Path::NativeChat, Path::NativeResponses, Path::Bridge];

impl Path {
    fn endpoint(self) -> &'static str {
        match self {
            Path::NativeResponses => "/v1/responses",
            Path::NativeChat | Path::Bridge => "/v1/chat/completions",
        }
    }

    fn model(self) -> &'static str {
        match self {
            Path::NativeChat => "fixture",
            Path::NativeResponses | Path::Bridge => "fixture-responses",
        }
    }
}

/// The upstream emits the calls a request's script names: `s9b:` followed by
/// `tool.marker` items separated by `|`; a `hold` item makes the upstream
/// stop before the next item until the test resumes it.
#[derive(Clone, Default)]
struct Upstream {
    between: Arc<Notify>,
    resume: Arc<Notify>,
}

fn script(body: &Value) -> Vec<String> {
    let text = body.to_string();
    let start = text.find("s9b:").expect("request carries an s9b script") + 4;
    text[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || "_.|-".contains(*c))
        .collect::<String>()
        .split('|')
        .map(str::to_string)
        .collect()
}

/// Inert arguments: a shell call only echoes its marker; every other tool
/// gets the marker as data.
fn arguments(tool: &str, marker: &str) -> String {
    if tool == "bash" {
        json!({"command": format!("echo {marker}")}).to_string()
    } else {
        json!({"marker": marker}).to_string()
    }
}

fn chat_item(index: usize, id: &str, tool: &str, args: &str) -> String {
    let chunk = json!({"id": "s9b", "object": "chat.completion.chunk", "model": "fixture",
        "choices": [{"index": 0, "delta": {"tool_calls": [{"index": index, "id": id,
            "type": "function", "function": {"name": tool, "arguments": args}}]},
            "finish_reason": null}]});
    format!("data: {chunk}\n\n")
}

fn responses_item(index: usize, id: &str, tool: &str, args: &str) -> (String, Value) {
    let item = json!({"id": format!("fc-{id}"), "type": "function_call", "call_id": id,
        "name": tool, "arguments": args, "status": "completed"});
    let mut opening = item.clone();
    opening["arguments"] = json!("");
    opening["status"] = json!("in_progress");
    let events = [
        json!({"type": "response.output_item.added", "output_index": index, "item": opening}),
        json!({"type": "response.function_call_arguments.delta", "output_index": index,
            "item_id": format!("fc-{id}"), "delta": args}),
        json!({"type": "response.output_item.done", "output_index": index, "item": item}),
    ];
    let wire = events
        .iter()
        .map(|event| {
            format!(
                "event: {}\ndata: {event}\n\n",
                event["type"].as_str().unwrap()
            )
        })
        .collect();
    (wire, item)
}

async fn upstream(State(state): State<Upstream>, uri: Uri, Json(body): Json<Value>) -> Response {
    let responses = uri.path().ends_with("/responses");
    let mut parts: Vec<(bool, String)> = Vec::new();
    let mut output = Vec::new();
    let mut hold_next = false;
    let mut index = 0;
    for step in script(&body) {
        if step == "hold" {
            hold_next = true;
            continue;
        }
        let (tool, marker) = step.split_once('.').expect("tool.marker");
        let id = format!("call_s9b_{index}_{marker}");
        let args = arguments(tool, marker);
        let wire = if responses {
            let (wire, item) = responses_item(index, &id, tool, &args);
            output.push(item);
            wire
        } else {
            chat_item(index, &id, tool, &args)
        };
        parts.push((std::mem::take(&mut hold_next), wire));
        index += 1;
    }
    let terminal = if responses {
        let done = json!({"type": "response.completed", "response": {"id": "resp_s9b",
            "model": "fixture", "status": "completed", "output": output}});
        format!("event: response.completed\ndata: {done}\n\n")
    } else {
        let finish = json!({"id": "s9b", "object": "chat.completion.chunk", "model": "fixture",
            "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]});
        format!("data: {finish}\n\ndata: [DONE]\n\n")
    };
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Vec<u8>, std::io::Error>>(16);
    tokio::spawn(async move {
        for (hold, wire) in parts {
            if hold {
                state.between.notify_one();
                state.resume.notified().await;
            }
            if sender.send(Ok(wire.into_bytes())).await.is_err() {
                return;
            }
        }
        let _ = sender.send(Ok(terminal.into_bytes())).await;
    });
    let stream = futures::stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|chunk| (chunk, receiver))
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from_stream(stream))
        .unwrap()
}

struct Fixture {
    build: crate::server::RouterBuildResult,
    upstream: Upstream,
    _directory: tempfile::TempDir,
    _peer: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self._peer.abort();
    }
}

async fn fixture(configure: impl FnOnce(&mut ModelWardenConfig)) -> Fixture {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let state = Upstream::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/v1/chat/completions", post(upstream))
        .route("/v1/responses", post(upstream))
        .with_state(state.clone());
    let peer = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "s9b-test", "enabled": true, "heuristics_only": true,
        "route": {
            "fixture": [{"name": "fixture", "model": "fixture", "format": "openai",
                "endpoint": format!("http://{address}/v1/chat/completions")}],
            "fixture-responses": [{"name": "fixture-responses", "model": "fixture",
                "format": "openai_responses", "endpoint": format!("http://{address}/v1/responses")}]
        },
        "judge": {"provider_chain": []},
        "audit": {"enabled": true, "persist_enabled": false, "log_allowed": true,
            "log_denied": true, "log_dir": directory.path().join("audit")},
        "logging": {"folder": directory.path().join("logs")},
        "loop_prevention": {"enabled": true, "max_consecutive": 100,
            "behavioral": {"enabled": false, "max_tool_calls": 100,
                "max_category_calls": 100, "window_secs": 60}}
    }))
    .unwrap();
    configure(&mut config);
    mw_core::config::validate_config(&config).unwrap();
    let build = crate::server::build_router_with_result(Arc::new(RwLock::new(config)));
    Fixture {
        build,
        upstream: state,
        _directory: directory,
        _peer: peer,
    }
}

const TOOLS: [&str; 3] = ["bash", "curl", "execute"];

/// A streamed request on `path` for session `session` whose upstream emits
/// the scripted calls. Returns the client-visible stream text. An empty
/// `session` sends no session header: a headerless request whose session is
/// the shared fallback `model:{model}`.
async fn stream(router: Router, path: Path, session: String, script: String) -> String {
    stream_with(router, path, "x-modelwarden-session", session, script).await
}

/// [`stream`] with the session sent in header `session_header` (for example
/// Mistral Vibe's `x-affinity`).
async fn stream_with(
    router: Router,
    path: Path,
    session_header: &str,
    session: String,
    script: String,
) -> String {
    let parameters = json!({"type": "object", "properties": {
        "command": {"type": "string"}, "marker": {"type": "string"}}});
    let content = format!("Return the scripted calls. s9b:{script}");
    let body = match path {
        Path::NativeResponses => json!({"model": path.model(), "stream": true,
            "input": [{"role": "user", "content": content}],
            "tools": TOOLS.iter().map(|tool| json!({"type": "function", "name": tool,
                "parameters": parameters})).collect::<Vec<_>>()}),
        Path::NativeChat | Path::Bridge => json!({"model": path.model(), "stream": true,
            "messages": [{"role": "user", "content": content}],
            "tools": TOOLS.iter().map(|tool| json!({"type": "function", "function": {
                "name": tool, "parameters": parameters}})).collect::<Vec<_>>()}),
    };
    let mut request = Request::builder()
        .method("POST")
        .uri(path.endpoint())
        .header(header::CONTENT_TYPE, "application/json");
    if !session.is_empty() {
        request = request.header(session_header, session);
    }
    let response = router
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 22).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    assert_eq!(status, StatusCode::OK, "{path:?}: {text}");
    text
}

fn spawn_stream(
    fixture: &Fixture,
    path: Path,
    session: &str,
    script: &str,
) -> tokio::task::JoinHandle<String> {
    tokio::spawn(stream(
        fixture.build.router.clone(),
        path,
        session.to_string(),
        script.to_string(),
    ))
}

async fn hook(router: Router, session: String, tool_use_id: String) -> Value {
    let body = json!({"client": "claude-code", "session_id": session,
        "tool_use_id": tool_use_id, "tool_name": "Bash",
        "tool_input": {"command": "ls -la", "description": "S9b same-session hook"},
        "cwd": "/tmp", "permission_mode": "default"});
    let response = router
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
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn spawn_hook(fixture: &Fixture, session: &str, id: &str) -> tokio::task::JoinHandle<Value> {
    tokio::spawn(hook(
        fixture.build.router.clone(),
        session.to_string(),
        id.to_string(),
    ))
}

/// Hang guard for a task another step lets finish.
async fn finished<T>(task: tokio::task::JoinHandle<T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("hang guard: the task never finished")
        .expect("task")
}

fn rows(fixture: &Fixture, session: &str) -> Vec<mw_core::types::AuditEvent> {
    fixture
        .build
        .audit_store
        .events()
        .into_iter()
        .filter(|row| row.session_id == session)
        .collect()
}

/// The session's audit rows in evaluation order, by call id.
fn call_ids(fixture: &Fixture, session: &str) -> Vec<String> {
    rows(fixture, session)
        .into_iter()
        .map(|row| row.call_id.unwrap_or_default())
        .collect()
}

fn judged_marker(config: &mut ModelWardenConfig) {
    config.heuristic_patterns.push(json!({
        "name": "s9b_judged_marker",
        "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": "mw-s9b-judged"}},
        "risk_level": "high",
        "description": "Inert S9b marker that sends the call to the judge.",
        "enabled": "judge",
        "allowed_dirs": null
    }));
}

/// The circuit breaker's history is the template's: identical calls in
/// consecutive responses of one session trip it.
#[tokio::test]
async fn stream_breaker_spans_responses() {
    let fixture = fixture(|config| config.loop_prevention.max_consecutive = 2).await;
    for path in PATHS {
        let session = format!("s9b-breaker-{path:?}");
        let marker = format!("bash.mw-s9b-repeat-{path:?}");
        for _ in 0..3 {
            stream(
                fixture.build.router.clone(),
                path,
                session.clone(),
                marker.clone(),
            )
            .await;
        }
        let rows = rows(&fixture, &session);
        assert_eq!(rows.len(), 3, "{path:?}: {rows:?}");
        assert!(
            rows[..2].iter().all(|row| row.final_action == "Allow"),
            "{path:?}: {rows:?}"
        );
        assert!(
            rows[2].final_action.contains("Circuit breaker"),
            "{path:?}: the third identical call, in a third response, trips the breaker: {:?}",
            rows[2].final_action
        );
    }
}

/// Mistral Vibe sends its session family's root id as `x-affinity` and no
/// session header. Each root keeps its own breaker history across responses,
/// and two roots never share one: before `x-affinity` was read, every Vibe
/// session on a model was the one fallback `model:{model}`, so root B's first
/// identical call below would have been the third and tripped the breaker.
#[tokio::test]
async fn vibe_affinity_roots_keep_separate_breaker_histories() {
    let fixture = fixture(|config| config.loop_prevention.max_consecutive = 2).await;
    for path in PATHS {
        let root_a = format!("vibe-root-a-{path:?}");
        let root_b = format!("vibe-root-b-{path:?}");
        let marker = format!("bash.mw-vibe-repeat-{path:?}");
        let send = |root: &String| {
            stream_with(
                fixture.build.router.clone(),
                path,
                "x-affinity",
                root.clone(),
                marker.clone(),
            )
        };
        send(&root_a).await;
        send(&root_a).await;
        send(&root_b).await;
        send(&root_a).await;
        let a = rows(&fixture, &root_a);
        let b = rows(&fixture, &root_b);
        assert_eq!((a.len(), b.len()), (3, 1), "{path:?}: {a:?} {b:?}");
        assert_eq!(
            b[0].final_action, "Allow",
            "{path:?}: root B's first call is its own history, not root A's"
        );
        assert!(
            a[..2].iter().all(|row| row.final_action == "Allow"),
            "{path:?}: {a:?}"
        );
        assert!(
            a[2].final_action.contains("Circuit breaker"),
            "{path:?}: root A's third identical call trips its own breaker: {:?}",
            a[2].final_action
        );
        let fallback = format!("model:{}", path.model());
        assert!(
            rows(&fixture, &fallback).is_empty(),
            "{path:?}: no x-affinity request fell back to {fallback}"
        );
    }
}

/// Tool-chain history is the template's: a network step in one response and
/// an execution step in the next response of one session complete
/// `network_to_shell`. Both calls are inert direct tools (no command at all).
#[tokio::test]
async fn stream_chain_spans_responses() {
    let fixture = fixture(|_| {}).await;
    for path in PATHS {
        let session = format!("s9b-chain-{path:?}");
        stream(
            fixture.build.router.clone(),
            path,
            session.clone(),
            "curl.mw-s9b-fetch".into(),
        )
        .await;
        stream(
            fixture.build.router.clone(),
            path,
            session.clone(),
            "execute.mw-s9b-run".into(),
        )
        .await;
        let rows = rows(&fixture, &session);
        assert_eq!(rows.len(), 2, "{path:?}: {rows:?}");
        assert_eq!(rows[0].final_action, "Allow", "{path:?}: {rows:?}");
        assert!(
            rows[1].final_action.contains("Chain:"),
            "{path:?}: the chain started in response 1 is caught in response 2: {:?}",
            rows[1].final_action
        );
    }
}

/// The per-session judge budget is the template's: with one judge call per
/// minute, a second response of the session is not judged again.
#[tokio::test]
async fn stream_judge_budget_spans_responses() {
    for path in PATHS {
        let mut judge = crate::pipeline::gated_http_judge::spawn().await;
        judge.release(8);
        let fixture = fixture(|config| {
            judge.configure(config);
            judged_marker(config);
            config.rate_limit.judge_calls_per_minute = 1;
        })
        .await;
        let session = format!("s9b-budget-{path:?}");
        stream(
            fixture.build.router.clone(),
            path,
            session.clone(),
            "bash.mw-s9b-judged-first".into(),
        )
        .await;
        judge.arrival().await;
        stream(
            fixture.build.router.clone(),
            path,
            session.clone(),
            "bash.mw-s9b-judged-second".into(),
        )
        .await;
        assert!(
            !judge.has_unseen_arrival(),
            "{path:?}: the second response's call must not be judged again"
        );
        let exhausted = fixture
            .build
            .state
            .error_store
            .lock()
            .unwrap()
            .all(0, 100)
            .iter()
            .any(|error| error.message.contains("Judge budget exhausted"));
        assert!(exhausted, "{path:?}");
    }
}

/// Session serialization across clients: a hook of the session waits while the
/// stream's finalized item is at the judge (the whole item is one unit).
#[tokio::test]
async fn stream_and_hook_of_one_session_are_serialized_per_unit() {
    for path in [Path::NativeResponses, Path::Bridge] {
        let mut judge = crate::pipeline::gated_http_judge::spawn().await;
        let fixture = fixture(|config| {
            judge.configure(config);
            judged_marker(config);
        })
        .await;
        let session = format!("s9b-unit-{path:?}");
        let streamed = spawn_stream(&fixture, path, &session, "bash.mw-s9b-judged-unit");
        judge.arrival().await;
        let mut waiting = spawn_hook(&fixture, &session, "toolu_s9b_unit");
        assert!(
            tokio::time::timeout(Duration::from_millis(300), &mut waiting)
                .await
                .is_err(),
            "{path:?}: the hook waits for the stream item's whole unit"
        );
        // Another session never waits for it (control).
        let other = finished(spawn_hook(&fixture, "s9b-unit-elsewhere", "toolu_other")).await;
        assert_eq!(other, json!({"decision": "none"}), "{path:?}");
        judge.release(1);
        finished(streamed).await;
        assert_eq!(finished(waiting).await, json!({"decision": "none"}));
        assert_eq!(
            call_ids(&fixture, &session),
            ["call_s9b_0_mw-s9b-judged-unit", "toolu_s9b_unit"],
            "{path:?}: the hook was evaluated after the stream item's unit"
        );
    }
}

/// The gate covers one finalized item, never the stream: while the upstream
/// is between two items, a hook of the session proceeds. The bridge evaluates
/// each item when the item completes, mid-stream, so it is the path with
/// upstream I/O between two evaluations (native Chat and Responses streams
/// evaluate their items at the terminal event; see the next test).
#[tokio::test]
async fn stream_gate_is_per_item_not_per_stream() {
    let mut judge = crate::pipeline::gated_http_judge::spawn().await;
    let fixture = fixture(|config| {
        judge.configure(config);
        judged_marker(config);
    })
    .await;
    let session = "s9b-per-item";
    let streamed = spawn_stream(
        &fixture,
        Path::Bridge,
        session,
        "bash.mw-s9b-judged-item-one|hold|bash.mw-s9b-item-two",
    );
    judge.arrival().await;
    // Item one is at the judge: the session's hook waits for that unit.
    let mut during = spawn_hook(&fixture, session, "toolu_s9b_during");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut during)
            .await
            .is_err(),
        "a hook waits while the stream's item is at the judge"
    );
    fixture.upstream.between.notified().await;
    judge.release(1);
    // Item one is done; the upstream holds item two. Nothing holds the gate.
    assert_eq!(finished(during).await, json!({"decision": "none"}));
    let between = finished(spawn_hook(&fixture, session, "toolu_s9b_between")).await;
    assert_eq!(between, json!({"decision": "none"}));
    assert!(!streamed.is_finished(), "the stream is still open");
    fixture.upstream.resume.notify_one();
    let text = finished(streamed).await;
    assert!(text.contains("mw-s9b-item-two"), "{text}");
    assert_eq!(
        call_ids(&fixture, session),
        [
            "call_s9b_0_mw-s9b-judged-item-one",
            "toolu_s9b_during",
            "toolu_s9b_between",
            "call_s9b_1_mw-s9b-item-two"
        ]
    );
}

/// The native Judge limiter exposes one live queue.
fn assert_headerless_capacity(fixture: &Fixture, active: u32, waiting: u32) {
    let snapshot = fixture.build.state.judge_concurrency.snapshot();
    assert_eq!(snapshot.max_permits, 1, "{snapshot:?}");
    assert_eq!(snapshot.active_permits, active, "{snapshot:?}");
    assert_eq!(snapshot.waiting_live, waiting, "{snapshot:?}");
}

/// Verify the complete client-visible tool identity and arguments. Responses
/// repeats its item in the terminal snapshot; Chat may fragment arguments.
fn assert_headerless_client_call(text: &str, path: Path, marker: &str) {
    let expected_id = format!("call_s9b_0_{marker}");
    let expected_arguments = json!({"command": format!("echo {marker}")});
    let mut buffer = text.as_bytes().to_vec();
    let frames = crate::stream_sse::drain_complete_sse_events(&mut buffer);
    assert!(buffer.is_empty(), "{path:?}: incomplete client SSE");
    let events = frames
        .iter()
        .filter_map(|frame| crate::stream_sse::parse_sse(frame))
        .collect::<Vec<_>>();
    let done_count = events
        .iter()
        .filter(|event| event.data.trim() == "[DONE]")
        .count();
    let values = events
        .iter()
        .filter(|event| event.data.trim() != "[DONE]")
        .map(|event| serde_json::from_str::<Value>(&event.data).unwrap())
        .collect::<Vec<_>>();

    assert!(
        !values.iter().any(|value| {
            !value["error"].is_null()
                || matches!(
                    value["type"].as_str(),
                    Some("error" | "response.failed" | "response.incomplete")
                )
        }),
        "{path:?}: stream reported failure: {text}"
    );
    match path {
        Path::NativeResponses => {
            let completed = values
                .iter()
                .filter(|value| value["type"] == "response.output_item.done")
                .map(|value| &value["item"])
                .filter(|item| item["type"] == "function_call")
                .collect::<Vec<_>>();
            assert_eq!(completed.len(), 1, "{path:?}: {text}");
            let item = completed[0];
            assert_eq!(item["call_id"], expected_id);
            assert_eq!(item["name"], "bash");
            assert_eq!(
                serde_json::from_str::<Value>(item["arguments"].as_str().unwrap()).unwrap(),
                expected_arguments
            );
            let terminals = values
                .iter()
                .filter(|value| value["type"] == "response.completed")
                .collect::<Vec<_>>();
            assert_eq!(terminals.len(), 1, "{path:?}: {text}");
            assert_eq!(terminals[0]["response"]["status"], "completed");
            assert!(terminals[0]["response"]["error"].is_null());
            assert_eq!(terminals[0]["response"]["output"], json!([item]));
        }
        Path::NativeChat | Path::Bridge => {
            assert_eq!(done_count, 1, "{path:?}: missing or duplicate DONE: {text}");
            let finishes = values
                .iter()
                .filter_map(|value| {
                    value
                        .pointer("/choices/0/finish_reason")
                        .and_then(Value::as_str)
                })
                .collect::<Vec<_>>();
            assert_eq!(finishes, ["tool_calls"], "{path:?}: terminal: {text}");
            let mut ids = std::collections::BTreeSet::new();
            let mut names = std::collections::BTreeSet::new();
            let mut arguments = String::new();
            let mut saw_call = false;
            for value in &values {
                if let Some(calls) = value
                    .pointer("/choices/0/delta/tool_calls")
                    .and_then(Value::as_array)
                {
                    for call in calls {
                        saw_call = true;
                        assert_eq!(call["index"], 0, "{path:?}: {call}");
                        if let Some(id) = call["id"].as_str().filter(|id| !id.is_empty()) {
                            ids.insert(id.to_owned());
                        }
                        if let Some(name) = call
                            .pointer("/function/name")
                            .and_then(Value::as_str)
                            .filter(|name| !name.is_empty())
                        {
                            names.insert(name.to_owned());
                        }
                        if let Some(delta) =
                            call.pointer("/function/arguments").and_then(Value::as_str)
                        {
                            arguments.push_str(delta);
                        }
                    }
                }
            }
            assert!(saw_call, "{path:?}: {text}");
            assert_eq!(ids, std::collections::BTreeSet::from([expected_id]));
            assert_eq!(names, std::collections::BTreeSet::from(["bash".to_owned()]));
            assert_eq!(
                serde_json::from_str::<Value>(&arguments).unwrap(),
                expected_arguments
            );
        }
    }
}

/// Audit rows are checked in actual evaluation-completion order. The marker
/// determines an exact call identity; `judged` must agree with real attempts.
fn assert_headerless_audit(fixture: &Fixture, path: Path, expected: &[(&str, bool)]) {
    let session = format!("model:{}", path.model());
    let events = rows(fixture, &session);
    assert_eq!(events.len(), expected.len(), "{path:?}: {events:?}");
    for (row, (marker, judged)) in events.iter().zip(expected.iter()) {
        let expected_id = format!("call_s9b_0_{marker}");
        assert_eq!(row.session_id, session);
        assert_eq!(row.call_id.as_deref(), Some(expected_id.as_str()));
        assert_eq!(row.tool_name, "bash");
        assert_eq!(
            row.tool_args_redacted,
            json!({"command": format!("echo {marker}")})
        );
        assert_eq!(row.final_action, "Allow", "{path:?}: {row:?}");
        assert_eq!(row.judge_attempt_count, u32::from(*judged));
        assert_eq!(row.judge_result.is_some(), *judged);
        assert_eq!(
            row.judge_provider_name.as_deref(),
            if *judged { Some("gated-model") } else { None }
        );
    }
}

/// Headerless requests share an audit fallback but must not take its session
/// gate. With genuine Free capacity one, the second judged request must reach
/// the live Judge queue while the first HTTP Judge request is still held.
#[tokio::test]
async fn headerless_streams_of_one_model_are_not_serialized() {
    for path in PATHS {
        let mut judge = crate::pipeline::gated_http_judge::spawn().await;
        let fixture = fixture(|config| {
            judge.configure(config);
            judged_marker(config);
        })
        .await;
        assert_headerless_capacity(&fixture, 0, 0);
        const FIRST: &str = "mw-s9b-judged-headerless-a";
        const SECOND: &str = "mw-s9b-judged-headerless-b";

        let first = spawn_stream(&fixture, path, "", &format!("bash.{FIRST}"));
        let first_receipt = judge.arrival().await;
        assert!(first_receipt.contains(FIRST), "{path:?}: {first_receipt}");
        assert_eq!(judge.in_flight(), 1);
        assert_eq!(judge.high_water(), 1);
        assert_headerless_capacity(&fixture, 1, 0);

        let second = spawn_stream(&fixture, path, "", &format!("bash.{SECOND}"));
        // Positive state witness, not a timed non-completion assertion.
        tokio::time::timeout(Duration::from_secs(20), async {
            while fixture.build.state.judge_concurrency.waiting_live() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("second headerless judged request never reached the live Judge queue");
        assert_headerless_capacity(&fixture, 1, 1);
        assert!(!first.is_finished());
        assert!(!second.is_finished());
        assert_eq!(judge.in_flight(), 1);
        assert_eq!(judge.high_water(), 1);
        assert!(!judge.has_unseen_arrival());

        judge.release(1);
        let first_text = finished(first).await;
        assert_headerless_client_call(&first_text, path, FIRST);
        let second_receipt = judge.arrival().await;
        assert!(
            second_receipt.contains(SECOND),
            "{path:?}: {second_receipt}"
        );
        assert_headerless_capacity(&fixture, 1, 0);
        assert!(!second.is_finished());
        assert_eq!(judge.in_flight(), 1);
        assert_eq!(judge.high_water(), 1);

        judge.release(1);
        let second_text = finished(second).await;
        assert_headerless_client_call(&second_text, path, SECOND);
        assert_headerless_audit(&fixture, path, &[(FIRST, true), (SECOND, true)]);
        let session = format!("model:{}", path.model());
        let events = rows(&fixture, &session);
        assert_eq!(
            events[1].license_capacity_outcome,
            Some(mw_core::types::LicenseCapacityOutcome::GrantedAfterWait)
        );
        assert!(events[1].license_queue_wait_ms.is_some());
        assert_headerless_capacity(&fixture, 0, 0);
        assert_eq!(judge.in_flight(), 0);
        assert_eq!(judge.high_water(), 1);
        assert!(!judge.has_unseen_arrival());
    }
}

/// A genuine non-judge Free call completes while another headerless stream
/// of the same model remains held at the actual Judge transport.
#[tokio::test]
async fn benign_headerless_stream_finishes_while_another_headerless_stream_is_judged() {
    for path in PATHS {
        let mut judge = crate::pipeline::gated_http_judge::spawn().await;
        let fixture = fixture(|config| {
            judge.configure(config);
            judged_marker(config);
        })
        .await;
        assert_headerless_capacity(&fixture, 0, 0);
        const HELD: &str = "mw-s9b-judged-headerless-held";
        const BENIGN: &str = "mw-s9b-headerless-benign";

        let first = spawn_stream(&fixture, path, "", &format!("bash.{HELD}"));
        let receipt = judge.arrival().await;
        assert!(receipt.contains(HELD), "{path:?}: {receipt}");
        assert_headerless_capacity(&fixture, 1, 0);
        assert_eq!(judge.in_flight(), 1);

        let second = spawn_stream(&fixture, path, "", &format!("bash.{BENIGN}"));
        let second_text = finished(second).await;
        assert_headerless_client_call(&second_text, path, BENIGN);
        assert!(!first.is_finished(), "{path:?}: first stream was not held");
        assert_headerless_capacity(&fixture, 1, 0);
        assert_eq!(judge.in_flight(), 1);
        assert_eq!(judge.high_water(), 1);
        assert!(
            !judge.has_unseen_arrival(),
            "{path:?}: benign call reached Judge"
        );
        assert_headerless_audit(&fixture, path, &[(BENIGN, false)]);

        judge.release(1);
        let first_text = finished(first).await;
        assert_headerless_client_call(&first_text, path, HELD);
        assert_headerless_audit(&fixture, path, &[(BENIGN, false), (HELD, true)]);
        assert_headerless_capacity(&fixture, 0, 0);
        assert_eq!(judge.in_flight(), 0);
        assert_eq!(judge.high_water(), 1);
        assert!(!judge.has_unseen_arrival());
    }
}

/// Native Chat and Responses streams evaluate their items one after another
/// at the terminal event. The gate is still taken per item: a hook of the
/// session that queued while item one was at the judge is evaluated before
/// item two (the gate is FIFO), not after the whole stream.
#[tokio::test]
async fn native_stream_gate_is_released_between_items() {
    for path in [Path::NativeChat, Path::NativeResponses] {
        let mut judge = crate::pipeline::gated_http_judge::spawn().await;
        let fixture = fixture(|config| {
            judge.configure(config);
            judged_marker(config);
        })
        .await;
        let session = format!("s9b-native-items-{path:?}");
        let streamed = spawn_stream(
            &fixture,
            path,
            &session,
            "bash.mw-s9b-judged-item-one|bash.mw-s9b-item-two",
        );
        judge.arrival().await;
        let mut during = spawn_hook(&fixture, &session, "toolu_s9b_native_during");
        assert!(
            tokio::time::timeout(Duration::from_millis(300), &mut during)
                .await
                .is_err(),
            "{path:?}: a hook waits while the stream's item is at the judge"
        );
        judge.release(1);
        assert_eq!(finished(during).await, json!({"decision": "none"}));
        let text = finished(streamed).await;
        assert!(text.contains("mw-s9b-item-two"), "{path:?}: {text}");
        assert_eq!(
            call_ids(&fixture, &session),
            [
                "call_s9b_0_mw-s9b-judged-item-one",
                "toolu_s9b_native_during",
                "call_s9b_1_mw-s9b-item-two"
            ],
            "{path:?}: the queued hook ran between the stream's two items"
        );
    }
}
