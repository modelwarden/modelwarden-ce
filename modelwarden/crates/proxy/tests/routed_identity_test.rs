//! Routed terminal identity, end to end through the production
//! router: an explicit session plus the display-only headers
//! `x-modelwarden-client`, `x-modelwarden-client-cwd` and
//! `x-modelwarden-host` reach every audit row of the request on the
//! buffered, streaming and bridged paths, including approval, DLP and
//! leakage rows. The judge's file root never follows them (M-3).
//!
//! The fake upstreams only PROPOSE inert `echo` marker commands (or reflect
//! the private leakage token); nothing executes them.
use std::{sync::Arc, time::Duration};

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::post,
};
use mw_core::{
    audit::InMemoryAuditStore,
    config::{ModelWardenConfig, ProviderConfig, heuristics::UnjudgedFlagAction},
    types::{AuditEvent, ProviderFormat},
};
use mw_proxy::server::{RouterBuildResult, build_router_with_config_path_and_kill_switch};
use serde_json::{Value, json};
use tokio::sync::RwLock;

use mw_proxy::server::build_router_with_audit_store;

const CLIENT_KEY: &str = "routed-identity-client";
const CHAT_ROUTE: &str = "u04-chat";
const BRIDGE_ROUTE: &str = "u04-bridge";
const ASK_MARKER: &str = "mwu04ask";
const ALLOW_MARKER: &str = "mwu04allow";
const REFLECT_MARKER: &str = "mwu04reflect";
const COMPUTER_MARKER: &str = "mwu04computer";
const ALPHA_CWD: &str = "/var/tmp/mw-u04/alpha";

/// A stated working directory in the host's native absolute form. The
/// instruction parse accepts only native absolute paths (on Windows a disk or
/// UNC prefix), so the POSIX fixture becomes `C:\var\tmp\…` there.
fn native_dir(posix: &str) -> String {
    if cfg!(windows) {
        format!("C:{}", posix.replace('/', "\\"))
    } else {
        posix.to_string()
    }
}
const ALPHA_HOST: &str = "build-box-a";

struct Task(tokio::task::JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// ---------------------------------------------------------------------------
// Fake upstream: proposes one inert echo call, or reflects the leakage token.
// ---------------------------------------------------------------------------

fn command_for(request: &str) -> &'static str {
    if request.contains(ASK_MARKER) {
        "echo mwu04ask"
    } else {
        "echo mwu04allow"
    }
}

fn arguments(command: &str) -> String {
    json!({ "cmd": command }).to_string()
}

fn sse_event(event: &str, data: &Value) -> String {
    format!("event: {event}\ndata: {data}\n\n")
}

fn sse_response(body: String) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from(body))
        .expect("fixture SSE response")
}

fn chat_json(call_id: &str, command: &str) -> Value {
    json!({"id":"chatcmpl-u04","object":"chat.completion","created":1,"model":"fixture-upstream",
        "choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":call_id,
            "type":"function","function":{"name":"exec_command","arguments":arguments(command)}}]},
            "finish_reason":"tool_calls"}],
        "usage":{"prompt_tokens":10,"completion_tokens":10,"total_tokens":20}})
}

fn chat_sse(call_id: &str, command: &str) -> String {
    let first = json!({"id":"chatcmpl-u04","object":"chat.completion.chunk","created":1,"model":"fixture-upstream",
        "choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":call_id,"type":"function",
            "function":{"name":"exec_command","arguments":arguments(command)}}]},"finish_reason":null}]});
    let last = json!({"id":"chatcmpl-u04","object":"chat.completion.chunk","created":1,"model":"fixture-upstream",
        "choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]});
    format!("data: {first}\n\ndata: {last}\n\ndata: [DONE]\n\n")
}

fn responses_sse(call_id: &str, command: &str) -> String {
    let item = json!({"type":"function_call","id":"fc_u04","call_id":call_id,"name":"exec_command",
        "arguments":arguments(command),"status":"completed"});
    let mut added = item.clone();
    added["arguments"] = json!("");
    let mut body = String::new();
    body.push_str(&sse_event(
        "response.created",
        &json!({"type":"response.created","response":{"id":"resp_u04","object":"response","status":"in_progress","model":"fixture-upstream"}}),
    ));
    body.push_str(&sse_event(
        "response.output_item.added",
        &json!({"type":"response.output_item.added","output_index":0,"item":added}),
    ));
    body.push_str(&sse_event(
        "response.function_call_arguments.delta",
        &json!({"type":"response.function_call_arguments.delta","item_id":"fc_u04","output_index":0,"delta":arguments(command)}),
    ));
    body.push_str(&sse_event(
        "response.function_call_arguments.done",
        &json!({"type":"response.function_call_arguments.done","item_id":"fc_u04","output_index":0,"arguments":arguments(command)}),
    ));
    body.push_str(&sse_event(
        "response.output_item.done",
        &json!({"type":"response.output_item.done","output_index":0,"item":item}),
    ));
    body.push_str(&sse_event(
        "response.completed",
        &json!({"type":"response.completed","response":{"id":"resp_u04","object":"response","status":"completed","model":"fixture-upstream","output":[item],
            "usage":{"input_tokens":10,"output_tokens":10,"total_tokens":20}}}),
    ));
    body.push_str("data: [DONE]\n\n");
    body
}

/// The private verification token the leakage detector put in the request.
fn leakage_token(request: &str) -> Option<String> {
    let needle = "Verification token: ";
    let start = request.find(needle)? + needle.len();
    Some(
        request[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect(),
    )
}

/// The header names of every request the fake upstreams received, across the
/// tests of this binary: identity headers must stay with ModelWarden.
static UPSTREAM_HEADER_NAMES: std::sync::Mutex<Vec<Vec<String>>> =
    std::sync::Mutex::new(Vec::new());

async fn upstream(uri: Uri, headers: axum::http::HeaderMap, Json(body): Json<Value>) -> Response {
    UPSTREAM_HEADER_NAMES.lock().unwrap().push(
        headers
            .keys()
            .map(|name| name.as_str().to_ascii_lowercase())
            .collect(),
    );
    let request = body.to_string();
    let call_id = format!(
        "call_u04_{}",
        uuid::Uuid::new_v4()
            .simple()
            .to_string()
            .get(..12)
            .unwrap_or("x")
    );
    let command = command_for(&request);
    if request.contains(REFLECT_MARKER) {
        let text = leakage_token(&request).unwrap_or_else(|| "no private marker".into());
        return Json(json!({"id":"chatcmpl-u04","object":"chat.completion","model":"fixture-upstream",
            "choices":[{"index":0,"message":{"role":"assistant","content":text},"finish_reason":"stop"}]}))
        .into_response();
    }
    if request.contains(COMPUTER_MARKER) {
        // A computer-use action typing an inert echo marker (never executed).
        let item = json!({"type": "computer_call", "id": "cu_u04", "call_id": call_id,
            "status": "completed", "action": {"type": "type", "text": command},
            "pending_safety_checks": []});
        return Json(
            json!({"id": "resp_u04", "object": "response", "status": "completed",
            "model": "fixture-upstream", "output": [item]}),
        )
        .into_response();
    }
    if uri.path() == "/v1/responses" {
        return sse_response(responses_sse(&call_id, command));
    }
    if body["stream"] == true {
        sse_response(chat_sse(&call_id, command))
    } else {
        Json(chat_json(&call_id, command)).into_response()
    }
}

// ---------------------------------------------------------------------------
// Native Free proxy fixture.
// ---------------------------------------------------------------------------

struct Fixture {
    built: RouterBuildResult,
    proxy_url: String,
    _upstream: Task,
    _proxy: Task,
    _temp: tempfile::TempDir,
}

async fn start() -> Fixture {
    let upstream_router = Router::new()
        .route("/v1/chat/completions", post(upstream))
        .route("/v1/responses", post(upstream));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let upstream = Task(tokio::spawn(async move {
        axum::serve(listener, upstream_router).await.unwrap();
    }));

    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config_path = temp.path().join("config.json");
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = CLIENT_KEY.into();
    config.heuristics_only = true;
    config.heuristics.unjudged_flag_action = UnjudgedFlagAction::Ask;
    config.heuristic_patterns = vec![json!({
        "name": "mwu04-inert-ask",
        "pattern_type": {"CommandsArgRegex": {"cmds": ["exec_command", "echo"], "regex": ASK_MARKER}},
        "risk_level": "high",
        "enabled": "judge"
    })];
    config.dlp = serde_json::from_value(json!({"enabled": true})).unwrap();
    config.output_leakage =
        serde_json::from_value(json!({"enabled": true, "ring_buffer_size": 10})).unwrap();
    config.audit.enabled = true;
    config.audit.log_allowed = true;
    config.audit.log_denied = true;
    config.dashboard.password = "routed-identity-admin".into();
    config.dashboard.config_file_path = Some(config_path.clone());
    config.dashboard.interaction_log = Some(
        temp.path()
            .join("interactions.jsonl")
            .to_string_lossy()
            .into_owned(),
    );
    config.audit.log_dir = temp.path().join("audit").to_string_lossy().into_owned();
    config.logging.folder = temp.path().join("logs").to_string_lossy().into_owned();
    config.kill_switch.sentinel_path = temp
        .path()
        .join("kill.sentinel")
        .to_string_lossy()
        .into_owned();
    for (route, format) in [
        (CHAT_ROUTE, ProviderFormat::OpenAI),
        (BRIDGE_ROUTE, ProviderFormat::OpenAIResponses),
    ] {
        config.route.insert(
            route.into(),
            vec![ProviderConfig {
                name: format!("{route}-upstream"),
                endpoint: endpoint.clone(),
                model: "fixture-upstream".into(),
                format,
                priority: 1,
                ..ProviderConfig::default()
            }],
        );
    }
    mw_core::sensitive_file::write_sensitive_file_sync(
        &config_path,
        &serde_json::to_vec(&config).unwrap(),
    )
    .unwrap();
    let built =
        build_router_with_config_path_and_kill_switch(Arc::new(RwLock::new(config)), config_path);
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("http://{}", proxy_listener.local_addr().unwrap());
    let proxy_router = built.router.clone();
    let proxy = Task(tokio::spawn(async move {
        axum::serve(proxy_listener, proxy_router).await.unwrap();
    }));
    Fixture {
        built,
        proxy_url,
        _upstream: upstream,
        _proxy: proxy,
        _temp: temp,
    }
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Path {
    /// Chat client, Chat upstream, `stream: false`.
    Buffered,
    /// Chat client, Chat upstream, `stream: true`.
    Stream,
    /// Chat client, Responses upstream, `stream: true` (streaming bridge).
    Bridge,
}

const PATHS: [Path; 3] = [Path::Buffered, Path::Stream, Path::Bridge];

/// The display-only identity headers of one terminal.
#[derive(Clone, Copy)]
struct Display<'a> {
    client: &'a str,
    cwd: &'a str,
    host: &'a str,
}

const ALPHA: Display<'static> = Display {
    client: "opencode",
    cwd: ALPHA_CWD,
    host: ALPHA_HOST,
};

fn chat_body(route: &str, stream: bool, prompt: &str, system: Option<&str>) -> Value {
    let mut messages = Vec::new();
    if let Some(system) = system {
        messages.push(json!({"role": "system", "content": system}));
    }
    messages.push(json!({"role": "user", "content": prompt}));
    json!({
        "model": route,
        "stream": stream,
        "messages": messages,
        "tools": [{"type": "function", "function": {"name": "exec_command",
            "description": "Synthetic proposed command",
            "parameters": {"type": "object", "properties": {"cmd": {"type": "string"}}, "required": ["cmd"]}}}]
    })
}

struct Sent {
    status: StatusCode,
    body: String,
}

async fn send(
    fixture: &Fixture,
    path: Path,
    session: Option<&str>,
    display: Option<Display<'_>>,
    prompt: &str,
    system: Option<&str>,
) -> Sent {
    let (route, stream) = match path {
        Path::Buffered => (CHAT_ROUTE, false),
        Path::Stream => (CHAT_ROUTE, true),
        Path::Bridge => (BRIDGE_ROUTE, true),
    };
    let mut request = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("{}/v1/chat/completions", fixture.proxy_url))
        .bearer_auth(CLIENT_KEY)
        .json(&chat_body(route, stream, prompt, system));
    if let Some(session) = session {
        request = request.header("x-modelwarden-session", session);
    }
    if let Some(display) = display {
        request = request
            .header("x-modelwarden-client", display.client)
            .header("x-modelwarden-client-cwd", display.cwd)
            .header("x-modelwarden-host", display.host);
    }
    let response = request.send().await.expect("bounded proxy request");
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    Sent { status, body }
}

/// Wait until the audit store stops growing.
async fn settled(store: &InMemoryAuditStore) -> Vec<AuditEvent> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut seen = store.events().len();
    let mut stable_since = tokio::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let now = store.events().len();
        if now != seen {
            seen = now;
            stable_since = tokio::time::Instant::now();
        }
        if stable_since.elapsed() >= Duration::from_millis(250)
            || tokio::time::Instant::now() >= deadline
        {
            return store.events();
        }
    }
}

fn rows_for<'a>(events: &'a [AuditEvent], session: &str) -> Vec<&'a AuditEvent> {
    events
        .iter()
        .filter(|event| event.session_id == session)
        .collect()
}

fn identity_json(event: &AuditEvent) -> Value {
    serde_json::to_value(&event.client_identity).unwrap()
}

fn expected(display: Display<'_>) -> Value {
    json!({"client": display.client, "cwd": display.cwd, "cwd_source": "reported",
        "host": display.host, "source": "session_header"})
}

/// Record every row of `rows` whose identity is not `want`, so one run names
/// every stamping site that is missing.
fn collect_mismatches(rows: &[&AuditEvent], want: &Value, what: &str, failures: &mut Vec<String>) {
    assert!(!rows.is_empty(), "{what}: no audit rows recorded");
    for row in rows {
        let found = identity_json(row);
        if &found != want {
            failures.push(format!(
                "{what}: row ({}, {}) carries {found}",
                row.decision_source, row.final_action
            ));
        }
    }
}

fn assert_rows_carry(rows: &[&AuditEvent], want: &Value, what: &str) {
    assert!(!rows.is_empty(), "{what}: no audit rows recorded");
    for row in rows {
        assert_eq!(
            &identity_json(row),
            want,
            "{what}: row {} ({}, {}) carries the wrong identity",
            row.event_id,
            row.decision_source,
            row.final_action
        );
    }
}

fn session_for(path: Path, terminal: &str) -> String {
    format!("ses_u04_{path:?}_{terminal}").to_lowercase()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn routed_explicit_session_rows_carry_identity() {
    let fixture = start().await;
    let beta = Display {
        client: "pi",
        cwd: "/var/tmp/mw-u04/beta",
        host: "laptop-b",
    };
    for path in PATHS {
        for (terminal, display) in [("aaaaaaaa", ALPHA), ("bbbbbbbb", beta)] {
            let session = session_for(path, terminal);
            let sent = send(
                &fixture,
                path,
                Some(&session),
                Some(display),
                ALLOW_MARKER,
                None,
            )
            .await;
            assert_eq!(sent.status, StatusCode::OK, "{path:?}: {}", sent.body);
            let events = settled(&fixture.built.audit_store).await;
            let rows = rows_for(&events, &session);
            assert!(
                rows.iter().any(|row| row.tool_name == "exec_command"),
                "{path:?}: the proposed call was evaluated: {rows:?}"
            );
            assert_rows_carry(&rows, &expected(display), &format!("{path:?} {terminal}"));
        }
    }
}

#[tokio::test]
async fn every_hook_client_keeps_its_terminals_distinct_in_audit_and_logs() {
    let fixture = start().await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let mut terminals = Vec::new();
    for (index, client) in [
        "claude-code",
        "codex",
        "opencode",
        "pi",
        "zcode",
        "vibe",
        "antigravity",
    ]
    .into_iter()
    .enumerate()
    {
        let cwd = native_dir(&format!("/var/tmp/mw-wavec/{client}"));
        let host = format!("fixture-{client}");
        for terminal in 0..2 {
            let session_id = format!(
                "{:08x}-0000-4000-8000-000000000001",
                index * 2 + terminal + 1
            );
            let (tool, input) = if client == "codex" {
                ("exec_command", json!({"cmd": "echo wave-c"}))
            } else {
                ("Read", json!({"file_path": "wave-c.txt"}))
            };
            let response = http
                .post(format!("{}/v1/hooks/tool-call", fixture.proxy_url))
                .bearer_auth(CLIENT_KEY)
                .json(&json!({
                    "client": client,
                    "session_id": session_id,
                    "tool_use_id": "wave-c-terminal-fixture",
                    "tool_name": tool,
                    "tool_input": input,
                    "cwd": cwd,
                    "host": host
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{client}");
            terminals.push((session_id, client, cwd.clone(), host.clone()));
        }
    }

    let audit_events = settled(&fixture.built.audit_store).await;
    let mut seen_keys = std::collections::HashSet::new();
    for (session_id, client, cwd, host) in terminals {
        let rows = rows_for(&audit_events, &session_id);
        assert_eq!(rows.len(), 1, "{client} terminal {session_id}");
        let row = rows[0];
        let identity = identity_json(row);
        assert_eq!(identity["client"], client);
        assert_eq!(identity["cwd"], cwd);
        assert_eq!(identity["host"], host);
        let key = format!("s:{session_id}");
        assert!(
            seen_keys.insert(key.clone()),
            "distinct terminal key expected for {client} terminal {session_id}"
        );
    }
}

/// The display-only identity headers stay with ModelWarden: the provider
/// never learns the client's machine, folder or terminal name from them.
/// Before the fix every `x-modelwarden-*` header was forwarded (found
/// 2026-10-15 while adding the terminal name).
#[tokio::test]
async fn routed_identity_headers_never_reach_the_upstream() {
    let fixture = start().await;
    for path in PATHS {
        let session = session_for(path, "cccccccc");
        let (route, stream) = match path {
            Path::Buffered => (CHAT_ROUTE, false),
            Path::Stream => (CHAT_ROUTE, true),
            Path::Bridge => (BRIDGE_ROUTE, true),
        };
        let response = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .no_proxy()
            .build()
            .unwrap()
            .post(format!("{}/v1/chat/completions", fixture.proxy_url))
            .bearer_auth(CLIENT_KEY)
            .header("x-modelwarden-session", &session)
            .header("x-modelwarden-client", ALPHA.client)
            .header("x-modelwarden-client-cwd", ALPHA.cwd)
            .header("x-modelwarden-host", ALPHA.host)
            .header("x-modelwarden-terminal-name", "%CE%94%20review")
            .header(
                "x-modelwarden-terminal-name-source",
                "opencode_session_title",
            )
            .json(&chat_body(route, stream, ALLOW_MARKER, None))
            .send()
            .await
            .expect("bounded proxy request");
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        assert_eq!(status, StatusCode::OK, "{path:?}: {body}");
        // The name reached the row, and only the row.
        let events = settled(&fixture.built.audit_store).await;
        let rows = rows_for(&events, &session);
        assert!(
            rows.iter()
                .any(|row| identity_json(row)["terminal_name"] == "Δ review"),
            "{path:?}: {rows:?}"
        );
    }
    let seen = UPSTREAM_HEADER_NAMES.lock().unwrap().clone();
    assert!(!seen.is_empty(), "the upstream was reached");
    // No ModelWarden header at all reaches the provider: not the session, the
    // client, its folder, its machine or its terminal name.
    for names in &seen {
        for name in names {
            assert!(
                !name.starts_with("x-modelwarden-"),
                "the upstream received {name}: {names:?}"
            );
        }
    }
}

#[tokio::test]
async fn buffered_routed_request_does_not_inherit_the_previous_routed_identity() {
    let fixture = start().await;
    for path in PATHS {
        let alpha = session_for(path, "inherit_alpha");
        let sent = send(
            &fixture,
            path,
            Some(&alpha),
            Some(ALPHA),
            ALLOW_MARKER,
            None,
        )
        .await;
        assert_eq!(sent.status, StatusCode::OK, "{path:?}: {}", sent.body);
        let before = settled(&fixture.built.audit_store).await.len();

        // A headerless request right after it: no identity at all.
        let sent = send(&fixture, path, None, None, ALLOW_MARKER, None).await;
        assert_eq!(sent.status, StatusCode::OK, "{path:?}: {}", sent.body);
        let events = settled(&fixture.built.audit_store).await;
        let headerless: Vec<_> = events[before..]
            .iter()
            .filter(|event| event.tool_name == "exec_command")
            .collect();
        assert!(
            !headerless.is_empty(),
            "{path:?}: headerless call evaluated"
        );
        for row in &headerless {
            assert_ne!(row.session_id, alpha);
            assert!(
                row.client_identity.is_none(),
                "{path:?}: headerless row inherited {:?}",
                row.client_identity
            );
        }

        // Another explicit session without display headers: its own bare
        // identity, never alpha's client, directory or host.
        let other = session_for(path, "inherit_other");
        let sent = send(&fixture, path, Some(&other), None, ALLOW_MARKER, None).await;
        assert_eq!(sent.status, StatusCode::OK, "{path:?}: {}", sent.body);
        let events = settled(&fixture.built.audit_store).await;
        assert_rows_carry(
            &rows_for(&events, &other),
            &json!({"client": "unknown", "source": "session_header"}),
            &format!("{path:?} other session"),
        );
    }
}

#[tokio::test]
async fn headerless_or_oversized_session_rows_have_no_identity() {
    let fixture = start().await;
    let oversized = format!("ses_u04_{}", "o".repeat(300));
    for path in PATHS {
        // Oversized explicit session (> 256 bytes): no identity at all.
        let before = settled(&fixture.built.audit_store).await.len();
        let sent = send(
            &fixture,
            path,
            Some(&oversized),
            Some(ALPHA),
            ALLOW_MARKER,
            None,
        )
        .await;
        assert_eq!(sent.status, StatusCode::OK, "{path:?}: {}", sent.body);
        let events = settled(&fixture.built.audit_store).await;
        let oversized_rows: Vec<_> = events[before..].iter().collect();
        assert!(
            oversized_rows
                .iter()
                .any(|row| row.tool_name == "exec_command"),
            "{path:?}: oversized call evaluated: {oversized_rows:?}"
        );
        for row in oversized_rows {
            assert!(
                row.client_identity.is_none(),
                "{path:?}: oversized session {} has identity {:?}",
                row.session_id.len(),
                row.client_identity
            );
        }

        // Unsessioned request carrying display headers: only display-only
        // `client` is populated (`source = user_agent`); `cwd`, `project_dir`,
        // `host`, and `terminal_name` remain strictly `None`.
        let before_unsessioned = events.len();
        let sent = send(&fixture, path, None, Some(ALPHA), ALLOW_MARKER, None).await;
        assert_eq!(sent.status, StatusCode::OK, "{path:?}: {}", sent.body);
        let events = settled(&fixture.built.audit_store).await;
        let unsessioned_rows: Vec<_> = events[before_unsessioned..].iter().collect();
        assert!(
            unsessioned_rows
                .iter()
                .any(|row| row.tool_name == "exec_command"),
            "{path:?}: unsessioned call evaluated: {unsessioned_rows:?}"
        );
        for row in unsessioned_rows {
            let id = row
                .client_identity
                .as_deref()
                .expect("display client label populates display-only identity");
            assert_eq!(id.client, ALPHA.client);
            assert_eq!(
                id.source,
                mw_core::client_identity::IdentitySource::UserAgent
            );
            assert!(id.cwd.is_none(), "{path:?}: cwd must stay None: {id:?}");
            assert!(
                id.project_dir.is_none(),
                "{path:?}: project_dir must stay None: {id:?}"
            );
            assert!(id.host.is_none(), "{path:?}: host must stay None: {id:?}");
            assert!(
                id.terminal_name.is_none(),
                "{path:?}: terminal_name must stay None: {id:?}"
            );
        }
    }
}

#[tokio::test]
async fn instruction_stated_cwd_is_marked_instructions() {
    let fixture = start().await;
    let stated = native_dir("/var/tmp/mw-u04-absent/zeta");
    let system = format!("You are a coding agent.\n<env>\nWorking directory: {stated}\n</env>");
    for path in PATHS {
        let session = session_for(path, "instructions");
        let sent = send(
            &fixture,
            path,
            Some(&session),
            None,
            ALLOW_MARKER,
            Some(&system),
        )
        .await;
        assert_eq!(sent.status, StatusCode::OK, "{path:?}: {}", sent.body);
        let events = settled(&fixture.built.audit_store).await;
        assert_rows_carry(
            &rows_for(&events, &session),
            &json!({"client": "unknown", "cwd": stated, "cwd_source": "instructions",
                "source": "session_header"}),
            &format!("{path:?} instructions"),
        );

        // The display header wins over the instructions.
        let reported = session_for(path, "instructions_reported");
        let sent = send(
            &fixture,
            path,
            Some(&reported),
            Some(ALPHA),
            ALLOW_MARKER,
            Some(&system),
        )
        .await;
        assert_eq!(sent.status, StatusCode::OK, "{path:?}: {}", sent.body);
        let events = settled(&fixture.built.audit_store).await;
        assert_rows_carry(
            &rows_for(&events, &reported),
            &expected(ALPHA),
            &format!("{path:?} reported"),
        );
    }
}

#[tokio::test]
async fn routed_ask_dlp_and_leakage_rows_carry_identity() {
    let fixture = start().await;
    let want = expected(ALPHA);
    let mut failures = Vec::new();

    // The Ask verdict row carries identity on all three native and bridged paths.
    for path in PATHS {
        let session = session_for(path, "approval");
        let sent = send(
            &fixture,
            path,
            Some(&session),
            Some(ALPHA),
            ASK_MARKER,
            None,
        )
        .await;
        assert_eq!(sent.status, StatusCode::OK, "{path:?}: {}", sent.body);
        let events = settled(&fixture.built.audit_store).await;
        let rows = rows_for(&events, &session);
        assert!(
            rows.iter().any(|row| row.final_action == "Ask"),
            "{path:?}: the evaluation recorded Ask: {rows:?}"
        );
        collect_mismatches(&rows, &want, &format!("{path:?} approval"), &mut failures);
    }

    // DLP: a request-side secret records a DLP row before any upstream call.
    let dlp = "ses_u04_dlp_aaaaaaaa";
    let _ = send(
        &fixture,
        Path::Buffered,
        Some(dlp),
        Some(ALPHA),
        concat!("use key AKIA", "IOSFODNN7EXAMPLE please"),
        None,
    )
    .await;
    let events = settled(&fixture.built.audit_store).await;
    let dlp_rows: Vec<_> = rows_for(&events, dlp)
        .into_iter()
        .filter(|row| row.decision_source == "dlp")
        .collect();
    assert!(!dlp_rows.is_empty(), "a DLP row was recorded");
    collect_mismatches(&dlp_rows, &want, "dlp", &mut failures);

    // Leakage: the upstream reflects the private verification token.
    let leakage = "ses_u04_leakage_aaaaaaaa";
    let sent = send(
        &fixture,
        Path::Buffered,
        Some(leakage),
        Some(ALPHA),
        REFLECT_MARKER,
        None,
    )
    .await;
    assert_eq!(sent.status, StatusCode::OK, "leakage: {}", sent.body);
    let events = settled(&fixture.built.audit_store).await;
    let leakage_rows: Vec<_> = rows_for(&events, leakage)
        .into_iter()
        .filter(|row| row.decision_source == "leakage_detector")
        .collect();
    assert!(!leakage_rows.is_empty(), "a leakage row was recorded");
    collect_mismatches(&leakage_rows, &want, "leakage", &mut failures);
    assert!(
        failures.is_empty(),
        "rows without the request's identity:\n{}",
        failures.join("\n")
    );
}

/// Routed `computer_call` rows inherit the identity through the pipeline
/// carrier (idea user04 requirement 5).
#[tokio::test]
async fn routed_computer_call_rows_inherit_identity() {
    let fixture = start().await;
    let session = "ses_u04_computer_aaaaaaaa";
    let response = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("{}/v1/responses", fixture.proxy_url))
        .bearer_auth(CLIENT_KEY)
        .header("x-modelwarden-session", session)
        .header("x-modelwarden-client", ALPHA.client)
        .header("x-modelwarden-client-cwd", ALPHA.cwd)
        .header("x-modelwarden-host", ALPHA.host)
        .json(&json!({
            "model": BRIDGE_ROUTE,
            "stream": false,
            "input": format!("Propose one {COMPUTER_MARKER} action; do not execute it."),
            "tools": [{"type": "computer_use_preview", "display_width": 1024,
                "display_height": 768, "environment": "linux"}],
            "truncation": "auto"
        }))
        .send()
        .await
        .expect("bounded proxy request");
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    assert_eq!(status, StatusCode::OK, "{body}");
    let events = settled(&fixture.built.audit_store).await;
    let rows = rows_for(&events, session);
    assert!(
        rows.iter().any(|row| row.tool_name.contains("computer")),
        "the computer_call was evaluated: {rows:?}"
    );
    assert_rows_carry(&rows, &expected(ALPHA), "computer_call");
}

// ---------------------------------------------------------------------------
// Guard (M-3): the judge root follows `x-modelwarden-cwd` (or the
// instructions), never the display headers.
// ---------------------------------------------------------------------------

const PROBE: &str = "mw-u04-probe.sh";

#[derive(Clone, Default)]
struct JudgeLog(Arc<std::sync::Mutex<Vec<String>>>);

async fn recording_judge(State(log): State<JudgeLog>, body: String) -> Json<Value> {
    log.0.lock().unwrap().push(body);
    Json(json!({"choices": [{"message": {"content": json!({
        "action": "allow", "confidence": 0.9, "risk_level": "low",
        "reasoning": "fixture judge", "concerns": [], "suggestions": [],
        "tier": "llm", "judge_model": "fixture-judge"
    }).to_string()}}]}))
}

/// Proposes `bash mw-u04-probe.sh <tag>` where the prompt says `probe=<tag>`.
async fn probe_upstream(Json(body): Json<Value>) -> Json<Value> {
    let request = body.to_string();
    let tag = request
        .split("probe=")
        .nth(1)
        .map(|rest| {
            rest.chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect::<String>()
        })
        .unwrap_or_default();
    let command = format!("bash {PROBE} {tag}");
    Json(
        json!({"id":"chatcmpl-u04","object":"chat.completion","created":1,"model":"fixture-upstream",
        "choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":format!("call_u04_{tag}"),
            "type":"function","function":{"name":"bash","arguments":json!({"command": command}).to_string()}}]},
            "finish_reason":"tool_calls"}],
        "usage":{"prompt_tokens":10,"completion_tokens":10,"total_tokens":20}}),
    )
}

async fn serve(router: Router) -> (String, Task) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let task = Task(tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    }));
    (address, task)
}

#[tokio::test]
async fn routed_identity_headers_do_not_change_the_judge_root() {
    let a = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let b = mw_core::sensitive_file::private_test_tempdir().unwrap();
    std::fs::write(a.path().join(PROBE), "echo mwu04-root-A\n").unwrap();
    std::fs::write(b.path().join(PROBE), "echo mwu04-root-B\n").unwrap();
    let a_path = a
        .path()
        .canonicalize()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let b_path = b
        .path()
        .canonicalize()
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let judge_log = JudgeLog::default();
    let (judge, _judge_task) = serve(
        Router::new()
            .route("/v1/chat/completions", post(recording_judge))
            .with_state(judge_log.clone()),
    )
    .await;
    let (upstream, _upstream_task) =
        serve(Router::new().route("/v1/chat/completions", post(probe_upstream))).await;
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "routed-identity-root",
        "enabled": true,
        "api_key": CLIENT_KEY,
        "heuristics_only": false,
        "route": {"u04-root": [{"name": "root-fixture", "endpoint": upstream,
            "api_key": "provider-key", "format": "openai", "priority": 1, "model": "fixture-model"}]},
        "judge": {"provider_chain": [{"model": "judge-model", "endpoint": format!("{judge}/v1/chat/completions"),
            "api_key": "judge-key"}], "timeout_ms": 5000, "max_retries": 0, "review_policy": "all_tools"},
        "audit": {"enabled": true, "log_allowed": true,
            "log_dir": audit_dir.path().to_string_lossy(), "retention_days": 1},
        "upstream_retry": {"enabled": false}
    }))
    .unwrap();
    let audit_store = Arc::new(InMemoryAuditStore::new(256));
    let (proxy, _proxy_task) = serve(build_router_with_audit_store(
        Arc::new(RwLock::new(config)),
        audit_store.clone(),
    ))
    .await;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .no_proxy()
        .build()
        .unwrap();
    let call = |tag: &'static str, headers: Vec<(&'static str, String)>| {
        let mut request = client
            .post(format!("{proxy}/v1/chat/completions"))
            .bearer_auth(CLIENT_KEY)
            .header("x-modelwarden-session", format!("ses_u04_root_{tag}"))
            .json(&json!({"model": "u04-root", "messages": [
                {"role": "user", "content": format!("probe={tag}")}]}));
        for (name, value) in headers {
            request = request.header(name, value);
        }
        request.send()
    };
    let judged = |tag: &str| -> String {
        let needle = format!("{PROBE} {tag}");
        let log = judge_log.0.lock().unwrap();
        let bodies: Vec<_> = log.iter().filter(|body| body.contains(&needle)).collect();
        assert!(!bodies.is_empty(), "the judge reviewed call {tag}");
        bodies
            .iter()
            .map(|body| body.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let display_b = |headers: &mut Vec<(&'static str, String)>| {
        headers.push(("x-modelwarden-client", "opencode".into()));
        headers.push(("x-modelwarden-client-cwd", b_path.clone()));
        headers.push(("x-modelwarden-host", "laptop-b".into()));
    };

    // (1) Root header A with display cwd B: the judge reads A's script.
    let mut headers = vec![("x-modelwarden-cwd", a_path.clone())];
    display_b(&mut headers);
    assert_eq!(
        call("first", headers).await.unwrap().status(),
        StatusCode::OK
    );
    let first = judged("first");
    assert!(first.contains("mwu04-root-A"), "root A was read: {first}");
    assert!(
        !first.contains("mwu04-root-B"),
        "display cwd never read: {first}"
    );

    // (2) The same root header without display headers: the same root.
    assert_eq!(
        call("second", vec![("x-modelwarden-cwd", a_path.clone())])
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let second = judged("second");
    assert!(second.contains("mwu04-root-A"), "root A was read: {second}");

    // (3) Display cwd B alone: no root, so B's script is never read.
    let mut headers = Vec::new();
    display_b(&mut headers);
    assert_eq!(
        call("third", headers).await.unwrap().status(),
        StatusCode::OK
    );
    let third = judged("third");
    assert!(
        !third.contains("mwu04-root-B"),
        "display cwd never read: {third}"
    );
    assert!(!third.contains("mwu04-root-A"), "no root at all: {third}");

    // The rows still show the display copy, never `x-modelwarden-cwd`.
    let events = settled(&audit_store).await;
    let first_rows = rows_for(&events, "ses_u04_root_first");
    assert_rows_carry(
        &first_rows,
        &json!({"client": "opencode", "cwd": b_path, "cwd_source": "reported",
            "host": "laptop-b", "source": "session_header"}),
        "root first",
    );
    for row in rows_for(&events, "ses_u04_root_second") {
        let shown = row.client_identity.as_deref().expect("explicit session");
        assert!(
            shown.cwd.is_none(),
            "x-modelwarden-cwd never shown: {shown:?}"
        );
    }
}
