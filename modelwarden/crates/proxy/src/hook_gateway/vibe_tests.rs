//! Mistral Vibe hooks mode (`client: "vibe"`): its native `pre_tool` hook
//! can only allow or deny, so Free folds an Ask to a deny. Vibe has no
//! proxy-path dedupe yet: every Vibe hook call is evaluated in full.
//!
//! A sibling of `tests`, whose fixtures are private to it: the few used here
//! are copied from there under the same names (only the marker differs).

use super::*;

use axum::{
    Router,
    body::Body,
    extract::DefaultBodyLimit,
    http::{Request, header},
    routing::post,
};
use std::time::Duration;
use tokio::sync::RwLock;
use tower::ServiceExt;

/// Inert marker: `echo mw-vibe-marker` only prints text.
const MARKER: &str = "mw-vibe-marker";

struct Fixture {
    state: AppState,
    router: Router,
    _directory: tempfile::TempDir,
}

fn marker_pattern() -> Value {
    json!({
        "name": "mw_vibe_test_marker",
        "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": MARKER}},
        "risk_level": "high",
        "description": "Inert test marker for Vibe hook-gateway tests.",
        "enabled": "true",
        "allowed_dirs": null
    })
}

async fn fixture(configure: impl FnOnce(&mut ModelWardenConfig)) -> Fixture {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.audit.log_allowed = true;
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.kill_switch.enabled = false;
    config.heuristic_patterns = vec![marker_pattern()];
    configure(&mut config);
    let config = crate::free_config::effective_config(&config);
    let path = directory.path().join("config.json");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let state = crate::server::config_write_state(Arc::new(RwLock::new(config.clone())), path);
    // Hooks evaluate on per-request pipelines from the template.
    crate::pipeline::template::install_for_test(
        &state,
        &config,
        crate::pipeline::template::TemplateParts {
            judge_concurrency: Some(state.judge_concurrency.clone()),
            ..crate::pipeline::template::TemplateParts::test_stores(&state)
        },
    )
    .await;
    let router = hook_router(state.clone());
    Fixture {
        state,
        router,
        _directory: directory,
    }
}

fn hook_router(state: AppState) -> Router {
    Router::new()
        .route("/v1/hooks/tool-call", post(handle_hook_tool_call))
        .layer(DefaultBodyLimit::max(10 * 1024 * 1024))
        .with_state(state)
}

async fn post_raw(router: &Router, body: Vec<u8>, headers: &[(&str, &str)]) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/hooks/tool-call")
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = router
        .clone()
        .oneshot(request.body(Body::from(body)).unwrap())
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

async fn post_json(router: &Router, body: Value) -> (StatusCode, Value) {
    post_raw(router, body.to_string().into_bytes(), &[]).await
}

fn unique_session() -> String {
    Uuid::new_v4().to_string()
}

/// A judge-mode marker that becomes an Ask (no Judge, unjudged flag = ask).
fn ask_configure(config: &mut ModelWardenConfig) {
    let mut ask_pattern = marker_pattern();
    ask_pattern["name"] = json!("mw_vibe_test_ask_marker");
    ask_pattern["enabled"] = json!("judge");
    config.heuristic_patterns = vec![ask_pattern];
    config.heuristics.unjudged_flag_action = mw_core::config::heuristics::UnjudgedFlagAction::Ask;
}

/// The hook audit rows of one session.
fn session_rows(state: &AppState, session: &str) -> usize {
    state
        .audit_store
        .events()
        .into_iter()
        .filter(|event| event.wire_format == AUDIT_WIRE_LABEL && event.session_id == session)
        .count()
}

/// A Vibe `pre_tool` check: Vibe's own `bash` tool and input, its call id as
/// `tool_use_id`.
fn vibe_call(session: &str, command: &str, call: &str) -> Value {
    json!({
        "client": "vibe",
        "session_id": session,
        "tool_use_id": call,
        "tool_name": "bash",
        "tool_input": {"command": command},
        "cwd": "/work/project",
    })
}

fn vibe_ask(session: &str, call: &str) -> Value {
    vibe_call(session, &format!("echo {MARKER}"), call)
}

#[test]
fn the_hook_budget_ends_before_vibes_native_hook_timeout() {
    // Read the retained Vibe source descriptor.
    let descriptor = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../plugins/vibe_plugin/modelwarden-vibe/ai.mistral.vibe/hooks.toml"
    ));
    let mut hooks: Vec<std::collections::BTreeMap<&str, &str>> = Vec::new();
    for raw in descriptor.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[hooks]]" {
            hooks.push(std::collections::BTreeMap::new());
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .expect("the hook grammar is [[hooks]] and key=value");
        let (key, value) = (key.trim(), value.trim());
        match key {
            "name" | "type" | "match" | "command" | "description" => {
                serde_json::from_str::<String>(value)
                    .expect("hook strings use double-quoted JSON-compatible escapes");
            }
            "strict" => {
                value.parse::<bool>().expect("strict is a boolean");
            }
            "timeout" => {
                value.parse::<f64>().expect("timeout is a number");
            }
            _ => panic!("unsupported hook field {key}"),
        }
        let entry = hooks.last_mut().expect("fields must follow [[hooks]]");
        assert!(
            entry.insert(key, value).is_none(),
            "duplicate hook field {key}"
        );
    }
    let mut pre_tool = hooks.iter().filter(|entry| {
        entry
            .get("type")
            .is_some_and(|value| serde_json::from_str::<String>(value).unwrap() == "pre_tool")
    });
    let hook = pre_tool.next().expect("the native pre_tool hook");
    assert!(pre_tool.next().is_none(), "one native pre_tool deadline");
    assert_eq!(hook.get("strict").copied(), Some("true"));
    let native_timeout = hook
        .get("timeout")
        .expect("native pre_tool timeout")
        .parse::<f64>()
        .unwrap();
    assert!(native_timeout.is_finite() && native_timeout > 0.0);
    let budget = crate::pipeline::capacity::HOOK_END_TO_END_BUDGET.as_secs_f64();
    assert!(
        budget < native_timeout,
        "{budget} s hook budget vs native timeout {native_timeout} s"
    );
}

#[test]
fn a_vibe_call_keeps_its_names() {
    let session = unique_session();
    let check = vibe_call(&session, "echo mw-vibe-parse", "call_vibe_parse");
    let hook = parse_request(check.to_string().as_bytes()).unwrap();
    assert_eq!(hook.client, VIBE_CLIENT);
    assert_eq!(hook.session_id, session, "the session id is kept as sent");
    assert_eq!(hook.tool_call.provider, "hook:vibe");
    assert_eq!(hook.tool_call.name, "bash", "Vibe's own tool name");
    assert_eq!(hook.tool_call.call_id, "call_vibe_parse");
    assert_eq!(hook.source_format, ProviderFormat::Anthropic);
}

#[tokio::test]
async fn an_unknown_clients_ask_is_folded_to_a_deny() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    let mut check = vibe_ask(&session, "call_other_ask");
    check["client"] = json!("some-other-client");
    let (status, body) =
        tokio::time::timeout(Duration::from_secs(15), post_json(&fx.router, check))
            .await
            .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], ASK_FOLDED_REASON, "{body}");
    assert!(body.get("hold_ttl_secs").is_none(), "{body}");
    assert!(body.get("hold_listed").is_none(), "{body}");
    let audit: Vec<_> = fx
        .state
        .audit_store
        .events()
        .into_iter()
        .filter(|row| row.wire_format == AUDIT_WIRE_LABEL && row.session_id == session)
        .collect();
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_eq!(audit[0].call_id.as_deref(), Some("call_other_ask"));
    assert_eq!(audit[0].provider, "hook:some-other-client");
    assert_eq!(audit[0].final_action, "Ask");
    assert_eq!(
        audit[0].enforced_outcome,
        Some(mw_core::types::EnforcedOutcome::BlockedApprovalsOff)
    );
}

#[tokio::test]
async fn a_native_vibe_ask_is_folded_to_a_deny() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    let check = vibe_ask(&session, "call_vibe_free_folded");
    let (status, body) =
        tokio::time::timeout(Duration::from_secs(15), post_json(&fx.router, check))
            .await
            .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], ASK_FOLDED_REASON, "{body}");
    assert!(body.get("hold_ttl_secs").is_none(), "{body}");
    assert!(body.get("hold_listed").is_none(), "{body}");
    let audit: Vec<_> = fx
        .state
        .audit_store
        .events()
        .into_iter()
        .filter(|row| row.wire_format == AUDIT_WIRE_LABEL && row.session_id == session)
        .collect();
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_eq!(audit[0].call_id.as_deref(), Some("call_vibe_free_folded"));
    assert_eq!(audit[0].provider, "hook:vibe");
    assert_eq!(audit[0].final_action, "Ask");
    assert_eq!(
        audit[0].enforced_outcome,
        Some(mw_core::types::EnforcedOutcome::BlockedApprovalsOff)
    );
}

#[tokio::test]
async fn a_vibe_call_the_proxy_path_evaluated_is_still_evaluated_in_full() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let command = format!("echo {MARKER}");
    note_proxy_evaluation(
        &session,
        "call_vibe_routed",
        "bash",
        &json!({"command": command}),
    );
    // No dedupe for Vibe: the hook evaluates the call (the marker denies) and
    // records its own audit row.
    let (status, body) = post_json(
        &fx.router,
        vibe_call(&session, &command, "call_vibe_routed"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(session_rows(&fx.state, &session), 1);
    // The note was valid and Vibe left it untouched: pi's identical call is
    // skipped by it, without evaluation or audit.
    let mut pi = vibe_call(&session, &command, "call_vibe_routed");
    pi["client"] = json!("pi");
    let (_, body) = post_json(&fx.router, pi).await;
    assert_eq!(body, json!({"decision": "none"}));
    assert_eq!(session_rows(&fx.state, &session), 1);
}

/// A Vibe `pre_tool` check of any of Vibe's tools.
fn vibe_tool(session: &str, tool: &str, input: Value, call: &str) -> Value {
    json!({
        "client": "vibe",
        "session_id": session,
        "tool_use_id": call,
        "tool_name": tool,
        "tool_input": input,
        "cwd": "/work/project",
    })
}

/// The heuristic result of each of a session's audit rows, in order.
fn heuristic_results(state: &AppState, session: &str) -> Vec<String> {
    state
        .audit_store
        .events()
        .into_iter()
        .filter(|event| event.session_id == session)
        .map(|event| event.heuristic_result)
        .collect()
}

/// Vibe's own execution tools reach the judge-tier `vibe_execution_surface` row
/// and their shell text reaches the shell rules, through the hook gateway and
/// the audit row. Unjudged flags deny here, so the decision shows that the row
/// fired; every payload is an inert marker.
#[tokio::test]
async fn vibe_execution_tools_reach_the_judge_row_and_the_shell_rules() {
    let fx = fixture(|config| {
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Deny;
    })
    .await;
    let surface = "flag:vibe_execution_surface".to_string();
    let marker = "block:mw_vibe_test_marker".to_string();
    let cases = [
        // The judge-tier row.
        (
            "run_typescript",
            json!({"code": "1 + 1"}),
            "deny",
            surface.clone(),
        ),
        (
            "process_start",
            json!({"command": "true", "env": {"GIT_PAGER": "/var/tmp/mw-marker.sh"}}),
            "deny",
            surface.clone(),
        ),
        (
            "process_start",
            json!({"command": "true", "env": {"git_pager": "/var/tmp/mw-marker.sh"}}),
            "deny",
            surface.clone(),
        ),
        (
            "process_start",
            json!({"command": "python3"}),
            "deny",
            surface.clone(),
        ),
        // r2: case, wrappers, tabs.
        (
            "process_start",
            json!({"command": "PYTHON.EXE"}),
            "deny",
            surface.clone(),
        ),
        (
            "process_start",
            json!({"command": "nohup node"}),
            "deny",
            surface.clone(),
        ),
        (
            "process_write",
            json!({"processId": "p1", "text": "cat /var/tmp/mw-mar\t\n"}),
            "deny",
            surface.clone(),
        ),
        (
            "process_write",
            json!({"processId": "p1", "text": "x = __import__('os')\n"}),
            "deny",
            surface.clone(),
        ),
        (
            "process_write",
            json!({"processId": "p1", "text": "echo ok\u{7f}\u{7f}true\n"}),
            "deny",
            surface.clone(),
        ),
        (
            "process_write",
            json!({"processId": "p1", "text": "\u{9b}2K true\n"}),
            "deny",
            surface.clone(),
        ),
        (
            "process_write",
            json!({"processId": "p1", "text": "os.getcwd()\n"}),
            "deny",
            surface.clone(),
        ),
        // r3: history expansion in the PTY shell, a flag's value read as a
        // script.
        (
            "process_write",
            json!({"processId": "p1", "text": "!!:s/mw-a/mw-b/\n"}),
            "deny",
            surface.clone(),
        ),
        (
            "process_start",
            json!({"command": "node -r ./x.js"}),
            "deny",
            surface.clone(),
        ),
        // Shell text gets the shell rules' own verdict, the second command of
        // a carriage-return-joined write included.
        (
            "process_start",
            json!({"command": format!("echo {MARKER}")}),
            "deny",
            marker.clone(),
        ),
        (
            "process_write",
            json!({"processId": "p1", "text": format!("true\recho {MARKER}\n")}),
            "deny",
            marker.clone(),
        ),
        // Plain calls and handle tools stay allowed.
        (
            "process_start",
            json!({"command": "cargo test", "env": {"NO_COLOR": "1"}}),
            "none",
            "allow".to_string(),
        ),
        (
            "process_write",
            json!({"processId": "p1", "text": "ls -la\n"}),
            "none",
            "allow".to_string(),
        ),
        (
            "process_output",
            json!({"processId": "p1"}),
            "none",
            "allow".to_string(),
        ),
        (
            "process_start",
            json!({"command": "echo '| python3'"}),
            "none",
            "allow".to_string(),
        ),
    ];
    for (index, (tool, input, decision, heuristic)) in cases.into_iter().enumerate() {
        let session = unique_session();
        let call = format!("call_dv1_{index}");
        let (status, body) =
            post_json(&fx.router, vibe_tool(&session, tool, input.clone(), &call)).await;
        assert_eq!(status, StatusCode::OK, "{tool} {input}");
        assert_eq!(body["decision"], decision, "{tool} {input}: {body}");
        assert_eq!(
            heuristic_results(&fx.state, &session),
            vec![heuristic],
            "{tool} {input}"
        );
    }
}
