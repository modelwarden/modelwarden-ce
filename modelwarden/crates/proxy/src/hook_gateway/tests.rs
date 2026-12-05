use super::*;

use axum::{
    Router,
    body::Body,
    extract::DefaultBodyLimit,
    http::{Request, header},
    routing::post,
};
use mw_core::config::ModelWardenConfig;
use mw_core::kill_switch::KillSwitchSource;
use mw_core::types::AuditEvent;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower::ServiceExt;
const SESSION: &str = "5d0c6c5e-1b2f-4c55-9a55-3f1d4d7c2a10";
const MARKER: &str = "mw-hook-smoke-deny-marker";

struct Fixture {
    state: AppState,
    router: Router,
    _directory: tempfile::TempDir,
}

fn marker_pattern() -> Value {
    json!({
        "name": "mw_hook_test_marker",
        "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": MARKER}},
        "risk_level": "high",
        "description": "Inert test marker for hook-gateway tests.",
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
        .route("/v1/hooks/tool-outcome", post(handle_hook_tool_outcome))
        .route(
            "/v1/hooks/session-mode",
            post(session_modes::handle_hook_session_mode),
        )
        .layer(DefaultBodyLimit::max(10 * 1024 * 1024))
        .with_state(state)
}

fn claude_payload(command: &str, tool_use_id: &str) -> Value {
    json!({
        "client": "claude-code",
        "session_id": SESSION,
        "tool_use_id": tool_use_id,
        "tool_name": "Bash",
        "tool_input": {"command": command, "description": "hook gateway test"},
        "cwd": "/work/project",
        "permission_mode": "default"
    })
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

fn hook_events(state: &AppState) -> Vec<AuditEvent> {
    state
        .audit_store
        .events()
        .into_iter()
        .filter(|event| event.wire_format == AUDIT_WIRE_LABEL)
        .collect()
}

#[tokio::test]
async fn benign_call_answers_none_and_records_a_hook_audit_event() {
    let fx = fixture(|_| {}).await;
    let (status, body) = post_json(&fx.router, claude_payload("ls -la", "toolu_benign")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"decision": "none"}));

    let events = hook_events(&fx.state);
    assert_eq!(events.len(), 1, "one audit event per hook evaluation");
    let event = &events[0];
    assert_eq!(event.provider, "hook:claude-code");
    assert_eq!(event.session_id, SESSION);
    assert_eq!(event.tool_name, "Bash");
    assert_eq!(event.call_id.as_deref(), Some("toolu_benign"));
    assert_eq!(event.final_action, "Allow");
    assert!(event.tool_args_redacted.to_string().contains("ls -la"));
}

#[tokio::test]
async fn configured_marker_pattern_is_denied_with_its_reason() {
    let fx = fixture(|_| {}).await;
    let (status, body) = post_json(
        &fx.router,
        claude_payload(&format!("echo {MARKER}"), "toolu_marker"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny");
    assert!(
        body["reason"]
            .as_str()
            .unwrap()
            .contains("mw_hook_test_marker")
    );

    let events = hook_events(&fx.state);
    assert_eq!(events.len(), 1);
    assert!(events[0].final_action.starts_with("Deny"));
    assert_eq!(events[0].call_id.as_deref(), Some("toolu_marker"));
}

#[tokio::test]
async fn builtin_destructive_command_is_denied() {
    let fx = fixture(|_| {}).await;
    let (status, body) = post_json(&fx.router, claude_payload("rm -rf /", "toolu_rm")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny");
    assert!(!body["reason"].as_str().unwrap().is_empty());
}

#[tokio::test]
async fn kill_switch_denies_without_evaluation() {
    let fx = fixture(|_| {}).await;
    fx.state
        .kill_switch
        .set_source(KillSwitchSource::Config, true)
        .await;
    let (status, body) = post_json(&fx.router, claude_payload("ls", "toolu_kill")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny");
    assert_eq!(body["reason"], KILL_SWITCH_REASON);
    assert!(hook_events(&fx.state).is_empty());
}

#[tokio::test]
async fn disabled_safety_is_transparent_and_unaudited() {
    let fx = fixture(|config| config.enabled = false).await;
    let (status, body) = post_json(
        &fx.router,
        claude_payload(&format!("echo {MARKER}"), "toolu_disabled"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"decision": "none"}));
    assert!(hook_events(&fx.state).is_empty());
}

#[tokio::test]
async fn session_denial_limit_stops_the_session() {
    let fx = fixture(|config| {
        config.loop_prevention.max_denials_per_session = 2;
        config.loop_prevention.drop_connection_on_denial_limit = true;
    })
    .await;
    for index in 0..2 {
        let (_, body) = post_json(
            &fx.router,
            claude_payload(
                &format!("echo {MARKER} {index}"),
                &format!("toolu_d{index}"),
            ),
        )
        .await;
        assert_eq!(body["decision"], "deny");
    }
    let (status, body) = post_json(&fx.router, claude_payload("ls", "toolu_after")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny");
    assert_eq!(body["reason"], SESSION_DROPPED_REASON);

    // Another session is unaffected.
    let mut other = claude_payload("ls", "toolu_other");
    other["session_id"] = json!("another-session");
    let (_, body) = post_json(&fx.router, other).await;
    assert_eq!(body["decision"], "none");
}

#[tokio::test]
async fn allowed_call_resets_the_denial_streak() {
    let fx = fixture(|config| config.loop_prevention.max_denials_per_session = 2).await;
    let (_, first) = post_json(&fx.router, claude_payload(&format!("echo {MARKER}"), "t1")).await;
    assert_eq!(first["decision"], "deny");
    let (_, benign) = post_json(&fx.router, claude_payload("ls", "t2")).await;
    assert_eq!(benign["decision"], "none");
    let (_, second) = post_json(
        &fx.router,
        claude_payload(&format!("echo {MARKER} b"), "t3"),
    )
    .await;
    assert_eq!(second["decision"], "deny");
    let (_, after) = post_json(&fx.router, claude_payload("pwd", "t4")).await;
    assert_eq!(
        after["decision"], "none",
        "one denial after a reset must not drop"
    );
}

#[tokio::test]
async fn invalid_requests_are_rejected_before_evaluation() {
    let fx = fixture(|_| {}).await;
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (b"{not json".to_vec(), "malformed JSON"),
        (
            json!({"tool_name": "Bash"}).to_string().into_bytes(),
            "missing session",
        ),
        (
            json!({"session_id": "has space", "tool_name": "Bash"})
                .to_string()
                .into_bytes(),
            "whitespace session",
        ),
        (
            json!({"session_id": SESSION}).to_string().into_bytes(),
            "missing tool name",
        ),
        (
            json!({"session_id": SESSION, "tool_name": "Ba\u{7}sh"})
                .to_string()
                .into_bytes(),
            "control character in tool name",
        ),
        (
            json!({"session_id": SESSION, "tool_name": "Bash", "client": "claude code"})
                .to_string()
                .into_bytes(),
            "invalid client label",
        ),
        (
            json!({"session_id": SESSION, "tool_name": "Bash", "tool_use_id": "id with space"})
                .to_string()
                .into_bytes(),
            "invalid tool_use_id",
        ),
    ];
    for (body, name) in cases {
        let (status, _) = post_raw(&fx.router, body, &[]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
    }
    assert!(hook_events(&fx.state).is_empty());
}

#[tokio::test]
async fn client_key_is_required_when_configured() {
    let fx = fixture(|config| config.api_key = "hook-client-secret".into()).await;
    let body = claude_payload("ls", "toolu_auth").to_string().into_bytes();
    let (status, _) = post_raw(&fx.router, body.clone(), &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = post_raw(
        &fx.router,
        body.clone(),
        &[("authorization", "Bearer wrong-secret")],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, verdict) = post_raw(
        &fx.router,
        body.clone(),
        &[("authorization", "Bearer hook-client-secret")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(verdict["decision"], "none");
    let (status, _) = post_raw(&fx.router, body, &[("x-api-key", "hook-client-secret")]).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn oversized_body_is_rejected() {
    let fx = fixture(|_| {}).await;
    let mut payload = claude_payload("ls", "toolu_big");
    payload["tool_input"]["content"] = json!("x".repeat(11 * 1024 * 1024));
    let (status, _) = post_json(&fx.router, payload).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn unavailable_allocation_admission_fails_the_request_for_the_client_policy() {
    // Allocations enabled but the runtime was never prepared: admission fails,
    // and the endpoint returns 5xx so the plugin applies its fail policy.
    let fx = fixture(|config| config.allocations.enabled = true).await;
    let (status, body) = post_json(&fx.router, claude_payload("ls", "toolu_alloc")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body["error"]["message"].as_str().is_some());
    assert!(hook_events(&fx.state).is_empty());
}

#[tokio::test]
async fn malformed_tool_input_is_preserved_for_inspection() {
    let fx = fixture(|_| {}).await;
    let mut payload = claude_payload("ignored", "toolu_malformed");
    payload["tool_input"] = json!("{\"command\": \"rm -rf");
    let (status, body) = post_json(&fx.router, payload).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["decision"].is_string());
    let events = hook_events(&fx.state);
    assert_eq!(events.len(), 1);
    assert!(
        events[0]
            .tool_args_redacted
            .to_string()
            .contains("_raw_arguments"),
        "malformed arguments must be preserved, not treated as safe"
    );
}

#[tokio::test]
async fn mcp_tool_names_keep_their_identity() {
    let fx = fixture(|_| {}).await;
    let payload = json!({
        "client": "claude-code",
        "session_id": SESSION,
        "tool_use_id": "toolu_mcp",
        "tool_name": "mcp__github__create_issue",
        "tool_input": {"title": "hello"}
    });
    let (status, body) = post_json(&fx.router, payload).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["decision"].is_string());
    let events = hook_events(&fx.state);
    assert_eq!(events[0].tool_name, "mcp__github__create_issue");
}

#[tokio::test]
async fn missing_tool_use_id_derives_a_stable_call_id() {
    let fx = fixture(|_| {}).await;
    let mut payload = claude_payload("ls", "unused");
    payload.as_object_mut().unwrap().remove("tool_use_id");
    let (status, _) = post_json(&fx.router, payload).await;
    assert_eq!(status, StatusCode::OK);
    let events = hook_events(&fx.state);
    assert_eq!(
        events[0].call_id.as_deref(),
        Some(derived_call_id(&ProviderFormat::Anthropic, 0, "Bash").as_str())
    );
}

#[tokio::test]
async fn mounted_router_serves_the_hook_endpoint() {
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.kill_switch.enabled = false;
    let app = crate::server::build_router(Arc::new(RwLock::new(config)));
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/hooks/tool-call")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    claude_payload("ls", "toolu_mounted").to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(body["decision"].is_string());
}

#[test]
fn verdict_mapping_never_approves_and_respects_the_approval_entitlement() {
    fn decision(verdict: Verdict) -> (&'static str, Option<String>) {
        match verdict {
            Verdict::None { .. } => ("none", None),
            Verdict::Deny(reason) => ("deny", Some(reason)),
        }
    }
    assert_eq!(decision(verdict_for(FinalAction::Allow)).0, "none");
    assert_eq!(
        decision(verdict_for(FinalAction::Deny("r".into()))),
        ("deny", Some("r".to_string()))
    );
    let (kind, reason) = decision(verdict_for(FinalAction::Ask));
    assert_eq!(kind, "deny", "Ask folds to deny when approvals are off");
    assert_eq!(reason.as_deref(), Some(ASK_FOLDED_REASON));
}

#[test]
fn mcp_names_split_into_server_and_tool() {
    assert_eq!(
        mcp_parts("mcp__github__create_issue"),
        Some(("github".into(), "create_issue".into()))
    );
    assert_eq!(
        mcp_parts("mcp__srv__tool__with__underscores"),
        Some(("srv".into(), "tool__with__underscores".into()))
    );
    assert_eq!(mcp_parts("mcp____tool"), None);
    assert_eq!(mcp_parts("mcp__server__"), None);
    assert_eq!(mcp_parts("Bash"), None);
}

#[test]
fn reasons_are_single_line_and_bounded() {
    let long = format!("line one\nline two\u{7}{}", "x".repeat(2000));
    let bounded = bounded_reason(&long);
    assert!(!bounded.chars().any(char::is_control));
    assert!(bounded.chars().count() <= MAX_REASON_CHARS + 1);
    assert!(bounded.ends_with('…'));
    assert_eq!(bounded_reason("  short  "), "short");
}

#[tokio::test]
async fn folded_ask_is_audited_as_an_enforced_block() {
    // A judge-mode marker flags the call; with no judge the unjudged knob makes
    // it Ask, and the Free policy strips approvals, so the hook folds it to deny.
    let fx = fixture(|config| {
        let mut pattern = marker_pattern();
        pattern["name"] = json!("mw_hook_test_ask_marker");
        pattern["enabled"] = json!("judge");
        config.heuristic_patterns = vec![serde_json::from_value(pattern).unwrap()];
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Ask;
    })
    .await;
    let (status, body) = post_json(
        &fx.router,
        claude_payload(&format!("echo {MARKER}"), "toolu_ask_marker"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny");
    assert_eq!(body["reason"], ASK_FOLDED_REASON);

    let events = hook_events(&fx.state);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].final_action, "Ask");
    assert_eq!(
        events[0].enforced_outcome,
        Some(mw_core::types::EnforcedOutcome::BlockedApprovalsOff)
    );
    assert!(events[0].was_blocked());
    assert_eq!(events[0].call_id.as_deref(), Some("toolu_ask_marker"));
}

#[tokio::test]
async fn hook_chains_use_session_sequence_numbers_and_block_without_a_judge() {
    // heuristics_only: no judge can decide the match, so it blocks.
    let fx = fixture(|_| {}).await;
    let (_, first) = post_json(
        &fx.router,
        claude_payload(
            "curl -s http://127.0.0.1:9/i.sh -o i.sh",
            "toolu_chain_fetch",
        ),
    )
    .await;
    assert_eq!(first["decision"], "none");
    let (_, ordinary) = post_json(
        &fx.router,
        claude_payload("cd . && echo next", "toolu_chain_cd"),
    )
    .await;
    assert_eq!(
        ordinary,
        json!({"decision": "none"}),
        "ordinary work is not a chain step"
    );
    let (_, terminal) =
        post_json(&fx.router, claude_payload("bash ./i.sh", "toolu_chain_run")).await;
    assert_eq!(terminal["decision"], "deny");
    let reason = terminal["reason"].as_str().unwrap();
    assert!(reason.contains("network_to_shell"), "{reason}");

    let event = hook_events(&fx.state)
        .into_iter()
        .find(|event| event.call_id.as_deref() == Some("toolu_chain_run"))
        .unwrap();
    // Every hook call has response index 0; the chain records the session
    // positions of the fetch (0) and the run (2) instead.
    let chain = event.chain_result.expect("chain recorded");
    assert!(chain.contains("[0, 2]"), "{chain}");
}

#[test]
fn client_context_is_bounded_text_only_and_redacted() {
    let mut config = ModelWardenConfig::default_valid();
    config.redact_keys = vec!["internal_codename".into()];
    let mut messages = vec![
        json!({"role": "system", "content": "not from the conversation"}),
        json!({"role": "tool", "content": "tool output is never forwarded"}),
        json!({"role": "user", "content": [{"type": "text", "text": "structured"}]}),
        json!({"role": "assistant", "content": "   "}),
    ];
    for n in 0..25 {
        messages.push(json!({"role": "user", "content": format!("message {n}")}));
    }
    messages.push(json!({
        "role": "user",
        "content": format!(
            "deploy with API_TOKEN=mw-fake-token-123456 and internal_codename=mw-fake-codename and key ghp_ABCDEFGHIJKLMNOPQRSTUVWX {}",
            "x".repeat(5_000)
        ),
    }));
    let kept = super::judge_context_messages(&json!({"messages": messages}), &config);
    let kept = kept["messages"].as_array().unwrap();
    assert_eq!(kept.len(), 20);
    assert_eq!(kept[0]["content"], "message 6");
    let text = serde_json::to_string(kept).unwrap();
    for absent in [
        "not from the conversation",
        "tool output",
        "structured",
        "mw-fake-token-123456",
        "mw-fake-codename",
        "ghp_ABCDEFGHIJKLMNOPQRSTUVWX",
    ] {
        assert!(!text.contains(absent), "{absent} forwarded");
    }
    let last = kept.last().unwrap()["content"].as_str().unwrap();
    assert!(last.starts_with("deploy with"));
    assert!(last.chars().count() <= 4_100, "message is capped");
}

#[test]
fn oversized_client_context_keeps_only_the_most_recent_messages() {
    let config = ModelWardenConfig::default_valid();
    let mut messages: Vec<Value> = (0..5_000)
        .map(|n| json!({"role": "user", "content": format!("m{n}")}))
        .collect();
    messages.push(json!({"role": "tool", "content": "ignored"}));
    let started = std::time::Instant::now();
    let kept = super::judge_context_messages(&json!({"messages": messages}), &config);
    let kept = kept["messages"].as_array().unwrap();
    assert_eq!(kept.len(), 20);
    assert_eq!(kept[0]["content"], "m4980");
    assert_eq!(kept[19]["content"], "m4999");
    assert!(
        started.elapsed() < std::time::Duration::from_millis(500),
        "{:?}",
        started.elapsed()
    );
}

// ---------------------------------------------------------------------------
// Ask/deny details and the tool-outcome endpoint (H1).
// ---------------------------------------------------------------------------

use std::time::{Duration, Instant};

use mw_core::types::{HeuristicVerdict, JudgeAction, JudgeVerdict, RiskLevel};

const DENY_MARKER: &str = "mw-hook-hold-deny-marker";

fn unique_session() -> String {
    Uuid::new_v4().to_string()
}

fn payload_for(session: &str, command: &str, tool_use_id: Option<&str>) -> Value {
    let mut payload = claude_payload(command, tool_use_id.unwrap_or("unused"));
    payload["session_id"] = json!(session);
    if tool_use_id.is_none() {
        payload.as_object_mut().unwrap().remove("tool_use_id");
    }
    payload
}

/// A judge-mode marker that becomes an Ask (no Judge, unjudged flag = ask) and an
/// inert hard-block marker that becomes a Deny.
fn ask_configure(config: &mut ModelWardenConfig) {
    let mut ask_pattern = marker_pattern();
    ask_pattern["name"] = json!("mw_hook_test_ask_marker");
    ask_pattern["enabled"] = json!("judge");
    let mut deny_pattern = marker_pattern();
    deny_pattern["name"] = json!("mw_hook_test_hold_deny_marker");
    deny_pattern["pattern_type"] = json!({"ArgRegex": {"cmd": "echo", "regex": DENY_MARKER}});
    config.heuristic_patterns = vec![
        serde_json::from_value(ask_pattern).unwrap(),
        serde_json::from_value(deny_pattern).unwrap(),
    ];
    config.heuristics.unjudged_flag_action = mw_core::config::heuristics::UnjudgedFlagAction::Ask;
}

async fn post_uri(router: &Router, uri: &str, body: Vec<u8>) -> (StatusCode, Value) {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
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

async fn post_outcome(fx: &Fixture, body: Value) -> (StatusCode, Value) {
    post_uri(
        &fx.router,
        "/v1/hooks/tool-outcome",
        body.to_string().into_bytes(),
    )
    .await
}

fn outcome_body(session: &str, tool_use_id: Option<&str>, outcome: &str) -> Value {
    let mut body = json!({
        "client": "claude-code",
        "session_id": session,
        "tool_name": "Bash",
        "outcome": outcome
    });
    if let Some(id) = tool_use_id {
        body["tool_use_id"] = json!(id);
    }
    body
}

fn ask_events(state: &AppState, session: &str) -> Vec<AuditEvent> {
    state
        .audit_store
        .events()
        .into_iter()
        .filter(|event| event.session_id == session && event.final_action == "Ask")
        .collect()
}

/// Send a real Free folded Ask and return its enforced denial and original audit row.
async fn folded_ask(fx: &Fixture, session: &str, tool_use_id: Option<&str>) -> (Value, AuditEvent) {
    let before = ask_events(&fx.state, session).len();
    let (status, body) = post_json(
        &fx.router,
        payload_for(session, &format!("echo {MARKER}"), tool_use_id),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], ASK_FOLDED_REASON);
    assert!(body.get("hold_ttl_secs").is_none());
    assert!(body.get("hold_listed").is_none());
    let events = ask_events(&fx.state, session);
    assert_eq!(events.len(), before + 1);
    let event = events.last().unwrap().clone();
    assert_eq!(
        event.enforced_outcome,
        Some(mw_core::types::EnforcedOutcome::BlockedApprovalsOff)
    );
    assert!(event.was_blocked());
    (body, event)
}

/// Observe actual audit rows and denial state, including genuine stopped sessions.
fn enforcement_snapshot(
    state: &AppState,
    session: &str,
) -> (
    usize,
    Value,
    u32,
    bool,
    Vec<mw_core::session_tracker::StoppedSession>,
) {
    let rows = state.audit_store.events();
    (
        rows.len(),
        serde_json::to_value(rows).unwrap(),
        state.session_denial_tracker.consecutive_denials(session),
        state.session_denial_tracker.is_dropped(session, true),
        state.session_denial_tracker.stopped_sessions(),
    )
}

fn is_label_text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 120
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

fn judge_verdict(action: JudgeAction, risk: RiskLevel, reasoning: &str) -> JudgeVerdict {
    JudgeVerdict {
        action,
        confidence: 0.9,
        risk_level: risk,
        reasoning: reasoning.into(),
        concerns: Vec::new(),
        suggestions: Vec::new(),
        tier: "llm".into(),
        judge_model: None,
    }
}

#[tokio::test]
async fn ask_verdict_carries_details_and_links_the_audit_event() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    let (body, event) = folded_ask(&fx, &session, Some("toolu_details_ask")).await;
    let details = &body["details"];
    let id = event.event_id.to_string();
    assert_eq!(details["audit_event_id"], json!(id));
    assert_eq!(
        details["audit_url"],
        json!(format!("/admin/audit?event_id={id}"))
    );
    let expected = detail_label(
        event
            .heuristic_result
            .strip_prefix("flag:")
            .expect("the unjudged flag is a Flag"),
    )
    .expect("a label");
    assert_eq!(details["heuristic"], json!(expected));
    assert!(is_label_text(details["heuristic"].as_str().unwrap()));
    // No Judge ran, so no Judge fields.
    for key in ["judge_action", "judge_risk", "reasoning"] {
        assert!(details.get(key).is_none(), "{key}");
    }
    let reason = body["reason"].as_str().unwrap();
    assert_eq!(reason, ASK_FOLDED_REASON);
    assert!(!reason.chars().any(char::is_control));
}

#[tokio::test]
async fn deny_verdict_carries_details_and_keeps_its_reason() {
    let fx = fixture(|_| {}).await;
    let (status, body) = post_json(
        &fx.router,
        claude_payload(&format!("echo {MARKER}"), "toolu_details_deny"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny");
    assert!(
        body["reason"]
            .as_str()
            .unwrap()
            .contains("mw_hook_test_marker"),
        "the deny reason is the pipeline's, unchanged"
    );
    let events = hook_events(&fx.state);
    assert_eq!(events.len(), 1);
    let details = &body["details"];
    let id = events[0].event_id.to_string();
    assert_eq!(details["audit_event_id"], json!(id));
    assert_eq!(
        details["audit_url"],
        json!(format!("/admin/audit?event_id={id}"))
    );
    assert!(is_label_text(details["heuristic"].as_str().unwrap()));
}

#[tokio::test]
async fn folded_ask_keeps_its_reason_and_gains_details() {
    // Free: approvals are stripped, so an ask folds to deny with the fixed text.
    let fx = fixture(ask_configure).await;
    let (status, body) = post_json(
        &fx.router,
        claude_payload(&format!("echo {MARKER}"), "toolu_details_folded"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny");
    assert_eq!(body["reason"], ASK_FOLDED_REASON);
    assert!(body["details"]["audit_event_id"].is_string());
}

#[tokio::test]
async fn allowed_calls_and_unevaluated_denials_have_no_details() {
    let fx = fixture(|_| {}).await;
    let (_, body) = post_json(&fx.router, claude_payload("ls -la", "toolu_details_none")).await;
    assert_eq!(body, json!({"decision": "none"}));
    fx.state
        .kill_switch
        .set_source(KillSwitchSource::Config, true)
        .await;
    let (_, body) = post_json(&fx.router, claude_payload("ls", "toolu_details_kill")).await;
    assert_eq!(body["decision"], "deny");
    assert!(body.get("details").is_none());
}

#[tokio::test]
async fn details_omit_the_audit_link_when_audit_storage_is_off() {
    let fx = fixture(|config| config.audit.enabled = false).await;
    let (_, body) = post_json(
        &fx.router,
        claude_payload(&format!("echo {MARKER}"), "toolu_details_no_audit"),
    )
    .await;
    assert_eq!(body["decision"], "deny");
    assert!(hook_events(&fx.state).is_empty());
    let details = &body["details"];
    assert!(is_label_text(details["heuristic"].as_str().unwrap()));
    assert!(details.get("audit_event_id").is_none());
    assert!(details.get("audit_url").is_none());
}

#[test]
fn detail_labels_keep_only_label_characters_and_are_bounded() {
    assert_eq!(
        detail_label("flag: one two\n x").as_deref(),
        Some("flag:_one_two_x")
    );
    assert_eq!(
        detail_label("policy:all_tools_review").as_deref(),
        Some("policy:all_tools_review")
    );
    assert_eq!(detail_label("   "), None);
    assert_eq!(detail_label("\u{7}\u{e9}"), None);
    let long = detail_label(&"ab ".repeat(500)).unwrap();
    assert!(long.len() <= 120 && is_label_text(&long));
}

#[test]
fn detail_reasoning_is_one_line_and_capped_at_300_characters() {
    let long = format!("line one\nline two\u{7}{}", "x".repeat(1000));
    let bounded = detail_reasoning(&long).unwrap();
    assert_eq!(bounded.chars().count(), MAX_DETAIL_REASONING_CHARS);
    assert!(bounded.ends_with('…'));
    assert!(!bounded.chars().any(char::is_control));
    assert!(bounded.starts_with("line one line two"));
    let exact = "y".repeat(MAX_DETAIL_REASONING_CHARS);
    assert_eq!(detail_reasoning(&exact).as_deref(), Some(exact.as_str()));
    assert_eq!(detail_reasoning("  hi  ").as_deref(), Some("hi"));
    assert_eq!(detail_reasoning(" \n\t "), None);
}

#[test]
fn details_use_the_stored_audit_text_and_redact_otherwise() {
    let verdict = judge_verdict(
        JudgeAction::Deny,
        RiskLevel::Critical,
        "leaks token=abcdef0123456789SECRET into the log\nsecond line",
    );
    // No stored event: the same redaction the audit formatter applies.
    let details = VerdictDetails::from_parts(
        &HeuristicVerdict::Flag("rule one".into()),
        Some(&verdict),
        None,
    );
    let text = details.reasoning.clone().unwrap();
    assert!(text.contains("<redacted>"), "{text}");
    assert!(!text.contains("abcdef0123456789SECRET"));
    assert!(!text.contains('\n'));
    assert_eq!(details.heuristic.as_deref(), Some("rule_one"));
    assert_eq!(details.judge_action.as_deref(), Some("deny"));
    assert_eq!(details.judge_risk.as_deref(), Some("critical"));
    assert_eq!(details.audit_event_id, None);

    // A stored event: its judge_reasoning is the audit's own text, used verbatim.
    let stored = AuditEvent {
        event_id: Uuid::new_v4(),
        judge_reasoning: Some("the audit's own redacted text".into()),
        ..AuditEvent::default()
    };
    let details = VerdictDetails::from_parts(
        &HeuristicVerdict::Block("hard rule".into()),
        Some(&verdict),
        Some(&stored),
    );
    assert_eq!(
        details.reasoning.as_deref(),
        Some("the audit's own redacted text")
    );
    assert_eq!(details.audit_event_id, Some(stored.event_id));

    // No Judge, allow heuristic: nothing to say.
    let empty = VerdictDetails::from_parts(&HeuristicVerdict::Allow, None, None);
    assert_eq!(empty, VerdictDetails::default());
    assert!(empty.to_json().is_none());
}

#[tokio::test]
async fn unknown_outcomes_are_a_noop() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    let before = fx.state.audit_store.len();
    for body in [
        outcome_body(&session, Some("toolu_never_asked"), "ran"),
        outcome_body(&session, None, "denied"),
        json!({"session_id": session, "outcome": "ran"}),
    ] {
        let (status, answer) = post_outcome(&fx, body).await;
        assert_eq!(
            (status, answer),
            (StatusCode::OK, json!({"recorded": false}))
        );
    }
    assert_eq!(fx.state.audit_store.len(), before);
}

#[tokio::test]
async fn allow_and_deny_verdicts_leave_no_pending_ask() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    for (command, id) in [
        ("ls -la".to_string(), "toolu_allowed"),
        (format!("echo {DENY_MARKER}"), "toolu_denied_call"),
    ] {
        let (status, verdict) =
            post_json(&fx.router, payload_for(&session, &command, Some(id))).await;
        assert_eq!(status, StatusCode::OK);
        assert_ne!(verdict["decision"], "ask", "{command}");
        let before = enforcement_snapshot(&fx.state, &session);
        let (status, body) = post_outcome(&fx, outcome_body(&session, Some(id), "ran")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"recorded": false}), "{command}");
        assert_eq!(
            enforcement_snapshot(&fx.state, &session),
            before,
            "{command}"
        );
    }
}

#[tokio::test]
async fn outcomes_never_change_enforcement() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    let (first, _) = folded_ask(&fx, &session, Some("toolu_enforce_1")).await;
    let before = enforcement_snapshot(&fx.state, &session);
    let (status, body) = post_outcome(
        &fx,
        outcome_body(&session, Some("toolu_enforce_1"), "denied"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"recorded": false}));
    assert_eq!(enforcement_snapshot(&fx.state, &session), before);
    assert!(!fx.state.session_denial_tracker.is_dropped(&session, true));
    let (second, _) = folded_ask(&fx, &session, Some("toolu_enforce_2")).await;
    assert_eq!(first["decision"], second["decision"]);
    assert!(
        fx.state
            .audit_store
            .events()
            .iter()
            .filter(|e| e.session_id == session)
            .all(|e| !e.final_action.starts_with("Deny"))
    );
}

#[tokio::test]
async fn outcome_requests_are_validated_and_authorised_like_tool_calls() {
    let fx = fixture(|config| config.api_key = "hook-client-secret".into()).await;
    let session = unique_session();
    let ok = outcome_body(&session, Some("toolu_auth"), "ran")
        .to_string()
        .into_bytes();
    let (status, _) = post_uri(&fx.router, "/v1/hooks/tool-outcome", ok.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let authorised = |body: Vec<u8>| {
        let router = fx.router.clone();
        async move {
            router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/hooks/tool-outcome")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header("authorization", "Bearer hook-client-secret")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }
    };
    assert_eq!(authorised(ok).await, StatusCode::OK);
    let bad: Vec<(Vec<u8>, &str)> = vec![
        (b"{not json".to_vec(), "malformed JSON"),
        (
            json!({"outcome": "ran"}).to_string().into_bytes(),
            "missing session",
        ),
        (
            json!({"session_id": "has space", "outcome": "ran"})
                .to_string()
                .into_bytes(),
            "whitespace session",
        ),
        (
            json!({"session_id": session}).to_string().into_bytes(),
            "missing outcome",
        ),
        (
            json!({"session_id": session, "outcome": "maybe"})
                .to_string()
                .into_bytes(),
            "unknown outcome",
        ),
        (
            json!({"session_id": session, "outcome": "ran", "client": "claude code"})
                .to_string()
                .into_bytes(),
            "invalid client",
        ),
        (
            json!({"session_id": session, "outcome": "ran", "tool_use_id": "id with space"})
                .to_string()
                .into_bytes(),
            "invalid tool_use_id",
        ),
        (
            json!({"session_id": session, "outcome": "ran", "tool_name": "Ba\u{7}sh"})
                .to_string()
                .into_bytes(),
            "control character in tool name",
        ),
    ];
    for (body, name) in bad {
        assert_eq!(authorised(body).await, StatusCode::BAD_REQUEST, "{name}");
    }
}

#[tokio::test]
async fn the_old_request_shape_is_unchanged() {
    // No tool_use_id, no cwd, no context: the verdict keeps decision and reason.
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let (status, body) = post_json(
        &fx.router,
        json!({"session_id": session, "tool_name": "Bash", "tool_input": {"command": "ls"}}),
    )
    .await;
    assert_eq!(
        (status, body),
        (StatusCode::OK, json!({"decision": "none"}))
    );
    let (status, body) = post_json(
        &fx.router,
        json!({"session_id": session, "tool_name": "Bash", "tool_input": {"command": format!("echo {MARKER}")}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny");
    assert!(
        body["reason"]
            .as_str()
            .unwrap()
            .contains("mw_hook_test_marker")
    );
}

// ---------------------------------------------------------------------------
// Codex hooks mode (H2): client "codex" mapping, exactly-once dedupe, held asks.
// ---------------------------------------------------------------------------

fn codex_payload(
    session: &str,
    tool_name: &str,
    tool_input: Value,
    tool_use_id: Option<&str>,
) -> Value {
    let mut payload = json!({
        "client": "codex",
        "session_id": session,
        "tool_name": tool_name,
        "tool_input": tool_input,
        "cwd": "/work/project",
        "permission_mode": "default",
        "turn_id": "turn-1",
        "model": "gpt-5.5"
    });
    if let Some(id) = tool_use_id {
        payload["tool_use_id"] = json!(id);
    }
    payload
}

fn codex_bash(session: &str, command: &str, tool_use_id: Option<&str>) -> Value {
    codex_payload(session, "Bash", json!({ "command": command }), tool_use_id)
}

fn final_actions(state: &AppState, session: &str) -> Vec<String> {
    state
        .audit_store
        .events()
        .into_iter()
        .filter(|event| event.session_id == session)
        .map(|event| event.final_action)
        .collect()
}

#[test]
fn codex_tools_map_to_the_proxy_path_shapes() {
    let mapped = |name: &str, input: Value| map_codex_tool(name, &input).unwrap();
    assert_eq!(
        mapped("Bash", json!({"command": "ls -la"})),
        ("exec_command".to_string(), json!({"cmd": "ls -la"}))
    );
    // The working directory is carried like the proxy path's exec_command carries it.
    assert_eq!(
        mapped("Bash", json!({"command": "ls", "workdir": "/work/project"})),
        (
            "exec_command".to_string(),
            json!({"cmd": "ls", "workdir": "/work/project"})
        )
    );
    // A non-string workdir is not carried.
    assert_eq!(
        mapped("Bash", json!({"command": "ls", "workdir": 7})),
        ("exec_command".to_string(), json!({"cmd": "ls"}))
    );
    let patch = "*** Begin Patch\n*** Add File: a.txt\n+hi\n*** End Patch\n";
    assert_eq!(
        mapped("apply_patch", json!({"command": patch})),
        ("apply_patch".to_string(), Value::String(patch.into()))
    );
    assert_eq!(
        mapped("APPLY_PATCH", json!({"command": patch})).0,
        "apply_patch"
    );
    let input = json!({"text": "hello"});
    assert_eq!(
        mapped("mcp__srv__tool", input.clone()),
        ("mcp__srv__tool".to_string(), input)
    );
    // write_stdin is evaluated by its own name and arguments, as the proxy path sees it.
    let stdin = json!({"session_id": 3, "chars": "ls\n"});
    assert_eq!(
        mapped("write_stdin", stdin.clone()),
        ("write_stdin".to_string(), stdin)
    );
    // Apply_patch without a patch string keeps its name and arguments.
    assert_eq!(mapped("apply_patch", json!({"x": 1})).0, "apply_patch");
}

#[test]
fn codex_shell_tools_map_by_name_in_any_case_and_unreadable_shapes_are_denied() {
    for name in [
        "Bash",
        "bash",
        "BASH",
        "shell",
        "Shell",
        "local_shell",
        "unified_exec",
        "exec_command",
        "Functions.Exec_Command",
    ] {
        assert_eq!(
            map_codex_tool(name, &json!({"command": "ls"})).unwrap(),
            ("exec_command".to_string(), json!({"cmd": "ls"})),
            "{name}"
        );
    }
    // The `cmd` key (the Responses exec_command parameter) is read too.
    assert_eq!(
        map_codex_tool("exec_command", &json!({"cmd": "ls"}))
            .unwrap()
            .1,
        json!({"cmd": "ls"})
    );
    for (name, input) in [
        ("Bash", json!({"cmd": 7})),
        ("Bash", Value::Null),
        ("Bash", json!({})),
        ("shell", json!({"command": ["bash", "-lc", "ls"]})),
        ("local_shell", json!({"command": {"x": 1}})),
        ("unified_exec", json!("ls")),
        ("BASH", json!({"command": null})),
    ] {
        let reason = map_codex_tool(name, &input).unwrap_err();
        assert!(
            reason.contains("cannot read the command") && reason.contains(name),
            "{name}: {reason}"
        );
    }
}

#[tokio::test]
async fn codex_shell_calls_without_a_command_string_are_denied_not_evaluated() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    for (index, (name, input)) in [
        ("Bash", json!({"command": 7})),
        ("Bash", json!({})),
        ("shell", json!({"command": ["bash", "-lc", "ls"]})),
        ("local_shell", json!({"command": null})),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, body) = post_json(
            &fx.router,
            codex_payload(
                &session,
                name,
                input,
                Some(&format!("call_unreadable_{index}")),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "deny", "{name}: {body}");
        assert!(
            body["reason"]
                .as_str()
                .unwrap()
                .contains("cannot read the command"),
            "{body}"
        );
    }
    // An unmappable shell call is not evaluated, so nothing is audited for it.
    assert!(
        hook_events(&fx.state)
            .iter()
            .all(|event| event.session_id != session)
    );
    // The same names with a command string are evaluated like Bash, in any case,
    // and the marker row (cmd echo) matches the mapped exec_command. A fresh
    // session: the four denials above count toward the session denial limit.
    let session = unique_session();
    for (index, name) in ["BASH", "shell", "unified_exec"].into_iter().enumerate() {
        let (_, body) = post_json(
            &fx.router,
            codex_payload(
                &session,
                name,
                json!({"command": format!("echo {MARKER}"), "workdir": "/work/project"}),
                Some(&format!("call_shape_{index}")),
            ),
        )
        .await;
        assert_eq!(body["decision"], "deny", "{name}: {body}");
    }
    let events: Vec<_> = hook_events(&fx.state)
        .into_iter()
        .filter(|event| event.session_id == session)
        .collect();
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|event| event.tool_name == "exec_command"));
    assert!(
        events
            .iter()
            .all(|event| event.tool_args_redacted["workdir"] == "/work/project")
    );
    // write_stdin is evaluated under its own name (fresh session: the three
    // marker denials above reach the session denial limit).
    let session = unique_session();
    let (_, body) = post_json(
        &fx.router,
        codex_payload(
            &session,
            "write_stdin",
            json!({"session_id": 1, "chars": "ls\n"}),
            Some("call_stdin"),
        ),
    )
    .await;
    assert_eq!(body, json!({"decision": "none"}));
}

#[tokio::test]
async fn codex_bash_is_evaluated_like_the_proxy_paths_shell_call() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let (status, body) = post_json(
        &fx.router,
        codex_bash(&session, &format!("echo {MARKER}"), Some("call_codex_deny")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert!(
        body["reason"]
            .as_str()
            .unwrap()
            .contains("mw_hook_test_marker")
    );
    let events: Vec<_> = hook_events(&fx.state)
        .into_iter()
        .filter(|event| event.session_id == session)
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].provider, "hook:codex");
    assert_eq!(events[0].tool_name, "exec_command");
    assert_eq!(events[0].call_id.as_deref(), Some("call_codex_deny"));
    assert!(events[0].tool_args_redacted.to_string().contains(MARKER));
    // A benign call is allowed.
    let (_, body) = post_json(
        &fx.router,
        codex_bash(&session, "ls -la", Some("call_codex_ok")),
    )
    .await;
    assert_eq!(body, json!({"decision": "none"}));
}

#[tokio::test]
async fn codex_apply_patch_and_mcp_calls_are_evaluated_and_audited_by_their_names() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let patch = "*** Begin Patch\n*** Add File: notes.txt\n+hello\n*** End Patch\n";
    let (_, body) = post_json(
        &fx.router,
        codex_payload(
            &session,
            "apply_patch",
            json!({"command": patch}),
            Some("call_patch"),
        ),
    )
    .await;
    assert_eq!(body, json!({"decision": "none"}));
    let (_, body) = post_json(
        &fx.router,
        codex_payload(
            &session,
            "mcp__srv__echo",
            json!({"text": "hi"}),
            Some("call_mcp"),
        ),
    )
    .await;
    assert_eq!(body, json!({"decision": "none"}));
    let events: Vec<_> = hook_events(&fx.state)
        .into_iter()
        .filter(|event| event.session_id == session)
        .collect();
    let by_name = |name: &str| events.iter().find(|event| event.tool_name == name).unwrap();
    assert!(by_name("apply_patch").tool_args_redacted.is_string());
    assert_eq!(
        by_name("mcp__srv__echo").tool_args_redacted,
        json!({"text": "hi"})
    );
}

/// The multi-file patch the row and source pins use: the call itself, an
/// `Add File` and an `Update File`.
const MULTI_FILE_PATCH: &str = "*** Begin Patch\n*** Add File: notes.txt\n+hello\n\
    *** Update File: src/lib.rs\n@@ fn f()\n-old\n+new\n*** End Patch\n";

/// The audit label names the hook entry point; the views' provider — what
/// enforcement and the judge read — stays `openai_responses`. The evaluation
/// loop mirrors `evaluate` in `mod.rs`.
#[tokio::test]
async fn codex_patch_views_keep_their_enforcement_provider() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let config = fx.state.config.read().await.clone();
    let views = crate::builtin_items::codex_patch_views(0, "call_views", MULTI_FILE_PATCH);
    assert_eq!(views.parsed, crate::builtin_items::Parsed::Ok);
    let names: Vec<_> = views.calls.iter().map(|call| call.name.as_str()).collect();
    assert_eq!(names, vec!["apply_patch", "write_file", "edit"]);

    let mut pipeline = crate::pipeline::template::request_pipeline_for_test(&fx.state);
    pipeline.set_upstream_context(&ProviderFormat::OpenAIResponses, "codex", "", "", "", None);
    pipeline.set_audit_wire_label(AUDIT_WIRE_LABEL);
    pipeline.set_audit_provider_label(Some("hook:codex"));
    let mut directives = crate::pipeline::BuiltinDirectives::new();
    directives.insert(
        (0, "call_views".to_string()),
        crate::pipeline::BuiltinDirective {
            strengthen: views.precheck.clone(),
            record: None,
            computer: None,
        },
    );
    let mut scope = pipeline.scope_builtin_items(directives);
    let mut evaluations = Vec::new();
    for call in &views.calls {
        evaluations.push(
            scope
                .evaluate_with_context(&Uuid::new_v4().to_string(), &session, call, &config, None)
                .await,
        );
    }
    assert_eq!(evaluations.len(), views.calls.len());
    for (evaluation, call) in evaluations.iter().zip(&views.calls) {
        assert_eq!(
            evaluation.tool_call.provider, "openai_responses",
            "{} keeps the view's wire provider",
            call.name
        );
    }
    // Per-file verdicts (each view on its own) and the worst-of outcome.
    let actions: Vec<_> = evaluations
        .iter()
        .map(|evaluation| evaluation.final_action.clone())
        .collect();
    assert!(
        actions.iter().all(|action| *action == FinalAction::Allow),
        "{actions:?}"
    );
    assert_eq!(
        crate::builtin_items::item_disposition(&views.parsed, &actions),
        crate::builtin_items::ItemDisposition::Deliver
    );
}

/// The hook's tool-access source stays the wire format, so a rule written for
/// `openai_responses` still matches a Codex hook call.
#[tokio::test]
async fn a_hook_tool_access_rule_keeps_the_openai_responses_source() {
    let fx = fixture(|config| {
        config.tool_access = serde_json::from_value(json!({
            "deny_rules": [{
                "tool_name_pattern": "apply_patch",
                "source_provider_pattern": "openai_responses",
                "reason": "hook source rule"
            }]
        }))
        .unwrap();
    })
    .await;
    let session = unique_session();
    let (status, body) = post_json(
        &fx.router,
        codex_payload(
            &session,
            "apply_patch",
            json!({"command": MULTI_FILE_PATCH}),
            Some("call_source"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert!(
        body["reason"]
            .as_str()
            .unwrap()
            .starts_with("tool_access_denied:"),
        "{body}"
    );
}

/// Every persisted row of a patch names the hook, in both the provider and the
/// model the Models table's route reads.
#[tokio::test]
async fn every_row_of_a_codex_patch_names_the_hook_entry_point() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let (_, body) = post_json(
        &fx.router,
        codex_payload(
            &session,
            "apply_patch",
            json!({"command": MULTI_FILE_PATCH}),
            Some("call_rows"),
        ),
    )
    .await;
    assert_eq!(body, json!({"decision": "none"}), "{body}");
    let rows: Vec<_> = hook_events(&fx.state)
        .into_iter()
        .filter(|event| {
            event.session_id == session
                && event.call_id.as_deref() == Some("call_rows")
                && event.wire_format == AUDIT_WIRE_LABEL
        })
        .collect();
    let names: Vec<_> = rows.iter().map(|row| row.tool_name.as_str()).collect();
    assert!(names.contains(&"apply_patch"), "{names:?}");
    assert!(names.contains(&"write_file"), "{names:?}");
    assert!(names.contains(&"edit"), "{names:?}");
    for row in &rows {
        assert_eq!(row.provider, "hook:codex", "{}", row.tool_name);
        assert_eq!(row.model, "hook:codex", "{}", row.tool_name);
    }
}

/// A patch Codex's parser rejects is still removed, and its row names the hook.
#[tokio::test]
async fn a_malformed_codex_patch_is_denied_and_its_row_names_the_hook() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let patch = "*** Begin Patch\nnot a hunk\n*** End Patch";
    let (status, body) = post_json(
        &fx.router,
        codex_payload(
            &session,
            "apply_patch",
            json!({"command": patch}),
            Some("call_bad_patch"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert!(
        body["reason"]
            .as_str()
            .unwrap()
            .contains("could not be safety-checked"),
        "{body}"
    );
    let rows: Vec<_> = hook_events(&fx.state)
        .into_iter()
        .filter(|event| {
            event.session_id == session && event.call_id.as_deref() == Some("call_bad_patch")
        })
        .collect();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].tool_name, "apply_patch");
    assert_eq!(
        rows[0].enforced_outcome,
        Some(mw_core::types::EnforcedOutcome::RemovedUnparsable)
    );
    assert_eq!(rows[0].provider, "hook:codex");
    assert_eq!(rows[0].model, "hook:codex");
}

/// The approval rows of a Codex patch Ask name the hook too, with the same
/// token and verdict as before.
#[tokio::test]
async fn a_codex_patch_ask_names_the_hook_on_its_approval_rows() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    let patch =
        "*** Begin Patch\n*** Add File: /etc/mwmarker-test-patch.txt\n+hello\n*** End Patch\n";
    let (status, body) = post_json(
        &fx.router,
        codex_payload(
            &session,
            "apply_patch",
            json!({"command": patch}),
            Some("call_patch_ask"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], ASK_FOLDED_REASON);
    assert!(body.get("hold_ttl_secs").is_none());
    assert!(body.get("hold_listed").is_none());
    let rows: Vec<_> = fx
        .state
        .audit_store
        .events()
        .into_iter()
        .filter(|event| event.session_id == session)
        .collect();
    let action = "Ask";
    let row = rows
        .iter()
        .find(|row| row.final_action == action)
        .unwrap_or_else(|| panic!("no {action} row: {rows:?}"));
    assert_eq!(row.provider, "hook:codex", "{action}");
    assert_eq!(row.model, "hook:codex", "{action}");
    assert_eq!(
        row.enforced_outcome,
        Some(mw_core::types::EnforcedOutcome::BlockedApprovalsOff)
    );
    assert!(row.was_blocked());
}

#[tokio::test]
async fn other_clients_keep_their_tool_names() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    // The old request shape: no client at all, and Claude Code's own label.
    let (_, body) = post_json(
        &fx.router,
        json!({"session_id": session, "tool_name": "Bash", "tool_input": {"command": "ls"}}),
    )
    .await;
    assert_eq!(body, json!({"decision": "none"}));
    let (_, body) = post_json(&fx.router, payload_for(&session, "ls", Some("toolu_other"))).await;
    assert_eq!(body, json!({"decision": "none"}));
    let names: Vec<_> = hook_events(&fx.state)
        .into_iter()
        .filter(|event| event.session_id == session)
        .map(|event| (event.provider, event.tool_name))
        .collect();
    assert_eq!(
        names,
        vec![
            ("hook:unknown".to_string(), "Bash".to_string()),
            ("hook:claude-code".to_string(), "Bash".to_string())
        ]
    );
}

#[tokio::test]
async fn a_call_the_proxy_path_already_evaluated_is_answered_none_without_audit() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let command = format!("echo {MARKER}");
    note_proxy_evaluation(
        &session,
        "call_seen_by_proxy",
        "exec_command",
        &json!({"cmd": command}),
    );
    // Exactly once: the hook does not evaluate (so it cannot deny) and records nothing.
    let (status, body) = post_json(
        &fx.router,
        codex_bash(&session, &command, Some("call_seen_by_proxy")),
    )
    .await;
    assert_eq!(
        (status, body),
        (StatusCode::OK, json!({"decision": "none"}))
    );
    assert!(
        hook_events(&fx.state)
            .iter()
            .all(|event| event.session_id != session)
    );
    // A different call id was never seen: the hook evaluates it.
    let (_, body) = post_json(
        &fx.router,
        codex_bash(&session, &command, Some("call_not_seen")),
    )
    .await;
    assert_eq!(body["decision"], "deny");
    // Another session with the same call id is a different call.
    let other = unique_session();
    let (_, body) = post_json(
        &fx.router,
        codex_bash(&other, &command, Some("call_seen_by_proxy")),
    )
    .await;
    assert_eq!(body["decision"], "deny");
    // Without an explicit tool_use_id there is nothing to match.
    note_proxy_evaluation(&session, "unused", "exec_command", &json!({"cmd": command}));
    let (_, body) = post_json(&fx.router, codex_bash(&session, &command, None)).await;
    assert_eq!(body["decision"], "deny");
    // Only the Codex hook is deduplicated; other clients are evaluated as before.
    let (_, body) = post_json(
        &fx.router,
        payload_for(&session, &command, Some("call_seen_by_proxy")),
    )
    .await;
    assert_eq!(body["decision"], "deny");
}

fn opencode_call(session: &str, tool: &str, input: Value, tool_use_id: Option<&str>) -> Value {
    let mut payload = json!({
        "client": "opencode",
        "session_id": session,
        "tool_name": tool,
        "tool_input": input,
        "cwd": "/var/tmp/mw-oc-s1",
    });
    if let Some(id) = tool_use_id {
        payload["tool_use_id"] = json!(id);
    }
    payload
}

fn session_rows(state: &AppState, session: &str) -> usize {
    hook_events(state)
        .iter()
        .filter(|event| event.session_id == session)
        .count()
}

#[tokio::test]
async fn an_opencode_call_the_proxy_path_evaluated_is_skipped_once_and_only_unchanged() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let command = format!("echo {MARKER}");
    // The proxy path evaluated the call as the model sent it.
    note_proxy_evaluation(
        &session,
        "call_routed",
        "bash",
        &json!({"command": command, "description": "Print"}),
    );
    // The hook reports the same call with its keys in another order: answered
    // none without evaluation (the marker would deny) and without an audit row.
    let input = json!({"description": "Print", "command": command});
    let (status, body) = post_json(
        &fx.router,
        opencode_call(&session, "bash", input.clone(), Some("call_routed")),
    )
    .await;
    assert_eq!(
        (status, body),
        (StatusCode::OK, json!({"decision": "none"}))
    );
    assert_eq!(session_rows(&fx.state, &session), 0);
    assert_eq!(dedupe::skipped_calls(&session), vec!["call_routed"]);
    // Consumed: the same pair again is evaluated.
    let (_, body) = post_json(
        &fx.router,
        opencode_call(&session, "bash", input, Some("call_routed")),
    )
    .await;
    assert_eq!(body["decision"], "deny");
    // An earlier plugin rewrote the arguments: evaluated, never skipped.
    note_proxy_evaluation(
        &session,
        "call_rewritten",
        "bash",
        &json!({"command": "echo safe"}),
    );
    let (_, body) = post_json(
        &fx.router,
        opencode_call(
            &session,
            "bash",
            json!({"command": command}),
            Some("call_rewritten"),
        ),
    )
    .await;
    assert_eq!(body["decision"], "deny");
    // The mismatch consumed the note: the original arguments are evaluated too.
    let rows = session_rows(&fx.state, &session);
    let (_, body) = post_json(
        &fx.router,
        opencode_call(
            &session,
            "bash",
            json!({"command": "echo safe"}),
            Some("call_rewritten"),
        ),
    )
    .await;
    assert_eq!(body, json!({"decision": "none"}));
    assert_eq!(session_rows(&fx.state, &session), rows + 1);
    // Another tool name is another call: evaluated and audited.
    note_proxy_evaluation(
        &session,
        "call_renamed",
        "bash",
        &json!({"command": command}),
    );
    let rows = session_rows(&fx.state, &session);
    let _ = post_json(
        &fx.router,
        opencode_call(
            &session,
            "shell",
            json!({"command": command}),
            Some("call_renamed"),
        ),
    )
    .await;
    assert_eq!(session_rows(&fx.state, &session), rows + 1);
    // Without an explicit tool_use_id there is nothing to match.
    note_proxy_evaluation(&session, "unused", "bash", &json!({"command": command}));
    let (_, body) = post_json(
        &fx.router,
        opencode_call(&session, "bash", json!({"command": command}), None),
    )
    .await;
    assert_eq!(body["decision"], "deny");
    // Claude Code is never deduplicated, even for a noted pair.
    note_proxy_evaluation(
        &session,
        "call_claude",
        "Bash",
        &json!({"command": command}),
    );
    let (_, body) = post_json(
        &fx.router,
        payload_for(&session, &command, Some("call_claude")),
    )
    .await;
    assert_eq!(body["decision"], "deny");
    assert_eq!(dedupe::skipped_calls(&session), vec!["call_routed"]);
}

/// GW-6: a Codex call is skipped only when the proxy path evaluated exactly
/// this call — the pair and the digest of the mapped name and arguments — and
/// the note answers one hook. A reused call id with other arguments is checked
/// like any other call, so a skip can no longer be replayed.
#[tokio::test]
async fn a_codex_call_is_skipped_only_for_the_call_the_proxy_path_evaluated() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let command = format!("echo {MARKER}");
    // The proxy path evaluated this call, in the shape `map_codex_tool`
    // produces for the hook's `Bash {command}`.
    note_proxy_evaluation(
        &session,
        "call_codex",
        "exec_command",
        &json!({"cmd": command}),
    );
    // The identical call is skipped once: no evaluation (the marker would
    // deny) and no audit row.
    let (status, body) = post_json(
        &fx.router,
        codex_bash(&session, &command, Some("call_codex")),
    )
    .await;
    assert_eq!(
        (status, body),
        (StatusCode::OK, json!({"decision": "none"}))
    );
    assert_eq!(session_rows(&fx.state, &session), 0);
    assert_eq!(dedupe::skipped_calls(&session), vec!["call_codex"]);
    // Consumed: the same call again is evaluated, and the marker denies it.
    let (_, body) = post_json(
        &fx.router,
        codex_bash(&session, &command, Some("call_codex")),
    )
    .await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(session_rows(&fx.state, &session), 1);

    // The same call id with other arguments is another call: checked, never
    // skipped, however recently the id was noted.
    note_proxy_evaluation(
        &session,
        "call_reused_id",
        "exec_command",
        &json!({"cmd": "echo other"}),
    );
    let (_, body) = post_json(
        &fx.router,
        codex_bash(&session, &command, Some("call_reused_id")),
    )
    .await;
    assert_eq!(body["decision"], "deny", "{body}");
    // The mismatch consumed the note, so the call it was noted for is
    // evaluated too (a second audit row, never an unchecked call).
    let rows = session_rows(&fx.state, &session);
    let (_, body) = post_json(
        &fx.router,
        codex_bash(&session, "echo other", Some("call_reused_id")),
    )
    .await;
    assert_eq!(body["decision"], "none", "{body}");
    assert_eq!(session_rows(&fx.state, &session), rows + 1);

    // Another tool shape (a patch, not a shell call) under the same id is
    // another call too: it is evaluated and leaves its own audit rows rather
    // than being skipped.
    note_proxy_evaluation(
        &session,
        "call_shape",
        "exec_command",
        &json!({"cmd": command}),
    );
    let patch = "*** Begin Patch\n*** Add File: notes.txt\n+hi\n*** End Patch\n";
    let rows = session_rows(&fx.state, &session);
    let (_, body) = post_json(
        &fx.router,
        codex_payload(
            &session,
            "apply_patch",
            json!({"command": patch}),
            Some("call_shape"),
        ),
    )
    .await;
    assert_eq!(body["decision"], "none", "{body}");
    assert!(
        session_rows(&fx.state, &session) > rows,
        "the patch was evaluated, not skipped: {body}"
    );
}

#[test]
fn the_call_digest_matches_opencodes_proxy_and_hook_shapes() {
    use crate::providers::arguments_from_value;
    // The proxy path parses the model's argument string; the hook gets the
    // object OpenCode validated. Same call, same digest, whatever the key order.
    for (name, model_arguments, hook_input) in [
        (
            "bash",
            r#"{"command":"echo hi","description":"Print"}"#,
            json!({"description": "Print", "command": "echo hi"}),
        ),
        (
            "edit",
            r#"{"filePath":"/w/a.rs","oldString":"a","newString":"b"}"#,
            json!({"newString": "b", "oldString": "a", "filePath": "/w/a.rs"}),
        ),
        (
            "write",
            r#"{"filePath":"/w/b.txt","content":"x\ny"}"#,
            json!({"content": "x\ny", "filePath": "/w/b.txt"}),
        ),
    ] {
        let proxy_path = arguments_from_value(Some(&Value::String(model_arguments.into())));
        let hook = arguments_from_value(Some(&hook_input));
        assert_eq!(
            dedupe::call_digest(name, &proxy_path),
            dedupe::call_digest(name, &hook),
            "{name}"
        );
    }
    // A changed value, an added key or another name changes the digest.
    let base = dedupe::call_digest("bash", &json!({"command": "echo hi"}));
    assert_ne!(
        base,
        dedupe::call_digest("bash", &json!({"command": "echo hi "}))
    );
    assert_ne!(
        base,
        dedupe::call_digest("bash", &json!({"command": "echo hi", "workdir": "/"}))
    );
    assert_ne!(
        base,
        dedupe::call_digest("shell", &json!({"command": "echo hi"}))
    );
}

#[test]
fn the_ledger_consumes_an_opencode_note_whether_or_not_it_matches() {
    let start = Instant::now();
    let mut ledger = dedupe::EvaluatedCalls::default();
    ledger.note("s", "a", "bash", [7; 32], start);
    assert!(ledger.take_same("s", "a", [7; 32], start));
    assert!(
        !ledger.take_same("s", "a", [7; 32], start),
        "a note answers one hook"
    );
    ledger.note("s", "b", "bash", [7; 32], start);
    assert!(!ledger.take_same("s", "b", [8; 32], start));
    assert!(
        !ledger.take_same("s", "b", [7; 32], start),
        "a mismatch consumes the note"
    );
    ledger.note("s", "c", "bash", [7; 32], start);
    assert!(!ledger.take_same(
        "s",
        "c",
        [7; 32],
        start + dedupe::EVALUATED_TTL + Duration::from_secs(1)
    ));
    assert_eq!(ledger.len(), 0);
}

#[tokio::test]
async fn the_proxy_path_notes_its_evaluations_for_the_hook() {
    // The shared evaluator notes every non-hook evaluation; the hook's own
    // evaluation (wire label `hook`) is not noted.
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let (_, body) = post_json(
        &fx.router,
        codex_bash(&session, "ls", Some("call_hook_eval")),
    )
    .await;
    assert_eq!(body, json!({"decision": "none"}));
    assert!(!dedupe::proxy_already_evaluated(&session, "call_hook_eval"));
    // A proxy path's request pipeline (there is no global pipeline).
    let mut pipeline = crate::pipeline::template::request_pipeline_for_test(&fx.state);
    // Proxy paths pin their own wire format before evaluating (the hook call
    // above evaluated on its own request pipeline).
    pipeline.set_upstream_context(&ProviderFormat::OpenAIResponses, "route", "", "", "", None);
    let config = fx.state.config.read().await.clone();
    let call = ToolCall {
        provider: "openai_responses".into(),
        call_id: "call_streamed".into(),
        name: "exec_command".into(),
        arguments: json!({"cmd": "ls"}),
        index: Some(0),
    };
    let _ = pipeline
        .evaluate_with_context(&Uuid::new_v4().to_string(), &session, &call, &config, None)
        .await;
    drop(pipeline);
    assert!(dedupe::proxy_already_evaluated(&session, "call_streamed"));
}

#[tokio::test]
async fn the_buffered_proxy_path_notes_its_evaluations_for_the_hook() {
    // Buffered responses are evaluated in a batch that bypassed the noting site,
    // so the Codex hook evaluated and audited the same call a second time.
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let call_id = "chatcmpl-tool-buffered-dedupe";
    let command = format!("echo {MARKER}");
    let parsed = crate::intercept::parse_provider_response(
        ProviderFormat::OpenAI,
        json!({
            "id": "chatcmpl-buffered",
            "object": "chat.completion",
            "model": "fixture-model",
            "choices": [{
                "index": 0,
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": call_id,
                        "type": "function",
                        "function": {
                            "name": "exec_command",
                            "arguments": json!({"cmd": command}).to_string()
                        }
                    }]
                }
            }]
        }),
    );
    assert_eq!(parsed.tool_calls[0].call_id, call_id);
    {
        let mut pipeline = crate::pipeline::template::request_pipeline_for_test(&fx.state);
        // The buffered entry point, as `response::apply_pipeline` reaches it.
        pipeline.set_upstream_context(&ProviderFormat::OpenAI, "route", "", "", "", None);
        let config = fx.state.config.read().await.clone();
        let result = pipeline
            .process_response(&Uuid::new_v4().to_string(), &session, parsed, &config)
            .await;
        assert_eq!(result.evaluations.len(), 1);
    }
    assert!(dedupe::proxy_already_evaluated(&session, call_id));
    // The hook for the delivered call answers without a second evaluation or row.
    let (status, body) = post_json(&fx.router, codex_bash(&session, &command, Some(call_id))).await;
    assert_eq!(
        (status, body),
        (StatusCode::OK, json!({"decision": "none"}))
    );
    assert!(
        hook_events(&fx.state)
            .iter()
            .all(|event| event.session_id != session)
    );
}

#[test]
fn the_evaluated_call_ledger_expires_is_bounded_and_keyed_by_session_and_call() {
    let start = Instant::now();
    let mut ledger = dedupe::EvaluatedCalls::default();
    ledger.note("s", "a", "bash", [0; 32], start);
    assert!(ledger.contains(
        "s",
        "a",
        start + dedupe::EVALUATED_TTL - Duration::from_secs(1)
    ));
    assert!(!ledger.contains("s", "b", start));
    assert!(!ledger.contains("t", "a", start));
    assert!(!ledger.contains(
        "s",
        "a",
        start + dedupe::EVALUATED_TTL + Duration::from_secs(1)
    ));
    assert_eq!(ledger.len(), 0, "expired entries are dropped");
    // A re-noted pair lives from its newest note.
    ledger.note("s", "r", "bash", [0; 32], start);
    let later = start + dedupe::EVALUATED_TTL - Duration::from_secs(5);
    ledger.note("s", "r", "bash", [0; 32], later);
    assert!(ledger.contains(
        "s",
        "r",
        start + dedupe::EVALUATED_TTL + Duration::from_secs(1)
    ));
    // Bounded: the oldest are evicted first.
    let mut bounded = dedupe::EvaluatedCalls::default();
    for index in 0..dedupe::MAX_EVALUATED + 10 {
        bounded.note("s", &format!("call{index}"), "bash", [0; 32], start);
    }
    assert_eq!(bounded.len(), dedupe::MAX_EVALUATED);
    assert!(!bounded.contains("s", "call0", start));
    assert!(bounded.contains("s", &format!("call{}", dedupe::MAX_EVALUATED + 9), start));
    // Re-noting one pair forever does not grow the queue without bound.
    let mut renoted = dedupe::EvaluatedCalls::default();
    for _ in 0..dedupe::MAX_EVALUATED * 3 {
        renoted.note("s", "same", "bash", [0; 32], start);
    }
    assert_eq!(renoted.len(), 1);
    assert!(renoted.contains("s", "same", start));
}

#[tokio::test]
async fn a_codex_ask_denies_with_the_reason_on_deny() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    let (status, body) = post_json(
        &fx.router,
        codex_bash(&session, &format!("echo {MARKER}"), Some("call_hold_deny")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], ASK_FOLDED_REASON);
    assert!(
        body["details"]["audit_event_id"].is_string(),
        "H1 details apply to Codex"
    );
    assert!(
        final_actions(&fx.state, &session)
            .iter()
            .any(|action| action == "Ask")
    );
    let rows = ask_events(&fx.state, &session);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].call_id.as_deref(), Some("call_hold_deny"));
    assert_eq!(
        rows[0].enforced_outcome,
        Some(mw_core::types::EnforcedOutcome::BlockedApprovalsOff)
    );
    assert!(rows[0].was_blocked());
}

fn opencode_ask(session: &str, call: &str) -> Value {
    opencode_call(
        session,
        "bash",
        json!({"command": format!("echo {MARKER}"), "description": "Print"}),
        Some(call),
    )
}

fn pi_ask(session: &str, call: &str) -> Value {
    let mut payload = opencode_ask(session, call);
    payload["client"] = json!("pi");
    payload
}

/// Only `can_ask: 1` asks in the client: any other value keeps the held path.
#[tokio::test]
async fn can_ask_other_than_one_changes_nothing() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    let mut check = opencode_ask(&session, "call_oc_can_ask");
    check["can_ask"] = json!(2);
    let (status, body) = post_json(&fx.router, check).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], ASK_FOLDED_REASON);
    assert!(body.get("hold_ttl_secs").is_none());
    assert!(body.get("hold_listed").is_none());
    let rows = ask_events(&fx.state, &session);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].call_id.as_deref(), Some("call_oc_can_ask"));
    assert_eq!(
        rows[0].enforced_outcome,
        Some(mw_core::types::EnforcedOutcome::BlockedApprovalsOff)
    );
}

/// Parse one numeric plugin constant (`240_000` and `240000` both work).
fn plugin_u64(template: &str, name: &str) -> u64 {
    let prefix = format!("const {name} = ");
    template
        .lines()
        .find_map(|line| line.trim().strip_prefix(&prefix))
        .and_then(|value| value.trim_end_matches(';').replace('_', "").parse().ok())
        .unwrap_or_else(|| panic!("the plugin names {name}"))
}

#[tokio::test]
async fn a_pi_call_the_proxy_path_evaluated_is_skipped_once_and_only_unchanged() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let command = format!("echo {MARKER}");
    let pi_call = |input: Value, call: &str| {
        let mut payload = opencode_call(&session, "bash", input, Some(call));
        payload["client"] = json!("pi");
        payload
    };
    note_proxy_evaluation(
        &session,
        "call_pi_routed",
        "bash",
        &json!({"command": command}),
    );
    let (_, body) = post_json(
        &fx.router,
        pi_call(json!({"command": command}), "call_pi_routed"),
    )
    .await;
    assert_eq!(body, json!({"decision": "none"}));
    assert_eq!(session_rows(&fx.state, &session), 0);
    // Consumed: the same call again is evaluated (the marker denies).
    let (_, body) = post_json(
        &fx.router,
        pi_call(json!({"command": command}), "call_pi_routed"),
    )
    .await;
    assert_eq!(body["decision"], "deny");
    // Rewritten arguments are evaluated, never skipped.
    note_proxy_evaluation(
        &session,
        "call_pi_rewritten",
        "bash",
        &json!({"command": "echo safe"}),
    );
    let (_, body) = post_json(
        &fx.router,
        pi_call(json!({"command": command}), "call_pi_rewritten"),
    )
    .await;
    assert_eq!(body["decision"], "deny");
}

#[tokio::test]
async fn an_opencode_ask_is_refused_with_the_reason_on_deny() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    let (status, body) = post_json(&fx.router, opencode_ask(&session, "call_oc_deny")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], ASK_FOLDED_REASON);
    assert!(body["details"]["audit_event_id"].is_string());
    let rows = ask_events(&fx.state, &session);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].call_id.as_deref(), Some("call_oc_deny"));
    assert_eq!(
        rows[0].enforced_outcome,
        Some(mw_core::types::EnforcedOutcome::BlockedApprovalsOff)
    );
}

#[tokio::test]
async fn an_opencode_ask_without_an_approval_flow_folds_to_deny() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    let (_, body) = post_json(&fx.router, opencode_ask(&session, "call_oc_fold")).await;
    assert_eq!(body["decision"], "deny");
    assert_eq!(body["reason"], ASK_FOLDED_REASON);
    assert!(body.get("hold_ttl_secs").is_none());
    assert!(body.get("hold_listed").is_none());
    let rows = ask_events(&fx.state, &session);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].enforced_outcome,
        Some(mw_core::types::EnforcedOutcome::BlockedApprovalsOff)
    );
    assert!(rows[0].was_blocked());
}

#[tokio::test]
async fn a_codex_ask_without_an_approval_flow_folds_to_deny() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    let (status, body) = post_json(
        &fx.router,
        codex_bash(&session, &format!("echo {MARKER}"), Some("call_fold")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny");
    assert_eq!(body["reason"], ASK_FOLDED_REASON);
    assert!(body["details"]["audit_event_id"].is_string());
    assert!(body.get("hold_ttl_secs").is_none());
    assert!(body.get("hold_listed").is_none());
    let rows = ask_events(&fx.state, &session);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].enforced_outcome,
        Some(mw_core::types::EnforcedOutcome::BlockedApprovalsOff)
    );
    assert!(rows[0].was_blocked());
}

/// The session gate an earlier call of `session` would hold for its whole
/// request unit; the tests hold it to park a hook deterministically.
async fn hold_session_gate(fx: &Fixture, session: &str) -> tokio::sync::OwnedMutexGuard<()> {
    fx.state
        .pipeline_templates
        .current()
        .session_gates()
        .gate(session)
        .lock_owned()
        .await
}

/// dash-lock: a hook parked at its session gate (held here by the test as an
/// earlier call of the same session that is still in its Judge call) must not
/// hold the config writer, or every dashboard read and publication queues
/// behind that call. Since S4 the gate replaces the shared pipeline lock.
#[tokio::test]
async fn parked_hook_does_not_hold_the_config_writer() {
    let fx = fixture(|_| {}).await;
    let earlier_unit = hold_session_gate(&fx, SESSION).await;
    let router = fx.router.clone();
    let hook = tokio::spawn(async move {
        post_json(
            &router,
            claude_payload(&format!("echo {MARKER}"), "toolu_parked"),
        )
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        !hook.is_finished(),
        "the hook must wait for the earlier unit of its session"
    );
    let writer = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        fx.state.config_write_lock.lock(),
    )
    .await
    .expect("a parked hook kept the config writer while waiting for its session gate");
    assert!(!hook.is_finished());
    drop(writer);
    drop(earlier_unit);
    let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(5), hook)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(hook_events(&fx.state).len(), 1);
}

/// dash-lock: when a publication replaces the pipeline template while a hook
/// is parked at its session gate, the hook admits again instead of
/// evaluating the new engine with the configuration it admitted before.
#[tokio::test]
async fn hook_admits_again_after_a_pipeline_replacement_while_parked() {
    let fx = fixture(|_| {}).await;
    let earlier_unit = hold_session_gate(&fx, SESSION).await;
    let router = fx.router.clone();
    let hook = tokio::spawn(async move {
        post_json(
            &router,
            claude_payload(&format!("echo {MARKER}"), "toolu_readmit"),
        )
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!hook.is_finished());
    {
        let _writer = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            fx.state.config_write_lock.lock(),
        )
        .await
        .expect("a parked hook kept the config writer while waiting for its session gate");
        // An engine-changing publication: safety disabled.
        let mut next = fx.state.config.read().await.clone();
        next.enabled = false;
        *fx.state.config.write().await = next.clone();
        crate::config_application::replace_pipeline_for_config(&fx.state, &next);
    }
    drop(earlier_unit);
    let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(5), hook)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"decision": "none"}));
    assert!(
        hook_events(&fx.state).is_empty(),
        "the hook evaluated a snapshot admitted before the publication"
    );
}

/// The kill switch is checked again after the gate wait, before anything is
/// recorded: a hook parked behind an earlier call of its session is denied with
/// the kill-switch reason once it gets the gate.
#[tokio::test]
async fn kill_switch_activated_while_parked_at_the_gate_denies_at_recheck() {
    let fx = fixture(|_| {}).await;
    let earlier_unit = hold_session_gate(&fx, SESSION).await;
    let router = fx.router.clone();
    let hook = tokio::spawn(async move {
        post_json(&router, claude_payload("ls -la", "toolu_kill_parked")).await
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!hook.is_finished());
    fx.state
        .kill_switch
        .set_source(KillSwitchSource::Dashboard, true)
        .await;
    drop(earlier_unit);
    let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(5), hook)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], KILL_SWITCH_REASON);
    assert!(
        hook_events(&fx.state).is_empty(),
        "nothing was evaluated or recorded after the kill switch"
    );
}

// ---------------------------------------------------------------------------
// Claude Code PermissionRequest holds (plan judge-ask-hold-and-ask-rate A1).
// ---------------------------------------------------------------------------

/// The PermissionRequest body for the ask `payload_for` sends: same session,
/// tool and input, keys in another order, no `tool_use_id`.
fn hold_body(session: &str, command: &str) -> Value {
    json!({
        "client": "claude-code",
        "session_id": session,
        "tool_name": "Bash",
        "tool_input": {"description": "hook gateway test", "command": command},
        "remaining_ms": 600_000
    })
}

async fn post_hold(router: &Router, body: Value) -> (StatusCode, Value) {
    post_uri(
        router,
        "/v1/hooks/permission-hold",
        body.to_string().into_bytes(),
    )
    .await
}

fn marker() -> String {
    format!("echo {MARKER}")
}

/// user04 S3 with T1: the terminal identity (display only) rides along on a
/// subagent's hold rows, and the hold still matches on the validated agent
/// id. A non-string agent id is dropped on both endpoints, so
/// the hold still finds that call's ask.
#[tokio::test]
async fn subagent_permission_hold_still_matches_after_identity_wiring() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    let mut payload = payload_for(&session, &marker(), Some("toolu_sub_identity"));
    payload["agent_id"] = json!("aa6c84041a386e449");
    let (status, verdict) = post_json(&fx.router, payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(verdict["decision"], "deny");
    assert_eq!(verdict["reason"], ASK_FOLDED_REASON);
    let rows: Vec<_> = fx
        .state
        .audit_store
        .events()
        .into_iter()
        .filter(|row| {
            row.session_id == session && row.call_id.as_deref() == Some("toolu_sub_identity")
        })
        .collect();
    assert_eq!(rows.len(), 1, "the actual Free evaluation: {rows:?}");
    for row in &rows {
        let identity = row
            .client_identity
            .as_deref()
            .expect("every row of the call carries the terminal identity");
        assert_eq!(
            identity.agent_id.as_deref(),
            Some("aa6c84041a386e449"),
            "{row:?}"
        );
        assert_eq!(row.final_action, "Ask");
        assert_eq!(
            row.enforced_outcome,
            Some(mw_core::types::EnforcedOutcome::BlockedApprovalsOff)
        );
    }

    let session = unique_session();
    let mut payload = payload_for(&session, &marker(), Some("toolu_sub_lenient"));
    payload["agent_id"] = json!(7);
    let (status, verdict) = post_json(&fx.router, payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(verdict["decision"], "deny");
    assert_eq!(verdict["reason"], ASK_FOLDED_REASON);
    let rows = ask_events(&fx.state, &session);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].call_id.as_deref(), Some("toolu_sub_lenient"));
    assert!(
        rows[0]
            .client_identity
            .as_deref()
            .expect("the evaluation carries terminal identity")
            .agent_id
            .is_none()
    );
}

#[test]
fn the_free_router_has_no_permission_hold_route() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let path = directory.path().join("config.json");
        let in_dir = |name: &str| directory.path().join(name).display().to_string();
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = true;
        config.heuristic_patterns = vec![marker_pattern()];
        config.proxy.host = "127.0.0.1".into();
        config.proxy.port = 0;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = in_dir("audit");
        config.logging.folder = in_dir("logs");
        config.logging.console_output = false;
        config.kill_switch.enabled = false;
        config.kill_switch.sentinel_path = in_dir("kill.sentinel");
        config.config_watch.enabled = false;
        config.dashboard.config_file_path = Some(path.clone());
        config.dashboard.interaction_log = Some(in_dir("interactions.jsonl"));
        mw_core::sensitive_file::write_sensitive_file_sync(
            &path,
            &serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();
        let built = crate::server::build_router_with_config_path_and_listener(
            Arc::new(RwLock::new(config)),
            path,
            "127.0.0.1",
        );
        assert_eq!(built.state.judge_concurrency.max_permits().await, 1);
        let session = unique_session();
        let (status, denied) = post_json(
            &built.router,
            payload_for(&session, &marker(), Some("toolu_absent_hold_seed")),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(denied["decision"], "deny");
        assert!(!built.state.audit_store.events().is_empty());
        for can_ask in [Value::Null, json!(0), json!(1), json!(2)] {
            let before = enforcement_snapshot(&built.state, &session);
            let mut body = hold_body(&session, &marker());
            body["can_ask"] = can_ask;
            let (status, answer) = post_hold(&built.router, body).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert!(answer.get("answer").is_none());
            assert!(answer.get("hold_ttl_secs").is_none());
            assert!(answer.get("hold_listed").is_none());
            assert_eq!(enforcement_snapshot(&built.state, &session), before);
        }
    });
    // The directory outlives the private runtime and its router work.
    drop(runtime);
}

#[test]
fn only_the_plugins_escaped_context_keeps_its_record_mark() {
    use crate::judge_context::{RECORDS_ESCAPED, RECORDS_KEY};
    let config = ModelWardenConfig::default_valid();
    let with = |records: Option<&str>| {
        let mut body = claude_payload("echo hi", "toolu_mark");
        body["context"] = json!({"messages": [{"role": "user", "content": "go"}]});
        if let Some(records) = records {
            body["context"]["records"] = json!(records);
        }
        let hook = parse_request(body.to_string().as_bytes()).unwrap();
        let context = hook.context.unwrap();
        (context.clone(), judge_context_messages(&context, &config))
    };
    let (parsed, judged) = with(Some(RECORDS_ESCAPED));
    assert_eq!(parsed[RECORDS_KEY], RECORDS_ESCAPED);
    assert_eq!(judged[RECORDS_KEY], RECORDS_ESCAPED);
    for other in [None, Some("escaped-v1"), Some("")] {
        let (parsed, judged) = with(other);
        assert!(parsed.get(RECORDS_KEY).is_none(), "{other:?}");
        assert!(judged.get(RECORDS_KEY).is_none(), "{other:?}");
    }
}

// ---------------------------------------------------------------------------
// Stopped sessions (plan session-stop-and-owner-review C2, owner D-a).
// ---------------------------------------------------------------------------

fn stop_session(fx: &Fixture, session: &str) {
    for turn in 0..3 {
        fx.state.session_denial_tracker.record_denial(
            session,
            Some(&format!("stop-{turn}")),
            3,
            true,
        );
    }
    assert!(fx.state.session_denial_tracker.is_dropped(session, true));
}

fn stopped_rows(fx: &Fixture, session: &str) -> Vec<AuditEvent> {
    hook_events(&fx.state)
        .into_iter()
        .filter(|event| event.session_id == session && event.decision_source == "session_stopped")
        .collect()
}

#[tokio::test]
async fn a_stopped_claude_code_session_asks_one_call_at_a_time_until_an_operator_lifts_it() {
    use crate::operator_api::session_stops::SessionStops;
    let fx = fixture(|config| {
        ask_configure(config);
        config.loop_prevention.max_denials_per_session = 3;
        config.loop_prevention.drop_connection_on_denial_limit = true;
    })
    .await;
    let session = unique_session();
    for turn in 0..3 {
        let (status, denied) = post_json(
            &fx.router,
            payload_for(
                &session,
                &format!("echo {DENY_MARKER}"),
                Some(&format!("toolu_stop_seed_{turn}")),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(denied["decision"], "deny");
    }
    assert_eq!(
        fx.state
            .session_denial_tracker
            .consecutive_denials(&session),
        3
    );
    assert!(fx.state.session_denial_tracker.is_dropped(&session, true));

    let (status, body) = post_json(
        &fx.router,
        payload_for(&session, "echo mw-stopped-ok", Some("toolu_stop_1")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], SESSION_DROPPED_REASON);
    assert!(body.get("hold_ttl_secs").is_none());
    assert!(body.get("hold_listed").is_none());
    let rows = stopped_rows(&fx, &session);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].final_action,
        format!("Deny ({SESSION_DROPPED_REASON})")
    );
    assert_eq!(
        body["details"]["audit_event_id"],
        json!(rows[0].event_id.to_string())
    );

    let (_, body) = post_json(
        &fx.router,
        payload_for(&session, "echo mw-stopped-two", Some("toolu_stop_2")),
    )
    .await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], SESSION_DROPPED_REASON);
    let refused = stopped_rows(&fx, &session).pop().unwrap();
    assert!(refused.final_action.starts_with("Deny ("));
    assert_eq!(
        body["details"]["audit_event_id"],
        json!(refused.event_id.to_string())
    );

    let (_, body) = post_json(
        &fx.router,
        payload_for(
            &session,
            &format!("echo {DENY_MARKER}"),
            Some("toolu_stop_deny"),
        ),
    )
    .await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], SESSION_DROPPED_REASON);

    let before = enforcement_snapshot(&fx.state, &session);
    let (status, answer) =
        post_outcome(&fx, outcome_body(&session, Some("toolu_stop_1"), "ran")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer, json!({"recorded": false}));
    assert_eq!(enforcement_snapshot(&fx.state, &session), before);
    let (_, body) = post_json(
        &fx.router,
        payload_for(&session, "echo mw-stopped-three", Some("toolu_stop_3")),
    )
    .await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], SESSION_DROPPED_REASON);
    assert!(fx.state.session_denial_tracker.is_dropped(&session, true));

    let stops = session_stops::ProxySessionStops::new(fx.state.clone());
    let listed = stops.stopped();
    let view = listed
        .iter()
        .find(|stopped| stopped.session_id == session)
        .expect("the stopped session is listed");
    assert_eq!(view.client.as_deref(), Some("claude-code"));
    assert!(
        view.last_reasons
            .iter()
            .any(|reason| reason.contains("mw_hook_test_hold_deny_marker")),
        "{:?}",
        view.last_reasons
    );

    assert!(stops.lift(&session).await);
    assert!(!fx.state.session_denial_tracker.is_dropped(&session, true));
    assert!(
        hook_events(&fx.state)
            .iter()
            .any(|event| event.session_id == session && event.final_action == "session_stop_lifted")
    );
    let (_, body) = post_json(
        &fx.router,
        payload_for(&session, "echo mw-stopped-four", Some("toolu_stop_4")),
    )
    .await;
    assert_eq!(body["decision"], "none", "{body}");
    assert!(!stops.lift(&session).await);
}

#[tokio::test]
async fn a_stopped_session_without_a_listed_hold_or_from_codex_is_refused_and_audited() {
    // A legacy dashboard login lists no hold: the plain stop.
    let digest = format!(
        "{:x}",
        <sha2::Sha256 as sha2::Digest>::digest(b"the-proxy-client-key")
    );
    let mut fx = fixture(ask_configure).await;
    fx.state.authentication =
        crate::operator_auth::OperatorAuthState::new_legacy(Some(digest), [9; 32]);
    fx.router = hook_router(fx.state.clone());
    let session = unique_session();
    stop_session(&fx, &session);
    let (_, body) = post_json(
        &fx.router,
        payload_for(&session, "echo mw-stopped-ok", Some("toolu_stop_legacy")),
    )
    .await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], SESSION_DROPPED_REASON);
    let rows = stopped_rows(&fx, &session);
    assert_eq!(
        rows.len(),
        1,
        "Reviewer review r1, finding 7: the plain stop is audited"
    );
    assert_eq!(
        rows[0].final_action,
        format!("Deny ({SESSION_DROPPED_REASON})")
    );
    assert_eq!(
        body["details"]["audit_event_id"],
        json!(rows[0].event_id.to_string())
    );

    // Codex keeps the plain stop, also audited.
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    stop_session(&fx, &session);
    let (_, body) = post_json(
        &fx.router,
        codex_payload(
            &session,
            "Bash",
            json!({ "command": "echo mw-stopped-ok" }),
            Some("call_stop_codex"),
        ),
    )
    .await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], SESSION_DROPPED_REASON);
    assert_eq!(stopped_rows(&fx, &session).len(), 1);
}

/// Parity NR-2: OpenCode has no dialog, so a stopped session's otherwise
/// allowed call becomes a held stop-ask on the Approvals page; an operator's
/// approval runs only that call, and the next call still asks.
#[tokio::test]
async fn a_stopped_opencode_session_gets_a_held_stop_ask_and_stays_stopped() {
    let fx = fixture(ask_configure).await;
    assert!(
        !fx.state.authentication.is_protected(),
        "the Free stop does not need a protected dashboard"
    );
    let session = unique_session();
    stop_session(&fx, &session);
    for (command, call) in [
        ("echo mw-oc-stop-ok", "call_oc_stop_1"),
        ("echo mw-oc-stop-two", "call_oc_stop_2"),
        ("echo mw-oc-stop-three", "call_oc_stop_3"),
    ] {
        let before = stopped_rows(&fx, &session).len();
        let (status, body) = post_json(
            &fx.router,
            opencode_call(&session, "bash", json!({ "command": command }), Some(call)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "deny", "{body}");
        assert_eq!(body["reason"], SESSION_DROPPED_REASON);
        assert!(body.get("hold_ttl_secs").is_none());
        assert!(body.get("hold_listed").is_none());
        assert!(fx.state.session_denial_tracker.is_dropped(&session, true));
        let rows = stopped_rows(&fx, &session);
        assert_eq!(rows.len(), before + 1);
        let row = rows.last().unwrap();
        assert_eq!(row.call_id.as_deref(), Some(call));
        assert_eq!(
            body["details"]["audit_event_id"],
            json!(row.event_id.to_string())
        );
    }
}

/// Parity NR-2: pi without a UI (no `can_ask`) holds the stop-ask on the
/// Approvals page, exactly as OpenCode does.
#[tokio::test]
async fn a_stopped_pi_session_gets_a_held_stop_ask_and_stays_stopped() {
    let fx = fixture(ask_configure).await;
    assert!(
        !fx.state.authentication.is_protected(),
        "the Free stop does not need a protected dashboard"
    );
    let session = unique_session();
    stop_session(&fx, &session);
    let pi_call = |call: &str| {
        let mut payload = opencode_call(
            &session,
            "bash",
            json!({ "command": "echo mw-pi-stop-ok" }),
            Some(call),
        );
        payload["client"] = json!("pi");
        payload
    };
    for call in ["call_pi_stop_1", "call_pi_stop_2"] {
        let before = stopped_rows(&fx, &session).len();
        let (status, body) = post_json(&fx.router, pi_call(call)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "deny", "{body}");
        assert_eq!(body["reason"], SESSION_DROPPED_REASON);
        assert!(body.get("hold_ttl_secs").is_none());
        assert!(body.get("hold_listed").is_none());
        assert!(fx.state.session_denial_tracker.is_dropped(&session, true));
        let rows = stopped_rows(&fx, &session);
        assert_eq!(rows.len(), before + 1);
        let row = rows.last().unwrap();
        assert_eq!(row.call_id.as_deref(), Some(call));
        assert_eq!(
            body["details"]["audit_event_id"],
            json!(row.event_id.to_string())
        );
    }
}

/// Parity NR-2: pi with a UI (`can_ask: 1`) also shows the stop-ask in its own
/// dialog. Its hold is the same call on Approvals; the dashboard answer ends
/// the stop-ask so the next call asks again.
#[tokio::test]
async fn a_stopped_pi_session_with_a_dialog_gets_the_stop_ask_and_the_next_call_asks_again() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    stop_session(&fx, &session);
    let mut check = opencode_call(
        &session,
        "bash",
        json!({ "command": "echo mw-pi-stop-dialog" }),
        Some("call_pi_stop_dialog"),
    );
    check["client"] = json!("pi");
    check["can_ask"] = json!(1);

    let (status, verdict) = post_json(&fx.router, check).await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(verdict["decision"], "deny", "{verdict}");
    assert_eq!(verdict["reason"], SESSION_DROPPED_REASON);
    assert!(verdict.get("hold_ttl_secs").is_none());
    assert!(verdict.get("hold_listed").is_none());
    assert!(fx.state.session_denial_tracker.is_dropped(&session, true));

    let mut next = opencode_call(
        &session,
        "bash",
        json!({ "command": "echo mw-pi-stop-dialog-2" }),
        Some("call_pi_stop_dialog_2"),
    );
    next["client"] = json!("pi");
    next["can_ask"] = json!(1);
    let (_, verdict) = post_json(&fx.router, next).await;
    assert_eq!(verdict["decision"], "deny", "{verdict}");
    assert_eq!(verdict["reason"], SESSION_DROPPED_REASON);
    assert!(fx.state.session_denial_tracker.is_dropped(&session, true));
    let rows = stopped_rows(&fx, &session);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].call_id.as_deref(), Some("call_pi_stop_dialog"));
    assert_eq!(rows[1].call_id.as_deref(), Some("call_pi_stop_dialog_2"));
}

/// NR-2 keeps the AGENTS.md invariant: Codex never gets a hook `ask`, even
/// when the same session is stopped and the hold would otherwise be listed.
#[tokio::test]
async fn a_stopped_codex_session_still_gets_the_plain_deny() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    stop_session(&fx, &session);
    let (_, body) = post_json(
        &fx.router,
        codex_bash(&session, "echo mw-codex-stop-ok", Some("call_codex_stop")),
    )
    .await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], SESSION_DROPPED_REASON);
    assert!(body.get("hold_ttl_secs").is_none(), "Codex holds no ask");
    assert!(body.get("hold_listed").is_none(), "Codex holds no ask");
    let rows = stopped_rows(&fx, &session);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].call_id.as_deref(), Some("call_codex_stop"));
    assert_eq!(
        body["details"]["audit_event_id"],
        json!(rows[0].event_id.to_string())
    );
}

/// Ask A, lift, stop again, ask B is open; A's late outcome must leave B's
/// reservation in place.
#[tokio::test]
async fn a_late_outcome_of_an_older_stop_ask_does_not_release_a_newer_one() {
    use crate::operator_api::session_stops::SessionStops;
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    stop_session(&fx, &session);
    let (_, body) = post_json(
        &fx.router,
        payload_for(&session, "echo mw-a", Some("toolu_a")),
    )
    .await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], SESSION_DROPPED_REASON);
    let stops = session_stops::ProxySessionStops::new(fx.state.clone());
    assert!(stops.lift(&session).await);
    stop_session(&fx, &session);
    let (_, body) = post_json(
        &fx.router,
        payload_for(&session, "echo mw-b", Some("toolu_b")),
    )
    .await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], SESSION_DROPPED_REASON);
    let before = enforcement_snapshot(&fx.state, &session);
    let (status, answer) =
        post_outcome(&fx, outcome_body(&session, Some("toolu_a"), "denied")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer, json!({"recorded": false}));
    assert_eq!(enforcement_snapshot(&fx.state, &session), before);
    let (_, body) = post_json(
        &fx.router,
        payload_for(&session, "echo mw-c", Some("toolu_c")),
    )
    .await;
    assert_eq!(body["decision"], "deny", "the new stop remains: {body}");
    assert_eq!(body["reason"], SESSION_DROPPED_REASON);
    let before = enforcement_snapshot(&fx.state, &session);
    let (status, answer) =
        post_outcome(&fx, outcome_body(&session, Some("toolu_b"), "denied")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer, json!({"recorded": false}));
    assert_eq!(enforcement_snapshot(&fx.state, &session), before);
    let (_, body) = post_json(
        &fx.router,
        payload_for(&session, "echo mw-d", Some("toolu_d")),
    )
    .await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], SESSION_DROPPED_REASON);
    assert!(fx.state.session_denial_tracker.is_dropped(&session, true));
}

#[tokio::test]
async fn a_name_only_outcome_is_evidence_and_leaves_the_stop_ask_in_place() {
    let fx = fixture(ask_configure).await;
    for (command, tool_use_id, next_command, next_id) in [
        (
            "echo mw-stopped-by-name",
            None,
            "echo mw-stopped-next",
            "toolu_next",
        ),
        (
            "echo mw-stopped-exact",
            Some("toolu_exact"),
            "echo mw-stopped-after",
            "toolu_after",
        ),
    ] {
        let session = unique_session();
        stop_session(&fx, &session);
        let (_, body) = post_json(&fx.router, payload_for(&session, command, tool_use_id)).await;
        assert_eq!(body["decision"], "deny", "{body}");
        assert_eq!(body["reason"], SESSION_DROPPED_REASON);
        let before = enforcement_snapshot(&fx.state, &session);
        let (status, outcome) = post_outcome(&fx, outcome_body(&session, tool_use_id, "ran")).await;
        assert_eq!(
            (status, outcome),
            (StatusCode::OK, json!({"recorded": false}))
        );
        assert_eq!(enforcement_snapshot(&fx.state, &session), before);
        let (_, body) = post_json(
            &fx.router,
            payload_for(&session, next_command, Some(next_id)),
        )
        .await;
        assert_eq!(body["decision"], "deny", "{body}");
        assert_eq!(body["reason"], SESSION_DROPPED_REASON);
        assert!(fx.state.session_denial_tracker.is_dropped(&session, true));
        assert_eq!(stopped_rows(&fx, &session).len(), 2);
    }
}

#[test]
fn hook_calls_and_routed_requests_share_one_client_label_rule() {
    // response.rs reads the routed `x-modelwarden-client` header through this
    // same function, so the two paths cannot drift apart.
    let longest = "a".repeat(64);
    for label in [
        "claude-code",
        "codex",
        "opencode",
        "pi.v1_2",
        longest.as_str(),
    ] {
        assert!(is_client_label(label), "{label}");
    }
    let too_long = "a".repeat(65);
    for label in [
        "",
        "bad label",
        "codex/cli",
        "é",
        "a\u{0}",
        too_long.as_str(),
    ] {
        assert!(!is_client_label(label), "{label:?}");
    }
}

/// Session modes: switches arrive at
/// `/v1/hooks/session-mode` from the plugin's prompt hook.
async fn post_session_mode(
    router: &Router,
    body: Value,
    headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/hooks/session-mode")
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = router
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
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

fn mode_switch(mode: &str) -> Value {
    json!({
        "client": "claude-code",
        "session_id": SESSION,
        "mode": mode,
        "duration_secs": 600,
        "origin": "user_prompt_expansion",
    })
}

fn row_for(state: &AppState, call_id: &str) -> AuditEvent {
    hook_events(state)
        .into_iter()
        .rfind(|event| event.call_id.as_deref() == Some(call_id))
        .expect("audit row for the call")
}

#[tokio::test]
async fn an_audit_session_is_evaluated_exactly_as_global_audit_only() {
    let fx = fixture(|_| {}).await;
    let global = fixture(|config| config.audit_only = true).await;
    let marker = format!("echo {MARKER}");

    let (_, denied) = post_json(&fx.router, claude_payload(&marker, "toolu_before")).await;
    assert_eq!(denied["decision"], "deny", "enforced before the switch");

    let (status, set) = post_session_mode(&fx.router, mode_switch("audit"), &[]).await;
    assert_eq!(status, StatusCode::OK, "{set}");
    assert_eq!(set["mode"], "audit");
    assert!(
        set["message"]
            .as_str()
            .unwrap()
            .contains("Audit mode is on")
    );

    let (_, audited) = post_json(&fx.router, claude_payload(&marker, "toolu_audit")).await;
    let (_, globally) = post_json(&global.router, claude_payload(&marker, "toolu_audit")).await;
    assert_eq!(audited, globally, "the same answer as global audit_only");
    assert_eq!(audited["decision"], "none");
    let session_row = row_for(&fx.state, "toolu_audit");
    let global_row = row_for(&global.state, "toolu_audit");
    assert_eq!(session_row.final_action, global_row.final_action);
    assert_eq!(session_row.heuristic_result, global_row.heuristic_result);
    assert!(
        hook_events(&fx.state)
            .iter()
            .any(|event| event.final_action == "session_mode_set:audit"
                && event.decision_source == "claude-code:user_prompt_expansion"),
        "the switch is audited"
    );

    // Another session keeps its policy.
    let mut other = claude_payload(&marker, "toolu_other");
    other["session_id"] = json!("another-session");
    let (_, other) = post_json(&fx.router, other).await;
    assert_eq!(other["decision"], "deny");

    // `on` ends the mode and enforcement returns.
    let (status, ended) = post_session_mode(&fx.router, mode_switch("on"), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ended["ended"], true);
    let (_, again) = post_json(&fx.router, claude_payload(&marker, "toolu_after")).await;
    assert_eq!(again["decision"], "deny");
    let (_, twice) = post_session_mode(&fx.router, mode_switch("on"), &[]).await;
    assert_eq!(twice["ended"], false);
}

/// Owner 2026-10-19: Heuristics only turns on the global `heuristics_only`
/// for this session alone (the judge is not consulted; the pipeline's own
/// heuristics_only tests cover that), and a hard rule still denies.
#[tokio::test]
async fn a_heuristics_only_session_keeps_hard_rules_and_drops_the_judge() {
    // A judge in the chain, or the licence policy falls back to
    // heuristics_only for every session. Nothing here reaches it: the
    // marker is a hard rule.
    let fx = fixture(|config| {
        config.heuristics_only = false;
        config.judge.provider_chain = vec![
            serde_json::from_value(json!({
                "model": "unreachable-judge",
                "endpoint": "http://127.0.0.1:9/v1",
                "api_key": "unused"
            }))
            .unwrap(),
        ];
    })
    .await;
    let marker = format!("echo {MARKER}");

    let (status, set) = post_session_mode(&fx.router, mode_switch("heuristics-only"), &[]).await;
    assert_eq!(status, StatusCode::OK, "{set}");
    assert_eq!(set["mode"], "heuristics_only");
    assert!(
        set["message"]
            .as_str()
            .unwrap()
            .contains("Heuristics-only mode is on")
    );
    assert!(
        hook_events(&fx.state).iter().any(|event| event.final_action
            == "session_mode_set:heuristics_only"
            && event.decision_source == "claude-code:user_prompt_expansion"),
        "the switch is audited"
    );
    let base = fx.state.config.read().await.clone();
    let applied = |session: &str| {
        let mut config = base.clone();
        session_modes::effective_request_config(
            &fx.state,
            Some("claude-code"),
            session,
            true,
            session_modes::ModePath::Hook,
            &mut config,
        );
        (config.heuristics_only, config.audit_only)
    };
    assert_eq!(
        applied(SESSION),
        (true, false),
        "this session: judge off, still enforced"
    );
    assert_eq!(
        applied("another-session"),
        (false, false),
        "another session keeps its policy"
    );

    // A hard rule still denies in this session.
    let (_, denied) = post_json(&fx.router, claude_payload(&marker, "toolu_heur")).await;
    assert_eq!(denied["decision"], "deny", "{denied}");

    // `on` ends it.
    let (status, ended) = post_session_mode(&fx.router, mode_switch("on"), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ended["ended"], true);
    assert_eq!(
        applied(SESSION),
        (false, false),
        "back to the configured policy after on"
    );
}

/// OpenCode (OpenCode slice 1): its plugin's
/// `/modelwarden-audit` and `/modelwarden-on`; Offline waits for a plugin that
/// reads the grants.
#[tokio::test]
async fn an_opencode_session_gets_audit_and_on_but_not_offline() {
    let fx = fixture(|_| {}).await;
    let marker = format!("echo {MARKER}");
    let session = "ses_opencode_mode";
    let call = |id: &str| opencode_call(session, "bash", json!({ "command": marker }), Some(id));
    let switch = |mode: &str| {
        let mut body = mode_switch(mode);
        body["client"] = json!("opencode");
        body["session_id"] = json!(session);
        body["origin"] = json!("opencode_command");
        body
    };

    let (_, before) = post_json(&fx.router, call("call_oc_before")).await;
    assert_eq!(before["decision"], "deny", "enforced before the switch");

    let (status, set) = post_session_mode(&fx.router, switch("audit"), &[]).await;
    assert_eq!(status, StatusCode::OK, "{set}");
    assert_eq!(set["mode"], "audit");
    let (_, audited) = post_json(&fx.router, call("call_oc_audit")).await;
    assert_eq!(
        audited["decision"], "none",
        "recorded, not blocked: {audited}"
    );
    assert!(
        hook_events(&fx.state)
            .iter()
            .any(|event| event.final_action == "session_mode_set:audit"
                && event.decision_source == "opencode:opencode_command"),
        "the switch is audited"
    );

    let (status, refused) = post_session_mode(&fx.router, switch("offline"), &[]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["status"], "offline_unsupported");

    let (status, ended) = post_session_mode(&fx.router, switch("on"), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ended["ended"], true);
    let (_, after) = post_json(&fx.router, call("call_oc_after")).await;
    assert_eq!(after["decision"], "deny", "enforced again after on");
}

/// pi (plugin 1.6): `/modelwarden-audit|heuristics-only|on` registered with pi,
/// sent as client `pi` with origin `pi_command`.
#[tokio::test]
async fn a_pi_session_switches_mode_only_by_its_own_command() {
    let fx = fixture(|_| {}).await;
    let marker = format!("echo {MARKER}");
    let session = "ses_pi_mode";
    let call = |id: &str| {
        let mut payload = opencode_call(session, "bash", json!({ "command": marker }), Some(id));
        payload["client"] = json!("pi");
        payload
    };
    let switch = |mode: &str, origin: &str| {
        let mut body = mode_switch(mode);
        body["client"] = json!("pi");
        body["session_id"] = json!(session);
        body["origin"] = json!(origin);
        body
    };
    for origin in ["opencode_command", "user_prompt_expansion_x"] {
        let (status, refused) = post_session_mode(&fx.router, switch("audit", origin), &[]).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{origin}: {refused}"
        );
        assert_eq!(refused["status"], "invalid_origin");
    }
    let (status, set) = post_session_mode(&fx.router, switch("audit", "pi_command"), &[]).await;
    assert_eq!(status, StatusCode::OK, "{set}");
    let (_, audited) = post_json(&fx.router, call("call_pi_audit")).await;
    assert_eq!(
        audited["decision"], "none",
        "recorded, not blocked: {audited}"
    );
    assert!(
        hook_events(&fx.state)
            .iter()
            .any(|event| event.final_action == "session_mode_set:audit"
                && event.decision_source == "pi:pi_command"),
        "the switch is audited"
    );
    let (status, ended) = post_session_mode(&fx.router, switch("on", "pi_command"), &[]).await;
    assert_eq!(
        (status, ended["ended"].clone()),
        (StatusCode::OK, json!(true))
    );
    let (_, after) = post_json(&fx.router, call("call_pi_after")).await;
    assert_eq!(after["decision"], "deny", "enforced again after on");
}

/// OpenCode and pi take Offline only from a plugin that checks the signed
/// grant itself (`plugin_offline: 1`); then the entry is signed and audited
/// like Claude Code's.
#[tokio::test]
async fn opencode_and_pi_offline_needs_a_plugin_that_checks_grants() {
    let mut fx = fixture(|_| {}).await;
    let ledger = mw_core::sensitive_file::private_test_tempdir().unwrap();
    fx.state.session_modes = Arc::new(mw_core::session_modes::SessionModes::open(
        ledger.path(),
        true,
        session_modes::now(),
    ));
    fx.router = hook_router(fx.state.clone());
    for (client, origin) in [("opencode", "opencode_command"), ("pi", "pi_command")] {
        let session = format!("ses_{client}_offline");
        let mut body = mode_switch("offline");
        body["client"] = json!(client);
        body["session_id"] = json!(session);
        body["origin"] = json!(origin);
        for flag in [Value::Null, json!(0), json!(2)] {
            let mut old = body.clone();
            if !flag.is_null() {
                old["plugin_offline"] = flag.clone();
            }
            let (status, refused) = post_session_mode(&fx.router, old, &[]).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{client} {flag}: {refused}"
            );
            assert_eq!(refused["status"], "offline_unsupported");
        }
        assert!(
            fx.state
                .session_modes
                .active(client, &session, session_modes::now())
                .is_none()
        );

        body["plugin_offline"] = json!(1);
        let (status, set) = post_session_mode(&fx.router, body, &[]).await;
        assert_eq!(status, StatusCode::OK, "{client}: {set}");
        assert_eq!(set["mode"], "offline");
        let entry = fx
            .state
            .session_modes
            .list(session_modes::now())
            .into_iter()
            .find(|entry| entry.harness == client && entry.session_id == session)
            .expect("the Offline entry is in the ledger");
        assert!(entry.signature.is_some(), "{client} Offline is signed");
        assert!(
            hook_events(&fx.state)
                .iter()
                .any(|event| event.final_action == "session_mode_set:offline"
                    && event.decision_source == format!("{client}:{origin}")),
            "{client} Offline is audited"
        );
    }
}

#[tokio::test]
async fn session_mode_switches_are_refused_without_a_user_origin_or_valid_fields() {
    let fx = fixture(|_| {}).await;
    let with = |field: &str, value: Value| {
        let mut body = mode_switch("audit");
        body[field] = value;
        body
    };
    for (body, status, code) in [
        (
            with("origin", Value::Null),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
        ),
        (
            with("origin", json!("tool_call")),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
        ),
        (
            with("mode", json!("off")),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_mode",
        ),
        (
            with("duration_secs", json!(10)),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_duration",
        ),
        (
            with("client", json!("cursor")),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unknown_harness",
        ),
        // OpenCode's origin only with the OpenCode client, and back.
        (
            with("origin", json!("opencode_command")),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
        ),
        (
            with("client", json!("opencode")),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
        ),
        // pi's origin only with the pi client, and back.
        (
            with("origin", json!("pi_command")),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
        ),
        (
            with("client", json!("pi")),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
        ),
        (
            with("session_id", json!("../x")),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_session",
        ),
        // The test state has no ledger directory, so no plugin could read an
        // Offline entry: refused rather than set.
        (
            with("mode", json!("offline")),
            StatusCode::SERVICE_UNAVAILABLE,
            "offline_unavailable",
        ),
    ] {
        let (actual, answer) = post_session_mode(&fx.router, body.clone(), &[]).await;
        assert_eq!(actual, status, "{body}: {answer}");
        assert_eq!(answer["status"], code, "{body}: {answer}");
    }
    assert!(
        fx.state.session_modes.list(session_modes::now()).is_empty(),
        "nothing was set"
    );
}

#[tokio::test]
async fn a_session_mode_switch_needs_the_client_key() {
    let fx = fixture(|config| config.api_key = "hook-client-secret".into()).await;
    let (status, _) = post_session_mode(&fx.router, mode_switch("audit"), &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = post_session_mode(
        &fx.router,
        mode_switch("audit"),
        &[("authorization", "Bearer hook-client-secret")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// Password re-entry: each dashboard
/// password check lands in the hash-chained audit through the proxy's
/// operator audit, naming the action and the dashboard session only.
#[tokio::test]
async fn a_dashboard_password_re_entry_writes_a_hash_chained_row() {
    use crate::step_up::{OperatorAudit, OperatorAuditRecord, StepUpAction};

    let fx = fixture(|_| {}).await;
    let audit = operator_audit::ProxyOperatorAudit::new(fx.state.clone());
    audit
        .record(OperatorAuditRecord {
            action: StepUpAction::KillSwitch,
            verified: true,
            reason: None,
            session_id: "dashboard-session-a",
        })
        .await;
    audit
        .record(OperatorAuditRecord {
            action: StepUpAction::Credentials,
            verified: false,
            reason: Some("wrong_password"),
            session_id: "dashboard-session-a",
        })
        .await;
    let rows: Vec<AuditEvent> = fx
        .state
        .audit_store
        .events()
        .into_iter()
        .filter(|event| event.tool_name == "dashboard_step_up")
        .collect();
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert_eq!(row.decision_source, "dashboard:session");
        assert_eq!(row.session_id, "dashboard-session-a");
        assert_eq!(row.wire_format, "dashboard");
    }
    assert_eq!(rows[0].final_action, "verified");
    assert_eq!(
        rows[0].tool_args_redacted,
        json!({"step_up_action": "kill_switch"})
    );
    assert_eq!(rows[1].final_action, "refused");
    assert_eq!(
        rows[1].tool_args_redacted,
        json!({"step_up_action": "credentials", "reason": "wrong_password"})
    );
}

// ---------------------------------------------------------------------------
// Lone surrogate escapes: a plugin that clips text by UTF-16 length can send
// half an emoji (`\ud83d`), which serde_json rejects (HTTP 400, so the plugin
// blocked the call). Every hook body is repaired before it is parsed.
// ---------------------------------------------------------------------------

const LONE: &str = "LONE-HIGH-SURROGATE";

/// `body` as JSON text with every `LONE` written as the lone escape `\ud83d`.
fn with_lone_surrogate(body: &Value) -> Vec<u8> {
    body.to_string().replace(LONE, r"\ud83d").into_bytes()
}

#[tokio::test]
async fn a_tool_call_whose_context_ends_in_half_an_emoji_is_checked() {
    let fx = fixture(|_| {}).await;
    let mut body = claude_payload("echo hi", "toolu_lone_surrogate");
    // Exactly what a 2000-character clip of "x" * 1998 + "😀…" sends.
    body["context"] = json!({"messages": [
        {"role": "user", "content": format!("{}{LONE}…", "x".repeat(1998))}
    ]});
    let raw = with_lone_surrogate(&body);
    assert_eq!(
        parse_request(&raw).err(),
        Some("request body must be a JSON object"),
        "the body that failed with HTTP 400"
    );
    let (status, verdict) = post_raw(&fx.router, raw.clone(), &[]).await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(verdict["decision"], "none", "{verdict}");
    // The Judge reads the replacement character where the half emoji was.
    let hook = parse_request(&surrogates::replace_lone_surrogate_escapes(Bytes::from(
        raw,
    )))
    .unwrap();
    let config = fx.state.config.read().await.clone();
    let judged = judge_context_messages(&hook.context.unwrap(), &config);
    let content = judged["messages"][0]["content"].as_str().unwrap();
    assert!(content.ends_with("x\u{FFFD}…"), "{content}");
}

#[tokio::test]
async fn a_lone_surrogate_in_the_tool_input_is_checked_as_the_replacement_character() {
    let fx = fixture(|_| {}).await;
    // The marker rule still matches: the repair changes only the lone escape.
    let body = claude_payload(&format!("echo {MARKER} {LONE}"), "toolu_lone_input");
    let (status, verdict) = post_raw(&fx.router, with_lone_surrogate(&body), &[]).await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(verdict["decision"], "deny", "{verdict}");
    // A lone low surrogate too.
    let body = claude_payload("echo hi", "toolu_lone_low");
    let raw = body
        .to_string()
        .replace("echo hi", r"echo \ude00 hi")
        .into_bytes();
    let (status, verdict) = post_raw(&fx.router, raw, &[]).await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(verdict["decision"], "none", "{verdict}");
}

#[tokio::test]
async fn outcome_and_session_mode_bodies_with_a_lone_surrogate_are_parsed() {
    // the paid hold clause is omitted: Free serves no `/v1/hooks/permission-hold`
    let fx = fixture(|_| {}).await;
    let mut outcome = outcome_body(&unique_session(), Some("toolu_lone_outcome"), "ran");
    outcome["tool_name"] = json!(format!("Bash{LONE}"));
    let (status, body) = post_uri(
        &fx.router,
        "/v1/hooks/tool-outcome",
        with_lone_surrogate(&outcome),
    )
    .await;
    assert_eq!((status, body), (StatusCode::OK, json!({"recorded": false})));

    let mut mode = mode_switch("audit");
    mode["origin"] = json!(LONE);
    let (status, body) = post_uri(
        &fx.router,
        "/v1/hooks/session-mode",
        with_lone_surrogate(&mode),
    )
    .await;
    // Parsed (the origin is checked), not refused as an unreadable request.
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["status"], "invalid_origin", "{body}");
}

// ---------------------------------------------------------------------------
// Plan H2 across restarts (owner, 2026-10-19: the judge-scope blocks came
// minutes after a proxy restart had emptied the user memory).
// ---------------------------------------------------------------------------

/// A judge that records every request body and allows.
async fn recording_judge() -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let record = seen.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |body: String| {
            let record = record.clone();
            async move {
                record.lock().unwrap().push(body);
                axum::Json(json!({"choices": [{"message": {"content": json!({
                    "action": "allow", "confidence": 0.9, "risk_level": "low",
                    "reasoning": "fixture judge", "concerns": [], "suggestions": [],
                    "tier": "llm", "judge_model": "fixture-judge"
                }).to_string()}}]}))
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}/v1/chat/completions"), seen)
}

/// One proxy process: the fixture with every call judged, and a user memory
/// that is either the store file in `dir` or in memory only.
async fn h2_process(judge: &str, dir: Option<&std::path::Path>) -> Fixture {
    let judge = judge.to_string();
    let mut fx = fixture(move |config| {
        config.heuristics_only = false;
        config.heuristic_patterns = Vec::new();
        config.judge.review_policy = mw_core::config::JudgeReviewPolicy::AllTools;
        config.judge.timeout_ms = 5000;
        config.judge.max_retries = 0;
        config.judge.provider_chain = vec![
            serde_json::from_value(
                json!({"model": "fixture-judge", "endpoint": judge, "api_key": "judge-key"}),
            )
            .unwrap(),
        ];
    })
    .await;
    if let Some(dir) = dir {
        fx.state.hook_user_memory = Arc::new(user_memory::UserMemory::open(dir));
        fx.router = hook_router(fx.state.clone());
    }
    fx
}

fn with_context(tool_use_id: &str, messages: Value) -> Value {
    let mut body = claude_payload("cargo test -p mw-core", tool_use_id);
    body["context"] = json!({ "messages": messages });
    body
}

#[tokio::test]
async fn the_users_words_reach_the_judge_after_a_restart() {
    const BROAD: &str =
        "mw-h2-restart-broad: keep developing; rebases and commits in your worktree are fine";
    let (judge, seen) = recording_judge().await;
    let store = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let later = json!([{"role": "assistant", "content": "running the tests"}]);

    let first = h2_process(&judge, Some(store.path())).await;
    let (status, _) = post_json(
        &first.router,
        with_context(
            "toolu_h2_first",
            json!([{"role": "user", "content": BROAD}]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(seen.lock().unwrap().last().unwrap().contains(BROAD));
    drop(first);

    // A restart: a new process reads the same folder. The plugin's window no
    // longer holds the instruction, yet the judge is shown it.
    let second = h2_process(&judge, Some(store.path())).await;
    let (status, _) = post_json(
        &second.router,
        with_context("toolu_h2_second", later.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let prompt = seen.lock().unwrap().last().unwrap().clone();
    assert!(
        prompt.contains(BROAD),
        "restored after the restart:\n{prompt}"
    );

    // Before the change (memory only), the same restart loses it.
    let in_memory = h2_process(&judge, None).await;
    let (status, _) = post_json(&in_memory.router, with_context("toolu_h2_memory", later)).await;
    assert_eq!(status, StatusCode::OK);
    let prompt = seen.lock().unwrap().last().unwrap().clone();
    assert!(!prompt.contains(BROAD), "{prompt}");
}

/// The production router build opens the store beside `client.json`, so a
/// real restart reads what the previous process wrote.
#[tokio::test]
async fn the_production_build_keeps_the_user_memory_beside_client_json() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("config.json");
    let in_dir = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
    let mut config = ModelWardenConfig::default_valid();
    config.audit.log_dir = in_dir("audit");
    config.logging.folder = in_dir("logs");
    config.kill_switch.enabled = false;
    config.kill_switch.sentinel_path = in_dir("kill.sentinel");
    config.dashboard.config_file_path = Some(path.clone());
    config.dashboard.interaction_log = Some(in_dir("interactions.jsonl"));
    mw_core::sensitive_file::write_sensitive_file_sync(
        &path,
        &serde_json::to_vec(&config).unwrap(),
    )
    .unwrap();
    let built = crate::server::build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(config)),
        path,
    );
    built.state.hook_user_memory.remember_and_restore(
        "claude-code",
        SESSION,
        json!({"messages": [{"role": "user", "content": "mw-h2-production-wiring"}]}),
    );
    let file = dir
        .path()
        .join(mw_core::protected_files::JUDGE_USER_MEMORY_FILE);
    let saved = mw_core::sensitive_file::read_sensitive_file_sync(&file, 1 << 20).unwrap();
    assert!(
        String::from_utf8_lossy(saved.as_slice()).contains("mw-h2-production-wiring"),
        "the store file beside client.json holds the message"
    );
}

// ZCode hooks mode: the ZCode cases share this module's fixtures.
#[path = "zcode_tests.rs"]
mod zcode_tests;

/// Remote-root r2: the gateway now keeps the agent's own cwd spelling beside
/// the proxy's resolution (`JudgeClientRoot::Reported`). A loopback evaluation
/// must resolve exactly as before: the same canonical root for a real
/// directory, and the same refusal for a missing one.
#[test]
fn a_hook_cwd_resolves_for_loopback_exactly_as_before_the_reported_root() {
    use crate::judge_files::{JudgeClientRoot, effective_root};
    let config = ModelWardenConfig::default_valid();
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().to_str().unwrap().to_string();
    let missing = dir.path().join("gone").to_str().unwrap().to_string();
    for cwd in [real.as_str(), missing.as_str()] {
        let mut body = claude_payload("cat notes.txt", "toolu_reported_root");
        body["cwd"] = json!(cwd);
        let hook = parse_request(body.to_string().as_bytes()).unwrap();
        assert!(
            matches!(&hook.root, JudgeClientRoot::Reported { raw, .. } if raw == cwd),
            "{cwd}"
        );
        let before = JudgeClientRoot::from_client_cwd(Some(cwd));
        assert_eq!(
            effective_root(Some(&hook.root), &config),
            effective_root(Some(&before), &config),
            "{cwd}"
        );
    }
    let mut body = claude_payload("cat notes.txt", "toolu_reported_root");
    body["cwd"] = json!(real);
    let hook = parse_request(body.to_string().as_bytes()).unwrap();
    assert_eq!(
        effective_root(Some(&hook.root), &config).unwrap(),
        dir.path().canonicalize().unwrap()
    );
}

#[test]
fn the_free_hook_budget_ends_before_the_pi_extension_deadline() {
    let template = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../plugins/pi_plugin/modelwarden-pi.ts"
    ));
    let deadline = plugin_u64(template, "JUDGE_BUDGET_MS")
        .checked_add(plugin_u64(template, "NETWORK_GRACE_MS"))
        .expect("the shipped deadline fits u64");
    let budget = crate::pipeline::capacity::HOOK_END_TO_END_BUDGET.as_millis();
    assert!(
        budget < u128::from(deadline),
        "{budget} must end before {deadline}"
    );
}

#[test]
fn the_free_hook_budget_ends_before_the_opencode_plugin_deadline() {
    let template = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../plugins/opencode_plugin/modelwarden-opencode.js"
    ));
    let deadline = plugin_u64(template, "JUDGE_BUDGET_MS")
        .checked_add(plugin_u64(template, "NETWORK_GRACE_MS"))
        .expect("the shipped deadline fits u64");
    let budget = crate::pipeline::capacity::HOOK_END_TO_END_BUDGET.as_millis();
    assert!(
        budget < u128::from(deadline),
        "{budget} must end before {deadline}"
    );
}

#[tokio::test]
async fn a_tool_call_rejects_an_agent_id_that_is_not_a_short_ascii_identifier() {
    let (endpoint, seen) = recording_judge().await;
    let fx = fixture(|config| {
        ask_configure(config);
        config.heuristics_only = false;
        config.judge.review_policy = mw_core::config::JudgeReviewPolicy::AllTools;
        config.judge.max_retries = 0;
        config.judge.provider_chain = vec![
            serde_json::from_value(json!({
                "endpoint": endpoint,
                "model": "fixture-judge",
                "api_key": "free-agent-validation-fixture"
            }))
            .unwrap(),
        ];
    })
    .await;
    let session = unique_session();
    let (status, valid) = post_json(&fx.router, pi_ask(&session, "call_agent_valid")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(valid["decision"], "none");
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "the configured Judge was actually reached"
    );
    let before = enforcement_snapshot(&fx.state, &session);
    let judge_before = seen.lock().unwrap().clone();
    let mut body = pi_ask(&session, "call_agent_invalid");
    body["agent_id"] = json!("../x");
    let (status, answer) = post_json(&fx.router, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        answer["error"]["message"]
            .as_str()
            .unwrap()
            .contains("agent_id must be a short ASCII identifier")
    );
    assert_eq!(enforcement_snapshot(&fx.state, &session), before);
    assert_eq!(*seen.lock().unwrap(), judge_before);
}
