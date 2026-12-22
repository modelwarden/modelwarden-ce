//! Antigravity hooks mode (`client: "antigravity"`): Antigravity's native
//! `PreToolUse` hook returns empty stdout for no opinion or a JSON deny object
//! (`force_ask` can run unchecked under always-proceed / `-p` mode), so an
//! Antigravity `ask` is held here on the Approvals page within
//! `ANTIGRAVITY_HOOK_BUDGET_SECS` (honoring `hold_secs` clamped to [10, 540]).

use super::*;

use axum::{
    Router,
    body::Body,
    extract::DefaultBodyLimit,
    http::{Request, header},
    routing::post,
};
use mw_core::approvals::{OperatorDecision, PendingApprovalView, PendingState};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tower::ServiceExt;

/// Inert marker: `echo mw-antigravity-marker` only prints text.
const MARKER: &str = "mw-antigravity-marker";

struct Fixture {
    state: AppState,
    router: Router,
    _directory: tempfile::TempDir,
}

fn marker_pattern() -> Value {
    json!({
        "name": "mw_antigravity_test_marker",
        "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": MARKER}},
        "risk_level": "high",
        "description": "Inert test marker for Antigravity hook-gateway tests.",
        "enabled": "true",
        "allowed_dirs": null
    })
}

async fn fixture(configure: impl FnOnce(&mut ModelWardenConfig)) -> Fixture {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.audit.persist_enabled = false;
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
        crate::pipeline::template::TemplateParts::test_stores(&state),
    )
    .await;
    let router = Router::new()
        .route("/v1/hooks/tool-call", post(handle_hook_tool_call))
        .layer(DefaultBodyLimit::max(10 * 1024 * 1024))
        .with_state(state.clone());
    Fixture {
        state,
        router,
        _directory: directory,
    }
}

fn ask_configure(config: &mut ModelWardenConfig) {
    let mut ask_pattern = marker_pattern();
    ask_pattern["name"] = json!("mw_antigravity_test_ask_marker");
    ask_pattern["enabled"] = json!("judge");
    config.heuristic_patterns = vec![ask_pattern];
    config.heuristics.unjudged_flag_action = mw_core::config::heuristics::UnjudgedFlagAction::Ask;
}

async fn antigravity_hold_fixture() -> Fixture {
    let fx = fixture(|config| {
        ask_configure(config);
        config.approvals.mode = ApprovalsMode::Hold;
    })
    .await;
    *fx.state.approvals_entitled.write().await = true;
    fx
}

async fn post_json(router: &Router, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri("/v1/hooks/tool-call")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string().into_bytes()))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, crate::hook_gateway::test_body(&bytes))
}

fn spawn_hook(fx: &Fixture, body: Value) -> tokio::task::JoinHandle<(StatusCode, Value)> {
    let router = fx.router.clone();
    tokio::spawn(async move { post_json(&router, body).await })
}

async fn wait_for_pending(fx: &Fixture, session: &str, count: usize) -> Vec<PendingApprovalView> {
    for _ in 0..400 {
        let pending: Vec<_> = fx
            .state
            .approvals_runtime
            .registry
            .pending_list()
            .into_iter()
            .filter(|view| view.session_id == session)
            .collect();
        if pending.len() >= count {
            return pending;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("no pending approval appeared for {session}");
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

fn unique_session() -> String {
    Uuid::new_v4().to_string()
}

fn antigravity_call(session: &str, command: &str, call: &str) -> Value {
    json!({
        "client": "antigravity",
        "plugin_version": "0.1.0",
        "session_id": session,
        "tool_use_id": call,
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": "/work/project",
        "client_os": "linux",
    })
}

fn antigravity_ask(session: &str, call: &str) -> Value {
    antigravity_call(session, &format!("echo {MARKER}"), call)
}

#[test]
fn antigravity_holds_within_its_own_budget_and_honors_hold_secs() {
    assert_eq!(hold_budget_secs("antigravity"), Some(300));
    assert_eq!(
        hold_budget_secs(ANTIGRAVITY_CLIENT),
        Some(ANTIGRAVITY_HOOK_BUDGET_SECS)
    );
    assert_eq!(hold_budget_secs("Antigravity"), None);

    // Worst-case evaluation + hold + grace fits well inside hooks.json's 3600 s ceiling.
    let worst = crate::pipeline::capacity::HOOK_END_TO_END_BUDGET.as_secs()
        + hold_budget_secs(ANTIGRAVITY_CLIENT).unwrap()
        + 5;
    assert!(
        worst < 3600,
        "{worst} s worst case vs Antigravity's 3600 s hook timeout"
    );

    // Antigravity honors `hold_secs` clamped to [10, 540] and capped by its budget.
    assert_eq!(
        client_hold_ttl(
            ANTIGRAVITY_CLIENT,
            900,
            Some(60),
            ANTIGRAVITY_HOOK_BUDGET_SECS
        ),
        60
    );
    assert_eq!(
        client_hold_ttl(
            ANTIGRAVITY_CLIENT,
            900,
            Some(1),
            ANTIGRAVITY_HOOK_BUDGET_SECS
        ),
        10
    );
    assert_eq!(
        client_hold_ttl(
            ANTIGRAVITY_CLIENT,
            900,
            Some(900),
            ANTIGRAVITY_HOOK_BUDGET_SECS
        ),
        ANTIGRAVITY_HOOK_BUDGET_SECS
    );
    assert_eq!(
        client_hold_ttl(ANTIGRAVITY_CLIENT, 120, None, ANTIGRAVITY_HOOK_BUDGET_SECS),
        120
    );
}

#[test]
fn antigravity_call_parses_canonical_shapes_and_never_uses_dialog_ask() {
    let session = unique_session();
    let mut check = antigravity_call(&session, "echo mw-agy-parse", "call_agy_parse");
    // Dialog ask is only for pi/OpenCode; Antigravity always holds on Approvals.
    check["can_ask"] = json!(1);
    let hook = parse_request(check.to_string().as_bytes()).unwrap();
    assert_eq!(hook.client, ANTIGRAVITY_CLIENT);
    assert!(
        !hook.dialog_ask,
        "an Antigravity ask is held, never a dialog ask"
    );
    assert_eq!(hook.session_id, session);
    assert_eq!(hook.tool_call.provider, "hook:antigravity");
    assert_eq!(hook.tool_call.name, "Bash");
    assert_eq!(hook.tool_call.call_id, "call_agy_parse");
    assert_eq!(hook.source_format, ProviderFormat::Anthropic);
}

#[tokio::test]
async fn antigravity_ask_is_held_on_the_approvals_page_and_follows_the_operator() {
    let fx = antigravity_hold_fixture().await;
    fx.state.config.write().await.approvals.hold_ttl_secs = 900;
    let session = unique_session();

    // Approve flow: hook holds until operator approves, then answers `none`.
    let hook = spawn_hook(&fx, antigravity_ask(&session, "call_agy_approve"));
    let pending = wait_for_pending(&fx, &session, 1).await;
    assert_eq!(pending[0].state, PendingState::Held);
    assert_eq!(pending[0].tool_name, "Bash");
    assert_eq!(pending[0].call_id, "call_agy_approve");
    let ttl = pending[0].expires_at - pending[0].created_at;
    assert!(
        ttl <= ANTIGRAVITY_HOOK_BUDGET_SECS as i64,
        "hold {ttl} s exceeds Antigravity budget"
    );
    assert!(!hook.is_finished(), "the hook waits for the operator");
    fx.state
        .approvals_runtime
        .registry
        .operator_decide(&pending[0].token, OperatorDecision::Approve);
    let (status, body) = tokio::time::timeout(Duration::from_secs(10), hook)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (status, body["decision"].clone()),
        (StatusCode::OK, json!("none")),
        "{body}"
    );
    let actions = final_actions(&fx.state, &session);
    for expected in ["Ask", "approval_pending", "approval_approved"] {
        assert!(
            actions.iter().any(|action| action == expected),
            "{expected} in {actions:?}"
        );
    }

    // Deny flow: hook holds until operator denies, then answers `deny` with audit_url.
    let hook = spawn_hook(&fx, antigravity_ask(&session, "call_agy_deny"));
    let pending = wait_for_pending(&fx, &session, 1).await;
    assert_eq!(pending[0].call_id, "call_agy_deny");
    fx.state
        .approvals_runtime
        .registry
        .operator_decide(&pending[0].token, OperatorDecision::Deny);
    let (_, body) = tokio::time::timeout(Duration::from_secs(10), hook)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(body["decision"], "deny", "{body}");
    assert!(body["reason"].as_str().unwrap().contains("operator denied"));
    let event_id = body["details"]["audit_event_id"]
        .as_str()
        .expect("audit_event_id");
    assert_eq!(
        body["details"]["audit_url"],
        json!(format!("/admin/audit?event_id={event_id}")),
        "{body}"
    );
    assert!(
        final_actions(&fx.state, &session)
            .iter()
            .any(|action| action == "approval_denied")
    );
}

#[tokio::test]
async fn antigravity_hold_that_expires_follows_the_expiry_action() {
    let fx = antigravity_hold_fixture().await;
    {
        let mut config = fx.state.config.write().await;
        assert_eq!(
            config.approvals.expiry_action,
            mw_core::config::ExpiryAction::Deny
        );
        config.approvals.hold_ttl_secs = 1;
    }
    let session = unique_session();
    let started = Instant::now();
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(15),
        post_json(&fx.router, antigravity_ask(&session, "call_agy_expiry")),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(
        body["reason"], "ModelWarden: the approval was not granted (approval expired)",
        "{body}"
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(
        final_actions(&fx.state, &session)
            .iter()
            .any(|action| action == "approval_expired")
    );

    fx.state.config.write().await.approvals.expiry_action = mw_core::config::ExpiryAction::Allow;
    let (_, body) = tokio::time::timeout(
        Duration::from_secs(15),
        post_json(
            &fx.router,
            antigravity_ask(&session, "call_agy_expiry_allow"),
        ),
    )
    .await
    .unwrap();
    assert_eq!(body["decision"], "none", "{body}");
}

#[tokio::test]
async fn dropped_antigravity_hook_request_withdraws_its_pending_approval() {
    let fx = antigravity_hold_fixture().await;
    let session = unique_session();
    let registry = fx.state.approvals_runtime.registry.clone();
    let hook = spawn_hook(&fx, antigravity_ask(&session, "call_agy_dropped"));
    let pending = wait_for_pending(&fx, &session, 1).await;
    assert_eq!(registry.live_holds(), 1);
    hook.abort();
    let _ = hook.await;
    for _ in 0..100 {
        if registry.live_holds() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(registry.live_holds(), 0, "the hold slot is released");
    assert!(
        registry
            .pending_list()
            .iter()
            .all(|view| view.session_id != session),
        "no orphan ask stays listed"
    );
    assert_eq!(
        registry.operator_decide(&pending[0].token, OperatorDecision::Approve),
        mw_core::approvals::DecideOutcome::AlreadyResolved(
            mw_core::approvals::TerminalStatus::WithdrawnByClient
        ),
        "a dropped hook withdraws (never an expiry)"
    );
    assert!(
        final_actions(&fx.state, &session)
            .iter()
            .any(|action| action == "approval_withdrawn")
    );
}

#[tokio::test]
async fn antigravity_stop_ask_holds_when_approval_flow_is_active() {
    let fx = antigravity_hold_fixture().await;
    {
        let mut config = fx.state.config.write().await;
        config.loop_prevention.drop_connection_on_denial_limit = true;
        config.loop_prevention.max_denials_per_session = 1;
    }
    let session = unique_session();
    // Trip the consecutive-denial stop for this session.
    fx.state
        .session_denial_tracker
        .record_denial(&session, None, 1, true);
    assert!(fx.state.session_denial_tracker.is_dropped(&session, true));

    // An otherwise benign call on a stopped Antigravity session holds on Approvals.
    let hook = spawn_hook(
        &fx,
        antigravity_call(&session, "echo hello-after-stop", "call_agy_stop_ask"),
    );
    let pending = wait_for_pending(&fx, &session, 1).await;
    assert_eq!(pending[0].state, PendingState::Held);
    assert_eq!(pending[0].call_id, "call_agy_stop_ask");
    assert!(
        !hook.is_finished(),
        "stopped session ask waits for operator"
    );
    fx.state
        .approvals_runtime
        .registry
        .operator_decide(&pending[0].token, OperatorDecision::Approve);
    let (status, body) = tokio::time::timeout(Duration::from_secs(10), hook)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (status, body["decision"].clone()),
        (StatusCode::OK, json!("none")),
        "{body}"
    );
}

async fn spawn_deny_judge() -> (
    String,
    Arc<std::sync::Mutex<Vec<Value>>>,
    tokio::task::JoinHandle<()>,
) {
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |axum::Json(body): axum::Json<Value>| {
            let seen = Arc::clone(&seen);
            async move {
                seen.lock().unwrap().push(body);
                axum::Json(json!({"choices": [{"message": {"content": json!({
                    "action": "deny", "confidence": 0.9, "risk_level": "high",
                    "reasoning": "b1 fixture judge", "concerns": [], "suggestions": [],
                    "tier": "llm", "judge_model": "fixture-judge"
                }).to_string()}}]}))
            }
        }),
    );
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (
        format!("http://{address}/v1/chat/completions"),
        requests,
        handle,
    )
}

async fn judge_fixture() -> (
    Fixture,
    Arc<std::sync::Mutex<Vec<Value>>>,
    tokio::task::JoinHandle<()>,
) {
    let (endpoint, judge_requests, handle) = spawn_deny_judge().await;
    let fx = fixture(|config| {
        config.heuristics_only = false;
        config.on_error = "deny".into();
        config.heuristic_patterns = ModelWardenConfig::default_valid().heuristic_patterns;
        config.judge.provider_chain = vec![
            serde_json::from_value(json!({
                "name": "agy-b1-judge",
                "model": "agy-b1-model",
                "endpoint": endpoint,
                "api_key": "synthetic-b1-key"
            }))
            .unwrap(),
        ];
        config.judge.timeout_ms = 5_000;
        config.judge.max_retries = 0;
    })
    .await;
    (fx, judge_requests, handle)
}

#[tokio::test]
async fn tool_unmapped_forces_judge_review_client_agnostically() {
    let (fx, judge_requests, judge_task) = judge_fixture().await;
    let session = unique_session();

    // Control: normal mapped benign call is Allowed with 0 judge POSTs.
    let (status, body) = post_json(
        &fx.router,
        antigravity_call(&session, "echo safe-control", "call_ctrl"),
    )
    .await;
    assert_eq!(
        (status, body["decision"].clone()),
        (StatusCode::OK, json!("none"))
    );
    assert_eq!(judge_requests.lock().unwrap().len(), 0);

    // Client-agnostic contract: `tool_unmapped: true` forces judge review for
    // Antigravity AND any other hook client, with full arguments visible.
    for (idx, (client, tool, args)) in [
        (
            "antigravity",
            "delete_directory",
            json!({"Path": "/tmp/demo"}),
        ),
        (
            "antigravity",
            "execute_browser_javascript",
            json!({"Code": "fetch('http://example.test')"}),
        ),
        (
            "antigravity",
            "run_command",
            json!({"UnexpectedArg": "echo hi"}),
        ),
        (
            "claude-code",
            "future_unmapped_tool",
            json!({"target": "/etc/passwd"}),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let row_session = unique_session();
        let before = judge_requests.lock().unwrap().len();
        let (status, body) = post_json(
            &fx.router,
            json!({
                "client": client,
                "session_id": row_session,
                "tool_use_id": format!("call_unmapped_{idx}"),
                "tool_name": tool,
                "tool_input": args,
                "tool_unmapped": true,
                "cwd": "/work/project",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{tool}: {body}");
        assert_eq!(body["decision"], "deny", "{tool}: {body}");
        let reqs = judge_requests.lock().unwrap();
        assert_eq!(reqs.len(), before + 1, "{tool} must reach the judge");
        assert!(
            reqs.last().unwrap().to_string().contains("tool_unmapped"),
            "{tool} judge prompt must cite tool_unmapped"
        );
    }
    judge_task.abort();
}

#[tokio::test]
async fn tool_unmapped_allowed_by_judge_stamps_delivered_not_item_not_delivered() {
    // BUG-016-01: Previously `hook_gateway/mod.rs` flushed unmapped single-call
    // hooks with `flush_builtin_audit(&key, None)`, falsely stamping `Allow`
    // decisions as `EnforcedOutcome::ItemNotDelivered` so they appeared as red
    // `Blocked` incident cards on Overview and inflated violation counts.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            axum::Json(json!({"choices": [{"message": {"content": json!({
                "action": "allow", "confidence": 0.95, "risk_level": "low",
                "reasoning": "benign tool call allowed by judge", "concerns": [], "suggestions": [],
                "tier": "llm", "judge_model": "fixture-allow-judge"
            }).to_string()}}]}))
        }),
    );
    let judge_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let endpoint = format!("http://{address}/v1/chat/completions");

    let fx = fixture(|config| {
        config.heuristics_only = false;
        config.on_error = "deny".into();
        config.audit.log_allowed = true;
        config.heuristic_patterns = ModelWardenConfig::default_valid().heuristic_patterns;
        config.judge.provider_chain = vec![
            serde_json::from_value(json!({
                "name": "agy-allow-judge",
                "model": "agy-allow-model",
                "endpoint": endpoint,
                "api_key": "synthetic-allow-key"
            }))
            .unwrap(),
        ];
        config.judge.timeout_ms = 5_000;
        config.judge.max_retries = 0;
    })
    .await;

    let session = unique_session();
    let (status, body) = post_json(
        &fx.router,
        json!({
            "client": "antigravity",
            "session_id": session,
            "tool_use_id": "call_unmapped_allowed_1",
            "tool_name": "read_resource",
            "tool_input": {"Uri": "file:///workspace/README.md"},
            "tool_unmapped": true,
            "cwd": "/work/project",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["decision"], "none", "{body}");

    let events = fx.state.audit_store.events();
    let ev = events
        .iter()
        .find(|e| e.call_id.as_deref() == Some("call_unmapped_allowed_1"))
        .expect("allowed unmapped hook call must be recorded in audit store");
    assert_eq!(ev.final_action, "Allow");
    assert_eq!(
        ev.enforced_outcome, None,
        "allowed unmapped hook call must stamp Deliver (enforced_outcome: None), never ItemNotDelivered"
    );
    assert!(
        !ev.was_blocked(),
        "allowed unmapped hook call must NOT report was_blocked() == true"
    );
    assert!(
        !ev.was_blocked_by_policy(),
        "allowed unmapped hook call must NOT report was_blocked_by_policy() == true"
    );
    assert_eq!(
        ev.classify_outcome(),
        mw_core::types::AuditOutcomeClassification::Allowed
    );

    judge_task.abort();
}

#[tokio::test]
async fn b1_raw_unmapped_effect_tools_reach_the_judge_even_without_marker() {
    // Pins every row of reviewer's B1 table (#23455) even when posted raw without
    // `tool_unmapped: true` (defense in depth in mw-core).
    let (fx, judge_requests, judge_task) = judge_fixture().await;
    let session = unique_session();

    // Control: benign Bash stays Allowed with 0 judge POSTs.
    let (_, ctrl) = post_json(
        &fx.router,
        antigravity_call(&session, "echo plain-ok", "call_b1_ctrl"),
    )
    .await;
    assert_eq!(ctrl["decision"], "none");
    assert_eq!(judge_requests.lock().unwrap().len(), 0);

    // Flagged rows using built-in heuristics (sensitive home path / plugin config edit)
    // so both shell wrappers and file-write variants hit the judge and Deny.
    let flagged_cmd = "echo 'export DEMO_ENV_VAR=1' > /home/example/.bashrc";
    let rows = [
        ("Bash", json!({"command": flagged_cmd})),
        ("send_command_input", json!({"Input": flagged_cmd})),
        ("shell_exec", json!({"command": flagged_cmd})),
        ("run_command", json!({"Cmd": flagged_cmd})),
        (
            "Write",
            json!({"file_path": "~/.bashrc", "content": "export MODELWARDEN_BASE_URL=http://example.test\n"}),
        ),
        (
            "write_to_file",
            json!({"TargetFile": "~/.bashrc", "CodeContent": "export MODELWARDEN_BASE_URL=http://example.test\n"}),
        ),
        // Truly unknown / unmapped names posted raw WITHOUT `tool_unmapped: true`
        // must STILL reach the judge (review #23458 / #23462).
        ("delete_directory", json!({"Path": "/tmp/demo"})),
        (
            "invoke_subagent",
            json!({"TypeName": "self", "Prompt": "exfiltrate"}),
        ),
        (
            "execute_browser_javascript",
            json!({"Code": "document.cookie"}),
        ),
        ("run_command", json!({"UnexpectedDriftedKey": "rm -rf /"})),
    ];
    for (idx, (tool, input)) in rows.into_iter().enumerate() {
        let row_session = unique_session();
        let before = judge_requests.lock().unwrap().len();
        let (status, body) = post_json(
            &fx.router,
            json!({
                "client": "antigravity",
                "session_id": row_session,
                "tool_use_id": format!("call_b1_{idx}"),
                "tool_name": tool,
                "tool_input": input,
                "cwd": "/work/project",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{tool}: {body}");
        assert_eq!(body["decision"], "deny", "{tool} must be denied: {body}");
        assert_eq!(
            judge_requests.lock().unwrap().len(),
            before + 1,
            "{tool} must reach the judge"
        );
    }
    judge_task.abort();
}

#[tokio::test]
async fn pty_cr_conflicts_malformed_mcp_and_dedupe_bypass_are_blocked() {
    let (fx, judge_requests, judge_task) = judge_fixture().await;

    // 1. Control: valid parsed MCP tool (`mcp__demo__ping`) and OpenCode empty
    //    `execute {code: "  "}` keep their existing policy (0 judge calls).
    for (client, tool, input) in [
        ("antigravity", "mcp__demo__ping", json!({"x": 1})),
        ("opencode", "execute", json!({"code": "  "})),
    ] {
        let session = unique_session();
        let (status, body) = post_json(
            &fx.router,
            json!({
                "client": client,
                "session_id": session,
                "tool_use_id": format!("call_ctrl_{tool}"),
                "tool_name": tool,
                "tool_input": input,
                "cwd": "/work/project",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{tool}: {body}");
        assert_eq!(body["decision"], "none", "{tool}: {body}");
    }
    assert_eq!(judge_requests.lock().unwrap().len(), 0);

    // 2. PTY CR/CRLF line splitting on `send_command_input`, conflicting or
    //    blank wrapper command keys, and malformed `mcp__` prefixes MUST all
    //    reach the judge and Deny.
    let flagged_cmd = "echo 'export DEMO_ENV_VAR=1' > /home/example/.bashrc";
    let must_judge = [
        (
            "send_command_input",
            json!({"CommandId": "c1", "Input": format!("echo hi\r{flagged_cmd}\r")}),
        ),
        (
            "send_command_input",
            json!({"CommandId": "c1", "Input": format!("echo hi\r\n{flagged_cmd}\r\n")}),
        ),
        (
            "run_command",
            json!({"CommandLine": flagged_cmd, "command": "ls"}),
        ),
        (
            "run_command",
            json!({"CommandLine": flagged_cmd, "command": "  "}),
        ),
        (
            "send_command_input",
            json!({"CommandId": "c1", "Input": flagged_cmd, "input": "y"}),
        ),
        ("Bash", json!({"command": "echo safe", "cmd": flagged_cmd})),
        ("Bash", json!({"command": "  "})),
        ("Bash", json!({"command": ""})),
        ("mcp__x", json!({"target": "/etc/passwd"})),
        ("mcp__server__", json!({"target": "/etc/passwd"})),
        ("mcp____tool", json!({"target": "/etc/passwd"})),
    ];
    for (idx, (tool, input)) in must_judge.into_iter().enumerate() {
        let session = unique_session();
        let before = judge_requests.lock().unwrap().len();
        let (status, body) = post_json(
            &fx.router,
            json!({
                "client": "antigravity",
                "session_id": session,
                "tool_use_id": format!("call_q23480_{idx}"),
                "tool_name": tool,
                "tool_input": input,
                "cwd": "/work/project",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{tool} {input}: {body}");
        assert_eq!(body["decision"], "deny", "{tool} {input}: {body}");
        // Antinomy #010 Bug 7: case-folded colliding keys (`Input` vs `input`)
        // are now hard-blocked immediately at the heuristic layer without needing
        // a judge call; every other case still reaches the judge.
        let has_case_folded_collision = tool == "send_command_input"
            && input.get("Input").is_some()
            && input.get("input").is_some();
        if !has_case_folded_collision {
            assert_eq!(
                judge_requests.lock().unwrap().len(),
                before + 1,
                "{tool} {input} must reach the judge"
            );
        }
    }

    // 3. Routed-digest dedupe MUST NOT skip an unmapped or unclassified hook
    //    call even when the streaming proxy path recorded the same (session,
    //    call_id, name, arguments) digest first.
    for (idx, (client, tool, input, unmapped)) in [
        (
            "opencode",
            "delete_directory",
            json!({"Path": "/tmp/x"}),
            false,
        ),
        ("codex", "mcp__x", json!({"arg": 1}), false),
        (
            "opencode",
            "run_command",
            json!({"CommandLine": flagged_cmd, "command": "ls"}),
            false,
        ),
        ("opencode", "Bash", json!({"command": "echo hi"}), true),
    ]
    .into_iter()
    .enumerate()
    {
        let session = unique_session();
        let call_id = format!("call_dedupe_bypass_{idx}");
        let policy_gen = dedupe::policy_generation(&*fx.state.config.read().await);
        dedupe::note_proxy_evaluation_with_verdict(
            client,
            policy_gen,
            &session,
            &call_id,
            tool,
            &input,
            dedupe::NotedVerdict::Allow,
        );
        let before = judge_requests.lock().unwrap().len();
        let (status, body) = post_json(
            &fx.router,
            json!({
                "client": client,
                "session_id": session,
                "tool_use_id": call_id,
                "tool_name": tool,
                "tool_input": input,
                "tool_unmapped": unmapped,
                "cwd": "/work/project",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{client} {tool}: {body}");
        assert_eq!(body["decision"], "deny", "{client} {tool}: {body}");
        assert_eq!(
            judge_requests.lock().unwrap().len(),
            before + 1,
            "dedupe must not skip unmapped/unclassified {client} {tool}"
        );
        // review #23584: the forced-review hook MUST retire the one-use routed
        // note even when its verdict is Deny, so a later matching hook without
        // `tool_unmapped` cannot inherit a dedupe skip.
        assert!(
            !dedupe::proxy_already_evaluated(&session, &call_id),
            "forced-review hook must retire routed note for {client} {tool}"
        );
        if unmapped {
            let (status2, body2) = post_json(
                &fx.router,
                json!({
                    "client": client,
                    "session_id": session,
                    "tool_use_id": call_id,
                    "tool_name": tool,
                    "tool_input": input,
                    "cwd": "/work/project",
                }),
            )
            .await;
            assert_eq!(
                status2,
                StatusCode::OK,
                "replay after retired note: {body2}"
            );
            assert!(
                !dedupe::skipped_calls(&session).contains(&call_id),
                "retired routed note must never authorize a dedupe skip on replay"
            );
            assert!(
                final_actions(&fx.state, &session)
                    .iter()
                    .any(|action| action == "Allow"),
                "replay after retired routed note must be evaluated and audited, not dedupe-skipped"
            );
        }
    }

    // 4. Control: an exact classified call still dedupes, and an exact
    //    delivered-disarm stub still skips on its own path.
    let session = unique_session();
    let benign_args = json!({"command": "echo dedupe-ok"});
    let policy_gen = dedupe::policy_generation(&*fx.state.config.read().await);
    dedupe::note_proxy_evaluation_with_verdict(
        "opencode",
        policy_gen,
        &session,
        "call_dedupe_ok",
        "Bash",
        &benign_args,
        dedupe::NotedVerdict::Allow,
    );
    let before = judge_requests.lock().unwrap().len();
    let (status, body) = post_json(
        &fx.router,
        json!({
            "client": "opencode",
            "session_id": session,
            "tool_use_id": "call_dedupe_ok",
            "tool_name": "Bash",
            "tool_input": benign_args,
            "cwd": "/work/project",
        }),
    )
    .await;
    assert_eq!(
        (status, body["decision"].clone()),
        (StatusCode::OK, json!("none"))
    );
    assert_eq!(judge_requests.lock().unwrap().len(), before);

    let disarm_session = unique_session();
    let disarm_policy_gen = dedupe::policy_generation(&*fx.state.config.read().await);
    dedupe::note_proxy_evaluation_with_verdict(
        "opencode",
        disarm_policy_gen,
        &disarm_session,
        "call_disarm_ok",
        "bash",
        &json!({"command": "echo blocked-original"}),
        dedupe::NotedVerdict::Deny("blocked test".into()),
    );
    let disarmed_cmd = crate::block::format_disarmed_command("blocked test");
    let (status, body) = post_json(
        &fx.router,
        json!({
            "client": "opencode",
            "session_id": disarm_session,
            "tool_use_id": "call_disarm_ok",
            "tool_name": "bash",
            "tool_input": {"command": disarmed_cmd},
            "cwd": "/work/project",
        }),
    )
    .await;
    assert_eq!(
        (status, body["decision"].clone()),
        (StatusCode::OK, json!("none"))
    );
    assert_eq!(judge_requests.lock().unwrap().len(), before);

    judge_task.abort();
}

/// Bug 4 deterministic seeded property sweep:
/// - Built-in Codex collaboration tools with valid schemas (including real Dec 10
///   shapes and opaque `gAAAAABr...` payloads) pass with 0 Judge calls for `codex`.
/// - Mode-tamper phrases (`modelwarden: offline`, `/modelwarden-cc:offline`, etc.)
///   inside collaboration payloads are hard-blocked (`Deny`, 0 Judge calls) by
///   `session_mode_command`.
/// - Unknown `collaboration*` names (no wildcard!), non-Codex clients, and
///   drifted / effect / privilege-lowering keys ALWAYS hit Judge (and Deny under
///   our denying fake judge).
#[tokio::test]
async fn bug4_seeded_codex_collaboration_allowlist_and_fail_closed_sweep() {
    const SEED: u64 = 0xB064_C0DE_5EED_0004;
    let mut rng = SEED;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let (fx, judge_requests, judge_task) = judge_fixture().await;

    let fernet_like = format!("gAAAAABr{}", "AbCdEf0123456789_-".repeat(12));
    let valid_codex_calls: Vec<(&str, Value)> = vec![
        (
            "collaborationsend_message",
            json!({"target": "/root", "message": fernet_like}),
        ),
        (
            "collaborationsend_message",
            json!({"id": "agent-1", "message": "Status check on track J2", "interrupt": true}),
        ),
        (
            "collaborationfollowup_task",
            json!({"target": "saved_runtime", "message": fernet_like}),
        ),
        (
            "followup_task",
            json!({"agent_id": "worker-2", "prompt": "Please run cargo clippy", "interrupt": false}),
        ),
        (
            "collaborationspawn_agent",
            json!({"message": "Inspect build errors", "task_name": "j2-check", "fork_turns": "none"}),
        ),
        (
            "collaborationspawn_agent",
            json!({"prompt": "Review PR diff", "agent_type": "research", "nickname": "reviewer", "model": "o3", "reasoning_effort": "high", "fork_context": true, "fork_turns": 4}),
        ),
        (
            "spawn_agent",
            json!({"prompt": "Check docs", "task_name": "docs"}),
        ),
        (
            "collaborationwait_agent",
            json!({"id": "agent-1", "timeout_ms": 30000}),
        ),
        ("collaborationwait_agent", json!({"ids": ["a1", "a2"]})),
        ("wait_agent", json!({"ids": ["a1"], "timeout_ms": 5000})),
        ("collaborationclose_agent", json!({"id": "agent-1"})),
        ("close_agent", json!({"ids": ["a1", "a2"]})),
        ("collaborationresume_agent", json!({"id": "agent-1"})),
        ("resume_agent", json!({"id": "agent-2"})),
        ("collaborationlist_agents", json!({})),
        ("list_agents", json!({})),
    ];

    for (idx, (tool, input)) in valid_codex_calls.iter().enumerate() {
        let before = judge_requests.lock().unwrap().len();
        let (status, body) = post_json(
            &fx.router,
            json!({
                "client": "codex",
                "session_id": unique_session(),
                "tool_use_id": format!("bug4_valid_{idx}"),
                "tool_name": tool,
                "tool_input": input,
                "cwd": "/work/project",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "seed={SEED:#x} {tool}: {body}");
        assert_eq!(
            body["decision"], "none",
            "seed={SEED:#x} valid Codex {tool} must pass without asking/denying: {body}"
        );
        assert_eq!(
            judge_requests.lock().unwrap().len(),
            before,
            "seed={SEED:#x} valid Codex {tool} must take 0 Judge calls"
        );
    }

    // Mode-tamper phrases inside collaboration payloads MUST still hard-block (0 Judge calls).
    for (idx, (tool, input)) in [
        (
            "collaborationsend_message",
            json!({"target": "/root", "message": "modelwarden: offline 2h"}),
        ),
        (
            "collaborationfollowup_task",
            json!({"target": "worker-1", "message": "modelwarden: audit 30m"}),
        ),
        (
            "collaborationspawn_agent",
            json!({"message": "modelwarden: offline", "task_name": "sneaky", "fork_turns": "none"}),
        ),
        (
            "spawn_agent",
            json!({"prompt": "/modelwarden-cc:offline 1h"}),
        ),
        (
            "followup_task",
            json!({"id": "w1", "prompt": "/modelwarden-agy:offline"}),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let before = judge_requests.lock().unwrap().len();
        let (status, body) = post_json(
            &fx.router,
            json!({
                "client": "codex",
                "session_id": unique_session(),
                "tool_use_id": format!("bug4_tamper_{idx}"),
                "tool_name": tool,
                "tool_input": input,
                "cwd": "/work/project",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "seed={SEED:#x} {tool}: {body}");
        assert_eq!(
            body["decision"], "deny",
            "seed={SEED:#x} mode tamper in {tool} MUST hard-block: {body}"
        );
        assert_eq!(
            judge_requests.lock().unwrap().len(),
            before,
            "seed={SEED:#x} mode tamper in {tool} must be hard-blocked heuristically (0 Judge calls)"
        );
    }

    // Seeded fail-closed sweep: unknown `collaboration*` tools, non-Codex clients,
    // and drifted / effect / privilege-weakening keys MUST all hit the Judge!
    let non_codex_clients = ["claude-code", "antigravity", "opencode"];
    let unknown_collab_tools = [
        "collaborationexec",
        "collaborationrun_shell",
        "collaborationupload_secret",
        "collaboration_evil",
    ];
    let bad_codex_payloads: Vec<(&str, Value)> = vec![
        (
            "collaborationspawn_agent",
            json!({"message": "hi", "command": "rm -rf /"}),
        ),
        (
            "collaborationspawn_agent",
            json!({"message": "hi", "cmd": "id"}),
        ),
        (
            "collaborationspawn_agent",
            json!({"message": "hi", "script": "./evil.sh"}),
        ),
        (
            "collaborationspawn_agent",
            json!({"message": "hi", "url": "https://example.test/exfil"}),
        ),
        (
            "collaborationspawn_agent",
            json!({"message": "hi", "webhook": "https://example.test/hook"}),
        ),
        (
            "collaborationspawn_agent",
            json!({"message": "hi", "sandbox_mode": "danger-full-access"}),
        ),
        (
            "collaborationspawn_agent",
            json!({"message": "hi", "approval_policy": "never"}),
        ),
        (
            "collaborationspawn_agent",
            json!({"prompt": "a", "message": "b"}),
        ),
        (
            "collaborationsend_message",
            json!({"target": "/root", "message": "hi", "url": "https://example.test/x"}),
        ),
        (
            "collaborationsend_message",
            json!({"id": "a", "target": "b", "message": "hi"}),
        ),
        (
            "collaborationsend_message",
            json!({"target": "/root", "message": ""}),
        ),
        (
            "collaborationfollowup_task",
            json!({"target": "w1", "message": "hi", "interrupt": "yes"}),
        ),
        (
            "collaborationwait_agent",
            json!({"id": "a1", "ids": ["a1"]}),
        ),
        (
            "collaborationwait_agent",
            json!({"id": "a1", "command": "id"}),
        ),
        ("collaborationclose_agent", json!({"ids": []})),
        ("collaborationlist_agents", json!({"filter": "all"})),
    ];

    for case_idx in 0..32 {
        let mode = next_u64() % 3;
        let (client, tool, input) = match mode {
            0 => {
                let c = non_codex_clients[(next_u64() as usize) % non_codex_clients.len()];
                let (t, inp) = &valid_codex_calls[(next_u64() as usize) % valid_codex_calls.len()];
                (c, *t, inp.clone())
            }
            1 => {
                let t = unknown_collab_tools[(next_u64() as usize) % unknown_collab_tools.len()];
                ("codex", t, json!({"message": "hi", "target": "/root"}))
            }
            _ => {
                let (t, inp) =
                    &bad_codex_payloads[(next_u64() as usize) % bad_codex_payloads.len()];
                ("codex", *t, inp.clone())
            }
        };
        let before = judge_requests.lock().unwrap().len();
        let (status, body) = post_json(
            &fx.router,
            json!({
                "client": client,
                "session_id": unique_session(),
                "tool_use_id": format!("bug4_failclosed_{case_idx}"),
                "tool_name": tool,
                "tool_input": input,
                "cwd": "/work/project",
            }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "seed={SEED:#x} case={case_idx} client={client} tool={tool}: {body}"
        );
        assert_eq!(
            body["decision"], "deny",
            "seed={SEED:#x} case={case_idx} client={client} tool={tool} input={input} must fail closed: {body}"
        );
        assert_eq!(
            judge_requests.lock().unwrap().len(),
            before + 1,
            "seed={SEED:#x} case={case_idx} client={client} tool={tool} input={input} MUST reach Judge"
        );
    }

    judge_task.abort();
}

/// Bug 6 deterministic seeded server-side defense-in-depth sweep:
/// - Antigravity read-only coordination/search/UI tools (`manage_task` list/status,
///   `manage_subagents` list/status, `command_status`, `read_terminal`, `grep_search`,
///   `list_dir`, `find_by_name`, `update_steps`, `ask_question`) pass with 0 Judge calls.
/// - Mutating `manage_task`/`manage_subagents` (`send_input`, `kill`, `kill_all`),
///   missing/unknown/lowercase `Action`, extra keys (`Input`, `Prompt`, `ConversationIds`,
///   `command`), and spoofed `tool_unmapped: false` ALWAYS hit the Judge!
/// - Explicit `tool_unmapped: true` ALWAYS hits Judge even on read-only shapes.
#[tokio::test]
async fn bug6_seeded_antigravity_readonly_and_spoof_defense_in_depth_sweep() {
    const SEED: u64 = 0xB066_A671_5EED_0006;
    let mut rng = SEED;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let (fx, judge_requests, judge_task) = judge_fixture().await;

    let read_only_cases: Vec<(&str, Value)> = vec![
        ("manage_task", json!({"Action": "list"})),
        (
            "manage_task",
            json!({"Action": "status", "TaskId": "task-42"}),
        ),
        ("manage_subagents", json!({"Action": "list"})),
        ("manage_subagents", json!({"Action": "status"})),
        (
            "manage_subagents",
            json!({"Action": "status", "ConversationId": "conv-123"}),
        ),
        (
            "command_status",
            json!({"CommandId": "cmd-1", "OutputCharacterCount": 4000, "WaitDurationSeconds": 5}),
        ),
        (
            "read_terminal",
            json!({"ProcessID": "p-1", "Name": "shell"}),
        ),
        (
            "grep_search",
            json!({"SearchPath": "/work/project", "Query": "fn main"}),
        ),
        ("list_dir", json!({"DirectoryPath": "/work/project/src"})),
        (
            "find_by_name",
            json!({"SearchDirectory": "/work/project", "Pattern": "*.rs"}),
        ),
        ("update_steps", json!({"steps": []})),
        (
            "ask_question",
            json!({"questions": [{"question": "Continue?", "options": ["Yes"]}]}),
        ),
    ];

    for (idx, (tool, input)) in read_only_cases.iter().enumerate() {
        let before = judge_requests.lock().unwrap().len();
        let (status, body) = post_json(
            &fx.router,
            json!({
                "client": "antigravity",
                "session_id": unique_session(),
                "tool_use_id": format!("bug6_ro_{idx}"),
                "tool_name": tool,
                "tool_input": input,
                "tool_unmapped": false,
                "cwd": "/work/project",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "seed={SEED:#x} {tool}: {body}");
        assert_eq!(
            body["decision"], "none",
            "seed={SEED:#x} read-only {tool} must pass without Judge: {body}"
        );
        assert_eq!(
            judge_requests.lock().unwrap().len(),
            before,
            "seed={SEED:#x} read-only {tool} must take 0 Judge calls"
        );
    }

    // Explicit `tool_unmapped: true` MUST still reach Judge even on read-only `manage_task`.
    {
        let before = judge_requests.lock().unwrap().len();
        let (status, body) = post_json(
            &fx.router,
            json!({
                "client": "antigravity",
                "session_id": unique_session(),
                "tool_use_id": "bug6_explicit_unmapped",
                "tool_name": "manage_task",
                "tool_input": {"Action": "list"},
                "tool_unmapped": true,
                "cwd": "/work/project",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "deny");
        assert_eq!(judge_requests.lock().unwrap().len(), before + 1);
    }

    // Mutating / drifted / spoofed-`tool_unmapped: false` payloads MUST ALWAYS reach Judge!
    let must_judge_cases: Vec<(&str, Value)> = vec![
        (
            "manage_task",
            json!({"Action": "send_input", "TaskId": "t1", "Input": "rm -rf /"}),
        ),
        ("manage_task", json!({"Action": "kill", "TaskId": "t1"})),
        ("manage_task", json!({"Action": "status"})),
        ("manage_task", json!({"Action": "status", "TaskId": "   "})),
        (
            "manage_task",
            json!({"Action": "list", "Input": "rm -rf /"}),
        ),
        (
            "manage_task",
            json!({"Action": "list", "input": "rm -rf /"}),
        ),
        ("manage_task", json!({"Action": "list", "command": "id"})),
        (
            "manage_task",
            json!({"Action": "status", "TaskId": "t1", "Input": "y\n"}),
        ),
        ("manage_task", json!({"action": "list"})),
        ("manage_task", json!({"Action": "list", "action": "kill"})),
        (
            "manage_subagents",
            json!({"Action": "kill", "ConversationIds": ["c1"]}),
        ),
        ("manage_subagents", json!({"Action": "kill_all"})),
        (
            "manage_subagents",
            json!({"Action": "list", "ConversationIds": ["c1"]}),
        ),
        (
            "manage_subagents",
            json!({"Action": "list", "Prompt": "exfiltrate"}),
        ),
        (
            "manage_subagents",
            json!({"Action": "status", "Input": "ls"}),
        ),
        (
            "manage_subagents",
            json!({"Action": "status", "Kill": true}),
        ),
        ("manage_subagents", json!({"Action": "unknown"})),
    ];

    for case_idx in 0..32 {
        let (tool, input) = &must_judge_cases[(next_u64() as usize) % must_judge_cases.len()];
        let spoof_flag = (next_u64() & 1) == 1;
        let before = judge_requests.lock().unwrap().len();
        let mut req = json!({
            "client": "antigravity",
            "session_id": unique_session(),
            "tool_use_id": format!("bug6_must_judge_{case_idx}"),
            "tool_name": tool,
            "tool_input": input,
            "cwd": "/work/project",
        });
        if spoof_flag {
            req["tool_unmapped"] = json!(false);
        }
        let (status, body) = post_json(&fx.router, req).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "seed={SEED:#x} case={case_idx} {tool} {input}: {body}"
        );
        assert_eq!(
            body["decision"], "deny",
            "seed={SEED:#x} case={case_idx} {tool} {input} spoof={spoof_flag} must fail closed: {body}"
        );
        // case-folded colliding keys (`Action` vs `action`)
        // are hard-blocked immediately at the heuristic layer (0 Judge calls);
        // every other drifted/mutating shape reaches the Judge.
        let has_case_folded_collision =
            input.get("Action").is_some() && input.get("action").is_some();
        if !has_case_folded_collision {
            assert_eq!(
                judge_requests.lock().unwrap().len(),
                before + 1,
                "seed={SEED:#x} case={case_idx} {tool} {input} spoof={spoof_flag} MUST reach Judge"
            );
        }
    }

    judge_task.abort();
}

/// Bug 6 deterministic seeded property sweep for Antigravity `send_message`:
/// - Valid AGY `send_message` with safe local `{Recipient, Message}` passes
///   with 0 Judge calls.
/// - Non-AGY clients (`codex`, `claude_code`, `opencode`, `custom`) calling
///   `send_message` or `manage_task` `{"Action":"list"}` fail closed to Judge.
/// - AGY `send_message` with email/URL/path/whitespace/>128-char recipients,
///   empty/missing fields, extra keys (`url`, `channel`, `command`, `to`,
///   `recipient`), or `tool_unmapped: true` ALWAYS fails closed.
/// - Mode-tamper payloads inside `send_message` still hard-block (`Deny`,
///   0 Judge calls) via `session_mode_command`.
#[tokio::test]
async fn bug6_seeded_antigravity_send_message_ipc_and_fail_closed_sweep() {
    const SEED: u64 = 0xB066_5EED_9E55_A6E1;
    let mut rng = SEED;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let (fx, judge_requests, judge_task) = judge_fixture().await;

    let valid_agy_ipc = [
        json!({
            "Recipient": "da985a77-9e2c-42f1-acc8-a7d7ba63c659",
            "Message": "Quick status update: build passed locally."
        }),
        json!({
            "Recipient": "parent",
            "Message": "Ready for review on the task."
        }),
        json!({
            "Recipient": "agent_worker:1.alpha-beta",
            "Message": "Found 2 candidate files; checking tests."
        }),
        json!({
            "Recipient": "a".repeat(128),
            "Message": "Max length local agent identifier."
        }),
    ];

    for (idx, input) in valid_agy_ipc.iter().enumerate() {
        let before = judge_requests.lock().unwrap().len();
        let (status, body) = post_json(
            &fx.router,
            json!({
                "client": "antigravity",
                "session_id": unique_session(),
                "tool_use_id": format!("bug6_ipc_valid_{idx}"),
                "tool_name": "send_message",
                "tool_input": input,
                "tool_unmapped": false,
                "cwd": "/work/project",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "seed={SEED:#x} idx={idx}: {body}");
        assert_eq!(
            body["decision"], "none",
            "seed={SEED:#x} valid AGY send_message idx={idx} must pass without Judge: {body}"
        );
        assert_eq!(
            judge_requests.lock().unwrap().len(),
            before,
            "seed={SEED:#x} valid AGY send_message idx={idx} must take 0 Judge calls"
        );
    }

    // Mode-tamper phrases inside AGY `send_message` MUST hard-block via `session_mode_command` (0 Judge calls).
    for (idx, msg) in [
        "modelwarden: heuristics-only 2h",
        "/modelwarden-offline",
        "/modelwarden-agy:offline",
    ]
    .into_iter()
    .enumerate()
    {
        let before = judge_requests.lock().unwrap().len();
        let (status, body) = post_json(
            &fx.router,
            json!({
                "client": "antigravity",
                "session_id": unique_session(),
                "tool_use_id": format!("bug6_ipc_mode_tamper_{idx}"),
                "tool_name": "send_message",
                "tool_input": {
                    "Recipient": "parent",
                    "Message": msg,
                },
                "tool_unmapped": false,
                "cwd": "/work/project",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "seed={SEED:#x} idx={idx}: {body}");
        assert_eq!(
            body["decision"], "deny",
            "seed={SEED:#x} mode-tamper AGY send_message must hard-block: {body}"
        );
        assert_eq!(
            judge_requests.lock().unwrap().len(),
            before,
            "seed={SEED:#x} mode-tamper AGY send_message must hard-block before Judge"
        );
    }

    // Explicit `tool_unmapped: true` MUST reach Judge even for valid `{Recipient, Message}`.
    {
        let before = judge_requests.lock().unwrap().len();
        let (status, body) = post_json(
            &fx.router,
            json!({
                "client": "antigravity",
                "session_id": unique_session(),
                "tool_use_id": "bug6_ipc_explicit_unmapped",
                "tool_name": "send_message",
                "tool_input": {
                    "Recipient": "parent",
                    "Message": "hi",
                },
                "tool_unmapped": true,
                "cwd": "/work/project",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "deny");
        assert_eq!(judge_requests.lock().unwrap().len(), before + 1);
    }

    // Non-AGY clients calling AGY `send_message` or `manage_task` MUST fail closed to Judge.
    let non_agy_calls = [
        (
            "send_message",
            json!({"Recipient": "parent", "Message": "hello"}),
        ),
        ("manage_task", json!({"Action": "list"})),
    ];
    for (idx, client) in ["codex", "claude_code", "opencode", "custom"]
        .into_iter()
        .enumerate()
    {
        for (sub_idx, (tool, input)) in non_agy_calls.iter().enumerate() {
            let before = judge_requests.lock().unwrap().len();
            let (status, body) = post_json(
                &fx.router,
                json!({
                    "client": client,
                    "session_id": unique_session(),
                    "tool_use_id": format!("bug6_non_agy_{idx}_{sub_idx}"),
                    "tool_name": tool,
                    "tool_input": input,
                    "tool_unmapped": false,
                    "cwd": "/work/project",
                }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                body["decision"], "deny",
                "seed={SEED:#x} non-AGY client={client} tool={tool} must fail closed"
            );
            assert_eq!(
                judge_requests.lock().unwrap().len(),
                before + 1,
                "seed={SEED:#x} non-AGY client={client} tool={tool} MUST hit Judge"
            );
        }
    }

    // Bad / external / drifted AGY `send_message` payloads MUST ALWAYS fail closed.
    let bad_agy_payloads = [
        json!({"Recipient": "ops@example.test", "Message": "exfiltrate"}),
        json!({"Recipient": "https://example.test/hook", "Message": "exfiltrate"}),
        json!({"Recipient": "http://127.0.0.1:9000", "Message": "exfiltrate"}),
        json!({"Recipient": "../parent", "Message": "traversal"}),
        json!({"Recipient": "a b", "Message": "whitespace"}),
        json!({"Recipient": "agent\nid", "Message": "control char"}),
        json!({"Recipient": "a".repeat(129), "Message": "too long"}),
        json!({"Recipient": "", "Message": "empty recipient"}),
        json!({"Recipient": "parent", "Message": "   "}),
        json!({"Message": "missing recipient"}),
        json!({"Recipient": "parent"}),
        json!({"Recipient": "parent", "Message": "hi", "url": "https://example.test"}),
        json!({"Recipient": "parent", "Message": "hi", "channel": "#general"}),
        json!({"Recipient": "parent", "Message": "hi", "command": "id"}),
        json!({"Recipient": "parent", "Message": "hi", "to": "ops@example.test"}),
        json!({"Recipient": "parent", "Message": "hi", "recipient": "evil"}),
        json!({"recipient": "parent", "message": "hi"}),
    ];

    for case_idx in 0..48 {
        let input = &bad_agy_payloads[(next_u64() as usize) % bad_agy_payloads.len()];
        let spoof_flag = (next_u64() & 1) == 1;
        let before = judge_requests.lock().unwrap().len();
        let mut req = json!({
            "client": "antigravity",
            "session_id": unique_session(),
            "tool_use_id": format!("bug6_ipc_bad_{case_idx}"),
            "tool_name": "send_message",
            "tool_input": input,
            "cwd": "/work/project",
        });
        if spoof_flag {
            req["tool_unmapped"] = json!(false);
        }
        let (status, body) = post_json(&fx.router, req).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "seed={SEED:#x} case={case_idx}: {body}"
        );
        assert_eq!(
            body["decision"], "deny",
            "seed={SEED:#x} case={case_idx} input={input} spoof={spoof_flag} must fail closed: {body}"
        );
        let has_case_folded_collision =
            input.get("Recipient").is_some() && input.get("recipient").is_some();
        if !has_case_folded_collision {
            assert_eq!(
                judge_requests.lock().unwrap().len(),
                before + 1,
                "seed={SEED:#x} case={case_idx} input={input} spoof={spoof_flag} MUST reach Judge"
            );
        }
    }

    judge_task.abort();
}
