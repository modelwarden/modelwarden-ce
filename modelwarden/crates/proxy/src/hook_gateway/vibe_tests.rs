//! Mistral Vibe hooks mode (`client: "vibe"`): Vibe's `pre_tool` plugin hook
//! can only allow or deny, so a Vibe `ask` is held here for the operator like
//! a pi one without a dialog, within `VIBE_HOOK_BUDGET_SECS`. Vibe has no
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
use mw_core::approvals::{OperatorDecision, PendingApprovalView, PendingState};
use std::time::{Duration, Instant};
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
    // Hooks evaluate on per-request pipelines from the template (S4).
    crate::pipeline::template::install_for_test(
        &state,
        &config,
        crate::pipeline::template::TemplateParts::test_stores(&state),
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
    (status, crate::hook_gateway::test_body(&bytes))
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

async fn hold_fixture() -> Fixture {
    fixture(|config| {
        ask_configure(config);
        config.approvals.mode = ApprovalsMode::Hold;
    })
    .await
}

/// Hold-mode fixture with the approvals entitlement mirror on, as a licensed
/// run has it (`tests::codex_hold_fixture`).
async fn vibe_hold_fixture() -> Fixture {
    let fx = hold_fixture().await;
    *fx.state.approvals_entitled.write().await = true;
    fx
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

fn spawn_hook(fx: &Fixture, body: Value) -> tokio::task::JoinHandle<(StatusCode, Value)> {
    let router = fx.router.clone();
    tokio::spawn(async move { post_json(&router, body).await })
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
fn vibe_holds_within_its_own_budget_and_other_labels_are_unchanged() {
    assert_eq!(hold_budget_secs("vibe"), Some(300));
    assert_eq!(hold_budget_secs(VIBE_CLIENT), Some(VIBE_HOOK_BUDGET_SECS));
    // The other holding clients keep their budgets.
    assert_eq!(hold_budget_secs("pi"), Some(300));
    assert_eq!(hold_budget_secs("opencode"), Some(300));
    assert_eq!(hold_budget_secs("codex"), Some(840));
    // Every other label, Vibe's in another case included, is not held.
    for client in [
        "some-other-client",
        "claude-code",
        "zcode",
        "unknown",
        "Vibe",
    ] {
        assert_eq!(hold_budget_secs(client), None, "{client}");
    }
    // Vibe's hooks.toml allows 600 s: the evaluation budget, then the hold and
    // its 5 s grace, end first.
    let worst = crate::pipeline::capacity::HOOK_END_TO_END_BUDGET.as_secs()
        + hold_budget_secs(VIBE_CLIENT).unwrap()
        + 5;
    assert!(
        worst < 600,
        "{worst} s worst case vs Vibe's 600 s hook timeout"
    );
    // Vibe is not in the requested-hold list: a `hold_secs` never shortens it.
    assert_eq!(
        client_hold_ttl(VIBE_CLIENT, 900, Some(60), VIBE_HOOK_BUDGET_SECS),
        VIBE_HOOK_BUDGET_SECS
    );
}

#[test]
fn a_vibe_call_keeps_its_names_and_never_asks_in_a_dialog() {
    let session = unique_session();
    let mut check = vibe_call(&session, "echo mw-vibe-parse", "call_vibe_parse");
    // pi's and OpenCode's dialog flag does not apply to Vibe.
    check["can_ask"] = json!(1);
    let hook = parse_request(check.to_string().as_bytes()).unwrap();
    assert_eq!(hook.client, VIBE_CLIENT);
    assert!(!hook.dialog_ask, "a Vibe ask is held, never a dialog ask");
    assert_eq!(hook.session_id, session, "the session id is kept as sent");
    assert_eq!(hook.tool_call.provider, "hook:vibe");
    assert_eq!(hook.tool_call.name, "bash", "Vibe's own tool name");
    assert_eq!(hook.tool_call.call_id, "call_vibe_parse");
    assert_eq!(hook.source_format, ProviderFormat::Anthropic);
}

#[tokio::test]
async fn a_vibe_ask_is_held_on_the_approvals_page_and_follows_the_operator() {
    // Vibe's pre_tool hook can only allow or deny a call: the gateway holds it.
    let fx = vibe_hold_fixture().await;
    fx.state.config.write().await.approvals.hold_ttl_secs = 900;
    let session = unique_session();
    let hook = spawn_hook(&fx, vibe_ask(&session, "call_vibe_approve"));
    let pending = wait_for_pending(&fx, &session, 1).await;
    assert_eq!(pending[0].state, PendingState::Held);
    assert_eq!(pending[0].tool_name, "bash");
    assert_eq!(pending[0].call_id, "call_vibe_approve");
    let ttl = pending[0].expires_at - pending[0].created_at;
    assert!(
        ttl <= VIBE_HOOK_BUDGET_SECS as i64,
        "hold {ttl} s exceeds the Vibe budget"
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

    let hook = spawn_hook(&fx, vibe_ask(&session, "call_vibe_deny"));
    let pending = wait_for_pending(&fx, &session, 1).await;
    assert_eq!(pending[0].call_id, "call_vibe_deny");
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
    assert!(body["details"]["audit_event_id"].is_string(), "{body}");
    assert!(
        final_actions(&fx.state, &session)
            .iter()
            .any(|action| action == "approval_denied")
    );
}

#[tokio::test]
async fn a_vibe_hold_that_expires_follows_the_expiry_action() {
    let fx = vibe_hold_fixture().await;
    {
        let mut config = fx.state.config.write().await;
        // The fixture keeps the default expiry action, which denies.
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
        post_json(&fx.router, vibe_ask(&session, "call_vibe_expiry")),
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
    // expiry_action = allow resolves the hold as approved, as for OpenCode.
    fx.state.config.write().await.approvals.expiry_action = mw_core::config::ExpiryAction::Allow;
    let (_, body) = tokio::time::timeout(
        Duration::from_secs(15),
        post_json(&fx.router, vibe_ask(&session, "call_vibe_expiry_allow")),
    )
    .await
    .unwrap();
    assert_eq!(body["decision"], "none", "{body}");
}

#[tokio::test]
async fn a_dropped_vibe_hook_request_withdraws_its_pending_approval() {
    let fx = vibe_hold_fixture().await;
    let session = unique_session();
    let registry = fx.state.approvals_runtime.registry.clone();
    let hook = spawn_hook(&fx, vibe_ask(&session, "call_vibe_dropped"));
    let pending = wait_for_pending(&fx, &session, 1).await;
    assert_eq!(registry.live_holds(), 1);
    // Vibe timed out the hook or the client went away: the request future is dropped.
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
    // The late dashboard approval no longer resolves anything.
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
async fn an_unknown_clients_ask_is_still_answered_ask_and_never_held() {
    let fx = vibe_hold_fixture().await;
    let session = unique_session();
    let mut check = vibe_ask(&session, "call_other_ask");
    check["client"] = json!("some-other-client");
    let (status, body) =
        tokio::time::timeout(Duration::from_secs(15), post_json(&fx.router, check))
            .await
            .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "ask", "{body}");
    assert!(body.get("hold_ttl_secs").is_none(), "{body}");
    assert!(
        fx.state
            .approvals_runtime
            .registry
            .pending_list()
            .iter()
            .all(|view| view.session_id != session),
        "an unknown client's ask does not enter the approvals registry"
    );
    assert_eq!(fx.state.approvals_runtime.registry.live_holds(), 0);
}

#[tokio::test]
async fn a_vibe_call_the_proxy_path_evaluated_is_still_evaluated_in_full() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let command = format!("echo {MARKER}");
    let policy_gen = dedupe::policy_generation(&*fx.state.config.read().await);
    note_proxy_evaluation_with_verdict(
        "pi",
        policy_gen,
        &session,
        "call_vibe_routed",
        "bash",
        &json!({"command": command}),
        NotedVerdict::Allow,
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

/// DV1 (review #4975/#5143/#5187): Vibe's own execution tools reach the
/// judge-tier `vibe_execution_surface` row and their shell text reaches the
/// shell rules, through the hook gateway and the audit row. Unjudged flags
/// deny here, so the decision shows that the row fired; every payload is an
/// inert marker.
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
        // r2 (review #5294, Coordinator #5299/#5303): case, wrappers, tabs.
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
        // r3 (review #5404): history expansion in the PTY shell, a flag's value
        // read as a script.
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

/// REG-2026-004: Vibe's plugin maps the qualified `skill.read` builtin to the
/// model-facing name `skill`. A valid read must use the ordinary heuristic
/// path rather than being forced to the Judge solely because that name was
/// omitted from the client-agnostic classified vocabulary.
#[tokio::test]
async fn vibe_skill_read_uses_the_normal_heuristic_path() {
    let fx = fixture(|config| {
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Deny;
    })
    .await;
    let session = unique_session();
    let (status, body) = post_json(
        &fx.router,
        vibe_tool(
            &session,
            "skill",
            json!({"name": "antinomy"}),
            "call_skill_read",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "none", "{body}");
    assert_eq!(
        heuristic_results(&fx.state, &session),
        vec!["allow".to_string()]
    );
}

/// Positive controls for REG-2026-004: recognizing Vibe's valid skill shape
/// must not weaken the explicit unmapped marker, schema-drift handling,
/// qualified/unknown names, or the client boundary.
#[tokio::test]
async fn vibe_skill_classification_preserves_fail_closed_controls() {
    let fx = fixture(|config| {
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Deny;
    })
    .await;
    let payload =
        |tool: &str, input: Value, call: &str| vibe_tool(&unique_session(), tool, input, call);
    let mut explicit_unmapped = payload(
        "skill",
        json!({"name": "antinomy"}),
        "call_skill_explicit_unmapped",
    );
    explicit_unmapped["tool_unmapped"] = json!(true);
    let mut other_client = payload(
        "skill",
        json!({"name": "antinomy"}),
        "call_skill_other_client",
    );
    other_client["client"] = json!("pi");
    let cases = [
        (explicit_unmapped, "tool_unmapped"),
        (
            payload("skill", json!({}), "call_skill_missing_name"),
            "unclassified_hook_tool",
        ),
        (
            payload("skill", json!({"name": " "}), "call_skill_blank_name"),
            "unclassified_hook_tool",
        ),
        (
            payload("skill", json!({"name": 7}), "call_skill_numeric_name"),
            "unclassified_hook_tool",
        ),
        (
            payload(
                "skill",
                json!({"name": "antinomy", "path": "/tmp/drift"}),
                "call_skill_extra_key",
            ),
            "unclassified_hook_tool",
        ),
        (
            payload(
                "skill.read",
                json!({"name": "antinomy"}),
                "call_skill_qualified",
            ),
            "unclassified_hook_tool",
        ),
        (
            payload(
                "skill_unknown",
                json!({"name": "antinomy"}),
                "call_skill_unknown",
            ),
            "unclassified_hook_tool",
        ),
        (other_client, "unclassified_hook_tool"),
    ];
    for (payload, expected_reason) in cases {
        let session = payload["session_id"].as_str().unwrap().to_string();
        let tool = payload["tool_name"].as_str().unwrap().to_string();
        let (status, body) = post_json(&fx.router, payload).await;
        assert_eq!(status, StatusCode::OK, "{tool}: {body}");
        assert_eq!(body["decision"], "deny", "{tool}: {body}");
        let results = heuristic_results(&fx.state, &session);
        assert_eq!(results.len(), 1, "{tool}: {results:?}");
        assert!(
            results[0].contains(expected_reason),
            "{tool}: expected {expected_reason}, got {results:?}"
        );
    }
}

/// Positive control for REG-2026-004: classification must return the call to
/// the ordinary heuristic engine, not bypass rules that match its arguments.
#[tokio::test]
async fn vibe_skill_classification_preserves_matching_heuristics() {
    let fx = fixture(|config| {
        let mut pattern = marker_pattern();
        pattern["pattern_type"]["ArgRegex"]["cmd"] = json!("skill");
        pattern["pattern_type"]["ArgRegex"]["regex"] = json!("antinomy");
        config.heuristic_patterns = vec![pattern];
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Deny;
    })
    .await;
    let session = unique_session();
    let (status, body) = post_json(
        &fx.router,
        vibe_tool(
            &session,
            "skill",
            json!({"name": "antinomy"}),
            "call_skill_matching_rule",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    let results = heuristic_results(&fx.state, &session);
    assert_eq!(results.len(), 1, "{results:?}");
    assert!(
        results[0].contains("block:mw_vibe_test_marker"),
        "matching rule did not fire: {results:?}"
    );
}

#[tokio::test]
async fn vibe_builtin_tools_use_the_normal_heuristic_path() {
    let fx = fixture(|config| {
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Deny;
    })
    .await;
    let cases = [
        (
            "process_stop",
            json!({"processId": "process-203bc6b60b74-1"}),
        ),
        ("process_list", json!({})),
        ("wait", json!({"timeout_ms": 5000})),
        ("wait", json!({"deadline_unix_ms": 1_800_000_000_000u64})),
        ("sleep", json!({"seconds": 1.5})),
        ("todo", json!({"action": "read"})),
        (
            "todo",
            json!({
                "action": "write",
                "todos": [{"id": "t1", "content": "Run tests", "status": "in_progress", "priority": "high"}]
            }),
        ),
        (
            "search_tool_functions",
            json!({"mode": "best_match", "query": "list issues", "connectors": ["github"]}),
        ),
        ("agents_list_configs", json!({})),
        ("agents_list", json!({})),
        ("agent_list", json!({})),
        (
            "agents_spawn",
            json!({"name": "helper", "message": "check failing tests", "context": "fresh"}),
        ),
        (
            "agents_spawn",
            json!({"name": "helper", "message": "continue", "context": {"mode": "forked", "turns": 5}}),
        ),
        (
            "agents_send_message",
            json!({"agent_path": "helper", "message": "report status"}),
        ),
        ("agents_interrupt", json!({"agent_path": "helper"})),
        (
            "agents_interrupt",
            json!({"name": "helper", "reason": "task complete"}),
        ),
    ];
    for (idx, (tool, input)) in cases.into_iter().enumerate() {
        let session = unique_session();
        let (status, body) = post_json(
            &fx.router,
            vibe_tool(&session, tool, input.clone(), &format!("call_vb_{idx}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{tool} {input}");
        assert_eq!(body["decision"], "none", "{tool} {input}: {body}");
        assert_eq!(
            heuristic_results(&fx.state, &session),
            vec!["allow".to_string()],
            "{tool} {input}"
        );
    }
}

#[tokio::test]
async fn vibe_builtin_classification_preserves_fail_closed_controls() {
    let fx = fixture(|config| {
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Deny;
    })
    .await;
    let payload =
        |tool: &str, input: Value, call: &str| vibe_tool(&unique_session(), tool, input, call);
    let mut explicit_unmapped = payload(
        "process_stop",
        json!({"processId": "p1"}),
        "call_pstop_unmapped",
    );
    explicit_unmapped["tool_unmapped"] = json!(true);
    let mut other_client = payload(
        "process_stop",
        json!({"processId": "p1"}),
        "call_pstop_other_client",
    );
    other_client["client"] = json!("pi");
    let cases = [
        (explicit_unmapped, "tool_unmapped"),
        (other_client, "unclassified_hook_tool"),
        (
            payload("process_stop", json!({}), "call_pstop_empty"),
            "unclassified_hook_tool",
        ),
        (
            payload(
                "process_stop",
                json!({"processId": "p1", "pid": 99}),
                "call_pstop_extra",
            ),
            "unclassified_hook_tool",
        ),
        (
            payload("process_list", json!({"all": true}), "call_plist_extra"),
            "unclassified_hook_tool",
        ),
        (
            payload("vibe.todo", json!({"action": "read"}), "call_vibe_todo_raw"),
            "unclassified_hook_tool",
        ),
        (
            payload(
                "agents_spawn",
                json!({"name": "helper", "message": "go", "sandbox_mode": "off"}),
                "call_spawn_sandbox",
            ),
            "unclassified_hook_tool",
        ),
        (
            payload(
                "agents_spawn",
                json!({"name": "../escape", "message": "go"}),
                "call_spawn_bad_name",
            ),
            "unclassified_hook_tool",
        ),
    ];
    for (payload, expected_reason) in cases {
        let session = payload["session_id"].as_str().unwrap().to_string();
        let tool = payload["tool_name"].as_str().unwrap().to_string();
        let (status, body) = post_json(&fx.router, payload).await;
        assert_eq!(status, StatusCode::OK, "{tool}: {body}");
        assert_eq!(body["decision"], "deny", "{tool}: {body}");
        let results = heuristic_results(&fx.state, &session);
        assert_eq!(results.len(), 1, "{tool}: {results:?}");
        assert!(
            results[0].contains(expected_reason),
            "{tool}: expected {expected_reason}, got {results:?}"
        );
    }
}

#[tokio::test]
async fn vibe_builtin_classification_preserves_matching_heuristics() {
    let fx = fixture(|config| {
        let mut pattern = marker_pattern();
        pattern["pattern_type"]["ArgRegex"]["cmd"] = json!("process_stop");
        pattern["pattern_type"]["ArgRegex"]["regex"] = json!("process-forbidden");
        config.heuristic_patterns = vec![pattern];
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Deny;
    })
    .await;
    let session = unique_session();
    let (status, body) = post_json(
        &fx.router,
        vibe_tool(
            &session,
            "process_stop",
            json!({"processId": "process-forbidden-1"}),
            "call_pstop_matching_rule",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    let results = heuristic_results(&fx.state, &session);
    assert_eq!(results.len(), 1, "{results:?}");
    assert!(
        results[0].contains("block:mw_vibe_test_marker"),
        "matching rule did not fire: {results:?}"
    );
}
