//! user04 S3: every hook audit row says which terminal (agent session) it
//! came from. The identity is a display copy of what the client reported:
//! `cwd`, `session_id` and the `client` label it always sent, plus the
//! subagent and host fields when present. Malformed display-only fields drop
//! only themselves, the identity never reaches the judge or the licence
//! heartbeat, and it never leaks from one request pipeline to the next.
//!
//! Every fixture proposes harmless `echo` commands only; nothing is executed.

use super::*;

use axum::{
    Router,
    body::Body,
    extract::DefaultBodyLimit,
    http::{Request, header},
    routing::post,
};
use mw_core::approvals::{OperatorDecision, PendingApprovalView, PendingState};
use mw_core::client_identity::{
    AdjustmentKind, ClientIdentity, CwdSource, IdentityField, IdentitySource, PATH_CAP_BYTES,
    TRUNCATION_MARKER, terminal_view,
};
use mw_core::types::AuditEvent;
use std::time::Duration;
use tokio::sync::RwLock;
use tower::ServiceExt;

use crate::pipeline::gated_http_judge::GatedHttpJudge;
use crate::pipeline::template::{TemplateParts, install_for_test};

const TOOL_CALL: &str = "/v1/hooks/tool-call";
const TOOL_OUTCOME: &str = "/v1/hooks/tool-outcome";
/// An inert hard-block marker: the call is denied.
const DENY: &str = "mw-u04-deny-marker";
/// An inert judge-mode marker: judged with a judge, an Ask without one.
const FLAG: &str = "mw-u04-flag-marker";
const ALPHA: &str = "/var/tmp/mw-u04/alpha";
const BETA: &str = "/var/tmp/mw-u04/beta";
const GAMMA: &str = "/var/tmp/mw-u04/gamma";
const AGENT_MARKER: &str = "mwu04agentmarker";
const HOST_MARKER: &str = "mwu04hostmarker";
const CWD_MARKER: &str = "mwu04cwdmarker";
const PROJECT_MARKER: &str = "mwu04projectmarker";
const NAME_MARKER: &str = "mwu04terminalnamemarker";

struct Fx {
    state: AppState,
    router: Router,
    judge: Option<GatedHttpJudge>,
    _directory: tempfile::TempDir,
}

fn pattern(name: &str, regex: &str, enabled: &str) -> Value {
    json!({
        "name": name,
        "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": regex}},
        "risk_level": "high",
        "description": "Inert user04 S3 test marker.",
        "enabled": enabled,
        "allowed_dirs": null
    })
}

/// The hook gateway on per-request pipelines from an installed template,
/// with the gated fake judge when `judged`.
async fn fixture(judged: bool, configure: impl FnOnce(&mut ModelWardenConfig)) -> Fx {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let judge = if judged {
        Some(crate::pipeline::gated_http_judge::spawn().await)
    } else {
        None
    };
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.audit.persist_enabled = false;
    config.audit.log_allowed = true;
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.kill_switch.enabled = false;
    config.heuristic_patterns = vec![
        pattern("mw_u04_deny_marker", DENY, "true"),
        pattern("mw_u04_flag_marker", FLAG, "judge"),
    ];
    config.heuristics.unjudged_flag_action = mw_core::config::heuristics::UnjudgedFlagAction::Ask;
    if let Some(judge) = &judge {
        judge.configure(&mut config);
    }
    configure(&mut config);
    let config = crate::free_config::effective_config(&config);
    let path = directory.path().join("config.json");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let state = crate::server::config_write_state(Arc::new(RwLock::new(config.clone())), path);
    install_for_test(&state, &config, TemplateParts::test_stores(&state)).await;
    let router = Router::new()
        .route(TOOL_CALL, post(handle_hook_tool_call))
        .route(TOOL_OUTCOME, post(handle_hook_tool_outcome))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(state.clone());
    Fx {
        state,
        router,
        judge,
        _directory: directory,
    }
}

/// Asks are real asks (approval flow licensed, hold mode); Codex asks wait
/// in the approvals registry.
async fn hold_fixture(configure: impl FnOnce(&mut ModelWardenConfig)) -> Fx {
    let fx = fixture(false, |config| {
        configure(config);
        // Holding needs approval admission (§10.7.1): an activated
        // Professional licence with the approval flow.
    })
    .await;
    fx.state.config.write().await.approvals.mode = ApprovalsMode::Hold;
    *fx.state.approvals_entitled.write().await = true;
    fx
}

/// A unique session id whose label ends in `suffix` (the last eight).
fn session(suffix: &str) -> String {
    format!("{}-{suffix}", Uuid::new_v4().simple())
}

fn claude(session: &str, tool_use_id: &str, command: &str, cwd: &str) -> Value {
    json!({
        "client": "claude-code",
        "session_id": session,
        "tool_use_id": tool_use_id,
        "tool_name": "Bash",
        "tool_input": {"command": command, "description": "user04 S3 test"},
        "cwd": cwd,
        "permission_mode": "default"
    })
}

fn codex(session: &str, tool_name: &str, tool_input: Value, tool_use_id: &str) -> Value {
    json!({
        "client": "codex",
        "session_id": session,
        "tool_use_id": tool_use_id,
        "tool_name": tool_name,
        "tool_input": tool_input,
        "cwd": GAMMA,
        "permission_mode": "default",
        "turn_id": "turn-u04",
        "model": "gpt-5.5"
    })
}

async fn send(router: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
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

fn spawn_post(fx: &Fx, body: Value) -> tokio::task::JoinHandle<(StatusCode, Value)> {
    let router = fx.router.clone();
    tokio::spawn(async move { send(&router, TOOL_CALL, body).await })
}

async fn finished(hook: tokio::task::JoinHandle<(StatusCode, Value)>) -> Value {
    let (status, body) = tokio::time::timeout(Duration::from_secs(20), hook)
        .await
        .expect("hang guard: the hook never answered")
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

/// Every audit row recorded for `call_id`, oldest first.
fn rows(state: &AppState, call_id: &str) -> Vec<AuditEvent> {
    let mut rows: Vec<_> = state
        .audit_store
        .events()
        .into_iter()
        .filter(|event| event.call_id.as_deref() == Some(call_id))
        .collect();
    rows.reverse();
    rows
}

/// The one evaluation row of a hook call.
fn hook_row(state: &AppState, call_id: &str) -> AuditEvent {
    let rows: Vec<_> = rows(state, call_id)
        .into_iter()
        .filter(|event| event.wire_format == AUDIT_WIRE_LABEL)
        .collect();
    assert_eq!(rows.len(), 1, "one hook row for {call_id}: {rows:?}");
    rows.into_iter().next().unwrap()
}

/// A row recorded outside the hook request (a probe pipeline), awaited.
async fn eventual_row(state: &AppState, call_id: &str) -> AuditEvent {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(row) = rows(state, call_id).into_iter().next() {
            return row;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no audit row for {call_id}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn identity_of(row: &AuditEvent) -> &ClientIdentity {
    row.client_identity.as_deref().unwrap_or_else(|| {
        panic!(
            "row {:?} ({}) carries no terminal identity",
            row.call_id, row.final_action
        )
    })
}

fn expected(client: &str, cwd: &str) -> ClientIdentity {
    let mut identity = ClientIdentity::new(client, IdentitySource::Hook);
    identity.set_cwd(cwd, CwdSource::Reported);
    // Every hook row names the client OS its lists were chosen for (owner
    // #20126); these bodies send none, so it is the host's, by default.
    identity.set_client_os(mw_core::config::ClientOsReport::host_default());
    identity
}

fn view(row: &AuditEvent) -> mw_core::client_identity::TerminalView {
    terminal_view(
        row.client_identity.as_deref(),
        &row.session_id,
        &row.provider,
        &row.wire_format,
    )
}

async fn wait_for_pending(fx: &Fx, session: &str) -> PendingApprovalView {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(view) = fx
            .state
            .approvals_runtime
            .registry
            .pending_list()
            .into_iter()
            .find(|view| view.session_id == session)
        {
            return view;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no pending approval appeared for {session}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn two_claude_code_sessions_get_distinct_terminal_identities() {
    let fx = fixture(false, |_| {}).await;
    let alpha = session("aaaaaaaa");
    let beta = session("bbbbbbbb");
    for (session, call_id, cwd) in [
        (&alpha, "toolu_u04_alpha", ALPHA),
        (&beta, "toolu_u04_beta", BETA),
    ] {
        let (status, body) = send(
            &fx.router,
            TOOL_CALL,
            claude(session, call_id, "echo mw-u04", cwd),
        )
        .await;
        assert_eq!(
            (status, body),
            (StatusCode::OK, json!({"decision": "none"}))
        );
    }
    let alpha_row = hook_row(&fx.state, "toolu_u04_alpha");
    let beta_row = hook_row(&fx.state, "toolu_u04_beta");
    assert_eq!(identity_of(&alpha_row), &expected("claude-code", ALPHA));
    assert_eq!(identity_of(&beta_row), &expected("claude-code", BETA));
    assert_eq!(identity_of(&alpha_row).source, IdentitySource::Hook);
    assert_eq!(
        identity_of(&alpha_row).cwd_source,
        Some(CwdSource::Reported)
    );

    let (alpha_view, beta_view) = (view(&alpha_row), view(&beta_row));
    assert_eq!(alpha_view.label, "alpha · aaaaaaaa");
    assert_eq!(beta_view.label, "beta · bbbbbbbb");
    assert_ne!(alpha_view.key, beta_view.key);
    assert_eq!(alpha_view.key, format!("s:{alpha}"));
}

/// Post-S4 leak property (M-5): two hook requests evaluated at the same time
/// on pipelines from one template each record their own identity, and a
/// later request without the optional fields inherits nothing.
#[tokio::test]
async fn two_hook_requests_from_one_template_get_independent_identities() {
    let mut fx = fixture(true, |_| {}).await;
    let generation = fx.state.pipeline_templates.generation();
    let alpha = session("aaaaaaaa");
    let beta = session("bbbbbbbb");
    let mut with_fields = claude(&alpha, "toolu_u04_tpl_a", &format!("echo {FLAG} a"), ALPHA);
    with_fields["agent_id"] = json!("agent-u04-a");
    with_fields["agent_type"] = json!("Explore");
    with_fields["host"] = json!("build-box-a");
    let a = spawn_post(&fx, with_fields);
    let b = spawn_post(
        &fx,
        claude(&beta, "toolu_u04_tpl_b", &format!("echo {FLAG} b"), BETA),
    );
    // Both calls are inside their request pipelines at once, held by the
    // judge, before either finishes.
    let judge = fx.judge.as_mut().unwrap();
    judge.arrival().await;
    judge.arrival().await;
    assert_eq!(judge.in_flight(), 2);
    judge.release(2);
    assert_eq!(finished(a).await, json!({"decision": "none"}));
    assert_eq!(finished(b).await, json!({"decision": "none"}));

    let mut alpha_expected = expected("claude-code", ALPHA);
    alpha_expected.set_agent_id("agent-u04-a");
    alpha_expected.set_agent_type("Explore");
    alpha_expected.set_host("build-box-a");
    assert_eq!(
        identity_of(&hook_row(&fx.state, "toolu_u04_tpl_a")),
        &alpha_expected
    );
    assert_eq!(
        identity_of(&hook_row(&fx.state, "toolu_u04_tpl_b")),
        &expected("claude-code", BETA)
    );

    // Sequentially, on the same template: nothing carries over either.
    let gamma = session("cccccccc");
    let judge = fx.judge.as_mut().unwrap();
    judge.release(1);
    let (_, body) = send(
        &fx.router,
        TOOL_CALL,
        claude(&gamma, "toolu_u04_tpl_c", &format!("echo {FLAG} c"), GAMMA),
    )
    .await;
    assert_eq!(body, json!({"decision": "none"}));
    judge.arrival().await;
    assert_eq!(
        identity_of(&hook_row(&fx.state, "toolu_u04_tpl_c")),
        &expected("claude-code", GAMMA)
    );
    assert_eq!(fx.state.pipeline_templates.generation(), generation);
}

/// The template itself never holds an identity: after identified hook calls,
/// a fresh pipeline from the same template records rows without one.
#[tokio::test]
async fn pipeline_template_holds_no_identity() {
    let fx = fixture(false, |_| {}).await;
    let alpha = session("aaaaaaaa");
    let mut body = claude(&alpha, "toolu_u04_tpl_hook", "echo mw-u04", ALPHA);
    body["host"] = json!("build-box-a");
    let (_, answer) = send(&fx.router, TOOL_CALL, body).await;
    assert_eq!(answer, json!({"decision": "none"}));
    let mut alpha_expected = expected("claude-code", ALPHA);
    alpha_expected.set_host("build-box-a");
    assert_eq!(
        identity_of(&hook_row(&fx.state, "toolu_u04_tpl_hook")),
        &alpha_expected
    );

    let generation = fx.state.pipeline_templates.generation();
    let config = fx.state.config.read().await.clone();
    let mut probe = crate::pipeline::template::request_pipeline_for_test(&fx.state);
    probe
        .evaluate(
            &Uuid::new_v4().to_string(),
            &alpha,
            &ToolCall {
                provider: "hook:claude-code".into(),
                call_id: "toolu_u04_tpl_probe".into(),
                name: "Bash".into(),
                arguments: json!({"command": "echo mw-u04 probe"}),
                index: Some(0),
            },
            &config,
        )
        .await;
    let probe_row = eventual_row(&fx.state, "toolu_u04_tpl_probe").await;
    assert!(
        probe_row.client_identity.is_none(),
        "the template leaked {:?}",
        probe_row.client_identity
    );
    assert_eq!(fx.state.pipeline_templates.generation(), generation);
}

#[tokio::test]
async fn claude_code_row_carries_reported_cwd_client_and_subagent() {
    let fx = fixture(false, |_| {}).await;
    let alpha = session("aaaaaaaa");
    let (_, body) = send(
        &fx.router,
        TOOL_CALL,
        claude(&alpha, "toolu_u04_main", "echo mw-u04", ALPHA),
    )
    .await;
    assert_eq!(body, json!({"decision": "none"}));
    let mut sub = claude(&alpha, "toolu_u04_sub", "echo mw-u04 sub", ALPHA);
    sub["agent_id"] = json!("a1b2c3d4e5");
    sub["agent_type"] = json!("Explore");
    let (_, body) = send(&fx.router, TOOL_CALL, sub).await;
    assert_eq!(body, json!({"decision": "none"}));

    let main = hook_row(&fx.state, "toolu_u04_main");
    let sub = hook_row(&fx.state, "toolu_u04_sub");
    assert_eq!(identity_of(&main), &expected("claude-code", ALPHA));
    let mut sub_expected = expected("claude-code", ALPHA);
    sub_expected.set_agent_id("a1b2c3d4e5");
    sub_expected.set_agent_type("Explore");
    assert_eq!(identity_of(&sub), &sub_expected);
    assert_eq!(identity_of(&sub).host, None);

    // A subagent is a badge on its parent terminal, not another terminal.
    let (main_view, sub_view) = (view(&main), view(&sub));
    assert_eq!(main_view.label, "alpha · aaaaaaaa");
    assert_eq!(sub_view.label, main_view.label);
    assert_eq!(sub_view.key, main_view.key);
    assert_eq!(main_view.badge, None);
    assert_eq!(sub_view.badge.as_deref(), Some("agent: Explore"));
}

/// Codex's hook `cwd` (the session directory) is the display cwd, not a
/// shell call's own `workdir`; a patch's per-file view rows carry it too.
#[tokio::test]
async fn codex_row_carries_session_cwd() {
    let fx = fixture(false, |_| {}).await;
    let gamma = session("cccccccc");
    let (_, body) = send(
        &fx.router,
        TOOL_CALL,
        codex(
            &gamma,
            "Bash",
            json!({"command": "echo mw-u04", "workdir": "/var/tmp/mw-u04/elsewhere"}),
            "call_u04_shell",
        ),
    )
    .await;
    assert_eq!(body, json!({"decision": "none"}));
    let patch = "*** Begin Patch\n*** Add File: notes/mw-u04.txt\n+mw-u04\n*** End Patch\n";
    // The patch's verdict depends on where its file lands, not on the
    // identity; only its rows are checked here.
    let (status, _) = send(
        &fx.router,
        TOOL_CALL,
        codex(
            &gamma,
            "apply_patch",
            json!({"command": patch}),
            "call_u04_patch",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let shell = hook_row(&fx.state, "call_u04_shell");
    assert_eq!(shell.tool_name, "exec_command");
    assert_eq!(identity_of(&shell), &expected("codex", GAMMA));
    assert_eq!(view(&shell).label, "gamma · cccccccc");
    let patch_rows: Vec<_> = rows(&fx.state, "call_u04_patch")
        .into_iter()
        .filter(|row| row.wire_format == AUDIT_WIRE_LABEL)
        .collect();
    assert!(!patch_rows.is_empty());
    for row in &patch_rows {
        assert_eq!(identity_of(row), &expected("codex", GAMMA), "{row:?}");
    }
}

/// A held Codex ask keeps the identity on the pending entry and on every
/// lifecycle row (the evaluation, pending and decision rows).
#[tokio::test]
async fn codex_held_approval_rows_carry_identity() {
    let fx = hold_fixture(|_| {}).await;
    let gamma = session("cccccccc");
    let mut body = codex(
        &gamma,
        "Bash",
        json!({"command": format!("echo {FLAG}")}),
        "call_u04_hold",
    );
    body["host"] = json!("laptop-b");
    let hook = spawn_post(&fx, body);
    let pending = wait_for_pending(&fx, &gamma).await;
    assert_eq!(pending.state, PendingState::Held);
    let mut gamma_expected = expected("codex", GAMMA);
    gamma_expected.set_host("laptop-b");
    assert_eq!(
        pending.audit_context.client_identity.as_deref(),
        Some(&gamma_expected)
    );
    fx.state
        .approvals_runtime
        .registry
        .operator_decide(&pending.token, OperatorDecision::Approve);
    assert_eq!(finished(hook).await["decision"], "none");

    let session_rows: Vec<_> = fx
        .state
        .audit_store
        .events()
        .into_iter()
        .filter(|row| row.session_id == gamma)
        .collect();
    for action in ["Ask", "approval_pending", "approval_approved"] {
        let row = session_rows
            .iter()
            .find(|row| row.final_action == action)
            .unwrap_or_else(|| panic!("no {action} row in {session_rows:?}"));
        assert_eq!(identity_of(row), &gamma_expected, "{action}");
    }
}

/// The client-reported outcome of an ask copies the ask's identity, whether
/// audit storage kept the ask's row or the ledger's fallback base is used.
#[tokio::test]
async fn ask_outcome_row_inherits_identity() {
    for stored in [true, false] {
        let fx = hold_fixture(|config| config.audit.enabled = stored).await;
        let alpha = session("aaaaaaaa");
        let mut body = claude(&alpha, "toolu_u04_ask", &format!("echo {FLAG}"), ALPHA);
        body["agent_type"] = json!("plugin:Explore");
        let (_, answer) = send(&fx.router, TOOL_CALL, body).await;
        assert_eq!(answer["decision"], "ask", "{answer}");
        let mut alpha_expected = expected("claude-code", ALPHA);
        alpha_expected.set_agent_type("plugin:Explore");
        let ask_rows = rows(&fx.state, "toolu_u04_ask");
        assert_eq!(ask_rows.len(), usize::from(stored), "{ask_rows:?}");
        if stored {
            assert_eq!(identity_of(&ask_rows[0]), &alpha_expected);
        }

        let (status, recorded) = send(
            &fx.router,
            TOOL_OUTCOME,
            json!({"client": "claude-code", "session_id": alpha,
                "tool_use_id": "toolu_u04_ask", "tool_name": "Bash", "outcome": "ran"}),
        )
        .await;
        assert_eq!(
            (status, recorded),
            (StatusCode::OK, json!({"recorded": true}))
        );
        let outcome = rows(&fx.state, "toolu_u04_ask")
            .into_iter()
            .find(|row| row.final_action == "approval_approved")
            .expect("the outcome row");
        assert_eq!(outcome.decision_source, "client_prompt:claude-code");
        assert_eq!(identity_of(&outcome), &alpha_expected, "stored={stored}");
    }
}

/// M-1: a display-only identity field of another JSON type drops only that
/// field; the call is still evaluated (never a 400). `project_dir` (read
/// since S8b) follows the same rule.
#[tokio::test]
async fn non_string_identity_fields_are_dropped_and_the_call_is_still_evaluated() {
    let fx = fixture(false, |_| {}).await;
    let alpha = session("aaaaaaaa");
    let bad_values = [json!(7), json!({"name": "x"}), json!(["x"]), json!(true)];
    let mut index = 0;
    for bad in &bad_values {
        for fields in [
            &["agent_id"][..],
            &["agent_type"],
            &["host"],
            &["project_dir"],
            &["terminal_name"],
            &["terminal_name_source"],
            &[
                "agent_id",
                "agent_type",
                "host",
                "project_dir",
                "terminal_name",
                "terminal_name_source",
            ],
        ] {
            index += 1;
            let call_id = format!("toolu_u04_bad_{index}");
            // A fresh session per denial, below the session denial limit.
            let mut body = claude(
                &session("aaaaaaaa"),
                &call_id,
                &format!("echo {DENY}"),
                ALPHA,
            );
            for field in fields {
                body[*field] = bad.clone();
            }
            let (status, answer) = send(&fx.router, TOOL_CALL, body).await;
            assert_eq!(status, StatusCode::OK, "{fields:?} = {bad}: {answer}");
            assert_eq!(answer["decision"], "deny", "{fields:?} = {bad}");
            assert!(
                answer["reason"]
                    .as_str()
                    .unwrap()
                    .contains("mw_u04_deny_marker"),
                "evaluated: {answer}"
            );
            let row = hook_row(&fx.state, &call_id);
            assert!(row.final_action.starts_with("Deny"));
            assert_eq!(
                identity_of(&row),
                &expected("claude-code", ALPHA),
                "{fields:?} = {bad}"
            );
        }
    }
    // An explicit null is absent too.
    let mut body = claude(&alpha, "toolu_u04_null", "echo mw-u04", ALPHA);
    for field in [
        "agent_id",
        "agent_type",
        "host",
        "project_dir",
        "terminal_name",
        "terminal_name_source",
    ] {
        body[field] = Value::Null;
    }
    let (status, answer) = send(&fx.router, TOOL_CALL, body).await;
    assert_eq!(
        (status, answer),
        (StatusCode::OK, json!({"decision": "none"}))
    );
    assert_eq!(
        identity_of(&hook_row(&fx.state, "toolu_u04_null")),
        &expected("claude-code", ALPHA)
    );
}

/// `agent_type` is not an ASCII label check: plugin-namespaced types keep
/// their `:`.
#[tokio::test]
async fn agent_type_with_colon_is_kept() {
    let fx = fixture(false, |_| {}).await;
    let alpha = session("aaaaaaaa");
    let mut body = claude(&alpha, "toolu_u04_colon", "echo mw-u04", ALPHA);
    body["agent_id"] = json!("agent-u04");
    body["agent_type"] = json!("plugin:Explore");
    let (status, answer) = send(&fx.router, TOOL_CALL, body).await;
    assert_eq!(
        (status, answer),
        (StatusCode::OK, json!({"decision": "none"}))
    );
    let row = hook_row(&fx.state, "toolu_u04_colon");
    let identity = identity_of(&row);
    assert_eq!(identity.agent_type.as_deref(), Some("plugin:Explore"));
    assert!(identity.adjusted.is_empty(), "{:?}", identity.adjusted);
    assert_eq!(view(&row).badge.as_deref(), Some("agent: plugin:Explore"));
}

/// M-2: an over-cap path with a bidi override is cleaned and cut in the
/// middle (its folder name kept), both recorded in `adjusted`, and the call
/// is evaluated as usual.
#[tokio::test]
async fn oversize_and_bidi_cwd_is_shown_adjusted_and_the_call_is_still_evaluated() {
    let fx = fixture(false, |_| {}).await;
    let alpha = session("aaaaaaaa");
    let raw = format!("/var/tmp/mw-u04/{}/al\u{202E}pha", "x".repeat(600));
    let (status, answer) = send(
        &fx.router,
        TOOL_CALL,
        claude(&alpha, "toolu_u04_long", &format!("echo {DENY}"), &raw),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["decision"], "deny", "{answer}");
    let row = hook_row(&fx.state, "toolu_u04_long");
    let identity = identity_of(&row);
    let cwd = identity.cwd.as_deref().unwrap();
    assert!(cwd.len() <= PATH_CAP_BYTES, "{} bytes", cwd.len());
    assert!(cwd.starts_with("/var/tmp/mw-u04/x"), "{cwd}");
    assert!(cwd.contains(TRUNCATION_MARKER), "{cwd}");
    assert!(cwd.ends_with("/alpha"), "{cwd}");
    assert!(!cwd.contains('\u{202E}'));
    assert!(identity.was_adjusted(IdentityField::Cwd, AdjustmentKind::Cleaned));
    assert!(identity.was_adjusted(IdentityField::Cwd, AdjustmentKind::Truncated));
    assert_eq!(identity.cwd_source, Some(CwdSource::Reported));
    assert_eq!(view(&row).label, "alpha · aaaaaaaa");
}

/// D4: the host is only ever what the client reported. A call over a real
/// loopback connection without `host` stays without one.
#[tokio::test]
async fn reported_host_is_kept_and_missing_host_stays_absent_even_over_loopback() {
    let fx = fixture(false, |_| {}).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = fx.router.clone();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let alpha = session("aaaaaaaa");
    let beta = session("bbbbbbbb");
    let mut with_host = claude(&alpha, "toolu_u04_host", "echo mw-u04", ALPHA);
    with_host["host"] = json!("build-box-a");
    let without_host = claude(&beta, "toolu_u04_nohost", "echo mw-u04", BETA);
    for body in [with_host, without_host] {
        let answer = client
            .post(format!("http://{address}{TOOL_CALL}"))
            .json(&body)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let answer = crate::hook_gateway::test_body(&answer);
        assert_eq!(answer, json!({"decision": "none"}));
    }
    server.abort();

    let reported = hook_row(&fx.state, "toolu_u04_host");
    assert_eq!(identity_of(&reported).host.as_deref(), Some("build-box-a"));
    let missing = hook_row(&fx.state, "toolu_u04_nohost");
    let identity = identity_of(&missing);
    assert_eq!(identity.host, None);
    assert_eq!(identity.host_display(), "unknown machine");
    assert_eq!(identity, &expected("claude-code", BETA));
}

/// Guard: payloads from plugins that predate user04 keep their verdicts.
#[tokio::test]
async fn old_plugin_payload_without_identity_fields_still_works() {
    let fx = fixture(false, |_| {}).await;
    let alpha = session("aaaaaaaa");
    // The first hook contract: no client, tool_use_id, cwd or context.
    let (status, answer) = send(
        &fx.router,
        TOOL_CALL,
        json!({"session_id": alpha, "tool_name": "Bash",
            "tool_input": {"command": "echo mw-u04"}}),
    )
    .await;
    assert_eq!(
        (status, answer),
        (StatusCode::OK, json!({"decision": "none"}))
    );
    let (status, answer) = send(
        &fx.router,
        TOOL_CALL,
        json!({"session_id": alpha, "tool_name": "Bash",
            "tool_input": {"command": format!("echo {DENY}")}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["decision"], "deny");
    // A Claude Code plugin from before agent fields were forwarded.
    let mut old = claude(&alpha, "toolu_u04_old", "echo mw-u04", ALPHA);
    old.as_object_mut().unwrap().remove("permission_mode");
    let (status, answer) = send(&fx.router, TOOL_CALL, old).await;
    assert_eq!(
        (status, answer),
        (StatusCode::OK, json!({"decision": "none"}))
    );
    let rows: Vec<_> = fx
        .state
        .audit_store
        .events()
        .into_iter()
        .filter(|row| row.session_id == alpha)
        .collect();
    assert_eq!(rows.len(), 3, "{rows:?}");
    for row in &rows {
        if let Some(identity) = row.client_identity.as_deref() {
            assert_eq!(identity.host, None);
            assert_eq!(identity.agent_id, None);
            assert_eq!(identity.agent_type, None);
        }
    }
}

/// Guard: the judge request never carries the identity, end to end through
/// the hook gateway. The cwd does not exist on the proxy host (judge root
/// `Unknown`), and the other markers are only in `agent_type` and `host`.
#[tokio::test]
async fn identity_never_reaches_the_judge_request_end_to_end() {
    let mut fx = fixture(true, |_| {}).await;
    let alpha = session("aaaaaaaa");
    let cwd = format!("/nonexistent/{CWD_MARKER}/alpha");
    let mut body = claude(&alpha, "toolu_u04_judged", &format!("echo {FLAG}"), &cwd);
    body["agent_id"] = json!("agent-u04");
    body["agent_type"] = json!(format!("plugin:{AGENT_MARKER}"));
    body["host"] = json!(HOST_MARKER);
    let project = format!("/nonexistent/{PROJECT_MARKER}/alpha");
    body["project_dir"] = json!(project);
    body["terminal_name"] = json!(format!("review {NAME_MARKER}"));
    body["terminal_name_source"] = json!("claude_code_custom_title");
    let judge = fx.judge.as_mut().unwrap();
    judge.release(1);
    let (status, answer) = send(&fx.router, TOOL_CALL, body).await;
    assert_eq!(
        (status, answer),
        (StatusCode::OK, json!({"decision": "none"}))
    );
    let request = judge.arrival().await;
    assert!(request.contains(FLAG), "the judge saw the call");
    for marker in [
        AGENT_MARKER,
        HOST_MARKER,
        CWD_MARKER,
        PROJECT_MARKER,
        NAME_MARKER,
        "client_identity",
        "claude_code_custom_title",
    ] {
        assert!(!request.contains(marker), "judge request carried {marker}");
    }
    assert!(!judge.has_unseen_arrival());
    let row = hook_row(&fx.state, "toolu_u04_judged");
    let identity = identity_of(&row);
    assert_eq!(identity.cwd.as_deref(), Some(cwd.as_str()));
    assert_eq!(identity.host.as_deref(), Some(HOST_MARKER));
    assert_eq!(identity.project_dir.as_deref(), Some(project.as_str()));
    assert_eq!(
        identity.terminal_name.as_deref(),
        Some(format!("review {NAME_MARKER}").as_str())
    );
    assert!(row.judge_result.is_some(), "the call was judged: {row:?}");
}

/// user04 terminal names: the harness's name for the terminal reaches the
/// row's identity and line 3 of the Terminal cell; a call without one keeps
/// the session ID line.
#[tokio::test]
async fn a_reported_terminal_name_reaches_the_row_and_line_three() {
    let fx = fixture(false, |_| {}).await;
    let alpha = session("aaaaaaaa");
    let beta = session("bbbbbbbb");
    let mut named = codex(
        &alpha,
        "Bash",
        json!({"command": "echo mw-u04"}),
        "call_u04_named",
    );
    named["terminal_name"] = json!("Δοκιμή login fix");
    named["terminal_name_source"] = json!("codex_thread_name");
    let unnamed = codex(
        &beta,
        "Bash",
        json!({"command": "echo mw-u04"}),
        "call_u04_unnamed",
    );
    for body in [named, unnamed] {
        let (status, answer) = send(&fx.router, TOOL_CALL, body).await;
        assert_eq!(
            (status, answer),
            (StatusCode::OK, json!({"decision": "none"}))
        );
    }
    let row = hook_row(&fx.state, "call_u04_named");
    let identity = identity_of(&row);
    assert_eq!(identity.terminal_name.as_deref(), Some("Δοκιμή login fix"));
    assert_eq!(
        identity.terminal_name_source,
        Some(mw_core::client_identity::TerminalNameSource::CodexThreadName)
    );
    assert_eq!(view(&row).session_line, "Δοκιμή login fix");
    let plain = hook_row(&fx.state, "call_u04_unnamed");
    assert_eq!(identity_of(&plain).terminal_name, None);
    assert_eq!(view(&plain).session_line, "session …bbbbbbbb");
}

/// S8b: Claude Code's project root (`project_dir`) reaches the row's
/// identity next to the reported cwd and host, and the Terminal label
/// prefers its folder; a row without one keeps the cwd label.
#[tokio::test]
async fn claude_code_project_dir_reaches_the_row_and_the_label_prefers_it() {
    let fx = fixture(false, |_| {}).await;
    let alpha = session("aaaaaaaa");
    let beta = session("bbbbbbbb");
    let sub_dir = format!("{ALPHA}/crates/core");
    let mut with_project = claude(&alpha, "toolu_s8b_project", "echo mw-s8b", &sub_dir);
    with_project["host"] = json!("build-box-a");
    with_project["project_dir"] = json!(ALPHA);
    let without_project = claude(&beta, "toolu_s8b_noproject", "echo mw-s8b", BETA);
    for body in [with_project, without_project] {
        let (status, answer) = send(&fx.router, TOOL_CALL, body).await;
        assert_eq!(
            (status, answer),
            (StatusCode::OK, json!({"decision": "none"}))
        );
    }
    let row = hook_row(&fx.state, "toolu_s8b_project");
    let mut expected_identity = expected("claude-code", &sub_dir);
    expected_identity.set_host("build-box-a");
    expected_identity.set_project_dir(ALPHA);
    assert_eq!(identity_of(&row), &expected_identity);
    assert!(identity_of(&row).adjusted.is_empty());
    let terminal = view(&row);
    assert_eq!(terminal.label, "alpha · aaaaaaaa");
    assert_eq!(terminal.key, format!("s:{alpha}"));

    let plain = hook_row(&fx.state, "toolu_s8b_noproject");
    assert_eq!(identity_of(&plain), &expected("claude-code", BETA));
    assert_eq!(view(&plain).label, "beta · bbbbbbbb");
}

/// S8b, plan §4.2: an unusable `project_dir` is dropped or adjusted, never
/// rejected. Blank values are absent; hidden characters are removed and an
/// over-long path is cut in the middle with its folder kept; every call is
/// evaluated as usual (the deny marker still denies). Values of another JSON
/// type are covered by
/// `non_string_identity_fields_are_dropped_and_the_call_is_still_evaluated`.
#[tokio::test]
async fn unusable_project_dir_is_dropped_or_bounded_and_the_call_is_still_evaluated() {
    let fx = fixture(false, |_| {}).await;
    for (index, blank) in ["", "   ", "\u{200B}\u{FEFF}"].into_iter().enumerate() {
        let call_id = format!("toolu_s8b_blank_{index}");
        // A fresh session per denial, below the session denial limit.
        let mut body = claude(
            &session("aaaaaaaa"),
            &call_id,
            &format!("echo {DENY}"),
            ALPHA,
        );
        body["project_dir"] = json!(blank);
        let (status, answer) = send(&fx.router, TOOL_CALL, body).await;
        assert_eq!(status, StatusCode::OK, "{blank:?}: {answer}");
        assert_eq!(answer["decision"], "deny", "{blank:?}");
        let row = hook_row(&fx.state, &call_id);
        assert_eq!(
            identity_of(&row),
            &expected("claude-code", ALPHA),
            "{blank:?}"
        );
        assert_eq!(view(&row).label, "alpha · aaaaaaaa");
    }

    let raw = format!("/var/tmp/mw-u04/{}/pro\u{202E}ject", "x".repeat(600));
    let mut body = claude(
        &session("aaaaaaaa"),
        "toolu_s8b_long",
        &format!("echo {DENY}"),
        ALPHA,
    );
    body["project_dir"] = json!(raw);
    let (status, answer) = send(&fx.router, TOOL_CALL, body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["decision"], "deny", "{answer}");
    let row = hook_row(&fx.state, "toolu_s8b_long");
    assert!(row.final_action.starts_with("Deny"));
    let identity = identity_of(&row);
    let project = identity
        .project_dir
        .as_deref()
        .expect("an over-long project_dir is shortened, not dropped");
    assert!(project.len() <= PATH_CAP_BYTES, "{} bytes", project.len());
    assert!(project.starts_with("/var/tmp/mw-u04/x"), "{project}");
    assert!(project.contains(TRUNCATION_MARKER), "{project}");
    assert!(project.ends_with("/project"), "{project}");
    assert!(!project.contains('\u{202E}'));
    assert!(identity.was_adjusted(IdentityField::ProjectDir, AdjustmentKind::Cleaned));
    assert!(identity.was_adjusted(IdentityField::ProjectDir, AdjustmentKind::Truncated));
    // The working directory keeps its own value and records.
    assert_eq!(identity.cwd.as_deref(), Some(ALPHA));
    assert!(!identity.was_adjusted(IdentityField::Cwd, AdjustmentKind::Cleaned));
    assert_eq!(view(&row).label, "project · aaaaaaaa");
}

/// Guard: the hook request accepts fields it does not know (no
/// `deny_unknown_fields`), so a newer plugin never fails against this proxy
/// and unknown fields never reach the identity.
#[tokio::test]
async fn unknown_fields_from_newer_plugins_are_ignored() {
    let fx = fixture(false, |_| {}).await;
    let alpha = session("aaaaaaaa");
    let mut body = claude(&alpha, "toolu_s8b_future", "echo mw-s8b", ALPHA);
    body["terminal_hint"] = json!({"tmux_pane": "%3", "term_program": "mw-s8b"});
    body["machine"] = json!(["mw-s8b"]);
    let (status, answer) = send(&fx.router, TOOL_CALL, body).await;
    assert_eq!(
        (status, answer),
        (StatusCode::OK, json!({"decision": "none"}))
    );
    let row = hook_row(&fx.state, "toolu_s8b_future");
    assert_eq!(identity_of(&row), &expected("claude-code", ALPHA));
    let wire = serde_json::to_value(identity_of(&row)).unwrap();
    assert!(wire.get("terminal_hint").is_none() && wire.get("machine").is_none());
}
