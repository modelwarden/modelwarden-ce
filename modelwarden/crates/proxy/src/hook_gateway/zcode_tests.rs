//! ZCode hooks mode (`client: "zcode"`, plugin 0.2.0): ZCode's own approval
//! card shows an `ask`, its PermissionRequest hold follows Claude Code's
//! rules, its tools are evaluated under their own (Claude-shaped) names and
//! its hook sessions are keyed by the bare id ZCode sends as `x-session-id`.
//!
//! A child of `tests`, so it shares that module's fixtures.

use super::*;

/// A ZCode PreToolUse check as the plugin sends it: ZCode's `sess_<id>`
/// session, its `toolCallId` as `tool_use_id`, the tool input unchanged.
fn zcode_call(session: &str, tool: &str, input: Value, call: &str) -> Value {
    json!({
        "client": "zcode",
        "plugin_version": "zcode/0.2.0",
        "session_id": format!("sess_{session}"),
        "tool_use_id": call,
        "tool_name": tool,
        "tool_input": input,
        "cwd": "/work/project",
        "project_dir": "/work/project",
    })
}

fn zcode_bash(session: &str, command: &str, call: &str) -> Value {
    zcode_call(
        session,
        "Bash",
        json!({"command": command, "description": "zcode hook test"}),
        call,
    )
}

/// ZCode's PermissionRequest hold for the call `check` asked about: the same
/// session, tool and input, naming the call's `tool_use_id`.
fn zcode_hold_body(check: &Value, tool_use_id: &str) -> Value {
    json!({
        "client": "zcode",
        "session_id": check["session_id"],
        "tool_use_id": tool_use_id,
        "tool_name": check["tool_name"],
        "tool_input": check["tool_input"],
        "remaining_ms": 600_000
    })
}

#[test]
fn only_zcode_sessions_lose_zcodes_own_prefixes() {
    assert_eq!(client_session_id("zcode", "sess_4f1c"), "4f1c");
    assert_eq!(client_session_id("zcode", "subagent_agent_77"), "77");
    assert_eq!(client_session_id("zcode", "sess_subagent_agent_77"), "77");
    assert_eq!(client_session_id("zcode", "4f1c"), "4f1c");
    // Nothing would remain: the id is kept as it is.
    assert_eq!(client_session_id("zcode", "sess_"), "sess_");
    for client in ["claude-code", "codex", "opencode", "pi", "unknown"] {
        assert_eq!(
            client_session_id(client, "sess_4f1c"),
            "sess_4f1c",
            "{client}"
        );
    }
    assert!(permission_hold::is_dialog_hold_client("zcode"));
    assert!(permission_hold::is_dialog_hold_client("claude-code"));
    for client in ["codex", "opencode", "pi", "unknown"] {
        assert!(!permission_hold::is_dialog_hold_client(client), "{client}");
    }
}

#[test]
fn a_zcode_check_keeps_its_call_and_the_plugins_prompt_context() {
    let mut body = zcode_bash("4f1c", "ls -la", "call_zc_parse");
    body["context"] = json!({
        "messages": [
            {"role": "user", "content": "list the project files"},
            {"role": "user", "content": "now show the hidden ones too"}
        ],
        "latest_requests": crate::judge_context::LATEST_REQUESTS_YES
    });
    let hook = parse_request(body.to_string().as_bytes()).unwrap();
    assert_eq!(hook.client, "zcode");
    assert_eq!(hook.session_id, "4f1c");
    assert!(hook.dialog_ask, "ZCode shows an ask in its own card");
    assert_eq!(hook.tool_call.provider, "hook:zcode");
    assert_eq!(hook.tool_call.call_id, "call_zc_parse");
    assert_eq!(hook.tool_call.name, "Bash");
    assert_eq!(hook.tool_call.arguments, body["tool_input"]);
    assert_eq!(hook.source_format, ProviderFormat::Anthropic);
    let context = hook.context.expect("the prompt context is kept");
    assert_eq!(context["messages"].as_array().unwrap().len(), 2);
    assert_eq!(
        context[crate::judge_context::LATEST_REQUESTS_KEY],
        crate::judge_context::LATEST_REQUESTS_YES
    );
    // The plugin never marks its prompts as escaped records.
    assert!(context.get(crate::judge_context::RECORDS_KEY).is_none());
}

#[tokio::test]
async fn zcode_calls_are_checked_unchanged_under_hook_zcode_and_the_bare_session() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let (status, body) = post_json(&fx.router, zcode_bash(&session, "ls", "call_zc_none")).await;
    assert_eq!(
        (status, body),
        (StatusCode::OK, json!({"decision": "none"})),
        "none is never turned into an approval"
    );
    let (status, body) = post_json(
        &fx.router,
        zcode_bash(&session, &format!("echo {MARKER}"), "call_zc_deny"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert!(
        body["reason"].as_str().is_some_and(|r| !r.is_empty()),
        "{body}"
    );
    // ZCode tools ModelWarden has no rule for keep their names and inputs.
    let patch = "*** Begin Patch\n*** Add File: notes.txt\n+hello\n*** End Patch";
    let unknown = [
        ("ApplyPatch", json!({"patch_text": patch})),
        ("js", json!({"code": "1 + 1"})),
        (
            "Agent",
            json!({"description": "List files", "prompt": "List the files", "subagent_type": "general"}),
        ),
    ];
    for (tool, input) in &unknown {
        let (status, body) = post_json(
            &fx.router,
            zcode_call(&session, tool, input.clone(), &format!("call_zc_{tool}")),
        )
        .await;
        assert_eq!(
            (status, body),
            (StatusCode::OK, json!({"decision": "none"}))
        );
    }
    let rows: Vec<_> = hook_events(&fx.state)
        .into_iter()
        .filter(|event| event.session_id == session)
        .collect();
    let names: Vec<_> = rows
        .iter()
        .map(|event| (event.provider.as_str(), event.tool_name.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("hook:zcode", "Bash"),
            ("hook:zcode", "Bash"),
            ("hook:zcode", "ApplyPatch"),
            ("hook:zcode", "js"),
            ("hook:zcode", "Agent"),
        ]
    );
    assert_eq!(rows[2].tool_args_redacted["patch_text"], patch);
    assert_eq!(rows[3].tool_args_redacted["code"], "1 + 1");
    assert!(
        rows.iter().all(|event| event
            .client_identity
            .as_deref()
            .is_some_and(|who| who.client == "zcode")),
        "the terminal is ZCode"
    );
    let raw = format!("sess_{session}");
    assert!(
        hook_events(&fx.state)
            .iter()
            .all(|event| event.session_id != raw),
        "no row is keyed by ZCode's raw sess_ form"
    );
}

#[tokio::test]
async fn a_zcode_ask_is_answered_as_ask_for_zcodes_card_and_never_held_here() {
    let fx = claude_hold_fixture().await;
    fx.state.config.write().await.approvals.hold_ttl_secs = 900;
    let session = unique_session();
    let (status, verdict) =
        post_json(&fx.router, zcode_bash(&session, &marker(), "call_zc_ask")).await;
    assert_eq!(
        (status, verdict["decision"].clone()),
        (StatusCode::OK, json!("ask")),
        "{verdict}"
    );
    assert!(
        verdict["reason"]
            .as_str()
            .is_some_and(|reason| reason.starts_with("ModelWarden asks for confirmation")),
        "{verdict}"
    );
    assert_eq!(
        verdict["hold_ttl_secs"],
        json!(permission_hold::CLAUDE_CODE_HOOK_BUDGET_SECS),
        "the dialog budget caps the hold the card names"
    );
    assert_eq!(verdict["hold_listed"], json!(true));
    assert!(
        fx.state
            .approvals_runtime
            .registry
            .pending_list()
            .iter()
            .all(|view| view.session_id != session),
        "the check itself holds nothing"
    );
    assert_eq!(ask_events(&fx.state, &session).len(), 1);
}

#[tokio::test]
async fn a_zcode_ask_without_an_approval_flow_folds_to_deny() {
    let fx = ask_fixture_without_approvals().await;
    let session = unique_session();
    let (status, body) =
        post_json(&fx.router, zcode_bash(&session, &marker(), "call_zc_fold")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], ASK_FOLDED_REASON);
}

#[tokio::test]
async fn a_zcode_hold_allows_only_after_the_operator_approved_that_exact_call() {
    let fx = claude_hold_fixture().await;
    let registry = fx.state.approvals_runtime.registry.clone();
    let session = unique_session();
    let check = zcode_bash(&session, &marker(), "call_zc_hold");
    assert_eq!(
        post_json(&fx.router, check.clone()).await.1["decision"],
        "ask"
    );

    // Only ZCode's hold naming this call claims its ask.
    let other_call = finish(spawn_hold(&fx, zcode_hold_body(&check, "call_zc_other"))).await;
    assert_eq!(other_call["answer"], "wait", "{other_call}");
    let mut claude = zcode_hold_body(&check, "call_zc_hold");
    claude["client"] = json!("claude-code");
    claude["session_id"] = json!(session);
    claude.as_object_mut().unwrap().remove("tool_use_id");
    let other_client = finish(spawn_hold(&fx, claude)).await;
    assert_eq!(other_client["answer"], "wait", "{other_client}");

    let hold = spawn_hold(&fx, zcode_hold_body(&check, "call_zc_hold"));
    let pending = wait_for_pending(&fx, &session, 1).await;
    assert_eq!(pending[0].state, PendingState::Held);
    assert_eq!(pending[0].call_id, "call_zc_hold");
    assert_eq!(pending[0].tool_name, "Bash");
    assert_eq!(registry.live_holds_for(HoldClass::ClaudeCode), 1);
    assert_eq!(
        registry.live_holds(),
        0,
        "the stream/Codex budget is untouched"
    );
    let ttl = pending[0].expires_at - pending[0].created_at;
    assert!(
        ttl <= permission_hold::CLAUDE_CODE_HOOK_BUDGET_SECS as i64,
        "{ttl}"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!hold.is_finished(), "the hold waits for an answer");
    registry.operator_decide(&pending[0].token, OperatorDecision::Approve);
    let body = finish(hold).await;
    assert_eq!(body["answer"], "allow", "{body}");
    assert_eq!(body["status"], "approved");
    let actions = final_actions(&fx.state, &session);
    for expected in ["Ask", "approval_pending", "approval_approved"] {
        assert!(
            actions.iter().any(|action| action == expected),
            "{expected} in {actions:?}"
        );
    }
    // No grant is left behind: the identical call asks again.
    let again = zcode_bash(&session, &marker(), "call_zc_hold_again");
    assert_eq!(post_json(&fx.router, again).await.1["decision"], "ask");
}

#[tokio::test]
async fn a_zcode_hold_denies_on_an_operator_deny_or_at_expiry_and_never_strikes() {
    let fx = claude_hold_fixture().await;
    let session = unique_session();
    let check = zcode_bash(&session, &marker(), "call_zc_deny_hold");
    assert_eq!(
        post_json(&fx.router, check.clone()).await.1["decision"],
        "ask"
    );
    let hold = spawn_hold(&fx, zcode_hold_body(&check, "call_zc_deny_hold"));
    let pending = wait_for_pending(&fx, &session, 1).await;
    fx.state
        .approvals_runtime
        .registry
        .operator_decide(&pending[0].token, OperatorDecision::Deny);
    let body = finish(hold).await;
    assert_eq!(body["answer"], "deny", "{body}");
    assert_eq!(body["status"], "denied");

    // Unanswered: expires to deny even with expiry_action = allow (D1).
    {
        let mut config = fx.state.config.write().await;
        config.approvals.hold_ttl_secs = 1;
        config.approvals.expiry_action = mw_core::config::ExpiryAction::Allow;
    }
    let session = unique_session();
    let check = zcode_bash(&session, &marker(), "call_zc_expire");
    assert_eq!(
        post_json(&fx.router, check.clone()).await.1["decision"],
        "ask"
    );
    let body = finish(spawn_hold(&fx, zcode_hold_body(&check, "call_zc_expire"))).await;
    assert_eq!(body["answer"], "deny", "{body}");
    assert_eq!(body["status"], "expired");
    assert!(
        final_actions(&fx.state, &session)
            .iter()
            .any(|action| action == "approval_expired")
    );
    assert!(
        !fx.state.session_denial_tracker.is_dropped(&session, true),
        "a hold deny is not a session strike"
    );
}

#[tokio::test]
async fn a_zcode_hold_without_dashboard_login_only_waits() {
    // Approvals on and entitled, but the dashboard has no password: the hold
    // is never registered, so nothing can answer `allow` (D5, D18).
    let fx = codex_hold_fixture().await;
    assert!(!fx.state.authentication.is_protected());
    let session = unique_session();
    let check = zcode_bash(&session, &marker(), "call_zc_unprotected");
    let (_, verdict) = post_json(&fx.router, check.clone()).await;
    assert_eq!(verdict["decision"], "ask", "{verdict}");
    assert_eq!(verdict["hold_listed"], json!(false));
    let (status, answer) =
        post_hold(&fx.router, zcode_hold_body(&check, "call_zc_unprotected")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["answer"], "wait", "{answer}");
    assert!(
        fx.state
            .approvals_runtime
            .registry
            .pending_list()
            .iter()
            .all(|view| view.session_id != session)
    );
}

#[tokio::test]
async fn a_zcode_call_its_route_already_evaluated_is_skipped_once_and_only_unchanged() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let input = json!({"command": format!("echo {MARKER}"), "description": "Print"});
    // The route path keyed the call by ZCode's `x-session-id`: the bare id.
    let policy_gen = dedupe::policy_generation(&*fx.state.config.read().await);
    note_proxy_evaluation_with_verdict(
        "zcode",
        policy_gen,
        &session,
        "call_zc_routed",
        "Bash",
        &input,
        NotedVerdict::Allow,
    );
    let (_, body) = post_json(
        &fx.router,
        zcode_call(&session, "Bash", input.clone(), "call_zc_routed"),
    )
    .await;
    assert_eq!(body, json!({"decision": "none"}));
    assert_eq!(session_rows(&fx.state, &session), 0, "no second audit row");
    assert_eq!(dedupe::skipped_calls(&session), vec!["call_zc_routed"]);
    // Consumed: the same call again is evaluated (the marker denies).
    let (_, body) = post_json(
        &fx.router,
        zcode_call(&session, "Bash", input.clone(), "call_zc_routed"),
    )
    .await;
    assert_eq!(body["decision"], "deny", "{body}");
    // Other arguments under a noted id are evaluated, never skipped.
    note_proxy_evaluation_with_verdict(
        "zcode",
        policy_gen,
        &session,
        "call_zc_rewritten",
        "Bash",
        &json!({"command": "echo safe", "description": "Print"}),
        NotedVerdict::Allow,
    );
    let (_, body) = post_json(
        &fx.router,
        zcode_call(&session, "Bash", input, "call_zc_rewritten"),
    )
    .await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(dedupe::skipped_calls(&session), vec!["call_zc_routed"]);
}

/// The ZCode plugin's switch (owner #2484): its UserPromptSubmit hook posts a
/// `modelwarden: …` line with ZCode's `sess_<id>`.
fn zcode_mode_switch(session: &str, mode: &str) -> Value {
    json!({
        "client": "zcode",
        "session_id": format!("sess_{session}"),
        "mode": mode,
        "duration_secs": 600,
        "origin": "user_prompt_submit",
        "plugin_offline": 1,
    })
}

#[tokio::test]
async fn a_zcode_mode_lands_on_the_bare_session_its_tool_calls_use() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let marker = format!("echo {MARKER}");

    let (_, before) = post_json(&fx.router, zcode_bash(&session, &marker, "call_zc_mode_0")).await;
    assert_eq!(before["decision"], "deny", "enforced before the switch");

    let (status, set) =
        post_session_mode(&fx.router, zcode_mode_switch(&session, "audit"), &[]).await;
    assert_eq!(status, StatusCode::OK, "{set}");
    assert_eq!(set["mode"], "audit");
    let now = session_modes::now();
    assert_eq!(
        fx.state.session_modes.active("zcode", &session, now),
        Some(mw_core::session_modes::Mode::Audit),
        "keyed by the bare id"
    );
    assert_eq!(
        fx.state
            .session_modes
            .active("zcode", &format!("sess_{session}"), now),
        None,
        "never by ZCode's sess_ form"
    );
    assert!(
        hook_events(&fx.state)
            .iter()
            .any(|event| event.session_id == session
                && event.final_action == "session_mode_set:audit"
                && event.decision_source == "zcode:user_prompt_submit"),
        "the switch is audited on the session's own rows"
    );

    // The same call is recorded, not blocked, exactly as global audit_only.
    let (_, audited) = post_json(&fx.router, zcode_bash(&session, &marker, "call_zc_mode_1")).await;
    assert_eq!(audited["decision"], "none", "{audited}");
    let row = row_for(&fx.state, "call_zc_mode_1");
    assert_eq!(row.session_id, session);
    let global = fixture(|config| config.audit_only = true).await;
    let (_, globally) = post_json(
        &global.router,
        zcode_bash(&session, &marker, "call_zc_mode_1"),
    )
    .await;
    assert_eq!(audited, globally, "the same answer as global audit_only");
    assert_eq!(
        row.final_action,
        row_for(&global.state, "call_zc_mode_1").final_action
    );

    // Heuristics only replaces it; `on` ends it and enforcement returns.
    let (status, set) = post_session_mode(
        &fx.router,
        zcode_mode_switch(&session, "heuristics_only"),
        &[],
    )
    .await;
    assert_eq!(
        (status, set["mode"].clone()),
        (StatusCode::OK, json!("heuristics_only"))
    );
    let (status, ended) =
        post_session_mode(&fx.router, zcode_mode_switch(&session, "on"), &[]).await;
    assert_eq!(
        (status, ended["ended"].clone()),
        (StatusCode::OK, json!(true))
    );
    assert!(
        hook_events(&fx.state)
            .iter()
            .any(|event| event.session_id == session && event.final_action == "session_mode_ended"),
        "the end is audited on the bare session"
    );
    let (_, after) = post_json(&fx.router, zcode_bash(&session, &marker, "call_zc_mode_2")).await;
    assert_eq!(after["decision"], "deny", "enforced again after on");
}

#[tokio::test]
async fn zcode_offline_needs_the_plugins_grant_check_and_is_signed_on_the_bare_id() {
    let mut fx = fixture(|_| {}).await;
    let ledger = mw_core::sensitive_file::private_test_tempdir().unwrap();
    fx.state.session_modes = Arc::new(mw_core::session_modes::SessionModes::open(
        ledger.path(),
        true,
        session_modes::now(),
    ));
    fx.router = hook_router(fx.state.clone());
    let session = unique_session();
    for flag in [Value::Null, json!(0), json!(2)] {
        let mut old = zcode_mode_switch(&session, "offline");
        if flag.is_null() {
            old.as_object_mut().unwrap().remove("plugin_offline");
        } else {
            old["plugin_offline"] = flag.clone();
        }
        let (status, refused) = post_session_mode(&fx.router, old, &[]).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{flag}: {refused}"
        );
        assert_eq!(refused["status"], "offline_unsupported");
    }
    let (status, set) =
        post_session_mode(&fx.router, zcode_mode_switch(&session, "offline"), &[]).await;
    assert_eq!(status, StatusCode::OK, "{set}");
    let entry = fx
        .state
        .session_modes
        .list(session_modes::now())
        .into_iter()
        .find(|entry| entry.harness == "zcode")
        .expect("the Offline entry is in the ledger");
    assert_eq!(entry.session_id, session, "the bare id the plugin checks");
    assert!(entry.signature.is_some(), "ZCode Offline is signed");
    // Only the plugin's own UserPromptSubmit origin switches a ZCode session.
    let mut foreign = zcode_mode_switch(&session, "audit");
    foreign["origin"] = json!("pi_command");
    let (status, refused) = post_session_mode(&fx.router, foreign, &[]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["status"], "invalid_origin");
}
