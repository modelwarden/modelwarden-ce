//! Free ZCode hook controls (`client: "zcode"`, plugin 0.2.0).
//! Native tool names and inputs are checked unchanged under hook:zcode and the
//! bare session id; matching routed calls consume their dedupe note only once.
//! Covers folded-Ask denial, audit identity and signed session modes.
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
async fn a_zcode_ask_without_an_approval_flow_folds_to_deny() {
    let fx = fixture(ask_configure).await;
    let session = unique_session();
    let (status, body) =
        post_json(&fx.router, zcode_bash(&session, &marker(), "call_zc_fold")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(body["reason"], ASK_FOLDED_REASON);
}

#[tokio::test]
async fn a_zcode_call_its_route_already_evaluated_is_skipped_once_and_only_unchanged() {
    let fx = fixture(|_| {}).await;
    let session = unique_session();
    let input = json!({"command": format!("echo {MARKER}"), "description": "Print"});
    // The route path keyed the call by ZCode's `x-session-id`: the bare id.
    note_proxy_evaluation(&session, "call_zc_routed", "Bash", &input);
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
    note_proxy_evaluation(
        &session,
        "call_zc_rewritten",
        "Bash",
        &json!({"command": "echo safe", "description": "Print"}),
    );
    let (_, body) = post_json(
        &fx.router,
        zcode_call(&session, "Bash", input, "call_zc_rewritten"),
    )
    .await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert_eq!(dedupe::skipped_calls(&session), vec!["call_zc_routed"]);
}

/// The ZCode plugin's switch: its UserPromptSubmit hook posts a `modelwarden:
/// …` line with ZCode's `sess_<id>`.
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
