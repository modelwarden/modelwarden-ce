//! Authenticated hook endpoint for persistent session goal pinning & clearing:
//! - `POST /v1/hooks/session-goal` (`action: "set" | "clear"`)
//! - `DELETE /v1/hooks/session-goal` (clear)
//!
//! Strictly requires a verified user prompt submission origin (`user_prompt_submit`,
//! `user_prompt_expansion`, `opencode_command`, `pi_command`) and rejects
//! subagent invocations (`agent_id` present) so subagents can never set, widen,
//! or clear the parent session's pinned goal.

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use mw_core::session_modes::valid_session_id;
use serde::Deserialize;
use serde_json::json;

use super::error;
use crate::auth::validate_hook_client_key;
use crate::response::current_unix_time;
use crate::server::AppState;

const ORIGINS: &[&str] = &[
    "user_prompt_expansion",
    "user_prompt_submit",
    "opencode_command",
    "pi_command",
    "hermes_command",
    "operator_cli",
];

const PLUGIN_COMMAND_ORIGINS: &[(&str, &str)] = &[
    ("opencode_command", "opencode"),
    ("pi_command", "pi"),
    ("hermes_command", "hermes"),
];

fn origin_valid_for_client(origin: &str, client: &str) -> bool {
    if !ORIGINS.contains(&origin) {
        return false;
    }
    if origin == "operator_cli" {
        return true;
    }
    let normalized = mw_core::config::normalize_hook_client_label(client);
    if let Some((_, bound_client)) = PLUGIN_COMMAND_ORIGINS
        .iter()
        .find(|(command, _)| *command == origin)
    {
        return normalized == *bound_client || (*bound_client == "pi" && normalized == "pi-bolt");
    }
    !PLUGIN_COMMAND_ORIGINS.iter().any(|(_, bound_client)| {
        (*bound_client == normalized || (*bound_client == "pi" && normalized == "pi-bolt"))
            && *bound_client != "hermes"
    })
}

#[derive(Deserialize)]
struct SessionGoalRequest {
    client: String,
    session_id: String,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    goal: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    agent_id: Option<String>,
}

fn now() -> u64 {
    u64::try_from(current_unix_time()).unwrap_or(0)
}

fn refused(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({ "ok": false, "status": code, "error": message })),
    )
        .into_response()
}

pub(super) fn has_subagent_header(headers: &HeaderMap) -> bool {
    ["x-modelwarden-agent-id", "x-subagent-id", "x-agent-id"]
        .iter()
        .any(|name| {
            headers
                .get_all(*name)
                .iter()
                .any(|v| v.to_str().ok().is_some_and(|text| !text.trim().is_empty()))
        })
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let mut saw_any = false;
    for value in headers.get_all(axum::http::header::CONTENT_TYPE) {
        saw_any = true;
        let Ok(raw) = value.to_str() else {
            return false;
        };
        let is_json = raw
            .split(';')
            .next()
            .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"));
        if !is_json {
            return false;
        }
    }
    saw_any
}

fn valid_hook_goal_session(session_id: &str) -> bool {
    valid_session_id(session_id)
        && !session_id.contains("..")
        && !session_id.contains('/')
        && !session_id.contains('\\')
        && !session_id.contains('%')
        && !session_id
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn header_client_matches(headers: &HeaderMap, req_client: &str) -> bool {
    for value in headers.get_all("x-modelwarden-client") {
        let Ok(raw) = value.to_str() else {
            return false;
        };
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(req_client) {
            return false;
        }
    }
    true
}

fn header_session_matches(headers: &HeaderMap, req_session_id: &str) -> bool {
    for name in ["x-modelwarden-session", "x-session-id"] {
        for value in headers.get_all(name) {
            let Ok(raw) = value.to_str() else {
                return false;
            };
            let trimmed = raw.trim();
            if !trimmed.is_empty() && trimmed != req_session_id {
                return false;
            }
        }
    }
    true
}

fn has_presented_api_key(headers: &HeaderMap) -> bool {
    headers.contains_key(axum::http::header::AUTHORIZATION) || headers.contains_key("x-api-key")
}

struct SessionGoalAuthState {
    has_key: bool,
    key_resolve_err: bool,
    key_valid: bool,
    judge_cfg: mw_core::config::JudgeConfig,
}

async fn precheck_session_goal_auth(
    state: &AppState,
    headers: &HeaderMap,
    is_remote: bool,
) -> Result<SessionGoalAuthState, Response> {
    let presented_key = has_presented_api_key(headers);
    let config = state.config.read().await;
    let client_key = state.client_key.snapshot();
    let key_result = client_key.key_for_config(&config);
    let has_key = matches!(key_result, Ok(Some(_)));
    let key_resolve_err = key_result.is_err();
    let key_valid = validate_hook_client_key(headers, &config, &client_key);
    if is_remote && !has_key {
        return Err(error(StatusCode::UNAUTHORIZED, "API key required"));
    }
    if is_remote && !key_valid {
        return Err(error(StatusCode::UNAUTHORIZED, "Invalid API key"));
    }
    if !is_remote && presented_key && (has_key || key_resolve_err) && !key_valid {
        return Err(error(StatusCode::UNAUTHORIZED, "Invalid API key"));
    }
    let every_client_requires_key = config.judge.session_instructions_require_api_key
        && config
            .judge
            .session_instructions_require_api_key_by_client
            .values()
            .all(|&required| required);
    if !is_remote && every_client_requires_key && (has_key || key_resolve_err) && !key_valid {
        return Err(error(StatusCode::UNAUTHORIZED, "Invalid API key"));
    }
    Ok(SessionGoalAuthState {
        has_key,
        key_resolve_err,
        key_valid,
        judge_cfg: config.judge.clone(),
    })
}

pub(crate) async fn handle_hook_session_goal(
    State(state): State<AppState>,
    connect_info: Option<
        axum::Extension<axum::extract::ConnectInfo<crate::response::PeerConnectAddr>>,
    >,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = super::surrogates::replace_lone_surrogate_escapes(body);
    let is_remote = crate::response::remote_peer_ip_from_connect_info(connect_info)
        .is_some_and(|ip| !ip.is_loopback());
    let auth = match precheck_session_goal_auth(&state, &headers, is_remote).await {
        Ok(auth) => auth,
        Err(resp) => return resp,
    };
    if !is_json_content_type(&headers) {
        return refused(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid_content_type",
            "expected application/json content type",
        );
    }
    if has_subagent_header(&headers) {
        return refused(
            StatusCode::FORBIDDEN,
            "subagent_forbidden",
            "subagents cannot set or clear a session goal",
        );
    }
    let Ok(req) = serde_json::from_slice::<SessionGoalRequest>(&body) else {
        return refused(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "expected client and session_id",
        );
    };
    let requires_key = auth
        .judge_cfg
        .session_instructions_requires_api_key_for(&req.client);
    if !is_remote && requires_key && (auth.has_key || auth.key_resolve_err) && !auth.key_valid {
        return error(StatusCode::UNAUTHORIZED, "Invalid API key");
    }
    if req
        .agent_id
        .as_deref()
        .is_some_and(|id| !id.trim().is_empty())
    {
        return refused(
            StatusCode::FORBIDDEN,
            "subagent_forbidden",
            "subagents cannot set or clear a session goal",
        );
    }
    let origin = req.origin.as_deref().unwrap_or_default();
    let _ = PLUGIN_COMMAND_ORIGINS;
    if !origin_valid_for_client(origin, &req.client) {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
            "session goals may only be changed from a user prompt submission hook",
        );
    }
    // S-3: reject self-asserted `origin: "user_prompt_submit"` (or any prompt
    // origin) when API-key auth is required for this client and no hook/client
    // credential is configured to authenticate it.
    if requires_key && !auth.has_key {
        return refused(
            StatusCode::FORBIDDEN,
            "hook_auth_required",
            "a configured API key is required to change a session goal",
        );
    }
    if !super::is_client_label(&req.client) || !valid_hook_goal_session(&req.session_id) {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_session",
            "valid client label and session_id are required",
        );
    }
    if !header_client_matches(&headers, &req.client) {
        return refused(
            StatusCode::FORBIDDEN,
            "client_mismatch",
            "client header does not match request client",
        );
    }
    if !header_session_matches(&headers, &req.session_id) {
        return refused(
            StatusCode::FORBIDDEN,
            "session_mismatch",
            "session header does not match request session_id",
        );
    }
    let session_id = super::client_session_id(&req.client, &req.session_id);
    let action = req.action.as_deref().unwrap_or("set");
    // Do not allow non-loopback callers to pin or clear a session goal via the
    // client API key alone (R19-B1 / R20-B / H6-07).
    if is_remote {
        return refused(
            StatusCode::FORBIDDEN,
            "remote_goal_forbidden",
            "remote callers cannot modify or clear a session goal",
        );
    }
    match action {
        "get" | "show" => {
            let scope = crate::session_goal::SessionGoalStore::scope_key(&req.client, &session_id);
            let active = state.session_goals.get_active(&scope, now());
            Json(json!({ "ok": true, "goal": active })).into_response()
        }
        "clear" => {
            let scope = crate::session_goal::SessionGoalStore::scope_key(&req.client, &session_id);
            match state.session_goals.try_clear_scope(&scope) {
                Ok(cleared) => Json(json!({ "ok": true, "cleared": cleared })).into_response(),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to clear session goal");
                    refused(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "goal_store_unavailable",
                        "session goal store could not be updated",
                    )
                }
            }
        }
        "set" => {
            let Some(goal) = req.goal.as_deref().filter(|g| !g.trim().is_empty()) else {
                return refused(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "missing_goal",
                    "goal text is required for action=set",
                );
            };
            let config = state.config.read().await.clone();
            match state.session_goals.try_set_explicit(
                &req.client,
                &session_id,
                goal,
                &config,
                now(),
            ) {
                Ok(stored) => Json(json!({ "ok": stored.is_some(), "pinned": stored.is_some() }))
                    .into_response(),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to persist session goal");
                    refused(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "goal_store_unavailable",
                        "session goal store could not be updated",
                    )
                }
            }
        }
        _ => refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_action",
            "action must be 'set' or 'clear'",
        ),
    }
}

pub(crate) async fn handle_hook_session_goal_delete(
    State(state): State<AppState>,
    connect_info: Option<
        axum::Extension<axum::extract::ConnectInfo<crate::response::PeerConnectAddr>>,
    >,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = super::surrogates::replace_lone_surrogate_escapes(body);
    let is_remote = crate::response::remote_peer_ip_from_connect_info(connect_info)
        .is_some_and(|ip| !ip.is_loopback());
    let auth = match precheck_session_goal_auth(&state, &headers, is_remote).await {
        Ok(auth) => auth,
        Err(resp) => return resp,
    };
    if !is_json_content_type(&headers) {
        return refused(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid_content_type",
            "expected application/json content type",
        );
    }
    if has_subagent_header(&headers) {
        return refused(
            StatusCode::FORBIDDEN,
            "subagent_forbidden",
            "subagents cannot clear a session goal",
        );
    }
    let Ok(req) = serde_json::from_slice::<SessionGoalRequest>(&body) else {
        return refused(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "expected client and session_id",
        );
    };
    let requires_key = auth
        .judge_cfg
        .session_instructions_requires_api_key_for(&req.client);
    if !is_remote && requires_key && (auth.has_key || auth.key_resolve_err) && !auth.key_valid {
        return error(StatusCode::UNAUTHORIZED, "Invalid API key");
    }
    if req
        .agent_id
        .as_deref()
        .is_some_and(|id| !id.trim().is_empty())
    {
        return refused(
            StatusCode::FORBIDDEN,
            "subagent_forbidden",
            "subagents cannot clear a session goal",
        );
    }
    let origin = req.origin.as_deref().unwrap_or_default();
    let _ = PLUGIN_COMMAND_ORIGINS;
    if !origin_valid_for_client(origin, &req.client) {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
            "session goals may only be cleared from a user prompt submission hook",
        );
    }
    if requires_key && !auth.has_key {
        return refused(
            StatusCode::FORBIDDEN,
            "hook_auth_required",
            "a configured API key is required to clear a session goal",
        );
    }
    if !super::is_client_label(&req.client) || !valid_hook_goal_session(&req.session_id) {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_session",
            "valid client label and session_id are required",
        );
    }
    if !header_client_matches(&headers, &req.client) {
        return refused(
            StatusCode::FORBIDDEN,
            "client_mismatch",
            "client header does not match request client",
        );
    }
    if !header_session_matches(&headers, &req.session_id) {
        return refused(
            StatusCode::FORBIDDEN,
            "session_mismatch",
            "session header does not match request session_id",
        );
    }
    if is_remote {
        return refused(
            StatusCode::FORBIDDEN,
            "remote_goal_forbidden",
            "remote callers cannot modify or clear a session goal",
        );
    }
    let session_id = super::client_session_id(&req.client, &req.session_id);
    let scope = crate::session_goal::SessionGoalStore::scope_key(&req.client, &session_id);
    match state.session_goals.try_clear_scope(&scope) {
        Ok(cleared) => Json(json!({ "ok": true, "cleared": cleared })).into_response(),
        Err(err) => {
            tracing::warn!(error = %err, "failed to clear session goal");
            refused(
                StatusCode::SERVICE_UNAVAILABLE,
                "goal_store_unavailable",
                "session goal store could not be updated",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_session_goal_plugin_origin_binding_and_session_header_match() {
        let mut headers = HeaderMap::new();
        headers.insert("x-session-id", "sess-1".parse().unwrap());
        assert!(header_session_matches(&headers, "sess-1"));
        assert!(!header_session_matches(&headers, "sess-2"));
        assert!(
            PLUGIN_COMMAND_ORIGINS
                .iter()
                .any(|(origin, client)| *origin == "opencode_command" && *client == "opencode")
        );
    }

    #[tokio::test]
    async fn s3_remote_peer_cannot_pin_or_clear_session_goal_and_loopback_can_set_and_clear() {
        let mut config = mw_core::config::ModelWardenConfig::default_valid();
        config.api_key = "client-key-secret".into();
        let state = crate::server::test_state(config);
        let mk_headers = || {
            let mut h = HeaderMap::new();
            h.insert("content-type", "application/json".parse().unwrap());
            h.insert("authorization", "Bearer client-key-secret".parse().unwrap());
            h
        };
        let remote_peer = Some(axum::Extension(axum::extract::ConnectInfo(
            crate::response::PeerConnectAddr("172.17.0.2:12345".parse().unwrap()),
        )));
        let loopback_peer = Some(axum::Extension(axum::extract::ConnectInfo(
            crate::response::PeerConnectAddr("127.0.0.1:12345".parse().unwrap()),
        )));
        let set_body = Bytes::from_static(
            br#"{"client":"claude_code","session_id":"sess-remote-1","action":"set","origin":"user_prompt_submit","goal":"read only"}"#,
        );
        let clear_body = Bytes::from_static(
            br#"{"client":"claude_code","session_id":"sess-remote-1","action":"clear","origin":"user_prompt_submit"}"#,
        );

        let remote_set = handle_hook_session_goal(
            State(state.clone()),
            remote_peer,
            mk_headers(),
            set_body.clone(),
        )
        .await;
        assert_eq!(remote_set.status(), StatusCode::FORBIDDEN);

        let remote_clear = handle_hook_session_goal(
            State(state.clone()),
            remote_peer,
            mk_headers(),
            clear_body.clone(),
        )
        .await;
        assert_eq!(remote_clear.status(), StatusCode::FORBIDDEN);

        let remote_delete = handle_hook_session_goal_delete(
            State(state.clone()),
            remote_peer,
            mk_headers(),
            clear_body.clone(),
        )
        .await;
        assert_eq!(remote_delete.status(), StatusCode::FORBIDDEN);

        let local_set =
            handle_hook_session_goal(State(state.clone()), loopback_peer, mk_headers(), set_body)
                .await;
        assert_eq!(local_set.status(), StatusCode::OK);

        let local_delete =
            handle_hook_session_goal_delete(State(state), loopback_peer, mk_headers(), clear_body)
                .await;
        assert_eq!(local_delete.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn session_goal_hook_auth_policy_enforces_defaults_all_harnesses_overrides_wrong_key_and_remote()
     {
        let loopback = Some(axum::Extension(axum::extract::ConnectInfo(
            crate::response::PeerConnectAddr("127.0.0.1:43001".parse().unwrap()),
        )));
        let remote = Some(axum::Extension(axum::extract::ConnectInfo(
            crate::response::PeerConnectAddr("198.51.100.8:43001".parse().unwrap()),
        )));
        let json_hdrs = |auth: Option<(&'static str, &str)>| {
            let mut h = HeaderMap::new();
            h.insert("content-type", "application/json".parse().unwrap());
            if let Some((name, val)) = auth {
                h.insert(name, val.parse().unwrap());
            }
            h
        };
        let origin_for = |client: &str| match client {
            "opencode" => "opencode_command",
            "pi" => "pi_command",
            _ => "user_prompt_submit",
        };

        // 1. Default (`true`) with no key -> 403 `hook_auth_required` on set and DELETE.
        let state_default =
            crate::server::test_state(mw_core::config::ModelWardenConfig::default_valid());
        let set_body = Bytes::from(
            json!({
                "client": "claude-code",
                "session_id": "goal-default-1",
                "action": "set",
                "origin": "user_prompt_submit",
                "goal": "Stay read-only"
            })
            .to_string(),
        );
        let resp = handle_hook_session_goal(
            State(state_default.clone()),
            loopback,
            json_hdrs(None),
            set_body.clone(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["status"], "hook_auth_required");

        let del_resp = handle_hook_session_goal_delete(
            State(state_default),
            loopback,
            json_hdrs(None),
            set_body.clone(),
        )
        .await;
        assert_eq!(del_resp.status(), StatusCode::FORBIDDEN);

        // 2. Global `false` admits loopback across all 7 harnesses (both `!has_key` and `has_key`).
        for configured_key in ["", "goal-loopback-secret"] {
            let mut cfg = mw_core::config::ModelWardenConfig::default_valid();
            cfg.api_key = configured_key.into();
            cfg.judge.session_instructions_require_api_key = false;
            let state = crate::server::test_state(cfg);
            for client in [
                "claude-code",
                "claude_code",
                "cc",
                "codex",
                "pi",
                "opencode",
                "zcode",
                "antigravity",
                "agy",
                "vibe",
            ] {
                let set_payload = Bytes::from(
                    json!({
                        "client": client,
                        "session_id": format!("goal-all7-{client}"),
                        "action": "set",
                        "origin": origin_for(client),
                        "goal": format!("Goal for {client}")
                    })
                    .to_string(),
                );
                let resp = handle_hook_session_goal(
                    State(state.clone()),
                    loopback,
                    json_hdrs(None),
                    set_payload,
                )
                .await;
                assert_eq!(
                    resp.status(),
                    StatusCode::OK,
                    "goal set failed for {client} key={configured_key:?}"
                );

                let clear_payload = Bytes::from(
                    json!({
                        "client": client,
                        "session_id": format!("goal-all7-{client}"),
                        "origin": origin_for(client),
                    })
                    .to_string(),
                );
                let del_resp = handle_hook_session_goal_delete(
                    State(state.clone()),
                    loopback,
                    json_hdrs(None),
                    clear_payload,
                )
                .await;
                assert_eq!(del_resp.status(), StatusCode::OK, "goal delete {client}");
            }

            if !configured_key.is_empty() {
                for wrong_hdr in [
                    ("authorization", "Bearer bad-secret"),
                    ("x-api-key", "bad-secret"),
                ] {
                    let resp = handle_hook_session_goal(
                        State(state.clone()),
                        loopback,
                        json_hdrs(Some(wrong_hdr)),
                        set_body.clone(),
                    )
                    .await;
                    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

                    let del_resp = handle_hook_session_goal_delete(
                        State(state.clone()),
                        loopback,
                        json_hdrs(Some(wrong_hdr)),
                        set_body.clone(),
                    )
                    .await;
                    assert_eq!(del_resp.status(), StatusCode::UNAUTHORIZED);
                }
            }

            // Remote ALWAYS requires key even when global=false and stays blocked from setting.
            let remote_unauth = handle_hook_session_goal(
                State(state.clone()),
                remote,
                json_hdrs(None),
                set_body.clone(),
            )
            .await;
            assert_eq!(remote_unauth.status(), StatusCode::UNAUTHORIZED);

            let remote_del_unauth = handle_hook_session_goal_delete(
                State(state.clone()),
                remote,
                json_hdrs(None),
                set_body.clone(),
            )
            .await;
            assert_eq!(remote_del_unauth.status(), StatusCode::UNAUTHORIZED);

            if !configured_key.is_empty() {
                let remote_set_valid = handle_hook_session_goal(
                    State(state.clone()),
                    remote,
                    json_hdrs(Some(("authorization", &format!("Bearer {configured_key}")))),
                    set_body.clone(),
                )
                .await;
                assert_eq!(remote_set_valid.status(), StatusCode::FORBIDDEN);
            }
        }

        // 3. Per-client overrides: `claude-code: true`, `codex: false`.
        for configured_key in ["", "goal-override-secret"] {
            let mut cfg = mw_core::config::ModelWardenConfig::default_valid();
            cfg.api_key = configured_key.into();
            cfg.judge.session_instructions_require_api_key = true;
            cfg.judge
                .session_instructions_require_api_key_by_client
                .insert("claude-code".into(), true);
            cfg.judge
                .session_instructions_require_api_key_by_client
                .insert("codex".into(), false);
            let state = crate::server::test_state(cfg);

            let cc_payload = Bytes::from(
                json!({
                    "client": "cc",
                    "session_id": "goal-override-cc",
                    "action": "set",
                    "origin": "user_prompt_submit",
                    "goal": "CC goal"
                })
                .to_string(),
            );
            let cc_resp = handle_hook_session_goal(
                State(state.clone()),
                loopback,
                json_hdrs(None),
                cc_payload,
            )
            .await;
            let expected_cc = if configured_key.is_empty() {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::UNAUTHORIZED
            };
            assert_eq!(cc_resp.status(), expected_cc);

            let codex_payload = Bytes::from(
                json!({
                    "client": "codex",
                    "session_id": "goal-override-codex",
                    "action": "set",
                    "origin": "user_prompt_submit",
                    "goal": "Codex goal"
                })
                .to_string(),
            );
            let codex_resp =
                handle_hook_session_goal(State(state), loopback, json_hdrs(None), codex_payload)
                    .await;
            assert_eq!(codex_resp.status(), StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn h130_10_duplicate_client_session_and_content_type_headers_fail_closed() {
        let mut cfg = mw_core::config::ModelWardenConfig::default_valid();
        cfg.api_key = "dup-secret".into();
        cfg.judge.session_instructions_require_api_key = false;
        let state = crate::server::test_state(cfg);
        let loopback = Some(axum::Extension(axum::extract::ConnectInfo(
            crate::response::PeerConnectAddr("127.0.0.1:44445".parse().unwrap()),
        )));
        let body = Bytes::from(
            json!({
                "client": "codex",
                "session_id": "goal-dup-1",
                "action": "set",
                "origin": "user_prompt_submit",
                "goal": "Ship safely"
            })
            .to_string(),
        );

        let mut dup_client = HeaderMap::new();
        dup_client.insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        );
        dup_client.append(
            "x-modelwarden-client",
            axum::http::HeaderValue::from_static("codex"),
        );
        dup_client.append(
            "x-modelwarden-client",
            axum::http::HeaderValue::from_static("claude-code"),
        );
        let resp =
            handle_hook_session_goal(State(state.clone()), loopback, dup_client, body.clone())
                .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let mut dup_session = HeaderMap::new();
        dup_session.insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        );
        dup_session.append(
            "x-session-id",
            axum::http::HeaderValue::from_static("goal-dup-1"),
        );
        dup_session.append(
            "x-session-id",
            axum::http::HeaderValue::from_static("other-session"),
        );
        let resp =
            handle_hook_session_goal(State(state.clone()), loopback, dup_session, body.clone())
                .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let mut dup_ct = HeaderMap::new();
        dup_ct.append(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        );
        dup_ct.append(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("text/plain"),
        );
        let resp = handle_hook_session_goal(State(state), loopback, dup_ct, body).await;
        assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
}
