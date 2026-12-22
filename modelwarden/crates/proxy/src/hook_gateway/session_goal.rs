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
use crate::auth::{validate_anthropic_api_key, validate_api_key};
use crate::response::current_unix_time;
use crate::server::AppState;

const ORIGINS: &[&str] = &[
    "user_prompt_expansion",
    "user_prompt_submit",
    "opencode_command",
    "pi_command",
];

const PLUGIN_COMMAND_ORIGINS: &[(&str, &str)] =
    &[("opencode_command", "opencode"), ("pi_command", "pi")];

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

fn has_subagent_header(headers: &HeaderMap) -> bool {
    ["x-modelwarden-agent-id", "x-subagent-id", "x-agent-id"]
        .iter()
        .any(|name| {
            headers
                .get(*name)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| !v.trim().is_empty())
        })
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
        })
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
    match headers
        .get("x-modelwarden-client")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(hdr) => hdr.eq_ignore_ascii_case(req_client),
        None => true,
    }
}

fn header_session_matches(headers: &HeaderMap, req_session_id: &str) -> bool {
    for name in ["x-modelwarden-session", "x-session-id"] {
        if let Some(hdr) = headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            && hdr != req_session_id
        {
            return false;
        }
    }
    true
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
    let has_key = {
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        let has_key = client_key.key_for_config(&config).ok().flatten().is_some();
        if !has_key && is_remote {
            return error(StatusCode::UNAUTHORIZED, "API key required");
        }
        if !validate_api_key(&headers, &config, &client_key)
            && !validate_anthropic_api_key(&headers, &config, &client_key)
        {
            return error(StatusCode::UNAUTHORIZED, "Invalid API key");
        }
        has_key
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
    if !ORIGINS.contains(&origin)
        || PLUGIN_COMMAND_ORIGINS
            .iter()
            .any(|(command, client)| (origin == *command) != (req.client == *client))
    {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
            "session goals may only be changed from a user prompt submission hook",
        );
    }
    // S-3: reject self-asserted `origin: "user_prompt_submit"` (or any prompt
    // origin) when no hook/client credential is configured to authenticate it.
    if !has_key {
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
    // Do not allow non-loopback callers to pin a session goal via the client
    // API key alone (matches session_judge_instructions R19-B1 / R20-B).
    if is_remote && action != "clear" {
        return refused(
            StatusCode::FORBIDDEN,
            "remote_goal_forbidden",
            "remote callers cannot pin a session goal",
        );
    }
    match action {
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
    let has_key = {
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        let has_key = client_key.key_for_config(&config).ok().flatten().is_some();
        if !has_key && is_remote {
            return error(StatusCode::UNAUTHORIZED, "API key required");
        }
        if !validate_api_key(&headers, &config, &client_key)
            && !validate_anthropic_api_key(&headers, &config, &client_key)
        {
            return error(StatusCode::UNAUTHORIZED, "Invalid API key");
        }
        has_key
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
    if !ORIGINS.contains(&origin)
        || PLUGIN_COMMAND_ORIGINS
            .iter()
            .any(|(command, client)| (origin == *command) != (req.client == *client))
    {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
            "session goals may only be cleared from a user prompt submission hook",
        );
    }
    if !has_key {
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
    async fn s3_remote_peer_cannot_pin_session_goal_but_can_clear_and_loopback_can_set() {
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

        let remote_clear =
            handle_hook_session_goal(State(state.clone()), remote_peer, mk_headers(), clear_body)
                .await;
        assert_eq!(remote_clear.status(), StatusCode::OK);

        let local_set =
            handle_hook_session_goal(State(state), loopback_peer, mk_headers(), set_body).await;
        assert_eq!(local_set.status(), StatusCode::OK);
    }
}
