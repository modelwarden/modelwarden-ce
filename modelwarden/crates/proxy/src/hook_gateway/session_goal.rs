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

pub(crate) async fn handle_hook_session_goal(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = super::surrogates::replace_lone_surrogate_escapes(body);
    {
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        if !validate_api_key(&headers, &config, &client_key)
            && !validate_anthropic_api_key(&headers, &config, &client_key)
        {
            return error(StatusCode::UNAUTHORIZED, "Invalid API key");
        }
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
    if !ORIGINS.contains(&origin) {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
            "session goals may only be changed from a user prompt submission hook",
        );
    }
    if !super::is_client_label(&req.client) || !valid_session_id(&req.session_id) {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_session",
            "valid client label and session_id are required",
        );
    }
    let session_id = super::client_session_id(&req.client, &req.session_id);
    let action = req.action.as_deref().unwrap_or("set");
    match action {
        "clear" => {
            let cleared = state.session_goals.clear_explicit(&req.client, &session_id);
            Json(json!({ "ok": true, "cleared": cleared })).into_response()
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
            let stored =
                state
                    .session_goals
                    .set_explicit(&req.client, &session_id, goal, &config, now());
            Json(json!({ "ok": stored.is_some(), "pinned": stored.is_some() })).into_response()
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
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = super::surrogates::replace_lone_surrogate_escapes(body);
    {
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        if !validate_api_key(&headers, &config, &client_key)
            && !validate_anthropic_api_key(&headers, &config, &client_key)
        {
            return error(StatusCode::UNAUTHORIZED, "Invalid API key");
        }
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
    if !ORIGINS.contains(&origin) {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
            "session goals may only be cleared from a user prompt submission hook",
        );
    }
    if !super::is_client_label(&req.client) || !valid_session_id(&req.session_id) {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_session",
            "valid client label and session_id are required",
        );
    }
    let session_id = super::client_session_id(&req.client, &req.session_id);
    let cleared = state.session_goals.clear_explicit(&req.client, &session_id);
    Json(json!({ "ok": true, "cleared": cleared })).into_response()
}
