//! Authenticated hook endpoint for persistent per-session terminal judge
//! instructions (`/modelwarden-append-extra-judge-instructions`):
//! - `POST /v1/hooks/session-judge-instructions` (`action: "set" | "add" | "clear" | "get"`)
//! - `DELETE /v1/hooks/session-judge-instructions` (defaults `action` to `"clear"`)
//!
//! Strictly requires a verified user prompt submission origin
//! (`user_prompt_expansion`, `user_prompt_submit`, `opencode_command`,
//! `pi_command`) and rejects subagent invocations (`agent_id` present) with
//! `403 subagent_forbidden`.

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
use crate::session_judge_instructions::preview_text;

const ORIGINS: &[&str] = &[
    "user_prompt_expansion",
    "user_prompt_submit",
    "opencode_command",
    "pi_command",
];

#[derive(Deserialize)]
struct SessionJudgeInstructionsRequest {
    client: String,
    session_id: String,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    instructions: Option<String>,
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

pub(crate) async fn handle_hook_session_judge_instructions(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_inner(state, headers, body, "set").await
}

pub(crate) async fn handle_hook_session_judge_instructions_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_inner(state, headers, body, "clear").await
}

async fn handle_inner(
    state: AppState,
    headers: HeaderMap,
    body: Bytes,
    default_action: &str,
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
    let Ok(req) = serde_json::from_slice::<SessionJudgeInstructionsRequest>(&body) else {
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
            "subagents cannot modify or clear session judge instructions",
        );
    }
    let origin = req.origin.as_deref().unwrap_or_default();
    if !ORIGINS.contains(&origin) {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
            "session judge instructions may only be changed from a user prompt submission hook",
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
    let action = req.action.as_deref().unwrap_or(default_action);
    match action {
        "set" => {
            let Some(instructions) = req
                .instructions
                .as_deref()
                .filter(|text| !text.trim().is_empty())
            else {
                return refused(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "missing_instructions",
                    "instructions text is required for action=set",
                );
            };
            let config = state.config.read().await.clone();
            state
                .session_judge_instructions
                .set_idle_ttl_secs(config.judge.session_instructions_idle_ttl_secs);
            let Some(stored) = state.session_judge_instructions.set_explicit(
                &req.client,
                &session_id,
                instructions,
                &config,
                now(),
            ) else {
                return refused(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "missing_instructions",
                    "instructions text is required for action=set",
                );
            };
            let preview = preview_text(&stored, 220);
            Json(json!({
                "ok": true,
                "action": "set",
                "active": true,
                "instructions": stored,
                "preview": preview,
                "message": "Session judge instructions saved.",
            }))
            .into_response()
        }
        "add" => {
            let Some(instructions) = req
                .instructions
                .as_deref()
                .filter(|text| !text.trim().is_empty())
            else {
                return refused(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "missing_instructions",
                    "instructions text is required for action=add",
                );
            };
            let config = state.config.read().await.clone();
            state
                .session_judge_instructions
                .set_idle_ttl_secs(config.judge.session_instructions_idle_ttl_secs);
            let Some(stored) = state.session_judge_instructions.append_explicit(
                &req.client,
                &session_id,
                instructions,
                &config,
                now(),
            ) else {
                return refused(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "missing_instructions",
                    "instructions text is required for action=add",
                );
            };
            let preview = preview_text(&stored, 220);
            Json(json!({
                "ok": true,
                "action": "add",
                "active": true,
                "instructions": stored,
                "preview": preview,
                "message": "Session judge instructions updated.",
            }))
            .into_response()
        }
        "clear" => {
            let cleared = state
                .session_judge_instructions
                .clear_explicit(&req.client, &session_id);
            Json(json!({
                "ok": true,
                "action": "clear",
                "active": false,
                "instructions": serde_json::Value::Null,
                "preview": "",
                "message": if cleared {
                    "Session judge instructions cleared."
                } else {
                    "No active session judge instructions to clear."
                },
            }))
            .into_response()
        }
        "get" => {
            let ttl_secs = state
                .config
                .read()
                .await
                .judge
                .session_instructions_idle_ttl_secs;
            state.session_judge_instructions.set_idle_ttl_secs(ttl_secs);
            let current =
                state
                    .session_judge_instructions
                    .get_explicit(&req.client, &session_id, now());
            match current {
                Some(instructions) => {
                    let preview = preview_text(&instructions, 220);
                    Json(json!({
                        "ok": true,
                        "action": "get",
                        "active": true,
                        "instructions": instructions,
                        "preview": preview,
                        "message": "Active session judge instructions.",
                    }))
                    .into_response()
                }
                None => Json(json!({
                    "ok": true,
                    "action": "get",
                    "active": false,
                    "instructions": serde_json::Value::Null,
                    "preview": "",
                    "message": "No active session judge instructions.",
                }))
                .into_response(),
            }
        }
        _ => refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_action",
            "action must be 'set', 'add', 'clear', or 'get'",
        ),
    }
}
