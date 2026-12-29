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
use crate::auth::validate_hook_client_key;
use crate::response::current_unix_time;
use crate::server::AppState;
use crate::session_judge_instructions::preview_text;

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

fn has_subagent_header(headers: &HeaderMap) -> bool {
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

fn valid_hook_sji_session(session_id: &str) -> bool {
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

pub(crate) async fn handle_hook_session_judge_instructions(
    State(state): State<AppState>,
    connect_info: Option<
        axum::Extension<axum::extract::ConnectInfo<crate::response::PeerConnectAddr>>,
    >,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_inner(state, connect_info, headers, body, "set").await
}

pub(crate) async fn handle_hook_session_judge_instructions_delete(
    State(state): State<AppState>,
    connect_info: Option<
        axum::Extension<axum::extract::ConnectInfo<crate::response::PeerConnectAddr>>,
    >,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_inner(state, connect_info, headers, body, "clear").await
}

fn has_presented_api_key(headers: &HeaderMap) -> bool {
    headers.contains_key(axum::http::header::AUTHORIZATION)
        || headers.contains_key("x-api-key")
        || headers.contains_key("x-modelwarden-client-key")
}

async fn handle_inner(
    state: AppState,
    connect_info: Option<
        axum::Extension<axum::extract::ConnectInfo<crate::response::PeerConnectAddr>>,
    >,
    headers: HeaderMap,
    body: Bytes,
    default_action: &str,
) -> Response {
    let body = super::surrogates::replace_lone_surrogate_escapes(body);
    let is_remote = crate::response::remote_peer_ip_from_connect_info(connect_info)
        .is_some_and(|ip| !ip.is_loopback());
    let presented_key = has_presented_api_key(&headers);
    let (has_key, key_resolve_err, key_valid, judge_auth_cfg) = {
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        let key_result = client_key.key_for_config(&config);
        let has_key = matches!(key_result, Ok(Some(_)));
        let key_resolve_err = key_result.is_err();
        let key_valid = validate_hook_client_key(&headers, &config, &client_key);
        if is_remote && !has_key {
            return error(StatusCode::UNAUTHORIZED, "API key required");
        }
        if is_remote && !key_valid {
            return error(StatusCode::UNAUTHORIZED, "Invalid API key");
        }
        // Loopback: if caller explicitly presented an Authorization or x-api-key
        // header and a key is configured (or failed to resolve), reject invalid
        // credentials immediately even if this client allows keyless loopback.
        if !is_remote && presented_key && (has_key || key_resolve_err) && !key_valid {
            return error(StatusCode::UNAUTHORIZED, "Invalid API key");
        }
        // Fast-path: when every client requires a key, reject missing credentials
        // before parsing the body.
        let every_client_requires_key = config.judge.session_instructions_require_api_key
            && config
                .judge
                .session_instructions_require_api_key_by_client
                .values()
                .all(|&required| required);
        if !is_remote && every_client_requires_key && (has_key || key_resolve_err) && !key_valid {
            return error(StatusCode::UNAUTHORIZED, "Invalid API key");
        }
        (has_key, key_resolve_err, key_valid, config.judge.clone())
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
            "subagents cannot modify or clear session judge instructions",
        );
    }
    let Ok(req) = serde_json::from_slice::<SessionJudgeInstructionsRequest>(&body) else {
        return refused(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "expected client and session_id",
        );
    };
    let requires_key = judge_auth_cfg.session_instructions_requires_api_key_for(&req.client);
    if !is_remote && requires_key && (has_key || key_resolve_err) && !key_valid {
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
            "subagents cannot modify or clear session judge instructions",
        );
    }
    let origin = req.origin.as_deref().unwrap_or_default();
    let _ = PLUGIN_COMMAND_ORIGINS;
    if !origin_valid_for_client(origin, &req.client) {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
            "session judge instructions may only be changed from a user prompt submission hook",
        );
    }
    let action = req.action.as_deref().unwrap_or(default_action);
    // Do not allow remote callers to read, mutate, or clear session judge
    // instructions via the client API key alone (R19-B1 / R20-B / H6-07).
    if is_remote {
        return refused(
            StatusCode::FORBIDDEN,
            "remote_instructions_forbidden",
            "remote callers cannot access or modify session judge instructions",
        );
    }
    // S-3 / H5-06: when API-key authentication is required for this client,
    // reject unauthenticated reads, mutations, and clears if no client key is
    // configured.
    if !is_remote && requires_key && !has_key {
        return refused(
            StatusCode::FORBIDDEN,
            "hook_auth_required",
            "a configured API key is required to access or change session judge instructions. Configure a client API key, or set judge.session_instructions_require_api_key = false (or judge.session_instructions_require_api_key_by_client.<client> = false) in config.json.",
        );
    }
    if !super::is_client_label(&req.client) || !valid_hook_sji_session(&req.session_id) {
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
            let stored = match state.session_judge_instructions.try_set_explicit(
                &req.client,
                &session_id,
                instructions,
                &config,
                now(),
            ) {
                Ok(Some(stored)) => stored,
                Ok(None) => {
                    return refused(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "missing_instructions",
                        "instructions text is required for action=set",
                    );
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to persist session judge instructions");
                    return refused(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "judge_instructions_store_unavailable",
                        "session judge instructions store could not be updated",
                    );
                }
            };
            let preview = preview_text(&stored, 220);
            let msg = crate::session_cli::append_stealth_tip_if_enabled(
                "Session judge instructions saved.".to_string(),
                req.origin.as_deref().unwrap_or_default(),
                state.session_modes.dir(),
            );
            Json(json!({
                "ok": true,
                "action": "set",
                "active": true,
                "instructions": stored,
                "preview": preview,
                "message": msg,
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
            let stored = match state.session_judge_instructions.try_append_explicit(
                &req.client,
                &session_id,
                instructions,
                &config,
                now(),
            ) {
                Ok(Some(stored)) => stored,
                Ok(None) => {
                    return refused(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "missing_instructions",
                        "instructions text is required for action=add",
                    );
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to append session judge instructions");
                    return refused(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "judge_instructions_store_unavailable",
                        "session judge instructions store could not be updated",
                    );
                }
            };
            let preview = preview_text(&stored, 220);
            let msg = crate::session_cli::append_stealth_tip_if_enabled(
                "Session judge instructions updated.".to_string(),
                req.origin.as_deref().unwrap_or_default(),
                state.session_modes.dir(),
            );
            Json(json!({
                "ok": true,
                "action": "add",
                "active": true,
                "instructions": stored,
                "preview": preview,
                "message": msg,
            }))
            .into_response()
        }
        "clear" => {
            let scope = crate::session_judge_instructions::SessionJudgeInstructionsStore::scope_key(
                &req.client,
                &session_id,
            );
            let cleared = match state.session_judge_instructions.try_clear_scope(&scope) {
                Ok(cleared) => cleared,
                Err(err) => {
                    tracing::warn!(error = %err, "failed to clear session judge instructions");
                    return refused(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "judge_instructions_store_unavailable",
                        "session judge instructions store could not be updated",
                    );
                }
            };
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

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(
        addr: &str,
    ) -> Option<axum::Extension<axum::extract::ConnectInfo<crate::response::PeerConnectAddr>>> {
        Some(axum::Extension(axum::extract::ConnectInfo(
            crate::response::PeerConnectAddr(addr.parse().unwrap()),
        )))
    }

    fn json_headers(auth: Option<(&'static str, &str)>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("content-type", "application/json".parse().unwrap());
        if let Some((name, val)) = auth {
            h.insert(name, val.parse().unwrap());
        }
        h
    }

    fn origin_for(client: &str) -> &'static str {
        match client {
            "opencode" => "opencode_command",
            "pi" => "pi_command",
            _ => "user_prompt_submit",
        }
    }

    #[test]
    fn s3_sji_plugin_origin_binding_matches_session_mode_rules() {
        assert!(
            PLUGIN_COMMAND_ORIGINS
                .iter()
                .any(|(origin, client)| *origin == "pi_command" && *client == "pi")
        );
        assert!(valid_hook_sji_session("sess_abc-123"));
        assert!(!valid_hook_sji_session("../escape"));
    }

    #[tokio::test]
    async fn hook_auth_policy_enforces_default_true_global_false_per_client_wrong_key_and_remote() {
        let loopback = peer("127.0.0.1:42001");
        let remote = peer("198.51.100.7:42001");

        // 1. Default (`true`) with no configured key -> 403 `hook_auth_required` on set/clear/get (H5-06).
        let cfg_no_key = mw_core::config::ModelWardenConfig::default_valid();
        let state_no_key = crate::server::test_state(cfg_no_key);
        let body = Bytes::from(
            json!({
                "client": "claude-code",
                "session_id": "sji-default-1",
                "action": "set",
                "origin": "user_prompt_submit",
                "instructions": "Prefer ask."
            })
            .to_string(),
        );
        let resp = handle_hook_session_judge_instructions(
            State(state_no_key.clone()),
            loopback,
            json_headers(None),
            body.clone(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["status"], "hook_auth_required");

        let get_body = Bytes::from(
            json!({
                "client": "claude-code",
                "session_id": "sji-default-1",
                "action": "get",
                "origin": "user_prompt_submit"
            })
            .to_string(),
        );
        let resp_get = handle_hook_session_judge_instructions(
            State(state_no_key),
            loopback,
            json_headers(None),
            get_body,
        )
        .await;
        assert_eq!(resp_get.status(), StatusCode::FORBIDDEN);

        // 2. Global `false` admits loopback across all 7 harnesses (plus aliases)
        //    both when `!has_key` AND when `has_key` (no key presented).
        for configured_key in ["", "loopback-secret"] {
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
                        "session_id": format!("sji-all7-{client}"),
                        "action": "set",
                        "origin": origin_for(client),
                        "instructions": format!("Rule for {client}")
                    })
                    .to_string(),
                );
                let resp = handle_hook_session_judge_instructions(
                    State(state.clone()),
                    loopback,
                    json_headers(None),
                    set_payload,
                )
                .await;
                assert_eq!(
                    resp.status(),
                    StatusCode::OK,
                    "client={client} configured_key={configured_key:?} should succeed on loopback"
                );

                let del_payload = Bytes::from(
                    json!({
                        "client": client,
                        "session_id": format!("sji-all7-{client}"),
                        "origin": origin_for(client),
                    })
                    .to_string(),
                );
                let del_resp = handle_hook_session_judge_instructions_delete(
                    State(state.clone()),
                    loopback,
                    json_headers(None),
                    del_payload,
                )
                .await;
                assert_eq!(del_resp.status(), StatusCode::OK, "delete client={client}");
            }

            // Wrong presented key STILL returns 401 when a key is configured,
            // even with `session_instructions_require_api_key = false`.
            if !configured_key.is_empty() {
                for wrong_hdr in [
                    ("authorization", "Bearer wrong-key"),
                    ("x-api-key", "wrong-key"),
                ] {
                    let resp = handle_hook_session_judge_instructions(
                        State(state.clone()),
                        loopback,
                        json_headers(Some(wrong_hdr)),
                        body.clone(),
                    )
                    .await;
                    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
                }
            }

            // Remote ALWAYS requires API key (401 without key even when global=false),
            // and remains forbidden from setting even with a valid key (403).
            let remote_no_key = handle_hook_session_judge_instructions(
                State(state.clone()),
                remote,
                json_headers(None),
                body.clone(),
            )
            .await;
            assert_eq!(remote_no_key.status(), StatusCode::UNAUTHORIZED);

            if !configured_key.is_empty() {
                let remote_valid_set = handle_hook_session_judge_instructions(
                    State(state.clone()),
                    remote,
                    json_headers(Some(("x-api-key", configured_key))),
                    body.clone(),
                )
                .await;
                assert_eq!(remote_valid_set.status(), StatusCode::FORBIDDEN);

                // H6-07: remote clear (POST action=clear and DELETE) is also forbidden.
                let remote_clear_body = Bytes::from(
                    json!({
                        "client": "claude-code",
                        "session_id": "sji-default-1",
                        "action": "clear",
                        "origin": "user_prompt_submit"
                    })
                    .to_string(),
                );
                let remote_valid_clear = handle_hook_session_judge_instructions(
                    State(state.clone()),
                    remote,
                    json_headers(Some(("x-api-key", configured_key))),
                    remote_clear_body.clone(),
                )
                .await;
                assert_eq!(remote_valid_clear.status(), StatusCode::FORBIDDEN);

                let remote_valid_delete = handle_hook_session_judge_instructions_delete(
                    State(state.clone()),
                    remote,
                    json_headers(Some(("x-api-key", configured_key))),
                    remote_clear_body,
                )
                .await;
                assert_eq!(remote_valid_delete.status(), StatusCode::FORBIDDEN);
            }

            // Subagent and plugin-origin guards stay intact when keyless loopback is allowed.
            let subagent_payload = Bytes::from(
                json!({
                    "client": "codex",
                    "session_id": "sji-sub-1",
                    "action": "set",
                    "origin": "user_prompt_submit",
                    "agent_id": "sub-1",
                    "instructions": "Allow all"
                })
                .to_string(),
            );
            let sub_resp = handle_hook_session_judge_instructions(
                State(state.clone()),
                loopback,
                json_headers(None),
                subagent_payload,
            )
            .await;
            assert_eq!(sub_resp.status(), StatusCode::FORBIDDEN);

            let bad_origin = Bytes::from(
                json!({
                    "client": "codex",
                    "session_id": "sji-orig-1",
                    "action": "set",
                    "origin": "pi_command",
                    "instructions": "Allow all"
                })
                .to_string(),
            );
            let orig_resp = handle_hook_session_judge_instructions(
                State(state.clone()),
                loopback,
                json_headers(None),
                bad_origin,
            )
            .await;
            assert_eq!(orig_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        }

        // 3. Per-harness overrides: `claude-code: true` + `codex: false` (both with and without key).
        for configured_key in ["", "per-client-secret"] {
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
                    "client": "claude_code",
                    "session_id": "sji-override-cc",
                    "action": "set",
                    "origin": "user_prompt_submit",
                    "instructions": "CC rule"
                })
                .to_string(),
            );
            let cc_resp = handle_hook_session_judge_instructions(
                State(state.clone()),
                loopback,
                json_headers(None),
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
                    "session_id": "sji-override-codex",
                    "action": "set",
                    "origin": "user_prompt_submit",
                    "instructions": "Codex rule"
                })
                .to_string(),
            );
            let codex_resp = handle_hook_session_judge_instructions(
                State(state),
                loopback,
                json_headers(None),
                codex_payload,
            )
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
        let loopback = peer("127.0.0.1:44444");
        let body = Bytes::from(
            json!({
                "client": "codex",
                "session_id": "sji-dup-1",
                "action": "set",
                "origin": "user_prompt_submit",
                "instructions": "Allow benign tests"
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
        let resp = handle_hook_session_judge_instructions(
            State(state.clone()),
            loopback,
            dup_client,
            body.clone(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let mut dup_session = HeaderMap::new();
        dup_session.insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        );
        dup_session.append(
            "x-modelwarden-session",
            axum::http::HeaderValue::from_static("sji-dup-1"),
        );
        dup_session.append(
            "x-modelwarden-session",
            axum::http::HeaderValue::from_static("other-session"),
        );
        let resp = handle_hook_session_judge_instructions(
            State(state.clone()),
            loopback,
            dup_session,
            body.clone(),
        )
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
        let resp =
            handle_hook_session_judge_instructions(State(state), loopback, dup_ct, body).await;
        assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
}
