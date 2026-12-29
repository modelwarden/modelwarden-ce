//! Loopback-only, HMAC-authenticated operator session inspection & global mode
//! control for the out-of-band `mw sessions` CLI:
//! - `GET  /v1/hooks/operator/sessions`
//! - `POST /v1/hooks/operator/global-mode`

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use hmac::{Hmac, Mac};
use mw_core::client_identity::terminal_view;
use mw_core::config::normalize_hook_client_label;
use mw_core::session_modes::{
    DEFAULT_DURATION_SECS, GLOBAL_HARNESS, GLOBAL_SESSION_ID, HARNESSES, Mode, SetError,
    valid_session_id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::response::PeerConnectAddr;
use crate::server::AppState;
use crate::session_goal::SessionGoalStore;

type HmacSha256 = Hmac<Sha256>;

pub const OPERATOR_PROOF_HEADER: &str = "x-modelwarden-operator-proof";
const PROOF_DOMAIN: &str = "mw-operator-v1";
const PROOF_CLOCK_WINDOW_SECS: u64 = 60;
const MAX_OPERATOR_BODY_BYTES: usize = 16 * 1024;
const SESSION_WINDOW_MS: i64 = 24 * 3_600 * 1_000;
const MAX_RETURNED_SESSIONS: usize = 100;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn hex_decode(input: &str) -> Option<Vec<u8>> {
    if !input.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

/// Build the `X-ModelWarden-Operator-Proof` header value for `mw sessions`.
pub fn build_operator_proof(key: &[u8; 32], method: &str, path: &str, now_secs: u64) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(format!("{PROOF_DOMAIN}\0{now_secs}\0{method}\0{path}").as_bytes());
    let tag = mac.finalize().into_bytes();
    format!("{now_secs}.{}", hex_encode(&tag))
}

/// Verify `X-ModelWarden-Operator-Proof` in constant time within the clock window.
pub fn verify_operator_proof(
    key: &[u8; 32],
    method: &str,
    path: &str,
    header_value: &str,
    now_secs: u64,
) -> bool {
    let Some((ts_str, hex_tag)) = header_value.trim().split_once('.') else {
        return false;
    };
    let Ok(ts) = ts_str.parse::<u64>() else {
        return false;
    };
    if ts.abs_diff(now_secs) > PROOF_CLOCK_WINDOW_SECS {
        return false;
    }
    let Some(tag_bytes) = hex_decode(hex_tag) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return false;
    };
    mac.update(format!("{PROOF_DOMAIN}\0{ts}\0{method}\0{path}").as_bytes());
    mac.verify_slice(&tag_bytes).is_ok()
}

fn verify_request_auth(
    state: &AppState,
    peer: Option<Extension<ConnectInfo<PeerConnectAddr>>>,
    headers: &HeaderMap,
    method: &str,
    path: &str,
) -> Result<(), Box<Response>> {
    if let Some(Extension(ConnectInfo(addr))) = peer
        && !addr.0.ip().is_loopback()
    {
        return Err(Box::new(
            (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "ok": false,
                    "code": "loopback_only",
                    "error": "operator session endpoints are restricted to loopback callers",
                })),
            )
                .into_response(),
        ));
    }
    let Some(key) = state.session_modes.signing_key_bytes() else {
        return Err(Box::new(
            (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "ok": false,
                    "code": "operator_key_unavailable",
                    "error": "session-mode signing key is unavailable on this proxy",
                })),
            )
                .into_response(),
        ));
    };
    let Some(proof) = headers
        .get(OPERATOR_PROOF_HEADER)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(Box::new(
            (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "ok": false,
                    "code": "operator_proof_required",
                    "error": "operator HMAC proof header is required",
                })),
            )
                .into_response(),
        ));
    };
    if !verify_operator_proof(&key, method, path, proof, now_unix_secs()) {
        return Err(Box::new(
            (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "ok": false,
                    "code": "operator_proof_invalid",
                    "error": "operator HMAC proof is invalid or expired",
                })),
            )
                .into_response(),
        ));
    }
    Ok(())
}

fn compact_one_line(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut prev_space = false;
    for ch in raw.trim().chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
        if out.chars().count() >= max_chars {
            out.push('…');
            break;
        }
    }
    out.trim().to_string()
}

fn summarize_tool_args(tool_name: &str, args: &Value) -> String {
    let candidate = args
        .get("command")
        .or_else(|| args.get("cmd"))
        .or_else(|| args.get("CommandLine"))
        .or_else(|| args.get("path"))
        .or_else(|| args.get("file_path"))
        .or_else(|| args.get("Path"))
        .or_else(|| args.get("TargetFile"))
        .and_then(Value::as_str);
    match candidate {
        Some(detail) if !detail.trim().is_empty() => {
            format!("{tool_name}: {}", compact_one_line(detail, 72))
        }
        _ => tool_name.to_string(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorSessionItem {
    pub harness: String,
    pub session_id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub node_id: String,
    pub last_activity_ms: i64,
    pub calls: u64,
    pub blocked: u64,
    pub asked: u64,
    pub current_model: String,
    pub last_prompt: String,
    pub last_tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_preview: Option<String>,
}

/// `GET /v1/hooks/operator/sessions` — live merged session overview for `mw sessions`.
pub(crate) async fn handle_operator_sessions_list(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<PeerConnectAddr>>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) =
        verify_request_auth(&state, peer, &headers, "GET", "/v1/hooks/operator/sessions")
    {
        return *resp;
    }

    let now_secs = now_unix_secs();
    let now_ms = now_unix_ms();
    let cutoff_ms = now_ms.saturating_sub(SESSION_WINDOW_MS);
    let node_id = "local".to_string();

    let mut by_key: HashMap<(String, String), OperatorSessionItem> = HashMap::new();

    let events = state.audit_store.events();
    for ev in &events {
        let ev_ms = chrono::DateTime::parse_from_rfc3339(&ev.timestamp)
            .map(|dt| dt.timestamp_millis())
            .unwrap_or(now_ms);
        if ev_ms < cutoff_ms || !valid_session_id(&ev.session_id) {
            continue;
        }
        let raw_client = ev
            .client_identity
            .as_ref()
            .map(|id| id.client.as_str())
            .or_else(|| ev.provider.strip_prefix("hook:"));
        let Some(client_str) = raw_client else {
            continue;
        };
        let harness = normalize_hook_client_label(client_str);
        if !HARNESSES.contains(&harness.as_str()) {
            continue;
        }
        let key = (harness.clone(), ev.session_id.clone());
        let folder = ev.client_identity.as_ref().and_then(|id| {
            id.cwd
                .as_deref()
                .or(id.project_dir.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
        let host = ev
            .client_identity
            .as_ref()
            .and_then(|id| id.host.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let tv = terminal_view(
            ev.client_identity.as_deref(),
            &ev.session_id,
            &ev.provider,
            &ev.wire_format,
        );
        let tool_summary = if !ev.tool_name.is_empty() && ev.tool_name != "session_mode" {
            summarize_tool_args(&ev.tool_name, &ev.tool_args_redacted)
        } else {
            String::new()
        };
        let is_blocked = ev.final_action.starts_with("Deny") || ev.final_action == "Blocked";
        let is_asked = ev.final_action.starts_with("Ask") || ev.final_action == "approval_pending";

        let entry = by_key.entry(key).or_insert_with(|| OperatorSessionItem {
            harness,
            session_id: ev.session_id.clone(),
            label: compact_one_line(&tv.label, 48),
            folder: folder.clone(),
            host: host.clone(),
            node_id: node_id.clone(),
            last_activity_ms: ev_ms,
            calls: 0,
            blocked: 0,
            asked: 0,
            current_model: if !ev.route_model.is_empty() {
                ev.route_model.clone()
            } else {
                ev.model.clone()
            },
            last_prompt: String::new(),
            last_tool: String::new(),
            active_mode: None,
            mode_expires_at: None,
            mode_origin: None,
            instructions_preview: None,
            goal_preview: None,
        });

        entry.calls = entry.calls.saturating_add(1);
        if is_blocked {
            entry.blocked = entry.blocked.saturating_add(1);
        }
        if is_asked {
            entry.asked = entry.asked.saturating_add(1);
        }
        if entry.folder.is_none() {
            entry.folder = folder;
        }
        if entry.host.is_none() {
            entry.host = host;
        }
        if entry.label.is_empty() {
            entry.label = compact_one_line(&tv.label, 48);
        }
        if ev_ms >= entry.last_activity_ms {
            entry.last_activity_ms = ev_ms;
            if !tool_summary.is_empty() {
                entry.last_tool = tool_summary;
            }
            if !ev.route_model.is_empty() {
                entry.current_model = ev.route_model.clone();
            }
        } else if entry.last_tool.is_empty() && !tool_summary.is_empty() {
            entry.last_tool = tool_summary;
        }
    }

    for mode_entry in state.session_modes.list(now_secs) {
        let key = (mode_entry.harness.clone(), mode_entry.session_id.clone());
        let item = by_key.entry(key).or_insert_with(|| OperatorSessionItem {
            harness: mode_entry.harness.clone(),
            session_id: mode_entry.session_id.clone(),
            label: mode_entry.session_id.chars().take(12).collect(),
            folder: None,
            host: None,
            node_id: node_id.clone(),
            last_activity_ms: i64::try_from(mode_entry.started_at)
                .unwrap_or(0)
                .saturating_mul(1000),
            calls: 0,
            blocked: 0,
            asked: 0,
            current_model: String::new(),
            last_prompt: String::new(),
            last_tool: String::new(),
            active_mode: None,
            mode_expires_at: None,
            mode_origin: None,
            instructions_preview: None,
            goal_preview: None,
        });
        item.active_mode = Some(mode_entry.mode.as_str().to_string());
        item.mode_expires_at = Some(mode_entry.expires_at);
        item.mode_origin = Some(mode_entry.origin);
    }

    let mut sessions: Vec<OperatorSessionItem> = by_key.into_values().collect();
    for item in &mut sessions {
        if let Some(inst) =
            state
                .session_judge_instructions
                .get_explicit(&item.harness, &item.session_id, now_secs)
        {
            item.instructions_preview = Some(compact_one_line(&inst, 120));
        }
        let goal_scope = SessionGoalStore::scope_key(&item.harness, &item.session_id);
        if let Some(goal) = state.session_goals.get_active(&goal_scope, now_secs) {
            item.goal_preview = Some(compact_one_line(&goal, 120));
        }
    }
    sessions.sort_by_key(|s| std::cmp::Reverse(s.last_activity_ms));
    sessions.truncate(MAX_RETURNED_SESSIONS);

    let cfg = state.config.read().await;
    let global_entry = state.session_modes.global_active(now_secs);
    let global_mode = json!({
        "config_audit_only": cfg.audit_only,
        "config_heuristics_only": cfg.heuristics_only,
        "timed_mode": global_entry.as_ref().map(|e| e.mode.as_str()),
        "timed_expires_at": global_entry.as_ref().map(|e| e.expires_at),
    });

    Json(json!({
        "ok": true,
        "node_id": node_id,
        "now_secs": now_secs,
        "global_mode": global_mode,
        "sessions": sessions,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorGlobalModeRequest {
    action: String,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    duration_secs: Option<u64>,
}

/// `POST /v1/hooks/operator/global-mode` — timed global mode & end-all control.
pub(crate) async fn handle_operator_global_mode(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<PeerConnectAddr>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = verify_request_auth(
        &state,
        peer,
        &headers,
        "POST",
        "/v1/hooks/operator/global-mode",
    ) {
        return *resp;
    }
    if body.len() > MAX_OPERATOR_BODY_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "ok": false, "error": "request body too large" })),
        )
            .into_response();
    }
    let Ok(req) = serde_json::from_slice::<OperatorGlobalModeRequest>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "invalid request JSON" })),
        )
            .into_response();
    };
    let now_secs = now_unix_secs();

    match req.action.as_str() {
        "set_global" => {
            let Some(mode_str) = req.mode.as_deref() else {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({ "ok": false, "error": "mode is required (audit or heuristics_only)" })),
                )
                    .into_response();
            };
            let Some(mode) = Mode::parse(mode_str) else {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({ "ok": false, "error": "mode must be audit or heuristics_only" })),
                )
                    .into_response();
            };
            let duration_secs = req.duration_secs.unwrap_or(DEFAULT_DURATION_SECS);
            let modes = state.session_modes.clone();
            let res = tokio::task::spawn_blocking(move || {
                modes.set_global(mode, duration_secs, "operator_cli", now_secs)
            })
            .await
            .unwrap_or_else(|_| Err(SetError::Persist("ledger worker could not complete".into())));
            match res {
                Ok(entry) => {
                    crate::peer_cluster::broadcast_session_event(
                        &state,
                        crate::peer_cluster::PeerSessionEvent::SessionModeSet {
                            harness: GLOBAL_HARNESS.to_string(),
                            session_id: GLOBAL_SESSION_ID.to_string(),
                            mode: entry.mode.as_str().to_string(),
                            until_epoch_secs: entry.expires_at,
                        },
                    );
                    Json(json!({
                        "ok": true,
                        "mode": entry.mode.as_str(),
                        "expires_at": entry.expires_at,
                        "message": format!(
                            "Global timed {} mode enabled for all sessions ({}m).",
                            entry.mode.as_str(),
                            duration_secs / 60
                        ),
                    }))
                    .into_response()
                }
                Err(error) => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({ "ok": false, "error": error.to_string() })),
                )
                    .into_response(),
            }
        }
        "clear_global" => {
            let modes = state.session_modes.clone();
            let ended = tokio::task::spawn_blocking(move || modes.end_global(now_secs))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(false);
            if ended {
                crate::peer_cluster::broadcast_session_event(
                    &state,
                    crate::peer_cluster::PeerSessionEvent::SessionModeEnd {
                        harness: GLOBAL_HARNESS.to_string(),
                        session_id: GLOBAL_SESSION_ID.to_string(),
                    },
                );
            }
            Json(json!({
                "ok": true,
                "ended": ended,
                "message": if ended {
                    "Global timed override cleared; normal enforcement restored."
                } else {
                    "No timed global override was active."
                },
            }))
            .into_response()
        }
        "end_all_sessions" => {
            let modes = state.session_modes.clone();
            let dir = state.session_modes.dir().map(std::path::Path::to_path_buf);
            let ended_count = tokio::task::spawn_blocking(move || {
                let count = modes.end_all(now_secs).unwrap_or(0);
                if let Some(base) = dir.as_deref() {
                    crate::session_cli::clear_all_local_owner_v2_records(base);
                }
                count
            })
            .await
            .unwrap_or(0);
            crate::peer_cluster::broadcast_session_event(
                &state,
                crate::peer_cluster::PeerSessionEvent::SessionModeEndAll,
            );
            Json(json!({
                "ok": true,
                "ended_count": ended_count,
                "message": format!("Cleared {ended_count} active session/global mode(s); full enforcement restored."),
            }))
            .into_response()
        }
        _ => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "ok": false,
                "error": "action must be set_global, clear_global, or end_all_sessions",
            })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, http::Request, routing::get};
    use mw_core::config::ModelWardenConfig;
    use mw_core::session_modes::SessionModes;
    use std::sync::Arc;
    use tower::ServiceExt;

    #[tokio::test]
    async fn operator_sessions_requires_valid_loopback_hmac_and_supports_global_modes() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let now = now_unix_secs();
        let modes = Arc::new(SessionModes::open(dir.path(), true, now));
        let key = modes.signing_key_bytes().expect("signing key");
        let mut state = crate::server::test_state(ModelWardenConfig::default_valid());
        state.session_modes = modes;

        let app = Router::new()
            .route(
                "/v1/hooks/operator/sessions",
                get(handle_operator_sessions_list),
            )
            .route(
                "/v1/hooks/operator/global-mode",
                axum::routing::post(handle_operator_global_mode),
            )
            .with_state(state);

        let missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/hooks/operator/sessions")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::FORBIDDEN);

        let valid_get = build_operator_proof(&key, "GET", "/v1/hooks/operator/sessions", now);
        let ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/hooks/operator/sessions")
                    .header(OPERATOR_PROOF_HEADER, &valid_get)
                    .extension(ConnectInfo(PeerConnectAddr(
                        "127.0.0.1:55555".parse().unwrap(),
                    )))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
    }
}
