//! The owner's per-session Audit and Offline modes (plan `session-modes.md`
//! rev 4), switched from inside the session. The plugin's prompt hook
//! (Claude Code's `UserPromptExpansion` on its `audit`, `offline` and `on`
//! commands; Codex's and ZCode's `UserPromptSubmit` on a `modelwarden: …`
//! line) posts the switch here. A ZCode session is keyed by its bare id
//! (`super::client_session_id`), the key its tool calls use. The gateway keeps the ledger
//! ([`mw_core::session_modes::SessionModes`]); every later call of an Audit
//! session is evaluated with `audit_only` on, and of a Heuristics-only
//! session with `heuristics_only` on (owner 2026-10-19), exactly as the
//! global settings do, and nothing else changes. An Offline session's plugin
//! reads the ledger itself and skips ModelWarden.

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use mw_core::client_identity::{ClientIdentity, IdentitySource};
use mw_core::config::ModelWardenConfig;
use mw_core::session_modes::{
    DEFAULT_DURATION_SECS, HARNESSES, LocalNote, Mode, SetError, valid_session_id,
};
use mw_core::types::AuditEvent;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::session_stops::record_event;
use super::{AUDIT_WIRE_LABEL, error};
use crate::auth::validate_hook_client_key;
use crate::response::current_unix_time;
use crate::server::AppState;

/// Where a switch may come from: the user's own typed command.
/// Claude Code's prompt expansion, Codex's prompt submission, OpenCode's
/// `command.execute.before` and pi's registered commands (each plugin's
/// `/modelwarden-…` commands).
const ORIGINS: &[&str] = &[
    "user_prompt_expansion",
    "user_prompt_submit",
    "opencode_command",
    "pi_command",
    "hermes_command",
    "operator_cli",
];
/// The origins that belong to one plugin alone, so the audit row cannot misname
/// which plugin's command switched the session.
const PLUGIN_COMMAND_ORIGINS: &[(&str, &str)] = &[
    ("opencode_command", "opencode"),
    ("pi_command", "pi"),
    ("hermes_command", "hermes"),
];
/// Harnesses whose plugins gained the Offline check later: their Offline is
/// taken only from a plugin that says it reads grants (`plugin_offline: 1`).
const OFFLINE_CAPABILITY_HARNESSES: &[&str] = &[
    "opencode",
    "pi",
    super::PI_BOLT_CLIENT,
    super::ZCODE_CLIENT,
    super::ANTIGRAVITY_CLIENT,
    super::VIBE_CLIENT,
    super::HERMES_CLIENT,
];

fn origin_valid_for_client(origin: &str, client: &str) -> bool {
    if !ORIGINS.contains(&origin) {
        return false;
    }
    if origin == "operator_cli" {
        return true;
    }
    match origin {
        "opencode_command" => client == "opencode",
        "pi_command" => matches!(client, "pi" | "pi-bolt"),
        "hermes_command" => client == "hermes",
        _ => !matches!(client, "opencode" | "pi" | "pi-bolt"),
    }
}

#[derive(Deserialize)]
struct SessionModeRequest {
    client: String,
    session_id: String,
    /// `audit`, `heuristics_only`, `offline` or `on` (end any mode).
    mode: String,
    #[serde(default)]
    duration_secs: Option<u64>,
    #[serde(default)]
    origin: Option<String>,
    /// `1` from an OpenCode or pi plugin that checks Offline grants itself.
    #[serde(default)]
    plugin_offline: Option<u8>,
    #[serde(default)]
    agent_id: Option<String>,
}

pub(super) fn now() -> u64 {
    u64::try_from(current_unix_time()).unwrap_or(0)
}

/// Which entry point is resolving the mode. Offline has always been a
/// plugin-side skip on the hook path (the gateway does nothing with it); on
/// `/v1` it records and never blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModePath {
    V1,
    Hook,
}

/// The mode that shaped a request's enforcement, typed so the row and the
/// pipeline skip read one value instead of matching strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnforcementMode {
    SessionAudit,
    SessionHeuristicsOnly,
    SessionOffline,
    GlobalAudit,
}

impl EnforcementMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::SessionAudit => "session:audit",
            Self::SessionHeuristicsOnly => "session:heuristics_only",
            Self::SessionOffline => "session:offline",
            Self::GlobalAudit => "global:audit",
        }
    }
}

/// The session's mode for this request, applied to its config snapshot.
/// It only ever turns audit_only / heuristics_only ON; it never clears
/// them and never touches `enabled`, licence or kill-switch fields.
///
/// `session_id` is the **ledger key** the switch endpoint wrote; the caller
/// keys it, so this resolver never re-keys (ZCode's `sess_` form is stripped
/// once, at the call site or by the hook parser). `None` when the request is
/// not an explicit session, has no known harness label, or its session has no
/// active mode. A request with no session mode still reports
/// [`EnforcementMode::GlobalAudit`] when the config was already audit-only.
///
/// Hook + Offline: no config change (the plugin skips ModelWarden itself), and
/// it falls through to the final global-audit check like `None`. V1 + Offline:
/// audit-only as a backstop, and [`EnforcementMode::SessionOffline`] so the
/// pipeline records without evaluating.
///
/// When two modes are on, the row names the one that actually released it:
/// Heuristics-only under a global Audit is [`EnforcementMode::GlobalAudit`]
/// (Audit is what released that row), while a session's own Audit stays
/// [`EnforcementMode::SessionAudit`], and V1 Offline stays
/// [`EnforcementMode::SessionOffline`].
///
/// The one resolved value has two writers: `build_audit_event` writes it onto
/// evaluation rows, and the hook path's `held_approval` copies it into the
/// approval registry's audit context so `approval_*` rows carry it too.
/// Nothing else sets it.
pub(crate) fn effective_request_config(
    state: &AppState,
    client: Option<&str>,
    session_id: &str,
    is_explicit: bool,
    path: ModePath,
    config: &mut ModelWardenConfig,
) -> Option<EnforcementMode> {
    // What was on before any session mode is applied: a Heuristics-only
    // session under a global Audit is released by Audit, and the row says so.
    let global_audit = config.audit_only;
    if is_explicit
        && let Some(client) = client
        && HARNESSES.contains(&client)
    {
        match state.session_modes.active(client, session_id, now()) {
            Some(Mode::Audit) => {
                config.audit_only = true;
                return Some(EnforcementMode::SessionAudit);
            }
            Some(Mode::HeuristicsOnly) => {
                config.heuristics_only = true;
                return Some(if global_audit {
                    EnforcementMode::GlobalAudit
                } else {
                    EnforcementMode::SessionHeuristicsOnly
                });
            }
            Some(Mode::Offline) => match path {
                // No config change; fall through to the global-audit check so
                // a globally audit-only hook row keeps its label.
                ModePath::Hook => {}
                ModePath::V1 => {
                    // A backstop: no strikes, no drops, nothing blocks even if
                    // a path misses the pipeline's Offline skip.
                    config.audit_only = true;
                    return Some(EnforcementMode::SessionOffline);
                }
            },
            None => {}
        }
    }
    if let Some(global) = state.session_modes.global_active(now()) {
        match global.mode {
            Mode::Audit => {
                config.audit_only = true;
                return Some(EnforcementMode::GlobalAudit);
            }
            Mode::HeuristicsOnly => {
                config.heuristics_only = true;
                return Some(if global_audit {
                    EnforcementMode::GlobalAudit
                } else {
                    EnforcementMode::SessionHeuristicsOnly
                });
            }
            Mode::Offline => {}
        }
    }
    config.audit_only.then_some(EnforcementMode::GlobalAudit)
}

fn until(now: u64, expires_at: u64) -> String {
    let format = if expires_at.saturating_sub(now) > 86_400 {
        "%Y-%m-%d %H:%M UTC"
    } else {
        "%H:%M UTC"
    };
    chrono::DateTime::from_timestamp(i64::try_from(expires_at).unwrap_or(i64::MAX), 0)
        .map(|time| time.format(format).to_string())
        .unwrap_or_else(|| expires_at.to_string())
}

fn mode_message(mode: Mode, now: u64, expires_at: u64) -> String {
    match mode {
        Mode::Audit => format!(
            "ModelWarden Audit mode is on for this session until {}: ModelWarden records its verdicts but does not block or hold this session's tool calls, exactly as its global audit-only setting does. Your harness's own permissions still apply. End it with the `on` command.",
            until(now, expires_at)
        ),
        Mode::Offline => format!(
            "ModelWarden Offline mode is on for this session until {}: the plugin skips ModelWarden entirely, as if it were not installed. Your harness's own permissions still apply. End it with the `on` command.",
            until(now, expires_at)
        ),
        Mode::HeuristicsOnly => format!(
            "ModelWarden Heuristics-only mode is on for this session until {}: ModelWarden's hard rules still block, but its judge is off, so there are no judge asks or judge blocks, exactly as its global heuristics-only setting does. Your harness's own permissions still apply. End it with the `on` command.",
            until(now, expires_at)
        ),
    }
}

fn refused(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({ "ok": false, "status": code, "error": message })),
    )
        .into_response()
}

/// `POST /v1/hooks/session-mode`: set or end one session's mode.
pub(crate) async fn handle_hook_session_mode(
    State(state): State<AppState>,
    connect_info: Option<
        axum::Extension<axum::extract::ConnectInfo<crate::response::PeerConnectAddr>>,
    >,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let is_remote = crate::response::remote_peer_ip_from_connect_info(connect_info)
        .is_some_and(|ip| !ip.is_loopback());
    let body = super::surrogates::replace_lone_surrogate_escapes(body);
    {
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        if !validate_hook_client_key(&headers, &config, &client_key) {
            return error(StatusCode::UNAUTHORIZED, "Invalid API key");
        }
    }
    if super::session_goal::has_subagent_header(&headers) {
        return refused(
            StatusCode::FORBIDDEN,
            "subagent_forbidden",
            "subagents cannot change session mode",
        );
    }
    let Ok(request) = serde_json::from_slice::<SessionModeRequest>(&body) else {
        return refused(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "expected client, session_id and mode",
        );
    };
    if request
        .agent_id
        .as_deref()
        .is_some_and(|id| id.len() > 256 || id.chars().any(char::is_control))
    {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_session",
            "valid agent_id is required",
        );
    }
    if request
        .agent_id
        .as_deref()
        .is_some_and(|id| !id.trim().is_empty())
    {
        return refused(
            StatusCode::FORBIDDEN,
            "subagent_forbidden",
            "subagents cannot change session mode",
        );
    }
    // Block non-loopback callers from switching into security-weakening modes
    // over the client API key (R19-B1). Local CLI loopback slash commands keep
    // working unchanged.
    if is_remote && request.mode != "on" {
        return refused(
            StatusCode::FORBIDDEN,
            "remote_mode_change_forbidden",
            "remote callers cannot weaken session enforcement mode",
        );
    }
    let origin = request.origin.as_deref().unwrap_or_default();
    let _ = PLUGIN_COMMAND_ORIGINS;
    if !origin_valid_for_client(origin, &request.client) {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
            "a session mode is switched only by the user's own command",
        );
    }
    if !super::is_client_label(&request.client) || !valid_session_id(&request.session_id) {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_session",
            "valid client label and session_id are required",
        );
    }
    let config = crate::free_config::effective_config(&*state.config.read().await);
    // The session key the client's tool calls use (ZCode: its bare id).
    let session_id = super::client_session_id(&request.client, &request.session_id);
    let now = now();
    if request.mode == "on" {
        let modes = state.session_modes.clone();
        let client = request.client.clone();
        let session = session_id.clone();
        let ended =
            match tokio::task::spawn_blocking(move || modes.end(&client, &session, now)).await {
                Ok(Ok(ended)) => ended,
                Ok(Err(error)) => {
                    return refused(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "ledger_unavailable",
                        &format!("the mode ledger could not be updated: {error}"),
                    );
                }
                Err(_) => {
                    return refused(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "ledger_unavailable",
                        "the mode ledger update did not complete",
                    );
                }
            };
        let dir = state.session_modes.dir().map(std::path::Path::to_path_buf);
        let client_for_clear = request.client.clone();
        let session_for_clear = session_id.clone();
        let cleared_local = tokio::task::spawn_blocking(move || {
            dir.as_deref().is_some_and(|base| {
                crate::session_cli::clear_local_owner_v2_record(
                    base,
                    &client_for_clear,
                    &session_for_clear,
                )
            })
        })
        .await
        .unwrap_or(false);
        let any_ended = ended || cleared_local;
        if any_ended {
            crate::peer_cluster::broadcast_session_event(
                &state,
                crate::peer_cluster::PeerSessionEvent::SessionModeEnd {
                    harness: request.client.clone(),
                    session_id: session_id.clone(),
                },
            );
            record(
                &state,
                &config,
                &session_id,
                &request.client,
                "session_mode_ended",
                origin,
            )
            .await;
        }
        let base_msg = if any_ended {
            crate::session_cli::append_stealth_tip_if_enabled(
                "ModelWarden is back to normal for this session.".to_string(),
                origin,
                state.session_modes.dir(),
            )
        } else {
            "This session had no ModelWarden mode; nothing changed.".to_string()
        };
        return Json(json!({
            "ok": true,
            "ended": any_ended,
            "message": base_msg,
        }))
        .into_response();
    }
    let Some(mode) = Mode::parse(&request.mode) else {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_mode",
            "mode must be audit, heuristics_only, offline or on",
        );
    };
    if mode == Mode::Offline
        && OFFLINE_CAPABILITY_HARNESSES.contains(&request.client.as_str())
        && request.plugin_offline != Some(1)
    {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "offline_unsupported",
            "this plugin does not check Offline grants; update it to use Offline",
        );
    }
    let duration = request.duration_secs.unwrap_or(DEFAULT_DURATION_SECS);
    let modes = state.session_modes.clone();
    let client_owned = request.client.clone();
    let session_owned = session_id.clone();
    let origin_owned = origin.to_string();
    let set_result = tokio::task::spawn_blocking(move || {
        modes.set(
            &client_owned,
            &session_owned,
            mode,
            duration,
            &origin_owned,
            now,
        )
    })
    .await
    .unwrap_or_else(|_| Err(SetError::Persist("ledger worker could not complete".into())));
    match set_result {
        Ok(entry) => {
            crate::peer_cluster::broadcast_session_event(
                &state,
                crate::peer_cluster::PeerSessionEvent::SessionModeSet {
                    harness: entry.harness.clone(),
                    session_id: entry.session_id.clone(),
                    mode: entry.mode.as_str().to_string(),
                    until_epoch_secs: entry.expires_at,
                },
            );
            let action = format!("session_mode_set:{}", mode.as_str());
            record(
                &state,
                &config,
                &session_id,
                &request.client,
                &action,
                origin,
            )
            .await;
            let msg = crate::session_cli::append_stealth_tip_if_enabled(
                mode_message(mode, entry.started_at, entry.expires_at),
                origin,
                state.session_modes.dir(),
            );
            Json(json!({
                "ok": true,
                "mode": mode.as_str(),
                "started_at": entry.started_at,
                "expires_at": entry.expires_at,
                "grant_id": entry.grant_id,
                "message": msg,
            }))
            .into_response()
        }
        Err(error) => {
            let (status, code) = match &error {
                SetError::UnknownHarness => (StatusCode::UNPROCESSABLE_ENTITY, "unknown_harness"),
                SetError::OfflineUnsupported => {
                    (StatusCode::UNPROCESSABLE_ENTITY, "offline_unsupported")
                }
                SetError::InvalidSessionId => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_session"),
                SetError::InvalidDuration => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_duration"),
                SetError::AtCapacity => (StatusCode::CONFLICT, "cap_reached"),
                SetError::SigningUnavailable => {
                    (StatusCode::SERVICE_UNAVAILABLE, "offline_unavailable")
                }
                SetError::Persist(_) => (StatusCode::SERVICE_UNAVAILABLE, "ledger_unavailable"),
            };
            refused(status, code, &error.to_string())
        }
    }
}

/// Largest local Offline report accepted (review #8983 point 3).
const LOCAL_REPORT_MAX_BYTES: usize = 4 * 1024;
/// Longest covers time a report may claim for its note.
const LOCAL_REPORT_MAX_DURATION_SECS: u64 = 86_400;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalReportRequest {
    client: String,
    session_id: String,
    origin: String,
    created_at: u64,
    expires_at: u64,
    ended_at: u64,
    kind: String,
}

/// `POST /v1/hooks/session-mode/local-report`: the plugin says a typed local
/// Offline note just ended because ModelWarden answered again. Report-only: it
/// writes one audit row and never changes the ledger, a grant or a mode.
pub(crate) async fn handle_hook_session_mode_local_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > LOCAL_REPORT_MAX_BYTES {
        return refused(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "a local Offline report is at most 4 KiB",
        );
    }
    {
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        if !validate_hook_client_key(&headers, &config, &client_key) {
            return error(StatusCode::UNAUTHORIZED, "Invalid API key");
        }
    }
    let Ok(request) = serde_json::from_slice::<LocalReportRequest>(&body) else {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_request",
            "expected client, session_id, origin, created_at, expires_at, ended_at and kind",
        );
    };
    if !mw_core::session_modes::OFFLINE_HARNESSES.contains(&request.client.as_str()) {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_client",
            "only Offline-capable plugin harnesses write a local Offline note",
        );
    }
    if request.origin != "unsigned_local" {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_origin",
            "origin must be unsigned_local",
        );
    }
    if !valid_session_id(&request.session_id) {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_session",
            "session id must be a plain token",
        );
    }
    if request.kind != "refused" && request.kind != "connect_timeout" {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_kind",
            "kind must be refused or connect_timeout",
        );
    }
    if request.created_at > request.ended_at || request.expires_at < request.created_at {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_times",
            "created_at must not follow ended_at, and expires_at must not precede created_at",
        );
    }
    if request.expires_at.saturating_sub(request.created_at) > LOCAL_REPORT_MAX_DURATION_SECS {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_duration",
            "expires_at - created_at must be at most 86400 seconds",
        );
    }
    let config = crate::free_config::effective_config(&*state.config.read().await);
    let event = local_offline_event(
        &request.client,
        &request.session_id,
        request.created_at,
        request.ended_at,
        &request.kind,
    );
    record_event(&state, &config, &event, "session_mode").await;
    Json(json!({ "ok": true })).into_response()
}

fn hook_client_identity(client: &str) -> Option<Box<ClientIdentity>> {
    Some(Box::new(ClientIdentity::new(client, IdentitySource::Hook)))
}

fn local_offline_event(
    client: &str,
    session_id: &str,
    created_at: u64,
    ended_at: u64,
    kind: &str,
) -> AuditEvent {
    AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: Uuid::new_v4(),
        session_id: session_id.to_string(),
        tool_name: "session_mode".to_string(),
        final_action: "session_mode_local_offline".to_string(),
        decision_source: format!("{client}:unsigned_local"),
        risk_level: "low".to_string(),
        wire_format: AUDIT_WIRE_LABEL.to_string(),
        client_identity: hook_client_identity(client),
        judge_reasoning: Some(format!(
            "local, ModelWarden unreachable: {}–{} ({kind})",
            rfc3339(created_at),
            rfc3339(ended_at)
        )),
        ..AuditEvent::default()
    }
}

/// Audit the notes a previous instance left; `open` already deleted them.
/// Without a Tokio runtime (sync test seams) the rows still reach the
/// in-memory audit store.
pub(crate) fn spawn_orphan_note_audit(state: &AppState) {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            let state = state.clone();
            handle.spawn(async move { record_orphan_notes(&state).await });
        }
        Err(_) => {
            for note in state.session_modes.drain_orphan_notes() {
                state.audit_store.record_event(orphan_note_event(&note));
            }
        }
    }
}

async fn record_orphan_notes(state: &AppState) {
    let config = crate::free_config::effective_config(&*state.config.read().await);
    for note in state.session_modes.drain_orphan_notes() {
        let event = orphan_note_event(&note);
        record_event(state, &config, &event, "session_mode").await;
    }
}

fn orphan_note_event(note: &LocalNote) -> AuditEvent {
    AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: Uuid::new_v4(),
        session_id: note.session_id.clone(),
        tool_name: "session_mode".to_string(),
        final_action: "session_mode_local_offline".to_string(),
        decision_source: format!("{}:unsigned_local", note.harness),
        risk_level: "low".to_string(),
        wire_format: AUDIT_WIRE_LABEL.to_string(),
        client_identity: hook_client_identity(&note.harness),
        judge_reasoning: Some(format!(
            "local Offline note from an earlier ModelWarden instance, valid {}–{} ({}); voided at start",
            rfc3339(note.created_at),
            rfc3339(note.expires_at),
            note.kind
        )),
        ..AuditEvent::default()
    }
}

async fn record(
    state: &AppState,
    config: &ModelWardenConfig,
    session_id: &str,
    client: &str,
    action: &str,
    origin: &str,
) {
    let event = AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: Uuid::new_v4(),
        session_id: session_id.to_string(),
        tool_name: "session_mode".to_string(),
        final_action: action.to_string(),
        decision_source: format!("{client}:{origin}"),
        risk_level: "low".to_string(),
        wire_format: AUDIT_WIRE_LABEL.to_string(),
        client_identity: hook_client_identity(client),
        ..AuditEvent::default()
    };
    record_event(state, config, &event, "session_mode").await;
}

/// The dashboard's view of the session-mode ledger and its End now.
pub(crate) struct ProxySessionModes {
    state: AppState,
}

impl ProxySessionModes {
    pub(crate) fn new(state: AppState) -> Self {
        Self { state }
    }
}

fn rfc3339(seconds: u64) -> String {
    chrono::DateTime::from_timestamp(i64::try_from(seconds).unwrap_or(i64::MAX), 0)
        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| seconds.to_string())
}

impl crate::operator_api::session_modes::SessionModesControl for ProxySessionModes {
    fn modes(&self) -> Vec<crate::operator_api::session_modes::SessionModeView> {
        self.state
            .session_modes
            .list(now())
            .into_iter()
            .map(
                |entry| crate::operator_api::session_modes::SessionModeView {
                    harness: entry.harness,
                    session_id: entry.session_id,
                    mode: entry.mode.as_str().to_string(),
                    started_at: rfc3339(entry.started_at),
                    expires_at: rfc3339(entry.expires_at),
                    origin: entry.origin,
                },
            )
            .collect()
    }

    fn signed(&self) -> bool {
        self.state.session_modes.signed()
    }

    fn protected_files(&self) -> Vec<String> {
        mw_core::protected_files::registered()
            .map(|files| files.paths())
            .unwrap_or_default()
    }

    fn end<'a>(
        &'a self,
        harness: &'a str,
        session_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            let modes = self.state.session_modes.clone();
            let harness_owned = harness.to_string();
            let session_owned = session_id.to_string();
            let current_now = now();
            let ended = match tokio::task::spawn_blocking(move || {
                modes.end(&harness_owned, &session_owned, current_now)
            })
            .await
            {
                Ok(Ok(ended)) => ended,
                Ok(Err(error)) => {
                    tracing::warn!(%error, "the mode ledger could not be updated");
                    return false;
                }
                Err(_) => {
                    tracing::warn!("the mode ledger update did not complete");
                    return false;
                }
            };
            if !ended {
                return false;
            }
            crate::peer_cluster::broadcast_session_event(
                &self.state,
                crate::peer_cluster::PeerSessionEvent::SessionModeEnd {
                    harness: harness.to_string(),
                    session_id: session_id.to_string(),
                },
            );
            let config = crate::free_config::effective_config(&*self.state.config.read().await);
            record(
                &self.state,
                &config,
                session_id,
                harness,
                "session_mode_ended",
                "dashboard_operator",
            )
            .await;
            true
        })
    }
}

#[cfg(test)]
mod local_report_tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::Body,
        http::{Request, StatusCode, header},
        routing::post,
    };
    use mw_core::config::ModelWardenConfig;
    use mw_core::session_modes::{LEDGER_FILE, SessionModes};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::handle_hook_session_mode_local_report;
    use crate::server::AppState;

    const SECRET: &str = "local-report-key";

    fn state(api_key: &str) -> (tempfile::TempDir, AppState) {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.api_key = api_key.into();
        config.audit.enabled = false;
        config.audit.persist_enabled = false;
        let mut state = crate::server::test_state(config);
        state.session_modes = Arc::new(SessionModes::open(dir.path(), true, 1_800_000_000));
        (dir, state)
    }

    fn report() -> Value {
        json!({
            "client": "claude-code",
            "session_id": "s-local",
            "origin": "unsigned_local",
            "created_at": 1_800_000_000u64,
            "expires_at": 1_800_000_600u64,
            "ended_at": 1_800_000_010u64,
            "kind": "refused",
        })
    }

    async fn post_report(
        state: &AppState,
        body: Value,
        headers: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let router = Router::new()
            .route(
                "/v1/hooks/session-mode/local-report",
                post(handle_hook_session_mode_local_report),
            )
            .with_state(state.clone());
        let mut request = Request::builder()
            .method("POST")
            .uri("/v1/hooks/session-mode/local-report")
            .header(header::CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = router
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn local_events(state: &AppState) -> Vec<mw_core::types::AuditEvent> {
        state
            .audit_store
            .events()
            .into_iter()
            .filter(|event| event.final_action == "session_mode_local_offline")
            .collect()
    }

    #[tokio::test]
    async fn a_valid_report_writes_one_audit_row_and_changes_no_mode_or_ledger() {
        let (dir, state) = state(SECRET);
        let ledger_path = dir.path().join(LEDGER_FILE);
        let before = std::fs::read(&ledger_path).unwrap();

        let (status, body) = post_report(
            &state,
            report(),
            &[("authorization", &format!("Bearer {SECRET}"))],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let events = local_events(&state);
        assert_eq!(events.len(), 1, "exactly one audit row: {events:?}");
        let event = &events[0];
        assert_eq!(event.session_id, "s-local");
        assert_eq!(event.tool_name, "session_mode");
        assert_eq!(event.decision_source, "claude-code:unsigned_local");
        assert_eq!(
            event.judge_reasoning.as_deref(),
            Some(
                "local, ModelWarden unreachable: 2027-01-15T08:00:00Z–2027-01-15T08:00:10Z (refused)"
            )
        );

        // Report-only: no grant, no mode, byte-identical ledger.
        assert!(
            state
                .session_modes
                .active("claude-code", "s-local", 1_800_000_000)
                .is_none()
        );
        assert!(state.session_modes.list(1_800_000_000).is_empty());
        assert_eq!(std::fs::read(&ledger_path).unwrap(), before);
    }

    /// A note a previous instance left becomes exactly one audit row through
    /// `spawn_orphan_note_audit` (the no-runtime path here).
    #[test]
    fn an_orphan_note_becomes_one_audit_row_at_start() {
        let old_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let folder = old_dir.path().join(mw_core::session_modes::LOCAL_DIR);
        mw_core::sensitive_file::create_private_directory(&folder).unwrap();
        let note = json!({
            "version": 1,
            "harness": "claude-code",
            "session_id": "s-old",
            "mode": "offline",
            "created_at": 1_800_000_000u64,
            "expires_at": 1_800_000_600u64,
            "policy_key": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "instance": {"pid": 1, "started_at": "2026-10-31T09:00:00Z"},
            "kind": "refused",
        });
        let note_path = folder.join("claude-code-00000000000000000000000000000009.json");
        mw_core::sensitive_file::write_sensitive_file_sync(&note_path, note.to_string().as_bytes())
            .unwrap();
        let modes = SessionModes::open(old_dir.path(), true, 1_800_000_000);

        let (_dir, mut state) = state("");
        state.session_modes = Arc::new(modes);
        super::spawn_orphan_note_audit(&state);

        let events = local_events(&state);
        assert_eq!(events.len(), 1, "exactly one row: {events:?}");
        assert_eq!(events[0].session_id, "s-old");
        assert_eq!(events[0].tool_name, "session_mode");
        assert_eq!(events[0].decision_source, "claude-code:unsigned_local");
        assert_eq!(
            events[0].judge_reasoning.as_deref(),
            Some(
                "local Offline note from an earlier ModelWarden instance, valid 2027-01-15T08:00:00Z–2027-01-15T08:10:00Z (refused); voided at start"
            )
        );
        assert!(!note_path.exists(), "the note is voided");
    }

    #[tokio::test]
    async fn a_report_over_4_kib_is_413() {
        let (_dir, state) = state("");
        let mut body = report();
        body["client"] = json!("claude-code");
        body["pad"] = json!("x".repeat(5_000));
        let (status, _) = post_report(&state, body, &[]).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(local_events(&state).is_empty());
    }

    #[tokio::test]
    async fn an_unknown_field_is_422() {
        let (_dir, state) = state("");
        let mut body = report();
        body["extra"] = json!(1);
        let (status, refused) = post_report(&state, body, &[]).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(refused["status"], "invalid_request");
        assert!(local_events(&state).is_empty());
    }

    #[tokio::test]
    async fn wrong_client_origin_kind_or_times_are_422() {
        let (_dir, state) = state("");
        let cases: [(&str, Value, &str); 9] = [
            ("client", json!("unknown-client"), "unsupported_client"),
            ("client", json!("antigravity"), "ok"),
            ("client", json!("vibe"), "ok"),
            ("origin", json!("tool_call"), "invalid_origin"),
            ("kind", json!("other"), "invalid_kind"),
            ("kind", json!("connect_timeout"), "ok"),
            ("created_at", json!(1_800_000_020u64), "invalid_times"),
            ("expires_at", json!(1_799_999_999u64), "invalid_times"),
            (
                "expires_at",
                json!(1_800_000_000u64 + 86_401),
                "invalid_duration",
            ),
        ];
        for (field, value, code) in cases {
            let mut body = report();
            body[field] = value.clone();
            let (status, refused) = post_report(&state, body, &[]).await;
            if code == "ok" {
                assert_eq!(status, StatusCode::OK, "{field} {value}: {refused}");
                continue;
            }
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{field} {value}: {refused}"
            );
            assert_eq!(refused["status"], code, "{field} {value}");
        }
    }

    #[tokio::test]
    async fn a_report_without_the_client_key_is_401() {
        let (_dir, state) = state(SECRET);
        let (status, _) = post_report(&state, report(), &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(local_events(&state).is_empty());
    }

    #[test]
    fn until_formats_time_only_within_24h_and_full_date_beyond_24h() {
        let base = 1_800_000_000u64; // 2027-01-15T08:00:00Z
        assert_eq!(super::until(base, base + 7_200), "10:00 UTC");
        assert_eq!(super::until(base, base + 86_400), "08:00 UTC");
        assert_eq!(
            super::until(base, base + 7 * 86_400),
            "2027-01-22 08:00 UTC"
        );
        let msg = super::mode_message(
            mw_core::session_modes::Mode::HeuristicsOnly,
            base,
            base + 31_536_000_000,
        );
        assert!(msg.contains("until 3026-05-18 08:00 UTC:"), "{msg}");
    }

    #[tokio::test]
    async fn session_mode_record_preserves_hook_client_identity() {
        let (_dir, state) = state("");
        let config = ModelWardenConfig::default_valid();
        super::record(
            &state,
            &config,
            "pi-session-id-check",
            "pi",
            "session_mode_set:heuristics_only",
            "pi_command",
        )
        .await;
        let events: Vec<_> = state
            .audit_store
            .events()
            .into_iter()
            .filter(|e| e.session_id == "pi-session-id-check")
            .collect();
        assert_eq!(events.len(), 1);
        let id = events[0]
            .client_identity
            .as_deref()
            .expect("session_mode event must carry hook client_identity");
        assert_eq!(id.client, "pi");
        assert_eq!(id.source, mw_core::client_identity::IdentitySource::Hook);
    }

    #[tokio::test]
    async fn session_mode_rejects_subagent_and_invalid_client_or_session() {
        let (_dir, state) = state("");
        let router = Router::new()
            .route(
                "/v1/hooks/session-mode",
                post(super::handle_hook_session_mode),
            )
            .with_state(state);
        let send = |body: Value| {
            let router = router.clone();
            async move {
                let req = Request::builder()
                    .method("POST")
                    .uri("/v1/hooks/session-mode")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap();
                let resp = router.oneshot(req).await.unwrap();
                let status = resp.status();
                let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                    .await
                    .unwrap();
                (
                    status,
                    serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
                )
            }
        };

        let (status, body) = send(json!({
            "client": "claude-code",
            "session_id": "s-1",
            "mode": "audit",
            "origin": "user_prompt_expansion",
            "agent_id": "subagent-1",
        }))
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["status"], "subagent_forbidden");

        for subagent_header in ["x-modelwarden-agent-id", "x-subagent-id", "x-agent-id"] {
            let req = Request::builder()
                .method("POST")
                .uri("/v1/hooks/session-mode")
                .header(header::CONTENT_TYPE, "application/json")
                .header(subagent_header, "subagent-hdr-1")
                .body(Body::from(
                    json!({
                        "client": "claude-code",
                        "session_id": "s-1",
                        "mode": "audit",
                        "origin": "user_prompt_expansion",
                    })
                    .to_string(),
                ))
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{subagent_header} must be refused: {body}"
            );
            assert_eq!(body["status"], "subagent_forbidden");
        }

        for (client, session_id) in [
            ("bad client/label", "s-1"),
            ("claude-code", "../escape"),
            ("claude-code", ""),
        ] {
            let (status, body) = send(json!({
                "client": client,
                "session_id": session_id,
                "mode": "on",
                "origin": "user_prompt_expansion",
            }))
            .await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{client} {session_id}: {body}"
            );
            assert_eq!(body["status"], "invalid_session");
        }
    }
}
