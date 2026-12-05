//! Password re-entry for the headless operator router.

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use mw_core::{
    credentials::MAX_PASSWORD_BYTES,
    sensitive_file::{
        create_private_directory_tree, create_protected_file_for_append,
        open_protected_file_for_append,
    },
    types::AuditEvent,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    operator_auth::{AuthVia, PasswordCheck},
    server::AppState,
    step_up::{STEP_UP_TTL, StepUpAction},
};

use super::auth::{AuthenticationRequired, require_current_admitted_authentication};

const MAX_REQUEST_BYTES: usize = 4096;
const MAX_INTERACTION_FILE_BYTES: u64 = 1024 * 1024;
const MAX_ROTATION_ATTEMPTS: u32 = 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StepUpRequest {
    action: String,
    password: String,
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn refused(status: StatusCode, code: &str, message: &str) -> Response {
    no_store((status, Json(json!({"status": code, "error": message}))).into_response())
}

/// The operator session middleware checks Origin and supplies the original grant.
pub(super) async fn post_step_up(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if headers.contains_key(header::AUTHORIZATION) {
        return refused(
            StatusCode::UNAUTHORIZED,
            "bearer_refused",
            "Password re-entry works only from a signed-in dashboard session; an API token cannot use it.",
        );
    }
    let grant = match require_current_admitted_authentication(&state) {
        Ok(grant) => grant,
        Err(error) => return error.into_response(),
    };
    if grant.via() != AuthVia::Session || !state.authentication.is_protected() {
        return refused(
            StatusCode::CONFLICT,
            "step_up_unavailable",
            "Set a dashboard password to use password re-entry.",
        );
    }
    let Some(session_id) = grant.session_id() else {
        return refused(
            StatusCode::UNAUTHORIZED,
            "session_required",
            "Sign in to the dashboard first.",
        );
    };
    if body.len() > MAX_REQUEST_BYTES {
        return refused(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_request",
            "The password re-entry request is too large.",
        );
    }
    let Ok(request) = serde_json::from_slice::<StepUpRequest>(&body) else {
        return refused(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Send the action and the dashboard password.",
        );
    };
    let Some(action) = StepUpAction::from_id(&request.action) else {
        return refused(
            StatusCode::BAD_REQUEST,
            "unknown_action",
            "Choose an action that can ask for the password again.",
        );
    };
    let store = state.authentication.step_up_store();
    if let Some(wait) = store.retry_after_at(session_id, Instant::now()) {
        record_interaction(&state, session_id, action, Some("rate_limited")).await;
        let mut response = refused(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many wrong passwords. Wait a few minutes, then try again.",
        );
        if let Ok(value) = HeaderValue::from_str(&wait.as_secs().max(1).to_string()) {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        return response;
    }

    let password = request.password;
    let check = if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
        PasswordCheck::Wrong
    } else {
        state.authentication.check_current_password(password).await
    };
    if !grant.is_current() {
        return AuthenticationRequired::StaleOrMissing.into_response();
    }
    match check {
        PasswordCheck::Verified => {}
        PasswordCheck::Busy => {
            record_interaction(&state, session_id, action, Some("busy")).await;
            let mut response = refused(
                StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "The dashboard is checking other passwords right now. Try again in a moment.",
            );
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            return response;
        }
        PasswordCheck::Wrong => {
            store.record_failure_at(session_id, Instant::now());
            record_interaction(&state, session_id, action, Some("wrong_password")).await;
            record_chained(&state, session_id, action, Some("wrong_password")).await;
            return refused(
                StatusCode::FORBIDDEN,
                "wrong_password",
                "The dashboard password is not correct.",
            );
        }
    }
    let token = store.issue_at(session_id, action, grant.generation(), Instant::now());
    record_interaction(&state, session_id, action, None).await;
    record_chained(&state, session_id, action, None).await;
    no_store(
        (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "action": action.id(),
                "token": token,
                "expires_in_secs": STEP_UP_TTL.as_secs(),
            })),
        )
            .into_response(),
    )
}

#[derive(Serialize)]
struct InteractionLogEvent<'a> {
    ts: String,
    level: &'static str,
    component: &'static str,
    session_id: &'a str,
    action: &'static str,
    payload: Value,
    result: &'static str,
}

async fn record_interaction(
    state: &AppState,
    session_id: &str,
    action: StepUpAction,
    failure: Option<&'static str>,
) {
    let result = if failure.is_some() {
        "failure"
    } else {
        "success"
    };
    tracing::info!(
        step_up_action = action.id(),
        result,
        reason = failure.unwrap_or(""),
        "dashboard password re-entry"
    );

    let base = state
        .config
        .read()
        .await
        .dashboard
        .interaction_log
        .as_deref()
        .map(PathBuf::from);
    let Some(base) = base else {
        return;
    };

    let mut payload = json!({"step_up_action": action.id(), "via": "session"});
    if let Some(reason) = failure {
        payload["reason"] = json!(reason);
    }
    let event = InteractionLogEvent {
        ts: chrono::Utc::now().to_rfc3339(),
        level: if failure.is_some() { "warn" } else { "info" },
        component: "dashboard.step_up",
        session_id,
        action: "step_up.verify",
        payload,
        result,
    };
    let Ok(mut line) = serde_json::to_vec(&event) else {
        tracing::warn!("A password re-entry could not be logged");
        return;
    };
    line.push(b'\n');

    let guard = state.operator_interaction_writes.clone().lock_owned().await;
    let written = tokio::task::spawn_blocking(move || {
        // Keep serialization through the append even if the request is cancelled.
        let _guard = guard;
        let date = chrono::Local::now().format("%Y-%m-%d").to_string();
        append_interaction(&base, &date, &line)
    })
    .await;
    if !matches!(written, Ok(Ok(()))) {
        tracing::warn!("A password re-entry could not be logged");
    }
}

fn append_interaction(base: &Path, date: &str, line: &[u8]) -> io::Result<()> {
    let base = std::path::absolute(base)?;
    let stem = base
        .file_stem()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "interaction log has no name"))?
        .to_string_lossy();
    let parent = base.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "interaction log has no parent")
    })?;
    create_private_directory_tree(parent)?;

    let primary = base.with_file_name(format!("{stem}-{date}.log"));
    let mut file = open_protected_file_for_append(&primary)?.into_file();
    if file.metadata()?.len() > MAX_INTERACTION_FILE_BYTES {
        for attempt in 1..=MAX_ROTATION_ATTEMPTS {
            let rotated_path = base.with_file_name(format!("{stem}-{date}_{attempt}.log"));
            match create_protected_file_for_append(&rotated_path) {
                Ok(rotated) => {
                    file = rotated.into_file();
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => {
                    tracing::warn!("Could not rotate the operator interaction log");
                    break;
                }
            }
        }
    }
    file.write_all(line)?;
    file.flush()
}

async fn record_chained(
    state: &AppState,
    session_id: &str,
    action: StepUpAction,
    failure: Option<&'static str>,
) {
    let mut detail = json!({"step_up_action": action.id()});
    if let Some(reason) = failure {
        detail["reason"] = json!(reason);
    }
    let event = AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: Uuid::new_v4(),
        session_id: session_id.to_owned(),
        tool_name: "dashboard_step_up".to_owned(),
        tool_args_redacted: detail,
        final_action: if failure.is_some() {
            "refused"
        } else {
            "verified"
        }
        .to_owned(),
        decision_source: "dashboard:session".to_owned(),
        risk_level: "low".to_owned(),
        wire_format: "dashboard".to_owned(),
        ..AuditEvent::default()
    };
    state.audit_store.record_event(event.clone());

    let config = state.config.read().await.clone();
    if config.audit.enabled {
        let logging = state.component_logger.logging_state().snapshot();
        if crate::audit_runtime::record_with_error_sink(
            &config,
            &event,
            Some(state.error_store.as_ref()),
            "dashboard_step_up",
            &logging,
        )
        .await
        .is_err()
        {
            tracing::warn!("Could not persist password re-entry audit evidence");
        }
    }
}

#[cfg(all(test, unix))]
#[path = "step_up_issue_tests.rs"]
mod tests;
