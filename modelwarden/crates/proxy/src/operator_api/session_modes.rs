//! Operator JSON for the existing per-session enforcement modes.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::auth;
use crate::{hook_gateway::session_modes::ProxySessionModes, server::AppState};

/// One session's active mode in the operator feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionModeView {
    pub harness: String,
    pub session_id: String,
    /// `audit`, `heuristics_only` or `offline`.
    pub mode: String,
    /// RFC 3339.
    pub started_at: String,
    /// RFC 3339.
    pub expires_at: String,
    pub origin: String,
}

/// The existing proxy session-mode ledger and per-session end operation.
pub trait SessionModesControl: Send + Sync {
    fn modes(&self) -> Vec<SessionModeView>;
    /// Whether Offline entries are signed.
    fn signed(&self) -> bool;
    /// The files the proxy protects for this install.
    fn protected_files(&self) -> Vec<String>;
    fn end<'a>(
        &'a self,
        harness: &'a str,
        session_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;
}

pub(crate) fn routes(state: &AppState) -> Router<AppState> {
    let control: Arc<dyn SessionModesControl> = Arc::new(ProxySessionModes::new(state.clone()));
    Router::new()
        .route("/admin/json_api/session-modes", get(get_modes_json))
        .route("/admin/json_api/session-modes/end", post(post_end))
        .route("/admin/json_api/session-modes/end-all", post(post_end_all))
        .layer(Extension(control))
}

pub(crate) async fn get_modes_json(
    control: Option<Extension<Arc<dyn SessionModesControl>>>,
) -> Response {
    let Some(Extension(control)) = control else {
        return Json(json!({ "modes": [], "signed": true, "protected_files": [] })).into_response();
    };
    Json(json!({
        "modes": control.modes(),
        "signed": control.signed(),
        "protected_files": control.protected_files(),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct EndRequest {
    pub harness: String,
    pub session_id: String,
}

/// `POST /admin/json_api/session-modes/end`: end one session's mode.
pub(crate) async fn post_end(
    State(state): State<AppState>,
    headers: HeaderMap,
    control: Option<Extension<Arc<dyn SessionModesControl>>>,
    body: axum::body::Bytes,
) -> Response {
    let _guard = state.config_write_lock.lock_owned().await;
    let grant = match operator_grant(&state, &headers) {
        Ok(grant) => grant,
        Err(refusal) => return refusal,
    };
    let Ok(request) = serde_json::from_slice::<EndRequest>(&body) else {
        return refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_request",
            "expected harness and session_id",
        );
    };
    let Some(Extension(control)) = control else {
        return refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "session modes are unavailable",
        );
    };
    if !grant.is_current() {
        return refused(
            StatusCode::UNAUTHORIZED,
            "session_required",
            "sign in to the dashboard first",
        );
    }
    let ended = control.end(&request.harness, &request.session_id).await;
    Json(json!({ "ended": ended })).into_response()
}

/// `POST /admin/json_api/session-modes/end-all`.
pub(crate) async fn post_end_all(
    State(state): State<AppState>,
    headers: HeaderMap,
    control: Option<Extension<Arc<dyn SessionModesControl>>>,
) -> Response {
    let _guard = state.config_write_lock.lock_owned().await;
    let grant = match operator_grant(&state, &headers) {
        Ok(grant) => grant,
        Err(refusal) => return refusal,
    };
    let Some(Extension(control)) = control else {
        return refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "session modes are unavailable",
        );
    };
    let mut ended = 0usize;
    for mode in control.modes() {
        let session_active = grant.session_id().is_some_and(|sid| {
            state.operator_sessions.is_session_active_at(
                sid,
                grant.generation(),
                std::time::SystemTime::now(),
            )
        });
        if !grant.is_current() || !session_active {
            return refused(
                StatusCode::UNAUTHORIZED,
                "session_required",
                "sign in to the dashboard first",
            );
        }
        if control.end(&mode.harness, &mode.session_id).await {
            ended += 1;
        }
    }
    Json(json!({ "ended": ended })).into_response()
}

/// Same-origin, signed-in, password-protected operator only; never a bearer.
#[allow(clippy::result_large_err)]
fn operator_grant(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<crate::operator_auth::OperatorAuthGrant, Response> {
    if auth::cross_origin(headers) {
        return Err(refused(
            StatusCode::FORBIDDEN,
            "cross_origin",
            "cross-origin request rejected",
        ));
    }
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(refused(
            StatusCode::UNAUTHORIZED,
            "bearer_refused",
            "Session modes change only from a signed-in dashboard session; an API token cannot change them.",
        ));
    }
    let Ok(grant) = auth::require_current_authentication(headers, state) else {
        return Err(refused(
            StatusCode::UNAUTHORIZED,
            "session_required",
            "sign in to the dashboard first",
        ));
    };
    if !(grant.via() == crate::operator_auth::AuthVia::Session
        && grant.session_id().is_some()
        && state.authentication.is_protected())
    {
        return Err(refused(
            StatusCode::FORBIDDEN,
            "operator_session_required",
            "Session modes change only from a signed-in dashboard session with password protection.",
        ));
    }
    Ok(grant)
}

fn refused(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({ "status": code, "error": message }))).into_response()
}

#[cfg(test)]
#[path = "session_control_tests.rs"]
mod tests;
