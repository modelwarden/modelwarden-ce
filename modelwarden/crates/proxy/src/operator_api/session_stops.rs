//! Operator JSON for automatic denial-limit stops and their lift operation.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Serialize;
use serde_json::json;

use super::auth;
use crate::{hook_gateway::session_stops::ProxySessionStops, server::AppState};

/// One stopped session in the operator feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoppedSessionView {
    pub session_id: String,
    pub consecutive_denials: u32,
    /// Seconds since the Unix epoch.
    pub stopped_at: u64,
    /// The client label of the session's latest recorded call (for example
    /// `claude-code`), when one was recorded.
    pub client: Option<String>,
    /// The working directory that client reported (a display copy).
    pub cwd: Option<String>,
    /// The client machine's host name, as reported.
    pub host: Option<String>,
    /// The session's latest denial reasons, newest first.
    pub last_reasons: Vec<String>,
}

/// The proxy's stopped-session control. The operator lists and lifts stops
/// through it; a lift also records its audit row (`session_stop_lifted`).
pub trait SessionStops: Send + Sync {
    fn stopped(&self) -> Vec<StoppedSessionView>;
    fn lift<'a>(&'a self, session_id: &'a str) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;
}

pub(crate) fn routes(state: &AppState) -> Router<AppState> {
    let control: Arc<dyn SessionStops> = Arc::new(ProxySessionStops::new(state.clone()));
    Router::new()
        .route("/admin/json_api/sessions/stopped", get(get_stopped_json))
        .route(
            "/admin/json_api/sessions/{session_id}/lift",
            post(post_lift),
        )
        .layer(Extension(control))
}

pub(crate) async fn get_stopped_json(
    control: Option<Extension<Arc<dyn SessionStops>>>,
) -> Response {
    let sessions = control
        .map(|Extension(stops)| stops.stopped())
        .unwrap_or_default();
    Json(json!({ "sessions": sessions })).into_response()
}

pub(crate) async fn post_lift(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
    control: Option<Extension<Arc<dyn SessionStops>>>,
) -> Response {
    if auth::cross_origin(&headers) {
        return json_error(StatusCode::FORBIDDEN, "cross-origin request rejected");
    }
    if headers.contains_key(header::AUTHORIZATION) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "status": "bearer_refused",
                "error": "A stopped session can be lifted only from a signed-in dashboard session; an API token cannot lift it."
            })),
        )
            .into_response();
    }
    let _config_guard = state.config_write_lock.lock_owned().await;
    let Ok(grant) = auth::require_current_authentication(&headers, &state) else {
        return json_error(StatusCode::UNAUTHORIZED, "session required");
    };
    if !(grant.via() == crate::operator_auth::AuthVia::Session
        && grant.session_id().is_some()
        && state.authentication.is_protected())
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "status": "operator_session_required",
                "error": "A stopped session can be lifted only from a signed-in dashboard session with password protection; an API token cannot lift it."
            })),
        )
            .into_response();
    }
    let Some(Extension(stops)) = control else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "session control unavailable",
        );
    };
    let lifted = stops.lift(&session_id).await;
    Json(json!({ "lifted": lifted })).into_response()
}

fn json_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}
