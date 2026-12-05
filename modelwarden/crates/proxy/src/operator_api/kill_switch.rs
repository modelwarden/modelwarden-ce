//! Operator API access to the independent runtime kill-switch latch.

use axum::{
    Json,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use mw_core::kill_switch::{KillSwitchSource, KillSwitchState};
use serde::Deserialize;
use serde_json::{Value, json};

use super::auth;
use crate::{owner_only, server::AppState};

#[derive(Debug, Deserialize)]
pub(crate) struct ToggleRequest {
    active: bool,
}

pub(crate) async fn get_status(State(state): State<AppState>) -> Json<Value> {
    Json(status_body(&state.kill_switch).await)
}

/// Serialize the operator latch with config publication. Recheck the request's
/// original grant and the current step-up policy while holding the writer.
pub(crate) async fn post_toggle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ToggleRequest>,
) -> Response {
    let _writer = state.config_write_lock.lock_owned().await;
    let grant = match auth::require_current_authentication(&headers, &state) {
        Ok(grant) => grant,
        Err(error) => return error.into_response(),
    };
    {
        let config = state.config.read().await;
        if let Err(refusal) = owner_only::require_session(&grant, &config, "kill_switch") {
            return refusal.into_response();
        }
    }
    state
        .kill_switch
        .set_source(KillSwitchSource::Dashboard, request.active)
        .await;
    Json(status_body(&state.kill_switch).await).into_response()
}

async fn status_body(kill_switch: &KillSwitchState) -> Value {
    let sources = kill_switch.source_status().await;
    // Only Unix adds the signal source below.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut source_body = json!({
        "config": source_active(&sources, KillSwitchSource::Config),
        "sentinel": source_active(&sources, KillSwitchSource::Sentinel),
        "dashboard": source_active(&sources, KillSwitchSource::Dashboard),
    });

    #[cfg(unix)]
    if let Some(source_body) = source_body.as_object_mut() {
        source_body.insert(
            "signal".into(),
            json!(source_active(&sources, KillSwitchSource::Signal)),
        );
    }

    json!({
        "active": kill_switch.is_active().await,
        "sources": source_body
    })
}

fn source_active(
    sources: &std::collections::HashMap<KillSwitchSource, bool>,
    source: KillSwitchSource,
) -> bool {
    sources.get(&source).copied().unwrap_or(false)
}

#[cfg(test)]
#[path = "kill_switch_tests.rs"]
mod tests;
