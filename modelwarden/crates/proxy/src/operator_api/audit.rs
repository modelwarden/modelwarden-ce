//! Headless JSON audit readers over the proxy's bounded live store.

use std::{convert::Infallible, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::StatusCode,
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::get,
};
use chrono::{DateTime, NaiveDate, Utc};
use futures::{Stream, stream};
use mw_core::{
    client_identity::terminal_view, config::ModelWardenConfig, redaction::redact_audit_event,
    types::AuditEvent,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{RwLock, broadcast};
use uuid::Uuid;

use crate::server::AppState;

const DEFAULT_LIST_LIMIT: usize = 100;
const MAX_LIST_LIMIT: usize = 1_000;
const STREAM_HISTORY_LIMIT: usize = 50;
const STREAM_KEEPALIVE: Duration = Duration::from_secs(30);
const INVALID_SINCE_MESSAGE: &str = "since must be an RFC 3339 timestamp such as 2026-11-01T07:00:00Z, or a date such as 2026-11-01.";

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/json_api/audit", get(legacy_list))
        .route("/api/v1/audit", get(versioned_list))
        .route("/api/v1/audit/stream", get(audit_stream))
        .route("/api/v1/audit/{id}", get(detail_by_path))
        .route("/audit", get(detail_by_link))
}

#[derive(Deserialize)]
struct ListQuery {
    since: Option<String>,
    limit: Option<usize>,
}

#[derive(Serialize)]
struct AuditResponse {
    events: Vec<Value>,
    count: usize,
    limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    complete: Option<bool>,
}

async fn legacy_list(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Result<Json<AuditResponse>, Response> {
    list(&state, query, None).await
}

async fn versioned_list(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Result<Json<AuditResponse>, Response> {
    list(&state, query, Some(true)).await
}

async fn list(
    state: &AppState,
    query: ListQuery,
    complete: Option<bool>,
) -> Result<Json<AuditResponse>, Response> {
    let since = parse_since(query.since.as_deref()).map_err(|()| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_since", "message": INVALID_SINCE_MESSAGE})),
        )
            .into_response()
    })?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .min(MAX_LIST_LIMIT);
    let config = state.config.read().await;
    state.audit_store.set_redact_keys(&config.redact_keys);
    let events: Vec<Value> = state
        .audit_store
        .events()
        .into_iter()
        .rev()
        .filter(|event| {
            since.is_none_or(|bound| {
                DateTime::parse_from_rfc3339(&event.timestamp)
                    .is_ok_and(|timestamp| timestamp.with_timezone(&Utc) >= bound)
            })
        })
        .take(limit)
        .filter_map(|event| {
            serde_json::to_value(redact_audit_event(&event, &config.redact_keys)).ok()
        })
        .collect();

    Ok(Json(AuditResponse {
        count: events.len(),
        events,
        limit,
        complete,
    }))
}

fn parse_since(raw: Option<&str>) -> Result<Option<DateTime<Utc>>, ()> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if let Ok(timestamp) = DateTime::parse_from_rfc3339(raw) {
        return Ok(Some(timestamp.with_timezone(&Utc)));
    }
    let date = NaiveDate::parse_from_str(raw, "%Y-%m-%d").map_err(|_| ())?;
    Ok(Some(date.and_hms_opt(0, 0, 0).ok_or(())?.and_utc()))
}

#[derive(Deserialize)]
struct LinkQuery {
    event_id: Uuid,
}

async fn detail_by_path(
    State(state): State<AppState>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<AuditEvent>, Response> {
    let Path(id) = path.map_err(|_| invalid_event_id())?;
    detail(&state, id).await
}

async fn detail_by_link(
    State(state): State<AppState>,
    query: Result<Query<LinkQuery>, QueryRejection>,
) -> Result<Json<AuditEvent>, Response> {
    let Query(query) = query.map_err(|_| invalid_event_id())?;
    detail(&state, query.event_id).await
}

fn invalid_event_id() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": "invalid_event_id",
            "message": "The audit event ID must be a UUID.",
        })),
    )
        .into_response()
}

async fn detail(state: &AppState, id: Uuid) -> Result<Json<AuditEvent>, Response> {
    let config = state.config.read().await;
    state.audit_store.set_redact_keys(&config.redact_keys);
    state
        .audit_store
        .events()
        .into_iter()
        .find(|event| event.event_id == id)
        .map(Json)
        .ok_or_else(|| StatusCode::NOT_FOUND.into_response())
}

#[derive(Default, Deserialize)]
struct StreamQuery {
    #[serde(rename = "event_id")]
    _event_id: Option<String>,
    provider: Option<String>,
    #[serde(alias = "action")]
    action_type: Option<String>,
    #[serde(rename = "limit")]
    _limit: Option<usize>,
    date: Option<String>,
    source: Option<String>,
    model: Option<String>,
    route: Option<String>,
    terminal: Option<String>,
    #[serde(rename = "group")]
    _group: Option<String>,
    view: Option<String>,
}

async fn audit_stream(
    State(state): State<AppState>,
    Query(query): Query<StreamQuery>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let (receiver, history) = {
        let config = state.config.read().await;
        state.audit_store.set_redact_keys(&config.redact_keys);
        let receiver = state.audit_store.subscribe();
        let history = state
            .audit_store
            .newest_events_by(STREAM_HISTORY_LIMIT, event_unix_ts);
        (receiver, history)
    };

    // The stream owns a receiver and the config handle. The store and its
    // sending end can close when the last producer goes away.
    Sse::new(audit_events(
        history,
        receiver,
        Arc::clone(&state.config),
        query,
    ))
    .keep_alive(audit_keepalive(STREAM_KEEPALIVE))
}

fn audit_keepalive(interval: Duration) -> KeepAlive {
    KeepAlive::new().interval(interval).text("keepalive")
}

fn audit_events(
    history: Vec<AuditEvent>,
    receiver: broadcast::Receiver<AuditEvent>,
    config: Arc<RwLock<ModelWardenConfig>>,
    query: StreamQuery,
) -> impl Stream<Item = Result<Event, Infallible>> {
    stream::unfold(
        (history.into_iter(), receiver, config, query),
        |(mut history, mut receiver, config, query)| async move {
            loop {
                let event = if let Some(event) = history.next() {
                    event
                } else {
                    match receiver.recv().await {
                        Ok(event) => event,
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                };
                // Both replay and broadcast can queue a row before reload.
                // Project current keys before filtering or returning data.
                let event = redact_audit_event(&event, &config.read().await.redact_keys);
                if matches_filters(&event, &query)
                    && let Ok(payload) = serde_json::to_string(&event)
                {
                    let message = Event::default().event("audit").data(payload);
                    return Some((Ok(message), (history, receiver, config, query)));
                }
            }
        },
    )
}

fn event_unix_ts(event: &AuditEvent) -> i64 {
    DateTime::parse_from_rfc3339(&event.timestamp)
        .map(|timestamp| timestamp.timestamp())
        .unwrap_or(0)
}

fn event_date(event: &AuditEvent) -> Option<NaiveDate> {
    DateTime::parse_from_rfc3339(&event.timestamp)
        .ok()
        .map(|timestamp| timestamp.date_naive())
}

fn source_bucket(event: &AuditEvent) -> &'static str {
    if event.decision_source == "session_offline"
        || event.enforcement_mode.as_deref() == Some("session:offline")
    {
        return "all";
    }
    if !event.heuristic_result.eq_ignore_ascii_case("allow") && event.judge_result.is_none() {
        "heuristics"
    } else if event.judge_result.is_some() {
        "judge"
    } else {
        "all"
    }
}

fn action_bucket(event: &AuditEvent) -> &'static str {
    let action = event.final_action.to_lowercase();
    let heuristic = event.heuristic_result.to_lowercase();
    if event.was_blocked() || action.contains("deny") || action.contains("block") {
        "blocked"
    } else if action.contains("ask") || heuristic.contains("flag") {
        "flagged"
    } else {
        "allowed"
    }
}

fn provider_label(event: &AuditEvent) -> &str {
    if !event.upstream_provider_name.is_empty() {
        &event.upstream_provider_name
    } else if !event.provider.is_empty() {
        &event.provider
    } else {
        "unknown"
    }
}

fn model_label(event: &AuditEvent) -> &str {
    if event.model.is_empty() {
        "unknown"
    } else {
        &event.model
    }
}

fn route_label(event: &AuditEvent) -> &str {
    if !event.route_model.is_empty() {
        &event.route_model
    } else if !event.model.is_empty() {
        &event.model
    } else {
        "unrouted"
    }
}

fn matches_filters(event: &AuditEvent, query: &StreamQuery) -> bool {
    let provider_ok = query
        .provider
        .as_deref()
        .is_none_or(|provider| provider.is_empty() || provider_label(event) == provider);

    let action = action_bucket(event);
    let action_ok = query
        .action_type
        .as_deref()
        .is_none_or(|requested| requested.is_empty() || requested == action);

    let date_ok = match query.date.as_deref() {
        None | Some("all") | Some("") => true,
        Some("today") => event_date(event) == Some(Utc::now().date_naive()),
        Some("yesterday") => event_date(event) == Utc::now().date_naive().pred_opt(),
        Some(specific) => NaiveDate::parse_from_str(specific, "%Y-%m-%d")
            .ok()
            .is_none_or(|date| event_date(event) == Some(date)),
    };

    let source_ok = match query.source.as_deref() {
        Some("heuristics") => source_bucket(event) == "heuristics",
        Some("judge") => source_bucket(event) == "judge",
        _ => true,
    };

    let model_ok = match query.model.as_deref() {
        None | Some("") | Some("all") => true,
        Some(model) => model_label(event) == model,
    };

    let route_ok = match query.route.as_deref() {
        None | Some("") | Some("all") => true,
        Some(route) => route_label(event) == route,
    };

    let terminal_ok = query.terminal.as_deref().is_none_or(|key| {
        key.is_empty()
            || terminal_view(
                event.client_identity.as_deref(),
                &event.session_id,
                &event.provider,
                &event.wire_format,
            )
            .key == key
    });

    let attention = query.view.as_deref() == Some("attention")
        && query.action_type.as_deref() != Some("allowed");
    provider_ok
        && action_ok
        && date_ok
        && source_ok
        && model_ok
        && route_ok
        && terminal_ok
        && (!attention || action != "allowed")
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;
