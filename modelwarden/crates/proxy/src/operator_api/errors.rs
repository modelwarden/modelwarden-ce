//! Protected, redacted access to current-process error reports.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderName, StatusCode, header},
    response::{IntoResponse, Response},
};
use mw_core::observability::{ErrorSeverity, ErrorStore};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::server::AppState;

const NO_STORE: [(HeaderName, &str); 1] = [(header::CACHE_CONTROL, "no-store")];

#[derive(Deserialize)]
pub(super) struct ErrorListQuery {
    start: Option<usize>,
    offset: Option<usize>,
    limit: Option<usize>,
    severity: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ErrorSeverityFilter {
    Operational,
    All,
    Fatal,
    Error,
    Warning,
    Info,
}

impl ErrorSeverityFilter {
    fn from_query(value: Option<&str>) -> Self {
        match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("all") => Self::All,
            Some("fatal") => Self::Fatal,
            Some("error") => Self::Error,
            Some("warning" | "warn") => Self::Warning,
            Some("info") => Self::Info,
            _ => Self::Operational,
        }
    }

    fn matches(self, severity: ErrorSeverity) -> bool {
        match self {
            Self::Operational => severity.is_error(),
            Self::All => true,
            Self::Fatal => severity == ErrorSeverity::Fatal,
            Self::Error => severity == ErrorSeverity::Error,
            Self::Warning => severity == ErrorSeverity::Warning,
            Self::Info => severity == ErrorSeverity::Info,
        }
    }

    fn value(self) -> &'static str {
        match self {
            Self::Operational => "errors",
            Self::All => "all",
            Self::Fatal => "fatal",
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }
}

async fn projected_error_store(
    state: &AppState,
    include_diagnostics: bool,
) -> Result<ErrorStore, ErrorApiError> {
    let redact_keys = state.config.read().await.redact_keys.clone();
    let store = state
        .error_store
        .lock()
        .map_err(|_| ErrorApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock_poisoned"))?;
    if include_diagnostics {
        Ok(store.projected(&redact_keys, false))
    } else {
        Ok(store.projected_errors(&redact_keys, false))
    }
}

pub(super) struct ErrorApiError(StatusCode, &'static str);

impl IntoResponse for ErrorApiError {
    fn into_response(self) -> Response {
        (self.0, NO_STORE, Json(json!({ "error": self.1 }))).into_response()
    }
}

pub(super) async fn list_errors(
    State(state): State<AppState>,
    Query(query): Query<ErrorListQuery>,
) -> Result<impl IntoResponse, ErrorApiError> {
    let offset = query.offset.or(query.start).unwrap_or(0);
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let severity = ErrorSeverityFilter::from_query(query.severity.as_deref());
    let store = projected_error_store(&state, severity != ErrorSeverityFilter::Operational).await?;
    let matching = store
        .grouped_list(0, usize::MAX)
        .into_iter()
        .filter(|group| severity.matches(group.severity))
        .collect::<Vec<_>>();
    let total = matching.len();
    let groups = matching
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|group| {
            json!({
                "id": group.id,
                "category": group.category,
                "severity": group.severity,
                "message": group.message,
                "count": group.count,
                "first_seen_ms": group.first_seen_ms,
                "last_seen_ms": group.last_seen_ms,
                "sample_stack": group.sample_stack,
                "timestamp_ms": group.timestamp_ms,
                "fingerprint": group.fingerprint,
                "metadata": group.metadata,
            })
        })
        .collect::<Vec<_>>();

    Ok((
        NO_STORE,
        Json(json!({
            "groups": groups,
            "total": total,
            "offset": offset,
            "start": offset,
            "limit": limit,
            "severity": severity.value(),
            "scope": "current_process_memory",
        })),
    ))
}

pub(super) async fn get_error_group(
    State(state): State<AppState>,
    Path(group_id): Path<String>,
) -> Result<impl IntoResponse, ErrorApiError> {
    let group_id = Uuid::parse_str(&group_id)
        .map_err(|_| ErrorApiError(StatusCode::BAD_REQUEST, "invalid_group_id"))?;
    let store = projected_error_store(&state, true).await?;
    let group = store
        .group_info(group_id)
        .ok_or(ErrorApiError(StatusCode::NOT_FOUND, "group_not_found"))?;
    let occurrences = store.group(group_id);

    Ok((
        NO_STORE,
        Json(json!({
            "group": {
                "id": group.id,
                "category": group.category,
                "severity": group.severity,
                "message": group.message,
                "count": group.count,
                "first_seen_ms": group.first_seen_ms,
                "last_seen_ms": group.last_seen_ms,
                "sample_stack": group.sample_stack,
                "fingerprint": group.fingerprint,
                "metadata": group.metadata,
            },
            "occurrences": occurrences.iter().map(|report| json!({
                "id": report.id,
                "timestamp_ms": report.timestamp_ms,
                "stack": report.stack,
                "message": report.message,
                "metadata": report.metadata,
            })).collect::<Vec<_>>(),
            "total_occurrences": occurrences.len(),
        })),
    ))
}
