//! Headless saved-decision management through the proxy-owned allocation runtime.

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use mw_core::allocations::{
    AllocationError, AllocationMutation, AllocationRuntimeError, AllocationRuntimeSnapshot,
    AllocationStatus, MAX_ALLOCATION_DOCUMENT_BYTES,
};
use mw_core::config::ModelWardenConfig;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{operator_auth::OperatorAuthGrant, server::AppState};

use super::auth;

#[path = "allocation_settings.rs"]
mod settings;

pub(super) fn routes() -> axum::Router<AppState> {
    use axum::routing::{get, post, put};
    axum::Router::new()
        .route("/api/v1/allocations", get(list).post(add))
        .route("/api/v1/allocations/{id}", put(edit).delete(delete))
        .route("/api/v1/allocations/{id}/pin", post(pin))
        .route("/api/v1/allocations/import", post(import))
        .route("/api/v1/allocations/export", get(export))
        .route("/api/v1/allocations/approve", post(approve))
        .route("/api/v1/allocations/stats", get(stats))
        .route("/api/v1/allocations/settings", get(settings::get))
        .layer(axum::extract::DefaultBodyLimit::max(
            MAX_ALLOCATION_DOCUMENT_BYTES,
        ))
}

fn response(status: StatusCode, value: Value, version: Option<u64>) -> Response {
    let mut response = (status, Json(value)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    if let Some(version) = version {
        response
            .headers_mut()
            .insert(header::ETAG, format!("\"{version}\"").parse().unwrap());
    }
    response
}

fn error_response(error: AllocationRuntimeError) -> Response {
    let (status, version) = match error {
        AllocationRuntimeError::Invalid { error } => match error {
            AllocationError::Conflict { actual } => (StatusCode::CONFLICT, Some(actual)),
            AllocationError::Disabled | AllocationError::ScopeChange => {
                (StatusCode::CONFLICT, None)
            }
            AllocationError::NotFound => (StatusCode::NOT_FOUND, None),
            AllocationError::Capacity | AllocationError::BoundExceeded => {
                (StatusCode::PAYLOAD_TOO_LARGE, None)
            }
            AllocationError::InvalidDocument => (StatusCode::BAD_REQUEST, None),
            _ => (StatusCode::UNPROCESSABLE_ENTITY, None),
        },
        _ => (StatusCode::SERVICE_UNAVAILABLE, None),
    };
    response(
        status,
        json!({"error": error, "message": error.to_string()}),
        version,
    )
}

fn status_fields(status: &AllocationRuntimeSnapshot, proxy_enabled: bool) -> Value {
    json!({
        "version": status.snapshot.version,
        "enabled": status.snapshot.enabled,
        "ready": status.ready,
        "persistence_configured": status.persistence_configured,
        "persisted_version": status.persisted_version,
        "pending_persistence": status.persistence_configured && status.snapshot.enabled
            && status.persisted_version != Some(status.snapshot.version),
        "enforcement_active": proxy_enabled && status.ready && status.snapshot.enabled,
    })
}

fn effective_redact_keys(config: &ModelWardenConfig) -> Vec<String> {
    let mut keys = config.redact_keys.clone();
    for key in ["api_key", "token", "secret", "password", "authorization"] {
        if !keys
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(key))
        {
            keys.push(key.to_owned());
        }
    }
    keys
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    #[serde(default)]
    pub offset: usize,
    pub limit: Option<usize>,
}

async fn list(
    State(state): State<AppState>,
    Extension(grant): Extension<OperatorAuthGrant>,
    Query(query): Query<ListQuery>,
) -> Response {
    if !state.authentication.is_current_grant(&grant) {
        return auth::AuthenticationRequired::StaleOrMissing.into_response();
    }
    // Pairs the allocation store with the running configuration: bounded
    // wait for the configuration writer.
    let _guard = match crate::config_write_lock::read_guard(&state.config_write_lock).await {
        Ok(guard) => guard,
        Err(busy) => return busy,
    };
    let status = state.allocations_runtime.snapshot().await;
    let config = state.config.read().await;
    let keys = effective_redact_keys(&config);
    let mut value = status_fields(&status, config.enabled);
    let entries = &status.snapshot.document.entries;
    let visible = status.ready && status.snapshot.enabled;
    let limit = query.limit.unwrap_or(100).clamp(1, 200);
    value["entries"] = json!(
        entries
            .iter()
            .filter(|_| visible)
            .skip(query.offset)
            .take(limit)
            .map(|entry| {
                let raw = serde_json::to_value(entry).expect("allocation serializes");
                let safe = mw_core::redaction::redact_json(&raw, &keys);
                json!({
                    "entry": safe,
                    "redacted": raw != safe,
                    // Browser numbers cannot represent every persisted u64.
                    "counts_text": {
                        "seen": entry.counts.seen.to_string(),
                        "allowed": entry.counts.allowed.to_string(),
                        "asked": entry.counts.asked.to_string(),
                        "denied": entry.counts.denied.to_string(),
                    },
                })
            })
            .collect::<Vec<_>>()
    );
    let total = if visible { entries.len() } else { 0 };
    value["total"] = json!(total);
    value["offset"] = json!(query.offset);
    value["limit"] = json!(limit);
    value["next_offset"] = json!(query.offset.checked_add(limit).filter(|next| *next < total));
    value["quarantined"] = json!(if visible {
        status.snapshot.document.quarantine.len()
    } else {
        0
    });
    response(StatusCode::OK, value, Some(status.snapshot.version))
}

async fn stats(State(state): State<AppState>) -> Response {
    let status = state.allocations_runtime.snapshot().await;
    let proxy_enabled = state.config.read().await.enabled;
    let mut value = status_fields(&status, proxy_enabled);
    let entries: Vec<_> = status
        .snapshot
        .document
        .entries
        .iter()
        .filter(|_| status.ready && status.snapshot.enabled)
        .collect();
    let now = chrono::Utc::now();
    value["counts"] = json!({
        "total": entries.len(),
        "pending": entries.iter().filter(|entry| entry.status == AllocationStatus::Pending).count(),
        "pinned": entries.iter().filter(|entry| entry.pinned).count(),
        "expired": entries.iter().filter(|entry| !entry.pinned && entry.expires_at.is_some_and(|at| at <= now)).count(),
        "quarantined": if status.ready && status.snapshot.enabled { status.snapshot.document.quarantine.len() } else { 0 },
    });
    value["activity"] = json!({
        "hits": status.activity.hits.to_string(),
        "misses": status.activity.misses.to_string(),
        "judge_calls_saved": status.activity.judge_calls_saved.to_string(),
        "since": "runtime_start",
    });
    response(StatusCode::OK, value, Some(status.snapshot.version))
}

/// Never export a masked command as an executable allocation. Entries whose
/// serialized data require redaction are omitted with explicit counts. The
/// owner-only sidecar retains their exact semantics and lossless quarantine.
async fn export(
    State(state): State<AppState>,
    Extension(grant): Extension<OperatorAuthGrant>,
) -> Response {
    if !state.authentication.is_current_grant(&grant) {
        return auth::AuthenticationRequired::StaleOrMissing.into_response();
    }
    // Pairs the allocation store with the running configuration: bounded
    // wait for the configuration writer.
    let _guard = match crate::config_write_lock::read_guard(&state.config_write_lock).await {
        Ok(guard) => guard,
        Err(busy) => return busy,
    };
    let status = state.allocations_runtime.snapshot().await;
    if !status.ready {
        return error_response(AllocationRuntimeError::NotReady);
    }
    if !status.snapshot.enabled {
        return error_response(AllocationError::Disabled.into());
    }
    let config = state.config.read().await;
    let keys = effective_redact_keys(&config);
    let mut document = status.snapshot.document.clone();
    let original_count = document.entries.len();
    document.entries.retain(|entry| {
        let raw = serde_json::to_value(entry).expect("allocation serializes");
        mw_core::redaction::redact_json(&raw, &keys) == raw
    });
    let quarantine_count = document.quarantine.len();
    document.quarantine.clear();
    response(
        StatusCode::OK,
        json!({
            "document": document,
            "omitted_sensitive_entries": original_count - document.entries.len(),
            "omitted_quarantined_entries": quarantine_count,
            "version": status.snapshot.version,
        }),
        Some(status.snapshot.version),
    )
}

enum InputError {
    RevisionRequired,
    InvalidRevision,
    Allocation(AllocationError),
}

impl IntoResponse for InputError {
    fn into_response(self) -> Response {
        match self {
            Self::RevisionRequired => response(
                StatusCode::PRECONDITION_REQUIRED,
                json!({"code":"allocation_revision_required", "message":"Reload the saved decisions and send their ETag as If-Match."}),
                None,
            ),
            Self::InvalidRevision => response(
                StatusCode::BAD_REQUEST,
                json!({"code":"invalid_allocation_revision"}),
                None,
            ),
            Self::Allocation(error) => error_response(error.into()),
        }
    }
}

fn revision(headers: &HeaderMap) -> Result<u64, InputError> {
    let raw = headers
        .get(header::IF_MATCH)
        .ok_or(InputError::RevisionRequired)?;
    raw.to_str()
        .ok()
        .and_then(|value| value.strip_prefix('"')?.strip_suffix('"'))
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse().ok())
        .ok_or(InputError::InvalidRevision)
}

async fn mutate(state: AppState, headers: HeaderMap, mutation: AllocationMutation) -> Response {
    let expected = match revision(&headers) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    // Fail fast before queueing; the check after the lock still rejects a
    // session revoked while this request waited.
    let pre_grant = match auth::require_current_admitted_authentication(&state) {
        Ok(grant) => grant,
        Err(error) => return error.into_response(),
    };
    if !matches!(
        pre_grant.via(),
        crate::operator_auth::AuthVia::Session
            | crate::operator_auth::AuthVia::OperatorToken
            | crate::operator_auth::AuthVia::Disabled
    ) {
        return auth::bearer_mutation_refused();
    }
    let _guard = state.config_write_lock.lock_owned().await;
    let grant = match auth::require_current_admitted_authentication(&state) {
        Ok(grant) => grant,
        Err(error) => return error.into_response(),
    };
    if !matches!(
        grant.via(),
        crate::operator_auth::AuthVia::Session
            | crate::operator_auth::AuthVia::OperatorToken
            | crate::operator_auth::AuthVia::Disabled
    ) {
        return auth::bearer_mutation_refused();
    }
    if let Err((status, _)) = auth::verify_loopback_origin(&headers) {
        return response(status, json!({"code":"csrf_rejected"}), None);
    }
    let result = match state
        .allocations_runtime
        .mutate(expected, mutation, chrono::Utc::now())
        .await
    {
        Ok(result) => result,
        Err(error) => return error_response(error),
    };
    let status = state.allocations_runtime.snapshot().await;
    let proxy_enabled = state.config.read().await.enabled;
    let mut value = status_fields(&status, proxy_enabled);
    value["result"] = json!(result);
    // The result's own revision remains authoritative if a maintenance task
    // published a later revision before this status snapshot.
    value["durable"] = json!(
        status.persistence_configured
            && status
                .persisted_version
                .is_some_and(|version| version >= result.version)
    );
    response(StatusCode::OK, value, Some(status.snapshot.version))
}

fn decode<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, InputError> {
    if body.len() > MAX_ALLOCATION_DOCUMENT_BYTES {
        return Err(InputError::Allocation(AllocationError::BoundExceeded));
    }
    serde_json::from_slice(body)
        .map_err(|_| InputError::Allocation(AllocationError::InvalidDocument))
}

async fn add(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let draft = match decode(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    mutate(state, headers, AllocationMutation::AddManual(draft)).await
}

async fn edit(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let draft = match decode(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    mutate(state, headers, AllocationMutation::Edit { id, draft }).await
}

async fn delete(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    mutate(state, headers, AllocationMutation::Delete { id }).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalRequest {
    ids: Vec<String>,
    #[serde(default)]
    pin: bool,
}

async fn approve(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let request: ApprovalRequest = match decode(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    mutate(
        state,
        headers,
        AllocationMutation::Approve {
            ids: request.ids,
            pin: request.pin,
        },
    )
    .await
}

async fn import(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let input: ImportInput = match decode(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let document = match input {
        ImportInput::Export(export) => export.document,
        ImportInput::Document(document) => document,
    };
    mutate(state, headers, AllocationMutation::Import { document }).await
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ImportInput {
    Export(ExportDocument),
    Document(Value),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportDocument {
    document: Value,
    #[serde(default, rename = "version")]
    _version: Option<u64>,
    #[serde(default, rename = "omitted_sensitive_entries")]
    _omitted_sensitive_entries: usize,
    #[serde(default, rename = "omitted_quarantined_entries")]
    _omitted_quarantined_entries: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinRequest {
    pinned: bool,
}

async fn pin(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let request: PinRequest = match decode(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    mutate(
        state,
        headers,
        AllocationMutation::SetPinned {
            id,
            pinned: request.pinned,
        },
    )
    .await
}

#[cfg(test)]
#[path = "allocations_tests.rs"]
mod tests;
