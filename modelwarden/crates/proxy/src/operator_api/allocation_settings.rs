//! Protected saved-configuration snapshot for the allocation settings read.

use std::{fmt, io::ErrorKind};

use axum::{
    Extension, Json,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use mw_core::{
    config::ModelWardenConfig,
    observability::{ErrorCategory, ErrorReport, ErrorSeverity},
    sensitive_file::{MAX_TRACKED_CONFIG_BYTES, read_sensitive_file_async},
};
use serde::{
    Deserialize,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Value, json};

use crate::{
    config_persistence::config_document_revision, operator_api::auth::AuthenticationRequired,
    operator_auth::OperatorAuthGrant, server::AppState,
};

enum SettingsSourceError {
    InvalidFile(InvalidConfigFile),
    Unavailable,
}

/// A safe parser diagnostic: location and a fixed kind, never input values.
struct InvalidConfigFile {
    line: usize,
    column: usize,
    kind: &'static str,
}

impl InvalidConfigFile {
    fn from_parser_error(error: &serde_json::Error) -> Self {
        Self {
            line: error.line(),
            column: error.column(),
            kind: parser_error_kind(&error.to_string()),
        }
    }

    fn message(&self) -> String {
        format!(
            "The saved configuration file is invalid: line {}, column {} ({}). The running settings are unchanged (last-known-good) until the file is fixed.",
            self.line, self.column, self.kind
        )
    }
}

const PARSER_ERROR_KINDS: &[&str] = &[
    "missing field",
    "unknown field",
    "duplicate field",
    "duplicate object key",
    "invalid type",
    "invalid value",
    "invalid length",
    "unknown variant",
    "non-finite number",
    "number out of range",
    "recursion limit exceeded",
    "expected value",
    "expected ident",
    "key must be a string",
    "control character",
    "invalid escape",
    "invalid unicode code point",
    "EOF while parsing",
    "trailing characters",
    "trailing comma",
    "expected",
];

fn parser_error_kind(message: &str) -> &'static str {
    PARSER_ERROR_KINDS
        .iter()
        .copied()
        .find(|kind| message.starts_with(*kind))
        .unwrap_or("the file does not match the configuration schema")
}

/// Read the typed settings and their raw revision document from one protected
/// file observation. Only an absent saved file selects the running snapshot.
async fn load_settings_source(
    state: &AppState,
) -> Result<(ModelWardenConfig, Value), SettingsSourceError> {
    if let Some(path) = state.config_file_path.as_deref() {
        match read_sensitive_file_async(path, MAX_TRACKED_CONFIG_BYTES).await {
            Ok(bytes) => return parse_saved_document(bytes.as_slice()),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(SettingsSourceError::Unavailable),
        }
    }
    let config = state.config.read().await.clone();
    let document = serde_json::to_value(&config).map_err(|_| SettingsSourceError::Unavailable)?;
    Ok((config, document))
}

fn parse_saved_document(bytes: &[u8]) -> Result<(ModelWardenConfig, Value), SettingsSourceError> {
    let invalid =
        |error| SettingsSourceError::InvalidFile(InvalidConfigFile::from_parser_error(&error));
    let UniqueValue(document) = serde_json::from_slice(bytes).map_err(invalid)?;
    let config = serde_json::from_slice(bytes).map_err(invalid)?;
    Ok((config, document))
}

/// Reject duplicate object keys recursively before `Value` can collapse them.
struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;
        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = Value;
            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("JSON without duplicate object keys")
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
                Ok(value.into())
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
                Ok(value.into())
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
                Ok(value.into())
            }
            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
                serde_json::Number::from_f64(value)
                    .map(Value::Number)
                    .ok_or_else(|| E::custom("non-finite number"))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
                Ok(value.into())
            }
            fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
                Ok(value.into())
            }
            fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_none<E: de::Error>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
                let mut values = Vec::new();
                while let Some(UniqueValue(value)) = sequence.next_element()? {
                    values.push(value);
                }
                Ok(Value::Array(values))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
                let mut values = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    let UniqueValue(value) = map.next_value()?;
                    values.insert(key, value);
                }
                Ok(Value::Object(values))
            }
        }
        deserializer.deserialize_any(UniqueVisitor).map(Self)
    }
}

#[derive(Clone, Copy)]
enum StorageField {
    Enabled,
    TtlDays,
    MaxEntries,
}

impl StorageField {
    const ALL: [Self; 3] = [Self::Enabled, Self::TtlDays, Self::MaxEntries];

    fn metadata(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Enabled => (
                "allocations.enabled",
                "Saved decision matching and storage",
                "Enable local saved-decision matching, storage, and management. Disabling first saves pending changes; retained decisions are available again after re-enabling.",
            ),
            Self::TtlDays => (
                "allocations.ttl_days",
                "Allocation expiry in days",
                "Unpinned saved decisions become inactive after this many days without use,. Pinned decisions never expire.",
            ),
            Self::MaxEntries => (
                "allocations.max_entries",
                "Maximum saved decisions",
                "Bound retained saved decisions. A limit below current usage is rejected without deleting them.",
            ),
        }
    }

    fn value(self, config: &ModelWardenConfig) -> Value {
        match self {
            Self::Enabled => json!(config.allocations.enabled),
            Self::TtlDays => json!(config.allocations.ttl_days),
            Self::MaxEntries => json!(config.allocations.max_entries),
        }
    }
}

fn row_for(
    config: &ModelWardenConfig,
    default_config: &ModelWardenConfig,
    field: StorageField,
) -> Value {
    let (id, label, description) = field.metadata();
    let value = field.value(config);
    let default_value = field.value(default_config);
    let current = json!({"kind": "value", "value": value});
    let default = json!({"kind": "value", "value": default_value});
    json!({
        "spec": {
            "id": id,
            "label": label,
            "description": description,
            "category": "safety",
            "value_kind": {"kind": if matches!(field, StorageField::Enabled) {"boolean"} else {"integer"}},
            "mutability": {"kind": "editable"},
            "apply_mode": "runtime",
            "danger": "caution"
        },
        "expected_json": serde_json::to_string(&current).expect("primitive storage value"),
        "current_json": serde_json::to_string(&value).expect("primitive storage value"),
        "default_json": serde_json::to_string(&default_value).expect("primitive storage value"),
        "changed": current != default,
        "current": current,
        "default": default,
        "allowed": true,
        "automatic_retry_safe": true,
        "locked_choices": []
    })
}

fn json_response(status: StatusCode, body: Value) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

fn unavailable(state: &AppState) -> Response {
    let report = ErrorReport::new(
        ErrorCategory::InternalError,
        ErrorSeverity::Error,
        "A dashboard configuration operation failed.".to_owned(),
        String::new(),
    )
    .with_fingerprint("dashboard.config:settings_read:load")
    .with_metadata(json!({"operation": "settings_read", "phase": "load"}));
    match state.error_store.lock() {
        Ok(mut store) => store.push(report),
        Err(_) => tracing::error!(
            operation = "settings_read",
            phase = "load",
            "Dashboard configuration operation failed and the error store is unavailable"
        ),
    }
    json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({
            "code": "settings_unavailable",
            "error": "Saved settings are unavailable. Reload before trying again."
        }),
    )
}

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(grant): Extension<OperatorAuthGrant>,
) -> Response {
    if !state.authentication.is_current_grant(&grant) {
        return AuthenticationRequired::StaleOrMissing.into_response();
    }
    let (saved, document) = match load_settings_source(&state).await {
        Ok(source) => source,
        Err(SettingsSourceError::InvalidFile(file)) => {
            return json_response(
                StatusCode::CONFLICT,
                json!({"code":"config_file_invalid","error":file.message()}),
            );
        }
        Err(SettingsSourceError::Unavailable) => return unavailable(&state),
    };
    let default = ModelWardenConfig::default_valid();
    let rows = StorageField::ALL.map(|field| row_for(&saved, &default, field));
    json_response(
        StatusCode::OK,
        json!({"revision":config_document_revision(&document),"rows":rows}),
    )
}

#[cfg(test)]
#[path = "allocation_settings_tests.rs"]
mod tests;
