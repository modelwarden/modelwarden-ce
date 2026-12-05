use axum::http::{HeaderMap, header};
use mw_core::config::ModelWardenConfig;
use sha2::{Digest, Sha256};

pub(crate) fn sha256_hex(input: &[u8]) -> String {
    format!("{:x}", Sha256::digest(input))
}

pub(crate) fn validate_api_key(
    headers: &HeaderMap,
    config: &ModelWardenConfig,
    prepared: &mw_core::client_credentials::PreparedClientKey,
) -> bool {
    let Ok(key) = prepared.key_for_config(config) else {
        return false;
    };
    let Some(expected) = key else {
        return true;
    };

    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.strip_prefix("Bearer ").unwrap_or(value))
        .is_some_and(|key| key == expected)
}

/// Validates the API key from an `x-api-key` header (Anthropic convention).
///
/// Only an empty literal with no reference disables authentication.
pub(crate) fn validate_anthropic_api_key(
    headers: &HeaderMap,
    config: &ModelWardenConfig,
    prepared: &mw_core::client_credentials::PreparedClientKey,
) -> bool {
    let Ok(key) = prepared.key_for_config(config) else {
        return false;
    };
    let Some(expected) = key else {
        return true;
    };
    headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|key| key == expected)
}

pub(crate) fn extract_model(body: &[u8]) -> Option<String> {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value.get("model")?.as_str().map(String::from))
}
