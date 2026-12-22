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
        .is_some_and(|key| constant_time_eq(key.as_bytes(), expected.as_bytes()))
}

/// Compare a presented client key with the expected one without an early
/// exit on differing bytes or length.
pub(crate) fn constant_time_eq(presented: &[u8], expected: &[u8]) -> bool {
    let max_len = presented.len().max(expected.len());
    let mut difference = (presented.len() ^ expected.len()) as u64;
    for idx in 0..max_len {
        let left = presented.get(idx).copied().unwrap_or(0);
        let right = expected.get(idx).copied().unwrap_or(0);
        difference |= u64::from(left ^ right);
    }
    std::hint::black_box(difference) == 0
}

/// The client-key header for a client whose `Authorization` carries its own
/// Claude.ai login (`ANTHROPIC_CUSTOM_HEADERS`). Model routes only; the
/// `x-modelwarden-*` prefix keeps it from ever going upstream.
pub(crate) const CLIENT_KEY_HEADER: &str = "x-modelwarden-client-key";

/// The one value of a header that must appear at most once: `Ok(None)` when
/// absent, `Err(())` when repeated or not text.
fn single_header<'h>(headers: &'h HeaderMap, name: &str) -> Result<Option<&'h str>, ()> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(value), None) => value.to_str().map(Some).map_err(|_| ()),
        (Some(_), Some(_)) => Err(()),
    }
}

/// Model routes (Messages, count_tokens, `/v1/models`): the client key from
/// `x-api-key` or [`CLIENT_KEY_HEADER`], compared in constant time. When both
/// are present they must be equal (review #20124). Hook and admin routes keep
/// [`validate_anthropic_api_key`] and never accept the new header.
pub(crate) fn validate_model_client_key(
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
    let (Ok(api_key), Ok(client_key)) = (
        single_header(headers, "x-api-key"),
        single_header(headers, CLIENT_KEY_HEADER),
    ) else {
        return false;
    };
    match (api_key, client_key) {
        (Some(api_key), Some(client_key)) => {
            constant_time_eq(api_key.as_bytes(), client_key.as_bytes())
                && constant_time_eq(api_key.as_bytes(), expected.as_bytes())
        }
        (Some(presented), None) | (None, Some(presented)) => {
            constant_time_eq(presented.as_bytes(), expected.as_bytes())
        }
        (None, None) => false,
    }
}

/// `GET /v1/models` (review #20477 finding 13): a present `x-api-key` or
/// [`CLIENT_KEY_HEADER`] is checked as the model routes check it
/// ([`validate_model_client_key`]: both must agree) and decides. The legacy
/// `Authorization: Bearer <client key>` counts only when neither is present, so
/// a valid legacy Bearer no longer admits a conflicting pair (and a Claude Code
/// login's own `Authorization` beside the client-key header is never read).
pub(crate) fn validate_catalog_client_key(
    headers: &HeaderMap,
    config: &ModelWardenConfig,
    prepared: &mw_core::client_credentials::PreparedClientKey,
) -> bool {
    if headers.contains_key("x-api-key") || headers.contains_key(CLIENT_KEY_HEADER) {
        validate_model_client_key(headers, config, prepared)
    } else {
        validate_api_key(headers, config, prepared)
    }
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
        .is_some_and(|key| constant_time_eq(key.as_bytes(), expected.as_bytes()))
}

pub(crate) fn extract_model_from_value(value: &serde_json::Value) -> Option<String> {
    value.get("model")?.as_str().map(String::from)
}

#[cfg(test)]
pub(crate) fn extract_model(body: &[u8]) -> Option<String> {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| extract_model_from_value(&value))
}

#[cfg(test)]
mod tests {
    use super::constant_time_eq;

    #[test]
    fn constant_time_eq_handles_matching_differing_and_256_byte_length_diffs() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"mw_key_abc", b"mw_key_abc"));
        assert!(!constant_time_eq(b"mw_key_abc", b"mw_key_abd"));
        assert!(!constant_time_eq(b"mw_key_abc", b"mw_key_abcd"));
        assert!(!constant_time_eq(b"", b"a"));
        let a = vec![b'x'; 8];
        let b = vec![b'x'; 8 + 256];
        assert!(!constant_time_eq(&a, &b));
    }
}
