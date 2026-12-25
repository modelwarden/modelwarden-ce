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

    let Ok(Some(raw)) = single_header(headers, header::AUTHORIZATION.as_str()) else {
        return false;
    };
    let presented = raw.strip_prefix("Bearer ").unwrap_or(raw);
    constant_time_eq(presented.as_bytes(), expected.as_bytes())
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
pub(crate) fn single_header<'h>(headers: &'h HeaderMap, name: &str) -> Result<Option<&'h str>, ()> {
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
/// [`validate_hook_client_key`] and never accept the new header.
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
#[cfg_attr(not(test), allow(dead_code))]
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
    let Ok(Some(presented)) = single_header(headers, "x-api-key") else {
        return false;
    };
    constant_time_eq(presented.as_bytes(), expected.as_bytes())
}

/// Hook and virtual-context routes: accepts either `Authorization` (optional
/// `Bearer ` prefix) or `x-api-key`, rejecting repeated occurrences of either
/// header and conflicting pairs when both are present (H91-01). Never accepts
/// [`CLIENT_KEY_HEADER`].
pub(crate) fn validate_hook_client_key(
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
    let (Ok(auth_key), Ok(api_key)) = (
        single_header(headers, header::AUTHORIZATION.as_str())
            .map(|opt| opt.map(|value| value.strip_prefix("Bearer ").unwrap_or(value))),
        single_header(headers, "x-api-key"),
    ) else {
        return false;
    };
    match (auth_key, api_key) {
        (Some(a), Some(b)) => {
            constant_time_eq(a.as_bytes(), b.as_bytes())
                && constant_time_eq(a.as_bytes(), expected.as_bytes())
        }
        (Some(presented), None) | (None, Some(presented)) => {
            constant_time_eq(presented.as_bytes(), expected.as_bytes())
        }
        (None, None) => false,
    }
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
    use axum::http::{HeaderMap, HeaderName};
    use mw_core::client_credentials::PreparedClientKey;
    use mw_core::config::ModelWardenConfig;

    use super::{
        CLIENT_KEY_HEADER, constant_time_eq, validate_anthropic_api_key, validate_api_key,
        validate_hook_client_key,
    };

    fn config_with_key(api_key: &str) -> ModelWardenConfig {
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.api_key = api_key.into();
        cfg
    }

    fn mk_headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        map
    }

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

    #[test]
    fn h91_01_rejects_duplicate_and_conflicting_auth_headers() {
        let cfg = config_with_key("mw-secret");
        let keyless = config_with_key("");
        let locked = PreparedClientKey::locked();

        // Keyless config stays open.
        assert!(validate_hook_client_key(
            &HeaderMap::new(),
            &keyless,
            &locked
        ));

        // Duplicate Authorization headers fail both validate_api_key and validate_hook_client_key.
        let dup_auth = mk_headers(&[
            ("authorization", "Bearer mw-secret"),
            ("authorization", "Bearer mw-secret"),
        ]);
        assert!(!validate_api_key(&dup_auth, &cfg, &locked));
        assert!(!validate_hook_client_key(&dup_auth, &cfg, &locked));

        let dup_auth_conflict = mk_headers(&[
            ("authorization", "Bearer mw-secret"),
            ("authorization", "Bearer wrong"),
        ]);
        assert!(!validate_api_key(&dup_auth_conflict, &cfg, &locked));
        assert!(!validate_hook_client_key(&dup_auth_conflict, &cfg, &locked));

        // Duplicate x-api-key headers fail both validate_anthropic_api_key and validate_hook_client_key.
        let dup_x_api = mk_headers(&[("x-api-key", "mw-secret"), ("x-api-key", "mw-secret")]);
        assert!(!validate_anthropic_api_key(&dup_x_api, &cfg, &locked));
        assert!(!validate_hook_client_key(&dup_x_api, &cfg, &locked));

        // Conflicting Authorization + x-api-key pairs fail validate_hook_client_key.
        let conflict_a = mk_headers(&[
            ("authorization", "Bearer wrong"),
            ("x-api-key", "mw-secret"),
        ]);
        let conflict_b = mk_headers(&[
            ("authorization", "Bearer mw-secret"),
            ("x-api-key", "wrong"),
        ]);
        assert!(!validate_hook_client_key(&conflict_a, &cfg, &locked));
        assert!(!validate_hook_client_key(&conflict_b, &cfg, &locked));

        // Matching pair or single valid header succeeds.
        assert!(validate_hook_client_key(
            &mk_headers(&[("authorization", "Bearer mw-secret")]),
            &cfg,
            &locked,
        ));
        assert!(validate_hook_client_key(
            &mk_headers(&[("authorization", "mw-secret")]),
            &cfg,
            &locked,
        ));
        assert!(validate_hook_client_key(
            &mk_headers(&[("x-api-key", "mw-secret")]),
            &cfg,
            &locked,
        ));
        assert!(validate_hook_client_key(
            &mk_headers(&[
                ("authorization", "Bearer mw-secret"),
                ("x-api-key", "mw-secret"),
            ]),
            &cfg,
            &locked,
        ));

        // Hook auth never accepts CLIENT_KEY_HEADER alone and refuses absent keys.
        assert!(!validate_hook_client_key(
            &mk_headers(&[(CLIENT_KEY_HEADER, "mw-secret")]),
            &cfg,
            &locked,
        ));
        assert!(!validate_hook_client_key(&HeaderMap::new(), &cfg, &locked));
    }
}
