//! Generic cryptographic session-cookie helpers shared by operator auth callers.
//! Cookie parsing here does not authenticate a cookie; callers must validate it
//! against `OperatorAuthState` before using its session identifier.

use base64::Engine;
use hmac::{Hmac, Mac};
use mw_core::credentials::fill_credential_random;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Create a random 32-byte HMAC signing key.
pub fn create_hmac_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    fill_credential_random(&mut key)
        .expect("secure randomness is unavailable for the operator session key");
    key
}

/// Create a session cookie value.
/// Format: `mw_session={hash_b64}.{session_b64}.{hmac_b64}`.
pub fn create_session(password_hash: &str, hmac_key: &[u8; 32]) -> Option<String> {
    use base64::Engine;

    let engine = base64::engine::general_purpose::URL_SAFE;
    let mut session_id = [0u8; 32];
    fill_credential_random(&mut session_id).ok()?;

    let hash_b64 = engine.encode(password_hash);
    let session_b64 = engine.encode(session_id);
    let payload = format!("{hash_b64}.{session_b64}");

    let mut mac = HmacSha256::new_from_slice(hmac_key).ok()?;
    mac.update(payload.as_bytes());
    let hmac_b64 = engine.encode(mac.finalize().into_bytes());

    Some(format!("mw_session={payload}.{hmac_b64}"))
}

/// Validate a session cookie value.
/// Checks HMAC integrity and password hash match.
/// Validate a session cookie value.
/// Checks HMAC integrity and password hash match (using pre-computed base64).
pub fn validate_session(cookie_value: &str, password_hash_b64: &str, hmac_key: &[u8; 32]) -> bool {
    let parts: Vec<&str> = cookie_value.splitn(3, '.').collect();
    if parts.len() != 3 {
        return false;
    }

    let hash_part = parts[0];
    let session_part = parts[1];
    let hmac_part = parts[2];
    let payload = format!("{hash_part}.{session_part}");

    let engine = base64::engine::general_purpose::URL_SAFE;
    // Verify HMAC using Mac::verify_slice (constant-time)
    let mut mac = match HmacSha256::new_from_slice(hmac_key) {
        Ok(mac) => mac,
        Err(_) => return false,
    };
    mac.update(payload.as_bytes());
    let Ok(decoded_hmac) = engine.decode(hmac_part) else {
        return false;
    };
    if mac.verify_slice(&decoded_hmac).is_err() {
        return false;
    }

    // Check password hash bound to this session (pre-computed base64 — no re-encode)
    hash_part == password_hash_b64
}
