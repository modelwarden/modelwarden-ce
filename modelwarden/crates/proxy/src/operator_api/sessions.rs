//! Server-side operator session registry (TTL, bounded capacity, revocation,
//! per-session CSRF tokens) and per-IP + global login rate limiting.

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use axum::http::{HeaderMap, header};
use base64::Engine as _;
use hmac::digest::CtOutput;
use mw_core::credentials::fill_credential_random;
use sha2::{Digest, Sha256};

use crate::operator_auth::OperatorAuthGrant;

/// Maximum lifetime of an interactive operator session cookie.
pub const SESSION_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// Maximum tolerated forward clock skew on a session's `issued_at`.
pub const MAX_FUTURE_ISSUED_SKEW: Duration = Duration::from_secs(60);
/// Maximum concurrent active sessions tracked per proxy process.
pub const MAX_SESSIONS: usize = 64;
/// Maximum revoked session hashes / IDs retained in memory.
const MAX_REVOKED: usize = 2048;
/// Entropy of each per-session synchronizer CSRF token.
const CSRF_TOKEN_BYTES: usize = 32;
const COOKIE_PREFIX: &str = "mw_session=";

/// Sliding window for tracking wrong operator login passwords.
pub const LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(300);
/// Consecutive wrong logins per IP before exponential backoff kicks in.
pub const LOGIN_BACKOFF_THRESHOLD: usize = 5;
/// Maximum backoff duration between login attempts after repeated failures.
pub const LOGIN_MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Maximum distinct per-IP buckets held in memory (prevents unbounded growth).
pub const LOGIN_MAX_BUCKETS: usize = 1024;
/// Global soft-ceiling failure count across all IPs within [`LOGIN_FAILURE_WINDOW`].
pub const LOGIN_GLOBAL_SOFT_THRESHOLD: usize = 100;
/// Maximum soft global cooldown applied under distributed password spraying.
pub const LOGIN_GLOBAL_MAX_BACKOFF: Duration = Duration::from_secs(30);

#[derive(Clone)]
struct ActiveSession {
    cookie_hash: [u8; 32],
    session_id: String,
    generation: u64,
    issued_at: SystemTime,
    expires_at: SystemTime,
    csrf_token: String,
}

#[derive(Default)]
struct SessionRegistry {
    active: Vec<ActiveSession>,
    revoked_hashes: VecDeque<[u8; 32]>,
    revoked_session_ids: VecDeque<String>,
}

/// Server-side metadata for issued `mw_session` cookies.
#[derive(Clone, Default)]
pub(crate) struct OperatorSessionStore {
    inner: Arc<Mutex<SessionRegistry>>,
}

/// Session attributes recovered after server-side validation.
#[derive(Clone)]
pub(crate) struct ValidatedSession {
    pub csrf_token: String,
}

impl OperatorSessionStore {
    /// Register a newly minted `mw_session` `Set-Cookie` value and return its
    /// per-session synchronizer CSRF token.
    pub(crate) fn register_at(
        &self,
        set_cookie: &str,
        generation: u64,
        now: SystemTime,
    ) -> Option<String> {
        let cookie_value = extract_set_cookie_value(set_cookie)?;
        let session_id = extract_session_id_from_cookie_value(cookie_value)?;
        let mut csrf_bytes = [0_u8; CSRF_TOKEN_BYTES];
        fill_credential_random(&mut csrf_bytes).ok()?;
        let csrf_token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(csrf_bytes);
        let cookie_hash = sha256_bytes(cookie_value.as_bytes());
        let expires_at = now.checked_add(SESSION_TTL)?;

        let mut registry = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        prune_expired_locked(&mut registry, now);
        while registry.active.len() >= MAX_SESSIONS {
            let evicted = registry.active.remove(0);
            push_revoked_hash(&mut registry.revoked_hashes, evicted.cookie_hash);
            push_revoked_session_id(&mut registry.revoked_session_ids, evicted.session_id);
        }
        registry.active.push(ActiveSession {
            cookie_hash,
            session_id: session_id.to_owned(),
            generation,
            issued_at: now,
            expires_at,
            csrf_token: csrf_token.clone(),
        });
        Some(csrf_token)
    }

    /// Validate that the authenticated cookie grant corresponds to an active,
    /// non-revoked, non-expired server-side session entry.
    pub(crate) fn validate_cookie_at(
        &self,
        headers: &HeaderMap,
        grant: &OperatorAuthGrant,
        now: SystemTime,
    ) -> Option<ValidatedSession> {
        let grant_sid = grant.session_id()?;
        let grant_generation = grant.generation();
        let mut registry = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        prune_expired_locked(&mut registry, now);
        if registry
            .revoked_session_ids
            .iter()
            .any(|revoked| revoked == grant_sid)
        {
            return None;
        }
        for cookie_value in cookie_values(headers) {
            let hash = sha256_bytes(cookie_value.as_bytes());
            if registry.revoked_hashes.contains(&hash) {
                continue;
            }
            if let Some(index) = registry.active.iter().position(|entry| {
                entry.cookie_hash == hash
                    && entry.session_id == grant_sid
                    && entry.generation == grant_generation
            }) {
                let entry = &registry.active[index];
                if !is_within_valid_window(entry.issued_at, entry.expires_at, now) {
                    let removed = registry.active.remove(index);
                    push_revoked_hash(&mut registry.revoked_hashes, removed.cookie_hash);
                    push_revoked_session_id(&mut registry.revoked_session_ids, removed.session_id);
                    return None;
                }
                return Some(ValidatedSession {
                    csrf_token: entry.csrf_token.clone(),
                });
            }
        }
        None
    }

    /// Recheck whether a previously admitted session remains active and
    /// unrevoked (used after waiting on `config_write_lock` or across loops).
    pub(crate) fn is_session_active_at(
        &self,
        session_id: &str,
        generation: u64,
        now: SystemTime,
    ) -> bool {
        let mut registry = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        prune_expired_locked(&mut registry, now);
        if registry
            .revoked_session_ids
            .iter()
            .any(|revoked| revoked == session_id)
        {
            return false;
        }
        registry.active.iter().any(|entry| {
            entry.session_id == session_id
                && entry.generation == generation
                && is_within_valid_window(entry.issued_at, entry.expires_at, now)
        })
    }

    /// Revoke the session referenced by `headers` and/or `session_id` on the
    /// server side so the cookie can never authenticate again.
    pub(crate) fn revoke(&self, headers: &HeaderMap, session_id: Option<&str>) {
        let mut registry = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let presented_hashes: Vec<[u8; 32]> = cookie_values(headers)
            .map(|value| sha256_bytes(value.as_bytes()))
            .collect();
        for hash in &presented_hashes {
            push_revoked_hash(&mut registry.revoked_hashes, *hash);
        }
        if let Some(sid) = session_id {
            push_revoked_session_id(&mut registry.revoked_session_ids, sid.to_owned());
        }
        let mut removed = Vec::new();
        registry.active.retain(|entry| {
            let matches_hash = presented_hashes.contains(&entry.cookie_hash);
            let matches_sid = session_id.is_some_and(|sid| entry.session_id == sid);
            if matches_hash || matches_sid {
                removed.push((entry.cookie_hash, entry.session_id.clone()));
                false
            } else {
                true
            }
        });
        for (hash, sid) in removed {
            push_revoked_hash(&mut registry.revoked_hashes, hash);
            push_revoked_session_id(&mut registry.revoked_session_ids, sid);
        }
    }

    #[cfg(test)]
    pub(crate) fn register_with_timestamps_for_tests(
        &self,
        set_cookie: &str,
        generation: u64,
        issued_at: SystemTime,
        expires_at: SystemTime,
    ) -> Option<String> {
        let cookie_value = extract_set_cookie_value(set_cookie)?;
        let session_id = extract_session_id_from_cookie_value(cookie_value)?;
        let mut csrf_bytes = [0_u8; CSRF_TOKEN_BYTES];
        fill_credential_random(&mut csrf_bytes).ok()?;
        let csrf_token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(csrf_bytes);
        let cookie_hash = sha256_bytes(cookie_value.as_bytes());
        let mut registry = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        registry.active.push(ActiveSession {
            cookie_hash,
            session_id: session_id.to_owned(),
            generation,
            issued_at,
            expires_at,
            csrf_token: csrf_token.clone(),
        });
        Some(csrf_token)
    }

    #[cfg(test)]
    pub(crate) fn active_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .active
            .len()
    }
}

pub(crate) fn verify_csrf_token(expected: &str, presented: &str) -> bool {
    expected.len() == presented.len()
        && CtOutput::<Sha256>::new(Sha256::digest(expected.as_bytes()))
            == CtOutput::<Sha256>::new(Sha256::digest(presented.as_bytes()))
}

fn is_within_valid_window(issued_at: SystemTime, expires_at: SystemTime, now: SystemTime) -> bool {
    let max_issued = now
        .checked_add(MAX_FUTURE_ISSUED_SKEW)
        .unwrap_or(SystemTime::UNIX_EPOCH);
    issued_at <= max_issued && now < expires_at
}

fn prune_expired_locked(registry: &mut SessionRegistry, now: SystemTime) {
    let mut expired = Vec::new();
    registry.active.retain(|entry| {
        if is_within_valid_window(entry.issued_at, entry.expires_at, now) {
            true
        } else {
            expired.push((entry.cookie_hash, entry.session_id.clone()));
            false
        }
    });
    for (hash, sid) in expired {
        push_revoked_hash(&mut registry.revoked_hashes, hash);
        push_revoked_session_id(&mut registry.revoked_session_ids, sid);
    }
}

fn push_revoked_hash(queue: &mut VecDeque<[u8; 32]>, hash: [u8; 32]) {
    if queue.contains(&hash) {
        return;
    }
    if queue.len() >= MAX_REVOKED {
        queue.pop_front();
    }
    queue.push_back(hash);
}

fn push_revoked_session_id(queue: &mut VecDeque<String>, session_id: String) {
    if queue.iter().any(|existing| existing == &session_id) {
        return;
    }
    if queue.len() >= MAX_REVOKED {
        queue.pop_front();
    }
    queue.push_back(session_id);
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

fn cookie_values(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|cookie| cookie.trim().strip_prefix(COOKIE_PREFIX))
}

fn extract_set_cookie_value(set_cookie: &str) -> Option<&str> {
    let pair = set_cookie.split(';').next()?.trim();
    pair.strip_prefix(COOKIE_PREFIX)
        .filter(|value| !value.is_empty())
}

fn extract_session_id_from_cookie_value(cookie_value: &str) -> Option<&str> {
    let parts: Vec<&str> = cookie_value.split('.').collect();
    match parts.as_slice() {
        ["v2", _, session_id, _] if !session_id.is_empty() => Some(*session_id),
        [_, session_id, _] if !session_id.is_empty() => Some(*session_id),
        _ => None,
    }
}

#[derive(Default)]
struct LoginBucket {
    failures: VecDeque<Instant>,
    consecutive_failures: u32,
    blocked_until: Option<Instant>,
    last_failure: Option<Instant>,
}

#[derive(Default)]
struct LoginRateLimiterState {
    buckets: HashMap<Option<IpAddr>, LoginBucket>,
    global_failures: VecDeque<Instant>,
    global_blocked_until: Option<Instant>,
}

/// Per-IP + global sliding-window rate limiter for `POST /admin/login`.
#[derive(Clone, Default)]
pub(crate) struct OperatorLoginRateLimiter {
    inner: Arc<Mutex<LoginRateLimiterState>>,
}

impl OperatorLoginRateLimiter {
    fn normalize_key(peer_ip: Option<IpAddr>) -> Option<IpAddr> {
        peer_ip.map(|ip| ip.to_canonical())
    }

    fn prune_expired(state: &mut LoginRateLimiterState, now: Instant) {
        state
            .global_failures
            .retain(|at| now.saturating_duration_since(*at) < LOGIN_FAILURE_WINDOW);
        if state.global_blocked_until.is_some_and(|until| now >= until) {
            state.global_blocked_until = None;
        }
        state.buckets.retain(|_, bucket| {
            bucket
                .failures
                .retain(|at| now.saturating_duration_since(*at) < LOGIN_FAILURE_WINDOW);
            if bucket.blocked_until.is_some_and(|until| now >= until) {
                bucket.blocked_until = None;
            }
            !bucket.failures.is_empty()
        });
    }

    pub(crate) fn check_retry_after_for_ip(
        &self,
        peer_ip: Option<IpAddr>,
        now: Instant,
    ) -> Option<u64> {
        let key = Self::normalize_key(peer_ip);
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut bucket_wait = None;
        let mut remove_bucket = false;
        if let Some(bucket) = state.buckets.get_mut(&key) {
            bucket
                .failures
                .retain(|at| now.saturating_duration_since(*at) < LOGIN_FAILURE_WINDOW);
            if bucket.failures.is_empty() {
                bucket.consecutive_failures = 0;
                bucket.blocked_until = None;
                remove_bucket = true;
            } else if let Some(until) = bucket.blocked_until {
                if now < until {
                    bucket_wait = Some(until.saturating_duration_since(now).as_secs().max(1));
                } else {
                    bucket.blocked_until = None;
                }
            }
        }
        if remove_bucket {
            state.buckets.remove(&key);
        }
        let mut global_wait = None;
        if let Some(until) = state.global_blocked_until {
            if now < until {
                global_wait = Some(until.saturating_duration_since(now).as_secs().max(1));
            } else {
                state.global_blocked_until = None;
            }
        }
        match (bucket_wait, global_wait) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    pub(crate) fn record_failure_for_ip(&self, peer_ip: Option<IpAddr>, now: Instant) {
        let key = Self::normalize_key(peer_ip);
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !state.buckets.contains_key(&key) && state.buckets.len() >= LOGIN_MAX_BUCKETS {
            Self::prune_expired(&mut state, now);
            if state.buckets.len() >= LOGIN_MAX_BUCKETS {
                let evict_key = state
                    .buckets
                    .iter()
                    .filter(|(k, _)| k.is_some())
                    .min_by_key(|(_, b)| (b.blocked_until.is_some(), b.last_failure))
                    .map(|(k, _)| *k);
                if let Some(evict_key) = evict_key {
                    state.buckets.remove(&evict_key);
                }
            }
        }
        let bucket = state.buckets.entry(key).or_default();
        bucket
            .failures
            .retain(|at| now.saturating_duration_since(*at) < LOGIN_FAILURE_WINDOW);
        bucket.failures.push_back(now);
        bucket.consecutive_failures = bucket.consecutive_failures.saturating_add(1);
        bucket.last_failure = Some(now);
        if bucket.failures.len() >= LOGIN_BACKOFF_THRESHOLD {
            let exponent = (bucket.failures.len() - LOGIN_BACKOFF_THRESHOLD).min(10) as u32;
            let backoff_secs = (2_u64.saturating_pow(exponent)).min(LOGIN_MAX_BACKOFF.as_secs());
            bucket.blocked_until = Some(now + Duration::from_secs(backoff_secs));
        }

        state
            .global_failures
            .retain(|at| now.saturating_duration_since(*at) < LOGIN_FAILURE_WINDOW);
        let max_global_len = LOGIN_GLOBAL_SOFT_THRESHOLD.saturating_add(16);
        if state.global_failures.len() >= max_global_len {
            state.global_failures.pop_front();
        }
        state.global_failures.push_back(now);
        if state.global_failures.len() >= LOGIN_GLOBAL_SOFT_THRESHOLD {
            let exponent =
                (state.global_failures.len() - LOGIN_GLOBAL_SOFT_THRESHOLD).min(5) as u32;
            let backoff_secs =
                (2_u64.saturating_pow(exponent)).min(LOGIN_GLOBAL_MAX_BACKOFF.as_secs());
            state.global_blocked_until = Some(now + Duration::from_secs(backoff_secs));
        }
    }

    pub(crate) fn record_success_for_ip(&self, peer_ip: Option<IpAddr>) {
        let key = Self::normalize_key(peer_ip);
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.buckets.remove(&key);
    }
}
