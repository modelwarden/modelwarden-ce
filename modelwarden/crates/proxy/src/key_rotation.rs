//! Per-key rotation state: cross-request cooldowns keyed by
//! `(binding name, account_ref, admitted credential)` plus the last-4 mask shared by
//! the rotation log surfaces. Deliberately separate from the pass/deadness
//! ledger (`retry.rs`), which stays keyed per BINDING — the plan's
//! "per-key side state" requirement.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

/// Runtime records use credential identity; indexed identity is retained for
/// legacy helper callers. Neither identity is exposed in diagnostic output.
#[derive(Clone, PartialEq, Eq, Hash)]
enum KeyIdentity {
    LegacyIndex(u32),
    Credential([u8; 32]),
}
type KeyCooldownMap = HashMap<(String, Option<String>, KeyIdentity), Instant>;

#[derive(Default)]
pub struct KeyCooldownStore {
    inner: Mutex<KeyCooldownMap>,
}

impl KeyCooldownStore {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Mark a key cooling until `until`. Expired entries are pruned lazily
    /// on write (bounded by the live pool count in practice).
    pub fn record(&self, name: &str, account_ref: Option<&str>, key_index: u32, until: Instant) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, until| *until > std::time::Instant::now());
        map.insert(
            (
                name.to_string(),
                account_ref.map(|s| s.to_string()),
                KeyIdentity::LegacyIndex(key_index),
            ),
            until,
        );
    }

    /// `true` while the key is still cooling. Read-only.
    pub fn is_cooling(
        &self,
        name: &str,
        account_ref: Option<&str>,
        key_index: u32,
        now: Instant,
    ) -> bool {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&(
            name.to_string(),
            account_ref.map(|s| s.to_string()),
            KeyIdentity::LegacyIndex(key_index),
        ))
        .is_some_and(|until| *until > now)
    }

    /// Bind runtime cooldown to the actual admitted key, not a mutable slot.
    /// The internal digest is never serialized, logged or exposed to the UI.
    pub fn record_key(&self, name: &str, account_ref: Option<&str>, key: &str, until: Instant) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, until| *until > Instant::now());
        map.insert(
            (
                name.to_owned(),
                account_ref.map(str::to_owned),
                KeyIdentity::Credential(Sha256::digest(key.as_bytes()).into()),
            ),
            until,
        );
    }

    pub fn next_live_key_index(
        &self,
        name: &str,
        account_ref: Option<&str>,
        pool: &[String],
        start: usize,
        now: Instant,
    ) -> usize {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for (index, key) in pool.iter().enumerate().skip(start) {
            let identity = (
                name.to_owned(),
                account_ref.map(str::to_owned),
                KeyIdentity::Credential(Sha256::digest(key.as_bytes()).into()),
            );
            if map.get(&identity).is_none_or(|until| *until <= now) {
                return index;
            }
        }
        pool.len()
    }

    /// The first pool index that is NOT cooling, or the pool length when
    /// every key is cooling (caller skips the binding).
    pub fn first_live_index(
        &self,
        name: &str,
        account_ref: Option<&str>,
        pool_len: usize,
        now: Instant,
    ) -> usize {
        for index in 0..pool_len {
            if !self.is_cooling(name, account_ref, index as u32, now) {
                return index;
            }
        }
        pool_len
    }
}

/// Last-4 mask for rotation log surfaces: keys never
/// appear in logs — only their final four characters, or a fixed mask for
/// short/absent values.
pub fn mask_key_last4(key: &str) -> String {
    let trimmed = key.trim();
    if trimmed.chars().count() <= 4 {
        return "****".into();
    }
    let tail: String = trimmed.chars().skip(trimmed.chars().count() - 4).collect();
    format!("…{tail}")
}

/// Cooldown TTL for one key-shaped failure: an honored
/// upstream `Retry-After` (clamped by the retry cap) dominates; otherwise
/// the standard provider health cooldown applies. Mirrors the binding-level
/// derivation minus the two-strike escalation (strikes are binding-scoped).
pub fn key_cooldown_secs(
    retry_after_secs: Option<u64>,
    honor_retry_after: bool,
    retry_after_cap_secs: u64,
    default_cooldown_secs: u64,
) -> u64 {
    match retry_after_secs {
        Some(secs) if honor_retry_after => secs.min(retry_after_cap_secs).max(1),
        _ => default_cooldown_secs.max(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn first_live_index_skips_cooling_keys() {
        let store = KeyCooldownStore::new();
        let now = Instant::now();
        assert_eq!(store.first_live_index("p", None, 3, now), 0);
        store.record("p", None, 0, now + Duration::from_secs(60));
        assert_eq!(store.first_live_index("p", None, 3, now), 1);
        store.record("p", None, 1, now + Duration::from_secs(60));
        assert_eq!(store.first_live_index("p", None, 3, now), 2);
        store.record("p", None, 2, now + Duration::from_secs(60));
        assert_eq!(
            store.first_live_index("p", None, 3, now),
            3,
            "all keys cooling → pool_len (caller skips the binding)"
        );
    }

    #[test]
    fn cooldowns_expire_and_are_account_scoped() {
        let store = KeyCooldownStore::new();
        let now = Instant::now();
        store.record("p", Some("a"), 0, now + Duration::from_millis(20));
        assert!(store.is_cooling("p", Some("a"), 0, now));
        assert!(!store.is_cooling("p", Some("b"), 0, now), "account-scoped");
        std::thread::sleep(Duration::from_millis(30));
        assert!(!store.is_cooling("p", Some("a"), 0, Instant::now()));
    }

    #[test]
    fn credential_cooldowns_follow_reordered_keys_and_ignore_replaced_slot_failures() {
        let store = KeyCooldownStore::new();
        let now = Instant::now();
        store.record_key("p", Some("a"), "A", now + Duration::from_secs(60));
        let reordered = vec!["B".into(), "A".into(), "C".into()];
        assert_eq!(
            store.next_live_key_index("p", Some("a"), &reordered, 0, now),
            0
        );
        assert_eq!(
            store.next_live_key_index("p", Some("a"), &reordered, 1, now),
            2
        );
        store.record_key("p", Some("a"), "A", now + Duration::from_secs(60));
        assert_eq!(
            store.next_live_key_index("p", Some("a"), &["REPLACEMENT".into()], 0, now),
            0
        );
        assert_eq!(
            store.next_live_key_index("p", Some("b"), &["A".into()], 0, now),
            0
        );
    }

    #[test]
    fn mask_never_shows_more_than_tail() {
        assert_eq!(mask_key_last4("sk-abcdefgh"), "…efgh");
        assert_eq!(mask_key_last4("sk"), "****");
        assert_eq!(mask_key_last4(""), "****");
        // Multi-byte tails count CHARACTERS, not bytes.
        assert_eq!(mask_key_last4("ключ-значение"), "…ение");
    }
}
