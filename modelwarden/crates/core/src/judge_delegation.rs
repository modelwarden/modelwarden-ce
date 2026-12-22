//! An owner-enrolled issuer may attest a delivery for a particular call. The
//! result is evidence for the judge. This registry cannot resolve an approval.
//! It shares the protected dashboard's authority lifetime: keys, grants and
//! consumed delivery ids are invalidated together on restart or authority reset.
pub mod proof;
pub mod scope;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::approvals::{DecisionEventSink, call_digest};
use crate::types::AuditEvent;
use proof::{Ed25519Origin, OriginVerifier, SignedDelivery};
use scope::{CheckedRead, Scope};

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewIssuer {
    pub delegate: String,
    pub public_key: [u8; 32],
    #[serde(default = "default_grant_lifetime")]
    pub max_grant_seconds: u32,
    #[serde(default = "default_receipt_lifetime")]
    pub max_receipt_seconds: u32,
}

fn default_grant_lifetime() -> u32 {
    24 * 60 * 60
}
fn default_receipt_lifetime() -> u32 {
    15 * 60
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, Deserialize)]
pub struct DelegationAuditLink {
    pub grant_id: Uuid,
    pub delivery_id: Uuid,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewGrant {
    pub issuer_id: Uuid,
    pub client: String,
    pub recipient_session: String,
    pub scope: Scope,
    pub expires_at: i64,
    #[serde(default = "one_use")]
    pub uses: u16,
}

fn one_use() -> u16 {
    1
}

pub struct DeliveryTarget<'a> {
    pub audit_session: &'a str,
    pub client: &'a str,
    pub recipient_session: &'a str,
    pub working_directory: &'a str,
    pub tool: &'a str,
    pub arguments: &'a Value,
    pub call_id: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDelegation {
    grant_id: Uuid,
    issuer_id: Uuid,
    delivery_id: Uuid,
    issued_at: i64,
    expires_at: i64,
    client: String,
    delegate: String,
    recipient_session: String,
}

impl VerifiedDelegation {
    pub fn grant_id(&self) -> Uuid {
        self.grant_id
    }
    pub fn issuer_id(&self) -> Uuid {
        self.issuer_id
    }
    pub fn delivery_id(&self) -> Uuid {
        self.delivery_id
    }
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }
    pub fn delegate(&self) -> &str {
        &self.delegate
    }
    pub fn recipient_session(&self) -> &str {
        &self.recipient_session
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DelegationError {
    #[error("invalid issuer, scope, expiry or use count")]
    Invalid,
    #[error("issuer or grant not found")]
    NotFound,
    #[error("delegation registry capacity reached")]
    Capacity,
    #[error("delegation registry is unavailable")]
    Unavailable,
}

struct Grant {
    spec: NewGrant,
    created_at: i64,
    remaining: u16,
}

struct DeliveryUse {
    grant: Uuid,
    expires_at: i64,
    superseded: bool,
}

const MAX_STOP_TOMBSTONES: usize = 8192;
const STOP_TOMBSTONE_TTL_SECS: i64 = 24 * 60 * 60;

#[derive(Default)]
struct State {
    issuers: BTreeMap<Uuid, NewIssuer>,
    grants: BTreeMap<Uuid, Grant>,
    // A live receipt is never evicted to make space for another one.
    used: BTreeMap<Uuid, DeliveryUse>,
    // Per-(client, recipient_session) durable stop timestamps so early-return
    // requests carrying a later user turn permanently supersede receipts
    // issued at or before that turn regardless of the action target.
    stop_tombstones: BTreeMap<(String, String), i64>,
    latest_time: i64,
}

impl State {
    fn sweep(&mut self, now: i64) -> i64 {
        let now = now.max(self.latest_time);
        self.latest_time = now;
        self.grants.retain(|_, item| item.spec.expires_at > now);
        self.used.retain(|_, delivery| delivery.expires_at > now);
        let cutoff = now.saturating_sub(STOP_TOMBSTONE_TTL_SECS);
        let grants = &self.grants;
        self.stop_tombstones
            .retain(|(client, recipient), &mut stopped_at| {
                stopped_at > cutoff
                    || grants.values().any(|g| {
                        g.spec.client == *client
                            && g.spec.recipient_session == *recipient
                            && g.created_at <= stopped_at
                    })
            });
        now
    }

    fn remove_grants_for_issuer(&mut self, issuer_id: Uuid) {
        let removed_grants: BTreeSet<Uuid> = self
            .grants
            .iter()
            .filter(|(_, g)| g.spec.issuer_id == issuer_id)
            .map(|(grant_id, _)| *grant_id)
            .collect();
        if removed_grants.is_empty() {
            return;
        }
        self.grants
            .retain(|grant_id, _| !removed_grants.contains(grant_id));
        self.used
            .retain(|_, delivery| !removed_grants.contains(&delivery.grant));
    }

    fn is_stopped_for(&self, client: &str, recipient_session: &str, issued_at: i64) -> bool {
        self.stop_tombstones
            .get(&(client.to_owned(), recipient_session.to_owned()))
            .is_some_and(|stopped_at| *stopped_at >= issued_at)
    }
}

/// Decision at the final hook release point. No registry wait is permitted there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseAuthority {
    Current,
    Ended,
    Unavailable,
    Deadline,
}

pub struct DelegationRegistry {
    state: Mutex<State>,
    sink: Arc<dyn DecisionEventSink>,
}

fn safe_identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= proof::MAX_IDENTIFIER_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:@".contains(&b))
}

impl DelegationRegistry {
    pub fn new(sink: Arc<dyn DecisionEventSink>) -> Self {
        Self {
            state: Mutex::default(),
            sink,
        }
    }

    fn audit(&self, action: &str, id: Uuid, grant_id: Option<Uuid>) {
        self.audit_for_call(action, id, grant_id, None);
    }

    fn audit_for_call(
        &self,
        action: &str,
        id: Uuid,
        grant_id: Option<Uuid>,
        call: Option<(&str, &str)>,
    ) {
        self.sink.record(AuditEvent {
            timestamp: chrono::Utc::now().to_rfc3339(),
            event_id: Uuid::new_v4(),
            session_id: call.map_or_else(String::new, |(session, _)| session.to_owned()),
            call_id: call.map(|(_, id)| id.to_owned()),
            decision_source: "judge_delegation".into(),
            final_action: action.into(),
            tool_name: "judge_delegation".into(),
            tool_args_redacted: json!({"id": id, "grant_id": grant_id}),
            ..Default::default()
        });
    }

    fn validate_key(key: &NewIssuer) -> Result<(), DelegationError> {
        if key.max_grant_seconds == 0
            || key.max_receipt_seconds == 0
            || key.max_receipt_seconds > key.max_grant_seconds
            || !safe_identifier(&key.delegate)
            || !VerifyingKey::from_bytes(&key.public_key).is_ok_and(|k| !k.is_weak())
        {
            return Err(DelegationError::Invalid);
        }
        Ok(())
    }

    pub fn enroll(&self, key: NewIssuer, now: i64) -> Result<Uuid, DelegationError> {
        Self::validate_key(&key)?;
        let mut s = self
            .state
            .lock()
            .map_err(|_| DelegationError::Unavailable)?;
        s.sweep(now);
        if s.issuers
            .values()
            .any(|issuer| issuer.public_key == key.public_key)
        {
            return Err(DelegationError::Invalid);
        }
        if s.issuers.len() >= 256 {
            return Err(DelegationError::Capacity);
        }
        let id = Uuid::new_v4();
        s.issuers.insert(id, key);
        self.audit("delegation_issuer_enrolled", id, None);
        Ok(id)
    }

    pub fn rotate(&self, id: Uuid, key: NewIssuer, now: i64) -> Result<(), DelegationError> {
        Self::validate_key(&key)?;
        let mut s = self
            .state
            .lock()
            .map_err(|_| DelegationError::Unavailable)?;
        s.sweep(now);
        if s.issuers
            .iter()
            .any(|(existing, issuer)| *existing != id && issuer.public_key == key.public_key)
        {
            return Err(DelegationError::Invalid);
        }
        let old = s.issuers.get_mut(&id).ok_or(DelegationError::NotFound)?;
        if old.delegate != key.delegate || old.public_key == key.public_key {
            return Err(DelegationError::Invalid);
        }
        *old = key;
        s.remove_grants_for_issuer(id);
        self.audit("delegation_issuer_rotated", id, None);
        Ok(())
    }

    pub fn revoke_issuer(&self, id: Uuid, now: i64) -> Result<(), DelegationError> {
        let mut s = self
            .state
            .lock()
            .map_err(|_| DelegationError::Unavailable)?;
        s.sweep(now);
        s.issuers.remove(&id).ok_or(DelegationError::NotFound)?;
        s.remove_grants_for_issuer(id);
        self.audit("delegation_issuer_revoked", id, None);
        Ok(())
    }

    /// Test-only shortcut past the permission callback. Its only callers are in
    /// `judge_delegation/tests`, which is `cfg(all(test, not(windows)))`, so the
    /// gate matches rather than leaving an unreachable method on Windows.
    #[cfg(all(test, not(windows)))]
    fn grant(&self, spec: NewGrant, now: i64) -> Result<Uuid, DelegationError> {
        self.grant_if_permitted(spec, now, |_, _| true)
    }

    pub fn grant_if_permitted(
        &self,
        spec: NewGrant,
        now: i64,
        permitted: impl FnOnce(&Scope, CheckedRead<'_>) -> bool,
    ) -> Result<Uuid, DelegationError> {
        if !safe_identifier(&spec.client)
            || !safe_identifier(&spec.recipient_session)
            || spec.recipient_session.starts_with("model:")
            || spec.uses == 0
        {
            return Err(DelegationError::Invalid);
        }
        let issuer = {
            let mut s = self
                .state
                .lock()
                .map_err(|_| DelegationError::Unavailable)?;
            let now = s.sweep(now);
            let issuer = s
                .issuers
                .get(&spec.issuer_id)
                .ok_or(DelegationError::NotFound)?;
            if spec.expires_at <= now
                || spec.expires_at.saturating_sub(now) > i64::from(issuer.max_grant_seconds)
            {
                return Err(DelegationError::Invalid);
            }
            if s.grants.len() >= 2048 {
                return Err(DelegationError::Capacity);
            }
            issuer.clone()
        };
        if !spec
            .scope
            .with_checked_read(|checked| permitted(&spec.scope, checked))
        {
            return Err(DelegationError::Invalid);
        }
        let mut s = self
            .state
            .lock()
            .map_err(|_| DelegationError::Unavailable)?;
        let now = s.sweep(now);
        if s.issuers.get(&spec.issuer_id) != Some(&issuer) {
            return Err(DelegationError::NotFound);
        }
        if spec.expires_at <= now {
            return Err(DelegationError::Invalid);
        }
        if s.grants.len() >= 2048 {
            return Err(DelegationError::Capacity);
        }
        let id = Uuid::new_v4();
        let issuer_id = spec.issuer_id;
        s.grants.insert(
            id,
            Grant {
                remaining: spec.uses,
                spec,
                created_at: now,
            },
        );
        self.audit("delegation_created", issuer_id, Some(id));
        Ok(id)
    }

    pub fn revoke_grant(&self, id: Uuid, now: i64) -> Result<(), DelegationError> {
        let mut s = self
            .state
            .lock()
            .map_err(|_| DelegationError::Unavailable)?;
        s.sweep(now);
        let grant = s.grants.remove(&id).ok_or(DelegationError::NotFound)?;
        s.used.retain(|_, delivery| delivery.grant != id);
        self.audit("delegation_revoked", grant.spec.issuer_id, Some(id));
        Ok(())
    }

    /// Record a durable session stop timestamp for `(client, recipient_session)`.
    /// Any delegation receipt for that pair with `issued_at <= now` is rejected
    /// regardless of the action target that triggered the stop or early return.
    pub fn record_session_stop(&self, client: &str, recipient_session: &str, now: i64) {
        if !safe_identifier(client) || !safe_identifier(recipient_session) {
            return;
        }
        let Ok(mut s) = self.state.lock() else {
            return;
        };
        let now = s.sweep(now);
        let key = (client.to_owned(), recipient_session.to_owned());
        if let Some(existing) = s.stop_tombstones.get_mut(&key) {
            *existing = (*existing).max(now);
            return;
        }
        if s.stop_tombstones.len() >= MAX_STOP_TOMBSTONES {
            // Prefer evicting tombstones with no live grant they could block
            // (live grants are capped at 2,048), falling back to oldest overall.
            let grants = &s.grants;
            let victim = s
                .stop_tombstones
                .iter()
                .filter(|((c, r), stopped_at)| {
                    !grants.values().any(|g| {
                        g.spec.client == *c
                            && g.spec.recipient_session == *r
                            && g.created_at <= **stopped_at
                    })
                })
                .min_by_key(|(_, ts)| **ts)
                .or_else(|| s.stop_tombstones.iter().min_by_key(|(_, ts)| **ts))
                .map(|(k, _)| k.clone());
            if let Some(victim_key) = victim {
                s.stop_tombstones.remove(&victim_key);
            }
        }
        s.stop_tombstones.insert(key, now);
    }

    pub fn snapshot(&self, now: i64) -> Result<Value, DelegationError> {
        let mut s = self
            .state
            .lock()
            .map_err(|_| DelegationError::Unavailable)?;
        s.sweep(now);
        let issuers = s
            .issuers
            .iter()
            .map(|(id, k)| {
                json!({
                    "issuer_id": id, "delegate": k.delegate,
                    "max_grant_seconds": k.max_grant_seconds, "max_receipt_seconds": k.max_receipt_seconds,
                    "key_fingerprint": format!("{:x}", Sha256::digest(k.public_key))
                })
            })
            .collect::<Vec<_>>();
        let grants = s
            .grants
            .iter()
            .map(|(id, g)| {
                json!({
                    "grant_id":id, "issuer_id":g.spec.issuer_id, "client":g.spec.client,
                    "recipient_session":g.spec.recipient_session, "tool":g.spec.scope.tool,
                    "action_sha256":call_digest(&g.spec.scope.tool, &g.spec.scope.arguments),
                    "expires_at":g.spec.expires_at, "remaining_uses":g.remaining
                })
            })
            .collect::<Vec<_>>();
        Ok(json!({"issuers":issuers, "grants":grants}))
    }

    /// Test-only shortcut past the permission callback; see [`Self::grant`] for
    /// why the gate is `not(windows)`.
    #[cfg(all(test, not(windows)))]
    fn consume(
        &self,
        receipt: &SignedDelivery,
        delivered_text: &str,
        target: DeliveryTarget<'_>,
        now: i64,
    ) -> Option<VerifiedDelegation> {
        self.check_delivery(receipt, delivered_text, target, now, false, |_, _| true)
    }

    pub fn consume_if_permitted(
        &self,
        receipt: &SignedDelivery,
        delivered_text: &str,
        target: DeliveryTarget<'_>,
        now: i64,
        permitted: impl FnOnce(&Scope, CheckedRead<'_>) -> bool,
    ) -> Option<VerifiedDelegation> {
        self.check_delivery(receipt, delivered_text, target, now, false, permitted)
    }

    /// Once a later user turn supersedes an authenticated delivery, removing
    /// that turn from a subsequent request cannot reactivate the same receipt.
    /// A fresh, unused grant retains its remaining uses.
    pub fn supersede(
        &self,
        receipt: &SignedDelivery,
        delivered_text: &str,
        target: DeliveryTarget<'_>,
        now: i64,
    ) {
        self.check_delivery(receipt, delivered_text, target, now, true, |_, _| true);
    }

    fn check_delivery(
        &self,
        receipt: &SignedDelivery,
        delivered_text: &str,
        target: DeliveryTarget<'_>,
        now: i64,
        superseded: bool,
        permitted: impl FnOnce(&Scope, CheckedRead<'_>) -> bool,
    ) -> Option<VerifiedDelegation> {
        let c = &receipt.claims;
        if target.client != c.client || target.recipient_session != c.recipient_session {
            return None;
        }
        let (public_key, scope, checked_time) = {
            let mut s = self.state.lock().ok()?;
            let now = s.sweep(now);
            if s.is_stopped_for(&c.client, &c.recipient_session, c.issued_at) {
                return None;
            }
            let key = s.issuers.get(&c.issuer_id)?;
            let grant = s.grants.get(&c.grant_id)?;
            if c.expires_at.saturating_sub(c.issued_at) > i64::from(key.max_receipt_seconds)
                || !safe_identifier(target.call_id)
                || key.delegate != c.delegate
                || grant.spec.issuer_id != c.issuer_id
                || grant.spec.client != c.client
                || grant.spec.recipient_session != c.recipient_session
                || c.issued_at < grant.created_at
                || c.expires_at > grant.spec.expires_at
            {
                return None;
            }
            (key.public_key, grant.spec.scope.clone(), now)
        };
        // Crypto and filesystem checks must not block an operator revoking a grant.
        Ed25519Origin::new().verify_origin(receipt, Some(&public_key), checked_time)?;
        if c.message_sha256 != <[u8; 32]>::from(Sha256::digest(delivered_text.as_bytes()))
            || c.action_sha256 != call_digest(target.tool, target.arguments)
            || !scope.same_call(target.working_directory, target.tool, target.arguments)
            || (!superseded && !scope.with_checked_read(|checked| permitted(&scope, checked)))
        {
            return None;
        }
        let mut s = self.state.lock().ok()?;
        let now = s.sweep(now);
        if c.expires_at <= now
            || s.is_stopped_for(&c.client, &c.recipient_session, c.issued_at)
            || s.issuers.get(&c.issuer_id)?.public_key != public_key
            || !s.grants.contains_key(&c.grant_id)
        {
            return None;
        }
        if let Some(previous) = s.used.get_mut(&c.delivery_id) {
            if superseded && previous.grant == c.grant_id && !previous.superseded {
                previous.superseded = true;
                drop(s);
                self.audit_for_call(
                    "delegation_delivery_superseded",
                    c.delivery_id,
                    Some(c.grant_id),
                    Some((target.audit_session, target.call_id)),
                );
            }
            return None;
        }
        if s.used.len() >= 8192 {
            if superseded {
                if let Some(grant) = s.grants.get_mut(&c.grant_id) {
                    grant.remaining = 0;
                }
                drop(s);
                self.audit_for_call(
                    "delegation_delivery_superseded",
                    c.delivery_id,
                    Some(c.grant_id),
                    Some((target.audit_session, target.call_id)),
                );
            }
            return None;
        }
        let grant = s.grants.get_mut(&c.grant_id)?;
        if grant.remaining == 0 {
            return None;
        }
        if !superseded {
            grant.remaining -= 1;
        }
        s.used.insert(
            c.delivery_id,
            DeliveryUse {
                grant: c.grant_id,
                expires_at: c.expires_at,
                superseded,
            },
        );
        drop(s);
        if superseded {
            self.audit_for_call(
                "delegation_delivery_superseded",
                c.delivery_id,
                Some(c.grant_id),
                Some((target.audit_session, target.call_id)),
            );
            return None;
        }
        self.audit_for_call(
            "delegation_evidence_consumed",
            c.delivery_id,
            Some(c.grant_id),
            Some((target.audit_session, target.call_id)),
        );
        Some(VerifiedDelegation {
            grant_id: c.grant_id,
            issuer_id: c.issuer_id,
            delivery_id: c.delivery_id,
            issued_at: c.issued_at,
            expires_at: c.expires_at,
            client: c.client.clone(),
            delegate: c.delegate.clone(),
            recipient_session: c.recipient_session.clone(),
        })
    }

    fn bound_entry(s: &State, fact: &VerifiedDelegation) -> bool {
        s.grants.contains_key(&fact.grant_id)
            && s.issuers.contains_key(&fact.issuer_id)
            && !s.is_stopped_for(&fact.client, &fact.recipient_session, fact.issued_at)
            && s.used.get(&fact.delivery_id).is_some_and(|used| {
                !used.superseded
                    && used.grant == fact.grant_id
                    && used.expires_at == fact.expires_at
            })
    }

    pub fn still_active(&self, fact: &VerifiedDelegation, now: i64) -> bool {
        let Ok(mut s) = self.state.lock() else {
            return false;
        };
        let now = s.sweep(now);
        fact.expires_at > now && Self::bound_entry(&s, fact)
    }

    pub fn release_status(
        &self,
        fact: &VerifiedDelegation,
        deadline: Option<std::time::Instant>,
    ) -> ReleaseAuthority {
        self.release_status_with(fact, deadline, || chrono::Utc::now().timestamp())
    }

    fn release_status_with(
        &self,
        fact: &VerifiedDelegation,
        deadline: Option<std::time::Instant>,
        utc_now: impl FnOnce() -> i64,
    ) -> ReleaseAuthority {
        // No sweeping or I/O in the commit callback. All three lookups are
        // bounded, and a writer holding the registry cannot hold the hook open.
        let before_deadline = || deadline.is_none_or(|at| std::time::Instant::now() < at);
        let Ok(mut state) = self.state.try_lock() else {
            return if before_deadline() {
                ReleaseAuthority::Unavailable
            } else {
                ReleaseAuthority::Deadline
            };
        };
        let bound = Self::bound_entry(&state, fact);
        let now = state.latest_time.max(utc_now());
        state.latest_time = now;
        if !before_deadline() {
            ReleaseAuthority::Deadline
        } else if bound && fact.expires_at > now {
            ReleaseAuthority::Current
        } else {
            ReleaseAuthority::Ended
        }
    }

    pub fn invalidate_authority(&self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *s = State::default();
    }
}

#[cfg(all(test, not(windows)))]
mod tests;

#[cfg(all(test, not(windows)))]
mod cap_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use proof::DeliveryClaims;

    #[derive(Default)]
    struct TestSink(Mutex<Vec<AuditEvent>>);
    impl DecisionEventSink for TestSink {
        fn record(&self, event: AuditEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    #[test]
    fn supersede_at_used_cap_revokes_grant_remaining() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("report.txt"), "ok").unwrap();
        let scope = Scope {
            working_directory: root.to_str().unwrap().into(),
            tool: "Read".into(),
            arguments: json!({"file_path": "report.txt"}),
        };
        let sink = Arc::new(TestSink::default());
        let registry = DelegationRegistry::new(sink.clone());
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let issuer_id = registry
            .enroll(
                NewIssuer {
                    delegate: "agent-b".into(),
                    public_key: key.verifying_key().to_bytes(),
                    max_grant_seconds: 86_400,
                    max_receipt_seconds: 900,
                },
                100,
            )
            .unwrap();
        let grant_id = registry
            .grant(
                NewGrant {
                    issuer_id,
                    client: "claude_code".into(),
                    recipient_session: "sess-r".into(),
                    scope: scope.clone(),
                    expires_at: 200,
                    uses: 2,
                },
                101,
            )
            .unwrap();
        {
            let mut s = registry.state.lock().unwrap();
            for _ in 0..8192 {
                s.used.insert(
                    Uuid::new_v4(),
                    DeliveryUse {
                        grant: Uuid::new_v4(),
                        expires_at: 200,
                        superseded: false,
                    },
                );
            }
        }
        let text = "delegated note";
        let claims = DeliveryClaims {
            issuer_id,
            grant_id,
            delivery_id: Uuid::new_v4(),
            delegate: "agent-b".into(),
            client: "claude_code".into(),
            recipient_session: "sess-r".into(),
            message_sha256: Sha256::digest(text.as_bytes()).into(),
            action_sha256: call_digest(&scope.tool, &scope.arguments),
            issued_at: 102,
            expires_at: 195,
        };
        let signature = key.sign(&claims.signing_bytes()).to_bytes().to_vec();
        let receipt = SignedDelivery { claims, signature };
        let target = DeliveryTarget {
            client: "claude_code",
            recipient_session: "sess-r",
            audit_session: "sess-r",
            call_id: "c1",
            working_directory: &scope.working_directory,
            tool: &scope.tool,
            arguments: &scope.arguments,
        };
        registry.supersede(&receipt, text, target, 103);
        let remaining = registry.state.lock().unwrap().grants[&grant_id].remaining;
        assert_eq!(remaining, 0);
        assert!(registry.used_len_for_test() <= 8192);
        assert!(
            sink.0
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.final_action == "delegation_delivery_superseded")
        );
    }

    fn setup_fixture(
        root: &std::path::Path,
        key_byte: u8,
        recipient: &str,
        now: i64,
    ) -> (DelegationRegistry, SigningKey, Uuid, Uuid, Scope) {
        std::fs::write(root.join("report.txt"), "ok").unwrap();
        let scope = Scope {
            working_directory: root.to_str().unwrap().into(),
            tool: "Read".into(),
            arguments: json!({"file_path": "report.txt"}),
        };
        let registry = DelegationRegistry::new(Arc::new(TestSink::default()));
        let key = SigningKey::from_bytes(&[key_byte; 32]);
        let issuer_id = registry
            .enroll(
                NewIssuer {
                    delegate: "agent-b".into(),
                    public_key: key.verifying_key().to_bytes(),
                    max_grant_seconds: 86_400,
                    max_receipt_seconds: 900,
                },
                now,
            )
            .unwrap();
        let grant_id = registry
            .grant(
                NewGrant {
                    issuer_id,
                    client: "claude_code".into(),
                    recipient_session: recipient.into(),
                    scope: scope.clone(),
                    expires_at: now + 500,
                    uses: 2,
                },
                now + 1,
            )
            .unwrap();
        (registry, key, issuer_id, grant_id, scope)
    }

    #[allow(clippy::too_many_arguments)]
    fn signed_receipt(
        key: &SigningKey,
        issuer_id: Uuid,
        grant_id: Uuid,
        recipient: &str,
        scope: &Scope,
        text: &str,
        issued_at: i64,
        expires_at: i64,
    ) -> SignedDelivery {
        let claims = DeliveryClaims {
            issuer_id,
            grant_id,
            delivery_id: Uuid::new_v4(),
            delegate: "agent-b".into(),
            client: "claude_code".into(),
            recipient_session: recipient.into(),
            message_sha256: Sha256::digest(text.as_bytes()).into(),
            action_sha256: call_digest(&scope.tool, &scope.arguments),
            issued_at,
            expires_at,
        };
        let signature = key.sign(&claims.signing_bytes()).to_bytes().to_vec();
        SignedDelivery { claims, signature }
    }

    #[test]
    fn record_session_stop_rejects_older_and_equal_receipts_and_survives_flood() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (registry, key, issuer_id, grant_id, scope) = setup_fixture(&root, 8, "sess-r", 100);
        let target = DeliveryTarget {
            client: "claude_code",
            recipient_session: "sess-r",
            audit_session: "sess-r",
            call_id: "c1",
            working_directory: &scope.working_directory,
            tool: &scope.tool,
            arguments: &scope.arguments,
        };
        let older = signed_receipt(&key, issuer_id, grant_id, "sess-r", &scope, "m1", 102, 200);
        let equal = signed_receipt(&key, issuer_id, grant_id, "sess-r", &scope, "m2", 105, 200);
        let newer = signed_receipt(&key, issuer_id, grant_id, "sess-r", &scope, "m3", 106, 200);

        registry.record_session_stop("claude_code", "sess-r", 105);
        // Flood beyond MAX_STOP_TOMBSTONES with grantless sessions.
        for i in 0..(MAX_STOP_TOMBSTONES + 32) {
            registry.record_session_stop("claude_code", &format!("noise-{i}"), 105);
        }
        assert!(registry.state.lock().unwrap().stop_tombstones.len() <= MAX_STOP_TOMBSTONES);
        assert!(
            registry
                .consume(&older, "m1", target_clone(&target), 106)
                .is_none()
        );
        assert!(
            registry
                .consume(&equal, "m2", target_clone(&target), 106)
                .is_none()
        );
        assert!(registry.consume(&newer, "m3", target, 106).is_some());
    }

    fn target_clone<'a>(target: &DeliveryTarget<'a>) -> DeliveryTarget<'a> {
        DeliveryTarget {
            audit_session: target.audit_session,
            client: target.client,
            recipient_session: target.recipient_session,
            working_directory: target.working_directory,
            tool: target.tool,
            arguments: target.arguments,
            call_id: target.call_id,
        }
    }

    #[test]
    fn revoke_and_rotate_prune_used_entries_for_removed_grants() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (registry, key_a, issuer_a, grant_a, scope) = setup_fixture(&root, 9, "sess-a", 100);
        let key_b = SigningKey::from_bytes(&[10u8; 32]);
        let issuer_b = registry
            .enroll(
                NewIssuer {
                    delegate: "agent-c".into(),
                    public_key: key_b.verifying_key().to_bytes(),
                    max_grant_seconds: 86_400,
                    max_receipt_seconds: 900,
                },
                100,
            )
            .unwrap();
        let grant_b = registry
            .grant(
                NewGrant {
                    issuer_id: issuer_b,
                    client: "claude_code".into(),
                    recipient_session: "sess-b".into(),
                    scope: scope.clone(),
                    expires_at: 600,
                    uses: 2,
                },
                101,
            )
            .unwrap();
        let grant_a2 = registry
            .grant(
                NewGrant {
                    issuer_id: issuer_a,
                    client: "claude_code".into(),
                    recipient_session: "sess-a2".into(),
                    scope: scope.clone(),
                    expires_at: 600,
                    uses: 2,
                },
                101,
            )
            .unwrap();

        {
            let mut s = registry.state.lock().unwrap();
            s.used.insert(
                Uuid::new_v4(),
                DeliveryUse {
                    grant: grant_a,
                    expires_at: 500,
                    superseded: true,
                },
            );
            s.used.insert(
                Uuid::new_v4(),
                DeliveryUse {
                    grant: grant_a2,
                    expires_at: 500,
                    superseded: true,
                },
            );
            s.used.insert(
                Uuid::new_v4(),
                DeliveryUse {
                    grant: grant_b,
                    expires_at: 500,
                    superseded: true,
                },
            );
        }
        registry.revoke_grant(grant_a, 102).unwrap();
        assert_eq!(registry.used_len_for_test(), 2);

        let key_a_rot = SigningKey::from_bytes(&[11u8; 32]);
        registry
            .rotate(
                issuer_a,
                NewIssuer {
                    delegate: "agent-b".into(),
                    public_key: key_a_rot.verifying_key().to_bytes(),
                    max_grant_seconds: 86_400,
                    max_receipt_seconds: 900,
                },
                103,
            )
            .unwrap();
        assert_eq!(registry.used_len_for_test(), 1);
        registry.revoke_issuer(issuer_b, 104).unwrap();
        assert_eq!(registry.used_len_for_test(), 0);
        let _ = key_a;
    }
}

#[cfg(all(test, not(windows)))]
impl DelegationRegistry {
    fn used_len_for_test(&self) -> usize {
        self.state.lock().unwrap().used.len()
    }
}
