//! Signed delivery receipt verification for judge delegations (P1).
//!
//! A delegation receipt is a short, typed statement: "grant `grant_id`, issued
//! by `issuer_id`, delegated to `delegate` for `client`, was delivered into
//! `recipient_session` as `delivery_id`, carrying this message digest and this
//! action digest". This module answers exactly one question about such a
//! statement:
//!
//! > Did an owner-enrolled Ed25519 origin sign *these* fields, and are they
//! > still inside a valid life window?
//!
//! It deliberately answers nothing else. Consuming a receipt once (replay
//! suppression) and deciding whether a receipt actually matches the recipient,
//! action and text in play belongs to the delegation registry that calls this
//! verifier; a valid signature here is not by itself permission for anything.
//!
//! # Deliberate limits
//!
//! - Verification is **only** cryptographic. There is no plaintext or
//!   "unsigned is fine" path to fall back to: a receipt that fails any check
//!   yields `None`, and [`UnknownOrigin`] (the default) yields `None` even for a
//!   perfectly signed proof.
//! - There is no signing routine and no private key here, only verification
//!   against a key the caller supplies. Signing is the issuer's job.
//! - Nothing here touches the file system, configuration, network or clock:
//!   the caller supplies the current Unix seconds.
//! - Time checks are asymmetric on purpose. A receipt issued slightly in the
//!   future is tolerated up to a caller-chosen, hard-capped clock skew, because
//!   two machines disagreeing by seconds is ordinary. A receipt at or past its
//!   `expires_at` is never tolerated, no matter how large the skew, because that
//!   skew would also extend every expired receipt's life.
//!
//! The module is provider-, harness- and deployment-agnostic: it names no
//! product backend, host, path or agent identity.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Domain separator and version for the canonical claim encoding.
///
/// Any change to the field set, the field order or the encoding rules must ship
/// with a new domain string, otherwise a signature made over the old shape could
/// be read as covering a different claim shape.
pub const PROOF_DOMAIN: &[u8] = b"modelwarden.judge-delegation.delivery-claims.v1";

/// An Ed25519 signature is exactly this long. Anything else is malformed.
pub const SIGNATURE_BYTES: usize = 64;

/// Largest accepted identifier, in UTF-8 bytes.
///
/// Identifiers are opaque labels chosen by the issuer; the bound keeps a hostile
/// or buggy issuer from making the verifier, or the audit trail behind it, carry
/// unbounded data.
pub const MAX_IDENTIFIER_BYTES: usize = 256;

/// Hard cap on tolerated clock skew for issuance in the future.
///
/// A caller may ask for less, never for more: skew loosens exactly one check and
/// must stay small enough that "issued in the future" cannot become "issued
/// whenever".
pub const MAX_CLOCK_SKEW_SECS: i64 = 300;

/// The typed statement a delivery receipt signs.
///
/// Every field is bound by the signature (see [`DeliveryClaims::signing_bytes`]).
/// `message_sha256` and `action_sha256` are digests, not the plaintext, so a
/// receipt can be verified without storing or re-reading the content it covers.
///
/// The wire form rejects unknown fields, so a sender cannot smuggle extra
/// meaning past a verifier that only reads the fields below.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryClaims {
    /// Identifier of the delegation grant this delivery belongs to.
    pub grant_id: Uuid,
    /// Identifier of the issuing origin.
    pub issuer_id: Uuid,
    /// Opaque identifier of the delegate the grant was issued to.
    pub delegate: String,
    /// Opaque identifier of the client (host application) that made the request.
    pub client: String,
    /// Opaque identifier of the session the delivery was delivered into.
    pub recipient_session: String,
    /// Identifier of this single delivery.
    pub delivery_id: Uuid,
    /// SHA-256 of the delivered message text.
    pub message_sha256: [u8; 32],
    /// SHA-256 of the action (tool call) the delivery describes.
    pub action_sha256: [u8; 32],
    /// Unix seconds when the receipt was issued.
    pub issued_at: i64,
    /// Unix seconds after which the receipt is no longer valid.
    pub expires_at: i64,
}

impl DeliveryClaims {
    /// The exact bytes an Ed25519 origin signs.
    ///
    /// The encoding is canonical and independent of serde: the fixed
    /// [`PROOF_DOMAIN`], a `0` byte, then every field in declaration order as
    /// `label`, `0`, 8-byte big-endian length, value bytes. Identifiers
    /// contribute their UTF-8 bytes, UUIDs their 16 bytes, digests their 32
    /// bytes and timestamps their 8 big-endian bytes.
    ///
    /// Length prefixes plus per-field labels make the encoding injective: no two
    /// different claims produce the same bytes, and moving content from one field
    /// to another (say, `delegate` into `client`) changes the bytes rather than
    /// preserving them. JSON is not used, so nothing about serde renaming or key
    /// ordering can silently change what a signature covers.
    ///
    /// This function is public so an issuer can sign with it and an auditor can
    /// reproduce the signed bytes; it performs no signing itself.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(384);
        out.extend_from_slice(PROOF_DOMAIN);
        out.push(0);
        push_field(&mut out, b"grant_id", self.grant_id.as_bytes());
        push_field(&mut out, b"issuer_id", self.issuer_id.as_bytes());
        push_field(&mut out, b"delegate", self.delegate.as_bytes());
        push_field(&mut out, b"client", self.client.as_bytes());
        push_field(
            &mut out,
            b"recipient_session",
            self.recipient_session.as_bytes(),
        );
        push_field(&mut out, b"delivery_id", self.delivery_id.as_bytes());
        push_field(&mut out, b"message_sha256", &self.message_sha256);
        push_field(&mut out, b"action_sha256", &self.action_sha256);
        push_field(&mut out, b"issued_at", &self.issued_at.to_be_bytes());
        push_field(&mut out, b"expires_at", &self.expires_at.to_be_bytes());
        out
    }

    /// Shape checks that need no clock: ids, identifiers and the life window.
    ///
    /// A nil id or an empty identifier names nothing, so a receipt carrying one
    /// cannot be matched to anything and is refused before any curve work.
    fn shape_is_sound(&self) -> bool {
        if self.grant_id.is_nil() || self.issuer_id.is_nil() || self.delivery_id.is_nil() {
            return false;
        }
        let identifiers = [
            self.delegate.as_str(),
            self.client.as_str(),
            self.recipient_session.as_str(),
        ];
        for value in identifiers {
            if value.trim().is_empty() || value.len() > MAX_IDENTIFIER_BYTES {
                return false;
            }
            // Control characters would let an identifier rewrite log lines or
            // terminal output when a rejection is reported.
            if value.chars().any(char::is_control) {
                return false;
            }
        }
        if self.issued_at <= 0 || self.expires_at <= 0 || self.expires_at <= self.issued_at {
            return false;
        }
        true
    }

    /// Clock checks: expiry, then issuance in the future.
    ///
    /// `max_future_skew_secs` is only ever applied to `issued_at`. Expiry is
    /// compared against `now_unix_seconds` alone, so no skew setting can
    /// resurrect an expired receipt.
    fn window_is_valid(&self, now_unix_seconds: i64, max_future_skew_secs: i64) -> bool {
        if now_unix_seconds >= self.expires_at {
            return false;
        }
        let latest_plausible_issue = now_unix_seconds.saturating_add(max_future_skew_secs.max(0));
        self.issued_at <= latest_plausible_issue
    }
}

/// A receipt plus its detached Ed25519 signature.
///
/// The signature is kept as raw bytes because it arrives over the wire; the
/// verifier enforces that it is exactly [`SIGNATURE_BYTES`] long before handing
/// it to the curve implementation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDelivery {
    /// The signed statement.
    pub claims: DeliveryClaims,
    /// Detached Ed25519 signature over [`DeliveryClaims::signing_bytes`].
    pub signature: Vec<u8>,
}

/// Decides whether a signed receipt came from a trusted origin.
///
/// Implementations must be pure: same inputs, same answer, no side effects, no
/// I/O. They return the claims only when every bound field is authenticated and
/// the life window is valid; they never return partially trusted data.
///
/// `owner_key` is the verifying key the owner enrolled for this origin, or `None`
/// when nothing is enrolled. An implementation decides for itself what a missing
/// key means; [`Ed25519Origin`] treats it as a refusal.
///
/// Nothing in this trait consumes a receipt. A caller that accepts a proof must
/// still record `delivery_id` so the same receipt cannot be accepted twice, and
/// still compare the bound recipient, action and text digests with what it is
/// about to do.
pub trait OriginVerifier {
    /// Verify `proof` against `owner_key` at `now_unix_seconds`.
    fn verify_origin(
        &self,
        proof: &SignedDelivery,
        owner_key: Option<&[u8; 32]>,
        now_unix_seconds: i64,
    ) -> Option<DeliveryClaims>;
}

/// The default, safe origin: trusts nothing.
///
/// Used whenever no origin has been configured, so an unconfigured deployment
/// degrades to "no delegation receipts are honored" rather than to accepting
/// unsigned or unverifiable material.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UnknownOrigin;

impl OriginVerifier for UnknownOrigin {
    fn verify_origin(
        &self,
        _proof: &SignedDelivery,
        _owner_key: Option<&[u8; 32]>,
        _now_unix_seconds: i64,
    ) -> Option<DeliveryClaims> {
        None
    }
}

/// Verifies receipts signed by an owner-enrolled Ed25519 origin.
///
/// Checks run cheapest first, and every one must pass before the signature is
/// even attempted: shape (nil ids, empty, oversized or control-bearing
/// identifiers, nonsensical timestamps), then the life window, then key
/// admission (present, parseable, not low-order), then signature length, then
/// `verify_strict`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Ed25519Origin {
    max_future_skew_secs: i64,
}

impl Ed25519Origin {
    /// An origin that tolerates no clock skew.
    pub const fn new() -> Self {
        Self {
            max_future_skew_secs: 0,
        }
    }

    /// An origin that tolerates `secs` of clock skew, for issuance in the future
    /// only.
    ///
    /// The request is clamped to `0..=`[`MAX_CLOCK_SKEW_SECS`]; negative values
    /// mean "no skew" and oversized values cannot widen the cap.
    pub fn with_max_clock_skew(secs: i64) -> Self {
        Self {
            max_future_skew_secs: secs.clamp(0, MAX_CLOCK_SKEW_SECS),
        }
    }

    /// The effective skew this origin applies, in seconds.
    pub const fn max_clock_skew_secs(&self) -> i64 {
        self.max_future_skew_secs
    }
}

impl OriginVerifier for Ed25519Origin {
    fn verify_origin(
        &self,
        proof: &SignedDelivery,
        owner_key: Option<&[u8; 32]>,
        now_unix_seconds: i64,
    ) -> Option<DeliveryClaims> {
        let claims = &proof.claims;
        if !claims.shape_is_sound() {
            return None;
        }
        if !claims.window_is_valid(now_unix_seconds, self.max_future_skew_secs) {
            return None;
        }

        // Missing enrollment is a refusal, never a "trust anything" default.
        let key_bytes = owner_key?;
        // All-zero is the conventional placeholder for "no key enrolled"; it is
        // also a low-order point, but say so explicitly rather than by accident.
        if *key_bytes == [0u8; 32] {
            return None;
        }
        let key = VerifyingKey::from_bytes(key_bytes).ok()?;
        // A low-order key can make signatures verify for nearly any message, so
        // the key itself is refused before any signature is considered.
        if key.is_weak() {
            return None;
        }

        let signature_bytes: [u8; SIGNATURE_BYTES] = proof.signature.as_slice().try_into().ok()?;
        let signature = Signature::from_bytes(&signature_bytes);
        key.verify_strict(&claims.signing_bytes(), &signature)
            .ok()?;
        Some(claims.clone())
    }
}

fn push_field(out: &mut Vec<u8>, label: &[u8], value: &[u8]) {
    out.extend_from_slice(label);
    out.push(0);
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    // Test-only signing keys. Nothing in this module signs; these bytes exist
    // solely so the verifier can be exercised.
    const ISSUER_SEED: [u8; 32] = [0x11; 32];
    const OTHER_SEED: [u8; 32] = [0x22; 32];
    const NOW: i64 = 1_700_000_001;

    fn signing_key(seed: [u8; 32]) -> SigningKey {
        SigningKey::from_bytes(&seed)
    }

    fn public_key(seed: [u8; 32]) -> [u8; 32] {
        signing_key(seed).verifying_key().to_bytes()
    }

    fn digest(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    fn claims() -> DeliveryClaims {
        DeliveryClaims {
            grant_id: Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888),
            issuer_id: Uuid::from_u128(0xaaaa_bbbb_cccc_dddd_eeee_ffff_0000_1111),
            delegate: "delegate-a".to_string(),
            client: "client-a".to_string(),
            recipient_session: "session-a".to_string(),
            delivery_id: Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0),
            message_sha256: digest(b"the delivered message"),
            action_sha256: digest(b"the tool call"),
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_600,
        }
    }

    fn signed(claims: &DeliveryClaims, seed: [u8; 32]) -> SignedDelivery {
        let signature = signing_key(seed).sign(&claims.signing_bytes());
        SignedDelivery {
            claims: claims.clone(),
            signature: signature.to_bytes().to_vec(),
        }
    }

    fn verify(proof: &SignedDelivery, key: Option<&[u8; 32]>, now: i64) -> Option<DeliveryClaims> {
        Ed25519Origin::new().verify_origin(proof, key, now)
    }

    /// A correctly shaped, in-window claim changed in one field must fail only
    /// because the signature no longer covers it.
    fn assert_mutation_rejected(
        proof: &SignedDelivery,
        key: &[u8; 32],
        field: &str,
        mutate: impl FnOnce(&mut DeliveryClaims),
    ) {
        let mut tampered = proof.clone();
        mutate(&mut tampered.claims);
        assert!(
            tampered.claims.shape_is_sound(),
            "{field}: mutation must stay structurally sound"
        );
        assert!(
            tampered.claims.window_is_valid(NOW, 0),
            "{field}: mutation must stay inside the life window"
        );
        assert_eq!(
            verify(&tampered, Some(key), NOW),
            None,
            "{field}: a changed bound field must be rejected"
        );
    }

    #[test]
    fn valid_receipt_is_accepted_unchanged() {
        let claims = claims();
        let proof = signed(&claims, ISSUER_SEED);
        let key = public_key(ISSUER_SEED);
        assert_eq!(verify(&proof, Some(&key), NOW), Some(claims));
    }

    #[test]
    fn signing_bytes_are_stable_and_keep_fields_separated() {
        let claims = claims();
        let first = claims.signing_bytes();
        assert_eq!(first, claims.signing_bytes(), "encoding is deterministic");
        assert!(first.starts_with(PROOF_DOMAIN));

        // Content moved between two identifier fields must not keep the bytes.
        let mut swapped = claims.clone();
        swapped.delegate = claims.client.clone();
        swapped.client = claims.delegate.clone();
        assert_ne!(first, swapped.signing_bytes());

        // A length-prefixed encoding cannot be fooled by concatenation tricks.
        let mut glued = claims.clone();
        glued.delegate = format!("{}{}", claims.delegate, claims.client);
        glued.client = String::new();
        assert_ne!(first, glued.signing_bytes());

        // Timestamps are covered as numbers, not as text.
        let mut later = claims.clone();
        later.expires_at += 1;
        assert_ne!(first, later.signing_bytes());
    }

    #[test]
    fn mutation_of_each_bound_field_is_rejected() {
        let proof = signed(&claims(), ISSUER_SEED);
        let key = public_key(ISSUER_SEED);

        assert_mutation_rejected(&proof, &key, "grant_id", |c| {
            c.grant_id = Uuid::from_u128(1);
        });
        assert_mutation_rejected(&proof, &key, "issuer_id", |c| {
            c.issuer_id = Uuid::from_u128(2);
        });
        assert_mutation_rejected(&proof, &key, "delegate", |c| {
            c.delegate = "delegate-b".to_string();
        });
        assert_mutation_rejected(&proof, &key, "client", |c| {
            c.client = "client-b".to_string();
        });
        assert_mutation_rejected(&proof, &key, "recipient_session", |c| {
            c.recipient_session = "session-b".to_string();
        });
        assert_mutation_rejected(&proof, &key, "delivery_id", |c| {
            c.delivery_id = Uuid::from_u128(3);
        });
        assert_mutation_rejected(&proof, &key, "message_sha256", |c| {
            c.message_sha256[0] ^= 0xff;
        });
        assert_mutation_rejected(&proof, &key, "action_sha256", |c| {
            c.action_sha256[31] ^= 0xff;
        });
        assert_mutation_rejected(&proof, &key, "issued_at", |c| {
            c.issued_at += 1;
        });
        assert_mutation_rejected(&proof, &key, "expires_at", |c| {
            c.expires_at += 1;
        });
    }

    #[test]
    fn wrong_owner_key_is_rejected() {
        let proof = signed(&claims(), ISSUER_SEED);
        let other = public_key(OTHER_SEED);
        assert_eq!(verify(&proof, Some(&other), NOW), None);
    }

    #[test]
    fn missing_weak_and_placeholder_keys_are_rejected() {
        let proof = signed(&claims(), ISSUER_SEED);

        assert_eq!(
            verify(&proof, None, NOW),
            None,
            "no enrollment means no trust"
        );

        // The identity point (y = 1) is low-order; a signature under a weak key
        // can verify for nearly any message, so the key itself is refused.
        let mut weak = [0u8; 32];
        weak[0] = 1;
        assert_eq!(verify(&proof, Some(&weak), NOW), None);

        const PLACEHOLDER: [u8; 32] = [0u8; 32];
        assert_eq!(verify(&proof, Some(&PLACEHOLDER), NOW), None);
    }

    #[test]
    fn expired_receipt_is_rejected_even_with_maximum_skew() {
        let claims = claims();
        let proof = signed(&claims, ISSUER_SEED);
        let key = public_key(ISSUER_SEED);
        let latest_skew = Ed25519Origin::with_max_clock_skew(MAX_CLOCK_SKEW_SECS);

        for now in [
            claims.expires_at,
            claims.expires_at + 1,
            claims.expires_at + 10_000,
        ] {
            assert_eq!(
                latest_skew.verify_origin(&proof, Some(&key), now),
                None,
                "skew must never extend a receipt past expires_at"
            );
        }
        assert_eq!(
            verify(&proof, Some(&key), claims.expires_at - 1),
            Some(claims),
            "one second before expiry is still valid"
        );
    }

    #[test]
    fn future_issuance_is_tolerated_only_within_the_skew_cap() {
        let claims = claims();
        let proof = signed(&claims, ISSUER_SEED);
        let key = public_key(ISSUER_SEED);
        let before_issue = claims.issued_at - 30;

        assert_eq!(
            verify(&proof, Some(&key), before_issue),
            None,
            "no skew by default"
        );

        let generous = Ed25519Origin::with_max_clock_skew(60);
        assert_eq!(generous.max_clock_skew_secs(), 60);
        assert_eq!(
            generous.verify_origin(&proof, Some(&key), before_issue),
            Some(claims)
        );
        assert_eq!(
            Ed25519Origin::with_max_clock_skew(10).verify_origin(&proof, Some(&key), before_issue),
            None,
            "a skew smaller than the gap is not enough"
        );

        assert_eq!(
            Ed25519Origin::with_max_clock_skew(-5).max_clock_skew_secs(),
            0
        );
        assert_eq!(
            Ed25519Origin::with_max_clock_skew(i64::MAX).max_clock_skew_secs(),
            MAX_CLOCK_SKEW_SECS,
            "the cap cannot be widened by asking"
        );
    }

    #[test]
    fn malformed_signatures_are_rejected() {
        let key = public_key(ISSUER_SEED);

        let mut short = signed(&claims(), ISSUER_SEED);
        short.signature.pop();
        assert_eq!(short.signature.len(), SIGNATURE_BYTES - 1);
        assert_eq!(verify(&short, Some(&key), NOW), None);

        let mut long = signed(&claims(), ISSUER_SEED);
        long.signature.push(0);
        assert_eq!(verify(&long, Some(&key), NOW), None);

        let mut empty = signed(&claims(), ISSUER_SEED);
        empty.signature.clear();
        assert_eq!(verify(&empty, Some(&key), NOW), None);

        let mut garbage = signed(&claims(), ISSUER_SEED);
        garbage.signature = vec![0xab; SIGNATURE_BYTES];
        assert_eq!(verify(&garbage, Some(&key), NOW), None);
    }

    #[test]
    fn malformed_claims_are_rejected_before_verification() {
        let proof = signed(&claims(), ISSUER_SEED);
        let key = public_key(ISSUER_SEED);

        // Each case is correctly signed, so only the shape check can refuse it.
        let refuse = |field: &str, mutate: fn(&mut DeliveryClaims)| {
            let mut claims = claims();
            mutate(&mut claims);
            let signed_anyway = signed(&claims, ISSUER_SEED);
            assert!(
                !claims.shape_is_sound(),
                "{field}: the shape check must catch this"
            );
            assert_eq!(
                verify(&signed_anyway, Some(&key), NOW),
                None,
                "{field}: must be refused even when correctly signed"
            );
        };

        refuse("nil grant_id", |c| c.grant_id = Uuid::nil());
        refuse("nil issuer_id", |c| c.issuer_id = Uuid::nil());
        refuse("nil delivery_id", |c| c.delivery_id = Uuid::nil());
        refuse("empty delegate", |c| c.delegate = String::new());
        refuse("blank client", |c| c.client = "   ".to_string());
        refuse("empty recipient_session", |c| {
            c.recipient_session = String::new()
        });
        refuse("control character", |c| {
            c.delegate = "delegate\u{7}a".to_string()
        });
        refuse("oversized client", |c| {
            c.client = "c".repeat(MAX_IDENTIFIER_BYTES + 1)
        });
        refuse("zero issued_at", |c| c.issued_at = 0);
        refuse("zero expires_at", |c| c.expires_at = 0);
        refuse("empty life window", |c| c.expires_at = c.issued_at);

        // The size bound itself is inclusive.
        let mut boundary = claims();
        boundary.client = "c".repeat(MAX_IDENTIFIER_BYTES);
        let at_bound = signed(&boundary, ISSUER_SEED);
        assert_eq!(verify(&at_bound, Some(&key), NOW), Some(boundary));

        // Sanity: the shared fixture really is acceptable.
        assert_eq!(verify(&proof, Some(&key), NOW), Some(claims()));
    }

    #[test]
    fn unknown_origin_never_accepts_anything() {
        let claims = claims();
        let key = public_key(ISSUER_SEED);
        let proof = signed(&claims, ISSUER_SEED);
        let origin = UnknownOrigin;

        assert_eq!(origin.verify_origin(&proof, Some(&key), NOW), None);
        assert_eq!(origin.verify_origin(&proof, None, NOW), None);

        let unsigned = SignedDelivery {
            claims,
            signature: Vec::new(),
        };
        assert_eq!(origin.verify_origin(&unsigned, Some(&key), NOW), None);
    }

    #[test]
    fn wire_form_rejects_unknown_missing_and_extra_fields() {
        let proof = signed(&claims(), ISSUER_SEED);
        let json = serde_json::to_value(&proof).expect("receipt must serialize");

        let mut claims_object = json["claims"].as_object().expect("claims object").clone();
        claims_object.insert("escalate".to_string(), serde_json::Value::Bool(true));
        let mut with_extra_claim = json.clone();
        with_extra_claim["claims"] = serde_json::Value::Object(claims_object);
        assert!(
            serde_json::from_value::<SignedDelivery>(with_extra_claim).is_err(),
            "unknown claim fields must be refused"
        );

        let mut outer_object = json.as_object().expect("receipt object").clone();
        outer_object.insert("plaintext".to_string(), serde_json::Value::Null);
        assert!(
            serde_json::from_value::<SignedDelivery>(serde_json::Value::Object(outer_object))
                .is_err(),
            "unknown receipt fields must be refused"
        );

        let mut missing = json.clone();
        missing["claims"]
            .as_object_mut()
            .expect("claims object")
            .remove("action_sha256");
        assert!(
            serde_json::from_value::<SignedDelivery>(missing).is_err(),
            "every bound field is required"
        );

        let round_trip: SignedDelivery =
            serde_json::from_value(json).expect("the canonical wire form round-trips");
        assert_eq!(round_trip, proof);
    }
}
