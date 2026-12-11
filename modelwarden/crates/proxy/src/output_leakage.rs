//! Bounded, detection-only verification-token primitives.
//! Tokens and output tails must never be serialized or written to diagnostics.
//! Request/response integration is separate from this dependency module.
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::Arc;

use hmac::{Hmac, Mac};
use mw_core::config::output_leakage::OutputLeakageConfig;
use mw_core::types::{AuditEvent, ProviderEntry, ProviderFormat};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::forward::upstream_request_model;

pub mod delivery;
#[cfg(test)]
mod delivery_tests;
mod protocol;
pub(crate) mod runtime;
pub use protocol::{Injection, inject_verification_token, place_verification_token};

const MAX_TEXT_CHANNELS: usize = 128;
type TextChannel = (u64, u64);

/// Derives each session's verification token from a private key, so a session
/// keeps one token for the detector's lifetime: its system text stays byte
/// identical across turns and provider prompt caches keep hitting (a fresh
/// token per request changed the prompt on every turn, review #4580). Nothing
/// is stored per session, so nothing grows and no eviction can mint a new
/// token mid-session. A detector-setting change or restart builds a new
/// detector with a new key, which is the reset the settings describe.
pub struct OutputLeakageDetector {
    config: OutputLeakageConfig,
    key: [u8; 32],
}

impl fmt::Debug for OutputLeakageDetector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OutputLeakageDetector([private token key])")
    }
}

impl OutputLeakageDetector {
    pub fn new(config: &OutputLeakageConfig) -> Result<Self, Vec<String>> {
        config.validate()?;
        // Two v4 UUIDs: 244 bits from the OS generator.
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        key[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        Ok(Self {
            config: config.clone(),
            key,
        })
    }

    /// The session's token: `<prefix>_<HMAC-SHA256(key, session) as 32 hex>_
    /// <first two bytes of SHA-256(session) as hex>`, unpredictable without
    /// the key, the same shape and length as before.
    fn session_token(&self, session_id: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key)
            .expect("HMAC-SHA256 accepts a key of any length");
        mac.update(session_id.as_bytes());
        let digest = mac.finalize().into_bytes();
        let session = Sha256::digest(session_id.as_bytes());
        let mut derived = String::with_capacity(32);
        for byte in &digest[..16] {
            derived.push_str(&format!("{byte:02x}"));
        }
        format!(
            "{}_{}_{:02x}{:02x}",
            self.config.token_prefix, derived, session[0], session[1]
        )
    }

    /// Called once before dispatch; retries reuse the mutated request. A
    /// forged prefix marker in client content cannot suppress actual injection,
    /// and a request that already carries this session's exact marker (a
    /// client that saw the stable token) is still scanned.
    pub fn prepare_request(
        &mut self,
        session_id: &str,
        format: &ProviderFormat,
        body: &mut Value,
    ) -> Option<OutputLeakageScan> {
        if !self.config.enabled {
            return None;
        }
        let token: Arc<str> = Arc::from(self.session_token(session_id));
        match place_verification_token(format, body, &token) {
            Injection::Added | Injection::AlreadyPresent => Some(self.scan(token)),
            Injection::Unsupported => None,
        }
    }

    fn scan(&self, token: Arc<str>) -> OutputLeakageScan {
        let marker = format!("{}_", self.config.token_prefix).into_bytes();
        let token_len = marker.len() + 32 + 1 + 4;
        OutputLeakageScan {
            known: HashSet::from([token]),
            marker,
            token_len,
            tails: BTreeMap::new(),
            channel_lru: BTreeMap::new(),
            lru_seq: 0,
            detected: false,
            event_taken: false,
            incomplete: false,
        }
    }
}

/// One response's bounded matching state. The token prefix is public config;
/// the generated value, session hash and captured output tails are private.
pub struct OutputLeakageScan {
    known: HashSet<Arc<str>>,
    marker: Vec<u8>,
    token_len: usize,
    tails: BTreeMap<TextChannel, Vec<u8>>,
    channel_lru: BTreeMap<TextChannel, u64>,
    lru_seq: u64,
    detected: bool,
    event_taken: bool,
    incomplete: bool,
}

/// Real request/upstream identity supplied by the eventual response adapter.
/// It never accepts a token or a claimed provider label from the response.
pub struct LeakageEventContext<'a> {
    pub session_id: &'a str,
    pub trace_id: Option<uuid::Uuid>,
    pub upstream: &'a ProviderEntry,
    /// Raw client model, before route alias resolution.
    pub route_model: &'a str,
}

impl fmt::Debug for OutputLeakageScan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OutputLeakageScan([private matching state])")
    }
}

impl OutputLeakageScan {
    /// Build the existing audit schema exactly once after a detection. The
    /// adapter owns persistence and admitted logging preferences; this method
    /// does not create operational Errors or fabricate a trace for Free mode.
    pub fn take_audit_event(
        &mut self,
        context: LeakageEventContext<'_>,
        latency_ms: u64,
    ) -> Option<AuditEvent> {
        if !self.detected || self.event_taken {
            return None;
        }
        self.event_taken = true;
        let token_prefix = String::from_utf8_lossy(&self.marker[..self.marker.len() - 1]);
        let endpoint_origin = reqwest::Url::parse(&context.upstream.endpoint)
            .ok()
            .filter(|url| matches!(url.scheme(), "http" | "https"))
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_default();
        let upstream_model = upstream_request_model(context.upstream, context.route_model);
        Some(AuditEvent {
            allocation_id: None,
            allocation_displaced_flag_reason: None,
            allocation_observation_status: None,
            timestamp: chrono::Utc::now().to_rfc3339(),
            event_id: uuid::Uuid::new_v4(),
            session_id: context.session_id.into(),
            trace_id: context.trace_id.filter(|id| !id.is_nil()),
            provider: "modelwarden".into(),
            model: upstream_model.into(),
            tool_name: "__leakage_detection__".into(),
            tool_args_redacted: serde_json::json!({"token_prefix":token_prefix, "scan_incomplete":self.incomplete}),
            heuristic_result: "leakage_detected".into(),
            final_action: "Allow".into(),
            risk_level: "medium".into(),
            latency_ms,
            wire_format: context.upstream.format.as_wire_format().into(),
            upstream_provider_name: context.upstream.name.clone(),
            upstream_provider_endpoint: endpoint_origin,
            upstream_model: upstream_model.into(),
            route_model: context.route_model.into(),
            decision_source: "leakage_detector".into(),
            judge_skip_reason: Some("leakage_detector".into()),
            ..Default::default()
        })
    }

    pub fn was_detected(&self) -> bool {
        self.detected
    }
    pub fn coverage_incomplete(&self) -> bool {
        self.incomplete
    }

    /// True exactly once per response, even if the token appears again in a
    /// terminal snapshot or another content channel. No response bytes change.
    pub fn observe_delta(&mut self, channel: TextChannel, text: &str) -> bool {
        if self.detected || self.known.is_empty() {
            return false;
        }
        if self.contains_known(text.as_bytes()) {
            self.detected = true;
            self.tails.clear();
            self.channel_lru.clear();
            return true;
        }
        // BUG-014-06: When exceeding MAX_TEXT_CHANNELS, record `incomplete = true`
        // AND evict the least-recently-used channel instead of silently dropping
        // cross-chunk tail tracking on newly active channels.
        if !self.tails.contains_key(&channel) && self.tails.len() >= MAX_TEXT_CHANNELS {
            self.incomplete = true;
            if let Some(evict) = self
                .channel_lru
                .iter()
                .min_by_key(|(_, seq)| **seq)
                .map(|(ch, _)| *ch)
            {
                self.tails.remove(&evict);
                self.channel_lru.remove(&evict);
            }
        }
        let bytes = text.as_bytes();
        let keep = self.token_len - 1;
        let tail = self.tails.entry(channel).or_default();
        // Reuse the channel's bounded tail buffer in place instead of cloning
        // it per delta; the rest of any large delta was already scanned above.
        let boundary_hit = if bytes.len() < keep {
            tail.extend_from_slice(bytes);
            if Self::contains_known_bytes(&self.known, &self.marker, self.token_len, tail) {
                true
            } else {
                if tail.len() > keep {
                    tail.drain(..tail.len() - keep);
                }
                false
            }
        } else {
            let hit = if tail.is_empty() {
                false
            } else {
                let prefix_len = bytes.len().min(self.token_len);
                tail.extend_from_slice(&bytes[..prefix_len]);
                Self::contains_known_bytes(&self.known, &self.marker, self.token_len, tail)
            };
            if hit {
                true
            } else {
                tail.clear();
                tail.extend_from_slice(&bytes[bytes.len() - keep..]);
                false
            }
        };
        if boundary_hit {
            self.detected = true;
            self.tails.clear();
            self.channel_lru.clear();
            return true;
        }
        self.lru_seq = self.lru_seq.wrapping_add(1);
        self.channel_lru.insert(channel, self.lru_seq);
        false
    }

    /// A complete text snapshot must not be concatenated with prior deltas or
    /// with a different choice/block. Byte tails need not begin at UTF-8 boundaries.
    pub fn observe_snapshot(&mut self, channel: TextChannel, text: &str) -> bool {
        self.tails.remove(&channel);
        self.channel_lru.remove(&channel);
        if !self.detected && self.contains_known(text.as_bytes()) {
            self.detected = true;
            self.tails.clear();
            self.channel_lru.clear();
            true
        } else {
            false
        }
    }

    fn contains_known(&self, bytes: &[u8]) -> bool {
        Self::contains_known_bytes(&self.known, &self.marker, self.token_len, bytes)
    }

    fn contains_known_bytes(
        known: &HashSet<Arc<str>>,
        marker: &[u8],
        token_len: usize,
        bytes: &[u8],
    ) -> bool {
        if bytes.len() < token_len {
            return false;
        }
        let Some(&first) = marker.first() else {
            return false;
        };
        let search_end = bytes.len() - token_len + 1;
        let mut pos = 0;
        while let Some(rel) = memchr::memchr(first, &bytes[pos..search_end]) {
            let start = pos + rel;
            if bytes[start..].starts_with(marker)
                && std::str::from_utf8(&bytes[start..start + token_len])
                    .is_ok_and(|candidate| known.contains(candidate))
            {
                return true;
            }
            pos = start + 1;
        }
        false
    }
}

#[cfg(test)]
mod runtime_tests;
#[cfg(test)]
mod tests;
