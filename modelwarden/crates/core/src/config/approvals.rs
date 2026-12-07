use serde::{Deserialize, Serialize};
use std::{ffi::OsString, path::Path};

/// What the desktop approval cards can do right now, as one line for the
/// dashboard's "Desktop approval cards" setting. The proxy's notifier sets it;
/// it is display only and never gates an approval.
static DESKTOP_STATUS: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

pub fn set_desktop_status(status: impl Into<String>) {
    *DESKTOP_STATUS
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(status.into());
}

pub fn desktop_status() -> Option<String> {
    DESKTOP_STATUS
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

/// Desktop approval cards are unavailable in Docker, even if enabled in config.
/// Both the image marker and Docker's filesystem marker are authoritative.
pub fn is_docker_distribution() -> bool {
    is_docker_distribution_with(|name| std::env::var_os(name), Path::exists)
}

/// Probe injection keeps detection tests independent of the host environment
/// and filesystem, without mutating the process environment.
pub fn is_docker_distribution_with(
    env: impl FnOnce(&str) -> Option<OsString>,
    exists: impl FnOnce(&Path) -> bool,
) -> bool {
    env("MODELWARDEN_DISTRIBUTION").is_some_and(|value| value == "docker")
        || exists(Path::new("/.dockerenv"))
}

/// Approvals enforcement mode (moat-expansion Part II Waves 11-12).
///
/// - `off`   — `FinalAction::Ask` keeps the folded-removal behavior
///   byte-identically (no registry activity, no notices, no holds).
/// - `queue` — Asks are pushed to the decision queue; the client's tool call
///   is removed and the in-band notice URL acts as a receipt. A pre-approve
///   cache (consume-once) lets the next identical retry pass.
/// - `hold`  — streaming clients hold the finalized tool-call bytes both-sides
///   until an operator decision or `hold_ttl_secs` expiry; buffered/WS clients
///   auto-fall-back to queue (they can never hold — `process_response` is
///   atomic and flush-early is impossible).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalsMode {
    Off,
    Queue,
    #[default]
    Hold,
}

impl ApprovalsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Queue => "queue",
            Self::Hold => "hold",
        }
    }
}

/// What happens to a held/queued call when `hold_ttl_secs` elapses without an
/// operator decision. `deny` (default) fails closed; `allow` is a documented
/// convenience for personal installs and still records the expiry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpiryAction {
    #[default]
    Deny,
    Allow,
}

/// What the client sees while a call waits for a person (U10, owner
/// 2026-11-29: "why is it that i get no visible pop-up").
///
/// - `end_turn` (default): the held call ends the turn. The call is removed,
///   ModelWarden's own text says what was held, why, where to answer and when
///   it expires, and the response ends (`end_turn` / `stop`) when no other
///   call was sent. The client stops and its own "waiting for you" signal
///   fires. The card is queued, so an approval lets the same call through
///   once when the agent retries it. A reply typed in the chat approves
///   nothing.
/// - `continue`: the behaviour before U10, for unattended runs. `hold` parks
///   the stream until the decision; `queue` and buffered clients get a
///   receipt and the run goes on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldCall {
    #[default]
    EndTurn,
    Continue,
}

impl HeldCall {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EndTurn => "end_turn",
            Self::Continue => "continue",
        }
    }
}

/// Human-approval-flow configuration. The default shape is the
/// hold-with-execution-URL MVP for personal installs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApprovalsConfig {
    /// Enforcement mode (see [`ApprovalsMode`]).
    pub mode: ApprovalsMode,

    /// Seconds a hold/queue entry stays pending before the expiry action
    /// fires. Plan default 240s (operator-latency validated).
    pub hold_ttl_secs: u64,

    /// Terminal action on TTL expiry.
    pub expiry_action: ExpiryAction,

    /// Maximum simultaneous in-band holds. Excess concurrent Asks degrade to
    /// queue via a registry transfer that keeps the same token.
    pub max_concurrent_holds: usize,

    /// When true (personal installs), the in-band notice carries the loopback
    /// execution URL. Org mode (`false`) routes Asks to the central operator
    /// queue out-of-band; the notice becomes a receipt without an execution
    /// surface.
    pub developer_urls: bool,

    /// Desktop cards for waiting approvals, with Approve, Deny and Dismiss
    /// buttons. Enabled by default; requires a reachable desktop session and
    /// is always disabled in Docker, regardless of this setting.
    pub desktop_notifications: bool,

    /// Whether a call waiting for a person ends the client's turn (see
    /// [`HeldCall`]). `end_turn` by default.
    pub held_call: HeldCall,
}

impl Default for ApprovalsConfig {
    fn default() -> Self {
        Self {
            mode: ApprovalsMode::default(),
            hold_ttl_secs: 240,
            expiry_action: ExpiryAction::default(),
            max_concurrent_holds: 2,
            developer_urls: true,
            desktop_notifications: true,
            held_call: HeldCall::default(),
        }
    }
}

impl ApprovalsConfig {
    /// True when the config asks a call that gets a card to end the client's
    /// turn: the card is queued (never parks the stream) and its approval is
    /// taken by the retry. The proxy also needs a request it can bind the
    /// approval to (`HeldCallPlan`).
    pub fn ends_turn(&self) -> bool {
        self.mode != ApprovalsMode::Off && self.held_call == HeldCall::EndTurn
    }

    /// The inert shape used when a license token lacks `approval_flow`:
    /// behavior must match `mode=off` exactly (folded-removal, no notices).
    pub fn default_off() -> Self {
        Self {
            mode: ApprovalsMode::Off,
            ..Self::default()
        }
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.hold_ttl_secs == 0 {
            errors.push("approvals.hold_ttl_secs must be greater than 0".to_string());
        }
        if self.max_concurrent_holds == 0 {
            errors.push("approvals.max_concurrent_holds must be at least 1".to_string());
        }
        if self.max_concurrent_holds > 64 {
            errors.push(
                "approvals.max_concurrent_holds must not exceed 64 (operator-scale guard)"
                    .to_string(),
            );
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_detection_uses_fake_environment_and_filesystem_probes() {
        for (distribution, dockerenv, expected) in [
            (None, false, false),
            (None, true, true),
            (Some("docker"), false, true),
            (Some("docker"), true, true),
            (Some("native"), false, false),
            (Some("native"), true, true),
            (Some("Docker"), false, false),
            (Some(""), false, false),
        ] {
            let detected = is_docker_distribution_with(
                |name| {
                    assert_eq!(name, "MODELWARDEN_DISTRIBUTION");
                    distribution.map(OsString::from)
                },
                |path| {
                    assert_eq!(path, Path::new("/.dockerenv"));
                    dockerenv
                },
            );
            assert_eq!(
                detected, expected,
                "{distribution:?}, /.dockerenv={dockerenv}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_distribution_still_checks_the_docker_filesystem_marker() {
        use std::os::unix::ffi::OsStringExt;
        for dockerenv in [false, true] {
            assert_eq!(
                is_docker_distribution_with(
                    |_| Some(OsString::from_vec(vec![0xff])),
                    |_| dockerenv,
                ),
                dockerenv
            );
        }
    }

    #[test]
    fn default_is_hold_with_plan_defaults() {
        let config = ApprovalsConfig::default();
        assert_eq!(config.mode, ApprovalsMode::Hold);
        assert_eq!(config.hold_ttl_secs, 240);
        assert_eq!(config.expiry_action, ExpiryAction::Deny);
        assert_eq!(config.max_concurrent_holds, 2);
        assert!(config.developer_urls);
        assert!(config.desktop_notifications);
        assert_eq!(config.held_call, HeldCall::EndTurn);
        assert!(config.validate().is_empty());
    }

    #[test]
    fn held_call_defaults_to_end_turn_and_reads_continue() {
        let old: ApprovalsConfig = serde_json::from_str(r#"{"mode": "hold"}"#).unwrap();
        assert_eq!(old.held_call, HeldCall::EndTurn);
        assert!(old.ends_turn());
        let unattended: ApprovalsConfig =
            serde_json::from_str(r#"{"mode": "hold", "held_call": "continue"}"#).unwrap();
        assert_eq!(unattended.held_call, HeldCall::Continue);
        assert!(!unattended.ends_turn());
        let queue: ApprovalsConfig =
            serde_json::from_str(r#"{"mode": "queue", "held_call": "end_turn"}"#).unwrap();
        assert!(queue.ends_turn());
        let off: ApprovalsConfig = serde_json::from_str(r#"{"mode": "off"}"#).unwrap();
        assert!(!off.ends_turn(), "off never ends a turn: no card exists");
        assert!(serde_json::from_str::<ApprovalsConfig>(r#"{"held_call": "wait"}"#).is_err());
        let back: ApprovalsConfig =
            serde_json::from_str(&serde_json::to_string(&ApprovalsConfig::default()).unwrap())
                .unwrap();
        assert_eq!(back.held_call, HeldCall::EndTurn);
    }

    #[test]
    fn existing_configs_without_the_field_get_desktop_notifications() {
        let config: ApprovalsConfig = serde_json::from_str(r#"{"mode": "hold"}"#).unwrap();
        assert!(config.desktop_notifications);
        let off: ApprovalsConfig =
            serde_json::from_str(r#"{"desktop_notifications": false}"#).unwrap();
        assert!(!off.desktop_notifications);
    }

    #[test]
    fn empty_json_uses_all_defaults() {
        let config: ApprovalsConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(config, ApprovalsConfig::default());
    }

    #[test]
    fn deserializes_snake_case_modes() {
        let config: ApprovalsConfig =
            serde_json::from_str(r#"{"mode": "queue", "expiry_action": "allow"}"#).unwrap();
        assert_eq!(config.mode, ApprovalsMode::Queue);
        assert_eq!(config.expiry_action, ExpiryAction::Allow);
    }

    #[test]
    fn roundtrip_preserves_values() {
        let original = ApprovalsConfig {
            mode: ApprovalsMode::Off,
            hold_ttl_secs: 60,
            expiry_action: ExpiryAction::Allow,
            max_concurrent_holds: 5,
            developer_urls: false,
            desktop_notifications: false,
            held_call: HeldCall::Continue,
        };
        let serialized = serde_json::to_string(&original).unwrap();
        let deserialized: ApprovalsConfig = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized, original);
    }

    #[test]
    fn validate_rejects_zero_ttl_and_zero_concurrency() {
        let config = ApprovalsConfig {
            hold_ttl_secs: 0,
            max_concurrent_holds: 0,
            ..ApprovalsConfig::default()
        };
        let errors = config.validate();
        assert_eq!(errors.len(), 2, "{errors:?}");
    }

    #[test]
    fn validate_rejects_oversized_concurrency() {
        let config = ApprovalsConfig {
            max_concurrent_holds: 65,
            ..ApprovalsConfig::default()
        };
        let errors = config.validate();
        assert!(errors.iter().any(|e| e.contains("max_concurrent_holds")));
    }
}
