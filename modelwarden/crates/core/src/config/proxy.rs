use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use super::defaults::*;

/// Operator-owned guide state, independent of runtime protection and traffic.
/// Omitted state preserves the Home view of existing installations.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DashboardOnboardingConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardConfig {
    #[serde(default = "default_dashboard_host")]
    pub host: String,
    #[serde(default = "default_dashboard_port")]
    pub port: u16,
    #[serde(default)]
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication: Option<crate::credentials::DashboardAuthenticationConfig>,
    #[serde(default)]
    pub config_file_path: Option<PathBuf>,
    #[serde(default)]
    pub interaction_log: Option<String>,
    #[serde(default)]
    pub onboarding: DashboardOnboardingConfig,
    /// Dashboard actions that ask for the dashboard password again just
    /// before they run, even in a signed-in session (Config → Advanced →
    /// Password re-entry). Stable ids such as `kill_switch`; the dashboard
    /// ignores an unknown id with a warning, never treating it as everything.
    /// Empty (the default) changes nothing and is not written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub step_up_actions: Vec<String>,
}

impl Default for DashboardConfig {
    fn default() -> Self {
        Self {
            host: default_dashboard_host(),
            port: default_dashboard_port(),
            password: String::new(),
            authentication: None,
            config_file_path: None,
            interaction_log: None,
            onboarding: DashboardOnboardingConfig::default(),
            step_up_actions: Vec::new(),
        }
    }
}

pub fn default_model_discovery_interval_secs() -> u64 {
    60
}

pub fn default_drop_historical_image_fallback() -> bool {
    true
}

pub fn default_infer_legacy_reasoning_efforts() -> bool {
    false
}

/// I042.2: days before a learned effort-level profile is stale.
pub fn default_learned_thinking_max_age_days() -> u32 {
    30
}

/// C5: persist provider-reported facts across restarts (default on).
pub fn default_persist_discovered_facts() -> bool {
    true
}

/// I042.3: the scheduled models.dev refresh accepts 0 (off) or an interval in
/// this range, in hours.
pub const MODELS_DEV_REFRESH_HOURS_MIN: u32 = 6;
pub const MODELS_DEV_REFRESH_HOURS_MAX: u32 = 720;

/// The catalog outranks a guess by default: a real catalog beats the
/// curated seed table and the inferred levels.
pub fn default_catalog_over_guess() -> bool {
    true
}

/// The catalog may feed the request-time context gate by default.
pub fn default_models_dev_context_gate() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    #[serde(default = "default_proxy_host")]
    pub host: String,
    #[serde(default = "default_proxy_port")]
    pub port: u16,
    #[serde(default)]
    pub tls: ProxyTlsConfig,
    #[serde(default)]
    pub insecure_allow_remote_http: bool,
    /// When `true` (the default), historical (non-latest) images are auto-dropped so
    /// text-only providers can still answer after an image-capable fallback fails.
    /// Set to `false` for strict behavior: the original body is forwarded unchanged.
    #[serde(default = "default_drop_historical_image_fallback")]
    pub drop_historical_image_fallback: bool,
    #[serde(default = "default_model_discovery_interval_secs")]
    pub model_discovery_interval_secs: u64,
    /// An opt-in guess for a model that reports reasoning support only as a
    /// bare flag (a legacy `/v1/models` boolean such as `reasoning_effort:
    /// true`, or Ollama's `thinking` capability) and names no effort levels.
    /// `false` (the default since the) advertises
    /// reasoning support with exactly one choice, `default` — the model's own
    /// default. `true` infers the standard `low`/`medium`/`high`/`none` levels
    /// with `medium` as the default, which is a guess about a provider that
    /// named nothing. Efforts a provider actually declares are never affected
    /// by this setting.
    #[serde(default = "default_infer_legacy_reasoning_efforts")]
    pub infer_legacy_reasoning_efforts: bool,
    /// Days a learned effort-level profile (from a provider naming its
    /// accepted levels) outranks the curated seed. After that it is
    /// stale and the seed is tried again; 0 never expires. At most 3650.
    #[serde(default = "default_learned_thinking_max_age_days")]
    pub learned_thinking_max_age_days: u32,
    /// Persist provider-reported facts (thinking levels, context/output
    /// limits, capabilities) beside the config and seed discovery from them
    /// at startup, so a restart does not lose them until the next probe.
    /// A live probe and an operator override still win. Default on.
    #[serde(default = "default_persist_discovered_facts")]
    pub persist_discovered_facts: bool,
    /// Hours between scheduled re-imports of the models.dev catalog.
    /// 0 (the default) is off: the catalog changes only through the manual
    /// import. Otherwise 6 to 720; a refresh runs only once the loaded catalog
    /// is older than this, so a restart does not import again.
    #[serde(default)]
    pub models_dev_refresh_hours: u32,
    /// Use the models.dev catalog's effort levels for a client model that no
    /// other source covers. Off by default. The catalog resolves by
    /// the same rounding rule as every other source (`thinking_rounding`), so
    /// it can also raise a request when the model lists nothing nearer.
    ///
    /// Back-compat: the old boolean `models_dev_effort_mapping: true` loads as
    /// [`crate::models_dev::ModelsDevLevels::OpenAi`] and `false` as `Off`.
    #[serde(default, alias = "models_dev_effort_mapping")]
    pub models_dev_levels: crate::models_dev::ModelsDevLevels,
    /// Whether the models.dev catalog outranks the curated seed table and the
    /// inferred levels. `true` (the default) makes a real catalog beat a
    /// guess; the operator's declaration, the learned levels and the
    /// provider's own report outrank the catalog either way.
    #[serde(default = "default_catalog_over_guess")]
    pub catalog_over_guess: bool,
    /// Whether the models.dev catalog may feed the request-time context gate
    /// when no provider report exists. On by default: the catalog's
    /// context window is the last resort before a request is admitted
    /// ungated.
    #[serde(default = "default_models_dev_context_gate")]
    pub models_dev_context_gate: bool,
    /// How a thinking level the model does not support is mapped onto one it
    /// does. `nearest` (the default) picks the closest canonical rank and
    /// sends `medium` on `off`/`low`/`max` as `low`; `ceiling` is the
    /// pre-2026-10-20 rule (round up, else the highest below) and exists as a
    /// rollback. Every source rounds by this one rule, the models.dev catalog
    /// included (, which supersedes I042.4's
    /// "the catalog never raises an effort").
    #[serde(default)]
    pub thinking_rounding: crate::thinking::RoundingMode,
    /// Which level wins when two supported levels are equally near the one the
    /// client asked for: `up` (the default; `medium` on `low`+`high` sends
    /// `high`) or `down`.
    #[serde(default)]
    pub thinking_rounding_tie: crate::thinking::RoundingTie,
    /// Send a thinking budget or an Anthropic `output_config.effort` on the
    /// wire. Off by default: the budget and effort
    /// rules come from provider documentation, so no budget or Messages effort
    /// is sent until each format has one recorded real call behind it. When
    /// off, a level bridged to Anthropic Messages or native Gemini is dropped
    /// exactly as before.
    #[serde(default)]
    pub native_thinking_budgets: bool,
    /// What a failover route presents to clients when its bindings support
    /// different levels. `user_vocabulary` (the
    /// default) offers the six canonical levels and lets each binding round the
    /// chosen one to its own levels; `intersection` offers only the levels every
    /// binding supports. A route whose bindings report no levels at all still
    /// offers just `default`.
    #[serde(default)]
    pub thinking_vocabulary: crate::thinking::ThinkingVocabulary,
    /// Local client discovery file for host plugins (for example the Claude
    /// Code hook plugin). Omitted means enabled beside the active config.
    #[serde(default, skip_serializing_if = "ClientDiscoveryConfig::is_default")]
    pub client_discovery: ClientDiscoveryConfig,
    /// Session-mode extras beside the ledger:
    /// the typed local Offline note that a Claude Code session may use while
    /// ModelWarden itself is unreachable. Off by default.
    #[serde(default)]
    pub session_modes: SessionModesConfig,
}

/// Local Offline while ModelWarden is down (, Verifier
/// The server derives whether it may be on and publishes that as the policy's
/// `offline_when_unreachable`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionModesConfig {
    /// The operator opt-in. The feature stays off unless this, self-protection
    /// with a Block action, a protected note folder and signing all hold on a
    /// non-Windows host.
    #[serde(default)]
    pub offline_when_unreachable: bool,
}

/// Owner-only file that tells local client plugins where this proxy listens
/// and where its client key lives. It never grants access by itself: it holds
/// a key only when the operator configuration already stores that key inline.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientDiscoveryConfig {
    #[serde(default = "default_client_discovery_enabled")]
    pub enabled: bool,
    /// Explicit file path. Omitted means `client.json` beside the config file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
}

fn default_client_discovery_enabled() -> bool {
    true
}

impl Default for ClientDiscoveryConfig {
    fn default() -> Self {
        Self {
            enabled: default_client_discovery_enabled(),
            path: None,
        }
    }
}

impl ClientDiscoveryConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            host: default_proxy_host(),
            port: default_proxy_port(),
            tls: ProxyTlsConfig::default(),
            insecure_allow_remote_http: false,
            drop_historical_image_fallback: true,
            model_discovery_interval_secs: default_model_discovery_interval_secs(),
            infer_legacy_reasoning_efforts: default_infer_legacy_reasoning_efforts(),
            learned_thinking_max_age_days: default_learned_thinking_max_age_days(),
            persist_discovered_facts: default_persist_discovered_facts(),
            models_dev_refresh_hours: 0,
            models_dev_levels: crate::models_dev::ModelsDevLevels::default(),
            catalog_over_guess: default_catalog_over_guess(),
            models_dev_context_gate: default_models_dev_context_gate(),
            thinking_rounding: crate::thinking::RoundingMode::default(),
            thinking_rounding_tie: crate::thinking::RoundingTie::default(),
            thinking_vocabulary: crate::thinking::ThinkingVocabulary::default(),
            native_thinking_budgets: false,
            client_discovery: ClientDiscoveryConfig::default(),
            session_modes: SessionModesConfig::default(),
        }
    }
}

impl ProxyConfig {
    /// The rounding policy this proxy configuration asks for, snapshotted onto
    /// each resolved binding for the forward path.
    pub fn rounding_policy(&self) -> crate::thinking::RoundingPolicy {
        crate::thinking::RoundingPolicy {
            mode: self.thinking_rounding,
            tie: self.thinking_rounding_tie,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ProxyConfig;

    /// Nearest rounding with upward
    /// ties is the default; `ceiling`/`down` are explicit opt-ins.
    #[test]
    fn thinking_rounding_defaults_to_nearest_up_and_round_trips() {
        use crate::thinking::{RoundingMode, RoundingTie};

        let omitted: ProxyConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(omitted.thinking_rounding, RoundingMode::Nearest);
        assert_eq!(omitted.thinking_rounding_tie, RoundingTie::Up);

        let defaults = ProxyConfig::default();
        assert_eq!(defaults.thinking_rounding, RoundingMode::Nearest);
        assert_eq!(defaults.thinking_rounding_tie, RoundingTie::Up);
        assert_eq!(
            defaults.rounding_policy(),
            crate::thinking::RoundingPolicy::NEAREST
        );

        let legacy: ProxyConfig = serde_json::from_str(
            r#"{"thinking_rounding": "ceiling", "thinking_rounding_tie": "down"}"#,
        )
        .unwrap();
        assert_eq!(legacy.thinking_rounding, RoundingMode::Ceiling);
        assert_eq!(legacy.thinking_rounding_tie, RoundingTie::Down);
        assert!(!legacy.rounding_policy().is_default());

        let serialized = serde_json::to_string(&legacy).unwrap();
        let round_tripped: ProxyConfig = serde_json::from_str(&serialized).unwrap();
        assert_eq!(round_tripped.rounding_policy(), legacy.rounding_policy());
        assert!(serialized.contains(r#""thinking_rounding":"ceiling""#));
    }

    /// A failover route presents the user
    /// vocabulary by default; the intersection is the opt-in.
    /// C7: budgets and Messages effort stay off
    /// until each format has one recorded real call behind it.
    #[test]
    fn native_thinking_budgets_defaults_off_and_round_trips() {
        let omitted: ProxyConfig = serde_json::from_str("{}").unwrap();
        assert!(!omitted.native_thinking_budgets);
        assert!(!ProxyConfig::default().native_thinking_budgets);
        let saved = serde_json::to_value(&omitted).unwrap();
        assert_eq!(saved["native_thinking_budgets"], false);

        let on: ProxyConfig = serde_json::from_str(r#"{"native_thinking_budgets": true}"#).unwrap();
        assert!(on.native_thinking_budgets);
        let serialized = serde_json::to_string(&on).unwrap();
        let round_tripped: ProxyConfig = serde_json::from_str(&serialized).unwrap();
        assert!(round_tripped.native_thinking_budgets);
        assert!(
            serde_json::from_str::<ProxyConfig>(r#"{"native_thinking_budgets": "yes"}"#).is_err()
        );
    }

    #[test]
    fn thinking_vocabulary_defaults_to_user_vocabulary_and_round_trips() {
        use crate::thinking::ThinkingVocabulary;

        let omitted: ProxyConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(
            omitted.thinking_vocabulary,
            ThinkingVocabulary::UserVocabulary
        );
        assert!(omitted.thinking_vocabulary.presents_user_vocabulary());

        let legacy: ProxyConfig =
            serde_json::from_str(r#"{"thinking_vocabulary": "intersection"}"#).unwrap();
        assert_eq!(legacy.thinking_vocabulary, ThinkingVocabulary::Intersection);
        assert!(!legacy.thinking_vocabulary.presents_user_vocabulary());

        let serialized = serde_json::to_string(&legacy).unwrap();
        assert!(serialized.contains(r#""thinking_vocabulary":"intersection""#));
        let round_tripped: ProxyConfig = serde_json::from_str(&serialized).unwrap();
        assert_eq!(
            round_tripped.thinking_vocabulary,
            ThinkingVocabulary::Intersection
        );

        assert_eq!(
            ThinkingVocabulary::UserVocabulary.as_str(),
            "user_vocabulary"
        );
        assert!(
            serde_json::from_str::<ProxyConfig>(r#"{"thinking_vocabulary": "union"}"#).is_err(),
            "unknown values are rejected"
        );
    }

    #[test]
    fn thinking_rounding_rejects_unknown_values() {
        for bad in [
            r#"{"thinking_rounding": "highest"}"#,
            r#"{"thinking_rounding_tie": "middle"}"#,
        ] {
            assert!(
                serde_json::from_str::<ProxyConfig>(bad).is_err(),
                "{bad} must be rejected"
            );
        }
    }

    #[test]
    fn default_is_auto_drop_true() {
        let omitted_key: ProxyConfig = serde_json::from_str("{}").unwrap();
        assert!(omitted_key.drop_historical_image_fallback);
        assert!(ProxyConfig::default().drop_historical_image_fallback);

        let explicit_false: ProxyConfig =
            serde_json::from_str(r#"{"drop_historical_image_fallback": false}"#).unwrap();
        assert!(!explicit_false.drop_historical_image_fallback);
    }

    #[test]
    fn drop_historical_image_fallback_explicit_true_round_trips() {
        let config: ProxyConfig =
            serde_json::from_str(r#"{"drop_historical_image_fallback": true}"#).unwrap();
        assert!(config.drop_historical_image_fallback);

        let serialized = serde_json::to_string(&config).unwrap();
        let round_tripped: ProxyConfig = serde_json::from_str(&serialized).unwrap();
        assert!(round_tripped.drop_historical_image_fallback);

        let strict: ProxyConfig =
            serde_json::from_str(r#"{"drop_historical_image_fallback": false}"#).unwrap();
        let serialized = serde_json::to_string(&strict).unwrap();
        let round_tripped: ProxyConfig = serde_json::from_str(&serialized).unwrap();
        assert!(!round_tripped.drop_historical_image_fallback);
    }

    #[test]
    fn drop_historical_image_fallback_rejects_non_boolean_values() {
        let error =
            serde_json::from_str::<ProxyConfig>(r#"{"drop_historical_image_fallback": "yes"}"#)
                .unwrap_err();

        assert!(error.to_string().contains("invalid type"));
    }

    /// No levels from the provider or
    /// models.dev means the "default" choice only, so the inferred guess is
    /// opt-in.
    #[test]
    fn infer_legacy_reasoning_efforts_defaults_off_and_round_trips() {
        let omitted: ProxyConfig = serde_json::from_str("{}").unwrap();
        assert!(!omitted.infer_legacy_reasoning_efforts);
        assert!(!ProxyConfig::default().infer_legacy_reasoning_efforts);
        let saved = serde_json::to_value(&omitted).unwrap();
        assert_eq!(saved["infer_legacy_reasoning_efforts"], false);

        let on: ProxyConfig =
            serde_json::from_str(r#"{"infer_legacy_reasoning_efforts": true}"#).unwrap();
        assert!(on.infer_legacy_reasoning_efforts);
        let serialized = serde_json::to_string(&on).unwrap();
        let round_tripped: ProxyConfig = serde_json::from_str(&serialized).unwrap();
        assert!(round_tripped.infer_legacy_reasoning_efforts);

        let error =
            serde_json::from_str::<ProxyConfig>(r#"{"infer_legacy_reasoning_efforts": "no"}"#)
                .unwrap_err();
        assert!(error.to_string().contains("invalid type"));
    }

    #[test]
    fn client_discovery_defaults_on_and_stays_out_of_saved_config() {
        let omitted: ProxyConfig = serde_json::from_str("{}").unwrap();
        assert!(omitted.client_discovery.enabled);
        assert!(omitted.client_discovery.path.is_none());
        let saved = serde_json::to_value(&omitted).unwrap();
        assert!(saved.get("client_discovery").is_none());

        let custom: ProxyConfig = serde_json::from_str(
            r#"{"client_discovery":{"enabled":false,"path":"/run/mw/client.json"}}"#,
        )
        .unwrap();
        assert!(!custom.client_discovery.enabled);
        let saved = serde_json::to_value(&custom).unwrap();
        assert_eq!(saved["client_discovery"]["enabled"], false);
        assert_eq!(saved["client_discovery"]["path"], "/run/mw/client.json");

        assert!(
            serde_json::from_str::<ProxyConfig>(r#"{"client_discovery":{"enable":false}}"#)
                .is_err()
        );
    }

    /// Offline while ModelWarden is down is an operator opt-in (Coordinator
    /// Off by default and left out of a saved default config.
    #[test]
    fn offline_when_unreachable_defaults_off_and_round_trips() {
        let omitted: ProxyConfig = serde_json::from_str("{}").unwrap();
        assert!(!omitted.session_modes.offline_when_unreachable);
        assert!(
            !ProxyConfig::default()
                .session_modes
                .offline_when_unreachable
        );
        let saved = serde_json::to_value(&omitted).unwrap();
        assert_eq!(saved["session_modes"]["offline_when_unreachable"], false);

        let on: ProxyConfig =
            serde_json::from_str(r#"{"session_modes":{"offline_when_unreachable":true}}"#).unwrap();
        assert!(on.session_modes.offline_when_unreachable);
        let saved = serde_json::to_value(&on).unwrap();
        assert_eq!(saved["session_modes"]["offline_when_unreachable"], true);

        assert!(
            serde_json::from_str::<ProxyConfig>(
                r#"{"session_modes":{"offline_when_unreachable":true,"extra":1}}"#
            )
            .is_err(),
            "an unknown session_modes field is refused"
        );
    }
}

fn default_post_quantum_key_exchange() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyTlsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub cert_path: String,
    #[serde(default)]
    pub key_path: String,
    /// Prefer FIPS 203 hybrid `X25519MLKEM768` TLS 1.3 key exchange (with
    /// automatic classical fallback) across inbound HTTPS and outbound
    /// provider connections. Defaults to `true`. Setting `false` drops back
    /// to classical ECDHE only (reducing transport security against
    /// harvest-now-decrypt-later attacks) for compatibility with strict
    /// corporate middleboxes that reject hybrid post-quantum ClientHellos.
    #[serde(default = "default_post_quantum_key_exchange")]
    pub post_quantum_key_exchange: bool,
}

impl Default for ProxyTlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cert_path: String::new(),
            key_path: String::new(),
            post_quantum_key_exchange: true,
        }
    }
}
