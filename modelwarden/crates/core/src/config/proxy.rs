use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use super::defaults::*;
use super::peer_cluster::PeerClusterConfig;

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
    /// The protected dashboard sign-in, in memory only (plan
    /// `dashboard-auth-store.md`). Serde never reads or writes it: the proxy
    /// keeps it in its own owner-protected store beside the configuration
    /// file (`crate::dashboard_auth_store`), so no configuration file or
    /// request body can set it. In-memory states (tests, a dashboard without
    /// the proxy) still read it here.
    #[serde(skip)]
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
    /// Extra `Host` names that may reach `/admin` besides the loopback names
    /// and the listener host (paid F2, release-downloads #20142/#20150):
    /// exact DNS names or IP literals, matched after dropping the port,
    /// lowercasing and stripping one trailing dot. No wildcards, ports, CIDR,
    /// brackets or non-ASCII; such an entry is refused at load. Empty (the
    /// default) is not written. Container setups fill it from `MW_TLS_SAN` or
    /// configured host environment overrides.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    /// Issue the `Secure` attribute on `mw_session` cookies even when the proxy
    /// listener itself speaks plain HTTP (for deployments behind a
    /// TLS-terminating reverse proxy; Antinomy #007 Bug #11). When
    /// `proxy.tls.enabled` is true, `Secure` is always enforced regardless of
    /// this flag.
    #[serde(default, skip_serializing_if = "is_false")]
    pub secure_cookies: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Why a `dashboard.allowed_hosts` entry is not an exact host name or IP
/// literal. The message never repeats the entry.
pub fn dashboard_allowed_host_error(entry: &str) -> Option<&'static str> {
    if entry.is_empty() {
        return Some("is empty");
    }
    if !entry.is_ascii() {
        return Some("is not ASCII (write an international name in punycode)");
    }
    if entry.contains('*') {
        return Some("is a wildcard; list each exact name");
    }
    if entry.contains('/') {
        return Some("is a network range; list each exact address");
    }
    if entry.starts_with('[') || entry.ends_with(']') {
        return Some("is bracketed; write an IPv6 address without brackets");
    }
    let candidate = entry.strip_suffix('.').unwrap_or(entry);
    if let Ok(address) = candidate.parse::<std::net::IpAddr>() {
        if address.is_unspecified() {
            // Not spelled out: the message never repeats the entry.
            return Some("is an unspecified (all-interfaces) address, which names no host");
        }
        return None;
    }
    if entry.contains(':') {
        return Some("has a port or is not a valid IP address; list the host only");
    }
    let name = candidate;
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            let label = label.as_bytes();
            !label.is_empty()
                && label.len() <= 63
                && label.first().is_some_and(u8::is_ascii_alphanumeric)
                && label.last().is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        });
    (!valid).then_some("is not a valid host name")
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
            allowed_hosts: Vec::new(),
            secure_cookies: false,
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

/// The catalog outranks a guess by default (S6): a real catalog beats the
/// curated seed table and the inferred levels.
pub fn default_catalog_over_guess() -> bool {
    true
}

/// The catalog may feed the request-time context gate by default (S11).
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
    /// Optional explicit outbound proxy URL (e.g. `http://proxy.corp.example:8080`).
    /// Omitted (`None`, the default) means ALL outbound connectors use `.no_proxy()`
    /// and never silently inherit ambient `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_proxy: Option<String>,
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
    /// `false` (the default since the owner decision of 2026-10-20) advertises
    /// reasoning support with exactly one choice, `default` — the model's own
    /// default. `true` infers the standard `low`/`medium`/`high`/`none` levels
    /// with `medium` as the default, which is a guess about a provider that
    /// named nothing. Efforts a provider actually declares are never affected
    /// by this setting.
    #[serde(default = "default_infer_legacy_reasoning_efforts")]
    pub infer_legacy_reasoning_efforts: bool,
    /// Days a learned effort-level profile (from a provider naming its
    /// accepted levels) outranks the curated seed (I042.2). After that it is
    /// stale and the seed is tried again; 0 never expires. At most 3650.
    #[serde(default = "default_learned_thinking_max_age_days")]
    pub learned_thinking_max_age_days: u32,
    /// Persist provider-reported facts (thinking levels, context/output
    /// limits, capabilities) beside the config and seed discovery from them
    /// at startup, so a restart does not lose them until the next probe.
    /// A live probe and an operator override still win. Default on.
    #[serde(default = "default_persist_discovered_facts")]
    pub persist_discovered_facts: bool,
    /// Hours between scheduled re-imports of the models.dev catalog (I042.3).
    /// 0 (the default) is off: the catalog changes only through the manual
    /// import. Otherwise 6 to 720; a refresh runs only once the loaded catalog
    /// is older than this, so a restart does not import again.
    #[serde(default)]
    pub models_dev_refresh_hours: u32,
    /// Use the models.dev catalog's effort levels for a client model that no
    /// other source covers (I042.4). Off by default. The catalog resolves by
    /// the same rounding rule as every other source (`thinking_rounding`), so
    /// it can also raise a request when the model lists nothing nearer.
    ///
    /// Back-compat: the old boolean `models_dev_effort_mapping: true` loads as
    /// [`crate::models_dev::ModelsDevLevels::OpenAi`] and `false` as `Off`.
    #[serde(default, alias = "models_dev_effort_mapping")]
    pub models_dev_levels: crate::models_dev::ModelsDevLevels,
    /// Whether the models.dev catalog outranks the curated seed table and the
    /// inferred levels (S6). `true` (the default) makes a real catalog beat a
    /// guess; the operator's declaration, the learned levels and the
    /// provider's own report outrank the catalog either way.
    #[serde(default = "default_catalog_over_guess")]
    pub catalog_over_guess: bool,
    /// Whether the models.dev catalog may feed the request-time context gate
    /// when no provider report exists (S11). On by default: the catalog's
    /// context window is the last resort before a request is admitted
    /// ungated.
    #[serde(default = "default_models_dev_context_gate")]
    pub models_dev_context_gate: bool,
    /// How a thinking level the model does not support is mapped onto one it
    /// does. `nearest` (the default) picks the closest canonical rank and
    /// sends `medium` on `off`/`low`/`max` as `low`; `ceiling` is the
    /// pre-2026-10-20 rule (round up, else the highest below) and exists as a
    /// rollback. Every source rounds by this one rule, the models.dev catalog
    /// included (owner decision 2026-10-20, which supersedes I042.4's
    /// "the catalog never raises an effort").
    #[serde(default)]
    pub thinking_rounding: crate::thinking::RoundingMode,
    /// Which level wins when two supported levels are equally near the one the
    /// client asked for: `up` (the default; `medium` on `low`+`high` sends
    /// `high`) or `down`.
    #[serde(default)]
    pub thinking_rounding_tie: crate::thinking::RoundingTie,
    /// Send a thinking budget or an Anthropic `output_config.effort` on the
    /// wire (owner decision 2026-10-21). Off by default: the budget and effort
    /// rules come from provider documentation, so no budget or Messages effort
    /// is sent until each format has one recorded real call behind it. When
    /// off, a level bridged to Anthropic Messages or native Gemini is dropped
    /// exactly as before.
    #[serde(default)]
    pub native_thinking_budgets: bool,
    /// Once the first eligible binding in a routing group fails, prefer
    /// healthy fallbacks that can send the exact requested thinking level.
    #[serde(default)]
    pub prefer_native_thinking_on_failover: bool,
    /// What a failover route presents to clients when its bindings support
    /// different levels (owner decision 2026-10-20, S8). `user_vocabulary` (the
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
    /// Multi-proxy peer cluster coordination and configurable config sync.
    #[serde(default, skip_serializing_if = "PeerClusterConfig::is_default")]
    pub peer_cluster: PeerClusterConfig,
    /// Opt-in: emit `X-ModelWarden-Estimated-Cost-Usd` header on successful LLM responses.
    /// Off by default so proxy headers remain minimal unless explicitly enabled.
    #[serde(default)]
    pub expose_cost_headers: bool,
    /// Session-mode extras beside the ledger (plan `session-modes.md` rev 4):
    /// the typed local Offline note that a Claude Code session may use while
    /// ModelWarden itself is unreachable. Off by default.
    #[serde(default)]
    pub session_modes: SessionModesConfig,
    /// Optional `proxy.virtual_context` override matching `modelwarden-binary`
    /// and portal documentation; falls back to top-level `virtual_context` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_context: Option<crate::config::VirtualContextConfig>,
}

/// Local Offline while ModelWarden is down (Coordinator #9004, Reviewer
/// #8530/#8620/#8702/#8983). Off by default: the server derives whether it may
/// be on and publishes that as the policy's `offline_when_unreachable`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionModesConfig {
    /// The operator opt-in. The feature stays off unless this, self-protection
    /// with a Block action, a protected note folder and signing all hold on a
    /// non-Windows host.
    #[serde(default)]
    pub offline_when_unreachable: bool,
}

fn default_failover_endpoint_priority() -> u32 {
    2
}

/// Standby ModelWarden proxy endpoint published inside `client.json`'s
/// `endpoints` array for host-plugin multi-endpoint failover.
///
/// Only file coordinates (`ca_cert_path`, `api_key_file`) are permitted here;
/// inline secrets are rejected via `#[serde(deny_unknown_fields)]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientDiscoveryEndpoint {
    pub base_url: String,
    #[serde(default = "default_failover_endpoint_priority")]
    pub priority: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_file: Option<PathBuf>,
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
    /// Optional standby proxy endpoints published in `client.json`'s
    /// `endpoints` array after this proxy's own primary entry (priority 1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failover_endpoints: Vec<ClientDiscoveryEndpoint>,
}

fn default_client_discovery_enabled() -> bool {
    true
}

impl Default for ClientDiscoveryConfig {
    fn default() -> Self {
        Self {
            enabled: default_client_discovery_enabled(),
            path: None,
            failover_endpoints: Vec::new(),
        }
    }
}

impl ClientDiscoveryConfig {
    pub fn is_default(&self) -> bool {
        self.enabled && self.path.is_none() && self.failover_endpoints.is_empty()
    }

    /// Validate configured standby discovery endpoints.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for (index, endpoint) in self.failover_endpoints.iter().enumerate() {
            let prefix = format!("proxy.client_discovery.failover_endpoints[{index}]");
            if endpoint.priority == 0 {
                errors.push(format!("{prefix}.priority must be >= 1"));
            }
            if endpoint
                .base_url
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
            {
                errors.push(format!(
                    "{prefix}.base_url must not contain whitespace or control characters"
                ));
            } else if !(endpoint.base_url.starts_with("http://")
                || endpoint.base_url.starts_with("https://"))
            {
                errors.push(format!(
                    "{prefix}.base_url must start with http:// or https://"
                ));
            } else {
                match url::Url::parse(&endpoint.base_url) {
                    Ok(parsed) => {
                        if parsed.host_str().is_none_or(str::is_empty) {
                            errors.push(format!("{prefix}.base_url must include a non-empty host"));
                        } else if parsed.scheme() == "http" {
                            let host = parsed.host_str().unwrap_or("");
                            let bare = host
                                .strip_prefix('[')
                                .and_then(|s| s.strip_suffix(']'))
                                .unwrap_or(host);
                            let is_loopback = bare.eq_ignore_ascii_case("localhost")
                                || bare
                                    .parse::<std::net::IpAddr>()
                                    .is_ok_and(|ip| ip.is_loopback());
                            if !is_loopback {
                                errors.push(format!(
                                    "{prefix}.base_url must use https:// for non-loopback host {bare:?}"
                                ));
                            }
                        }
                        if !parsed.username().is_empty() || parsed.password().is_some() {
                            errors.push(format!(
                                "{prefix}.base_url must not contain embedded credentials"
                            ));
                        }
                    }
                    Err(_) => {
                        errors.push(format!("{prefix}.base_url is not a valid HTTP(S) URL"));
                    }
                }
            }
            if let Some(ca_cert_path) = &endpoint.ca_cert_path
                && is_empty_or_invalid_path(ca_cert_path)
            {
                errors.push(format!("{prefix}.ca_cert_path must not be empty"));
            }
            if let Some(api_key_file) = &endpoint.api_key_file
                && is_empty_or_invalid_path(api_key_file)
            {
                errors.push(format!("{prefix}.api_key_file must not be empty"));
            }
        }
        errors
    }
}

fn is_empty_or_invalid_path(path: &std::path::Path) -> bool {
    path.as_os_str().is_empty()
        || path
            .to_str()
            .is_some_and(|text| text.trim().is_empty() || text.contains('\0'))
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            host: default_proxy_host(),
            port: default_proxy_port(),
            tls: ProxyTlsConfig::default(),
            egress_proxy: None,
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
            prefer_native_thinking_on_failover: false,
            client_discovery: ClientDiscoveryConfig::default(),
            peer_cluster: PeerClusterConfig::default(),
            expose_cost_headers: false,
            session_modes: SessionModesConfig::default(),
            virtual_context: None,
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

    /// Owner decision 2026-10-20 (S1, S12): nearest rounding with upward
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

    /// Owner decision 2026-10-20 (S8): a failover route presents the user
    /// vocabulary by default; the intersection is the opt-in.
    /// C7 (owner decision 2026-10-21): budgets and Messages effort stay off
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
    fn prefer_native_thinking_on_failover_defaults_off_and_round_trips() {
        let omitted: ProxyConfig = serde_json::from_str("{}").unwrap();
        assert!(!omitted.prefer_native_thinking_on_failover);
        assert!(!ProxyConfig::default().prefer_native_thinking_on_failover);
        let saved = serde_json::to_value(&omitted).unwrap();
        assert_eq!(saved["prefer_native_thinking_on_failover"], false);

        let on: ProxyConfig =
            serde_json::from_str(r#"{"prefer_native_thinking_on_failover": true}"#).unwrap();
        assert!(on.prefer_native_thinking_on_failover);
        let serialized = serde_json::to_string(&on).unwrap();
        let round_tripped: ProxyConfig = serde_json::from_str(&serialized).unwrap();
        assert!(round_tripped.prefer_native_thinking_on_failover);
        assert!(
            serde_json::from_str::<ProxyConfig>(r#"{"prefer_native_thinking_on_failover": "yes"}"#)
                .is_err()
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
    fn expose_cost_headers_defaults_off_and_round_trips() {
        let omitted: ProxyConfig = serde_json::from_str("{}").unwrap();
        assert!(!omitted.expose_cost_headers);
        assert!(!ProxyConfig::default().expose_cost_headers);

        let on: ProxyConfig = serde_json::from_str(r#"{"expose_cost_headers": true}"#).unwrap();
        assert!(on.expose_cost_headers);
        let serialized = serde_json::to_string(&on).unwrap();
        let round_tripped: ProxyConfig = serde_json::from_str(&serialized).unwrap();
        assert!(round_tripped.expose_cost_headers);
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

    /// Owner decision 2026-10-20 (S7): no levels from the provider or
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

    #[test]
    fn client_discovery_failover_endpoints_round_trip_and_reject_unknown_fields() {
        use std::path::PathBuf;

        use super::ClientDiscoveryEndpoint;
        use crate::config::{ModelWardenConfig, validate_config};

        let empty_custom: ProxyConfig =
            serde_json::from_str(r#"{"client_discovery":{"enabled":false}}"#).unwrap();
        assert!(empty_custom.client_discovery.failover_endpoints.is_empty());
        let saved_empty = serde_json::to_value(&empty_custom).unwrap();
        assert!(
            saved_empty["client_discovery"]
                .get("failover_endpoints")
                .is_none(),
            "empty failover_endpoints must be omitted from saved config"
        );

        let with_standbys: ProxyConfig = serde_json::from_str(
            r#"{
                "client_discovery": {
                    "failover_endpoints": [
                        {
                            "base_url": "https://standby-1.example.test:3758",
                            "ca_cert_path": "/etc/modelwarden/standby-ca.pem",
                            "api_key_file": "/etc/modelwarden/standby.key"
                        },
                        {
                            "base_url": "http://127.0.0.1:3759",
                            "priority": 3
                        }
                    ]
                }
            }"#,
        )
        .unwrap();
        assert!(!with_standbys.client_discovery.is_default());
        assert_eq!(with_standbys.client_discovery.failover_endpoints.len(), 2);
        assert_eq!(
            with_standbys.client_discovery.failover_endpoints[0],
            ClientDiscoveryEndpoint {
                base_url: "https://standby-1.example.test:3758".into(),
                priority: 2,
                ca_cert_path: Some(PathBuf::from("/etc/modelwarden/standby-ca.pem")),
                api_key_file: Some(PathBuf::from("/etc/modelwarden/standby.key")),
            }
        );
        assert_eq!(
            with_standbys.client_discovery.failover_endpoints[1],
            ClientDiscoveryEndpoint {
                base_url: "http://127.0.0.1:3759".into(),
                priority: 3,
                ca_cert_path: None,
                api_key_file: None,
            }
        );

        let saved = serde_json::to_string(&with_standbys).unwrap();
        let round_tripped: ProxyConfig = serde_json::from_str(&saved).unwrap();
        assert_eq!(
            round_tripped.client_discovery,
            with_standbys.client_discovery
        );
        let saved_value = serde_json::to_value(&with_standbys).unwrap();
        assert!(
            saved_value["client_discovery"]["failover_endpoints"][1]
                .get("ca_cert_path")
                .is_none()
        );
        assert!(
            saved_value["client_discovery"]["failover_endpoints"][1]
                .get("api_key_file")
                .is_none()
        );

        assert!(
            serde_json::from_str::<ProxyConfig>(
                r#"{"client_discovery":{"failover_endpoints":[{"base_url":"https://standby.example.test","api_key":"inline-secret"}]}}"#
            )
            .is_err(),
            "unknown fields (including inline secrets) must be rejected"
        );

        let mut valid_cfg = ModelWardenConfig::default_valid();
        valid_cfg.proxy = with_standbys;
        assert!(validate_config(&valid_cfg).is_ok());

        for bad in [
            ClientDiscoveryEndpoint {
                base_url: "https://standby.example.test".into(),
                priority: 0,
                ca_cert_path: None,
                api_key_file: None,
            },
            ClientDiscoveryEndpoint {
                base_url: "ws://standby.example.test".into(),
                priority: 2,
                ca_cert_path: None,
                api_key_file: None,
            },
            ClientDiscoveryEndpoint {
                base_url: "https://".into(),
                priority: 2,
                ca_cert_path: None,
                api_key_file: None,
            },
            ClientDiscoveryEndpoint {
                base_url: "https://standby.example.test/ path".into(),
                priority: 2,
                ca_cert_path: None,
                api_key_file: None,
            },
            ClientDiscoveryEndpoint {
                base_url: "https://standby.example.test\n".into(),
                priority: 2,
                ca_cert_path: None,
                api_key_file: None,
            },
            ClientDiscoveryEndpoint {
                base_url: "https://standby.example.test".into(),
                priority: 2,
                ca_cert_path: Some(PathBuf::from("")),
                api_key_file: None,
            },
            ClientDiscoveryEndpoint {
                base_url: "https://standby.example.test".into(),
                priority: 2,
                ca_cert_path: None,
                api_key_file: Some(PathBuf::from("   ")),
            },
            ClientDiscoveryEndpoint {
                base_url: "http://standby.example.test:3758".into(),
                priority: 2,
                ca_cert_path: None,
                api_key_file: None,
            },
            ClientDiscoveryEndpoint {
                base_url: "http://10.0.0.5:3758".into(),
                priority: 2,
                ca_cert_path: None,
                api_key_file: None,
            },
        ] {
            let mut bad_cfg = ModelWardenConfig::default_valid();
            bad_cfg.proxy.client_discovery.failover_endpoints = vec![bad.clone()];
            assert!(
                validate_config(&bad_cfg).is_err(),
                "invalid failover endpoint must be rejected: {bad:?}"
            );
        }

        for loopback in ["http://localhost:3759", "http://[::1]:3759"] {
            let mut ok_cfg = ModelWardenConfig::default_valid();
            ok_cfg.proxy.client_discovery.failover_endpoints = vec![ClientDiscoveryEndpoint {
                base_url: loopback.into(),
                priority: 2,
                ca_cert_path: None,
                api_key_file: None,
            }];
            assert!(
                validate_config(&ok_cfg).is_ok(),
                "loopback http failover endpoint must stay valid: {loopback}"
            );
        }
    }

    /// Offline while ModelWarden is down is an operator opt-in (Coordinator
    /// #9004): off by default and left out of a saved default config.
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

    #[test]
    fn r23_c01_allowed_host_rejects_unspecified_ip_with_trailing_dot() {
        use super::dashboard_allowed_host_error;

        for bad in [
            "0.0.0.0",
            "0.0.0.0.",
            "0.0.0.0..",
            "::",
            "::.",
            "::..",
            "0:0:0:0:0:0:0:0.",
        ] {
            assert!(
                dashboard_allowed_host_error(bad).is_some(),
                "expected unspecified/invalid host rejection for {bad:?}"
            );
        }
        assert_eq!(dashboard_allowed_host_error("127.0.0.1"), None);
        assert_eq!(dashboard_allowed_host_error("127.0.0.1."), None);
        assert_eq!(dashboard_allowed_host_error("example.test."), None);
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
    /// automatic classical fallback) across inbound HTTPS, remote wrapper, and
    /// outbound provider connections. Defaults to `true`. Setting `false` drops
    /// back to classical ECDHE only (reducing transport security against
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
