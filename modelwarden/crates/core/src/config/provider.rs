use crate::types::{ProviderAuthConfig, ProviderFormat};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::defaults::default_format;
use super::provider_schedules::BindingSchedule;

pub const CHATGPT_OFFICIAL_ORIGIN: &str = "https://chatgpt.com";
/// The only built-in origin a Claude.ai subscription credential may be sent to.
pub const ANTHROPIC_OFFICIAL_ORIGIN: &str = "https://api.anthropic.com";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderSecurityConfig {
    #[serde(default)]
    pub chatgpt_trusted_proxy_origins: Vec<String>,
    /// Extra origins (https, or http on loopback only) that may receive a
    /// Claude.ai subscription credential, besides `api.anthropic.com`.
    #[serde(default)]
    pub claude_trusted_proxy_origins: Vec<String>,
}

impl ProviderSecurityConfig {
    pub fn canonical_trusted_origin(value: &str) -> Result<String, String> {
        let url = reqwest::Url::parse(value.trim())
            .map_err(|_| "must be a valid http:// or https:// origin".to_string())?;
        if url.host().is_none() {
            return Err("must include a host".into());
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("must not include user information".into());
        }
        if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
            return Err("must be an origin without a path, query, or fragment".into());
        }
        match url.scheme() {
            "https" => {}
            "http" if crate::egress::is_loopback_url_host(&url) => {}
            "http" => return Err("http:// is allowed only for loopback origins".into()),
            _ => return Err("scheme must be http:// or https://".into()),
        }
        if crate::egress::validate_http_url(
            value.trim(),
            crate::egress::TrustZone::OperatorEndpoint,
            None,
        )
        .is_err()
        {
            return Err("origin host is disallowed".into());
        }
        Ok(url.origin().ascii_serialization())
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (index, origin) in self.chatgpt_trusted_proxy_origins.iter().enumerate() {
            match Self::canonical_trusted_origin(origin) {
                Ok(canonical) if canonical == CHATGPT_OFFICIAL_ORIGIN => errors.push(format!(
                    "provider_security.chatgpt_trusted_proxy_origins[{index}] is built in and must not repeat {CHATGPT_OFFICIAL_ORIGIN}"
                )),
                Ok(canonical) if !seen.insert(canonical.clone()) => errors.push(format!(
                    "provider_security.chatgpt_trusted_proxy_origins[{index}] duplicates {canonical}"
                )),
                Ok(_) => {}
                Err(error) => errors.push(format!(
                    "provider_security.chatgpt_trusted_proxy_origins[{index}] {error}"
                )),
            }
        }
        let mut seen = std::collections::HashSet::new();
        for (index, origin) in self.claude_trusted_proxy_origins.iter().enumerate() {
            match Self::canonical_trusted_origin(origin) {
                Ok(canonical) if canonical == ANTHROPIC_OFFICIAL_ORIGIN => errors.push(format!(
                    "provider_security.claude_trusted_proxy_origins[{index}] is built in and must not repeat {ANTHROPIC_OFFICIAL_ORIGIN}"
                )),
                Ok(canonical) if !seen.insert(canonical.clone()) => errors.push(format!(
                    "provider_security.claude_trusted_proxy_origins[{index}] duplicates {canonical}"
                )),
                Ok(_) => {}
                Err(error) => errors.push(format!(
                    "provider_security.claude_trusted_proxy_origins[{index}] {error}"
                )),
            }
        }
        errors
    }

    /// Whether a Claude.ai subscription credential may be sent to `endpoint`:
    /// its origin is `https://api.anthropic.com` or a listed
    /// `claude_trusted_proxy_origins` entry, with no user information, query
    /// or fragment. Any path is allowed (the Messages, count_tokens and models
    /// routes all live under one origin). The one place this rule lives.
    pub fn is_trusted_anthropic_endpoint(&self, endpoint: &str) -> bool {
        let Ok(url) = reqwest::Url::parse(endpoint.trim()) else {
            return false;
        };
        if url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return false;
        }
        let origin = url.origin().ascii_serialization();
        origin == ANTHROPIC_OFFICIAL_ORIGIN
            || self
                .claude_trusted_proxy_origins
                .iter()
                .filter_map(|candidate| Self::canonical_trusted_origin(candidate).ok())
                .any(|candidate| candidate == origin)
    }

    pub fn is_trusted_chatgpt_endpoint(&self, endpoint: &str) -> bool {
        let Ok(url) = reqwest::Url::parse(endpoint.trim()) else {
            return false;
        };
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return false;
        }
        let origin = url.origin().ascii_serialization();
        let trusted_origin = origin == CHATGPT_OFFICIAL_ORIGIN
            || self
                .chatgpt_trusted_proxy_origins
                .iter()
                .filter_map(|candidate| Self::canonical_trusted_origin(candidate).ok())
                .any(|candidate| candidate == origin);
        trusted_origin && (url.path() == "/backend-api" || url.path().starts_with("/backend-api/"))
    }
}

pub const PROVIDER_CONFIG_VERSION: u32 = 2;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderAuthStyle {
    #[default]
    FormatDefault,
    Bearer,
    XApiKey,
    /// Azure OpenAI and compatible gateways expecting an `api-key` header.
    ApiKey,
    None,
    /// Proxy mode only: send the client's own Claude.ai login (its single
    /// `Authorization: Bearer sk-ant-oat…`), byte for byte, and no configured
    /// credential. Anthropic format at a trusted Anthropic origin only
    /// (`claude_subscription`); discovery, probes and the Judge get no
    /// credential from such a binding.
    ClaudeClientLogin,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderTransportConfig {
    pub endpoint: String,
    #[serde(default = "default_format")]
    pub format: ProviderFormat,
    #[serde(default)]
    pub auth_style: ProviderAuthStyle,
    /// Optional per-transport override for TLS 1.3 post-quantum hybrid key
    /// exchange (`X25519MLKEM768`). `None` inherits `proxy.tls.post_quantum_key_exchange`;
    /// `Some(false)` opts only this endpoint out to classical ECDHE for broken
    /// enterprise middleboxes without weakening any other connector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_quantum_key_exchange: Option<bool>,
    /// Optional per-transport session-ID header sent upstream. `None` or blank
    /// uses the built-in table (OpenCode Go -> `x-opencode-session`, Command Code
    /// -> `commandcode-session-id`); `"off"` disables sending any session header;
    /// any valid header name forwards the client's value or synthesizes a
    /// per-machine, per-conversation digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_header: Option<String>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ProviderAccountConfig {
    #[serde(default)]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api_key: String,
    /// Ordered additional keys for the SAME endpoint (multi-key rotation,
    /// provider-intelligence-megaplan W1). `[serde(default)]` keeps old
    /// documents byte-stable; `skip_serializing_if` keeps absent pools out
    /// of round-trips. The singular `api_key` stays authoritative-first in
    /// [`Self::effective_api_keys`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_keys: Vec<String>,
    /// An external primary credential. Literal and referenced credentials are
    /// mutually exclusive for the whole account, including additional keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_ref: Option<crate::credentials::SecretReference>,
    /// Ordered additional external credentials for this account. These are
    /// saved source references, unlike ProviderConfig's resolved api_keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_key_refs: Vec<crate::credentials::SecretReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<ProviderAuthConfig>,
    #[serde(default)]
    pub transports: BTreeMap<String, ProviderTransportConfig>,
}

impl std::fmt::Debug for ProviderAccountConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProviderAccountConfig")
            .field("display_name", &self.display_name)
            .field("credentials", &"[REDACTED]")
            .field("auth_configured", &self.auth.is_some())
            .field("transport_count", &self.transports.len())
            .finish()
    }
}

impl ProviderAccountConfig {
    pub fn uses_secret_references(&self) -> bool {
        self.api_key_ref.is_some() || !self.api_key_refs.is_empty()
    }

    /// Structural validation only. Never open a credential source while
    /// validating an operator's proposed configuration.
    pub fn validate_secret_references(&self) -> Result<(), crate::credentials::CredentialError> {
        if !self.uses_secret_references() {
            return Ok(());
        }
        if !self.api_key.is_empty() || !self.api_keys.is_empty() || self.auth.is_some() {
            return Err(crate::credentials::CredentialError::InvalidReference);
        }
        for reference in self.api_key_ref.iter().chain(&self.api_key_refs) {
            crate::credentials::validate_secret_reference(reference)?;
        }
        Ok(())
    }

    /// Ordered credential pool for rotation: singular `api_key` first, then
    /// `api_keys` in document order — trimmed, blanks dropped, duplicates
    /// keeping their FIRST position. Empty when neither source has a key.
    pub fn effective_api_keys(&self) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        let mut pool = Vec::new();
        let mut push = |raw: &str| {
            let key = raw.trim();
            if key.is_empty() || !seen.insert(key.to_string()) {
                return;
            }
            pool.push(key.to_string());
        };
        push(&self.api_key);
        for key in &self.api_keys {
            push(key);
        }
        pool
    }
}

/// Typed per-model generation/sampling parameters shared across catalog
/// model defaults (`ProviderModelConfig`), per-route overrides
/// (`ProviderConfig`), and per-judge-slot overrides (`JudgeProvider`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelParameters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_p: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_k: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presence_penalty: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frequency_penalty: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<crate::thinking::ThinkingLevel>,
}

impl ModelParameters {
    pub fn is_empty(&self) -> bool {
        self.temperature.is_none()
            && self.top_p.is_none()
            && self.top_k.is_none()
            && self.max_tokens.is_none()
            && self.seed.is_none()
            && self.presence_penalty.is_none()
            && self.frequency_penalty.is_none()
            && self.reasoning_effort.is_none()
    }

    /// Overlay `self` onto `base`, field-by-field (`self` wins when `Some`).
    pub fn merge_over(&self, base: &ModelParameters) -> ModelParameters {
        ModelParameters {
            temperature: self.temperature.or(base.temperature),
            top_p: self.top_p.or(base.top_p),
            top_k: self.top_k.or(base.top_k),
            max_tokens: self.max_tokens.or(base.max_tokens),
            seed: self.seed.or(base.seed),
            presence_penalty: self.presence_penalty.or(base.presence_penalty),
            frequency_penalty: self.frequency_penalty.or(base.frequency_penalty),
            reasoning_effort: self.reasoning_effort.or(base.reasoning_effort),
        }
    }

    pub fn validate(&self, path: &str) -> Vec<String> {
        let mut errors = Vec::new();
        if let Some(temperature) = self.temperature
            && (!temperature.is_finite() || !(0.0..=2.0).contains(&temperature))
        {
            errors.push(format!(
                "{path}.temperature must be a finite number between 0.0 and 2.0"
            ));
        }
        if let Some(top_p) = self.top_p
            && (!top_p.is_finite() || top_p <= 0.0 || top_p > 1.0)
        {
            errors.push(format!(
                "{path}.top_p must be a finite number greater than 0.0 and at most 1.0"
            ));
        }
        if let Some(top_k) = self.top_k
            && top_k < 1
        {
            errors.push(format!("{path}.top_k must be at least 1"));
        }
        if let Some(max_tokens) = self.max_tokens
            && !(1..=1_000_000).contains(&max_tokens)
        {
            errors.push(format!("{path}.max_tokens must be between 1 and 1000000"));
        }
        if let Some(presence_penalty) = self.presence_penalty
            && (!presence_penalty.is_finite() || !(-2.0..=2.0).contains(&presence_penalty))
        {
            errors.push(format!(
                "{path}.presence_penalty must be a finite number between -2.0 and 2.0"
            ));
        }
        if let Some(frequency_penalty) = self.frequency_penalty
            && (!frequency_penalty.is_finite() || !(-2.0..=2.0).contains(&frequency_penalty))
        {
            errors.push(format!(
                "{path}.frequency_penalty must be a finite number between -2.0 and 2.0"
            ));
        }
        errors
    }
}

/// How route-level parameter overrides interact with values already supplied
/// by the calling client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParameterOverrideMode {
    /// Set a parameter only when the client request did not supply it.
    #[default]
    DefaultIfOmitted,
    /// Overwrite the parameter even when the client request supplied one.
    ForceOverride,
}

/// Per-route binding parameter overrides layered over the catalog model's
/// `default_parameters`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RouteParameterOverrides {
    #[serde(default, skip_serializing_if = "ModelParameters::is_empty")]
    pub parameters: ModelParameters,
    #[serde(default)]
    pub mode: ParameterOverrideMode,
}

impl RouteParameterOverrides {
    pub fn is_empty(&self) -> bool {
        self.parameters.is_empty()
    }

    pub fn validate(&self, path: &str) -> Vec<String> {
        self.parameters.validate(&format!("{path}.parameters"))
    }
}

/// Resolve route-binding parameters by overlaying `route_overrides` onto
/// catalog `model_defaults` (`mode` comes from `route_overrides`, defaulting
/// to `DefaultIfOmitted` when only catalog defaults exist).
pub fn resolve_route_parameters(
    model_defaults: Option<&ModelParameters>,
    route_overrides: Option<&RouteParameterOverrides>,
) -> Option<RouteParameterOverrides> {
    let base = model_defaults.cloned().unwrap_or_default();
    let (merged, mode) = match route_overrides {
        Some(overrides) => (overrides.parameters.merge_over(&base), overrides.mode),
        None => (base, ParameterOverrideMode::DefaultIfOmitted),
    };
    (!merged.is_empty()).then_some(RouteParameterOverrides {
        parameters: merged,
        mode,
    })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProviderModelConfig {
    pub account_ref: String,
    pub transport_ref: String,
    pub model: String,
    /// Provenance (megaplan W2.1): `true` = the transport was assigned by
    /// save-path normalization (suffix inference / seed hint / account
    /// default), NOT authored by the operator. The learned-transports layer
    /// (W6) may override inferred assignments only; an explicit operator
    /// choice always wins. Resets to `false` whenever an authored transport
    /// is kept.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub transport_inferred: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<CapabilityDeclaration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u64>,
    /// Default generation/sampling parameters for this catalog model.
    /// Inherited by route bindings (`DefaultIfOmitted` unless a binding
    /// overrides the mode) and by Judge slots referencing this model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_parameters: Option<ModelParameters>,
    /// Provenance (C8, point 5): `true` = the capabilities and the context
    /// window above were FILLED FROM the models.dev catalog when the model
    /// was added, not authored by the operator.
    ///
    /// A catalog-filled value is a placeholder, not a declaration: a provider
    /// report that arrives later replaces it, while an operator's own value
    /// always wins. An operator who edits the model re-owns the field, so the
    /// marker is cleared when the operator sets the field themselves.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub catalog_filled: bool,
}

/// Typed set of input/output modalities for a model.
///
/// A missing direction (`input` or `output`) means that direction is unknown
/// and should fall through to discovery. When a direction is present, its
/// modality fields default to `false`, so operators can declare the complete
/// direction without restating every modality. Reasoning and tool-call
/// support are optional booleans because omission means unknown. Unknown
/// fields are rejected so a typo like `vido: true` fails config load
/// (triggering last-known-good fallback) rather than silently being ignored.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ModalitySet {
    #[serde(default)]
    pub text: bool,
    #[serde(default)]
    pub audio: bool,
    #[serde(default)]
    pub image: bool,
    #[serde(default)]
    pub video: bool,
    #[serde(default)]
    pub pdf: bool,
}

/// Operator-declared capability contract for a `ProviderModelConfig`.
///
/// This is the typed, validated counterpart to the raw-JSON
/// `ModelLimitConfig.capabilities` that discovery produces. Present directions
/// and booleans override discovery for the provider they are attached to;
/// omitted directions defer to discovery and remain unknown when discovery is
/// silent.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CapabilityDeclaration {
    /// Missing input modalities remain unknown and can use discovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<ModalitySet>,
    /// Missing output modalities remain unknown and can use discovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<ModalitySet>,
    /// Explicit reasoning support for this provider/model binding. `None`
    /// means the operator has not declared a contract; it is not equivalent
    /// to `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<bool>,
    /// Explicit tool-call support for this provider/model binding. `None`
    /// preserves unknown so route aggregation can fail closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolcall: Option<bool>,
    /// Explicit `temperature` parameter support. `None` preserves unknown;
    /// `false` makes forward time drop the parameter for this binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<bool>,
    /// Explicit `parallel_tool_calls` parameter support. `None` preserves
    /// unknown; `false` makes forward time drop the parameter for this
    /// binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parallel_tool_calls: Option<bool>,
    /// Explicit `verbosity` parameter support (Responses `text.verbosity` and
    /// the Chat top-level field). `None` preserves unknown; `false` makes
    /// forward time drop both forms for this binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verbosity: Option<bool>,
}

fn is_default_format(format: &ProviderFormat) -> bool {
    matches!(format, ProviderFormat::OpenAI)
}

/// Operator override for a binding's thinking-level support.
///
/// Serialized inline as canonical level names mapped to the wire values this
/// model actually accepts upstream, e.g.
/// `"thinking": {"off": "none", "medium": "high", "xhigh": "max", "off_wire": "string"}`.
///
/// Keys are synonym-folded through [`crate::thinking::ThinkingLevel::parse`]
/// when converted to a profile; unknown keys are rejected by
/// [`ThinkingOverride::to_profile`] so config validation can surface typos.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThinkingOverride {
    /// Flattened map of reserved key `off_wire` plus canonical level names.
    #[serde(flatten)]
    pub levels: BTreeMap<String, String>,
}

/// Reserved key inside a `thinking` override that selects how the canonical
/// `off` level is expressed on the wire.
pub const THINKING_OFF_WIRE_KEY: &str = "off_wire";
/// Reserved key inside a `thinking` override that names how the model takes a
/// thinking level (owner decision 2026-10-21): `levels`, `budget_table` or
/// `budget_ratio`. Operator statements outrank every discovery source.
pub const THINKING_KIND_KEY: &str = "kind";
/// Reserved key inside a `thinking` override for a `budget_*` kind: what the
/// `off` level becomes — `disabled`, `between_tools`, `lowest` or
/// `effort_none`.
pub const THINKING_OFF_FORM_KEY: &str = "off_form";

/// Every key inside a `thinking` override that is not a level name.
pub const THINKING_RESERVED_KEYS: [&str; 3] = [
    THINKING_OFF_WIRE_KEY,
    THINKING_KIND_KEY,
    THINKING_OFF_FORM_KEY,
];

/// How the canonical `off` level reaches the wire for a model.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OffWire {
    /// Emit the mapped string value (e.g. `reasoning_effort: "none"`). Default.
    #[default]
    Str,
    /// Remove the effort field entirely from the request body.
    Absent,
}

impl ThinkingOverride {
    /// Resolve how the canonical `off` level reaches the wire.
    pub fn off_wire(&self) -> Result<OffWire, String> {
        match self.levels.get(THINKING_OFF_WIRE_KEY).map(String::as_str) {
            None => Ok(OffWire::Str),
            Some("string") => Ok(OffWire::Str),
            Some("absent") => Ok(OffWire::Absent),
            Some(other) => Err(format!(
                "'{THINKING_OFF_WIRE_KEY}' must be \"string\" or \"absent\", got \"{other}\""
            )),
        }
    }

    /// Iterate declared levels (canonical name → wire value), skipping the
    /// reserved keys.
    pub fn level_pairs(&self) -> impl Iterator<Item = (&String, &String)> {
        self.levels
            .iter()
            .filter(|(key, _)| !THINKING_RESERVED_KEYS.contains(&key.as_str()))
    }

    /// The operator's thinking kind for this binding, when declared.
    pub fn thinking_kind(&self) -> Result<Option<crate::thinking::ThinkingKind>, String> {
        match self.levels.get(THINKING_KIND_KEY).map(String::as_str) {
            None => Ok(None),
            Some(value) => crate::thinking::ThinkingKind::parse(value)
                .map(Some)
                .ok_or_else(|| {
                    format!(
                        "'{THINKING_KIND_KEY}' must be \"levels\", \"budget_table\" or \"budget_ratio\", got \"{value}\""
                    )
                }),
        }
    }

    /// What `off` becomes on this binding's wire, when it takes a budget.
    pub fn thinking_off_form(&self) -> Result<Option<crate::thinking::ThinkingOff>, String> {
        match self.levels.get(THINKING_OFF_FORM_KEY).map(String::as_str) {
            None => Ok(None),
            Some(value) => crate::thinking::ThinkingOff::parse(value)
                .map(Some)
                .ok_or_else(|| {
                    format!(
                        "'{THINKING_OFF_FORM_KEY}' must be \"disabled\", \"between_tools\", \"lowest\" or \"effort_none\", got \"{value}\""
                    )
                }),
        }
    }

    /// Convert to a [`crate::thinking::ThinkingProfile`], rejecting unknown
    /// level keys with a descriptive error for config validation.
    ///
    /// When the profile declares an `off` level and `off_wire` is `Absent`,
    /// the off slot maps to [`crate::thinking::WireLevel::RemoveField`].
    pub fn to_profile(&self) -> Result<crate::thinking::ThinkingProfile, String> {
        use crate::thinking::{ThinkingLevel, ThinkingProfile, WireLevel};
        let off_wire = self.off_wire()?;
        let mut pairs = Vec::new();
        for (name, wire) in self.level_pairs() {
            let level = ThinkingLevel::parse(name).ok_or_else(|| {
                format!(
                    "unknown thinking level '{name}' (canonical levels: off, low, medium, high, xhigh, max)"
                )
            })?;
            if level == ThinkingLevel::Off && off_wire == OffWire::Absent {
                pairs.push((name.as_str(), WireLevel::RemoveField));
            } else {
                pairs.push((name.as_str(), WireLevel::Str(wire.clone())));
            }
        }
        Ok(ThinkingProfile::from_pairs(pairs))
    }
}

fn default_binding_enabled() -> bool {
    true
}

fn is_binding_enabled(enabled: &bool) -> bool {
    *enabled
}

/// Returns `true` when a route has at least one configured binding and every
/// binding in the route has `enabled == false`.
pub fn all_route_bindings_disabled(providers: &[ProviderConfig]) -> bool {
    !providers.is_empty() && providers.iter().all(|provider| !provider.enabled)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ProviderConfig {
    /// Operator switch for this route binding. Absent in JSON means `true`;
    /// written only when `false` so existing configs stay byte-identical.
    /// Disabled bindings remain in the route with their priority, schedule,
    /// thinking map, and parameter overrides intact, while runtime routing,
    /// failover, health cooldowns, and capability aggregation skip them.
    #[serde(
        default = "default_binding_enabled",
        skip_serializing_if = "is_binding_enabled"
    )]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_ref: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api_key: String,
    /// Saved source for a legacy inline binding. Runtime resolution replaces
    /// this metadata with the admitted key; catalog bindings use their account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_ref: Option<crate::credentials::SecretReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<ProviderAuthConfig>,
    #[serde(default = "default_format", skip_serializing_if = "is_default_format")]
    pub format: ProviderFormat,
    #[serde(default)]
    pub priority: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_style: Option<ProviderAuthStyle>,
    /// Per-binding time-window schedule (route bindings own this; referenced
    /// definitions never carry one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_schedule: Option<BindingSchedule>,
    /// RESOLUTION OUTPUT, not a document field (serde-skipped): the ordered
    /// credential pool from the referenced account (megaplan W1). Always
    /// empty for inline route entries without a `provider_ref`.
    #[serde(skip)]
    pub api_keys: Vec<String>,
    /// RESOLUTION OUTPUT, not a document field (serde-skipped): the
    /// configured per-binding context window (megaplan W5 gate input).
    /// `None` = no gate. Discovery overlays at route resolution.
    #[serde(skip)]
    pub context_window: Option<u64>,
    /// RESOLUTION OUTPUT, not a document field: the optional effort selected
    /// for one Judge chain slot. This is kept separate from `thinking`, which
    /// describes a provider's supported wire-level profile for route
    /// bindings. Core's Judge resolver copies this from `JudgeProvider` after
    /// resolving catalog, manual, or licensed authority.
    #[serde(skip)]
    pub judge_reasoning_effort: Option<crate::thinking::ThinkingLevel>,
    /// RESOLUTION OUTPUT, not a document field (serde-skipped): resolved
    /// route-level generation parameters (`provider_ref` catalog
    /// `default_parameters` overlaid by this binding's `parameter_overrides`).
    #[serde(skip)]
    pub resolved_parameters: Option<RouteParameterOverrides>,
    /// RESOLUTION OUTPUT, not a document field (serde-skipped): resolved
    /// Judge slot generation parameters (`provider_ref` catalog
    /// `default_parameters` overlaid by `JudgeProvider.parameters`).
    #[serde(skip)]
    pub judge_parameters: Option<ModelParameters>,
    /// RESOLUTION OUTPUT, not a document field (serde-skipped): resolved
    /// per-slot custom Judge instructions (commercial Pro/Enterprise; stripped
    /// in Community Edition).
    #[serde(skip)]
    pub judge_custom_instructions: Option<String>,
    /// RESOLUTION OUTPUT, not a document field (serde-skipped): how
    /// `judge_custom_instructions` combines with global `judge.custom_instructions`.
    #[serde(skip)]
    pub judge_instruction_mode: super::JudgeInstructionMode,
    /// RESOLUTION OUTPUT, not a document field (serde-skipped): `true` when
    /// the referenced model's transport was assigned by save-path inference
    /// rather than authored (megaplan W2.1 provenance). Gates the learned-
    /// transport override (W6.1): learned > inferred, but never > authored.
    #[serde(skip)]
    pub transport_inferred: bool,
    /// Per-binding thinking-level support override. Absent = rely on
    /// discovery + the built-in known-model table; unknown models then pass
    /// effort values through untouched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking: Option<ThinkingOverride>,
    /// Per-binding generation/sampling parameter overrides (layered over the
    /// referenced catalog model's `default_parameters`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_overrides: Option<RouteParameterOverrides>,
    /// Per-binding models.dev provider-id override. Absent = derive the
    /// provider id from the endpoint host's static map; set to steer the
    /// models.dev advertisement join (Wave 3.2) even for unknown hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models_dev_provider: Option<String>,
    /// Optional per-provider override for TLS 1.3 post-quantum hybrid key
    /// exchange (`X25519MLKEM768`). `None` inherits `proxy.tls.post_quantum_key_exchange`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_quantum_key_exchange: Option<bool>,
    /// Optional per-provider session-ID header sent upstream (same semantics as
    /// [`ProviderTransportConfig::session_header`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_header: Option<String>,
}

/// Written by hand: a derived `Default` would make every new binding disabled.
impl Default for ProviderConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            provider_ref: None,
            name: String::new(),
            endpoint: String::new(),
            api_key: String::new(),
            api_key_ref: None,
            auth: None,
            format: ProviderFormat::default(),
            priority: 0,
            model: String::new(),
            auth_style: None,
            time_schedule: None,
            api_keys: Vec::new(),
            context_window: None,
            judge_reasoning_effort: None,
            resolved_parameters: None,
            judge_parameters: None,
            judge_custom_instructions: None,
            judge_instruction_mode: super::JudgeInstructionMode::default(),
            transport_inferred: false,
            thinking: None,
            parameter_overrides: None,
            models_dev_provider: None,
            post_quantum_key_exchange: None,
            session_header: None,
        }
    }
}

impl ProviderConfig {
    pub fn validate_key_reference(&self) -> Result<(), crate::credentials::CredentialError> {
        if let Some(reference) = &self.api_key_ref {
            if !self.api_key.is_empty()
                || !self.api_keys.is_empty()
                || self.auth.is_some()
                || self.provider_ref.is_some()
            {
                return Err(crate::credentials::CredentialError::InvalidReference);
            }
            crate::credentials::validate_secret_reference(reference)?;
        }
        Ok(())
    }

    pub fn reference(provider_ref: impl Into<String>, priority: u32) -> Self {
        Self {
            provider_ref: Some(provider_ref.into()),
            priority,
            ..Self::default()
        }
    }

    pub fn is_reference(&self) -> bool {
        self.provider_ref.is_some()
    }

    /// Canonical, non-secret account/credential discriminator for Judge chain
    /// slot identity (cooldown, rate-limit backoff, duplicate-slot detection).
    ///
    /// Two slots targeting the same `(endpoint, model)` with different accounts
    /// (e.g. ChatGPT Plus `oauth:chatgpt` vs ChatGPT Free `oauth:chatgpt_free`,
    /// or two distinct API keys) yield distinct scopes so they neither trigger
    /// false duplicate warnings nor collide on cooldown/throttle state. Genuine
    /// duplicate slots targeting the same `(endpoint, model)` and the same
    /// account/credential yield the exact same scope.
    ///
    /// Never exposes raw API key bytes: static keys are hashed with SHA-256.
    pub fn judge_account_scope(&self) -> String {
        if self.auth_style == Some(ProviderAuthStyle::None) {
            return "none".to_string();
        }
        if let Some(ProviderAuthConfig::OpenAiOAuth { credential_ref }) = &self.auth {
            return format!("oauth:{}", credential_ref.trim());
        }
        let mut keys: Vec<&str> = Vec::new();
        for raw in
            std::iter::once(self.api_key.as_str()).chain(self.api_keys.iter().map(String::as_str))
        {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !keys.contains(&trimmed) {
                keys.push(trimmed);
            }
        }
        if !keys.is_empty() {
            use sha2::{Digest, Sha256};
            use std::fmt::Write as _;
            let mut hasher = Sha256::new();
            hasher.update(b"mw-judge-account-scope-v1\0");
            for key in keys {
                hasher.update(key.as_bytes());
                hasher.update([0]);
            }
            let digest = hasher.finalize();
            let mut out = String::with_capacity(4 + 16);
            out.push_str("key:");
            for byte in &digest[..8] {
                let _ = write!(&mut out, "{byte:02x}");
            }
            return out;
        }
        if let Some(reference) = &self.api_key_ref {
            use sha2::{Digest, Sha256};
            use std::fmt::Write as _;
            let mut hasher = Sha256::new();
            hasher.update(b"mw-judge-keyref-scope-v1\0");
            if let Ok(encoded) = serde_json::to_vec(reference) {
                hasher.update(encoded);
            }
            let digest = hasher.finalize();
            let mut out = String::with_capacity(7 + 16);
            out.push_str("keyref:");
            for byte in &digest[..8] {
                let _ = write!(&mut out, "{byte:02x}");
            }
            return out;
        }
        if let Some(provider_ref) = self
            .provider_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return format!("ref:{provider_ref}");
        }
        String::new()
    }
}

impl std::fmt::Debug for ProviderConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProviderConfig")
            .field("enabled", &self.enabled)
            .field("provider_ref", &self.provider_ref)
            .field("name", &self.name)
            .field("format", &self.format)
            .field("priority", &self.priority)
            .field("auth_configured", &self.auth.is_some())
            .field("credentials", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ModelLimitConfig {
    pub context: u64,
    #[serde(default)]
    pub input: Option<u64>,
    pub output: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variants: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<serde_json::Value>,
}

#[cfg(test)]
mod tests {
    use super::*;

    // === Task 1.1 (provider-intelligence-megaplan): multi-key pool ===

    #[test]
    fn api_keys_field_absent_in_old_documents_roundtrips_byte_stable() {
        let old = serde_json::json!({
            "display_name": "Go account",
            "api_key": "sk-old",
            "transports": {}
        });
        let account: ProviderAccountConfig = serde_json::from_value(old.clone()).unwrap();
        assert!(
            account.api_keys.is_empty(),
            "absent pool must deserialize empty"
        );
        let back = serde_json::to_value(&account).unwrap();
        assert_eq!(back, old, "serialization must not grow an api_keys key");
    }

    #[test]
    fn api_keys_field_roundtrips_when_present() {
        let doc = serde_json::json!({
            "display_name": "Go account",
            "api_key": "sk-primary",
            "api_keys": ["sk-a", "sk-b"],
            "transports": {}
        });
        let account: ProviderAccountConfig = serde_json::from_value(doc).unwrap();
        assert_eq!(
            account.api_keys,
            vec!["sk-a".to_string(), "sk-b".to_string()]
        );
    }

    #[test]
    fn effective_api_keys_union_order_trim_drop_dedupe() {
        let account = ProviderAccountConfig {
            api_key: "  k1  ".into(),
            api_keys: vec!["k1".into(), "   ".into(), "k2".into(), "k1".into()],
            ..Default::default()
        };
        // api_key first, then pool order; trimmed; blanks dropped; dedupe keeps FIRST.
        assert_eq!(
            account.effective_api_keys(),
            vec!["k1".to_string(), "k2".to_string()]
        );
    }

    #[test]
    fn effective_api_keys_pool_only_and_empty_cases() {
        let pool_only = ProviderAccountConfig {
            api_keys: vec!["a".into(), "b".into()],
            ..Default::default()
        };
        assert_eq!(
            pool_only.effective_api_keys(),
            vec!["a".to_string(), "b".to_string()]
        );
        assert!(
            ProviderAccountConfig::default()
                .effective_api_keys()
                .is_empty()
        );
    }

    #[test]
    fn official_chatgpt_endpoint_requires_exact_origin_and_backend_path() {
        let policy = ProviderSecurityConfig::default();
        assert!(policy.is_trusted_chatgpt_endpoint("https://chatgpt.com/backend-api"));
        assert!(
            policy.is_trusted_chatgpt_endpoint("https://chatgpt.com/backend-api/codex/responses")
        );
        assert!(!policy.is_trusted_chatgpt_endpoint("https://chatgpt.com/v1"));
        assert!(
            !policy.is_trusted_chatgpt_endpoint("https://chatgpt.com.evil.example/backend-api")
        );
        assert!(
            !policy.is_trusted_chatgpt_endpoint("https://chatgpt.com@evil.example/backend-api")
        );
        assert!(
            !policy.is_trusted_chatgpt_endpoint("https://evil.example/chatgpt.com/backend-api")
        );
        assert!(!policy.is_trusted_chatgpt_endpoint(
            "https://chatgpt.com/backend-api?redirect=https://evil.example"
        ));
    }

    #[test]
    fn trusted_proxy_origins_allow_https_and_loopback_http() {
        let policy = ProviderSecurityConfig {
            chatgpt_trusted_proxy_origins: vec![
                "https://proxy.example".into(),
                "http://127.0.0.1:9123".into(),
            ],
            ..Default::default()
        };
        assert!(policy.is_trusted_chatgpt_endpoint("https://proxy.example/backend-api"));
        assert!(policy.is_trusted_chatgpt_endpoint("http://127.0.0.1:9123/backend-api/codex"));
        assert!(!policy.is_trusted_chatgpt_endpoint("https://other.example/backend-api"));
    }

    /// Claude.ai credentials go to Anthropic only: the exact official origin,
    /// or a listed mirror (https, or http on loopback). Look-alike hosts,
    /// user information, other schemes and query strings are refused.
    #[test]
    fn claude_subscription_endpoints_are_the_anthropic_origin_or_a_listed_mirror() {
        let policy = ProviderSecurityConfig::default();
        for trusted in [
            "https://api.anthropic.com",
            "https://api.anthropic.com/",
            "https://api.anthropic.com/v1",
            "https://api.anthropic.com/v1/messages",
            "https://API.ANTHROPIC.COM/v1",
        ] {
            assert!(policy.is_trusted_anthropic_endpoint(trusted), "{trusted}");
        }
        for untrusted in [
            "http://api.anthropic.com/v1",
            "https://api.anthropic.com:8443/v1",
            "https://api.anthropic.com.evil.example/v1",
            "https://api.anthropic.com@evil.example/v1",
            "https://user@api.anthropic.com/v1",
            "https://evil.example/api.anthropic.com/v1",
            "https://api.anthropic.com/v1?next=https://evil.example",
            "https://api.anthropic.com/v1#x",
            "https://anthropic.com/v1",
            "https://api.deepseek.com/anthropic",
            "http://127.0.0.1:9123/v1",
            "",
            "not a url",
        ] {
            assert!(
                !policy.is_trusted_anthropic_endpoint(untrusted),
                "{untrusted}"
            );
        }
        let mirror = ProviderSecurityConfig {
            claude_trusted_proxy_origins: vec![
                "https://gateway.example.test".into(),
                "http://127.0.0.1:9123".into(),
            ],
            ..Default::default()
        };
        assert!(mirror.is_trusted_anthropic_endpoint("https://gateway.example.test/v1"));
        assert!(mirror.is_trusted_anthropic_endpoint("http://127.0.0.1:9123/v1/messages"));
        assert!(!mirror.is_trusted_anthropic_endpoint("http://127.0.0.1:9124/v1"));
        assert!(!mirror.is_trusted_anthropic_endpoint("https://other.example.test/v1"));
        // The ChatGPT list never widens the Claude one, nor the other way round.
        let chatgpt_only = ProviderSecurityConfig {
            chatgpt_trusted_proxy_origins: vec!["http://127.0.0.1:9123".into()],
            ..Default::default()
        };
        assert!(!chatgpt_only.is_trusted_anthropic_endpoint("http://127.0.0.1:9123/v1"));
        assert!(!mirror.is_trusted_chatgpt_endpoint("http://127.0.0.1:9123/backend-api"));
    }

    #[test]
    fn claude_trusted_origin_validation_rejects_unsafe_builtin_or_duplicate_values() {
        let policy = ProviderSecurityConfig {
            claude_trusted_proxy_origins: vec![
                ANTHROPIC_OFFICIAL_ORIGIN.into(),
                "http://gateway.example.test".into(),
                "https://gateway.example.test".into(),
                "https://gateway.example.test/".into(),
            ],
            ..Default::default()
        };
        let errors = policy.validate();
        assert_eq!(errors.len(), 3, "{errors:?}");
        assert!(
            errors
                .iter()
                .all(|e| e.contains("claude_trusted_proxy_origins"))
        );
    }

    #[test]
    fn trusted_proxy_origin_validation_rejects_unsafe_or_duplicate_values() {
        assert_eq!(
            ProviderSecurityConfig::canonical_trusted_origin("https://proxy.example/"),
            Ok("https://proxy.example".into())
        );
        for invalid in [
            "http://proxy.example",
            "https://user@proxy.example",
            "https://proxy.example/backend-api",
            "https://proxy.example?x=1",
            "ftp://proxy.example",
        ] {
            assert!(ProviderSecurityConfig::canonical_trusted_origin(invalid).is_err());
        }

        let policy = ProviderSecurityConfig {
            chatgpt_trusted_proxy_origins: vec![
                CHATGPT_OFFICIAL_ORIGIN.into(),
                "https://proxy.example".into(),
                "https://proxy.example/".into(),
            ],
            ..Default::default()
        };
        assert_eq!(policy.validate().len(), 2);
    }

    #[test]
    fn capability_declaration_defaults_to_unknown_directions() {
        let decl = CapabilityDeclaration::default();
        assert_eq!(decl.input, None);
        assert_eq!(decl.output, None);
        assert_eq!(decl.reasoning, None);
        assert_eq!(decl.toolcall, None);
    }

    #[test]
    fn capability_declaration_deserializes_full_shape() {
        let json = serde_json::json!({
            "input": {"text": true, "audio": false, "image": true, "video": true, "pdf": false},
            "output": {"text": true, "audio": false, "image": false, "video": false, "pdf": false},
            "reasoning": false,
            "toolcall": true
        });
        let decl: CapabilityDeclaration =
            serde_json::from_value(json).expect("valid capability declaration");
        let input = decl.input.expect("input direction present");
        assert!(input.text);
        assert!(input.image);
        assert!(input.video);
        let output = decl.output.expect("output direction present");
        assert!(output.text);
        assert!(!output.video);
        assert_eq!(decl.reasoning, Some(false));
        assert_eq!(decl.toolcall, Some(true));
    }

    #[test]
    fn capability_declaration_reasoning_only_roundtrips_without_modalities() {
        let value = serde_json::json!({"reasoning": true});
        let declaration: CapabilityDeclaration = serde_json::from_value(value.clone()).unwrap();

        assert_eq!(declaration.input, None);
        assert_eq!(declaration.output, None);
        assert_eq!(declaration.reasoning, Some(true));
        assert_eq!(declaration.toolcall, None);
        assert_eq!(serde_json::to_value(declaration).unwrap(), value);
    }

    #[test]
    fn capability_declaration_present_direction_remains_complete() {
        let value = serde_json::json!({"input": {"image": true}});
        let declaration: CapabilityDeclaration = serde_json::from_value(value).unwrap();
        let input = declaration.input.expect("input direction present");

        assert!(input.image);
        assert!(!input.text);
        assert!(!input.audio);
        assert!(!input.video);
        assert!(!input.pdf);
        assert_eq!(declaration.output, None);
    }

    #[test]
    fn capability_declaration_omitted_contract_fields_stay_unknown_on_roundtrip() {
        let old = serde_json::json!({
            "input": {
                "text": true, "audio": false, "image": false, "video": false, "pdf": false
            },
            "output": {
                "text": true, "audio": false, "image": false, "video": false, "pdf": false
            }
        });
        let decl: CapabilityDeclaration = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(decl.reasoning, None);
        assert_eq!(decl.toolcall, None);
        assert_eq!(serde_json::to_value(decl).unwrap(), old);
    }

    #[test]
    fn capability_declaration_rejects_unknown_modality_field() {
        let json = serde_json::json!({
            "input": {"text": true, "vido": true},
            "output": {"text": true}
        });
        let err = serde_json::from_value::<CapabilityDeclaration>(json);
        assert!(
            err.is_err(),
            "unknown field 'vido' must be rejected by deny_unknown_fields"
        );
    }

    #[test]
    fn capability_declaration_missing_input_direction_preserves_unknown() {
        let declaration = serde_json::from_value::<CapabilityDeclaration>(serde_json::json!({
            "output": {"text": true}
        }))
        .expect("input and output directions are optional independently");
        assert_eq!(declaration.input, None);
        let output = declaration.output.expect("output direction present");
        assert!(output.text);
        assert!(!output.image);
    }

    #[test]
    fn provider_model_config_supports_optional_capabilities() {
        let json = serde_json::json!({
            "account_ref": "acct",
            "transport_ref": "tr",
            "model": "m",
            "capabilities": {
                "input": {"text": true, "image": true, "audio": false, "video": true, "pdf": false},
                "output": {"text": true, "audio": false, "image": false, "video": false, "pdf": false}
            }
        });
        let cfg: ProviderModelConfig =
            serde_json::from_value(json).expect("valid provider model with capabilities");
        assert!(cfg.capabilities.is_some());
        let caps = cfg.capabilities.unwrap();
        let input = caps.input.expect("input direction present");
        assert!(input.image);
        assert!(input.video);
        assert!(caps.output.is_some());
    }

    #[test]
    fn provider_model_config_omits_capabilities_by_default() {
        let json = serde_json::json!({
            "account_ref": "acct",
            "transport_ref": "tr",
            "model": "m"
        });
        let cfg: ProviderModelConfig =
            serde_json::from_value(json).expect("valid provider model without capabilities");
        assert!(cfg.capabilities.is_none());
    }

    #[test]
    fn provider_model_config_defaults_context_window_to_none_when_absent() {
        let json = serde_json::json!({
            "account_ref": "acct",
            "transport_ref": "tr",
            "model": "m"
        });
        let cfg: ProviderModelConfig =
            serde_json::from_value(json).expect("valid provider model without context_window");
        assert_eq!(cfg.context_window, None);
    }

    #[test]
    fn provider_model_config_deserializes_context_window_value() {
        let json = serde_json::json!({
            "account_ref": "acct",
            "transport_ref": "tr",
            "model": "m",
            "context_window": 1_000_000
        });
        let cfg: ProviderModelConfig =
            serde_json::from_value(json).expect("valid provider model with context_window");
        assert_eq!(cfg.context_window, Some(1_000_000));
    }

    #[test]
    fn provider_model_config_treats_null_context_window_as_none() {
        let json = serde_json::json!({
            "account_ref": "acct",
            "transport_ref": "tr",
            "model": "m",
            "context_window": null
        });
        let cfg: ProviderModelConfig =
            serde_json::from_value(json).expect("null context_window deserializes");
        assert_eq!(cfg.context_window, None);
    }

    #[test]
    fn provider_config_default_and_reference_start_enabled() {
        assert!(ProviderConfig::default().enabled);
        assert!(ProviderConfig::reference("model_a", 1).enabled);
    }

    #[test]
    fn provider_config_enabled_serde_omits_true_and_persists_false() {
        // Absent -> enabled == true, re-serialized without "enabled" key.
        let legacy = serde_json::json!({
            "provider_ref": "acct_model",
            "priority": 1
        });
        let parsed: ProviderConfig = serde_json::from_value(legacy.clone()).unwrap();
        assert!(parsed.enabled);
        let serialized = serde_json::to_value(&parsed).unwrap();
        assert_eq!(serialized, legacy);
        assert!(serialized.get("enabled").is_none());

        // Explicit true -> enabled == true, re-serialized without "enabled" key.
        let explicit_true = serde_json::json!({
            "provider_ref": "acct_model",
            "priority": 2,
            "enabled": true
        });
        let parsed_true: ProviderConfig = serde_json::from_value(explicit_true).unwrap();
        assert!(parsed_true.enabled);
        let serialized_true = serde_json::to_value(&parsed_true).unwrap();
        assert!(serialized_true.get("enabled").is_none());

        // Explicit false -> enabled == false, re-serialized WITH "enabled": false.
        let explicit_false = serde_json::json!({
            "provider_ref": "acct_model",
            "priority": 3,
            "enabled": false
        });
        let parsed_false: ProviderConfig = serde_json::from_value(explicit_false.clone()).unwrap();
        assert!(!parsed_false.enabled);
        let serialized_false = serde_json::to_value(&parsed_false).unwrap();
        assert_eq!(serialized_false, explicit_false);
        assert_eq!(
            serialized_false.get("enabled"),
            Some(&serde_json::Value::Bool(false))
        );
    }

    #[test]
    fn provider_config_enabled_seeded_property_roundtrip_invariant() {
        // Deterministic seeded PRNG (SplitMix64) sweeping random ProviderConfig
        // shapes and enabled encodings (absent / explicit true / explicit false).
        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            }
            fn next_bool(&mut self) -> bool {
                (self.next_u64() & 1) == 1
            }
            fn next_range(&mut self, upper: u64) -> u64 {
                self.next_u64() % upper
            }
        }

        let seed: u64 = 0x5EED_B1D1_E4AB_1E01;
        let mut rng = SplitMix64(seed);
        let formats = ["openai", "openai_responses", "anthropic"];
        let levels = ["off", "low", "medium", "high", "xhigh", "max"];

        for case_idx in 0..256u32 {
            let mode = rng.next_range(3); // 0 = absent, 1 = true, 2 = false
            let expected_enabled = mode != 2;
            let is_ref = rng.next_bool();
            let priority = rng.next_range(100) as u32;

            let mut obj = serde_json::Map::new();
            obj.insert("priority".to_string(), serde_json::json!(priority));
            match mode {
                0 => {}
                1 => {
                    obj.insert("enabled".to_string(), serde_json::json!(true));
                }
                _ => {
                    obj.insert("enabled".to_string(), serde_json::json!(false));
                }
            }
            if is_ref {
                obj.insert(
                    "provider_ref".to_string(),
                    serde_json::json!(format!("model_{case_idx}")),
                );
            } else {
                obj.insert(
                    "name".to_string(),
                    serde_json::json!(format!("inline_{case_idx}")),
                );
                obj.insert(
                    "endpoint".to_string(),
                    serde_json::json!(format!("https://provider-{case_idx}.example.test/v1")),
                );
                obj.insert(
                    "model".to_string(),
                    serde_json::json!(format!("upstream-{case_idx}")),
                );
                let fmt = formats[rng.next_range(formats.len() as u64) as usize];
                if fmt != "openai" {
                    obj.insert("format".to_string(), serde_json::json!(fmt));
                }
            }
            if rng.next_bool() {
                let mut thinking = serde_json::Map::new();
                for level in levels {
                    if rng.next_bool() {
                        thinking.insert(level.to_string(), serde_json::json!(level));
                    }
                }
                if !thinking.is_empty() {
                    obj.insert("thinking".to_string(), serde_json::Value::Object(thinking));
                }
            }
            if rng.next_bool() {
                obj.insert(
                    "models_dev_provider".to_string(),
                    serde_json::json!("openai"),
                );
            }
            if rng.next_bool() {
                obj.insert(
                    "post_quantum_key_exchange".to_string(),
                    serde_json::json!(rng.next_bool()),
                );
            }
            if rng.next_bool() {
                obj.insert(
                    "session_header".to_string(),
                    serde_json::json!(if rng.next_bool() {
                        "x-custom-session"
                    } else {
                        "off"
                    }),
                );
            }
            if rng.next_bool() {
                obj.insert(
                    "parameter_overrides".to_string(),
                    serde_json::json!({
                        "parameters": { "temperature": 0.5 },
                        "mode": if rng.next_bool() { "force_override" } else { "default_if_omitted" }
                    }),
                );
            }

            let input = serde_json::Value::Object(obj.clone());
            let decoded: ProviderConfig = serde_json::from_value(input.clone()).unwrap_or_else(|e| {
                panic!(
                    "seed={seed:#x} case={case_idx} counterexample={input}: deserialize failed: {e}"
                )
            });
            assert_eq!(
                decoded.enabled, expected_enabled,
                "seed={seed:#x} case={case_idx} counterexample={input}: enabled mismatch"
            );
            assert_eq!(
                decoded.priority, priority,
                "seed={seed:#x} case={case_idx} counterexample={input}: priority mismatch"
            );

            let encoded = serde_json::to_value(&decoded).unwrap_or_else(|e| {
                panic!(
                    "seed={seed:#x} case={case_idx} counterexample={input}: serialize failed: {e}"
                )
            });
            if expected_enabled {
                assert!(
                    encoded.get("enabled").is_none(),
                    "seed={seed:#x} case={case_idx} counterexample={input}: enabled=true must be omitted, got {encoded}"
                );
            } else {
                assert_eq!(
                    encoded.get("enabled"),
                    Some(&serde_json::Value::Bool(false)),
                    "seed={seed:#x} case={case_idx} counterexample={input}: enabled=false must be persisted, got {encoded}"
                );
            }

            // Re-decoding the serialized form must yield an identical canonical encoding.
            let redecoded: ProviderConfig = serde_json::from_value(encoded.clone()).unwrap();
            assert_eq!(
                redecoded.enabled, expected_enabled,
                "seed={seed:#x} case={case_idx} counterexample={input}: second round-trip enabled mismatch"
            );
            let reencoded = serde_json::to_value(&redecoded).unwrap();
            assert_eq!(
                reencoded, encoded,
                "seed={seed:#x} case={case_idx} counterexample={input}: serialization not idempotent"
            );
        }
    }
}
