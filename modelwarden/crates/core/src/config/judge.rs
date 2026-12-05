use serde::{Deserialize, Serialize};

use super::defaults::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JudgeReviewPolicy {
    FlaggedOnly,
    AllTools,
}

fn default_review_policy() -> JudgeReviewPolicy {
    JudgeReviewPolicy::FlaggedOnly
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "JudgeConfigInput")]
pub struct JudgeConfig {
    #[serde(default)]
    pub provider_chain: Vec<JudgeProvider>,

    #[serde(default = "default_review_policy")]
    pub review_policy: JudgeReviewPolicy,

    #[serde(default = "default_true")]
    pub fallback_on_error: bool,

    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,

    #[serde(default = "default_retries")]
    pub max_retries: u32,

    #[serde(default)]
    pub retry_on_rate_limit: bool,

    #[serde(default = "default_context_messages")]
    pub context_messages: u32,

    #[serde(default = "default_token_budget")]
    pub context_token_budget: u32,

    #[serde(default = "default_script_lines")]
    pub script_inspection_lines: u32,

    #[serde(default = "default_true")]
    pub include_tool_args: bool,

    #[serde(default = "default_truncation")]
    pub tool_part_truncation: u32,

    /// When true (default), attach a digest (sections present, SHA-256, byte
    /// size) of the assembled judge prompt to audit events, so an audit shows
    /// which context the judge actually received. Digests never contain prompt
    /// text.
    #[serde(default = "default_true")]
    pub log_prompts: bool,

    /// Maximum completion tokens the judge LLM may emit per request. Defaults
    /// to 2048 (reasoning models need headroom); explicit user values — even
    /// below 2048 — are respected.
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,

    #[serde(default)]
    pub blocked_prefixes: Vec<String>,

    /// Share file contents (referenced files, invoked scripts and the judge's
    /// own `read_file`) with the judge. Sensitive files are never shared and
    /// shared text is redacted either way. Omitted means on.
    #[serde(default = "default_true")]
    pub share_file_contents: bool,

    /// Always ask before a credential leaves the machine, even after the user
    /// approved it in the conversation. Adds that rule to the judge's
    /// instructions. Omitted means off.
    #[serde(default)]
    pub always_ask_credential_egress: bool,
    #[serde(skip)]
    compatibility: super::retired_judge::RetiredJudgeMetadata,
}

// Private Deserialize-only bridge: public Free fields keep their defaults;
// retired raw values are discarded after inert compatibility capture.
#[derive(Deserialize)]
struct JudgeConfigInput {
    #[serde(default)]
    provider_chain: Vec<JudgeProvider>,

    #[serde(default = "default_review_policy")]
    review_policy: JudgeReviewPolicy,

    #[serde(default = "default_true")]
    fallback_on_error: bool,

    #[serde(default = "default_timeout")]
    timeout_ms: u64,

    #[serde(default = "default_retries")]
    max_retries: u32,

    #[serde(default)]
    retry_on_rate_limit: bool,

    #[serde(default = "default_context_messages")]
    context_messages: u32,

    #[serde(default = "default_token_budget")]
    context_token_budget: u32,

    #[serde(default = "default_script_lines")]
    script_inspection_lines: u32,

    #[serde(default = "default_true")]
    include_tool_args: bool,

    #[serde(default = "default_truncation")]
    tool_part_truncation: u32,

    /// When true (default), attach a digest (sections present, SHA-256, byte
    /// size) of the assembled judge prompt to audit events, so an audit shows
    /// which context the judge actually received. Digests never contain prompt
    /// text.
    #[serde(default = "default_true")]
    log_prompts: bool,

    /// Maximum completion tokens the judge LLM may emit per request. Defaults
    /// to 2048 (reasoning models need headroom); explicit user values — even
    /// below 2048 — are respected.
    #[serde(default = "default_max_tokens")]
    max_tokens: u32,

    #[serde(default)]
    blocked_prefixes: Vec<String>,

    /// Share file contents (referenced files, invoked scripts and the judge's
    /// own `read_file`) with the judge. Sensitive files are never shared and
    /// shared text is redacted either way. Omitted means on.
    #[serde(default = "default_true")]
    share_file_contents: bool,

    /// Always ask before a credential leaves the machine, even after the user
    /// approved it in the conversation. Adds that rule to the judge's
    /// instructions. Omitted means off.
    #[serde(default)]
    always_ask_credential_egress: bool,
    #[serde(flatten)]
    retired: super::retired_judge::RawRetiredJudgeInput,
}
impl TryFrom<JudgeConfigInput> for JudgeConfig {
    type Error = super::retired_judge::RetiredJudgeError;
    fn try_from(input: JudgeConfigInput) -> Result<Self, Self::Error> {
        let compatibility = input.retired.try_into()?;
        Ok(Self {
            provider_chain: input.provider_chain,
            review_policy: input.review_policy,
            fallback_on_error: input.fallback_on_error,
            timeout_ms: input.timeout_ms,
            max_retries: input.max_retries,
            retry_on_rate_limit: input.retry_on_rate_limit,
            context_messages: input.context_messages,
            context_token_budget: input.context_token_budget,
            script_inspection_lines: input.script_inspection_lines,
            include_tool_args: input.include_tool_args,
            tool_part_truncation: input.tool_part_truncation,
            log_prompts: input.log_prompts,
            max_tokens: input.max_tokens,
            blocked_prefixes: input.blocked_prefixes,
            share_file_contents: input.share_file_contents,
            always_ask_credential_egress: input.always_ask_credential_egress,
            compatibility,
        })
    }
}

impl JudgeConfig {
    pub fn compatibility_metadata(&self) -> &super::retired_judge::RetiredJudgeMetadata {
        &self.compatibility
    }
    /// Normalize private facts to the exact document accepted by a publication.
    pub fn set_compatibility_metadata(
        &mut self,
        metadata: super::retired_judge::RetiredJudgeMetadata,
    ) {
        self.compatibility = metadata;
    }

    /// Configured Free chain slots; credentials remain unresolved until admission.
    pub fn configured_provider_count(&self) -> usize {
        self.provider_chain.len()
    }

    pub fn has_configured_providers(&self) -> bool {
        self.configured_provider_count() != 0
    }

    /// Chain slots the operator has left enabled.
    pub fn enabled_chain_slot_count(&self) -> usize {
        self.provider_chain
            .iter()
            .filter(|provider| provider.enabled)
            .count()
    }

    /// Slots are configured but none can run: every chain slot is disabled.
    /// Flagged calls then take the
    /// judge-unavailable path (`on_error`).
    pub fn every_slot_disabled(&self) -> bool {
        !self.provider_chain.is_empty() && self.enabled_chain_slot_count() == 0
    }

    /// Drop the results of disabled slots from a per-slot list aligned with
    /// `provider_chain` (the document resolver's one-result-per-row view),
    /// keeping chain order. Runtime chains use this; dashboard
    /// slot views keep the aligned list.
    pub fn retain_enabled_slots<T>(&self, aligned: Vec<T>) -> Vec<T> {
        debug_assert_eq!(aligned.len(), self.provider_chain.len());
        aligned
            .into_iter()
            .zip(&self.provider_chain)
            .filter_map(|(slot, provider)| provider.enabled.then_some(slot))
            .collect()
    }
}

impl Default for JudgeConfig {
    fn default() -> Self {
        Self {
            provider_chain: Vec::new(),
            review_policy: default_review_policy(),
            fallback_on_error: true,
            timeout_ms: default_timeout(),
            max_retries: default_retries(),
            retry_on_rate_limit: false,
            context_messages: default_context_messages(),
            context_token_budget: default_token_budget(),
            script_inspection_lines: default_script_lines(),
            include_tool_args: true,
            tool_part_truncation: default_truncation(),
            log_prompts: true,
            max_tokens: default_max_tokens(),
            blocked_prefixes: Vec::new(),
            share_file_contents: true,
            always_ask_credential_egress: false,
            compatibility: Default::default(),
        }
    }
}

/// One judge chain slot. Catalog or manual local shapes:
/// **referenced** — `provider_ref` points at a `provider_models` id and
/// endpoint/credential/auth are resolved from the catalog at read time
/// (none of the snapshot fields persist); **manual** — the operator-typed
/// snapshot `{model, endpoint, api_key}`, unchanged from v1. `serde`
/// defaults keep every pre-v2 config byte-compatible; `skip_serializing_if`
/// keeps ref-only entries free of snapshot fields (and blank manual keys
/// absent, so the blank-vs-placeholder ambiguity class cannot resurface).
/// `enabled` (absent = `true`, written only when `false`) keeps a slot in the
/// configuration while the runtime chain and failover skip it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "JudgeProviderInput")]
pub struct JudgeProvider {
    /// Operator switch for this slot. A disabled slot still counts as a
    /// configured provider: when every slot is disabled, flagged calls take
    /// the judge-unavailable path (`on_error`), never the no-judge path
    /// (`heuristics.unjudged_flag_action`).
    #[serde(
        default = "default_slot_enabled",
        skip_serializing_if = "is_slot_enabled"
    )]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_ref: Option<String>,
    /// Optional per-slot reasoning preference. `None` preserves the
    /// provider's default effort; the value is resolved against the
    /// provider's supported wire profile at request time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<crate::thinking::ThinkingLevel>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api_key: String,
    /// External credential for a manual slot, admitted with its configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_ref: Option<crate::credentials::SecretReference>,
}

// Private input-only compatibility guard. It is never serialized and does not
// restore a signed provider type or credential resolver. Omitted/null legacy
// data is harmless; any non-null retired slot must fail before reinterpretation.
#[derive(Deserialize)]
struct JudgeProviderInput {
    /// Operator switch for this slot. A disabled slot still counts as a
    /// configured provider: when every slot is disabled, flagged calls take
    /// the judge-unavailable path (`on_error`), never the no-judge path
    /// (`heuristics.unjudged_flag_action`).
    #[serde(
        default = "default_slot_enabled",
        skip_serializing_if = "is_slot_enabled"
    )]
    enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_ref: Option<String>,
    /// Optional per-slot reasoning preference. `None` preserves the
    /// provider's default effort; the value is resolved against the
    /// provider's supported wire profile at request time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reasoning_effort: Option<crate::thinking::ThinkingLevel>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    model: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    endpoint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    api_key: String,
    /// External credential for a manual slot, admitted with its configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api_key_ref: Option<crate::credentials::SecretReference>,
    #[serde(default, rename = "license_provider")]
    retired_license_provider: Option<serde_json::Value>,
}

impl TryFrom<JudgeProviderInput> for JudgeProvider {
    type Error = &'static str;

    fn try_from(input: JudgeProviderInput) -> Result<Self, Self::Error> {
        if input.retired_license_provider.is_some() {
            return Err(
                "judge.provider_chain[].license_provider: Retired signed-only Judge slots are unavailable in this edition",
            );
        }
        Ok(Self {
            enabled: input.enabled,
            provider_ref: input.provider_ref,
            reasoning_effort: input.reasoning_effort,
            model: input.model,
            endpoint: input.endpoint,
            api_key: input.api_key,
            api_key_ref: input.api_key_ref,
        })
    }
}

fn default_slot_enabled() -> bool {
    true
}

fn is_slot_enabled(enabled: &bool) -> bool {
    *enabled
}

/// Written by hand: a derived `Default` would make every new slot disabled.
impl Default for JudgeProvider {
    fn default() -> Self {
        Self {
            enabled: true,
            provider_ref: None,
            reasoning_effort: None,
            model: String::new(),
            endpoint: String::new(),
            api_key: String::new(),
            api_key_ref: None,
        }
    }
}

impl JudgeProvider {
    pub fn validate_key_reference(&self) -> Result<(), crate::credentials::CredentialError> {
        if let Some(reference) = &self.api_key_ref {
            if !self.api_key.is_empty() || self.provider_ref.is_some() {
                return Err(crate::credentials::CredentialError::InvalidReference);
            }
            crate::credentials::validate_secret_reference(reference)?;
        }
        Ok(())
    }

    /// Manual transport semantics are unchanged; credentials remain unresolved.
    pub fn manual_provider(&self) -> Result<super::ProviderConfig, &'static str> {
        if self.provider_ref.is_some() || self.validate_key_reference().is_err() {
            return Err("Manual Judge credential settings are invalid");
        }
        Ok(super::ProviderConfig {
            endpoint: self.endpoint.clone(),
            api_key: self.api_key.clone(),
            api_key_ref: self.api_key_ref.clone(),
            api_keys: if self.api_key.trim().is_empty() {
                Vec::new()
            } else {
                vec![self.api_key.clone()]
            },
            model: self.model.clone(),
            name: self.model.clone(),
            ..super::ProviderConfig::default()
        })
    }
}

impl std::fmt::Debug for JudgeProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("JudgeProvider")
            .field("enabled", &self.enabled)
            .field("provider_ref", &self.provider_ref)
            .field("reasoning_effort", &self.reasoning_effort)
            .field("model", &self.model)
            .field("credentials", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextSinksConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub workspace_listing: bool,
    #[serde(default)]
    pub git_status: bool,
    #[serde(default)]
    pub env_vars: bool,
    #[serde(default = "default_env_var_redact_keys")]
    pub env_var_redact_keys: Vec<String>,
}

impl Default for ContextSinksConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            workspace_listing: false,
            git_status: false,
            env_vars: false,
            env_var_redact_keys: default_env_var_redact_keys(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WrapperMode {
    #[default]
    Loopback,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WrapperRuntimeConfig {
    #[serde(default)]
    pub mode: WrapperMode,
    #[serde(default)]
    pub workspace_root: String,
}

impl Default for WrapperRuntimeConfig {
    fn default() -> Self {
        Self {
            mode: WrapperMode::Loopback,
            workspace_root: ".".into(),
        }
    }
}

impl std::fmt::Debug for WrapperRuntimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WrapperRuntimeConfig")
            .field("mode", &self.mode)
            .field("workspace_root", &self.workspace_root)
            .finish()
    }
}

#[cfg(test)]
mod serde_tests {
    use super::*;

    #[test]
    fn ref_only_entry_round_trips_without_snapshot_fields() {
        let provider: JudgeProvider =
            serde_json::from_str(r#"{"provider_ref": "crof_glm_5_3_flash"}"#).unwrap();
        assert_eq!(provider.provider_ref.as_deref(), Some("crof_glm_5_3_flash"));
        assert!(provider.model.is_empty());
        assert!(provider.endpoint.is_empty());
        assert!(provider.api_key.is_empty());

        let serialized = serde_json::to_value(&provider).unwrap();
        let object = serialized.as_object().unwrap();
        assert_eq!(
            object.get("provider_ref").and_then(|v| v.as_str()),
            Some("crof_glm_5_3_flash")
        );
        assert!(
            !object.contains_key("model")
                && !object.contains_key("endpoint")
                && !object.contains_key("api_key"),
            "ref-only entries must persist NONE of the snapshot fields, got: {object:?}"
        );
    }

    #[test]
    fn legacy_snapshot_entry_still_round_trips() {
        let provider: JudgeProvider = serde_json::from_str(
            r#"{"model": "judge-model", "endpoint": "https://judge.example/v1", "api_key": "sk-judge"}"#,
        )
        .unwrap();
        assert!(provider.provider_ref.is_none());
        assert_eq!(provider.model, "judge-model");
        assert_eq!(provider.endpoint, "https://judge.example/v1");
        assert_eq!(provider.api_key, "sk-judge");

        let serialized = serde_json::to_value(&provider).unwrap();
        assert_eq!(serialized["model"], "judge-model");
        assert_eq!(serialized["endpoint"], "https://judge.example/v1");
        assert_eq!(serialized["api_key"], "sk-judge");
        assert!(serialized.get("provider_ref").is_none());
    }

    #[test]
    fn blank_manual_key_serializes_omitted() {
        // Keyless manual entries (localhost judges) persist without an
        // api_key field at all — the blank-vs-placeholder ambiguity class
        // cannot resurface.
        let provider = JudgeProvider {
            enabled: true,
            provider_ref: None,
            reasoning_effort: None,
            model: "local-judge".into(),
            endpoint: "http://127.0.0.1:9919/v1".into(),
            api_key_ref: None,
            api_key: String::new(),
        };
        let serialized = serde_json::to_value(&provider).unwrap();
        assert!(serialized.get("api_key").is_none());
    }

    #[test]
    fn reasoning_effort_is_optional_and_canonical() {
        use crate::thinking::ThinkingLevel;

        let selected: JudgeProvider = serde_json::from_value(serde_json::json!({
            "model": "judge",
            "endpoint": "https://judge.example/v1",
            "reasoning_effort": "xhigh"
        }))
        .expect("canonical effort parses");
        assert_eq!(selected.reasoning_effort, Some(ThinkingLevel::XHigh));
        assert_eq!(
            serde_json::to_value(&selected).unwrap()["reasoning_effort"],
            "xhigh"
        );

        let provider_default: JudgeProvider = serde_json::from_value(serde_json::json!({
            "model": "judge",
            "endpoint": "https://judge.example/v1",
            "reasoning_effort": null
        }))
        .expect("null means provider default");
        assert_eq!(provider_default.reasoning_effort, None);
        assert!(
            serde_json::to_value(&provider_default)
                .unwrap()
                .get("reasoning_effort")
                .is_none()
        );
    }
}

#[cfg(test)]
mod slot_enabled_tests {
    use super::*;

    fn manual(model: &str, enabled: Option<bool>) -> serde_json::Value {
        let mut slot = serde_json::json!({
            "model": model,
            "endpoint": "https://judge.example.test/v1",
            "api_key": "judge-key"
        });
        if let Some(enabled) = enabled {
            slot["enabled"] = enabled.into();
        }
        slot
    }

    #[test]
    fn absent_means_enabled_and_only_false_is_written() {
        let absent: JudgeProvider = serde_json::from_value(manual("a", None)).unwrap();
        assert!(absent.enabled, "existing configs stay enabled");
        assert!(
            serde_json::to_value(&absent)
                .unwrap()
                .get("enabled")
                .is_none()
        );
        assert_eq!(serde_json::to_value(&absent).unwrap(), manual("a", None));

        let off: JudgeProvider = serde_json::from_value(manual("b", Some(false))).unwrap();
        assert!(!off.enabled);
        assert_eq!(serde_json::to_value(&off).unwrap()["enabled"], false);
        let round_trip: JudgeProvider =
            serde_json::from_value(serde_json::to_value(&off).unwrap()).unwrap();
        assert!(!round_trip.enabled);

        let on: JudgeProvider = serde_json::from_value(manual("c", Some(true))).unwrap();
        assert!(on.enabled);
        assert!(serde_json::to_value(&on).unwrap().get("enabled").is_none());
    }

    #[test]
    fn default_slot_is_enabled() {
        assert!(JudgeProvider::default().enabled);
        let spread = JudgeProvider {
            provider_ref: Some("catalog-model".into()),
            ..Default::default()
        };
        assert!(spread.enabled);
    }

    #[test]
    fn retain_enabled_slots_keeps_order_and_drops_disabled() {
        let judge: JudgeConfig = serde_json::from_value(serde_json::json!({
            "provider_chain": [manual("a", None), manual("b", Some(false)), manual("c", Some(true))]
        }))
        .unwrap();
        assert_eq!(judge.retain_enabled_slots(vec![0, 1, 2]), vec![0, 2]);
        assert_eq!(judge.enabled_chain_slot_count(), 2);
        assert_eq!(
            judge.configured_provider_count(),
            3,
            "disabled slots stay configured"
        );
        assert!(!judge.every_slot_disabled());
    }
}

#[cfg(test)]
mod retired_slot_compatibility_tests {
    use super::*;
    use serde_json::{Value, json};

    fn reject_retired_in(mut local_shape: Value) {
        for retired in [
            json!({"credential_ref":"retired-payload-private-sentinel","model":"signed-model","format":"openai","auth_style":"bearer"}),
            json!({}),
            json!("retired-payload-private-sentinel"),
            json!([]),
            json!(false),
            json!(0),
        ] {
            for enabled in [false, true] {
                local_shape["enabled"] = json!(enabled);
                local_shape["license_provider"] = retired.clone();
                let error = serde_json::from_value::<JudgeProvider>(local_shape.clone())
                    .expect_err("nonnull retired slot must not become local");
                let message = error.to_string();
                assert!(message.contains("Retired signed-only Judge slots are unavailable"));
                for forbidden in [
                    "retired-payload-private-sentinel",
                    "private-catalog-sentinel",
                    "private-manual-secret",
                    "private-manual.example.test",
                ] {
                    assert!(
                        !message.contains(forbidden),
                        "compatibility error must not echo input"
                    );
                }
            }
        }
    }

    #[test]
    fn nonnull_retired_shape_alone_never_becomes_an_empty_manual_slot() {
        reject_retired_in(json!({}));
    }

    #[test]
    fn nonnull_retired_shape_with_catalog_data_never_becomes_a_catalog_slot() {
        reject_retired_in(json!({"provider_ref":"private-catalog-sentinel"}));
    }

    #[test]
    fn nonnull_retired_shape_with_manual_data_never_becomes_a_manual_slot() {
        reject_retired_in(
            json!({"model":"local-model","endpoint":"https://private-manual.example.test/v1","api_key":"private-manual-secret"}),
        );
    }

    #[test]
    fn free_catalog_manual_and_key_reference_shapes_keep_null_legacy_compatibility() {
        let key_ref = crate::credentials::SecretReference::Environment {
            name: "MW_FREE_JUDGE_COMPAT_KEY".into(),
        };
        let inputs = [
            json!({"enabled":false,"provider_ref":"local-model-id"}),
            json!({"model":"manual-model","endpoint":"https://manual.example.test/v1","api_key":"synthetic-local-key"}),
            json!({"model":"referenced-key-model","endpoint":"https://manual.example.test/v1","api_key_ref":key_ref}),
        ];
        for (index, input) in inputs.into_iter().enumerate() {
            for with_null in [false, true] {
                let mut value = input.clone();
                if with_null {
                    value["license_provider"] = Value::Null;
                }
                let slot: JudgeProvider = serde_json::from_value(value).unwrap();
                assert_eq!(slot.enabled, index != 0);
                assert!(slot.reasoning_effort.is_none());
                assert!(slot.validate_key_reference().is_ok());
                let serialized = serde_json::to_value(&slot).unwrap();
                assert_eq!(
                    serialized, input,
                    "canonical existing public serialization is unchanged"
                );
                assert!(serialized.get("license_provider").is_none());
                if index == 0 {
                    assert_eq!(slot.provider_ref.as_deref(), Some("local-model-id"));
                    assert!(slot.manual_provider().is_err());
                } else {
                    let provider = slot.manual_provider().unwrap();
                    assert_eq!(provider.model, slot.model);
                    assert_eq!(provider.endpoint, slot.endpoint);
                    assert_eq!(provider.api_key, slot.api_key);
                    assert_eq!(provider.api_key_ref, slot.api_key_ref);
                }
            }
        }
    }

    #[test]
    fn defaults_and_unrelated_unknown_fields_keep_existing_compatibility() {
        let slot: JudgeProvider = serde_json::from_value(
            json!({"future_optional_hint":{"opaque":true},"license_provider":null}),
        )
        .unwrap();
        let default = JudgeProvider::default();
        assert!(slot.enabled && default.enabled);
        assert!(slot.provider_ref.is_none() && slot.reasoning_effort.is_none());
        assert!(slot.model.is_empty() && slot.endpoint.is_empty() && slot.api_key.is_empty());
        assert!(slot.api_key_ref.is_none());
        assert_eq!(serde_json::to_value(slot).unwrap(), json!({}));
        assert_eq!(serde_json::to_value(default).unwrap(), json!({}));
    }

    #[test]
    fn ordinary_key_reference_validation_is_not_weakened_by_null_compatibility() {
        let reference = crate::credentials::SecretReference::Environment {
            name: "MW_FREE_JUDGE_COMPAT_KEY".into(),
        };
        for shape in [
            json!({"model":"m","endpoint":"https://manual.example.test/v1","api_key":"synthetic-local-key","api_key_ref":reference.clone(),"license_provider":null}),
            json!({"provider_ref":"local-model-id","api_key_ref":reference,"license_provider":null}),
        ] {
            let slot: JudgeProvider = serde_json::from_value(shape).unwrap();
            assert!(slot.validate_key_reference().is_err());
            assert!(slot.manual_provider().is_err());
        }
    }

    #[test]
    fn typed_input_still_rejects_duplicate_fields_instead_of_roundtripping_through_value() {
        assert!(serde_json::from_str::<JudgeProvider>(r#"{"model":"one","model":"two"}"#).is_err());
        assert!(
            serde_json::from_str::<JudgeProvider>(
                r#"{"license_provider":null,"license_provider":null}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<JudgeProvider>(
                r#"{"license_provider":{"credential_ref":"retired"},"license_provider":null}"#
            )
            .is_err()
        );
    }

    #[test]
    fn a_nonnull_retired_slot_rejects_the_whole_config_and_names_its_field() {
        for local_shape in [
            serde_json::json!({}),
            serde_json::json!({"provider_ref":"private-catalog-sentinel"}),
            serde_json::json!({"model":"manual-model","endpoint":"https://private-manual.example.test/v1","api_key":"private-manual-secret"}),
        ] {
            let mut rejected = local_shape;
            rejected["license_provider"] = serde_json::json!({"credential_ref":"retired-payload-private-sentinel","model":"signed-model"});
            let mut document =
                serde_json::to_value(crate::config::ModelWardenConfig::default_valid()).unwrap();
            document["judge"]["provider_chain"] = serde_json::json!([
                {"model":"first-local","endpoint":"https://first.example.test/v1"},
                rejected,
                {"model":"last-local","endpoint":"https://last.example.test/v1"},
            ]);
            let error = serde_json::from_value::<crate::config::ModelWardenConfig>(document)
                .expect_err("whole configuration must be rejected; never drop just a slot");
            let message = error.to_string();
            assert!(message.contains("judge.provider_chain[].license_provider"));
            for forbidden in [
                "retired-payload-private-sentinel",
                "private-catalog-sentinel",
                "private-manual-secret",
                "private-manual.example.test",
            ] {
                assert!(!message.contains(forbidden));
            }
        }
    }
}
