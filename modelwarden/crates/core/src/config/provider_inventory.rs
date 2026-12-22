use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    ModelWardenConfig, PROVIDER_CONFIG_VERSION, ProviderAccountConfig, ProviderAuthStyle,
    ProviderConfig, ProviderModelConfig, ProviderTransportConfig,
};
use crate::types::ProviderFormat;

pub const LEGACY_PROVIDER_STORAGE_ROUTE: &str = "_provider_storage";
pub const OPENCODE_GO_ACCOUNT_ID: &str = "opencode_go";
pub const OPENCODE_GO_BASE_URL: &str = "https://opencode.ai/zen/go/v1";
pub const OPENCODE_GO_MODELS_URL: &str = "https://opencode.ai/zen/go/v1/models";
/// OpenCode Go's per-format address (opencode.ai/docs/go, 2026-10-17): Chat
/// Completions and Responses under the OpenAI base, Messages under the
/// Anthropic base, and the models list at its own URL. Recognized beside
/// OPENCODE_GO_BASE_URL and never merged with it.
pub const OPENCODE_GO_INFERENCE_OPENAI_BASE: &str = "https://opencode.ai/inference/go/openai/v1";
pub const OPENCODE_GO_INFERENCE_ANTHROPIC_BASE: &str =
    "https://opencode.ai/inference/go/anthropic/v1";
pub const OPENCODE_GO_INFERENCE_MODELS_URL: &str = "https://opencode.ai/inference/go/v1/models";
// Models per endpoint as opencode.ai/docs/go lists them (2026-10-17), then
// older models the page dropped but the Go models list still serves, on the
// transport they used before. Gemini models use Google's own path and format,
// which these transports do not cover.
pub const OPENCODE_GO_CHAT_MODELS: &[&str] = &[
    "glm-5.3-flash",
    "glm-5.3",
    "glm-5.2",
    "kimi-k3",
    "kimi-k2.7-code",
    "longcat-2.0",
    "deepseek-v4.1-flash",
    "deepseek-v4-pro",
    "mimo-v2.6-flash",
    "mimo-v2.6-pro",
    "mimo-v2.5",
    "mimo-v2.5-pro",
    "hy4-preview",
    "hy3",
    "space-bunny",
    "longcat-2.5-preview-free",
    "step-5-preview",
    "beam-free",
    "glm-5.1",
    "kimi-k2.6",
];
pub const OPENCODE_GO_MESSAGES_MODELS: &[&str] = &[
    "claude-haiku-5-5",
    "minimax-m3",
    "qwen3.8-max",
    "qwen3.8-flash",
    "qwen3.7-plus",
    "minimax-m2.7",
    "minimax-m2.5",
    "qwen3.7-max",
    "qwen3.6-plus",
];
pub const OPENCODE_GO_RESPONSES_MODELS: &[&str] = &[
    "grok-4.7",
    "gpt-6-luna",
    "gpt-5.6-luna",
    "muse-spark-1.3-contributor",
    "muse-spark-1.2-contributor",
];

pub fn opencode_go_transport_for_model(model: &str) -> Option<&'static str> {
    let model = model.trim();
    if OPENCODE_GO_CHAT_MODELS
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(model))
    {
        Some("chat")
    } else if OPENCODE_GO_MESSAGES_MODELS
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(model))
    {
        Some("messages")
    } else if OPENCODE_GO_RESPONSES_MODELS
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(model))
    {
        Some("responses")
    } else {
        None
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderMigrationReport {
    pub accounts_created: usize,
    pub transports_created: usize,
    pub models_created: usize,
    pub route_entries_migrated: usize,
    pub unassigned_models_migrated: usize,
    pub renamed_conflicts: Vec<String>,
}

impl ModelWardenConfig {
    pub fn resolve_provider_config(
        &self,
        route_provider: &ProviderConfig,
    ) -> Result<ProviderConfig, String> {
        self.resolve_provider_projection(route_provider, true)
    }

    /// Resolve routing and transport metadata without copying a static key or
    /// pool into the result. Runtime callers apply an admitted local snapshot
    /// and verified signed authority separately. A reference's availability is
    /// not inferred from an empty key in this metadata-only projection.
    pub fn resolve_provider_metadata(
        &self,
        route_provider: &ProviderConfig,
    ) -> Result<ProviderConfig, String> {
        self.resolve_provider_projection(route_provider, false)
    }

    fn resolve_provider_projection(
        &self,
        route_provider: &ProviderConfig,
        include_literal_credentials: bool,
    ) -> Result<ProviderConfig, String> {
        route_provider
            .validate_key_reference()
            .map_err(|_| "Inline provider credential settings are invalid".to_owned())?;
        let Some(provider_ref) = route_provider.provider_ref.as_deref() else {
            if include_literal_credentials
                && route_provider.api_key_ref.is_some()
                && route_provider.auth_style != Some(ProviderAuthStyle::None)
            {
                return Err(
                    "Inline provider credentials require prepared runtime resolution".into(),
                );
            }
            let mut result = route_provider.clone();
            if !include_literal_credentials {
                result.api_key.clear();
                result.api_keys.clear();
            }
            result.resolved_parameters =
                super::resolve_route_parameters(None, route_provider.parameter_overrides.as_ref());
            return Ok(result);
        };
        let model = self.provider_models.get(provider_ref).ok_or_else(|| {
            format!("provider reference '{provider_ref}' does not exist in provider_models")
        })?;
        let account = self
            .provider_accounts
            .get(&model.account_ref)
            .ok_or_else(|| {
                format!(
                    "provider model '{provider_ref}' references missing account '{}'",
                    model.account_ref
                )
            })?;
        let transport = account
            .transports
            .get(&model.transport_ref)
            .ok_or_else(|| {
                format!(
                    "provider model '{provider_ref}' references missing transport '{}.{}'",
                    model.account_ref, model.transport_ref
                )
            })?;

        let (api_key, api_keys) = if !include_literal_credentials
            || transport.auth_style == ProviderAuthStyle::None
        {
            (String::new(), Vec::new())
        } else if account.uses_secret_references() {
            // A source reference is not an empty/no-auth credential. Runtime
            // consumers must explicitly supply their prepared snapshot.
            return Err("Provider account credentials require prepared runtime resolution".into());
        } else {
            (account.api_key.clone(), account.effective_api_keys())
        };

        let resolved_parameters = super::resolve_route_parameters(
            model.default_parameters.as_ref(),
            route_provider.parameter_overrides.as_ref(),
        );

        Ok(ProviderConfig {
            enabled: route_provider.enabled,
            provider_ref: Some(provider_ref.to_string()),
            name: provider_ref.to_string(),
            endpoint: transport.endpoint.clone(),
            api_key,
            api_key_ref: None,
            api_keys,
            context_window: model.context_window,
            transport_inferred: model.transport_inferred,
            auth: account.auth.clone(),
            format: transport.format.clone(),
            priority: route_provider.priority,
            model: model.model.clone(),
            auth_style: Some(transport.auth_style.clone()),
            // The binding owns its schedule, thinking override, and parameter
            // overrides; referenced definitions never carry them, so these
            // clones cannot overwrite a definition-side value.
            time_schedule: route_provider.time_schedule.clone(),
            thinking: route_provider.thinking.clone(),
            parameter_overrides: route_provider.parameter_overrides.clone(),
            resolved_parameters,
            judge_reasoning_effort: None,
            judge_parameters: None,
            judge_custom_instructions: None,
            judge_instruction_mode: super::JudgeInstructionMode::Append,
            // The binding's own models.dev provider (catalog levels, output
            // clamp, context fallback), as the Routing page reads it.
            models_dev_provider: route_provider.models_dev_provider.clone(),
            post_quantum_key_exchange: transport
                .post_quantum_key_exchange
                .or(route_provider.post_quantum_key_exchange),
            session_header: transport
                .session_header
                .clone()
                .or_else(|| route_provider.session_header.clone()),
        })
    }

    /// Resolve all enabled bindings in `route_name`, skipping bindings whose
    /// `enabled` flag is `false`.
    pub fn resolved_route_providers(
        &self,
        route_name: &str,
    ) -> Result<Vec<ProviderConfig>, String> {
        self.route
            .get(route_name)
            .ok_or_else(|| format!("route '{route_name}' does not exist"))?
            .iter()
            .filter(|provider| provider.enabled)
            .map(|provider| self.resolve_provider_config(provider))
            .collect()
    }

    /// Sorted list of configured routes (excluding `_provider_storage`) that
    /// have at least one binding and have every binding disabled.
    pub fn routes_with_all_bindings_disabled(&self) -> Vec<&str> {
        let mut disabled_routes: Vec<&str> = self
            .route
            .iter()
            .filter(|(name, providers)| {
                name.as_str() != LEGACY_PROVIDER_STORAGE_ROUTE
                    && super::all_route_bindings_disabled(providers)
            })
            .map(|(name, _)| name.as_str())
            .collect();
        disabled_routes.sort_unstable();
        disabled_routes
    }

    /// Resolved judge chain view (judge-chain v2 symlink plan): one result
    /// per `judge.provider_chain` slot, aligned by index. Referenced entries
    /// resolve through the provider catalog (endpoint/credential/auth/format
    /// derived at read time — nothing snapshotted); manual entries resolve to
    /// their own fields. A dangling ref is an `Err` at its own index —
    /// callers skip the slot (error-level log, route.rs parity) and keep
    /// judging with the rest. Lives in mw-core because the proxy also
    /// consumes it (debug/replay judge path) and cannot depend on mw-proxy.
    pub fn resolve_judge_chain(&self) -> Vec<Result<ProviderConfig, String>> {
        self.resolve_judge_chain_with_license_resolver(|_| {
            Err("Licensed judge provider unavailable: verified license policy required".into())
        })
    }

    /// The caller supplies verified authority without coupling core to the
    /// license or proxy crates. Results retain the original chain positions.
    pub fn resolve_judge_chain_with_license_resolver(
        &self,
        resolve_license: impl FnMut(&super::JudgeLicenseProviderRef) -> Result<ProviderConfig, String>,
    ) -> Vec<Result<ProviderConfig, String>> {
        self.resolve_judge_chain_with_resolvers(resolve_license, |reference| {
            self.resolve_provider_config(&ProviderConfig::reference(reference, 0))
        })
    }

    /// Resolve the original ordered slots using request-owned credential
    /// authority. Core validates slot shape; callers supply admitted catalog
    /// credentials and, when available, verified license credentials.
    pub fn resolve_judge_chain_with_resolvers(
        &self,
        resolve_license: impl FnMut(&super::JudgeLicenseProviderRef) -> Result<ProviderConfig, String>,
        resolve_catalog: impl FnMut(&str) -> Result<ProviderConfig, String>,
    ) -> Vec<Result<ProviderConfig, String>> {
        self.resolve_judge_chain_with_all_resolvers(resolve_license, resolve_catalog, |provider| {
            let binding = provider.manual_provider().map_err(str::to_owned)?;
            if binding.api_key_ref.is_some() {
                return Err("Manual Judge credentials require prepared runtime resolution".into());
            }
            Ok(binding)
        })
    }

    pub fn resolve_judge_chain_with_all_resolvers(
        &self,
        mut resolve_license: impl FnMut(
            &super::JudgeLicenseProviderRef,
        ) -> Result<ProviderConfig, String>,
        mut resolve_catalog: impl FnMut(&str) -> Result<ProviderConfig, String>,
        mut resolve_manual: impl FnMut(&super::JudgeProvider) -> Result<ProviderConfig, String>,
    ) -> Vec<Result<ProviderConfig, String>> {
        self.judge
            .provider_chain
            .iter()
            .map(|provider| {
                let catalog_defaults = provider
                    .provider_ref
                    .as_deref()
                    .and_then(|provider_ref| self.provider_models.get(provider_ref))
                    .and_then(|model| model.default_parameters.as_ref());
                let judge_parameters = provider.effective_parameters(catalog_defaults);
                let reasoning_effort = judge_parameters
                    .as_ref()
                    .and_then(|params| params.reasoning_effort);
                let judge_custom_instructions = provider
                    .custom_instructions
                    .as_deref()
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .map(str::to_owned);
                let judge_instruction_mode = provider.instruction_mode;
                provider
                    .validate_key_reference()
                    .map_err(|_| "Judge credential settings are invalid".to_owned())?;
                let resolved = if let Some(reference) = &provider.license_provider {
                    if provider.provider_ref.is_some()
                        || !provider.model.is_empty()
                        || !provider.endpoint.is_empty()
                        || !provider.api_key.is_empty()
                    {
                        return Err(
                            "Licensed judge provider cannot combine reference and inline fields"
                                .into(),
                        );
                    }
                    reference.validate().map_err(str::to_owned)?;
                    resolve_license(reference)
                } else {
                    match provider.provider_ref.as_deref() {
                        Some(provider_ref) => resolve_catalog(provider_ref),
                        // Manual snapshot entry: carries its own credential — the
                        // singular key doubles as the (single-element) effective pool.
                        None => resolve_manual(provider),
                    }
                }?;
                Ok({
                    let mut resolved = resolved;
                    resolved.judge_reasoning_effort = reasoning_effort;
                    resolved.judge_parameters = judge_parameters;
                    resolved.judge_custom_instructions = judge_custom_instructions;
                    resolved.judge_instruction_mode = judge_instruction_mode;
                    resolved
                })
            })
            .collect()
    }

    /// The dashboard label of a provider account: its display name, else its
    /// id. When another account shares the display name (ignoring case and
    /// surrounding spaces), the label also names the id, so two accounts
    /// never look alike (I080, owner choice A). Unique names are unchanged.
    pub fn provider_account_label(&self, account_id: &str) -> String {
        let name = self
            .provider_accounts
            .get(account_id)
            .map_or("", |account| account.display_name.trim());
        if name.is_empty() {
            return account_id.to_string();
        }
        let key = name.to_lowercase();
        let shared = self
            .provider_accounts
            .iter()
            .any(|(id, other)| id != account_id && other.display_name.trim().to_lowercase() == key);
        if shared {
            format!("{name} ({account_id})")
        } else {
            name.to_string()
        }
    }

    pub fn provider_account_ref(&self, provider: &ProviderConfig) -> Option<&str> {
        let provider_ref = provider.provider_ref.as_deref()?;
        self.provider_models
            .get(provider_ref)
            .map(|model| model.account_ref.as_str())
    }

    pub fn has_legacy_provider_entries(&self) -> bool {
        self.route
            .values()
            .flatten()
            .any(|provider| !provider.is_reference() && provider.api_key_ref.is_none())
    }

    pub fn migrate_legacy_provider_config(&mut self) -> ProviderMigrationReport {
        let mut report = ProviderMigrationReport::default();
        let mut shape_to_model_id = HashMap::<String, String>::new();
        let mut used_model_ids = self.provider_models.keys().cloned().collect::<HashSet<_>>();
        let mut account_keys = existing_account_keys(&self.provider_accounts);

        let mut route_names = self.route.keys().cloned().collect::<Vec<_>>();
        route_names.sort();
        for route_name in route_names {
            let providers = self.route.get(&route_name).cloned().unwrap_or_default();
            let mut migrated = Vec::with_capacity(providers.len());
            for provider in providers {
                if provider.is_reference() || provider.api_key_ref.is_some() {
                    migrated.push(provider);
                    continue;
                }

                let shape = provider_shape(&provider);
                let model_id = if let Some(existing) = shape_to_model_id.get(&shape) {
                    existing.clone()
                } else {
                    let (account_id, transport_id) = ensure_account_transport(
                        &provider,
                        &mut self.provider_accounts,
                        &mut account_keys,
                        &mut report,
                    );
                    let requested_id = safe_id(&provider.name, "provider");
                    let model_id = unique_id(&requested_id, &mut used_model_ids);
                    if model_id != requested_id {
                        report
                            .renamed_conflicts
                            .push(format!("{} -> {}", provider.name, model_id));
                    }
                    self.provider_models.insert(
                        model_id.clone(),
                        ProviderModelConfig {
                            account_ref: account_id,
                            transport_ref: transport_id,
                            model: provider.model.clone(),
                            transport_inferred: false,
                            capabilities: None,
                            context_window: None,
                            default_parameters: None,
                            catalog_filled: false,
                        },
                    );
                    shape_to_model_id.insert(shape, model_id.clone());
                    report.models_created += 1;
                    model_id
                };

                if route_name == LEGACY_PROVIDER_STORAGE_ROUTE {
                    report.unassigned_models_migrated += 1;
                } else {
                    let mut migrated_ref = ProviderConfig::reference(model_id, provider.priority);
                    migrated_ref.enabled = provider.enabled;
                    migrated_ref.time_schedule = provider.time_schedule.clone();
                    migrated_ref.thinking = provider.thinking.clone();
                    migrated_ref.parameter_overrides = provider.parameter_overrides.clone();
                    migrated.push(migrated_ref);
                    report.route_entries_migrated += 1;
                }
            }

            if route_name == LEGACY_PROVIDER_STORAGE_ROUTE {
                self.route.remove(&route_name);
            } else {
                self.route.insert(route_name, migrated);
            }
        }
        self.provider_config_version = PROVIDER_CONFIG_VERSION;
        report
    }
}

fn ensure_account_transport(
    provider: &ProviderConfig,
    accounts: &mut BTreeMap<String, ProviderAccountConfig>,
    account_keys: &mut HashMap<String, String>,
    report: &mut ProviderMigrationReport,
) -> (String, String) {
    let base_endpoint = canonical_transport_base(&provider.endpoint);
    let (requested_transport_id, effective_format) = effective_transport(provider);
    let account_key = account_shape(provider, &base_endpoint);
    let account_id = if let Some(existing) = account_keys.get(&account_key) {
        existing.clone()
    } else if is_opencode_go_endpoint(&provider.endpoint) {
        unique_map_id(OPENCODE_GO_ACCOUNT_ID, accounts)
    } else {
        let host = reqwest::Url::parse(&base_endpoint)
            .ok()
            .and_then(|url| url.host_str().map(str::to_string))
            .unwrap_or_else(|| provider.name.clone());
        let base = safe_id(trim_common_host_suffix(&host), "provider");
        unique_map_id(&base, accounts)
    };

    if !accounts.contains_key(&account_id) {
        accounts.insert(
            account_id.clone(),
            ProviderAccountConfig {
                display_name: if account_id == OPENCODE_GO_ACCOUNT_ID {
                    "OpenCode Go".into()
                } else {
                    display_name_from_id(&account_id)
                },
                api_key: provider.api_key.clone(),
                api_keys: Vec::new(),
                api_key_ref: None,
                api_key_refs: Vec::new(),
                auth: provider.auth.clone(),
                transports: BTreeMap::new(),
            },
        );
        account_keys.insert(account_key, account_id.clone());
        report.accounts_created += 1;
    }

    let account = accounts
        .get_mut(&account_id)
        .expect("account was inserted or already existed");
    let transport_id = match account.transports.get(&requested_transport_id) {
        Some(existing)
            if existing.endpoint.trim_end_matches('/') != base_endpoint
                || existing.format != effective_format =>
        {
            unique_map_id(&requested_transport_id, &account.transports)
        }
        _ => requested_transport_id,
    };
    if !account.transports.contains_key(&transport_id) {
        account.transports.insert(
            transport_id.clone(),
            ProviderTransportConfig {
                endpoint: base_endpoint,
                format: effective_format,
                auth_style: provider.auth_style.clone().unwrap_or_default(),
                post_quantum_key_exchange: provider.post_quantum_key_exchange,
                session_header: provider.session_header.clone(),
            },
        );
        report.transports_created += 1;
    }
    (account_id, transport_id)
}

/// Generalized transport inference (megaplan W1.2): endpoint-suffix rules
/// apply to ANY endpoint; the OpenCode Go seed lists are DEMOTED to hints
/// that only ever apply on OpenCode Go endpoints. `model_hint` is the
/// binding's model id, consulted ONLY for the seed lookup. `None` = the
/// caller decides (account default / explicit transport / rejection).
pub fn infer_transport(base_endpoint: &str, model_hint: &str) -> Option<(String, ProviderFormat)> {
    let endpoint = base_endpoint.trim().trim_end_matches('/');
    if endpoint.ends_with("/messages") {
        return Some(("messages".into(), ProviderFormat::Anthropic));
    }
    if endpoint.ends_with("/chat/completions") {
        return Some(("chat".into(), ProviderFormat::OpenAI));
    }
    if endpoint.ends_with("/responses") {
        return Some(("responses".into(), ProviderFormat::OpenAIResponses));
    }
    if let Some(address) = opencode_go_address(base_endpoint) {
        // An inference/go base serves only its own family's transports.
        return match opencode_go_transport_for_model(model_hint) {
            Some(seed) if !address.serves(seed) => None,
            Some("chat") => Some(("chat".into(), ProviderFormat::OpenAI)),
            Some("messages") => Some(("messages".into(), ProviderFormat::Anthropic)),
            Some("responses") => Some(("responses".into(), ProviderFormat::OpenAIResponses)),
            _ => None,
        };
    }
    None
}

fn effective_transport(provider: &ProviderConfig) -> (String, ProviderFormat) {
    if let Some((transport_id, format)) = infer_transport(&provider.endpoint, &provider.model) {
        return (transport_id, format);
    }
    (transport_id(&provider.format), provider.format.clone())
}

fn existing_account_keys(
    accounts: &BTreeMap<String, ProviderAccountConfig>,
) -> HashMap<String, String> {
    let mut keys = HashMap::new();
    for (account_id, account) in accounts {
        // A protected account is not equivalent to an inline provider whose
        // literal key happens to be empty. Legacy migration cannot compare
        // recovered values or merge new providers into that authority.
        if account.uses_secret_references() {
            continue;
        }
        for transport in account.transports.values() {
            let auth = serde_json::to_string(&account.auth).unwrap_or_default();
            keys.entry(format!(
                "{}\n{}\n{}",
                transport.endpoint.trim_end_matches('/'),
                account.api_key,
                auth
            ))
            .or_insert_with(|| account_id.clone());
        }
    }
    keys
}

fn account_shape(provider: &ProviderConfig, base_endpoint: &str) -> String {
    let auth = serde_json::to_string(&provider.auth).unwrap_or_default();
    format!("{base_endpoint}\n{}\n{auth}", provider.api_key)
}

fn provider_shape(provider: &ProviderConfig) -> String {
    let auth = serde_json::to_string(&provider.auth).unwrap_or_default();
    format!(
        "{}\n{}\n{}\n{}\n{}\n{:?}",
        provider.name,
        canonical_transport_base(&provider.endpoint),
        provider.model,
        provider.format.as_wire_format(),
        provider.api_key,
        auth
    )
}

fn canonical_transport_base(endpoint: &str) -> String {
    let endpoint = endpoint.trim().trim_end_matches('/');
    // Each OpenCode Go address keeps its own base, so the two are never merged.
    match opencode_go_address(endpoint) {
        Some(OpenCodeGoAddress::Zen) => return OPENCODE_GO_BASE_URL.into(),
        Some(OpenCodeGoAddress::InferenceOpenAi) => {
            return OPENCODE_GO_INFERENCE_OPENAI_BASE.into();
        }
        Some(OpenCodeGoAddress::InferenceAnthropic) => {
            return OPENCODE_GO_INFERENCE_ANTHROPIC_BASE.into();
        }
        None => {}
    }
    for suffix in ["/chat/completions", "/messages", "/responses"] {
        if let Some(base) = endpoint.strip_suffix(suffix) {
            return base.trim_end_matches('/').to_string();
        }
    }
    endpoint.to_string()
}

/// The OpenCode Go address an endpoint names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenCodeGoAddress {
    /// `zen/go/v1`, every transport on one base.
    Zen,
    /// `inference/go/openai/v1`: Chat Completions and Responses.
    InferenceOpenAi,
    /// `inference/go/anthropic/v1`: Messages.
    InferenceAnthropic,
}

impl OpenCodeGoAddress {
    /// The fixed base of a canonical transport at this address.
    pub fn transport_base(self, transport_id: &str) -> &'static str {
        match (self, transport_id) {
            (Self::Zen, _) => OPENCODE_GO_BASE_URL,
            (_, "messages") => OPENCODE_GO_INFERENCE_ANTHROPIC_BASE,
            _ => OPENCODE_GO_INFERENCE_OPENAI_BASE,
        }
    }

    /// The fixed models list URL of this address.
    pub fn models_url(self) -> &'static str {
        match self {
            Self::Zen => OPENCODE_GO_MODELS_URL,
            _ => OPENCODE_GO_INFERENCE_MODELS_URL,
        }
    }

    /// Whether an endpoint at this address serves the canonical transport.
    pub fn serves(self, transport_id: &str) -> bool {
        match self {
            Self::Zen => true,
            Self::InferenceOpenAi => matches!(transport_id, "chat" | "responses"),
            Self::InferenceAnthropic => transport_id == "messages",
        }
    }

    pub fn is_inference(self) -> bool {
        !matches!(self, Self::Zen)
    }
}

/// Which OpenCode Go address an endpoint names. Matching is exact: the zen/go
/// base or its chat and messages paths (as before), or one of the five
/// inference/go endpoints with at most one trailing slash. Anything else is not
/// OpenCode Go: another host or port, userinfo, a query or fragment, a dot
/// segment, another case or the Gemini path.
pub fn opencode_go_address(endpoint: &str) -> Option<OpenCodeGoAddress> {
    let trimmed = endpoint.trim();
    let zen = trimmed.trim_end_matches('/');
    if zen == OPENCODE_GO_BASE_URL
        || zen == format!("{OPENCODE_GO_BASE_URL}/chat/completions")
        || zen == format!("{OPENCODE_GO_BASE_URL}/messages")
    {
        return Some(OpenCodeGoAddress::Zen);
    }
    let exact = trimmed.strip_suffix('/').unwrap_or(trimmed);
    if exact == OPENCODE_GO_INFERENCE_OPENAI_BASE
        || exact == format!("{OPENCODE_GO_INFERENCE_OPENAI_BASE}/chat/completions")
        || exact == format!("{OPENCODE_GO_INFERENCE_OPENAI_BASE}/responses")
    {
        return Some(OpenCodeGoAddress::InferenceOpenAi);
    }
    if exact == OPENCODE_GO_INFERENCE_ANTHROPIC_BASE
        || exact == format!("{OPENCODE_GO_INFERENCE_ANTHROPIC_BASE}/messages")
    {
        return Some(OpenCodeGoAddress::InferenceAnthropic);
    }
    None
}

pub const OPENCODE_SESSION_HEADER: &str = "x-opencode-session";
pub const COMMAND_CODE_SESSION_HEADER: &str = "commandcode-session-id";
pub const SESSION_HEADER_OFF: &str = "off";
pub const MAX_SESSION_HEADER_NAME_LEN: usize = 64;

const FORBIDDEN_SESSION_HEADER_PREFIXES: &[&str] = &[
    "x-modelwarden-",
    "x-mw-",
    "sec-",
    "proxy-",
    "x-forwarded-",
    "x-amz-",
    "cf-",
];

const FORBIDDEN_SESSION_HEADER_NAMES: &[&str] = &[
    "none",
    "authorization",
    "cookie",
    "cookie2",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "chatgpt-account-id",
    "www-authenticate",
    "host",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "content-length",
    "content-type",
    "content-encoding",
    "accept",
    "accept-encoding",
    "origin",
    "referer",
    "forwarded",
    "via",
    "x-real-ip",
    "x-original-url",
    "x-rewrite-url",
    "anthropic-version",
    "anthropic-beta",
    "openai-beta",
    "openai-organization",
    "openai-project",
    "mcp-protocol-version",
];

pub fn is_opencode_go_endpoint(endpoint: &str) -> bool {
    opencode_go_address(endpoint).is_some()
}

/// Exact match for Command Code's HTTPS API paths (`/provider/v1` and
/// `/inference/v1`) on `api.commandcode.ai` without deceptive substrings or
/// plain HTTP.
pub fn is_command_code_endpoint(endpoint: &str) -> bool {
    let Ok(url) = url::Url::parse(endpoint.trim()) else {
        return false;
    };
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    if !(url.port().is_none() || url.port() == Some(443)) {
        return false;
    }
    if !url
        .host_str()
        .is_some_and(|host| host.eq_ignore_ascii_case("api.commandcode.ai"))
    {
        return false;
    }
    let path = url.path();
    ["/provider/v1", "/inference/v1"]
        .iter()
        .any(|base| path == *base || path.starts_with(&format!("{base}/")))
}

/// Built-in upstream session-ID header table for known providers.
pub fn default_session_header_for_endpoint(endpoint: &str) -> Option<&'static str> {
    if is_opencode_go_endpoint(endpoint) {
        Some(OPENCODE_SESSION_HEADER)
    } else if is_command_code_endpoint(endpoint) {
        Some(COMMAND_CODE_SESSION_HEADER)
    } else {
        None
    }
}

/// Validate and normalize a per-transport `session_header` value.
/// Returns `Ok(None)` for blank (auto), `Ok(Some("off"))` to disable built-in
/// defaults, or `Ok(Some(lowercase_name))` for a safe HTTP header name.
pub fn validate_session_header(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.eq_ignore_ascii_case(SESSION_HEADER_OFF) {
        return Ok(Some(SESSION_HEADER_OFF.to_string()));
    }
    if trimmed.len() > MAX_SESSION_HEADER_NAME_LEN {
        return Err(format!(
            "session_header must be at most {MAX_SESSION_HEADER_NAME_LEN} ASCII characters"
        ));
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err("session_header must start and end with an ASCII letter or digit".to_string());
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_'))
    {
        return Err(
            "session_header may contain only ASCII letters, digits, '-' and '_'".to_string(),
        );
    }
    let lower = trimmed.to_ascii_lowercase();
    if FORBIDDEN_SESSION_HEADER_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
        || FORBIDDEN_SESSION_HEADER_NAMES.contains(&lower.as_str())
    {
        return Err(format!(
            "session_header '{trimmed}' is reserved and cannot be used as a session header"
        ));
    }
    Ok(Some(lower))
}

/// Effective upstream session-ID header name for `endpoint`, combining the
/// built-in table with an optional operator override (`"off"` disables it;
/// invalid overrides fail closed to `None`).
pub fn effective_session_header(endpoint: &str, configured: Option<&str>) -> Option<String> {
    match configured {
        Some(raw) => match validate_session_header(raw) {
            Ok(Some(value)) if value == SESSION_HEADER_OFF => None,
            Ok(Some(value)) => Some(value),
            Ok(None) => default_session_header_for_endpoint(endpoint).map(str::to_string),
            Err(_) => None,
        },
        None => default_session_header_for_endpoint(endpoint).map(str::to_string),
    }
}

fn sha256_session_digest(header_name: &str, machine_id: &str, session_id: &str) -> String {
    use sha2::Digest as _;
    let mut digest = sha2::Sha256::new();
    if header_name == OPENCODE_SESSION_HEADER {
        digest.update(b"modelwarden x-opencode-session v1\0");
    } else {
        digest.update(b"modelwarden session-header v1\0");
        digest.update(header_name.as_bytes());
        digest.update(b"\0");
    }
    digest.update(machine_id.as_bytes());
    digest.update(b"\0");
    digest.update(session_id.as_bytes());
    digest.finalize()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Resolve `(header_name, digest_value)` for an upstream endpoint using the
/// built-in provider table and optional per-transport `session_header` override.
/// Returns `None` when no session header applies or `machine_id` is empty.
pub fn session_header_for_endpoint(
    endpoint: &str,
    configured: Option<&str>,
    machine_id: &str,
    session_id: &str,
) -> Option<(String, String)> {
    let machine_id = machine_id.trim();
    if machine_id.is_empty() {
        return None;
    }
    let header_name = effective_session_header(endpoint, configured)?;
    let value = sha256_session_digest(&header_name, machine_id, session_id);
    Some((header_name, value))
}

/// Deterministic `x-opencode-session` value for an OpenCode Go endpoint:
/// a 16-byte SHA-256 hex digest of this installation's `machine_id` and
/// `session_id` (same for one conversation/seed, distinct on every machine,
/// never exposing the raw machine or session id). Returns `None` when
/// `endpoint` is not OpenCode Go or `machine_id` is empty.
pub fn opencode_session_header_value(
    endpoint: &str,
    machine_id: &str,
    session_id: &str,
) -> Option<String> {
    let machine_id = machine_id.trim();
    if machine_id.is_empty() || !is_opencode_go_endpoint(endpoint) {
        return None;
    }
    Some(sha256_session_digest(
        OPENCODE_SESSION_HEADER,
        machine_id,
        session_id,
    ))
}

fn transport_id(format: &ProviderFormat) -> String {
    match format {
        ProviderFormat::OpenAI => "chat".into(),
        ProviderFormat::OpenAIResponses => "responses".into(),
        ProviderFormat::Anthropic => "messages".into(),
        other => safe_id(other.as_wire_format(), "transport"),
    }
}

fn safe_id(value: &str, fallback: &str) -> String {
    let mut result = String::new();
    let mut separator = false;
    for ch in value.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            result.push(ch.to_ascii_lowercase());
            separator = false;
        } else if !separator && !result.is_empty() {
            result.push('_');
            separator = true;
        }
    }
    while result.ends_with('_') {
        result.pop();
    }
    if result.is_empty() {
        fallback.into()
    } else {
        result
    }
}

fn trim_common_host_suffix(host: &str) -> &str {
    host.strip_prefix("api.")
        .unwrap_or(host)
        .strip_suffix(".com")
        .or_else(|| {
            host.strip_prefix("api.")
                .unwrap_or(host)
                .strip_suffix(".ai")
        })
        .unwrap_or_else(|| host.strip_prefix("api.").unwrap_or(host))
}

fn display_name_from_id(id: &str) -> String {
    id.split('_')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            chars
                .next()
                .map(|first| first.to_ascii_uppercase().to_string() + chars.as_str())
                .unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn unique_id(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    for index in 2.. {
        let candidate = format!("{base}__legacy_{index}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    unreachable!()
}

fn unique_map_id<T>(base: &str, values: &BTreeMap<String, T>) -> String {
    if !values.contains_key(base) {
        return base.to_string();
    }
    let digest = Sha256::digest(base.as_bytes());
    let suffix = digest[..4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let candidate = format!("{base}_{suffix}");
    if !values.contains_key(&candidate) {
        return candidate;
    }
    for index in 2.. {
        let candidate = format!("{base}_{suffix}_{index}");
        if !values.contains_key(&candidate) {
            return candidate;
        }
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_config(route: serde_json::Value) -> ModelWardenConfig {
        serde_json::from_value(serde_json::json!({
            "version": "provider-migration-test",
            "route": route,
            "judge": {"provider_chain": []},
            "audit": {"log_dir": "/tmp/modelwarden-provider-migration", "retention_days": 7}
        }))
        .unwrap()
    }

    #[test]
    fn migration_preserves_routes_priorities_and_unassigned_models() {
        let mut config = legacy_config(serde_json::json!({
            "assistant": [
                {"name":"go_minimax","endpoint":"https://opencode.ai/zen/go/v1","api_key":"secret","format":"openai","priority":3,"model":"minimax-m3"}
            ],
            "glm": [
                {"name":"go_glm","endpoint":"https://opencode.ai/zen/go/v1/chat/completions","api_key":"secret","format":"openai","priority":2,"model":"glm-5.2"},
                {"name":"other_glm","endpoint":"https://example.com/v1","api_key":"other","format":"openai","priority":1,"model":"glm-5.2"}
            ],
            "_provider_storage": [
                {"name":"go_minimax","endpoint":"https://opencode.ai/zen/go/v1","api_key":"secret","format":"openai","priority":1,"model":"minimax-m3"}
            ]
        }));

        let report = config.migrate_legacy_provider_config();

        assert_eq!(report.route_entries_migrated, 3);
        assert_eq!(report.unassigned_models_migrated, 1);
        assert!(!config.route.contains_key(LEGACY_PROVIDER_STORAGE_ROUTE));
        assert_eq!(config.route["glm"].len(), 2);
        assert_eq!(config.route["glm"][0].priority, 2);
        assert_eq!(config.route["glm"][1].priority, 1);
        assert!(
            config
                .provider_accounts
                .contains_key(OPENCODE_GO_ACCOUNT_ID)
        );
        let go = &config.provider_accounts[OPENCODE_GO_ACCOUNT_ID];
        assert_eq!(go.transports.len(), 2);
        assert_eq!(go.transports["chat"].format, ProviderFormat::OpenAI);
        assert_eq!(go.transports["messages"].format, ProviderFormat::Anthropic);
        assert_eq!(config.provider_models.len(), 3);
        let minimax_ref = config.route["assistant"][0]
            .provider_ref
            .as_deref()
            .unwrap();
        assert_eq!(
            config.provider_models[minimax_ref].transport_ref,
            "messages"
        );
        let minimax = config
            .resolve_provider_config(&config.route["assistant"][0])
            .unwrap();
        assert_eq!(minimax.endpoint, OPENCODE_GO_BASE_URL);
        assert_eq!(minimax.format, ProviderFormat::Anthropic);
        assert_eq!(minimax.priority, 3);
        assert_eq!(
            config
                .resolve_provider_config(&config.route["glm"][0])
                .unwrap()
                .endpoint,
            OPENCODE_GO_BASE_URL
        );
    }

    #[test]
    fn a_zero_context_window_is_refused_like_the_dashboard_refuses_it() {
        // I080: the dashboard answers 400 invalid_context_window for 0; a
        // hand-edited config is refused the same way at load. Omitting the
        // field (discovery) and a positive window stay valid.
        let mut config = legacy_config(serde_json::json!({
            "assistant": [
                {"name":"zero_window","endpoint":"https://example.test/v1","api_key":"fixture","format":"openai","priority":1,"model":"fixture-model"}
            ]
        }));
        config.migrate_legacy_provider_config();
        let id = config.provider_models.keys().next().unwrap().clone();
        let message = format!("provider_models.{id}.context_window must be greater than zero");
        let errors = |config: &ModelWardenConfig| match crate::config::validate_config(config) {
            Ok(()) => String::new(),
            Err(error) => error.to_string(),
        };
        config.provider_models.get_mut(&id).unwrap().context_window = Some(0);
        assert!(errors(&config).contains(&message), "{}", errors(&config));
        config.provider_models.get_mut(&id).unwrap().context_window = Some(128_000);
        assert!(
            !errors(&config).contains("context_window"),
            "{}",
            errors(&config)
        );
        config.provider_models.get_mut(&id).unwrap().context_window = None;
        assert!(
            !errors(&config).contains("context_window"),
            "{}",
            errors(&config)
        );
    }

    #[test]
    fn route_with_duplicate_provider_refs_is_valid() {
        // I080 contract (copy-models plan): the server does NOT enforce one
        // entry per provider_ref in a route, so the dashboard's copy merge
        // must dedupe itself. Validation is the same with or without the
        // duplicate; no uniqueness rule is invented here.
        let mut config = legacy_config(serde_json::json!({
            "assistant": [
                {"name":"dup_ref","endpoint":"https://example.test/v1","api_key":"fixture","format":"openai","priority":1,"model":"fixture-model"}
            ]
        }));
        config.migrate_legacy_provider_config();
        let errors = |config: &ModelWardenConfig| match crate::config::validate_config(config) {
            Ok(()) => String::new(),
            Err(error) => error.to_string(),
        };
        let single = errors(&config);
        let duplicate = config.route["assistant"][0].clone();
        assert!(
            duplicate.provider_ref.is_some(),
            "migration binds a provider_ref"
        );
        config.route.get_mut("assistant").unwrap().push(duplicate);
        assert_eq!(config.route["assistant"].len(), 2);
        assert_eq!(errors(&config), single);
    }

    #[test]
    fn colliding_account_names_carry_their_ids_and_unique_names_do_not() {
        // I080, owner choice A (2026-10-15): ids only where names collide.
        let mut config = legacy_config(serde_json::json!({}));
        for (id, name) in [
            ("go_a", "OpenCode Go"),
            ("go_b", " opencode go "),
            ("solo", "Solo"),
            ("bare", ""),
        ] {
            config.provider_accounts.insert(
                id.into(),
                serde_json::from_value(serde_json::json!({"display_name": name})).unwrap(),
            );
        }
        assert_eq!(config.provider_account_label("go_a"), "OpenCode Go (go_a)");
        assert_eq!(config.provider_account_label("go_b"), "opencode go (go_b)");
        assert_eq!(config.provider_account_label("solo"), "Solo");
        assert_eq!(config.provider_account_label("bare"), "bare");
        assert_eq!(config.provider_account_label("missing"), "missing");
    }

    #[test]
    fn migration_keeps_distinct_same_name_shapes() {
        let mut config = legacy_config(serde_json::json!({
            "one": [{"name":"shared","endpoint":"https://one.example/v1","api_key":"a","format":"openai","priority":1,"model":"m"}],
            "two": [{"name":"shared","endpoint":"https://two.example/v1","api_key":"b","format":"openai","priority":1,"model":"m"}]
        }));

        let report = config.migrate_legacy_provider_config();

        assert_eq!(config.provider_models.len(), 2);
        assert_eq!(report.renamed_conflicts.len(), 1);
        assert_ne!(
            config.route["one"][0].provider_ref,
            config.route["two"][0].provider_ref
        );
    }

    #[test]
    fn opencode_go_documented_models_map_to_their_required_transport() {
        for model in OPENCODE_GO_CHAT_MODELS {
            assert_eq!(opencode_go_transport_for_model(model), Some("chat"));
        }
        for model in OPENCODE_GO_MESSAGES_MODELS {
            assert_eq!(opencode_go_transport_for_model(model), Some("messages"));
        }
        for model in OPENCODE_GO_RESPONSES_MODELS {
            assert_eq!(opencode_go_transport_for_model(model), Some("responses"));
        }
        assert_eq!(opencode_go_transport_for_model("future-model"), None);
        assert_eq!(opencode_go_transport_for_model(" GLM-5.2 "), Some("chat"));
        // Documented on opencode.ai/docs/go (2026-10-17) as Chat Completions.
        assert_eq!(
            opencode_go_transport_for_model("deepseek-v4.1-flash"),
            Some("chat")
        );
        // The same page lists these per endpoint (2026-10-17).
        assert_eq!(
            opencode_go_transport_for_model("glm-5.3-flash"),
            Some("chat")
        );
        assert_eq!(opencode_go_transport_for_model("kimi-k3"), Some("chat"));
        assert_eq!(
            opencode_go_transport_for_model("qwen3.8-max"),
            Some("messages")
        );
        assert_eq!(
            opencode_go_transport_for_model("claude-haiku-5-5"),
            Some("messages")
        );
        assert_eq!(
            opencode_go_transport_for_model("gpt-5.6-luna"),
            Some("responses")
        );
        // Dropped from the page but still in the Go models list: kept.
        assert_eq!(opencode_go_transport_for_model("glm-5.1"), Some("chat"));
        assert_eq!(
            opencode_go_transport_for_model("minimax-m2.7"),
            Some("messages")
        );
        // No longer served at all.
        assert_eq!(opencode_go_transport_for_model("deepseek-v4-flash"), None);
        // Gemini models use Google's own path and format, outside the map.
        assert_eq!(
            opencode_go_transport_for_model("gemini-4-argon-contributor"),
            None
        );
    }

    #[test]
    fn migration_does_not_merge_opencode_accounts_with_different_credentials() {
        let mut config = legacy_config(serde_json::json!({
            "first": [{"name":"go_one","endpoint":"https://opencode.ai/zen/go/v1","api_key":"one","format":"openai","priority":1,"model":"glm-5.2"}],
            "second": [{"name":"go_two","endpoint":"https://opencode.ai/zen/go/v1","api_key":"two","format":"openai","priority":1,"model":"glm-5.2"}]
        }));

        config.migrate_legacy_provider_config();

        assert_eq!(config.provider_accounts.len(), 2);
        let first = config
            .resolve_provider_config(&config.route["first"][0])
            .unwrap();
        let second = config
            .resolve_provider_config(&config.route["second"][0])
            .unwrap();
        assert_eq!(first.api_key, "one");
        assert_eq!(second.api_key, "two");
        assert_ne!(
            config.provider_account_ref(&config.route["first"][0]),
            config.provider_account_ref(&config.route["second"][0])
        );
    }
    // === Task 1.2 (provider-intelligence-megaplan): generalized inference ===

    #[test]
    fn infer_transport_suffix_rules_are_universal() {
        use super::infer_transport;
        let any_model = "whatever-model";
        assert_eq!(
            infer_transport("https://x.example/v1/messages", any_model),
            Some(("messages".to_string(), ProviderFormat::Anthropic))
        );
        assert_eq!(
            infer_transport("https://x.example/v1/chat/completions/", any_model),
            Some(("chat".to_string(), ProviderFormat::OpenAI))
        );
        assert_eq!(
            infer_transport("https://x.example/backend-api/codex/responses", any_model),
            Some(("responses".to_string(), ProviderFormat::OpenAIResponses))
        );
        assert_eq!(
            infer_transport("https://x.example/v1", any_model),
            None,
            "unsuffixed endpoints infer nothing — caller decides"
        );
    }

    #[test]
    fn infer_transport_seed_hints_apply_only_to_opencode_go() {
        use super::infer_transport;
        assert_eq!(
            infer_transport(super::OPENCODE_GO_BASE_URL, "minimax-m3"),
            Some(("messages".to_string(), ProviderFormat::Anthropic))
        );
        assert_eq!(
            infer_transport(super::OPENCODE_GO_BASE_URL, "glm-5.2"),
            Some(("chat".to_string(), ProviderFormat::OpenAI))
        );
        assert_eq!(
            infer_transport(super::OPENCODE_GO_BASE_URL, "gpt-5.6-luna"),
            Some(("responses".to_string(), ProviderFormat::OpenAIResponses))
        );
        assert_eq!(
            infer_transport("https://other.example/v1", "minimax-m3"),
            None,
            "seed hints must NOT leak to non-OpenCode-Go endpoints"
        );
        // Unknown model on an OpenCode Go endpoint: no seed, no suffix → None.
        assert_eq!(
            infer_transport(super::OPENCODE_GO_BASE_URL, "brand-new-model"),
            None
        );
    }

    /// Reviewer design condition (c): the same vectors drive the admin.js matcher
    /// test (admin_js_defaults_test.rs).
    #[test]
    fn opencode_go_address_matches_only_the_exact_addresses() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/opencode_go_endpoints.json"
        ))
        .unwrap();
        let vectors = fixture["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 30);
        for vector in vectors {
            let endpoint = vector["endpoint"].as_str().unwrap();
            let expected = vector["address"].as_str();
            let actual = opencode_go_address(endpoint).map(|address| match address {
                OpenCodeGoAddress::Zen => "zen",
                OpenCodeGoAddress::InferenceOpenAi => "inference_openai",
                OpenCodeGoAddress::InferenceAnthropic => "inference_anthropic",
            });
            assert_eq!(actual, expected, "{endpoint:?}");
            assert_eq!(is_opencode_go_endpoint(endpoint), expected.is_some());
        }
    }

    #[test]
    fn an_inference_base_infers_only_its_own_family() {
        use super::infer_transport;
        let openai = OPENCODE_GO_INFERENCE_OPENAI_BASE;
        let anthropic = OPENCODE_GO_INFERENCE_ANTHROPIC_BASE;
        assert_eq!(
            infer_transport(openai, "glm-5.2"),
            Some(("chat".to_string(), ProviderFormat::OpenAI))
        );
        assert_eq!(
            infer_transport(openai, "gpt-5.6-luna"),
            Some(("responses".to_string(), ProviderFormat::OpenAIResponses))
        );
        assert_eq!(infer_transport(openai, "minimax-m3"), None);
        assert_eq!(
            infer_transport(anthropic, "minimax-m3"),
            Some(("messages".to_string(), ProviderFormat::Anthropic))
        );
        assert_eq!(infer_transport(anthropic, "glm-5.2"), None);
        // The zen base still serves every family.
        assert_eq!(
            infer_transport(OPENCODE_GO_BASE_URL, "minimax-m3"),
            Some(("messages".to_string(), ProviderFormat::Anthropic))
        );
    }

    #[test]
    fn the_two_opencode_go_addresses_keep_their_own_bases() {
        assert_eq!(
            canonical_transport_base("https://opencode.ai/zen/go/v1/messages"),
            OPENCODE_GO_BASE_URL
        );
        assert_eq!(
            canonical_transport_base("https://opencode.ai/inference/go/openai/v1/responses"),
            OPENCODE_GO_INFERENCE_OPENAI_BASE
        );
        assert_eq!(
            canonical_transport_base("https://opencode.ai/inference/go/anthropic/v1/messages"),
            OPENCODE_GO_INFERENCE_ANTHROPIC_BASE
        );
        // Legacy providers on both addresses with one key never share an account.
        let mut config = legacy_config(serde_json::json!({
            "zen": [{"name":"go_zen","endpoint":"https://opencode.ai/zen/go/v1","api_key":"same","format":"openai","priority":1,"model":"glm-5.2"}],
            "inference": [{"name":"go_inference","endpoint":"https://opencode.ai/inference/go/openai/v1","api_key":"same","format":"openai","priority":1,"model":"glm-5.2"}]
        }));
        config.migrate_legacy_provider_config();
        assert_ne!(
            config.provider_account_ref(&config.route["zen"][0]),
            config.provider_account_ref(&config.route["inference"][0])
        );
        assert_eq!(
            config
                .resolve_provider_config(&config.route["inference"][0])
                .unwrap()
                .endpoint,
            OPENCODE_GO_INFERENCE_OPENAI_BASE
        );
        for (address, transport, base) in [
            (OpenCodeGoAddress::Zen, "messages", OPENCODE_GO_BASE_URL),
            (
                OpenCodeGoAddress::InferenceOpenAi,
                "messages",
                OPENCODE_GO_INFERENCE_ANTHROPIC_BASE,
            ),
            (
                OpenCodeGoAddress::InferenceAnthropic,
                "chat",
                OPENCODE_GO_INFERENCE_OPENAI_BASE,
            ),
            (
                OpenCodeGoAddress::InferenceAnthropic,
                "responses",
                OPENCODE_GO_INFERENCE_OPENAI_BASE,
            ),
        ] {
            assert_eq!(address.transport_base(transport), base);
        }
        assert_eq!(OpenCodeGoAddress::Zen.models_url(), OPENCODE_GO_MODELS_URL);
        assert_eq!(
            OpenCodeGoAddress::InferenceAnthropic.models_url(),
            OPENCODE_GO_INFERENCE_MODELS_URL
        );
    }

    #[test]
    fn suffix_rules_dominate_seed_hints() {
        use super::infer_transport;
        // An OpenCode Go endpoint whose path already names the wire family.
        assert_eq!(
            infer_transport("https://opencode.ai/zen/go/v1/messages", "glm-5.2"),
            Some(("messages".to_string(), ProviderFormat::Anthropic))
        );
    }
}

#[cfg(test)]
mod judge_chain_tests {
    use super::*;

    fn catalog_config() -> ModelWardenConfig {
        serde_json::from_value(serde_json::json!({
            "version": "judge-chain-resolver-test",
            "provider_accounts": {
                "crof": {
                    "display_name": "Crof",
                    "api_key": "catalog-key",
                    "transports": {
                        "chat": {"endpoint": "https://crof.example/v1", "format": "openai"}
                    }
                },
                "localhost": {
                    "transports": {
                        "chat": {"endpoint": "http://localhost:11434/v1", "format": "openai"}
                    }
                }
            },
            "provider_models": {
                "crof_glm": {
                    "account_ref": "crof",
                    "transport_ref": "chat",
                    "model": "glm-5.3-flash"
                },
                "local_qwen": {
                    "account_ref": "localhost",
                    "transport_ref": "chat",
                    "model": "qwen3-8-agent"
                }
            },
            "judge": {
                "provider_chain": [
                    {"provider_ref": "crof_glm"},
                    {"provider_ref": "missing_model"},
                    {"model": "manual-judge", "endpoint": "https://manual.example/v1", "api_key": "manual-key"},
                    {"provider_ref": "local_qwen"}
                ]
            },
            "audit": {"log_dir": "/tmp/modelwarden-judge-chain-resolver", "retention_days": 7}
        }))
        .unwrap()
    }

    #[test]
    fn resolve_judge_chain_aligns_results_with_slot_indices() {
        let config = catalog_config();
        let resolved = config.resolve_judge_chain();

        assert_eq!(
            resolved.len(),
            4,
            "one result per chain slot, aligned by index"
        );

        let crof = resolved[0]
            .as_ref()
            .unwrap_or_else(|e| panic!("ref slot must resolve: {e}"));
        assert_eq!(crof.endpoint, "https://crof.example/v1");
        assert_eq!(crof.model, "glm-5.3-flash");
        assert_eq!(crof.api_key, "catalog-key");
        assert!(
            !crof.api_keys.is_empty(),
            "effective pool carried for rotation consumers"
        );

        assert!(
            resolved[1].is_err(),
            "a dangling ref is an Err at its own index, not a gap"
        );
        assert!(resolved[1].as_ref().unwrap_err().contains("missing_model"));

        let manual = resolved[2]
            .as_ref()
            .unwrap_or_else(|e| panic!("manual slot must resolve: {e}"));
        assert_eq!(manual.endpoint, "https://manual.example/v1");
        assert_eq!(manual.model, "manual-judge");
        assert_eq!(manual.api_key, "manual-key");

        let local = resolved[3]
            .as_ref()
            .unwrap_or_else(|e| panic!("keyless ref must resolve: {e}"));
        assert_eq!(local.endpoint, "http://localhost:11434/v1");
        assert!(
            local.api_key.is_empty() && local.api_keys.is_empty(),
            "keyless flag surface"
        );
        assert!(local.auth.is_none());
    }

    #[test]
    fn resolve_judge_chain_preserves_per_slot_effort_across_provider_shapes() {
        use crate::thinking::ThinkingLevel;

        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "judge-chain-reasoning-effort-test",
            "provider_accounts": {
                "crof": {
                    "display_name": "Crof",
                    "api_key": "catalog-key",
                    "transports": {
                        "chat": {"endpoint": "https://crof.example/v1", "format": "openai"}
                    }
                }
            },
            "provider_models": {
                "crof_glm": {
                    "account_ref": "crof",
                    "transport_ref": "chat",
                    "model": "glm-5.2"
                }
            },
            "judge": {
                "provider_chain": [
                    {"provider_ref": "crof_glm", "reasoning_effort": "high"},
                    {"provider_ref": "crof_glm", "reasoning_effort": "xhigh"},
                    {
                        "model": "manual-judge",
                        "endpoint": "https://manual.example/v1",
                        "api_key": "manual-key",
                        "reasoning_effort": "low"
                    },
                    {
                        "license_provider": {
                            "credential_ref": "licensed-judge",
                            "model": "licensed-model",
                            "format": "openai_responses",
                            "auth_style": "bearer"
                        },
                        "reasoning_effort": "max"
                    }
                ]
            },
            "audit": {"log_dir": "/tmp/modelwarden-judge-chain-resolver", "retention_days": 7}
        }))
        .unwrap();

        let resolved = config.resolve_judge_chain_with_license_resolver(|reference| {
            Ok(ProviderConfig {
                endpoint: "https://licensed.example/v1".into(),
                model: reference.model.clone(),
                format: reference.format.clone(),
                ..ProviderConfig::default()
            })
        });

        assert_eq!(resolved.len(), 4);
        assert_eq!(
            resolved[0].as_ref().unwrap().judge_reasoning_effort,
            Some(ThinkingLevel::High)
        );
        assert_eq!(
            resolved[1].as_ref().unwrap().judge_reasoning_effort,
            Some(ThinkingLevel::XHigh)
        );
        assert_eq!(
            resolved[2].as_ref().unwrap().judge_reasoning_effort,
            Some(ThinkingLevel::Low)
        );
        assert_eq!(
            resolved[3].as_ref().unwrap().judge_reasoning_effort,
            Some(ThinkingLevel::Max)
        );
        assert_eq!(resolved[0].as_ref().unwrap().model, "glm-5.2");
        assert_eq!(resolved[2].as_ref().unwrap().model, "manual-judge");
        assert_eq!(
            resolved[3].as_ref().unwrap().format,
            ProviderFormat::OpenAIResponses
        );
    }

    /// A route binding's `models_dev_provider` override survives resolution, so
    /// the catalog paths at request time use the provider the operator named
    /// (3B lab, review #4921); a binding without one keeps the endpoint map.
    #[test]
    fn resolve_provider_config_keeps_the_bindings_models_dev_provider() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "models-dev-override-test",
            "provider_accounts": {
                "gateway": {
                    "api_key": "example-test-not-a-key",
                    "transports": {"chat": {"endpoint": "https://gateway.example.test/v1", "format": "openai"}}
                }
            },
            "provider_models": {
                "routed": {"account_ref": "gateway", "transport_ref": "chat", "model": "deepseek/deepseek-v4.1-flash"}
            },
            "judge": {"provider_chain": []},
            "audit": {"log_dir": "/tmp/modelwarden-test", "retention_days": 7}
        }))
        .unwrap();
        let mut binding = ProviderConfig::reference("routed", 1);
        binding.models_dev_provider = Some("commandcode".into());
        let resolved = config
            .resolve_provider_config(&binding)
            .expect("must resolve");
        assert_eq!(resolved.models_dev_provider.as_deref(), Some("commandcode"));
        let metadata = config
            .resolve_provider_metadata(&binding)
            .expect("must resolve");
        assert_eq!(metadata.models_dev_provider.as_deref(), Some("commandcode"));
        let plain = config
            .resolve_provider_config(&ProviderConfig::reference("routed", 1))
            .expect("must resolve");
        assert_eq!(plain.models_dev_provider, None);
    }

    #[test]
    fn resolve_provider_config_auth_style_none_suppresses_api_key_and_pool() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "auth-style-none-test",
            "provider_accounts": {
                "public_service": {
                    "api_key": "secret-key-that-should-not-leak",
                    "api_keys": ["secret-key-that-should-not-leak", "backup-key"],
                    "transports": {
                        "free_chat": {
                            "endpoint": "https://api.public.test/v1",
                            "format": "openai",
                            "auth_style": "none"
                        }
                    }
                }
            },
            "provider_models": {
                "free_model": {
                    "account_ref": "public_service",
                    "transport_ref": "free_chat",
                    "model": "free-model-1.0"
                }
            },
            "judge": {"provider_chain": []},
            "audit": {"log_dir": "/tmp/modelwarden-test", "retention_days": 7}
        }))
        .unwrap();

        let resolved = config
            .resolve_provider_config(&ProviderConfig::reference("free_model", 1))
            .expect("must resolve");

        assert_eq!(resolved.endpoint, "https://api.public.test/v1");
        assert_eq!(resolved.model, "free-model-1.0");
        assert_eq!(resolved.auth_style, Some(ProviderAuthStyle::None));
        assert!(
            resolved.api_key.is_empty(),
            "api_key must be empty when auth_style is none"
        );
        assert!(
            resolved.api_keys.is_empty(),
            "api_keys must be empty when auth_style is none"
        );
    }

    #[test]
    fn resolve_judge_chain_empty_chain_is_empty_vec() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "judge-chain-resolver-empty",
            "judge": {"provider_chain": []},
            "audit": {"log_dir": "/tmp/modelwarden-judge-chain-resolver", "retention_days": 7}
        }))
        .unwrap();
        assert!(config.resolve_judge_chain().is_empty());
    }

    #[test]
    fn opencode_session_header_value_hashes_machine_and_session_only_for_opencode_go() {
        let a = opencode_session_header_value(
            OPENCODE_GO_INFERENCE_OPENAI_BASE,
            "machine-alpha",
            "judge:deepseek-v4.1-flash",
        )
        .expect("OpenCode Go endpoint with machine id produces session header");
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
        assert!(!a.contains("machine-alpha"));
        assert!(!a.contains("deepseek"));
        assert_eq!(
            Some(a.clone()),
            opencode_session_header_value(
                OPENCODE_GO_INFERENCE_OPENAI_BASE,
                "  machine-alpha  ",
                "judge:deepseek-v4.1-flash",
            )
        );
        assert_ne!(
            Some(a.clone()),
            opencode_session_header_value(
                OPENCODE_GO_INFERENCE_OPENAI_BASE,
                "machine-beta",
                "judge:deepseek-v4.1-flash",
            )
        );
        assert_ne!(
            Some(a),
            opencode_session_header_value(
                OPENCODE_GO_INFERENCE_OPENAI_BASE,
                "machine-alpha",
                "judge:other-model",
            )
        );
        assert!(
            opencode_session_header_value(OPENCODE_GO_INFERENCE_OPENAI_BASE, "   ", "judge:m")
                .is_none()
        );
        assert!(
            opencode_session_header_value("https://api.openai.com/v1", "machine-alpha", "judge:m")
                .is_none()
        );
    }

    #[test]
    fn resolve_provider_preserves_enabled_and_resolved_route_providers_skips_disabled() {
        let mut config = ModelWardenConfig::default_valid();
        config.provider_accounts.insert(
            "acct".into(),
            ProviderAccountConfig {
                display_name: "Account".into(),
                api_key: "sk-test".into(),
                transports: BTreeMap::from([(
                    "openai".into(),
                    ProviderTransportConfig {
                        endpoint: "https://provider.example.test/v1".into(),
                        format: ProviderFormat::OpenAI,
                        auth_style: ProviderAuthStyle::Bearer,
                        post_quantum_key_exchange: None,
                        session_header: None,
                    },
                )]),
                ..Default::default()
            },
        );
        for (id, model) in [("m1", "model-1"), ("m2", "model-2")] {
            config.provider_models.insert(
                id.into(),
                ProviderModelConfig {
                    account_ref: "acct".into(),
                    transport_ref: "openai".into(),
                    model: model.into(),
                    ..Default::default()
                },
            );
        }

        let mut first = ProviderConfig::reference("m1", 1);
        first.enabled = false;
        let second = ProviderConfig::reference("m2", 2);
        config
            .route
            .insert("work".into(), vec![first.clone(), second]);

        let resolved_first = config.resolve_provider_config(&first).unwrap();
        assert!(!resolved_first.enabled);
        let resolved_meta = config.resolve_provider_metadata(&first).unwrap();
        assert!(!resolved_meta.enabled);

        let active = config.resolved_route_providers("work").unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].provider_ref.as_deref(), Some("m2"));
        assert!(active[0].enabled);
        assert!(config.routes_with_all_bindings_disabled().is_empty());

        config.route.get_mut("work").unwrap()[1].enabled = false;
        assert!(config.resolved_route_providers("work").unwrap().is_empty());
        assert_eq!(config.routes_with_all_bindings_disabled(), vec!["work"]);
    }

    #[test]
    fn command_code_and_session_header_seeded_invariants() {
        // Explicit positive and deceptive URL checks.
        for valid in [
            "https://api.commandcode.ai/provider/v1",
            "https://api.commandcode.ai/provider/v1/chat/completions",
            "https://API.COMMANDCODE.AI:443/provider/v1/responses",
            "https://api.commandcode.ai/inference/v1",
            "https://api.commandcode.ai/inference/v1/messages",
        ] {
            assert!(
                is_command_code_endpoint(valid),
                "expected match for {valid}"
            );
            assert_eq!(
                default_session_header_for_endpoint(valid),
                Some(COMMAND_CODE_SESSION_HEADER),
                "expected Command Code header for {valid}"
            );
            assert_eq!(
                effective_session_header(valid, Some("off")),
                None,
                "off must disable built-in header for {valid}"
            );
            assert_eq!(
                effective_session_header(valid, Some("  ")),
                Some(COMMAND_CODE_SESSION_HEADER.to_string()),
                "blank must fall back to built-in header for {valid}"
            );
        }
        for rejected in [
            "http://api.commandcode.ai/provider/v1/chat/completions",
            "https://api.commandcode.ai:8443/provider/v1/chat/completions",
            "https://api.commandcode.ai.example.test/provider/v1",
            "https://evil.example.test/api.commandcode.ai/provider/v1",
            "https://api.commandcode.ai/provider/v10/chat/completions",
            "https://api.commandcode.ai/other/v1",
            "https://user@api.commandcode.ai/provider/v1",
            "not-a-url",
        ] {
            assert!(
                !is_command_code_endpoint(rejected),
                "must reject {rejected}"
            );
            assert_eq!(
                default_session_header_for_endpoint(rejected),
                None,
                "must not assign built-in header to {rejected}"
            );
        }

        // OpenCode Go backward compatibility on digest value.
        assert_eq!(
            session_header_for_endpoint(
                OPENCODE_GO_INFERENCE_OPENAI_BASE,
                None,
                "machine-alpha",
                "ses-1",
            ),
            opencode_session_header_value(
                OPENCODE_GO_INFERENCE_OPENAI_BASE,
                "machine-alpha",
                "ses-1",
            )
            .map(|v| (OPENCODE_SESSION_HEADER.to_string(), v))
        );

        // Distinct header names produce distinct digests (cross-provider isolation).
        let (_, d_cc) = session_header_for_endpoint(
            "https://api.commandcode.ai/provider/v1",
            None,
            "machine-alpha",
            "ses-1",
        )
        .unwrap();
        let (_, d_custom) = session_header_for_endpoint(
            "https://api.example.test/v1",
            Some("X-Custom-Session"),
            "machine-alpha",
            "ses-1",
        )
        .unwrap();
        assert_ne!(d_cc, d_custom);
        assert!(
            session_header_for_endpoint(
                "https://api.commandcode.ai/provider/v1",
                None,
                "   ",
                "ses-1",
            )
            .is_none()
        );

        // Deterministic seeded property sweep (320 cases).
        const SEED: u64 = 0x5345_5353_4844_5231;
        let mut state = SEED;
        let mut next_u64 = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        let forbidden = [
            "Authorization",
            "cookie",
            "Set-Cookie",
            "x-api-key",
            "api-key",
            "x-modelwarden-session",
            "x-mw-internal",
            "Sec-Fetch-Site",
            "Proxy-Authorization",
            "X-Forwarded-For",
            "x-amz-security-token",
            "CF-Connecting-IP",
            "host",
            "connection",
            "content-type",
            "content-length",
            "accept-encoding",
            "origin",
            "referer",
            "anthropic-version",
            "openai-beta",
            "none",
        ];
        let invalid_shapes = [
            "x-bad\r\nheader",
            "x-bad\nheader",
            "x-bad header",
            "x-bad:val",
            "-starts-dash",
            "ends-dash-",
            "_starts-under",
            "has.dot",
            "has/slash",
        ];
        let endpoints = [
            "https://api.example.test/v1",
            "https://api.commandcode.ai/provider/v1/chat/completions",
            OPENCODE_GO_INFERENCE_OPENAI_BASE,
            "http://api.commandcode.ai/provider/v1",
        ];

        for case in 0..320usize {
            let pick = next_u64() as usize;
            let ep = endpoints[pick % endpoints.len()];
            match pick % 5 {
                0 => {
                    let bad = forbidden[(next_u64() as usize) % forbidden.len()];
                    assert!(
                        validate_session_header(bad).is_err(),
                        "seed={SEED:#x} case={case}: forbidden '{bad}' must be rejected"
                    );
                    assert!(
                        session_header_for_endpoint(ep, Some(bad), "machine-x", "sess-y").is_none(),
                        "seed={SEED:#x} case={case}: invalid header '{bad}' must fail closed"
                    );
                }
                1 => {
                    let bad = if case % 2 == 0 {
                        invalid_shapes[(next_u64() as usize) % invalid_shapes.len()].to_string()
                    } else {
                        "x".repeat(MAX_SESSION_HEADER_NAME_LEN + 1 + (case % 16))
                    };
                    assert!(
                        validate_session_header(&bad).is_err(),
                        "seed={SEED:#x} case={case}: invalid shape '{bad}' must be rejected"
                    );
                }
                2 => {
                    let off_variant = match case % 3 {
                        0 => "off",
                        1 => "OFF",
                        _ => "  Off  ",
                    };
                    assert_eq!(
                        validate_session_header(off_variant).unwrap(),
                        Some(SESSION_HEADER_OFF.to_string()),
                        "seed={SEED:#x} case={case}: off variant failed"
                    );
                    assert!(
                        session_header_for_endpoint(ep, Some(off_variant), "machine-x", "sess-y")
                            .is_none(),
                        "seed={SEED:#x} case={case}: off must disable {ep}"
                    );
                }
                _ => {
                    let len = 4 + ((next_u64() as usize) % 24);
                    let mut raw = String::from("X-");
                    for i in 0..len {
                        let c = match (next_u64() as usize) % 4 {
                            0 => (b'a' + ((i + case) % 26) as u8) as char,
                            1 => (b'A' + ((i + case) % 26) as u8) as char,
                            2 => (b'0' + (i % 10) as u8) as char,
                            _ => {
                                if i + 1 == len {
                                    'z'
                                } else {
                                    '-'
                                }
                            }
                        };
                        raw.push(c);
                    }
                    let expected = raw.to_ascii_lowercase();
                    assert_eq!(
                        validate_session_header(&raw).unwrap(),
                        Some(expected.clone()),
                        "seed={SEED:#x} case={case}: valid header '{raw}' failed"
                    );
                    let machine = format!("mach-{case}");
                    let sess = format!("sess-{case}-secret");
                    let (hdr, digest) =
                        session_header_for_endpoint(ep, Some(&raw), &machine, &sess).unwrap();
                    assert_eq!(hdr, expected);
                    assert_eq!(digest.len(), 32);
                    assert!(
                        digest
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    );
                    assert!(!digest.contains(&machine) && !digest.contains(&sess));
                    let (_, digest_other_m) =
                        session_header_for_endpoint(ep, Some(&raw), &format!("{machine}-2"), &sess)
                            .unwrap();
                    let (_, digest_other_s) =
                        session_header_for_endpoint(ep, Some(&raw), &machine, &format!("{sess}-2"))
                            .unwrap();
                    assert_ne!(digest, digest_other_m);
                    assert_ne!(digest, digest_other_s);
                }
            }
        }
    }

    #[test]
    fn migration_preserves_time_schedule_thinking_and_parameter_overrides() {
        let mut cfg = ModelWardenConfig::default_valid();
        let schedule = crate::config::BindingSchedule {
            mode: crate::config::BindingScheduleMode::Override,
            enabled: true,
            rules: vec![crate::config::ScheduleRule {
                kind: crate::config::ScheduleRuleKind::Deny,
                cron_start: "0 0 * * *".into(),
                cron_end: "0 6 * * *".into(),
            }],
        };
        let mut thinking = crate::config::ThinkingOverride::default();
        thinking.levels.insert("high".into(), "high".into());
        let params = crate::config::RouteParameterOverrides {
            parameters: crate::config::ModelParameters {
                temperature: Some(0.2),
                ..crate::config::ModelParameters::default()
            },
            ..crate::config::RouteParameterOverrides::default()
        };
        let inline = ProviderConfig {
            name: "mig-p".into(),
            endpoint: "https://api.example.test/v1".into(),
            api_key: "sk-test-mig".into(),
            format: crate::types::ProviderFormat::OpenAI,
            model: "m1".into(),
            priority: 2,
            time_schedule: Some(schedule.clone()),
            thinking: Some(thinking.clone()),
            parameter_overrides: Some(params.clone()),
            ..ProviderConfig::default()
        };
        cfg.route.insert("r1".into(), vec![inline]);

        cfg.migrate_legacy_provider_config();
        let migrated = &cfg.route["r1"][0];
        assert!(migrated.provider_ref.is_some());
        assert_eq!(migrated.time_schedule, Some(schedule));
        assert_eq!(migrated.thinking, Some(thinking));
        assert_eq!(migrated.parameter_overrides, Some(params));
    }
}
