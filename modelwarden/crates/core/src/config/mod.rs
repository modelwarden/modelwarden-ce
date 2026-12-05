use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;

pub mod alerting;
pub mod allocations;
pub mod computer_use;
pub mod config_watch;
mod defaults;
pub mod dlp;
mod extra;
pub mod heuristics;
mod judge;
pub mod legacy_keys;
pub mod mcp_gateway;
mod model_aliases;
pub mod output_leakage;
mod prompt_caching;
mod provider;
mod provider_inventory;
mod provider_schedules;
mod proxy;
mod rate_limit;
pub mod retired_judge;
mod retry;
mod security;
mod serialization;
pub mod streaming;
mod tool_access;
pub mod upstream;

pub use self::model_aliases::deny_duplicate_keys;

pub use self::alerting::{
    AlertingConfig, NotificationChannelConfig, validate_alert_rules, validate_alerting_config,
};
pub use self::allocations::AllocationsConfig;
pub use self::computer_use::{ComputerUseConfig, ComputerUseStrictness};
use self::defaults::*;
pub use self::dlp::{DlpAction, DlpActionsConfig, DlpConfig};
pub use self::extra::{BuiltinOverride, CacheConfig, LoggingConfig};
pub use self::judge::{
    ContextSinksConfig, JudgeConfig, JudgeProvider, JudgeReviewPolicy, WrapperMode,
    WrapperRuntimeConfig,
};
pub use self::mcp_gateway::{McpGatewayConfig, McpServerConfig};
pub use self::model_aliases::{
    AliasNameError, MAX_ALIAS_LENGTH, check_alias, check_alias_name, validate_model_aliases,
};
pub use self::prompt_caching::PromptCachingConfig;
pub use self::provider::{
    CHATGPT_OFFICIAL_ORIGIN, CapabilityDeclaration, ModalitySet, ModelLimitConfig, OffWire,
    PROVIDER_CONFIG_VERSION, ProviderAccountConfig, ProviderAuthStyle, ProviderConfig,
    ProviderModelConfig, ProviderSecurityConfig, ProviderTransportConfig, THINKING_OFF_WIRE_KEY,
    ThinkingOverride,
};
pub use self::provider_inventory::{
    LEGACY_PROVIDER_STORAGE_ROUTE, OPENCODE_GO_ACCOUNT_ID, OPENCODE_GO_BASE_URL,
    OPENCODE_GO_CHAT_MODELS, OPENCODE_GO_INFERENCE_ANTHROPIC_BASE,
    OPENCODE_GO_INFERENCE_MODELS_URL, OPENCODE_GO_INFERENCE_OPENAI_BASE,
    OPENCODE_GO_MESSAGES_MODELS, OPENCODE_GO_MODELS_URL, OPENCODE_GO_RESPONSES_MODELS,
    OpenCodeGoAddress, ProviderMigrationReport, infer_transport, is_opencode_go_endpoint,
    opencode_go_address, opencode_go_transport_for_model,
};
pub use self::provider_schedules::{
    BindingSchedule, BindingScheduleMode, CompiledBinding, CompiledRule, CompiledSchedules,
    ScheduleDecision, ScheduleRule, ScheduleRuleKind, ScheduleRuleSet, compile_standard_cron,
    deny_duplicate_schedule_keys, effective_timezone, evaluate_single, local_timezone,
    validate_cron_expression,
};
pub use self::proxy::{
    DashboardConfig, DashboardOnboardingConfig, MODELS_DEV_REFRESH_HOURS_MAX,
    MODELS_DEV_REFRESH_HOURS_MIN, ProxyConfig, ProxyTlsConfig,
};
pub use self::rate_limit::RateLimitSettings;
pub use self::retry::UpstreamRetryConfig;
pub use self::security::{
    AuditChainConfig, AuditConfig, BehavioralConfig, CommandNormalizerConfig, ExemptionConfig,
    KillSwitchConfig, LoopPreventionConfig, ThresholdConfig, ToolChainConfig,
};
pub use self::streaming::StreamingConfig;
pub use self::tool_access::{ToolAccessConfig, ToolAccessRule};
pub use self::upstream::UpstreamTimeoutConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelWardenConfig {
    #[serde(default = "default_version")]
    pub version: String,

    #[serde(default = "default_enabled")]
    pub enabled: bool,

    #[serde(default)]
    pub audit_only: bool,

    #[serde(default)]
    pub heuristics_only: bool,

    #[serde(default)]
    pub heuristics: heuristics::HeuristicsConfig,

    #[serde(default, serialize_with = "serialization::serialize_hashmap_sorted")]
    pub route: HashMap<String, Vec<ProviderConfig>>,

    /// Model route aliases: alias name → existing route key. Skipped when
    /// empty so legacy configs round-trip without diff noise. Duplicate JSON
    /// keys are rejected at deserialization (see `deny_duplicate_keys`).
    #[serde(
        default,
        deserialize_with = "model_aliases::deny_duplicate_keys",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub model_aliases: BTreeMap<String, String>,

    /// Optional IANA time zone in which all schedule cron expressions are
    /// evaluated. Absent = server local time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,

    /// Global time-window schedules: account_ref → model → ruleset.
    /// Duplicate JSON keys are rejected at deserialization (see
    /// `deny_duplicate_schedule_keys`).
    #[serde(
        default,
        deserialize_with = "provider_schedules::deny_duplicate_schedule_keys",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub provider_schedules: BTreeMap<String, BTreeMap<String, ScheduleRuleSet>>,

    #[serde(default)]
    pub provider_config_version: u32,

    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provider_accounts: BTreeMap<String, ProviderAccountConfig>,

    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provider_models: BTreeMap<String, ProviderModelConfig>,

    #[serde(default, serialize_with = "serialization::serialize_hashmap_sorted")]
    pub model_limits: HashMap<String, ModelLimitConfig>,

    #[serde(default)]
    pub provider_security: ProviderSecurityConfig,

    #[serde(default)]
    pub judge: JudgeConfig,

    #[serde(default = "default_thresholds")]
    pub thresholds: ThresholdConfig,

    #[serde(default)]
    pub tool_access: ToolAccessConfig,

    #[serde(default)]
    pub output_leakage: output_leakage::OutputLeakageConfig,

    #[serde(default)]
    pub loop_prevention: LoopPreventionConfig,

    #[serde(default = "default_on_error")]
    pub on_error: String,

    #[serde(default)]
    pub audit: AuditConfig,

    #[serde(default)]
    pub logging: LoggingConfig,

    #[serde(default)]
    pub cache: CacheConfig,

    #[serde(default)]
    pub dashboard: DashboardConfig,

    #[serde(default)]
    pub proxy: ProxyConfig,

    #[serde(default)]
    pub api_key: String,

    /// Recoverable proxy client key stored outside the main configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_ref: Option<crate::credentials::SecretReference>,

    /// Local config-file watcher (hot-apply + tamper alerts).
    #[serde(default)]
    pub config_watch: config_watch::ConfigWatchConfig,

    #[serde(default)]
    pub redact_keys: Vec<String>,

    #[serde(default, serialize_with = "serialization::serialize_hashmap_sorted")]
    pub builtin_overrides: HashMap<String, BuiltinOverride>,

    #[serde(default)]
    pub blocklist_patterns: Vec<serde_json::Value>,

    #[serde(default)]
    pub heuristic_patterns: Vec<serde_json::Value>,

    #[serde(default, serialize_with = "serialization::serialize_hashmap_sorted")]
    pub tool_categories: HashMap<String, String>,

    #[serde(default)]
    pub context_sinks: ContextSinksConfig,

    #[serde(default)]
    pub wrapper_runtime: WrapperRuntimeConfig,

    #[serde(default)]
    pub rate_limit: RateLimitSettings,

    #[serde(default)]
    pub kill_switch: KillSwitchConfig,

    #[serde(default)]
    pub tool_chains: ToolChainConfig,

    #[serde(default)]
    pub command_normalizer: CommandNormalizerConfig,

    #[serde(default)]
    pub audit_chain: AuditChainConfig,

    #[serde(default)]
    pub policy_exemptions: ExemptionConfig,

    #[serde(default)]
    pub alerting: AlertingConfig,

    #[serde(default)]
    pub streaming: StreamingConfig,

    #[serde(default)]
    pub upstream_timeouts: UpstreamTimeoutConfig,

    #[serde(default)]
    pub upstream_retry: UpstreamRetryConfig,

    #[serde(default)]
    pub prompt_caching: PromptCachingConfig,

    #[serde(default)]
    pub dlp: DlpConfig,

    #[serde(default)]
    pub mcp_gateway: McpGatewayConfig,

    #[serde(default)]
    pub allocations: AllocationsConfig,

    /// Computer-use action policy (baseline on every tier).
    #[serde(default)]
    pub computer_use: ComputerUseConfig,

    #[serde(default)]
    pub locale: Option<String>,
}

impl ModelWardenConfig {
    /// Return a default configuration that passes validation.
    /// Safe to write to disk as a starter template.
    pub fn default_valid() -> Self {
        Self {
            version: "0.1.0".into(),
            enabled: true,
            audit_only: false,
            heuristics_only: false,
            heuristics: heuristics::HeuristicsConfig::default(),
            route: HashMap::new(),
            model_aliases: BTreeMap::new(),
            timezone: None,
            provider_schedules: BTreeMap::new(),
            provider_config_version: 0,
            provider_accounts: BTreeMap::new(),
            provider_models: BTreeMap::new(),
            model_limits: HashMap::new(),
            provider_security: ProviderSecurityConfig::default(),
            judge: JudgeConfig::default(),
            thresholds: default_thresholds(),
            tool_access: ToolAccessConfig::default(),
            output_leakage: output_leakage::OutputLeakageConfig::default(),
            loop_prevention: LoopPreventionConfig::default(),
            on_error: default_on_error(),
            audit: AuditConfig {
                enabled: true,
                log_dir: default_log_dir(),
                log_allowed: false,
                log_denied: true,
            },
            logging: LoggingConfig::default(),
            cache: CacheConfig::default(),
            dashboard: DashboardConfig::default(),
            proxy: ProxyConfig::default(),
            api_key: String::new(),
            api_key_ref: None,
            config_watch: config_watch::ConfigWatchConfig::default(),
            redact_keys: Vec::new(),
            builtin_overrides: HashMap::new(),
            blocklist_patterns: Vec::new(),
            heuristic_patterns: Vec::new(),
            tool_categories: HashMap::new(),
            context_sinks: ContextSinksConfig::default(),
            wrapper_runtime: WrapperRuntimeConfig::default(),
            rate_limit: RateLimitSettings::default(),
            kill_switch: KillSwitchConfig::default(),
            tool_chains: ToolChainConfig::default(),
            command_normalizer: CommandNormalizerConfig::default(),
            audit_chain: AuditChainConfig::default(),
            policy_exemptions: ExemptionConfig::default(),
            alerting: AlertingConfig::default(),
            streaming: StreamingConfig::default(),
            upstream_timeouts: UpstreamTimeoutConfig::default(),
            upstream_retry: UpstreamRetryConfig::default(),
            prompt_caching: PromptCachingConfig::default(),
            dlp: DlpConfig::default(),
            mcp_gateway: McpGatewayConfig::default(),
            allocations: AllocationsConfig::default(),
            computer_use: ComputerUseConfig::default(),
            locale: None,
        }
    }
}

pub struct ConfigManager {
    config: Arc<RwLock<ModelWardenConfig>>,
    path: PathBuf,
}

impl ConfigManager {
    pub async fn load(path: &Path) -> Result<Self, ConfigError> {
        let (manager, _) = Self::load_with_snapshot(path).await?;
        Ok(manager)
    }

    /// Return the exact protected observation validated by startup so the
    /// watcher can reconcile later file changes against that same object.
    pub async fn load_with_snapshot(
        path: &Path,
    ) -> Result<(Self, crate::sensitive_file::SensitiveFileSnapshot), ConfigError> {
        let snapshot = crate::sensitive_file::read_sensitive_file_snapshot_async(
            path,
            crate::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
        )
        .await
        .map_err(|e| ConfigError::Io(e.to_string()))?;
        let content = std::str::from_utf8(snapshot.bytes.as_slice())
            .map_err(|e| ConfigError::Parse(e.to_string()))?;
        let config: ModelWardenConfig =
            serde_json::from_str(content).map_err(|e| ConfigError::Parse(e.to_string()))?;
        validate_config(&config)?;
        Ok((
            Self {
                config: Arc::new(RwLock::new(config)),
                path: path.to_path_buf(),
            },
            snapshot,
        ))
    }

    pub async fn reload(&self) -> Result<(), ConfigError> {
        let content = crate::sensitive_file::read_sensitive_file_async(
            &self.path,
            crate::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
        )
        .await
        .map_err(|e| ConfigError::Io(e.to_string()))?;
        let content = std::str::from_utf8(content.as_slice())
            .map_err(|e| ConfigError::Parse(e.to_string()))?;
        let new_config: ModelWardenConfig =
            serde_json::from_str(content).map_err(|e| ConfigError::Parse(e.to_string()))?;
        validate_config(&new_config)?;
        let retired_errors = {
            let current = self.config.read().await;
            current
                .judge
                .compatibility_metadata()
                .mutation_errors(new_config.judge.compatibility_metadata())
        };
        if !retired_errors.is_empty() {
            return Err(ConfigError::Validation(retired_errors));
        }

        let mut guard = self.config.write().await;
        let retired_errors = guard
            .judge
            .compatibility_metadata()
            .mutation_errors(new_config.judge.compatibility_metadata());
        if !retired_errors.is_empty() {
            return Err(ConfigError::Validation(retired_errors));
        }
        *guard = new_config;
        Ok(())
    }

    pub async fn get(&self) -> ModelWardenConfig {
        self.config.read().await.clone()
    }

    pub fn config_handle(&self) -> Arc<RwLock<ModelWardenConfig>> {
        self.config.clone()
    }

    pub async fn validate(&self) -> Result<Vec<String>, ConfigError> {
        let config = self.config.read().await;
        validate_config(&config)?;
        Ok(Vec::new())
    }

    /// Create a new ConfigManager with a default config written to the given path.
    pub async fn create_default(path: &Path) -> Result<Self, ConfigError> {
        let json = Self::default_config_document()?;
        crate::sensitive_file::write_sensitive_file_async(path, json.as_bytes())
            .await
            .map_err(|e| ConfigError::Io(e.to_string()))?;
        Self::load(path).await
    }

    /// Atomically create a default config only when the path is absent, then
    /// load and validate whichever complete protected file won the name. This
    /// is the startup/bootstrap API; unlike `create_default`, it never replaces
    /// an existing destination.
    pub async fn create_default_if_absent(path: &Path) -> Result<Self, ConfigError> {
        let json = Self::default_config_document()?;
        Self::create_document_if_absent(path, &json).await
    }

    async fn create_document_if_absent(path: &Path, json: &str) -> Result<Self, ConfigError> {
        crate::sensitive_file::create_sensitive_file_if_absent_async(path, json.as_bytes())
            .await
            .map_err(|e| ConfigError::Io(e.to_string()))?;
        Self::load(path).await
    }

    fn default_config_document() -> Result<String, ConfigError> {
        let mut config = ModelWardenConfig::default_valid();
        config.dashboard.onboarding.enabled = true;
        serde_json::to_string_pretty(&config).map_err(|e| ConfigError::Io(e.to_string()))
    }
}

pub fn validate_config(config: &ModelWardenConfig) -> Result<(), ConfigError> {
    let mut errors = Vec::new();
    // Windows and macOS startup depend on their resolved per-user runtime
    // roots. Linux keeps its established explicit-config and /tmp endpoint
    // behavior even when no home directory is discoverable.
    #[cfg(not(target_os = "linux"))]
    if let Err(error) = crate::config_paths::runtime_paths() {
        errors.push(format!("runtime paths are unavailable: {error}"));
    }
    if config.audit.log_dir.trim().is_empty() {
        errors.push(
            "audit.log_dir must be set; an empty path would use the current working directory"
                .into(),
        );
    }
    if config.logging.folder.trim().is_empty() {
        errors.push(
            "logging.folder must be set; an empty path would use the current working directory"
                .into(),
        );
    }
    if (config.kill_switch.enabled || config.kill_switch.active)
        && config.kill_switch.sentinel_path.trim().is_empty()
    {
        errors.push(
            "kill_switch.sentinel_path must be set while the kill switch is enabled or active"
                .into(),
        );
    }
    errors.extend(config.allocations.validate());
    errors.extend(config.tool_access.validate());
    if let Err(leakage_errors) = config.output_leakage.validate() {
        errors.extend(leakage_errors);
    }
    if let Err(error) = config.config_watch.validate() {
        errors.push(format!("config_watch: {error}"));
    }
    // Config's ordinary JSON form must round-trip this new numeric setting
    // exactly through JavaScript; reject values outside its integer range.
    if let Some(reference) = &config.api_key_ref {
        if !config.api_key.is_empty() {
            errors.push("api_key and api_key_ref cannot be combined".into());
        }
        if crate::credentials::validate_secret_reference(reference).is_err() {
            errors.push("api_key_ref is invalid".into());
        }
    }
    if let Some(authentication) = &config.dashboard.authentication {
        if !config.dashboard.password.is_empty() {
            errors
                .push("dashboard.password and dashboard.authentication cannot be combined".into());
        }
        if crate::credentials::validate_dashboard_auth(authentication).is_err() {
            errors.push("dashboard.authentication is invalid or unsupported".into());
        }
    }
    if config.thresholds.deny_above <= config.thresholds.allow_below {
        errors.push(format!(
            "deny_above ({}) must be greater than allow_below ({})",
            config.thresholds.deny_above, config.thresholds.allow_below
        ));
    }
    if config.judge.max_tokens == 0 {
        errors.push("judge.max_tokens must be greater than 0".into());
    }
    errors.extend(tool_category_errors(&config.tool_categories));
    errors.extend(builtin_override_errors(&config.builtin_overrides));
    // pattern_tiers overrides (plan heuristic-tier-softening): unknown names
    // are rejected; `off` FULLY disables a pattern's detection, not just its
    // tier — the validation message carries that warning.
    let known = heuristics::HeuristicsConfig::known_pattern_names(config);
    for name in config.heuristics.pattern_tiers.keys() {
        if !known.iter().any(|candidate| candidate == name) {
            errors.push(format!(
                "unknown heuristic pattern '{name}' in heuristics.pattern_tiers — valid targets: {} (note: \"off\" fully disables a pattern's detection)",
                known.join(", ")
            ));
        }
    }
    errors.extend(config.heuristics.program_list_errors());
    // Literal `~` is NOT expanded by the proxy's path handling and
    // silently defeats workspace containment — reject it with guidance.
    if config.wrapper_runtime.workspace_root.starts_with('~') {
        errors.push(
            "wrapper_runtime.workspace_root must not start with '~' — the proxy does not              expand shell home notation; use an absolute path"
                .into(),
        );
    }

    if config.enabled && !config.judge.has_configured_providers() && !config.heuristics_only {
        tracing::warn!("no Judge provider is configured while heuristics_only is false");
    }
    if let Some(warning) = every_slot_disabled_warning(config) {
        tracing::warn!("{warning}");
    }
    if !matches!(config.on_error.as_str(), "allow" | "deny") {
        errors.push("on_error must be 'allow' or 'deny'".into());
    }
    if config.proxy.tls.enabled {
        if config.proxy.tls.cert_path.trim().is_empty() {
            errors.push("proxy.tls.cert_path must be set when proxy.tls.enabled is true".into());
        }
        if config.proxy.tls.key_path.trim().is_empty() {
            errors.push("proxy.tls.key_path must be set when proxy.tls.enabled is true".into());
        }
    }
    if config.proxy.learned_thinking_max_age_days > 3650 {
        errors.push(
            "proxy.learned_thinking_max_age_days must be at most 3650 (0 never expires)".into(),
        );
    }
    let refresh_hours = config.proxy.models_dev_refresh_hours;
    if refresh_hours != 0
        && !(proxy::MODELS_DEV_REFRESH_HOURS_MIN..=proxy::MODELS_DEV_REFRESH_HOURS_MAX)
            .contains(&refresh_hours)
    {
        errors.push(format!(
            "proxy.models_dev_refresh_hours must be 0 (off) or {} to {}",
            proxy::MODELS_DEV_REFRESH_HOURS_MIN,
            proxy::MODELS_DEV_REFRESH_HOURS_MAX
        ));
    }
    if config.proxy.model_discovery_interval_secs < 10 {
        errors.push("proxy.model_discovery_interval_secs must be at least 10".into());
    }
    if config.loop_prevention.drop_connection_on_denial_limit
        && config.loop_prevention.max_denials_per_session == 1
    {
        errors.push(
            "loop_prevention.max_denials_per_session must be >= 2 when drop_connection_on_denial_limit is true (sessions must not drop after a single denial)".into(),
        );
    }
    if config.loop_prevention.behavioral.max_tool_calls == 0 {
        errors.push("loop_prevention.behavioral.max_tool_calls must be > 0".into());
    }
    if config.loop_prevention.behavioral.max_category_calls == 0 {
        errors.push("loop_prevention.behavioral.max_category_calls must be > 0".into());
    }
    if config.loop_prevention.behavioral.window_secs == 0 {
        errors.push("loop_prevention.behavioral.window_secs must be >= 1".into());
    }
    validate_provider_auth(config, &mut errors);
    validate_provider_inventory(config, &mut errors);
    validate_provider_thinking(config, &mut errors);
    errors.extend(validate_model_aliases(config));
    errors.extend(provider_schedules::validate_provider_schedules(config));
    errors.extend(config.provider_security.validate());
    validate_alerting_config(&config.alerting.notification_channels, &mut errors);
    validate_alert_rules(&config.alerting.rules, &mut errors);

    // Request-side DLP: regexes/placeholders/budget validated only when the
    // feature is enabled so accidental typos in a disabled section can never
    // brick config reload.
    if config.dlp.enabled {
        errors.extend(config.dlp.validate());
    }

    // MCP stdio gateway: same defused pattern — an accidentally mis-typed
    // `mcp_gateway` section cannot block config reload while disabled.
    if config.mcp_gateway.enabled {
        errors.extend(config.mcp_gateway.validate());
    }

    // Human approval flow: TTL/concurrency bounds validated only when the
    // feature is not `off` so a disabled section can never brick config
    // reload (same defused pattern as dlp/mcp_gateway).

    // Computer-use policy: baseline on every tier, so always validated. An
    // invalid value rejects the candidate (last-known-good stays in force).
    errors.extend(config.computer_use.validate());

    // Streaming bounds
    if config.streaming.max_incomplete_event_bytes < 4096 {
        errors.push("streaming.max_incomplete_event_bytes must be >= 4096".into());
    }
    if config.streaming.total_pending_budget == 0 {
        errors.push("streaming.total_pending_budget must be > 0".into());
    }
    if config.streaming.max_pending_tool_bytes == 0 && config.streaming.max_pending_tool_calls == 0
    {
        errors.push("streaming: at least one of max_pending_tool_bytes or max_pending_tool_calls must be > 0".into());
    }
    if config.streaming.max_suppressed_stream_events == 0 {
        errors.push("streaming.max_suppressed_stream_events must be > 0".into());
    }
    errors.extend(config.upstream_timeouts.validate());
    errors.extend(config.upstream_retry.validate());
    errors.extend(config.dlp.validate());

    if errors.is_empty() {
        Ok(())
    } else {
        Err(ConfigError::Validation(errors))
    }
}

/// The most `tool_categories` entries a save accepts. The map is searched on
/// every tool call, so it stays small.
const MAX_TOOL_CATEGORIES: usize = 512;

/// `builtin_overrides` does nothing at run time, so a save refuses the two
/// values that would look as if they did (one switch for "off"). A rule is
/// switched off by its tier in Judge → Heuristics tuning
/// (`heuristics.pattern_tiers`); a per-rule folder exemption is being built
/// there, after which this setting goes.
fn builtin_override_errors(overrides: &HashMap<String, BuiltinOverride>) -> Vec<String> {
    let mut names: Vec<&String> = overrides.keys().collect();
    names.sort();
    let mut errors = Vec::new();
    for name in names {
        let entry = &overrides[name];
        match entry.enabled.trim().to_ascii_lowercase().as_str() {
            "true" => {}
            "false" => errors.push(format!(
                "builtin_overrides: '{name}' can't be switched off here; set Judge → Heuristics tuning → {name} to off (heuristics.pattern_tiers)"
            )),
            other => errors.push(format!(
                "builtin_overrides: '{name}'.enabled must be \"true\", not \"{other}\""
            )),
        }
        if !entry.allowed_dirs.is_empty() {
            errors.push(format!(
                "builtin_overrides: '{name}'.allowed_dirs isn't available yet; a per-rule folder exemption is coming to Judge → Heuristics tuning"
            ));
        }
    }
    errors
}
/// The longest tool name, in characters, a `tool_categories` entry may have.
const MAX_TOOL_CATEGORY_NAME_CHARS: usize = 256;

/// `tool_categories`: at most [`MAX_TOOL_CATEGORIES`] entries with names up to
/// [`MAX_TOOL_CATEGORY_NAME_CHARS`] characters, every value names a category,
/// and no two tool names differ only in case, so the lookup in `tool_chains`
/// finds at most one entry for a call.
fn tool_category_errors(categories: &HashMap<String, String>) -> Vec<String> {
    use crate::tool_chains::ToolCallCategory;
    if categories.len() > MAX_TOOL_CATEGORIES {
        return vec![format!(
            "tool_categories: at most {MAX_TOOL_CATEGORIES} tools, found {}",
            categories.len()
        )];
    }
    let mut errors = Vec::new();
    let mut names: Vec<&String> = categories.keys().collect();
    names.sort();
    let mut seen = std::collections::HashSet::new();
    for name in names {
        if name.chars().count() > MAX_TOOL_CATEGORY_NAME_CHARS {
            let start: String = name.chars().take(40).collect();
            errors.push(format!(
                "tool_categories: the tool name starting '{start}' is longer than {MAX_TOOL_CATEGORY_NAME_CHARS} characters"
            ));
            continue;
        }
        if name.trim().is_empty() {
            errors.push("tool_categories: a tool name is empty".to_string());
        } else if !seen.insert(name.to_ascii_lowercase()) {
            errors.push(format!(
                "tool_categories: '{name}' is listed twice (tool names ignore case)"
            ));
        }
        if ToolCallCategory::from_config_name(&categories[name]).is_none() {
            let valid: Vec<String> = ToolCallCategory::CONFIGURABLE
                .iter()
                .map(|category| format!("{category:?}"))
                .collect();
            errors.push(format!(
                "tool_categories: '{}' for '{name}' is not a category; use one of {}",
                categories[name],
                valid.join(", ")
            ));
        }
    }
    errors
}

/// Every Judge chain slot is disabled (and no managed slot is on): the judge
/// is configured but cannot run, so each flagged call takes the
/// judge-unavailable path. The warning names that outcome plainly.
pub(crate) fn every_slot_disabled_warning(config: &ModelWardenConfig) -> Option<String> {
    if !config.enabled || config.heuristics_only || !config.judge.every_slot_disabled() {
        return None;
    }
    let outcome = if config.on_error == "deny" {
        "every flagged call will be denied (on_error=deny)".to_string()
    } else {
        format!(
            "every flagged call will be allowed (on_error={})",
            config.on_error
        )
    };
    Some(format!(
        "every judge.provider_chain slot is disabled: the Judge cannot run, so {outcome}. Enable a slot to judge flagged calls again"
    ))
}

fn validate_provider_thinking(config: &ModelWardenConfig, errors: &mut Vec<String>) {
    for (route_name, providers) in &config.route {
        for (index, provider) in providers.iter().enumerate() {
            let Some(thinking) = &provider.thinking else {
                continue;
            };
            let prefix = format!("route.{route_name}[{index}].thinking");
            if let Err(error) = thinking.to_profile() {
                errors.push(format!("{prefix}: {error}"));
            }
            // The operator may pin how the model
            // takes a level. A bad value must fail validation, not be ignored.
            if let Err(error) = thinking.thinking_kind() {
                errors.push(format!("{prefix}: {error}"));
            }
            if let Err(error) = thinking.thinking_off_form() {
                errors.push(format!("{prefix}: {error}"));
            }
        }
    }
}

fn validate_provider_auth(config: &ModelWardenConfig, errors: &mut Vec<String>) {
    for (route_name, providers) in &config.route {
        for (index, provider) in providers.iter().enumerate() {
            let provider = match config.resolve_provider_config(provider) {
                Ok(provider) => provider,
                Err(_) => continue,
            };
            let Some(auth) = &provider.auth else {
                continue;
            };
            let prefix = format!("route.{route_name}[{index}].auth");
            if !auth.is_supported_for(&provider.format) {
                errors.push(format!(
                    "{prefix}.type is not supported for provider format {}",
                    provider.format.as_wire_format()
                ));
            }
            if !provider.api_key.trim().is_empty() {
                errors.push(format!(
                    "{prefix} cannot be combined with provider api_key; leave api_key empty for OAuth providers"
                ));
            }
            let credential_ref = auth.credential_ref();
            if !is_safe_credential_ref(credential_ref) {
                errors.push(format!(
                    "{prefix}.credential_ref must be non-empty and contain only ASCII letters, digits, '.', '_', or '-'"
                ));
            }
        }
    }
}

fn validate_provider_inventory(config: &ModelWardenConfig, errors: &mut Vec<String>) {
    if config.provider_config_version > PROVIDER_CONFIG_VERSION {
        errors.push(format!(
            "provider_config_version {} is newer than the supported version {}",
            config.provider_config_version, PROVIDER_CONFIG_VERSION
        ));
    }

    let mut chatgpt_credential_accounts = HashMap::<String, String>::new();
    for (account_id, account) in &config.provider_accounts {
        if account.validate_secret_references().is_err() {
            errors.push(format!(
                "provider_accounts.{account_id} must use valid credential references without literal keys or OAuth"
            ));
        }
        if !is_safe_config_id(account_id) {
            errors.push(format!(
                "provider_accounts.{account_id} must use only ASCII letters, digits, '_', '.', or '-'"
            ));
        }
        if account.auth.is_some() && !account.api_key.trim().is_empty() {
            errors.push(format!(
                "provider_accounts.{account_id} cannot combine auth with api_key"
            ));
        }
        // Multi-key pool. Explicit
        // whitespace-only entries are rejected BY INDEX with no key material
        // in the message; duplicates are deduplicated by
        // `effective_api_keys` (first occurrence wins) with a load warning.
        if account.auth.is_some() && !account.api_keys.is_empty() {
            errors.push(format!(
                "provider_accounts.{account_id} cannot combine auth with the api_keys pool — OAuth accounts hold exactly one credential"
            ));
        }
        for (index, key) in account.api_keys.iter().enumerate() {
            if key.trim().is_empty() {
                errors.push(format!(
                    "provider_accounts.{account_id}.api_keys[{index}] must not be blank"
                ));
            }
        }
        let raw_keys = account
            .api_keys
            .iter()
            .filter(|key| !key.trim().is_empty())
            .count();
        if account.effective_api_keys().len()
            < raw_keys + usize::from(!account.api_key.trim().is_empty())
        {
            tracing::warn!(
                "provider_accounts.{account_id}.api_keys contains duplicates — keeping the first occurrence of each key"
            );
        }
        if let Some(auth) = &account.auth
            && !is_safe_credential_ref(auth.credential_ref())
        {
            errors.push(format!(
                "provider_accounts.{account_id}.auth.credential_ref is invalid"
            ));
        }
        if let Some(auth) = &account.auth
            && account.transports.values().any(|transport| {
                config
                    .provider_security
                    .is_trusted_chatgpt_endpoint(&transport.endpoint)
            })
        {
            let credential_ref = auth.credential_ref().to_string();
            if let Some(existing_account) =
                chatgpt_credential_accounts.insert(credential_ref.clone(), account_id.clone())
            {
                errors.push(format!(
                    "provider_accounts.{account_id}.auth.credential_ref '{credential_ref}' is already used by ChatGPT provider account '{existing_account}'"
                ));
            }
        }
        if account.transports.is_empty() {
            errors.push(format!(
                "provider_accounts.{account_id}.transports must contain at least one transport"
            ));
        }
        for (transport_id, transport) in &account.transports {
            if !is_safe_config_id(transport_id) {
                errors.push(format!(
                    "provider_accounts.{account_id}.transports.{transport_id} has an invalid id"
                ));
            }
            if transport.endpoint.trim().is_empty() {
                errors.push(format!(
                    "provider_accounts.{account_id}.transports.{transport_id}.endpoint must be set"
                ));
            }
            if let Some(auth) = &account.auth
                && !auth.is_supported_for(&transport.format)
            {
                errors.push(format!(
                    "provider_accounts.{account_id}.auth is not supported for transport format {}",
                    transport.format.as_wire_format()
                ));
            }
        }
    }

    for (provider_id, model) in &config.provider_models {
        if !is_safe_config_id(provider_id) {
            errors.push(format!(
                "provider_models.{provider_id} must use only ASCII letters, digits, '_', '.', or '-'"
            ));
        }
        let Some(account) = config.provider_accounts.get(&model.account_ref) else {
            errors.push(format!(
                "provider_models.{provider_id}.account_ref '{}' does not exist",
                model.account_ref
            ));
            continue;
        };
        if !account.transports.contains_key(&model.transport_ref) {
            errors.push(format!(
                "provider_models.{provider_id}.transport_ref '{}.{}' does not exist",
                model.account_ref, model.transport_ref
            ));
        }
        if model.model.trim().is_empty() {
            errors.push(format!("provider_models.{provider_id}.model must be set"));
        }
        // A zero context window is no window at all. The dashboard refuses it
        // (400 invalid_context_window), and so does a hand-edited config
        // (I080). Omit the field to use discovery.
        if model.context_window == Some(0) {
            errors.push(format!(
                "provider_models.{provider_id}.context_window must be greater than zero (omit it to use discovery)"
            ));
        }
    }

    for (route_name, providers) in &config.route {
        for (index, provider) in providers.iter().enumerate() {
            let Some(provider_ref) = provider.provider_ref.as_deref() else {
                if provider.validate_key_reference().is_err() {
                    errors.push(format!(
                        "route.{route_name}[{index}] has invalid inline credential settings"
                    ));
                }
                continue;
            };
            if !provider.name.is_empty()
                || !provider.endpoint.is_empty()
                || !provider.api_key.is_empty()
                || provider.api_key_ref.is_some()
                || provider.auth.is_some()
                || !provider.model.is_empty()
                || provider.auth_style.is_some()
            {
                errors.push(format!(
                    "route.{route_name}[{index}] cannot combine provider_ref with inline provider fields"
                ));
            }
            if !config.provider_models.contains_key(provider_ref) {
                errors.push(format!(
                    "route.{route_name}[{index}].provider_ref '{provider_ref}' does not exist"
                ));
            }
        }
    }

    // Judge chain entry rules (judge-chain v2 symlink plan — routing parity):
    // referenced entries carry provider_ref and NOTHING inline; manual
    // entries must be complete. A dangling judge ref fails validation like a
    // dangling route ref so a degrading chain can never be saved silently.
    for (index, provider) in config.judge.provider_chain.iter().enumerate() {
        if provider.validate_key_reference().is_err() {
            errors.push(format!(
                "judge.provider_chain[{index}] has invalid manual credential settings"
            ));
        }

        match provider.provider_ref.as_deref() {
            Some(provider_ref) => {
                if !provider.model.is_empty()
                    || !provider.endpoint.is_empty()
                    || !provider.api_key.is_empty()
                {
                    errors.push(format!(
                        "judge.provider_chain[{index}] cannot combine provider_ref with inline provider fields"
                    ));
                }
                if !config.provider_models.contains_key(provider_ref) {
                    errors.push(format!(
                        "judge.provider_chain[{index}].provider_ref '{provider_ref}' does not exist"
                    ));
                }
            }
            None => {
                if provider.model.trim().is_empty() || provider.endpoint.trim().is_empty() {
                    errors.push(format!(
                        "judge.provider_chain[{index}] manual entries require model and endpoint"
                    ));
                }
            }
        }
    }
}

fn is_safe_credential_ref(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value != "."
        && value != ".."
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_safe_config_id(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("IO error: {0}")]
    Io(String),
    #[error("Parse error: {0}")]
    Parse(String),
    #[error("Validation errors: {0:?}")]
    Validation(Vec<String>),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protected_config_fixture(name: &str, contents: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join(name);
        crate::sensitive_file::write_sensitive_file_sync(&path, contents).unwrap();
        (directory, path)
    }

    #[tokio::test]
    async fn test_config_parse() {
        let json = r#"{
            "version": "2026-05-03.a",
            "route": {
                "claude-sonnet-4": [{"name": "anthropic-direct", "endpoint": "https://api.anthropic.com/v1", "api_key": "sk-ant-xxx", "format": "anthropic", "priority": 1}]
            },
            "judge": {
                "provider_chain": [{"model": "claude-sonnet-4", "endpoint": "https://api.anthropic.com/v1", "api_key": "sk-ant-xxx"}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-test", "retention_days": 7}
        }"#;
        let (_directory, path) = protected_config_fixture("config.json", json.as_bytes());
        let cm = ConfigManager::load(&path).await.unwrap();
        let config = cm.get().await;
        assert_eq!(config.version, "2026-05-03.a");
        assert!(config.enabled);
        assert!(!config.audit_only);
        assert_eq!(config.thresholds.deny_above, 0.8);
        assert_eq!(config.judge.provider_chain.len(), 1);
        assert_eq!(config.route.len(), 1);
    }

    fn provider_pool_fixture(
        api_keys: serde_json::Value,
        auth: serde_json::Value,
    ) -> ModelWardenConfig {
        serde_json::from_value(serde_json::json!({
            "version": "provider-pool-fixture",
            "route": {
                "gpt-4o": [{
                    "name": "openai-direct",
                    "endpoint": "https://api.openai.com/v1",
                    "api_key": "sk-test",
                    "format": "openai",
                    "priority": 1
                }]
            },
            "judge": {
                "provider_chain": [{"model": "test", "endpoint": "http://localhost", "api_key": "x"}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-provider-pool", "retention_days": 7},
            "provider_accounts": {
                "pool_acct": {
                    "display_name": "Pool",
                    "api_key": "sk-primary",
                    "api_keys": api_keys,
                    "auth": auth,
                    "transports": {
                        "responses": {
                            "endpoint": "https://api.openai.com/v1",
                            "format": "openai"
                        }
                    }
                }
            },
            "provider_models": {
                "m1": {
                    "account_ref": "pool_acct",
                    "transport_ref": "responses",
                    "model": "gpt-4o"
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn provider_pool_whitespace_only_entry_rejected_without_echo() {
        let config = provider_pool_fixture(
            serde_json::json!(["  sk-blank  ", "   "]),
            serde_json::json!(null),
        );
        let error = validate_config(&config).unwrap_err().to_string();
        assert!(
            error.contains("provider_accounts.pool_acct.api_keys[1]"),
            "error must name the offending index: {error}"
        );
        // No key echo: the VALID entry's material never appears either.
        assert!(!error.contains("sk-blank"), "{error}");
        assert!(!error.contains("sk-primary"), "{error}");
    }

    #[test]
    fn provider_pool_accepts_clean_keys_and_dedupes() {
        let config = provider_pool_fixture(
            serde_json::json!(["sk-a", "sk-b", " sk-a "]),
            serde_json::json!(null),
        );
        validate_config(&config).unwrap();
        // Dedupe keeps the first position (trim-normalized).
        assert_eq!(
            config.provider_accounts["pool_acct"].effective_api_keys(),
            vec![
                "sk-primary".to_string(),
                "sk-a".to_string(),
                "sk-b".to_string()
            ]
        );
    }

    #[test]
    fn provider_pool_rejected_on_oauth_auth_account() {
        let config = provider_pool_fixture(
            serde_json::json!(["sk-a"]),
            serde_json::json!({"type": "openai_oauth", "credential_ref": "018f0000-0000-7000-8000-00000000c0de"}),
        );
        let error = validate_config(&config).unwrap_err().to_string();
        assert!(
            error.contains("pool_acct") && error.contains("api_keys"),
            "auth + pool must be rejected naming the account: {error}"
        );
    }

    #[test]
    fn provider_auth_defaults_to_none_for_existing_provider_json() {
        let json = r#"{
            "version": "provider-auth-default",
            "route": {
                "gpt-4o": [{
                    "name": "openai-direct",
                    "endpoint": "https://api.openai.com/v1",
                    "api_key": "sk-test",
                    "format": "openai",
                    "priority": 1
                }]
            },
            "judge": {
                "provider_chain": [{"model": "test", "endpoint": "http://localhost", "api_key": "x"}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-provider-auth-default", "retention_days": 7}
        }"#;

        let config: ModelWardenConfig = serde_json::from_str(json).unwrap();

        validate_config(&config).unwrap();
        assert!(config.route["gpt-4o"][0].auth.is_none());
    }

    #[test]
    fn provider_auth_deserializes_openai_oauth() {
        let json = r#"{
            "version": "provider-auth-openai-oauth",
            "route": {
                "gpt-4o": [{
                    "name": "chatgpt-oauth",
                    "endpoint": "https://api.openai.com/v1",
                    "api_key": "",
                    "auth": {"type": "openai_oauth", "credential_ref": "chatgpt-work"},
                    "format": "openai_responses",
                    "priority": 1
                }]
            },
            "judge": {
                "provider_chain": [{"model": "test", "endpoint": "http://localhost", "api_key": "x"}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-provider-auth-oauth", "retention_days": 7}
        }"#;

        let config: ModelWardenConfig = serde_json::from_str(json).unwrap();

        validate_config(&config).unwrap();
        let auth = config.route["gpt-4o"][0].auth.as_ref().unwrap();
        assert_eq!(auth.credential_ref(), "chatgpt-work");
    }

    #[test]
    fn chatgpt_oauth_credential_can_belong_to_only_one_provider_account() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "chatgpt-account-boundary",
            "heuristics_only": true,
            "provider_config_version": 2,
            "provider_accounts": {
                "chatgpt_plus": {
                    "display_name": "ChatGPT Plus",
                    "auth": {"type": "openai_oauth", "credential_ref": "chatgpt"},
                    "transports": {
                        "responses": {
                            "endpoint": "https://chatgpt.com/backend-api",
                            "format": "openai_responses",
                            "auth_style": "bearer"
                        }
                    }
                },
                "chatgpt_free": {
                    "display_name": "ChatGPT Free",
                    "auth": {"type": "openai_oauth", "credential_ref": "chatgpt"},
                    "transports": {
                        "responses": {
                            "endpoint": "https://chatgpt.com/backend-api",
                            "format": "openai_responses",
                            "auth_style": "bearer"
                        }
                    }
                }
            },
            "judge": {},
            "audit": {"log_dir": "/tmp", "retention_days": 7}
        }))
        .unwrap();

        let ConfigError::Validation(errors) = validate_config(&config).unwrap_err() else {
            panic!("expected provider credential validation error");
        };
        assert!(
            errors.iter().any(|error| {
                error.contains("chatgpt_free")
                    && error.contains("chatgpt_plus")
                    && error.contains("credential_ref 'chatgpt'")
            }),
            "unexpected validation errors: {errors:?}"
        );
    }

    #[test]
    fn provider_auth_validation_rejects_ambiguous_or_unsupported_oauth() {
        let json = r#"{
            "version": "provider-auth-invalid",
            "route": {
                "claude": [{
                    "name": "anthropic-oauth",
                    "endpoint": "https://api.anthropic.com/v1",
                    "api_key": "sk-ant-test",
                    "auth": {"type": "openai_oauth", "credential_ref": "../bad"},
                    "format": "anthropic",
                    "priority": 1
                }]
            },
            "judge": {
                "provider_chain": [{"model": "test", "endpoint": "http://localhost", "api_key": "x"}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-provider-auth-invalid", "retention_days": 7}
        }"#;

        let config: ModelWardenConfig = serde_json::from_str(json).unwrap();
        let error = validate_config(&config).unwrap_err();
        let ConfigError::Validation(errors) = error else {
            panic!("expected validation errors");
        };
        let joined = errors.join("\n");

        assert!(joined.contains("not supported for provider format anthropic"));
        assert!(joined.contains("cannot be combined with provider api_key"));
        assert!(joined.contains("credential_ref must be non-empty"));
    }

    #[tokio::test]
    async fn retired_managed_judge_reload_refuses_whole_document_and_keeps_saved_bytes() {
        let (directory, path) = protected_config_fixture("managed-retired-lkg.json", b"{}");
        let mut initial = ModelWardenConfig::default_valid();
        initial.version = "free-lkg".into();
        initial.audit.log_dir = directory
            .path()
            .join("audit")
            .to_string_lossy()
            .into_owned();
        crate::sensitive_file::write_sensitive_file_sync(
            &path,
            &serde_json::to_vec(&initial).unwrap(),
        )
        .unwrap();
        let manager = ConfigManager::load(&path).await.unwrap();
        let before = serde_json::to_value(manager.get().await).unwrap();
        let mut rejected = before.clone();
        rejected["judge"]["managed"] =
            serde_json::json!({"enabled":true,"api_key":"private-managed-lkg-sentinel"});
        rejected["version"] = serde_json::json!("must-not-publish");
        let bytes = serde_json::to_vec(&rejected).unwrap();
        crate::sensitive_file::write_sensitive_file_sync(&path, &bytes).unwrap();
        let error = manager
            .reload()
            .await
            .expect_err("managed shape refuses the whole reload");
        assert!(error.to_string().contains("judge.managed"));
        assert!(!error.to_string().contains("private-managed-lkg-sentinel"));
        assert_eq!(serde_json::to_value(manager.get().await).unwrap(), before);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    #[tokio::test]
    async fn retired_signed_judge_slot_reload_refuses_whole_document_and_keeps_last_known_good() {
        let (directory, path) = protected_config_fixture("judge-retired-slot-lkg.json", b"{}");
        let mut initial = ModelWardenConfig::default_valid();
        initial.version = "free-last-known-good".into();
        initial.audit.log_dir = directory
            .path()
            .join("audit")
            .to_string_lossy()
            .into_owned();
        let initial_bytes = serde_json::to_vec(&initial).unwrap();
        crate::sensitive_file::write_sensitive_file_sync(&path, &initial_bytes).unwrap();
        let manager = ConfigManager::load(&path).await.unwrap();
        let before = serde_json::to_value(manager.get().await).unwrap();
        for local_shape in [
            serde_json::json!({}),
            serde_json::json!({"provider_ref":"private-catalog-sentinel"}),
            serde_json::json!({"model":"manual-model","endpoint":"https://private-manual.example.test/v1","api_key":"private-manual-secret"}),
        ] {
            let mut rejected = local_shape;
            rejected["license_provider"] = serde_json::json!({"credential_ref":"retired-payload-private-sentinel","model":"signed-model"});
            let mut candidate = before.clone();
            candidate["version"] = serde_json::json!("must-not-be-published");
            candidate["judge"]["provider_chain"] = serde_json::json!([
                {"model":"new-first","endpoint":"https://first.example.test/v1"},
                rejected,
                {"model":"new-last","endpoint":"https://last.example.test/v1"},
            ]);
            let rejected_bytes = serde_json::to_vec(&candidate).unwrap();
            crate::sensitive_file::write_sensitive_file_sync(&path, &rejected_bytes).unwrap();
            let error = manager
                .reload()
                .await
                .expect_err("invalid retired slot must reject the whole reload");
            assert!(matches!(error, ConfigError::Parse(_)));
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
            assert_eq!(
                serde_json::to_value(manager.get().await).unwrap(),
                before,
                "the complete last-known-good configuration must survive"
            );
            assert_eq!(
                std::fs::read(&path).unwrap(),
                rejected_bytes,
                "refusal must not rewrite or silently repair the saved document"
            );
        }
    }

    #[tokio::test]
    async fn retired_ignored_reload_accepts_unchanged_and_cleanup_but_keeps_lkg_on_activation() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("config.json");
        let mut document = serde_json::to_value(ModelWardenConfig::default_valid()).unwrap();
        document["judge"]["custom_instructions"] = serde_json::json!("PRIVATE_RELOAD_A");
        crate::sensitive_file::write_sensitive_file_async(
            &path,
            &serde_json::to_vec(&document).unwrap(),
        )
        .await
        .unwrap();
        let manager = ConfigManager::load(&path).await.unwrap();
        document["judge"]["max_tokens"] = serde_json::json!(1234);
        crate::sensitive_file::write_sensitive_file_async(
            &path,
            &serde_json::to_vec(&document).unwrap(),
        )
        .await
        .unwrap();
        manager.reload().await.unwrap();
        assert_eq!(manager.get().await.judge.max_tokens, 1234);
        document["judge"]["custom_instructions"] = serde_json::json!("PRIVATE_RELOAD_B");
        let rejected = serde_json::to_vec(&document).unwrap();
        crate::sensitive_file::write_sensitive_file_async(&path, &rejected)
            .await
            .unwrap();
        let error = manager.reload().await.err().unwrap();
        assert!(!format!("{error:?}").contains("PRIVATE_RELOAD_B"));
        assert_eq!(std::fs::read(&path).unwrap(), rejected);
        let current = manager.get().await;
        let original: ModelWardenConfig = serde_json::from_value(
            serde_json::json!({"judge":{"custom_instructions":"PRIVATE_RELOAD_A"}}),
        )
        .unwrap();
        assert_eq!(
            current.judge.compatibility_metadata(),
            original.judge.compatibility_metadata()
        );
        document["judge"]["custom_instructions"] = serde_json::Value::Null;
        crate::sensitive_file::write_sensitive_file_async(
            &path,
            &serde_json::to_vec(&document).unwrap(),
        )
        .await
        .unwrap();
        manager.reload().await.unwrap();
        assert!(
            manager
                .get()
                .await
                .judge
                .compatibility_metadata()
                .active_fields()
                .next()
                .is_none()
        );
        document["judge"]["custom_instructions"] = serde_json::json!("PRIVATE_RELOAD_A");
        crate::sensitive_file::write_sensitive_file_async(
            &path,
            &serde_json::to_vec(&document).unwrap(),
        )
        .await
        .unwrap();
        assert!(manager.reload().await.is_err());
        assert!(
            manager
                .get()
                .await
                .judge
                .compatibility_metadata()
                .active_fields()
                .next()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_config_reload() {
        let initial = r#"{"version": "1", "judge": {"provider_chain": [{"model": "test", "endpoint": "http://localhost", "api_key": "x"}]}, "audit": {"log_dir": "/tmp/mw-test-reload", "retention_days": 7}}"#;
        let (_directory, path) = protected_config_fixture("config.json", initial.as_bytes());
        let cm = ConfigManager::load(&path).await.unwrap();
        assert_eq!(cm.get().await.version, "1");

        let updated = initial.replace("\"version\": \"1\"", "\"version\": \"2\"");
        crate::sensitive_file::write_sensitive_file_sync(&path, updated.as_bytes()).unwrap();
        cm.reload().await.unwrap();
        assert_eq!(cm.get().await.version, "2");
    }

    #[tokio::test]
    async fn test_config_validation_thresholds() {
        let json = r#"{"version": "1", "judge": {"provider_chain": [{"model": "test", "endpoint": "http://localhost", "api_key": "x"}]}, "thresholds": {"deny_above": 0.3, "allow_below": 0.6}, "audit": {"log_dir": "/tmp", "retention_days": 7}}"#;
        let (_directory, path) = protected_config_fixture("config.json", json.as_bytes());
        let result = ConfigManager::load(&path).await;
        assert!(result.is_err());
    }

    #[test]
    fn tool_categories_must_name_categories_and_tools_only_once() {
        let mut config = ModelWardenConfig::default_valid();
        config.tool_categories = HashMap::from([(
            "acme_widget_sync".to_string(),
            "process_execution".to_string(),
        )]);
        validate_config(&config).expect("a known category is valid");
        for (name, value, expected) in [
            (
                "acme_widget_sync",
                "Shell",
                "'Shell' for 'acme_widget_sync' is not a category",
            ),
            (
                "acme_widget_sync",
                "Unknown",
                "is not a category; use one of FileRead",
            ),
            // The proxy's opaque marker is not configurable either.
            (
                "acme_widget_sync",
                "Uninspected",
                "is not a category; use one of FileRead",
            ),
            (" ", "FileRead", "a tool name is empty"),
        ] {
            config.tool_categories = HashMap::from([(name.to_string(), value.to_string())]);
            let ConfigError::Validation(errors) = validate_config(&config).unwrap_err() else {
                panic!("validation error expected");
            };
            assert!(
                errors.iter().any(|error| error.contains(expected)),
                "{errors:?}"
            );
        }
        config.tool_categories = HashMap::from([
            ("Acme_Widget_Sync".to_string(), "FileRead".to_string()),
            ("acme_widget_sync".to_string(), "FileWrite".to_string()),
        ]);
        let ConfigError::Validation(errors) = validate_config(&config).unwrap_err() else {
            panic!("validation error expected");
        };
        assert!(
            errors.iter().any(|error| error.contains("listed twice")),
            "{errors:?}"
        );
    }

    #[test]
    fn builtin_overrides_refuse_values_that_would_seem_to_work() {
        let mut config = ModelWardenConfig::default_valid();
        let entry = |enabled: &str, allowed_dirs: &[&str]| BuiltinOverride {
            enabled: enabled.to_string(),
            allowed_dirs: allowed_dirs.iter().map(|dir| dir.to_string()).collect(),
        };
        config.builtin_overrides =
            HashMap::from([("curl_pipe_bash".to_string(), entry(" True ", &[]))]);
        validate_config(&config).expect("an entry that changes nothing is valid");
        for (enabled, allowed_dirs, expected) in [
            (
                "false",
                &[][..],
                "set Judge → Heuristics tuning → curl_pipe_bash to off",
            ),
            ("FALSE", &[][..], "can't be switched off here"),
            ("maybe", &[][..], ".enabled must be \"true\", not \"maybe\""),
            (
                "true",
                &["/srv/app"][..],
                ".allowed_dirs isn't available yet",
            ),
        ] {
            config.builtin_overrides =
                HashMap::from([("curl_pipe_bash".to_string(), entry(enabled, allowed_dirs))]);
            let ConfigError::Validation(errors) = validate_config(&config).unwrap_err() else {
                panic!("validation error expected");
            };
            assert!(
                errors.iter().any(|error| error.contains(expected)),
                "{enabled} {allowed_dirs:?}: {errors:?}"
            );
        }
    }

    #[test]
    fn tool_categories_are_capped_in_entries_and_name_length() {
        let mut config = ModelWardenConfig::default_valid();
        let entries = |count: usize| -> HashMap<String, String> {
            (0..count)
                .map(|index| (format!("tool_{index}"), "FileRead".to_string()))
                .collect()
        };
        config.tool_categories = entries(MAX_TOOL_CATEGORIES);
        validate_config(&config).expect("the cap itself is allowed");
        config.tool_categories = entries(MAX_TOOL_CATEGORIES + 1);
        let ConfigError::Validation(errors) = validate_config(&config).unwrap_err() else {
            panic!("validation error expected");
        };
        assert_eq!(
            errors
                .iter()
                .filter(|error| error.starts_with("tool_categories"))
                .collect::<Vec<_>>(),
            [&format!(
                "tool_categories: at most 512 tools, found {}",
                MAX_TOOL_CATEGORIES + 1
            )]
        );
        let longest = "é".repeat(MAX_TOOL_CATEGORY_NAME_CHARS);
        config.tool_categories = HashMap::from([(longest.clone(), "FileRead".to_string())]);
        validate_config(&config).expect("256 characters are allowed, counted as characters");
        config.tool_categories = HashMap::from([(format!("{longest}x"), "FileRead".to_string())]);
        let ConfigError::Validation(errors) = validate_config(&config).unwrap_err() else {
            panic!("validation error expected");
        };
        assert!(
            errors
                .iter()
                .any(|error| error.contains("longer than 256 characters")),
            "{errors:?}"
        );
    }

    #[test]
    fn rate_limit_settings_keep_flat_defaults_serialization_and_validation() {
        let mut config = ModelWardenConfig::default_valid();
        assert_eq!(config.rate_limit.requests_per_minute, 30);
        assert_eq!(config.rate_limit.judge_calls_per_minute, 10);
        assert_eq!(
            config.rate_limit.limits(),
            crate::rate_limit::RateLimitConfig {
                requests_per_minute: 30,
                judge_calls_per_minute: 10,
            }
        );

        let serialized = serde_json::to_value(&config).unwrap();
        assert_eq!(
            serialized["rate_limit"],
            serde_json::json!({
                "requests_per_minute": 30,
                "judge_calls_per_minute": 10
            })
        );
        let mut without_rate_limit = serialized;
        without_rate_limit
            .as_object_mut()
            .unwrap()
            .remove("rate_limit");
        let omitted: ModelWardenConfig = serde_json::from_value(without_rate_limit).unwrap();
        assert_eq!(omitted.rate_limit.requests_per_minute, 30);
        assert_eq!(omitted.rate_limit.judge_calls_per_minute, 10);

        let partial: RateLimitSettings =
            serde_json::from_value(serde_json::json!({"judge_calls_per_minute": 6})).unwrap();
        assert_eq!(partial.requests_per_minute, 30);
        assert_eq!(partial.judge_calls_per_minute, 6);

        config.rate_limit.requests_per_minute = 0;
        config.rate_limit.judge_calls_per_minute = 0;
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn removed_license_schema_is_rejected_at_the_config_boundary() {
        let mut value = serde_json::to_value(ModelWardenConfig::default_valid()).unwrap();
        value["license"] = serde_json::json!({
            "license_token_ref": {
                "kind": "file",
                "path": "/unopened/license-reference-sentinel"
            }
        });

        let error = serde_json::from_value::<ModelWardenConfig>(value)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("unknown field") && error.contains("license"),
            "{error}"
        );
        assert!(!error.contains("license-reference-sentinel"));
    }

    #[test]
    fn rate_limit_settings_read_legacy_free_values_and_serialize_flat() {
        let legacy: RateLimitSettings = serde_json::from_value(serde_json::json!({
            "default_tier": "FrEe",
            "free": {
                "requests_per_minute": 17,
                "judge_calls_per_minute": 4,
                "future_free_extension": true
            },
            "future_rate_limit_extension": {"enabled": true}
        }))
        .unwrap();
        assert_eq!(legacy.requests_per_minute, 17);
        assert_eq!(legacy.judge_calls_per_minute, 4);

        let serialized = serde_json::to_value(&legacy).unwrap();
        assert_eq!(
            serialized,
            serde_json::json!({
                "requests_per_minute": 17,
                "judge_calls_per_minute": 4
            })
        );
        let round_trip: RateLimitSettings = serde_json::from_value(serialized).unwrap();
        assert_eq!(round_trip.limits(), legacy.limits());
    }

    #[test]
    fn rate_limit_settings_preserve_legacy_partial_zero_and_omitted_defaults() {
        let partial: RateLimitSettings = serde_json::from_value(serde_json::json!({
            "free": {"requests_per_minute": 12}
        }))
        .unwrap();
        assert_eq!(partial.requests_per_minute, 12);
        assert_eq!(partial.judge_calls_per_minute, 0);

        let zero: RateLimitSettings = serde_json::from_value(serde_json::json!({
            "free": {
                "requests_per_minute": 0,
                "judge_calls_per_minute": 0
            }
        }))
        .unwrap();
        assert_eq!(zero.requests_per_minute, 0);
        assert_eq!(zero.judge_calls_per_minute, 0);

        let omitted_free: RateLimitSettings =
            serde_json::from_value(serde_json::json!({"default_tier": "free"})).unwrap();
        assert_eq!(omitted_free.requests_per_minute, 30);
        assert_eq!(omitted_free.judge_calls_per_minute, 10);

        let omitted_settings: RateLimitSettings =
            serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(omitted_settings.requests_per_minute, 30);
        assert_eq!(omitted_settings.judge_calls_per_minute, 10);
    }

    #[test]
    fn rate_limit_settings_reject_mixed_malformed_and_duplicate_inputs() {
        let mixed = serde_json::from_value::<RateLimitSettings>(serde_json::json!({
            "requests_per_minute": 2,
            "free": {
                "requests_per_minute": 1,
                "judge_calls_per_minute": 1
            }
        }))
        .unwrap_err()
        .to_string();
        assert!(mixed.contains("rate_limit cannot combine flat fields with legacy free settings"));

        let non_free = serde_json::from_value::<RateLimitSettings>(serde_json::json!({
            "default_tier": "professional"
        }))
        .unwrap_err()
        .to_string();
        assert!(non_free.contains("rate_limit.default_tier must be 'free'"));
        assert!(!non_free.contains("professional"));

        for malformed in [
            serde_json::json!({"requests_per_minute": null}),
            serde_json::json!({"judge_calls_per_minute": "10"}),
            serde_json::json!({"requests_per_minute": -1}),
            serde_json::json!({"default_tier": null}),
            serde_json::json!({"free": null}),
            serde_json::json!({"free": {"requests_per_minute": "10"}}),
        ] {
            assert!(serde_json::from_value::<RateLimitSettings>(malformed).is_err());
        }

        for duplicate in [
            r#"{"requests_per_minute":1,"requests_per_minute":2}"#,
            r#"{"default_tier":"free","default_tier":"FREE"}"#,
            r#"{"free":{},"free":{}}"#,
            r#"{"free":{"requests_per_minute":1,"requests_per_minute":2}}"#,
        ] {
            assert!(serde_json::from_str::<RateLimitSettings>(duplicate).is_err());
        }
    }

    #[tokio::test]
    async fn config_manager_rejects_mixed_rate_limit_reload_and_preserves_last_good() {
        let (directory, path) = protected_config_fixture("legacy-rate-limit-lkg.json", b"{}");
        let mut initial = ModelWardenConfig::default_valid();
        initial.version = "legacy-rate-limit-lkg".into();
        initial.audit.log_dir = directory
            .path()
            .join("audit")
            .to_string_lossy()
            .into_owned();
        let mut initial_json = serde_json::to_value(&initial).unwrap();
        initial_json["rate_limit"] = serde_json::json!({
            "default_tier": "free",
            "free": {
                "requests_per_minute": 21,
                "judge_calls_per_minute": 8
            }
        });
        let initial_bytes = serde_json::to_vec(&initial_json).unwrap();
        crate::sensitive_file::write_sensitive_file_sync(&path, &initial_bytes).unwrap();

        let manager = ConfigManager::load(&path).await.unwrap();
        assert_eq!(manager.get().await.rate_limit.requests_per_minute, 21);
        assert_eq!(manager.get().await.rate_limit.judge_calls_per_minute, 8);
        let before = serde_json::to_value(manager.get().await).unwrap();

        let mut rejected = before.clone();
        rejected["version"] = serde_json::json!("must-not-be-published");
        rejected["rate_limit"]["free"] = serde_json::json!({
            "requests_per_minute": 1,
            "judge_calls_per_minute": 1
        });
        let bytes = serde_json::to_vec(&rejected).unwrap();
        crate::sensitive_file::write_sensitive_file_sync(&path, &bytes).unwrap();

        let error = manager
            .reload()
            .await
            .expect_err("mixed rate-limit shapes must reject the reload");
        assert!(
            error
                .to_string()
                .contains("rate_limit cannot combine flat fields with legacy free settings")
        );
        assert_eq!(serde_json::to_value(manager.get().await).unwrap(), before);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    #[test]
    fn legacy_free_rate_limits_reject_sequence_shapes() {
        for free in [
            serde_json::json!([]),
            serde_json::json!([1]),
            serde_json::json!([1, 2]),
        ] {
            assert!(
                serde_json::from_value::<RateLimitSettings>(serde_json::json!({
                    "default_tier": "free",
                    "free": free
                }))
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn config_manager_rejects_legacy_free_sequence_reload_and_preserves_last_good() {
        let (directory, path) =
            protected_config_fixture("legacy-rate-limit-sequence-lkg.json", b"{}");
        let mut initial = ModelWardenConfig::default_valid();
        initial.version = "legacy-rate-limit-sequence-lkg".into();
        initial.audit.log_dir = directory
            .path()
            .join("audit")
            .to_string_lossy()
            .into_owned();
        let mut initial_json = serde_json::to_value(&initial).unwrap();
        initial_json["rate_limit"] = serde_json::json!({
            "default_tier": "free",
            "free": {
                "requests_per_minute": 23,
                "judge_calls_per_minute": 9
            }
        });
        let initial_bytes = serde_json::to_vec(&initial_json).unwrap();
        crate::sensitive_file::write_sensitive_file_sync(&path, &initial_bytes).unwrap();

        let manager = ConfigManager::load(&path).await.unwrap();
        assert_eq!(manager.get().await.rate_limit.requests_per_minute, 23);
        assert_eq!(manager.get().await.rate_limit.judge_calls_per_minute, 9);
        let before = serde_json::to_value(manager.get().await).unwrap();

        let mut rejected = before.clone();
        rejected["version"] = serde_json::json!("must-not-be-published");
        rejected["rate_limit"] = serde_json::json!({
            "default_tier": "free",
            "free": [1, 2]
        });
        let bytes = serde_json::to_vec(&rejected).unwrap();
        crate::sensitive_file::write_sensitive_file_sync(&path, &bytes).unwrap();

        assert!(manager.reload().await.is_err());
        assert_eq!(serde_json::to_value(manager.get().await).unwrap(), before);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    #[tokio::test]
    async fn disabled_minimal_config_accepts_empty_judge_and_audit() {
        let json = r#"{
            "version": "disabled-minimal",
            "enabled": false,
            "judge": {},
            "audit": {}
        }"#;
        let (_directory, path) = protected_config_fixture("config.json", json.as_bytes());
        let cm = ConfigManager::load(&path).await.unwrap();
        let config = cm.get().await;
        assert!(!config.enabled);
        assert!(config.judge.provider_chain.is_empty());
    }

    #[tokio::test]
    async fn test_invalid_reload_preserves_old_config() {
        let v1 = r#"{"version": "1", "judge": {"provider_chain": [{"model": "test", "endpoint": "http://localhost", "api_key": "x"}]}, "audit": {"log_dir": "/tmp", "retention_days": 7}}"#;
        let (_directory, path) = protected_config_fixture("config.json", v1.as_bytes());
        let cm = ConfigManager::load(&path).await.unwrap();
        assert_eq!(cm.get().await.version, "1");

        let v2_invalid = r#"{"version": "2", "judge": {"provider_chain": [{"model": "test", "endpoint": "http://localhost", "api_key": "x"}]}, "thresholds": {"deny_above": 0.3, "allow_below": 0.6}, "audit": {"log_dir": "/tmp", "retention_days": 7}}"#;
        crate::sensitive_file::write_sensitive_file_sync(&path, v2_invalid.as_bytes()).unwrap();
        let result = cm.reload().await;
        assert!(result.is_err());
        assert_eq!(cm.get().await.version, "1");
    }

    #[tokio::test]
    async fn client_credential_reference_reload_rejects_mixed_inline_key_and_preserves_last_good() {
        let (directory, path) = protected_config_fixture("client-reference-lkg.json", b"{}");
        let mut initial = ModelWardenConfig::default_valid();
        initial.version = "client-reference-lkg".into();
        initial.audit.log_dir = directory
            .path()
            .join("audit")
            .to_string_lossy()
            .into_owned();
        initial.api_key_ref = Some(crate::credentials::SecretReference::Environment {
            name: "MW_CLIENT_KEY_LKG".into(),
        });
        crate::sensitive_file::write_sensitive_file_sync(
            &path,
            &serde_json::to_vec(&initial).unwrap(),
        )
        .unwrap();

        let manager = ConfigManager::load(&path).await.unwrap();
        let before = serde_json::to_value(manager.get().await).unwrap();
        let mut rejected = before.clone();
        rejected["version"] = serde_json::json!("must-not-be-published");
        rejected["api_key"] = serde_json::json!("private-inline-client-key-sentinel");
        let bytes = serde_json::to_vec(&rejected).unwrap();
        crate::sensitive_file::write_sensitive_file_sync(&path, &bytes).unwrap();

        let error = manager
            .reload()
            .await
            .expect_err("mixed client key sources must reject reload");
        let message = error.to_string();
        assert!(message.contains("api_key and api_key_ref cannot be combined"));
        assert!(!message.contains("MW_CLIENT_KEY_LKG"));
        assert!(!message.contains("private-inline-client-key-sentinel"));
        assert_eq!(serde_json::to_value(manager.get().await).unwrap(), before);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    // --- QA Evidence: Config Schema Additions ---

    #[test]
    fn qa_minimal_config_new_fields_default() {
        let json = r#"{
            "version": "qa-minimal",
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }"#;
        let config: ModelWardenConfig = serde_json::from_str(json).unwrap();
        assert!(config.kill_switch.enabled, "kill_switch.enabled default");
        assert!(!config.kill_switch.active, "kill_switch.active default");
        #[cfg(target_os = "linux")]
        assert_eq!(config.kill_switch.sentinel_path, "/tmp/modelwarden.kill");
        #[cfg(not(target_os = "linux"))]
        {
            let expected = crate::config_paths::runtime_paths()
                .expect("the current platform runtime paths must resolve")
                .sentinel_path;
            assert_eq!(
                PathBuf::from(config.kill_switch.sentinel_path.as_str()),
                expected
            );
        }
        assert_eq!(config.kill_switch.poll_interval_ms, 1000);

        assert!(config.tool_chains.enabled, "tool_chains.enabled default");
        assert_eq!(config.tool_chains.history_len, 32);
        assert_eq!(config.tool_chains.gap_tolerance, 3);
        assert!(config.tool_chains.block_on_match);

        assert!(
            config.command_normalizer.enabled,
            "command_normalizer.enabled default"
        );

        assert_eq!(config.audit_chain.checkpoint_every, 100);
        assert!(config.audit_chain.signing_key_path.is_empty());

        assert!(!config.proxy.tls.enabled, "proxy.tls.enabled default");
        assert!(config.proxy.tls.cert_path.is_empty());
        assert!(config.proxy.tls.key_path.is_empty());
        assert!(
            config.proxy.tls.post_quantum_key_exchange,
            "proxy.tls.post_quantum_key_exchange default"
        );
        assert!(!config.proxy.insecure_allow_remote_http);
    }

    #[test]
    fn qa_roundtrip_all_new_fields() {
        let json = r#"{
            "version": "qa-roundtrip",
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7},
            "kill_switch": {
                "enabled": false,
                "active": true,
                "sentinel_path": "/custom/kill",
                "poll_interval_ms": 500
            },
            "tool_chains": {
                "enabled": false,
                "history_len": 64,
                "gap_tolerance": 5,
                "block_on_match": false
            },
            "command_normalizer": {
                "enabled": false
            },
            "audit_chain": {
                "enabled": true,
                "checkpoint_every": 200,
                "signing_key_path": "/keys/signing.pem"
            },
            "proxy": {
                "host": "0.0.0.0",
                "port": 3758,
                "tls": {
                    "enabled": true,
                    "cert_path": "/keys/cert.pem",
                    "key_path": "/keys/key.pem",
                    "post_quantum_key_exchange": false
                },
                "insecure_allow_remote_http": true
            }
        }"#;
        let config: ModelWardenConfig = serde_json::from_str(json).unwrap();

        assert!(!config.kill_switch.enabled);
        assert!(config.kill_switch.active);
        assert_eq!(config.kill_switch.sentinel_path, "/custom/kill");
        assert_eq!(config.kill_switch.poll_interval_ms, 500);

        assert!(!config.tool_chains.enabled);
        assert_eq!(config.tool_chains.history_len, 64);
        assert_eq!(config.tool_chains.gap_tolerance, 5);
        assert!(!config.tool_chains.block_on_match);

        assert!(!config.command_normalizer.enabled);

        assert_eq!(config.audit_chain.checkpoint_every, 200);
        assert_eq!(config.audit_chain.signing_key_path, "/keys/signing.pem");

        assert_eq!(config.proxy.host, "0.0.0.0");
        assert!(config.proxy.tls.enabled);
        assert_eq!(config.proxy.tls.cert_path, "/keys/cert.pem");
        assert_eq!(config.proxy.tls.key_path, "/keys/key.pem");
        assert!(!config.proxy.tls.post_quantum_key_exchange);
        assert!(config.proxy.insecure_allow_remote_http);

        let serialized = serde_json::to_string_pretty(&config).unwrap();
        let deserialized: ModelWardenConfig = serde_json::from_str(&serialized).unwrap();
        assert_eq!(
            deserialized.proxy.tls.post_quantum_key_exchange,
            config.proxy.tls.post_quantum_key_exchange
        );
        assert_eq!(deserialized.kill_switch.active, config.kill_switch.active);
        assert_eq!(
            deserialized.tool_chains.history_len,
            config.tool_chains.history_len
        );
    }

    #[test]
    fn qa_validation_audit_chain_empty_signing_key_path_is_allowed() {
        let json = r#"{
            "version": "qa-validation",
            "judge": {},
            "audit": {"log_dir": "/tmp/qa"},
            "audit_chain": {
                "signing_key_path": ""
            }
        }"#;
        let config: ModelWardenConfig = serde_json::from_str(json).unwrap();
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn proxy_tls_enabled_requires_cert_and_key_paths() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "tls-missing-paths",
            "proxy": {
                "tls": {
                    "enabled": true
                }
            },
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }))
        .unwrap();

        let error = validate_config(&config).unwrap_err();
        let ConfigError::Validation(messages) = error else {
            panic!("expected validation errors");
        };

        assert!(
            messages
                .iter()
                .any(|msg| msg.contains("proxy.tls.cert_path"))
        );
        assert!(
            messages
                .iter()
                .any(|msg| msg.contains("proxy.tls.key_path"))
        );
    }

    #[test]
    fn default_valid_config_passes_validation() {
        let config = ModelWardenConfig::default_valid();
        assert!(config.enabled);
        assert!(!config.heuristics_only);
        assert_eq!(config.judge.review_policy, JudgeReviewPolicy::FlaggedOnly);
        assert!(config.audit.enabled);
        assert!(
            validate_config(&config).is_ok(),
            "default_valid should pass validation"
        );
    }

    #[test]
    fn unavailable_runtime_defaults_block_activation() {
        let mut config = ModelWardenConfig::default_valid();
        config.audit.log_dir.clear();
        config.logging.folder.clear();
        config.kill_switch.sentinel_path.clear();

        let ConfigError::Validation(errors) = validate_config(&config).unwrap_err() else {
            panic!("expected unavailable runtime defaults to be rejected");
        };
        assert!(errors.iter().any(|error| error.contains("audit.log_dir")));
        assert!(errors.iter().any(|error| error.contains("logging.folder")));
        assert!(
            errors
                .iter()
                .any(|error| error.contains("kill_switch.sentinel_path"))
        );
    }

    fn config_with_thinking_route(thinking: serde_json::Value) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        let provider = crate::config::ProviderConfig {
            name: "thinking-provider".into(),
            endpoint: "http://127.0.0.1:9/v1".into(),
            api_key: "key".into(),
            model: "some-model".into(),
            thinking: serde_json::from_value(thinking).expect("thinking override parses"),
            ..Default::default()
        };
        config.route.insert("thinking-route".into(), vec![provider]);
        config
    }

    #[test]
    fn thinking_override_loads_and_valid() {
        use crate::config::{OffWire, THINKING_OFF_WIRE_KEY};
        use crate::thinking::{ThinkingLevel, WireLevel};

        let config = config_with_thinking_route(serde_json::json!({
            "off": "none",
            "medium": "high",
            "xhigh": "max",
            THINKING_OFF_WIRE_KEY: "string"
        }));
        assert!(
            validate_config(&config).is_ok(),
            "valid thinking override should pass validation"
        );
        let provider = &config.route["thinking-route"][0];
        let override_ = provider.thinking.as_ref().expect("override present");
        assert_eq!(override_.off_wire().expect("valid off_wire"), OffWire::Str);
        let profile = override_.to_profile().expect("profile");
        assert_eq!(
            profile.supported.get(&ThinkingLevel::Off),
            Some(&WireLevel::Str("none".into()))
        );
        assert_eq!(
            profile.supported.get(&ThinkingLevel::Medium),
            Some(&WireLevel::Str("high".into()))
        );
        assert_eq!(
            profile.supported.get(&ThinkingLevel::XHigh),
            Some(&WireLevel::Str("max".into()))
        );
        assert!(!profile.supports(ThinkingLevel::Low));
    }

    #[test]
    fn thinking_override_off_wire_absent_maps_remove_field() {
        use crate::config::THINKING_OFF_WIRE_KEY;
        use crate::thinking::{ThinkingLevel, WireLevel};

        let config = config_with_thinking_route(serde_json::json!({
            "off": "none",
            "low": "low",
            THINKING_OFF_WIRE_KEY: "absent"
        }));
        assert!(validate_config(&config).is_ok());
        let profile = config.route["thinking-route"][0]
            .thinking
            .as_ref()
            .expect("override")
            .to_profile()
            .expect("profile");
        assert_eq!(
            profile.supported.get(&ThinkingLevel::Off),
            Some(&WireLevel::RemoveField)
        );
    }

    #[test]
    fn thinking_override_rejects_unknown_level() {
        let config = config_with_thinking_route(serde_json::json!({
            "superhigh": "x"
        }));
        match validate_config(&config) {
            Err(ConfigError::Validation(errors)) => {
                assert!(
                    errors
                        .iter()
                        .any(|error| error.contains("unknown thinking level 'superhigh'")),
                    "expected unknown-level error, got: {errors:?}"
                );
            }
            other => panic!("expected validation errors, got {other:?}"),
        }
    }

    /// The operator pins a model's kind and its
    /// `off` form with reserved keys; a bad value fails validation.
    #[test]
    fn thinking_override_accepts_kind_and_off_form_and_rejects_bad_values() {
        use crate::thinking::{ThinkingKind, ThinkingOff};

        let override_: ThinkingOverride = serde_json::from_value(serde_json::json!({
            "kind": "budget_ratio",
            "off_form": "disabled",
            "low": "low",
            "high": "high"
        }))
        .unwrap();
        assert_eq!(
            override_.thinking_kind().expect("kind"),
            Some(ThinkingKind::BudgetRatio)
        );
        assert_eq!(
            override_.thinking_off_form().expect("off form"),
            Some(ThinkingOff::Disabled)
        );
        // Reserved keys are not levels, so the profile keeps the two levels.
        let profile = override_.to_profile().expect("profile");
        assert_eq!(profile.supported.len(), 2);

        for (key, value) in [("kind", "tokens"), ("off_form", "sometimes")] {
            let bad: ThinkingOverride = serde_json::from_value(serde_json::json!({
                key: value,
                "high": "high"
            }))
            .unwrap();
            let error = if key == "kind" {
                bad.thinking_kind().unwrap_err()
            } else {
                bad.thinking_off_form().unwrap_err()
            };
            assert!(error.contains(key), "{error}");
            // And config validation surfaces it instead of ignoring it.
            let mut config = ModelWardenConfig::default_valid();
            config.route.insert(
                "kind-route".into(),
                vec![crate::config::ProviderConfig {
                    name: "kind-provider".into(),
                    endpoint: "https://kind.example.test/v1".into(),
                    api_key: "k".into(),
                    thinking: Some(bad),
                    ..Default::default()
                }],
            );
            match validate_config(&config) {
                Err(ConfigError::Validation(errors)) => assert!(
                    errors.iter().any(|error| error.contains(key)),
                    "expected a {key} error, got: {errors:?}"
                ),
                other => panic!("expected validation errors for {key}, got {other:?}"),
            }
        }
    }

    #[test]
    fn thinking_override_rejects_bad_off_wire() {
        let config = config_with_thinking_route(serde_json::json!({
            "low": "low",
            THINKING_OFF_WIRE_KEY: "sometimes"
        }));
        match validate_config(&config) {
            Err(ConfigError::Validation(errors)) => {
                assert!(
                    errors
                        .iter()
                        .any(|error| error.contains("'off_wire' must be")),
                    "expected off_wire error, got: {errors:?}"
                );
            }
            other => panic!("expected validation errors, got {other:?}"),
        }
    }

    #[test]
    fn thinking_override_absent_is_fine() {
        let mut config = ModelWardenConfig::default_valid();
        let provider = crate::config::ProviderConfig {
            name: "plain-provider".into(),
            endpoint: "http://127.0.0.1:9/v1".into(),
            api_key: "key".into(),
            model: "plain-model".into(),
            ..Default::default()
        };
        config.route.insert("plain-route".into(), vec![provider]);
        assert!(validate_config(&config).is_ok());
        assert!(config.route["plain-route"][0].thinking.is_none());
    }

    #[test]
    fn thinking_override_synonym_keys_fold_in_profile_conversion() {
        let config = config_with_thinking_route(serde_json::json!({
            "none": "never",
            "minimal": "min",
            "ultra": "ultra"
        }));
        assert!(
            validate_config(&config).is_ok(),
            "synonym keys are legal in config"
        );
        let profile = config.route["thinking-route"][0]
            .thinking
            .as_ref()
            .expect("override")
            .to_profile()
            .expect("profile");
        assert!(profile.supports(crate::thinking::ThinkingLevel::Off));
        assert!(profile.supports(crate::thinking::ThinkingLevel::Low));
        assert!(profile.supports(crate::thinking::ThinkingLevel::Max));
        assert!(!profile.supports(crate::thinking::ThinkingLevel::XHigh));
    }

    #[test]
    fn portable_free_samples_with_omitted_review_policy_default_to_flagged_only() {
        for (name, judge) in [
            ("empty-judge", serde_json::json!({})),
            (
                "manual-judge",
                serde_json::json!({"provider_chain":[{"model":"local-judge","endpoint":"http://127.0.0.1:9919/v1"}]}),
            ),
            (
                "reference-judge",
                serde_json::json!({"provider_chain":[{"provider_ref":"portable-model"}],"max_tokens":128}),
            ),
        ] {
            assert!(judge.get("review_policy").is_none());
            let config: ModelWardenConfig =
                serde_json::from_value(serde_json::json!({"version":name,"judge":judge}))
                    .expect("portable Free sample parses");
            assert_eq!(
                config.judge.review_policy,
                JudgeReviewPolicy::FlaggedOnly,
                "{name} omits review_policy and must default to flagged-only"
            );
        }
    }

    #[tokio::test]
    async fn config_manager_create_default_writes_valid_config() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("mw-test-create-default.json");
        let _ = tokio::fs::remove_file(&path).await;
        assert!(!path.exists());

        let cm = ConfigManager::create_default(&path).await.unwrap();
        assert!(path.exists(), "config file should be created");

        let config = cm.get().await;
        assert!(config.enabled);
        assert!(!config.heuristics_only);
        assert!(validate_config(&config).is_ok());

        let _ = tokio::fs::remove_file(&path).await;
    }

    #[test]
    fn free_config_rejects_unavailable_pricing_section() {
        let error = serde_json::from_value::<ModelWardenConfig>(serde_json::json!({
            "version": "free-schema-test",
            "heuristics_only": true,
            "pricing": {"models": []},
            "judge": {}
        }))
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("unknown field") && error.contains("pricing"),
            "{error}"
        );
    }

    // --- Streaming Config Validation ---

    #[test]
    fn streaming_config_default_passes_validation() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "streaming-defaults",
            "heuristics_only": true,
            "judge": {},
            "audit": {"log_dir": "/tmp", "retention_days": 7}
        }))
        .unwrap();
        let result = validate_config(&config);
        assert!(
            result.is_ok(),
            "default streaming config should pass: {result:?}"
        );
    }

    #[test]
    fn streaming_config_max_incomplete_bytes_cannot_be_zero() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "streaming-bounds",
            "heuristics_only": true,
            "streaming": { "max_incomplete_event_bytes": 0 },
            "judge": {},
            "audit": {"log_dir": "/tmp", "retention_days": 7}
        }))
        .unwrap();
        let result = validate_config(&config);
        assert!(
            result.is_err(),
            "should reject max_incomplete_event_bytes = 0"
        );
        match result.unwrap_err() {
            ConfigError::Validation(errors) => {
                assert!(
                    errors
                        .iter()
                        .any(|e| e.contains("max_incomplete_event_bytes")),
                    "expected max_incomplete_event_bytes error, got: {errors:?}"
                );
            }
            e => panic!("expected Validation, got: {e:?}"),
        }
    }

    #[test]
    fn streaming_config_total_budget_cannot_be_zero() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "streaming-bounds",
            "heuristics_only": true,
            "streaming": { "total_pending_budget": 0 },
            "judge": {},
            "audit": {"log_dir": "/tmp", "retention_days": 7}
        }))
        .unwrap();
        let result = validate_config(&config);
        assert!(result.is_err(), "should reject total_pending_budget = 0");
        match result.unwrap_err() {
            ConfigError::Validation(errors) => {
                assert!(
                    errors.iter().any(|e| e.contains("total_pending_budget")),
                    "expected total_pending_budget error, got: {errors:?}"
                );
            }
            e => panic!("expected Validation, got: {e:?}"),
        }
    }

    #[test]
    fn streaming_config_requires_one_of_bytes_or_calls() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "streaming-bounds",
            "heuristics_only": true,
            "streaming": { "max_pending_tool_bytes": 0, "max_pending_tool_calls": 0 },
            "judge": {},
            "audit": {"log_dir": "/tmp", "retention_days": 7}
        }))
        .unwrap();
        let result = validate_config(&config);
        assert!(result.is_err(), "should reject both zero");
    }

    #[test]
    fn streaming_config_legacy_max_raw_events_is_ignored_and_new_default_is_used() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "streaming-legacy",
            "heuristics_only": true,
            "streaming": { "max_raw_events": 17 },
            "judge": {},
            "audit": {"log_dir": "/tmp", "retention_days": 7}
        }))
        .unwrap();

        assert_eq!(config.streaming.max_suppressed_stream_events, 262_144);
        let serialized = serde_json::to_value(&config).unwrap();
        assert!(serialized["streaming"].get("max_raw_events").is_none());
        assert_eq!(
            serialized["streaming"]["max_suppressed_stream_events"],
            262_144
        );
    }

    #[test]
    fn streaming_config_max_suppressed_events_must_be_positive() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "streaming-bounds",
            "heuristics_only": true,
            "streaming": { "max_suppressed_stream_events": 0 },
            "judge": {},
            "audit": {"log_dir": "/tmp", "retention_days": 7}
        }))
        .unwrap();
        let result = validate_config(&config);
        assert!(result.is_err());
        match result.unwrap_err() {
            ConfigError::Validation(errors) => assert!(
                errors
                    .iter()
                    .any(|error| error.contains("max_suppressed_stream_events"))
            ),
            error => panic!("expected Validation, got: {error:?}"),
        }
    }

    // --- Task 2.2: Secure Default Config Creation ---

    /// Verify that `create_default` produces a file with mode 0600 even under a
    /// permissive umask of 0002. Uses a child process to isolate the umask
    /// mutation — the parent process's umask is never changed.
    #[cfg(unix)]
    #[tokio::test]
    async fn create_default_secures_file_mode_0600_under_permissive_umask() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        use std::process::Command;

        // Child mode: re-exec'd with MW_CHILD_CREATE_DEFAULT set.
        // Runs create_default, writes the resulting file mode to MW_CHILD_RESULT.
        if let Ok(child_path) = std::env::var("MW_CHILD_CREATE_DEFAULT") {
            let path = PathBuf::from(&child_path);
            ConfigManager::create_default(&path).await.unwrap();
            let result_path = std::env::var("MW_CHILD_RESULT").unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            std::fs::write(&result_path, format!("{:o}", mode)).unwrap();
            return;
        }

        // Parent mode: spawn child with permissive umask, check result.
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let result_path = dir.path().join("mode.txt");

        let exe = std::env::current_exe().unwrap();
        let test_name =
            "config::tests::create_default_secures_file_mode_0600_under_permissive_umask";
        let mut cmd = Command::new(&exe);
        cmd.arg("--exact")
            .arg(test_name)
            .env("MW_CHILD_CREATE_DEFAULT", config_path.to_str().unwrap())
            .env("MW_CHILD_RESULT", result_path.to_str().unwrap())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        unsafe {
            cmd.pre_exec(|| {
                unsafe extern "C" {
                    fn umask(mask: u32) -> u32;
                }
                umask(0o002);
                Ok(())
            });
        }
        let output = cmd.output().expect("failed to spawn child process");

        if !output.status.success() {
            panic!(
                "child process failed: {}\nstdout: {}\nstderr: {}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
        }

        let mode_str = std::fs::read_to_string(&result_path)
            .expect("result file should exist after child run");
        let mode = u32::from_str_radix(mode_str.trim(), 8).expect("valid octal mode");

        assert_eq!(
            mode & 0o777,
            0o600,
            "create_default should produce 0600 file under permissive umask, got {:o}",
            mode & 0o777
        );

        // Verify JSON round-trip: the written file should parse and validate.
        let json = std::fs::read_to_string(&config_path).unwrap();
        let config: ModelWardenConfig = serde_json::from_str(&json).unwrap();
        assert!(config.enabled);
        assert!(validate_config(&config).is_ok());
    }

    /// Verify that `create_default` overwrites an existing file (matching the
    /// current `tokio::fs::write` behavior — no no-overwrite semantics).
    #[tokio::test]
    async fn create_default_overwrites_existing_file() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("overwrite_test.json");

        // Write a pre-existing file with different content. Windows refuses
        // to replace a destination whose DACL is not the private one, so the
        // stale file is written privately there.
        tokio::fs::write(&path, r#"{"version": "old", "judge": {}, "audit": {}}"#)
            .await
            .unwrap();

        // create_default should overwrite it.
        let cm = ConfigManager::create_default(&path).await.unwrap();
        let config = cm.get().await;
        assert_eq!(config.version, "0.1.0");
        assert!(config.enabled);

        // File should contain the new default config, not the old content.
        let json = tokio::fs::read_to_string(&path).await.unwrap();
        assert!(
            !json.contains(r#""version": "old""#),
            "old version should be gone"
        );
        assert!(json.contains("0.1.0"));
    }

    #[tokio::test]
    async fn create_default_if_absent_loads_winner_without_replacing_it() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("winner.json");

        // Model the startup interleaving deterministically: the initial
        // existence observation sees no file, then another writer publishes a
        // complete valid config before this initializer attempts to create it.
        assert!(!path.exists());
        let mut winner = ModelWardenConfig::default_valid();
        winner.audit_only = true;
        let winner_bytes = serde_json::to_vec_pretty(&winner).unwrap();
        crate::sensitive_file::write_sensitive_file_sync(&path, &winner_bytes).unwrap();

        let manager = ConfigManager::create_default_if_absent(&path)
            .await
            .unwrap();
        assert!(manager.get().await.audit_only);
        assert_eq!(std::fs::read(&path).unwrap(), winner_bytes);
    }

    #[tokio::test]
    async fn create_default_if_absent_rejects_invalid_winner_without_replacing_it() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("invalid-winner.json");
        let winner_bytes = b"{ invalid winner";
        crate::sensitive_file::write_sensitive_file_sync(&path, winner_bytes).unwrap();

        assert!(matches!(
            ConfigManager::create_default_if_absent(&path).await,
            Err(ConfigError::Parse(_))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), winner_bytes);
    }

    #[tokio::test]
    async fn competing_default_initializers_both_load_the_single_winner() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("competing-default.json");
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(3));
        let mut workers = Vec::new();

        for _ in 0..2 {
            let path = path.clone();
            let barrier = barrier.clone();
            workers.push(tokio::spawn(async move {
                barrier.wait().await;
                ConfigManager::create_default_if_absent(&path).await
            }));
        }

        barrier.wait().await;
        for worker in workers {
            let manager = worker.await.unwrap().unwrap();
            assert!(manager.get().await.dashboard.onboarding.enabled);
        }
        let final_manager = ConfigManager::load(&path).await.unwrap();
        assert!(final_manager.get().await.dashboard.onboarding.enabled);
        let temporary_prefix = ".competing-default.json.";
        let leftovers = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name.starts_with(temporary_prefix) && name.ends_with(".tmp"))
            .collect::<Vec<_>>();
        assert!(
            leftovers.is_empty(),
            "temporary files leaked: {leftovers:?}"
        );
    }

    #[tokio::test]
    async fn competing_distinct_initializers_both_load_the_exact_winner() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("competing-distinct.json");
        let mut first = ModelWardenConfig::default_valid();
        first.audit_only = true;
        let mut second = ModelWardenConfig::default_valid();
        second.heuristics_only = true;
        let candidates = [
            serde_json::to_string_pretty(&first).unwrap(),
            serde_json::to_string_pretty(&second).unwrap(),
        ];
        assert_ne!(candidates[0], candidates[1]);

        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(3));
        let mut workers = Vec::new();
        for candidate in candidates.clone() {
            let path = path.clone();
            let barrier = barrier.clone();
            workers.push(tokio::spawn(async move {
                barrier.wait().await;
                ConfigManager::create_document_if_absent(&path, &candidate).await
            }));
        }

        barrier.wait().await;
        let mut loaded = Vec::new();
        for worker in workers {
            loaded.push(worker.await.unwrap().unwrap().get().await);
        }
        let winner_bytes = std::fs::read_to_string(&path).unwrap();
        assert!(candidates.contains(&winner_bytes));
        let winner: ModelWardenConfig = serde_json::from_str(&winner_bytes).unwrap();
        let winner_value = serde_json::to_value(winner).unwrap();
        for config in loaded {
            assert_eq!(serde_json::to_value(config).unwrap(), winner_value);
        }

        let temporary_prefix = ".competing-distinct.json.";
        let leftovers = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name.starts_with(temporary_prefix) && name.ends_with(".tmp"))
            .collect::<Vec<_>>();
        assert!(
            leftovers.is_empty(),
            "temporary files leaked: {leftovers:?}"
        );
    }

    /// Verify that `create_default` fails with `ConfigError::Io` when the parent
    /// directory does not exist, and leaves no partial files behind.
    #[tokio::test]
    async fn create_default_fails_on_nonexistent_parent_without_partial_files() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let nonexistent_parent = dir.path().join("does_not_exist");
        let path = nonexistent_parent.join("config.json");

        let result = ConfigManager::create_default(&path).await;
        assert!(result.is_err(), "should fail on nonexistent parent");
        match result {
            Err(ConfigError::Io(_)) => {}
            Err(e) => panic!("expected ConfigError::Io, got: {e:?}"),
            Ok(_) => panic!("should have failed"),
        }

        // No partial config or temp files.
        assert!(!path.exists(), "destination file should not exist");
        assert!(
            !nonexistent_parent.exists(),
            "parent directory should not have been created"
        );
    }

    /// Verify that `create_default` fails with `ConfigError::Io` when the parent
    /// directory is read-only, and leaves no partial files behind.
    #[cfg(unix)]
    #[tokio::test]
    async fn create_default_fails_on_read_only_parent_without_partial_files() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let ro_parent = dir.path().join("readonly");
        tokio::fs::create_dir(&ro_parent).await.unwrap();
        std::fs::set_permissions(&ro_parent, std::fs::Permissions::from_mode(0o555)).unwrap();

        let path = ro_parent.join("config.json");
        let result = ConfigManager::create_default(&path).await;
        assert!(result.is_err(), "should fail on read-only parent");
        match result {
            Err(ConfigError::Io(_)) => {}
            Err(e) => panic!("expected ConfigError::Io, got: {e:?}"),
            Ok(_) => panic!("should have failed"),
        }

        // No partial config or temp files in the read-only directory.
        let entries: Vec<_> = std::fs::read_dir(&ro_parent).unwrap().collect();
        assert!(
            entries.is_empty(),
            "read-only parent should have no partial/temp files, found: {entries:?}"
        );

        // Restore permissions so TempDir cleanup works.
        std::fs::set_permissions(&ro_parent, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // --- Model Aliases ---

    fn alias_config(model_aliases: serde_json::Value) -> ModelWardenConfig {
        serde_json::from_value(serde_json::json!({
            "version": "model-aliases",
            "heuristics_only": true,
            "route": {
                "surveyor": [{"name": "anthropic-direct", "endpoint": "https://api.anthropic.com/v1", "api_key": "sk-test", "format": "anthropic", "priority": 1}],
                "explore": [{"name": "openai-direct", "endpoint": "https://api.openai.com/v1", "api_key": "sk-test", "format": "openai", "priority": 1}],
                "_hidden": [{"name": "hidden", "endpoint": "https://internal.example/v1", "api_key": "sk-test", "format": "openai", "priority": 1}]
            },
            "model_aliases": model_aliases,
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }))
        .unwrap()
    }

    fn alias_validation_errors(config: &ModelWardenConfig) -> Vec<String> {
        match validate_config(config) {
            Ok(()) => panic!("expected validation errors, got Ok"),
            Err(ConfigError::Validation(errors)) => errors,
            Err(e) => panic!("expected Validation, got: {e:?}"),
        }
    }

    #[test]
    fn model_aliases_round_trip_with_two_aliases() {
        let config = alias_config(serde_json::json!({
            "explore2": "explore",
            "survey": "surveyor"
        }));
        validate_config(&config).unwrap();
        assert_eq!(config.model_aliases.len(), 2);
        assert_eq!(config.model_aliases["explore2"], "explore");
        assert_eq!(config.model_aliases["survey"], "surveyor");

        let serialized = serde_json::to_string(&config).unwrap();
        let reparsed: ModelWardenConfig = serde_json::from_str(&serialized).unwrap();
        assert_eq!(reparsed.model_aliases, config.model_aliases);
    }

    #[test]
    fn legacy_config_without_model_aliases_field_parses_empty() {
        let config: ModelWardenConfig = serde_json::from_str(
            r#"{
            "version": "model-aliases-legacy",
            "heuristics_only": true,
            "route": {
                "surveyor": [{"name": "anthropic-direct", "endpoint": "https://api.anthropic.com/v1", "api_key": "sk-test", "format": "anthropic", "priority": 1}]
            },
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }"#,
        )
        .unwrap();
        assert!(config.model_aliases.is_empty());
        validate_config(&config).unwrap();
    }

    #[test]
    fn serialized_output_omits_model_aliases_when_empty() {
        let config = alias_config(serde_json::json!({}));
        let serialized = serde_json::to_string(&config).unwrap();
        assert!(
            !serialized.contains("model_aliases"),
            "empty model_aliases must never serialize: {serialized}"
        );
    }

    #[test]
    fn model_alias_validation_rejects_empty_or_whitespace_name() {
        let errors = alias_validation_errors(&alias_config(serde_json::json!({
            "   ": "explore"
        })));
        assert!(
            errors.iter().any(|e| e.contains("empty or whitespace")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn model_alias_validation_rejects_leading_underscore_name() {
        let errors = alias_validation_errors(&alias_config(serde_json::json!({
            "_alias": "explore"
        })));
        assert!(
            errors.iter().any(|e| e.contains("must not start with '_'")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn model_alias_validation_rejects_glob_chars_and_whitespace() {
        for bad in ["a*b", "a?b", "a/b", "a\\b", "a b"] {
            let errors = alias_validation_errors(&alias_config(serde_json::json!({
                (bad): "explore"
            })));
            assert!(
                errors.iter().any(|e| e
                    .contains("must not contain '*','?', '/', '\\', or whitespace")
                    || e.contains("must not contain")),
                "alias {bad:?} should be rejected, got: {errors:?}"
            );
        }
    }

    #[test]
    fn model_alias_validation_rejects_overlong_name() {
        let long_name = "a".repeat(129);
        let errors = alias_validation_errors(&alias_config(serde_json::json!({
            (long_name): "explore"
        })));
        assert!(
            errors.iter().any(|e| e.contains("128 characters")),
            "unexpected errors: {errors:?}"
        );

        let ok_name = "a".repeat(128);
        validate_config(&alias_config(serde_json::json!({
            (ok_name): "explore"
        })))
        .unwrap();
    }

    #[test]
    fn model_alias_validation_rejects_alias_equal_to_route_key() {
        let errors = alias_validation_errors(&alias_config(serde_json::json!({
            "explore": "surveyor"
        })));
        assert!(
            errors
                .iter()
                .any(|e| e.contains("must not equal an existing route key")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn model_alias_validation_rejects_missing_target() {
        let errors = alias_validation_errors(&alias_config(serde_json::json!({
            "alias": "no-such-route"
        })));
        assert!(
            errors
                .iter()
                .any(|e| e.contains("target route 'no-such-route' does not exist")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn model_alias_validation_rejects_hidden_target() {
        let errors = alias_validation_errors(&alias_config(serde_json::json!({
            "alias": "_hidden"
        })));
        assert!(
            errors
                .iter()
                .any(|e| e.contains("is hidden and cannot be aliased")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn self_alias_rejected() {
        let errors = alias_validation_errors(&alias_config(serde_json::json!({
            "surveyor": "surveyor"
        })));
        assert!(
            errors
                .iter()
                .any(|e| e.contains("must not equal an existing route key")),
            "self-alias should fail because alias must not equal a route key: {errors:?}"
        );
    }

    #[test]
    fn effective_model_aliases_drops_dangling_target_and_keeps_valid() {
        let mut config = alias_config(serde_json::json!({
            "good": "explore",
            "dangling": "gone-route",
            "tohidden": "_hidden"
        }));
        config.route.remove("_hidden");

        let effective = config.effective_model_aliases();
        assert_eq!(
            effective,
            [(("good".to_string()), ("explore".to_string()))]
                .into_iter()
                .collect()
        );

        // With the hidden route still present, the hidden-target alias is
        // still dropped by the sanitizer (validation hard-fails it, the
        // sanitizer tolerantly drops it).
        let config = alias_config(serde_json::json!({
            "good": "explore",
            "tohidden": "_hidden"
        }));
        let effective = config.effective_model_aliases();
        assert_eq!(
            effective,
            [(("good".to_string()), ("explore".to_string()))]
                .into_iter()
                .collect()
        );
    }
}

#[cfg(test)]
mod max_tokens_validation_tests {
    use super::*;

    #[test]
    fn default_valid_seeds_the_plan_default_2048() {
        assert_eq!(
            ModelWardenConfig::default_valid().judge.max_tokens,
            2048,
            "the shipped default must stay 2048 (plan judge-chain-self-healing T5)"
        );
        assert_eq!(
            defaults::default_max_tokens(),
            2048,
            "serde fallback default must match the seed"
        );
    }

    #[test]
    fn judge_max_tokens_zero_is_rejected() {
        let mut config = ModelWardenConfig::default_valid();
        config.judge.max_tokens = 0;
        let errors = validate_config(&config).unwrap_err();
        match errors {
            ConfigError::Validation(list) => assert!(
                list.iter()
                    .any(|e| e.contains("judge.max_tokens must be greater than 0")),
                "unexpected errors: {list:?}"
            ),
            other => panic!("expected validation error, got: {other:?}"),
        }
    }

    #[test]
    fn judge_max_tokens_explicit_low_value_is_respected() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "max-tokens-test",
            "heuristics_only": true,
            "judge": {"provider_chain": [], "max_tokens": 512},
            "audit": {"log_dir": "/tmp", "retention_days": 7}
        }))
        .unwrap();
        assert_eq!(
            config.judge.max_tokens, 512,
            "explicit values are respected"
        );
        validate_config(&config).expect("512 is a valid explicit value");
    }
}

#[cfg(test)]
mod judge_chain_validation_tests {
    use super::*;

    fn base_config(chain: serde_json::Value) -> ModelWardenConfig {
        serde_json::from_value(serde_json::json!({
            "version": "judge-chain-validation-test",
            "provider_accounts": {
                "crof": {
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
                    "model": "glm-5.3-flash"
                }
            },
            "judge": {"provider_chain": chain},
            "audit": {"log_dir": "/tmp/modelwarden-judge-chain-validation", "retention_days": 7}
        }))
        .unwrap()
    }

    fn validation_messages(config: &ModelWardenConfig) -> String {
        match validate_config(config) {
            Err(ConfigError::Validation(messages)) => messages.join("\n"),
            Err(other) => panic!("expected Validation errors, got: {other}"),
            Ok(()) => String::new(),
        }
    }

    #[test]
    fn valid_ref_and_manual_chain_entries_pass_validation() {
        let config = base_config(serde_json::json!([
            {"provider_ref": "crof_glm"},
            {"model": "manual-judge", "endpoint": "http://localhost:11434/v1", "api_key": ""}
        ]));
        assert!(
            validation_messages(&config).is_empty(),
            "a ref entry and a complete manual entry must validate"
        );
    }

    #[test]
    fn dangling_judge_ref_is_a_validation_error() {
        let config = base_config(serde_json::json!([{"provider_ref": "deleted_model"}]));
        let messages = validation_messages(&config);
        assert!(
            messages
                .contains("judge.provider_chain[0].provider_ref 'deleted_model' does not exist"),
            "dangling judge refs must fail validation like route refs, got: {messages}"
        );
    }

    #[test]
    fn judge_ref_combined_with_inline_fields_is_a_validation_error() {
        let config = base_config(serde_json::json!([{
            "provider_ref": "crof_glm",
            "model": "stale-model",
            "endpoint": "https://stale.example/v1",
            "api_key": "stale-key"
        }]));
        let messages = validation_messages(&config);
        assert!(
            messages.contains(
                "judge.provider_chain[0] cannot combine provider_ref with inline provider fields"
            ),
            "hybrid entries must fail validation, got: {messages}"
        );
    }

    #[test]
    fn incomplete_manual_judge_entry_is_a_validation_error() {
        let config = base_config(serde_json::json!([{"model": "only-model"}]));
        let messages = validation_messages(&config);
        assert!(
            messages.contains("judge.provider_chain[0]"),
            "manual entries require model AND endpoint, got: {messages}"
        );
    }

    #[test]
    fn max_denials_per_session_validation() {
        let mut config = ModelWardenConfig::default_valid();
        config.judge.provider_chain = vec![];
        config.heuristics_only = true;

        // Default: 3, drop enabled -> OK
        assert!(validate_config(&config).is_ok());

        // 2, drop enabled -> OK
        config.loop_prevention.max_denials_per_session = 2;
        assert!(validate_config(&config).is_ok());

        // 1, drop enabled -> Error
        config.loop_prevention.max_denials_per_session = 1;
        let err = validate_config(&config).unwrap_err().to_string();
        assert!(err.contains("max_denials_per_session must be >= 2"));

        // 1, drop disabled -> OK
        config.loop_prevention.drop_connection_on_denial_limit = false;
        assert!(validate_config(&config).is_ok());

        // 0 (disabled), drop enabled -> OK
        config.loop_prevention.max_denials_per_session = 0;
        config.loop_prevention.drop_connection_on_denial_limit = true;
        assert!(validate_config(&config).is_ok());
    }
}

#[cfg(test)]
mod every_slot_disabled_warning_tests {
    use super::*;
    fn config(on_error: &str, enabled: bool) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.on_error = on_error.into();
        config.judge.provider_chain = vec![JudgeProvider {
            enabled,
            model: "judge".into(),
            endpoint: "https://judge.example.test/v1".into(),
            ..Default::default()
        }];
        config
    }
    #[test]
    fn disabled_slots_truthfully_name_the_fallback() {
        assert!(
            every_slot_disabled_warning(&config("deny", false))
                .unwrap()
                .contains("denied")
        );
        assert!(
            every_slot_disabled_warning(&config("allow", false))
                .unwrap()
                .contains("allowed")
        );
        assert!(every_slot_disabled_warning(&config("deny", true)).is_none());
    }
}
