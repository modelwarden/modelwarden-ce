use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;

pub mod alerting;
pub mod allocations;
mod anomaly;
pub mod approvals;
pub mod completion_guard;
pub mod computer_use;
pub mod config_watch;
pub mod cron_monitor;
mod defaults;
pub mod dlp;
pub mod extensions;
mod extra;
pub mod heuristics;
pub mod hooks;
mod judge;
pub mod legacy_keys;
pub mod mcp_gateway;
mod model_aliases;
pub mod output_leakage;
pub mod peer_cluster;
pub mod presets;
mod pricing;
mod prompt_caching;
mod provider;
mod provider_inventory;
mod provider_schedules;
mod proxy;
mod rate_limit;
mod read_lists;
mod retry;
mod security;
mod serialization;
pub mod session_replay;
pub mod streaming;
mod tool_access;
pub mod tool_supply_chain;
pub mod upstream;
pub mod uptime;
pub mod virtual_context;

pub use self::defaults::{
    LEGACY_DEFAULT_KILL_SWITCH_SENTINEL_PATH, migrate_legacy_kill_switch_sentinel_path,
};
pub use self::model_aliases::deny_duplicate_keys;

pub use self::alerting::{
    AlertingConfig, NotificationChannelConfig, SmtpTlsMode, validate_alert_rules,
    validate_alerting_config,
};
pub use self::allocations::AllocationsConfig;
pub use self::anomaly::AnomalyDetectionConfig;
pub use self::approvals::{
    ApprovalsConfig, ApprovalsMode, DesktopCardScreen, ExpiryAction, HeldCall,
};
pub use self::completion_guard::CompletionGuardConfig;
pub use self::computer_use::{ComputerUseConfig, ComputerUseStrictness};
pub use self::cron_monitor::CronMonitoringConfig;
use self::defaults::*;
pub use self::dlp::{DlpAction, DlpActionsConfig, DlpConfig};
pub use self::extensions::{
    DEFAULT_HOOK_MAX_CONCURRENCY, DEFAULT_POOL_MAX_REQUESTS, ExtensionHookConfig, ExtensionOnError,
    ExtensionPoint, ExtensionTransport, ExtensionsConfig, MAX_HOOK_CONCURRENCY_LIMIT,
    StdioWorkerMode, is_blocked_imds_hostname, is_blocked_imds_ip, is_forbidden_child_env_var,
    is_runtime_hijack_or_mw_env_var, scrub_extension_stdio_args, scrub_extension_url_credentials,
    validate_extension_http_url,
};
pub use self::extra::{BuiltinOverride, CacheConfig, LogDrainConfig, LogDrainKind, LoggingConfig};
pub use self::heuristics::AstBreakdownConfig;
pub use self::hooks::{HookOutputRedactionFailPolicy, HookOutputRedactionMode, HooksConfig};
pub use self::judge::{
    ChangedFileAction, ContextSinksConfig, DEFAULT_CHANGED_FILE_REJUDGES,
    DEFAULT_SESSION_INSTRUCTIONS_IDLE_TTL_SECS, JudgeConfig, JudgeInstructionMode,
    JudgeLicenseProviderRef, JudgeProvider, JudgeReviewPolicy, MAX_CHANGED_FILE_REJUDGES,
    MAX_JUDGE_CUSTOM_INSTRUCTIONS_CHARS, MAX_JUDGE_SYSTEM_PROMPT_CHARS,
    MAX_ROUTE_JUDGE_INSTRUCTIONS_CHARS, MAX_SESSION_INSTRUCTIONS_IDLE_TTL_SECS,
    MAX_TRUSTED_PROGRAM_NOTE_CHARS, MAX_TRUSTED_PROGRAMS, MIN_SESSION_INSTRUCTIONS_IDLE_TTL_SECS,
    ManagedJudgeConfig, RemoteWrapperPeer, RouteJudgeErrorAction, RouteJudgeMode, RouteJudgePolicy,
    RouteUnjudgedAction, SavedLimits, TrustedProgram, WrapperMode, WrapperRuntimeConfig,
    normalize_hook_client_label, validate_judge_custom_instructions, validate_judge_system_prompt,
};
pub use self::mcp_gateway::{
    LazyToolsMode, McpDriftAction, McpGatewayConfig, McpPinMode, McpPoisonAction,
    McpSchemaPinningConfig, McpServerConfig, McpServerTransport,
};
pub use self::model_aliases::{
    AliasNameError, MAX_ALIAS_LENGTH, check_alias, check_alias_name, validate_model_aliases,
};
pub use self::peer_cluster::{
    InboundPeerRecord, InboundSyncOutcome, MAX_TRACKED_INBOUND_PEERS, PEER_CLUSTER_SECRET_FILE,
    PEER_CLUSTER_STATE_FILE, PEER_PAIRING_CODE_MAX_LEN, PEER_PAIRING_CODE_PREFIX,
    PEER_SYNC_OWNER_ONLY_ROWS, PeerClusterConfig, PeerConflictResolution, PeerNodeConfig,
    PeerPairingTokenPayload, PeerRouteSummary, PeerSyncScopes, PeerSyncState, PeerSyncTopology,
    PortableConfigBundle, PortableRoutesProviders, PortableSafetyJudge, bundle_digest,
    evaluate_inbound_sync, extract_portable_bundle, generate_peer_hex_secret,
    is_valid_peer_node_id, is_valid_sha256_hex, merge_portable_bundle, portable_digest,
};
pub use self::presets::{
    FILE_READ_CREDENTIAL_PATTERN, PresetDefinition, PresetFieldSpec, PresetGroupSpec, PresetId,
    PresetValues, all_presets, apply_group_patch, apply_preset, apply_preset_with_entitlements,
    detect_matching_preset, preset_groups, snapshot_preset_values,
};
pub use self::pricing::{MAX_PRICE_PER_1K_TOKENS, PricingConfig};
pub use self::prompt_caching::{AnthropicCacheTtl, PromptCachingConfig};
pub use self::provider::{
    ANTHROPIC_OFFICIAL_ORIGIN, CHATGPT_OFFICIAL_ORIGIN, CapabilityDeclaration, ModalitySet,
    ModelLimitConfig, ModelParameters, OffWire, PROVIDER_CONFIG_VERSION, ParameterOverrideMode,
    ProviderAccountConfig, ProviderAuthStyle, ProviderConfig, ProviderModelConfig,
    ProviderSecurityConfig, ProviderTransportConfig, RouteParameterOverrides,
    THINKING_OFF_WIRE_KEY, ThinkingOverride, all_route_bindings_disabled, resolve_route_parameters,
};
pub use self::provider_inventory::{
    COMMAND_CODE_SESSION_HEADER, LEGACY_PROVIDER_STORAGE_ROUTE, MAX_SESSION_HEADER_NAME_LEN,
    OPENCODE_GO_ACCOUNT_ID, OPENCODE_GO_BASE_URL, OPENCODE_GO_CHAT_MODELS,
    OPENCODE_GO_INFERENCE_ANTHROPIC_BASE, OPENCODE_GO_INFERENCE_MODELS_URL,
    OPENCODE_GO_INFERENCE_OPENAI_BASE, OPENCODE_GO_MESSAGES_MODELS, OPENCODE_GO_MODELS_URL,
    OPENCODE_GO_RESPONSES_MODELS, OPENCODE_SESSION_HEADER, OpenCodeGoAddress,
    ProviderMigrationReport, SESSION_HEADER_OFF, default_session_header_for_endpoint,
    effective_session_header, infer_transport, is_command_code_endpoint, is_opencode_go_endpoint,
    opencode_go_address, opencode_go_transport_for_model, opencode_session_header_value,
    session_header_for_endpoint, validate_session_header,
};
pub use self::provider_schedules::{
    BindingSchedule, BindingScheduleMode, CompiledBinding, CompiledRule, CompiledSchedules,
    EvaluationOutcome, ScheduleRule, ScheduleRuleKind, ScheduleRuleSet, compile_standard_cron,
    deny_duplicate_schedule_keys, effective_timezone, evaluate, local_timezone,
    validate_cron_expression,
};
pub use self::proxy::{
    ClientDiscoveryConfig, ClientDiscoveryEndpoint, DashboardConfig, DashboardOnboardingConfig,
    MODELS_DEV_REFRESH_HOURS_MAX, MODELS_DEV_REFRESH_HOURS_MIN, ProxyConfig, ProxyTlsConfig,
    dashboard_allowed_host_error,
};
pub use self::rate_limit::RateLimitSettings;
pub use self::read_lists::{
    ClientOs, ClientOsReport, ClientOsSource, PathFamily, ReadList, ReadLists, SelectedReadLists,
};
pub use self::retry::UpstreamRetryConfig;
pub use self::security::{
    AuditChainConfig, AuditConfig, BehavioralConfig, CommandNormalizerConfig, DangerTierConfig,
    EnforcementLevel, ExemptionConfig, KillSwitchConfig, LoopPreventionConfig, PathPolicyConfig,
    PathPolicyOverride, StageExclusionsConfig, ThresholdConfig, ToolChainConfig,
};
pub use self::session_replay::SessionReplayConfig;
pub use self::streaming::StreamingConfig;
pub use self::tool_access::{ToolAccessConfig, ToolAccessRule};
pub use self::tool_supply_chain::{
    CatalogKeyState, ConfiguredToolRule, DEFAULT_BLOCKED_CAPABILITIES_MASK,
    DEFAULT_TOOL_CATALOG_REFRESH_HOURS, DEFAULT_TOOL_CATALOG_URL, PolicyViolationAction,
    PrivateHashChangeAction, ToolChannel, ToolSupplyChainConfig, TrustedCatalogKeyConfig,
    UnattestedToolAction,
};
pub use self::upstream::UpstreamTimeoutConfig;
pub use self::uptime::{UptimeEndpoint, UptimeMonitoringConfig};
pub use self::virtual_context::{VirtualContextConfig, VirtualContextPolicy};
pub use crate::file_leases::{FileLeaseConfig, FileLeaseMode};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelWardenConfig {
    pub version: String,

    #[serde(default = "default_enabled")]
    pub enabled: bool,

    #[serde(default)]
    pub audit_only: bool,

    #[serde(default)]
    pub heuristics_only: bool,

    #[serde(default)]
    pub heuristics: heuristics::HeuristicsConfig,

    /// Graduated self-protection auto-hardening policy (Day 0 off -> Day 1
    /// Judge -> Day 8 Block by default; explicit pins stop escalation).
    #[serde(default)]
    pub self_protection: crate::self_protection::SelfProtectionConfig,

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

    /// Per-route Judge action overrides (`route_judge_policies[route_key]`).
    /// Omitted when empty so legacy configs round-trip cleanly.
    #[serde(
        default,
        serialize_with = "serialization::serialize_hashmap_sorted",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub route_judge_policies: HashMap<String, RouteJudgePolicy>,

    #[serde(default)]
    pub provider_security: ProviderSecurityConfig,

    pub judge: JudgeConfig,

    #[serde(default = "default_thresholds")]
    pub thresholds: ThresholdConfig,

    #[serde(default)]
    pub allowlist: Vec<String>,

    /// Tool name hard-deny list (wildcard match). Denylist wins over allowlist,
    /// safe_commands, and trusted_dirs. Requires professional or enterprise license.
    /// Empty-string entries from textarea trailing newlines are filtered out.
    #[serde(default)]
    pub denylist: Vec<String>,

    #[serde(default)]
    pub tool_access: ToolAccessConfig,

    #[serde(default)]
    pub output_leakage: output_leakage::OutputLeakageConfig,

    #[serde(default)]
    pub safe_bash_commands: Vec<String>,

    #[serde(default)]
    pub trusted_directories: Vec<String>,

    #[serde(default)]
    pub loop_prevention: LoopPreventionConfig,

    /// What a flagged call does when the selected Judge was asked and gave no
    /// verdict: `deny` (the default since the second update, F1) blocks it;
    /// `allow` lets it run with a visible Judge-unavailable notice. A config
    /// that leaves it out gets `deny`.
    #[serde(default = "default_on_error")]
    pub on_error: String,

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

    #[serde(default = "default_policy_profile")]
    pub policy_profile: String,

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
    pub enforcement: EnforcementLevel,

    #[serde(default)]
    pub stage_exclusions: StageExclusionsConfig,

    #[serde(default)]
    pub path_policy: PathPolicyConfig,

    #[serde(default)]
    pub policy_exemptions: ExemptionConfig,

    #[serde(default)]
    pub danger_tiers: DangerTierConfig,

    #[serde(default)]
    pub pricing: PricingConfig,

    #[serde(default)]
    pub anomaly_detection: AnomalyDetectionConfig,

    #[serde(default)]
    pub uptime_monitoring: UptimeMonitoringConfig,

    #[serde(default)]
    pub cron_monitoring: CronMonitoringConfig,

    #[serde(default)]
    pub session_replay: SessionReplayConfig,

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

    /// Virtual context wrapping & prompt-cache-aware batch L3 paging (`pi-vctx`).
    #[serde(default, skip_serializing_if = "VirtualContextConfig::is_default")]
    pub virtual_context: VirtualContextConfig,

    #[serde(default)]
    pub dlp: DlpConfig,

    #[serde(default)]
    pub mcp_gateway: McpGatewayConfig,

    #[serde(default)]
    pub approvals: ApprovalsConfig,

    #[serde(default)]
    pub allocations: AllocationsConfig,

    /// Computer-use action policy (baseline on every tier).
    #[serde(default)]
    pub computer_use: ComputerUseConfig,

    #[serde(default)]
    pub egress: crate::egress_policy::EgressPolicyConfig,

    /// Out-of-process server-side extension runner (`pre_tool_evaluate`,
    /// `post_tool_result`, `audit_sink`).
    #[serde(default)]
    pub extensions: ExtensionsConfig,

    /// Opt-in Evidence-Backed Completion & Anti-Sandbagging Stop Gate (`user05`).
    /// Strictly disabled by default so casual Q&A never triggers nags or extra latency.
    #[serde(default)]
    pub completion_guard: CompletionGuardConfig,

    /// Cross-harness concurrent file-edit lease guard.
    #[serde(default)]
    pub file_leases: FileLeaseConfig,

    /// Hook gateway runtime configuration (post-tool output redaction).
    #[serde(default)]
    pub hooks: HooksConfig,

    #[serde(default)]
    pub locale: Option<String>,

    /// Verified tool supply-chain & capability-pinning policy (available on all tiers).
    #[serde(default)]
    pub tool_supply_chain: ToolSupplyChainConfig,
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
            self_protection: crate::self_protection::SelfProtectionConfig::default(),
            route: HashMap::new(),
            model_aliases: BTreeMap::new(),
            timezone: None,
            provider_schedules: BTreeMap::new(),
            provider_config_version: 0,
            provider_accounts: BTreeMap::new(),
            provider_models: BTreeMap::new(),
            model_limits: HashMap::new(),
            route_judge_policies: HashMap::new(),
            provider_security: ProviderSecurityConfig::default(),
            judge: JudgeConfig::default(),
            thresholds: default_thresholds(),
            allowlist: Vec::new(),
            denylist: Vec::new(),
            tool_access: ToolAccessConfig::default(),
            output_leakage: output_leakage::OutputLeakageConfig::default(),
            safe_bash_commands: Vec::new(),
            trusted_directories: Vec::new(),
            loop_prevention: LoopPreventionConfig::default(),
            on_error: default_on_error(),
            audit: AuditConfig {
                enabled: true,
                retention_days: default_retention(),
                compress_after_days: default_compress_after_days(),
                log_dir: default_log_dir(),
                log_allowed: false,
                log_denied: true,
                persist_enabled: true,
                fail_closed: false,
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
            policy_profile: default_policy_profile(),
            context_sinks: ContextSinksConfig::default(),
            wrapper_runtime: WrapperRuntimeConfig::default(),
            rate_limit: RateLimitSettings::default(),
            kill_switch: KillSwitchConfig::default(),
            tool_chains: ToolChainConfig::default(),
            command_normalizer: CommandNormalizerConfig::default(),
            audit_chain: AuditChainConfig::default(),
            enforcement: EnforcementLevel::default(),
            stage_exclusions: StageExclusionsConfig::default(),
            path_policy: PathPolicyConfig::default(),
            policy_exemptions: ExemptionConfig::default(),
            danger_tiers: DangerTierConfig::default(),
            pricing: PricingConfig::default(),
            anomaly_detection: AnomalyDetectionConfig::default(),
            uptime_monitoring: UptimeMonitoringConfig::default(),
            cron_monitoring: CronMonitoringConfig::default(),
            session_replay: SessionReplayConfig::default(),
            alerting: AlertingConfig::default(),
            streaming: StreamingConfig::default(),
            upstream_timeouts: UpstreamTimeoutConfig::default(),
            upstream_retry: UpstreamRetryConfig::default(),
            prompt_caching: PromptCachingConfig::default(),
            virtual_context: VirtualContextConfig::default(),
            dlp: DlpConfig::default(),
            mcp_gateway: McpGatewayConfig::default(),
            approvals: ApprovalsConfig::default(),
            allocations: AllocationsConfig::default(),
            computer_use: ComputerUseConfig::default(),
            completion_guard: CompletionGuardConfig::default(),
            file_leases: FileLeaseConfig::default(),
            hooks: HooksConfig::default(),
            egress: crate::egress_policy::EgressPolicyConfig::default(),
            extensions: ExtensionsConfig::default(),
            locale: None,
            tool_supply_chain: ToolSupplyChainConfig::default(),
        }
    }

    /// Resolve effective Virtual Context settings, preferring `proxy.virtual_context`
    /// (portable with `modelwarden-binary` and portal docs) when explicitly configured
    /// and falling back to top-level `virtual_context` for legacy CE configs.
    pub fn effective_virtual_context(&self) -> &VirtualContextConfig {
        self.proxy
            .virtual_context
            .as_ref()
            .unwrap_or(&self.virtual_context)
    }

    /// Overlay any configured per-route Judge policy (`route_judge_policies[route_key]`)
    /// onto this per-request config clone, returning optional normalized route-scoped
    /// extra Judge instructions to append to the Judge prompt.
    ///
    /// Core Hard Self-Protection and owner-mode protection remain unaffected because
    /// they are enforced inside the evaluation pipeline independently of `heuristics_only`,
    /// `judge.review_policy`, `unjudged_flag_action`, and `on_error`.
    pub fn apply_route_judge_policy(&mut self, route_key: &str) -> Option<String> {
        let policy = self.route_judge_policies.get(route_key)?.normalized();
        match policy.mode {
            RouteJudgeMode::Inherit => {}
            RouteJudgeMode::FlaggedOnly => {
                self.heuristics_only = false;
                self.judge.review_policy = JudgeReviewPolicy::FlaggedOnly;
            }
            RouteJudgeMode::AllTools => {
                self.heuristics_only = false;
                self.judge.review_policy = JudgeReviewPolicy::AllTools;
            }
            RouteJudgeMode::SkipJudge => {
                self.heuristics_only = true;
            }
        }
        match policy.unjudged_flag_action {
            RouteUnjudgedAction::Inherit => {}
            RouteUnjudgedAction::Allow => {
                self.heuristics.unjudged_flag_action = heuristics::UnjudgedFlagAction::Allow;
            }
            RouteUnjudgedAction::Ask => {
                self.heuristics.unjudged_flag_action = heuristics::UnjudgedFlagAction::Ask;
            }
            RouteUnjudgedAction::Deny => {
                self.heuristics.unjudged_flag_action = heuristics::UnjudgedFlagAction::Deny;
            }
        }
        match policy.on_error {
            RouteJudgeErrorAction::Inherit => {}
            RouteJudgeErrorAction::Deny => {
                self.on_error = "deny".to_string();
            }
            RouteJudgeErrorAction::Ask => {
                self.on_error = "ask".to_string();
            }
            RouteJudgeErrorAction::Allow => {
                self.on_error = "allow".to_string();
            }
        }
        policy.extra_instructions
    }
}

pub struct ConfigManager {
    config: Arc<RwLock<ModelWardenConfig>>,
    path: PathBuf,
}

impl ConfigManager {
    pub async fn load(path: &Path) -> Result<Self, ConfigError> {
        let (manager, _snapshot) = Self::load_with_snapshot(path).await?;
        Ok(manager)
    }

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
        let mut config: ModelWardenConfig =
            serde_json::from_str(content).map_err(|e| ConfigError::Parse(e.to_string()))?;
        migrate_legacy_kill_switch_sentinel_path(&mut config.kill_switch);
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
        let mut new_config: ModelWardenConfig =
            serde_json::from_str(content).map_err(|e| ConfigError::Parse(e.to_string()))?;
        migrate_legacy_kill_switch_sentinel_path(&mut new_config.kill_switch);
        validate_config(&new_config)?;
        let mut guard = self.config.write().await;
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
        Ok(Self::create_document_with_outcome(path, json).await?.0)
    }

    async fn create_document_with_outcome(
        path: &Path,
        json: &str,
    ) -> Result<(Self, crate::sensitive_file::ProtectedCreateOutcome), ConfigError> {
        let outcome =
            crate::sensitive_file::create_sensitive_file_if_absent_async(path, json.as_bytes())
                .await
                .map_err(|e| ConfigError::Io(e.to_string()))?;
        Ok((Self::load(path).await?, outcome))
    }

    /// `mw-proxy --init`'s first run (paid F1, release-downloads #20110;
    /// review #20477 item 4). Like [`Self::create_default_if_absent`], but
    /// `first_password`, when given, is already `dashboard.password` in the
    /// one document the atomic create installs. So the password is in the
    /// file exactly when this call created it
    /// ([`ProtectedCreateOutcome::Created`](crate::sensitive_file::ProtectedCreateOutcome)).
    /// On `AlreadyExists` another writer won the name: its file is loaded
    /// unchanged and this password was never written anywhere, so the caller
    /// must not show it. The password is never logged or returned here.
    pub async fn create_default_with_first_password_if_absent(
        path: &Path,
        first_password: Option<&str>,
    ) -> Result<(Self, crate::sensitive_file::ProtectedCreateOutcome), ConfigError> {
        let json = match first_password {
            None => Self::default_config_document()?,
            Some(password) => {
                if password.trim().is_empty() || password.trim() != password {
                    return Err(ConfigError::Validation(vec![
                        "the generated dashboard password is not usable".into(),
                    ]));
                }
                let mut config = Self::default_config();
                config.dashboard.password = password.to_owned();
                validate_config(&config)?;
                serde_json::to_string_pretty(&config).map_err(|e| ConfigError::Io(e.to_string()))?
            }
        };
        Self::create_document_with_outcome(path, &json).await
    }

    /// The Docker entrypoint's start-time fill of `dashboard.allowed_hosts`
    /// (release-downloads #20201): a volume written before the list existed
    /// gets the names the container is started with. Only a configuration
    /// whose list is empty and whose proxy listens on an unspecified address
    /// (`0.0.0.0` or `::`, the image's remote mode) changes; a non-empty list
    /// is never touched, so repeating it changes nothing. Entries the proxy
    /// would refuse at load are skipped and duplicates dropped (ignoring
    /// case). Only that one field changes: the document is edited as JSON, so
    /// every other value, reference and key order stays as it was. Returns
    /// how many names were stored, 0 when nothing changed.
    pub async fn fill_empty_dashboard_allowed_hosts(
        &self,
        hosts: &[String],
    ) -> Result<usize, ConfigError> {
        let mut entries: Vec<String> = Vec::new();
        for host in hosts {
            let host = host.trim();
            if dashboard_allowed_host_error(host).is_none()
                && !entries.iter().any(|seen| seen.eq_ignore_ascii_case(host))
            {
                entries.push(host.to_owned());
            }
        }
        if entries.is_empty() {
            return Ok(0);
        }
        let bytes = self.read_saved_bytes().await?;
        let content = saved_text(&bytes)?;
        let current: ModelWardenConfig =
            serde_json::from_str(content).map_err(|e| ConfigError::Parse(e.to_string()))?;
        if DashboardHostsState::of(&current) != DashboardHostsState::Open {
            return Ok(0);
        }
        let mut document: serde_json::Value =
            serde_json::from_str(content).map_err(|e| ConfigError::Parse(e.to_string()))?;
        let Some(root) = document.as_object_mut() else {
            return Err(ConfigError::Parse(
                "the configuration is not a JSON object".into(),
            ));
        };
        let dashboard = root
            .entry("dashboard")
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        let Some(dashboard) = dashboard.as_object_mut() else {
            return Err(ConfigError::Parse(
                "`dashboard` is not a JSON object".into(),
            ));
        };
        dashboard.insert(
            "allowed_hosts".into(),
            serde_json::Value::Array(
                entries
                    .iter()
                    .cloned()
                    .map(serde_json::Value::String)
                    .collect(),
            ),
        );
        let updated =
            serde_json::to_string_pretty(&document).map_err(|e| ConfigError::Io(e.to_string()))?;
        let candidate: ModelWardenConfig =
            serde_json::from_str(&updated).map_err(|e| ConfigError::Parse(e.to_string()))?;
        validate_config(&candidate)?;
        crate::sensitive_file::write_sensitive_file_async(&self.path, updated.as_bytes())
            .await
            .map_err(|e| ConfigError::Io(e.to_string()))?;
        self.reload().await?;
        Ok(entries.len())
    }

    /// Whether [`Self::fill_empty_dashboard_allowed_hosts`] would store names
    /// in the saved file now (review #20477 item 8): the Docker entrypoint asks
    /// this instead of looking for the field's name in the text, so a list
    /// written as `[]` counts as empty exactly like a missing one.
    pub async fn dashboard_allowed_hosts_state(&self) -> Result<DashboardHostsState, ConfigError> {
        let bytes = self.read_saved_bytes().await?;
        let current: ModelWardenConfig = serde_json::from_str(saved_text(&bytes)?)
            .map_err(|e| ConfigError::Parse(e.to_string()))?;
        Ok(DashboardHostsState::of(&current))
    }

    /// The saved file, as the start-time edits read it (kept in the sensitive
    /// buffer; callers borrow its text with [`saved_text`]).
    async fn read_saved_bytes(
        &self,
    ) -> Result<crate::sensitive_file::SensitiveFileBytes, ConfigError> {
        crate::sensitive_file::read_sensitive_file_async(
            &self.path,
            crate::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
        )
        .await
        .map_err(|e| ConfigError::Io(e.to_string()))
    }

    fn default_config() -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.dashboard.onboarding.enabled = true;
        config.audit_chain.enabled = true;
        config.dlp.enabled = true;
        config.dlp.actions.secrets = crate::config::DlpAction::Flag;
        config.dlp.actions.prompt_injection = crate::config::DlpAction::Flag;
        config.dlp.actions.pii = crate::config::DlpAction::Off;
        config.hooks.output_redaction = crate::config::HookOutputRedactionMode::Redact;
        config
    }

    fn default_config_document() -> Result<String, ConfigError> {
        serde_json::to_string_pretty(&Self::default_config())
            .map_err(|e| ConfigError::Io(e.to_string()))
    }
}

/// The text of a saved configuration read by `read_saved_bytes`.
fn saved_text(bytes: &crate::sensitive_file::SensitiveFileBytes) -> Result<&str, ConfigError> {
    std::str::from_utf8(bytes.as_slice()).map_err(|e| ConfigError::Parse(e.to_string()))
}

/// What the Docker entrypoint's start-time fill of `dashboard.allowed_hosts`
/// finds in a saved configuration ([`ConfigManager::dashboard_allowed_hosts_state`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashboardHostsState {
    /// The list is empty (missing or `[]`) and the proxy listens on `0.0.0.0`
    /// or `::`: `/admin` answers on localhost names only, and the fill applies.
    Open,
    /// The list has entries; the fill never changes it.
    Set,
    /// The proxy listens on a specific address; the fill does not apply.
    NotWildcard,
}

impl DashboardHostsState {
    fn of(config: &ModelWardenConfig) -> Self {
        let wildcard_bind = config
            .proxy
            .host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_unspecified());
        if !config.dashboard.allowed_hosts.is_empty() {
            DashboardHostsState::Set
        } else if wildcard_bind {
            DashboardHostsState::Open
        } else {
            DashboardHostsState::NotWildcard
        }
    }

    /// The word `mw-proxy --dashboard-hosts-state` prints.
    pub fn as_str(self) -> &'static str {
        match self {
            DashboardHostsState::Open => "open",
            DashboardHostsState::Set => "set",
            DashboardHostsState::NotWildcard => "not-wildcard",
        }
    }
}

/// The alphabet of a generated dashboard password: letters and digits
/// without the look-alikes `0 O 1 l I`, so it can be typed from a terminal.
const GENERATED_PASSWORD_ALPHABET: &[u8] =
    b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
/// 24 characters of a 56-letter alphabet: about 139 bits.
const GENERATED_PASSWORD_LENGTH: usize = 24;

/// A fresh dashboard password for `mw-proxy --init` from the operating
/// system's random source, drawn without modulo bias.
pub fn generate_dashboard_password() -> Result<String, ConfigError> {
    // The largest multiple of the alphabet size that fits a byte; bytes at
    // or above it are drawn again.
    let limit = 256 - 256 % GENERATED_PASSWORD_ALPHABET.len();
    let mut password = String::with_capacity(GENERATED_PASSWORD_LENGTH);
    let mut bytes = [0u8; 64];
    while password.len() < GENERATED_PASSWORD_LENGTH {
        getrandom::fill(&mut bytes)
            .map_err(|_| ConfigError::Io("the system random source failed".into()))?;
        for byte in bytes {
            if usize::from(byte) < limit && password.len() < GENERATED_PASSWORD_LENGTH {
                password.push(char::from(
                    GENERATED_PASSWORD_ALPHABET
                        [usize::from(byte) % GENERATED_PASSWORD_ALPHABET.len()],
                ));
            }
        }
    }
    Ok(password)
}

fn has_path_traversal(path: &str) -> bool {
    path.contains('\0')
        || path.split(['/', '\\']).any(|segment| segment == "..")
        || std::path::Path::new(path)
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
}

fn has_query_credential(url: &reqwest::Url) -> bool {
    url.query_pairs().any(|(key, _)| {
        matches!(
            key.to_ascii_lowercase().as_str(),
            "api_key"
                | "apikey"
                | "key"
                | "token"
                | "access_token"
                | "secret"
                | "password"
                | "client_secret"
                | "authorization"
                | "auth"
        )
    })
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
    } else if has_path_traversal(&config.audit.log_dir) {
        errors.push("audit.log_dir must not contain '..' traversal or NUL bytes".into());
    }
    if !(1..=3_650).contains(&config.audit.retention_days) {
        errors.push("audit.retention_days must be between 1 and 3650".into());
    }
    if config.logging.folder.trim().is_empty() {
        errors.push(
            "logging.folder must be set; an empty path would use the current working directory"
                .into(),
        );
    } else if has_path_traversal(&config.logging.folder) {
        errors.push("logging.folder must not contain '..' traversal or NUL bytes".into());
    }
    if !(1..=3_650).contains(&config.logging.retention_days) {
        errors.push("logging.retention_days must be between 1 and 3650".into());
    }
    if config.session_replay.retention_days > 3_650 {
        errors.push("session_replay.retention_days must be between 0 and 3650".into());
    }
    if let Some(ref interaction_log) = config.dashboard.interaction_log
        && (interaction_log.trim().is_empty() || has_path_traversal(interaction_log))
    {
        errors.push(
            "dashboard.interaction_log must be non-empty and free of '..' traversal or NUL bytes"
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
    } else if has_path_traversal(&config.kill_switch.sentinel_path) {
        errors
            .push("kill_switch.sentinel_path must not contain '..' traversal or NUL bytes".into());
    } else if (config.kill_switch.enabled || config.kill_switch.active)
        && (config
            .kill_switch
            .sentinel_path
            .ends_with(std::path::is_separator)
            || std::fs::symlink_metadata(&config.kill_switch.sentinel_path)
                .is_ok_and(|metadata| metadata.is_dir()))
    {
        // A missing file is a normal inactive sentinel. Reject a directory
        // before publication. Keep the no-follow runtime checks for paths
        // that change after validation.
        errors.push(
            "kill_switch.sentinel_path must name a file. Append a filename such as modelwarden.kill to the directory"
                .into(),
        );
    }
    if !(1..=10_080).contains(&config.anomaly_detection.window_minutes) {
        errors.push("anomaly_detection.window_minutes must be between 1 and 10080".into());
    }
    for (endpoint, tier) in &config.danger_tiers.endpoint_minimum_tier {
        if *tier > 3 {
            errors.push(format!(
                "danger_tiers.endpoint_minimum_tier[{endpoint:?}] must be between 0 and 3, got {tier}"
            ));
        }
    }
    if !(security::MIN_KILL_SWITCH_POLL_INTERVAL_MS..=security::MAX_KILL_SWITCH_POLL_INTERVAL_MS)
        .contains(&config.kill_switch.poll_interval_ms)
    {
        errors.push(format!(
            "kill_switch.poll_interval_ms must be between {} and {}",
            security::MIN_KILL_SWITCH_POLL_INTERVAL_MS,
            security::MAX_KILL_SWITCH_POLL_INTERVAL_MS
        ));
    }
    errors.extend(config.allocations.validate());
    errors.extend(config.tool_access.validate());
    errors.extend(config.extensions.validate());
    if let Err(leakage_errors) = config.output_leakage.validate() {
        errors.extend(leakage_errors);
    }
    if let Err(error) = config.config_watch.validate() {
        errors.push(format!("config_watch: {error}"));
    }
    // Paid F2: exact names or IP literals only; the message names the
    // position, never the value.
    for (index, entry) in config.dashboard.allowed_hosts.iter().enumerate() {
        if let Some(reason) = dashboard_allowed_host_error(entry) {
            errors.push(format!("dashboard.allowed_hosts[{index}] {reason}"));
        }
    }
    // Config's ordinary JSON form must round-trip this new numeric setting
    // exactly through JavaScript; reject values outside its integer range.
    if config.session_replay.max_disk_bytes > 9_007_199_254_740_991 {
        errors.push("session_replay.max_disk_bytes must be at most 9007199254740991".into());
    }
    let record = config.session_replay.max_record_bytes;
    if record != 0
        && !(session_replay::MIN_MAX_RECORD_BYTES..=9_007_199_254_740_991).contains(&record)
    {
        errors.push(format!(
            "session_replay.max_record_bytes must be 0 (No limit) or between {} and 9007199254740991",
            session_replay::MIN_MAX_RECORD_BYTES
        ));
    }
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
    if !config.thresholds.deny_above.is_finite()
        || !(0.0..=1.0).contains(&config.thresholds.deny_above)
    {
        errors.push(format!(
            "thresholds.deny_above ({}) must be finite and between 0.0 and 1.0",
            config.thresholds.deny_above
        ));
    }
    if !config.thresholds.allow_below.is_finite()
        || !(0.0..=1.0).contains(&config.thresholds.allow_below)
    {
        errors.push(format!(
            "thresholds.allow_below ({}) must be finite and between 0.0 and 1.0",
            config.thresholds.allow_below
        ));
    } else if config.thresholds.allow_below >= 0.5 {
        errors.push(format!(
            "thresholds.allow_below ({}) must be < 0.5 so judge Ask and low-confidence Deny verdicts cannot relax to Allow",
            config.thresholds.allow_below
        ));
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
    if !(1..=MAX_CHANGED_FILE_REJUDGES).contains(&config.judge.changed_file_rejudges) {
        errors.push(format!(
            "judge.changed_file_rejudges must be between 1 and {MAX_CHANGED_FILE_REJUDGES}"
        ));
    }
    if !(MIN_SESSION_INSTRUCTIONS_IDLE_TTL_SECS..=MAX_SESSION_INSTRUCTIONS_IDLE_TTL_SECS)
        .contains(&config.judge.session_instructions_idle_ttl_secs)
    {
        errors.push(format!(
            "judge.session_instructions_idle_ttl_secs must be between {MIN_SESSION_INSTRUCTIONS_IDLE_TTL_SECS} and {MAX_SESSION_INSTRUCTIONS_IDLE_TTL_SECS}"
        ));
    }
    errors.extend(validate_judge_system_prompt(
        &config.judge.system_prompt,
        "judge.system_prompt",
    ));
    errors.extend(config.judge.session_instructions_api_key_errors());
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
    errors.extend(config.judge.trusted_program_errors());
    // Literal `~` is NOT expanded by the proxy's path handling (plan T14) and
    // silently defeats workspace containment — reject it with guidance.
    if config.wrapper_runtime.workspace_root.starts_with('~') {
        errors.push(
            "wrapper_runtime.workspace_root must not start with '~' — the proxy does not              expand shell home notation; use an absolute path"
                .into(),
        );
    }
    let tls_ca_path = config.wrapper_runtime.tls_ca_path.as_str();
    if !tls_ca_path.is_empty()
        && (!std::path::Path::new(tls_ca_path).is_absolute()
            || tls_ca_path.len() > 4096
            || tls_ca_path.contains('\0'))
    {
        errors.push(
            "wrapper_runtime.tls_ca_path must be an absolute path to a PEM CA bundle (or empty for the public roots only)"
                .into(),
        );
    }
    if let Some(reference) = &config.wrapper_runtime.auth_token_ref {
        if !config.wrapper_runtime.auth_token.is_empty() {
            errors.push("wrapper_runtime.auth_token and auth_token_ref cannot be combined".into());
        }
        if crate::credentials::validate_secret_reference(reference).is_err() {
            errors.push("wrapper_runtime.auth_token_ref is invalid".into());
        }
    }
    let mut seen_peer_ids = std::collections::HashSet::new();
    let mut seen_match_hosts = std::collections::HashSet::new();
    for (idx, peer) in config.wrapper_runtime.peers.iter().enumerate() {
        let prefix = format!("wrapper_runtime.peers[{idx}]");
        let valid_id = !peer.wrapper_id.is_empty()
            && peer.wrapper_id.len() <= 128
            && peer
                .wrapper_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !valid_id {
            errors.push(format!(
                "{prefix}.wrapper_id must be 1..=128 ASCII [A-Za-z0-9._-] characters"
            ));
        } else if !seen_peer_ids.insert(peer.wrapper_id.as_str()) {
            errors.push(format!(
                "{prefix}.wrapper_id {:?} is duplicated",
                peer.wrapper_id
            ));
        }
        let endpoint = peer.endpoint.trim();
        let (is_plaintext_ws, after_scheme) = if let Some(rest) = endpoint.strip_prefix("wss://") {
            (false, Some(rest))
        } else if let Some(rest) = endpoint.strip_prefix("ws://") {
            (true, Some(rest))
        } else {
            (false, None)
        };
        match after_scheme {
            None => errors.push(format!(
                "{prefix}.endpoint must use wss:// (or loopback ws://)"
            )),
            Some(rest) => {
                let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
                if authority.is_empty() || authority.contains('@') {
                    errors.push(format!(
                        "{prefix}.endpoint must have a valid host and must not embed credentials"
                    ));
                } else if is_plaintext_ws {
                    let host = if let Some(bracketed) = authority.strip_prefix('[') {
                        bracketed.split(']').next().unwrap_or("")
                    } else {
                        authority.split(':').next().unwrap_or("")
                    };
                    let is_loopback = host.eq_ignore_ascii_case("localhost")
                        || host
                            .parse::<std::net::IpAddr>()
                            .is_ok_and(|ip| ip.is_loopback());
                    if !is_loopback {
                        errors.push(format!(
                            "{prefix}.endpoint must use wss:// for non-loopback host {host:?}"
                        ));
                    }
                }
            }
        }
        let Some(peer_os) = peer.client_os else {
            errors.push(format!(
                "{prefix}.client_os is required (\"linux\", \"macos\", or \"windows\") so proxy-side path policy matches the remote peer OS"
            ));
            continue;
        };
        let root = peer.workspace_root.trim();
        let valid_root = !root.is_empty()
            && !root.starts_with('~')
            && !root.contains('\0')
            && match peer_os {
                ClientOs::Linux | ClientOs::Macos => root.starts_with('/'),
                ClientOs::Windows => {
                    let bytes = root.as_bytes();
                    bytes.len() >= 3
                        && bytes[0].is_ascii_alphabetic()
                        && bytes[1] == b':'
                        && matches!(bytes[2], b'\\' | b'/')
                }
            };
        if !valid_root {
            errors.push(format!(
                "{prefix}.workspace_root must be an absolute path for {} (Unix: '/...'; Windows: 'X:\\\\...' or 'X:/...')",
                peer_os.as_str()
            ));
        }
        if !peer.tls_ca_path.is_empty()
            && (!std::path::Path::new(&peer.tls_ca_path).is_absolute()
                || peer.tls_ca_path.len() > 4096
                || peer.tls_ca_path.contains('\0'))
        {
            errors.push(format!(
                "{prefix}.tls_ca_path must be an absolute path to a PEM CA bundle"
            ));
        }
        let mut has_ip = false;
        for host in &peer.match_hosts {
            let trimmed = host.trim();
            if trimmed.is_empty() {
                errors.push(format!("{prefix}.match_hosts must not contain empty hosts"));
                continue;
            }
            let normalized = match trimmed.parse::<std::net::IpAddr>() {
                Ok(ip) => {
                    has_ip = true;
                    ip.to_canonical().to_string()
                }
                Err(_) => trimmed.to_ascii_lowercase(),
            };
            if !seen_match_hosts.insert(normalized.clone()) {
                errors.push(format!(
                    "{prefix}.match_hosts entry {normalized:?} is already assigned to another peer"
                ));
            }
        }
        if !has_ip {
            errors.push(format!(
                "{prefix}.match_hosts must include at least one client IP address to authorize non-loopback callers"
            ));
        }
        if let Some(reference) = &peer.auth_token_ref {
            if !peer.auth_token.is_empty() {
                errors.push(format!(
                    "{prefix}.auth_token and auth_token_ref cannot be combined"
                ));
            }
            if crate::credentials::validate_secret_reference(reference).is_err() {
                errors.push(format!("{prefix}.auth_token_ref is invalid"));
            }
        } else if peer.auth_token.trim().is_empty() {
            errors.push(format!(
                "{prefix} requires either auth_token or auth_token_ref"
            ));
        }
    }
    if config.enabled && !config.judge.has_configured_providers() && !config.heuristics_only {
        tracing::warn!("no Judge provider is configured while heuristics_only is false");
    }
    if let Some(warning) = every_slot_disabled_warning(config) {
        tracing::warn!("{warning}");
    }
    for warning in all_route_bindings_disabled_warnings(config) {
        tracing::warn!("{warning}");
    }
    for warning in smart_mode_warnings(config) {
        tracing::warn!(warning = %warning, "judge.smart_mode configuration warning");
    }
    // The judge's path lists (review #16323 (5)): an allow entry must be
    // absolute or start with `~` (a new setting, so an error); a block entry
    // that isn't only warns, so an existing configuration still loads. An
    // allow of `/`, `~` or the home folder empties the block list: a warning.
    // Per OS (owner #20126): each `judge.read_lists` section by its own
    // OS's spelling; the host-only hints (links, letter case, a broad allow)
    // for the proxy host's section, the only one matched on this machine.
    let home = crate::judge_paths::process_home();
    let read_lists = config.judge.all_read_lists();
    for os in ClientOs::ALL {
        let section = read_lists.get(os);
        let key = os.as_str();
        let host = os == ClientOs::host();
        for entry in &section.allowed_prefixes {
            if let Some(error) = crate::judge_paths::allow_entry_error_for(entry, os) {
                errors.push(format!(
                    "judge.read_lists.{key}.allowed_prefixes entry {entry:?}: {error}"
                ));
            } else if !host {
                continue;
            } else if crate::judge_paths::broad_allow(entry, home.as_deref()) {
                tracing::warn!(
                    entry = %entry,
                    section = key,
                    "a judge.read_lists allowed_prefixes entry is a root or home entry; it lifts every block entry of its section under it (built-in protections still need an entry that names them)"
                );
            } else if crate::judge_paths::allow_through_user_link(entry, home.as_deref()) {
                tracing::warn!(
                    entry = %entry,
                    section = key,
                    "a judge.read_lists allowed_prefixes entry goes through a link you own; it covers only the path as written, not where the link points: name the real folder"
                );
            } else if let Some(real) = crate::judge_paths::allow_case_hint(entry, home.as_deref()) {
                tracing::warn!(
                    entry = %entry,
                    real = %real,
                    section = key,
                    "a judge.read_lists allowed_prefixes entry differs from the folder's real name only in the case of a non-ASCII letter, which Windows allows compare exactly: write the real name"
                );
            }
        }
        for entry in &section.blocked_prefixes {
            if entry.trim().is_empty() || entry.contains('\0') {
                errors.push(format!(
                    "judge.read_lists.{key}.blocked_prefixes entry must not be empty or contain NUL bytes"
                ));
            } else if let Some(error) = crate::judge_paths::block_entry_error_for(entry.trim(), os)
            {
                errors.push(format!(
                    "judge.read_lists.{key}.blocked_prefixes entry {entry:?}: {error}"
                ));
            }
        }
    }
    if !matches!(config.on_error.as_str(), "allow" | "ask" | "deny") {
        errors.push("on_error must be 'allow', 'ask', or 'deny'".into());
    }
    if !matches!(
        config.policy_profile.as_str(),
        "default" | "strict" | "balanced" | "permissive" | "custom"
    ) {
        errors.push(
            "policy_profile must be 'default', 'strict', 'balanced', 'permissive', or 'custom'"
                .into(),
        );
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
    errors.extend(config.proxy.client_discovery.validate());
    for (index, endpoint) in config
        .proxy
        .client_discovery
        .failover_endpoints
        .iter()
        .enumerate()
    {
        if let Ok(parsed) = reqwest::Url::parse(endpoint.base_url.trim())
            && has_query_credential(&parsed)
        {
            errors.push(format!(
                "proxy.client_discovery.failover_endpoints[{index}].base_url must not contain credential query parameters"
            ));
        }
    }
    errors.extend(config.proxy.peer_cluster.validate());
    if config.audit_chain.enabled {
        let key_path = &config.audit_chain.signing_key_path;
        if (!key_path.is_empty() && key_path.trim().is_empty()) || has_path_traversal(key_path) {
            errors.push(
                "audit_chain.signing_key_path must be empty or a valid path without '..' traversal when audit_chain is enabled"
                    .into(),
            );
        }
    }
    if !(security::MIN_LOOP_MAX_CONSECUTIVE..=security::MAX_LOOP_MAX_CONSECUTIVE)
        .contains(&config.loop_prevention.max_consecutive)
    {
        errors.push(format!(
            "loop_prevention.max_consecutive must be between {} and {}",
            security::MIN_LOOP_MAX_CONSECUTIVE,
            security::MAX_LOOP_MAX_CONSECUTIVE
        ));
    }
    if !(security::MIN_TOOL_CHAIN_HISTORY_LEN..=security::MAX_TOOL_CHAIN_HISTORY_LEN)
        .contains(&config.tool_chains.history_len)
    {
        errors.push(format!(
            "tool_chains.history_len must be between {} and {}",
            security::MIN_TOOL_CHAIN_HISTORY_LEN,
            security::MAX_TOOL_CHAIN_HISTORY_LEN
        ));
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
    if !(1..=86_400).contains(&config.loop_prevention.behavioral.window_secs) {
        errors.push("loop_prevention.behavioral.window_secs must be between 1 and 86400".into());
    }
    validate_log_drains(config, &mut errors);
    if let Err(egress_errors) = config.egress.validate() {
        errors.extend(egress_errors);
    }
    if let Err(pricing_errors) = config.pricing.validate() {
        errors.extend(pricing_errors);
    }
    if let Err(cron_errors) = config.cron_monitoring.validate() {
        errors.extend(cron_errors);
    }
    if let Err(uptime_errors) = config.uptime_monitoring.validate() {
        errors.extend(uptime_errors);
    }
    validate_provider_auth(config, &mut errors);
    validate_provider_inventory(config, &mut errors);
    validate_provider_thinking(config, &mut errors);
    errors.extend(validate_model_aliases(config));
    errors.extend(provider_schedules::validate_provider_schedules(config));
    errors.extend(config.provider_security.validate());
    validate_alerting_config(&config.alerting.notification_channels, &mut errors);
    validate_alert_rules(&config.alerting.rules, &mut errors);

    // Request-side DLP: validate extra regex patterns even when disabled
    // because hook-output redaction builds the DLP engine independently; full
    // budget/placeholder validation remains gated on `dlp.enabled`.
    if config.dlp.enabled {
        errors.extend(config.dlp.validate());
    } else {
        errors.extend(config.dlp.validate_patterns());
    }

    // MCP stdio gateway: same defused pattern — an accidentally mis-typed
    // `mcp_gateway` section cannot block config reload while disabled.
    if config.mcp_gateway.enabled {
        errors.extend(config.mcp_gateway.validate());
    }

    // Human approval flow: TTL/concurrency bounds validated only when the
    // feature is not `off` so a disabled section can never brick config
    // reload (same defused pattern as dlp/mcp_gateway).
    if config.approvals.mode != ApprovalsMode::Off {
        errors.extend(config.approvals.validate());
    }

    // Computer-use policy: baseline on every tier, so always validated. An
    // invalid value rejects the candidate (last-known-good stays in force).
    errors.extend(config.computer_use.validate());

    // Virtual context (`pi-vctx`) numeric bounds (both top-level and `proxy.virtual_context`).
    errors.extend(config.virtual_context.validate());
    if let Some(ref vc) = config.proxy.virtual_context {
        errors.extend(vc.validate());
    }

    // Opt-in completion guard: defused validation while disabled; bounds always
    // checked when enabled (or when Sentinel auditor is enabled independently).
    if config.completion_guard.enabled || config.completion_guard.sentinel_auditor.enabled {
        errors.extend(config.completion_guard.validate());
    }
    if config.file_leases.mode != FileLeaseMode::Off {
        errors.extend(config.file_leases.validate());
    }
    // Streaming bounds
    if config.streaming.max_incomplete_event_bytes < 4096
        || config.streaming.max_incomplete_event_bytes > streaming::MAX_INCOMPLETE_EVENT_BYTES_LIMIT
    {
        errors.push(format!(
            "streaming.max_incomplete_event_bytes must be between 4096 and {}",
            streaming::MAX_INCOMPLETE_EVENT_BYTES_LIMIT
        ));
    }
    if config.streaming.max_pending_tool_bytes > streaming::MAX_PENDING_TOOL_BYTES_LIMIT {
        errors.push(format!(
            "streaming.max_pending_tool_bytes must be at most {}",
            streaming::MAX_PENDING_TOOL_BYTES_LIMIT
        ));
    }
    if config.streaming.max_pending_tool_calls > streaming::MAX_PENDING_TOOL_CALLS_LIMIT {
        errors.push(format!(
            "streaming.max_pending_tool_calls must be at most {}",
            streaming::MAX_PENDING_TOOL_CALLS_LIMIT
        ));
    }
    if config.streaming.total_pending_budget == 0
        || config.streaming.total_pending_budget > streaming::MAX_TOTAL_PENDING_BUDGET_LIMIT
    {
        errors.push(format!(
            "streaming.total_pending_budget must be between 1 and {}",
            streaming::MAX_TOTAL_PENDING_BUDGET_LIMIT
        ));
    }
    if config.streaming.max_pending_tool_bytes == 0 && config.streaming.max_pending_tool_calls == 0
    {
        errors.push("streaming: at least one of max_pending_tool_bytes or max_pending_tool_calls must be > 0".into());
    }
    if config.streaming.max_suppressed_stream_events == 0
        || config.streaming.max_suppressed_stream_events
            > streaming::MAX_SUPPRESSED_STREAM_EVENTS_LIMIT
    {
        errors.push(format!(
            "streaming.max_suppressed_stream_events must be between 1 and {}",
            streaming::MAX_SUPPRESSED_STREAM_EVENTS_LIMIT
        ));
    }
    if let Some(ref egress_proxy) = config.proxy.egress_proxy
        && let Err(error) = crate::egress::validate_egress_proxy_url(egress_proxy)
    {
        errors.push(format!("proxy.egress_proxy is invalid: {error}"));
    }

    errors.extend(config.upstream_timeouts.validate());
    errors.extend(config.upstream_retry.validate());
    for (route_key, policy) in &config.route_judge_policies {
        if route_key.trim().is_empty() || route_key.starts_with('_') {
            errors.push(format!(
                "route_judge_policies.{route_key}: route key must not be empty or start with '_'"
            ));
            continue;
        }
        if let Err(error) = policy.validate(&format!("route_judge_policies.{route_key}")) {
            errors.push(error);
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(ConfigError::Validation(errors))
    }
}

/// The most `tool_categories` entries a save accepts. The map is searched on
/// every tool call, so it stays small (review #2761).
const MAX_TOOL_CATEGORIES: usize = 512;

/// `builtin_overrides` does nothing at run time, so a save refuses the two
/// values that would look as if they did (owner Worker/Settings-All #2681,
/// review #2774: one switch for "off"). A rule is switched off by its tier in
/// Judge → Heuristics tuning (`heuristics.pattern_tiers`); a per-rule folder
/// exemption is being built there, after which this setting goes.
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

/// `tool_categories` (owner Worker/Settings-All #2681): at most
/// [`MAX_TOOL_CATEGORIES`] entries with names up to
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
    } else if config.on_error == "ask" {
        "every flagged call will ask for confirmation (on_error=ask)".to_string()
    } else if config.judge.smart_mode {
        format!(
            "every flagged call will resolve to heuristics.unjudged_flag_action={} (judge.smart_mode with on_error={})",
            serde_json::to_value(config.heuristics.unjudged_flag_action)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_default(),
            config.on_error
        )
    } else {
        format!(
            "every flagged call will ask for confirmation (disabled judge slots; on_error={} fails closed)",
            config.on_error
        )
    };
    Some(format!(
        "every judge.provider_chain slot is disabled: the Judge cannot run, so {outcome}. Enable a slot to judge flagged calls again"
    ))
}

/// Routes that have at least one configured binding and every binding
/// disabled: requests targeting those routes cannot forward to any upstream
/// until an operator re-enables a binding. Emitted as load warnings, never as
/// hard config rejections.
pub(crate) fn all_route_bindings_disabled_warnings(config: &ModelWardenConfig) -> Vec<String> {
    config
        .routes_with_all_bindings_disabled()
        .into_iter()
        .map(|route_name| {
            let count = config
                .route
                .get(route_name)
                .map_or(0, std::vec::Vec::len);
            let noun = if count == 1 { "binding is" } else { "bindings are" };
            format!(
                "route.{route_name}: all {count} {noun} disabled; requests to '{route_name}' will fail until at least one binding is enabled"
            )
        })
        .collect()
}

fn smart_mode_warnings(config: &ModelWardenConfig) -> Vec<&'static str> {
    if !config.judge.smart_mode {
        return Vec::new();
    }
    let mut warnings = Vec::new();
    if config.heuristics.unjudged_flag_action == heuristics::UnjudgedFlagAction::Deny {
        warnings.push(
            "judge.smart_mode with heuristics.unjudged_flag_action=deny can lock out a session when the judge is unavailable",
        );
    }
    // This is configuration intent only. The proxy checks entitlement and
    // resolved credentials before a configured managed slot can be used.
    if config.heuristics_only || !config.judge.has_configured_providers() {
        warnings.push(
            "judge.smart_mode cannot learn while heuristics_only is true or no Judge provider is configured",
        );
    }
    warnings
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
            // Owner decision 2026-10-21: the operator may pin how the model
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
        for (index, raw) in providers.iter().enumerate() {
            if let Some(reference) = &raw.api_key_ref {
                let ref_prefix = format!("route.{route_name}[{index}].api_key_ref");
                if crate::credentials::validate_secret_reference(reference).is_err() {
                    errors.push(format!("{ref_prefix} is invalid"));
                }
                if !raw.api_key.trim().is_empty() || raw.auth.is_some() {
                    errors.push(format!(
                        "{ref_prefix} cannot be combined with api_key or auth"
                    ));
                }
            }
            let provider = match config.resolve_provider_config(raw) {
                Ok(provider) => provider,
                Err(err) if err.contains("require prepared runtime resolution") => {
                    match config.resolve_provider_metadata(raw) {
                        Ok(provider) => provider,
                        Err(meta_err) => {
                            errors.push(format!(
                                "route.{route_name}[{index}] could not resolve for auth validation: {meta_err}"
                            ));
                            continue;
                        }
                    }
                }
                Err(err) => {
                    errors.push(format!(
                        "route.{route_name}[{index}] could not resolve for auth validation: {err}"
                    ));
                    continue;
                }
            };
            if let Some(reference) = &provider.api_key_ref {
                let ref_prefix = format!("route.{route_name}[{index}].api_key_ref");
                if raw.api_key_ref.is_none()
                    && crate::credentials::validate_secret_reference(reference).is_err()
                {
                    errors.push(format!("{ref_prefix} is invalid"));
                }
                if !provider.api_key.trim().is_empty()
                    || provider.auth.is_some()
                    || !provider.api_keys.is_empty()
                {
                    errors.push(format!(
                        "{ref_prefix} cannot be combined with api_key, api_keys, or auth"
                    ));
                }
            }
            // An inline client-login provider follows the account rules (a
            // provider_ref one is checked with its account above).
            if raw.provider_ref.is_none()
                && provider.auth_style == Some(ProviderAuthStyle::ClaudeClientLogin)
            {
                errors.extend(claude_client_login_errors(
                    &format!("route.{route_name}[{index}]"),
                    &provider.format,
                    &provider.endpoint,
                    &config.provider_security,
                    provider.auth.is_some()
                        || !provider.api_key.trim().is_empty()
                        || !provider.api_keys.is_empty(),
                ));
            }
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
        // Multi-key pool (provider-intelligence-megaplan W1). Explicit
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
            if let Some(raw_header) = transport.session_header.as_deref()
                && let Err(err) = validate_session_header(raw_header)
            {
                errors.push(format!(
                    "provider_accounts.{account_id}.transports.{transport_id}.session_header: {err}"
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
            if transport.auth_style == ProviderAuthStyle::ClaudeClientLogin {
                errors.extend(claude_client_login_errors(
                    &format!("provider_accounts.{account_id}.transports.{transport_id}"),
                    &transport.format,
                    &transport.endpoint,
                    &config.provider_security,
                    account_holds_credential(account),
                ));
            }
        }
    }

    for (provider_id, model) in &config.provider_models {
        if let Some(params) = &model.default_parameters {
            errors.extend(
                params.validate(&format!("provider_models.{provider_id}.default_parameters")),
            );
        }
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
            if let Some(overrides) = &provider.parameter_overrides {
                errors.extend(
                    overrides.validate(&format!("route.{route_name}[{index}].parameter_overrides")),
                );
            }
            if let Some(raw_header) = provider.session_header.as_deref()
                && let Err(err) = validate_session_header(raw_header)
            {
                errors.push(format!("route.{route_name}[{index}].session_header: {err}"));
            }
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
        if let Some(params) = &provider.parameters {
            errors.extend(params.validate(&format!("judge.provider_chain[{index}].parameters")));
        }
        if let Some(instructions) = &provider.custom_instructions {
            errors.extend(validate_judge_custom_instructions(
                instructions,
                &format!("judge.provider_chain[{index}].custom_instructions"),
            ));
        }
        if provider.validate_key_reference().is_err() {
            errors.push(format!(
                "judge.provider_chain[{index}] has invalid manual credential settings"
            ));
        }
        if let Some(license_provider) = &provider.license_provider {
            if provider.provider_ref.is_some()
                || !provider.model.is_empty()
                || !provider.endpoint.is_empty()
                || !provider.api_key.is_empty()
            {
                errors.push(format!(
                    "judge.provider_chain[{index}] cannot combine license_provider with provider_ref or inline provider fields"
                ));
            }
            if let Err(error) = license_provider.validate() {
                errors.push(format!("judge.provider_chain[{index}].{error}"));
            }
            continue;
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

fn validate_log_drains(config: &ModelWardenConfig, errors: &mut Vec<String>) {
    let mut names = std::collections::HashSet::new();
    for (index, drain) in config.logging.drains.iter().enumerate() {
        if drain.validate_credential_references().is_err() {
            errors.push(format!("logging.drains[{index}] contains invalid credential references or duplicate HTTP headers"));
        }
        if !drain.enabled {
            continue;
        }
        let prefix = format!("logging.drains[{index}]");
        let name = drain.name.trim();
        if name.is_empty() {
            errors.push(format!("{prefix}.name must be set when drain is enabled"));
        } else if !names.insert(name.to_ascii_lowercase()) {
            errors.push(format!("logging.drains name '{name}' is duplicated"));
        }
        if drain.timeout_ms < 100 || drain.timeout_ms > 30_000 {
            errors.push(format!("{prefix}.timeout_ms must be between 100 and 30000"));
        }
        if drain.max_payload_bytes < 1_024 || drain.max_payload_bytes > 1_048_576 {
            errors.push(format!(
                "{prefix}.max_payload_bytes must be between 1024 and 1048576"
            ));
        }
        match drain.kind {
            LogDrainKind::File => {
                let raw = drain.path.trim();
                let parsed_path = std::path::Path::new(raw);
                if raw.is_empty()
                    || raw.contains('\0')
                    || parsed_path
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    errors.push(format!(
                        "{prefix}.path must be set to a safe path without '..' traversal for file drains"
                    ));
                }
            }
            LogDrainKind::Http => {
                let mut headers = std::collections::HashSet::new();
                for (name, value) in &drain.headers {
                    if reqwest::header::HeaderName::from_bytes(name.as_bytes()).is_err()
                        || reqwest::header::HeaderValue::from_str(value).is_err()
                        || !headers.insert(name.to_ascii_lowercase())
                    {
                        errors.push(format!(
                            "{prefix}.headers must contain valid, unique HTTP headers"
                        ));
                        break;
                    }
                }
                let endpoint = drain.endpoint.trim();
                if drain.credential_refs.endpoint.is_none() {
                    if let Err(err) =
                        crate::egress_policy::validate_configured_http_url_syntax(endpoint)
                    {
                        errors.push(format!(
                            "{prefix}.endpoint must be a valid http:// or https:// URL without credentials or blocked targets ({err})"
                        ));
                    } else if let Err(error) = crate::egress::validate_http_url(
                        endpoint,
                        crate::egress::TrustZone::OperatorEndpoint,
                        None,
                    ) {
                        errors.push(format!(
                            "{prefix}.endpoint is disallowed for http drains: {error}"
                        ));
                    }
                }
            }
            LogDrainKind::Syslog => {
                let endpoint = drain.endpoint.trim();
                if let Some((host, _port)) = crate::egress_policy::parse_host_port(endpoint) {
                    if let Err(err) = crate::egress_policy::validate_host_syntax(&host) {
                        errors.push(format!(
                            "{prefix}.endpoint host is blocked or invalid for syslog drains ({err})"
                        ));
                    }
                } else {
                    errors.push(format!(
                        "{prefix}.endpoint must be host:port for syslog drains"
                    ));
                }
            }
        }
    }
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

/// Whether a provider account stores any credential of its own.
fn account_holds_credential(account: &ProviderAccountConfig) -> bool {
    account.auth.is_some()
        || !account.api_key.trim().is_empty()
        || !account.api_keys.is_empty()
        || account.api_key_ref.is_some()
        || !account.api_key_refs.is_empty()
}

/// `auth_style: claude_client_login` sends the client's own Claude.ai login,
/// so it needs Anthropic format, a trusted Anthropic origin
/// (`ProviderSecurityConfig::is_trusted_anthropic_endpoint`) and no stored
/// credential on the account. Messages name no credential.
pub fn claude_client_login_errors(
    path: &str,
    format: &crate::types::ProviderFormat,
    endpoint: &str,
    security: &ProviderSecurityConfig,
    holds_credential: bool,
) -> Vec<String> {
    let mut errors = Vec::new();
    if *format != crate::types::ProviderFormat::Anthropic {
        errors.push(format!(
            "{path}.auth_style claude_client_login needs format anthropic, not {}",
            format.as_wire_format()
        ));
    }
    if !security.is_trusted_anthropic_endpoint(endpoint) {
        errors.push(format!(
            "{path}.auth_style claude_client_login sends the client's Claude.ai login only to \
             Anthropic: the endpoint must be https://api.anthropic.com or a listed \
             provider_security.claude_trusted_proxy_origins entry"
        ));
    }
    if holds_credential {
        errors.push(format!(
            "{path}.auth_style claude_client_login uses the client's own login, so the account \
             must not hold an api_key, api_keys pool, key reference or auth"
        ));
    }
    errors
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

    /// review #21235: a write leaves out only what a saved file left out, so
    /// a new install's first file still holds every judge limit.
    #[test]
    fn a_new_installs_first_file_holds_every_judge_limit() {
        let document: serde_json::Value =
            serde_json::from_str(&ConfigManager::default_config_document().unwrap()).unwrap();
        for key in [
            "context_messages",
            "script_inspection_lines",
            "tool_part_truncation",
            "context_token_budget",
        ] {
            assert!(document["judge"].get(key).is_some(), "{key}");
        }
        let reloaded: ModelWardenConfig = serde_json::from_value(document).unwrap();
        assert!(!reloaded.judge.limit_left_out("context_messages"));
    }

    #[test]
    fn changed_file_rejudges_default_and_bounds() {
        let config = ModelWardenConfig::default_valid();
        assert_eq!(config.judge.changed_file_action, ChangedFileAction::Rejudge);
        assert_eq!(
            config.judge.changed_file_rejudges,
            DEFAULT_CHANGED_FILE_REJUDGES
        );
        // A file written before the setting existed reads the defaults.
        let old: JudgeConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(old.changed_file_action, ChangedFileAction::Rejudge);
        assert_eq!(old.changed_file_rejudges, DEFAULT_CHANGED_FILE_REJUDGES);
        let ask: JudgeConfig = serde_json::from_str(r#"{"changed_file_action": "ask"}"#).unwrap();
        assert_eq!(ask.changed_file_action, ChangedFileAction::Ask);
        for (rejudges, valid) in [(0, false), (1, true), (5, true), (6, false)] {
            let mut config = ModelWardenConfig::default_valid();
            config.judge.changed_file_rejudges = rejudges;
            let rejected = validate_config(&config).is_err_and(|error| {
                error
                    .to_string()
                    .contains("judge.changed_file_rejudges must be between 1 and 5")
            });
            assert_eq!(rejected, !valid, "{rejudges}");
        }
    }

    #[test]
    fn smart_mode_validation_reports_lockout_and_missing_judge_warnings() {
        let mut config = ModelWardenConfig::default_valid();
        config.judge.smart_mode = true;
        config.heuristics.unjudged_flag_action = heuristics::UnjudgedFlagAction::Deny;
        let warnings = smart_mode_warnings(&config);
        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().any(|warning| warning.contains("lock out")));
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("cannot learn"))
        );
        assert!(
            validate_config(&config).is_ok(),
            "warnings must not reject config"
        );

        config.judge.provider_chain.push(JudgeProvider::default());
        let warnings = smart_mode_warnings(&config);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("lock out"));

        config.heuristics.unjudged_flag_action = heuristics::UnjudgedFlagAction::Allow;
        config.heuristics_only = true;
        let warnings = smart_mode_warnings(&config);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("cannot learn"));

        config.judge.smart_mode = false;
        assert!(smart_mode_warnings(&config).is_empty());
    }

    #[test]
    fn smart_mode_configuration_warning_recognizes_managed_intent_without_authorizing_it() {
        let mut config = ModelWardenConfig::default_valid();
        config.judge.smart_mode = true;
        config.heuristics_only = false;
        config.heuristics.unjudged_flag_action = heuristics::UnjudgedFlagAction::Allow;
        config.judge.managed = Some(ManagedJudgeConfig {
            enabled: true,
            model: "managed".into(),
        });
        assert!(smart_mode_warnings(&config).is_empty());
        config.judge.managed.as_mut().unwrap().enabled = false;
        assert!(
            smart_mode_warnings(&config)
                .iter()
                .any(|warning| warning.contains("cannot learn"))
        );
        config.judge.managed.as_mut().unwrap().enabled = true;
        config.heuristics_only = true;
        assert!(
            smart_mode_warnings(&config)
                .iter()
                .any(|warning| warning.contains("cannot learn"))
        );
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

    fn client_login_fixture(account: serde_json::Value) -> ModelWardenConfig {
        serde_json::from_value(serde_json::json!({
            "version": "claude-client-login-fixture",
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
            "audit": {"log_dir": "/tmp/modelwarden-client-login", "retention_days": 7},
            "provider_accounts": {"claude_sub": account},
            "provider_models": {
                "opus": {
                    "account_ref": "claude_sub",
                    "transport_ref": "messages",
                    "model": "claude-opus-4-1"
                }
            }
        }))
        .unwrap()
    }

    /// Design note §5: `auth_style: claude_client_login` needs Anthropic
    /// format, a trusted Anthropic origin and an account that holds no
    /// credential; each violation is named, and no message echoes a key.
    #[test]
    fn claude_client_login_transport_rules() {
        let transport = |endpoint: &str, format: &str| {
            serde_json::json!({"messages": {
                "endpoint": endpoint,
                "format": format,
                "auth_style": "claude_client_login"
            }})
        };
        let ok = client_login_fixture(serde_json::json!({
            "display_name": "Claude subscription",
            "transports": transport("https://api.anthropic.com", "anthropic")
        }));
        assert!(
            validate_config(&ok).is_ok(),
            "{:?}",
            validate_config(&ok).err()
        );

        for (account, expected) in [
            (
                serde_json::json!({"transports": transport("https://api.anthropic.com", "openai")}),
                "needs format anthropic",
            ),
            (
                serde_json::json!({"transports": transport("https://gateway.example.test", "anthropic")}),
                "only to",
            ),
            (
                serde_json::json!({"transports": transport("http://127.0.0.1:9", "anthropic")}),
                "only to",
            ),
            (
                serde_json::json!({
                    "api_key": concat!("sk", "-ant-oat01-config-canary"),
                    "transports": transport("https://api.anthropic.com", "anthropic")
                }),
                "must not hold",
            ),
            (
                serde_json::json!({
                    "api_keys": [concat!("sk", "-ant-api03-config-canary")],
                    "transports": transport("https://api.anthropic.com", "anthropic")
                }),
                "must not hold",
            ),
        ] {
            let error = validate_config(&client_login_fixture(account))
                .unwrap_err()
                .to_string();
            assert!(error.contains("claude_client_login"), "{error}");
            assert!(error.contains(expected), "{expected}: {error}");
            assert!(!error.contains("config-canary"), "{error}");
        }

        // A listed loopback mirror is trusted (the tests' fake Anthropic).
        let mut mirror = client_login_fixture(serde_json::json!({
            "transports": transport("http://127.0.0.1:9", "anthropic")
        }));
        mirror.provider_security.claude_trusted_proxy_origins = vec!["http://127.0.0.1:9".into()];
        assert!(
            validate_config(&mirror).is_ok(),
            "{:?}",
            validate_config(&mirror).err()
        );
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
    async fn wrapper_runtime_config_defaults_to_loopback_workspace_root() {
        let json = r#"{
            "version": "wrapper-runtime-defaults",
            "judge": {
                "provider_chain": [{"model": "test", "endpoint": "http://localhost", "api_key": "x"}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-wrapper-runtime-defaults", "retention_days": 7}
        }"#;
        let (_directory, path) = protected_config_fixture("config.json", json.as_bytes());

        let cm = ConfigManager::load(&path).await.unwrap();
        let config = cm.get().await;

        assert!(matches!(config.wrapper_runtime.mode, WrapperMode::Loopback));
        assert_eq!(config.wrapper_runtime.endpoint, "");
        assert_eq!(config.wrapper_runtime.wrapper_id, "");
        assert_eq!(config.wrapper_runtime.auth_token, "");
        assert_eq!(config.wrapper_runtime.workspace_root, ".");
    }

    #[test]
    fn wrapper_runtime_tls_ca_path_must_be_absolute_when_set() {
        let mut config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "wrapper-runtime-tls-ca",
            "judge": {
                "provider_chain": [{"model": "test", "endpoint": "http://localhost", "api_key": "x"}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-wrapper-runtime-tls-ca", "retention_days": 7}
        }))
        .unwrap();
        config.wrapper_runtime.tls_ca_path = "certs/wrapper-ca.pem".into();
        let error = validate_config(&config).unwrap_err().to_string();
        assert!(
            error.contains("wrapper_runtime.tls_ca_path must be an absolute path"),
            "{error}"
        );
        config.wrapper_runtime.tls_ca_path = "/etc/modelwarden/wrapper-ca.pem".into();
        let text = validate_config(&config)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        assert!(!text.contains("tls_ca_path"), "{text}");
        // Empty (the default) means the public roots only and is not serialized.
        config.wrapper_runtime.tls_ca_path = String::new();
        let saved = serde_json::to_value(&config.wrapper_runtime).unwrap();
        assert!(saved.get("tls_ca_path").is_none(), "{saved}");
    }

    #[test]
    fn wrapper_runtime_config_deserializes_remote_mode() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "wrapper-runtime-remote",
            "wrapper_runtime": {
                "mode": "remote",
                "endpoint": "ws://127.0.0.1:4000/wrapper",
                "wrapper_id": "wrapper-1",
                "auth_token": "token-1",
                "workspace_root": "/workspace"
            },
            "judge": {
                "provider_chain": [{"model": "test", "endpoint": "http://localhost", "api_key": "x"}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-wrapper-runtime-remote", "retention_days": 7}
        }))
        .unwrap();

        assert!(matches!(config.wrapper_runtime.mode, WrapperMode::Remote));
        assert_eq!(
            config.wrapper_runtime.endpoint,
            "ws://127.0.0.1:4000/wrapper"
        );
        assert_eq!(config.wrapper_runtime.wrapper_id, "wrapper-1");
        assert_eq!(config.wrapper_runtime.auth_token, "token-1");
        assert_eq!(config.wrapper_runtime.workspace_root, "/workspace");
    }

    #[test]
    fn logging_drains_deserialize_and_validate() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "log-drains-valid",
            "judge": {
                "provider_chain": [{"model": "test", "endpoint": "http://localhost", "api_key": "x"}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-log-drains-valid", "retention_days": 7},
            "logging": {
                "drains": [
                    {"name": "file", "kind": "file", "path": "/tmp/modelwarden-drain.jsonl"},
                    {"name": "http", "kind": "http", "endpoint": "http://127.0.0.1:8123/drain"},
                    {"name": "syslog", "kind": "syslog", "endpoint": "127.0.0.1:5514"}
                ]
            }
        }))
        .unwrap();

        validate_config(&config).unwrap();
        assert_eq!(config.logging.drains.len(), 3);
        assert!(matches!(config.logging.drains[0].kind, LogDrainKind::File));
    }

    #[test]
    fn logging_drains_validation_rejects_bad_targets_and_duplicates() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "log-drains-invalid",
            "judge": {
                "provider_chain": [{"model": "test", "endpoint": "http://localhost", "api_key": "x"}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-log-drains-invalid", "retention_days": 7},
            "logging": {
                "drains": [
                    {"name": "same", "kind": "file"},
                    {"name": "same", "kind": "http", "endpoint": "ftp://example.invalid/drain"},
                    {"name": "hostless", "kind": "http", "endpoint": "http://"},
                    {"name": "syslog", "kind": "syslog", "endpoint": "missing-port"},
                    {"name": "tiny", "kind": "file", "path": "/tmp/x", "timeout_ms": 1, "max_payload_bytes": 2}
                ]
            }
        }))
        .unwrap();

        let error = validate_config(&config).unwrap_err();
        let ConfigError::Validation(errors) = error else {
            panic!("expected validation errors");
        };
        let joined = errors.join("\n");
        assert!(joined.contains("path must be set"));
        assert!(joined.contains("duplicated"));
        assert!(joined.matches("http:// or https://").count() >= 2);
        assert!(joined.contains("host:port"));
        assert!(joined.contains("timeout_ms"));
        assert!(joined.contains("max_payload_bytes"));
    }

    fn drain_identity_config(drains: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "version": "drain-terminal-identity",
            "judge": {
                "provider_chain": [{"model": "test", "endpoint": "http://localhost", "api_key": "x"}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-drain-terminal-identity", "retention_days": 7},
            "logging": {"drains": drains}
        })
    }

    #[test]
    fn include_terminal_identity_defaults_false_and_is_omitted_from_saved_config() {
        let config: ModelWardenConfig =
            serde_json::from_value(drain_identity_config(serde_json::json!([
                {"name": "default", "kind": "file", "path": "/tmp/mw-drain-identity-default.jsonl"},
                {"name": "explicit-off", "kind": "http", "endpoint": "http://127.0.0.1:9/off",
                 "include_terminal_identity": false},
                {"name": "opted-in", "kind": "syslog", "endpoint": "127.0.0.1:5514",
                 "include_terminal_identity": true}
            ])))
            .unwrap();
        validate_config(&config).unwrap();

        let saved = serde_json::to_value(&config).unwrap();
        let drains = saved["logging"]["drains"].as_array().unwrap();
        // While off, a drain saves exactly the keys it saved before user04.
        let pre_user04_keys = [
            "enabled",
            "name",
            "kind",
            "path",
            "endpoint",
            "headers",
            "timeout_ms",
            "max_payload_bytes",
        ];
        for drain in &drains[..2] {
            let keys: Vec<_> = drain
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(keys, pre_user04_keys, "{drain}");
        }
        assert_eq!(
            drains[2]["include_terminal_identity"],
            serde_json::json!(true)
        );

        // Saving and loading again keeps both states.
        let round_trip: ModelWardenConfig = serde_json::from_value(saved.clone()).unwrap();
        assert_eq!(serde_json::to_value(&round_trip).unwrap(), saved);

        // Not secret: Debug names the state of each drain.
        assert!(
            format!("{:?}", config.logging.drains[0]).contains("include_terminal_identity: false")
        );
        assert!(
            format!("{:?}", config.logging.drains[2]).contains("include_terminal_identity: true")
        );
    }

    #[tokio::test]
    async fn non_boolean_include_terminal_identity_is_refused_and_last_known_good_kept() {
        let with_value = |value: serde_json::Value| {
            drain_identity_config(serde_json::json!([
                {"name": "opted-in", "kind": "file", "path": "/tmp/mw-drain-identity-lkg.jsonl",
                 "include_terminal_identity": value}
            ]))
            .to_string()
        };
        let option = |config: &ModelWardenConfig| {
            serde_json::to_value(&config.logging.drains[0]).unwrap()["include_terminal_identity"]
                .clone()
        };
        let (_directory, path) = protected_config_fixture(
            "config.json",
            with_value(serde_json::json!(true)).as_bytes(),
        );
        let cm = ConfigManager::load(&path).await.unwrap();
        assert_eq!(option(&cm.get().await), serde_json::json!(true));

        for bad in [
            serde_json::json!("yes"),
            serde_json::json!("false"),
            serde_json::json!(1),
            serde_json::json!(0),
            serde_json::json!(null),
            serde_json::json!({"enabled": true}),
            serde_json::json!([true]),
        ] {
            crate::sensitive_file::write_sensitive_file_sync(
                &path,
                with_value(bad.clone()).as_bytes(),
            )
            .unwrap();
            let error = cm.reload().await.unwrap_err();
            assert!(matches!(error, ConfigError::Parse(_)), "{bad}: {error:?}");
            assert_eq!(
                option(&cm.get().await),
                serde_json::json!(true),
                "{bad}: the last-known-good config stays in force"
            );
        }

        // A boolean change still applies.
        crate::sensitive_file::write_sensitive_file_sync(
            &path,
            with_value(serde_json::json!(false)).as_bytes(),
        )
        .unwrap();
        cm.reload().await.unwrap();
        assert_eq!(
            option(&cm.get().await),
            serde_json::Value::Null,
            "off is omitted"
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
        let expected = crate::config_paths::runtime_paths()
            .expect("the current platform runtime paths must resolve")
            .sentinel_path;
        assert_eq!(
            PathBuf::from(config.kill_switch.sentinel_path.as_str()),
            expected
        );
        assert_eq!(config.kill_switch.poll_interval_ms, 1000);

        assert!(config.tool_chains.enabled, "tool_chains.enabled default");
        assert_eq!(config.tool_chains.history_len, 32);
        assert_eq!(config.tool_chains.gap_tolerance, 3);
        assert!(config.tool_chains.block_on_match);

        assert!(
            config.command_normalizer.enabled,
            "command_normalizer.enabled default"
        );

        assert!(!config.audit_chain.enabled, "audit_chain.enabled default");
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
    fn legacy_default_kill_switch_sentinel_migrates_exact_match_only() {
        let mut legacy = KillSwitchConfig {
            sentinel_path: LEGACY_DEFAULT_KILL_SWITCH_SENTINEL_PATH.to_string(),
            ..Default::default()
        };
        let expected = default_kill_switch_sentinel_path();
        assert!(migrate_legacy_kill_switch_sentinel_path(&mut legacy));
        assert_eq!(legacy.sentinel_path, expected);
        assert_ne!(
            legacy.sentinel_path,
            LEGACY_DEFAULT_KILL_SWITCH_SENTINEL_PATH
        );

        for untrusted in [
            "/tmp/other.kill",
            "/tmp/modelwarden.kill.extra",
            "/tmp/../etc/passwd",
            "/custom/kill",
        ] {
            let mut cfg = KillSwitchConfig {
                sentinel_path: untrusted.to_string(),
                ..Default::default()
            };
            assert!(
                !migrate_legacy_kill_switch_sentinel_path(&mut cfg),
                "must not auto-migrate non-legacy sentinel path {untrusted}"
            );
            assert_eq!(cfg.sentinel_path, untrusted);
        }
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

        assert!(config.audit_chain.enabled);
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
    fn qa_validation_audit_chain_no_key() {
        let json = r#"{
            "version": "qa-validation",
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7},
            "audit_chain": {
                "enabled": true,
                "signing_key_path": ""
            }
        }"#;
        let config: ModelWardenConfig = serde_json::from_str(json).unwrap();
        assert!(
            validate_config(&config).is_ok(),
            "empty signing_key_path should validate and use implicit log_dir key"
        );

        let whitespace_json = r#"{
            "version": "qa-validation",
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7},
            "audit_chain": {
                "enabled": true,
                "signing_key_path": "   "
            }
        }"#;
        let whitespace_config: ModelWardenConfig = serde_json::from_str(whitespace_json).unwrap();
        let result = validate_config(&whitespace_config);
        assert!(result.is_err());
        match result.unwrap_err() {
            ConfigError::Validation(errors) => {
                assert!(
                    errors.iter().any(|e| e.contains("signing_key_path")),
                    "Expected signing_key_path error, got: {errors:?}"
                );
            }
            e => panic!("Expected Validation, got: {e:?}"),
        }
    }

    #[tokio::test]
    async fn starter_init_config_enables_audit_chain_and_non_breaking_dlp_defaults() {
        let baseline = ModelWardenConfig::default_valid();
        assert!(!baseline.audit_chain.enabled);
        assert!(!baseline.dlp.enabled);

        let starter = ConfigManager::default_config();
        validate_config(&starter).expect("starter default_config should validate");
        assert!(starter.audit_chain.enabled);
        assert_eq!(starter.audit_chain.signing_key_path, "");
        assert!(starter.dlp.enabled);
        assert_eq!(starter.dlp.actions.secrets, crate::config::DlpAction::Flag);
        assert_eq!(
            starter.dlp.actions.prompt_injection,
            crate::config::DlpAction::Flag
        );
        assert_eq!(starter.dlp.actions.pii, crate::config::DlpAction::Off);
        assert_eq!(
            starter.hooks.output_redaction,
            crate::config::HookOutputRedactionMode::Redact
        );
        assert_eq!(
            starter.heuristics.unjudged_flag_action,
            heuristics::UnjudgedFlagAction::Allow
        );

        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("config.json");
        let (manager, outcome) =
            ConfigManager::create_default_with_first_password_if_absent(&path, None)
                .await
                .expect("create_default_with_first_password_if_absent should succeed");
        assert_eq!(
            outcome,
            crate::sensitive_file::ProtectedCreateOutcome::Created
        );
        let loaded = manager.get().await;
        assert!(loaded.audit_chain.enabled);
        assert_eq!(loaded.audit_chain.signing_key_path, "");
        assert!(loaded.dlp.enabled);
        assert_eq!(loaded.dlp.actions.secrets, crate::config::DlpAction::Flag);
        assert_eq!(
            loaded.dlp.actions.prompt_injection,
            crate::config::DlpAction::Flag
        );
        assert_eq!(loaded.dlp.actions.pii, crate::config::DlpAction::Off);
        assert_eq!(
            loaded.hooks.output_redaction,
            crate::config::HookOutputRedactionMode::Redact
        );
        assert_eq!(
            loaded.heuristics.unjudged_flag_action,
            heuristics::UnjudgedFlagAction::Allow
        );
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

    /// Owner decision 2026-10-21: the operator pins a model's kind and its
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
    fn shipped_sample_configs_default_to_flagged_only_review() {
        let name = "examples/config.example.json";
        let contents = include_str!("../../../../../examples/config.example.json");
        let config: ModelWardenConfig = serde_json::from_str(contents)
            .unwrap_or_else(|error| panic!("{name} should parse: {error}"));
        assert_eq!(
            config.judge.review_policy,
            JudgeReviewPolicy::FlaggedOnly,
            "{name} should default to flagged-only judge review"
        );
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

    // --- Pricing Config Validation ---

    #[test]
    fn a_config_with_a_malformed_pricing_row_does_not_load_and_names_the_row() {
        // Row 28: the whole table used to be dropped silently (costs unpriced,
        // no log line); a config file with this section must now be refused at
        // startup and on reload with the row named.
        let error = serde_json::from_value::<ModelWardenConfig>(serde_json::json!({
            "version": "pricing-test",
            "heuristics_only": true,
            "pricing": {
                "models": [
                    {"provider": "anthropic", "model": "haiku", "input_per_1k_tokens": 0.0005,
                     "output_per_1k_tokens": 0.0025, "currency": "USD"},
                    {"provider": "gemini", "model": "flash", "input_per_1k_tokens": 0.00075,
                     "currency": "USD"}
                ]
            },
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }))
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("pricing.models[1]") && error.contains("output_per_1k_tokens"),
            "{error}"
        );
    }

    #[test]
    fn a_config_without_a_pricing_section_still_loads_unpriced() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "pricing-test",
            "heuristics_only": true,
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }))
        .unwrap();
        assert!(config.pricing.table.is_none());
    }

    #[test]
    fn pricing_validation_rejects_negative_input_price() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "pricing-test",
            "heuristics_only": true,
            "pricing": {
                "models": [{
                    "provider": "openai",
                    "model": "gpt-4o",
                    "input_per_1k_tokens": -0.01,
                    "output_per_1k_tokens": 0.01,
                    "currency": "USD"
                }]
            },
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }))
        .unwrap();
        let result = validate_config(&config);
        assert!(result.is_err());
    }

    #[test]
    fn pricing_validation_rejects_empty_currency() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "pricing-test",
            "heuristics_only": true,
            "pricing": {
                "models": [{
                    "provider": "openai",
                    "model": "gpt-4o",
                    "input_per_1k_tokens": 0.01,
                    "output_per_1k_tokens": 0.01,
                    "currency": ""
                }]
            },
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }))
        .unwrap();
        let result = validate_config(&config);
        assert!(result.is_err());
    }

    #[test]
    fn pricing_validation_rejects_duplicate_entries() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "pricing-test",
            "heuristics_only": true,
            "pricing": {
                "models": [
                    {
                        "provider": "openai",
                        "model": "gpt-4o",
                        "input_per_1k_tokens": 0.01,
                        "output_per_1k_tokens": 0.01,
                        "currency": "USD"
                    },
                    {
                        "provider": "openai",
                        "model": "gpt-4o",
                        "input_per_1k_tokens": 0.02,
                        "output_per_1k_tokens": 0.02,
                        "currency": "USD"
                    }
                ]
            },
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }))
        .unwrap();
        let result = validate_config(&config);
        assert!(result.is_err());
    }

    #[test]
    fn pricing_validation_accepts_valid_pricing() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "pricing-test",
            "heuristics_only": true,
            "pricing": {
                "models": [{
                    "provider": "openai",
                    "model": "gpt-4o",
                    "input_per_1k_tokens": 0.0025,
                    "output_per_1k_tokens": 0.01,
                    "currency": "USD"
                }]
            },
            "judge": {},
            "audit": {"log_dir": "/tmp/qa", "retention_days": 7}
        }))
        .unwrap();
        let result = validate_config(&config);
        assert!(result.is_ok(), "valid pricing should pass: {result:?}");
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

    /// Verify that `create_default` writes valid JSON that can be reloaded
    /// via `ConfigManager::load`, preserving all default values.
    #[tokio::test]
    async fn create_default_json_round_trips_through_reload() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("default_config.json");

        let cm = ConfigManager::create_default(&path).await.unwrap();
        let config = cm.get().await;
        assert!(config.enabled);
        assert!(!config.heuristics_only);
        assert!(validate_config(&config).is_ok());

        // Reload from disk and verify identical config.
        let cm2 = ConfigManager::load(&path).await.unwrap();
        let config2 = cm2.get().await;
        assert_eq!(config2.version, config.version);
        assert_eq!(config2.enabled, config.enabled);
        assert_eq!(config2.on_error, config.on_error);
        assert_eq!(config2.policy_profile, config.policy_profile);
        assert!(validate_config(&config2).is_ok());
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
        #[cfg(windows)]
        crate::sensitive_file::write_protected_file_sync(
            &path,
            br#"{"version": "old", "judge": {}, "audit": {}}"#,
        )
        .unwrap();
        #[cfg(not(windows))]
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

    fn config(on_error: &str, smart_mode: bool, enabled: [bool; 2]) -> ModelWardenConfig {
        let chain: Vec<_> = enabled
            .iter()
            .enumerate()
            .map(|(index, enabled)| {
                serde_json::json!({
                    "model": format!("judge-{index}"),
                    "endpoint": "https://judge.example.test/v1",
                    "api_key": "judge-key",
                    "enabled": enabled
                })
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "version": "slot-warning",
            "on_error": on_error,
            "heuristics": {"unjudged_flag_action": "ask"},
            "judge": {"provider_chain": chain, "smart_mode": smart_mode},
            "audit": {"log_dir": "/tmp/modelwarden-slot-warning", "retention_days": 7}
        }))
        .expect("config")
    }

    #[test]
    fn warning_names_the_outcome_for_flagged_calls() {
        let deny = every_slot_disabled_warning(&config("deny", false, [false, false])).unwrap();
        assert!(
            deny.contains("every flagged call will be denied (on_error=deny)"),
            "{deny}"
        );
        let allow = every_slot_disabled_warning(&config("allow", false, [false, false])).unwrap();
        assert!(
            allow.contains("every flagged call will ask for confirmation (disabled judge slots; on_error=allow fails closed)"),
            "{allow}"
        );
        let smart = every_slot_disabled_warning(&config("allow", true, [false, false])).unwrap();
        assert!(
            smart.contains(
                "heuristics.unjudged_flag_action=ask (judge.smart_mode with on_error=allow)"
            ),
            "{smart}"
        );
        // Every slot off is a warning, never a load failure.
        assert!(validate_config(&config("deny", false, [false, false])).is_ok());
    }

    #[test]
    fn no_warning_while_a_slot_runs_or_judging_is_off() {
        assert!(every_slot_disabled_warning(&config("deny", false, [false, true])).is_none());
        let mut heuristics_only = config("deny", false, [false, false]);
        heuristics_only.heuristics_only = true;
        assert!(every_slot_disabled_warning(&heuristics_only).is_none());
        let mut proxy_off = config("deny", false, [false, false]);
        proxy_off.enabled = false;
        assert!(every_slot_disabled_warning(&proxy_off).is_none());
        let mut empty = config("deny", false, [true, true]);
        empty.judge.provider_chain.clear();
        assert!(every_slot_disabled_warning(&empty).is_none());
    }

    #[test]
    fn all_route_bindings_disabled_warns_truthfully_without_rejecting_config() {
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.route.clear();
        let disabled_a = ProviderConfig {
            name: "p1".into(),
            endpoint: "https://one.example.test/v1".into(),
            model: "m1".into(),
            priority: 1,
            enabled: false,
            ..ProviderConfig::default()
        };
        let mut disabled_b = disabled_a.clone();
        disabled_b.name = "p2".into();
        disabled_b.priority = 2;
        let enabled_c = ProviderConfig {
            name: "p3".into(),
            endpoint: "https://two.example.test/v1".into(),
            model: "m3".into(),
            priority: 1,
            enabled: true,
            ..ProviderConfig::default()
        };
        cfg.route
            .insert("all-off".into(), vec![disabled_a.clone(), disabled_b]);
        cfg.route
            .insert("mixed".into(), vec![disabled_a.clone(), enabled_c]);
        cfg.route.insert("empty".into(), Vec::new());
        cfg.route
            .insert(LEGACY_PROVIDER_STORAGE_ROUTE.into(), vec![disabled_a]);

        assert!(
            validate_config(&cfg).is_ok(),
            "all-disabled route must warn, never reject config"
        );
        let warnings = all_route_bindings_disabled_warnings(&cfg);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("route.all-off"), "{warnings:?}");
        assert!(
            warnings[0].contains("all 2 bindings are disabled"),
            "{warnings:?}"
        );
    }
}

/// `mw-proxy --init`'s first dashboard password (paid F1, #20110).
#[cfg(test)]
mod first_dashboard_password_tests {
    use super::*;

    const FIXTURE_PASSWORD: &str = "fixture-first-dashboard-password";

    use crate::sensitive_file::ProtectedCreateOutcome;

    fn new_path() -> (tempfile::TempDir, std::path::PathBuf) {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("config.json");
        (directory, path)
    }

    /// review #20477 item 4: the password is part of the one document the
    /// atomic create installs, so a created file holds it from its first
    /// byte, and no later edit is needed.
    #[tokio::test]
    async fn a_first_password_is_inside_the_document_the_create_installs() {
        let (_directory, path) = new_path();
        let (manager, outcome) = ConfigManager::create_default_with_first_password_if_absent(
            &path,
            Some(FIXTURE_PASSWORD),
        )
        .await
        .unwrap();
        assert_eq!(outcome, ProtectedCreateOutcome::Created);
        let mut expected = ConfigManager::default_config();
        expected.dashboard.password = FIXTURE_PASSWORD.to_owned();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            serde_json::to_string_pretty(&expected).unwrap()
        );
        assert_eq!(manager.get().await.dashboard.password, FIXTURE_PASSWORD);

        // Without a password it is the ordinary default document.
        let (_other, plain) = new_path();
        let (manager, outcome) =
            ConfigManager::create_default_with_first_password_if_absent(&plain, None)
                .await
                .unwrap();
        assert_eq!(outcome, ProtectedCreateOutcome::Created);
        assert_eq!(
            std::fs::read_to_string(&plain).unwrap(),
            ConfigManager::default_config_document().unwrap()
        );
        assert!(manager.get().await.dashboard.password.is_empty());
    }

    /// An existing file, with or without a password, is loaded as it is:
    /// never replaced, and never given this run's password.
    #[tokio::test]
    async fn an_existing_file_is_never_replaced_and_never_gets_the_password() {
        for existing in ["", "fixture-existing-password"] {
            let (_directory, path) = new_path();
            let mut document = serde_json::to_value(ModelWardenConfig::default_valid()).unwrap();
            document["api_key"] = serde_json::json!("fixture-client-key");
            document["dashboard"]["password"] = serde_json::json!(existing);
            let before = serde_json::to_string_pretty(&document).unwrap();
            crate::sensitive_file::write_sensitive_file_async(&path, before.as_bytes())
                .await
                .unwrap();
            let (manager, outcome) = ConfigManager::create_default_with_first_password_if_absent(
                &path,
                Some(FIXTURE_PASSWORD),
            )
            .await
            .unwrap();
            assert_eq!(
                outcome,
                ProtectedCreateOutcome::AlreadyExists,
                "{existing:?}"
            );
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                before,
                "{existing:?}"
            );
            assert_eq!(manager.get().await.dashboard.password, existing);
            assert_eq!(manager.get().await.api_key, "fixture-client-key");
        }
    }

    #[tokio::test]
    async fn an_unusable_password_is_refused_before_any_write() {
        for password in ["", "   ", " padded "] {
            let (_directory, path) = new_path();
            assert!(
                ConfigManager::create_default_with_first_password_if_absent(&path, Some(password))
                    .await
                    .is_err(),
                "{password:?}"
            );
            assert!(!path.exists(), "{password:?}: nothing was created");
        }
    }

    /// review #20477 item 4: several first starts race for one path. Exactly
    /// one creates the file, and the file holds that run's password; every
    /// other run gets `AlreadyExists`, loads the winner's file, and its own
    /// password is nowhere in it. (mw-core's tokio has no multi-thread
    /// runtime; each protected create runs on its own worker thread, so the
    /// creates still race in parallel.)
    #[tokio::test]
    async fn concurrent_first_starts_store_only_the_winners_password() {
        const RUNS: usize = 6;
        for round in 0..8 {
            let (_directory, path) = new_path();
            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(RUNS));
            let tasks: Vec<_> = (0..RUNS)
                .map(|run| {
                    let path = path.clone();
                    let barrier = barrier.clone();
                    tokio::spawn(async move {
                        let password = format!("fixture-first-start-{round}-{run}");
                        barrier.wait().await;
                        let (manager, outcome) =
                            ConfigManager::create_default_with_first_password_if_absent(
                                &path,
                                Some(&password),
                            )
                            .await
                            .unwrap();
                        let loaded = manager.get().await.dashboard.password.clone();
                        (password, outcome, loaded)
                    })
                })
                .collect();
            let mut results = Vec::new();
            for task in tasks {
                results.push(task.await.unwrap());
            }
            let winners: Vec<&String> = results
                .iter()
                .filter(|(_, outcome, _)| *outcome == ProtectedCreateOutcome::Created)
                .map(|(password, _, _)| password)
                .collect();
            assert_eq!(winners.len(), 1, "round {round}: {results:?}");
            let winner = winners[0];
            let saved = std::fs::read_to_string(&path).unwrap();
            assert!(saved.contains(winner.as_str()), "round {round}");
            for (password, outcome, loaded) in &results {
                assert_eq!(
                    loaded, winner,
                    "round {round}: every run loads the winner's file"
                );
                if password != winner {
                    assert_eq!(*outcome, ProtectedCreateOutcome::AlreadyExists);
                    assert!(
                        !saved.contains(password.as_str()),
                        "round {round}: a losing run's password was written"
                    );
                }
            }
        }
    }

    #[test]
    fn generated_passwords_are_long_unambiguous_and_distinct() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let password = generate_dashboard_password().unwrap();
            assert_eq!(password.len(), GENERATED_PASSWORD_LENGTH);
            assert!(
                password
                    .bytes()
                    .all(|byte| GENERATED_PASSWORD_ALPHABET.contains(&byte))
            );
            assert!(!password.contains(['0', 'O', '1', 'l', 'I']));
            assert!(seen.insert(password));
        }
    }
}

/// `dashboard.allowed_hosts` (paid F2, #20142/#20150): load refuses every
/// entry that is not an exact name or IP literal, naming the position only.
#[cfg(test)]
mod dashboard_allowed_hosts_tests {
    use super::*;

    #[test]
    fn exact_names_and_ip_literals_load() {
        let mut config = ModelWardenConfig::default_valid();
        config.dashboard.allowed_hosts = [
            "nas.example.test",
            "nas.example.test.",
            "NAS-2.Example.Test",
            "192.168.1.10",
            "fd00::5",
            "::1",
        ]
        .map(String::from)
        .to_vec();
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn wildcard_port_range_bracket_and_unspecified_entries_are_refused_at_load() {
        for entry in [
            "*.example.test",
            "nas*.example.test",
            "nas.example.test:3758",
            "192.168.1.10:3758",
            "10.0.0.0/8",
            "fd00::/64",
            "[fd00::5]",
            "nas.exämple.test",
            "0.0.0.0",
            "::",
            "",
            "-nas.example.test",
            "nas..example.test",
            "nas example.test",
            "user@nas.example.test",
        ] {
            let mut config = ModelWardenConfig::default_valid();
            config.dashboard.allowed_hosts = vec!["ok.example.test".into(), entry.into()];
            let Err(ConfigError::Validation(errors)) = validate_config(&config) else {
                panic!("{entry:?} loaded");
            };
            let message = errors
                .iter()
                .find(|error| error.starts_with("dashboard.allowed_hosts[1] "))
                .unwrap_or_else(|| panic!("{entry:?}: {errors:?}"));
            if !entry.is_empty() {
                assert!(!message.contains(entry), "{message} echoes the entry");
            }
        }
    }

    #[test]
    fn an_empty_list_is_not_written() {
        let config = ModelWardenConfig::default_valid();
        let document = serde_json::to_value(&config).unwrap();
        assert!(document["dashboard"].get("allowed_hosts").is_none());
    }

    /// The same lists as `deploy/docker/test_docker_entrypoint.py`'s
    /// `test_dashboard_hosts_accept_exactly_what_the_proxy_accepts`: every
    /// entry the entrypoint's shell checks accept must load here too, or a
    /// first start would write a configuration the proxy refuses.
    #[test]
    fn the_entrypoint_table_matches_the_load_time_check() {
        let long_label = format!("{}.example.test", "x".repeat(63));
        let accepted = [
            "tower.example.test",
            "Tower.Example.Test",
            "tower.example.test.",
            "a-b.example.test",
            "localhost",
            long_label.as_str(),
            "192.0.2.1",
            "2001:db8::1",
            "2001:db8:0:0:0:0:0:1",
            "::ffff:192.0.2.1",
            "1::",
            "::2:3:4:5:6:7:8",
            "1:2:3:4:5:6:7::",
            "1:2:3:4:5::192.0.2.1",
        ];
        for entry in accepted {
            assert_eq!(dashboard_allowed_host_error(entry), None, "{entry}");
        }
        let too_long_label = format!("{}.example.test", "x".repeat(64));
        let refused = [
            "*.example.test",
            "*",
            "host:8443",
            "192.0.2.1:3758",
            "[::1]",
            "[2001:db8::1]:3758",
            "0.0.0.0",
            "::",
            "0:0:0:0:0:0:0:0",
            "::0.0.0.0",
            "10.0.0.0/8",
            "bad_name.example",
            "-a.example.test",
            "a-.example.test",
            "a..example.test",
            ".example.test",
            "a.example.test..",
            too_long_label.as_str(),
            "t\u{f4}wer.example.test",
            "1:2:3",
            "12345::1",
            "1:2:3:4:5:6:7:8:9",
            "1:2:3:4:5:6::192.0.2.1",
            "1.2::192.0.2.1",
            "::1%eth0",
            ":1::",
            "1::2::3",
            "1:::2",
        ];
        for entry in refused {
            assert!(dashboard_allowed_host_error(entry).is_some(), "{entry}");
        }
    }

    async fn manager_with(document: serde_json::Value) -> (tempfile::TempDir, ConfigManager) {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("config.json");
        crate::sensitive_file::write_sensitive_file_async(
            &path,
            serde_json::to_string_pretty(&document).unwrap().as_bytes(),
        )
        .await
        .unwrap();
        let manager = ConfigManager::load(&path).await.unwrap();
        (directory, manager)
    }

    fn remote_document() -> serde_json::Value {
        let mut config = ModelWardenConfig::default_valid();
        config.proxy.host = "0.0.0.0".into();
        config.proxy.insecure_allow_remote_http = true;
        config.dashboard.host = "0.0.0.0".into();
        serde_json::to_value(config).unwrap()
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    #[tokio::test]
    async fn an_empty_list_on_a_wildcard_bind_is_filled_once() {
        let document = remote_document();
        let (directory, manager) = manager_with(document.clone()).await;
        let stored = manager
            .fill_empty_dashboard_allowed_hosts(&names(&[
                "tower.example.test",
                "*.wild.example.test",
                "TOWER.example.test",
                "192.0.2.7",
                "host:8443",
            ]))
            .await
            .unwrap();
        assert_eq!(stored, 2);
        assert_eq!(
            manager.get().await.dashboard.allowed_hosts,
            names(&["tower.example.test", "192.0.2.7"])
        );
        let mut expected = document;
        expected["dashboard"]["allowed_hosts"] =
            serde_json::json!(["tower.example.test", "192.0.2.7"]);
        let saved = std::fs::read_to_string(directory.path().join("config.json")).unwrap();
        assert_eq!(saved, serde_json::to_string_pretty(&expected).unwrap());

        // Idempotent: the list is no longer empty, so a later start with
        // other names changes nothing.
        let again = manager
            .fill_empty_dashboard_allowed_hosts(&names(&["other.example.test"]))
            .await
            .unwrap();
        assert_eq!(again, 0);
        assert_eq!(
            std::fs::read_to_string(directory.path().join("config.json")).unwrap(),
            saved
        );
    }

    #[tokio::test]
    async fn a_non_empty_list_or_a_loopback_bind_is_left_alone() {
        let mut listed = remote_document();
        listed["dashboard"]["allowed_hosts"] = serde_json::json!(["kept.example.test"]);
        let local = serde_json::to_value(ModelWardenConfig::default_valid()).unwrap();
        for document in [listed, local] {
            let (directory, manager) = manager_with(document).await;
            let before = std::fs::read(directory.path().join("config.json")).unwrap();
            let stored = manager
                .fill_empty_dashboard_allowed_hosts(&names(&["tower.example.test"]))
                .await
                .unwrap();
            assert_eq!(stored, 0);
            assert_eq!(
                std::fs::read(directory.path().join("config.json")).unwrap(),
                before
            );
        }
    }

    /// review #20477 item 8: the state comes from the parsed file, so a list
    /// written as `[]` is as open as a missing one, and an entry or a
    /// specific bind closes it.
    #[tokio::test]
    async fn the_hosts_state_reads_a_missing_an_empty_and_a_listed_field() {
        let missing = remote_document();
        assert!(missing["dashboard"].get("allowed_hosts").is_none());
        let mut empty = remote_document();
        empty["dashboard"]["allowed_hosts"] = serde_json::json!([]);
        let mut listed = remote_document();
        listed["dashboard"]["allowed_hosts"] = serde_json::json!(["kept.example.test"]);
        let mut loopback_empty = serde_json::to_value(ModelWardenConfig::default_valid()).unwrap();
        loopback_empty["dashboard"]["allowed_hosts"] = serde_json::json!([]);
        for (document, expected) in [
            (missing, DashboardHostsState::Open),
            (empty, DashboardHostsState::Open),
            (listed, DashboardHostsState::Set),
            (loopback_empty, DashboardHostsState::NotWildcard),
        ] {
            let (_directory, manager) = manager_with(document).await;
            assert_eq!(
                manager.dashboard_allowed_hosts_state().await.unwrap(),
                expected
            );
        }
        assert_eq!(DashboardHostsState::Open.as_str(), "open");
        assert_eq!(DashboardHostsState::Set.as_str(), "set");
        assert_eq!(DashboardHostsState::NotWildcard.as_str(), "not-wildcard");
    }

    #[tokio::test]
    async fn an_explicit_empty_list_is_filled_like_a_missing_one() {
        let mut document = remote_document();
        document["dashboard"]["allowed_hosts"] = serde_json::json!([]);
        let (directory, manager) = manager_with(document).await;
        let stored = manager
            .fill_empty_dashboard_allowed_hosts(&names(&["tower.example.test"]))
            .await
            .unwrap();
        assert_eq!(stored, 1);
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(directory.path().join("config.json")).unwrap())
                .unwrap();
        assert_eq!(
            saved["dashboard"]["allowed_hosts"],
            serde_json::json!(["tower.example.test"])
        );
        assert_eq!(
            manager.dashboard_allowed_hosts_state().await.unwrap(),
            DashboardHostsState::Set
        );
    }

    #[tokio::test]
    async fn only_invalid_names_change_nothing() {
        let (directory, manager) = manager_with(remote_document()).await;
        let before = std::fs::read(directory.path().join("config.json")).unwrap();
        let stored = manager
            .fill_empty_dashboard_allowed_hosts(&names(&["*.wild.example.test", "0.0.0.0", ""]))
            .await
            .unwrap();
        assert_eq!(stored, 0);
        assert_eq!(
            std::fs::read(directory.path().join("config.json")).unwrap(),
            before
        );
    }
}

/// Second update F1: the shipped `on_error` is `deny`.
#[cfg(test)]
mod on_error_default_tests {
    use super::*;

    /// A config that leaves `on_error` out gets `deny`; one that writes it
    /// keeps its value across the upgrade; first run writes the whole config,
    /// so a new install's file names `deny`. The unjudged Flag knob keeps its
    /// `allow` default.
    #[test]
    fn a_config_without_on_error_denies_and_a_written_value_is_kept() {
        let minimal = |on_error: Option<&str>| -> ModelWardenConfig {
            let mut json = serde_json::json!({
                "version": "on-error-default",
                "judge": {"provider_chain": []},
                "audit": {"log_dir": "/tmp/modelwarden-on-error-default", "retention_days": 7}
            });
            if let Some(on_error) = on_error {
                json["on_error"] = serde_json::json!(on_error);
            }
            serde_json::from_value(json).expect("config")
        };
        assert_eq!(ModelWardenConfig::default_valid().on_error, "deny");
        assert_eq!(minimal(None).on_error, "deny");
        assert_eq!(minimal(Some("allow")).on_error, "allow");
        assert_eq!(minimal(Some("deny")).on_error, "deny");
        let written = serde_json::to_value(ModelWardenConfig::default_valid()).expect("serialize");
        assert_eq!(
            written["on_error"], "deny",
            "first run writes the default out"
        );
        assert_eq!(
            ModelWardenConfig::default_valid()
                .heuristics
                .unjudged_flag_action,
            heuristics::UnjudgedFlagAction::Allow
        );
    }
}

#[cfg(test)]
mod config_roundtrip_property_tests {
    use super::*;
    use crate::self_protection::SelfProtectionMode;
    use serde_json::{Value, json};

    fn next_u64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_denylist_entry(state: &mut u64) -> String {
        const PARTS: &[&str] = &[
            "bash", "rm", "tool", "read", "write", "*", "_", ".", "-", "A", "9",
        ];
        let count = (next_u64(state) as usize % 4) + 1;
        let mut out = String::new();
        for _ in 0..count {
            out.push_str(PARTS[next_u64(state) as usize % PARTS.len()]);
        }
        out
    }

    fn random_config(state: &mut u64) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.version = format!("0.{}.{}", next_u64(state) % 10, next_u64(state) % 100);
        config.enabled = (next_u64(state) & 1) == 1;
        config.audit_only = (next_u64(state) & 1) == 1;
        config.heuristics_only = (next_u64(state) & 1) == 1;
        config.proxy.host = if (next_u64(state) & 1) == 1 {
            "127.0.0.1".to_string()
        } else {
            "0.0.0.0".to_string()
        };
        config.proxy.port = 1024 + (next_u64(state) % 60_000) as u16;
        config.proxy.tls.enabled = (next_u64(state) & 1) == 1;
        config.proxy.tls.cert_path = if config.proxy.tls.enabled {
            format!("/etc/mw/cert-{}.pem", next_u64(state) % 1000)
        } else {
            String::new()
        };
        config.proxy.tls.key_path = if config.proxy.tls.enabled {
            format!("/etc/mw/key-{}.pem", next_u64(state) % 1000)
        } else {
            String::new()
        };
        config.proxy.tls.post_quantum_key_exchange = (next_u64(state) & 1) == 1;
        let deny_len = next_u64(state) as usize % 6;
        config.denylist = (0..deny_len).map(|_| gen_denylist_entry(state)).collect();
        config.self_protection.mode = match next_u64(state) % 4 {
            0 => SelfProtectionMode::Auto,
            1 => SelfProtectionMode::Off,
            2 => SelfProtectionMode::Judge,
            _ => SelfProtectionMode::Block,
        };
        config.audit.enabled = (next_u64(state) & 1) == 1;
        config.audit.retention_days = 1 + (next_u64(state) % 365) as u32;
        config.on_error = if (next_u64(state) & 1) == 1 {
            "deny".to_string()
        } else {
            "allow".to_string()
        };
        config
    }

    #[test]
    fn seeded_property_config_json_roundtrip_and_fail_closed_durability() {
        // Deterministic SplitMix64 generator (seed printed on failure, scalable via MW_PROP_CASES).
        let seed: u64 = 0x434F_4E46_4947_5254;
        let cases: usize = std::env::var("MW_PROP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(400);
        let mut state = seed;

        for case in 0..cases {
            let original = random_config(&mut state);
            let serialized = serde_json::to_string(&original).unwrap_or_else(|error| {
                panic!("seed={seed:#x} case={case}: serialization failed: {error}")
            });
            let reloaded: ModelWardenConfig =
                serde_json::from_str(&serialized).unwrap_or_else(|error| {
                    panic!("seed={seed:#x} case={case}: round-trip parse failed: {error}")
                });

            assert_eq!(
                reloaded.enabled, original.enabled,
                "seed={seed:#x} case={case}: enabled mismatch"
            );
            assert_eq!(
                reloaded.audit_only, original.audit_only,
                "seed={seed:#x} case={case}: audit_only mismatch"
            );
            assert_eq!(
                reloaded.heuristics_only, original.heuristics_only,
                "seed={seed:#x} case={case}: heuristics_only mismatch"
            );
            assert_eq!(
                reloaded.proxy.host, original.proxy.host,
                "seed={seed:#x} case={case}: proxy.host mismatch"
            );
            assert_eq!(
                reloaded.proxy.port, original.proxy.port,
                "seed={seed:#x} case={case}: proxy.port mismatch"
            );
            assert_eq!(
                reloaded.proxy.tls.enabled, original.proxy.tls.enabled,
                "seed={seed:#x} case={case}: proxy.tls.enabled mismatch"
            );
            assert_eq!(
                reloaded.proxy.tls.post_quantum_key_exchange,
                original.proxy.tls.post_quantum_key_exchange,
                "seed={seed:#x} case={case}: proxy.tls.post_quantum_key_exchange mismatch"
            );
            assert_eq!(
                reloaded.denylist, original.denylist,
                "seed={seed:#x} case={case}: denylist mismatch"
            );
            assert_eq!(
                reloaded.self_protection, original.self_protection,
                "seed={seed:#x} case={case}: self_protection mismatch"
            );
            assert_eq!(
                reloaded.audit.enabled, original.audit.enabled,
                "seed={seed:#x} case={case}: audit.enabled mismatch"
            );
            assert_eq!(
                reloaded.on_error, original.on_error,
                "seed={seed:#x} case={case}: on_error mismatch"
            );

            // Default-omitted `proxy.tls.post_quantum_key_exchange` MUST always deserialize to `true`.
            let mut omitted_pqc: Value = serde_json::from_str(&serialized).expect("value");
            if (case % 2) == 0 {
                if let Some(tls) = omitted_pqc
                    .pointer_mut("/proxy/tls")
                    .and_then(Value::as_object_mut)
                {
                    tls.remove("post_quantum_key_exchange");
                }
            } else if let Some(proxy) = omitted_pqc.get_mut("proxy").and_then(Value::as_object_mut)
            {
                proxy.remove("tls");
            }
            let omitted_cfg: ModelWardenConfig = serde_json::from_value(omitted_pqc)
                .unwrap_or_else(|error| {
                    panic!("seed={seed:#x} case={case}: omitted-pqc parse failed: {error}")
                });
            assert!(
                omitted_cfg.proxy.tls.post_quantum_key_exchange,
                "seed={seed:#x} case={case}: omitted proxy.tls.post_quantum_key_exchange must default to true"
            );

            // Fail-closed durability: truncated, syntactically corrupt, and wrong-type JSON
            // inputs must always return Err without panicking.
            let raw = serialized.as_bytes();
            let cut = (next_u64(&mut state) as usize) % raw.len();
            assert!(
                serde_json::from_slice::<ModelWardenConfig>(&raw[..cut]).is_err(),
                "seed={seed:#x} case={case} cut={cut}/{}: truncated JSON must fail closed",
                raw.len()
            );

            let corrupt = match next_u64(&mut state) % 4 {
                0 => format!("{serialized} trailing_garbage"),
                1 => format!("[{serialized}"),
                2 => "{\"version\":\"1\",\"audit\":{\"log_dir\":\"/tmp/mw\"},\"judge\":{".into(),
                _ => "{\"version\":\"1\",\"enabled\":\"not_a_bool\"\x00}".into(),
            };
            assert!(
                serde_json::from_str::<ModelWardenConfig>(&corrupt).is_err(),
                "seed={seed:#x} case={case}: corrupt JSON {corrupt:?} must fail closed"
            );

            let mut wrong_type: Value = serde_json::from_str(&serialized).expect("value");
            match next_u64(&mut state) % 8 {
                0 => wrong_type["enabled"] = json!("true"),
                1 => wrong_type["heuristics_only"] = json!(1),
                2 => wrong_type["denylist"] = json!({"bad": true}),
                3 => wrong_type["self_protection"] = json!({"mode": "invalid_stage"}),
                4 => wrong_type["proxy"]["tls"]["enabled"] = json!("yes"),
                5 => wrong_type["proxy"]["tls"]["post_quantum_key_exchange"] = json!(0),
                6 => wrong_type["audit"]["enabled"] = json!([]),
                _ => wrong_type["proxy"]["port"] = json!(70_000),
            }
            let wrong_type_json = serde_json::to_string(&wrong_type).expect("serialize wrong_type");
            assert!(
                serde_json::from_str::<ModelWardenConfig>(&wrong_type_json).is_err(),
                "seed={seed:#x} case={case}: wrong-type JSON must fail closed"
            );
        }
    }

    #[test]
    fn wave2_threshold_and_bound_validators_reject_unsafe_values() {
        for (deny_above, allow_below) in [
            (f64::NAN, 0.4),
            (0.8, f64::INFINITY),
            (1.2, 0.4),
            (0.8, -0.1),
            (0.9, 0.5),
            (0.9, 0.6),
            (0.4, 0.4),
        ] {
            let mut cfg = ModelWardenConfig::default_valid();
            cfg.thresholds.deny_above = deny_above;
            cfg.thresholds.allow_below = allow_below;
            assert!(
                validate_config(&cfg).is_err(),
                "thresholds ({deny_above}, {allow_below}) must be rejected"
            );
        }

        let mut ok = ModelWardenConfig::default_valid();
        ok.thresholds.deny_above = 0.5;
        ok.thresholds.allow_below = 0.45;
        assert!(validate_config(&ok).is_ok());

        for bad_poll in [0, 99, security::MAX_KILL_SWITCH_POLL_INTERVAL_MS + 1] {
            let mut cfg = ModelWardenConfig::default_valid();
            cfg.kill_switch.poll_interval_ms = bad_poll;
            assert!(validate_config(&cfg).is_err(), "poll={bad_poll}");
        }
        for bad_loop in [0, security::MAX_LOOP_MAX_CONSECUTIVE + 1] {
            let mut cfg = ModelWardenConfig::default_valid();
            cfg.loop_prevention.max_consecutive = bad_loop;
            assert!(validate_config(&cfg).is_err(), "max_consecutive={bad_loop}");
        }
        for bad_hist in [0, security::MAX_TOOL_CHAIN_HISTORY_LEN + 1] {
            let mut cfg = ModelWardenConfig::default_valid();
            cfg.tool_chains.history_len = bad_hist;
            assert!(validate_config(&cfg).is_err(), "history_len={bad_hist}");
        }
        let mut bad_stream = ModelWardenConfig::default_valid();
        bad_stream.streaming.max_incomplete_event_bytes =
            streaming::MAX_INCOMPLETE_EVENT_BYTES_LIMIT + 1;
        bad_stream.streaming.max_pending_tool_bytes = streaming::MAX_PENDING_TOOL_BYTES_LIMIT + 1;
        bad_stream.streaming.max_pending_tool_calls = streaming::MAX_PENDING_TOOL_CALLS_LIMIT + 1;
        bad_stream.streaming.total_pending_budget = streaming::MAX_TOTAL_PENDING_BUDGET_LIMIT + 1;
        bad_stream.streaming.max_suppressed_stream_events =
            streaming::MAX_SUPPRESSED_STREAM_EVENTS_LIMIT + 1;
        let Err(ConfigError::Validation(errs)) = validate_config(&bad_stream) else {
            panic!("expected validation error for oversized streaming limits");
        };
        assert!(
            errs.iter().filter(|e| e.starts_with("streaming.")).count() == 5,
            "{errs:?}"
        );
    }

    #[test]
    fn wave3d_config_validation_rejects_bounds_traversal_query_creds_and_disabled_dlp_regex() {
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.danger_tiers
            .endpoint_minimum_tier
            .insert("/v1/*".into(), 4);
        cfg.audit.retention_days = u32::MAX;
        cfg.logging.retention_days = 0;
        cfg.session_replay.retention_days = 4_000;
        cfg.loop_prevention.behavioral.window_secs = 86_401;
        cfg.anomaly_detection.window_minutes = u64::MAX;
        cfg.audit.log_dir = "/tmp/../escape".into();
        cfg.dashboard.interaction_log = Some("/tmp/../chat.jsonl".into());
        cfg.audit_chain.enabled = true;
        cfg.audit_chain.signing_key_path = "/keys/../bad.pem".into();
        cfg.proxy
            .client_discovery
            .failover_endpoints
            .push(ClientDiscoveryEndpoint {
                base_url: "https://standby.example.test/v1?api_key=leak".into(),
                priority: 1,
                ca_cert_path: None,
                api_key_file: None,
            });
        cfg.judge
            .read_lists
            .host_mut()
            .blocked_prefixes
            .push("  relative/bad  ".into());
        cfg.dlp.enabled = false;
        cfg.dlp.secret_patterns_extras.push("(unclosed".into());
        cfg.route.insert(
            "bad-ref".into(),
            vec![ProviderConfig {
                provider_ref: Some("missing".into()),
                api_key_ref: Some(crate::credentials::SecretReference::Environment {
                    name: "invalid name!".into(),
                }),
                ..ProviderConfig::default()
            }],
        );

        let Err(ConfigError::Validation(errs)) = validate_config(&cfg) else {
            panic!("expected validation errors");
        };
        for needle in [
            "endpoint_minimum_tier",
            "audit.retention_days",
            "logging.retention_days",
            "session_replay.retention_days",
            "behavioral.window_secs",
            "anomaly_detection.window_minutes",
            "audit.log_dir",
            "dashboard.interaction_log",
            "audit_chain.signing_key_path",
            "credential query parameters",
            "blocked_prefixes",
            "dlp.secret_patterns_extras",
            "bad-ref[0].api_key_ref is invalid",
            "bad-ref[0] could not resolve for auth validation",
        ] {
            assert!(
                errs.iter().any(|e| e.contains(needle)),
                "missing expected error containing {needle:?}: {errs:?}"
            );
        }
    }
}
