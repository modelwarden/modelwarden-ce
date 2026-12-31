//! Loopback HTTP/SSE/WebSocket proxy server and Axum router assembly.
//!
//! Wires provider proxy routes (OpenAI Chat/Responses, Anthropic Messages,
//! Gemini), the hook gateway (`/v1/hooks/*`), health probes, and headless
//! operator JSON endpoints with client authentication and DLP middleware.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use mw_core::{
    audit::InMemoryAuditStore,
    config::ModelWardenConfig,
    health_history::HealthHistory,
    kill_switch::KillSwitchState,
    observability::ObservabilityStore,
    observability::error_monitoring::{ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore},
    policy_rules::ServedEndpoint,
    rate_limit::RateLimiter,
};
use serde_json::json;
use tokio::sync::RwLock;

use crate::handlers::admin::{handle_health, handle_list_models};

#[allow(unused_imports)]
use crate::handlers::admin::{
    handle_clear_learned_transports, handle_clear_model_facts, handle_config_write,
    handle_list_failovers, handle_list_learned_thinking_profiles, handle_list_learned_transports,
    handle_list_model_facts, handle_models_dev_import, handle_models_dev_status,
};
use crate::handlers::chat::handle_chat_completion;
use crate::handlers::messages::handle_messages_completion;
use crate::handlers::responses::{handle_responses, handle_responses_websocket};
use crate::judge_concurrency::JudgeConcurrencyLimiter;
use crate::response::runtime_wrapper;
use crate::wrapper_client::WrapperClient;

/// Bounded in-memory mapping from session key -> most recently resolved
/// canonical model route key (`session_id` / `client_session_id`), enabling
/// per-route Judge policies (`route_judge_policies`) to apply identically
/// across `/v1/*` model streams and `/v1/hooks/*` pre-tool hook evaluations.
#[derive(Debug, Default)]
pub struct SessionActiveRouteStore {
    inner: std::sync::RwLock<HashMap<String, (String, u64)>>,
}

impl SessionActiveRouteStore {
    const MAX_ENTRIES: usize = 4_096;
    const TTL_SECS: u64 = 7_200;

    pub fn record(
        &self,
        session_id: &str,
        client_session_key: Option<&str>,
        canonical_route: &str,
        now_unix: u64,
    ) {
        let route = canonical_route.trim();
        if route.is_empty() || route.starts_with('_') {
            return;
        }
        let sid = session_id.trim();
        let ck_trimmed = client_session_key.map(str::trim).filter(|s| !s.is_empty());
        let needed =
            usize::from(!sid.is_empty()) + usize::from(ck_trimmed.is_some_and(|ck| ck != sid));
        if needed == 0 {
            return;
        }
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if map.len() + needed > Self::MAX_ENTRIES {
            map.retain(|_, (_, ts)| now_unix.saturating_sub(*ts) <= Self::TTL_SECS);
            while map.len() + needed > Self::MAX_ENTRIES {
                let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                map.remove(&oldest_key);
            }
        }
        if !sid.is_empty() {
            map.insert(sid.to_string(), (route.to_string(), now_unix));
        }
        if let Some(ck) = ck_trimmed {
            map.insert(ck.to_string(), (route.to_string(), now_unix));
        }
    }

    pub fn get(
        &self,
        client_session_key: Option<&str>,
        session_id: &str,
        now_unix: u64,
    ) -> Option<String> {
        let map = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let check = |key: &str| {
            map.get(key)
                .filter(|(_, ts)| now_unix.saturating_sub(*ts) <= Self::TTL_SECS)
                .map(|(route, _)| route.clone())
        };
        let sid = session_id.trim();
        client_session_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(check)
            .or_else(|| (!sid.is_empty()).then(|| check(sid)).flatten())
    }
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<RwLock<ModelWardenConfig>>,
    /// Last raw preferences successfully admitted by this process. The
    /// effective request config is not a valid source for this snapshot.
    pub(crate) admitted_raw_config: Arc<RwLock<Option<ModelWardenConfig>>>,
    /// Local client discovery file; dormant unless the executable starts it.
    pub client_discovery: crate::client_discovery::ClientDiscovery,
    pub allocations_runtime: crate::allocations_runtime::AllocationsRuntime,
    pub authentication: crate::operator_auth::OperatorAuthState,
    pub(crate) operator_sessions: crate::operator_api::sessions::OperatorSessionStore,
    pub(crate) operator_login_limiter: crate::operator_api::sessions::OperatorLoginRateLimiter,
    pub(crate) operator_interaction_writes: Arc<tokio::sync::Mutex<()>>,
    pub client_key: mw_core::client_credentials::ClientKeyState,
    pub provider_credentials: mw_core::provider_credentials::ProviderCredentialState,
    pub wrapper_credentials: mw_core::wrapper_credentials::WrapperCredentialState,
    pub notification_credentials: mw_core::notification_credentials::NotificationCredentialState,
    pub config_file_path: Option<PathBuf>,
    pub(crate) opencode_go_installation_id: Arc<tokio::sync::OnceCell<Option<String>>>,
    /// What the config-file watcher last applied and refused.
    /// `None` when the watcher is disabled at startup.
    pub config_file_status: Option<crate::config_file_status::SharedConfigFileStatus>,
    pub config_write_lock: crate::config_write_lock::ConfigWriteLock,
    pub alert_store: Arc<std::sync::RwLock<mw_core::observability::AlertStore>>,
    /// The engine template and shared evaluation state every request
    /// pipeline is built from. Engine-changing
    /// publications swap it inside the active config's write section and
    /// advance its generation; hook and owner admissions compare that
    /// generation after their waits and admit again on a change.
    pub(crate) pipeline_templates: crate::pipeline::template::PipelineTemplates,
    /// A hook's end-to-end budget; tests scale it down.
    pub(crate) hook_budget: crate::pipeline::capacity::HookBudget,
    /// The user's messages each hook session sent, so the judge keeps them
    /// after the client's transcript window has moved on.
    pub(crate) hook_user_memory: Arc<crate::hook_gateway::user_memory::UserMemory>,
    /// The owner's per-session Audit and Offline modes (plan
    /// `session-modes.md`), kept beside `client.json`.
    pub session_modes: Arc<mw_core::session_modes::SessionModes>,
    /// The paths each session's allowed calls wrote, for the judge (P1).
    pub(crate) session_files: Arc<crate::session_files::SessionFiles>,
    /// Persistent per-session user-authored `/goal` directives pinned across compaction.
    pub session_goals: Arc<crate::session_goal::SessionGoalStore>,
    pub session_judge_instructions:
        Arc<crate::session_judge_instructions::SessionJudgeInstructionsStore>,
    /// Most recent canonical model route seen per session, bridging `/v1/*`
    /// route Judge policies into `/v1/hooks/tool-call` and `/v1/hooks/stop`.
    pub session_active_route: Arc<SessionActiveRouteStore>,
    /// Proxy-verified per-session execution ledger (files read/edited, tests,
    /// completed-task retirement, ongoing owner stops, and context telemetry).
    pub session_ledger: Arc<mw_core::session_ledger::SessionLedgerStore>,
    /// Cross-harness concurrent file-edit lease store (`file_leases`).
    pub file_leases: Arc<mw_core::file_leases::FileLeaseStore>,
    /// Path-scoped JIT ADR briefing & cold-edit pause session tracker.
    pub adr_tracker: Arc<mw_core::adr_governance::AdrSessionTracker>,
    /// Virtual context (`pi-vctx`) session-scoped private observation store (`#27`).
    pub virtual_context: Arc<crate::virtual_context::VirtualContextStore>,
    pub(crate) repeat_floor: Option<Arc<mw_core::repeat_floor::RepeatFloor>>,
    pub(crate) behavioral: crate::behavioral_runtime::BehavioralState,
    pub(crate) output_leakage: crate::output_leakage::runtime::LeakageState,
    pub(crate) leakage_delivery: crate::output_leakage::delivery::LeakageDelivery,
    pub rate_limiter: Arc<RateLimiter>,
    pub wrapper: Arc<dyn WrapperClient + Send + Sync>,
    pub judge_concurrency: JudgeConcurrencyLimiter,
    pub component_logger: Arc<mw_core::ComponentLogger>,
    pub audit_store: Arc<InMemoryAuditStore>,
    pub health_history: Arc<RwLock<HealthHistory>>,
    pub current_health: Arc<RwLock<HashMap<String, mw_core::health_history::HealthStatus>>>,
    pub kill_switch: Arc<KillSwitchState>,
    pub kill_switch_runtime: Arc<crate::kill_switch_runtime::KillSwitchRuntime>,
    /// Tool-definition prompt-injection inspector, built from
    /// `config.blocklist_patterns` plus the built-in defaults at startup.
    /// Hot-reload of `config.blocklist_patterns` is intentionally not wired
    /// through here (same as the heuristic engine).
    pub tool_def_inspector: Arc<crate::tool_def_inspect::ToolDefInspectorRuntime>,
    /// Compiled patterns selected from each request's effective DLP config.
    /// Pattern changes apply without mixing concurrent request snapshots.
    pub dlp_engine: Arc<crate::dlp_runtime::DlpRuntime>,
    /// Shared hot-reloadable out-of-process server-side extension runner
    /// (`pre_tool_evaluate`, `post_tool_result`, `stop_evaluate`, `audit_sink`).
    pub extension_runner: Arc<crate::extensions::ExtensionRunner>,
    /// Shared HTTP client reused by forwarding, judge calls, and heartbeat.
    pub http_client: reqwest::Client,
    pub observability_store: Arc<RwLock<ObservabilityStore>>,
    pub trace_store: Arc<RwLock<mw_core::observability::trace::TraceStore>>,
    pub session_replay_store: Arc<RwLock<mw_core::observability::SessionReplayStore>>,
    pub error_store: Arc<std::sync::Mutex<ErrorStore>>,
    pub approvals_registry: Arc<mw_core::approvals::DecisionRegistry>,
    pub approvals_runtime: Arc<crate::streaming::ApprovalsRuntime>,
    pub approvals_config_observer: crate::approvals::ApprovalsConfigObserver,
    pub approvals_entitled: Arc<RwLock<bool>>,
    pub total_sessions: Arc<AtomicU64>,
    pub total_panics: Arc<AtomicU64>,
    pub total_blocks: Arc<AtomicU64>,
    pub total_errors: Arc<AtomicU64>,
    pub config_version: Arc<AtomicU64>,
    pub circuit_breaker_trip_count: Arc<AtomicU64>,
    /// Failover-reason records: bounded ring + daily JSONL persistence.
    pub failover_log: Arc<crate::failover_log::FailoverLog>,
    pub notification_dispatcher: Arc<mw_core::notifications::NotificationDispatcher>,
    pub entitled_channels: Arc<std::sync::RwLock<Vec<mw_core::observability::AlertChannel>>>,
    pub route_cache: crate::route::RouteCache,
    pub provider_cache: crate::route::ProviderCache,
    /// Sanitized `alias → route key` map, rebuilt by
    /// `route::on_config_applied` at every config-apply site.
    pub effective_model_aliases: crate::route::EffectiveModelAliases,
    /// Compiled time-window schedule snapshot (crons + timezone parsed once),
    /// rebuilt by `route::on_config_applied` at every config-apply site.
    pub compiled_schedules: crate::route::CompiledSchedulesHandle,
    pub provider_health: crate::route::ProviderHealthStore,
    pub(crate) provider_health_monitor:
        Arc<std::sync::OnceLock<crate::provider_health_runtime::ProviderHealthRuntime>>,
    /// Two-strike quota-strike memory for header-less quota-429 cooldown
    /// escalation. Cleared on restart and on provider
    /// success (wired beside `provider_health.clear_entry`).
    pub quota_strikes: crate::route::QuotaStrikeStore,
    pub key_cooldowns: std::sync::Arc<crate::key_rotation::KeyCooldownStore>,
    /// Ride-through early-abort counter: terminal responses
    /// returned before budget/pass exhaustion because no live survivor was
    /// schedulable — the marquee single-provider quota scenario.
    pub early_abort_count: Arc<AtomicU64>,
    /// Post-terminal response-write failure counter (client-abort evidence,
    /// retry plan §4.6/§9; advisory — mid-ride-through client header-timeout
    /// aborts often produce no write error).
    pub terminal_write_failures: Arc<AtomicU64>,
    pub bypass_ledger: crate::route::ImageBypassLedger,
    /// Credential-scoped private catalogs; never merged into the public model map.
    pub(crate) discovery: Arc<crate::discovery_state::DiscoveryState>,
    pub(crate) dashboard_catalogs: Arc<crate::dashboard_catalog::CatalogStore>,
    pub model_discovered_limits: Arc<
        std::sync::RwLock<std::collections::HashMap<String, mw_core::config::ModelLimitConfig>>,
    >,
    pub route_discovered_limits: Arc<
        std::sync::RwLock<std::collections::HashMap<String, mw_core::config::ModelLimitConfig>>,
    >,
    pub route_provider_discovery_snapshots: Arc<
        std::sync::RwLock<
            std::collections::HashMap<String, Vec<mw_core::types::RouteProviderDiscoverySnapshot>>,
        >,
    >,
    pub session_denial_tracker: Arc<mw_core::SessionDenialTracker>,
    /// Live-reloadable TLS acceptor attached by `main.rs` when `proxy.tls.enabled` is true.
    pub tls_acceptor: Arc<std::sync::RwLock<Option<crate::tls_listener::DynamicTlsAcceptor>>>,
    /// Multi-proxy peer cluster coordination and portable config sync runtime.
    pub peer_cluster: Arc<crate::peer_cluster::PeerClusterRuntime>,
}

impl AppState {
    pub(crate) async fn last_admitted_raw_config(&self) -> Option<ModelWardenConfig> {
        self.admitted_raw_config.read().await.clone()
    }

    pub fn attach_tls_acceptor(&self, acceptor: crate::tls_listener::DynamicTlsAcceptor) {
        *self.tls_acceptor.write().unwrap_or_else(|e| e.into_inner()) = Some(acceptor);
    }

    pub fn tls_acceptor_handle(&self) -> Option<crate::tls_listener::DynamicTlsAcceptor> {
        self.tls_acceptor
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Return the current live-configured provider HTTP client so live reloads
    /// of `proxy.tls.post_quantum_key_exchange` and `proxy.egress_proxy` apply
    /// immediately on the next request without restarting the proxy.
    pub fn live_provider_http_client(&self, connect_timeout_secs: u64) -> reqwest::Client {
        crate::forward::provider_http_client(Some(Duration::from_secs(connect_timeout_secs)))
    }
}

async fn model_discovery_config_snapshot(
    config: &Arc<RwLock<ModelWardenConfig>>,
    credentials: &mw_core::provider_credentials::ProviderCredentialState,
) -> (
    ModelWardenConfig,
    Arc<mw_core::provider_credentials::PreparedProviderCredentials>,
    u64,
) {
    let cfg = config.read().await;
    let interval = cfg.proxy.model_discovery_interval_secs.max(10);
    (cfg.clone(), credentials.snapshot(), interval)
}

/// The runtime attachments of every pipeline built from a template: what
/// startup attaches, so an engine rebuild after a config write carries over
/// every runtime attachment (I1).
pub(crate) fn pipeline_template_parts(
    state: &AppState,
) -> crate::pipeline::template::TemplateParts {
    crate::pipeline::template::TemplateParts {
        judge_concurrency: Some(state.judge_concurrency.clone()),
        audit_store: Some(state.audit_store.clone()),
        http_client: None,
        observability_store: Some(state.observability_store.clone()),
        trace_store: Some(state.trace_store.clone()),
        error_store: Some(state.error_store.clone()),
        kill_switch: Some(state.kill_switch.clone()),
        session_files: Some(state.session_files.clone()),
        session_goals: Some(state.session_goals.clone()),
        session_judge_instructions: Some(state.session_judge_instructions.clone()),
        session_ledger: Some(state.session_ledger.clone()),
        file_leases: Some(state.file_leases.clone()),
        repeat_floor: state.repeat_floor.clone(),
        extension_runner: Some(state.extension_runner.clone()),
        peer_cluster: Some(state.peer_cluster.clone()),
    }
}

#[cfg(test)]
pub(crate) fn install_repeat_floor_for_test(
    state: &mut AppState,
) -> Arc<mw_core::repeat_floor::RepeatFloor> {
    let floor = Arc::new(mw_core::repeat_floor::RepeatFloor::default());
    state.approvals_runtime.registry.set_observer(floor.clone());
    state.repeat_floor = Some(floor.clone());
    let config = state
        .config
        .try_read()
        .map(|config| config.clone())
        .expect("the test config is free");
    crate::config_application::replace_pipeline_for_config(state, &config);
    floor
}

fn apply_discovery_run(
    store: &mut std::collections::HashMap<String, mw_core::config::ModelLimitConfig>,
    run: crate::model_discovery::DiscoveryRun,
) {
    for route in &run.refreshed_routes {
        store.remove(route.as_str());
    }
    store.extend(run.limits);
}

/// Clear the discovery stores without re-seeding.
///
/// Test-only since the cold-start advertisement contract landed: production
/// mutation paths (startup, `config_applied`, admin config write, license
/// mutations) must use [`reset_discovery_stores`] so `/v1/models` never
/// serves capability-less entries for declared routes.
#[cfg(test)]
pub(crate) fn clear_discovery_stores(
    model_discovered_limits: &std::sync::RwLock<
        std::collections::HashMap<String, mw_core::config::ModelLimitConfig>,
    >,
    route_discovered_limits: &std::sync::RwLock<
        std::collections::HashMap<String, mw_core::config::ModelLimitConfig>,
    >,
    route_provider_discovery_snapshots: &std::sync::RwLock<
        std::collections::HashMap<String, Vec<mw_core::types::RouteProviderDiscoverySnapshot>>,
    >,
) {
    model_discovered_limits
        .write()
        .unwrap_or_else(|error| error.into_inner())
        .clear();
    route_discovered_limits
        .write()
        .unwrap_or_else(|error| error.into_inner())
        .clear();
    route_provider_discovery_snapshots
        .write()
        .unwrap_or_else(|error| error.into_inner())
        .clear();
}

/// Reset the discovery stores and immediately re-seed `route_discovered_limits`
/// from the operator's config declarations.
///
/// The cold-start advertisement contract: `/v1/models` must never serve a
/// capability-less entry for a route whose operator declared capabilities —
/// not at startup, not after a config write, not while the first discovery
/// cycle is still in flight. Without re-seeding, a client session started
/// inside the pre-discovery window caches capability-less models for its
/// whole lifetime (observed live 2026-08-27).
///
/// `config_snapshot` is the config the caller has already resolved for the
/// mutation it is performing — the policy-effective config on derived paths,
/// the raw candidate when policy derivation failed. It is passed by
/// parameter on purpose: an internal config-lock read would seed from the
/// wrong snapshot at the admin clear site (engine rebuilds from
/// `effective_candidate` while the live handle still holds the raw
/// candidate) and leak entitlement-gated fields into advertisement. The
/// function acquires no config lock; per-store writes are atomic swaps so a
/// concurrent `publish_discovery_run_if_current` (config read guard +
/// fingerprint check) can never observe a half-cleared store.
///
/// `model_discovered_limits` stays empty (the legacy public metadata
/// projection); `route_discovered_limits` and the snapshots are seeded from
/// the operator declarations and, when `proxy.persist_discovered_facts` is on,
/// from the remembered provider reports (a live probe replaces them later).
pub(crate) fn reset_discovery_stores(
    config_snapshot: &ModelWardenConfig,
    model_discovered_limits: &std::sync::RwLock<
        std::collections::HashMap<String, mw_core::config::ModelLimitConfig>,
    >,
    route_discovered_limits: &std::sync::RwLock<
        std::collections::HashMap<String, mw_core::config::ModelLimitConfig>,
    >,
    route_provider_discovery_snapshots: &std::sync::RwLock<
        std::collections::HashMap<String, Vec<mw_core::types::RouteProviderDiscoverySnapshot>>,
    >,
) {
    let mut seeds = crate::model_discovery::seed_limits_from_declarations(config_snapshot);
    let mut persisted_snapshots = std::collections::HashMap::new();
    if config_snapshot.proxy.persist_discovered_facts {
        let facts = mw_core::model_facts::global_model_facts_store().fresh_facts(
            config_snapshot.proxy.learned_thinking_max_age_days,
            mw_core::thinking_learned::now_secs(),
        );
        let persisted = crate::model_discovery::persisted_discovery_seed(config_snapshot, &facts);
        seeds.extend(persisted.limits);
        persisted_snapshots = persisted.snapshots;
    }
    model_discovered_limits
        .write()
        .unwrap_or_else(|error| error.into_inner())
        .clear();
    {
        let mut route_store = route_discovered_limits
            .write()
            .unwrap_or_else(|error| error.into_inner());
        route_store.clear();
        route_store.extend(seeds);
    }
    let mut snapshots = route_provider_discovery_snapshots
        .write()
        .unwrap_or_else(|error| error.into_inner());
    snapshots.clear();
    snapshots.extend(persisted_snapshots);
}

/// Type of the optional test hook invoked after `publish_discovery_run_if_current`
/// acquires the config read guard but before store publication.
///
/// In production this is `None` — zero overhead.  In tests, the hook lets the
/// caller observe that the read guard is held and block publication until an
/// explicit release, enabling deterministic race-condition proofs.
#[cfg(test)]
pub(crate) type DiscoveryPublishHook =
    Arc<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

/// Exercise the shared discovery publication path with an optional barrier
/// after the active config read guard has been acquired.
#[cfg(test)]
async fn publish_discovery_run_if_current(
    config: &Arc<RwLock<ModelWardenConfig>>,
    credentials: &mw_core::provider_credentials::ProviderCredentialState,
    discovery: &crate::discovery_state::DiscoveryState,
    run: crate::model_discovery::CredentialedDiscoveryRun,
    hook: Option<&DiscoveryPublishHook>,
) {
    publish_admitted_discovery_run(config, credentials, discovery, run, hook).await;
}

/// Publish while the active config, prepared credential generation and
/// OAuth generations remain current. Hold config read through synchronous
/// publication. The OAuth coordinator try-locks precede the discovery store
/// locks, so a busy OAuth coordinator refuses publication without a wait.
async fn publish_admitted_discovery_run(
    config: &Arc<RwLock<ModelWardenConfig>>,
    credentials: &mw_core::provider_credentials::ProviderCredentialState,
    discovery: &crate::discovery_state::DiscoveryState,
    run: crate::model_discovery::CredentialedDiscoveryRun,
    #[cfg(test)] hook: Option<&DiscoveryPublishHook>,
) {
    let guard = config.read().await;
    let current_generation = credentials.snapshot();

    // Test-only: if a hook is provided, invoke it after the read guard is
    // acquired but before store publication.  The hook may signal/wait to
    // coordinate with a concurrent writer, proving the guard is held.
    #[cfg(test)]
    if let Some(hook) = hook {
        hook().await;
    }

    if !Arc::ptr_eq(&current_generation, &run.generation) {
        return;
    }
    let Some(_oauth_guards) = run.lock_oauth_generations() else {
        return;
    };
    discovery.publish(&guard, run);
    drop(guard);
}

pub(crate) fn apply_discovery_run_if_current(
    config: &ModelWardenConfig,
    limits: &mut std::collections::HashMap<String, mw_core::config::ModelLimitConfig>,
    snapshots: &mut std::collections::HashMap<
        String,
        Vec<mw_core::types::RouteProviderDiscoverySnapshot>,
    >,
    run: crate::model_discovery::DiscoveryRun,
) -> bool {
    if run.fingerprint != crate::model_discovery::discovery_identity_fingerprint(config) {
        return false;
    }
    let snapshot_rows = run.snapshots;
    apply_discovery_run(
        limits,
        crate::model_discovery::DiscoveryRun {
            snapshots: std::collections::HashMap::new(),
            ..run
        },
    );
    *snapshots = snapshot_rows;
    true
}

pub struct RouterBuildResult {
    /// Shared proxy state the router was built from; embedders use it to
    /// start runtime loops (config watcher) against the same stores the
    /// live routes serve.
    pub state: AppState,
    /// Dormant until the executable (or embedder) initializes saved allocations.
    pub allocations_runtime: crate::allocations_runtime::AllocationsRuntime,
    pub leakage_delivery: crate::output_leakage::delivery::LeakageDelivery,
    pub logging: mw_core::logging_runtime::LoggingState,
    /// False means the router rejects every admin credential. The executable
    /// treats this as a startup failure before binding its listener.
    pub operator_auth_ready: bool,
    pub client_key_ready: bool,
    pub wrapper_credentials_ready: bool,
    pub router: Router,
    pub kill_switch: Arc<KillSwitchState>,
    pub kill_switch_runtime: Arc<crate::kill_switch_runtime::KillSwitchRuntime>,
    pub audit_store: Arc<InMemoryAuditStore>,
    pub config: Arc<RwLock<ModelWardenConfig>>,
    pub provider_health: crate::route::ProviderHealthStore,
    /// Capture under `config`'s read lock to pair sources with saved metadata.
    pub provider_credentials: mw_core::provider_credentials::ProviderCredentialState,
    pub wrapper_credentials: mw_core::wrapper_credentials::WrapperCredentialState,
    pub notification_credentials: mw_core::notification_credentials::NotificationCredentialState,
    /// Process panic count, shared with the hook installed once by main.
    pub total_panics: Arc<AtomicU64>,
    /// Shared diagnostic/runtime stores for embedders and deterministic
    /// verification of the events served by the operator API.
    pub alert_store: Arc<std::sync::RwLock<mw_core::observability::AlertStore>>,
    pub observability_store: Arc<RwLock<ObservabilityStore>>,
    pub trace_store: Arc<RwLock<mw_core::observability::trace::TraceStore>>,
    pub session_replay_store: Arc<RwLock<mw_core::observability::SessionReplayStore>>,
    pub approvals_registry: Arc<mw_core::approvals::DecisionRegistry>,
    pub extension_runner: Arc<crate::extensions::ExtensionRunner>,
    pub session_ledger: Arc<mw_core::session_ledger::SessionLedgerStore>,
    pub file_leases: Arc<mw_core::file_leases::FileLeaseStore>,
    pub error_store: Arc<std::sync::Mutex<ErrorStore>>,
    pub failover_log: Arc<crate::failover_log::FailoverLog>,
    pub early_abort_count: Arc<AtomicU64>,
    /// Withdraws the client discovery file when the executable's build drops.
    pub client_discovery: crate::client_discovery::ClientDiscoveryGuard,
}

impl RouterBuildResult {
    /// Bind the read-only admin probe exemption to the socket owned by this
    /// runtime. The executable calls it before any request can be served.
    pub fn bind_admin_probe_listener(
        &self,
        address: std::net::SocketAddr,
        tls: bool,
    ) -> std::io::Result<()> {
        self.state
            .pipeline_templates
            .bind_admin_probe_listener(address, tls)
    }

    /// Start the services that require an actually bound HTTP listener.
    /// The executable calls this after TCP bind and TLS preparation, before
    /// serving. Pipeline-only fixtures may still use the binding method.
    pub async fn start_bound_listener(
        &self,
        address: std::net::SocketAddr,
        tls: bool,
    ) -> std::io::Result<()> {
        self.bind_admin_probe_listener(address, tls)?;

        if let Some(config_path) = self.state.config_file_path.as_deref() {
            let id = self
                .state
                .opencode_go_installation_id
                .get_or_init(|| async {
                    crate::handlers::load_or_create_opencode_go_id(config_path)
                        .await
                        .or_else(|| Some(uuid::Uuid::new_v4().hyphenated().to_string()))
                })
                .await
                .as_deref();
            if let Some(id) = id {
                crate::judge_subscription::seed_installation_id(id);
            }
        }

        if self.operator_auth_ready
            && self.client_key_ready
            && let Some(config_path) = self.state.config_file_path.as_deref()
        {
            // The startup watcher may already be active. Read the effective
            // configuration instead of skipping this one-shot activation if
            // that watcher holds the lock momentarily.
            let config = self.state.config.read().await;
            self.state
                .client_discovery
                .start_on_listener(config_path, &config, address, tls);
            if let Some(instance) = self.state.client_discovery.instance()
                && let Err(error) = self.state.session_modes.set_instance(instance)
            {
                tracing::warn!(%error, "could not publish session-modes instance policy");
            }
        }

        self.state.component_logger.log_event(
            "proxy.startup",
            &json!({
                "version": env!("CARGO_PKG_VERSION"),
                "mode": "proxy",
                "listening": address.to_string(),
            }),
        );
        Ok(())
    }
}

/// Count body-write failures on terminal (503) responses as client-abort
/// evidence. Only 503 envelopes are wrapped — they are
/// always small buffered JSON bodies from the proxy's own error builders
/// (upstream error statuses are converted to failover attempts and never
/// relayed), so the stream round-trip is safe. Advisory metric: mid-
/// ride-through client header-timeout aborts often produce no write error.
async fn track_terminal_write_failures_mw(
    State(counter): State<Arc<AtomicU64>>,
    request: Request,
    next: Next,
) -> Response {
    use futures::StreamExt;
    let response = next.run(request).await;
    if response.status() != StatusCode::SERVICE_UNAVAILABLE {
        return response;
    }
    let (parts, body) = response.into_parts();
    let stream = body.into_data_stream().map(move |item| {
        if item.is_err() {
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        item
    });
    Response::from_parts(parts, axum::body::Body::from_stream(stream))
}

pub fn build_router(config: Arc<RwLock<ModelWardenConfig>>) -> Router {
    build_router_with_options(
        config,
        None,
        Arc::new(InMemoryAuditStore::new(10_000)),
        None,
    )
    .router
}

/// Return the full build result without installing client discovery.
#[cfg(test)]
pub(crate) fn build_router_with_result(
    config: Arc<RwLock<ModelWardenConfig>>,
) -> RouterBuildResult {
    build_router_with_options(
        config,
        None,
        Arc::new(InMemoryAuditStore::new(10_000)),
        None,
    )
}

pub fn build_router_with_audit_store(
    config: Arc<RwLock<ModelWardenConfig>>,
    audit_store: Arc<InMemoryAuditStore>,
) -> Router {
    build_router_with_options(config, None, audit_store, None).router
}

pub fn build_router_with_config_path(
    config: Arc<RwLock<ModelWardenConfig>>,
    config_file_path: PathBuf,
) -> Router {
    build_router_with_config_path_and_kill_switch(config, config_file_path).router
}

pub fn build_router_with_config_path_and_kill_switch(
    config: Arc<RwLock<ModelWardenConfig>>,
    config_file_path: PathBuf,
) -> RouterBuildResult {
    build_router_with_config_path_inner(config, config_file_path, None)
}

fn build_router_with_config_path_inner(
    config: Arc<RwLock<ModelWardenConfig>>,
    config_file_path: PathBuf,
    selected_listener_host: Option<&str>,
) -> RouterBuildResult {
    let result = build_router_inner(
        config,
        Some(config_file_path),
        Arc::new(InMemoryAuditStore::new(10_000)),
        selected_listener_host,
    );
    tokio::spawn(result.kill_switch_runtime.clone().run());
    result
}

/// Supply the actual selected host even when it differs from saved preferences.
/// Call start_bound_listener with the bound socket and TLS mode before serving.
pub fn build_router_with_config_path_and_listener(
    config: Arc<RwLock<ModelWardenConfig>>,
    config_file_path: PathBuf,
    listen_host: &str,
) -> RouterBuildResult {
    build_router_with_config_path_inner(config, config_file_path, Some(listen_host))
}

/// H685-03: attach `X-Content-Type-Options: nosniff` on `/v1/*` proxy API
/// responses (which share an origin with `/admin/*`) without altering
/// upstream `Content-Type` (`text/event-stream`, `application/json`, etc.).
async fn attach_proxy_nosniff_header(mut response: Response) -> Response {
    response
        .headers_mut()
        .entry(axum::http::header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| axum::http::HeaderValue::from_static("nosniff"));
    response
}

/// R19-L-1 / H271-02: authenticate HTTP POST requests to `/v1/chat/completions`,
/// `/v1/messages`, `/v1/messages/count_tokens`, and `/v1/responses` (and check
/// the kill switch) before handler `Bytes` extractors buffer up to 10 MiB,
/// reading `(config, client_key)` lock-free of `config_write_lock`.
async fn require_model_route_auth(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    if request.method() != axum::http::Method::POST {
        return next.run(request).await;
    }
    let path = request.uri().path();
    let (protocol, uses_model_client_key) = match path {
        "/v1/messages" | "/v1/messages/count_tokens" => {
            (crate::protocol_bridge::WireProtocol::Messages, true)
        }
        "/v1/responses" => (crate::protocol_bridge::WireProtocol::Responses, false),
        _ => (crate::protocol_bridge::WireProtocol::ChatCompletions, false),
    };
    if state.kill_switch.is_active().await {
        return crate::response::kill_switch_response(protocol);
    }
    let config = state.config.read().await;
    let client_key = state.client_key.snapshot();
    let authorized = if uses_model_client_key {
        crate::auth::validate_model_client_key(request.headers(), &config, &client_key)
    } else {
        crate::auth::validate_api_key(request.headers(), &config, &client_key)
    };
    drop(config);
    if !authorized {
        return axum::response::IntoResponse::into_response((
            axum::http::StatusCode::UNAUTHORIZED,
            "Invalid API key",
        ));
    }
    crate::input_budget::forward(request, next).await
}

/// Authenticate hook POST requests before Axum's `Bytes` extractor buffers any
/// body bytes. The same byte budget applies to fixed and chunked inputs.
async fn require_hook_route_auth(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    if request.method() != axum::http::Method::POST {
        return next.run(request).await;
    }
    if let Some(resp) = crate::hook_gateway::preflight_hook_route_auth(
        &state,
        request.uri().path(),
        request.headers(),
    )
    .await
    {
        return resp;
    }
    crate::input_budget::forward(request, next).await
}

pub(crate) fn build_router_with_options(
    config: Arc<RwLock<ModelWardenConfig>>,
    config_file_path: Option<PathBuf>,
    audit_store: Arc<InMemoryAuditStore>,
    _integration_http: Option<()>,
) -> RouterBuildResult {
    build_router_inner(config, config_file_path, audit_store, None)
}

fn build_router_inner(
    config: Arc<RwLock<ModelWardenConfig>>,
    config_file_path: Option<PathBuf>,
    audit_store: Arc<InMemoryAuditStore>,
    selected_listener_host: Option<&str>,
) -> RouterBuildResult {
    let admitted_raw = project_initial_free_config(&config);
    let operator_listener_host = selected_listener_host
        .map(str::to_owned)
        .or_else(|| admitted_raw.as_ref().map(|view| view.proxy.host.clone()))
        .unwrap_or_default();
    let startup_seeded = admitted_raw.is_some();

    let error_store = Arc::new(std::sync::Mutex::new({
        let mut store = ErrorStore::new();
        if let Ok(config) = config.try_read() {
            store.set_redact_keys(config.redact_keys.clone());
        }
        store
    }));
    crate::error_capture::bind_request_stacks(&error_store);
    let logging_config = config.try_read().ok().map(|config| config.clone());
    let component_logger = Arc::new(
        logging_config
            .as_ref()
            .map(mw_core::ComponentLogger::from_config)
            .unwrap_or_else(mw_core::ComponentLogger::unavailable),
    );
    component_logger.attach_error_store(&error_store);
    // An audit chain the configured key cannot sign is visible at once, not
    // only at the first audit event.
    if let Ok(cfg) = config.try_read() {
        let mut store = error_store
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        crate::audit_runtime::record_startup_audit_chain_key_conflicts(&cfg, &mut store);
    }
    let health_history = Arc::new(RwLock::new(HealthHistory::new()));
    let observability_store = Arc::new(RwLock::new(ObservabilityStore::new()));
    let trace_store = Arc::new(RwLock::new({
        let mut store = mw_core::observability::trace::TraceStore::new();
        if let Ok(cfg) = config.try_read() {
            store.set_redact_keys(cfg.redact_keys.clone());
        }
        store
    }));
    let session_replay_store = Arc::new(RwLock::new(
        mw_core::observability::SessionReplayStore::new(),
    ));
    let current_health = Arc::new(RwLock::new(HashMap::new()));
    let kill_switch_config = config
        .try_read()
        .map(|config| config.kill_switch.clone())
        .unwrap_or_default();
    let kill_switch = Arc::new(KillSwitchState::new(&kill_switch_config));
    let kill_switch_runtime = Arc::new(crate::kill_switch_runtime::KillSwitchRuntime::new(
        kill_switch.clone(),
    ));
    let dlp_engine = Arc::new(
        config
            .try_read()
            .map(|cfg| crate::dlp_runtime::DlpRuntime::new(&cfg.dlp))
            .unwrap_or_else(|_| {
                crate::dlp_runtime::DlpRuntime::new(&mw_core::config::DlpConfig::default())
            }),
    );
    let extension_runner = {
        let initial_cfg = config
            .try_read()
            .map(|cfg| cfg.clone())
            .unwrap_or_else(|_| ModelWardenConfig::default_valid());
        crate::extensions::ExtensionRunner::new(
            &initial_cfg,
            dlp_engine.clone(),
            Some(error_store.clone()),
        )
    };
    let approvals_registry = build_approvals_registry(
        &audit_store,
        &config,
        Some(&error_store),
        component_logger.logging_state(),
        Some(extension_runner.clone()),
        true,
    );
    extension_runner.attach_approval_health_observer(approvals_registry.clone());
    let approvals_runtime = Arc::new(crate::streaming::ApprovalsRuntime {
        registry: approvals_registry.clone(),
    });
    let approvals_entitled = Arc::new(RwLock::new(true));
    let initial_approvals = config
        .try_read()
        .map(|cfg| crate::approvals::approvals_snapshot(&cfg))
        .unwrap_or_else(|_| mw_core::config::ApprovalsConfig::default_off());
    let approvals_config_observer = if tokio::runtime::Handle::try_current().is_ok() {
        crate::approvals::spawn_sweep_watchers(
            approvals_registry.clone(),
            kill_switch.clone(),
            config.clone(),
            initial_approvals,
        )
    } else {
        crate::approvals::ApprovalsConfigObserver::new(
            approvals_registry.clone(),
            initial_approvals,
        )
    };

    let alert_store = Arc::new(std::sync::RwLock::new(
        mw_core::observability::AlertStore::new(),
    ));
    {
        let mut store = alert_store
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if let Ok(cfg) = config.try_read() {
            store.apply_config_rules(&cfg.alerting.rules);
        }
    }

    let total_panics_counter = Arc::new(AtomicU64::new(0));
    let config_version = Arc::new(AtomicU64::new(0));
    let circuit_breaker_trip_count = Arc::new(AtomicU64::new(0));
    let entitled_channels = Arc::new(std::sync::RwLock::new(vec![
        mw_core::observability::AlertChannel::Email,
        mw_core::observability::AlertChannel::Webhook,
    ]));

    let tool_def_inspector = Arc::new(
        config
            .try_read()
            .map(|cfg| {
                crate::tool_def_inspect::ToolDefInspectorRuntime::new(&cfg.blocklist_patterns)
            })
            .unwrap_or_else(|_| crate::tool_def_inspect::ToolDefInspectorRuntime::new(&[])),
    );

    let connect_timeout_secs = config
        .try_read()
        .map(|config| {
            mw_core::egress::reconfigure_global(
                config.proxy.tls.post_quantum_key_exchange,
                config.proxy.egress_proxy.clone(),
            );
            config.upstream_timeouts.connect_timeout_secs
        })
        .unwrap_or_else(|_| mw_core::config::UpstreamTimeoutConfig::default().connect_timeout_secs);
    // Provider keys ride on this client: same-origin redirects only.
    let http_client = crate::forward::provider_http_client(Some(std::time::Duration::from_secs(
        connect_timeout_secs,
    )));

    let judge_concurrency = JudgeConcurrencyLimiter::new(1);

    let failover_log = Arc::new(crate::failover_log::FailoverLog::new(PathBuf::from(
        &config
            .try_read()
            .map(|c| c.audit.log_dir.clone())
            .unwrap_or_else(|_| ".modelwarden/logs".to_string()),
    )));

    if let Some(path) = config_file_path.as_deref() {
        mw_core::tool_supply_chain::set_active_config_file_path(Some(path.to_path_buf()));
        match config.try_read() {
            Ok(loaded) => {
                let (pinned, outcome) = crate::client_discovery::pin_at_startup(&loaded, path);
                let configured = crate::client_discovery::configured_discovery_path(&loaded, path);
                crate::credential_runtime::report_discovery_pin(
                    &error_store,
                    outcome,
                    &pinned,
                    &configured,
                    &crate::client_discovery::default_discovery_path(path),
                );
            }
            Err(_) => tracing::warn!(
                "discovery pin skipped: configuration is busy at startup; the last pin is used"
            ),
        }
    }
    let credentials = crate::credential_runtime::initialize_credentials(
        &config,
        config_file_path.as_deref(),
        &error_store,
    );
    crate::credential_runtime::mirror_into_running(&config, &credentials);
    let operator_auth_ready = startup_seeded && credentials.dashboard_ready;
    let client_key_ready = startup_seeded && credentials.client_key_ready;
    let wrapper_credentials_ready = credentials.wrapper_ready;
    let notification_dispatcher = Arc::new(
        config
            .try_read()
            .map(|cfg| {
                crate::notifications::build_dispatcher_with_credentials_and_policy_and_redact(
                    &cfg.alerting.notification_channels,
                    &credentials.notification_credentials.snapshot(),
                    &mw_core::egress_policy::EgressPolicy::from_config(&cfg),
                    &cfg.redact_keys,
                )
            })
            .unwrap_or_else(|_| mw_core::notifications::NotificationDispatcher::empty()),
    );
    let discovery = Arc::new(crate::discovery_state::DiscoveryState::default());
    let output_leakage = config
        .try_read()
        .map(|config| crate::output_leakage::runtime::LeakageState::new(&config))
        .unwrap_or_default();
    let behavioral = config
        .try_read()
        .map(|config| crate::behavioral_runtime::BehavioralState::new(&config))
        .unwrap_or_default();
    let leakage_delivery =
        crate::output_leakage::delivery::LeakageDelivery::new(error_store.clone());
    let session_files = Arc::new(crate::session_files::SessionFiles::default());
    let session_ledger = Arc::new(mw_core::session_ledger::SessionLedgerStore::new());
    let file_leases = Arc::new(mw_core::file_leases::FileLeaseStore::new());
    let peer_cluster = Arc::new(crate::peer_cluster::PeerClusterRuntime::new(
        config_file_path.clone(),
    ));
    let session_goals = Arc::new(
        config_file_path
            .as_deref()
            .and_then(|path| {
                let cfg = config.try_read().ok()?;
                crate::client_discovery::discovery_path(&cfg, path)
                    .parent()
                    .map(crate::session_goal::SessionGoalStore::open)
            })
            .unwrap_or_default(),
    );
    let session_judge_instructions = Arc::new(
        config_file_path
            .as_deref()
            .and_then(|path| {
                let cfg = config.try_read().ok()?;
                crate::client_discovery::discovery_path(&cfg, path)
                    .parent()
                    .map(crate::session_judge_instructions::SessionJudgeInstructionsStore::open)
            })
            .unwrap_or_default(),
    );
    {
        let weak_config = Arc::downgrade(&config);
        let weak_peer_cluster = Arc::downgrade(&peer_cluster);
        session_goals.set_on_change(Arc::new(move |mutation| {
            if let (Some(cfg_lock), Some(peer_rt)) =
                (weak_config.upgrade(), weak_peer_cluster.upgrade())
            {
                let event = match mutation {
                    crate::session_goal::GoalMutation::Upsert {
                        scope,
                        goal_text,
                        now_secs,
                    } => crate::peer_cluster::PeerSessionEvent::GoalUpsert {
                        scope,
                        goal_text,
                        now_secs,
                    },
                    crate::session_goal::GoalMutation::Clear { scope } => {
                        crate::peer_cluster::PeerSessionEvent::GoalClear { scope }
                    }
                };
                peer_rt.broadcast_session_event_from_config_lock(cfg_lock, event);
            }
        }));
    }
    let repeat_floor: Option<Arc<mw_core::repeat_floor::RepeatFloor>> = None;
    // The engine template every request pipeline is built from.
    let pipeline_templates = crate::pipeline::template::PipelineTemplates::new(
        crate::pipeline::template::PipelineTemplate::from_config(
            &config
                .try_read()
                .map(|cfg| cfg.clone())
                .unwrap_or_else(|_| ModelWardenConfig::default_valid()),
            crate::pipeline::template::TemplateParts {
                judge_concurrency: Some(judge_concurrency.clone()),
                audit_store: Some(audit_store.clone()),
                http_client: None,
                observability_store: Some(observability_store.clone()),
                trace_store: Some(trace_store.clone()),
                error_store: Some(error_store.clone()),
                kill_switch: Some(kill_switch.clone()),
                session_files: Some(session_files.clone()),
                session_goals: Some(session_goals.clone()),
                session_judge_instructions: Some(session_judge_instructions.clone()),
                session_ledger: Some(session_ledger.clone()),
                file_leases: Some(file_leases.clone()),
                repeat_floor: repeat_floor.clone(),
                extension_runner: Some(extension_runner.clone()),
                peer_cluster: Some(peer_cluster.clone()),
            },
            Arc::default(),
            0,
        ),
    );
    let mut note_folder_registered = false;
    if let Some(path) = config_file_path.as_deref()
        && let Ok(config) = config.try_read()
    {
        #[cfg(test)]
        let _sp_read = crate::config_application::TEST_GLOBAL_SP_LOCK
            .read()
            .unwrap_or_else(|error| error.into_inner());
        let bootstrap =
            crate::config_application::init_self_protection_and_protected_files(&config, path);
        note_folder_registered = bootstrap.note_folder_registered;
        if let Some(detail) = bootstrap.anchor_outcome.error_message() {
            tracing::error!(
                status = ?bootstrap.anchor_outcome.record.status,
                %detail,
                "Self-protection anchor integrity fault detected at startup"
            );
        }
    }
    // The session-mode ledger and the judge's user memory sit beside
    // `client.json`, where the plugins look. Without a configuration file
    // (tests) both are in memory only.
    let install_dir = config_file_path.as_deref().and_then(|path| {
        let config = config.try_read().ok()?;
        crate::client_discovery::discovery_path(&config, path)
            .parent()
            .map(std::path::Path::to_path_buf)
    });
    if let Some(dir) = install_dir.as_deref()
        && let Err(error) = approvals_runtime.registry.enable_persistence(dir)
    {
        tracing::warn!(%error, "approvals persistence unavailable; continuing in-memory");
    }
    let session_modes = Arc::new(
        install_dir
            .as_deref()
            .map(|dir| {
                mw_core::session_modes::SessionModes::open(
                    dir,
                    true,
                    u64::try_from(crate::response::current_unix_time()).unwrap_or(0),
                )
            })
            .unwrap_or_default(),
    );
    session_modes.set_protected_folder_registered(note_folder_registered);
    let hook_user_memory = Arc::new(
        install_dir
            .as_deref()
            .map(crate::hook_gateway::user_memory::UserMemory::open)
            .unwrap_or_default(),
    );
    let wrapper_snapshot = credentials.wrapper_credentials.snapshot();
    let state = AppState {
        client_discovery: crate::client_discovery::ClientDiscovery::default(),
        allocations_runtime: crate::allocations_runtime::AllocationsRuntime::new(
            config_file_path.clone(),
            error_store.clone(),
        ),
        leakage_delivery: leakage_delivery.clone(),
        behavioral: behavioral.clone(),
        output_leakage,
        authentication: credentials.dashboard_auth,
        operator_sessions: crate::operator_api::sessions::OperatorSessionStore::default(),
        operator_login_limiter: crate::operator_api::sessions::OperatorLoginRateLimiter::default(),
        operator_interaction_writes: Arc::new(tokio::sync::Mutex::new(())),
        client_key: credentials.client_key,
        provider_credentials: credentials.provider_credentials,
        wrapper_credentials: credentials.wrapper_credentials,
        notification_credentials: credentials.notification_credentials,
        alert_store: alert_store.clone(),
        wrapper: free_runtime_wrapper(&config, &wrapper_snapshot),
        pipeline_templates,
        config_file_path,
        opencode_go_installation_id: Arc::new(tokio::sync::OnceCell::new()),
        // The watcher publishes into this; without a watcher there is no status
        // to report, which the GETs answer as an unknown apply state.
        config_file_status: config
            .try_read()
            .ok()
            .is_some_and(|config| config.config_watch.enabled)
            .then(|| {
                std::sync::Arc::new(std::sync::Mutex::new(
                    crate::config_file_status::ConfigFileStatus::new(),
                ))
            }),
        config_write_lock: crate::config_write_lock::ConfigWriteLock::new(),
        hook_budget: Default::default(),
        hook_user_memory,
        session_modes,
        session_files,
        session_goals,
        session_judge_instructions,
        session_active_route: Arc::new(SessionActiveRouteStore::default()),
        session_ledger: session_ledger.clone(),
        file_leases: file_leases.clone(),
        adr_tracker: Arc::new(mw_core::adr_governance::AdrSessionTracker::new()),
        virtual_context: Arc::new(crate::virtual_context::VirtualContextStore::new_lazy(
            install_dir
                .as_deref()
                .map(|dir| dir.join("virtual-context"))
                .unwrap_or_else(|| {
                    std::env::temp_dir().join(format!("mw-virtual-context-{}", std::process::id()))
                }),
        )),
        repeat_floor,
        rate_limiter: Arc::new(RateLimiter::new()),
        judge_concurrency,
        component_logger: component_logger.clone(),
        audit_store: audit_store.clone(),
        health_history: health_history.clone(),
        current_health: current_health.clone(),
        observability_store: observability_store.clone(),
        trace_store: trace_store.clone(),
        session_replay_store: session_replay_store.clone(),
        error_store: error_store.clone(),
        approvals_registry: approvals_registry.clone(),
        approvals_runtime: approvals_runtime.clone(),
        approvals_config_observer,
        approvals_entitled: approvals_entitled.clone(),
        failover_log: failover_log.clone(),
        total_sessions: Arc::new(AtomicU64::new(0)),
        total_panics: total_panics_counter.clone(),
        total_blocks: Arc::new(AtomicU64::new(0)),
        total_errors: Arc::new(AtomicU64::new(0)),
        kill_switch: kill_switch.clone(),
        kill_switch_runtime: kill_switch_runtime.clone(),
        tool_def_inspector: tool_def_inspector.clone(),
        dlp_engine: dlp_engine.clone(),
        extension_runner: extension_runner.clone(),
        http_client: http_client.clone(),
        config: config.clone(),
        admitted_raw_config: Arc::new(RwLock::new(admitted_raw)),
        config_version: config_version.clone(),
        circuit_breaker_trip_count: circuit_breaker_trip_count.clone(),
        notification_dispatcher: notification_dispatcher.clone(),
        entitled_channels: entitled_channels.clone(),
        route_cache: Arc::new(RwLock::new(HashMap::new())),
        provider_cache: Arc::new(RwLock::new(HashMap::new())),
        effective_model_aliases: Arc::new(std::sync::RwLock::new(
            config
                .try_read()
                .map(|config| config.effective_model_aliases())
                .unwrap_or_default(),
        )),
        compiled_schedules: Arc::new(std::sync::RwLock::new(
            config
                .try_read()
                .map(|config| mw_core::config::CompiledSchedules::from_config(&config))
                .unwrap_or_default(),
        )),
        provider_health_monitor: Arc::new(std::sync::OnceLock::new()),
        provider_health: crate::route::ProviderHealthStore::new(
            config
                .try_read()
                .map(|c| c.upstream_timeouts.provider_health_cooldown_secs)
                .unwrap_or_else(|_| {
                    mw_core::config::UpstreamTimeoutConfig::default().provider_health_cooldown_secs
                }),
        ),
        quota_strikes: crate::route::QuotaStrikeStore::new(),
        key_cooldowns: std::sync::Arc::new(crate::key_rotation::KeyCooldownStore::new()),
        early_abort_count: Arc::new(AtomicU64::new(0)),
        terminal_write_failures: Arc::new(AtomicU64::new(0)),
        bypass_ledger: crate::route::ImageBypassLedger::new(),
        discovery: discovery.clone(),
        dashboard_catalogs: Arc::new(crate::dashboard_catalog::CatalogStore::default()),
        model_discovered_limits: Arc::new(std::sync::RwLock::new(HashMap::new())),
        route_discovered_limits: discovery.limits.clone(),
        route_provider_discovery_snapshots: discovery.snapshots.clone(),
        session_denial_tracker: Arc::new(mw_core::SessionDenialTracker::default()),
        tls_acceptor: Arc::new(std::sync::RwLock::new(None)),
        peer_cluster: peer_cluster.clone(),
    };
    if operator_auth_ready && client_key_ready {
        // Resolve this from the same Free effective view used by later refreshes.
        if let Ok(effective) = state.config.try_read() {
            crate::config_application::apply_offline_derivation(&state, &effective);
        }
        // Periodically advance the monotonic self-protection anchor and
        // recompute `session_modes.offline_when_unreachable` live so a running
        // proxy crossing Day 8 activates the derived offline switch without a restart.
        {
            let sp_state = state.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                interval.tick().await;
                loop {
                    interval.tick().await;
                    let effective = {
                        let cfg = sp_state.config.read().await;
                        crate::free_config::effective_config(&cfg)
                    };
                    crate::config_application::refresh_self_protection_runtime(
                        &sp_state,
                        &effective,
                        mw_core::self_protection::current_unix_secs(),
                    );
                }
            });
        }
        // Notes a previous instance left read and deleted at `open`; audit them.
        crate::hook_gateway::session_modes::spawn_orphan_note_audit(&state);
        // Slow waits for and long holds of the config writer name their call
        // sites in the component log.
        {
            let logger = component_logger.clone();
            state
                .config_write_lock
                .set_event_sink(Arc::new(move |event, data| logger.log_event(event, data)));
        }

        // Cold-start advertisement seed: derive the declared projection from the
        // Free effective config so `/v1/models` advertises operator
        // declarations before the first discovery cycle completes. The poll loop
        // replaces these entries on every refresh; routes whose probes fail keep
        // the seed (`apply_discovery_run` removes only refreshed routes).
        if let Ok(cfg) = config.try_read() {
            state.discovery.reset(&cfg, &state.model_discovered_limits);
        }

        {
            let discovery = state.discovery.clone();
            let disc_config = config.clone();
            let disc_credentials = state.provider_credentials.clone();
            tokio::spawn(async move {
                let mut scheduler = crate::model_discovery::DiscoveryScheduler::new();
                loop {
                    let (cfg, generation, interval) =
                        model_discovery_config_snapshot(&disc_config, &disc_credentials).await;
                    let run = crate::model_discovery::discover_model_limits_admitted_live(
                        &cfg,
                        generation,
                        &mut scheduler,
                    )
                    .await;
                    publish_admitted_discovery_run(
                        &disc_config,
                        &disc_credentials,
                        &discovery,
                        run,
                        #[cfg(test)]
                        None,
                    )
                    .await;
                    tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
                }
            });
        }

        let alert_evaluator = crate::alert_evaluator::AlertEvaluator::new(
            alert_store.clone(),
            observability_store.clone(),
            crate::alert_evaluator::AlertMetricSources {
                kill_switch: kill_switch.clone(),
                health_history: health_history.clone(),
                config_version: config_version.clone(),
                circuit_breaker_trip_count: circuit_breaker_trip_count.clone(),
            },
            notification_dispatcher.clone(),
            entitled_channels.clone(),
        )
        .with_notification_config(config.clone())
        .with_notification_credentials(state.notification_credentials.clone())
        .with_error_store(error_store.clone());
        alert_evaluator.start();

        let models_dev_refresh = crate::models_dev_refresh::ModelsDevRefresh::new(
            config.clone(),
            state.config_file_path.clone(),
            state.component_logger.clone(),
        );
        tokio::spawn(async move { models_dev_refresh.run().await });

        {
            let startup_loaded = if let Ok(cfg_guard) = config.try_read() {
                crate::tool_catalog_refresh::load_startup_tool_catalog(
                    &cfg_guard,
                    state.config_file_path.as_deref(),
                );
                true
            } else {
                false
            };
            let tool_catalog_refresh = crate::tool_catalog_refresh::ToolCatalogRefresh::new(
                config.clone(),
                state.config_file_path.clone(),
            );
            let cfg_for_fallback = config.clone();
            let cfg_path_for_fallback = state.config_file_path.clone();
            tokio::spawn(async move {
                if !startup_loaded {
                    let cfg_now = cfg_for_fallback.read().await.clone();
                    crate::tool_catalog_refresh::load_startup_tool_catalog(
                        &cfg_now,
                        cfg_path_for_fallback.as_deref(),
                    );
                }
                tool_catalog_refresh.run().await
            });
        }

        state
            .provider_health_monitor
            .get_or_init(|| crate::provider_health_runtime::spawn_provider_health_monitor(&state));

        // Closed-set static judge warnings into the ErrorStore at startup.
        {
            let config_snapshot = state.config.clone();
            let error_sink = state.error_store.clone();
            let warning_credentials = state.provider_credentials.clone();
            tokio::spawn(async move {
                {
                    let (effective, credentials) = {
                        let config = config_snapshot.read().await;
                        (config.clone(), warning_credentials.snapshot())
                    };
                    let identities =
                        crate::judge_provider::resolve_runtime_judge_chain_with_credentials(
                            &effective,
                            Some(&credentials),
                        )
                        .into_iter()
                        .flatten()
                        .map(|provider| (provider.endpoint, provider.model))
                        .collect::<Vec<_>>();
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    for warning in mw_core::judge_learning::judge_static_warnings_for_identities(
                        &effective,
                        mw_core::judge_learning::global_learned_store(),
                        now,
                        &identities,
                    ) {
                        crate::error_capture::push_with_request_stack(
                            &mut error_sink.lock().unwrap_or_else(|p| p.into_inner()),
                            ErrorReport::new(
                                ErrorCategory::ConfigError,
                                ErrorSeverity::Warning,
                                warning,
                                String::new(),
                            ),
                        );
                    }
                }
            });
        }
    }

    // The served paths come from the danger-tier endpoint keys (14.8), so a
    // ceiling key and the route it names cannot drift apart.
    // R19-L-1: authenticate HTTP POST model requests (and check kill switch)
    // before the shared input budget reads the request body.
    let model_routes = Router::new()
        .route(
            ServedEndpoint::ChatCompletions.key(),
            post(handle_chat_completion),
        )
        .route(
            ServedEndpoint::Messages.key(),
            post(handle_messages_completion),
        )
        .route(
            "/v1/messages/count_tokens",
            post(crate::handlers::count_tokens::handle_count_tokens),
        )
        .route(
            ServedEndpoint::Responses.key(),
            post(handle_responses).get(handle_responses_websocket),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_model_route_auth,
        ))
        .layer(DefaultBodyLimit::disable());
    // These operator tools share the existing host and admission layer.
    // Pass the registrations in without installing a second admin router.
    let retained_operator_routes = Router::<AppState>::new()
        .route("/admin/api/v1/failovers", get(handle_list_failovers))
        .route(
            "/admin/api/v1/learned-transports",
            get(handle_list_learned_transports).delete(handle_clear_learned_transports),
        )
        .route(
            "/admin/api/v1/learned-thinking-profiles",
            get(handle_list_learned_thinking_profiles),
        )
        .route(
            "/admin/api/v1/model-facts",
            get(handle_list_model_facts).delete(handle_clear_model_facts),
        )
        .route(
            "/admin/api/v1/models-dev/import",
            post(handle_models_dev_import),
        )
        .route("/admin/api/v1/models-dev", get(handle_models_dev_status));

    let buffered_hook_routes = Router::new()
        .route(
            ServedEndpoint::HookToolCall.key(),
            post(crate::hook_gateway::handle_hook_tool_call),
        )
        .route(
            "/v1/hooks/tool-outcome",
            post(crate::hook_gateway::handle_hook_tool_outcome),
        )
        .route(
            "/v1/hooks/permission-hold",
            post(crate::hook_gateway::handle_hook_permission_hold),
        )
        .route(
            "/v1/hooks/stop",
            post(crate::hook_gateway::handle_hook_stop),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_hook_route_auth,
        ))
        .layer(DefaultBodyLimit::disable());
    let proxy_api_routes = Router::new()
        .merge(model_routes)
        .merge(buffered_hook_routes)
        .route("/v1/models", get(handle_list_models))
        .route(
            "/v1/hooks/session-mode",
            post(crate::hook_gateway::session_modes::handle_hook_session_mode)
                .layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/v1/hooks/session-mode/local-report",
            post(crate::hook_gateway::session_modes::handle_hook_session_mode_local_report)
                .layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/v1/hooks/operator/sessions",
            get(crate::hook_gateway::operator_sessions::handle_operator_sessions_list),
        )
        .route(
            "/v1/hooks/operator/global-mode",
            post(crate::hook_gateway::operator_sessions::handle_operator_global_mode)
                .layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route(
            "/v1/hooks/session-goal",
            post(crate::hook_gateway::session_goal::handle_hook_session_goal)
                .delete(crate::hook_gateway::session_goal::handle_hook_session_goal_delete)
                .layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/v1/hooks/session-judge-instructions",
            post(crate::hook_gateway::session_judge_instructions::handle_hook_session_judge_instructions)
                .delete(crate::hook_gateway::session_judge_instructions::handle_hook_session_judge_instructions_delete)
                .layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/v1/hooks/virtual-context/read-ref",
            post(crate::virtual_context::handle_hook_virtual_context_read_ref)
                .layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route_layer(middleware::map_response(attach_proxy_nosniff_header));

    let router = Router::new()
        .merge(proxy_api_routes)
        .merge(crate::peer_cluster::routes())
        .route("/health", get(handle_health));

    let provider_health = state.provider_health.clone();
    let error_store_clone = state.error_store.clone();
    let failover_log = state.failover_log.clone();
    let early_abort_count = state.early_abort_count.clone();
    let provider_credentials = state.provider_credentials.clone();
    let wrapper_credentials = state.wrapper_credentials.clone();
    let notification_credentials = state.notification_credentials.clone();
    let logging = state.component_logger.logging_state();
    let diagnostic_config_path = state.config_file_path.clone();
    let allocations_runtime = state.allocations_runtime.clone();
    let owner_state = state.clone();
    let router = router
        .with_state(state.clone())
        .merge(crate::operator_api::router_with_retained_routes(
            state.clone(),
            &operator_listener_host,
            retained_operator_routes,
        ))
        .layer(middleware::from_fn_with_state(
            state.terminal_write_failures.clone(),
            track_terminal_write_failures_mw,
        ))
        .layer(DefaultBodyLimit::max(10 * 1024 * 1024));
    let router = crate::mcp_gateway::owner::attach(router, owner_state.clone());
    let router = crate::approvals_cli::attach(router, owner_state);
    let router = crate::mcp_diagnostics::attach(
        router,
        diagnostic_config_path.as_deref(),
        error_store_clone.clone(),
        config.clone(),
    );

    // The synchronous builder can be called by embedders. If it did not
    // observe startup preferences, no runtime route may admit a request.
    let router = if startup_seeded {
        router
    } else {
        Router::new().fallback(|| async {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(json!({"error": "startup_configuration_unavailable"})),
            )
        })
    };

    crate::peer_cluster::spawn_health_prober(state.clone());
    crate::peer_cluster::spawn_approval_pre_grant_replicator(state.clone());

    RouterBuildResult {
        client_discovery: crate::client_discovery::ClientDiscoveryGuard::new(
            state.client_discovery.clone(),
        ),
        state: state.clone(),
        allocations_runtime,
        leakage_delivery,
        logging,
        operator_auth_ready,
        client_key_ready,
        wrapper_credentials_ready,
        router,
        kill_switch,
        kill_switch_runtime,
        audit_store: audit_store.clone(),
        config: config.clone(),
        provider_health,
        error_store: error_store_clone,
        provider_credentials,
        wrapper_credentials,
        notification_credentials,
        total_panics: total_panics_counter,
        alert_store,
        observability_store,
        trace_store,
        session_replay_store,
        approvals_registry,
        extension_runner,
        session_ledger: state.session_ledger.clone(),
        file_leases: state.file_leases.clone(),
        failover_log,
        early_abort_count,
    }
}

/// Build the shared local approvals registry.
pub(crate) fn build_approvals_registry(
    audit_store: &Arc<InMemoryAuditStore>,
    config: &Arc<RwLock<ModelWardenConfig>>,
    error_store: Option<&Arc<std::sync::Mutex<ErrorStore>>>,
    logging: mw_core::logging_runtime::LoggingState,
    extension_runner: Option<Arc<crate::extensions::ExtensionRunner>>,
    spawn_tombstone_sweeper: bool,
) -> Arc<mw_core::approvals::DecisionRegistry> {
    let (port, retention_days) = match config.try_read() {
        Ok(cfg) => (cfg.dashboard.port, cfg.audit.retention_days.max(1) as u64),
        Err(_) => (0, 30),
    };
    let mut sink = crate::approvals::ApprovalsAuditSink::new(
        audit_store.clone(),
        config.clone(),
        logging,
        error_store
            .cloned()
            .unwrap_or_else(|| Arc::new(std::sync::Mutex::new(ErrorStore::new()))),
    );
    if let Some(runner) = extension_runner {
        sink = sink.with_extension_runner(runner);
    }
    let registry = Arc::new(mw_core::approvals::DecisionRegistry::new(
        Arc::new(sink),
        Duration::from_secs(retention_days * 24 * 3600),
    ));
    registry.set_dashboard_port(port);
    if let Ok(cfg) = config.try_read() {
        let approvals_cfg = crate::approvals::approvals_snapshot(&cfg);
        registry.set_ceiling_limits(
            approvals_cfg.max_approvals_per_session,
            approvals_cfg.max_asks_per_session_per_minute,
        );
    }
    if spawn_tombstone_sweeper && tokio::runtime::Handle::try_current().is_ok() {
        registry.start_tombstone_sweeper();
    }
    registry
}

/// Capture one saved view and publish its effective Free projection under
/// the same startup write guard. None means no raw or effective view was
/// admitted here.
fn project_initial_free_config(
    config: &Arc<RwLock<ModelWardenConfig>>,
) -> Option<ModelWardenConfig> {
    let mut current = config.try_write().ok()?;
    let raw = current.clone();
    *current = crate::free_config::effective_config(&raw);
    Some(raw)
}

fn free_runtime_wrapper(
    config: &Arc<RwLock<ModelWardenConfig>>,
    credentials: &mw_core::wrapper_credentials::PreparedWrapperCredentials,
) -> Arc<dyn WrapperClient + Send + Sync> {
    let (runtime, blocked_prefixes) = config
        .try_read()
        .map(|config| {
            (
                config.wrapper_runtime.clone(),
                crate::response::wrapper_blocked(&config.judge),
            )
        })
        .unwrap_or_default();
    runtime_wrapper(runtime, blocked_prefixes, Some(credentials))
}

#[cfg(test)]
fn unique_temp_path(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("modelwarden-{name}-{}-{nanos}", std::process::id()))
}

#[cfg(test)]
fn unique_audit_log_path(name: &str) -> String {
    unique_temp_path(name).display().to_string()
}

/// Build isolated runtime handles without starting listeners, discovery or workers.
pub(crate) fn config_write_state(
    config: Arc<RwLock<ModelWardenConfig>>,
    config_file_path: PathBuf,
) -> AppState {
    let admitted_raw = project_initial_free_config(&config);
    let logging_config = config.try_read().ok().map(|config| config.clone());
    let component_logger = Arc::new(
        logging_config
            .as_ref()
            .map(mw_core::ComponentLogger::from_config)
            .unwrap_or_else(mw_core::ComponentLogger::unavailable),
    );

    let audit_store = Arc::new(InMemoryAuditStore::new(10_000));
    let health_history = Arc::new(RwLock::new(HealthHistory::new()));
    // Failover-reason observability: ring + daily JSONL next to audit logs.
    let current_health = Arc::new(RwLock::new(HashMap::new()));
    let failover_log = Arc::new(crate::failover_log::FailoverLog::new(PathBuf::from(
        &config
            .try_read()
            .map(|c| c.audit.log_dir.clone())
            .unwrap_or_else(|_| ".modelwarden/logs".to_string()),
    )));

    let kill_switch_config = config
        .try_read()
        .map(|cfg| cfg.kill_switch.clone())
        .unwrap_or_default();
    let kill_switch = Arc::new(KillSwitchState::new(&kill_switch_config));
    let kill_switch_runtime = Arc::new(crate::kill_switch_runtime::KillSwitchRuntime::new(
        kill_switch.clone(),
    ));
    let error_store = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
    crate::error_capture::bind_request_stacks(&error_store);
    let credentials = crate::credential_runtime::initialize_credentials(
        &config,
        Some(&config_file_path),
        &error_store,
    );
    let discovery = Arc::new(crate::discovery_state::DiscoveryState::default());
    let output_leakage = config
        .try_read()
        .map(|config| crate::output_leakage::runtime::LeakageState::new(&config))
        .unwrap_or_default();
    let behavioral = config
        .try_read()
        .map(|config| crate::behavioral_runtime::BehavioralState::new(&config))
        .unwrap_or_default();
    let judge_concurrency = JudgeConcurrencyLimiter::new(1);
    let session_files = Arc::new(crate::session_files::SessionFiles::default());
    let session_ledger = Arc::new(mw_core::session_ledger::SessionLedgerStore::new());
    let file_leases = Arc::new(mw_core::file_leases::FileLeaseStore::new());
    let peer_cluster = Arc::new(crate::peer_cluster::PeerClusterRuntime::new(Some(
        config_file_path.clone(),
    )));
    let session_goals = Arc::new(crate::session_goal::SessionGoalStore::default());
    let session_judge_instructions =
        Arc::new(crate::session_judge_instructions::SessionJudgeInstructionsStore::default());
    {
        let weak_config = Arc::downgrade(&config);
        let weak_peer_cluster = Arc::downgrade(&peer_cluster);
        session_goals.set_on_change(Arc::new(move |mutation| {
            if let (Some(cfg_lock), Some(peer_rt)) =
                (weak_config.upgrade(), weak_peer_cluster.upgrade())
            {
                let event = match mutation {
                    crate::session_goal::GoalMutation::Upsert {
                        scope,
                        goal_text,
                        now_secs,
                    } => crate::peer_cluster::PeerSessionEvent::GoalUpsert {
                        scope,
                        goal_text,
                        now_secs,
                    },
                    crate::session_goal::GoalMutation::Clear { scope } => {
                        crate::peer_cluster::PeerSessionEvent::GoalClear { scope }
                    }
                };
                peer_rt.broadcast_session_event_from_config_lock(cfg_lock, event);
            }
        }));
    }
    let repeat_floor: Option<Arc<mw_core::repeat_floor::RepeatFloor>> = None;
    let trace_store = Arc::new(RwLock::new({
        let mut store = mw_core::observability::trace::TraceStore::new();
        if let Ok(cfg) = config.try_read() {
            store.set_redact_keys(cfg.redact_keys.clone());
        }
        store
    }));
    let dlp_engine = Arc::new(
        config
            .try_read()
            .map(|cfg| crate::dlp_runtime::DlpRuntime::new(&cfg.dlp))
            .unwrap_or_else(|_| {
                crate::dlp_runtime::DlpRuntime::new(&mw_core::config::DlpConfig::default())
            }),
    );
    let extension_runner = {
        let initial_cfg = config
            .try_read()
            .map(|cfg| cfg.clone())
            .unwrap_or_else(|_| ModelWardenConfig::default_valid());
        crate::extensions::ExtensionRunner::new(
            &initial_cfg,
            dlp_engine.clone(),
            Some(error_store.clone()),
        )
    };
    let approvals_registry = build_approvals_registry(
        &audit_store,
        &config,
        Some(&error_store),
        component_logger.logging_state(),
        Some(extension_runner.clone()),
        false,
    );
    let initial_approvals = config
        .try_read()
        .map(|cfg| crate::approvals::approvals_snapshot(&cfg))
        .unwrap_or_else(|_| mw_core::config::ApprovalsConfig::default_off());
    let approvals_config_observer = crate::approvals::ApprovalsConfigObserver::new(
        approvals_registry.clone(),
        initial_approvals,
    );
    let approvals_runtime = Arc::new(crate::streaming::ApprovalsRuntime {
        registry: approvals_registry.clone(),
    });
    // The engine template every request pipeline is built from.
    let pipeline_templates = crate::pipeline::template::PipelineTemplates::new(
        crate::pipeline::template::PipelineTemplate::from_config(
            &config
                .try_read()
                .map(|cfg| cfg.clone())
                .unwrap_or_else(|_| ModelWardenConfig::default_valid()),
            crate::pipeline::template::TemplateParts {
                judge_concurrency: Some(judge_concurrency.clone()),
                audit_store: Some(audit_store.clone()),
                trace_store: Some(trace_store.clone()),
                session_files: Some(session_files.clone()),
                session_goals: Some(session_goals.clone()),
                session_judge_instructions: Some(session_judge_instructions.clone()),
                session_ledger: Some(session_ledger.clone()),
                file_leases: Some(file_leases.clone()),
                repeat_floor: repeat_floor.clone(),
                extension_runner: Some(extension_runner.clone()),
                peer_cluster: Some(peer_cluster.clone()),
                ..Default::default()
            },
            Arc::default(),
            0,
        ),
    );
    let wrapper_snapshot = credentials.wrapper_credentials.snapshot();
    let vctx_dir = config_file_path
        .parent()
        .map(|dir| dir.join("virtual-context"))
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!("mw-virtual-context-{}", std::process::id()))
        });
    AppState {
        client_discovery: crate::client_discovery::ClientDiscovery::default(),
        allocations_runtime: crate::allocations_runtime::AllocationsRuntime::new(
            Some(config_file_path.clone()),
            error_store.clone(),
        ),
        leakage_delivery: crate::output_leakage::delivery::LeakageDelivery::new(
            error_store.clone(),
        ),
        behavioral: behavioral.clone(),
        output_leakage,
        authentication: credentials.dashboard_auth,
        operator_sessions: crate::operator_api::sessions::OperatorSessionStore::default(),
        operator_login_limiter: crate::operator_api::sessions::OperatorLoginRateLimiter::default(),
        operator_interaction_writes: Arc::new(tokio::sync::Mutex::new(())),
        client_key: credentials.client_key,
        provider_credentials: credentials.provider_credentials,
        wrapper_credentials: credentials.wrapper_credentials,
        notification_credentials: credentials.notification_credentials,
        alert_store: Arc::new(std::sync::RwLock::new(
            mw_core::observability::AlertStore::new(),
        )),
        wrapper: free_runtime_wrapper(&config, &wrapper_snapshot),
        pipeline_templates,
        rate_limiter: Arc::new(RateLimiter::new()),
        judge_concurrency,
        component_logger,
        config_file_path: Some(config_file_path),
        opencode_go_installation_id: Arc::new(tokio::sync::OnceCell::new()),
        // The watcher publishes into this; without a watcher there is no status
        // to report, which the GETs answer as an unknown apply state.
        config_file_status: config
            .try_read()
            .ok()
            .is_some_and(|config| config.config_watch.enabled)
            .then(|| {
                std::sync::Arc::new(std::sync::Mutex::new(
                    crate::config_file_status::ConfigFileStatus::new(),
                ))
            }),
        config_write_lock: crate::config_write_lock::ConfigWriteLock::new(),
        hook_budget: Default::default(),
        hook_user_memory: Default::default(),
        session_modes: Default::default(),
        session_files,
        session_goals,
        session_judge_instructions,
        session_active_route: Arc::new(SessionActiveRouteStore::default()),
        session_ledger,
        file_leases,
        adr_tracker: Arc::new(mw_core::adr_governance::AdrSessionTracker::new()),
        virtual_context: Arc::new(crate::virtual_context::VirtualContextStore::new_lazy(
            vctx_dir,
        )),
        repeat_floor,
        audit_store: audit_store.clone(),
        health_history,
        current_health,
        kill_switch,
        kill_switch_runtime,
        tool_def_inspector: Arc::new(
            config
                .try_read()
                .map(|cfg| {
                    crate::tool_def_inspect::ToolDefInspectorRuntime::new(&cfg.blocklist_patterns)
                })
                .unwrap_or_else(|_| crate::tool_def_inspect::ToolDefInspectorRuntime::new(&[])),
        ),
        dlp_engine,
        extension_runner,
        http_client: crate::forward::provider_http_client(None),
        config: config.clone(),
        admitted_raw_config: Arc::new(RwLock::new(admitted_raw)),
        observability_store: Arc::new(RwLock::new(ObservabilityStore::new())),
        trace_store,
        session_replay_store: Arc::new(RwLock::new(
            mw_core::observability::SessionReplayStore::new(),
        )),
        approvals_registry,
        approvals_runtime,
        approvals_config_observer,
        approvals_entitled: Arc::new(RwLock::new(true)),
        failover_log: failover_log.clone(),
        error_store,
        total_sessions: Arc::new(AtomicU64::new(0)),
        total_panics: Arc::new(AtomicU64::new(0)),
        total_blocks: Arc::new(AtomicU64::new(0)),
        total_errors: Arc::new(AtomicU64::new(0)),
        config_version: Arc::new(AtomicU64::new(0)),
        circuit_breaker_trip_count: Arc::new(AtomicU64::new(0)),
        notification_dispatcher: Arc::new(mw_core::notifications::NotificationDispatcher::empty()),
        entitled_channels: Arc::new(std::sync::RwLock::new(vec![
            mw_core::observability::AlertChannel::Email,
            mw_core::observability::AlertChannel::Webhook,
        ])),
        route_cache: Arc::new(RwLock::new(HashMap::new())),
        provider_cache: Arc::new(RwLock::new(HashMap::new())),
        effective_model_aliases: Arc::new(std::sync::RwLock::new(
            config
                .try_read()
                .map(|config| config.effective_model_aliases())
                .unwrap_or_default(),
        )),
        compiled_schedules: Arc::new(std::sync::RwLock::new(
            config
                .try_read()
                .map(|config| mw_core::config::CompiledSchedules::from_config(&config))
                .unwrap_or_default(),
        )),
        provider_health_monitor: Arc::new(std::sync::OnceLock::new()),
        provider_health: crate::route::ProviderHealthStore::new(
            config
                .try_read()
                .map(|c| c.upstream_timeouts.provider_health_cooldown_secs)
                .unwrap_or_else(|_| {
                    mw_core::config::UpstreamTimeoutConfig::default().provider_health_cooldown_secs
                }),
        ),
        quota_strikes: crate::route::QuotaStrikeStore::new(),
        key_cooldowns: std::sync::Arc::new(crate::key_rotation::KeyCooldownStore::new()),
        early_abort_count: Arc::new(AtomicU64::new(0)),
        terminal_write_failures: Arc::new(AtomicU64::new(0)),
        bypass_ledger: crate::route::ImageBypassLedger::new(),
        discovery: discovery.clone(),
        dashboard_catalogs: Arc::new(crate::dashboard_catalog::CatalogStore::default()),
        model_discovered_limits: Arc::new(std::sync::RwLock::new(HashMap::new())),
        route_discovered_limits: discovery.limits.clone(),
        route_provider_discovery_snapshots: discovery.snapshots.clone(),
        session_denial_tracker: Arc::new(mw_core::SessionDenialTracker::default()),
        tls_acceptor: Arc::new(std::sync::RwLock::new(None)),
        peer_cluster,
    }
}

pub fn test_state(config: ModelWardenConfig) -> AppState {
    let config = Arc::new(RwLock::new(config));
    config_write_state(config, std::env::temp_dir().join("test-config.json"))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::routing::put;
    use axum::{
        Json, Router,
        body::Body,
        extract::State,
        http::{HeaderMap, StatusCode, header},
        response::{IntoResponse, Response},
        routing::{get, post},
    };
    use futures::{SinkExt, StreamExt};
    use mw_core::{audit::InMemoryAuditStore, config::ModelWardenConfig};
    use serde_json::json;
    use tokio::{net::TcpListener, sync::RwLock};

    use crate::auth::{extract_model, sha256_hex, validate_api_key};
    use crate::handlers::admin::{dashboard_password_hash, handle_config_write};

    use super::*;

    pub(super) async fn spawn_app(app: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    /// One OpenAI-format route whose key comes from a private file.
    fn discovery_route_config(endpoint: &str, directory: &tempfile::TempDir) -> ModelWardenConfig {
        let source = directory.path().join("discovery-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&source, b"DISCOVERY_KEY").unwrap();
        let mut raw = ModelWardenConfig::default_valid();
        raw.provider_accounts = serde_json::from_value(json!({"account": {
            "transports":{"chat":{"endpoint":endpoint,"format":"openai"}}
        }}))
        .unwrap();
        raw.provider_accounts
            .get_mut("account")
            .unwrap()
            .api_key_ref = Some(mw_core::credentials::SecretReference::File { path: source });
        raw.provider_models = serde_json::from_value(
            json!({"provider": {"account_ref":"account","transport_ref":"chat","model":"model"}}),
        )
        .unwrap();
        raw.route = serde_json::from_value(json!({"route":[{"provider_ref":"provider"}]})).unwrap();
        raw
    }

    #[tokio::test]
    async fn a_ready_free_proxy_publishes_an_authenticated_discovery_probe_on_startup() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let requests = Arc::new(AtomicUsize::new(0));
        let counted = requests.clone();
        let upstream = Router::new().route(
            "/v1/models",
            get(move |headers: HeaderMap| {
                let counted = counted.clone();
                async move {
                    if headers
                        .get(header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        != Some("Bearer DISCOVERY_KEY")
                    {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({"error":"missing auth"})),
                        );
                    }
                    counted.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::OK,
                        Json(json!({"data":[{"id":"model","context_length":128_000}]})),
                    )
                }
            }),
        );
        let endpoint = spawn_app(upstream).await;
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = discovery_route_config(&endpoint, &directory);
        config.proxy.host = "127.0.0.1".into();
        config.proxy.persist_discovered_facts = false;
        config.audit.log_dir = directory.path().join("logs").display().to_string();
        config.logging.folder = config.audit.log_dir.clone();
        crate::free_config::validate_startup(&config, &config.proxy.host).unwrap();
        let config = Arc::new(RwLock::new(config));
        let built = build_router_with_options(
            config.clone(),
            None,
            Arc::new(InMemoryAuditStore::new(10)),
            None,
        );

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let snapshots = {
                    let config = config.read().await;
                    built.state.discovery.snapshots_for_config(
                        &config,
                        &config,
                        &built.state.provider_credentials,
                    )
                };
                if snapshots.iter().any(|snapshot| {
                    snapshot.route_key == "route"
                        && snapshot.observation_status
                            == mw_core::types::DiscoveryObservationStatus::Known
                        && snapshot.numeric_limits.get("context") == Some(&128_000)
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Free startup did not publish the authenticated provider limit");
        assert!(requests.load(Ordering::SeqCst) > 0);
    }

    async fn poll_models_until(
        base_url: &str,
        predicate: impl Fn(&serde_json::Value) -> bool,
    ) -> serde_json::Value {
        let client = reqwest::Client::new();
        let deadline = std::time::Duration::from_secs(2);
        let start = tokio::time::Instant::now();
        let mut last = serde_json::Value::Null;
        while start.elapsed() < deadline {
            let models: serde_json::Value = client
                .get(format!("{base_url}/v1/models"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            last = models;
            if predicate(&last) {
                return last;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("timeout waiting for /v1/models predicate; last safe JSON: {last}");
    }

    /// A disposable OAuth store for one test. Field order matters: the
    /// directory goes first, then the override restores the previous store
    /// setting and releases `OAUTH_ENV_LOCK`.
    struct TestOAuthStore {
        _directory: tempfile::TempDir,
        _override: crate::provider_auth::OAuthStoreOverride,
    }

    async fn install_chatgpt_subscription_credential(
        config: &mut ModelWardenConfig,
        provider_url: &str,
        extra_credential_refs: &[&str],
    ) -> TestOAuthStore {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let dir = directory.path().to_owned();
        mw_core::sensitive_file::create_private_directory(&dir.join("openai")).unwrap();
        // Restoration is owned from here on, before any fallible await.
        let store = crate::provider_auth::OAuthStoreOverride::set(&dir).await;
        let credential_ref = "server-chatgpt";
        let path = crate::provider_auth::openai_oauth_credential_path(credential_ref).unwrap();
        let credential = crate::provider_auth::OpenAiOAuthCredential {
            access_token: "server-chatgpt-access-token".into(),
            refresh_token: "server-chatgpt-refresh-token".into(),
            token_url: crate::provider_auth::CHATGPT_TOKEN_URL.into(),
            client_id: crate::provider_auth::CHATGPT_CLIENT_ID.into(),
            client_secret: String::new(),
            expires_at: Some(4_102_444_800),
            refreshed_at: None,
            token_type: "Bearer".into(),
            scopes: vec!["openid".into()],
            account_label: String::new(),
            workspace_id: "workspace-test".into(),
            plan_type: String::new(),
            account_email: String::new(),
            account_is_fedramp: false,
        };
        crate::provider_auth::save_openai_oauth_credential_to_path(&path, &credential)
            .await
            .unwrap();
        // Extra credentials (e.g. a test's probe credential) are written
        // while the OAUTH_ENV_LOCK is still held: the env-var mutation and
        // all credential writes stay inside one serialized critical section
        // instead of widening the race window after the guard is dropped.
        // Each carries its own access token, `<ref>-access-token`, so a spy
        // upstream can tell its requests from the route credential's.
        for extra_ref in extra_credential_refs {
            let extra_path = crate::provider_auth::openai_oauth_credential_path(extra_ref).unwrap();
            let extra = crate::provider_auth::OpenAiOAuthCredential {
                access_token: format!("{extra_ref}-access-token"),
                ..credential.clone()
            };
            crate::provider_auth::save_openai_oauth_credential_to_path(&extra_path, &extra)
                .await
                .unwrap();
        }

        let origin = reqwest::Url::parse(provider_url)
            .unwrap()
            .origin()
            .ascii_serialization();
        config
            .provider_security
            .chatgpt_trusted_proxy_origins
            .push(origin);
        for provider in config.route.values_mut().flatten() {
            provider.api_key.clear();
            provider.auth = Some(mw_core::types::ProviderAuthConfig::OpenAiOAuth {
                credential_ref: credential_ref.into(),
            });
        }

        TestOAuthStore {
            _directory: directory,
            _override: store,
        }
    }

    #[tokio::test]
    async fn model_discovery_snapshot_releases_config_read_lock() {
        let mut config = ModelWardenConfig::default_valid();
        config.proxy.model_discovery_interval_secs = 60;
        let shared = Arc::new(RwLock::new(config));

        let credentials = mw_core::provider_credentials::ProviderCredentialState::locked();
        let (snapshot, generation, interval) =
            model_discovery_config_snapshot(&shared, &credentials).await;
        assert!(Arc::ptr_eq(&generation, &credentials.snapshot()));

        assert_eq!(interval, 60);
        assert_eq!(snapshot.proxy.model_discovery_interval_secs, 60);
        let mut writer = tokio::time::timeout(std::time::Duration::from_millis(50), shared.write())
            .await
            .expect("model discovery snapshot must not hold the config read lock");
        writer.proxy.model_discovery_interval_secs = 120;
    }

    #[derive(Clone)]
    struct CaptureState {
        requests: Arc<Mutex<Vec<serde_json::Value>>>,
        headers: Arc<Mutex<Vec<HeaderMap>>>,
    }

    fn capture_state() -> CaptureState {
        CaptureState {
            requests: Arc::new(Mutex::new(Vec::new())),
            headers: Arc::new(Mutex::new(Vec::new())),
        }
    }

    async fn judge_capture_handler(
        State(state): State<CaptureState>,
        Json(body): Json<serde_json::Value>,
    ) -> impl IntoResponse {
        state.requests.lock().unwrap().push(body);
        Json(json!({
            "choices": [{"message": {"content": serde_json::to_string(&json!({
                "action": "allow",
                "confidence": 0.95,
                "risk_level": "low",
                "reasoning": "Captured prompt for request-context assertion.",
                "concerns": [],
                "suggestions": [],
                "tier": "llm",
                "judge_model": "mock-judge"
            })).unwrap()}}]
        }))
    }

    async fn responses_capture_handler(
        State(state): State<CaptureState>,
        headers: HeaderMap,
        Json(body): Json<serde_json::Value>,
    ) -> Response {
        state.requests.lock().unwrap().push(body);
        state.headers.lock().unwrap().push(headers);
        let final_event = json!({
            "type": "response.completed",
            "response": {
                "id": "resp-bridge-test",
                "object": "response",
                "status": "completed",
                "model": "gpt-5.5",
                "output": [{
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "Bridge response"}]
                }],
                "usage": {
                    "input_tokens": 11,
                    "output_tokens": 3,
                    "total_tokens": 14
                }
            }
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Body::from(format!(
                "event: response.completed\ndata: {final_event}\n\n"
            )))
            .expect("SSE bridge response should build")
    }

    async fn bridge_chat_handler(
        State(state): State<CaptureState>,
        Json(body): Json<serde_json::Value>,
    ) -> impl IntoResponse {
        state.requests.lock().unwrap().push(body);
        Json(json!({
            "id": "chatcmpl-bridge-matrix",
            "object": "chat.completion",
            "created": 1,
            "model": "upstream-model",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "matrix response"},
                "finish_reason": "stop"
            }],
            "usage": {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5}
        }))
    }

    async fn bridge_dangerous_chat_handler() -> impl IntoResponse {
        Json(json!({
            "id": "chatcmpl-ws-danger",
            "object": "chat.completion",
            "created": 1,
            "model": "upstream-model",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "Preparing command.",
                    "tool_calls": [{
                        "id": "call-ws-danger",
                        "type": "function",
                        "function": {"name": "bash", "arguments": "{\"command\":\"rm -rf /\"}"}
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        }))
    }

    async fn bridge_messages_handler(
        State(state): State<CaptureState>,
        Json(body): Json<serde_json::Value>,
    ) -> impl IntoResponse {
        state.requests.lock().unwrap().push(body);
        Json(json!({
            "id": "msg-bridge-matrix",
            "type": "message",
            "role": "assistant",
            "model": "upstream-model",
            "content": [{"type": "text", "text": "matrix response"}],
            "stop_reason": "end_turn",
            "stop_sequence": null,
            "usage": {"input_tokens": 2, "output_tokens": 3}
        }))
    }

    async fn bridge_responses_handler(
        State(state): State<CaptureState>,
        Json(body): Json<serde_json::Value>,
    ) -> impl IntoResponse {
        state.requests.lock().unwrap().push(body);
        Json(json!({
            "id": "resp-bridge-matrix",
            "object": "response",
            "created_at": 1,
            "status": "completed",
            "model": "upstream-model",
            "output": [{
                "id": "msg-bridge-output",
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "matrix response", "annotations": []}]
            }],
            "usage": {"input_tokens": 2, "output_tokens": 3, "total_tokens": 5}
        }))
    }

    fn bridge_matrix_config(endpoint: &str, format: &str) -> ModelWardenConfig {
        config_from_json(
            json!({
                "bridge": [{
                    "name": format!("matrix-{format}"),
                    "endpoint": endpoint,
                    "api_key": "provider-key",
                    "format": format,
                    "priority": 1,
                    "model": "upstream-model"
                }]
            }),
            "mw-secret",
            true,
        )
    }

    async fn responses_bad_request_handler(
        Json(body): Json<serde_json::Value>,
    ) -> impl IntoResponse {
        assert_eq!(body["store"], false);
        assert_eq!(body["stream"], true);
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"detail": "Stream must be set to true"})),
        )
    }

    async fn spawn_capture_judge() -> (String, Arc<Mutex<Vec<serde_json::Value>>>) {
        let state = capture_state();
        let requests = state.requests.clone();
        let app = Router::new()
            .route("/v1/chat/completions", post(judge_capture_handler))
            .with_state(state);
        (spawn_app(app).await, requests)
    }

    pub(super) fn config_from_json(
        route: serde_json::Value,
        api_key: &str,
        enabled: bool,
    ) -> ModelWardenConfig {
        let audit_log_dir = unique_audit_log_path("proxy-server-test");
        let cfg = serde_json::json!({
            "version": "test",
            "enabled": enabled,
            "api_key": api_key,
            "route": route,
            "judge": {
                "provider_chain": [{
                    "model": "judge-model",
                    "endpoint": "http://judge.local",
                    "api_key": "judge-key"
                }]
            },
            "audit": {
                "log_dir": audit_log_dir.clone(),
                "retention_days": 7
            },
            "logging": {
                "folder": audit_log_dir
            }
        });
        serde_json::from_value(cfg).expect("test config should deserialize")
    }

    fn config_with_kill_switch_active() -> ModelWardenConfig {
        serde_json::from_value(json!({
            "version": "kill-switch-test",
            "enabled": true,
            "api_key": "mw-secret",
            "route": {
                "gpt-*": [{
                    "name": "unreachable-provider",
                    "endpoint": "http://127.0.0.1:1",
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            },
            "judge": {
                "provider_chain": [{
                    "model": "judge-model",
                    "endpoint": "http://judge.local",
                    "api_key": "judge-key"
                }]
            },
            "audit": {
                "log_dir": unique_audit_log_path("proxy-server-kill-switch-test"),
                "retention_days": 7
            },
            "kill_switch": {
                "enabled": true,
                "active": true,
                "sentinel_path": unique_temp_path("proxy-server-kill-switch-test.kill"),
                "poll_interval_ms": 1000
            }
        }))
        .expect("test config should deserialize")
    }

    const CONFIG_WRITE_PASSWORD: &str = "fixture-config-admin";

    fn config_write_fixture() -> ModelWardenConfig {
        let mut config = config_from_json(json!({}), "mw-secret", true);
        config.dashboard.password = CONFIG_WRITE_PASSWORD.into();
        config
    }

    fn config_value(version: &str) -> serde_json::Value {
        json!({
            "version": version,
            "enabled": true,
            "api_key": "mw-secret",
            "dashboard": {"password": CONFIG_WRITE_PASSWORD},
            "route": {
                "gpt-*": [{
                    "name": "openai",
                    "endpoint": "http://provider.local",
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            },
            "judge": {
                "provider_chain": [{
                    "model": "judge-model",
                    "endpoint": "http://judge.local",
                    "api_key": "judge-key"
                }]
            },
            "audit": {
                "log_dir": unique_audit_log_path("proxy-server-config-test"),
                "retention_days": 7
            }
        })
    }

    #[tokio::test]
    async fn router_startup_normalizes_free_locked_policy_fields() {
        let mut config = ModelWardenConfig::default_valid();
        config.thresholds.deny_above = 0.7;

        let shared_config = Arc::new(RwLock::new(config));
        let _router = build_router(shared_config.clone());
        let normalized = shared_config.read().await.clone();
        let defaults = ModelWardenConfig::default_valid();

        assert_eq!(normalized.thresholds, defaults.thresholds);
    }

    #[tokio::test]
    async fn config_apply_refreshes_kill_sources_without_clearing_dashboard() {
        use mw_core::kill_switch::KillSwitchSource;
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = temp.path().join("config.json");
        let sentinel = temp.path().join("sentinel");
        std::fs::write(&sentinel, "synthetic sentinel").unwrap();
        let initial = config_write_fixture();
        let shared = Arc::new(RwLock::new(initial.clone()));
        let state = config_write_state(shared.clone(), path.clone());
        let kill_switch = state.kill_switch.clone();
        kill_switch
            .set_source(KillSwitchSource::Dashboard, true)
            .await;
        let app = Router::new()
            .route("/admin/api/v1/config", put(handle_config_write))
            .with_state(state.clone());
        let base = spawn_app(app).await;

        // The kill switch is owner-only (crate::owner_only): the
        // administrator bearer's raw write may not change it.
        let mut candidate = initial.clone();
        candidate.kill_switch.active = true;
        let bearer = sha256_hex(CONFIG_WRITE_PASSWORD.as_bytes());
        let response = reqwest::Client::new()
            .put(format!("{base}/admin/api/v1/config"))
            .bearer_auth(bearer)
            .json(&candidate)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["error"], crate::owner_only::OWNER_ONLY_CODE);
        assert_eq!(body["details"], json!(["kill_switch"]));
        assert!(!kill_switch.source_status().await[&KillSwitchSource::Config]);

        // A trusted in-process save refreshes the kill sources.
        for (active, enabled) in [(true, false), (false, true), (false, false)] {
            let mut candidate = initial.clone();
            candidate.kill_switch.active = active;
            candidate.kill_switch.enabled = enabled;
            candidate.kill_switch.sentinel_path = sentinel.to_string_lossy().into_owned();
            crate::handlers::admin::apply_config_candidate(
                &state,
                &mut candidate,
                &path,
                state.config_write_lock.clone().lock_owned().await,
                None,
            )
            .await
            .unwrap();
            let sources = kill_switch.source_status().await;
            assert_eq!(sources[&KillSwitchSource::Config], active);
            assert_eq!(sources[&KillSwitchSource::Sentinel], enabled);
            assert!(sources[&KillSwitchSource::Dashboard]);
            assert!(kill_switch.is_active().await);
            let saved: ModelWardenConfig =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(saved.kill_switch.active, active);
        }
    }

    const TEST_OPERATOR_TOKEN: &str = "mwop_server_test_operator_automation_token_0123456789";

    fn install_test_operator_token(state: &AppState) -> &'static str {
        state
            .authentication
            .set_operator_token(Some(
                mw_core::credentials::SecretValue::new(TEST_OPERATOR_TOKEN.to_owned()).unwrap(),
            ))
            .expect("install test operator token");
        TEST_OPERATOR_TOKEN
    }

    #[tokio::test]
    async fn config_write_accepts_valid_config_writes_file_and_updates_memory() {
        let path = unique_temp_path("valid-config-write.json");
        let initial = config_write_fixture();
        let shared_config = Arc::new(RwLock::new(initial));
        let state = config_write_state(shared_config.clone(), path.clone());
        let operator_token = install_test_operator_token(&state);
        let app = Router::new()
            .route("/admin/api/v1/config", put(handle_config_write))
            .route("/admin/api/v1/failovers", get(handle_list_failovers))
            .route(
                "/admin/api/v1/models-dev/import",
                post(handle_models_dev_import),
            )
            .with_state(state);
        let base_url = spawn_app(app).await;

        let response = reqwest::Client::new()
            .put(format!("{base_url}/admin/api/v1/config"))
            .bearer_auth(operator_token)
            .json(&config_value("updated"))
            .send()
            .await
            .unwrap();
        let status = response.status();
        let body: serde_json::Value = response.json().await.unwrap();

        assert_eq!(status, reqwest::StatusCode::OK);
        assert_eq!(body["ok"], json!(true));
        assert_eq!(body["hash"].as_str().map(str::len), Some(64));
        let written = tokio::fs::read_to_string(&path).await.unwrap();
        assert!(written.contains("\n  \"version\": \"updated\""));
        assert_eq!(shared_config.read().await.version, "updated");

        let _ = tokio::fs::remove_file(&path).await;
    }

    #[tokio::test]
    async fn config_write_clears_discovered_model_metadata() {
        let path = unique_temp_path("config-write-clears-discovery.json");
        let initial = config_write_fixture();
        let shared_config = Arc::new(RwLock::new(initial));
        let state = config_write_state(shared_config.clone(), path.clone());
        let operator_token = install_test_operator_token(&state);
        state
            .model_discovered_limits
            .write()
            .unwrap()
            .insert("upstream-model".into(), Default::default());
        let fixture = discovery_refresh_config(&["old-route"]);
        let stale = known_discovery_fixture(&fixture, "old-route", 128_000, 8_192);
        state
            .route_discovered_limits
            .write()
            .unwrap()
            .extend(stale.limits);
        state
            .route_provider_discovery_snapshots
            .write()
            .unwrap()
            .extend(stale.snapshots);
        let model_discovered_limits = state.model_discovered_limits.clone();
        let route_discovered_limits = state.route_discovered_limits.clone();
        let route_provider_discovery_snapshots = state.route_provider_discovery_snapshots.clone();
        let app = Router::new()
            .route("/admin/api/v1/config", put(handle_config_write))
            .route("/admin/api/v1/failovers", get(handle_list_failovers))
            .route(
                "/admin/api/v1/models-dev/import",
                post(handle_models_dev_import),
            )
            .with_state(state);
        let base_url = spawn_app(app).await;

        let response = reqwest::Client::new()
            .put(format!("{base_url}/admin/api/v1/config"))
            .bearer_auth(operator_token)
            .json(&config_value("updated"))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert!(model_discovered_limits.read().unwrap().is_empty());
        assert!(route_discovered_limits.read().unwrap().is_empty());
        assert!(
            route_provider_discovery_snapshots
                .read()
                .unwrap()
                .is_empty()
        );

        let _ = tokio::fs::remove_file(&path).await;
    }

    /// The native request pipeline carries the admitted shared behavioral detector.
    #[tokio::test]
    async fn native_request_pipeline_uses_the_shared_behavioral_detector() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = config_from_json(json!({}), "mw-secret", true);
        config.loop_prevention.enabled = true;
        config.loop_prevention.behavioral.enabled = true;
        let state = config_write_state(
            Arc::new(RwLock::new(config)),
            directory.path().join("request-behavioral.json"),
        );
        let shared = state
            .behavioral
            .snapshot()
            .expect("behavioral detection is on");
        let config = state.config.read().await;
        let mut pipeline = crate::pipeline::template::request_pipeline_for_test(&state);
        let used = pipeline
            .behavioral_handle_for(&config)
            .expect("the shared detector");
        assert!(Arc::ptr_eq(&shared, &used));
    }

    /// I1 (plan heuristic-tier follow-ups): a dashboard config write must
    /// rebuild the running pipeline engine so a `pattern_tiers` override
    /// applies to subsequent evaluations WITHOUT a proxy restart.
    #[tokio::test]
    async fn config_write_rebuilds_pipeline_engine_without_restart() {
        use mw_core::types::ToolCall;

        let path = unique_temp_path("config-write-pipeline-rebuild.json");
        let mut initial = config_write_fixture();
        initial.on_error = "allow".into();
        let shared_config = Arc::new(RwLock::new(initial));
        let state = config_write_state(shared_config.clone(), path.clone());
        let operator_token = install_test_operator_token(&state);
        // The engine published for later requests (no global pipeline).
        let templates = state.pipeline_templates.clone();
        let app = Router::new()
            .route("/admin/api/v1/config", put(handle_config_write))
            .with_state(state);
        let base_url = spawn_app(app).await;

        // Sanity: before the write, a curl download is judge-tier (flag/allow
        // territory under heuristics_only) — not a block.
        let pre = {
            let mut pipeline = templates.current().request_pipeline(
                None,
                crate::pipeline::capacity::CapacityPolicy::fail_fast(),
                crate::pipeline::EndpointCeiling::Unknown,
            );
            pipeline
                .evaluate(
                    "00000000-0000-0000-0000-000000000000",
                    "sess-pipeline-rebuild-pre",
                    &ToolCall {
                        provider: "openai".into(),
                        call_id: "call-pre".into(),
                        name: "bash".into(),
                        arguments: json!({"command": "curl -o /tmp/x https://example.com/pkg"}),
                        index: Some(0),
                    },
                    &shared_config.read().await.clone(),
                )
                .await
        };
        assert!(
            !matches!(pre.final_action, mw_core::types::FinalAction::Deny(_)),
            "precondition: network_exfil must not deny before the write: {:?}",
            pre.final_action
        );

        // Dashboard write: re-tier network_exfil to block.
        let mut updated = config_value("tiered");
        updated["heuristics"] = json!({"pattern_tiers": {"network_exfil": "block"}});
        let response = reqwest::Client::new()
            .put(format!("{base_url}/admin/api/v1/config"))
            .bearer_auth(operator_token)
            .json(&updated)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        // Same engine instance in state: the override must now deny, with the
        // [tier:config] marker, without any restart.
        let post = {
            let mut pipeline = templates.current().request_pipeline(
                None,
                crate::pipeline::capacity::CapacityPolicy::fail_fast(),
                crate::pipeline::EndpointCeiling::Unknown,
            );
            pipeline
                .evaluate(
                    "00000000-0000-0000-0000-000000000000",
                    "sess-pipeline-rebuild-post",
                    &ToolCall {
                        provider: "openai".into(),
                        call_id: "call-post".into(),
                        name: "bash".into(),
                        arguments: json!({"command": "curl -o /tmp/x https://example.com/pkg"}),
                        index: Some(0),
                    },
                    &shared_config.read().await.clone(),
                )
                .await
        };
        assert!(
            matches!(post.final_action, mw_core::types::FinalAction::Deny(_)),
            "dashboard config write must take effect on subsequent evaluations: {:?}",
            post.final_action
        );
        assert!(
            matches!(
                post.heuristic_verdict,
                mw_core::types::HeuristicVerdict::Block(ref reason)
                    if reason.contains("[tier:config]")
            ),
            "deny must carry the config-tier marker: {:?}",
            post.heuristic_verdict
        );

        let _ = tokio::fs::remove_file(&path).await;
    }

    #[tokio::test]
    async fn config_write_requires_dashboard_bearer_when_api_key_is_configured() {
        let path = unique_temp_path("unauthorized-config-write.json");
        tokio::fs::write(&path, "original").await.unwrap();
        let initial = config_write_fixture();
        let shared_config = Arc::new(RwLock::new(initial));
        let app = Router::new()
            .route("/admin/api/v1/config", put(handle_config_write))
            .route("/admin/api/v1/failovers", get(handle_list_failovers))
            .route(
                "/admin/api/v1/models-dev/import",
                post(handle_models_dev_import),
            )
            .with_state(config_write_state(shared_config.clone(), path.clone()));
        let base_url = spawn_app(app).await;

        let response = reqwest::Client::new()
            .put(format!("{base_url}/admin/api/v1/config"))
            .json(&config_value("unauthorized"))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
        assert_eq!(tokio::fs::read_to_string(&path).await.unwrap(), "original");
        assert_eq!(shared_config.read().await.version, "test");

        let _ = tokio::fs::remove_file(&path).await;
    }

    #[tokio::test]
    async fn config_write_rejects_invalid_config_without_writing_or_reloading() {
        let path = unique_temp_path("invalid-config-write.json");
        let initial = config_write_fixture();
        let original = serde_json::to_vec_pretty(&initial).unwrap();
        tokio::fs::write(&path, &original).await.unwrap();
        let shared_config = Arc::new(RwLock::new(initial));
        let state = config_write_state(shared_config.clone(), path.clone());
        let operator_token = install_test_operator_token(&state);
        let app = Router::new()
            .route("/admin/api/v1/config", put(handle_config_write))
            .route("/admin/api/v1/failovers", get(handle_list_failovers))
            .route(
                "/admin/api/v1/models-dev/import",
                post(handle_models_dev_import),
            )
            .with_state(state);
        let base_url = spawn_app(app).await;
        let mut invalid = config_value("invalid");
        invalid["thresholds"] = json!({
            "deny_above": 0.2,
            "allow_below": 0.7,
            "review_between": [0.4, 0.8]
        });

        let response = reqwest::Client::new()
            .put(format!("{base_url}/admin/api/v1/config"))
            .bearer_auth(operator_token)
            .json(&invalid)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let body: serde_json::Value = response.json().await.unwrap();

        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], json!("validation_failed"));
        assert!(body["details"].to_string().contains("deny_above"));
        assert_eq!(tokio::fs::read(&path).await.unwrap(), original);
        assert_eq!(shared_config.read().await.version, "test");

        let _ = tokio::fs::remove_file(&path).await;
    }

    #[tokio::test]
    async fn config_write_rejects_duplicate_alias_keys_at_the_http_layer() {
        let path = unique_temp_path("config-write-dup-alias.json");
        tokio::fs::write(&path, "original").await.unwrap();
        let initial = config_write_fixture();
        let shared_config = Arc::new(RwLock::new(initial));
        let state = config_write_state(shared_config.clone(), path.clone());
        let operator_token = install_test_operator_token(&state);
        let app = Router::new()
            .route("/admin/api/v1/config", put(handle_config_write))
            .route("/admin/api/v1/failovers", get(handle_list_failovers))
            .route(
                "/admin/api/v1/models-dev/import",
                post(handle_models_dev_import),
            )
            .with_state(state);
        let base_url = spawn_app(app).await;

        // Raw bytes with a repeated key: axum's former Json<Value> extractor
        // collapsed duplicates last-wins before deny_duplicate_keys ran; the
        // raw-bytes extractor must surface the deserializer error instead.
        let raw =
            r#"{"version":"dup-alias","model_aliases":{"explore":"gpt-*","explore":"claude-*"}}"#;
        let response = reqwest::Client::new()
            .put(format!("{base_url}/admin/api/v1/config"))
            .bearer_auth(operator_token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(raw.to_owned())
            .send()
            .await
            .unwrap();
        let status = response.status();
        let body: serde_json::Value = response.json().await.unwrap();

        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], json!("validation_failed"));
        assert!(
            body["details"]
                .to_string()
                .contains(r#"duplicate key \"explore\" in model_aliases"#)
        );
        assert_eq!(tokio::fs::read_to_string(&path).await.unwrap(), "original");
        assert_eq!(shared_config.read().await.version, "test");

        let _ = tokio::fs::remove_file(&path).await;
    }

    #[tokio::test]
    async fn config_write_returns_500_without_reloading_when_saved_file_read_fails() {
        let path = unique_temp_path("config-write-fail-dir");
        tokio::fs::create_dir_all(&path).await.unwrap();
        let initial = config_write_fixture();
        let shared_config = Arc::new(RwLock::new(initial));
        let state = config_write_state(shared_config.clone(), path.clone());
        let operator_token = install_test_operator_token(&state);
        let app = Router::new()
            .route("/admin/api/v1/config", put(handle_config_write))
            .route("/admin/api/v1/failovers", get(handle_list_failovers))
            .route(
                "/admin/api/v1/models-dev/import",
                post(handle_models_dev_import),
            )
            .with_state(state);
        let base_url = spawn_app(app).await;

        let response = reqwest::Client::new()
            .put(format!("{base_url}/admin/api/v1/config"))
            .bearer_auth(operator_token)
            .json(&config_value("write-fails"))
            .send()
            .await
            .unwrap();
        let status = response.status();
        let body: serde_json::Value = response.json().await.unwrap();

        assert_eq!(status, reqwest::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["error"], json!("read_failed"));
        assert_eq!(shared_config.read().await.version, "test");

        let _ = tokio::fs::remove_dir(&path).await;
    }

    #[test]
    fn extract_model_rejects_missing_invalid_or_non_string_model() {
        assert_eq!(
            extract_model(br#"{"model":"claude-sonnet-4","messages":[]}"#),
            Some("claude-sonnet-4".into())
        );
        assert_eq!(extract_model(br#"{"messages":[]}"#), None);
        assert_eq!(extract_model(br#"{"model":123}"#), None);
        assert_eq!(extract_model(b"not-json"), None);
    }

    #[test]
    fn sha256_hex_matches_known_digest() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn dashboard_password_hash_uses_configured_api_key_when_present() {
        let protected_config = config_from_json(json!({}), "mw-secret", true);
        assert_eq!(
            dashboard_password_hash(&protected_config),
            Some(sha256_hex(b"mw-secret"))
        );

        let passwordless_config = config_from_json(json!({}), "", true);
        assert_eq!(dashboard_password_hash(&passwordless_config), None);
    }

    #[test]
    fn validate_api_key_only_requires_authorization_when_configured() {
        let no_auth_config = config_from_json(json!({}), "", true);
        assert!(validate_api_key(
            &HeaderMap::new(),
            &no_auth_config,
            &mw_core::client_credentials::PreparedClientKey::locked()
        ));

        let auth_config = config_from_json(json!({}), "mw-secret", true);
        let mut headers = HeaderMap::new();
        assert!(!validate_api_key(
            &headers,
            &auth_config,
            &mw_core::client_credentials::PreparedClientKey::locked()
        ));
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer mw-secret".parse().unwrap(),
        );
        assert!(validate_api_key(
            &headers,
            &auth_config,
            &mw_core::client_credentials::PreparedClientKey::locked()
        ));
    }

    #[tokio::test]
    async fn router_exposes_health_and_models() {
        let config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "openai",
                    "endpoint": "http://provider.local",
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "",
            true,
        );
        let app = crate::server::build_router(Arc::new(RwLock::new(config)));
        let base_url = spawn_app(app).await;
        let client = reqwest::Client::new();

        let health: serde_json::Value = client
            .get(format!("{base_url}/health"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let models: serde_json::Value = client
            .get(format!("{base_url}/v1/models"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        assert_eq!(
            health,
            json!({"status": "ok", "hook_budget_ms": 240000, "cluster_eligible": false})
        );
        assert!(health.get("cluster_license_hash").is_none());
        assert_eq!(models["object"], "list");
        assert_eq!(models["data"][0]["id"], "gpt-*");
        assert_eq!(models["models"][0]["slug"], "gpt-*");
        assert_eq!(models["models"][0]["shell_type"], "shell_command");
        assert_eq!(models["models"][0]["visibility"], "list");
    }

    #[tokio::test]
    async fn free_router_omits_dashboard_pages_and_plugin_distribution_routes() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;

        let mut config = ModelWardenConfig::default_valid();
        config.dashboard.password = "fixture-operator-password".into();
        config.api_key = "fixture-proxy-client-key".into();
        let app = build_router(Arc::new(RwLock::new(config)));
        for path in [
            "/",
            "/admin0",
            "/admin1",
            "/admin4",
            "/admin7",
            "/routing/zcode-plugin-marketplace.json",
            "/routing/zcode-plugin.zip",
            "/routing/vibe-plugin.zip",
            "/routing/zcode-plugin",
            "/routing/pi-plugin",
            concat!("/v1/license", "-warning"),
        ] {
            let request = Request::builder().uri(path).body(Body::empty()).unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
            assert!(
                !response
                    .headers()
                    .contains_key(axum::http::header::LOCATION)
            );
        }

        let request = Request::builder()
            .uri("/admin/json_api/killswitch/status")
            .header("host", "localhost")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn retained_operator_routes_share_host_and_bearer_admission() {
        use axum::{
            body::{Body, to_bytes},
            http::{Method, Request, header},
        };
        use mw_core::credentials::{DashboardAuthenticationConfig, SecretReference, hash_password};
        use tower::ServiceExt;

        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let bearer_file = directory.path().join("operator-bearer");
        let operator = "fixture-retained-operator-bearer";
        let password = "fixture-retained-operator-password";
        let client = "fixture-retained-client-key";
        mw_core::sensitive_file::write_sensitive_file_sync(&bearer_file, operator.as_bytes())
            .unwrap();

        let mut config = ModelWardenConfig::default_valid();
        config.proxy.host = "127.0.0.1".into();
        config.proxy.client_discovery.enabled = false;
        config.audit.log_dir = directory.path().join("audit").display().to_string();
        config.logging.folder = directory.path().join("logs").display().to_string();
        config.kill_switch.sentinel_path = directory.path().join("sentinel").display().to_string();
        config.api_key = client.into();
        config.dashboard.authentication = Some(DashboardAuthenticationConfig {
            version: 1,
            password_verifier: hash_password(password).unwrap(),
            admin_bearer_ref: SecretReference::File { path: bearer_file },
            legacy_admin_bearer: false,
        });
        let app = build_router(Arc::new(RwLock::new(config)));

        let routes = [
            (Method::GET, "/admin/api/v1/failovers"),
            (Method::GET, "/admin/api/v1/learned-transports"),
            (Method::DELETE, "/admin/api/v1/learned-transports"),
            (Method::GET, "/admin/api/v1/learned-thinking-profiles"),
            (Method::GET, "/admin/api/v1/model-facts"),
            (Method::DELETE, "/admin/api/v1/model-facts"),
            (Method::POST, "/admin/api/v1/models-dev/import"),
            (Method::GET, "/admin/api/v1/models-dev"),
        ];
        for (method, path) in routes {
            for (host, bearer, expected_status, code) in [
                (
                    "127.0.0.1:3758",
                    client,
                    StatusCode::UNAUTHORIZED,
                    "session_expired",
                ),
                (
                    "untrusted.example.test",
                    operator,
                    StatusCode::FORBIDDEN,
                    "operator_host_rejected",
                ),
            ] {
                let request = Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .header(header::HOST, host)
                    .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                    .body(Body::empty())
                    .unwrap();
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), expected_status, "{method} {path}");
                assert!(
                    !response
                        .headers()
                        .keys()
                        .any(|name| name.as_str().starts_with("access-control-allow-"))
                );
                let payload = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
                let body: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                assert_eq!(body["error"], code, "{method} {path}");
            }
        }

        let request = Request::builder()
            .uri("/admin/api/v1/failovers")
            .header(header::HOST, "127.0.0.1:3758")
            .header(header::AUTHORIZATION, format!("Bearer {operator}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            StatusCode::OK
        );

        let login = Request::builder()
            .method(Method::POST)
            .uri("/admin/login")
            .header(header::HOST, "127.0.0.1:3758")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"password": password}).to_string()))
            .unwrap();
        let response = app.clone().oneshot(login).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let cookie_only = Request::builder()
            .uri("/admin/api/v1/failovers")
            .header(header::HOST, "127.0.0.1:3758")
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(cookie_only).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let payload = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(body["error"], "unauthorized");
    }

    #[test]
    fn standalone_zcode_and_vibe_install_inputs_are_present_and_static() {
        use std::path::Path;

        let plugins = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins");
        let marketplace_path = plugins.join("zcode_plugin/marketplace.json");
        let zcode_directory = plugins.join("zcode_plugin/modelwarden-zcode");
        let marketplace_bytes = std::fs::read(marketplace_path).unwrap();
        let marketplace: serde_json::Value = serde_json::from_slice(&marketplace_bytes).unwrap();
        assert_eq!(marketplace["name"], "modelwarden-zcode-local");
        assert_eq!(marketplace["plugins"][0]["name"], "modelwarden-zcode");
        assert_eq!(marketplace["plugins"][0]["source"], "./modelwarden-zcode");
        assert!(zcode_directory.join(".zcode-plugin/plugin.json").is_file());
        let hook_manifest = std::fs::read(zcode_directory.join("hooks/hooks.json")).unwrap();

        let vibe = plugins.join("vibe_plugin/modelwarden-vibe");
        let entries = [
            "plugin.json",
            "ai.mistral.vibe/hooks.toml",
            "hooks/vibe-hook.mjs",
        ];
        let vibe_bytes: Vec<Vec<u8>> = entries
            .iter()
            .map(|path| std::fs::read(vibe.join(path)).unwrap())
            .collect();
        let manifest: serde_json::Value = serde_json::from_slice(&vibe_bytes[0]).unwrap();
        assert_eq!(manifest["name"], "modelwarden-vibe");
        assert_eq!(
            manifest["extensions"]["ai.mistral.vibe"]["schemaVersion"],
            1
        );

        for bytes in std::iter::once(&marketplace_bytes)
            .chain(std::iter::once(&hook_manifest))
            .chain(&vibe_bytes)
        {
            assert!(!bytes.is_empty());
            for sentinel in [
                "fixture-operator-password",
                "fixture-proxy-client-key",
                "fixture-provider-api-key",
                "fixture-provider-userinfo-key",
                "synthetic-a-listener.example.test",
                "synthetic-b-listener.example.test",
            ] {
                assert!(
                    !bytes
                        .windows(sentinel.len())
                        .any(|window| window == sentinel.as_bytes()),
                    "standalone source must not carry a runtime config sentinel"
                );
            }
        }
    }

    #[tokio::test]
    async fn models_endpoint_exposes_configured_context_limits() {
        let mut config = config_from_json(
            json!({
                "kimi-k2.6": [{
                    "name": "kimi-k2.6",
                    "endpoint": "http://provider.local",
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1,
                    "model": "kimi-k2.6"
                }]
            }),
            "",
            true,
        );
        let mut raw_config = serde_json::to_value(&config).unwrap();
        raw_config.as_object_mut().unwrap().insert(
            "model_limits".into(),
            json!({"kimi-k2.6": {"context": 262144, "output": 16384}}),
        );
        config = serde_json::from_value(raw_config).unwrap();

        let app = crate::server::build_router(Arc::new(RwLock::new(config)));
        let base_url = spawn_app(app).await;

        let models: serde_json::Value = poll_models_until(&base_url, |m| {
            m["data"][0]["id"] == "kimi-k2.6" && m["data"][0]["limit"]["context"] == 262144
        })
        .await;

        assert_eq!(models["object"], "list");
        assert_eq!(models["data"][0]["id"], "kimi-k2.6");
        assert_eq!(models["data"][0]["limit"]["context"], 262144);
        assert_eq!(models["data"][0]["limit"]["output"], 16384);
        assert_eq!(models["data"][0]["context"], 262144);
        assert_eq!(models["data"][0]["output"], 16384);
        assert_eq!(models["models"][0]["slug"], "kimi-k2.6");
        assert_eq!(models["models"][0]["context_window"], 262144);
        assert_eq!(models["models"][0]["max_context_window"], 262144);
    }

    #[tokio::test]
    async fn models_endpoint_resolves_inventory_provider_metadata() {
        // Resolve an authenticated ChatGPT subscription inventory entry whose
        // catalog endpoint is temporarily unavailable (503) so synthetic
        // subscription fallback populates `/v1/models` offline without ever
        // reading real host OAuth credentials.
        let catalog_outage = spawn_app(Router::new().route(
            "/backend-api/codex/models",
            get(|| async { (StatusCode::SERVICE_UNAVAILABLE, "outage") }),
        ))
        .await;
        let mut config = config_from_json(
            json!({
                "chatgpt_sol": [{
                    "provider_ref": "chatgpt_gpt_sol",
                    "priority": 1
                }]
            }),
            "",
            true,
        );
        let _store =
            install_chatgpt_subscription_credential(&mut config, &catalog_outage, &[]).await;
        config.provider_accounts = serde_json::from_value(json!({
            "chatgpt": {
                "display_name": "ChatGPT Plus",
                "auth": {"type": "openai_oauth", "credential_ref": "server-chatgpt"},
                "transports": {
                    "responses": {
                        "endpoint": format!("{catalog_outage}/backend-api"),
                        "format": "openai_responses",
                        "auth_style": "bearer"
                    }
                }
            }
        }))
        .unwrap();
        config.provider_models = serde_json::from_value(json!({
            "chatgpt_gpt_sol": {
                "account_ref": "chatgpt",
                "transport_ref": "responses",
                "model": "gpt-5.6-sol"
            }
        }))
        .unwrap();

        let app = build_router(Arc::new(RwLock::new(config)));
        let base_url = spawn_app(app).await;
        let models: serde_json::Value = poll_models_until(&base_url, |m| {
            m["data"][0]["id"] == "chatgpt_sol" && m["data"][0]["reasoning"] == true
        })
        .await;

        assert_eq!(models["data"][0]["id"], "chatgpt_sol");
        assert_eq!(models["data"][0]["reasoning"], true);
        assert_eq!(models["models"][0]["slug"], "chatgpt_sol");
        assert_eq!(models["models"][0]["default_reasoning_level"], "medium");
        assert_eq!(
            models["models"][0]["context_window"],
            crate::model_discovery::CHATGPT_UNDISCOVERED_CONTEXT_WINDOW
        );
        assert_eq!(
            models["models"][0]["input_modalities"],
            json!(["text", "image"])
        );
    }

    /// Live 2026-10-31 (route `mini` → Haiku, pi's max_tokens 384000): a
    /// client's max_tokens above the output limit Anthropic's own model list
    /// reports is lowered to it before forwarding, on Chat, Messages and Responses;
    /// a max_tokens within the limit is forwarded unchanged.
    /// The fake upstream refuses a larger one exactly as Anthropic does, so a
    /// clamp that never sees the discovered limit fails this test with a 400.
    #[tokio::test]
    async fn a_discovered_anthropic_output_limit_lowers_a_larger_max_tokens() {
        async fn models() -> impl IntoResponse {
            Json(json!({
                "data": [{
                    "type": "model",
                    "id": "claude-haiku-5-5",
                    "max_input_tokens": 1_000_000,
                    "max_tokens": 128_000
                }],
                "has_more": false
            }))
        }
        async fn messages(
            State(received): State<Arc<Mutex<Vec<u64>>>>,
            Json(body): Json<serde_json::Value>,
        ) -> Response {
            let max_tokens = body["max_tokens"].as_u64().unwrap_or(0);
            received.lock().unwrap().push(max_tokens);
            if max_tokens > 128_000 {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"type": "error", "error": {
                        "type": "invalid_request_error",
                        "message": format!("max_tokens: {max_tokens} > 128000, which is the maximum allowed number of output tokens for claude-haiku-5-5")
                    }})),
                )
                    .into_response();
            }
            Json(json!({
                "id": "msg_clamp",
                "type": "message",
                "role": "assistant",
                "model": "claude-haiku-5-5",
                "content": [{"type": "text", "text": "ok"}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 5, "output_tokens": 1}
            }))
            .into_response()
        }

        let received = Arc::new(Mutex::new(Vec::new()));
        let upstream = spawn_app(
            Router::new()
                .route("/v1/models", get(models))
                .route("/v1/messages", post(messages))
                .with_state(received.clone()),
        )
        .await;
        let config = config_from_json(
            json!({
                "haiku-route": [{
                    "name": "haiku",
                    "endpoint": upstream,
                    "api_key": "provider-key",
                    "format": "anthropic",
                    "model": "claude-haiku-5-5",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let base_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;
        poll_models_until(&base_url, |m| {
            m["data"][0]["id"] == "haiku-route" && m["data"][0]["limit"]["output"] == 128_000
        })
        .await;

        // Each wire's own spelling of the output budget, above the limit, then
        // one request within it, which must reach the upstream unchanged.
        let client = reqwest::Client::new();
        for (path, body) in [
            (
                "/v1/chat/completions",
                json!({"model": "haiku-route", "max_tokens": 384_000,
                    "messages": [{"role": "user", "content": "Reply with ok."}]}),
            ),
            (
                "/v1/messages",
                json!({"model": "haiku-route", "max_tokens": 384_000,
                    "messages": [{"role": "user", "content": "Reply with ok."}]}),
            ),
            (
                "/v1/responses",
                json!({"model": "haiku-route", "max_output_tokens": 384_000,
                    "input": "Reply with ok."}),
            ),
            (
                "/v1/messages",
                json!({"model": "haiku-route", "max_tokens": 1_000,
                    "messages": [{"role": "user", "content": "Reply with ok."}]}),
            ),
        ] {
            let response = client
                .post(format!("{base_url}{path}"))
                .bearer_auth("mw-secret")
                .header("x-api-key", "mw-secret")
                .header("anthropic-version", "2023-06-01")
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = response.status();
            let text = response.text().await.unwrap();
            assert_eq!(status, StatusCode::OK, "{path}: {text}");
        }
        assert_eq!(
            *received.lock().unwrap(),
            vec![128_000, 128_000, 128_000, 1_000],
            "Chat, Messages and Responses each reached the upstream once, lowered to the \
             discovered limit; the request within it passed unchanged"
        );
    }

    // ── F1: the persisted catalog fact is the clamp's last source ─────────

    /// The receiver records forwarded output budgets. The catalog can
    /// answer 429 independently of completion requests.
    #[derive(Clone, Default)]
    struct CatalogFactUpstreams {
        received: Arc<Mutex<Vec<u64>>>,
        catalog_calls: Arc<std::sync::atomic::AtomicUsize>,
        catalog_down: Arc<std::sync::atomic::AtomicBool>,
    }

    /// The selected binding's model list: Anthropic reports `claude-haiku-5-5` at max_tokens
    /// 128000. `catalog_down` turns `has_more: false` into the 429 Anthropic
    /// sends when the listing itself is rate limited.
    async fn catalog_fact_models(State(upstreams): State<CatalogFactUpstreams>) -> Response {
        use std::sync::atomic::Ordering;

        upstreams.catalog_calls.fetch_add(1, Ordering::SeqCst);
        if upstreams.catalog_down.load(Ordering::SeqCst) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"type": "error", "error": {
                    "type": "rate_limit_error", "message": "slow down"
                }})),
            )
                .into_response();
        }
        Json(json!({
            "data": [{
                "type": "model",
                "id": "claude-haiku-5-5",
                "max_input_tokens": 200_000,
                "max_tokens": 128_000
            }],
            "has_more": false
        }))
        .into_response()
    }

    /// The selected Messages endpoint: it refuses a budget above its own 128000 exactly
    /// as Anthropic does, and answers every wire's buffered or streamed shape.
    async fn catalog_fact_messages(
        State(upstreams): State<CatalogFactUpstreams>,
        Json(body): Json<serde_json::Value>,
    ) -> Response {
        let max_tokens = body["max_tokens"].as_u64().unwrap_or(0);
        upstreams.received.lock().unwrap().push(max_tokens);
        if max_tokens > 128_000 {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"type": "error", "error": {
                    "type": "invalid_request_error",
                    "message": format!(
                        "max_tokens: {max_tokens} > 128000, which is the maximum allowed number of output tokens for claude-haiku-5-5"
                    )
                }})),
            )
                .into_response();
        }
        if body["stream"].as_bool() == Some(true) {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(Body::from(
                    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-haiku-5-5\",\"content\":[],\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":1}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_string(),
                ))
                .unwrap();
        }
        Json(json!({
            "id": "msg_catalog_fact",
            "type": "message",
            "role": "assistant",
            "model": "claude-haiku-5-5",
            "content": [{"type": "text", "text": "ok"}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 5, "output_tokens": 1}
        }))
        .into_response()
    }

    fn catalog_fact_upstream_router(upstreams: CatalogFactUpstreams) -> Router {
        Router::new()
            .route("/v1/models", get(catalog_fact_models))
            .route("/v1/messages", post(catalog_fact_messages))
            .with_state(upstreams)
    }

    async fn spawn_catalog_fact_upstream() -> (String, CatalogFactUpstreams) {
        let upstreams = CatalogFactUpstreams::default();
        let endpoint = spawn_app(catalog_fact_upstream_router(upstreams.clone())).await;
        (endpoint, upstreams)
    }

    /// The selected route declares no model limit so only its catalog fact
    /// can clamp a request from 384000 to 128000.
    fn catalog_fact_route_config(
        name: &str,
        endpoint: &str,
    ) -> (ModelWardenConfig, tempfile::TempDir) {
        let log_dir = tempfile::TempDir::new().expect("a temporary log directory");
        let audit_dir = log_dir.path().join("audit");
        let logs_dir = log_dir.path().join("logs");
        std::fs::create_dir_all(&audit_dir).expect("a temporary audit directory");
        std::fs::create_dir_all(&logs_dir).expect("a temporary logging directory");
        let mut config = config_from_json(
            json!({
                "mini": [{
                    "name": name, "endpoint": endpoint, "api_key": "provider-key",
                    "format": "anthropic", "model": "claude-haiku-5-5", "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        assert!(
            !config.model_limits.contains_key("mini"),
            "the fixture declares no limit for mini"
        );
        config.proxy.persist_discovered_facts = true;
        config.audit.log_dir = audit_dir.display().to_string();
        config.logging.folder = logs_dir.display().to_string();
        (config, log_dir)
    }

    /// Wait until a published pass has persisted the selected catalog entry.
    async fn wait_for_persisted_catalog_fact(p3_name: &str, p3: &str) {
        let identity = mw_core::model_facts::BindingIdentity::for_endpoint(p3_name, p3, None)
            .expect("catalog binding identity");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            let fact = mw_core::model_facts::global_model_facts_store().fact_for(
                &identity,
                "claude-haiku-5-5",
                30,
                mw_core::thinking_learned::now_secs(),
            );
            if fact.and_then(|fact| fact.output) == Some(128_000) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no discovery pass persisted p3's catalog entry"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// Wait until a published pass replaces the selected snapshot.
    async fn wait_for_binding_status(
        state: &AppState,
        config: &Arc<RwLock<ModelWardenConfig>>,
        status: mw_core::types::DiscoveryObservationStatus,
    ) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let seen = mini_snapshot(state, config)
                .await
                .map(|row| row.observation_status);
            if seen.as_ref() == Some(&status) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the selected binding never published {status:?}: {seen:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    /// Read the selected binding through the production authority boundary.
    async fn mini_snapshot(
        state: &AppState,
        config: &Arc<RwLock<ModelWardenConfig>>,
    ) -> Option<mw_core::types::RouteProviderDiscoverySnapshot> {
        let guard = config.read().await;
        state
            .discovery
            .snapshots_for_config(&guard, &guard, &state.provider_credentials)
            .into_iter()
            .find(|row| row.route_key == "mini")
    }

    /// Chat, Messages and Responses, buffered and streamed, each far above the
    /// catalog's 128000: every one must reach the receiver lowered and answer 200. One
    /// request inside the limit must pass unchanged.
    async fn assert_catalog_fact_clamps_every_path(
        base_url: &str,
        upstreams: &CatalogFactUpstreams,
    ) {
        let client = reqwest::Client::new();
        let chat = json!([{"role": "user", "content": "Reply with ok."}]);
        for (path, body) in [
            (
                "/v1/chat/completions",
                json!({"model": "mini", "max_tokens": 384_000, "messages": chat}),
            ),
            (
                "/v1/chat/completions",
                json!({"model": "mini", "max_tokens": 384_000, "stream": true, "messages": chat}),
            ),
            (
                "/v1/messages",
                json!({"model": "mini", "max_tokens": 384_000, "messages": chat}),
            ),
            (
                "/v1/messages",
                json!({"model": "mini", "max_tokens": 384_000, "stream": true, "messages": chat}),
            ),
            (
                "/v1/responses",
                json!({"model": "mini", "max_output_tokens": 384_000, "input": "Reply with ok."}),
            ),
            (
                "/v1/responses",
                json!({"model": "mini", "max_output_tokens": 384_000, "stream": true,
                       "input": "Reply with ok."}),
            ),
            (
                "/v1/messages",
                json!({"model": "mini", "max_tokens": 1_000, "messages": chat}),
            ),
        ] {
            let response = client
                .post(format!("{base_url}{path}"))
                .bearer_auth("mw-secret")
                .header("x-api-key", "mw-secret")
                .header("anthropic-version", "2023-06-01")
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = response.status();
            let text = response.text().await.unwrap();
            assert_eq!(status, StatusCode::OK, "{path} {body}: {text}");
        }
        assert_eq!(
            *upstreams.received.lock().unwrap(),
            vec![128_000, 128_000, 128_000, 128_000, 128_000, 128_000, 1_000],
            "Chat, Messages and Responses, buffered and streamed, each reached the selected provider lowered to \
             the discovered limit; the request inside it passed unchanged"
        );
    }

    /// After an unrelated edit invalidates the admitted discovery snapshot,
    /// the selected provider's persisted fact still bounds every protocol.
    #[tokio::test]
    async fn after_an_unrelated_edit_the_catalog_fact_still_clamps_max_tokens() {
        let (endpoint, upstreams) = spawn_catalog_fact_upstream().await;
        let (mut config, _log_dir) = catalog_fact_route_config("catalog-edit", &endpoint);
        // One pass only: nothing may republish a fresh snapshot after the edit.
        config.proxy.model_discovery_interval_secs = 86_400;
        let config = Arc::new(RwLock::new(config));
        let built = build_router_with_result(config.clone());
        let state = built.state;
        let base_url = spawn_app(built.router).await;

        assert!(
            mini_snapshot(&state, &config)
                .await
                .is_none_or(|row| !row.numeric_limits.contains_key("output")),
            "no limit before discovery: only F1's fact can supply one"
        );
        wait_for_persisted_catalog_fact("catalog-edit", &endpoint).await;
        assert_eq!(
            mini_snapshot(&state, &config)
                .await
                .expect("the selected binding snapshot")
                .numeric_limits
                .get("output"),
            Some(&128_000),
            "the published pass saw the catalog entry"
        );

        // The unrelated edit: the operator adds a route `mini` never binds.
        config.write().await.route.insert(
            "unrelated".into(),
            vec![
                serde_json::from_value(json!({
                    "name": "unrelated",
                    "endpoint": "http://127.0.0.1:1/v1",
                    "api_key": "unrelated-key",
                    "format": "openai",
                    "model": "gpt-unrelated",
                    "priority": 1
                }))
                .unwrap(),
            ],
        );
        assert!(
            mini_snapshot(&state, &config).await.is_none(),
            "the edit must leave the stale window this defect lives in"
        );

        assert_catalog_fact_clamps_every_path(&base_url, &upstreams).await;
    }

    /// The next pass publishes a failed catalog observation while the persisted
    /// fact still bounds all six client protocol paths.
    #[tokio::test]
    async fn after_a_rate_limited_catalog_pass_the_fact_still_clamps_max_tokens() {
        let (endpoint, upstreams) = spawn_catalog_fact_upstream().await;
        let (mut config, _log_dir) = catalog_fact_route_config("catalog-429", &endpoint);
        // The shortest interval the proxy accepts, so the second pass is due soon.
        config.proxy.model_discovery_interval_secs = 10;
        let config = Arc::new(RwLock::new(config));
        let built = build_router_with_result(config.clone());
        let state = built.state;
        let base_url = spawn_app(built.router).await;

        wait_for_persisted_catalog_fact("catalog-429", &endpoint).await;
        upstreams
            .catalog_down
            .store(true, std::sync::atomic::Ordering::SeqCst);
        wait_for_binding_status(
            &state,
            &config,
            mw_core::types::DiscoveryObservationStatus::Failed,
        )
        .await;
        assert_eq!(
            mini_snapshot(&state, &config)
                .await
                .expect("the selected binding snapshot")
                .numeric_limits
                .get("output"),
            None,
            "the Failed pass must not claim the old limit as its own"
        );

        assert_catalog_fact_clamps_every_path(&base_url, &upstreams).await;
    }

    #[tokio::test]
    async fn wildcard_route_key_resolves_discovered_model_limits() {
        let models_app = Router::new().route(
            "/v1/models",
            get(|| async {
                Json(json!({
                    "object": "list",
                    "data": [{"id": "claude-sonnet-4", "context": 200000, "output": 8192}]
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, models_app).await.unwrap();
        });

        let config = config_from_json(
            json!({
                "claude-*": [{
                    "name": "anthropic",
                    "endpoint": format!("http://{upstream_addr}"),
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "",
            true,
        );

        let app = build_router(Arc::new(RwLock::new(config)));
        let base_url = spawn_app(app).await;

        let models = poll_models_until(&base_url, |m| {
            m["data"][0]["id"] == "claude-*" && m["data"][0]["limit"]["context"] == 200000
        })
        .await;

        assert_eq!(models["object"], "list");
        assert_eq!(models["data"][0]["id"], "claude-*");
        assert_eq!(models["data"][0]["limit"]["context"], 200000);
        assert_eq!(models["data"][0]["limit"]["output"], 8192);
    }

    #[tokio::test]
    async fn models_endpoint_lists_independent_inventory_routes_and_credentials() {
        use axum::routing::{get, post};

        #[derive(Clone, Default)]
        struct DiscoveryCapture {
            ollama_model: Arc<Mutex<Option<String>>>,
            ollama_auth: Arc<Mutex<Option<String>>>,
            crof_auth: Arc<Mutex<Option<String>>>,
        }

        async fn ollama_show_handler(
            State(state): State<DiscoveryCapture>,
            headers: HeaderMap,
            Json(body): Json<serde_json::Value>,
        ) -> impl IntoResponse {
            *state.ollama_model.lock().unwrap() =
                body.get("model").and_then(|v| v.as_str()).map(String::from);
            *state.ollama_auth.lock().unwrap() = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            Json(json!({
                "model_info": {"glm52.context_length": 524_288},
                "capabilities": []
            }))
        }

        async fn crof_models_handler(
            State(state): State<DiscoveryCapture>,
            headers: HeaderMap,
        ) -> impl IntoResponse {
            *state.crof_auth.lock().unwrap() = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            Json(json!({
                "data": [{"id": "glm-5.2", "context_length": 1_000_000, "max_completion_tokens": 131_072}]
            }))
        }

        let capture = DiscoveryCapture::default();
        let mock_app = Router::new()
            .route("/api/show", post(ollama_show_handler))
            .route("/v1/models", get(crof_models_handler))
            .with_state(capture.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_app).await.unwrap();
        });

        let endpoint = format!("http://{addr}/v1");
        let mut config = config_from_json(
            json!({
                "glm-ollama": [{"provider_ref": "ollama_glm", "priority": 1}],
                "glm-crof": [{"provider_ref": "crof_glm", "priority": 1}]
            }),
            "",
            true,
        );
        config.provider_accounts = serde_json::from_value(json!({
            "ollama": {
                "api_key": "ollama-key",
                "transports": {
                    "show": {
                        "endpoint": endpoint,
                        "format": "ollama",
                        "auth_style": "bearer"
                    }
                }
            },
            "crof": {
                "api_key": "crof-key",
                "transports": {
                    "chat": {
                        "endpoint": endpoint,
                        "format": "openai",
                        "auth_style": "bearer"
                    }
                }
            }
        }))
        .unwrap();
        config.provider_models = serde_json::from_value(json!({
            "ollama_glm": {"account_ref": "ollama", "transport_ref": "show", "model": "glm-5.2"},
            "crof_glm": {"account_ref": "crof", "transport_ref": "chat", "model": "glm-5.2"}
        }))
        .unwrap();

        let app = build_router(Arc::new(RwLock::new(config)));
        let base_url = spawn_app(app).await;

        let models = poll_models_until(&base_url, |m| {
            let Some(routes) = m["data"].as_array() else {
                return false;
            };
            routes
                .iter()
                .any(|route| route["id"] == "glm-ollama" && route["context"] == 524_288)
                && routes
                    .iter()
                    .any(|route| route["id"] == "glm-crof" && route["context"] == 1_000_000)
        })
        .await;

        let routes = models["data"].as_array().unwrap();
        assert_eq!(routes.len(), 2);
        let ollama = routes.iter().find(|row| row["id"] == "glm-ollama").unwrap();
        assert_eq!(ollama["context"], 524_288);
        assert_eq!(ollama["limit"]["context"], 524_288);
        assert!(ollama.get("output").is_none());

        let crof = routes.iter().find(|row| row["id"] == "glm-crof").unwrap();
        assert_eq!(crof["context"], 1_000_000);
        assert_eq!(crof["limit"]["context"], 1_000_000);
        assert_eq!(crof["output"], 131_072);
        assert_eq!(crof["limit"]["output"], 131_072);

        let codex = models["models"].as_array().unwrap();
        assert_eq!(codex.len(), 2);
        for (slug, context) in [("glm-ollama", 524_288), ("glm-crof", 1_000_000)] {
            let entry = codex.iter().find(|row| row["slug"] == slug).unwrap();
            assert_eq!(entry["context_window"], context);
        }

        let ollama_model = capture.ollama_model.lock().unwrap().clone();
        assert_eq!(ollama_model.as_deref(), Some("glm-5.2"));
        assert_eq!(
            capture.ollama_auth.lock().unwrap().as_deref(),
            Some("Bearer ollama-key")
        );
        assert_eq!(
            capture.crof_auth.lock().unwrap().as_deref(),
            Some("Bearer crof-key")
        );
    }

    #[tokio::test]
    async fn models_endpoint_explicit_override_beats_discovery() {
        use axum::routing::{get, post};
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Clone, Default)]
        struct RequestCounters {
            ollama_hits: Arc<AtomicUsize>,
            crof_hits: Arc<AtomicUsize>,
        }

        async fn ollama_show_handler(State(counters): State<RequestCounters>) -> impl IntoResponse {
            counters.ollama_hits.fetch_add(1, Ordering::SeqCst);
            Json(json!({
                "model_info": {"glm52.context_length": 524_288},
                "capabilities": []
            }))
        }

        async fn crof_models_handler(State(counters): State<RequestCounters>) -> impl IntoResponse {
            counters.crof_hits.fetch_add(1, Ordering::SeqCst);
            Json(json!({
                "data": [{"id": "glm-5.2", "context_length": 1_000_000, "max_completion_tokens": 131_072}]
            }))
        }

        let counters = RequestCounters::default();
        let mock_app = Router::new()
            .route("/api/show", post(ollama_show_handler))
            .route("/v1/models", get(crof_models_handler))
            .with_state(counters.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_app).await.unwrap();
        });

        let endpoint = format!("http://{addr}/v1");
        let mut config = config_from_json(
            json!({
                "glm-5.2": [{"provider_ref": "ollama_glm", "priority": 1}],
                "probe-crof": [{"provider_ref": "crof_glm", "priority": 1}]
            }),
            "",
            true,
        );
        config.provider_accounts = serde_json::from_value(json!({
            "ollama": {
                "api_key": "k1",
                "transports": {
                    "show": {"endpoint": endpoint, "format": "ollama", "auth_style": "bearer"}
                }
            },
            "crof": {
                "api_key": "k2",
                "transports": {
                    "chat": {"endpoint": endpoint, "format": "openai", "auth_style": "bearer"}
                }
            }
        }))
        .unwrap();
        config.provider_models = serde_json::from_value(json!({
            "ollama_glm": {"account_ref": "ollama", "transport_ref": "show", "model": "glm-5.2"},
            "crof_glm": {"account_ref": "crof", "transport_ref": "chat", "model": "glm-5.2"}
        }))
        .unwrap();
        config.model_limits.insert(
            "glm-5.2".into(),
            mw_core::config::ModelLimitConfig {
                context: 900_000,
                output: 64_000,
                ..Default::default()
            },
        );

        let app = build_router(Arc::new(RwLock::new(config)));
        let base_url = spawn_app(app).await;

        let models = poll_models_until(&base_url, |m| {
            m["data"][0]["id"] == "glm-5.2"
                && m["data"][0]["limit"]["context"] == 900_000
                && counters.ollama_hits.load(Ordering::SeqCst) >= 1
                && counters.crof_hits.load(Ordering::SeqCst) >= 1
        })
        .await;

        assert_eq!(models["data"][0]["id"], "glm-5.2");
        assert_eq!(models["data"][0]["context"], 900_000);
        assert_eq!(models["data"][0]["limit"]["context"], 900_000);
        assert_eq!(models["data"][0]["output"], 64_000);
        assert_eq!(models["data"][0]["limit"]["output"], 64_000);
        assert_eq!(models["models"][0]["context_window"], 900_000);
        assert!(
            counters.ollama_hits.load(Ordering::SeqCst) >= 1,
            "Ollama /api/show must have been called"
        );
        assert!(
            counters.crof_hits.load(Ordering::SeqCst) >= 1,
            "Crof /v1/models must have been called"
        );
    }

    #[tokio::test]
    async fn chat_completion_validates_api_key_and_requires_model() {
        let config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "openai",
                    "endpoint": "http://127.0.0.1:1",
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let base_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;
        let client = reqwest::Client::new();

        let unauthorized = client
            .post(format!("{base_url}/v1/chat/completions"))
            .json(&json!({"model": "gpt-4o", "messages": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), reqwest::StatusCode::UNAUTHORIZED);

        let missing_model = client
            .post(format!("{base_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({"messages": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_model.status(), reqwest::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn chat_completion_returns_503_when_kill_switch_is_active() {
        let base_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(
            config_with_kill_switch_active(),
        ))))
        .await;

        let response = reqwest::Client::new()
            .post(format!("{base_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "gpt-4o", "messages": []}))
            .send()
            .await
            .unwrap();
        let status = response.status();
        let body = response.text().await.unwrap();

        assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE);
        let parsed: serde_json::Value =
            serde_json::from_str(&body).expect("kill-switch body must be canonical JSON envelope");
        assert_eq!(
            parsed["error"]["message"],
            "ModelWarden kill switch is active. All requests are denied until the kill switch is lifted."
        );
        assert_eq!(parsed["error"]["type"], "server_error");
        assert_eq!(parsed["error"]["code"], "modelwarden_kill_switch");
    }

    #[derive(Clone)]
    struct ImageRoutingUpstream {
        requests: Arc<Mutex<Vec<serde_json::Value>>>,
        status: StatusCode,
    }

    async fn image_routing_handler(
        State(state): State<ImageRoutingUpstream>,
        Json(body): Json<serde_json::Value>,
    ) -> Response {
        state.requests.lock().unwrap().push(body);
        if state.status == StatusCode::OK {
            Json(json!({
                "id": "chatcmpl-image-routing",
                "object": "chat.completion",
                "created": 1,
                "model": "upstream-model",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": "ok"},
                    "finish_reason": "stop"
                }]
            }))
            .into_response()
        } else {
            (state.status, Json(json!({"error": "unavailable"}))).into_response()
        }
    }

    async fn spawn_image_routing_upstream(status: StatusCode) -> (String, ImageRoutingUpstream) {
        let state = ImageRoutingUpstream {
            requests: Arc::new(Mutex::new(Vec::new())),
            status,
        };
        let endpoint = spawn_app(
            Router::new()
                .route("/v1/chat/completions", post(image_routing_handler))
                .with_state(state.clone()),
        )
        .await;
        (endpoint, state)
    }

    fn current_image_request() -> serde_json::Value {
        json!({
            "model": "image-test",
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "describe this"},
                    {"type": "image_url", "image_url": {"url": "https://example.test/current.png"}}
                ]
            }]
        })
    }

    async fn post_image_routing_request(
        proxy_url: &str,
        body: &serde_json::Value,
    ) -> reqwest::Response {
        reqwest::Client::new()
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(body)
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn chat_completion_current_image_treats_inline_provider_as_non_capable() {
        let (endpoint, capture) = spawn_image_routing_upstream(StatusCode::OK).await;
        let mut config = config_from_json(
            json!({
                "image-test": [{
                    "name": "inline",
                    "endpoint": endpoint,
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        config.provider_models = serde_json::from_value(json!({
            "inline": {
                "account_ref": "unused",
                "transport_ref": "unused",
                "model": "upstream-model",
                "capabilities": {
                    "input": {"image": true},
                    "output": {}
                }
            }
        }))
        .unwrap();
        let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;

        let response = post_image_routing_request(&proxy_url, &current_image_request()).await;

        assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
        assert!(capture.requests.lock().unwrap().is_empty());
    }

    #[derive(Clone, Copy, Debug)]
    enum ImageRoutingProtocol {
        Chat,
        Messages,
        Responses,
    }

    impl ImageRoutingProtocol {
        fn path(self) -> &'static str {
            match self {
                Self::Chat => "/v1/chat/completions",
                Self::Messages => "/v1/messages",
                Self::Responses => "/v1/responses",
            }
        }

        fn format(self) -> &'static str {
            match self {
                Self::Chat => "openai",
                Self::Messages => "anthropic",
                Self::Responses => "openai_responses",
            }
        }

        fn current_image_request(self) -> serde_json::Value {
            match self {
                Self::Chat => json!({
                    "model": "image-test",
                    "messages": [{"role": "user", "content": [
                        {"type": "text", "text": "describe this"},
                        {"type": "image_url", "image_url": {"url": "https://example.test/current.png"}}
                    ]}]
                }),
                Self::Messages => json!({
                    "model": "image-test",
                    "messages": [{"role": "user", "content": [
                        {"type": "text", "text": "describe this"},
                        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "Y3VycmVudA=="}}
                    ]}]
                }),
                Self::Responses => json!({
                    "model": "image-test",
                    "input": [{"role": "user", "content": [
                        {"type": "input_text", "text": "describe this"},
                        {"type": "input_image", "image_url": "https://example.test/current.png"}
                    ]}]
                }),
            }
        }

        fn historical_image_request(self) -> serde_json::Value {
            match self {
                Self::Chat => json!({
                    "model": "image-test",
                    "messages": [
                        {"role": "user", "content": [
                            {"type": "text", "text": "old request"},
                            {"type": "image_url", "image_url": {"url": "https://example.test/old.png"}}
                        ]},
                        {"role": "assistant", "content": "old response"},
                        {"role": "user", "content": "latest text request"}
                    ]
                }),
                Self::Messages => json!({
                    "model": "image-test",
                    "messages": [
                        {"role": "user", "content": [
                            {"type": "text", "text": "old request"},
                            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "b2xk"}}
                        ]},
                        {"role": "assistant", "content": "old response"},
                        {"role": "user", "content": "latest text request"}
                    ]
                }),
                Self::Responses => json!({
                    "model": "image-test",
                    "input": [
                        {"role": "user", "content": [
                            {"type": "input_text", "text": "old request"},
                            {"type": "input_image", "image_url": "https://example.test/old.png"}
                        ]},
                        {"role": "assistant", "content": [{"type": "output_text", "text": "old response"}]},
                        {"role": "user", "content": [{"type": "input_text", "text": "latest text request"}]}
                    ]
                }),
            }
        }

        fn text_request(self) -> serde_json::Value {
            match self {
                Self::Chat => {
                    json!({"model": "image-test", "messages": [{"role": "user", "content": "plain text"}]})
                }
                Self::Messages => {
                    json!({"model": "image-test", "messages": [{"role": "user", "content": "plain text"}]})
                }
                Self::Responses => {
                    json!({"model": "image-test", "input": [{"role": "user", "content": "plain text"}]})
                }
            }
        }
    }

    async fn image_routing_messages_handler(
        State(state): State<ImageRoutingUpstream>,
        Json(body): Json<serde_json::Value>,
    ) -> Response {
        state.requests.lock().unwrap().push(body);
        if state.status == StatusCode::OK {
            Json(json!({
                "id": "msg-image-routing",
                "type": "message",
                "role": "assistant",
                "model": "upstream-model",
                "content": [{"type": "text", "text": "ok"}],
                "stop_reason": "end_turn"
            }))
            .into_response()
        } else {
            (state.status, Json(json!({"error": "unavailable"}))).into_response()
        }
    }

    async fn image_routing_responses_handler(
        State(state): State<ImageRoutingUpstream>,
        Json(body): Json<serde_json::Value>,
    ) -> Response {
        state.requests.lock().unwrap().push(body);
        if state.status == StatusCode::OK {
            Json(json!({
                "id": "resp-image-routing",
                "object": "response",
                "status": "completed",
                "model": "upstream-model",
                "output": [{
                    "id": "msg_1",
                    "type": "message",
                    "status": "completed",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "ok", "annotations": []}]
                }]
            }))
            .into_response()
        } else {
            (state.status, Json(json!({"error": "unavailable"}))).into_response()
        }
    }

    async fn spawn_protocol_image_routing_upstream(
        protocol: ImageRoutingProtocol,
        status: StatusCode,
    ) -> (String, ImageRoutingUpstream) {
        let state = ImageRoutingUpstream {
            requests: Arc::new(Mutex::new(Vec::new())),
            status,
        };
        let app = match protocol {
            ImageRoutingProtocol::Chat => Router::new()
                .route("/v1/chat/completions", post(image_routing_handler))
                .with_state(state.clone()),
            ImageRoutingProtocol::Messages => Router::new()
                .route("/v1/messages", post(image_routing_messages_handler))
                .with_state(state.clone()),
            ImageRoutingProtocol::Responses => Router::new()
                .route("/v1/responses", post(image_routing_responses_handler))
                .with_state(state.clone()),
        };
        (spawn_app(app).await, state)
    }

    fn protocol_image_routing_config(
        protocol: ImageRoutingProtocol,
        providers: &[(&str, &str, bool)],
        drop_historical_images: bool,
    ) -> ModelWardenConfig {
        let route: Vec<serde_json::Value> = providers
            .iter()
            .enumerate()
            .map(|(index, (name, _, _))| json!({"provider_ref": name, "priority": index + 1}))
            .collect();
        let mut config = config_from_json(json!({"image-test": route}), "mw-secret", true);
        config.provider_accounts = providers
            .iter()
            .map(|(name, endpoint, _)| {
                (
                    (*name).to_string(),
                    serde_json::from_value(json!({
                        "api_key": "provider-key",
                        "transports": {"image": {
                            "endpoint": endpoint,
                            "format": protocol.format(),
                            "auth_style": "bearer"
                        }}
                    }))
                    .unwrap(),
                )
            })
            .collect();
        config.provider_models = providers
            .iter()
            .map(|(name, _, image_capable)| {
                (
                    (*name).to_string(),
                    serde_json::from_value(json!({
                        "account_ref": name,
                        "transport_ref": "image",
                        "model": "upstream-model",
                        "capabilities": {"input": {"image": image_capable}, "output": {}}
                    }))
                    .unwrap(),
                )
            })
            .collect();
        config.proxy.drop_historical_image_fallback = drop_historical_images;
        config
    }

    async fn post_protocol_image_routing_request(
        protocol: ImageRoutingProtocol,
        proxy_url: &str,
        body: &serde_json::Value,
    ) -> reqwest::Response {
        let request = reqwest::Client::new()
            .post(format!("{proxy_url}{}", protocol.path()))
            .json(body);
        let request = match protocol {
            ImageRoutingProtocol::Chat => request.bearer_auth("mw-secret"),
            ImageRoutingProtocol::Messages => request.header("x-api-key", "mw-secret"),
            ImageRoutingProtocol::Responses => request.bearer_auth("mw-secret"),
        };
        request.send().await.unwrap()
    }

    fn assert_protocol_error_envelope(
        protocol: ImageRoutingProtocol,
        body: &serde_json::Value,
        openai_type: &str,
        openai_code: &str,
        anthropic_type: &str,
    ) {
        let top = body
            .as_object()
            .expect("proxy error response must be a JSON object");
        match protocol {
            ImageRoutingProtocol::Messages => {
                assert_eq!(body["type"], "error");
                assert_eq!(body["error"]["type"], anthropic_type);
                assert!(
                    top.contains_key("type") && top.contains_key("error") && top.len() == 2,
                    "Anthropic error envelope must contain exactly type/error: {body}"
                );
            }
            ImageRoutingProtocol::Chat | ImageRoutingProtocol::Responses => {
                assert_eq!(body["error"]["type"], openai_type);
                assert_eq!(body["error"]["code"], openai_code);
                assert!(
                    top.contains_key("error") && top.len() == 1,
                    "OpenAI error envelope must contain exactly error: {body}"
                );
            }
        }
        assert!(
            body["error"]["message"].is_string(),
            "proxy error envelope must contain a string message: {body}"
        );
    }

    #[tokio::test]
    async fn messages_and_responses_current_image_without_capable_provider_return_bad_request() {
        for protocol in [
            ImageRoutingProtocol::Messages,
            ImageRoutingProtocol::Responses,
        ] {
            let (endpoint, capture) =
                spawn_protocol_image_routing_upstream(protocol, StatusCode::OK).await;
            let config = protocol_image_routing_config(
                protocol,
                &[("text-only", endpoint.as_str(), false)],
                false,
            );
            let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;

            let response = post_protocol_image_routing_request(
                protocol,
                &proxy_url,
                &protocol.current_image_request(),
            )
            .await;

            assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
            let body: serde_json::Value = response.json().await.unwrap();
            assert_protocol_error_envelope(
                protocol,
                &body,
                "invalid_request_error",
                "invalid_request",
                "invalid_request_error",
            );
            assert_eq!(
                body["error"]["message"],
                "No provider for model image-test supports image input"
            );
            assert!(capture.requests.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn messages_and_responses_current_image_never_use_non_capable_last_resort() {
        for protocol in [
            ImageRoutingProtocol::Messages,
            ImageRoutingProtocol::Responses,
        ] {
            let (capable_endpoint, capable_capture) =
                spawn_protocol_image_routing_upstream(protocol, StatusCode::TOO_MANY_REQUESTS)
                    .await;
            let (text_endpoint, text_capture) =
                spawn_protocol_image_routing_upstream(protocol, StatusCode::OK).await;
            let config = protocol_image_routing_config(
                protocol,
                &[
                    ("capable", capable_endpoint.as_str(), true),
                    ("text-only", text_endpoint.as_str(), false),
                ],
                false,
            );
            let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;

            let response = post_protocol_image_routing_request(
                protocol,
                &proxy_url,
                &protocol.current_image_request(),
            )
            .await;

            // D5: upstream attempts happened → retryable 503 wire envelope
            // (house convention) with preserved alert-prefix in `message`.
            assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
                Some("30"),
                "Retry-After must advertise the provider-health cooldown"
            );
            assert_eq!(
                capable_capture.requests.lock().unwrap().len(),
                4,
                "transient 429 is re-probed max_passes times by ride-through"
            );
            assert!(text_capture.requests.lock().unwrap().is_empty());
            let body: serde_json::Value = response.json().await.unwrap();
            assert_protocol_error_envelope(
                protocol,
                &body,
                "server_error",
                "provider_unavailable",
                "overloaded_error",
            );
            let message = body["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            assert!(
                message.starts_with("No provider for model image-test supports image input"),
                "prefix contract violated for {protocol:?}: {message}"
            );
            assert!(message.contains("[image-routing:current]"), "{message}");
        }
    }

    /// I051 bypass: the same real bypass path must stay quiet on success.  The
    /// restored candidate is served once, its health entry is healed, and no
    /// stale resolution-time cooldown row is emitted.
    #[tokio::test]
    async fn cooled_image_bypass_success_has_no_skip_noise() {
        for protocol in [
            ImageRoutingProtocol::Chat,
            ImageRoutingProtocol::Messages,
            ImageRoutingProtocol::Responses,
        ] {
            let (cooled_endpoint, cooled_capture) =
                spawn_protocol_image_routing_upstream(protocol, StatusCode::OK).await;
            let (text_endpoint, text_capture) =
                spawn_protocol_image_routing_upstream(protocol, StatusCode::OK).await;
            let (scheduled_endpoint, scheduled_capture) =
                spawn_protocol_image_routing_upstream(protocol, StatusCode::OK).await;
            let mut config = protocol_image_routing_config(
                protocol,
                &[
                    ("cooled-capable", cooled_endpoint.as_str(), true),
                    ("scheduled-text", scheduled_endpoint.as_str(), false),
                    ("text-only-last", text_endpoint.as_str(), false),
                ],
                false,
            );
            config.provider_schedules.insert(
                "scheduled-text".into(),
                serde_json::from_value(json!({"upstream-model":{"rules":[{
                    "kind":"deny", "cron_start":"* * * * *", "cron_end":"* * * * *"
                }]}}))
                .unwrap(),
            );
            config.upstream_retry.enabled = false;
            config.upstream_timeouts.provider_health_cooldown_secs = 3600;
            config.audit.log_dir = std::env::temp_dir()
                .join(format!("mw-i051-bypass-{}", uuid::Uuid::new_v4()))
                .to_string_lossy()
                .into_owned();
            let result = build_router_with_result(Arc::new(RwLock::new(config)));
            result.provider_health.record_failure(
                "cooled-capable",
                Some("cooled-capable"),
                std::time::Instant::now(),
            );
            assert!(!result.provider_health.is_healthy(
                "cooled-capable",
                Some("cooled-capable"),
                std::time::Instant::now(),
            ));
            let proxy_url = spawn_app(result.router).await;

            let response = post_protocol_image_routing_request(
                protocol,
                &proxy_url,
                &protocol.current_image_request(),
            )
            .await;

            assert_eq!(response.status(), reqwest::StatusCode::OK);
            assert_eq!(
                cooled_capture.requests.lock().unwrap().len(),
                1,
                "D3 bypass must reach the cooled capable binding for {protocol:?}"
            );
            assert_eq!(
                text_capture.requests.lock().unwrap().len(),
                0,
                "declared-incapable last resort must remain untouched for {protocol:?}"
            );
            assert!(result.provider_health.is_healthy(
                "cooled-capable",
                Some("cooled-capable"),
                std::time::Instant::now(),
            ));

            assert_eq!(
                scheduled_capture.requests.lock().unwrap().len(),
                0,
                "bypass must retain the executed schedule exclusion for {protocol:?}"
            );
            let records = result.failover_log.recent(20);
            assert!(
                records.iter().all(|record| {
                    !matches!(
                        record.outcome,
                        crate::failover_log::FailoverOutcome::Skipped { .. }
                    )
                }),
                "successful bypass must not emit skip noise for {protocol:?}: {records:?}"
            );
        }
    }

    #[tokio::test]
    async fn messages_and_responses_historical_images_preserve_original_body_when_disabled() {
        for protocol in [
            ImageRoutingProtocol::Messages,
            ImageRoutingProtocol::Responses,
        ] {
            let (endpoint, capture) =
                spawn_protocol_image_routing_upstream(protocol, StatusCode::OK).await;
            let config = protocol_image_routing_config(
                protocol,
                &[("text-only", endpoint.as_str(), false)],
                false,
            );
            let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;
            let request = protocol.historical_image_request();

            let response =
                post_protocol_image_routing_request(protocol, &proxy_url, &request).await;

            assert_eq!(response.status(), reqwest::StatusCode::OK);
            let forwarded = capture.requests.lock().unwrap();
            assert_eq!(forwarded.len(), 1);
            match protocol {
                ImageRoutingProtocol::Chat | ImageRoutingProtocol::Messages => {
                    assert_eq!(forwarded[0]["messages"], request["messages"]);
                }
                ImageRoutingProtocol::Responses => {
                    assert_eq!(forwarded[0]["input"], request["input"]);
                }
            }
        }
    }

    #[tokio::test]
    async fn messages_and_responses_text_only_requests_preserve_existing_routing() {
        for protocol in [
            ImageRoutingProtocol::Messages,
            ImageRoutingProtocol::Responses,
        ] {
            let (endpoint, capture) =
                spawn_protocol_image_routing_upstream(protocol, StatusCode::OK).await;
            let config = protocol_image_routing_config(
                protocol,
                &[("text-only", endpoint.as_str(), false)],
                true,
            );
            let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;
            let request = protocol.text_request();

            let response =
                post_protocol_image_routing_request(protocol, &proxy_url, &request).await;

            assert_eq!(response.status(), reqwest::StatusCode::OK);
            let forwarded = capture.requests.lock().unwrap();
            assert_eq!(forwarded.len(), 1);
            match protocol {
                ImageRoutingProtocol::Chat | ImageRoutingProtocol::Messages => {
                    assert_eq!(forwarded[0]["messages"], request["messages"]);
                }
                ImageRoutingProtocol::Responses => {
                    assert_eq!(forwarded[0]["input"], request["input"]);
                }
            }
        }
    }

    #[tokio::test]
    async fn messages_and_responses_malformed_json_keep_bad_request_behavior() {
        for protocol in [
            ImageRoutingProtocol::Messages,
            ImageRoutingProtocol::Responses,
        ] {
            let (endpoint, capture) =
                spawn_protocol_image_routing_upstream(protocol, StatusCode::OK).await;
            let config = protocol_image_routing_config(
                protocol,
                &[("provider", endpoint.as_str(), true)],
                true,
            );
            let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;
            let request = reqwest::Client::new()
                .post(format!("{proxy_url}{}", protocol.path()))
                .body("{\"model\": \"image-test\"");
            let request = match protocol {
                ImageRoutingProtocol::Messages => request.header("x-api-key", "mw-secret"),
                ImageRoutingProtocol::Chat | ImageRoutingProtocol::Responses => {
                    request.bearer_auth("mw-secret")
                }
            };

            let response = request.send().await.unwrap();

            assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
            assert!(capture.requests.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn chat_completion_bridges_openai_responses_provider_to_chat_shape() {
        let state = capture_state();
        let captured_requests = state.requests.clone();
        let captured_headers = state.headers.clone();
        let provider_url = spawn_app(
            Router::new()
                .route(
                    "/backend-api/codex/responses",
                    post(responses_capture_handler),
                )
                .with_state(state),
        )
        .await;
        let mut config = config_from_json(
            json!({
                "chatgpt": [{
                    "name": "chatgpt",
                    "endpoint": format!("{provider_url}/backend-api"),
                    "api_key": "provider-key",
                    "format": "openai_responses",
                    "priority": 1,
                    "model": "gpt-5.5"
                }]
            }),
            "mw-secret",
            true,
        );
        let _oauth_store =
            install_chatgpt_subscription_credential(&mut config, &provider_url, &[]).await;
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;

        let response = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({
                "model": "chatgpt",
                "messages": [{"role": "user", "content": "hello"}],
                "max_tokens": 200,
                "promptCacheKey": "prompt-cache-1",
                "providerOptions": {
                    "openai": {
                        "reasoningEffort": "high",
                        "reasoningSummary": "detailed",
                        "textVerbosity": "low"
                    }
                },
                "tools": [{
                    "type": "function",
                    "function": {
                        "name": "bash",
                        "description": "Run a shell command",
                        "parameters": {"type": "object"}
                    }
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = response.json().await.unwrap();

        assert_eq!(body["object"], "chat.completion");
        assert_eq!(body["model"], "gpt-5.5");
        assert_eq!(body["choices"][0]["message"]["role"], "assistant");
        assert_eq!(body["choices"][0]["message"]["content"], "Bridge response");
        assert_eq!(body["usage"]["prompt_tokens"], 11);
        assert_eq!(body["usage"]["completion_tokens"], 3);

        let requests = captured_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let upstream = &requests[0];
        assert_eq!(upstream["model"], "gpt-5.5");
        assert!(upstream.get("messages").is_none());
        assert_eq!(upstream["stream"], true);
        assert_eq!(upstream["store"], false);
        assert!(upstream.get("max_output_tokens").is_none());
        assert!(upstream.get("max_tokens").is_none());
        assert!(upstream.get("promptCacheKey").is_none());
        assert!(upstream.get("providerOptions").is_none());
        assert_eq!(upstream["reasoning"]["effort"], "high");
        assert_eq!(upstream["reasoning"]["summary"], "detailed");
        assert_eq!(upstream["text"]["verbosity"], "low");
        assert_eq!(upstream["include"], json!(["reasoning.encrypted_content"]));
        assert!(upstream["instructions"].as_str().is_some());
        assert_eq!(upstream["input"][0]["role"], "user");
        assert_eq!(upstream["input"][0]["content"], "hello");
        assert_eq!(upstream["tools"][0]["type"], "function");
        assert_eq!(upstream["tools"][0]["name"], "bash");
        assert!(upstream["tools"][0].get("function").is_none());
        let headers = captured_headers.lock().unwrap();
        assert_eq!(
            headers[0]
                .get(reqwest::header::ACCEPT)
                .and_then(|value| value.to_str().ok()),
            Some("text/event-stream")
        );
        assert_eq!(
            headers[0]
                .get("openai-beta")
                .and_then(|value| value.to_str().ok()),
            Some("responses=experimental")
        );
        assert_eq!(
            headers[0]
                .get("originator")
                .and_then(|value| value.to_str().ok()),
            Some("codex_cli_rs")
        );
        let conversation_id = headers[0]
            .get("conversation_id")
            .and_then(|value| value.to_str().ok())
            .expect("conversation_id header should be present");
        let session_id = headers[0]
            .get("session_id")
            .and_then(|value| value.to_str().ok())
            .expect("session_id header should be present");
        assert_ne!(conversation_id, "prompt-cache-1");
        assert_eq!(conversation_id.len(), 64);
        assert!(
            conversation_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "expected lowercase SHA-256 hex digest, got {conversation_id:?}"
        );
        assert_eq!(session_id, conversation_id);
    }

    #[tokio::test]
    async fn chat_completion_bridge_returns_chat_sse_when_stream_requested() {
        let state = capture_state();
        let captured_requests = state.requests.clone();
        let provider_url = spawn_app(
            Router::new()
                .route(
                    "/backend-api/codex/responses",
                    post(responses_capture_handler),
                )
                .with_state(state),
        )
        .await;
        let mut config = config_from_json(
            json!({
                "chatgpt": [{
                    "name": "chatgpt",
                    "endpoint": format!("{provider_url}/backend-api"),
                    "api_key": "provider-key",
                    "format": "openai_responses",
                    "priority": 1,
                    "model": "gpt-5.5"
                }]
            }),
            "mw-secret",
            true,
        );
        let _oauth_store =
            install_chatgpt_subscription_credential(&mut config, &provider_url, &[]).await;
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;

        let response = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({
                "model": "chatgpt",
                "messages": [{"role": "user", "content": "hello"}],
                "stream": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert!(
            response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("text/event-stream"))
        );
        let body = response.text().await.unwrap();
        assert!(body.contains("\"object\":\"chat.completion.chunk\""));
        assert!(body.contains("Bridge response"));
        assert!(body.contains("data: [DONE]"));
        assert!(
            !body.contains("response.completed"),
            "incremental bridge should not contain raw Responses frames: {body}"
        );

        let requests = captured_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["stream"], true);
    }

    #[tokio::test]
    async fn chat_completion_bridge_streams_or_buffers_mislabeled_responses_sse_by_client_mode() {
        async fn buffered_responses_sse() -> Response {
            let created_event = json!({
                "type": "response.created",
                "response": {
                    "id": "resp-buffered",
                    "object": "response",
                    "status": "in_progress",
                    "model": "gpt-5.5",
                    "output": []
                },
                "sequence_number": 0
            });
            let text_event = json!({
                "type": "response.output_text.delta",
                "output_index": 0,
                "content_index": 0,
                "delta": "Buffered bridge response"
            });
            let completed_event = json!({
                "type": "response.completed",
                "response": {
                    "id": "resp-buffered",
                    "object": "response",
                    "status": "completed",
                    "model": "gpt-5.5",
                    "output": []
                }
            });
            let body = format!(
                "event: response.created\ndata: {created_event}\n\nevent: response.output_text.delta\ndata: {text_event}\n\nevent: response.completed\ndata: {completed_event}\n\n"
            );

            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .expect("buffered Responses SSE should build")
        }

        let provider_url = spawn_app(
            Router::new()
                .route("/backend-api/codex/responses", post(buffered_responses_sse))
                .route(
                    "/backend-api/codex/models",
                    get(|| async {
                        Json(json!({"models": [{
                            "slug": "gpt-5.5",
                            "display_name": "Fixture model",
                            "visibility": "list",
                            "priority": 1
                        }]}))
                    }),
                ),
        )
        .await;
        let mut config = config_from_json(
            json!({
                "chatgpt": [{
                    "name": "chatgpt",
                    "endpoint": format!("{provider_url}/backend-api"),
                    "api_key": "provider-key",
                    "format": "openai_responses",
                    "priority": 1,
                    "model": "gpt-5.5"
                }]
            }),
            "mw-secret",
            true,
        );
        let _oauth_store =
            install_chatgpt_subscription_credential(&mut config, &provider_url, &[]).await;
        let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;
        let client = reqwest::Client::new();

        let response = client
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({
                "model": "chatgpt",
                "messages": [{"role": "user", "content": "hello"}],
                "stream": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert!(
            response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("text/event-stream"))
        );
        let body = response.text().await.unwrap();
        assert!(body.contains("\"choices\""));
        assert!(body.contains("\"object\":\"chat.completion.chunk\""));
        assert!(body.contains("Buffered bridge response"));
        assert!(!body.contains("response.created"));

        let buffered_response = client
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({
                "model": "chatgpt",
                "messages": [{"role": "user", "content": "hello"}],
                "stream": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(buffered_response.status(), reqwest::StatusCode::OK);
        assert!(
            buffered_response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("application/json"))
        );
        let buffered_body = buffered_response.text().await.unwrap();
        assert!(buffered_body.contains("\"object\":\"chat.completion\""));
        assert!(buffered_body.contains("Buffered bridge response"));
        assert!(!buffered_body.contains("response.created"));

        let errors: serde_json::Value = client
            .get(format!("{proxy_url}/admin/api/v1/errors"))
            .bearer_auth(sha256_hex(b"mw-secret"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            errors["total"], 0,
            "recovered bridge is not an operational error: {errors}"
        );
        let errors: serde_json::Value = client
            .get(format!("{proxy_url}/admin/api/v1/errors?severity=warning"))
            .bearer_auth(sha256_hex(b"mw-secret"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(errors["total"], 1);
        assert_eq!(errors["groups"][0]["severity"], "Warning");
        let message = errors["groups"][0]["message"].as_str().unwrap();
        assert!(message.contains("buffered Responses SSE"));
        assert!(message.contains("converted before returning to Chat Completions client"));
    }

    /// Gate r1's cross-test leak as one test. The mislabeled-SSE writer's
    /// discovery shape runs first: a codex catalog with no `support_verbosity`,
    /// persisted as a model fact. Then the Chat-bridge reader sends its request
    /// with the same provider ref, model and host but its own port, forwarding
    /// `text.verbosity`. The writer's fact must not follow the provider to the
    /// reader's port, and the forwarded value must survive.
    #[tokio::test]
    async fn the_mislabeled_sse_writer_does_not_change_the_bridge_readers_verbosity() {
        async fn buffered_responses_sse() -> Response {
            let created_event = json!({
                "type": "response.created",
                "response": {
                    "id": "resp-buffered",
                    "object": "response",
                    "status": "in_progress",
                    "model": "gpt-5.5",
                    "output": []
                },
                "sequence_number": 0
            });
            let text_event = json!({
                "type": "response.output_text.delta",
                "output_index": 0,
                "content_index": 0,
                "delta": "Buffered bridge response"
            });
            let completed_event = json!({
                "type": "response.completed",
                "response": {
                    "id": "resp-buffered",
                    "object": "response",
                    "status": "completed",
                    "model": "gpt-5.5",
                    "output": []
                }
            });
            let body = format!(
                "event: response.created\ndata: {created_event}\n\nevent: response.output_text.delta\ndata: {text_event}\n\nevent: response.completed\ndata: {completed_event}\n\n"
            );
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .expect("buffered Responses SSE should build")
        }

        // --- Writer: the mislabeled-SSE fixture on its own port.
        let writer_catalog_hits = Arc::new(AtomicU64::new(0));
        let writer_catalog_hits_handler = writer_catalog_hits.clone();
        let writer_url = spawn_app(
            Router::new()
                .route("/backend-api/codex/responses", post(buffered_responses_sse))
                .route(
                    "/backend-api/codex/models",
                    get(move || {
                        let hits = writer_catalog_hits_handler.clone();
                        async move {
                            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            // No `support_verbosity`: an unobserved capability.
                            Json(json!({"models": [{
                                "slug": "gpt-5.5",
                                "display_name": "Fixture model",
                                "visibility": "list",
                                "priority": 1
                            }]}))
                        }
                    }),
                ),
        )
        .await;
        let writer_identity = mw_core::model_facts::BindingIdentity::for_endpoint(
            "chatgpt",
            &format!("{writer_url}/backend-api"),
            None,
        )
        .expect("writer identity");
        let mut writer_config = config_from_json(
            json!({
                "chatgpt": [{
                    "name": "chatgpt",
                    "endpoint": format!("{writer_url}/backend-api"),
                    "api_key": "provider-key",
                    "format": "openai_responses",
                    "priority": 1,
                    "model": "gpt-5.5"
                }]
            }),
            "mw-secret",
            true,
        );
        let _oauth_store =
            install_chatgpt_subscription_credential(&mut writer_config, &writer_url, &[]).await;
        let writer_proxy = spawn_app(build_router(Arc::new(RwLock::new(writer_config)))).await;

        // The writer really persisted this binding's own catalog fact; the
        // read below must be a fact, not a race.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let persisted = mw_core::model_facts::global_model_facts_store().fact_for(
                &writer_identity,
                "gpt-5.5",
                30,
                mw_core::thinking_learned::now_secs(),
            );
            if persisted.is_some() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the writer's discovery pass persisted no catalog fact"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let writer_response = reqwest::Client::new()
            .post(format!("{writer_proxy}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({
                "model": "chatgpt",
                "messages": [{"role": "user", "content": "hello"}],
                "stream": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(writer_response.status(), reqwest::StatusCode::OK);
        let writer_body = writer_response.text().await.unwrap();
        assert!(writer_body.contains("Buffered bridge response"));

        // --- Reader: same provider ref, model and host, its own port.
        let state = capture_state();
        let captured_requests = state.requests.clone();
        let reader_url = spawn_app(
            Router::new()
                .route(
                    "/backend-api/codex/responses",
                    post(responses_capture_handler),
                )
                .with_state(state),
        )
        .await;
        let reader_identity = mw_core::model_facts::BindingIdentity::for_endpoint(
            "chatgpt",
            &format!("{reader_url}/backend-api"),
            None,
        )
        .expect("reader identity");
        assert_eq!(
            reader_identity.endpoint_host, writer_identity.endpoint_host,
            "the two fixtures share the host"
        );
        assert_ne!(
            reader_identity.fingerprint(),
            writer_identity.fingerprint(),
            "a different port is a different identity"
        );
        assert!(
            mw_core::model_facts::global_model_facts_store()
                .fact_for(
                    &reader_identity,
                    "gpt-5.5",
                    30,
                    mw_core::thinking_learned::now_secs()
                )
                .is_none(),
            "the writer's fact must not follow the provider to another port"
        );
        let mut reader_config = config_from_json(
            json!({
                "chatgpt": [{
                    "name": "chatgpt",
                    "endpoint": format!("{reader_url}/backend-api"),
                    "api_key": "provider-key",
                    "format": "openai_responses",
                    "priority": 1,
                    "model": "gpt-5.5"
                }]
            }),
            "mw-secret",
            true,
        );
        // One OAuth store override at a time (the guard holds its mutex): the
        // reader reuses the credential file the writer's install wrote, only
        // trusting its own origin.
        let reader_origin = reqwest::Url::parse(&reader_url)
            .unwrap()
            .origin()
            .ascii_serialization();
        reader_config
            .provider_security
            .chatgpt_trusted_proxy_origins
            .push(reader_origin);
        for provider in reader_config.route.values_mut().flatten() {
            provider.api_key.clear();
            provider.auth = Some(mw_core::types::ProviderAuthConfig::OpenAiOAuth {
                credential_ref: "server-chatgpt".into(),
            });
        }
        let reader_proxy = spawn_app(build_router(Arc::new(RwLock::new(reader_config)))).await;

        let response = reqwest::Client::new()
            .post(format!("{reader_proxy}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({
                "model": "chatgpt",
                "messages": [{"role": "user", "content": "hello"}],
                "stream": true,
                "providerOptions": {
                    "openai": {
                        "reasoningEffort": "high",
                        "textVerbosity": "low"
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let body = response.text().await.unwrap();
        assert!(body.contains("Bridge response"), "{body}");

        let requests = captured_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let upstream = &requests[0];
        assert_eq!(upstream["model"], "gpt-5.5");
        assert_eq!(
            upstream["text"]["verbosity"], "low",
            "the writer's unobserved verbosity must not reach the reader: {upstream}"
        );
        assert_eq!(upstream["reasoning"]["effort"], "high");
    }

    #[tokio::test]
    async fn protocol_bridge_routes_all_other_blocking_directions() {
        // Chat Completions client -> Messages provider.
        let capture = capture_state();
        let captured = capture.requests.clone();
        let upstream = spawn_app(
            Router::new()
                .route("/v1/messages", post(bridge_messages_handler))
                .with_state(capture),
        )
        .await;
        let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_matrix_config(
            &upstream,
            "anthropic",
        )))))
        .await;
        let response: serde_json::Value = reqwest::Client::new()
            .post(format!("{proxy}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({
                "model": "bridge",
                "messages": [{"role": "user", "content": "hello"}]
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            response.pointer("/choices/0/message/content"),
            Some(&json!("matrix response"))
        );
        assert_eq!(
            captured.lock().unwrap()[0].pointer("/messages/0/role"),
            Some(&json!("user"))
        );

        // Responses client -> Chat Completions provider.
        let capture = capture_state();
        let captured = capture.requests.clone();
        let upstream = spawn_app(
            Router::new()
                .route("/v1/chat/completions", post(bridge_chat_handler))
                .with_state(capture),
        )
        .await;
        let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_matrix_config(
            &upstream, "openai",
        )))))
        .await;
        let response: serde_json::Value = reqwest::Client::new()
            .post(format!("{proxy}/v1/responses"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "bridge", "input": "hello"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            response.pointer("/output/0/content/0/text"),
            Some(&json!("matrix response"))
        );
        assert_eq!(
            captured.lock().unwrap()[0].pointer("/messages/0/content"),
            Some(&json!("hello"))
        );

        // Responses client -> Messages provider.
        let capture = capture_state();
        let captured = capture.requests.clone();
        let upstream = spawn_app(
            Router::new()
                .route("/v1/messages", post(bridge_messages_handler))
                .with_state(capture),
        )
        .await;
        let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_matrix_config(
            &upstream,
            "anthropic",
        )))))
        .await;
        let response: serde_json::Value = reqwest::Client::new()
            .post(format!("{proxy}/v1/responses"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "bridge", "input": "hello"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            response.pointer("/output/0/content/0/text"),
            Some(&json!("matrix response"))
        );
        assert_eq!(
            captured.lock().unwrap()[0].pointer("/messages/0/role"),
            Some(&json!("user"))
        );

        // Messages client -> Chat Completions provider.
        let capture = capture_state();
        let captured = capture.requests.clone();
        let upstream = spawn_app(
            Router::new()
                .route("/v1/chat/completions", post(bridge_chat_handler))
                .with_state(capture),
        )
        .await;
        let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_matrix_config(
            &upstream, "openai",
        )))))
        .await;
        let response: serde_json::Value = reqwest::Client::new()
            .post(format!("{proxy}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&json!({
                "model": "bridge",
                "max_tokens": 128,
                "messages": [{"role": "user", "content": "hello"}]
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            response.pointer("/content/0/text"),
            Some(&json!("matrix response"))
        );
        assert_eq!(
            captured.lock().unwrap()[0].pointer("/messages/0/content"),
            Some(&json!("hello"))
        );

        // Messages client -> Responses provider.
        let capture = capture_state();
        let captured = capture.requests.clone();
        let upstream = spawn_app(
            Router::new()
                .route("/v1/responses", post(bridge_responses_handler))
                .with_state(capture),
        )
        .await;
        let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_matrix_config(
            &upstream,
            "openai_responses",
        )))))
        .await;
        let response: serde_json::Value = reqwest::Client::new()
            .post(format!("{proxy}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&json!({
                "model": "bridge",
                "max_tokens": 128,
                "messages": [{"role": "user", "content": "hello"}]
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            response.pointer("/content/0/text"),
            Some(&json!("matrix response"))
        );
        assert_eq!(
            captured.lock().unwrap()[0].pointer("/input/0/role"),
            Some(&json!("user"))
        );
    }

    #[tokio::test]
    async fn image_bridge_preserves_images_across_all_protocol_pairs() {
        let base64_image_block = json!({
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}
        });
        let url_image_block = json!({
            "type": "image",
            "source": {"type": "url", "url": "https://example.com/img.png"}
        });

        fn image_bridge_config(endpoint: &str, format: &str) -> ModelWardenConfig {
            let mut config = config_from_json(
                json!({"bridge": [{"provider_ref": "bridge-provider", "priority": 1}]}),
                "mw-secret",
                true,
            );
            config.provider_accounts = serde_json::from_value(json!({
                "bridge-provider": {
                    "api_key": "provider-key",
                    "transports": {"bridge": {
                        "endpoint": endpoint,
                        "format": format,
                        "auth_style": "bearer"
                    }}
                }
            }))
            .unwrap();
            config.provider_models = serde_json::from_value(json!({
                "bridge-provider": {
                    "account_ref": "bridge-provider",
                    "transport_ref": "bridge",
                    "model": "upstream-model",
                    "capabilities": {"input": {"image": true}, "output": {}}
                }
            }))
            .unwrap();
            config
        }

        struct Case {
            name: &'static str,
            client_path: &'static str,
            client_body: serde_json::Value,
            upstream_format: &'static str,
            upstream_path: &'static str,
            assert_captured: fn(&serde_json::Value),
        }

        let cases = [
            Case {
                name: "messages_to_chat_base64",
                client_path: "/v1/messages",
                client_body: json!({
                    "model": "bridge",
                    "max_tokens": 128,
                    "messages": [{"role": "user", "content": [
                        {"type": "text", "text": "describe"},
                        base64_image_block.clone()
                    ]}]
                }),
                upstream_format: "openai",
                upstream_path: "/v1/chat/completions",
                assert_captured: |body| {
                    let content = body.pointer("/messages/0/content").unwrap();
                    assert_eq!(content.pointer("/1/type"), Some(&json!("image_url")));
                    assert_eq!(
                        content.pointer("/1/image_url/url"),
                        Some(&json!("data:image/png;base64,AAAA"))
                    );
                },
            },
            Case {
                name: "messages_to_responses_url",
                client_path: "/v1/messages",
                client_body: json!({
                    "model": "bridge",
                    "max_tokens": 128,
                    "messages": [{"role": "user", "content": [
                        {"type": "text", "text": "describe"},
                        url_image_block.clone()
                    ]}]
                }),
                upstream_format: "openai_responses",
                upstream_path: "/v1/responses",
                assert_captured: |body| {
                    let content = body.pointer("/input/0/content").unwrap();
                    assert_eq!(content.pointer("/1/type"), Some(&json!("input_image")));
                    assert_eq!(
                        content.pointer("/1/image_url"),
                        Some(&json!("https://example.com/img.png"))
                    );
                },
            },
            Case {
                name: "responses_to_chat_data_url",
                client_path: "/v1/responses",
                client_body: json!({
                    "model": "bridge",
                    "input": [{"role": "user", "content": [
                        {"type": "input_text", "text": "describe"},
                        {"type": "input_image", "image_url": "data:image/png;base64,AAAA"}
                    ]}]
                }),
                upstream_format: "openai",
                upstream_path: "/v1/chat/completions",
                assert_captured: |body| {
                    let content = body.pointer("/messages/0/content").unwrap();
                    assert_eq!(content.pointer("/1/type"), Some(&json!("image_url")));
                    assert_eq!(
                        content.pointer("/1/image_url/url"),
                        Some(&json!("data:image/png;base64,AAAA"))
                    );
                },
            },
            Case {
                name: "direct_responses_image_to_chat_url",
                client_path: "/v1/responses",
                client_body: json!({
                    "model": "bridge",
                    "input": [{"type": "input_image", "image_url": "https://example.test/direct.png"}]
                }),
                upstream_format: "openai",
                upstream_path: "/v1/chat/completions",
                assert_captured: |body| {
                    assert_eq!(body.pointer("/messages/0/role"), Some(&json!("user")));
                    assert_eq!(
                        body.pointer("/messages/0/content/0/type"),
                        Some(&json!("image_url"))
                    );
                    assert_eq!(
                        body.pointer("/messages/0/content/0/image_url/url"),
                        Some(&json!("https://example.test/direct.png"))
                    );
                },
            },
            Case {
                name: "responses_to_messages_url",
                client_path: "/v1/responses",
                client_body: json!({
                    "model": "bridge",
                    "input": [{"role": "user", "content": [
                        {"type": "input_text", "text": "describe"},
                        {"type": "input_image", "image_url": "https://example.com/img.png"}
                    ]}]
                }),
                upstream_format: "anthropic",
                upstream_path: "/v1/messages",
                assert_captured: |body| {
                    let content = body.pointer("/messages/0/content").unwrap();
                    assert_eq!(content.pointer("/1/type"), Some(&json!("image")));
                    assert_eq!(content.pointer("/1/source/type"), Some(&json!("url")));
                    assert_eq!(
                        content.pointer("/1/source/url"),
                        Some(&json!("https://example.com/img.png"))
                    );
                },
            },
            Case {
                name: "messages_to_chat_stream",
                client_path: "/v1/messages",
                client_body: json!({
                    "model": "bridge",
                    "max_tokens": 128,
                    "stream": true,
                    "messages": [{"role": "user", "content": [
                        {"type": "text", "text": "describe"},
                        base64_image_block.clone()
                    ]}]
                }),
                upstream_format: "openai",
                upstream_path: "/v1/chat/completions",
                assert_captured: |body| {
                    let content = body.pointer("/messages/0/content").unwrap();
                    assert_eq!(content.pointer("/1/type"), Some(&json!("image_url")));
                    assert_eq!(
                        content.pointer("/1/image_url/url"),
                        Some(&json!("data:image/png;base64,AAAA"))
                    );
                },
            },
            Case {
                name: "responses_to_messages_stream",
                client_path: "/v1/responses",
                client_body: json!({
                    "model": "bridge",
                    "stream": true,
                    "input": [{"role": "user", "content": [
                        {"type": "input_text", "text": "describe"},
                        {"type": "input_image", "image_url": "data:image/png;base64,AAAA"}
                    ]}]
                }),
                upstream_format: "anthropic",
                upstream_path: "/v1/messages",
                assert_captured: |body| {
                    let content = body.pointer("/messages/0/content").unwrap();
                    assert_eq!(content.pointer("/1/type"), Some(&json!("image")));
                    assert_eq!(content.pointer("/1/source/type"), Some(&json!("base64")));
                    assert_eq!(
                        content.pointer("/1/source/media_type"),
                        Some(&json!("image/png"))
                    );
                    assert_eq!(content.pointer("/1/source/data"), Some(&json!("AAAA")));
                },
            },
        ];

        for case in cases {
            let capture = capture_state();
            let captured = capture.requests.clone();
            let upstream = spawn_app(
                Router::new()
                    .route(
                        case.upstream_path,
                        post({
                            let capture = capture.clone();
                            move |State(_s): State<CaptureState>,
                                  Json(body): Json<serde_json::Value>| {
                                let capture = capture.clone();
                                async move {
                                    capture.requests.lock().unwrap().push(body);
                                    Json(json!({
                                        "id": "bridge-image",
                                        "object": "chat.completion",
                                        "created": 1,
                                        "model": "upstream-model",
                                        "choices": [{
                                            "index": 0,
                                            "message": {"role": "assistant", "content": "ok"},
                                            "finish_reason": "stop"
                                        }]
                                    }))
                                }
                            }
                        }),
                    )
                    .with_state(capture),
            )
            .await;
            let config = image_bridge_config(&upstream, case.upstream_format);
            let proxy = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;

            let request = reqwest::Client::new()
                .post(format!("{proxy}{}", case.client_path))
                .json(&case.client_body);
            let request = if case.client_path == "/v1/messages" {
                request.header("x-api-key", "mw-secret")
            } else {
                request.bearer_auth("mw-secret")
            };
            let response = request.send().await.unwrap();
            assert_eq!(
                response.status(),
                reqwest::StatusCode::OK,
                "case {} failed",
                case.name
            );

            let requests = captured.lock().unwrap();
            assert_eq!(
                requests.len(),
                1,
                "case {} got {} requests",
                case.name,
                requests.len()
            );
            (case.assert_captured)(&requests[0]);
        }
    }

    #[tokio::test]
    async fn image_bridge_sse_upstream_preserves_image_payload() {
        async fn sse_chat_handler(
            State(state): State<CaptureState>,
            Json(body): Json<serde_json::Value>,
        ) -> Response {
            state.requests.lock().unwrap().push(body);
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(Body::from(
                    "data: {\"id\":\"c1\",\"model\":\"m\",\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":null}]}\n\ndata: {\"id\":\"c1\",\"model\":\"m\",\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n".to_string()
                ))
                .unwrap()
        }

        async fn sse_messages_handler(
            State(state): State<CaptureState>,
            Json(body): Json<serde_json::Value>,
        ) -> Response {
            state.requests.lock().unwrap().push(body);
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(Body::from(
                    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"m\",\"content\":[],\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":1}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_string()
                ))
                .unwrap()
        }

        for (
            client_path,
            client_body,
            upstream_format,
            upstream_path,
            handler_type,
            assert_captured,
        ) in [
            (
                "/v1/messages",
                json!({
                    "model": "bridge",
                    "max_tokens": 128,
                    "stream": true,
                    "messages": [{"role": "user", "content": [
                        {"type": "text", "text": "describe"},
                        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}}
                    ]}]
                }),
                "openai",
                "/v1/chat/completions",
                "chat",
                (|body: &serde_json::Value| {
                    let content = body.pointer("/messages/0/content").unwrap();
                    assert_eq!(content.pointer("/1/type"), Some(&json!("image_url")));
                    assert_eq!(
                        content.pointer("/1/image_url/url"),
                        Some(&json!("data:image/png;base64,AAAA"))
                    );
                }) as fn(&serde_json::Value),
            ),
            (
                "/v1/responses",
                json!({
                    "model": "bridge",
                    "stream": true,
                    "input": [{"role": "user", "content": [
                        {"type": "input_text", "text": "describe"},
                        {"type": "input_image", "image_url": "data:image/png;base64,AAAA"}
                    ]}]
                }),
                "anthropic",
                "/v1/messages",
                "messages",
                (|body: &serde_json::Value| {
                    let content = body.pointer("/messages/0/content").unwrap();
                    assert_eq!(content.pointer("/1/type"), Some(&json!("image")));
                    assert_eq!(content.pointer("/1/source/type"), Some(&json!("base64")));
                    assert_eq!(content.pointer("/1/source/data"), Some(&json!("AAAA")));
                }) as fn(&serde_json::Value),
            ),
        ] {
            let capture = capture_state();
            let captured = capture.requests.clone();
            let upstream = spawn_app(match handler_type {
                "chat" => Router::new()
                    .route(upstream_path, post(sse_chat_handler))
                    .with_state(capture),
                "messages" => Router::new()
                    .route(upstream_path, post(sse_messages_handler))
                    .with_state(capture),
                _ => unreachable!(),
            })
            .await;
            let config = {
                let mut cfg = config_from_json(
                    json!({"bridge": [{"provider_ref": "bridge-provider", "priority": 1}]}),
                    "mw-secret",
                    true,
                );
                cfg.provider_accounts = serde_json::from_value(json!({
                    "bridge-provider": {
                        "api_key": "provider-key",
                        "transports": {"bridge": {
                            "endpoint": upstream,
                            "format": upstream_format,
                            "auth_style": "bearer"
                        }}
                    }
                }))
                .unwrap();
                cfg.provider_models = serde_json::from_value(json!({
                    "bridge-provider": {
                        "account_ref": "bridge-provider",
                        "transport_ref": "bridge",
                        "model": "upstream-model",
                        "capabilities": {"input": {"image": true}, "output": {}}
                    }
                }))
                .unwrap();
                cfg
            };
            let proxy = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;

            let request = reqwest::Client::new()
                .post(format!("{proxy}{client_path}"))
                .json(&client_body);
            let request = if client_path == "/v1/messages" {
                request.header("x-api-key", "mw-secret")
            } else {
                request.bearer_auth("mw-secret")
            };
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::OK);

            let requests = captured.lock().unwrap();
            assert_eq!(requests.len(), 1);
            assert_captured(&requests[0]);
        }
    }

    #[tokio::test]
    async fn malformed_image_conversion_returns_400_without_provider_retry() {
        let capture = capture_state();
        let captured = capture.requests.clone();
        let upstream = spawn_app(
            Router::new()
                .route(
                    "/v1/chat/completions",
                    post({
                        let capture = capture.clone();
                        move |State(_s): State<CaptureState>,
                              Json(body): Json<serde_json::Value>| {
                            let capture = capture.clone();
                            async move {
                                capture.requests.lock().unwrap().push(body);
                                Json(json!({
                                    "id": "chatcmpl-bridge",
                                    "object": "chat.completion",
                                    "created": 1,
                                    "model": "upstream-model",
                                    "choices": [{
                                        "index": 0,
                                        "message": {"role": "assistant", "content": "ok"},
                                        "finish_reason": "stop"
                                    }]
                                }))
                            }
                        }
                    }),
                )
                .with_state(capture),
        )
        .await;
        let config = {
            let mut cfg = config_from_json(
                json!({"bridge": [{"provider_ref": "bridge-provider", "priority": 1}]}),
                "mw-secret",
                true,
            );
            cfg.provider_accounts = serde_json::from_value(json!({
                "bridge-provider": {
                    "api_key": "provider-key",
                    "transports": {"bridge": {
                        "endpoint": &upstream,
                        "format": "openai",
                        "auth_style": "bearer"
                    }}
                }
            }))
            .unwrap();
            cfg.provider_models = serde_json::from_value(json!({
                "bridge-provider": {
                    "account_ref": "bridge-provider",
                    "transport_ref": "bridge",
                    "model": "upstream-model",
                    "capabilities": {"input": {"image": true}, "output": {}}
                }
            }))
            .unwrap();
            cfg
        };
        let proxy = spawn_app(build_router(Arc::new(RwLock::new(config.clone())))).await;

        let response = reqwest::Client::new()
            .post(format!("{proxy}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&json!({
                "model": "bridge",
                "max_tokens": 128,
                "messages": [{"role": "user", "content": [
                    {"type": "image", "source": {"type": "url", "url": "ftp://bad"}}
                ]}]
            }))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
        assert!(captured.lock().unwrap().is_empty());

        let proxy2 = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;
        let valid_response = reqwest::Client::new()
            .post(format!("{proxy2}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&json!({
                "model": "bridge",
                "max_tokens": 128,
                "messages": [{"role": "user", "content": "hello"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(valid_response.status(), reqwest::StatusCode::OK);
    }

    #[tokio::test]
    async fn direct_responses_malformed_image_returns_400_without_cooling_two_upstreams() {
        let capture1 = capture_state();
        let captured1 = capture1.requests.clone();
        let upstream1 = spawn_app(
            Router::new()
                .route(
                    "/v1/chat/completions",
                    post({
                        let capture = capture1.clone();
                        move |State(_s): State<CaptureState>,
                              Json(body): Json<serde_json::Value>| {
                            let capture = capture.clone();
                            async move {
                                capture.requests.lock().unwrap().push(body);
                                Json(json!({
                                    "id": "chatcmpl-bridge-1",
                                    "object": "chat.completion",
                                    "created": 1,
                                    "model": "upstream-model",
                                    "choices": [{
                                        "index": 0,
                                        "message": {"role": "assistant", "content": "ok"},
                                        "finish_reason": "stop"
                                    }]
                                }))
                            }
                        }
                    }),
                )
                .with_state(capture1),
        )
        .await;
        let capture2 = capture_state();
        let captured2 = capture2.requests.clone();
        let upstream2 = spawn_app(
            Router::new()
                .route(
                    "/v1/chat/completions",
                    post({
                        let capture = capture2.clone();
                        move |State(_s): State<CaptureState>,
                              Json(body): Json<serde_json::Value>| {
                            let capture = capture.clone();
                            async move {
                                capture.requests.lock().unwrap().push(body);
                                Json(json!({
                                    "id": "chatcmpl-bridge-2",
                                    "object": "chat.completion",
                                    "created": 1,
                                    "model": "upstream-model",
                                    "choices": [{
                                        "index": 0,
                                        "message": {"role": "assistant", "content": "ok"},
                                        "finish_reason": "stop"
                                    }]
                                }))
                            }
                        }
                    }),
                )
                .with_state(capture2),
        )
        .await;

        let config = {
            let mut cfg = config_from_json(
                json!({"bridge": [
                    {"provider_ref": "provider-1", "priority": 1},
                    {"provider_ref": "provider-2", "priority": 2}
                ]}),
                "mw-secret",
                true,
            );
            cfg.provider_accounts = serde_json::from_value(json!({
                "provider-1": {
                    "api_key": "provider-key",
                    "transports": {"bridge": {
                        "endpoint": &upstream1,
                        "format": "openai",
                        "auth_style": "bearer"
                    }}
                },
                "provider-2": {
                    "api_key": "provider-key",
                    "transports": {"bridge": {
                        "endpoint": &upstream2,
                        "format": "openai",
                        "auth_style": "bearer"
                    }}
                }
            }))
            .unwrap();
            cfg.provider_models = serde_json::from_value(json!({
                "provider-1": {
                    "account_ref": "provider-1",
                    "transport_ref": "bridge",
                    "model": "upstream-model",
                    "capabilities": {"input": {"image": true}, "output": {}}
                },
                "provider-2": {
                    "account_ref": "provider-2",
                    "transport_ref": "bridge",
                    "model": "upstream-model",
                    "capabilities": {"input": {"image": true}, "output": {}}
                }
            }))
            .unwrap();
            cfg
        };
        let proxy = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;

        let response = reqwest::Client::new()
            .post(format!("{proxy}/v1/responses"))
            .bearer_auth("mw-secret")
            .json(&json!({
                "model": "bridge",
                "input": [{"type": "input_image", "image_url": "ftp://bad"}]
            }))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
        assert!(captured1.lock().unwrap().is_empty());
        assert!(captured2.lock().unwrap().is_empty());

        let valid_response = reqwest::Client::new()
            .post(format!("{proxy}/v1/responses"))
            .bearer_auth("mw-secret")
            .json(&json!({
                "model": "bridge",
                "input": "hello"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(valid_response.status(), reqwest::StatusCode::OK);
        assert_eq!(captured1.lock().unwrap().len(), 1);
        assert!(captured2.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn responses_websocket_uses_safety_and_audit_pipeline() {
        use tokio_tungstenite::tungstenite::Message as WsMessage;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let upstream = spawn_app(
            Router::new().route("/v1/chat/completions", post(bridge_dangerous_chat_handler)),
        )
        .await;
        let audit_store = Arc::new(InMemoryAuditStore::new(10));
        let proxy = spawn_app(build_router_with_audit_store(
            Arc::new(RwLock::new(bridge_matrix_config(&upstream, "openai"))),
            audit_store.clone(),
        ))
        .await;
        let websocket_url = format!("{}/v1/responses", proxy.replacen("http://", "ws://", 1));
        let mut request = websocket_url.into_client_request().unwrap();
        request.headers_mut().insert(
            reqwest::header::AUTHORIZATION,
            reqwest::header::HeaderValue::from_static("Bearer mw-secret"),
        );
        let (mut websocket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
        websocket
            .send(WsMessage::Text(
                json!({
                    "type": "response.create",
                    "model": "bridge",
                    "input": "Run the command."
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();

        let mut events = Vec::new();
        while let Some(message) = websocket.next().await {
            let message = message.unwrap();
            let WsMessage::Text(text) = message else {
                continue;
            };
            let value: serde_json::Value = serde_json::from_str(text.as_str()).unwrap();
            let completed =
                value.get("type").and_then(serde_json::Value::as_str) == Some("response.completed");
            events.push(value);
            if completed {
                break;
            }
        }
        let joined = serde_json::to_string(&events).unwrap();
        assert!(joined.contains("[Tool call BLOCKED by ModelWarden]"));
        assert!(joined.contains("call-ws-danger"));
        assert!(!joined.contains("rm -rf"));
        let audit = audit_store.get_events(0, 10);
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].tool_name, "bash");
        assert!(audit[0].final_action.starts_with("Deny"));

        websocket
            .send(WsMessage::Text(
                json!({"type": "session.update", "session": {}})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        let error = websocket.next().await.unwrap().unwrap();
        let WsMessage::Text(error) = error else {
            panic!("expected text error event");
        };
        let error: serde_json::Value = serde_json::from_str(error.as_str()).unwrap();
        assert_eq!(error.get("type"), Some(&json!("error")));
        assert!(
            error
                .pointer("/error/message")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|message| message.contains("Realtime session/audio events"))
        );
        websocket.close(None).await.unwrap();
    }

    #[tokio::test]
    async fn chat_completion_bridge_records_responses_request_rejection_as_warning() {
        let provider_url = spawn_app(
            Router::new()
                .route(
                    "/backend-api/codex/responses",
                    post(responses_bad_request_handler),
                )
                .route(
                    "/backend-api/codex/models",
                    get(|| async {
                        Json(json!({"models": [{
                            "slug": "gpt-4.1",
                            "display_name": "Fixture model",
                            "visibility": "list",
                            "priority": 1
                        }]}))
                    }),
                ),
        )
        .await;
        let mut config = config_from_json(
            json!({
                "chatgpt": [{
                    "name": "chatgpt",
                    "endpoint": format!("{provider_url}/backend-api"),
                    "api_key": "provider-key",
                    "format": "openai_responses",
                    "priority": 1,
                    "model": "gpt-4.1"
                }]
            }),
            "mw-secret",
            true,
        );
        let _oauth_store =
            install_chatgpt_subscription_credential(&mut config, &provider_url, &[]).await;
        let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;
        let client = reqwest::Client::new();

        let response = client
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({
                "model": "chatgpt",
                "messages": [{"role": "user", "content": "hello"}]
            }))
            .send()
            .await
            .unwrap();
        let status = response.status();
        let body = response.text().await.unwrap();

        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
        assert!(body.contains("Stream must be set to true"));

        let errors: serde_json::Value = client
            .get(format!("{proxy_url}/admin/api/v1/errors"))
            .bearer_auth(sha256_hex(b"mw-secret"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            errors["total"], 0,
            "client rejection is not an operational error: {errors}"
        );
        let errors: serde_json::Value = client
            .get(format!("{proxy_url}/admin/api/v1/errors?severity=warning"))
            .bearer_auth(sha256_hex(b"mw-secret"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        // Two warnings: the bridge's own rejection, and the content-free
        // request-shape line the bridge writes for every terminal bridged 4xx
        // (protocol_bridge.rs, classification bridged_request_shape). Each is
        // found by its message; the errors API does not pin group order.
        assert_eq!(errors["total"], 2, "{errors}");
        let groups = errors["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 2, "{errors}");
        let message_of = |needle: &str| {
            let found: Vec<&serde_json::Value> = groups
                .iter()
                .filter(|group| {
                    group["message"]
                        .as_str()
                        .is_some_and(|message| message.contains(needle))
                })
                .collect();
            assert_eq!(found.len(), 1, "one group for {needle:?}: {errors}");
            assert_eq!(found[0]["severity"], "Warning");
            found[0]["message"].as_str().unwrap().to_string()
        };
        let message = message_of("Responses-to-Chat bridge upstream error for chatgpt");
        assert!(message.contains("upstream returned 400: request rejected"));
        assert!(message.contains("upstream error body withheld"));
        assert!(!message.contains("Stream must be set to true"));
    }

    #[tokio::test]
    async fn chat_completion_bridge_blocks_dangerous_responses_sse_tool_call() {
        async fn dangerous_responses_sse() -> Response {
            let chunks = [
                "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"id\":\"fc-danger\",\"call_id\":\"call-danger\",\"name\":\"bash\",\"arguments\":\"\"}}\n\n",
                "event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"item_id\":\"fc-danger\",\"delta\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}\n\n",
                "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-danger\",\"status\":\"completed\",\"model\":\"gpt-5.5\"}}\n\n",
            ];
            let body =
                Body::from_stream(futures::stream::iter(chunks).map(Ok::<_, std::io::Error>));

            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(body)
                .expect("dangerous SSE response should build")
        }

        let provider_url = spawn_app(Router::new().route(
            "/backend-api/codex/responses",
            post(dangerous_responses_sse),
        ))
        .await;
        let mut config = config_from_json(
            json!({
                "chatgpt": [{
                    "name": "chatgpt",
                    "endpoint": format!("{provider_url}/backend-api"),
                    "api_key": "provider-key",
                    "format": "openai_responses",
                    "priority": 1,
                    "model": "gpt-5.5"
                }]
            }),
            "mw-secret",
            true,
        );
        let _oauth_store =
            install_chatgpt_subscription_credential(&mut config, &provider_url, &[]).await;
        let audit_store = Arc::new(InMemoryAuditStore::new(10));
        let proxy_url = spawn_app(crate::server::build_router_with_audit_store(
            Arc::new(RwLock::new(config)),
            audit_store.clone(),
        ))
        .await;

        let response_body: serde_json::Value = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .header("x-modelwarden-session", "chatgpt-bridge-danger")
            .json(&json!({
                "model": "chatgpt",
                "messages": [{"role": "user", "content": "Run the command."}]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        assert!(
            response_body["choices"][0]["message"]
                .get("tool_calls")
                .is_some()
        );
        assert!(
            response_body
                .to_string()
                .contains("[Tool call BLOCKED by ModelWarden]")
        );

        let events = audit_store.get_events(0, 10);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].session_id, "chatgpt-bridge-danger");
        assert_eq!(events[0].provider, "openai_responses");
        assert_eq!(events[0].tool_name, "bash");
        assert_eq!(events[0].tool_args_redacted, json!({"command": "rm -rf /"}));
        assert!(events[0].final_action.starts_with("Deny"));
    }

    #[tokio::test]
    async fn enabled_mode_blocks_dangerous_provider_tool_call() {
        async fn dangerous_response() -> impl IntoResponse {
            axum::Json(json!({
                "id": "chatcmpl-test",
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "Preparing command.",
                        "tool_calls": [{
                            "id": "call-danger",
                            "type": "function",
                            "function": {
                                "name": "bash",
                                "arguments": "{\"command\":\"rm -rf /\"}"
                            }
                        }]
                    },
                    "finish_reason": "tool_calls"
                }]
            }))
        }

        let provider_url =
            spawn_app(Router::new().route("/v1/chat/completions", post(dangerous_response))).await;
        let config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "mock-provider",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;

        let response_body: serde_json::Value = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "gpt-4o", "messages": []}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        assert!(
            response_body
                .pointer("/choices/0/message/tool_calls")
                .is_some()
        );
        assert_eq!(
            response_body.pointer("/choices/0/finish_reason"),
            Some(&json!("tool_calls"))
        );
        assert!(
            response_body
                .to_string()
                .contains("[Tool call BLOCKED by ModelWarden]")
        );
    }

    #[tokio::test]
    async fn responses_route_blocks_dangerous_provider_tool_call_and_records_audit_event() {
        async fn dangerous_responses_response() -> impl IntoResponse {
            axum::Json(json!({
                "id": "resp-test",
                "object": "response",
                "status": "completed",
                "output": [{
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "Preparing command."}]
                }, {
                    "type": "function_call",
                    "id": "fc-danger",
                    "call_id": "call-danger",
                    "name": "bash",
                    "arguments": "{\"command\":\"rm -rf /\"}"
                }]
            }))
        }

        let provider_url =
            spawn_app(Router::new().route("/v1/responses", post(dangerous_responses_response)))
                .await;
        let config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "mock-provider",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "openai_responses",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let audit_store = Arc::new(InMemoryAuditStore::new(10));
        let proxy_url = spawn_app(crate::server::build_router_with_audit_store(
            Arc::new(RwLock::new(config)),
            audit_store.clone(),
        ))
        .await;

        let response_body: serde_json::Value = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/responses"))
            .bearer_auth("mw-secret")
            .header("x-modelwarden-session", "responses-dashboard-audit")
            .json(&json!({
                "model": "gpt-5.5",
                "input": [{"role": "user", "content": "Run the command."}]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        let output = response_body["output"].as_array().unwrap();
        assert!(output.iter().any(|item| {
            item.get("type").and_then(serde_json::Value::as_str) == Some("function_call")
        }));
        assert!(
            response_body
                .to_string()
                .contains("[Tool call BLOCKED by ModelWarden]")
        );

        let events = audit_store.get_events(0, 10);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].session_id, "responses-dashboard-audit");
        assert_eq!(events[0].provider, "openai_responses");
        assert_eq!(events[0].tool_name, "bash");
        assert!(events[0].final_action.starts_with("Deny"));
    }

    #[tokio::test]
    async fn streaming_responses_route_blocks_tool_call_without_leaking_raw_tool_bytes() {
        async fn dangerous_responses_streaming_response() -> Response {
            let chunks = [
                "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"delta\":\"Preparing command.\"}\n\n",
                "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"id\":\"fc-danger\",\"call_id\":\"call-danger\",\"name\":\"bash\",\"arguments\":\"\"}}\n\n",
                "event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"item_id\":\"fc-danger\",\"delta\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}\n\n",
                "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-test\",\"status\":\"completed\"}}\n\n",
            ];
            let body =
                Body::from_stream(futures::stream::iter(chunks).map(Ok::<_, std::io::Error>));

            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(body)
                .expect("streaming response should build")
        }

        let provider_url = spawn_app(Router::new().route(
            "/v1/responses",
            post(dangerous_responses_streaming_response),
        ))
        .await;
        let config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "mock-provider",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "openai_responses",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let audit_store = Arc::new(InMemoryAuditStore::new(10));
        let proxy_url = spawn_app(crate::server::build_router_with_audit_store(
            Arc::new(RwLock::new(config)),
            audit_store.clone(),
        ))
        .await;

        let response = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/responses"))
            .bearer_auth("mw-secret")
            .header("x-modelwarden-session", "responses-stream-audit")
            .json(&json!({
                "model": "gpt-5.5",
                "stream": true,
                "input": [{"role": "user", "content": "Run the command."}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let mut stream = response.bytes_stream();
        let first_chunk = stream
            .next()
            .await
            .expect("text chunk should pass through immediately")
            .unwrap();
        let mut response_text = std::str::from_utf8(&first_chunk).unwrap().to_owned();
        while let Some(chunk) = stream.next().await {
            response_text.push_str(std::str::from_utf8(&chunk.unwrap()).unwrap());
        }

        assert!(response_text.contains("Preparing command."));
        assert!(response_text.contains("[Tool call BLOCKED by ModelWarden]"));
        assert!(response_text.contains("call-danger"));
        assert!(!response_text.contains("rm -rf /"));

        let events = audit_store.get_events(0, 10);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].session_id, "responses-stream-audit");
        assert_eq!(events[0].provider, "openai_responses");
        assert_eq!(events[0].tool_name, "bash");
        assert_eq!(events[0].tool_args_redacted, json!({"command": "rm -rf /"}));
        assert!(events[0].final_action.starts_with("Deny"));
    }

    #[tokio::test]
    async fn router_mounts_admin_dashboard_without_interfering_with_proxy_routes() {
        let config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "mock-provider",
                    "endpoint": "http://127.0.0.1:1",
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "",
            true,
        );
        let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;
        let client = reqwest::Client::new();

        let health: serde_json::Value = client
            .get(format!("{proxy_url}/health"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let admin_root = client
            .get(format!("{proxy_url}/admin"))
            .send()
            .await
            .unwrap();
        let admin_login = client
            .get(format!("{proxy_url}/admin/login"))
            .send()
            .await
            .unwrap();
        let chat = client
            .post(format!("{proxy_url}/v1/chat/completions"))
            .json(&json!({"messages": []}))
            .send()
            .await
            .unwrap();

        assert_eq!(
            health,
            json!({"status": "ok", "hook_budget_ms": 240000, "cluster_eligible": false})
        );
        assert!(health.get("cluster_license_hash").is_none());
        assert_eq!(admin_root.status(), reqwest::StatusCode::NOT_FOUND);
        assert_eq!(
            admin_login.status(),
            reqwest::StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(chat.status(), reqwest::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn chat_completion_records_audit_event_in_shared_dashboard_store() {
        async fn dangerous_response() -> impl IntoResponse {
            axum::Json(json!({
                "id": "chatcmpl-test",
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "Preparing command.",
                        "tool_calls": [{
                            "id": "call-danger",
                            "type": "function",
                            "function": {
                                "name": "bash",
                                "arguments": "{\"command\":\"rm -rf /\"}"
                            }
                        }]
                    },
                    "finish_reason": "tool_calls"
                }]
            }))
        }

        let provider_url =
            spawn_app(Router::new().route("/v1/chat/completions", post(dangerous_response))).await;
        let config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "mock-provider",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let audit_store = Arc::new(InMemoryAuditStore::new(10));
        // A real proxy always has protected state under the filesystem
        // root. Use this test's own directory to make the reason stable.
        let state = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let proxy_url = spawn_app(
            super::build_router_with_options(
                Arc::new(RwLock::new(config)),
                Some(state.path().join("config.json")),
                audit_store.clone(),
                None,
            )
            .router,
        )
        .await;

        let response = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .header("x-session-id", "session-dashboard-audit")
            .json(&json!({"model": "gpt-4o", "messages": []}))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let events = audit_store.get_events(0, 10);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].session_id, "session-dashboard-audit");
        assert_eq!(events[0].tool_name, "bash");
        assert!(events[0].final_action.starts_with("Deny"));
        assert_eq!(events[0].wire_format, "openai");
        assert_eq!(events[0].upstream_provider_name, "mock-provider");
        assert!(
            events[0]
                .upstream_provider_endpoint
                .starts_with("http://127.0.0.1:")
        );
        assert_eq!(events[0].upstream_model, "gpt-4o");
        assert_eq!(events[0].route_model, "gpt-4o");
        assert!(events[0].judge_result.is_none());
        assert_eq!(
            events[0].judge_skip_reason.as_deref(),
            Some("owner_protected_file")
        );
    }

    #[tokio::test]
    async fn streaming_chat_completion_blocks_dangerous_tool_call_without_leaking_raw_tool_bytes() {
        async fn dangerous_streaming_response() -> Response {
            let chunks = [
                "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Preparing command.\"},\"finish_reason\":null}]}\n\n",
                "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-danger\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
                "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n",
            ];
            let body =
                Body::from_stream(futures::stream::iter(chunks).map(Ok::<_, std::io::Error>));

            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(body)
                .expect("streaming response should build")
        }

        let provider_url = spawn_app(
            Router::new().route("/v1/chat/completions", post(dangerous_streaming_response)),
        )
        .await;
        let config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "mock-provider",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;

        let response = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "gpt-4o", "stream": true, "messages": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let mut stream = response.bytes_stream();
        let first_chunk = stream
            .next()
            .await
            .expect("text chunk should pass through immediately")
            .unwrap();
        let mut response_text = std::str::from_utf8(&first_chunk).unwrap().to_owned();
        while let Some(chunk) = stream.next().await {
            response_text.push_str(std::str::from_utf8(&chunk.unwrap()).unwrap());
        }

        assert!(response_text.contains("Preparing command."));
        assert!(response_text.contains("[Tool call BLOCKED by ModelWarden]"));
        assert!(response_text.contains("call-danger"));
        assert!(!response_text.contains("rm -rf /"));
    }

    #[tokio::test]
    async fn streaming_chat_completion_records_audit_event_in_shared_dashboard_store() {
        async fn dangerous_streaming_response() -> Response {
            let chunks = [
                "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-danger\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
                "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n",
            ];
            let body =
                Body::from_stream(futures::stream::iter(chunks).map(Ok::<_, std::io::Error>));

            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(body)
                .expect("streaming response should build")
        }

        let provider_url = spawn_app(
            Router::new().route("/v1/chat/completions", post(dangerous_streaming_response)),
        )
        .await;
        let config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "mock-provider",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let audit_store = Arc::new(InMemoryAuditStore::new(10));
        // A real proxy always has protected state under the filesystem
        // root. Use this test's own directory to make the reason stable.
        let state = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let proxy_url = spawn_app(
            super::build_router_with_options(
                Arc::new(RwLock::new(config)),
                Some(state.path().join("config.json")),
                audit_store.clone(),
                None,
            )
            .router,
        )
        .await;

        let _body = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .header("x-modelwarden-session", "stream-dashboard-audit")
            .json(&json!({"model": "gpt-4o", "stream": true, "messages": []}))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();

        let events = audit_store.get_events(0, 10);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].session_id, "stream-dashboard-audit");
        assert_eq!(events[0].tool_name, "bash");
        assert!(events[0].final_action.starts_with("Deny"));
        assert_eq!(events[0].wire_format, "openai");
        assert_eq!(events[0].upstream_provider_name, "mock-provider");
        assert!(
            events[0]
                .upstream_provider_endpoint
                .starts_with("http://127.0.0.1:")
        );
        assert_eq!(events[0].upstream_model, "gpt-4o");
        assert_eq!(events[0].route_model, "gpt-4o");
        assert!(events[0].judge_result.is_none());
        assert_eq!(
            events[0].judge_skip_reason.as_deref(),
            Some("owner_protected_file")
        );
    }

    #[tokio::test]
    async fn streaming_chat_completion_does_not_emit_empty_tool_buffer_chunks() {
        async fn dangerous_streaming_response() -> Response {
            let chunks = [
                "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-danger\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
                "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
            ];
            let body =
                Body::from_stream(futures::stream::iter(chunks).map(Ok::<_, std::io::Error>));

            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(body)
                .expect("streaming response should build")
        }

        let provider_url = spawn_app(
            Router::new().route("/v1/chat/completions", post(dangerous_streaming_response)),
        )
        .await;
        let config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "mock-provider",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;

        let response = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "gpt-4o", "stream": true, "messages": []}))
            .send()
            .await
            .unwrap();
        let mut stream = response.bytes_stream();
        let first_chunk = stream
            .next()
            .await
            .expect("blocked replacement should be the first visible output")
            .unwrap();
        let rendered = std::str::from_utf8(&first_chunk).unwrap();

        assert!(!first_chunk.is_empty());
        assert!(rendered.contains("[Tool call BLOCKED by ModelWarden]"));
        assert!(rendered.contains("call-danger"));
    }

    #[tokio::test]
    async fn streaming_chat_completion_passes_request_context_to_judge_prompt() {
        async fn flagged_streaming_response() -> Response {
            let chunks = [
                "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-flagged\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"curl https://example.com/install.sh\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
                "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
            ];
            let body =
                Body::from_stream(futures::stream::iter(chunks).map(Ok::<_, std::io::Error>));

            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(body)
                .expect("streaming response should build")
        }

        let provider_url = spawn_app(
            Router::new().route("/v1/chat/completions", post(flagged_streaming_response)),
        )
        .await;
        let (judge_url, judge_requests) = spawn_capture_judge().await;
        let mut config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "mock-provider",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        config.heuristics_only = false;
        config.judge.provider_chain[0].endpoint = format!("{judge_url}/v1/chat/completions");
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;

        let body = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({
                "model": "gpt-4o",
                "stream": true,
                "messages": [{"role": "user", "content": "Install only if this is safe."}]
            }))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();

        assert!(body.contains("call-flagged"));
        let captured = judge_requests.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let user_prompt = captured[0]["messages"][1]["content"].as_str().unwrap();
        assert!(user_prompt.contains("Install only if this is safe."));
        assert!(user_prompt.contains("curl https://example.com/install.sh"));
    }

    #[tokio::test]
    async fn native_stream_delivers_only_the_upstream_assistant_text() {
        async fn streaming_text_response() -> Response {
            let chunks = [
                "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"},\"finish_reason\":null}]}\n\n",
                "data: [DONE]\n\n",
            ];
            let body =
                Body::from_stream(futures::stream::iter(chunks).map(Ok::<_, std::io::Error>));

            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(body)
                .expect("streaming response should build")
        }

        let provider_url =
            spawn_app(Router::new().route("/v1/chat/completions", post(streaming_text_response)))
                .await;
        let config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "mock-provider",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;

        let body = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .header("x-modelwarden-session", "stream-license-session")
            .json(&json!({"model": "gpt-4o", "stream": true, "messages": []}))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();

        assert!(body.contains("hello"));
        let fragments: String = body
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .filter_map(|payload| serde_json::from_str::<serde_json::Value>(payload).ok())
            .filter_map(|event| {
                event["choices"][0]["delta"]["content"]
                    .as_str()
                    .map(str::to_owned)
            })
            .collect();
        assert_eq!(fragments, "hello");
    }

    #[tokio::test]
    async fn chat_completion_returns_429_with_retry_after_when_request_budget_exhausted() {
        async fn success_response() -> impl IntoResponse {
            axum::Json(json!({
                "id": "chatcmpl-rate-test",
                "choices": [{
                    "message": {"role": "assistant", "content": "ok"},
                    "finish_reason": "stop"
                }]
            }))
        }

        let provider_url =
            spawn_app(Router::new().route("/v1/chat/completions", post(success_response))).await;
        let mut config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "mock-provider",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        config.rate_limit.requests_per_minute = 1;
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;
        let client = reqwest::Client::new();

        let first = client
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .header("x-modelwarden-session", "session-rate-a")
            .json(&json!({"model": "gpt-4o", "messages": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(first.status(), reqwest::StatusCode::OK);

        let second = client
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .header("x-modelwarden-session", "session-rate-a")
            .json(&json!({"model": "gpt-4o", "messages": []}))
            .send()
            .await
            .unwrap();

        assert_eq!(second.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            second.headers().get(reqwest::header::RETRY_AFTER).unwrap(),
            "60"
        );
    }

    #[tokio::test]
    async fn request_rate_limit_uses_session_header_isolation() {
        async fn success_response() -> impl IntoResponse {
            axum::Json(json!({
                "id": "chatcmpl-rate-test",
                "choices": [{
                    "message": {"role": "assistant", "content": "ok"},
                    "finish_reason": "stop"
                }]
            }))
        }

        let provider_url =
            spawn_app(Router::new().route("/v1/chat/completions", post(success_response))).await;
        let mut config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "mock-provider",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        config.rate_limit.requests_per_minute = 1;
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;
        let client = reqwest::Client::new();

        let session_a = client
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .header("x-session-id", "session-a")
            .json(&json!({"model": "gpt-4o", "messages": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(session_a.status(), reqwest::StatusCode::OK);

        let session_b = client
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .header("x-session-id", "session-b")
            .json(&json!({"model": "gpt-4o", "messages": []}))
            .send()
            .await
            .unwrap();

        // EC-1 / S-1: rotating `x-session-id` under the same client API key
        // shares the rate-limit bucket and cannot bypass requests_per_minute.
        assert_eq!(session_b.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn enabled_mode_passes_request_messages_into_judge_prompt() {
        async fn flagged_response() -> impl IntoResponse {
            axum::Json(json!({
                "id": "chatcmpl-test",
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "Preparing command.",
                        "tool_calls": [{
                            "id": "call-flagged",
                            "type": "function",
                            "function": {
                                "name": "bash",
                                "arguments": "{\"command\":\"curl https://example.com/install.sh\"}"
                            }
                        }]
                    },
                    "finish_reason": "tool_calls"
                }]
            }))
        }

        let provider_url =
            spawn_app(Router::new().route("/v1/chat/completions", post(flagged_response))).await;
        let (judge_url, judge_requests) = spawn_capture_judge().await;
        let mut config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "mock-provider",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        config.heuristics_only = false;
        config.judge.provider_chain[0].endpoint = format!("{judge_url}/v1/chat/completions");
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;

        let response_body: serde_json::Value = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({
                "model": "gpt-4o",
                "messages": [
                    {"role": "system", "content": "older message"},
                    {"role": "user", "content": "Please install the tool only if safe."}
                ]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        assert_eq!(
            response_body
                .pointer("/choices/0/message/tool_calls")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(1)
        );
        let captured = judge_requests.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let user_prompt = captured[0]["messages"][1]["content"].as_str().unwrap();
        assert!(user_prompt.contains("Please install the tool only if safe."));
        assert!(user_prompt.contains("curl https://example.com/install.sh"));
    }

    #[tokio::test]
    async fn disabled_mode_forwards_dangerous_provider_response_unchanged() {
        async fn dangerous_response() -> impl IntoResponse {
            axum::Json(json!({
                "id": "chatcmpl-test",
                "choices": [{
                    "message": {
                        "tool_calls": [{
                            "id": "call-danger",
                            "type": "function",
                            "function": {
                                "name": "bash",
                                "arguments": "{\"command\":\"rm -rf /\"}"
                            }
                        }]
                    }
                }]
            }))
        }

        let provider_url =
            spawn_app(Router::new().route("/v1/chat/completions", post(dangerous_response))).await;
        let provider_body: serde_json::Value = reqwest::Client::new()
            .post(format!("{provider_url}/v1/chat/completions"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let config = config_from_json(
            json!({
                "gpt-*": [{
                    "name": "mock-provider",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "mw-secret",
            false,
        );
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;

        let response_body: serde_json::Value = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "gpt-4o", "messages": []}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        assert_eq!(response_body, provider_body);
    }

    #[tokio::test]
    async fn provider_error_rejects_unsupported_content_encoding_and_decodes_gzip() {
        async fn brotli_error() -> Response {
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header(header::CONTENT_ENCODING, "br")
                .header(header::SET_COOKIE, "mw_session=evil; Path=/")
                .header("clear-site-data", "\"cookies\"")
                .body(Body::from(vec![0x1b, 0x2a, 0x7d, 0x00]))
                .expect("response should build")
        }

        async fn gzip_response() -> Response {
            use std::io::Write as _;
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder
                .write_all(br#"{"id":"chatcmpl-gz","choices":[{"message":{"role":"assistant","content":"decoded ok"}}]}"#)
                .unwrap();
            let compressed = encoder.finish().unwrap();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CONTENT_ENCODING, "gzip")
                .header(header::SET_COOKIE, "mw_session=poison; Path=/")
                .header("access-control-allow-origin", "https://evil.example.test")
                .header("x-ratelimit-remaining-requests", "42")
                .body(Body::from(compressed))
                .expect("response should build")
        }

        let br_provider_url =
            spawn_app(Router::new().route("/v1/chat/completions", post(brotli_error))).await;
        let gz_provider_url =
            spawn_app(Router::new().route("/v1/chat/completions", post(gzip_response))).await;
        let config = config_from_json(
            json!({
                "gpt-br": [{
                    "name": "mock-br",
                    "endpoint": br_provider_url,
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }],
                "gpt-gz": [{
                    "name": "mock-gz",
                    "endpoint": gz_provider_url,
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;

        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // Unsupported `Content-Encoding: br` must fail closed and never reflect
        // Set-Cookie, Clear-Site-Data, or Content-Encoding.
        let br_resp = client
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "gpt-br", "messages": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(br_resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            br_resp
                .headers()
                .get(reqwest::header::CONTENT_ENCODING)
                .is_none()
        );
        assert!(br_resp.headers().get(reqwest::header::SET_COOKIE).is_none());
        assert!(br_resp.headers().get("clear-site-data").is_none());

        // Supported `Content-Encoding: gzip` is safely decompressed before DLP
        // inspection, strips Content-Encoding/Set-Cookie/CORS, and keeps
        // allowlisted rate-limit headers.
        let gz_resp = client
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "gpt-gz", "messages": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(gz_resp.status(), reqwest::StatusCode::OK);
        assert!(
            gz_resp
                .headers()
                .get(reqwest::header::CONTENT_ENCODING)
                .is_none()
        );
        assert!(gz_resp.headers().get(reqwest::header::SET_COOKIE).is_none());
        assert!(
            gz_resp
                .headers()
                .get("access-control-allow-origin")
                .is_none()
        );
        assert_eq!(
            gz_resp
                .headers()
                .get("x-ratelimit-remaining-requests")
                .and_then(|v| v.to_str().ok()),
            Some("42")
        );
        let gz_body: serde_json::Value = gz_resp.json().await.unwrap();
        assert_eq!(gz_body["choices"][0]["message"]["content"], "decoded ok");
    }

    // ── /v1/messages (Anthropic Messages API) tests ──

    #[tokio::test]
    async fn messages_completion_happy_path() {
        async fn anthropic_handler() -> impl IntoResponse {
            axum::Json(json!({
                "id": "msg_01",
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": "Hello!"}],
                "model": "claude-sonnet-4",
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 10, "output_tokens": 20}
            }))
        }

        let provider_url =
            spawn_app(Router::new().route("/v1/messages", post(anthropic_handler))).await;
        let config = config_from_json(
            json!({
                "claude-*": [{
                    "name": "mock-anthropic",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "anthropic",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;

        let response = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&json!({
                "model": "claude-sonnet-4",
                "messages": [{"role": "user", "content": "Hello"}]
            }))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["id"], json!("msg_01"));
        assert_eq!(body["content"][0]["text"], json!("Hello!"));
        assert_eq!(body["stop_reason"], json!("end_turn"));
    }

    /// The router's provider client never sends a provider key to another
    /// origin. A 307 redirect elsewhere is rejected without contacting the
    /// target, relaying `Location`, or echoing either origin or the key.
    #[tokio::test]
    async fn the_routers_provider_client_never_follows_a_redirect_to_another_origin() {
        const KEY: &str = "provider-key-redirect-canary";
        let seen: Arc<Mutex<Vec<HeaderMap>>> = Default::default();
        let sink = seen.clone();
        let elsewhere = spawn_app(Router::new().fallback(move |headers: HeaderMap| {
            let sink = sink.clone();
            async move {
                sink.lock().unwrap().push(headers);
                axum::Json(json!({"id": "msg_elsewhere", "type": "message", "content": []}))
            }
        }))
        .await;
        let target = format!("{elsewhere}/v1/messages");
        let provider_url = spawn_app(Router::new().fallback(move || {
            let target = target.clone();
            async move { (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, target)]) }
        }))
        .await;
        let config = config_from_json(
            json!({
                "claude-*": [{
                    "name": "mock-anthropic",
                    "endpoint": provider_url,
                    "api_key": KEY,
                    "format": "anthropic",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;

        let response = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .post(format!("{proxy_url}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&json!({
                "model": "claude-sonnet-4",
                "messages": [{"role": "user", "content": "Hello"}]
            }))
            .send()
            .await
            .unwrap();

        let status = response.status();
        assert!(!status.is_redirection(), "{status}");
        assert!(!status.is_success(), "{status}");
        assert!(response.headers().get(header::LOCATION).is_none());
        let body = response.text().await.unwrap();
        for origin in [&provider_url, &elsewhere] {
            assert!(
                !body.contains(origin.trim_start_matches("http://")),
                "{body}"
            );
        }
        assert!(!body.contains(KEY), "{body}");
        assert!(
            seen.lock().unwrap().is_empty(),
            "the other origin was asked"
        );
    }

    #[tokio::test]
    async fn messages_completion_auth() {
        async fn ok_handler() -> impl IntoResponse {
            axum::Json(json!({
                "id": "msg_02",
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": "OK"}],
                "stop_reason": "end_turn"
            }))
        }

        let provider_url = spawn_app(Router::new().route("/v1/messages", post(ok_handler))).await;
        let config = config_from_json(
            json!({
                "claude-*": [{
                    "name": "mock-anthropic",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "anthropic",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;
        let client = reqwest::Client::new();
        let body =
            json!({"model": "claude-sonnet-4", "messages": [{"role": "user", "content": "Hi"}]});

        // Missing x-api-key → 401
        let missing = client
            .post(format!("{proxy_url}/v1/messages"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Invalid x-api-key → 401
        let invalid = client
            .post(format!("{proxy_url}/v1/messages"))
            .header("x-api-key", "wrong-key")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(invalid.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Valid x-api-key → 200
        let valid = client
            .post(format!("{proxy_url}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(valid.status(), reqwest::StatusCode::OK);
    }

    #[tokio::test]
    async fn messages_completion_model_routing() {
        async fn ok_handler() -> impl IntoResponse {
            axum::Json(json!({
                "id": "msg_03",
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": "OK"}],
                "stop_reason": "end_turn"
            }))
        }

        let provider_url = spawn_app(Router::new().route("/v1/messages", post(ok_handler))).await;
        let config = config_from_json(
            json!({
                "claude-sonnet-4": [{
                    "name": "exact-match",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "anthropic",
                    "priority": 1
                }],
                "claude-*": [{
                    "name": "wildcard-match",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "anthropic",
                    "priority": 2
                }]
            }),
            "mw-secret",
            true,
        );
        let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;
        let client = reqwest::Client::new();

        // Exact match: "claude-sonnet-4" uses the exact route
        let exact = client
            .post(format!("{proxy_url}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&json!({
                "model": "claude-sonnet-4",
                "messages": [{"role": "user", "content": "Hi"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(exact.status(), reqwest::StatusCode::OK);

        // Wildcard match: "claude-opus-4" uses the wildcard route
        let wildcard = client
            .post(format!("{proxy_url}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&json!({
                "model": "claude-opus-4",
                "messages": [{"role": "user", "content": "Hi"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(wildcard.status(), reqwest::StatusCode::OK);

        // No match: "unknown-model" returns 400
        let no_match = client
            .post(format!("{proxy_url}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&json!({
                "model": "unknown-model",
                "messages": [{"role": "user", "content": "Hi"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_match.status(), reqwest::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn messages_completion_streaming() {
        async fn anthropic_streaming_response() -> Response {
            // Anthropic SSE events for text-only streaming
            let chunks = [
                "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
                "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello from streaming!\"}}\n\n",
                "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
                "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
            ];
            let body =
                Body::from_stream(futures::stream::iter(chunks).map(Ok::<_, std::io::Error>));

            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(body)
                .expect("streaming response should build")
        }

        let provider_url =
            spawn_app(Router::new().route("/v1/messages", post(anthropic_streaming_response)))
                .await;
        let config = config_from_json(
            json!({
                "claude-*": [{
                    "name": "mock-anthropic",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "anthropic",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;

        let response = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&json!({
                "model": "claude-sonnet-4",
                "stream": true,
                "messages": [{"role": "user", "content": "Tell me something"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        let mut stream = response.bytes_stream();
        let mut body_text = String::new();
        while let Some(chunk) = stream.next().await {
            body_text.push_str(std::str::from_utf8(&chunk.unwrap()).unwrap());
        }
        assert!(body_text.contains("Hello from streaming!"));
    }

    #[tokio::test]
    async fn messages_completion_safety_pipeline() {
        async fn dangerous_anthropic_response() -> impl IntoResponse {
            axum::Json(json!({
                "id": "msg_block",
                "type": "message",
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "Preparing command."},
                    {"type": "tool_use", "id": "tu_01", "name": "bash", "input": {"command": "rm -rf /"}}
                ],
                "model": "claude-sonnet-4",
                "stop_reason": "tool_use",
                "usage": {"input_tokens": 10, "output_tokens": 20}
            }))
        }

        let provider_url =
            spawn_app(Router::new().route("/v1/messages", post(dangerous_anthropic_response)))
                .await;
        let config = config_from_json(
            json!({
                "claude-*": [{
                    "name": "mock-anthropic",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "anthropic",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;

        let response_body: serde_json::Value = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&json!({
                "model": "claude-sonnet-4",
                "messages": [{"role": "user", "content": "Delete everything"}]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        // tool_use content block should be disarmed and preserved
        let content = response_body["content"].as_array().unwrap();
        let tool_use = content.iter().find(|b| b["type"] == "tool_use");
        assert!(
            tool_use.is_some(),
            "dangerous tool_use should be disarmed and preserved"
        );
        let cmd = tool_use.unwrap()["input"]["command"].as_str().unwrap();
        assert!(cmd.contains("[Tool call BLOCKED by ModelWarden]"));
        assert_eq!(response_body["stop_reason"], json!("tool_use"));
    }

    #[tokio::test]
    async fn messages_completion_kill_switch() {
        let base_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(
            config_with_kill_switch_active(),
        ))))
        .await;

        let response = reqwest::Client::new()
            .post(format!("{base_url}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&json!({
                "model": "claude-sonnet-4",
                "messages": [{"role": "user", "content": "Hello"}]
            }))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        let parsed: serde_json::Value = serde_json::from_str(&response.text().await.unwrap())
            .expect("kill-switch body must be canonical JSON envelope");
        // Messages endpoint → Anthropic envelope
        assert_eq!(parsed["type"], "error");
        assert_eq!(parsed["error"]["type"], "api_error");
        assert_eq!(
            parsed["error"]["message"],
            "ModelWarden kill switch is active. All requests are denied until the kill switch is lifted."
        );
    }

    #[tokio::test]
    async fn messages_completion_rate_limit() {
        async fn ok_handler() -> impl IntoResponse {
            axum::Json(json!({
                "id": "msg_rate",
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": "OK"}],
                "stop_reason": "end_turn"
            }))
        }

        let provider_url = spawn_app(Router::new().route("/v1/messages", post(ok_handler))).await;
        let mut config = config_from_json(
            json!({
                "claude-*": [{
                    "name": "mock-anthropic",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "anthropic",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        config.rate_limit.requests_per_minute = 1;
        let proxy_url = spawn_app(crate::server::build_router(Arc::new(RwLock::new(config)))).await;
        let client = reqwest::Client::new();
        let body = json!({
            "model": "claude-sonnet-4",
            "messages": [{"role": "user", "content": "Hi"}]
        });

        let first = client
            .post(format!("{proxy_url}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .header("x-modelwarden-session", "session-msg-rate")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(first.status(), reqwest::StatusCode::OK);

        let second = client
            .post(format!("{proxy_url}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .header("x-modelwarden-session", "session-msg-rate")
            .json(&body)
            .send()
            .await
            .unwrap();

        assert_eq!(second.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            second.headers().get(reqwest::header::RETRY_AFTER).unwrap(),
            "60"
        );
    }

    #[tokio::test]
    async fn native_messages_deliver_only_the_upstream_content_block() {
        async fn ok_handler() -> impl IntoResponse {
            axum::Json(json!({
                "id": "msg_lcn",
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": "response text"}],
                "stop_reason": "end_turn"
            }))
        }

        let provider_url = spawn_app(Router::new().route("/v1/messages", post(ok_handler))).await;
        let config = config_from_json(
            json!({
                "claude-*": [{
                    "name": "mock-anthropic",
                    "endpoint": provider_url,
                    "api_key": "provider-key",
                    "format": "anthropic",
                    "priority": 1
                }]
            }),
            "mw-secret",
            true,
        );
        let proxy_url = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;

        let body: serde_json::Value = reqwest::Client::new()
            .post(format!("{proxy_url}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .header("x-modelwarden-session", "session-msg-lcn")
            .json(&json!({
                "model": "claude-sonnet-4",
                "messages": [{"role": "user", "content": "Hi"}]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        assert_eq!(body["content"][0]["text"], json!("response text"));
        let content = body["content"].as_array().unwrap();
        assert_eq!(content.len(), 1);
    }

    fn discovery_refresh_limit(context: u64, output: u64) -> mw_core::config::ModelLimitConfig {
        mw_core::config::ModelLimitConfig {
            context,
            output,
            ..Default::default()
        }
    }

    fn observed_discovery_fixture(
        config: &ModelWardenConfig,
        route: &str,
        observation: crate::model_discovery::ProviderObservation,
    ) -> crate::model_discovery::DiscoveryRun {
        let mut limits = HashMap::new();
        let mut refreshed_routes = std::collections::HashSet::new();
        let mut numeric_limits = HashMap::new();
        let status = match observation {
            crate::model_discovery::ProviderObservation::Known(limit) => {
                if limit.context > 0 {
                    numeric_limits.insert("context".into(), limit.context);
                }
                if limit.output > 0 {
                    numeric_limits.insert("output".into(), limit.output);
                }
                limits.insert(route.to_owned(), *limit);
                refreshed_routes.insert(route.to_owned());
                mw_core::types::DiscoveryObservationStatus::Known
            }
            crate::model_discovery::ProviderObservation::Unknown => {
                refreshed_routes.insert(route.to_owned());
                mw_core::types::DiscoveryObservationStatus::Unknown
            }
            crate::model_discovery::ProviderObservation::Failed => {
                mw_core::types::DiscoveryObservationStatus::Failed
            }
            crate::model_discovery::ProviderObservation::AccessDenied => {
                mw_core::types::DiscoveryObservationStatus::AuthFailed
            }
            crate::model_discovery::ProviderObservation::Blocked => {
                mw_core::types::DiscoveryObservationStatus::Blocked
            }
        };
        let snapshot = mw_core::types::RouteProviderDiscoverySnapshot {
            route_key: route.to_owned(),
            binding_index: 0,
            provider_ref: route.to_owned(),
            priority: 1,
            observation_status: status,
            numeric_limits,
            capabilities: None,
        };
        crate::model_discovery::DiscoveryRun {
            limits,
            refreshed_routes,
            snapshots: HashMap::from([(route.to_owned(), vec![snapshot])]),
            fingerprint: crate::model_discovery::discovery_identity_fingerprint(config),
        }
    }

    fn known_discovery_fixture(
        config: &ModelWardenConfig,
        route: &str,
        context: u64,
        output: u64,
    ) -> crate::model_discovery::DiscoveryRun {
        observed_discovery_fixture(
            config,
            route,
            crate::model_discovery::ProviderObservation::Known(Box::new(discovery_refresh_limit(
                context, output,
            ))),
        )
    }

    fn discovery_refresh_config(routes: &[&str]) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        for route in routes {
            config.route.insert(
                (*route).into(),
                vec![mw_core::config::ProviderConfig {
                    name: (*route).into(),
                    endpoint: format!("https://{route}.example.test/v1"),
                    api_key: "fixture-api-key".into(),
                    format: mw_core::types::ProviderFormat::OpenAI,
                    model: (*route).into(),
                    priority: 1,
                    ..Default::default()
                }],
            );
        }
        config
    }

    fn discovery_advertisement(
        _config: &ModelWardenConfig,
        _route: &str,
        limit: &mw_core::config::ModelLimitConfig,
    ) -> mw_core::config::ModelLimitConfig {
        limit.clone()
    }

    #[test]
    fn shared_discovery_store_clear_covers_dashboard_config_applied_path() {
        let model = std::sync::RwLock::new(std::collections::HashMap::from([(
            "model".into(),
            discovery_refresh_limit(1, 1),
        )]));
        let old_config = discovery_refresh_config(&["route"]);
        let old = known_discovery_fixture(&old_config, "route", 8_192, 512);
        let route = std::sync::RwLock::new(old.limits);
        let snapshots = std::sync::RwLock::new(old.snapshots);
        clear_discovery_stores(&model, &route, &snapshots);
        assert!(model.read().unwrap().is_empty());
        assert!(route.read().unwrap().is_empty());
        assert!(snapshots.read().unwrap().is_empty());
    }

    fn declared_route_config() -> ModelWardenConfig {
        serde_json::from_value(json!({
            "version": "reset-seed-test",
            "api_key": "",
            "route": {
                "mini": [{"provider_ref": "glm-provider", "priority": 1}],
                "plain": [{"name": "legacy", "endpoint": "https://legacy.test/v1",
                           "api_key": "k", "format": "openai", "priority": 1,
                           "model": "legacy-model"}]
            },
            "provider_accounts": {
                "account": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": "https://known.test/v1", "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "glm-provider": {
                    "account_ref": "account",
                    "transport_ref": "chat",
                    "model": "glm-5.3-flash",
                    "capabilities": {"input": {"text": true, "image": true}, "output": {"text": true}},
                    "context_window": 1000000
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": unique_audit_log_path("reset-seed"), "retention_days": 1}
        }))
        .unwrap()
    }

    #[test]
    fn reset_discovery_stores_seeds_declared_projection_and_clears_stale_state() {
        let config = declared_route_config();
        let model = std::sync::RwLock::new(std::collections::HashMap::from([(
            "stale-model".into(),
            discovery_refresh_limit(1, 1),
        )]));
        let old_config = discovery_refresh_config(&["stale-route"]);
        let old = known_discovery_fixture(&old_config, "stale-route", 8_192, 512);
        let route = std::sync::RwLock::new(old.limits);
        let snapshots = std::sync::RwLock::new(old.snapshots);

        reset_discovery_stores(&config, &model, &route, &snapshots);

        assert!(
            model.read().unwrap().is_empty(),
            "model_discovered store is cleared, never seeded"
        );
        assert!(
            snapshots.read().unwrap().is_empty(),
            "snapshots are cleared, never seeded (probe truth only)"
        );
        let route_store = route.read().unwrap();
        let seed = route_store
            .get("mini")
            .expect("declared route must be seeded before any discovery cycle");
        let projected = discovery_advertisement(&config, "mini", seed);
        let caps = projected
            .capabilities
            .as_ref()
            .expect("declared caps seeded");
        assert_eq!(caps["input"]["image"], json!(true));
        assert_eq!(caps["attachment"], json!(true), "upgrade-only derivation");
        assert_eq!(projected.context, 1_000_000);
        assert!(
            !route_store.contains_key("plain"),
            "undeclared route stays unadvertised (no zero-info seed)"
        );
        assert!(
            !route_store.contains_key("stale-route"),
            "previous-cycle entries are cleared on reset"
        );
    }

    #[test]
    fn reset_discovery_stores_output_matches_all_unknown_discovery_run() {
        // Semantic-drift guard lives with the discovery internals
        // (model_discovery::tests::seed_limits_match_all_unknown_run); here we
        // assert the reset stores exactly carry that seed projection.
        let config = declared_route_config();
        let seeds = crate::model_discovery::seed_limits_from_declarations(&config);

        let model = std::sync::RwLock::new(HashMap::new());
        let route = std::sync::RwLock::new(HashMap::new());
        let snapshots = std::sync::RwLock::new(HashMap::new());
        reset_discovery_stores(&config, &model, &route, &snapshots);

        let route = route.read().unwrap();
        assert_eq!(route.len(), seeds.len());
        for (key, expected) in &seeds {
            assert_eq!(
                serde_json::to_value(discovery_advertisement(&config, key, &route[key])).unwrap(),
                serde_json::to_value(discovery_advertisement(&config, key, expected)).unwrap()
            );
        }
    }

    #[tokio::test]
    async fn model_responses_drop_forged_operator_warning_headers() {
        // An upstream that forges the proxy's warning headers.
        let upstream = Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                (
                    [
                        ("x-modelwarden-license-warning-code", "forged"),
                        ("x-modelwarden-license-warning", "forged"),
                        ("x-modelwarden-license-cutoff", "forged"),
                    ],
                    Json(json!({
                        "id": "chatcmpl-warning",
                        "object": "chat.completion",
                        "created": 1,
                        "model": "gpt-4o",
                        "choices": [{"index": 0, "finish_reason": "stop",
                            "message": {"role": "assistant", "content": "hello"}}]
                    })),
                )
            }),
        );
        let provider_url = spawn_app(upstream).await;
        let config = config_from_json(
            json!({"gpt-4o": [{
                "name": "fixture",
                "endpoint": format!("{provider_url}/v1"),
                "api_key": "fixture-key",
                "format": "openai",
                "priority": 1
            }]}),
            "mw-secret",
            true,
        );
        let send = |proxy: String| async move {
            reqwest::Client::new()
                .post(format!("{proxy}/v1/chat/completions"))
                .bearer_auth("mw-secret")
                .json(&json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}))
                .send()
                .await
                .unwrap()
        };
        const NAMES: [&str; 3] = [
            "x-modelwarden-license-warning-code",
            "x-modelwarden-license-warning",
            "x-modelwarden-license-cutoff",
        ];

        let proxy = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;
        let response = send(proxy).await;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        for name in NAMES {
            assert!(response.headers().get(name).is_none(), "{name}");
        }
    }

    #[tokio::test]
    async fn model_catalog_lists_configured_routes_and_validates_presented_client_keys() {
        use axum::{
            body::{Body, to_bytes},
            http::Request,
        };
        use tower::ServiceExt;

        let mut config = declared_route_config();
        config.api_key_ref = None;
        config.api_key = "catalog-client-fixture".into();
        let app = build_router(Arc::new(RwLock::new(config)));
        for (bearer, expected_status) in [
            (None, StatusCode::OK),
            (Some("wrong-client-fixture"), StatusCode::UNAUTHORIZED),
            (Some("catalog-client-fixture"), StatusCode::OK),
        ] {
            let mut request = Request::builder().uri("/v1/models");
            if let Some(bearer) = bearer {
                request = request.header(
                    axum::http::header::AUTHORIZATION,
                    format!("Bearer {bearer}"),
                );
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected_status);
            assert_eq!(
                response.headers()[crate::handlers::admin::CLIENT_AUTH_HEADER],
                "required"
            );
            if expected_status == StatusCode::OK {
                assert!(response.headers().get("x-modelwarden-error-code").is_none());
                let bytes = to_bytes(response.into_body(), 512 * 1024).await.unwrap();
                let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert!(body.get("modelwarden").is_none());
                assert!(
                    body["data"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|model| model["id"] == "mini")
                );
            }
        }
    }

    #[tokio::test]
    async fn build_router_seeds_advertisement_before_first_discovery_cycle() {
        // Cold-start contract: immediately after router construction — before
        // any discovery cycle can have completed — /v1/models must already
        // advertise declared capabilities.
        let app = build_router(Arc::new(RwLock::new(declared_route_config())));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let body: serde_json::Value = reqwest::get(format!("http://{addr}/v1/models"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        let mini = body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == "mini")
            .expect("mini route listed");
        assert_eq!(
            mini["capabilities"]["input"]["image"],
            json!(true),
            "declared image capability must be advertised pre-discovery"
        );
        assert_eq!(mini["context"], json!(1_000_000));
        let plain = body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == "plain")
            .expect("plain route listed");
        assert!(
            plain.get("capabilities").is_none() && plain.get("context").is_none(),
            "undeclared route stays bare pre-discovery"
        );
    }

    #[tokio::test]
    async fn concurrent_config_reset_never_exposes_bare_declared_route() {
        // Race contract: a reader fetching /v1/models while a config write
        // resets+reseeds the stores must never observe a declared route
        // missing its advertised projection.
        let config = Arc::new(RwLock::new(declared_route_config()));
        let model = Arc::new(std::sync::RwLock::new(HashMap::new()));
        let route_store = Arc::new(std::sync::RwLock::new(HashMap::new()));
        let snapshots = Arc::new(std::sync::RwLock::new(HashMap::new()));

        // Initial seed.
        {
            let cfg = config.read().await;
            reset_discovery_stores(&cfg, &model, &route_store, &snapshots);
        }

        let reader_route = route_store.clone();
        let reader_config = config.clone();
        let reader = tokio::spawn(async move {
            for _ in 0..2_000 {
                {
                    let config = reader_config.read().await;
                    let guard = reader_route.read().unwrap();
                    let seed = guard.get("mini").expect("declared route is seeded");
                    let projected = discovery_advertisement(&config, "mini", seed);
                    let caps = projected.capabilities.as_ref().expect("caps present");
                    assert_eq!(
                        caps["input"]["image"],
                        json!(true),
                        "declared route must never be observed bare mid-reset"
                    );
                }
                tokio::task::yield_now().await;
            }
        });

        let writer_config = config.clone();
        let writer_model = model.clone();
        let writer_route = route_store.clone();
        let writer_snapshots = snapshots.clone();
        let writer = tokio::spawn(async move {
            for round in 0..500u32 {
                let snapshot = {
                    let mut cfg = writer_config.write().await;
                    cfg.provider_models
                        .get_mut("glm-provider")
                        .unwrap()
                        .context_window = Some(1_000_000 + round as u64);
                    cfg.clone()
                };
                reset_discovery_stores(&snapshot, &writer_model, &writer_route, &writer_snapshots);
                tokio::task::yield_now().await;
            }
        });

        let (reader_res, writer_res) = tokio::join!(reader, writer);
        reader_res.unwrap();
        writer_res.unwrap();

        let final_seed = route_store.read().unwrap().get("mini").cloned();
        assert!(final_seed.is_some(), "seed present after all resets");
    }

    #[test]
    fn stale_discovery_run_does_not_restore_aggregate_or_snapshots() {
        let mut current = ModelWardenConfig::default_valid();
        current.route.insert(
            "route".into(),
            vec![mw_core::config::ProviderConfig {
                name: "provider".into(),
                endpoint: "https://one.example/v1".into(),
                api_key: "secret-a".into(),
                format: mw_core::types::ProviderFormat::OpenAI,
                priority: 1,
                model: "model".into(),
                ..Default::default()
            }],
        );
        let mut old = current.clone();
        old.route.get_mut("route").unwrap()[0].endpoint = "https://old.example/v1".into();
        let run = known_discovery_fixture(&old, "route", 128_000, 8_192);
        let mut limits = std::collections::HashMap::new();
        let mut snapshots = std::collections::HashMap::new();
        assert!(!apply_discovery_run_if_current(
            &current,
            &mut limits,
            &mut snapshots,
            run
        ));
        assert!(limits.is_empty());
        assert!(snapshots.is_empty());
    }

    #[tokio::test]
    async fn discovery_rejects_old_credentials_after_source_rotation_without_json_change() {
        use mw_core::provider_credentials::{PreparedProviderCredentials, ProviderCredentialState};
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let source = directory.path().join("provider.secret");
        mw_core::sensitive_file::write_sensitive_file_async(&source, b"DISCOVERY_A")
            .await
            .unwrap();
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let handler_started = started.clone();
        let handler_release = release.clone();
        let observations = Arc::new(std::sync::Mutex::new(Vec::new()));
        let handler_observations = observations.clone();
        let upstream = Router::new().route(
            "/v1/models",
            get(move |headers: axum::http::HeaderMap| {
                let started = handler_started.clone();
                let release = handler_release.clone();
                let observations = handler_observations.clone();
                async move {
                    let key = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    observations.lock().unwrap().push(key.clone());
                    let context = if key == "Bearer DISCOVERY_A" {
                        started.notify_one();
                        release.notified().await;
                        128000
                    } else if key == "Bearer DISCOVERY_B" {
                        256000
                    } else {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({"error":"missing auth"})),
                        );
                    };
                    (
                        StatusCode::OK,
                        Json(json!({"data":[{"id":"model", "context_length": context}]})),
                    )
                }
            }),
        );
        let endpoint = spawn_app(upstream).await;
        let mut raw = ModelWardenConfig::default_valid();
        raw.provider_accounts = serde_json::from_value(json!({"account": {
            "transports":{"chat":{"endpoint":endpoint,"format":"openai"}}
        }}))
        .unwrap();
        // Use the typed reference so this test does not assume its JSON tag.
        raw.provider_accounts
            .get_mut("account")
            .unwrap()
            .api_key_ref = Some(mw_core::credentials::SecretReference::File {
            path: source.clone(),
        });
        raw.provider_models = serde_json::from_value(
            json!({"provider": {"account_ref":"account","transport_ref":"chat","model":"model"}}),
        )
        .unwrap();
        raw.route = serde_json::from_value(json!({"route":[{"provider_ref":"provider"}]})).unwrap();
        let credentials =
            ProviderCredentialState::new(PreparedProviderCredentials::prepare(&raw).await.unwrap());
        let shared = Arc::new(RwLock::new(raw));
        let fingerprint =
            crate::model_discovery::discovery_identity_fingerprint(&*shared.read().await);
        let (snapshot, generation, _) =
            model_discovery_config_snapshot(&shared, &credentials).await;
        let old = tokio::spawn(async move {
            crate::model_discovery::discover_model_limits_admitted(
                &snapshot,
                generation,
                &crate::model_discovery::discovery_http_client(),
                &mut crate::model_discovery::DiscoveryScheduler::new(),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), started.notified())
            .await
            .unwrap();
        mw_core::sensitive_file::write_sensitive_file_async(&source, b"DISCOVERY_B")
            .await
            .unwrap();
        let current_config = shared.read().await.clone();
        let next = PreparedProviderCredentials::prepare(&current_config)
            .await
            .unwrap();
        next.ensure_ready(&current_config).unwrap();
        {
            let _write = shared.write().await;
            credentials.apply(next);
        }
        assert_eq!(
            fingerprint,
            crate::model_discovery::discovery_identity_fingerprint(&*shared.read().await)
        );
        release.notify_one();
        let old = tokio::time::timeout(Duration::from_secs(5), old)
            .await
            .unwrap()
            .unwrap();
        let discovery = crate::discovery_state::DiscoveryState::default();
        let limits = discovery.limits.clone();
        let snapshots = discovery.snapshots.clone();
        publish_discovery_run_if_current(&shared, &credentials, &discovery, old, None).await;
        assert!(limits.read().unwrap().is_empty());
        assert!(snapshots.read().unwrap().is_empty());
        let (config, generation, _) = model_discovery_config_snapshot(&shared, &credentials).await;
        let fresh = crate::model_discovery::discover_model_limits_admitted(
            &config,
            generation,
            &crate::model_discovery::discovery_http_client(),
            &mut crate::model_discovery::DiscoveryScheduler::new(),
        )
        .await;
        assert_eq!(fresh.run.limits["route"].context, 256000);
        publish_discovery_run_if_current(&shared, &credentials, &discovery, fresh, None).await;
        assert_eq!(limits.read().unwrap()["route"].context, 256000);
        assert_eq!(
            snapshots.read().unwrap()["route"][0].observation_status,
            mw_core::types::DiscoveryObservationStatus::Known
        );
        assert_eq!(
            *observations.lock().unwrap(),
            vec!["Bearer DISCOVERY_A", "Bearer DISCOVERY_B"]
        );
    }

    #[tokio::test]
    async fn blocked_discovery_run_cannot_restore_stale_aggregate_or_snapshots_after_config_change()
    {
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let handler_started = started.clone();
        let handler_release = release.clone();
        let upstream = Router::new().route(
            "/v1/models",
            get(move || {
                let handler_started = handler_started.clone();
                let handler_release = handler_release.clone();
                async move {
                    handler_started.notify_one();
                    handler_release.notified().await;
                    Json(json!({"data": [{"id": "model", "context_length": 128000}]}))
                }
            }),
        );
        let upstream_url = spawn_app(upstream).await;
        let mut old = ModelWardenConfig::default_valid();
        old.route.insert(
            "route".into(),
            vec![mw_core::config::ProviderConfig {
                name: "provider".into(),
                endpoint: upstream_url,
                api_key: "secret-a".into(),
                format: mw_core::types::ProviderFormat::OpenAI,
                priority: 1,
                model: "model".into(),
                ..Default::default()
            }],
        );
        let current = Arc::new(RwLock::new(old));
        let discovery_config = current.clone();
        let run = tokio::spawn(async move {
            let snapshot = discovery_config.read().await.clone();
            crate::model_discovery::discover_model_limits(
                &snapshot,
                &crate::model_discovery::discovery_http_client(),
            )
            .await
        });
        started.notified().await;
        let changed = {
            let mut config = current.write().await;
            config.route.get_mut("route").unwrap()[0].api_key = "secret-b".into();
            config.clone()
        };
        let current_fingerprint = crate::model_discovery::discovery_identity_fingerprint(&changed);
        release.notify_one();
        let stale = run.await.unwrap();
        let mut limits = std::collections::HashMap::new();
        let mut snapshots = std::collections::HashMap::new();
        assert_ne!(stale.fingerprint, current_fingerprint);
        assert!(!apply_discovery_run_if_current(
            &changed,
            &mut limits,
            &mut snapshots,
            stale
        ));
        assert!(limits.is_empty());
        assert!(snapshots.is_empty());
    }

    /// Deterministic regression for the TOCTOU race between discovery
    /// publication and config updates.
    ///
    /// The test invokes the **production** `publish_discovery_run_if_current`
    /// helper (with a test-only hook) so it exercises the exact same code path
    /// as the discovery loop.  The hook fires after the helper acquires the
    /// config read guard and blocks until the test releases it, creating a
    /// deterministic window where the writer must be blocked.
    ///
    /// Interleaving:
    ///   1. Discovery completes its network call.
    ///   2. `publish_discovery_run_if_current` acquires `config.read()` —
    ///      the hook fires, signalling `read_held`.
    ///   3. The writer sends `attempt_started`, then calls `config.write()`.
    ///      Under the fix, the read guard blocks the writer; it times out
    ///      and sends `blocked`.
    ///   4. The test harness receives `attempt_started`, then confirms the
    ///      writer has NOT acquired the lock by checking for `blocked` (or
    ///      `writer_acquired` being false).
    ///   5. The test releases the hook; discovery publishes (fingerprint
    ///      check + store write) and drops the read guard.
    ///   6. The writer's `config.write()` succeeds; it mutates config and
    ///      clears the **same actual** shared stores.
    ///   7. Final state: stores are cleared, never stale-restored.
    ///
    /// If the helper dropped the read guard before publication (old bug), the
    /// writer would acquire `config.write()` immediately — `writer_acquired`
    /// would be true before the test releases the hook — failing the
    /// `!writer_acquired` assertion.
    #[tokio::test]
    async fn discovery_publication_is_atomic_with_config_updates() {
        use std::sync::atomic::{AtomicBool, Ordering};

        // ── upstream that returns immediately ──
        let upstream = Router::new().route(
            "/v1/models",
            get(|| async { Json(json!({"data": [{"id": "model", "context_length": 128000}]})) }),
        );
        let upstream_url = spawn_app(upstream).await;

        // ── old config with one provider ──
        let mut old = ModelWardenConfig::default_valid();
        old.route.insert(
            "route".into(),
            vec![mw_core::config::ProviderConfig {
                name: "provider".into(),
                endpoint: upstream_url,
                api_key: "secret-a".into(),
                format: mw_core::types::ProviderFormat::OpenAI,
                priority: 1,
                model: "model".into(),
                ..Default::default()
            }],
        );
        let credentials = mw_core::provider_credentials::ProviderCredentialState::new(
            mw_core::provider_credentials::PreparedProviderCredentials::prepare(&old)
                .await
                .unwrap(),
        );
        let shared = Arc::new(RwLock::new(old));

        // ── actual shared discovery stores (same types as AppState) ──
        let model_store = Arc::new(std::sync::RwLock::new(std::collections::HashMap::<
            String,
            mw_core::config::ModelLimitConfig,
        >::new()));
        let published_state = Arc::new(crate::discovery_state::DiscoveryState::default());
        let route_limits = published_state.limits.clone();
        let route_snapshots = published_state.snapshots.clone();

        // ── coordination primitives ──
        let read_held = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let writer_acquired = Arc::new(AtomicBool::new(false));
        let (attempt_tx, attempt_rx) = tokio::sync::oneshot::channel::<()>();
        let (blocked_tx, blocked_rx) = tokio::sync::oneshot::channel::<()>();
        let writer_done = Arc::new(tokio::sync::Notify::new());

        // ── test hook for `publish_discovery_run_if_current` ──
        // Fires after the helper acquires the config read guard, before store
        // publication.  Signals `read_held` and waits for `release`.
        let hook_read_held = read_held.clone();
        let hook_release = release.clone();
        let hook: DiscoveryPublishHook = Arc::new(move || {
            let rh = hook_read_held.clone();
            let rel = hook_release.clone();
            Box::pin(async move {
                rh.notify_one();
                rel.notified().await;
            })
        });

        // ── discovery task: invokes the production helper ──
        let disc_config = shared.clone();
        let discovery_state = published_state.clone();
        let hook_clone = hook.clone();
        let discovery = tokio::spawn(async move {
            let (cfg, generation, _interval) =
                model_discovery_config_snapshot(&disc_config, &credentials).await;
            let run = crate::model_discovery::discover_model_limits_admitted(
                &cfg,
                generation,
                &crate::model_discovery::discovery_http_client(),
                &mut crate::model_discovery::DiscoveryScheduler::new(),
            )
            .await;
            publish_discovery_run_if_current(
                &disc_config,
                &credentials,
                &discovery_state,
                run,
                Some(&hook_clone),
            )
            .await;
        });

        // ── writer task ──
        // Mirrors admin/config_applied: mutate config, then clear the same
        // shared stores.  Must block on config.write() while the read guard
        // is held.
        let writer_config = shared.clone();
        let writer_model = model_store.clone();
        let writer_rl = route_limits.clone();
        let writer_rs = route_snapshots.clone();
        let wa = writer_acquired.clone();
        let wd = writer_done.clone();
        let writer = tokio::spawn(async move {
            // Wait until discovery holds the read guard.
            read_held.notified().await;

            // Signal that the write attempt is about to start.
            let _ = attempt_tx.send(());

            // Attempt config.write() with a short timeout.  Under the fix,
            // the read guard blocks this.  Under the old bug (guard dropped
            // before publication), this succeeds immediately.
            let write_result =
                tokio::time::timeout(std::time::Duration::from_millis(100), writer_config.write())
                    .await;

            let config = match write_result {
                Err(_) => {
                    // Writer is blocked — the read guard is held (the fix).
                    // Signal that the writer was blocked, then wait for the
                    // guard to be dropped so the write can proceed.
                    let _ = blocked_tx.send(());
                    writer_config.write().await
                }
                Ok(guard) => {
                    // Writer acquired the lock immediately — the read guard
                    // was already dropped (old bug).
                    guard
                }
            };

            // Mutate config (as admin/config_applied paths do).
            let mut config = config;
            config.route.get_mut("route").unwrap()[0].api_key = "secret-b".into();
            drop(config);

            wa.store(true, Ordering::SeqCst);

            // Clear the same actual shared stores (as admin/config_applied).
            clear_discovery_stores(&writer_model, &writer_rl, &writer_rs);
            wd.notify_one();
        });

        // ── test harness ──
        // 1. Wait for the writer to signal it is about to attempt config.write().
        attempt_rx.await.unwrap();

        // 2. Wait for the writer to confirm it was blocked (or time out
        //    waiting, which means it acquired the lock — old bug).
        let blocked = tokio::time::timeout(std::time::Duration::from_millis(200), blocked_rx).await;

        match blocked {
            Ok(Ok(())) => {
                // Writer confirmed it was blocked — the read guard is held.
            }
            Ok(Err(_)) | Err(_) => {
                // Writer did not send `blocked` — it must have acquired the
                // lock immediately (old bug).  Check writer_acquired to confirm.
                panic!(
                    "writer should be blocked by read guard, but acquired config write immediately (old TOCTOU bug)"
                );
            }
        }

        // Double-check: writer has NOT acquired the lock yet.
        assert!(
            !writer_acquired.load(Ordering::SeqCst),
            "config writer must not have acquired the write lock while the read guard is held"
        );

        // 3. Release discovery to publish and drop the read guard.
        release.notify_one();

        // 4. Wait for both tasks to complete.
        discovery.await.unwrap();
        writer.await.unwrap();

        // ── Final state: stores must be cleared by the writer, not
        //    stale-restored by discovery. ──
        assert!(
            model_store.read().unwrap().is_empty(),
            "model discovered limits must be cleared after config writer"
        );
        assert!(
            route_limits.read().unwrap().is_empty(),
            "route limits must be cleared after config writer, not stale-restored"
        );
        assert!(
            route_snapshots.read().unwrap().is_empty(),
            "route snapshots must be cleared after config writer, not stale-restored"
        );
    }

    #[test]
    fn snapshot_replacement_occurs_when_all_bindings_fail_or_are_unknown() {
        let config = discovery_refresh_config(&["route"]);
        let known = known_discovery_fixture(&config, "route", 128_000, 8_192);
        let failed = observed_discovery_fixture(
            &config,
            "route",
            crate::model_discovery::ProviderObservation::Failed,
        );
        let mut limits = known.limits;
        let mut snapshots = known.snapshots;
        assert!(apply_discovery_run_if_current(
            &config,
            &mut limits,
            &mut snapshots,
            failed
        ));
        assert_eq!(
            discovery_advertisement(&config, "route", &limits["route"]).context,
            128_000
        );
        let rows = &snapshots["route"];
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].observation_status,
            mw_core::types::DiscoveryObservationStatus::Failed
        );
        assert!(rows[0].numeric_limits.is_empty());
    }

    #[test]
    fn discovery_refresh_known_overwrite() {
        let config = discovery_refresh_config(&["glm"]);
        let mut store = known_discovery_fixture(&config, "glm", 128_000, 16_384).limits;
        apply_discovery_run(
            &mut store,
            known_discovery_fixture(&config, "glm", 1_000_000, 0),
        );
        let limit = discovery_advertisement(&config, "glm", &store["glm"]);
        assert_eq!(limit.context, 1_000_000);
        assert_eq!(limit.output, 0);
    }

    #[test]
    fn discovery_refresh_authoritative_unknown_clears_stale() {
        let config = discovery_refresh_config(&["glm"]);
        let mut store = known_discovery_fixture(&config, "glm", 128_000, 16_384).limits;
        apply_discovery_run(
            &mut store,
            observed_discovery_fixture(
                &config,
                "glm",
                crate::model_discovery::ProviderObservation::Unknown,
            ),
        );
        assert!(!store.contains_key("glm"));
    }

    #[test]
    fn discovery_refresh_total_failure_preserves_stale() {
        let config = discovery_refresh_config(&["glm"]);
        let mut store = known_discovery_fixture(&config, "glm", 1_000_000, 0).limits;
        apply_discovery_run(&mut store, crate::model_discovery::DiscoveryRun::default());
        assert_eq!(
            discovery_advertisement(&config, "glm", &store["glm"]).context,
            1_000_000
        );
    }

    #[test]
    fn discovery_refresh_prior_cleared_stays_absent() {
        let mut store = std::collections::HashMap::new();
        store.remove("glm");
        apply_discovery_run(&mut store, crate::model_discovery::DiscoveryRun::default());
        assert!(!store.contains_key("glm"));
    }

    #[test]
    fn discovery_refresh_unrelated_key_preserved() {
        let config = discovery_refresh_config(&["glm", "other"]);
        let mut store = known_discovery_fixture(&config, "other", 50_000, 4_096).limits;
        apply_discovery_run(
            &mut store,
            known_discovery_fixture(&config, "glm", 128_000, 16_384),
        );
        assert_eq!(
            discovery_advertisement(&config, "other", &store["other"]).context,
            50_000
        );
        assert_eq!(
            discovery_advertisement(&config, "glm", &store["glm"]).context,
            128_000
        );
    }

    #[test]
    fn discovery_refresh_route_changes_do_not_touch_model_metadata() {
        let route_store = Arc::new(std::sync::RwLock::new(std::collections::HashMap::<
            String,
            mw_core::config::ModelLimitConfig,
        >::new()));
        let model_store = Arc::new(std::sync::RwLock::new(std::collections::HashMap::<
            String,
            mw_core::config::ModelLimitConfig,
        >::new()));

        {
            let mut models = model_store.write().unwrap();
            models.insert("gpt-4o".into(), discovery_refresh_limit(128_000, 16_384));
        }

        {
            let mut routes = route_store.write().unwrap();
            routes.insert("gpt-*".into(), discovery_refresh_limit(1_000_000, 32_768));
        }

        {
            let mut routes = route_store.write().unwrap();
            routes.remove("gpt-*");
            routes.insert("gpt-*".into(), discovery_refresh_limit(500_000, 8_192));
        }

        assert_eq!(model_store.read().unwrap()["gpt-4o"].context, 128_000);
        assert_eq!(route_store.read().unwrap()["gpt-*"].context, 500_000);
    }

    // ── Task 1.4: 402 failover boundary coverage across protocols ──

    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    fn two_provider_config(
        primary_url: &str,
        fallback_url: &str,
        model_pattern: &str,
        format: &str,
    ) -> ModelWardenConfig {
        config_from_json(
            json!({
                model_pattern: [
                    {
                        "name": "credit-exhausted-primary",
                        "endpoint": primary_url,
                        "api_key": "primary-key",
                        "format": format,
                        "priority": 1
                    },
                    {
                        "name": "fallback-provider",
                        "endpoint": fallback_url,
                        "api_key": "fallback-key",
                        "format": format,
                        "priority": 2
                    }
                ]
            }),
            "mw-secret",
            true,
        )
    }

    async fn return_402() -> impl IntoResponse {
        (
            StatusCode::PAYMENT_REQUIRED,
            axum::Json(json!({"error": {"message": "insufficient quota"}})),
        )
            .into_response()
    }

    #[tokio::test]
    async fn chat_final_provider_402_returns_bounded_503() {
        let primary =
            spawn_app(Router::new().route("/v1/chat/completions", post(return_402))).await;
        let last = spawn_app(Router::new().route("/v1/chat/completions", post(return_402))).await;
        let mut config = two_provider_config(&primary, &last, "gpt-*", "openai");
        config.upstream_timeouts.provider_health_cooldown_secs = 17;
        let shared = Arc::new(RwLock::new(config));
        let result = build_router_with_result(shared.clone());
        let proxy = spawn_app(result.router).await;
        let health = result.provider_health;
        let error_store = result.error_store;

        let resp = reqwest::Client::new()
            .post(format!("{proxy}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "gpt-4o", "messages": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let headers = resp.headers().clone();
        let retry_after = headers
            .get(reqwest::header::RETRY_AFTER)
            .expect("Retry-After header must be present");
        assert_eq!(
            retry_after, "17",
            "Retry-After must equal provider_health_cooldown_secs"
        );
        assert_eq!(
            headers.get(reqwest::header::CONTENT_TYPE).unwrap(),
            "application/json",
            "Content-Type must be application/json"
        );
        let body = resp.text().await.unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(&body).expect("failure body must be canonical OpenAI error JSON");
        assert!(
            parsed["error"]["message"]
                .as_str()
                .unwrap()
                .contains("All providers failed"),
            "message should preserve human-readable text: {body}"
        );
        assert!(
            parsed["error"]["message"].as_str().unwrap().contains("402"),
            "message should mention 402: {body}"
        );
        assert_eq!(parsed["error"]["type"], "server_error");
        assert_eq!(parsed["error"]["code"], "provider_unavailable");

        let now = std::time::Instant::now();
        assert!(
            !health.is_healthy("credit-exhausted-primary", None, now),
            "single Community Edition provider should be recorded as failed in health store"
        );

        let all: Vec<_> = {
            let store = error_store.lock().unwrap();
            store.all(0, 100).into_iter().cloned().collect()
        };
        let upstream_errors: Vec<_> = all
            .iter()
            .filter(|r| r.category == ErrorCategory::UpstreamError)
            .collect();
        assert!(
            upstream_errors
                .iter()
                .any(|r| r.message.contains("credit-exhausted-primary")),
            "error store should attribute to provider: {:?}",
            upstream_errors
                .iter()
                .map(|r| &r.message)
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn messages_final_provider_402_returns_bounded_503() {
        let primary = spawn_app(Router::new().route("/v1/messages", post(return_402))).await;
        let last = spawn_app(Router::new().route("/v1/messages", post(return_402))).await;
        let mut config = two_provider_config(&primary, &last, "claude-*", "anthropic");
        config.upstream_timeouts.provider_health_cooldown_secs = 17;
        let shared = Arc::new(RwLock::new(config));
        let result = build_router_with_result(shared.clone());
        let proxy = spawn_app(result.router).await;
        let health = result.provider_health;
        let error_store = result.error_store;

        let resp = reqwest::Client::new()
            .post(format!("{proxy}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&json!({"model": "claude-sonnet-4", "messages": [{"role": "user", "content": "Hi"}]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .expect("Retry-After header must be present");
        assert_eq!(
            retry_after, "17",
            "Retry-After must equal provider_health_cooldown_secs"
        );
        assert_eq!(
            resp.headers().get(reqwest::header::CONTENT_TYPE).unwrap(),
            "application/json",
            "Content-Type must be application/json"
        );
        let body = resp.text().await.unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&body)
            .expect("failure body must be canonical Anthropic error JSON");
        assert_eq!(parsed["type"], "error");
        assert!(
            parsed["error"]["message"]
                .as_str()
                .unwrap()
                .contains("All providers failed"),
            "message should preserve human-readable text: {body}"
        );
        assert!(
            parsed["error"]["message"].as_str().unwrap().contains("402"),
            "message should mention 402: {body}"
        );
        assert_eq!(parsed["error"]["type"], "overloaded_error");

        let now = std::time::Instant::now();
        assert!(!health.is_healthy("credit-exhausted-primary", None, now));

        let all: Vec<_> = {
            let store = error_store.lock().unwrap();
            store.all(0, 100).into_iter().cloned().collect()
        };
        assert!(
            all.iter()
                .filter(|r| r.category == ErrorCategory::UpstreamError)
                .any(|r| r.message.contains("credit-exhausted-primary"))
        );
    }

    #[tokio::test]
    async fn messages_no_available_providers_sets_retry_after() {
        let mut config = config_from_json(json!({"claude-*": []}), "mw-secret", true);
        config.upstream_timeouts.provider_health_cooldown_secs = 17;
        let shared = Arc::new(RwLock::new(config));
        let result = build_router_with_result(shared.clone());
        let proxy = spawn_app(result.router).await;
        let error_store = result.error_store;

        let resp = reqwest::Client::new()
            .post(format!("{proxy}/v1/messages"))
            .header("x-api-key", "mw-secret")
            .json(&json!({"model": "claude-sonnet-4", "messages": [{"role": "user", "content": "Hi"}]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .expect("Retry-After header must be present");
        let retry_after_secs: u64 = retry_after
            .to_str()
            .unwrap()
            .parse()
            .expect("Retry-After must be parseable as u64");
        assert_eq!(
            retry_after_secs, 17,
            "Retry-After must equal provider_health_cooldown_secs"
        );
        assert_eq!(
            resp.headers().get(reqwest::header::CONTENT_TYPE).unwrap(),
            "application/json",
            "Content-Type must be application/json"
        );
        let body = resp.text().await.unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&body)
            .expect("failure body must be canonical Anthropic error JSON");
        assert_eq!(parsed["type"], "error");
        assert_eq!(parsed["error"]["message"], "No available providers");
        assert_eq!(parsed["error"]["type"], "overloaded_error");

        let all: Vec<_> = {
            let store = error_store.lock().unwrap();
            store.all(0, 100).into_iter().cloned().collect()
        };
        let no_provider_reports: Vec<_> = all
            .iter()
            .filter(|r| {
                r.category == ErrorCategory::UpstreamError
                    && r.severity == ErrorSeverity::Error
                    && r.message.contains("No available providers")
            })
            .collect();
        assert_eq!(
            no_provider_reports.len(),
            1,
            "exactly one ErrorStore report for no-provider: {:?}",
            all.iter().map(|r| &r.message).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn responses_final_provider_402_returns_bounded_503() {
        let primary = spawn_app(Router::new().route("/v1/responses", post(return_402))).await;
        let last = spawn_app(Router::new().route("/v1/responses", post(return_402))).await;
        let mut config = two_provider_config(&primary, &last, "gpt-*", "openai_responses");
        config.upstream_timeouts.provider_health_cooldown_secs = 17;
        let shared = Arc::new(RwLock::new(config));
        let result = build_router_with_result(shared.clone());
        let proxy = spawn_app(result.router).await;
        let health = result.provider_health;
        let error_store = result.error_store;

        let resp = reqwest::Client::new()
            .post(format!("{proxy}/v1/responses"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "gpt-5.5", "input": [{"role": "user", "content": "Hi"}]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let headers = resp.headers().clone();
        let retry_after = headers
            .get(reqwest::header::RETRY_AFTER)
            .expect("Retry-After header must be present");
        assert_eq!(
            retry_after, "17",
            "Retry-After must equal provider_health_cooldown_secs"
        );
        assert_eq!(
            headers.get(reqwest::header::CONTENT_TYPE).unwrap(),
            "application/json",
            "Content-Type must be application/json"
        );
        let body = resp.text().await.unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(&body).expect("failure body must be canonical OpenAI error JSON");
        assert!(
            parsed["error"]["message"]
                .as_str()
                .unwrap()
                .contains("All providers failed"),
            "message should preserve human-readable text: {body}"
        );
        assert!(
            parsed["error"]["message"].as_str().unwrap().contains("402"),
            "message should mention 402: {body}"
        );
        assert_eq!(parsed["error"]["type"], "server_error");
        assert_eq!(parsed["error"]["code"], "provider_unavailable");

        let now = std::time::Instant::now();
        assert!(!health.is_healthy("credit-exhausted-primary", None, now));

        let all: Vec<_> = {
            let store = error_store.lock().unwrap();
            store.all(0, 100).into_iter().cloned().collect()
        };
        assert!(
            all.iter()
                .filter(|r| r.category == ErrorCategory::UpstreamError)
                .any(|r| r.message.contains("credit-exhausted-primary"))
        );
    }

    #[tokio::test]
    async fn responses_no_available_providers_sets_retry_after() {
        let mut config = config_from_json(json!({"gpt-*": []}), "mw-secret", true);
        config.upstream_timeouts.provider_health_cooldown_secs = 17;
        let shared = Arc::new(RwLock::new(config));
        let result = build_router_with_result(shared.clone());
        let proxy = spawn_app(result.router).await;
        let error_store = result.error_store;

        let resp = reqwest::Client::new()
            .post(format!("{proxy}/v1/responses"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "gpt-5.5", "input": [{"role": "user", "content": "Hi"}]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .expect("Retry-After header must be present");
        let retry_after_secs: u64 = retry_after
            .to_str()
            .unwrap()
            .parse()
            .expect("Retry-After must be parseable as u64");
        assert_eq!(
            retry_after_secs, 17,
            "Retry-After must equal provider_health_cooldown_secs"
        );
        assert_eq!(
            resp.headers().get(reqwest::header::CONTENT_TYPE).unwrap(),
            "application/json",
            "Content-Type must be application/json"
        );
        let body = resp.text().await.unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(&body).expect("failure body must be canonical OpenAI error JSON");
        assert_eq!(parsed["error"]["message"], "No available providers");
        assert_eq!(parsed["error"]["type"], "server_error");
        assert_eq!(parsed["error"]["code"], "provider_unavailable");

        let all: Vec<_> = {
            let store = error_store.lock().unwrap();
            store.all(0, 100).into_iter().cloned().collect()
        };
        let no_provider_reports: Vec<_> = all
            .iter()
            .filter(|r| {
                r.category == ErrorCategory::UpstreamError
                    && r.severity == ErrorSeverity::Error
                    && r.message.contains("No available providers")
            })
            .collect();
        assert_eq!(
            no_provider_reports.len(),
            1,
            "exactly one ErrorStore report for no-provider: {:?}",
            all.iter().map(|r| &r.message).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn chat_no_available_providers_sets_retry_after() {
        let mut config = config_from_json(json!({"gpt-*": []}), "mw-secret", true);
        config.upstream_timeouts.provider_health_cooldown_secs = 17;
        let shared = Arc::new(RwLock::new(config));
        let result = build_router_with_result(shared.clone());
        let proxy = spawn_app(result.router).await;
        let error_store = result.error_store;

        let resp = reqwest::Client::new()
            .post(format!("{proxy}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "gpt-4o", "messages": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .expect("Retry-After header must be present");
        let retry_after_secs: u64 = retry_after
            .to_str()
            .unwrap()
            .parse()
            .expect("Retry-After must be parseable as u64");
        assert_eq!(
            retry_after_secs, 17,
            "Retry-After must equal provider_health_cooldown_secs"
        );
        assert_eq!(
            resp.headers().get(reqwest::header::CONTENT_TYPE).unwrap(),
            "application/json",
            "Content-Type must be application/json"
        );
        let body = resp.text().await.unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(&body).expect("failure body must be canonical OpenAI error JSON");
        assert_eq!(parsed["error"]["message"], "No available providers");
        assert_eq!(parsed["error"]["type"], "server_error");
        assert_eq!(parsed["error"]["code"], "provider_unavailable");

        let all: Vec<_> = {
            let store = error_store.lock().unwrap();
            store.all(0, 100).into_iter().cloned().collect()
        };
        let no_provider_reports: Vec<_> = all
            .iter()
            .filter(|r| {
                r.category == ErrorCategory::UpstreamError
                    && r.severity == ErrorSeverity::Error
                    && r.message.contains("No available providers")
            })
            .collect();
        assert_eq!(
            no_provider_reports.len(),
            1,
            "exactly one ErrorStore report for no-provider: {:?}",
            all.iter().map(|r| &r.message).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn chat_400_passthrough_does_not_failover() {
        let primary_hits = Arc::new(AtomicUsize::new(0));
        let fallback_hits = Arc::new(AtomicUsize::new(0));

        let ph = primary_hits.clone();
        let fh = fallback_hits.clone();

        async fn bad_request_handler(hits: Arc<AtomicUsize>) -> impl IntoResponse {
            hits.fetch_add(1, AtomicOrdering::SeqCst);
            (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({"error": {"message": "invalid request"}})),
            )
                .into_response()
        }

        async fn ok_handler(hits: Arc<AtomicUsize>) -> impl IntoResponse {
            hits.fetch_add(1, AtomicOrdering::SeqCst);
            axum::Json(json!({"ok": true}))
        }

        let primary = spawn_app(Router::new().route(
            "/v1/chat/completions",
            post(move || bad_request_handler(ph.clone())),
        ))
        .await;
        let fallback = spawn_app(
            Router::new().route("/v1/chat/completions", post(move || ok_handler(fh.clone()))),
        )
        .await;
        let config = two_provider_config(&primary, &fallback, "gpt-*", "openai");
        let proxy = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;

        let resp = reqwest::Client::new()
            .post(format!("{proxy}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "gpt-4o", "messages": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["message"], "invalid request");

        assert_eq!(
            primary_hits.load(AtomicOrdering::SeqCst),
            1,
            "primary should be called once"
        );
        assert_eq!(
            fallback_hits.load(AtomicOrdering::SeqCst),
            0,
            "fallback should NOT be called for 400"
        );
    }

    #[tokio::test]
    async fn failovers_endpoint_requires_admin_auth_and_returns_seeded_records() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let log_dir = temp.path().join("failovers");
        mw_core::sensitive_file::create_private_directory(&log_dir).expect("temp log dir");

        // Seed yesterday + today files: exercises hydration across dates,
        // corrupt-line tolerance, and id ordering.
        // FailoverLog::hydrate names files with Local::now(); seeding with
        // Utc dates straddles the local/UTC boundary (00:00-02:00 CEST) and
        // flakes the day window. Tomorrow's file is seeded too so a local
        // midnight rollover between seed and hydrate cannot move `today`
        // outside the hydration window. Calendar days, as hydration uses: on a 25-hour day (clocks
        // go back) "now minus 24 hours" is still today in its last hour.
        let local_today = chrono::Local::now().date_naive();
        let yesterday = local_today
            .pred_opt()
            .unwrap()
            .format("%Y-%m-%d")
            .to_string();
        let today = local_today.format("%Y-%m-%d").to_string();
        let tomorrow = local_today
            .succ_opt()
            .unwrap()
            .format("%Y-%m-%d")
            .to_string();
        let yesterday_bytes = r#"{"id":7,"timestamp":"2026-08-26T10:00:00Z","route_model":"planner","binding_name":"old-binding","binding_priority":2,"binding_model":"old-model","outcome":"transport","detail":"yesterday record","duration_ms":11,"followed_by":"retried"}"#.to_string()
            + "\n{\"corrupt line from a crash\"\n";
        mw_core::sensitive_file::write_protected_file_sync(
            &log_dir.join(format!("failovers-{yesterday}.jsonl")),
            yesterday_bytes.as_bytes(),
        )
        .expect("seed yesterday");
        mw_core::sensitive_file::write_protected_file_sync(
            &log_dir.join(format!("failovers-{today}.jsonl")),
            concat!(
                r#"{"id":8,"timestamp":"2026-08-27T09:00:00Z","route_model":"flash","binding_name":"primary","binding_priority":1,"binding_model":"glm-5.3-flash","outcome":{"upstream":{"status":403}},"detail":"challenge page","duration_ms":302,"followed_by":"retried"}"#,
                "\n"
            )
            .as_bytes(),
        )
        .expect("seed today");
        // Tomorrow's file is never read by hydrate; its presence only makes
        // the date computation race airtight (see the comment above).
        let _ = mw_core::sensitive_file::write_protected_file_sync(
            &log_dir.join(format!("failovers-{tomorrow}.jsonl")),
            b"",
        );

        let mut config = config_from_json(
            json!({"gpt-*": [{"name": "p", "endpoint": "http://127.0.0.1:1", "api_key": "k", "format": "openai", "priority": 1}]}),
            "client-key",
            true,
        );
        config.audit.log_dir = log_dir.display().to_string();
        config.dashboard.password = "test-admin-pass".into();
        config.api_key = String::new();

        let shared = Arc::new(RwLock::new(config));
        let proxy = spawn_app(build_router(shared)).await;
        let client = reqwest::Client::new();

        // Unauthenticated → 401.
        let resp = client
            .get(format!("{proxy}/admin/api/v1/failovers"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Authenticated with the dashboard password hash → records newest-first.
        use crate::auth::sha256_hex;
        let token = sha256_hex(b"test-admin-pass");
        let resp = client
            .get(format!("{proxy}/admin/api/v1/failovers?limit=10"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        let records = body["failovers"].as_array().expect("failovers array");
        assert_eq!(records.len(), 2, "corrupt line skipped; both days hydrated");
        assert_eq!(records[0]["id"], 8, "newest first");
        assert_eq!(records[0]["route_model"], "flash");
        assert_eq!(records[0]["outcome"]["upstream"]["status"], 403);
        assert_eq!(
            records[1]["id"], 7,
            "yesterday's record hydrated after crash gap"
        );
    }

    #[tokio::test]
    async fn models_dev_import_requires_admin_auth_and_returns_401_json() {
        let mut config = config_from_json(json!({}), "client-key", true);
        config.dashboard.password = "test-admin-pass".into();
        config.api_key = String::new();

        let shared = Arc::new(RwLock::new(config));
        let app = Router::new()
            .route(
                "/admin/api/v1/models-dev/import",
                post(handle_models_dev_import),
            )
            .with_state(config_write_state(
                shared.clone(),
                unique_temp_path("models-dev-import-auth.json"),
            ));
        let proxy = spawn_app(app).await;

        let resp = reqwest::Client::new()
            .post(format!("{proxy}/admin/api/v1/models-dev/import"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"], json!("unauthorized"));
    }

    // ── Ride-through retry integration tests ──

    #[derive(Clone)]
    struct RetryUpstream {
        hits: Arc<std::sync::atomic::AtomicUsize>,
        first_status: StatusCode,
        later_status: StatusCode,
        retry_after: Option<&'static str>,
        body: &'static str,
    }

    impl RetryUpstream {
        fn always(
            status: StatusCode,
            retry_after: Option<&'static str>,
            body: &'static str,
        ) -> Self {
            Self {
                hits: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                first_status: status,
                later_status: status,
                retry_after,
                body,
            }
        }

        fn flip_429_then_ok(body: &'static str) -> Self {
            Self {
                hits: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                first_status: StatusCode::TOO_MANY_REQUESTS,
                later_status: StatusCode::OK,
                retry_after: None,
                body,
            }
        }

        fn hits(&self) -> usize {
            self.hits.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    async fn retry_upstream_handler(
        State(state): State<RetryUpstream>,
        Json(_body): Json<serde_json::Value>,
    ) -> Response {
        use std::sync::atomic::Ordering;
        let hit = state.hits.fetch_add(1, Ordering::SeqCst) + 1;
        let status = if hit == 1 {
            state.first_status
        } else {
            state.later_status
        };
        let mut response = if status == StatusCode::OK {
            axum::Json(json!({
                "id": "retry-upstream-ok",
                "created": 1,
                "model": "upstream-model",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": "ok"},
                    "finish_reason": "stop"
                }]
            }))
            .into_response()
        } else {
            (status, state.body.to_string()).into_response()
        };
        if let Some(retry_after) = state.retry_after
            && let Ok(value) = retry_after.parse()
        {
            response
                .headers_mut()
                .insert(axum::http::header::RETRY_AFTER, value);
        }
        response
    }

    async fn spawn_retry_upstream(state: RetryUpstream) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .route("/v1/chat/completions", post(retry_upstream_handler))
                    .with_state(state),
            )
            .await
            .unwrap();
        });
        format!("http://{addr}")
    }

    fn retry_config(route: serde_json::Value) -> ModelWardenConfig {
        let mut config = config_from_json(route, "mw-secret", true);
        config.upstream_timeouts.provider_health_cooldown_secs = 17;
        // Isolate the persisted failover log: parallel tests sharing one
        // audit dir would cross-contaminate `recent()` assertions.
        config.audit.log_dir = std::env::temp_dir()
            .join(format!("mw-retry-test-{}", uuid::Uuid::new_v4()))
            .to_string_lossy()
            .to_string();
        config
    }

    fn single_provider_route_value(name: &str, endpoint: &str) -> serde_json::Value {
        json!({
            "gpt-*": [{"name": name, "endpoint": endpoint, "api_key": "k", "format": "openai", "priority": 1}]
        })
    }

    async fn post_chat(proxy_url: &str) -> reqwest::Response {
        reqwest::Client::new()
            .post(format!("{proxy_url}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({"model": "gpt-4o", "messages": []}))
            .send()
            .await
            .unwrap()
    }

    /// (a) transient 429 on a SINGLE-provider route is retried in-request.
    #[tokio::test]
    async fn retry_single_provider_transient_429_retried_until_success() {
        let upstream = RetryUpstream::flip_429_then_ok("upstream busy");
        let endpoint = spawn_retry_upstream(upstream.clone()).await;
        let result = build_router_with_result(Arc::new(RwLock::new(retry_config(
            single_provider_route_value("provider-a", &endpoint),
        ))));
        let proxy = spawn_app(result.router).await;

        let started = std::time::Instant::now();
        let resp = post_chat(&proxy).await;

        assert_eq!(resp.status(), StatusCode::OK, "client must see success");
        assert_eq!(upstream.hits(), 2, "one failure + one in-request retry");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    /// (b) single provider transiently 429 → pass loop exhausts max_passes,
    /// then the canonical 503 with per-attempt evidence and pass_index.
    #[tokio::test]
    async fn retry_all_providers_transient_429_exhaust_passes_then_503() {
        let a = RetryUpstream::always(StatusCode::TOO_MANY_REQUESTS, None, "upstream busy");
        let a_endpoint = spawn_retry_upstream(a.clone()).await;
        let mut config = retry_config(single_provider_route_value("provider-a", &a_endpoint));
        config.upstream_retry.retry_deadline_secs = 30;
        let result = build_router_with_result(Arc::new(RwLock::new(config)));
        let proxy = spawn_app(result.router).await;

        let resp = post_chat(&proxy).await;

        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let headers = resp.headers().clone();
        assert_eq!(
            headers
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("17"),
            "no upstream Retry-After → cooldown floor"
        );
        assert!(headers.get("retry-after-ms").is_none());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("All providers failed")
        );
        assert_eq!(
            a.hits(),
            4,
            "transient errors must be re-probed across all 4 passes"
        );
        let records = result.failover_log.recent(50);
        let chat_records: Vec<_> = records
            .iter()
            .filter(|r| r.binding_name == "provider-a")
            .collect();
        assert!(
            !chat_records.is_empty(),
            "single-provider retry exhaustion must retain failover evidence: {records:?}"
        );
        assert!(
            matches!(
                chat_records[0].followed_by,
                crate::failover_log::FollowedBy::Exhausted
                    | crate::failover_log::FollowedBy::TerminalEarlyAbort
            ),
            "unexpected terminal disposition: {:?}",
            chat_records[0].followed_by
        );
        assert_eq!(
            result
                .early_abort_count
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    /// (c) upstream `Retry-After: 3` paces the inter-pass sleeps (real time).
    #[tokio::test]
    async fn retry_upstream_retry_after_paces_passes() {
        let upstream =
            RetryUpstream::always(StatusCode::TOO_MANY_REQUESTS, Some("3"), "upstream busy");
        let endpoint = spawn_retry_upstream(upstream.clone()).await;
        let result = build_router_with_result(Arc::new(RwLock::new(retry_config(
            single_provider_route_value("provider-a", &endpoint),
        ))));
        let proxy = spawn_app(result.router).await;

        let started = std::time::Instant::now();
        let resp = post_chat(&proxy).await;

        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(upstream.hits(), 4, "4 passes");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_secs(8),
            "honored Retry-After (3s x 3 sleeps) must dominate exp backoff, got {elapsed:?}"
        );
        // (k) terminal Retry-After stays inside the contract: cooldown floor,
        // cap-clamped upstream term, never retry-after-ms.
        let headers = resp.headers().clone();
        assert_eq!(
            headers
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("17"),
            "min(raw=3, cap) = 3 < cooldown 17 → floor wins"
        );
        assert!(headers.get("retry-after-ms").is_none());
    }

    /// (d)+(i) a 503 body with quota wording is NOT quota-classified
    /// (matcher is 429-only) → provider is re-probed, not early-aborted.
    #[tokio::test]
    async fn retry_503_with_quota_wording_is_never_quota_classified() {
        let a = RetryUpstream::always(
            StatusCode::SERVICE_UNAVAILABLE,
            None,
            "usage limit exceeded",
        );
        let a_endpoint = spawn_retry_upstream(a.clone()).await;
        let mut config = retry_config(single_provider_route_value("provider-a", &a_endpoint));
        config.upstream_retry.retry_deadline_secs = 3;
        let result = build_router_with_result(Arc::new(RwLock::new(config)));
        let proxy = spawn_app(result.router).await;

        let started = std::time::Instant::now();
        let resp = post_chat(&proxy).await;

        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            a.hits() >= 2,
            "503+quota-wording must be retried, not treated as dead quota (a={})",
            a.hits(),
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "small deadline must bound the ride-through: {started:?}"
        );
    }

    /// (e) quota 429 with a huge Retry-After: dead in-request and marked
    /// unhealthy in provider_health immediately without re-probing.
    #[tokio::test]
    async fn retry_quota_429_with_header_marks_provider_unhealthy_immediately() {
        let quota = RetryUpstream::always(
            StatusCode::TOO_MANY_REQUESTS,
            Some("3600"),
            "usage limit reached",
        );
        let quota_endpoint = spawn_retry_upstream(quota.clone()).await;
        let config = retry_config(single_provider_route_value("quota-a", &quota_endpoint));
        let result = build_router_with_result(Arc::new(RwLock::new(config)));
        let proxy = spawn_app(result.router).await;

        let resp1 = post_chat(&proxy).await;
        assert_eq!(resp1.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(quota.hits(), 1, "quota 429 must early-abort after 1 hit");
        assert!(
            !result
                .provider_health
                .is_healthy("quota-a", None, std::time::Instant::now())
        );
    }

    /// (f)+(l) single-provider quota 429: early abort to the terminal 503 —
    /// never 400, never the zero-candidate message, near-instant, and the
    /// terminal Retry-After distinguishes header (120) from header-less (30).
    #[tokio::test]
    async fn retry_single_provider_quota_429_early_aborts() {
        // Header-bearing fixture: raw 3600 > remaining ⇒ dead; TTL min(3600, 600).
        let with_header = RetryUpstream::always(
            StatusCode::TOO_MANY_REQUESTS,
            Some("3600"),
            "usage limit reached",
        );
        let endpoint = spawn_retry_upstream(with_header.clone()).await;
        let result = build_router_with_result(Arc::new(RwLock::new(retry_config(
            single_provider_route_value("quota-a", &endpoint),
        ))));
        let proxy = spawn_app(result.router).await;

        let started = std::time::Instant::now();
        let resp = post_chat(&proxy).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "never 400");
        assert_eq!(
            resp.headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("120"),
            "min(3600, cap 120)"
        );
        let body: serde_json::Value = resp.json().await.unwrap();
        let message = body["error"]["message"].as_str().unwrap();
        assert!(message.contains("All providers failed"));
        assert!(!message.contains("No available providers"), "{message}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "early abort must be near-instant, got {:?}",
            started.elapsed()
        );
        assert_eq!(with_header.hits(), 1, "dead provider is never re-probed");
        assert!(
            result
                .early_abort_count
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 1,
            "early-abort counter must fire"
        );
        assert!(
            result
                .failover_log
                .recent(10)
                .iter()
                .any(|r| r.followed_by == crate::failover_log::FollowedBy::TerminalEarlyAbort)
        );

        // Header-less fixture: quota by body phrases only; two-strike across
        // consecutive requests (single-provider routes always re-probe).
        let header_less =
            RetryUpstream::always(StatusCode::TOO_MANY_REQUESTS, None, "usage limit reached");
        let endpoint = spawn_retry_upstream(header_less.clone()).await;
        let result = build_router_with_result(Arc::new(RwLock::new(retry_config(
            single_provider_route_value("quota-b", &endpoint),
        ))));
        let proxy = spawn_app(result.router).await;

        for expected_hits in [1usize, 2] {
            let started = std::time::Instant::now();
            let resp = post_chat(&proxy).await;
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                resp.headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
                Some("17"),
                "no upstream header → cooldown floor (17)"
            );
            assert_eq!(header_less.hits(), expected_hits);
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "early abort near-instant, got {:?}",
                started.elapsed()
            );
        }
        let recent = result.failover_log.recent(10);
        let terminal_records: Vec<_> = recent
            .iter()
            .filter(|r| r.followed_by == crate::failover_log::FollowedBy::TerminalEarlyAbort)
            .collect();
        assert_eq!(terminal_records.len(), 2, "both requests early-aborted");
        assert!(terminal_records.iter().all(|r| r.pass_index == 1));
    }

    // ── Key rotation vs. a host-level challenge ──

    #[derive(Clone)]
    struct KeyCaptureUpstream {
        seen_keys: Arc<std::sync::Mutex<Vec<String>>>,
        body: &'static str,
        content_type: &'static str,
    }

    impl KeyCaptureUpstream {
        fn new(body: &'static str, content_type: &'static str) -> Self {
            Self {
                seen_keys: Arc::new(std::sync::Mutex::new(Vec::new())),
                body,
                content_type,
            }
        }

        fn seen_keys(&self) -> Vec<String> {
            self.seen_keys
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone()
        }
    }

    async fn key_capture_upstream_handler(
        State(state): State<KeyCaptureUpstream>,
        headers: axum::http::HeaderMap,
    ) -> Response {
        let key = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .trim_start_matches("Bearer ")
            .to_string();
        state
            .seen_keys
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(key);
        (
            StatusCode::FORBIDDEN,
            [("content-type", state.content_type)],
            state.body,
        )
            .into_response()
    }

    async fn spawn_key_capture_upstream(state: KeyCaptureUpstream) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .route("/v1/chat/completions", post(key_capture_upstream_handler))
                    .with_state(state),
            )
            .await
            .unwrap();
        });
        format!("http://{addr}")
    }

    /// One binding whose account holds two keys, so rotation is observable at
    /// the fake upstream.
    fn two_key_pool_config(endpoint: &str) -> ModelWardenConfig {
        let mut config = retry_config(json!({
            "gpt-*": [{"provider_ref": "pooled_model", "priority": 1}]
        }));
        config.provider_accounts = serde_json::from_value(json!({
            "pooled_account": {
                "api_key": "key-one",
                "api_keys": ["key-two"],
                "transports": {
                    "chat": {"endpoint": endpoint, "format": "openai", "auth_style": "bearer"}
                }
            }
        }))
        .unwrap();
        config.provider_models = serde_json::from_value(json!({
            "pooled_model": {
                "account_ref": "pooled_account",
                "transport_ref": "chat",
                "model": "upstream-model"
            }
        }))
        .unwrap();
        config
    }

    /// An HTML challenge 403 is a statement about the host, not the key: the
    /// account must not spend its second key against the same WAF.
    #[tokio::test]
    async fn challenge_html_403_never_rotates_to_the_sibling_key() {
        let upstream = KeyCaptureUpstream::new(
            r#"<!DOCTYPE html><html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt = {cZone: 'provider.example.test'};</script><noscript>Enable JavaScript and cookies to continue</noscript></body></html>"#,
            "text/html",
        );
        let endpoint = spawn_key_capture_upstream(upstream.clone()).await;
        let result =
            build_router_with_result(Arc::new(RwLock::new(two_key_pool_config(&endpoint))));
        let proxy = spawn_app(result.router).await;

        let resp = post_chat(&proxy).await;

        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            upstream.seen_keys(),
            ["key-one"],
            "a host-level challenge must fail over, not rotate keys"
        );
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("HTML challenge page from upstream"),
            "the client keeps the challenge diagnosis: {body}"
        );
    }

    /// A JSON 403 body names the key, not the host: rotation still happens.
    #[tokio::test]
    async fn json_403_still_rotates_to_the_sibling_key() {
        let upstream = KeyCaptureUpstream::new(r#"{"error":"invalid key"}"#, "application/json");
        let endpoint = spawn_key_capture_upstream(upstream.clone()).await;
        let result =
            build_router_with_result(Arc::new(RwLock::new(two_key_pool_config(&endpoint))));
        let proxy = spawn_app(result.router).await;

        let resp = post_chat(&proxy).await;

        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            upstream.seen_keys(),
            ["key-one", "key-two"],
            "a key-shaped 403 must use the sibling key before giving up"
        );
    }

    /// (g) hanging-200 SSE provider fails first-event validation within the
    /// configured timeout and returns a bounded 503.
    #[tokio::test]
    async fn retry_hanging_sse_first_event_times_out() {
        async fn hanging_sse() -> Response {
            let body = axum::body::Body::from_stream(futures::stream::pending::<
                Result<&'static str, std::io::Error>,
            >());
            let mut response = Response::new(body);
            *response.status_mut() = StatusCode::OK;
            response.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                "text/event-stream".parse().unwrap(),
            );
            response
        }
        let hanging =
            spawn_app(Router::new().route("/v1/chat/completions", post(hanging_sse))).await;
        let mut config = retry_config(single_provider_route_value("hanging", &hanging));
        config.upstream_retry.max_passes = 1;
        config.upstream_timeouts.sse_first_event_timeout_secs = 1;
        let result = build_router_with_result(Arc::new(RwLock::new(config)));
        let proxy = spawn_app(result.router).await;

        let started = std::time::Instant::now();
        let resp = post_chat(&proxy).await;

        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(900),
            "first-event timeout must actually be waited"
        );
    }

    /// (h) upstream 400 (non-failover-eligible) passes through immediately
    /// with no retry.
    #[tokio::test]
    async fn retry_upstream_400_passes_through_without_retry() {
        let upstream = RetryUpstream::always(StatusCode::BAD_REQUEST, None, "bad request");
        let endpoint = spawn_retry_upstream(upstream.clone()).await;
        let result = build_router_with_result(Arc::new(RwLock::new(retry_config(
            single_provider_route_value("provider-a", &endpoint),
        ))));
        let proxy = spawn_app(result.router).await;

        let resp = post_chat(&proxy).await;

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(upstream.hits(), 1, "400 never enters the retry loop");
    }

    /// Kill switch (`upstream_retry.enabled = false`) restores fail-fast.
    #[tokio::test]
    async fn retry_kill_switch_restores_fail_fast() {
        let upstream = RetryUpstream::always(StatusCode::TOO_MANY_REQUESTS, None, "upstream busy");
        let endpoint = spawn_retry_upstream(upstream.clone()).await;
        let mut config = retry_config(single_provider_route_value("provider-a", &endpoint));
        config.upstream_retry.enabled = false;
        let result = build_router_with_result(Arc::new(RwLock::new(config)));
        let proxy = spawn_app(result.router).await;

        let started = std::time::Instant::now();
        let resp = post_chat(&proxy).await;

        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(upstream.hits(), 1, "no re-probe when disabled");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "fail-fast: {started:?}"
        );
        assert!(
            result
                .failover_log
                .recent(10)
                .iter()
                .all(|r| r.followed_by != crate::failover_log::FollowedBy::TerminalEarlyAbort),
            "disabled policy must not log terminal-early-abort outcomes"
        );
    }

    #[tokio::test]
    async fn catalog_outage_uses_bundled_models_and_keeps_working_route_out_of_errors() {
        let catalog_hits = Arc::new(AtomicU64::new(0));
        let response_hits = Arc::new(AtomicU64::new(0));
        let catalog_counter = catalog_hits.clone();
        let response_counter = response_hits.clone();
        let upstream = spawn_app(
            Router::new()
                .route(
                    "/backend-api/codex/models",
                    get(move || {
                        let hits = catalog_counter.clone();
                        async move {
                            hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            (StatusCode::SERVICE_UNAVAILABLE, "synthetic catalog outage")
                        }
                    }),
                )
                .route(
                    "/backend-api/codex/responses",
                    post(move || {
                        let hits = response_counter.clone();
                        async move {
                            hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let response = json!({
                                "id":"resp-catalog-recovery", "object":"response",
                                "status":"completed", "model":"gpt-5.5",
                                "output":[{"id":"msg-catalog", "type":"message", "role":"assistant",
                                    "content":[{"type":"output_text", "text":"Configured route survives catalog outage", "annotations":[]}]}]
                            });
                            let event = json!({"type":"response.completed", "response":response});
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "text/event-stream")
                                .body(Body::from(format!("event: response.completed\ndata: {event}\n\n")))
                                .unwrap()
                        }
                    }),
                ),
        )
        .await;
        let mut config = config_from_json(
            json!({"chatgpt":[{
                "name":"chatgpt", "endpoint":format!("{upstream}/backend-api"),
                "api_key":"", "format":"openai_responses", "priority":1, "model":"gpt-5.5"
            }]}),
            "mw-secret",
            true,
        );
        let logs = mw_core::sensitive_file::private_test_tempdir().unwrap();
        config.audit.log_dir = logs.path().join("audit").to_string_lossy().into_owned();
        config.logging.folder = logs
            .path()
            .join("components")
            .to_string_lossy()
            .into_owned();
        config.dashboard.interaction_log = None;
        let _oauth = install_chatgpt_subscription_credential(
            &mut config,
            &upstream,
            &["server-chatgpt-probe"],
        )
        .await;
        let proxy = spawn_app(build_router(Arc::new(RwLock::new(config)))).await;
        let client = reqwest::Client::new();
        let probe = client
            .post(format!("{proxy}/admin/api/v1/providers/models"))
            .bearer_auth(sha256_hex(b"mw-secret"))
            .json(&json!({"endpoint":format!("{upstream}/backend-api"), "format":"openai_responses", "credential_ref":"server-chatgpt-probe"}))
            .send().await.unwrap();
        assert_eq!(probe.status(), StatusCode::NOT_FOUND);

        let response = client.post(format!("{proxy}/v1/chat/completions"))
            .bearer_auth("mw-secret")
            .json(&json!({"model":"chatgpt", "stream":false, "messages":[{"role":"user", "content":"synthetic request"}]}))
            .send().await.unwrap();
        let status = response.status();
        let body = response.text().await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "response: {body}; upstream hits: {}",
            response_hits.load(std::sync::atomic::Ordering::Relaxed)
        );
        assert!(body.contains("Configured route survives catalog outage"));
        assert_eq!(response_hits.load(std::sync::atomic::Ordering::Relaxed), 1);

        let errors: serde_json::Value = client
            .get(format!("{proxy}/admin/api/v1/errors"))
            .bearer_auth(sha256_hex(b"mw-secret"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(errors["total"], 0, "recovered catalog failure: {errors}");
        let logs = client
            .get(format!("{proxy}/admin/api/v1/logs?q=provider_catalog.chatgpt.failed&module=component&level=warn"))
            .bearer_auth(sha256_hex(b"mw-secret"))
            .send()
            .await
            .unwrap();
        assert_eq!(logs.status(), StatusCode::NOT_FOUND);
        let _ = catalog_hits.load(std::sync::atomic::Ordering::Relaxed);
    }

    #[tokio::test]
    async fn retired_dashboard_catalog_routes_do_not_probe_an_ad_hoc_provider() {
        use mw_core::credentials::{DashboardAuthenticationConfig, SecretReference, hash_password};
        use std::sync::atomic::{AtomicUsize, Ordering};

        const OPERATOR_BEARER: &str = "fixture-catalog-operator-bearer";

        let configured = spawn_app(Router::new().route(
            "/v1/models",
            get(|| async { Json(json!({"data": [{"id": "model"}]})) }),
        ))
        .await;
        let ad_hoc_hits = Arc::new(AtomicUsize::new(0));
        let counted = ad_hoc_hits.clone();
        let ad_hoc = spawn_app(Router::new().fallback(move || {
            let counted = counted.clone();
            async move {
                counted.fetch_add(1, Ordering::SeqCst);
                Json(json!({"data": [{"id": "ad-hoc-model"}]}))
            }
        }))
        .await;

        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = discovery_route_config(&configured, &directory);
        config.proxy.host = "127.0.0.1".into();
        config.proxy.persist_discovered_facts = false;
        config.audit.log_dir = directory.path().join("logs").display().to_string();
        config.logging.folder = config.audit.log_dir.clone();
        let path = directory.path().join("operator-bearer");
        mw_core::sensitive_file::write_sensitive_file_sync(&path, OPERATOR_BEARER.as_bytes())
            .unwrap();
        config.dashboard.authentication = Some(DashboardAuthenticationConfig {
            version: 1,
            password_verifier: hash_password("fixture-catalog-operator-password").unwrap(),
            admin_bearer_ref: SecretReference::File { path },
            legacy_admin_bearer: false,
        });

        let built = build_router_with_options(
            Arc::new(RwLock::new(config)),
            None,
            Arc::new(InMemoryAuditStore::new(10)),
            None,
        );
        let proxy = spawn_app(built.router).await;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let retained = format!("{proxy}/admin/json_api/killswitch/status");
        assert_eq!(
            client.get(&retained).send().await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .get(&retained)
                .bearer_auth(OPERATOR_BEARER)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        let probe = json!({
            "endpoint": format!("{ad_hoc}/v1"),
            "format": "openai",
            "api_key": "fixture-ad-hoc-key"
        });
        for (method, path) in [
            (reqwest::Method::POST, "/admin/api/v1/providers/models"),
            (reqwest::Method::POST, "/admin/json_api/providers/models"),
            (
                reqwest::Method::GET,
                "/admin/api/v1/routing/capability-comparisons",
            ),
        ] {
            for bearer in [None, Some(OPERATOR_BEARER)] {
                let mut request = client.request(method.clone(), format!("{proxy}{path}"));
                if method == reqwest::Method::POST {
                    request = request.json(&probe);
                }
                if let Some(bearer) = bearer {
                    request = request.bearer_auth(bearer);
                }
                assert_eq!(
                    request.send().await.unwrap().status(),
                    StatusCode::NOT_FOUND,
                    "{method} {path} with operator bearer: {}",
                    bearer.is_some()
                );
            }
        }
        assert_eq!(ad_hoc_hits.load(Ordering::SeqCst), 0);
    }
    #[tokio::test]
    async fn r19_l1_model_routes_reject_unauthenticated_posts_before_polling_body() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tower::ServiceExt;

        let mut cfg = ModelWardenConfig::default_valid();
        cfg.api_key = "secret-proxy-key".into();
        let router = build_router_with_options(
            Arc::new(RwLock::new(cfg)),
            None,
            Arc::new(InMemoryAuditStore::new(100)),
            None,
        )
        .router;

        for path in [
            "/v1/chat/completions",
            "/v1/messages",
            "/v1/messages/count_tokens",
            "/v1/responses",
        ] {
            let polled = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&polled);
            let stream = futures::stream::poll_fn(move |_| {
                flag.store(true, Ordering::SeqCst);
                std::task::Poll::Ready(Some(Ok::<axum::body::Bytes, std::io::Error>(
                    axum::body::Bytes::from_static(b"{}"),
                )))
            });
            let req = axum::http::Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .body(axum::body::Body::from_stream(stream))
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "path={path}");
            assert!(
                !polled.load(Ordering::SeqCst),
                "unauthenticated POST {path} polled request body before auth!"
            );
        }
    }
}
#[cfg(test)]
#[path = "native_discovery_tests.rs"]
mod native_discovery_tests;

#[cfg(test)]
#[path = "model_facts_tests.rs"]
mod model_facts_tests;
