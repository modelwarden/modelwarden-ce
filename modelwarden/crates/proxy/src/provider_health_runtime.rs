//! Configured provider health without dashboard or licence dependencies.
//! Keep the observation cache separate from the relay's cooldown store.

use std::{
    collections::{BTreeMap, HashMap},
    hash::{Hash, Hasher},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures::{StreamExt, stream};
use mw_core::{
    config::{
        ModelWardenConfig, ProviderAuthStyle, ProviderConfig, ProviderSecurityConfig,
        is_opencode_go_endpoint,
    },
    health_history::{HealthHistory, HealthStatus},
    provider_credentials::{PreparedProviderCredentials, ProviderCredentialState},
    types::{ProviderAuthConfig, ProviderFormat},
};
use serde::Serialize;
use tokio::sync::{RwLock, RwLockReadGuard};

use crate::{
    dashboard_catalog::{
        ProviderChatGptCatalogErrorView, ProviderChatGptCatalogFn, ProviderChatGptCatalogView,
    },
    model_discovery::discovery_http_client,
    provider_auth::{
        OAuthCredentialGeneration, OAuthPublicationGuard, OAuthTokenClient,
        OpenAiOAuthRefreshError, OpenAiOAuthRefreshErrorKind, lock_oauth_generations,
        observe_openai_oauth_credential_with_oauth_client,
    },
    server::AppState,
};

const PROVIDER_HEALTH_INTERVAL: Duration = Duration::from_secs(30);
const PROVIDER_HEALTH_TIMEOUT: Duration = Duration::from_secs(5);
const PROVIDER_HEALTH_STALE_AFTER_SECS: i64 = 90;
const PROVIDER_HEALTH_CONCURRENCY: usize = 4;

pub(crate) type ProviderHealthRows = Vec<ProviderHealthView>;

#[derive(Clone)]
pub(crate) struct ProviderHealthRuntime {
    state: Arc<HealthState>,
}

struct HealthState {
    config: Arc<RwLock<ModelWardenConfig>>,
    provider_credentials: ProviderCredentialState,
    health_history: Arc<RwLock<HealthHistory>>,
    current_health: Arc<RwLock<HashMap<String, HealthStatus>>>,
    http_client: reqwest::Client,
    catalog: ProviderChatGptCatalogFn,
    display: RwLock<ProviderHealthCache>,
    // Serialize new requests with final synchronous publication. Never
    // acquire the config or display locks while holding this lock.
    refresh_generation: Mutex<u64>,
    refreshing: AtomicBool,
    rerun: AtomicBool,
}

#[derive(Default)]
struct ProviderHealthCache {
    entries: BTreeMap<ProviderHealthIdentity, ProviderHealthView>,
    credential_generation: Option<Arc<PreparedProviderCredentials>>,
    inventory_identity: BTreeMap<ProviderHealthIdentity, String>,
    provider_security: Option<ProviderSecurityConfig>,
    oauth_authorities: Vec<ProbeOAuthAuthority>,
}

#[derive(Clone)]
struct ProbeOAuthAuthority {
    generation: OAuthCredentialGeneration,
    expires_at: Option<i64>,
}

impl ProbeOAuthAuthority {
    fn unexpired(&self) -> bool {
        self.expires_at
            .is_none_or(|expiry| expiry > unix_timestamp())
    }
}

fn lock_current_oauth(authorities: &[ProbeOAuthAuthority]) -> Option<OAuthPublicationGuard> {
    if authorities.iter().any(|authority| !authority.unexpired()) {
        return None;
    }
    let generations = authorities
        .iter()
        .map(|authority| authority.generation.clone())
        .collect::<Vec<_>>();
    lock_oauth_generations(&generations)
}

impl HealthState {
    fn generation(&self) -> std::sync::MutexGuard<'_, u64> {
        self.refresh_generation
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}

impl ProviderHealthRuntime {
    fn new(state: &AppState) -> Self {
        Self {
            state: Arc::new(HealthState {
                config: state.config.clone(),
                provider_credentials: state.provider_credentials.clone(),
                health_history: state.health_history.clone(),
                current_health: state.current_health.clone(),
                http_client: discovery_http_client(),
                catalog: state
                    .dashboard_catalogs
                    .callback(state.config.clone(), state.component_logger.clone()),
                display: RwLock::new(ProviderHealthCache::default()),
                refresh_generation: Mutex::new(0),
                refreshing: AtomicBool::new(false),
                rerun: AtomicBool::new(false),
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_tests(state: &AppState, generation: u64) -> Self {
        let runtime = Self::new(state);
        *runtime.state.generation() = generation;
        runtime
    }

    /// Request a bounded sweep on the same handle the background tick uses.
    pub(crate) fn refresh(&self) -> Option<u64> {
        let generation = {
            let mut current = self.state.generation();
            let next = current.checked_add(1)?;
            *current = next;
            next
        };
        self.state.rerun.store(true, Ordering::SeqCst);
        if self
            .state
            .refreshing
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            tokio::spawn(provider_health_worker(self.state.clone()));
        }
        Some(generation)
    }

    /// Protected route callers use this exact-current projection of the
    /// existing inventory and observed health. Old token results cannot
    /// be displayed as if they used the current OAuth generation.
    pub(crate) async fn snapshot(&self) -> ProviderHealthRows {
        self.snapshot_with_config().await.2
    }

    /// Pair the roster with the credential snapshot and inventory used to
    /// reconcile its observed rows. The caller can use that config read guard
    /// without reentering the lock.
    pub(crate) async fn snapshot_with_config(
        &self,
    ) -> (
        RwLockReadGuard<'_, ModelWardenConfig>,
        Arc<PreparedProviderCredentials>,
        ProviderHealthRows,
    ) {
        let config = self.state.config.read().await;
        let credentials = self.state.provider_credentials.snapshot();
        let inventory = provider_health_inventory(&config, &credentials);
        let mut cache = self.state.display.write().await;
        reconcile_health_identity(
            &mut cache,
            &credentials,
            health_inventory_identity(&inventory),
            &config.provider_security,
        );
        let now = unix_timestamp();
        let observed = lock_current_oauth(&cache.oauth_authorities);
        if observed.is_none() {
            cache.entries.clear();
            cache.oauth_authorities.clear();
        }
        let generation = *self.state.generation();
        let mut results = Vec::with_capacity(inventory.len());
        for (identity, binding) in &inventory {
            let mut view = cache
                .entries
                .get(identity)
                .cloned()
                .unwrap_or_else(|| unchecked_health_view(binding, "not_checked", generation));
            view.stale = view.checked_at.is_some_and(|checked_at| {
                now.saturating_sub(checked_at) > PROVIDER_HEALTH_STALE_AFTER_SECS
            });
            results.push(view);
        }
        results.sort_by(|left, right| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.identity.cmp(&right.identity))
        });
        (config, credentials, results)
    }
}

/// Start the initial refresh and periodic configured observations.
/// Retained operator health handlers must use the returned runtime.
pub(crate) fn spawn_provider_health_monitor(state: &AppState) -> ProviderHealthRuntime {
    let runtime = ProviderHealthRuntime::new(state);
    let _ = runtime.refresh();
    let periodic = runtime.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(PROVIDER_HEALTH_INTERVAL);
        interval.tick().await;
        loop {
            interval.tick().await;
            let _ = periodic.refresh();
        }
    });
    runtime
}

async fn provider_health_worker(state: Arc<HealthState>) {
    loop {
        state.rerun.store(false, Ordering::SeqCst);
        let generation = *state.generation();
        run_provider_health_refresh(&state, generation).await;
        if state.rerun.load(Ordering::SeqCst) {
            continue;
        }

        state.refreshing.store(false, Ordering::SeqCst);
        if !state.rerun.load(Ordering::SeqCst)
            || state
                .refreshing
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
        {
            break;
        }
    }
}

struct HealthSweep {
    generation: u64,
    credentials: Arc<PreparedProviderCredentials>,
    security: ProviderSecurityConfig,
    inventory: BTreeMap<ProviderHealthIdentity, HealthBinding>,
    identity: BTreeMap<ProviderHealthIdentity, String>,
}

impl HealthSweep {
    fn matches(&self, state: &HealthState, config: &ModelWardenConfig) -> bool {
        let credentials = state.provider_credentials.snapshot();
        Arc::ptr_eq(&self.credentials, &credentials)
            && self.security == config.provider_security
            && self.identity
                == health_inventory_identity(&provider_health_inventory(config, &credentials))
    }

    fn can_send(&self, state: &HealthState, authority: Option<&ProbeOAuthAuthority>) -> bool {
        let Ok(config) = state.config.try_read() else {
            return false;
        };
        if !self.matches(state, &config) || *state.generation() != self.generation {
            return false;
        }
        authority
            .is_none_or(|authority| lock_current_oauth(std::slice::from_ref(authority)).is_some())
    }
}

async fn run_provider_health_refresh(state: &HealthState, generation: u64) {
    let sweep = {
        let config = state.config.read().await;
        let credentials = state.provider_credentials.snapshot();
        if generation != *state.generation() {
            return;
        }
        let inventory = provider_health_inventory(&config, &credentials);
        HealthSweep {
            generation,
            credentials,
            security: config.provider_security.clone(),
            identity: health_inventory_identity(&inventory),
            inventory,
        }
    };
    {
        let config = state.config.read().await;
        let mut cache = state.display.write().await;
        let current = state.generation();
        if !sweep.matches(state, &config) || sweep.generation != *current {
            return;
        }
        reconcile_health_identity(
            &mut cache,
            &sweep.credentials,
            sweep.identity.clone(),
            &sweep.security,
        );
        cache.oauth_authorities.clear();
        cache.entries = sweep
            .inventory
            .iter()
            .map(|(identity, binding)| {
                (
                    identity.clone(),
                    unchecked_health_view(binding, "checking", generation),
                )
            })
            .collect();
    }

    let mut immediate = BTreeMap::new();
    let mut groups = BTreeMap::<String, HealthProbeGroup>::new();
    for binding in sweep.inventory.values().cloned() {
        if let Some(error) = binding.inventory_error.clone() {
            immediate.insert(
                binding.identity.clone(),
                health_view(&binding, "not_configured", 0, Some(error), None, generation),
            );
            continue;
        }
        groups
            .entry(health_probe_group_key(&binding))
            .and_modify(|group| group.bindings.push(binding.clone()))
            .or_insert_with(|| HealthProbeGroup {
                provider: binding.provider.clone(),
                bindings: vec![binding],
            });
    }

    let sweep_ref = &sweep;
    let probed = stream::iter(groups.into_values().map(|group| async move {
        let mut authority = None;
        let outcomes = match tokio::time::timeout(
            PROVIDER_HEALTH_TIMEOUT,
            probe_health_group(state, sweep_ref, &group, &mut authority),
        )
        .await
        {
            Ok(outcomes) => outcomes,
            Err(_) => health_views_for_group(
                &group,
                "timeout",
                PROVIDER_HEALTH_TIMEOUT.as_millis() as u64,
                Some("Provider health check exceeded the 5 second limit".into()),
                None,
                generation,
            ),
        };
        (outcomes, authority)
    }))
    .buffer_unordered(PROVIDER_HEALTH_CONCURRENCY)
    .collect::<Vec<_>>()
    .await;
    let mut authorities = Vec::new();
    for (outcomes, authority) in probed {
        if let Some(authority) = authority {
            authorities.push(authority);
        }
        for result in outcomes {
            immediate.insert(result.identity.clone(), result);
        }
    }
    let mut named = BTreeMap::<String, HealthStatus>::new();
    for result in immediate.values() {
        let status = history_status(&result.status);
        named
            .entry(result.name.clone())
            .and_modify(|current| {
                if history_status_rank(&status) > history_status_rank(current) {
                    *current = status.clone();
                }
            })
            .or_insert(status);
    }

    // Get all async guards first, then serialize the current generation and
    // OAuth authorizations through the single synchronous publication.
    let config = state.config.read().await;
    let mut history = state.health_history.write().await;
    let mut current = state.current_health.write().await;
    let mut cache = state.display.write().await;
    let newest = state.generation();
    if !sweep.matches(state, &config) || sweep.generation != *newest {
        return;
    }
    let Some(_oauth) = lock_current_oauth(&authorities) else {
        return;
    };
    for (name, status) in &named {
        history.record(name.clone(), status.clone());
    }
    current.clear();
    current.extend(named);
    cache.entries = immediate;
    cache.oauth_authorities = authorities;
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum ProviderHealthIdentity {
    Catalog { provider_ref: String },
    Inline { route_name: String, index: usize },
}

impl ProviderHealthIdentity {
    pub(crate) fn for_binding(
        route: &str,
        index: usize,
        provider: &mw_core::config::ProviderConfig,
    ) -> Self {
        match &provider.provider_ref {
            Some(provider_ref) => Self::Catalog {
                provider_ref: provider_ref.clone(),
            },
            None => Self::Inline {
                route_name: route.into(),
                index,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProviderHealthView {
    pub identity: ProviderHealthIdentity,
    pub provider_revision: String,
    pub name: String,
    pub endpoint: String,
    pub format: mw_core::types::ProviderFormat,
    pub auth_style: mw_core::config::ProviderAuthStyle,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport_ref: Option<String>,
    pub model: String,
    pub status: String,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<i64>,
    pub stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_status: Option<String>,
    pub generation: u64,
}

fn provider_auth_is_disabled(provider: &ProviderConfig) -> bool {
    matches!(provider.auth_style.as_ref(), Some(ProviderAuthStyle::None))
}

/// Mirrors `ProviderAccountConfig::effective_api_keys` for a resolved
/// provider: singular key first, then pool order, with whitespace-only keys
/// dropped and the first occurrence of a duplicate retained.
fn provider_static_api_keys(provider: &ProviderConfig) -> Vec<&str> {
    let mut seen = std::collections::HashSet::new();
    let mut keys = Vec::new();
    for raw in std::iter::once(provider.api_key.as_str())
        .chain(provider.api_keys.iter().map(String::as_str))
    {
        let key = raw.trim();
        if !key.is_empty() && seen.insert(key) {
            keys.push(key);
        }
    }
    keys
}

#[derive(Clone)]
struct HealthBinding {
    identity: ProviderHealthIdentity,
    provider_revision: String,
    provider: ProviderConfig,
    account_ref: Option<String>,
    transport_ref: Option<String>,
    inventory_error: Option<String>,
}

#[derive(Clone)]
struct HealthProbeGroup {
    provider: ProviderConfig,
    bindings: Vec<HealthBinding>,
}

fn provider_auth_identity(provider: &ProviderConfig) -> String {
    if provider_auth_is_disabled(provider) {
        return "none".to_string();
    }
    match provider.auth.as_ref() {
        Some(ProviderAuthConfig::OpenAiOAuth { credential_ref }) => {
            format!("oauth:{credential_ref}")
        }
        None if !provider_static_api_keys(provider).is_empty() => {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            provider_static_api_keys(provider).hash(&mut hasher);
            format!("api:{:016x}", hasher.finish())
        }
        None => "none".to_string(),
    }
}

fn health_static_api_keys(binding: &HealthBinding) -> Vec<&str> {
    match binding.identity {
        ProviderHealthIdentity::Inline { .. } => {
            if binding.provider.api_key.is_empty() {
                Vec::new()
            } else {
                vec![binding.provider.api_key.as_str()]
            }
        }
        ProviderHealthIdentity::Catalog { .. } => provider_static_api_keys(&binding.provider),
    }
}

fn health_auth_identity(binding: &HealthBinding) -> String {
    if matches!(binding.identity, ProviderHealthIdentity::Catalog { .. })
        || binding.provider.auth.is_some()
        || provider_auth_is_disabled(&binding.provider)
    {
        return provider_auth_identity(&binding.provider);
    }
    let keys = health_static_api_keys(binding);
    if keys.is_empty() {
        return "none".into();
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    keys.hash(&mut hasher);
    format!("api:{:016x}", hasher.finish())
}

fn health_probe_group_key(binding: &HealthBinding) -> String {
    let provider = &binding.provider;
    let auth_identity = health_auth_identity(binding);
    // An enabled static credential can use different wire headers at the same
    // endpoint. Those bindings must not inherit one representative's result.
    // OAuth is always probed as Bearer; explicit None ignores all leftovers.
    let static_auth_style = if !provider_auth_is_disabled(provider)
        && provider.auth.is_none()
        && !health_static_api_keys(binding).is_empty()
    {
        format!(
            "{:?}",
            provider
                .auth_style
                .as_ref()
                .unwrap_or(&ProviderAuthStyle::FormatDefault)
        )
    } else {
        String::new()
    };
    if binding.account_ref.as_deref() == Some("opencode_go")
        || is_opencode_go_endpoint(&provider.endpoint)
    {
        // The two OpenCode Go addresses are probed separately.
        let address = if mw_core::config::opencode_go_address(&provider.endpoint)
            .is_some_and(mw_core::config::OpenCodeGoAddress::is_inference)
        {
            "opencode_go_inference"
        } else {
            "opencode_go"
        };
        return format!(
            "{address}\0{}\0{}\0{}",
            binding.account_ref.as_deref().unwrap_or_default(),
            auth_identity,
            static_auth_style
        );
    }
    format!(
        "{}\0{}\0{}\0{}\0{}\0{}",
        binding.account_ref.as_deref().unwrap_or_default(),
        binding.transport_ref.as_deref().unwrap_or_default(),
        provider.endpoint.trim().trim_end_matches('/'),
        provider.format.as_wire_format(),
        auth_identity,
        static_auth_style
    )
}

fn provider_health_inventory(
    config: &ModelWardenConfig,
    credentials: &PreparedProviderCredentials,
) -> BTreeMap<ProviderHealthIdentity, HealthBinding> {
    let mut inventory = BTreeMap::new();
    for (provider_id, model) in &config.provider_models {
        let reference = ProviderConfig::reference(provider_id.clone(), 0);
        let (provider, inventory_error) = match credentials.resolve_provider(config, &reference) {
            Ok(provider) => (provider, None),
            Err(_) => (
                config
                    .resolve_provider_metadata(&reference)
                    .unwrap_or_else(|_| ProviderConfig {
                        provider_ref: Some(provider_id.clone()),
                        name: provider_id.clone(),
                        model: model.model.clone(),
                        ..ProviderConfig::default()
                    }),
                Some("Configured provider binding could not be prepared.".into()),
            ),
        };
        inventory.insert(
            ProviderHealthIdentity::Catalog {
                provider_ref: provider_id.clone(),
            },
            HealthBinding {
                identity: ProviderHealthIdentity::Catalog {
                    provider_ref: provider_id.clone(),
                },
                provider_revision: credentials.revision().into(),
                provider,
                account_ref: Some(model.account_ref.clone()),
                transport_ref: Some(model.transport_ref.clone()),
                inventory_error,
            },
        );
    }

    for (route_name, providers) in &config.route {
        for (index, route_provider) in providers.iter().enumerate() {
            let identity = ProviderHealthIdentity::for_binding(route_name, index, route_provider);
            if inventory.contains_key(&identity) {
                continue;
            }
            let (mut provider, inventory_error) =
                match credentials.resolve_provider(config, route_provider) {
                    Ok(provider) => (provider, None),
                    Err(_) => (
                        config
                            .resolve_provider_metadata(route_provider)
                            .unwrap_or_else(|_| route_provider.clone()),
                        Some("Configured provider binding could not be prepared.".into()),
                    ),
                };
            if provider.name.trim().is_empty() {
                provider.name = format!("{route_name}_{index}");
            }
            inventory.entry(identity.clone()).or_insert(HealthBinding {
                identity,
                provider_revision: credentials.revision().into(),
                provider,
                account_ref: route_provider
                    .provider_ref
                    .as_ref()
                    .and_then(|provider_ref| {
                        config
                            .provider_models
                            .get(provider_ref)
                            .map(|model| model.account_ref.clone())
                    }),
                transport_ref: route_provider
                    .provider_ref
                    .as_ref()
                    .and_then(|provider_ref| {
                        config
                            .provider_models
                            .get(provider_ref)
                            .map(|model| model.transport_ref.clone())
                    }),
                inventory_error,
            });
        }
    }
    inventory
}

fn unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn health_view(
    binding: &HealthBinding,
    status: impl Into<String>,
    latency_ms: u64,
    detail: Option<String>,
    auth_status: Option<String>,
    generation: u64,
) -> ProviderHealthView {
    ProviderHealthView {
        identity: binding.identity.clone(),
        provider_revision: binding.provider_revision.clone(),
        endpoint: redacted_health_endpoint(&binding.provider.endpoint),
        format: binding.provider.format.clone(),
        auth_style: binding.provider.auth_style.clone().unwrap_or_default(),
        name: binding.provider.name.clone(),
        account_ref: binding.account_ref.clone(),
        transport_ref: binding.transport_ref.clone(),
        model: binding.provider.model.clone(),
        status: status.into(),
        latency_ms,
        checked_at: Some(unix_timestamp()),
        stale: false,
        detail,
        auth_status,
        generation,
    }
}

fn unchecked_health_view(
    binding: &HealthBinding,
    status: &str,
    generation: u64,
) -> ProviderHealthView {
    let mut view = health_view(
        binding,
        status,
        0,
        binding.inventory_error.clone(),
        None,
        generation,
    );
    view.checked_at = None;
    view
}

fn health_views_for_group(
    group: &HealthProbeGroup,
    status: impl Into<String>,
    latency_ms: u64,
    detail: Option<String>,
    auth_status: Option<String>,
    generation: u64,
) -> Vec<ProviderHealthView> {
    let status = status.into();
    group
        .bindings
        .iter()
        .map(|binding| {
            health_view(
                binding,
                status.clone(),
                latency_ms,
                detail.clone(),
                auth_status.clone(),
                generation,
            )
        })
        .collect()
}

fn online_health_views(
    group: &HealthProbeGroup,
    models: &[String],
    latency_ms: u64,
    detail: Option<String>,
    auth_status: Option<String>,
    generation: u64,
) -> Vec<ProviderHealthView> {
    group
        .bindings
        .iter()
        .map(|binding| {
            let model = binding.provider.model.trim();
            if model.is_empty() {
                return health_view(
                    binding,
                    "not_configured",
                    latency_ms,
                    Some("This provider binding does not have a model ID".into()),
                    auth_status.clone(),
                    generation,
                );
            }
            let available = models.iter().any(|candidate| {
                // Gemini catalogs return resource names (models/<id>), while
                // configured bindings can hold either that name or the ID.
                if binding.provider.format == ProviderFormat::Gemini {
                    candidate
                        .strip_prefix("models/")
                        .unwrap_or(candidate)
                        .eq_ignore_ascii_case(model.strip_prefix("models/").unwrap_or(model))
                } else {
                    candidate.eq_ignore_ascii_case(model)
                }
            });
            if !available {
                return health_view(
                    binding,
                    "model_unavailable",
                    latency_ms,
                    Some("Provider catalog did not include the configured model".into()),
                    auth_status.clone(),
                    generation,
                );
            }
            health_view(
                binding,
                "online",
                latency_ms,
                detail.clone(),
                auth_status.clone(),
                generation,
            )
        })
        .collect()
}

fn models_url(endpoint: &str, format: &str) -> String {
    if let Some(address) = mw_core::config::opencode_go_address(endpoint) {
        return address.models_url().to_string();
    }
    match format {
        "openai" | "openai_responses" | "anthropic" => {
            let base = endpoint
                .trim_end_matches('/')
                .strip_suffix("/chat/completions")
                .or_else(|| endpoint.trim_end_matches('/').strip_suffix("/messages"))
                .or_else(|| endpoint.trim_end_matches('/').strip_suffix("/responses"))
                .unwrap_or_else(|| endpoint.trim_end_matches('/'));
            format!("{base}/models")
        }
        "gemini" => {
            // Preserve the configured host and API version, including Gemini
            // gateways. A full generation endpoint lists its parent catalog.
            if let Ok(mut url) = reqwest::Url::parse(endpoint) {
                let path = url.path().trim_end_matches('/');
                let catalog = if let Some((base, _)) = path.split_once("/models/") {
                    format!("{base}/models")
                } else if path.ends_with("/models") {
                    path.to_owned()
                } else {
                    format!("{path}/models")
                };
                url.set_path(&catalog);
                url.set_query(None);
                url.set_fragment(None);
                url.to_string()
            } else {
                format!("{}/models", endpoint.trim_end_matches('/'))
            }
        }
        "ollama" => {
            let base = endpoint
                .trim_end_matches('/')
                .strip_suffix("/api/chat")
                .unwrap_or_else(|| endpoint.trim_end_matches('/'));
            if base.ends_with("/api") {
                format!("{base}/tags")
            } else {
                format!("{base}/api/tags")
            }
        }
        _ => {
            let base = endpoint.trim_end_matches('/');
            format!("{base}/models")
        }
    }
}

// Internal identity only: never serialized into a health response. Include
// model/readiness as well as transport/auth, so edits invalidate old results.
fn health_inventory_identity(
    inventory: &BTreeMap<ProviderHealthIdentity, HealthBinding>,
) -> BTreeMap<ProviderHealthIdentity, String> {
    inventory
        .iter()
        .map(|(name, binding)| {
            (
                name.clone(),
                format!(
                    "{}\0{}\0{}\0{}\0{:?}",
                    health_probe_group_key(binding),
                    binding.provider.name,
                    binding.provider.endpoint,
                    binding.provider.model,
                    binding.inventory_error
                ),
            )
        })
        .collect()
}

fn reconcile_health_identity(
    cache: &mut ProviderHealthCache,
    credentials: &Arc<PreparedProviderCredentials>,
    identity: BTreeMap<ProviderHealthIdentity, String>,
    security: &ProviderSecurityConfig,
) {
    if !cache
        .credential_generation
        .as_ref()
        .is_some_and(|previous| Arc::ptr_eq(previous, credentials))
        || cache.inventory_identity != identity
        || cache.provider_security.as_ref() != Some(security)
    {
        cache.entries.clear();
        cache.oauth_authorities.clear();
        cache.credential_generation = Some(credentials.clone());
        cache.inventory_identity = identity;
        cache.provider_security = Some(security.clone());
    }
}

fn history_status_rank(status: &HealthStatus) -> u8 {
    match status {
        HealthStatus::Healthy => 0,
        HealthStatus::Unknown => 1,
        HealthStatus::Degraded => 2,
        HealthStatus::Unhealthy => 3,
    }
}

fn history_status(status: &str) -> HealthStatus {
    match status {
        "online" => HealthStatus::Healthy,
        "degraded" | "model_unavailable" => HealthStatus::Degraded,
        "not_checked" | "checking" | "not_configured" | "paused" => HealthStatus::Unknown,
        _ => HealthStatus::Unhealthy,
    }
}

async fn probe_health_group(
    state: &HealthState,
    sweep: &HealthSweep,
    group: &HealthProbeGroup,
    authority: &mut Option<ProbeOAuthAuthority>,
) -> ProviderHealthRows {
    let generation = sweep.generation;
    let provider = &group.provider;
    if provider.endpoint.trim().is_empty() {
        return health_views_for_group(
            group,
            "not_configured",
            0,
            Some("Endpoint URL is missing".into()),
            None,
            generation,
        );
    }
    if !sweep.can_send(state, None) {
        return superseded_group(group, generation);
    }

    let auth_disabled = provider_auth_is_disabled(provider);
    let credential_ref = if auth_disabled {
        None
    } else {
        provider
            .auth
            .as_ref()
            .map(|ProviderAuthConfig::OpenAiOAuth { credential_ref }| credential_ref.as_str())
    };
    let format = provider.format.as_wire_format();
    if !auth_disabled
        && sweep
            .security
            .is_trusted_chatgpt_endpoint(&provider.endpoint)
    {
        let Some(credential_ref) = credential_ref else {
            return health_views_for_group(
                group,
                "authentication_required",
                0,
                Some("No ChatGPT subscription credential is attached to this endpoint".into()),
                Some("not_attached".into()),
                generation,
            );
        };
        if !format.eq_ignore_ascii_case("openai_responses") {
            return health_views_for_group(
                group,
                "misconfigured",
                0,
                Some("ChatGPT subscription endpoints must use the Responses API format".into()),
                Some("connected".into()),
                generation,
            );
        }
        let start = std::time::Instant::now();
        let outcome =
            (state.catalog)(provider.endpoint.clone(), credential_ref.to_owned(), false).await;
        if let Ok(catalog) = &outcome {
            let (generation, expires_at) = catalog.owner_authority();
            *authority = Some(ProbeOAuthAuthority {
                generation: generation.clone(),
                expires_at,
            });
        }
        return chatgpt_health_rows(
            group,
            outcome,
            start.elapsed().as_millis() as u64,
            generation,
        );
    }

    let mut headers = reqwest::header::HeaderMap::new();
    let mut auth_status = None;
    let token = if auth_disabled {
        None
    } else if let Some(reference) = credential_ref {
        let oauth_client = OAuthTokenClient::default_no_redirect();
        let observed = match observe_openai_oauth_credential_with_oauth_client(
            &oauth_client,
            reference,
            false,
            300,
        )
        .await
        {
            Ok(observed) => observed,
            Err(error) => return oauth_failure_rows(group, error, generation),
        };
        *authority = Some(ProbeOAuthAuthority {
            generation: observed.generation,
            expires_at: observed
                .credential
                .as_ref()
                .ok()
                .and_then(|credential| credential.expires_at),
        });
        let credential = match observed.credential {
            Ok(credential) => credential,
            Err(error) => return oauth_failure_rows(group, error, generation),
        };
        if credential.access_token.trim().is_empty() {
            return health_views_for_group(
                group,
                "authentication_required",
                0,
                Some("The configured OAuth credential is unavailable.".into()),
                Some("invalid".into()),
                generation,
            );
        }
        if credential.is_chatgpt_subscription()
            && !sweep
                .security
                .is_trusted_chatgpt_endpoint(&provider.endpoint)
        {
            return health_views_for_group(
                group,
                "blocked",
                0,
                Some(
                    "ChatGPT subscription credentials are blocked for this untrusted endpoint"
                        .into(),
                ),
                Some("blocked_untrusted_endpoint".into()),
                generation,
            );
        }
        auth_status = Some("connected".to_owned());
        Some(credential.access_token)
    } else {
        group
            .bindings
            .first()
            .map(health_static_api_keys)
            .unwrap_or_default()
            .into_iter()
            .next()
            .map(str::to_owned)
    };
    if let Some(token) = token {
        let auth_style = provider.auth_style.clone().unwrap_or_default();
        let auth_format = if is_opencode_go_endpoint(&provider.endpoint) {
            ProviderFormat::OpenAI
        } else {
            provider.format.clone()
        };
        if let Err(error) = apply_probe_auth_headers(
            &mut headers,
            &auth_format,
            &auth_style,
            &token,
            provider.auth.is_some(),
        ) {
            return health_views_for_group(
                group,
                "invalid_credential",
                0,
                Some(error),
                Some("invalid".into()),
                generation,
            );
        }
    }

    let health_url = models_url(&provider.endpoint, format);
    let start = std::time::Instant::now();
    let response = mw_core::catalog_http::get_catalog_checked(
        &state.http_client,
        &health_url,
        headers,
        provider.auth.is_none()
            && matches!(
                provider.auth_style,
                None | Some(ProviderAuthStyle::FormatDefault)
            ),
        PROVIDER_HEALTH_TIMEOUT,
        &|| {
            sweep
                .can_send(state, authority.as_ref())
                .then_some(())
                .ok_or(())
        },
    )
    .await;
    let latency_ms = start.elapsed().as_millis() as u64;
    match response {
        Err(mw_core::catalog_http::CatalogRequestError::Refused(())) => {
            superseded_group(group, generation)
        }
        Err(mw_core::catalog_http::CatalogRequestError::Http(error)) => {
            let (status, detail) = if error.is_timeout() {
                ("timeout", "Provider health check timed out.")
            } else if error.is_connect() {
                ("unreachable", "Provider could not be reached.")
            } else {
                ("error", "Provider model listing request failed.")
            };
            health_views_for_group(
                group,
                status,
                latency_ms,
                Some(detail.into()),
                auth_status,
                generation,
            )
        }
        Ok(response) => {
            if mw_core::catalog_http::classify_response(&response)
                == mw_core::catalog_http::CatalogAccess::Blocked
            {
                return health_views_for_group(
                    group,
                    "blocked",
                    latency_ms,
                    Some("Provider model catalog was blocked by an upstream challenge".into()),
                    Some("catalog_blocked".into()),
                    generation,
                );
            }
            if !response.status().is_success() {
                let code = response.status().as_u16();
                let status = if matches!(code, 401 | 403) {
                    "authentication_required".to_owned()
                } else {
                    format!("error_{code}")
                };
                return health_views_for_group(
                    group,
                    status,
                    latency_ms,
                    Some(format!("Provider model listing returned HTTP {code}")),
                    auth_status,
                    generation,
                );
            }

            match response.json::<serde_json::Value>().await {
                Ok(json) => {
                    let catalog_format = if is_opencode_go_endpoint(&provider.endpoint) {
                        "openai"
                    } else {
                        format
                    };
                    let models = extract_model_ids(&json, catalog_format);
                    if models.is_empty() {
                        health_views_for_group(
                            group,
                            "degraded",
                            latency_ms,
                            Some("Provider returned an empty model catalog".into()),
                            auth_status,
                            generation,
                        )
                    } else {
                        online_health_views(
                            group,
                            &models,
                            latency_ms,
                            None,
                            auth_status,
                            generation,
                        )
                    }
                }
                Err(_) => health_views_for_group(
                    group,
                    "degraded",
                    latency_ms,
                    Some("Provider model catalog was not valid JSON".into()),
                    auth_status,
                    generation,
                ),
            }
        }
    }
}

fn superseded_group(group: &HealthProbeGroup, generation: u64) -> ProviderHealthRows {
    health_views_for_group(
        group,
        "degraded",
        0,
        Some("The configured provider or credential changed during this refresh.".into()),
        Some("catalog_superseded".into()),
        generation,
    )
}

fn oauth_failure_rows(
    group: &HealthProbeGroup,
    error: OpenAiOAuthRefreshError,
    generation: u64,
) -> ProviderHealthRows {
    let (status, auth_status) = match error.kind {
        OpenAiOAuthRefreshErrorKind::ReauthRequired => {
            ("authentication_required", "reauth_required")
        }
        OpenAiOAuthRefreshErrorKind::InvalidCredential => ("authentication_required", "invalid"),
        OpenAiOAuthRefreshErrorKind::Transient => ("degraded", "refresh_failed"),
    };
    health_views_for_group(
        group,
        status,
        0,
        Some("The configured OAuth credential could not be prepared.".into()),
        Some(auth_status.into()),
        generation,
    )
}

fn chatgpt_health_rows(
    group: &HealthProbeGroup,
    result: Result<ProviderChatGptCatalogView, ProviderChatGptCatalogErrorView>,
    latency_ms: u64,
    generation: u64,
) -> ProviderHealthRows {
    match result {
        Ok(catalog) => {
            let cached = catalog.source == "cached";
            let detail = if catalog.source == "window" {
                format!(
                    "Model list from cache (live check {} ago); catalog re-verified hourly",
                    format_cache_age(catalog.cache_age_sec),
                )
            } else if cached {
                format!(
                    "Live ChatGPT catalog is unavailable; using {} cached models ({} old)",
                    catalog.models.len(),
                    format_cache_age(catalog.cache_age_sec),
                )
            } else {
                format!(
                    "Authenticated ChatGPT catalog returned {} models",
                    catalog.models.len()
                )
            };
            let mut views = online_health_views(
                group,
                &catalog.models,
                latency_ms,
                Some(detail),
                Some("connected".into()),
                generation,
            );
            if cached {
                for view in &mut views {
                    if view.status == "online" {
                        view.status = "degraded".into();
                    }
                }
            }
            views
        }
        Err(error) => {
            let (status, reason, detail) = if error.superseded {
                (
                    "degraded",
                    "catalog_superseded",
                    "The private catalogue authorization changed.",
                )
            } else if error.blocked {
                (
                    "degraded",
                    "catalog_blocked",
                    "The upstream blocked the model catalogue.",
                )
            } else if error.authentication_required {
                (
                    "authentication_required",
                    "reauth_required",
                    "ChatGPT catalogue authentication is required.",
                )
            } else if error.cache_expired {
                (
                    "degraded",
                    "catalog_cache_expired",
                    "The authorized ChatGPT catalogue cache expired.",
                )
            } else {
                (
                    "degraded",
                    "refresh_failed",
                    "ChatGPT catalogue refresh failed.",
                )
            };
            health_views_for_group(
                group,
                status,
                latency_ms,
                Some(detail.into()),
                Some(reason.into()),
                generation,
            )
        }
    }
}

fn redacted_health_endpoint(raw: &str) -> String {
    let Ok(mut url) = reqwest::Url::parse(raw) else {
        return String::new();
    };
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}

pub(crate) fn apply_probe_auth_headers(
    headers: &mut reqwest::header::HeaderMap,
    format: &ProviderFormat,
    auth_style: &ProviderAuthStyle,
    token: &str,
    oauth: bool,
) -> Result<(), String> {
    let header_value = |value: &str| {
        reqwest::header::HeaderValue::from_str(value)
            .map_err(|_| "Provider credential cannot be represented as an HTTP header".to_string())
    };
    let effective_style = if oauth {
        ProviderAuthStyle::Bearer
    } else {
        auth_style.clone()
    };
    match effective_style {
        // A client-login binding has no credential outside a client request.
        ProviderAuthStyle::None | ProviderAuthStyle::ClaudeClientLogin => {}
        ProviderAuthStyle::Bearer => {
            headers.insert(
                reqwest::header::AUTHORIZATION,
                header_value(&format!("Bearer {token}"))?,
            );
        }
        ProviderAuthStyle::XApiKey => {
            headers.insert("x-api-key", header_value(token)?);
        }
        ProviderAuthStyle::ApiKey => {
            headers.insert("api-key", header_value(token)?);
        }
        ProviderAuthStyle::FormatDefault => match format {
            ProviderFormat::Anthropic => {
                headers.insert("x-api-key", header_value(token)?);
                headers.insert(
                    "anthropic-version",
                    reqwest::header::HeaderValue::from_static("2023-06-01"),
                );
            }
            ProviderFormat::Gemini => {
                headers.insert("x-goog-api-key", header_value(token)?);
            }
            ProviderFormat::Bedrock => {
                headers.insert(reqwest::header::AUTHORIZATION, header_value(token)?);
            }
            _ => {
                headers.insert(
                    reqwest::header::AUTHORIZATION,
                    header_value(&format!("Bearer {token}"))?,
                );
            }
        },
    }
    Ok(())
}

fn format_cache_age(age_sec: Option<u64>) -> String {
    let Some(age_sec) = age_sec else {
        return "an unknown duration".into();
    };
    if age_sec < 60 {
        format!("{age_sec}s")
    } else if age_sec < 3_600 {
        format!("{}m", age_sec / 60)
    } else {
        format!("{}h", age_sec / 3_600)
    }
}

fn extract_model_ids(json: &serde_json::Value, format: &str) -> Vec<String> {
    match format {
        "ollama" => {
            if let Some(models) = json.get("models").and_then(|m| m.as_array()) {
                return models
                    .iter()
                    .filter_map(|m| m.get("name").and_then(|n| n.as_str()))
                    .map(|s| s.to_string())
                    .collect();
            }
            vec![]
        }
        _ => {
            let ids = if let Some(data) = json.get("data").and_then(|d| d.as_array()) {
                data.iter()
                    .filter_map(model_id_from_value)
                    .map(str::to_string)
                    .collect::<Vec<String>>()
            } else if let Some(models) = json.get("models").and_then(|models| models.as_array()) {
                models
                    .iter()
                    .filter_map(model_id_from_value)
                    .map(str::to_string)
                    .collect::<Vec<String>>()
            } else {
                json.as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(model_id_from_value)
                    .map(str::to_string)
                    .collect::<Vec<String>>()
            };
            // The Gemini catalog lists its models as "models/<id>"; the
            // listing prefix is not part of the model name (the proxy
            // accepts both forms, so the bare id is what gets saved).
            if format == "gemini" {
                ids.into_iter()
                    .map(|id| strip_leading_models_prefix(&id))
                    .collect()
            } else {
                ids
            }
        }
    }
}

/// Removes exactly one leading `models/` from a Gemini model id.
fn strip_leading_models_prefix(id: &str) -> String {
    id.strip_prefix("models/").unwrap_or(id).to_string()
}

fn model_id_from_value(value: &serde_json::Value) -> Option<&str> {
    value.as_str().or_else(|| {
        value
            .get("id")
            .or_else(|| value.get("name"))
            .or_else(|| value.get("model"))
            .and_then(serde_json::Value::as_str)
    })
}
