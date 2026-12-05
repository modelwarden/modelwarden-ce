//! Model route resolution, alias/schedule lookup, and upstream health state.
//!
//! Maps requested model names to their configured upstream provider binding
//! (projected to a single binding per route in Community Edition) while
//! tracking transient cooldowns and quota strikes.

use mw_core::{
    config::{ModelWardenConfig, ProviderConfig},
    provider_credentials::PreparedProviderCredentials,
    types::ProviderEntry,
};
use std::collections::VecDeque;

/// Keyed by `(entry.name, account_ref)`. Value is the cooldown expiry
/// `Instant`. Cleared on restart; expired entries removed lazily on read.
type ProviderHealthMap = HashMap<(String, Option<String>), std::time::Instant>;

type QuotaStrikeMap = HashMap<(String, Option<String>), std::time::Instant>;

/// In-memory provider health cooldown store. Records per-provider failure
/// timestamps with a TTL cooldown. The admitted sole binding remains the
/// last resort while cooled. Retry and quota diagnostics read this store;
/// it never selects another provider. Not persisted to disk/config. Expired
/// entries are removed lazily on read via `is_healthy`.
///
/// The cooldown key is `(name, account_ref)`: the same provider name with a
/// different account ref is NOT over-cooled.
#[derive(Clone, Debug)]
pub struct ProviderHealthStore {
    inner: Arc<std::sync::RwLock<ProviderHealthMap>>,
    cooldown_secs: u64,
}

impl ProviderHealthStore {
    pub fn new(cooldown_secs: u64) -> Self {
        Self {
            inner: Arc::new(std::sync::RwLock::new(HashMap::new())),
            cooldown_secs,
        }
    }

    /// Record a failure for `(name, account_ref)`: the provider is cooled
    /// down until `now + cooldown_secs`.
    pub fn record_failure(&self, name: &str, account_ref: Option<&str>, now: std::time::Instant) {
        self.record_failure_with_ttl(
            name,
            account_ref,
            now,
            std::time::Duration::from_secs(self.cooldown_secs),
        );
    }

    /// Record a failure for `(name, account_ref)` with an explicit TTL.
    /// The fixed-TTL `record_failure` delegates here with the configured
    /// default cooldown; quota-exhausted failures escalate via the
    /// two-strike rule (see `QuotaStrikeStore`).
    pub fn record_failure_with_ttl(
        &self,
        name: &str,
        account_ref: Option<&str>,
        now: std::time::Instant,
        ttl: std::time::Duration,
    ) {
        // Clamp hostile-but-valid magnitudes so `now + ttl` cannot overflow.
        let ttl = ttl.min(std::time::Duration::from_secs(u32::MAX as u64));
        let expiry = now + ttl;
        let key = (name.to_string(), account_ref.map(|s| s.to_string()));
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        // Max-preserving: a concurrent request that resolved its route before
        // an escalated quota cooldown landed must not weaken it with a short
        // default TTL. `clear_entry` (provider success) remains the only way
        // a cooldown ends early.
        match map.entry(key) {
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                if expiry > *slot.get() {
                    slot.insert(expiry);
                }
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(expiry);
            }
        }
    }

    /// Returns `true` if `(name, account_ref)` is healthy (no entry, or the
    /// cooldown has expired — `now >= expiry`). Returns `false` if the entry
    /// exists and `now < expiry` (still cooled down). Expired entries are
    /// removed lazily on read.
    pub fn is_healthy(
        &self,
        name: &str,
        account_ref: Option<&str>,
        now: std::time::Instant,
    ) -> bool {
        let key = (name.to_string(), account_ref.map(|s| s.to_string()));
        // Fast path: read-only check (covers the common "no entry" case).
        {
            let map = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if let Some(expiry) = map.get(&key).copied() {
                if now < expiry {
                    return false;
                }
                // Entry exists but expired — fall through to write-lock removal.
            } else {
                return true;
            }
        }
        // Slow path: take write lock only to remove the expired entry.
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(expiry) = map.get(&key).copied()
            && now >= expiry
        {
            map.remove(&key);
        }
        true
    }

    /// Remove any cooling entry for `(name, account_ref)` immediately.
    ///
    /// D-D follow-up heal: a successful upstream response is direct health
    /// evidence; leaving a failure-cooled entry hot after proof-of-life
    /// would false-starve subsequent image requests (the exact bug class
    /// this plan exists to kill). Clearing a non-existent entry is a no-op.
    pub fn clear_entry(&self, name: &str, account_ref: Option<&str>) {
        let key = (name.to_string(), account_ref.map(|s| s.to_string()));
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        map.remove(&key);
    }

    /// Remaining cooldown for `(name, account_ref)` without mutating state.
    /// `None` when healthy (no entry, or the cooldown already expired).
    /// Read-only on purpose: callers only report the remaining window for
    /// skip records; lazy removal stays owned by `is_healthy`.
    pub fn cooldown_remaining(
        &self,
        name: &str,
        account_ref: Option<&str>,
        now: std::time::Instant,
    ) -> Option<std::time::Duration> {
        let map = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let expiry = map.get(&(name.to_string(), account_ref.map(|s| s.to_string())))?;
        // Some(expiry - now) only while the cooldown is still active.
        expiry.checked_duration_since(now)
    }
}

/// Two-strike quota-strike memory for header-less quota-429 cooldown
/// escalation (§4.4 of the retry plan). A FIRST header-less quota strike
/// records only the default cooldown; a SECOND strike for the same
/// `(name, account_ref)` within the escalation window escalates to the
/// quota cooldown cap. In-memory only (same lifecycle as provider health:
/// restart clears). Entries persist until cleared on provider success or a
/// restart — only the escalation WINDOW is evaluated lazily at read time;
/// growth is bounded by the config-bounded provider count. Methods take
/// `now: Instant` so tests can drive synthetic timing.
#[derive(Clone, Debug)]
pub struct QuotaStrikeStore {
    inner: Arc<std::sync::RwLock<QuotaStrikeMap>>,
}

impl Default for QuotaStrikeStore {
    fn default() -> Self {
        Self::new()
    }
}

impl QuotaStrikeStore {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(std::sync::RwLock::new(HashMap::new())),
        }
    }

    /// Record a strike at `now` and return the cooldown TTL the caller must
    /// apply: `default_ttl_secs` for a first (or stale-window) strike,
    /// `escalated_ttl_secs` for a repeat inside `window`.
    pub fn record_strike(
        &self,
        name: &str,
        account_ref: Option<&str>,
        now: std::time::Instant,
        window: std::time::Duration,
        default_ttl_secs: u64,
        escalated_ttl_secs: u64,
    ) -> u64 {
        let key = (name.to_string(), account_ref.map(|s| s.to_string()));
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let previous = map.insert(key, now);
        match previous {
            Some(previous) if now.duration_since(previous) <= window => escalated_ttl_secs,
            _ => default_ttl_secs,
        }
    }

    /// Clear strike state for `(name, account_ref)` (wired beside
    /// `ProviderHealthStore::clear_entry` on upstream success — a healthy
    /// provider has no strike history). No-op when absent.
    pub fn clear(&self, name: &str, account_ref: Option<&str>) {
        let key = (name.to_string(), account_ref.map(|s| s.to_string()));
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        map.remove(&key);
    }

    /// Whether a quota strike exists for `(name, account_ref)` (i.e. the
    /// provider's most recent cooldown-relevant failure was a quota-429).
    /// Entries are only cleared by upstream success or restart, so an
    /// existing entry paired with an active health cooldown identifies a
    /// quota-origin cooldown for skip-record reporting.
    pub fn has_strike(&self, name: &str, account_ref: Option<&str>) -> bool {
        let map = self.inner.read().unwrap_or_else(|e| e.into_inner());
        map.contains_key(&(name.to_string(), account_ref.map(|s| s.to_string())))
    }
}

/// Rolling per-route engagement ledger for the D3 cooldown-bypass gate.
/// Bounds dead-route amplification to at most one bypass re-resolution per
/// `window_secs` per canonical route key: `try_engage` prunes expired
/// timestamps, checks capacity, and records the new engagement under ONE
/// write-lock acquisition (check+consume atomic), so concurrent handlers
/// cannot exceed the budget even under a simultaneous burst. The lock must
/// be dropped before any `.await`; methods never touch provider-health or
/// cache state.
#[derive(Clone, Debug)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct ImageBypassLedger {
    inner: Arc<std::sync::RwLock<HashMap<String, VecDeque<ImageBypassEngagement>>>>,
    next_id: Arc<std::sync::atomic::AtomicU64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ImageBypassEngagement {
    route_key: String,
    id: u64,
    engaged_at: std::time::Instant,
}

impl Default for ImageBypassLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl ImageBypassLedger {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(std::sync::RwLock::new(HashMap::new())),
            next_id: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        }
    }
    /// Atomically attempt to consume this window's single bypass slot for
    /// `route_key`. The returned token identifies only this engagement, so a
    /// zero-dispatch caller can refund it without deleting a later concurrent
    /// reservation.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn try_engage(
        &self,
        route_key: &str,
        now: std::time::Instant,
        window_secs: u64,
    ) -> Option<ImageBypassEngagement> {
        let window = std::time::Duration::from_secs(window_secs.max(1));
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let engagements = map.entry(route_key.to_string()).or_default();
        while engagements
            .front()
            .is_some_and(|earliest| now.duration_since(earliest.engaged_at) >= window)
        {
            engagements.pop_front();
        }
        if !engagements.is_empty() {
            return None;
        }
        let engagement = ImageBypassEngagement {
            route_key: route_key.to_string(),
            id: self
                .next_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            engaged_at: now,
        };
        engagements.push_back(engagement.clone());
        Some(engagement)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn refund(&self, engagement: &ImageBypassEngagement) -> bool {
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let Some(engagements) = map.get_mut(&engagement.route_key) else {
            return false;
        };
        let Some(index) = engagements
            .iter()
            .position(|candidate| candidate == engagement)
        else {
            return false;
        };
        engagements.remove(index);
        if engagements.is_empty() {
            map.remove(&engagement.route_key);
        }
        true
    }
}

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Clone, Debug)]
pub(crate) struct RouteIdentity {
    pub requested_model: String,
    pub canonical: Option<String>,
    pub route_key: String,
}
#[derive(Clone, Debug)]
pub(crate) struct MatchedRouteFacts {
    pub identity: RouteIdentity,
    #[allow(dead_code)]
    pub credential_generation: Arc<PreparedProviderCredentials>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BindingDiagnostic {
    pub name: String,
    pub priority: u32,
    pub model: String,
    pub account_ref: Option<String>,
}
impl From<&ProviderEntry> for BindingDiagnostic {
    fn from(entry: &ProviderEntry) -> Self {
        Self {
            name: entry.name.clone(),
            priority: entry.priority,
            model: entry.model.clone(),
            account_ref: entry.account_ref.clone(),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteUnavailableReason {
    EmptyConfiguredRoute,
    InvalidFirstBindingMetadata,
    FirstCredentialSourceUnavailable,
}
pub(crate) struct SingleBinding {
    facts: MatchedRouteFacts,
    entry: ProviderEntry,
    discovery: Option<mw_core::types::RouteProviderDiscoverySnapshot>,
}
impl SingleBinding {
    pub(crate) fn facts(&self) -> &MatchedRouteFacts {
        &self.facts
    }
    pub(crate) fn entry(&self) -> &ProviderEntry {
        &self.entry
    }
    pub(crate) fn discovery(&self) -> Option<&mw_core::types::RouteProviderDiscoverySnapshot> {
        self.discovery.as_ref()
    }
    pub(crate) fn into_parts(
        self,
    ) -> (
        MatchedRouteFacts,
        ProviderEntry,
        Option<mw_core::types::RouteProviderDiscoverySnapshot>,
    ) {
        (self.facts, self.entry, self.discovery)
    }
    #[cfg(test)]
    pub(crate) fn for_test(
        facts: MatchedRouteFacts,
        entry: ProviderEntry,
        discovery: Option<mw_core::types::RouteProviderDiscoverySnapshot>,
    ) -> Self {
        Self {
            facts,
            entry,
            discovery,
        }
    }
}
impl std::fmt::Debug for SingleBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleBinding")
            .field("facts", &self.facts)
            .field("binding", &BindingDiagnostic::from(&self.entry))
            .field("credentials", &"[REDACTED]")
            .field("discovery_present", &self.discovery.is_some())
            .finish()
    }
}
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub(crate) enum SingleRouteResolution {
    NoMatch,
    MatchedUnavailable {
        facts: MatchedRouteFacts,
        #[allow(dead_code)]
        binding: Option<BindingDiagnostic>,
        #[allow(dead_code)]
        reason: RouteUnavailableReason,
    },
    ScheduleExcluded {
        facts: MatchedRouteFacts,
        binding: BindingDiagnostic,
    },
    Admitted(SingleBinding),
}
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
enum SelectedRouteBinding {
    Empty,
    InvalidMetadata(BindingDiagnostic),
    Metadata(ProviderConfig),
}
#[derive(Clone)]
struct RouteMapping {
    identity: RouteIdentity,
    first: SelectedRouteBinding,
}
#[derive(Clone)]
pub struct ResolvedRoute {
    mapping: RouteMapping,
    resolved_at: i64,
    credential_generation: Arc<PreparedProviderCredentials>,
}
impl std::fmt::Debug for ResolvedRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedRoute")
            .field("identity", &self.mapping.identity)
            .field("metadata", &"[REDACTED]")
            .field("resolved_at", &self.resolved_at)
            .field("credential_generation", &self.credential_generation)
            .finish()
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct LocalProviderCredential {
    pub api_key: String,
    pub endpoint: String,
}
#[derive(Clone)]
pub struct ResolvedProvider {
    credential: LocalProviderCredential,
    resolved_at: i64,
    credential_generation: Arc<PreparedProviderCredentials>,
}
impl std::fmt::Debug for ResolvedProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedProvider")
            .field("credential", &"[REDACTED]")
            .field("resolved_at", &self.resolved_at)
            .field("credential_generation", &self.credential_generation)
            .finish()
    }
}
pub type RouteCache = Arc<RwLock<HashMap<String, ResolvedRoute>>>;
pub type ProviderCache = Arc<RwLock<HashMap<String, ResolvedProvider>>>;
pub type EffectiveModelAliases = Arc<std::sync::RwLock<BTreeMap<String, String>>>;
pub type CompiledSchedulesHandle = Arc<std::sync::RwLock<mw_core::config::CompiledSchedules>>;

pub(crate) fn glob_match(pattern: &str, name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if !pattern.contains('*') {
        return pattern == name;
    }

    let starts_with_star = pattern.starts_with('*');
    let ends_with_star = pattern.ends_with('*');
    let parts: Vec<&str> = pattern.split('*').filter(|part| !part.is_empty()).collect();

    if parts.is_empty() {
        return true;
    }

    let mut offset = 0;
    for (index, part) in parts.iter().enumerate() {
        if index == 0 && !starts_with_star {
            if !name[offset..].starts_with(part) {
                return false;
            }
            offset += part.len();
            continue;
        }

        let Some(found_at) = name[offset..].find(part) else {
            return false;
        };
        offset += found_at + part.len();
    }

    ends_with_star || name.ends_with(parts.last().expect("parts is non-empty"))
}

/// Refresh aliases, compiled schedules and both caches during publication.
///
/// The caller holds the active config write guard through this refresh.
/// A route reader holds the active config read guard across the prepared
/// credential capture and the derived routing reads.
pub async fn on_config_applied(
    applied: &ModelWardenConfig,
    route_cache: &RouteCache,
    provider_cache: &ProviderCache,
    aliases: &EffectiveModelAliases,
    compiled_schedules: &CompiledSchedulesHandle,
) {
    *aliases.write().unwrap_or_else(|error| error.into_inner()) = applied.effective_model_aliases();
    *compiled_schedules
        .write()
        .unwrap_or_else(|error| error.into_inner()) =
        mw_core::config::CompiledSchedules::from_config(applied);
    route_cache.write().await.clear();
    provider_cache.write().await.clear();
}

/// C5: the fresh persisted thinking profile for one binding, or `None` when
/// persistence is off, the endpoint has no host, or the fact is stale/absent.
pub(crate) fn persisted_thinking_profile(
    config: &ModelWardenConfig,
    provider: &ProviderConfig,
    provider_ref: &str,
    endpoint: &str,
    models_dev_provider: Option<&str>,
    model: &str,
) -> Option<mw_core::thinking::ThinkingProfile> {
    if !config.proxy.persist_discovered_facts
        || crate::dashboard_catalog::CatalogStore::subscription_owner_identity(
            &config.provider_security,
            provider,
        )
        .is_some()
    {
        return None;
    }
    let identity = mw_core::model_facts::BindingIdentity::for_endpoint(
        provider_ref,
        endpoint,
        models_dev_provider,
    )?;
    mw_core::model_facts::global_model_facts_store().profile_for(
        &identity,
        model,
        config.proxy.learned_thinking_max_age_days,
        mw_core::thinking_learned::now_secs(),
    )
}

/// C7: the wire plan for one binding, from the owner's precedence.
fn thinking_wire_for_binding(
    config: &ModelWardenConfig,
    provider: &ProviderConfig,
    discovered_limits: &std::collections::HashMap<String, mw_core::config::ModelLimitConfig>,
) -> Option<mw_core::thinking::ThinkingWire> {
    let model_key = provider.model.trim().to_ascii_lowercase();
    let catalog_levels = crate::thinking_profiles::catalog_levels_for_binding(config, provider);
    crate::thinking_wire::wire_for(
        provider.thinking.as_ref(),
        &provider.model,
        discovered_limits.get(&model_key),
        catalog_levels.as_deref(),
    )
}

/// C7: the reply allowance this binding allows, for sizing a thinking budget
/// when the client sends no `max_tokens`. Discovery first, then the persisted
/// C5 fact, then the models.dev catalog.
fn binding_output_limit(
    config: &ModelWardenConfig,
    provider: &ProviderConfig,
    provider_ref: &str,
    endpoint: &str,
    discovered_output: &std::collections::HashMap<String, u64>,
) -> Option<u64> {
    let model_key = provider.model.trim().to_ascii_lowercase();
    discovered_output
        .get(&model_key)
        .copied()
        .or_else(|| persisted_fact_output(config, provider_ref, endpoint, provider))
        .or_else(|| crate::thinking_profiles::catalog_output_for_binding(config, provider))
        .filter(|output| *output > 0)
}

/// The persisted C5 fact's `output`, when facts are enabled and fresh.
fn persisted_fact_output(
    config: &ModelWardenConfig,
    provider_ref: &str,
    endpoint: &str,
    provider: &ProviderConfig,
) -> Option<u64> {
    if !config.proxy.persist_discovered_facts
        || crate::dashboard_catalog::CatalogStore::subscription_owner_identity(
            &config.provider_security,
            provider,
        )
        .is_some()
    {
        return None;
    }
    let identity = mw_core::model_facts::BindingIdentity::for_endpoint(
        provider_ref,
        endpoint,
        provider.models_dev_provider.as_deref(),
    )?;
    mw_core::model_facts::global_model_facts_store()
        .fact_for(
            &identity,
            &provider.model,
            config.proxy.learned_thinking_max_age_days,
            mw_core::thinking_learned::now_secs(),
        )
        .and_then(|fact| fact.output)
}

fn resolve_provider_metadata_for_routing(
    config: &ModelWardenConfig,
    provider: &ProviderConfig,
) -> Result<ProviderConfig, String> {
    let referenced = config
        .provider_account_ref(provider)
        .and_then(|identity| config.provider_accounts.get(identity))
        .is_some_and(|account| account.uses_secret_references());
    if referenced || provider.api_key_ref.is_some() {
        config.resolve_provider_metadata(provider)
    } else {
        config.resolve_provider_config(provider)
    }
}

/// Resolve a route binding's local static credentials from the immutable
/// snapshot captured with its config. The result never reads a source and is
/// safe to retain for the lifetime of one admitted request.
pub(crate) fn resolve_provider_config_with_credentials(
    config: &ModelWardenConfig,
    credentials: &PreparedProviderCredentials,
    provider: &ProviderConfig,
) -> Result<ProviderConfig, String> {
    credentials.resolve_provider(config, provider)
}

fn resolve_local_provider_credentials(api_key: &str, endpoint: &str) -> LocalProviderCredential {
    LocalProviderCredential {
        api_key: api_key.to_string(),
        endpoint: endpoint.to_string(),
    }
}
fn diagnostic_for_config(
    config: &ModelWardenConfig,
    provider: &ProviderConfig,
) -> BindingDiagnostic {
    BindingDiagnostic {
        name: if provider.name.is_empty() {
            provider.provider_ref.clone().unwrap_or_default()
        } else {
            provider.name.clone()
        },
        priority: provider.priority,
        model: provider.model.clone(),
        account_ref: config.provider_account_ref(provider).map(str::to_owned),
    }
}
fn resolve_route_mapping(
    config: &ModelWardenConfig,
    aliases: &BTreeMap<String, String>,
    model: &str,
) -> Option<RouteMapping> {
    let (route_key, canonical, providers) = if let Some(providers) = config.route.get(model) {
        (model, Some(model.to_owned()), providers)
    } else if let Some(target) = aliases.get(model) {
        // A missing alias target is a miss; never fall through to a glob.
        (
            target.as_str(),
            Some(target.clone()),
            config.route.get(target)?,
        )
    } else {
        let (pattern, providers) = config
            .route
            .iter()
            .find(|(pattern, _)| glob_match(pattern, model))?;
        (pattern.as_str(), None, providers)
    };
    // Binding0 is selected before resolving metadata or consulting a cache.
    let first = match providers.first() {
        None => SelectedRouteBinding::Empty,
        Some(configured) => match resolve_provider_metadata_for_routing(config, configured) {
            Ok(provider) => SelectedRouteBinding::Metadata(provider),
            Err(error) => {
                tracing::error!(route = route_key, error, "invalid first provider reference");
                SelectedRouteBinding::InvalidMetadata(diagnostic_for_config(config, configured))
            }
        },
    };
    Some(RouteMapping {
        identity: RouteIdentity {
            requested_model: model.to_owned(),
            canonical,
            route_key: route_key.to_owned(),
        },
        first,
    })
}

pub(crate) async fn resolve_single_route(
    state: &crate::server::AppState,
    model: &str,
) -> SingleRouteResolution {
    let now = crate::response::current_unix_time();
    // This guard pins the effective config, prepared credentials and derived
    // routing state to the same publication.
    let config = state.config.read().await;
    let credential_generation = state.provider_credentials.snapshot();
    let route_ttl = config.cache.route_ttl_sec;
    let provider_ttl = config.cache.provider_ttl_sec;
    let aliases = state
        .effective_model_aliases
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    let mapping = if route_ttl > 0 {
        let mut cache = state.route_cache.write().await;
        if let Some(hit) = cache.get(model).filter(|hit| {
            Arc::ptr_eq(&hit.credential_generation, &credential_generation)
                && now.saturating_sub(hit.resolved_at) < route_ttl.min(i64::MAX as u64) as i64
        }) {
            hit.mapping.clone()
        } else {
            let Some(mapping) = resolve_route_mapping(&config, &aliases, model) else {
                return SingleRouteResolution::NoMatch;
            };
            cache.insert(
                model.to_owned(),
                ResolvedRoute {
                    mapping: mapping.clone(),
                    resolved_at: now,
                    credential_generation: credential_generation.clone(),
                },
            );
            mapping
        }
    } else {
        let Some(mapping) = resolve_route_mapping(&config, &aliases, model) else {
            return SingleRouteResolution::NoMatch;
        };
        mapping
    };
    let facts = MatchedRouteFacts {
        identity: mapping.identity,
        credential_generation: credential_generation.clone(),
    };
    let canonical = facts.identity.canonical.clone();
    let route_key = Some(facts.identity.route_key.clone());
    let configured = match mapping.first {
        SelectedRouteBinding::Empty => {
            return SingleRouteResolution::MatchedUnavailable {
                facts,
                binding: None,
                reason: RouteUnavailableReason::EmptyConfiguredRoute,
            };
        }
        SelectedRouteBinding::InvalidMetadata(binding) => {
            return SingleRouteResolution::MatchedUnavailable {
                facts,
                binding: Some(binding),
                reason: RouteUnavailableReason::InvalidFirstBindingMetadata,
            };
        }
        SelectedRouteBinding::Metadata(provider) => provider,
    };
    let configured = &configured;

    // 2. Resolve Provider configurations / credentials (uses same `now` as route)
    // Discovery-derived thinking profiles, precomputed into owned values so
    // no store lock is held across the awaits below. Keys are lowercased to
    // match the known-table's case-insensitive model matching.
    let discovered_thinking_profiles: std::collections::HashMap<
        String,
        mw_core::thinking::ThinkingProfile,
    > = state
        .model_discovered_limits
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .iter()
        .filter_map(|(model, limit)| {
            crate::thinking_profiles::profile_from_discovered_limit(limit)
                .map(|profile| (model.to_ascii_lowercase(), profile))
        })
        .collect();
    // Discovered per-binding context windows (context gate input): the
    // LOW-priority layer — a configured `context_window` on the model always
    // wins. Keys lowercased to match the thinking-profile map convention.
    let discovered_context: std::collections::HashMap<String, u64> = state
        .model_discovered_limits
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .iter()
        .filter(|(_, limit)| limit.context > 0)
        .map(|(model, limit)| (model.to_ascii_lowercase(), limit.context))
        .collect();
    // C7: the provider's own report (variants, reasoning flag, output limit)
    // and the binding's known output limit, precomputed like the profiles.
    let (discovered_limits, discovered_output): (
        std::collections::HashMap<String, mw_core::config::ModelLimitConfig>,
        std::collections::HashMap<String, u64>,
    ) = {
        let store = state
            .model_discovered_limits
            .read()
            .unwrap_or_else(|error| error.into_inner());
        (
            store
                .iter()
                .map(|(model, limit)| (model.to_ascii_lowercase(), limit.clone()))
                .collect(),
            store
                .iter()
                .filter(|(_, limit)| limit.output > 0)
                .map(|(model, limit)| (model.to_ascii_lowercase(), limit.output))
                .collect(),
        )
    };
    // Read through DiscoveryState's authority boundary. A raw snapshot can
    // outlive an OAuth credential generation until the next poll; `current`
    // suppresses that stale evidence and returns only rows valid for this
    // exact config and prepared-credential generation.
    let mut route_discovery = state
        .discovery
        .current(&config, &state.provider_credentials);
    let selected_snapshot = route_key
        .as_deref()
        .and_then(|key| route_discovery.snapshots.remove(key));

    let account_ref = config.provider_account_ref(configured).map(str::to_owned);
    let (p, local_credentials_ready) =
        match resolve_provider_config_with_credentials(&config, &credential_generation, configured)
        {
            Ok(provider) => (provider, true),
            Err(_) => {
                // Route mappings deliberately retain valid metadata for an
                // unavailable reference-backed account. It fails closed below
                // without falling through as no-auth.
                (configured.clone(), false)
            }
        };
    let (api_key, endpoint) = if p.auth.is_some()
        || p.auth_style
            .as_ref()
            .is_some_and(|style| matches!(style, mw_core::config::ProviderAuthStyle::None))
    {
        (p.api_key.clone(), p.endpoint.clone())
    } else if provider_ttl > 0 {
        let mut cache = state.provider_cache.write().await;
        let cache_key = format!("{}:{:?}:{:?}", p.name, p.format, account_ref);
        // Compare the admitted generation and current local values on
        // every hit. This performs no secret-source or network I/O.
        let current = resolve_local_provider_credentials(&p.api_key, &p.endpoint);
        if let Some(entry) = cache.get(&cache_key) {
            if Arc::ptr_eq(&entry.credential_generation, &credential_generation)
                && entry.credential == current
                && now.saturating_sub(entry.resolved_at) < provider_ttl.min(i64::MAX as u64) as i64
            {
                (
                    entry.credential.api_key.clone(),
                    entry.credential.endpoint.clone(),
                )
            } else {
                cache.insert(
                    cache_key.clone(),
                    ResolvedProvider {
                        credential: current.clone(),
                        resolved_at: now,
                        credential_generation: credential_generation.clone(),
                    },
                );
                (current.api_key, current.endpoint)
            }
        } else {
            cache.insert(
                cache_key.clone(),
                ResolvedProvider {
                    credential: current.clone(),
                    resolved_at: now,
                    credential_generation: credential_generation.clone(),
                },
            );
            (current.api_key, current.endpoint)
        }
    } else {
        let credential = resolve_local_provider_credentials(&p.api_key, &p.endpoint);
        (credential.api_key, credential.endpoint)
    };

    if !local_credentials_ready {
        tracing::warn!(
            provider = %p.name,
            account_ref = account_ref.as_deref().unwrap_or(""),
            "provider credential source is unavailable"
        );
        return SingleRouteResolution::MatchedUnavailable {
            facts,
            binding: Some(diagnostic_for_config(&config, configured)),
            reason: RouteUnavailableReason::FirstCredentialSourceUnavailable,
        };
    }

    let independent_catalog = HashMap::new();
    let catalog_metadata = state.dashboard_catalogs.binding_metadata(
        &config.provider_security,
        &p,
        &independent_catalog,
    );
    let catalog_limit = catalog_metadata.owner_limit_for(&p).cloned();
    let provider_ref = configured
        .provider_ref
        .as_deref()
        .unwrap_or(configured.name.as_str());
    let discovery = selected_snapshot
        .as_ref()
        .map(|snapshot| snapshot.authorized(&catalog_metadata))
        .filter(|snapshot| {
            snapshot.row().binding_index == 0
                && snapshot.row().provider_ref == provider_ref
                && snapshot.row().priority == configured.priority
        });
    let binding_snapshot = discovery.as_ref();
    let catalog_thinking = catalog_limit
        .as_ref()
        .and_then(crate::thinking_profiles::profile_from_discovered_limit);
    // Transport identity is independent from permission to synthesize limits.
    let chatgpt_subscription =
        crate::dashboard_catalog::is_trusted_chatgpt_provider(&config.provider_security, &p);
    let chatgpt_fallback_allowed = catalog_metadata.allows_synthetic_for_provider(&p);
    let binding_context = binding_snapshot.and_then(|snapshot| snapshot.context());
    // The admitted local account owns the primary and ordered key pool.
    let api_keys = p.api_keys.clone();
    // C5: when live discovery has no profile for this model, a fresh
    // provider fact for THIS binding fills the gap below the live report
    // (and below the authenticated catalog) but above the built-in seed.
    let live_thinking = discovered_thinking_profiles
        .get(p.model.trim().to_ascii_lowercase().as_str())
        .cloned();
    let persisted_thinking = if live_thinking.is_none() {
        persisted_thinking_profile(
            &config,
            &p,
            provider_ref,
            &endpoint,
            configured.models_dev_provider.as_deref(),
            &p.model,
        )
    } else {
        None
    };
    // C7: resolve the wire plan and the reply allowance before `endpoint`
    // moves into the entry below. The profile itself comes from C8's one
    // chain (`client_binding_thinking`, which now also carries the built-in
    // kinds table as `ThinkingSource::Kinds`).
    let thinking_wire = thinking_wire_for_binding(&config, &p, &discovered_limits);
    // The binding's own Known discovery snapshot is the first source of its
    // output limit, as it is of its context window above. The
    // `discovered_output` map comes from `model_discovered_limits`, which
    // production keeps empty (see `server::reset_discovery_stores`), so without
    // this the clamp never saw a live provider's limit: route `mini` fell over
    // to Haiku with pi's max_tokens 384000 and Anthropic refused it
    // (2026-10-31, live on 3758 after b0b10460).
    let snapshot_output = binding_snapshot.and_then(|snapshot| snapshot.output());
    let output_limit = snapshot_output
        .or_else(|| binding_output_limit(&config, &p, provider_ref, &endpoint, &discovered_output));
    let mut entry = ProviderEntry {
        name: p.name.clone(),
        endpoint,
        api_key,
        api_keys,
        context_window: p.context_window,
        context_window_source: p
            .context_window
            .map(|_| mw_core::types::ContextWindowSource::Configured),
        transport_inferred: p.transport_inferred,
        auth: p.auth.clone(),
        auth_style: p.auth_style.clone(),
        format: p.format.clone(),
        priority: p.priority,
        model: p.model.clone(),
        chatgpt_subscription,
        account_ref,
        time_schedule: p.time_schedule.clone(),
        // Disabled proxy = byte-transparent forwarding: no profile and a
        // transparent_forward flag suppressing strip-retry downstream.
        thinking_profile: if config.enabled {
            // Client traffic: the models.dev catalog is a ranked source
            // (S6): it outranks the curated seed and the inferred levels,
            // and every provider-sourced level outranks it. This is the
            // same helper the Routing snapshot uses, so the displayed
            // source cannot drift from the request path.
            crate::thinking_profiles::client_binding_thinking(
                p.thinking.as_ref(),
                &p.model,
                chatgpt_fallback_allowed,
                catalog_thinking.as_ref(),
                live_thinking.as_ref(),
                persisted_thinking.as_ref(),
                config.proxy.learned_thinking_max_age_days,
                config.proxy.catalog_over_guess,
                || crate::thinking_profiles::catalog_profile_for_binding(&config, &p),
            )
            .map(|resolved| resolved.profile)
        } else {
            None
        },
        thinking_rounding: config.proxy.rounding_policy(),
        // How this model's wire takes a level (C7): operator → provider
        // report → catalog → built-in table; `None` = no opinion.
        thinking_wire,
        output_limit,
        native_thinking_budgets: config.proxy.native_thinking_budgets,
        transparent_forward: !config.enabled,
    };
    // Configured > discovered priority chain: only fill
    // the gap when the operator did not declare a window.
    if entry.context_window.is_none()
        && let Some((discovered, source)) = catalog_limit
            .as_ref()
            .map(|limit| limit.context)
            .filter(|context| *context > 0)
            .map(|context| (context, mw_core::types::ContextWindowSource::Catalog))
            .or_else(|| {
                binding_context.map(|(context, origin)| {
                    let source = match origin {
                        crate::model_discovery::PrivateContextOrigin::Declaration => {
                            mw_core::types::ContextWindowSource::Configured
                        }
                        crate::model_discovery::PrivateContextOrigin::LiveProbe => {
                            mw_core::types::ContextWindowSource::AuthenticatedBinding
                        }
                        crate::model_discovery::PrivateContextOrigin::PersistedFact => {
                            mw_core::types::ContextWindowSource::ModelDiscovery
                        }
                        crate::model_discovery::PrivateContextOrigin::SyntheticSubscription => {
                            mw_core::types::ContextWindowSource::TrustedChatgptFallback
                        }
                    };
                    (context, source)
                })
            })
            // A trusted ChatGPT subscription remains routeable while its
            // private catalog is unavailable. Bound it conservatively so
            // request admission and Codex compaction cannot run past an
            // unknown provider limit. Revoked or denied owners fail
            // closed, and another provider must not leak stale evidence.
            .or_else(|| {
                chatgpt_fallback_allowed
                    .then_some(crate::model_discovery::CHATGPT_UNDISCOVERED_CONTEXT_WINDOW)
                    .map(|context| {
                        (
                            context,
                            mw_core::types::ContextWindowSource::TrustedChatgptFallback,
                        )
                    })
            })
            .or_else(|| {
                if binding_snapshot.is_none() {
                    discovered_context
                        .get(p.model.trim().to_ascii_lowercase().as_str())
                        .copied()
                        .map(|context| {
                            (context, mw_core::types::ContextWindowSource::ModelDiscovery)
                        })
                } else {
                    None
                }
            })
            // S11: the models.dev catalog is the LAST source for a context
            // window, and only when no provider report exists. The
            // operator's switch decides whether the community catalog may
            // gate a real request at all.
            .or_else(|| {
                if !config.proxy.models_dev_context_gate {
                    return None;
                }
                let catalog = mw_core::models_dev::global_models_dev_catalog()
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                mw_core::models_dev::context_window_for(&catalog, &p)
                    .map(|context| (context, mw_core::types::ContextWindowSource::ModelsDev))
            })
    {
        entry.context_window = Some(discovered);
        entry.context_window_source = Some(source);
    }
    let schedules = state
        .compiled_schedules
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    let now_local = chrono::Utc::now().with_timezone(&schedules.timezone);
    if mw_core::config::evaluate_single(&entry, &schedules, canonical.as_deref(), model, now_local)
        == mw_core::config::ScheduleDecision::Excluded
    {
        return SingleRouteResolution::ScheduleExcluded {
            facts,
            binding: BindingDiagnostic::from(&entry),
        };
    }
    // The sole admitted entry is the last resort even while cooled. Health
    // and quota state remain evidence for this binding's own retry lifecycle.
    SingleRouteResolution::Admitted(SingleBinding {
        facts,
        entry,
        discovery: discovery.map(crate::model_discovery::AuthorizedBindingSnapshot::into_row),
    })
}

#[cfg(test)]
mod tests {
    use mw_core::config::ModelWardenConfig;
    use mw_core::types::{ProviderAuthConfig, ProviderFormat};
    use std::collections::BTreeMap;
    use std::time::Duration;

    use super::*;

    #[test]
    fn single_binding_debug_hides_credentials_and_discovery_payload() {
        let entry = ProviderEntry {
            name: "safe-provider-name".into(),
            model: "safe-model-name".into(),
            priority: 7,
            account_ref: Some("safe-account-label".into()),
            endpoint: "https://endpoint-debug-sentinel.example.test/private".into(),
            api_key: "primary-key-debug-sentinel".into(),
            api_keys: vec![
                "pool-key-one-debug-sentinel".into(),
                "pool-key-two-debug-sentinel".into(),
            ],
            auth: Some(ProviderAuthConfig::OpenAiOAuth {
                credential_ref: "oauth-ref-debug-sentinel".into(),
            }),
            ..ProviderEntry::default()
        };
        let facts = MatchedRouteFacts {
            identity: RouteIdentity {
                requested_model: "safe-requested-model".into(),
                canonical: Some("safe-route".into()),
                route_key: "safe-route".into(),
            },
            credential_generation: Arc::new(PreparedProviderCredentials::locked()),
        };
        let snapshot = mw_core::types::RouteProviderDiscoverySnapshot {
            route_key: "discovery-route-debug-sentinel".into(),
            binding_index: 0,
            provider_ref: "discovery-provider-debug-sentinel".into(),
            priority: 7,
            observation_status: mw_core::types::DiscoveryObservationStatus::Known,
            numeric_limits: HashMap::from([("numeric-key-debug-sentinel".into(), 16_384)]),
            capabilities: Some(serde_json::json!({
                "image": true,
                "codex": {"description": "capability-text-debug-sentinel"},
                "arbitrary": "untrusted-capability-debug-sentinel"
            })),
        };
        let binding = SingleBinding::for_test(facts, entry, Some(snapshot));
        for rendered in [format!("{binding:?}"), format!("{binding:#?}")] {
            assert!(rendered.contains("safe-provider-name"));
            assert!(rendered.contains("safe-model-name"));
            assert!(rendered.contains("[REDACTED]"));
            assert!(rendered.contains("discovery_present: true"));
            for secret in [
                "endpoint-debug-sentinel",
                "primary-key-debug-sentinel",
                "pool-key-one-debug-sentinel",
                "pool-key-two-debug-sentinel",
                "oauth-ref-debug-sentinel",
                "discovery-route-debug-sentinel",
                "discovery-provider-debug-sentinel",
                "numeric-key-debug-sentinel",
                "capability-text-debug-sentinel",
                "untrusted-capability-debug-sentinel",
            ] {
                assert!(
                    !rendered.contains(secret),
                    "SingleBinding Debug exposed {secret}"
                );
            }
        }
        let (facts, entry, _) = binding.into_parts();
        let without_discovery = SingleBinding::for_test(facts, entry, None);
        assert!(format!("{without_discovery:?}").contains("discovery_present: false"));
    }

    fn admitted(result: SingleRouteResolution) -> SingleBinding {
        match result {
            SingleRouteResolution::Admitted(binding) => binding,
            other => panic!("expected admitted scalar binding: {other:?}"),
        }
    }
    async fn resolve_test_binding(state: &crate::server::AppState, model: &str) -> SingleBinding {
        admitted(resolve_single_route(state, model).await)
    }
    async fn resolve_test_entry(state: &crate::server::AppState, model: &str) -> ProviderEntry {
        resolve_test_binding(state, model).await.entry
    }
    async fn raw_state(config: ModelWardenConfig) -> crate::server::AppState {
        let state = crate::server::test_state(config.clone());
        // Bypass ordinary Free projection only inside the test so the
        // resolver itself must prove that index1 is never considered.
        *state.config.write().await = config;
        state
    }
    async fn configured_entry(config: &ModelWardenConfig, model: &str) -> ProviderEntry {
        let state = raw_state(config.clone()).await;
        resolve_test_entry(&state, model).await
    }
    fn selected_metadata(mapping: &RouteMapping) -> &ProviderConfig {
        match &mapping.first {
            SelectedRouteBinding::Metadata(provider) => provider,
            _ => panic!("expected first metadata"),
        }
    }
    #[tokio::test]
    async fn empty_and_invalid_first_bindings_are_matched_unavailable_on_cold_and_warm_paths() {
        for (bindings, expected) in [
            (
                serde_json::json!([]),
                RouteUnavailableReason::EmptyConfiguredRoute,
            ),
            (
                serde_json::json!([{"provider_ref":"missing","priority":9},{"name":"second","endpoint":"https://second.example.test","api_key":"k","priority":0}]),
                RouteUnavailableReason::InvalidFirstBindingMetadata,
            ),
        ] {
            let mut config = pool_config();
            config
                .route
                .insert("probe".into(), serde_json::from_value(bindings).unwrap());
            config.cache.route_ttl_sec = 60;
            let state = raw_state(config).await;
            for _ in 0..2 {
                match resolve_single_route(&state, "probe").await {
                    SingleRouteResolution::MatchedUnavailable { facts, reason, .. } => {
                        assert_eq!(facts.identity.route_key, "probe");
                        assert_eq!(reason, expected);
                    }
                    other => panic!("matched first failure was changed: {other:?}"),
                }
            }
        }
    }

    #[test]
    fn health_ttl_write_is_max_preserving_and_overflow_clamped() {
        let store = ProviderHealthStore::new(30);
        let now = std::time::Instant::now();
        // Escalated quota cooldown lands first.
        store.record_failure_with_ttl("p", None, now, std::time::Duration::from_secs(600));
        // A concurrent transient failure must NOT weaken it to 30 s.
        store.record_failure_with_ttl(
            "p",
            None,
            now + std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(30),
        );
        assert!(
            !store.is_healthy("p", None, now + std::time::Duration::from_secs(35)),
            "max-preserve: the 600s cooldown must survive a later 30s write"
        );
        assert!(store.is_healthy("p", None, now + std::time::Duration::from_secs(601)));
        // Hostile TTL magnitude is clamped — no `Instant +` overflow panic.
        store.record_failure_with_ttl("q", None, now, std::time::Duration::from_secs(u64::MAX));
        assert!(!store.is_healthy("q", None, now));
    }

    #[test]
    fn quota_strike_two_strike_escalation_math() {
        let store = QuotaStrikeStore::new();
        let window = Duration::from_secs(300);
        let t0 = std::time::Instant::now();
        // First strike: default cooldown, not the cap.
        assert_eq!(store.record_strike("p", None, t0, window, 30, 600), 30);
        // Second strike inside the window: escalated to the cap.
        assert_eq!(
            store.record_strike("p", None, t0 + Duration::from_secs(10), window, 30, 600),
            600
        );
        // Strike older than the window: back to the default.
        assert_eq!(
            store.record_strike("p", None, t0 + Duration::from_secs(400), window, 30, 600),
            30
        );
        // Distinct account keys strike independently.
        assert_eq!(store.record_strike("p", Some("a"), t0, window, 30, 600), 30);
        assert_eq!(
            store.record_strike("p", Some("a"), t0 + Duration::from_secs(1), window, 30, 600),
            600
        );
        assert_eq!(store.record_strike("p", Some("b"), t0, window, 30, 600), 30);
        // Success clears strike state: the next strike is a first strike.
        store.clear("p", None);
        assert_eq!(store.record_strike("p", None, t0, window, 30, 600), 30);
    }

    fn config_from_json(route: serde_json::Value) -> ModelWardenConfig {
        config_from_json_with_aliases(route, serde_json::Value::Null)
    }

    fn config_from_json_with_aliases(
        route: serde_json::Value,
        model_aliases: serde_json::Value,
    ) -> ModelWardenConfig {
        let mut value = serde_json::json!({
            "version": "test",
            "route": route,
            "judge": {
                "provider_chain": [{
                    "model": "judge-model",
                    "endpoint": "http://judge.local",
                    "api_key": "judge-key"
                }]
            },
            "audit": {
                "log_dir": "/tmp/modelwarden-proxy-route-test"
            }
        });
        if !model_aliases.is_null() {
            value["model_aliases"] = model_aliases;
        }
        serde_json::from_value(value).expect("test config should deserialize")
    }

    #[test]
    fn glob_match_supports_exact_and_wildcards() {
        assert!(glob_match("claude-sonnet-4", "claude-sonnet-4"));
        assert!(!glob_match("claude-sonnet-4", "claude-sonnet-5"));
        assert!(glob_match("claude-*", "claude-sonnet-4"));
        assert!(glob_match("*sonnet*", "claude-sonnet-4"));
        assert!(glob_match("*", "anything-really"));
        assert!(!glob_match("claude-*", "gpt-4o"));
    }

    #[tokio::test]
    async fn resolve_route_prefers_exact_and_configured_first_before_priority() {
        let config = config_from_json(serde_json::json!({
            "claude-*": [{
                "name": "wildcard-provider",
                "endpoint": "http://wildcard.local",
                "api_key": "wildcard-key",
                "format": "anthropic",
                "priority": 1
            }],
            "claude-sonnet-4": [
                {
                    "name": "exact-secondary",
                    "endpoint": "http://secondary.local",
                    "api_key": "secondary-key",
                    "format": "openai",
                    "priority": 20
                },
                {
                    "name": "exact-primary",
                    "endpoint": "http://primary.local",
                    "api_key": "primary-key",
                    "format": "anthropic",
                    "priority": 5
                }
            ]
        }));

        let providers = configured_entry(&config, "claude-sonnet-4").await;

        assert_eq!(providers.name, "exact-secondary");
        assert_eq!(providers.priority, 20);
        assert_eq!(providers.format, ProviderFormat::OpenAI);
    }

    #[tokio::test]
    async fn resolve_route_uses_wildcard_when_no_exact_match() {
        let config = config_from_json(serde_json::json!({
            "gpt-*": [
                {
                    "name": "slow-openai",
                    "endpoint": "http://slow.local",
                    "api_key": "slow-key",
                    "format": "openai",
                    "priority": 30
                },
                {
                    "name": "fast-openai",
                    "endpoint": "http://fast.local",
                    "api_key": "fast-key",
                    "format": "openai",
                    "priority": 1
                }
            ]
        }));

        let providers = configured_entry(&config, "gpt-4o-mini").await;

        assert_eq!(providers.name, "slow-openai");
        assert_eq!(providers.priority, 30);
    }

    #[test]
    fn resolve_route_returns_none_when_model_does_not_match_any_pattern() {
        let config = config_from_json(serde_json::json!({
            "claude-*": [{
                "name": "anthropic",
                "endpoint": "http://anthropic.local",
                "api_key": "anthropic-key",
                "format": "anthropic",
                "priority": 1
            }]
        }));

        assert!(resolve_route_mapping(&config, &BTreeMap::new(), "gpt-4o").is_none());
    }

    #[test]
    fn resolve_route_mapping_alias_resolves_to_target_providers() {
        let config = config_from_json_with_aliases(
            serde_json::json!({
                "surveyor": [{
                    "name": "surveyor-provider",
                    "endpoint": "http://surveyor.local",
                    "api_key": "surveyor-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            serde_json::json!({"explore": "surveyor"}),
        );
        let aliases = config.effective_model_aliases();

        // Alias resolves to the target route's providers.
        let via_alias =
            resolve_route_mapping(&config, &aliases, "explore").expect("alias should resolve");
        assert_eq!(selected_metadata(&via_alias).name, "surveyor-provider");
        assert_eq!(via_alias.identity.canonical.as_deref(), Some("surveyor"));

        // Exact target key resolution is unchanged; canonical is identity.
        let direct =
            resolve_route_mapping(&config, &aliases, "surveyor").expect("exact should resolve");
        assert_eq!(direct.identity.canonical.as_deref(), Some("surveyor"));
        let direct_provider = selected_metadata(&direct);
        let alias_provider = selected_metadata(&via_alias);
        assert_eq!(direct_provider.name, alias_provider.name);
        assert_eq!(direct_provider.endpoint, alias_provider.endpoint);
        assert_eq!(direct_provider.api_key, alias_provider.api_key);
        assert_eq!(direct_provider.format, alias_provider.format);
        assert_eq!(direct_provider.priority, alias_provider.priority);
    }

    #[test]
    fn resolve_route_mapping_alias_beats_glob_precedence() {
        let config = config_from_json_with_aliases(
            serde_json::json!({
                "*lore": [{
                    "name": "glob-provider",
                    "endpoint": "http://glob.local",
                    "api_key": "glob-key",
                    "format": "openai",
                    "priority": 1
                }],
                "surveyor": [{
                    "name": "exact-provider",
                    "endpoint": "http://exact.local",
                    "api_key": "exact-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            serde_json::json!({"explore": "surveyor"}),
        );
        let aliases = config.effective_model_aliases();

        // "explore" also matches the "*lore" glob, but the alias wins.
        let resolved =
            resolve_route_mapping(&config, &aliases, "explore").expect("alias should resolve");
        assert_eq!(selected_metadata(&resolved).name, "exact-provider");
        assert_eq!(resolved.identity.canonical.as_deref(), Some("surveyor"));
    }

    #[test]
    fn resolve_route_mapping_glob_only_match_still_works_for_non_alias_names() {
        let config = config_from_json_with_aliases(
            serde_json::json!({
                "gpt-*": [{
                    "name": "wildcard-provider",
                    "endpoint": "http://wildcard.local",
                    "api_key": "wildcard-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            serde_json::json!({"explore": "surveyor-missing"}),
        );
        // Sanitizer drops the dangling alias; glob path unaffected for other names.
        let aliases = config.effective_model_aliases();
        assert!(aliases.is_empty());

        let resolved = resolve_route_mapping(&config, &aliases, "gpt-4o")
            .expect("glob-only match should still resolve");
        assert_eq!(selected_metadata(&resolved).name, "wildcard-provider");
        // Glob matches carry no canonical key; raw requested name is kept.
        assert!(resolved.identity.canonical.is_none());
    }

    #[test]
    fn resolve_route_mapping_dangling_alias_target_returns_none() {
        let config = config_from_json_with_aliases(
            serde_json::json!({
                "*lore": [{
                    "name": "glob-provider",
                    "endpoint": "http://glob.local",
                    "api_key": "glob-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            serde_json::json!({"explore": "removed-target"}),
        );
        // Hand-built alias map bypassing the sanitizer: the alias exists but
        // its target route is gone. Resolution must yield None (no glob
        // fallthrough) rather than silently routing elsewhere.
        let mut aliases = BTreeMap::new();
        aliases.insert("explore".to_string(), "removed-target".to_string());

        assert!(resolve_route_mapping(&config, &aliases, "explore").is_none());
    }

    #[test]
    fn resolve_route_mapping_exact_key_returns_identity_canonical() {
        let config = config_from_json(serde_json::json!({
            "surveyor": [{
                "name": "surveyor-provider",
                "endpoint": "http://surveyor.local",
                "api_key": "surveyor-key",
                "format": "openai",
                "priority": 1
            }]
        }));
        let aliases = BTreeMap::new();

        let resolved =
            resolve_route_mapping(&config, &aliases, "surveyor").expect("exact should resolve");
        assert_eq!(selected_metadata(&resolved).name, "surveyor-provider");
        // Exact-key match: canonical is the requested name itself.
        assert_eq!(resolved.identity.canonical.as_deref(), Some("surveyor"));
    }

    #[tokio::test]
    async fn resolve_route_cached_canonical_survives_cache_hit() {
        let mut config = config_from_json_with_aliases(
            serde_json::json!({
                "surveyor": [{
                    "name": "surveyor-provider",
                    "endpoint": "http://surveyor.local",
                    "api_key": "surveyor-key",
                    "format": "openai",
                    "priority": 1
                }]
            }),
            serde_json::json!({"explore": "surveyor"}),
        );
        config.cache.route_ttl_sec = 60;
        config.cache.provider_ttl_sec = 60;
        let state = crate::server::test_state(config);

        // First request: cache miss populates canonical on insertion.
        let first = resolve_test_entry(&state, "explore").await;
        assert_eq!(first.name, "surveyor-provider");

        // Mutate config so a re-resolution would fail (route gone): proves
        // the second request is served from cache without re-resolution.
        state.config.write().await.route.clear();

        let second = resolve_test_entry(&state, "explore").await;
        assert_eq!(second.name, "surveyor-provider");

        // Canonical captured at insertion survives the hit path untouched.
        let cached = state.route_cache.read().await;
        let entry = cached.get("explore").expect("cache entry exists");
        assert_eq!(
            entry.mapping.identity.canonical.as_deref(),
            Some("surveyor")
        );
    }

    #[tokio::test]
    async fn explicit_auth_style_survives_inventory_resolution_and_cache_hits() {
        use mw_core::config::ProviderAuthStyle;
        let mut config = config_from_json(serde_json::json!({
            "custom-auth": [{"provider_ref":"custom-model", "priority":1}]
        }));
        config.provider_accounts = serde_json::from_value(serde_json::json!({
            "custom-account": {"api_key":"fixture-key", "transports": {
                "custom-transport": {"endpoint":"http://provider.local/v1", "format":"openai", "auth_style":"x_api_key"}
            }}
        })).unwrap();
        config.provider_models = serde_json::from_value(serde_json::json!({
            "custom-model": {"account_ref":"custom-account", "transport_ref":"custom-transport", "model":"upstream"}
        })).unwrap();
        config.cache.route_ttl_sec = 60;
        config.cache.provider_ttl_sec = 60;
        assert_eq!(
            configured_entry(&config, "custom-auth").await.auth_style,
            Some(ProviderAuthStyle::XApiKey)
        );
        let state = crate::server::test_state(config);
        let cold = resolve_test_entry(&state, "custom-auth").await;
        assert_eq!(cold.auth_style, Some(ProviderAuthStyle::XApiKey));
        let cached_at = crate::response::current_unix_time() - 1;
        state
            .route_cache
            .write()
            .await
            .get_mut("custom-auth")
            .unwrap()
            .resolved_at = cached_at;
        let warm = resolve_test_entry(&state, "custom-auth").await;
        assert_eq!(warm.auth_style, Some(ProviderAuthStyle::XApiKey));
        assert_eq!(
            state.route_cache.read().await["custom-auth"].resolved_at,
            cached_at
        );
        // Cached routing metadata never revives deleted credential authority.
        // Deliberately skip the ordinary publication/cache-clear hook here to
        // prove the per-request credential check also rejects a missing owner.
        state.config.write().await.provider_accounts.clear();
        assert!(matches!(
            resolve_single_route(&state, "custom-auth").await,
            SingleRouteResolution::MatchedUnavailable { .. }
        ));
    }

    #[tokio::test]
    async fn resolve_route_cached_glob_match_stores_no_canonical() {
        let mut config = config_from_json(serde_json::json!({
            "gpt-*": [{
                "name": "wildcard-provider",
                "endpoint": "http://wildcard.local",
                "api_key": "wildcard-key",
                "format": "openai",
                "priority": 1
            }]
        }));
        config.cache.route_ttl_sec = 60;
        config.cache.provider_ttl_sec = 60;
        let state = crate::server::test_state(config);

        assert!(matches!(
            resolve_single_route(&state, "gpt-4o").await,
            SingleRouteResolution::Admitted(_)
        ));
        let cached = state.route_cache.read().await;
        let entry = cached.get("gpt-4o").expect("cache entry exists");
        assert!(entry.mapping.identity.canonical.is_none());
    }

    fn pool_config() -> ModelWardenConfig {
        let mut value = serde_json::json!({
            "version": "pool-test",
            "route": {"gpt-4o": [{"provider_ref": "m1", "priority": 1}]},
            "provider_accounts": {
                "acct": {
                    "api_key": "sk-primary",
                    "api_keys": ["sk-b", "sk-c"],
                    "transports": {"chat": {"endpoint": "http://upstream.local", "format": "openai"}}
                }
            },
            "provider_models": {
                "m1": {
                    "account_ref": "acct",
                    "transport_ref": "chat",
                    "model": "gpt-4o",
                    "context_window": 262144
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://j.local", "api_key": "jk"}]},
            "audit": {"log_dir": "/tmp/modelwarden-pool-test"}
        });
        if let Some(config) = value.as_object_mut() {
            config.insert(
                "cache".to_string(),
                serde_json::json!({"route_ttl_sec": 0, "provider_ttl_sec": 0}),
            );
        }
        serde_json::from_value(value).expect("pool test config should deserialize")
    }

    fn protected_pool_config(
        primary: Option<std::path::PathBuf>,
        additional: Vec<std::path::PathBuf>,
    ) -> ModelWardenConfig {
        use mw_core::credentials::SecretReference;

        let mut config = pool_config();
        let account = config.provider_accounts.get_mut("acct").unwrap();
        account.api_key.clear();
        account.api_keys.clear();
        account.api_key_ref = primary.map(|path| SecretReference::File { path });
        account.api_key_refs = additional
            .into_iter()
            .map(|path| SecretReference::File { path })
            .collect();
        config.cache.route_ttl_sec = 3_600;
        config.cache.provider_ttl_sec = 3_600;
        config
    }

    #[tokio::test]
    async fn protected_provider_rotation_invalidates_route_and_provider_caches_by_generation() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let key_path = directory.path().join("provider-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, b"source-key-a").unwrap();
        let config = protected_pool_config(Some(key_path.clone()), Vec::new());
        let state = crate::server::test_state(config);

        let first = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(first.api_key, "source-key-a");
        let first_generation = state.provider_credentials.snapshot();

        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, b"source-key-b").unwrap();
        let replacement = {
            let config = state.config.read().await;
            mw_core::provider_credentials::PreparedProviderCredentials::prepare_sync(&config)
                .unwrap()
        };
        state.provider_credentials.apply(replacement);
        let second_generation = state.provider_credentials.snapshot();
        assert!(!Arc::ptr_eq(&first_generation, &second_generation));

        let second = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(second.api_key, "source-key-b");
        assert_eq!(second.api_keys, vec!["source-key-b"]);
        let route_cache = state.route_cache.read().await;
        assert!(Arc::ptr_eq(
            &route_cache["gpt-4o"].credential_generation,
            &second_generation
        ));
        drop(route_cache);
        let provider_cache = state.provider_cache.read().await;
        assert_eq!(provider_cache.len(), 1);
        assert!(
            provider_cache
                .values()
                .all(|entry| Arc::ptr_eq(&entry.credential_generation, &second_generation))
        );
        let debug = format!("{provider_cache:?}");
        assert!(!debug.contains("source-key-a"));
        assert!(!debug.contains("source-key-b"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn unavailable_local_reference_stays_fail_closed_on_cold_and_warm_resolution() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let absent = directory.path().join("absent-provider-key");
        let mut config = protected_pool_config(Some(absent), Vec::new());
        config.route.get_mut("gpt-4o").unwrap().push(serde_json::from_value(serde_json::json!({"name":"second-must-not-win","endpoint":"https://second.example.test/v1","api_key":"fixture","priority":0})).unwrap());
        let state = raw_state(config).await;
        for _ in 0..2 {
            match resolve_single_route(&state, "gpt-4o").await {
                SingleRouteResolution::MatchedUnavailable { facts, reason, .. } => {
                    assert_eq!(
                        reason,
                        RouteUnavailableReason::FirstCredentialSourceUnavailable
                    );
                    assert_eq!(facts.identity.route_key, "gpt-4o");
                }
                other => panic!("unavailable first source was not refused: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn explicit_none_transport_ignores_unavailable_mixed_account_sources() {
        use mw_core::config::{ProviderAuthStyle, ProviderModelConfig, ProviderTransportConfig};

        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = protected_pool_config(
            Some(directory.path().join("absent-provider-key")),
            Vec::new(),
        );
        let account = config.provider_accounts.get_mut("acct").unwrap();
        account.transports.insert(
            "public".into(),
            ProviderTransportConfig {
                endpoint: "https://public.example/v1".into(),
                format: ProviderFormat::OpenAI,
                auth_style: ProviderAuthStyle::None,
            },
        );
        config.provider_models.insert(
            "public-model".into(),
            ProviderModelConfig {
                account_ref: "acct".into(),
                transport_ref: "public".into(),
                model: "public-upstream".into(),
                ..Default::default()
            },
        );
        config.route.insert(
            "public".into(),
            vec![
                serde_json::from_value(serde_json::json!({
                    "provider_ref": "public-model",
                    "priority": 1
                }))
                .unwrap(),
            ],
        );
        let state = crate::server::test_state(config);

        let entries = resolve_test_entry(&state, "public").await;
        assert_eq!(entries.endpoint, "https://public.example/v1");
        assert_eq!(entries.api_key, "");
        assert!(entries.api_keys.is_empty());
        assert_eq!(entries.auth_style, Some(ProviderAuthStyle::None));
    }

    #[tokio::test]
    async fn protected_pool_only_account_retains_empty_primary_and_ordered_pool() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let first = directory.path().join("first");
        let duplicate = directory.path().join("duplicate");
        let second = directory.path().join("second");
        mw_core::sensitive_file::write_sensitive_file_sync(&first, b"pool-a").unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&duplicate, b" pool-a ").unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&second, b"pool-b").unwrap();
        let state =
            crate::server::test_state(protected_pool_config(None, vec![first, duplicate, second]));

        let entries = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(entries.api_key, "");
        assert_eq!(entries.api_keys, vec!["pool-a", "pool-b"]);
    }

    #[tokio::test]
    async fn protected_primary_retains_operator_pool() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let primary = directory.path().join("primary");
        let secondary = directory.path().join("secondary");
        mw_core::sensitive_file::write_sensitive_file_sync(&primary, b"shared-primary").unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&secondary, b"secondary-key").unwrap();
        let state =
            crate::server::test_state(protected_pool_config(Some(primary), vec![secondary]));

        let entries = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(entries.api_key, "shared-primary");
        assert_eq!(entries.api_keys, vec!["shared-primary", "secondary-key"]);
    }

    #[tokio::test]
    async fn pool_and_configured_context_reach_route_entries() {
        let config = pool_config();
        let entries = configured_entry(&config, "gpt-4o").await;
        // api_key first, then pool order (`effective_api_keys`).
        assert_eq!(
            entries.api_keys,
            vec![
                "sk-primary".to_string(),
                "sk-b".to_string(),
                "sk-c".to_string()
            ]
        );
        assert_eq!(entries.api_key, "sk-primary");
        assert_eq!(entries.context_window, Some(262144));
        assert_eq!(
            entries.context_window_source,
            Some(mw_core::types::ContextWindowSource::Configured)
        );
    }

    /// C1: the operator's rounding policy reaches the forward path on the
    /// resolved binding, and a default operator keeps the default policy (so
    /// audit payloads stay unchanged).
    #[tokio::test]
    async fn thinking_rounding_policy_reaches_route_entries() {
        let mut config = pool_config();
        let entries = configured_entry(&config, "gpt-4o").await;
        assert_eq!(
            entries.thinking_rounding,
            mw_core::thinking::RoundingPolicy::NEAREST
        );
        assert!(entries.thinking_rounding.is_default());

        config.proxy.thinking_rounding = mw_core::thinking::RoundingMode::Ceiling;
        config.proxy.thinking_rounding_tie = mw_core::thinking::RoundingTie::Down;
        let entries = configured_entry(&config, "gpt-4o").await;
        assert_eq!(
            entries.thinking_rounding,
            mw_core::thinking::RoundingPolicy {
                mode: mw_core::thinking::RoundingMode::Ceiling,
                tie: mw_core::thinking::RoundingTie::Down,
            }
        );
        // The policy is omitted from a serialized entry when it is the default
        // and present when it is not, so audit payloads only grow on opt-in.
        let serialized = serde_json::to_value(&entries).expect("serialize");
        assert_eq!(serialized["thinking_rounding"]["mode"], "ceiling");
        let default_entry = mw_core::types::ProviderEntry::default();
        let serialized = serde_json::to_value(&default_entry).expect("serialize");
        assert!(serialized.get("thinking_rounding").is_none());
    }

    #[tokio::test]
    async fn discovered_context_fills_gap_but_configured_wins() {
        let state = crate::server::test_state(pool_config());
        // Discovered snapshot for the binding's model (low-priority layer).
        state.model_discovered_limits.write().unwrap().insert(
            "gpt-4o".to_string(),
            mw_core::config::ModelLimitConfig {
                context: 4096,
                ..Default::default()
            },
        );
        let resolution = resolve_test_binding(&state, "gpt-4o").await;
        // The configured declaration (262144) WINS over discovered 4096.
        assert_eq!(resolution.entry.context_window, Some(262144));
        assert_eq!(
            resolution.entry.context_window_source,
            Some(mw_core::types::ContextWindowSource::Configured)
        );

        // A model WITHOUT a configured declaration takes the discovered one.
        let mut without = pool_config();
        without
            .provider_models
            .get_mut("m1")
            .unwrap()
            .context_window = None;
        let state = crate::server::test_state(without);
        state.model_discovered_limits.write().unwrap().insert(
            "gpt-4o".to_string(),
            mw_core::config::ModelLimitConfig {
                context: 4096,
                ..Default::default()
            },
        );
        let resolution = resolve_test_binding(&state, "gpt-4o").await;
        assert_eq!(resolution.entry.context_window, Some(4096));
        assert_eq!(
            resolution.entry.context_window_source,
            Some(mw_core::types::ContextWindowSource::ModelDiscovery)
        );

        // No configured, no discovered → None (never gated).
        let mut neither = pool_config();
        neither
            .provider_models
            .get_mut("m1")
            .unwrap()
            .context_window = None;
        let state = crate::server::test_state(neither);
        let resolution = resolve_test_binding(&state, "gpt-4o").await;
        assert_eq!(resolution.entry.context_window, None);
        assert_eq!(resolution.entry.context_window_source, None);
    }

    /// S11: the models.dev catalog feeds the request-time context gate when
    /// NO provider report exists, and only while the switch is on.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn models_dev_context_feeds_the_gate_only_without_a_provider_report() {
        use crate::thinking_profiles::tests::{TEST_CATALOG_IMPORT, catalog_with};
        let _guard = crate::handlers::admin::tests::MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let saved = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap()
            .clone();
        // The catalog knows the model and its context window.
        let mut catalog = catalog_with(
            "deepseek",
            "fixture-gate-model",
            &["low"],
            TEST_CATALOG_IMPORT,
        );
        catalog
            .providers
            .get_mut("deepseek")
            .unwrap()
            .models
            .get_mut("fixture-gate-model")
            .unwrap()
            .context = Some(65_536);
        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap() = catalog;

        let mut value = serde_json::json!({
            "version": "gate-test",
            "route": {"fixture-gate-model": [{"provider_ref": "m1", "priority": 1}]},
            "provider_accounts": {
                "acct": {
                    "api_key": "sk-primary",
                    "transports": {"chat": {"endpoint": "https://api.deepseek.com/v1", "format": "openai"}}
                }
            },
            "provider_models": {
                "m1": {
                    "account_ref": "acct",
                    "transport_ref": "chat",
                    "model": "fixture-gate-model"
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://j.local", "api_key": "jk"}]},
            "audit": {"log_dir": "/tmp/modelwarden-gate-test"},
            "cache": {"route_ttl_sec": 0, "provider_ttl_sec": 0}
        });
        // The gate is on by default.
        let config: ModelWardenConfig =
            serde_json::from_value(value.clone()).expect("gate test config");
        assert!(config.proxy.models_dev_context_gate);
        let state = crate::server::test_state(config);
        let resolution = resolve_test_binding(&state, "fixture-gate-model").await;
        assert_eq!(resolution.entry.context_window, Some(65_536));
        assert_eq!(
            resolution.entry.context_window_source,
            Some(mw_core::types::ContextWindowSource::ModelsDev),
            "the catalog fills the gate when no provider report exists"
        );

        // With the switch off, the window stays unknown (never gated).
        value["proxy"] = serde_json::json!({"models_dev_context_gate": false});
        let config: ModelWardenConfig = serde_json::from_value(value).expect("gate test config");
        let state = crate::server::test_state(config);
        let resolution = resolve_test_binding(&state, "fixture-gate-model").await;
        assert_eq!(
            resolution.entry.context_window, None,
            "the switch off leaves the request ungated"
        );
        assert_eq!(resolution.entry.context_window_source, None);

        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap() = saved;
    }

    use crate::model_discovery::{CredentialedDiscoveryRun, ProviderObservation};

    fn binding_discovery_state(mut config: ModelWardenConfig) -> crate::server::AppState {
        config.proxy.persist_discovered_facts = false;
        crate::server::test_state(config)
    }

    fn binding_report(context: u64, output: u64) -> ProviderObservation {
        ProviderObservation::Known(Box::new(mw_core::config::ModelLimitConfig {
            context,
            output,
            ..Default::default()
        }))
    }

    fn binding_fixture_pass(
        state: &crate::server::AppState,
        config: &ModelWardenConfig,
        report: ProviderObservation,
    ) -> CredentialedDiscoveryRun {
        crate::model_discovery::selected_fixture_pass(
            config,
            state.provider_credentials.snapshot(),
            HashMap::from([("gpt-4o".into(), report)]),
        )
        .expect("the fixture binding is selected and its credentials are prepared")
    }

    async fn publish_binding_report(state: &crate::server::AppState, report: ProviderObservation) {
        let config = state.config.read().await;
        let pass = binding_fixture_pass(state, &config, report);
        let oauth = pass
            .lock_oauth_generations()
            .expect("the fixture pass has no external owner guard");
        state
            .discovery
            .publish(&config, pass, &state.dashboard_catalogs, &oauth);
    }

    fn change_fixture_provider_reference(config: &mut ModelWardenConfig) {
        let provider = config.provider_models["m1"].clone();
        config.provider_models.insert("m2".into(), provider);
        config.route.get_mut("gpt-4o").unwrap()[0].provider_ref = Some("m2".into());
    }

    async fn retain_mismatched_binding_snapshot(
        state: &crate::server::AppState,
        change: impl FnOnce(&mut ModelWardenConfig),
        report: ProviderObservation,
    ) {
        let mut other_config = state.config.read().await.clone();
        change(&mut other_config);
        let mut pass = binding_fixture_pass(state, &other_config, report);
        let foreign = pass.run.snapshots.remove("gpt-4o").unwrap();

        // Exercise the second identity check at route resolution with a real
        // selected snapshot prepared for a different binding.
        state
            .route_provider_discovery_snapshots
            .write()
            .unwrap()
            .insert("gpt-4o".into(), foreign);
    }

    #[tokio::test]
    async fn authenticated_binding_snapshot_supplies_runtime_context_gate_limit() {
        let mut config = pool_config();
        config.provider_models.get_mut("m1").unwrap().context_window = None;
        let state = binding_discovery_state(config);
        publish_binding_report(&state, binding_report(220_000, 0)).await;

        let resolution = resolve_test_binding(&state, "gpt-4o").await;
        assert_eq!(resolution.entry.context_window, Some(220_000));
        assert_eq!(
            resolution.entry.context_window_source,
            Some(mw_core::types::ContextWindowSource::AuthenticatedBinding)
        );
        assert_eq!(usize::from(resolution.discovery.is_some()), 1);
    }

    #[tokio::test]
    async fn configured_context_wins_over_authenticated_binding_snapshot() {
        let state = binding_discovery_state(pool_config());
        publish_binding_report(&state, binding_report(4_096, 0)).await;

        let resolution = resolve_test_binding(&state, "gpt-4o").await;
        assert_eq!(resolution.entry.context_window, Some(262_144));
        assert_eq!(
            resolution.entry.context_window_source,
            Some(mw_core::types::ContextWindowSource::Configured)
        );
    }

    /// The selected binding's Known report supplies the output limit. A later
    /// unusable report, a report without output, or a snapshot for another
    /// provider reference or priority leaves the limit to the other sources.
    #[tokio::test]
    async fn known_binding_snapshot_supplies_the_output_limit() {
        let state = binding_discovery_state(pool_config());
        let baseline = resolve_test_binding(&state, "gpt-4o")
            .await
            .entry
            .output_limit;
        assert_ne!(
            baseline,
            Some(128_000),
            "the fixture has no other 128000 source"
        );
        for (label, latest) in [
            ("failed", ProviderObservation::Failed),
            ("unknown", ProviderObservation::Unknown),
            ("authorization denied", ProviderObservation::AccessDenied),
            ("blocked", ProviderObservation::Blocked),
            ("output unavailable", binding_report(220_000, 0)),
        ] {
            publish_binding_report(&state, binding_report(220_000, 128_000)).await;
            assert_eq!(
                resolve_test_binding(&state, "gpt-4o")
                    .await
                    .entry
                    .output_limit,
                Some(128_000)
            );
            publish_binding_report(&state, latest).await;
            assert_eq!(
                resolve_test_binding(&state, "gpt-4o")
                    .await
                    .entry
                    .output_limit,
                baseline,
                "{label}"
            );
        }

        type ConfigMutator = fn(&mut ModelWardenConfig);
        let mismatches: [(&str, ConfigMutator); 2] = [
            (
                "another provider reference",
                change_fixture_provider_reference,
            ),
            ("another priority", |config| {
                config.route.get_mut("gpt-4o").unwrap()[0].priority = 2;
            }),
        ];
        for (label, change) in mismatches {
            let state = binding_discovery_state(pool_config());
            retain_mismatched_binding_snapshot(&state, change, binding_report(220_000, 128_000))
                .await;
            let resolution = resolve_test_binding(&state, "gpt-4o").await;
            assert_eq!(resolution.entry.output_limit, baseline, "{label}");
            assert!(resolution.discovery.is_none(), "{label}");
        }
    }

    /// A fake Anthropic model catalog listing the route's own model plus a
    /// sibling, with a switch for a later pass: 0 healthy, 1 HTTP 500
    /// (Failed), 2 an empty list (Unknown).
    async fn haiku_catalog_upstream() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mode = Arc::new(AtomicUsize::new(0));
        let handler_mode = mode.clone();
        let app = Router::new().route(
            "/v1/models",
            get(move || {
                let mode = handler_mode.clone();
                async move {
                    match mode.load(Ordering::SeqCst) {
                        1 => (StatusCode::INTERNAL_SERVER_ERROR, "catalog down").into_response(),
                        2 => {
                            Json(serde_json::json!({"data": [], "has_more": false})).into_response()
                        }
                        _ => Json(serde_json::json!({
                            "data": [
                                {"type": "model", "id": "claude-haiku-5-5",
                                 "max_input_tokens": 200_000, "max_tokens": 128_000},
                                {"type": "model", "id": "claude-other-9",
                                 "max_input_tokens": 1_000_000, "max_tokens": 64_000}
                            ],
                            "has_more": false
                        }))
                        .into_response(),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}/v1"), mode)
    }

    /// A `mini`-shaped route: one Anthropic binding whose configured model the
    /// fake catalog lists. No `model_limits` entry, so the only source of its
    /// output limit is discovery (snapshot or persisted fact). The fixture is
    /// dummy-keyed and its log directory lives in the returned temporary
    /// directory, removed when the test ends.
    fn haiku_route_config(
        provider_name: &str,
        endpoint: &str,
        persist: bool,
    ) -> (ModelWardenConfig, tempfile::TempDir) {
        let log_dir = tempfile::TempDir::new().expect("a temporary audit directory");
        let mut config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "f1-catalog-fact",
            "route": {"mini": [{
                "name": provider_name,
                "endpoint": endpoint,
                "api_key": "provider-key",
                "format": "anthropic",
                "model": "claude-haiku-5-5",
                "priority": 1
            }]},
            "cache": {"route_ttl_sec": 0, "provider_ttl_sec": 0},
            "judge": {
                "provider_chain": [{"model": "judge", "endpoint": "http://127.0.0.1:1", "api_key": ""}]
            },
            "audit": {"log_dir": "unused"}
        }))
        .expect("f1 catalog fact config should deserialize");
        config.audit.log_dir = log_dir.path().display().to_string();
        config.proxy.persist_discovered_facts = persist;
        (config, log_dir)
    }

    /// An operator edit the `mini` binding never touches. Any such edit changes
    /// the discovery identity, so `DiscoveryState::current` returns no snapshot
    /// at all until the next pass: exactly the stale window F1 closes.
    fn with_unrelated_provider(config: &ModelWardenConfig) -> ModelWardenConfig {
        let mut config = config.clone();
        let unrelated: ProviderConfig = serde_json::from_value(serde_json::json!({
            "name": "unrelated",
            "endpoint": "http://127.0.0.1:1/v1",
            "api_key": "sk-unrelated",
            "format": "openai",
            "model": "gpt-unrelated",
            "priority": 1
        }))
        .expect("unrelated provider should deserialize");
        config.route.insert("unrelated".into(), vec![unrelated]);
        config
    }

    /// One discovery pass over `config`, published exactly as an admitted
    /// runtime pass is published (facts go through the C5 gate). Returns the
    /// pass as the state now sees it.
    async fn publish_discovery_pass(
        state: &crate::server::AppState,
        config: &ModelWardenConfig,
    ) -> crate::model_discovery::DiscoveryRun {
        let run = crate::model_discovery::discover_model_limits_admitted(
            config,
            state.provider_credentials.snapshot(),
            &crate::model_discovery::discovery_http_client(),
            &mut crate::model_discovery::DiscoveryScheduler::new(),
            &state.dashboard_catalogs,
        )
        .await;
        {
            let oauth = run
                .lock_oauth_generations()
                .expect("fixture discovery credentials are current");
            state
                .discovery
                .publish(config, run, &state.dashboard_catalogs, &oauth);
        }
        state.discovery.current(config, &state.provider_credentials)
    }

    /// F1 (route side): once an unrelated provider edit has invalidated every
    /// published snapshot, only the catalog fact persisted by the earlier
    /// accepted pass still knows this binding's output limit. With persistence
    /// off there is no fact, so the limit stays unknown: the old gap this pin
    /// documents.
    #[tokio::test]
    async fn a_persisted_catalog_fact_supplies_the_output_limit_across_a_config_edit() {
        for persist in [false, true] {
            let (endpoint, _mode) = haiku_catalog_upstream().await;
            let name = if persist {
                "f1-fact-edit-on"
            } else {
                "f1-fact-edit-off"
            };
            let (config_a, _log_dir) = haiku_route_config(name, &endpoint, persist);
            let config_b = with_unrelated_provider(&config_a);
            let state = crate::server::test_state(config_b.clone());
            publish_discovery_pass(&state, &config_a).await;

            let stale = state
                .discovery
                .current(&config_b, &state.provider_credentials);
            assert!(
                stale.snapshots.is_empty(),
                "the unrelated edit must invalidate the published snapshots"
            );
            let resolution = resolve_test_binding(&state, "mini").await;
            assert_eq!(
                resolution.entry.output_limit,
                persist.then_some(128_000),
                "persist = {persist}"
            );
        }
    }

    /// F1 (Amendment 2): the second trigger. A later accepted pass whose
    /// catalog fails (Failed) or empties (Unknown) publishes a non-Known
    /// observation and nothing carries the earlier Known one forward; the
    /// persisted fact does. The snapshot keeps the later pass's disposition.
    #[tokio::test]
    async fn a_persisted_catalog_fact_outlives_a_later_failed_or_unknown_pass() {
        use mw_core::types::DiscoveryObservationStatus;
        use std::sync::atomic::Ordering;

        for (label, catalog_mode, expected) in [
            ("failed", 1usize, DiscoveryObservationStatus::Failed),
            ("unknown", 2, DiscoveryObservationStatus::Unknown),
        ] {
            let (endpoint, mode) = haiku_catalog_upstream().await;
            let (config_a, _log_dir) =
                haiku_route_config(&format!("f1-fact-{label}"), &endpoint, true);
            let config_b = with_unrelated_provider(&config_a);
            let state = crate::server::test_state(config_b.clone());
            publish_discovery_pass(&state, &config_a).await;

            mode.store(catalog_mode, Ordering::SeqCst);
            let published = publish_discovery_pass(&state, &config_a).await;
            let rows = crate::model_discovery::diagnostic_snapshot_rows(
                &config_a,
                &published.snapshots,
                &state.dashboard_catalogs,
            );
            let selected = rows.iter().find(|row| row.route_key == "mini").unwrap();
            assert_eq!(
                selected.observation_status, expected,
                "{label}: the snapshot keeps its own disposition"
            );
            let resolution = resolve_test_binding(&state, "mini").await;
            assert_eq!(
                resolution.entry.output_limit,
                Some(128_000),
                "{label}: the persisted Known fact still supplies the limit"
            );
        }
    }

    /// With the route mapping already cached (route TTL on), a Known output
    /// limit that discovery publishes afterwards applies on the very next
    /// ordinary resolution, with no cache clearing and no wait. The route cache
    /// holds only the mapping; the entry and its limit are rebuilt from the
    /// current discovery snapshot on every resolution.
    #[tokio::test]
    async fn an_output_limit_published_after_the_route_was_cached_applies_on_the_next_request() {
        let mut config = pool_config();
        config.cache.route_ttl_sec = 120;
        let state = binding_discovery_state(config);
        publish_binding_report(&state, ProviderObservation::Unknown).await;
        let before = resolve_test_binding(&state, "gpt-4o")
            .await
            .entry
            .output_limit;
        assert_ne!(before, Some(128_000));
        // Backdate the cached mapping by a second (still inside the TTL): a
        // re-resolution would overwrite it with the current time, so an
        // unchanged stamp below proves the second resolution hit the cache.
        let cached_at = {
            let mut cache = state.route_cache.write().await;
            let entry = cache
                .get_mut("gpt-4o")
                .expect("the first resolution cached the route mapping");
            entry.resolved_at -= 1;
            entry.resolved_at
        };

        publish_binding_report(&state, binding_report(220_000, 128_000)).await;
        let after = resolve_test_binding(&state, "gpt-4o")
            .await
            .entry
            .output_limit;
        assert_eq!(after, Some(128_000));
        assert_eq!(
            state
                .route_cache
                .read()
                .await
                .get("gpt-4o")
                .map(|entry| entry.resolved_at),
            Some(cached_at),
            "the second resolution was a route-cache hit"
        );
    }

    #[tokio::test]
    async fn unusable_or_mismatched_binding_snapshots_do_not_set_context() {
        let mut config = pool_config();
        config.provider_models.get_mut("m1").unwrap().context_window = None;
        let state = binding_discovery_state(config.clone());
        for (label, latest) in [
            ("failed", ProviderObservation::Failed),
            ("unknown", ProviderObservation::Unknown),
            ("output only", binding_report(0, 64_000)),
            ("empty limits", binding_report(0, 0)),
        ] {
            publish_binding_report(&state, binding_report(220_000, 0)).await;
            assert_eq!(
                resolve_test_binding(&state, "gpt-4o")
                    .await
                    .entry
                    .context_window,
                Some(220_000)
            );
            publish_binding_report(&state, latest).await;
            let resolution = resolve_test_binding(&state, "gpt-4o").await;
            assert_eq!(resolution.entry.context_window, None, "{label}");
        }

        let state = binding_discovery_state(config);
        retain_mismatched_binding_snapshot(
            &state,
            change_fixture_provider_reference,
            binding_report(220_000, 0),
        )
        .await;
        let resolution = resolve_test_binding(&state, "gpt-4o").await;
        assert_eq!(resolution.entry.context_window, None);
        assert!(resolution.discovery.is_none());
    }

    #[tokio::test]
    async fn bypass_resolution_carries_pool_and_context() {
        let state = crate::server::test_state(pool_config());
        let resolution = resolve_test_binding(&state, "gpt-4o").await;
        assert_eq!(
            resolution.entry.api_keys,
            vec![
                "sk-primary".to_string(),
                "sk-b".to_string(),
                "sk-c".to_string()
            ]
        );
        assert_eq!(resolution.entry.context_window, Some(262144));
    }

    #[tokio::test]
    async fn resolve_route_preserves_oauth_provider_credentials() {
        let config = config_from_json(serde_json::json!({
            "gpt-*": [{
                "name": "openai",
                "endpoint": "http://local.local",
                "api_key": "",
                "auth": {"type": "openai_oauth", "credential_ref": "chatgpt-work"},
                "format": "openai_responses",
                "priority": 1
            }]
        }));
        let providers = configured_entry(&config, "gpt-4o").await;

        assert_eq!(providers.api_key, "");
        assert_eq!(providers.endpoint, "http://local.local");
        assert_eq!(
            providers.auth,
            Some(ProviderAuthConfig::OpenAiOAuth {
                credential_ref: "chatgpt-work".into()
            })
        );
    }

    #[tokio::test]
    async fn chatgpt_subscription_marker_comes_from_exact_trust_policy() {
        let mut config = config_from_json(serde_json::json!({
            "chatgpt": [
                {
                    "name": "official",
                    "endpoint": "https://chatgpt.com/backend-api",
                    "api_key": "",
                    "auth": {"type": "openai_oauth", "credential_ref": "chatgpt"},
                    "format": "openai_responses",
                    "priority": 1
                },
                {
                    "name": "spoofed",
                    "endpoint": "https://chatgpt.com.evil.example/backend-api",
                    "api_key": "",
                    "auth": {"type": "openai_oauth", "credential_ref": "chatgpt"},
                    "format": "openai_responses",
                    "priority": 2
                },
                {
                    "name": "trusted-proxy",
                    "endpoint": "http://127.0.0.1:9123/backend-api",
                    "api_key": "",
                    "auth": {"type": "openai_oauth", "credential_ref": "chatgpt"},
                    "format": "openai_responses",
                    "priority": 3
                }
            ]
        }));
        config
            .provider_security
            .chatgpt_trusted_proxy_origins
            .push("http://127.0.0.1:9123".into());

        let declared = config.route["chatgpt"].clone();
        for (binding, expected) in declared.into_iter().zip([true, false, true]) {
            let mut one = config.clone();
            one.route.insert("chatgpt".into(), vec![binding]);
            assert_eq!(
                configured_entry(&one, "chatgpt").await.chatgpt_subscription,
                expected
            );
        }
    }

    #[tokio::test]
    async fn chatgpt_subscription_without_discovery_uses_conservative_context_floor() {
        let config = config_from_json(serde_json::json!({
            "chatgpt": [{
                "name": "official",
                "endpoint": "https://chatgpt.com/backend-api",
                "api_key": "",
                "auth": {"type": "openai_oauth", "credential_ref": "chatgpt"},
                "format": "openai_responses",
                "priority": 1,
                "model": "gpt-5.6-sol"
            }]
        }));
        let state = crate::server::test_state(config);
        let resolution = resolve_test_binding(&state, "chatgpt").await;
        assert_eq!(
            resolution.entry.context_window,
            Some(crate::model_discovery::CHATGPT_UNDISCOVERED_CONTEXT_WINDOW)
        );
        assert_eq!(
            resolution.entry.context_window_source,
            Some(mw_core::types::ContextWindowSource::TrustedChatgptFallback)
        );
    }

    #[test]
    fn provider_health_store_records_and_queries_cooldown() {
        let store = ProviderHealthStore::new(30);
        let now = std::time::Instant::now();
        // No entry → healthy.
        assert!(store.is_healthy("a", None, now));
        // Record failure → cooled for 30s.
        store.record_failure("a", None, now);
        assert!(!store.is_healthy("a", None, now));
        // At exactly 30s (now == expiry), healthy (boundary exclusive on
        // cooldown side: `now < expiry` means cooled, `now >= expiry` healthy).
        let at_expiry = now + std::time::Duration::from_secs(30);
        assert!(store.is_healthy("a", None, at_expiry));
        // Expired entry is removed lazily; a fresh query post-expiry is healthy.
        assert!(store.is_healthy("a", None, at_expiry));
    }

    #[test]
    fn provider_health_store_keys_by_account_ref() {
        let store = ProviderHealthStore::new(30);
        let now = std::time::Instant::now();
        store.record_failure("a", Some("account1"), now);
        // Same provider name, different account → NOT cooled.
        assert!(store.is_healthy("a", Some("account2"), now));
        // Same provider name, no account ref → NOT cooled (different key).
        assert!(store.is_healthy("a", None, now));
        // Original key → cooled.
        assert!(!store.is_healthy("a", Some("account1"), now));
    }

    #[test]
    fn cooldown_remaining_reports_active_window_only() {
        let store = ProviderHealthStore::new(30);
        let now = std::time::Instant::now();
        assert_eq!(store.cooldown_remaining("a", None, now), None, "healthy");
        store.record_failure("a", None, now);
        let remaining = store
            .cooldown_remaining("a", None, now + std::time::Duration::from_secs(10))
            .expect("active cooldown");
        assert_eq!(
            remaining.as_secs(),
            20,
            "10s into a 30s window leaves 20s: {remaining:?}"
        );
        // Expired → None (peek-only: no lazy removal here, is_healthy owns it).
        assert_eq!(
            store.cooldown_remaining("a", None, now + std::time::Duration::from_secs(31)),
            None
        );
    }

    #[test]
    fn quota_strike_exists_until_cleared() {
        let strikes = QuotaStrikeStore::new();
        let now = std::time::Instant::now();
        assert!(!strikes.has_strike("a", None));
        strikes.record_strike("a", None, now, std::time::Duration::from_secs(300), 30, 600);
        assert!(strikes.has_strike("a", None), "entry persists past window");
        assert!(!strikes.has_strike("a", Some("other")), "keyed by account");
        strikes.clear("a", None);
        assert!(!strikes.has_strike("a", None));
    }

    #[tokio::test]
    async fn sole_cooled_binding_is_still_admitted() {
        let state = raw_state(pool_config()).await;
        let now = std::time::Instant::now();
        state
            .provider_health
            .record_failure("m1", Some("acct"), now);
        assert!(!state.provider_health.is_healthy("m1", Some("acct"), now));
        let binding = resolve_test_binding(&state, "gpt-4o").await;
        assert_eq!(binding.entry.name, "m1");
        assert!(
            state.bypass_ledger.try_engage("gpt-4o", now, 30).is_some(),
            "ordinary scalar admission did not consume bypass budget"
        );
    }

    #[test]
    fn provider_health_cooldown_expiry_recovers_same_binding() {
        let store = ProviderHealthStore::new(30);
        let now = std::time::Instant::now();
        store.record_failure("a", None, now);
        assert!(!store.is_healthy("a", None, now));
        assert!(store.is_healthy("a", None, now + std::time::Duration::from_secs(30)));
    }

    // ========================================================================
    // Time-window choke point (Task 3a)
    // ========================================================================

    fn route_config_with_schedules(
        route: serde_json::Value,
        provider_schedules: Option<serde_json::Value>,
    ) -> ModelWardenConfig {
        let mut value = serde_json::json!({
            "version": "twr-route-test",
            "route": route,
            "judge": {
                "provider_chain": [{
                    "model": "judge-model",
                    "endpoint": "http://judge.local",
                    "api_key": "judge-key"
                }]
            },
            "audit": {
                "log_dir": "/tmp/modelwarden-proxy-twr-test"
            }
        });
        if let Some(schedules) = provider_schedules {
            value["provider_schedules"] = schedules;
        }
        serde_json::from_value(value).expect("test config should deserialize")
    }

    #[tokio::test]
    async fn configured_first_schedule_keeps_identity_on_cache_hits() {
        for scheduled_index in [0, 1] {
            let mut bindings = serde_json::json!([
                {"name":"shared","endpoint":"http://shared.local","api_key":"k","priority":9},
                {"name":"shared","endpoint":"http://shared.local","api_key":"k","priority":1}
            ]);
            bindings[scheduled_index]["time_schedule"] = serde_json::json!({"rules":[{"kind":if scheduled_index==0 {"deny"}else{"pin"},"cron_start":"* * * * *","cron_end":"* * * * *"}]});
            let mut config =
                route_config_with_schedules(serde_json::json!({"duplicate":bindings}), None);
            config.cache.route_ttl_sec = 120;
            config.cache.provider_ttl_sec = 120;
            let state = raw_state(config).await;
            for _ in 0..2 {
                match resolve_single_route(&state, "duplicate").await {
                    SingleRouteResolution::ScheduleExcluded { binding, .. }
                        if scheduled_index == 0 =>
                    {
                        assert_eq!(binding.priority, 9)
                    }
                    SingleRouteResolution::Admitted(binding) if scheduled_index == 1 => {
                        assert_eq!(binding.entry.priority, 9)
                    }
                    other => panic!("first binding or schedule was replaced: {other:?}"),
                }
            }
        }
    }

    #[tokio::test]
    async fn binding_deny_all_excludes_provider_and_reports_time_exclusion() {
        let config = route_config_with_schedules(
            serde_json::json!({"surveyor":[{"name":"denied","endpoint":"http://denied.local","api_key":"k","priority":1,"time_schedule":{"rules":[{"kind":"deny","cron_start":"* * * * *","cron_end":"* * * * *"}]}}]}),
            None,
        );
        let state = raw_state(config).await;
        match resolve_single_route(&state, "surveyor").await {
            SingleRouteResolution::ScheduleExcluded { facts, binding } => {
                assert_eq!(binding.name, "denied");
                assert_eq!(binding.account_ref, None);
                assert_eq!(facts.identity.canonical.as_deref(), Some("surveyor"));
            }
            other => panic!("schedule denial was lost: {other:?}"),
        }
    }

    #[tokio::test]
    async fn cached_path_propagates_binding_schedule_and_cache_hit_still_enforces() {
        let mut config = route_config_with_schedules(
            serde_json::json!({
                "surveyor": [{
                    "name": "scheduled",
                    "endpoint": "http://scheduled.local",
                    "api_key": "k",
                    "format": "openai",
                    "priority": 1,
                    "time_schedule": {"mode": "override", "rules": [{"kind": "allow_only", "cron_start": "* * * * *", "cron_end": "* * * * *"}]}
                }]
            }),
            None,
        );
        config.cache.route_ttl_sec = 60;
        config.cache.provider_ttl_sec = 60;
        let state = crate::server::test_state(config);

        // First request: cache miss; allow-only with an always-active window
        // keeps the provider eligible.
        let first = resolve_test_binding(&state, "surveyor").await;
        assert_eq!(first.entry.name, "scheduled");
        // The cached-path constructor carries the binding's time_schedule.
        assert!(first.entry.time_schedule.is_some());

        // Mutate config so a re-resolution would fail (binding + schedule
        // gone): proves the second request is served from cache and STILL
        // enforced via the snapshot + propagated binding rules.
        state.config.write().await.route.clear();

        let second = resolve_test_binding(&state, "surveyor").await;
        assert!(second.entry.time_schedule.is_some());
    }

    #[tokio::test]
    async fn on_config_applied_rebuilds_snapshot_and_enforces_new_schedules() {
        let config = route_config_with_schedules(
            serde_json::json!({
                "surveyor": [{
                    "name": "flexible",
                    "endpoint": "http://flexible.local",
                    "api_key": "k",
                    "format": "openai",
                    "priority": 1,
                    "model": "upstream-m"
                }]
            }),
            Some(serde_json::json!({})),
        );
        let state = crate::server::test_state(config);
        // Initial snapshot is empty and the binding is admitted.
        let _ = resolve_test_binding(&state, "surveyor").await;

        // Exercise the derived-state refresh directly. The deny window is
        // attached to the binding so the fixture needs no account reference.
        let applied: ModelWardenConfig = route_config_with_schedules(
            serde_json::json!({
                "surveyor": [{
                    "name": "flexible",
                    "endpoint": "http://flexible.local",
                    "api_key": "k",
                    "format": "openai",
                    "priority": 1,
                    "model": "upstream-m",
                    "time_schedule": {"rules": [{"kind": "deny", "cron_start": "* * * * *", "cron_end": "* * * * *"}]}
                }],
                "other": [{
                    "name": "unrouted-sched",
                    "endpoint": "http://x.local",
                    "api_key": "k",
                    "format": "openai",
                    "priority": 1,
                    "time_schedule": {"rules": [{"kind": "pin", "cron_start": "* * * * *", "cron_end": "* * * * *"}]}
                }]
            }),
            Some(serde_json::json!({})),
        );
        {
            let mut active = state.config.write().await;
            crate::route::on_config_applied(
                &applied,
                &state.route_cache,
                &state.provider_cache,
                &state.effective_model_aliases,
                &state.compiled_schedules,
            )
            .await;
            *active = applied;
        }

        match resolve_single_route(&state, "surveyor").await {
            SingleRouteResolution::ScheduleExcluded { binding, .. } => {
                assert_eq!(binding.name, "flexible");
                assert_eq!(binding.account_ref, None);
            }
            other => panic!("rebuilt snapshot did not enforce deny: {other:?}"),
        }
    }

    // ========================================================================
    // D3 cooldown-bypass resolution (image-routing-hardening Task 3)
    // ========================================================================

    fn d3_bypass_config(
        bindings: serde_json::Value,
        models: serde_json::Value,
    ) -> ModelWardenConfig {
        let mut value = serde_json::json!({
            "version": "d3-bypass-test",
            "route": {"surveyor": bindings},
            "provider_accounts": {
                "acct": {
                    "api_key": "k",
                    "transports": {"chat": {"endpoint": "http://upstream.local", "format": "openai"}}
                }
            },
            "provider_models": models,
            "judge": {
                "provider_chain": [{
                    "model": "judge-model",
                    "endpoint": "http://judge.local",
                    "api_key": "judge-key"
                }]
            },
            "audit": {
                "log_dir": "/tmp/modelwarden-d3-bypass-test"
            }
        });
        if let Some(config) = value.as_object_mut() {
            // Keep these tests deterministic: full re-resolution every call.
            config.insert(
                "cache".to_string(),
                serde_json::json!({"route_ttl_sec": 0, "provider_ttl_sec": 0}),
            );
        }
        serde_json::from_value(value).expect("d3 test config should deserialize")
    }

    fn declared(account_model: &str, image: bool) -> serde_json::Value {
        serde_json::json!({
            "account_ref": "acct",
            "transport_ref": "chat",
            "model": account_model,
            "capabilities": {"input": {"image": image}, "output": {}}
        })
    }

    #[tokio::test]
    async fn cooled_capable_binding_does_not_create_scalar_starvation() {
        let config = d3_bypass_config(
            serde_json::json!([{"provider_ref":"capable","priority":9}]),
            serde_json::json!({"capable":declared("vision",true)}),
        );
        let state = raw_state(config).await;
        let now = std::time::Instant::now();
        state
            .provider_health
            .record_failure("capable", Some("acct"), now);
        let binding = resolve_test_binding(&state, "surveyor").await;
        assert_eq!(binding.entry.name, "capable");
        assert!(
            state
                .bypass_ledger
                .try_engage("surveyor", now, 30)
                .is_some()
        );
    }

    #[tokio::test]
    async fn incapable_binding_is_left_for_scalar_request_preparation() {
        let config = d3_bypass_config(
            serde_json::json!([{"provider_ref":"incapable","priority":1}]),
            serde_json::json!({"incapable":declared("text",false)}),
        );
        let state = raw_state(config).await;
        assert_eq!(
            resolve_test_binding(&state, "surveyor").await.entry.name,
            "incapable"
        );
    }

    #[tokio::test]
    async fn schedule_excluded_scalar_binding_never_consumes_bypass() {
        let config = d3_bypass_config(
            serde_json::json!([{"provider_ref":"capable","priority":1,"time_schedule":{"rules":[{"kind":"deny","cron_start":"* * * * *","cron_end":"* * * * *"}]}}]),
            serde_json::json!({"capable":declared("vision",true)}),
        );
        let state = raw_state(config).await;
        let now = std::time::Instant::now();
        state
            .provider_health
            .record_failure("capable", Some("acct"), now);
        assert!(matches!(
            resolve_single_route(&state, "surveyor").await,
            SingleRouteResolution::ScheduleExcluded { .. }
        ));
        assert!(
            state
                .bypass_ledger
                .try_engage("surveyor", now, 30)
                .is_some()
        );
    }

    // ----- ImageBypassLedger + ProviderHealthStore::clear_entry -----

    #[test]
    fn bypass_ledger_allows_single_engagement_per_window_then_rearms() {
        let ledger = ImageBypassLedger::new();
        let t0 = std::time::Instant::now();
        let window = 30;

        // Boundary-inclusive release, matching is_healthy's `now >= expiry`.
        assert!(
            ledger.try_engage("route-a", t0, window).is_some(),
            "first engagement"
        );
        assert!(
            ledger
                .try_engage("route-a", t0 + std::time::Duration::from_secs(29), window)
                .is_none(),
            "inside window: budget consumed"
        );
        assert!(
            ledger
                .try_engage("route-a", t0 + std::time::Duration::from_secs(30), window)
                .is_some(),
            "window boundary rolls the budget (anchor moves to +30s)"
        );
        assert!(
            ledger
                .try_engage("route-a", t0 + std::time::Duration::from_secs(44), window)
                .is_none(),
            "new anchor's window still open"
        );
        assert!(
            ledger
                .try_engage("route-a", t0 + std::time::Duration::from_secs(61), window)
                .is_some(),
            "second anchor (+30s) expires at +60s: re-armed"
        );
    }

    #[test]
    fn bypass_ledger_keys_are_independent() {
        let ledger = ImageBypassLedger::new();
        let t0 = std::time::Instant::now();
        assert!(ledger.try_engage("route-a", t0, 30).is_some());
        assert!(
            ledger.try_engage("route-b", t0, 30).is_some(),
            "sibling route unaffected"
        );
    }

    #[test]
    fn bypass_ledger_window_clamps_to_at_least_one_second() {
        let ledger = ImageBypassLedger::new();
        let t0 = std::time::Instant::now();
        assert!(ledger.try_engage("route", t0, 0).is_some());
        assert!(
            ledger
                .try_engage("route", t0 + std::time::Duration::from_millis(100), 0)
                .is_none(),
            "clamped to 1s: still inside"
        );
        assert!(
            ledger
                .try_engage("route", t0 + std::time::Duration::from_secs(1), 0)
                .is_some(),
            "1s window rolls"
        );
    }

    #[test]
    fn bypass_ledger_refund_removes_only_the_exact_engagement() {
        let ledger = ImageBypassLedger::new();
        let now = std::time::Instant::now();
        let first = ledger.try_engage("route", now, 30).unwrap();
        assert!(ledger.refund(&first));

        let second = ledger.try_engage("route", now, 30).unwrap();
        assert!(
            !ledger.refund(&first),
            "stale token removed a later engagement"
        );
        assert!(
            ledger.try_engage("route", now, 30).is_none(),
            "later engagement must remain reserved"
        );
        assert!(ledger.refund(&second));
        assert!(ledger.try_engage("route", now, 30).is_some());
    }

    #[test]
    fn provider_health_clear_entry_heals_hot_cooldown() {
        let health = ProviderHealthStore::new(30);
        let now = std::time::Instant::now();
        health.record_failure("capable", Some("acct-0"), now);
        assert!(!health.is_healthy("capable", Some("acct-0"), now));

        // D-D heal: a successful upstream response proves the entry healthy.
        health.clear_entry("capable", Some("acct-0"));
        assert!(health.is_healthy("capable", Some("acct-0"), now));
        // Clearing an absent key stays a no-op.
        health.clear_entry("ghost", None);
        assert!(health.is_healthy("other-accounts-still-keyed", Some("x"), now));
    }

    /// S5: client route resolution fills a gap model's effort levels from
    /// the catalog, read on every request. The catalog is the DEFAULT source
    /// now, so the default configuration already
    /// takes the catalog's levels; `off` turns it off.
    #[tokio::test]
    // Test-only serialization lock for the process-global catalog; route
    // resolution only reads it, so holding it across the awaits is safe.
    #[allow(clippy::await_holding_lock)]
    async fn client_routes_take_catalog_effort_levels_only_while_the_setting_is_on() {
        use crate::thinking_profiles::tests::{TEST_CATALOG_IMPORT, catalog_with};
        let _guard = crate::handlers::admin::tests::MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let saved = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap()
            .clone();
        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap() = catalog_with(
            "deepseek",
            "route-gap-model",
            &["low", "medium"],
            TEST_CATALOG_IMPORT,
        );
        let config = config_from_json(serde_json::json!({
            "gap": [{
                "name": "gap-provider",
                "endpoint": "https://api.deepseek.com/v1",
                "api_key": "fixture-key",
                "format": "openai",
                "model": "route-gap-model",
                "priority": 1
            }]
        }));
        let state = crate::server::test_state(config);
        // The default: the catalog is the default source for levels.
        let on = resolve_test_entry(&state, "gap").await;
        state.config.write().await.proxy.models_dev_levels =
            mw_core::models_dev::ModelsDevLevels::Off;
        let off = resolve_test_entry(&state, "gap").await;
        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap() = saved;
        assert!(
            off.thinking_profile.is_none(),
            "models_dev_levels=off leaves the catalog out"
        );
        let profile = on.thinking_profile.as_ref().expect("catalog levels");
        assert_eq!(
            profile
                .catalog
                .as_ref()
                .map(|mapping| mapping.fetched_at.as_str()),
            Some(TEST_CATALOG_IMPORT),
            "the default configuration takes the catalog's levels"
        );
    }

    fn config_with_ttl(route_ttl_sec: u64, provider_ttl_sec: u64) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.cache.route_ttl_sec = route_ttl_sec;
        config.cache.provider_ttl_sec = provider_ttl_sec;
        let mut route = std::collections::HashMap::new();
        route.insert(
            "gpt-4o".to_string(),
            vec![ProviderConfig {
                name: "openai-provider".to_string(),
                endpoint: "http://openai.local".to_string(),
                api_key: "api-key-1".to_string(),
                auth: None,
                format: mw_core::types::ProviderFormat::OpenAI,
                priority: 1,
                model: "gpt-4o".to_string(),
                ..ProviderConfig::default()
            }],
        );
        config.route = route;
        config
    }

    #[tokio::test]
    async fn cache_returns_cached_value_within_ttl() {
        let state = crate::server::test_state(config_with_ttl(60, 60));
        let res1 = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(res1.endpoint, "http://openai.local");

        state.config.write().await.route.get_mut("gpt-4o").unwrap()[0].endpoint =
            "http://openai-updated.local".to_string();

        let res2 = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(
            res2.endpoint, "http://openai.local",
            "should return cached (stale) value within TTL"
        );
    }

    #[tokio::test]
    async fn cache_expires_after_ttl_and_refetches() {
        let state = crate::server::test_state(config_with_ttl(1, 1));
        let res1 = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(res1.endpoint, "http://openai.local");

        state.config.write().await.route.get_mut("gpt-4o").unwrap()[0].endpoint =
            "http://openai-expired.local".to_string();

        tokio::time::sleep(std::time::Duration::from_secs(2)).await;

        let res2 = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(
            res2.endpoint, "http://openai-expired.local",
            "should refetch after TTL expiry"
        );
    }

    #[tokio::test]
    async fn cache_route_ttl_honored_independently_of_provider_ttl() {
        let state = crate::server::test_state(config_with_ttl(2, 10));
        let res1 = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(res1.priority, 1);

        state.config.write().await.route.get_mut("gpt-4o").unwrap()[0].priority = 5;

        let res2 = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(
            res2.priority, 1,
            "route TTL (2s) not yet expired — should return cached route mapping"
        );

        tokio::time::sleep(std::time::Duration::from_secs(3)).await;

        let res3 = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(
            res3.priority, 5,
            "route TTL expired — should pick up new route mapping independently of provider TTL"
        );
    }

    #[tokio::test]
    async fn cache_disabled_when_ttl_is_zero() {
        let state = crate::server::test_state(config_with_ttl(0, 0));
        let res1 = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(res1.endpoint, "http://openai.local");

        state.config.write().await.route.get_mut("gpt-4o").unwrap()[0].endpoint =
            "http://openai-no-cache.local".to_string();

        let res2 = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(
            res2.endpoint, "http://openai-no-cache.local",
            "TTL=0 should bypass cache entirely"
        );
    }

    #[tokio::test]
    async fn cache_clear_forces_refetch() {
        let state = crate::server::test_state(config_with_ttl(60, 60));
        let res1 = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(res1.endpoint, "http://openai.local");

        state.config.write().await.route.get_mut("gpt-4o").unwrap()[0].endpoint =
            "http://openai-cleared.local".to_string();

        state.route_cache.write().await.clear();
        state.provider_cache.write().await.clear();

        let res2 = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(
            res2.endpoint, "http://openai-cleared.local",
            "manual cache clear should force refetch regardless of TTL"
        );
    }

    #[tokio::test]
    async fn cache_expires_with_manipulated_timestamp() {
        let state = crate::server::test_state(config_with_ttl(2, 2));
        let res1 = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(res1.endpoint, "http://openai.local");

        {
            let mut route_cache = state.route_cache.write().await;
            if let Some(entry) = route_cache.get_mut("gpt-4o") {
                entry.resolved_at -= 10;
            }
            let mut provider_cache = state.provider_cache.write().await;
            for entry in provider_cache.values_mut() {
                entry.resolved_at -= 10;
            }
        }

        state.config.write().await.route.get_mut("gpt-4o").unwrap()[0].endpoint =
            "http://openai-stale.local".to_string();

        let res2 = resolve_test_entry(&state, "gpt-4o").await;
        assert_eq!(
            res2.endpoint, "http://openai-stale.local",
            "expired cached entry should be refetched"
        );
    }
}
