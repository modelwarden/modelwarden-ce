use mw_core::{
    config::{ModelWardenConfig, ProviderConfig},
    provider_credentials::PreparedProviderCredentials,
    types::ProviderEntry,
};
use std::collections::VecDeque;

/// Why a provider binding was cooled down in `ProviderHealthStore`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CooldownOrigin {
    Health,
    Quota,
    MissingModel,
}

#[derive(Clone, Copy, Debug)]
struct CooldownEntry {
    expiry: std::time::Instant,
    origin: CooldownOrigin,
    /// Remember a quickly recalled failure until its ordinary cooldown
    /// would have ended, even while the binding is available for requests.
    remember_until: std::time::Instant,
}

const TRANSIENT_RECALL_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Keyed by `(entry.name, account_ref)`. Value tracks the cooldown expiry
/// `Instant` and origin. Cleared on restart; expired entries removed lazily on read.
type ProviderHealthMap = HashMap<(String, Option<String>), CooldownEntry>;

type QuotaStrikeMap = HashMap<(String, Option<String>), std::time::Instant>;

/// In-memory provider health cooldown store. Records per-provider failure
/// timestamps with a TTL cooldown. Used by `apply_health_cooldown_filter` to
/// skip all cooled-down providers except the original last-resort provider
/// (the last element of the priority-sorted list is always retained, even
/// if cooled). Not persisted to disk/config — cleared on restart. Expired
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
        self.record_failure_with_origin(
            name,
            account_ref,
            now,
            std::time::Duration::from_secs(self.cooldown_secs),
            CooldownOrigin::Health,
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
        self.record_failure_with_origin(name, account_ref, now, ttl, CooldownOrigin::Health);
    }

    /// Record a failure for `(name, account_ref)` with an explicit TTL and
    /// [`CooldownOrigin`] so quota cooldowns stay distinguishable from health
    /// or missing-model cooldowns even when an authoritative `Retry-After`
    /// bypasses `QuotaStrikeStore`.
    pub fn record_failure_with_origin(
        &self,
        name: &str,
        account_ref: Option<&str>,
        now: std::time::Instant,
        ttl: std::time::Duration,
        origin: CooldownOrigin,
    ) {
        self.record_cooldown(name, account_ref, now, ttl, origin, false);
    }

    /// Give an isolated transient failure one early recall. A second failure
    /// within the original cooldown window has to wait the ordinary TTL.
    /// The caller has already ruled out quota, Retry-After and hard refusals.
    pub(crate) fn record_transient_failure(
        &self,
        name: &str,
        account_ref: Option<&str>,
        now: std::time::Instant,
        ttl: std::time::Duration,
    ) {
        self.record_cooldown(name, account_ref, now, ttl, CooldownOrigin::Health, true);
    }

    fn record_cooldown(
        &self,
        name: &str,
        account_ref: Option<&str>,
        now: std::time::Instant,
        ttl: std::time::Duration,
        origin: CooldownOrigin,
        allow_quick_recall: bool,
    ) {
        // Clamp hostile-but-valid magnitudes so `now + ttl` cannot overflow.
        let ttl = ttl.min(std::time::Duration::from_secs(u32::MAX as u64));
        let key = (name.to_string(), account_ref.map(|s| s.to_string()));
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let previous = map.get(&key).copied();
        let quick = allow_quick_recall && previous.is_none_or(|old| now >= old.remember_until);
        let expiry = now
            + if quick {
                ttl.min(TRANSIENT_RECALL_LIMIT)
            } else {
                ttl
            };
        let mut next = CooldownEntry {
            expiry,
            origin,
            remember_until: now + ttl,
        };
        if let Some(old) = previous {
            next.remember_until = next.remember_until.max(old.remember_until);
        }
        // Max-preserving: a concurrent request that resolved its route before
        // an escalated quota cooldown landed must not weaken it with a short
        // default TTL, and a shorter health write must never strip a Quota tag.
        if let Some(old) = previous.filter(|old| now < old.expiry) {
            next.expiry = expiry.max(old.expiry);
            if old.origin == CooldownOrigin::Quota
                || (origin != CooldownOrigin::Quota && old.expiry > expiry)
            {
                next.origin = old.origin;
            }
        }
        map.insert(key, next);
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
            if let Some(entry) = map.get(&key).copied() {
                if now < entry.expiry {
                    return false;
                }
                if now < entry.remember_until {
                    return true;
                }
            } else {
                return true;
            }
        }
        // Slow path: take write lock only to remove the expired entry.
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get(&key).copied() {
            if now < entry.expiry {
                return false;
            }
            if now >= entry.remember_until {
                map.remove(&key);
            }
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
        let entry = map.get(&(name.to_string(), account_ref.map(|s| s.to_string())))?;
        // Some(expiry - now) only while the cooldown is still active.
        entry
            .expiry
            .checked_duration_since(now)
            .filter(|remaining| !remaining.is_zero())
    }

    /// Read-only origin tag for an active cooldown (`None` when healthy/expired).
    pub fn cooldown_origin(
        &self,
        name: &str,
        account_ref: Option<&str>,
        now: std::time::Instant,
    ) -> Option<CooldownOrigin> {
        let map = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let entry = map.get(&(name.to_string(), account_ref.map(|s| s.to_string())))?;
        (now < entry.expiry).then_some(entry.origin)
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

    pub(crate) fn try_engage_guard(
        &self,
        route_key: &str,
        now: std::time::Instant,
        window_secs: u64,
    ) -> Option<ImageBypassGuard> {
        let engagement = self.try_engage(route_key, now, window_secs)?;
        Some(ImageBypassGuard::new(self.clone(), engagement))
    }
}

/// RAII guard for a per-route D3 cooldown-bypass slot. Refunds the engagement
/// automatically on `Drop` unless marked dispatched (directly or via the bound
/// dispatch flag), guaranteeing zero-dispatch early exits cannot consume the
/// route's cooldown-bypass budget.
#[derive(Debug)]
pub(crate) struct ImageBypassGuard {
    ledger: ImageBypassLedger,
    engagement: Option<ImageBypassEngagement>,
    dispatched: bool,
    dispatched_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl ImageBypassGuard {
    pub(crate) fn new(ledger: ImageBypassLedger, engagement: ImageBypassEngagement) -> Self {
        Self {
            ledger,
            engagement: Some(engagement),
            dispatched: false,
            dispatched_flag: None,
        }
    }

    pub(crate) fn bind_dispatched_flag(&mut self, flag: Arc<std::sync::atomic::AtomicBool>) {
        self.dispatched_flag = Some(flag);
    }

    #[cfg(test)]
    pub(crate) fn mark_dispatched(&mut self) {
        self.dispatched = true;
    }

    fn was_dispatched(&self) -> bool {
        self.dispatched
            || self
                .dispatched_flag
                .as_ref()
                .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
    }

    #[cfg(test)]
    pub(crate) fn refund_if_undispatched(&mut self) -> bool {
        if self.was_dispatched() {
            return false;
        }
        self.engagement
            .take()
            .is_some_and(|engagement| self.ledger.refund(&engagement))
    }
}

impl Drop for ImageBypassGuard {
    fn drop(&mut self) {
        if !self.was_dispatched()
            && let Some(engagement) = self.engagement.take()
        {
            self.ledger.refund(&engagement);
        }
    }
}

/// Apply provider-health cooldown filter to a sorted-by-priority provider
/// list. Cooled entries are excluded whenever at least one healthy binding is
/// present. When every candidate in a multi-provider route is cooled down,
/// only the last soft/probeable (`origin != Quota`) entry is retained as a
/// last-resort probe; hard `Quota`-cooled bindings are never resurrected when
/// survivors exist or alongside other cooled candidates. Single-provider routes
/// (`entries.len() == 1`) retain their sole entry as a probe so direct
/// upstream status/Retry-After handling continues to function consistently.
pub fn apply_health_cooldown_filter(
    entries: Vec<ProviderEntry>,
    health: &ProviderHealthStore,
    now: std::time::Instant,
) -> (Vec<ProviderEntry>, Vec<ProviderEntry>) {
    if entries.is_empty() {
        return (entries, Vec::new());
    }
    let single_provider = entries.len() == 1;
    let mut survivors = Vec::with_capacity(entries.len());
    let mut cooled: Vec<(ProviderEntry, CooldownOrigin)> = Vec::new();
    for entry in entries {
        if health.is_healthy(&entry.name, entry.account_ref.as_deref(), now) {
            survivors.push(entry);
        } else {
            let origin = health
                .cooldown_origin(&entry.name, entry.account_ref.as_deref(), now)
                .unwrap_or(CooldownOrigin::Health);
            cooled.push((entry, origin));
        }
    }
    if survivors.is_empty() {
        if let Some(keep_idx) = cooled
            .iter()
            .rposition(|(_, origin)| *origin != CooldownOrigin::Quota)
        {
            let (last_resort, _) = cooled.remove(keep_idx);
            survivors.push(last_resort);
        } else if single_provider && let Some((sole_entry, _)) = cooled.pop() {
            survivors.push(sole_entry);
        }
    }
    let excluded = cooled.into_iter().map(|(entry, _)| entry).collect();
    (survivors, excluded)
}

fn wildcard_specificity_key(
    pattern: &str,
) -> (
    std::cmp::Reverse<usize>,
    usize,
    std::cmp::Reverse<usize>,
    &str,
) {
    let wildcard_count = pattern.bytes().filter(|&b| b == b'*').count();
    let literal_chars = pattern.len().saturating_sub(wildcard_count);
    (
        std::cmp::Reverse(literal_chars),
        wildcard_count,
        std::cmp::Reverse(pattern.len()),
        pattern,
    )
}

fn best_glob_route<'a>(
    routes: &'a HashMap<String, Vec<ProviderConfig>>,
    model: &str,
) -> Option<(&'a str, &'a Vec<ProviderConfig>)> {
    routes
        .iter()
        .filter(|(pattern, _)| glob_match(pattern, model))
        .min_by(|(a, _), (b, _)| wildcard_specificity_key(a).cmp(&wildcard_specificity_key(b)))
        .map(|(pattern, providers)| (pattern.as_str(), providers))
}

fn match_configured_route<'a>(
    config: &'a ModelWardenConfig,
    aliases: &BTreeMap<String, String>,
    model: &str,
) -> Option<(Option<String>, &'a str, &'a Vec<ProviderConfig>)> {
    if let Some((key, providers)) = config.route.get_key_value(model) {
        return Some((Some(model.to_string()), key.as_str(), providers));
    }
    // Alias resolution sits between exact-key and glob fallback:
    // exact route key > alias > glob. The alias target is a validated
    // literal route key, so it is resolved by exact key only — never via
    // glob — and a missing target yields None without glob fallthrough.
    if let Some(target) = aliases.get(model) {
        return config
            .route
            .get_key_value(target)
            .map(|(key, providers)| (Some(target.clone()), key.as_str(), providers));
    }
    best_glob_route(&config.route, model).map(|(pattern, providers)| (None, pattern, providers))
}

pub fn resolve_route(config: &ModelWardenConfig, model: &str) -> Option<Vec<ProviderEntry>> {
    let aliases = config.effective_model_aliases();
    let (_, _, providers) = match_configured_route(config, &aliases, model)?;
    Some(provider_entries(config, providers))
}

fn provider_entries(
    config: &ModelWardenConfig,
    providers: &[ProviderConfig],
) -> Vec<ProviderEntry> {
    let mut entries: Vec<ProviderEntry> = providers
        .iter()
        .filter(|provider| provider.enabled)
        .filter_map(|provider| match config.resolve_provider_config(provider) {
            Ok(provider) => Some(provider),
            Err(error) => {
                tracing::error!(error, "skipping invalid provider reference");
                None
            }
        })
        .map(|provider| {
            let chatgpt_subscription = crate::dashboard_catalog::is_trusted_chatgpt_provider(
                &config.provider_security,
                &provider,
            );
            ProviderEntry {
                name: provider.name.clone(),
                endpoint: provider.endpoint.clone(),
                api_key: provider.api_key.clone(),
                api_keys: provider.api_keys.clone(),
                context_window: provider.context_window,
                context_window_source: provider
                    .context_window
                    .map(|_| mw_core::types::ContextWindowSource::Configured),
                transport_inferred: provider.transport_inferred,
                auth: provider.auth.clone(),
                auth_style: provider.auth_style.clone(),
                format: provider.format.clone(),
                priority: provider.priority,
                model: provider.model.clone(),
                chatgpt_subscription,
                claude_subscription_endpoint: config
                    .provider_security
                    .is_trusted_anthropic_endpoint(&provider.endpoint),
                account_ref: config
                    .provider_account_ref(&provider)
                    .map(|s| s.to_string()),
                time_schedule: provider.time_schedule.clone(),
                thinking_profile: if config.enabled {
                    crate::thinking_profiles::profile_for_provider_scoped(
                        &provider.endpoint,
                        provider.thinking.as_ref(),
                        &provider.model,
                        chatgpt_subscription,
                        None,
                        config.proxy.learned_thinking_max_age_days,
                    )
                } else {
                    None
                },
                transparent_forward: !config.enabled,
                thinking_rounding: config.proxy.rounding_policy(),
                // The plain config-declared path has no discovery data here.
                thinking_wire: crate::thinking_wire::operator_wire(&provider),
                output_limit: None,
                native_thinking_budgets: config.proxy.native_thinking_budgets,
                post_quantum_key_exchange: provider.post_quantum_key_exchange,
                session_header: provider.session_header.clone(),
                parameter_overrides: provider.resolved_parameters.clone(),
            }
        })
        .collect();
    entries.sort_by_key(|entry| entry.priority);
    entries
}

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

#[derive(Clone, Debug)]
pub struct ResolvedRoute {
    pub providers: Vec<ProviderConfig>,
    pub resolved_at: i64,
    /// Matched canonical route key captured at resolution time. `Some` for
    /// exact-key and alias matches, `None` for glob matches (the raw
    /// requested name is kept). Populated only on cache insertion; cache
    /// hits carry it forward without re-resolution.
    pub canonical: Option<String>,
    /// Matched config-route KEY (exact: the requested name; alias: the
    /// target route key; glob: the matched pattern key). Unlike `canonical`
    /// this is always `Some` for any successful resolution — P5 schedule
    /// scoping uses it to bind time-window rules to the route that owns
    /// them. Populated only on cache insertion; cache hits carry it forward.
    pub route_key: Option<String>,
    /// Opaque credential generation paired with the config that produced
    /// this mapping. A source-only credential rotation changes this Arc even
    /// when the serialized config and route TTL are unchanged.
    pub credential_generation: Arc<PreparedProviderCredentials>,
    /// True when the matched route has at least one configured binding and
    /// every binding in that route has `enabled == false`.
    pub all_bindings_disabled: bool,
}

/// Result of [`resolve_route_mapping`]: the resolved provider configs, the
/// matched canonical route key, and the matched config-route KEY. Canonical
/// is the requested name itself for exact-key matches, the alias target for
/// alias matches, and `None` for glob matches; `route_key` is always the
/// matched config-route key (for glob matches: the matched pattern).
#[derive(Clone, Debug)]
pub(crate) struct RouteMapping {
    pub canonical: Option<String>,
    pub route_key: Option<String>,
    pub providers: Vec<ProviderConfig>,
    pub all_bindings_disabled: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CachedProviderCredential {
    pub api_key: String,
    pub endpoint: String,
}

#[derive(Clone)]
pub struct ResolvedProvider {
    pub credential: CachedProviderCredential,
    pub resolved_at: i64,
    credential_generation: Arc<PreparedProviderCredentials>,
}

impl std::fmt::Debug for ResolvedProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResolvedProvider")
            .field("credential", &"[REDACTED]")
            .field("resolved_at", &self.resolved_at)
            .field("credential_generation", &self.credential_generation)
            .finish()
    }
}

pub type RouteCache = Arc<RwLock<HashMap<String, ResolvedRoute>>>;
pub type ProviderCache = Arc<RwLock<HashMap<String, ResolvedProvider>>>;
/// Sanitized `alias → route key` snapshot shared via app state and rebuilt by
/// [`on_config_applied`] at every config-apply site.
pub type EffectiveModelAliases = Arc<std::sync::RwLock<BTreeMap<String, String>>>;
/// Compiled time-window schedule snapshot shared via app state and rebuilt by
/// [`on_config_applied`] at every config-apply site. Crons/timezone are
/// parsed once here — never per request.
pub type CompiledSchedulesHandle = Arc<std::sync::RwLock<mw_core::config::CompiledSchedules>>;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use tokio::sync::RwLock;

/// Full routing resolution result: the matched canonical route key, the
/// priority-ordered providers that survived health-cooldown AND time-window
/// evaluation, the set of identities excluded purely by time rules (keyed
/// `(name, account_ref)`; empty when nothing was time-excluded), and the
/// pre-filter starvation probe described on [`RouteResolution::
/// unfiltered_has_capable`].
#[derive(Clone, Debug)]
pub struct RouteResolution {
    pub canonical: Option<String>,
    /// Matched config-route KEY (see [`ResolvedRoute::route_key`]) — the
    /// route identity retained for diagnostics and alias/glob resolution.
    pub route_key: Option<String>,
    pub providers: Vec<ProviderEntry>,
    pub time_excluded_names: BTreeSet<(String, Option<String>)>,
    /// Bindings dropped by the health-cooldown filter, in priority order,
    /// carried so a terminal failure can record WHY they were never
    /// attempted. The last-resort entry never lands here (always retained).
    pub cooldown_excluded: Vec<ProviderEntry>,
    /// The subset of the health-filtered survivors dropped by time-window
    /// evaluation, carrying name/priority/model for skip records. Empty
    /// when no schedules apply.
    pub time_excluded_entries: Vec<ProviderEntry>,
    /// Authenticated, per-binding catalog metadata for the matched route.
    /// Request planning uses this only when the operator did not declare the
    /// corresponding capability or context window.
    pub capability_snapshots: Vec<mw_core::types::RouteProviderDiscoverySnapshot>,
    /// Whether ANY entry in the priority-sorted list satisfied the planner's
    /// image-capability predicate BEFORE health-cooldown filtering ran.
    /// Computed between the sort (`entries.sort_by_key`) and
    /// [`apply_health_cooldown_filter`]: the filter drops information, so
    /// post-filter starvation ("a capable entry existed but every survivor
    /// is incapable") can only be detected here. Consumers use this to gate
    /// D3's single cooldown-bypass re-resolution — never as a plan truth of
    /// its own (planner truth remains
    /// [`crate::request_analysis::partition_image_capability`]).
    pub unfiltered_has_capable: bool,
    /// True when the matched route has at least one configured binding and
    /// every binding has `enabled == false`. Handlers return a dedicated
    /// operator-visible 503 explaining all bindings are disabled instead of
    /// falling through to a generic upstream failure.
    pub all_bindings_disabled: bool,
}

/// Rebuilds derived routing state after a config apply: snapshots the
/// sanitized alias map from the newly-applied config, recompiles the
/// time-window schedule snapshot, and clears the route and provider caches.
///
/// Call this at EVERY site that swaps in a new active config so future apply
/// sites cannot forget the derived-state refresh. Full `validate_config` runs
/// on dashboard mutations and watched reloads before the swap; heartbeat-
/// driven rewrites (`license_runtime.rs`) apply configs WITHOUT full
/// validation — for those paths `ModelWardenConfig::effective_model_aliases`
/// and `ModelWardenConfig::effective_provider_schedules` are load-bearing:
/// they drop dangling entries with a warning instead of failing the apply.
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
    provider_ref: &str,
    endpoint: &str,
    models_dev_provider: Option<&str>,
    model: &str,
) -> Option<mw_core::thinking::ThinkingProfile> {
    if !config.proxy.persist_discovered_facts {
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
    if !config.proxy.persist_discovered_facts {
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

pub async fn resolve_route_cached(
    state: &crate::server::AppState,
    model: &str,
) -> Option<Vec<ProviderEntry>> {
    resolve_route_cached_with_canonical_and_exclusions(state, model)
        .await
        .map(|resolution| resolution.providers)
}
/// Full routing resolution with time-window awareness: runs
/// [`mw_core::config::evaluate`] over the cooldown-filtered survivors using
/// the compiled snapshot from app state. The wall clock is read exactly ONCE
/// here (caller side of the pure evaluator), converted into the snapshot's
/// configured timezone. An unbuilt/defaulted snapshot carries no schedules,
/// so evaluation degrades to unrestricted pass-through by construction.
///
/// Returns [`RouteResolution`] with the canonical route key, the
/// priority-ordered providers that survived health-cooldown AND time-window
/// evaluation, the set of identities excluded purely by time rules, and the
/// pre-filter starvation probe (`unfiltered_has_capable`).
pub async fn resolve_route_cached_with_canonical_and_exclusions(
    state: &crate::server::AppState,
    model: &str,
) -> Option<RouteResolution> {
    resolve_route_inner(state, model, false).await
}

/// D3 starvation-bypass variant of
/// [`resolve_route_cached_with_canonical_and_exclusions`]: performs exactly
/// one full policy-path resolution with ONLY the health-cooldown filter
/// skipped. Priority sort, time-window schedule evaluation, and fresh
/// license-payload credential lookup all still run. The route and provider
/// caches are neither read nor written (no pollution, no stale credentials),
/// `provider_health` is never written, and no rate-limit/kill-switch/license
/// gate is consulted here — handlers check those once, upstream of any
/// resolution. Intended for the single image-relevant cooldown-bypass retry;
/// callers must not loop it.
pub async fn resolve_route_bypassing_health_cooldown(
    state: &crate::server::AppState,
    model: &str,
) -> Option<RouteResolution> {
    resolve_route_inner(state, model, true).await
}

async fn resolve_route_inner(
    state: &crate::server::AppState,
    model: &str,
    bypass_health_filter: bool,
) -> Option<RouteResolution> {
    let now = crate::response::current_unix_time();
    let config = state.config.read().await;
    // Capture the immutable credential generation while the matching config
    // read guard is held. Every provider in this request uses this snapshot,
    // even if a later publication rotates the state's current generation.
    let credential_generation = state.provider_credentials.snapshot();
    let route_ttl = config.cache.route_ttl_sec;
    let provider_ttl = config.cache.provider_ttl_sec;
    let aliases = state
        .effective_model_aliases
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .clone();

    // 1. Resolve Route Mapping. The bypass path neither reads nor writes the
    // route cache — its result must not pollute cache state, and it wants a
    // fresh mapping in case the cached entry predates capability changes.
    let (canonical, route_key, providers_config, all_bindings_disabled) = if bypass_health_filter {
        let resolved = resolve_route_mapping(&config, &aliases, model)?;
        (
            resolved.canonical,
            resolved.route_key,
            resolved.providers,
            resolved.all_bindings_disabled,
        )
    } else if route_ttl > 0 {
        let mut cache = state.route_cache.write().await;
        if let Some(entry) = cache.get(model) {
            if Arc::ptr_eq(&entry.credential_generation, &credential_generation)
                && now.saturating_sub(entry.resolved_at) < route_ttl.min(i64::MAX as u64) as i64
            {
                (
                    entry.canonical.clone(),
                    entry.route_key.clone(),
                    entry.providers.clone(),
                    entry.all_bindings_disabled,
                )
            } else {
                let resolved = resolve_route_mapping(&config, &aliases, model)?;
                cache.insert(
                    model.to_string(),
                    ResolvedRoute {
                        providers: resolved.providers.clone(),
                        resolved_at: now,
                        canonical: resolved.canonical.clone(),
                        route_key: resolved.route_key.clone(),
                        credential_generation: credential_generation.clone(),
                        all_bindings_disabled: resolved.all_bindings_disabled,
                    },
                );
                (
                    resolved.canonical,
                    resolved.route_key,
                    resolved.providers,
                    resolved.all_bindings_disabled,
                )
            }
        } else {
            let resolved = resolve_route_mapping(&config, &aliases, model)?;
            cache.insert(
                model.to_string(),
                ResolvedRoute {
                    providers: resolved.providers.clone(),
                    resolved_at: now,
                    canonical: resolved.canonical.clone(),
                    route_key: resolved.route_key.clone(),
                    credential_generation: credential_generation.clone(),
                    all_bindings_disabled: resolved.all_bindings_disabled,
                },
            );
            (
                resolved.canonical,
                resolved.route_key,
                resolved.providers,
                resolved.all_bindings_disabled,
            )
        }
    } else {
        let resolved = resolve_route_mapping(&config, &aliases, model)?;
        (
            resolved.canonical,
            resolved.route_key,
            resolved.providers,
            resolved.all_bindings_disabled,
        )
    };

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
    // Discovered per-binding context windows (megaplan W5 gate input): the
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
    let capability_snapshots = route_key
        .as_deref()
        .and_then(|key| route_discovery.snapshots.remove(key))
        .unwrap_or_default();
    let mut entries = Vec::new();
    for (binding_index, configured) in providers_config.iter().enumerate() {
        if !configured.enabled {
            continue;
        }
        let account_ref = config.provider_account_ref(configured).map(str::to_owned);
        let (p, local_credentials_ready) = match resolve_provider_config_with_credentials(
            &config,
            &credential_generation,
            configured,
        ) {
            Ok(provider) => (provider, true),
            Err(_) => {
                // Route mappings deliberately retain valid metadata for an
                // unavailable reference-backed account. A complete signed
                // credential may still authorize this slot below; otherwise
                // it fails closed without falling through as no-auth.
                (configured.clone(), false)
            }
        };
        let (api_key, endpoint) = if p.auth.is_some()
            || p.auth_style
                .as_ref()
                .is_some_and(|style| matches!(style, mw_core::config::ProviderAuthStyle::None))
            || bypass_health_filter
        {
            (p.api_key.clone(), p.endpoint.clone())
        } else if provider_ttl > 0 {
            let mut cache = state.provider_cache.write().await;
            let cache_key = format!("{}:{:?}:{:?}", p.name, p.format, account_ref);
            let current = CachedProviderCredential {
                api_key: p.api_key.clone(),
                endpoint: p.endpoint.clone(),
            };
            if let Some(entry) = cache.get(&cache_key) {
                if Arc::ptr_eq(&entry.credential_generation, &credential_generation)
                    && entry.credential == current
                    && now.saturating_sub(entry.resolved_at)
                        < provider_ttl.min(i64::MAX as u64) as i64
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
            (p.api_key.clone(), p.endpoint.clone())
        };

        if !local_credentials_ready {
            tracing::warn!(
                provider = %p.name,
                account_ref = account_ref.as_deref().unwrap_or(""),
                "provider credential source is unavailable"
            );
            continue;
        }

        let catalog_limit = state
            .dashboard_catalogs
            .metadata(&config.provider_security, &p);
        let provider_ref = configured
            .provider_ref
            .as_deref()
            .unwrap_or(configured.name.as_str());
        // `DiscoveryState::current` already proved this snapshot belongs to
        // the active config and credential generation. Only a Known snapshot
        // may supply its numeric context; other states are disposition
        // evidence, and trusted ChatGPT uses the explicit conservative floor.
        let binding_snapshot = capability_snapshots.iter().find(|snapshot| {
            snapshot.binding_index == binding_index
                && snapshot.provider_ref == provider_ref
                && snapshot.priority == configured.priority
        });
        let catalog_thinking = catalog_limit
            .as_ref()
            .and_then(crate::thinking_profiles::profile_from_discovered_limit);
        let chatgpt_subscription =
            crate::dashboard_catalog::is_trusted_chatgpt_provider(&config.provider_security, &p);
        let chatgpt_fallback_allowed = state
            .dashboard_catalogs
            .allows_subscription_fallback(&config.provider_security, &p);
        let binding_context = binding_snapshot.and_then(|snapshot| {
            matches!(
                &snapshot.observation_status,
                mw_core::types::DiscoveryObservationStatus::Known
            )
            .then(|| snapshot.numeric_limits.get("context").copied())
            .flatten()
            .filter(|context| *context > 0)
        });
        // Heartbeat override collapse (megaplan W1): when the resolved
        // credential is NOT the account's primary key, the license payload
        // replaced it and the rotation pool is exactly that one credential
        // (portal-signed accounts are size-1). Same staleness tolerance as
        // the credential itself on provider-cache hits; a pathological
        // equal-value override keeps the operator pool whose head IS that
        // key — benign, the secondaries are the same account's keys.
        let api_keys = if !api_key.is_empty() && api_key != p.api_key {
            vec![api_key.clone()]
        } else {
            p.api_keys.clone()
        };
        // C5: when live discovery has no profile for this model, a fresh
        // provider fact for THIS binding fills the gap below the live report
        // (and below the authenticated catalog) but above the built-in seed.
        let live_thinking = discovered_thinking_profiles
            .get(p.model.trim().to_ascii_lowercase().as_str())
            .cloned();
        let persisted_thinking = if live_thinking.is_none() {
            persisted_thinking_profile(
                &config,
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
        // The binding's own Known discovery snapshot is the first source of
        // its output limit, as it is of its context window above. The
        // `discovered_output` map comes from `model_discovered_limits`, which
        // production keeps empty (see `server::reset_discovery_stores`), so
        // without this the clamp never saw a live provider's limit: route
        // `mini` fell over to Haiku with pi's max_tokens 384000 and Anthropic
        // refused it (Worker, 2026-10-31, live on 3758 after b0b10460).
        let snapshot_output = binding_snapshot.and_then(|snapshot| {
            matches!(
                &snapshot.observation_status,
                mw_core::types::DiscoveryObservationStatus::Known
            )
            .then(|| snapshot.numeric_limits.get("output").copied())
            .flatten()
            .filter(|output| *output > 0)
        });
        let output_limit = snapshot_output.or_else(|| {
            binding_output_limit(&config, &p, provider_ref, &endpoint, &discovered_output)
        });
        // Trust follows the endpoint the binding will really call: a licence
        // credential may replace the configured one.
        let claude_subscription_endpoint = config
            .provider_security
            .is_trusted_anthropic_endpoint(&endpoint);
        let uses_configured_endpoint = p.endpoint == endpoint;
        entries.push(ProviderEntry {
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
            claude_subscription_endpoint,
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
                    chatgpt_subscription,
                    catalog_thinking.as_ref(),
                    live_thinking.as_ref(),
                    persisted_thinking.as_ref(),
                    config.proxy.learned_thinking_max_age_days,
                    config.proxy.catalog_over_guess,
                    || crate::thinking_profiles::catalog_profile_for_binding(&config, &p),
                )
                .or_else(|| {
                    if uses_configured_endpoint {
                        crate::thinking_profiles::public_openai_profile(&p)
                    } else {
                        None
                    }
                })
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
            post_quantum_key_exchange: p.post_quantum_key_exchange,
            session_header: p.session_header.clone(),
            parameter_overrides: p.resolved_parameters.clone(),
        });
        // Configured > discovered (megaplan W1.2 priority chain): only fill
        // the gap when the operator did not declare a window.
        if entries
            .last()
            .is_some_and(|entry| entry.context_window.is_none())
            && let Some((discovered, source)) = catalog_limit
                .as_ref()
                .map(|limit| limit.context)
                .filter(|context| *context > 0)
                .map(|context| (context, mw_core::types::ContextWindowSource::Catalog))
                .or_else(|| {
                    binding_context.map(|context| {
                        (
                            context,
                            mw_core::types::ContextWindowSource::AuthenticatedBinding,
                        )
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
            && let Some(entry) = entries.last_mut()
        {
            entry.context_window = Some(discovered);
            entry.context_window_source = Some(source);
        }
    }

    entries.sort_by_key(|e| e.priority);

    // Time-window evaluation MUST precede health-cooldown filtering so a
    // temporarily cooled open binding cannot be dropped assuming an inactive
    // backup binding remains available (which schedule evaluation then drops).
    let schedules = state
        .compiled_schedules
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    let now_local = chrono::Utc::now().with_timezone(&schedules.timezone);
    let outcome = mw_core::config::evaluate(
        &entries,
        &schedules,
        route_key.as_deref(),
        canonical.as_deref(),
        model,
        now_local,
    );
    if !outcome.time_excluded_names.is_empty() {
        tracing::debug!(
            route = %model,
            excluded = ?outcome.time_excluded_names,
            "providers excluded by time-window schedules"
        );
    }

    // Starvation probe (D3): runs AFTER schedule evaluation and BEFORE
    // health-cooldown filtering so schedule-excluded candidates never count as
    // starved by health cooldown while cooled schedule-eligible candidates do.
    let unfiltered_has_capable = outcome.ordered_eligible.iter().any(|entry| {
        crate::request_analysis::entry_is_image_capable_with_discovery(
            &config,
            entry,
            &capability_snapshots,
        )
    });

    let (entries, cooldown_excluded) = if bypass_health_filter {
        tracing::debug!(
            route = %model,
            unfiltered_has_capable,
            "bypassing health-cooldown filter for image-starvation retry"
        );
        (outcome.ordered_eligible, Vec::new())
    } else {
        apply_health_cooldown_filter(
            outcome.ordered_eligible,
            &state.provider_health,
            std::time::Instant::now(),
        )
    };
    Some(RouteResolution {
        canonical,
        route_key,
        providers: entries,
        time_excluded_names: outcome.time_excluded_names,
        cooldown_excluded,
        time_excluded_entries: outcome.time_excluded_entries,
        capability_snapshots,
        unfiltered_has_capable,
        all_bindings_disabled,
    })
}

fn resolve_route_mapping(
    config: &ModelWardenConfig,
    aliases: &BTreeMap<String, String>,
    model: &str,
) -> Option<RouteMapping> {
    let (canonical, route_key, providers) = match_configured_route(config, aliases, model)?;
    let all_bindings_disabled = mw_core::config::all_route_bindings_disabled(providers);
    Some(RouteMapping {
        canonical,
        route_key: Some(route_key.to_string()),
        providers: providers
            .iter()
            .filter_map(
                |provider| match resolve_provider_metadata_for_routing(config, provider) {
                    Ok(provider) => Some(provider),
                    Err(error) => {
                        tracing::error!(route = route_key, error, "invalid provider reference");
                        None
                    }
                },
            )
            .collect(),
        all_bindings_disabled,
    })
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

#[cfg(test)]
mod tests {
    use mw_core::config::ModelWardenConfig;
    use mw_core::types::ProviderFormat;
    use std::time::Duration;

    use super::*;

    #[test]
    fn seeded_transient_recall_respects_consecutive_failures_quota_and_healing() {
        const SEED: u64 = 29_242_045;
        let mut sample = SEED;
        let now = std::time::Instant::now();
        for case in 0..128 {
            sample = sample.wrapping_mul(6364136223846793005).wrapping_add(1);
            let full = Duration::from_secs(match case % 5 {
                0 => 1,
                1 => 5,
                _ => 6 + (sample >> 32) % 600,
            });
            let quick = full.min(Duration::from_secs(5));
            let store = ProviderHealthStore::new(full.as_secs());
            let label = format!("seed={SEED} case={case} full={full:?}");
            store.record_transient_failure("p", Some("a"), now, full);
            assert_eq!(
                store.cooldown_remaining("p", Some("a"), now),
                Some(quick),
                "{label}"
            );
            assert!(store.is_healthy("p", Some("b"), now), "{label}");
            let recalled = now + quick;
            assert!(store.is_healthy("p", Some("a"), recalled), "{label}");

            store.record_transient_failure("p", Some("a"), recalled, full);
            assert_eq!(
                store.cooldown_remaining("p", Some("a"), recalled),
                Some(full),
                "{label}"
            );
            let quota = full + Duration::from_secs(600);
            store.record_failure_with_origin(
                "p",
                Some("a"),
                recalled,
                quota,
                CooldownOrigin::Quota,
            );
            store.record_transient_failure("p", Some("a"), recalled, full);
            assert_eq!(
                store.cooldown_remaining("p", Some("a"), recalled),
                Some(quota),
                "{label}"
            );
            assert_eq!(
                store.cooldown_origin("p", Some("a"), recalled),
                Some(CooldownOrigin::Quota),
                "{label}"
            );

            store.clear_entry("p", Some("a"));
            assert!(store.is_healthy("p", Some("a"), recalled), "{label}");
            store.record_transient_failure("p", Some("a"), recalled, full);
            assert_eq!(
                store.cooldown_remaining("p", Some("a"), recalled),
                Some(quick),
                "{label}"
            );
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
                "log_dir": "/tmp/modelwarden-proxy-route-test",
                "retention_days": 7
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

    #[test]
    fn resolve_route_prefers_exact_match_over_wildcard_and_sorts_by_priority() {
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

        let providers = resolve_route(&config, "claude-sonnet-4").expect("route should resolve");

        assert_eq!(providers.len(), 2);
        assert_eq!(providers[0].name, "exact-primary");
        assert_eq!(providers[1].name, "exact-secondary");
        assert_eq!(providers[0].format, ProviderFormat::Anthropic);
        assert_eq!(providers[1].format, ProviderFormat::OpenAI);
    }

    #[test]
    fn resolve_route_uses_wildcard_when_no_exact_match() {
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

        let providers = resolve_route(&config, "gpt-4o-mini").expect("wildcard should resolve");

        assert_eq!(providers.len(), 2);
        assert_eq!(providers[0].name, "fast-openai");
        assert_eq!(providers[1].name, "slow-openai");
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

        assert!(resolve_route(&config, "gpt-4o").is_none());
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
        assert_eq!(via_alias.providers.len(), 1);
        assert_eq!(via_alias.providers[0].name, "surveyor-provider");
        assert_eq!(via_alias.canonical.as_deref(), Some("surveyor"));

        // Exact target key resolution is unchanged; canonical is identity.
        let direct =
            resolve_route_mapping(&config, &aliases, "surveyor").expect("exact should resolve");
        assert_eq!(direct.canonical.as_deref(), Some("surveyor"));
        assert_eq!(direct.providers.len(), via_alias.providers.len());
        for (direct_provider, alias_provider) in
            direct.providers.iter().zip(via_alias.providers.iter())
        {
            assert_eq!(direct_provider.name, alias_provider.name);
            assert_eq!(direct_provider.endpoint, alias_provider.endpoint);
            assert_eq!(direct_provider.api_key, alias_provider.api_key);
            assert_eq!(direct_provider.format, alias_provider.format);
            assert_eq!(direct_provider.priority, alias_provider.priority);
        }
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
        assert_eq!(resolved.providers.len(), 1);
        assert_eq!(resolved.providers[0].name, "exact-provider");
        assert_eq!(resolved.canonical.as_deref(), Some("surveyor"));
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
        assert_eq!(resolved.providers.len(), 1);
        assert_eq!(resolved.providers[0].name, "wildcard-provider");
        // Glob matches carry no canonical key; raw requested name is kept.
        assert!(resolved.canonical.is_none());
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
        assert_eq!(resolved.providers.len(), 1);
        assert_eq!(resolved.providers[0].name, "surveyor-provider");
        // Exact-key match: canonical is the requested name itself.
        assert_eq!(resolved.canonical.as_deref(), Some("surveyor"));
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
        let first = crate::route::resolve_route_cached(&state, "explore")
            .await
            .expect("first resolution should succeed");
        assert_eq!(first[0].name, "surveyor-provider");

        // Mutate config so a re-resolution would fail (route gone): proves
        // the second request is served from cache without re-resolution.
        state.config.write().await.route.clear();

        let second = crate::route::resolve_route_cached(&state, "explore")
            .await
            .expect("cache hit should serve without re-resolution");
        assert_eq!(second[0].name, "surveyor-provider");

        // Canonical captured at insertion survives the hit path untouched.
        let cached = state.route_cache.read().await;
        let entry = cached.get("explore").expect("cache entry exists");
        assert_eq!(entry.canonical.as_deref(), Some("surveyor"));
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
            resolve_route(&config, "custom-auth").unwrap()[0].auth_style,
            Some(ProviderAuthStyle::XApiKey)
        );
        let state = crate::server::test_state(config);
        let cold = resolve_route_cached(&state, "custom-auth").await.unwrap();
        assert_eq!(cold[0].auth_style, Some(ProviderAuthStyle::XApiKey));
        let cached_at = crate::response::current_unix_time() - 1;
        state
            .route_cache
            .write()
            .await
            .get_mut("custom-auth")
            .unwrap()
            .resolved_at = cached_at;
        let warm = resolve_route_cached(&state, "custom-auth").await.unwrap();
        assert_eq!(warm[0].auth_style, Some(ProviderAuthStyle::XApiKey));
        assert_eq!(
            state.route_cache.read().await["custom-auth"].resolved_at,
            cached_at
        );
        // Cached routing metadata never revives deleted credential authority.
        // Deliberately skip the ordinary publication/cache-clear hook here to
        // prove the per-request credential check also rejects a missing owner.
        state.config.write().await.provider_accounts.clear();
        assert!(
            resolve_route_cached(&state, "custom-auth")
                .await
                .unwrap()
                .is_empty()
        );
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

        assert!(
            crate::route::resolve_route_cached(&state, "gpt-4o")
                .await
                .is_some()
        );
        let cached = state.route_cache.read().await;
        let entry = cached.get("gpt-4o").expect("cache entry exists");
        assert!(entry.canonical.is_none());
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
            "audit": {"log_dir": "/tmp/modelwarden-pool-test", "retention_days": 7}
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

        let first = resolve_route_cached(&state, "gpt-4o").await.unwrap();
        assert_eq!(first[0].api_key, "source-key-a");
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

        let second = resolve_route_cached(&state, "gpt-4o").await.unwrap();
        assert_eq!(second[0].api_key, "source-key-b");
        assert_eq!(second[0].api_keys, vec!["source-key-b"]);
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
    async fn unavailable_local_reference_fails_closed() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let absent = directory.path().join("absent-provider-key");
        let config = protected_pool_config(Some(absent), Vec::new());
        let state = crate::server::test_state(config);

        let unavailable = resolve_route_cached(&state, "gpt-4o").await.unwrap();
        assert!(unavailable.is_empty());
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
                post_quantum_key_exchange: None,
                session_header: None,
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

        let entries = resolve_route_cached(&state, "public").await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].endpoint, "https://public.example/v1");
        assert_eq!(entries[0].api_key, "");
        assert!(entries[0].api_keys.is_empty());
        assert_eq!(entries[0].auth_style, Some(ProviderAuthStyle::None));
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

        let entries = resolve_route_cached(&state, "gpt-4o").await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].api_key, "");
        assert_eq!(entries[0].api_keys, vec!["pool-a", "pool-b"]);
    }

    #[test]
    fn pool_and_configured_context_reach_route_entries() {
        let config = pool_config();
        let entries = resolve_route(&config, "gpt-4o").expect("route resolves");
        assert_eq!(entries.len(), 1);
        // api_key first, then pool order (megaplan W1 effective_api_keys).
        assert_eq!(
            entries[0].api_keys,
            vec![
                "sk-primary".to_string(),
                "sk-b".to_string(),
                "sk-c".to_string()
            ]
        );
        assert_eq!(entries[0].api_key, "sk-primary");
        assert_eq!(entries[0].context_window, Some(262144));
        assert_eq!(
            entries[0].context_window_source,
            Some(mw_core::types::ContextWindowSource::Configured)
        );
    }

    /// C1: the operator's rounding policy reaches the forward path on the
    /// resolved binding, and a default operator keeps the default policy (so
    /// audit payloads stay unchanged).
    #[test]
    fn thinking_rounding_policy_reaches_route_entries() {
        let mut config = pool_config();
        let entries = resolve_route(&config, "gpt-4o").expect("route resolves");
        assert_eq!(
            entries[0].thinking_rounding,
            mw_core::thinking::RoundingPolicy::NEAREST
        );
        assert!(entries[0].thinking_rounding.is_default());

        config.proxy.thinking_rounding = mw_core::thinking::RoundingMode::Ceiling;
        config.proxy.thinking_rounding_tie = mw_core::thinking::RoundingTie::Down;
        let entries = resolve_route(&config, "gpt-4o").expect("route resolves");
        assert_eq!(
            entries[0].thinking_rounding,
            mw_core::thinking::RoundingPolicy {
                mode: mw_core::thinking::RoundingMode::Ceiling,
                tie: mw_core::thinking::RoundingTie::Down,
            }
        );
        // The policy is omitted from a serialized entry when it is the default
        // and present when it is not, so audit payloads only grow on opt-in.
        let serialized = serde_json::to_value(&entries[0]).expect("serialize");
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
        let resolution = resolve_route_cached_with_canonical_and_exclusions(&state, "gpt-4o").await;
        let resolution = resolution.expect("resolution");
        // The configured declaration (262144) WINS over discovered 4096.
        assert_eq!(resolution.providers[0].context_window, Some(262144));
        assert_eq!(
            resolution.providers[0].context_window_source,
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
        let resolution = resolve_route_cached_with_canonical_and_exclusions(&state, "gpt-4o")
            .await
            .expect("resolution");
        assert_eq!(resolution.providers[0].context_window, Some(4096));
        assert_eq!(
            resolution.providers[0].context_window_source,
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
        let resolution = resolve_route_cached_with_canonical_and_exclusions(&state, "gpt-4o")
            .await
            .expect("resolution");
        assert_eq!(resolution.providers[0].context_window, None);
        assert_eq!(resolution.providers[0].context_window_source, None);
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
            "audit": {"log_dir": "/tmp/modelwarden-gate-test", "retention_days": 7},
            "cache": {"route_ttl_sec": 0, "provider_ttl_sec": 0}
        });
        // The gate is on by default.
        let config: ModelWardenConfig =
            serde_json::from_value(value.clone()).expect("gate test config");
        assert!(config.proxy.models_dev_context_gate);
        let state = crate::server::test_state(config);
        let resolution =
            resolve_route_cached_with_canonical_and_exclusions(&state, "fixture-gate-model")
                .await
                .expect("resolution");
        assert_eq!(resolution.providers[0].context_window, Some(65_536));
        assert_eq!(
            resolution.providers[0].context_window_source,
            Some(mw_core::types::ContextWindowSource::ModelsDev),
            "the catalog fills the gate when no provider report exists"
        );

        // With the switch off, the window stays unknown (never gated).
        value["proxy"] = serde_json::json!({"models_dev_context_gate": false});
        let config: ModelWardenConfig = serde_json::from_value(value).expect("gate test config");
        let state = crate::server::test_state(config);
        let resolution =
            resolve_route_cached_with_canonical_and_exclusions(&state, "fixture-gate-model")
                .await
                .expect("resolution");
        assert_eq!(
            resolution.providers[0].context_window, None,
            "the switch off leaves the request ungated"
        );
        assert_eq!(resolution.providers[0].context_window_source, None);

        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap() = saved;
    }

    fn route_snapshot(
        status: mw_core::types::DiscoveryObservationStatus,
        context: Option<u64>,
    ) -> mw_core::types::RouteProviderDiscoverySnapshot {
        let mut numeric_limits = std::collections::HashMap::new();
        if let Some(context) = context {
            numeric_limits.insert("context".into(), context);
        }
        mw_core::types::RouteProviderDiscoverySnapshot {
            route_key: "gpt-4o".into(),
            binding_index: 0,
            provider_ref: "m1".into(),
            priority: 1,
            observation_status: status,
            numeric_limits,
            capabilities: None,
        }
    }

    #[tokio::test]
    async fn authenticated_binding_snapshot_supplies_runtime_context_gate_limit() {
        let mut config = pool_config();
        config.provider_models.get_mut("m1").unwrap().context_window = None;
        let state = crate::server::test_state(config);
        state
            .route_provider_discovery_snapshots
            .write()
            .unwrap()
            .insert(
                "gpt-4o".into(),
                vec![route_snapshot(
                    mw_core::types::DiscoveryObservationStatus::Known,
                    Some(220_000),
                )],
            );

        let resolution = resolve_route_cached_with_canonical_and_exclusions(&state, "gpt-4o")
            .await
            .expect("route should resolve");
        assert_eq!(resolution.providers[0].context_window, Some(220_000));
        assert_eq!(
            resolution.providers[0].context_window_source,
            Some(mw_core::types::ContextWindowSource::AuthenticatedBinding)
        );
        assert_eq!(resolution.capability_snapshots.len(), 1);
    }

    #[tokio::test]
    async fn configured_context_wins_over_authenticated_binding_snapshot() {
        let state = crate::server::test_state(pool_config());
        state
            .route_provider_discovery_snapshots
            .write()
            .unwrap()
            .insert(
                "gpt-4o".into(),
                vec![route_snapshot(
                    mw_core::types::DiscoveryObservationStatus::Known,
                    Some(4_096),
                )],
            );

        let resolution = resolve_route_cached_with_canonical_and_exclusions(&state, "gpt-4o")
            .await
            .expect("route should resolve");
        assert_eq!(resolution.providers[0].context_window, Some(262_144));
        assert_eq!(
            resolution.providers[0].context_window_source,
            Some(mw_core::types::ContextWindowSource::Configured)
        );
    }

    /// The binding's Known discovery snapshot supplies its output limit, the
    /// source the max_tokens clamp needs live (`model_discovered_limits` stays
    /// empty in production). Every other status, a zero or absent output, and
    /// a snapshot of another binding (other provider_ref, or the same
    /// provider_ref at another binding index or priority) leave the limit to
    /// the remaining sources.
    #[tokio::test]
    async fn known_binding_snapshot_supplies_the_output_limit() {
        use mw_core::types::DiscoveryObservationStatus;

        let resolve = |snapshot: Option<mw_core::types::RouteProviderDiscoverySnapshot>| async move {
            let state = crate::server::test_state(pool_config());
            if let Some(snapshot) = snapshot {
                state
                    .route_provider_discovery_snapshots
                    .write()
                    .unwrap()
                    .insert("gpt-4o".into(), vec![snapshot]);
            }
            resolve_route_cached_with_canonical_and_exclusions(&state, "gpt-4o")
                .await
                .expect("route should resolve")
                .providers[0]
                .output_limit
        };
        let with_output = |status, output: Option<u64>| {
            let mut snapshot = route_snapshot(status, Some(220_000));
            if let Some(output) = output {
                snapshot.numeric_limits.insert("output".into(), output);
            }
            snapshot
        };

        let baseline = resolve(None).await;
        assert_ne!(
            baseline,
            Some(128_000),
            "the fixture has no other 128000 source"
        );
        assert_eq!(
            resolve(Some(with_output(
                DiscoveryObservationStatus::Known,
                Some(128_000)
            )))
            .await,
            Some(128_000)
        );
        for snapshot in [
            with_output(DiscoveryObservationStatus::Failed, Some(128_000)),
            with_output(DiscoveryObservationStatus::Unknown, Some(128_000)),
            with_output(DiscoveryObservationStatus::AuthFailed, Some(128_000)),
            with_output(DiscoveryObservationStatus::Blocked, Some(128_000)),
            with_output(DiscoveryObservationStatus::Known, Some(0)),
            with_output(DiscoveryObservationStatus::Known, None),
            {
                let mut other = with_output(DiscoveryObservationStatus::Known, Some(128_000));
                other.provider_ref = "different-model-binding".into();
                other
            },
            {
                let mut other = with_output(DiscoveryObservationStatus::Known, Some(128_000));
                other.binding_index = 1;
                other
            },
            {
                let mut other = with_output(DiscoveryObservationStatus::Known, Some(128_000));
                other.priority = 2;
                other
            },
        ] {
            assert_eq!(
                resolve(Some(snapshot.clone())).await,
                baseline,
                "{snapshot:?}"
            );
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
            "audit": {"log_dir": "unused", "retention_days": 1}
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
        let run = crate::model_discovery::discover_model_limits_with_credentials(
            config,
            state.provider_credentials.snapshot(),
            &crate::model_discovery::discovery_http_client(),
        )
        .await;
        state.discovery.publish(config, run);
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
            let resolution = resolve_route_cached_with_canonical_and_exclusions(&state, "mini")
                .await
                .expect("route should resolve");
            assert_eq!(
                resolution.providers[0].output_limit,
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
            assert_eq!(
                published.snapshots["mini"][0].observation_status, expected,
                "{label}: the snapshot keeps its own disposition"
            );
            let resolution = resolve_route_cached_with_canonical_and_exclusions(&state, "mini")
                .await
                .expect("route should resolve");
            assert_eq!(
                resolution.providers[0].output_limit,
                Some(128_000),
                "{label}: the persisted Known fact still supplies the limit"
            );
        }
    }

    /// Coordinator #4431: with the route mapping already cached (route TTL on),
    /// a Known output limit that discovery publishes afterwards applies on the
    /// very next ordinary resolution, with no cache clearing and no wait. The
    /// route cache holds only the mapping; the entry and its limit are rebuilt
    /// from the current discovery snapshot on every resolution.
    #[tokio::test]
    async fn an_output_limit_published_after_the_route_was_cached_applies_on_the_next_request() {
        use mw_core::types::DiscoveryObservationStatus;

        let mut config = pool_config();
        config.cache.route_ttl_sec = 120;
        let state = crate::server::test_state(config);
        state
            .route_provider_discovery_snapshots
            .write()
            .unwrap()
            .insert(
                "gpt-4o".into(),
                vec![route_snapshot(
                    DiscoveryObservationStatus::Unknown,
                    Some(220_000),
                )],
            );
        let before = resolve_route_cached_with_canonical_and_exclusions(&state, "gpt-4o")
            .await
            .expect("route should resolve")
            .providers[0]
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

        let mut published = route_snapshot(DiscoveryObservationStatus::Known, Some(220_000));
        published.numeric_limits.insert("output".into(), 128_000);
        state
            .route_provider_discovery_snapshots
            .write()
            .unwrap()
            .insert("gpt-4o".into(), vec![published]);
        let after = resolve_route_cached_with_canonical_and_exclusions(&state, "gpt-4o")
            .await
            .expect("route should resolve")
            .providers[0]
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
        use mw_core::types::DiscoveryObservationStatus;

        for mut snapshot in [
            route_snapshot(DiscoveryObservationStatus::Failed, Some(220_000)),
            route_snapshot(DiscoveryObservationStatus::Unknown, Some(220_000)),
            route_snapshot(DiscoveryObservationStatus::Known, Some(0)),
            route_snapshot(DiscoveryObservationStatus::Known, None),
        ] {
            let mut config = pool_config();
            config.provider_models.get_mut("m1").unwrap().context_window = None;
            let state = crate::server::test_state(config);
            state
                .route_provider_discovery_snapshots
                .write()
                .unwrap()
                .insert("gpt-4o".into(), vec![snapshot.clone()]);
            let resolution = resolve_route_cached_with_canonical_and_exclusions(&state, "gpt-4o")
                .await
                .expect("route should resolve");
            assert_eq!(resolution.providers[0].context_window, None);

            snapshot.observation_status = DiscoveryObservationStatus::Known;
            snapshot.numeric_limits.insert("context".into(), 220_000);
            snapshot.provider_ref = "different-model-binding".into();
            let state = crate::server::test_state({
                let mut config = pool_config();
                config.provider_models.get_mut("m1").unwrap().context_window = None;
                config
            });
            state
                .route_provider_discovery_snapshots
                .write()
                .unwrap()
                .insert("gpt-4o".into(), vec![snapshot]);
            let resolution = resolve_route_cached_with_canonical_and_exclusions(&state, "gpt-4o")
                .await
                .expect("route should resolve");
            assert_eq!(resolution.providers[0].context_window, None);
        }
    }

    #[tokio::test]
    async fn bypass_resolution_carries_pool_and_context() {
        let state = crate::server::test_state(pool_config());
        let resolution = resolve_route_cached_with_canonical_and_exclusions(&state, "gpt-4o").await;
        let resolution = resolution.expect("bypass resolution");
        assert_eq!(resolution.providers.len(), 1);
        assert_eq!(
            resolution.providers[0].api_keys,
            vec![
                "sk-primary".to_string(),
                "sk-b".to_string(),
                "sk-c".to_string()
            ]
        );
        assert_eq!(resolution.providers[0].context_window, Some(262144));
    }

    #[test]
    fn chatgpt_subscription_marker_comes_from_exact_trust_policy() {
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

        let providers = resolve_route(&config, "chatgpt").unwrap();
        assert!(providers[0].chatgpt_subscription);
        assert!(!providers[1].chatgpt_subscription);
        assert!(providers[2].chatgpt_subscription);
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
        let resolution = resolve_route_cached_with_canonical_and_exclusions(&state, "chatgpt")
            .await
            .expect("route should resolve");
        assert_eq!(
            resolution.providers[0].context_window,
            Some(crate::model_discovery::CHATGPT_UNDISCOVERED_CONTEXT_WINDOW)
        );
        assert_eq!(
            resolution.providers[0].context_window_source,
            Some(mw_core::types::ContextWindowSource::TrustedChatgptFallback)
        );
    }

    fn health_entry(name: &str, priority: u32, account_ref: Option<&str>) -> ProviderEntry {
        ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: name.into(),
            endpoint: format!("http://{name}.local"),
            api_key: "k".into(),
            auth: None,
            format: ProviderFormat::OpenAI,
            priority,
            model: String::new(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: account_ref.map(|s| s.to_string()),
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        }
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

    #[test]
    fn health_cooldown_filter_skips_cooled_first_chance_providers() {
        let store = ProviderHealthStore::new(30);
        let now = std::time::Instant::now();
        // Two providers: A=priority 1 (first-chance), B=priority 2 (last-resort).
        let entries = vec![health_entry("a", 1, None), health_entry("b", 2, None)];
        // Cool down A only.
        store.record_failure("a", None, now);
        let (survivors, excluded) = apply_health_cooldown_filter(entries, &store, now);
        // A skipped, B retained (and B is the last-resort so always retained
        // anyway). B tried first.
        assert_eq!(survivors.len(), 1);
        assert_eq!(survivors[0].name, "b");
        // A carried out with its identity for skip records.
        assert_eq!(excluded.len(), 1);
        assert_eq!(excluded[0].name, "a");
    }

    #[test]
    fn health_cooldown_filter_retains_original_last_resort_even_when_cooled() {
        let store = ProviderHealthStore::new(30);
        let now = std::time::Instant::now();
        // 3 providers: A=1, B=2, C=3 (C is last-resort).
        let entries = vec![
            health_entry("a", 1, None),
            health_entry("b", 2, None),
            health_entry("c", 3, None),
        ];
        // Cool down ALL providers including the last-resort.
        store.record_failure("a", None, now);
        store.record_failure("b", None, now);
        store.record_failure("c", None, now);
        let (survivors, excluded) = apply_health_cooldown_filter(entries, &store, now);
        // Only the original last-resort (C) is retained; A and B are carried
        // out for skip records. The last-resort NEVER lands in `excluded`.
        assert_eq!(survivors.len(), 1);
        assert_eq!(survivors[0].name, "c");
        assert_eq!(
            excluded
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            vec!["a", "b"]
        );
    }

    #[test]
    fn health_cooldown_filter_keeps_all_when_nothing_cooled() {
        let store = ProviderHealthStore::new(30);
        let now = std::time::Instant::now();
        let entries = vec![
            health_entry("a", 1, None),
            health_entry("b", 2, None),
            health_entry("c", 3, None),
        ];
        let (survivors, excluded) = apply_health_cooldown_filter(entries, &store, now);
        assert_eq!(survivors.len(), 3);
        assert_eq!(survivors[0].name, "a");
        assert_eq!(survivors[2].name, "c");
        assert!(excluded.is_empty());
    }

    #[test]
    fn health_cooldown_filter_priority1_cooled_priority2_healthy_tries_priority2_first() {
        let store = ProviderHealthStore::new(30);
        let now = std::time::Instant::now();
        // Priority-1 cooled, priority-2 healthy. Priority-2 is last-resort.
        let entries = vec![health_entry("a", 1, None), health_entry("b", 2, None)];
        store.record_failure("a", None, now);
        let (survivors, excluded) = apply_health_cooldown_filter(entries, &store, now);
        // Only B remains; A was first-chance (NOT last-resort) so skipped.
        assert_eq!(survivors.len(), 1);
        assert_eq!(survivors[0].name, "b");
        assert_eq!(excluded.len(), 1);
        assert_eq!(excluded[0].name, "a");
    }

    #[test]
    fn health_cooldown_filter_expired_cooldown_recovers_provider() {
        let store = ProviderHealthStore::new(30);
        let now = std::time::Instant::now();
        // 2 providers; A cooled but cooldown expired.
        let entries = vec![health_entry("a", 1, None), health_entry("b", 2, None)];
        store.record_failure("a", None, now);
        // 30s passes → A healthy again.
        let later = now + std::time::Duration::from_secs(30);
        let (survivors, excluded) = apply_health_cooldown_filter(entries, &store, later);
        assert_eq!(survivors.len(), 2);
        assert_eq!(survivors[0].name, "a");
        assert_eq!(survivors[1].name, "b");
        assert!(excluded.is_empty());
    }

    #[test]
    fn health_cooldown_filter_does_not_over_cool_different_account_refs() {
        let store = ProviderHealthStore::new(30);
        let now = std::time::Instant::now();
        // Two providers with the same name but different account refs. The
        // first (priority 1, account1) is cooled; the second (priority 2,
        // account2) is the last-resort and is healthy.
        let entries = vec![
            health_entry("a", 1, Some("account1")),
            health_entry("a", 2, Some("account2")),
        ];
        store.record_failure("a", Some("account1"), now);
        let (survivors, excluded) = apply_health_cooldown_filter(entries, &store, now);
        // Priority-1 (account1) skipped; priority-2 (account2) retained.
        assert_eq!(survivors.len(), 1);
        assert_eq!(survivors[0].account_ref.as_deref(), Some("account2"));
        assert_eq!(excluded.len(), 1);
        assert_eq!(excluded[0].account_ref.as_deref(), Some("account1"));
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
                "log_dir": "/tmp/modelwarden-proxy-twr-test",
                "retention_days": 7
            }
        });
        if let Some(schedules) = provider_schedules {
            value["provider_schedules"] = schedules;
        }
        serde_json::from_value(value).expect("test config should deserialize")
    }

    #[tokio::test]
    async fn duplicate_binding_schedules_keep_exact_candidates_and_exclusions_on_cache_hits() {
        // Community Edition truncates every route to its first binding; verify
        // both deny and pin rules on that single admitted binding remain
        // deterministic across cache miss and cache hit.
        for (kind, expected_order, expected_excluded) in
            [("deny", vec![], vec![1]), ("pin", vec![1], vec![])]
        {
            let mut bindings = serde_json::json!([
                {"name":"shared", "endpoint":"http://shared.local", "api_key":"k", "priority":1},
                {"name":"shared", "endpoint":"http://shared.local", "api_key":"k", "priority":2}
            ]);
            bindings[0]["time_schedule"] = serde_json::json!({
                "rules":[{"kind":kind,"cron_start":"* * * * *","cron_end":"* * * * *"}]
            });
            let mut config =
                route_config_with_schedules(serde_json::json!({"duplicate": bindings}), None);
            config.cache.route_ttl_sec = 120;
            config.cache.provider_ttl_sec = 120;
            let state = crate::server::test_state(config);
            for _ in 0..2 {
                let resolution =
                    resolve_route_cached_with_canonical_and_exclusions(&state, "duplicate")
                        .await
                        .expect("duplicate route resolves");
                assert_eq!(
                    resolution
                        .providers
                        .iter()
                        .map(|entry| entry.priority)
                        .collect::<Vec<_>>(),
                    expected_order
                );
                assert_eq!(
                    resolution
                        .time_excluded_entries
                        .iter()
                        .map(|entry| entry.priority)
                        .collect::<Vec<_>>(),
                    expected_excluded
                );
                assert_eq!(
                    resolution.time_excluded_names.len(),
                    expected_excluded.len()
                );
            }
        }
    }

    #[tokio::test]
    async fn binding_deny_all_excludes_provider_and_reports_time_exclusion() {
        let mut config = route_config_with_schedules(
            serde_json::json!({
                "surveyor": [{
                    "name": "denied",
                    "endpoint": "http://denied.local",
                    "api_key": "k",
                    "format": "openai",
                    "priority": 1,
                    "time_schedule": {"rules": [{"kind": "deny", "cron_start": "* * * * *", "cron_end": "* * * * *"}]}
                }]
            }),
            None,
        );
        config.cache.route_ttl_sec = 0;
        config.cache.provider_ttl_sec = 0;
        let state = crate::server::test_state(config);

        let resolution =
            crate::route::resolve_route_cached_with_canonical_and_exclusions(&state, "surveyor")
                .await
                .expect("route should resolve");

        assert!(
            resolution.providers.is_empty(),
            "deny-all-cron must exclude the only provider"
        );
        assert_eq!(
            resolution.time_excluded_names,
            BTreeSet::from([("denied".to_string(), None)])
        );
    }

    #[tokio::test]
    async fn always_active_pin_reorders_returned_providers() {
        let mut config = route_config_with_schedules(
            serde_json::json!({
                "surveyor": [
                    {
                        "name": "primary",
                        "endpoint": "http://primary.local",
                        "api_key": "k",
                        "format": "openai",
                        "priority": 1
                    },
                    {
                        "name": "pinned",
                        "endpoint": "http://pinned.local",
                        "api_key": "k",
                        "format": "openai",
                        "priority": 5,
                        "time_schedule": {"rules": [{"kind": "pin", "cron_start": "* * * * *", "cron_end": "* * * * *"}]}
                    }
                ]
            }),
            None,
        );
        config.cache.route_ttl_sec = 0;
        config.cache.provider_ttl_sec = 0;
        let state = crate::server::test_state(config);

        let resolution =
            crate::route::resolve_route_cached_with_canonical_and_exclusions(&state, "surveyor")
                .await
                .expect("route should resolve");

        // Community Edition keeps only the first binding; trailing pinned
        // failover bindings are truncated out by `free_config::effective_config`.
        let names: Vec<&str> = resolution
            .providers
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        assert_eq!(names, vec!["primary"]);
        assert!(resolution.time_excluded_names.is_empty());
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
        let first =
            crate::route::resolve_route_cached_with_canonical_and_exclusions(&state, "surveyor")
                .await
                .expect("first resolution should succeed");
        assert_eq!(first.providers.len(), 1);
        assert_eq!(first.providers[0].name, "scheduled");
        // The cached-path constructor carries the binding's time_schedule.
        assert!(first.providers[0].time_schedule.is_some());

        // Mutate config so a re-resolution would fail (binding + schedule
        // gone): proves the second request is served from cache and STILL
        // enforced via the snapshot + propagated binding rules.
        state.config.write().await.route.clear();

        let second =
            crate::route::resolve_route_cached_with_canonical_and_exclusions(&state, "surveyor")
                .await
                .expect("cache hit should serve without re-resolution");
        assert_eq!(second.providers.len(), 1);
        assert!(second.providers[0].time_schedule.is_some());
        assert!(second.time_excluded_names.is_empty());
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
        // Initial snapshot is empty → unrestricted pass-through.
        let before =
            crate::route::resolve_route_cached_with_canonical_and_exclusions(&state, "surveyor")
                .await
                .expect("resolution should succeed");
        assert_eq!(before.providers.len(), 1);

        // Heartbeat-shaped apply (no full validation): a global deny combo
        // for the routed (account × model) pair. No account ref configured,
        // so the dangling-combo sanitizer drops it — use a binding schedule
        // instead, which never dangles by construction.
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
        // Production swaps the active config before refreshing derived state.
        *state.config.write().await = applied.clone();
        crate::route::on_config_applied(
            &applied,
            &state.route_cache,
            &state.provider_cache,
            &state.effective_model_aliases,
            &state.compiled_schedules,
        )
        .await;

        let after =
            crate::route::resolve_route_cached_with_canonical_and_exclusions(&state, "surveyor")
                .await
                .expect("resolution should succeed after apply");
        assert!(
            after.providers.is_empty(),
            "rebuilt snapshot must enforce the newly-applied deny window"
        );
        assert_eq!(
            after.time_excluded_names,
            BTreeSet::from([("flexible".to_string(), None)])
        );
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
                "log_dir": "/tmp/modelwarden-d3-bypass-test",
                "retention_days": 7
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

    fn cool_all(state: &crate::server::AppState, names: &[&str]) {
        let now = std::time::Instant::now();
        for name in names {
            state
                .provider_health
                .record_failure(name, Some("acct"), now);
        }
    }

    fn entry_names(resolution: &RouteResolution) -> Vec<&str> {
        resolution
            .providers
            .iter()
            .map(|e| e.name.as_str())
            .collect()
    }

    /// Single-binding route (CE truncates routes to their first binding):
    /// when the sole capable entry is health-cooled it still reprobes and
    /// `unfiltered_has_capable` reports it as present, and the bypass path
    /// restores it cleanly.
    #[tokio::test]
    async fn unfiltered_has_capable_true_when_only_capable_entry_is_cooled() {
        let config = d3_bypass_config(
            serde_json::json!([
                {"provider_ref": "img-model", "priority": 1},
                {"provider_ref": "text-model", "priority": 2},
                {"provider_ref": "spare-model", "priority": 3}
            ]),
            serde_json::json!({
                "img-model": declared("vision-1", true),
                "text-model": declared("text-1", false),
                "spare-model": declared("text-2", false)
            }),
        );
        let state = crate::server::test_state(config);
        cool_all(&state, &["img-model", "text-model", "spare-model"]);

        let filtered =
            crate::route::resolve_route_cached_with_canonical_and_exclusions(&state, "surveyor")
                .await
                .expect("resolution should succeed");
        assert_eq!(entry_names(&filtered), vec!["img-model"]);
        assert!(
            filtered.unfiltered_has_capable,
            "cooled-down capable entry must count as present"
        );

        let bypassed = crate::route::resolve_route_bypassing_health_cooldown(&state, "surveyor")
            .await
            .expect("bypass resolution should succeed");
        assert_eq!(
            entry_names(&bypassed),
            vec!["img-model"],
            "CE retains only the single primary binding"
        );
        assert!(bypassed.time_excluded_names.is_empty());
    }

    #[tokio::test]
    async fn unfiltered_has_capable_false_when_genuinely_absent() {
        let config = d3_bypass_config(
            serde_json::json!([
                {"provider_ref": "img-model", "priority": 1},
                {"provider_ref": "spare-model", "priority": 2}
            ]),
            serde_json::json!({
                "img-model": declared("vision-1", false),
                "spare-model": declared("text-2", false)
            }),
        );
        let state = crate::server::test_state(config);

        let resolution =
            crate::route::resolve_route_cached_with_canonical_and_exclusions(&state, "surveyor")
                .await
                .expect("resolution should succeed");
        assert_eq!(entry_names(&resolution), vec!["img-model"]);
        assert!(
            !resolution.unfiltered_has_capable,
            "no declared-capable entry exists anywhere in the route"
        );
    }

    /// Bypass skips ONLY the health filter: schedule evaluation still runs,
    /// so a time-excluded binding stays excluded on the bypassed resolution.
    #[tokio::test]
    async fn bypass_resolution_returns_cooled_entries_while_schedule_exclusions_apply() {
        let config = d3_bypass_config(
            serde_json::json!([
                {
                    "provider_ref": "text-model",
                    "priority": 1,
                    "time_schedule": {"rules": [
                        {"kind": "deny", "cron_start": "* * * * *", "cron_end": "* * * * *"}
                    ]}
                }
            ]),
            serde_json::json!({
                "text-model": declared("text-1", false)
            }),
        );
        let state = crate::server::test_state(config);
        cool_all(&state, &["text-model"]);

        let filtered =
            crate::route::resolve_route_cached_with_canonical_and_exclusions(&state, "surveyor")
                .await
                .expect("resolution should succeed");
        assert!(filtered.providers.is_empty());
        assert!(!filtered.unfiltered_has_capable);

        let bypassed = crate::route::resolve_route_bypassing_health_cooldown(&state, "surveyor")
            .await
            .expect("bypass resolution should succeed");
        assert!(
            bypassed.providers.is_empty(),
            "time-excluded binding stays out even under health-cooldown bypass"
        );
        assert_eq!(
            bypassed.time_excluded_names,
            BTreeSet::from([("text-model".to_string(), Some("acct".to_string()))]),
            "schedule exclusions must survive the bypass"
        );
        assert!(bypassed.cooldown_excluded.is_empty());
        for resolution in [&filtered, &bypassed] {
            assert_eq!(
                resolution
                    .time_excluded_entries
                    .iter()
                    .map(|entry| entry.name.as_str())
                    .collect::<Vec<_>>(),
                vec!["text-model"]
            );
            assert_eq!(
                resolution.time_excluded_entries[0].account_ref.as_deref(),
                Some("acct")
            );
        }
    }

    /// Community Edition truncates multi-binding routes to the first binding;
    /// when the sole image-capable binding is health-cooled it still reprobes
    /// directly rather than failing over to a second binding.
    #[tokio::test]
    async fn healthy_capable_sibling_prevents_starvation() {
        let config = d3_bypass_config(
            serde_json::json!([
                {"provider_ref": "img-a", "priority": 1},
                {"provider_ref": "img-b", "priority": 2}
            ]),
            serde_json::json!({
                "img-a": declared("vision-1", true),
                "img-b": declared("vision-2", true)
            }),
        );
        let state = crate::server::test_state(config);
        cool_all(&state, &["img-a"]);

        let resolution =
            crate::route::resolve_route_cached_with_canonical_and_exclusions(&state, "surveyor")
                .await
                .expect("resolution should succeed");
        assert_eq!(
            entry_names(&resolution),
            vec!["img-a"],
            "CE retains only the first binding and reprobes it when cooled"
        );
        assert!(resolution.time_excluded_names.is_empty());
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
    fn r19_l3_image_bypass_guard_refunds_on_zero_dispatch_and_retains_when_dispatched() {
        let ledger = ImageBypassLedger::new();
        let now = std::time::Instant::now();

        // Exit 1: dropped without dispatch (e.g. budget error / InvalidRequest) -> refunded.
        {
            let _guard = ledger.try_engage_guard("route", now, 30).unwrap();
            assert!(ledger.try_engage_guard("route", now, 30).is_none());
        }
        assert!(
            ledger.try_engage_guard("route", now, 30).is_some(),
            "undispatched drop must refund slot"
        );

        // Exit 2: explicit refund_if_undispatched refunds once; second call is no-op.
        let mut guard = ledger.try_engage_guard("route", now, 30).unwrap();
        assert!(guard.refund_if_undispatched());
        assert!(!guard.refund_if_undispatched());
        drop(guard);

        // Exit 3: mark_dispatched retains the consumed slot across Drop.
        {
            let mut guard = ledger.try_engage_guard("route", now, 30).unwrap();
            guard.mark_dispatched();
            assert!(!guard.refund_if_undispatched());
        }
        assert!(
            ledger.try_engage_guard("route", now, 30).is_none(),
            "dispatched guard must keep slot consumed"
        );

        // Exit 4: bound AtomicBool governs refund on drop.
        let ledger2 = ImageBypassLedger::new();
        let dispatched_false = Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let mut guard = ledger2.try_engage_guard("route", now, 30).unwrap();
            guard.bind_dispatched_flag(Arc::clone(&dispatched_false));
        }
        assert!(
            ledger2.try_engage_guard("route", now, 30).is_some(),
            "bound false flag must refund slot"
        );

        let dispatched_true = Arc::new(std::sync::atomic::AtomicBool::new(true));
        {
            let mut guard = ledger2.try_engage_guard("route", now, 30).unwrap();
            guard.bind_dispatched_flag(Arc::clone(&dispatched_true));
        }
        assert!(
            ledger2.try_engage_guard("route", now, 30).is_none(),
            "bound true flag must retain slot"
        );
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
    /// now (owner decision 2026-10-20), so the default configuration already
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
        let on = resolve_route_cached(&state, "gap").await.unwrap();
        state.config.write().await.proxy.models_dev_levels =
            mw_core::models_dev::ModelsDevLevels::Off;
        let off = resolve_route_cached(&state, "gap").await.unwrap();
        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap() = saved;
        assert!(
            off[0].thinking_profile.is_none(),
            "models_dev_levels=off leaves the catalog out"
        );
        let profile = on[0].thinking_profile.as_ref().expect("catalog levels");
        assert_eq!(
            profile
                .catalog
                .as_ref()
                .map(|mapping| mapping.fetched_at.as_str()),
            Some(TEST_CATALOG_IMPORT),
            "the default configuration takes the catalog's levels"
        );
    }

    #[tokio::test]
    async fn seeded_property_wildcard_routes_are_insertion_order_and_cache_invariant() {
        let seed: u64 = std::env::var("MW_SWEEP_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x018_0006_AA7E);
        let cases: usize = std::env::var("MW_SWEEP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(150);
        let mut s = seed;
        let mut next_u64 = || -> u64 {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        let patterns: [(&str, &str); 5] = [
            ("*", "catchall"),
            ("claude-*", "claude-wildcard"),
            ("claude-sonnet-*", "sonnet-wildcard"),
            ("claude-sonnet-4-*", "sonnet4-wildcard"),
            ("*-thinking", "suffix-wildcard"),
        ];
        let queries = [
            "claude-sonnet-4-5",
            "claude-sonnet-4-thinking",
            "claude-haiku-3",
            "gpt-5-mini",
        ];

        for case in 0..cases {
            let mut order: Vec<usize> = (0..patterns.len()).collect();
            for i in (1..order.len()).rev() {
                let j = (next_u64() as usize) % (i + 1);
                order.swap(i, j);
            }
            let mut route_map = serde_json::Map::new();
            for idx in order {
                let (pattern, name) = patterns[idx];
                route_map.insert(
                    pattern.to_string(),
                    serde_json::json!([{
                        "name": name,
                        "endpoint": format!("https://{name}.example.test/v1"),
                        "api_key": "k",
                        "format": "anthropic",
                        "priority": 1,
                        "model": "m"
                    }]),
                );
            }
            let mut cfg = config_from_json(serde_json::Value::Object(route_map));
            cfg.cache.route_ttl_sec = 60;
            cfg.model_aliases
                .insert("sonnet-latest".to_string(), "claude-sonnet-4-*".to_string());
            let state = crate::server::test_state(cfg.clone());

            for q in queries {
                let expected_first = match q {
                    "claude-sonnet-4-5" | "claude-sonnet-4-thinking" => "sonnet4-wildcard",
                    "claude-haiku-3" => "claude-wildcard",
                    "gpt-5-mini" => "catchall",
                    _ => unreachable!(),
                };
                let direct = resolve_route(&cfg, q).expect("route must resolve");
                let cached = resolve_route_cached(&state, q)
                    .await
                    .expect("cached route must resolve");
                let cached_hit = resolve_route_cached(&state, q)
                    .await
                    .expect("cached route hit must resolve");
                assert_eq!(
                    direct[0].name, expected_first,
                    "seed={seed:#x} case={case} query={q}: non-deterministic direct winner {}",
                    direct[0].name
                );
                assert_eq!(
                    cached[0].name, expected_first,
                    "seed={seed:#x} case={case} query={q}: cached winner diverged {}",
                    cached[0].name
                );
                assert_eq!(
                    cached_hit[0].name, expected_first,
                    "seed={seed:#x} case={case} query={q}: second cached hit diverged {}",
                    cached_hit[0].name
                );
            }
            let aliased = resolve_route(&cfg, "sonnet-latest").expect("alias resolves");
            let aliased_cached = resolve_route_cached(&state, "sonnet-latest")
                .await
                .expect("cached alias resolves");
            assert_eq!(
                aliased[0].name, "sonnet4-wildcard",
                "seed={seed:#x} case={case}: alias must resolve to target wildcard winner"
            );
            assert_eq!(
                aliased_cached[0].name, "sonnet4-wildcard",
                "seed={seed:#x} case={case}: cached alias must match direct alias resolution"
            );
        }
    }

    #[tokio::test]
    async fn quota_cooldown_never_resurrects_as_last_resort_and_classifies_quota_skip() {
        let cfg = config_from_json(serde_json::json!({
            "test-model": [
                {
                    "name": "primary",
                    "priority": 1,
                    "endpoint": "https://a.example.test/v1",
                    "api_key": "k1",
                    "format": "openai",
                    "model": "m1"
                },
                {
                    "name": "backup-quota",
                    "priority": 2,
                    "endpoint": "https://b.example.test/v1",
                    "api_key": "k2",
                    "format": "openai",
                    "model": "m2"
                }
            ]
        }));
        let providers = resolve_route(&cfg, "test-model").expect("raw route resolves 2 entries");
        assert_eq!(providers.len(), 2);
        let state = crate::server::test_state(cfg);
        let now = std::time::Instant::now();

        // Both providers cooled; backup has explicit CooldownOrigin::Quota (authoritative 429,
        // without necessarily having a QuotaStrikeStore entry), primary has Health.
        state.provider_health.record_failure_with_origin(
            "primary",
            None,
            now,
            std::time::Duration::from_secs(30),
            CooldownOrigin::Health,
        );
        state.provider_health.record_failure_with_origin(
            "backup-quota",
            None,
            now,
            std::time::Duration::from_secs(120),
            CooldownOrigin::Quota,
        );

        let (filtered, excluded) =
            apply_health_cooldown_filter(providers.clone(), &state.provider_health, now);
        // Quota provider must NOT be resurrected as last resort when primary is Health-cooled,
        // and even if ALL are Quota-cooled, Quota is never resurrected.
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].name, "primary");
        assert_eq!(
            excluded.len(),
            1,
            "excluded quota provider must be recorded"
        );
        assert_eq!(excluded[0].name, "backup-quota");
        let classified = crate::handlers::classify_excluded_bindings(&state, Vec::new(), excluded);
        assert!(
            matches!(
                classified.cooldown.as_slice(),
                [(entry, crate::failover_log::SkipReason::QuotaCooldown { .. })]
                    if entry.name == "backup-quota"
            ),
            "authoritative Retry-After 429 must classify as QuotaCooldown, never HealthCooldown: {:?}",
            classified.cooldown
        );

        // If BOTH are Quota-cooled, neither resurrects!
        state.provider_health.record_failure_with_origin(
            "primary",
            None,
            now,
            std::time::Duration::from_secs(120),
            CooldownOrigin::Quota,
        );
        let (all_quota, excluded_all) =
            apply_health_cooldown_filter(providers, &state.provider_health, now);
        assert!(
            all_quota.is_empty(),
            "quota-locked providers must NEVER resurrect as last resort"
        );
        let classified_all =
            crate::handlers::classify_excluded_bindings(&state, Vec::new(), excluded_all);
        assert_eq!(classified_all.cooldown.len(), 2);
        assert!(classified_all.cooldown.iter().all(|(_, reason)| matches!(
            reason,
            crate::failover_log::SkipReason::QuotaCooldown { .. }
        )));
    }

    #[tokio::test]
    async fn single_provider_quota_cooled_still_reprobes() {
        let cfg = config_from_json(serde_json::json!({
            "test-model": [
                {
                    "name": "sole-quota",
                    "priority": 1,
                    "endpoint": "https://a.example.test/v1",
                    "api_key": "k1",
                    "format": "openai",
                    "model": "m1"
                }
            ]
        }));
        let state = crate::server::test_state(cfg);
        let now = std::time::Instant::now();
        state.provider_health.record_failure_with_origin(
            "sole-quota",
            None,
            now,
            std::time::Duration::from_secs(60),
            CooldownOrigin::Quota,
        );
        let res = resolve_route_cached_with_canonical_and_exclusions(&state, "test-model")
            .await
            .expect("single-provider route resolves");
        assert_eq!(res.providers.len(), 1);
        assert_eq!(res.providers[0].name, "sole-quota");
        assert!(res.cooldown_excluded.is_empty());
    }

    #[tokio::test]
    async fn route_failover_skips_disabled_bindings_seeded_property_invariant() {
        // Deterministic seeded PRNG (SplitMix64) sweeping random subsets of
        // enabled/disabled bindings, priorities, and health cooldown states.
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

        let seed: u64 = 0x5EED_F011_0AE2_D15A;
        let mut rng = SplitMix64(seed);

        for case_idx in 0..160u32 {
            let count = (rng.next_range(8) + 1) as usize;
            let mut raw_bindings = Vec::with_capacity(count);
            let mut expected_enabled: Vec<(u32, usize, String)> = Vec::new();
            let mut disabled_names = BTreeSet::new();

            for i in 0..count {
                let enabled = match case_idx {
                    // Guarantee boundary cases: all disabled, all enabled, only last enabled.
                    0 => false,
                    1 => true,
                    2 => i == count - 1,
                    _ => rng.next_bool(),
                };
                let priority = rng.next_range(12) as u32;
                let name = format!("b{i}");
                let mut entry = serde_json::json!({
                    "name": name,
                    "priority": priority,
                    "endpoint": format!("https://b{i}.example.test/v1"),
                    "api_key": format!("key-{i}"),
                    "format": "openai",
                    "model": format!("m-{i}")
                });
                if !enabled {
                    entry["enabled"] = serde_json::json!(false);
                    disabled_names.insert(name.clone());
                } else {
                    expected_enabled.push((priority, i, name));
                }
                raw_bindings.push(entry);
            }

            expected_enabled.sort_by_key(|(priority, idx, _)| (*priority, *idx));
            let expected_names: Vec<String> = expected_enabled
                .iter()
                .map(|(_, _, name)| name.clone())
                .collect();

            let cfg = config_from_json(serde_json::json!({
                "prop-route": raw_bindings
            }));

            // 1. Direct `resolve_route` must return ONLY enabled bindings in priority order.
            let direct = resolve_route(&cfg, "prop-route").expect("route resolves");
            let direct_names: Vec<String> = direct.iter().map(|e| e.name.clone()).collect();
            assert_eq!(
                direct_names, expected_names,
                "seed={seed:#x} case={case_idx} counterexample={raw_bindings:?}: direct resolve_route mismatch"
            );

            // 2. Cached `resolve_route_cached_with_canonical_and_exclusions` under CE
            //    (`test_state` applies `free_config::effective_config`) retains the single
            //    highest-priority enabled binding (never any disabled binding).
            let expected_ce_names: Vec<String> = expected_names.iter().take(1).cloned().collect();
            let state = crate::server::test_state(cfg);
            let resolved = resolve_route_cached_with_canonical_and_exclusions(&state, "prop-route")
                .await
                .expect("cached route resolves");
            let resolved_names: Vec<String> =
                resolved.providers.iter().map(|e| e.name.clone()).collect();
            assert_eq!(
                resolved_names, expected_ce_names,
                "seed={seed:#x} case={case_idx} counterexample={raw_bindings:?}: cached CE resolve mismatch"
            );
            assert_eq!(
                resolved.all_bindings_disabled,
                expected_ce_names.is_empty(),
                "seed={seed:#x} case={case_idx} counterexample={raw_bindings:?}: all_bindings_disabled mismatch"
            );

            // 3. Even if the active enabled binding is health-cooled (and even on cooldown bypass),
            //    a disabled binding must NEVER leak into `providers` or `cooldown_excluded`.
            let now = std::time::Instant::now();
            for name in &expected_ce_names {
                state.provider_health.record_failure(name, None, now);
            }
            let cooled = resolve_route_cached_with_canonical_and_exclusions(&state, "prop-route")
                .await
                .expect("cooled route resolves");
            for entry in cooled.providers.iter().chain(&cooled.cooldown_excluded) {
                assert!(
                    !disabled_names.contains(&entry.name),
                    "seed={seed:#x} case={case_idx} counterexample={raw_bindings:?}: disabled binding {} leaked under cooldown",
                    entry.name
                );
            }
            let bypassed = resolve_route_bypassing_health_cooldown(&state, "prop-route")
                .await
                .expect("bypassed route resolves");
            let bypassed_names: Vec<String> =
                bypassed.providers.iter().map(|e| e.name.clone()).collect();
            assert_eq!(
                bypassed_names, expected_ce_names,
                "seed={seed:#x} case={case_idx} counterexample={raw_bindings:?}: cooldown bypass must never resurrect disabled bindings"
            );
        }
    }

    #[tokio::test]
    async fn disabled_earlier_binding_keeps_later_binding_discovery_snapshot_aligned() {
        let mut cfg = config_from_json(serde_json::json!({
            "aligned": [
                {
                    "name": "disabled-first",
                    "enabled": false,
                    "priority": 1,
                    "endpoint": "https://first.example.test/v1",
                    "api_key": "k1",
                    "format": "openai",
                    "model": "m1"
                },
                {
                    "name": "enabled-second",
                    "priority": 2,
                    "endpoint": "https://second.example.test/v1",
                    "api_key": "k2",
                    "format": "openai",
                    "model": "m2"
                }
            ]
        }));
        cfg.proxy.models_dev_context_gate = false;
        let state = crate::server::test_state(cfg.clone());
        // Install the unprojected two-binding route directly on state.config so
        // this unit test exercises binding_index=1 snapshot alignment when index 0 is disabled.
        *state.config.write().await = cfg;
        state
            .route_provider_discovery_snapshots
            .write()
            .unwrap()
            .insert(
                "aligned".to_string(),
                vec![
                    mw_core::types::RouteProviderDiscoverySnapshot {
                        route_key: "aligned".into(),
                        binding_index: 0,
                        provider_ref: "disabled-first".into(),
                        priority: 1,
                        observation_status: mw_core::types::DiscoveryObservationStatus::Known,
                        numeric_limits: HashMap::from([("context".to_string(), 32_000)]),
                        capabilities: None,
                    },
                    mw_core::types::RouteProviderDiscoverySnapshot {
                        route_key: "aligned".into(),
                        binding_index: 1,
                        provider_ref: "enabled-second".into(),
                        priority: 2,
                        observation_status: mw_core::types::DiscoveryObservationStatus::Known,
                        numeric_limits: HashMap::from([("context".to_string(), 256_000)]),
                        capabilities: None,
                    },
                ],
            );

        let res = resolve_route_cached_with_canonical_and_exclusions(&state, "aligned")
            .await
            .expect("route resolves");
        assert!(!res.all_bindings_disabled);
        assert_eq!(res.providers.len(), 1);
        assert_eq!(res.providers[0].name, "enabled-second");
        assert_eq!(
            res.providers[0].context_window,
            Some(256_000),
            "binding_index=1 snapshot must stay aligned when binding_index=0 is disabled"
        );
    }

    #[tokio::test]
    async fn proxy_http_skips_disabled_primary_and_returns_503_when_all_bindings_disabled() {
        use axum::{Router, routing::post};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tower::ServiceExt;

        let disabled_hits = Arc::new(AtomicUsize::new(0));
        let enabled_hits = Arc::new(AtomicUsize::new(0));
        let disabled_hits_clone = disabled_hits.clone();
        let enabled_hits_clone = enabled_hits.clone();

        let upstream = Router::new()
            .route(
                "/disabled/v1/chat/completions",
                post(move || {
                    let hits = disabled_hits_clone.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        axum::Json(serde_json::json!({
                            "id": "chatcmpl-disabled",
                            "object": "chat.completion",
                            "choices": [{
                                "index": 0,
                                "message": {"role": "assistant", "content": "wrong-disabled"},
                                "finish_reason": "stop"
                            }]
                        }))
                    }
                }),
            )
            .route(
                "/enabled/v1/chat/completions",
                post(move || {
                    let hits = enabled_hits_clone.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        axum::Json(serde_json::json!({
                            "id": "chatcmpl-enabled",
                            "object": "chat.completion",
                            "choices": [{
                                "index": 0,
                                "message": {"role": "assistant", "content": "from-enabled"},
                                "finish_reason": "stop"
                            }]
                        }))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake upstream");
        let upstream_addr = listener.local_addr().expect("local addr");
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, upstream).await;
        });

        let mut cfg = config_from_json(serde_json::json!({
            "mixed": [
                {
                    "name": "primary-disabled",
                    "enabled": false,
                    "priority": 1,
                    "endpoint": format!("http://{upstream_addr}/disabled/v1"),
                    "api_key": "k1",
                    "format": "openai",
                    "model": "m-disabled"
                },
                {
                    "name": "backup-enabled",
                    "priority": 2,
                    "endpoint": format!("http://{upstream_addr}/enabled/v1"),
                    "api_key": "k2",
                    "format": "openai",
                    "model": "m-enabled"
                }
            ],
            "all-disabled": [
                {
                    "name": "only-disabled-1",
                    "enabled": false,
                    "priority": 1,
                    "endpoint": format!("http://{upstream_addr}/disabled/v1"),
                    "api_key": "k1",
                    "format": "openai",
                    "model": "m1"
                },
                {
                    "name": "only-disabled-2",
                    "enabled": false,
                    "priority": 2,
                    "endpoint": format!("http://{upstream_addr}/disabled/v1"),
                    "api_key": "k2",
                    "format": "anthropic",
                    "model": "m2"
                }
            ]
        }));
        cfg.heuristics_only = true;
        cfg.audit.enabled = false;
        cfg.audit.persist_enabled = false;
        let app = crate::server::build_router(Arc::new(RwLock::new(cfg)));

        // 1. Mixed route must skip disabled primary #1 and hit enabled backup #2.
        let chat_ok = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        serde_json::json!({
                            "model": "mixed",
                            "messages": [{"role": "user", "content": "hi"}]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .expect("mixed chat response");
        let status = chat_ok.status();
        let ok_body = axum::body::to_bytes(chat_ok.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "mixed chat failed: {}",
            String::from_utf8_lossy(&ok_body)
        );
        let ok_json: serde_json::Value = serde_json::from_slice(&ok_body).unwrap();
        assert_eq!(ok_json["choices"][0]["message"]["content"], "from-enabled");
        assert_eq!(disabled_hits.load(Ordering::SeqCst), 0);
        assert_eq!(enabled_hits.load(Ordering::SeqCst), 1);

        // 2. All-disabled route returns clean 503 with explicit message across all 4 endpoints.
        for (uri, payload) in [
            (
                "/v1/chat/completions",
                serde_json::json!({
                    "model": "all-disabled",
                    "messages": [{"role": "user", "content": "hi"}]
                }),
            ),
            (
                "/v1/responses",
                serde_json::json!({
                    "model": "all-disabled",
                    "input": "hi"
                }),
            ),
            (
                "/v1/messages",
                serde_json::json!({
                    "model": "all-disabled",
                    "max_tokens": 16,
                    "messages": [{"role": "user", "content": "hi"}]
                }),
            ),
            (
                "/v1/messages/count_tokens",
                serde_json::json!({
                    "model": "all-disabled",
                    "messages": [{"role": "user", "content": "hi"}]
                }),
            ),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri(uri)
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap_or_else(|e| panic!("{uri} request failed: {e}"));
            assert_eq!(
                resp.status(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "{uri} must return 503 when all route bindings are disabled"
            );
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                text.contains("all bindings are disabled") && text.contains("all-disabled"),
                "{uri} body should explain all bindings are disabled: {text}"
            );
        }
        assert_eq!(
            disabled_hits.load(Ordering::SeqCst),
            0,
            "disabled bindings must never receive upstream traffic"
        );
        server_task.abort();
    }
}
