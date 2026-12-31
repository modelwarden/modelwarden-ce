pub mod admin;
#[cfg(test)]
mod allocation_admission_tests;
pub mod chat;
pub mod count_tokens;
pub(crate) mod image_plan;
pub mod messages;
mod request_errors;
pub mod responses;

pub(crate) fn estimate_request_budget_cost(
    config: &mw_core::config::ModelWardenConfig,
    providers: &[mw_core::types::ProviderEntry],
    route_model: &str,
    route_canonical: Option<&str>,
    request_body: Option<&serde_json::Value>,
    now_unix: i64,
) -> (f64, Option<String>) {
    let Some(entry) = providers.first() else {
        return (0.0, None);
    };
    let lookup_model = route_canonical.unwrap_or(route_model);
    let fallback_table;
    let table = match config.pricing.table.as_ref() {
        Some(table) => table,
        None => {
            fallback_table = mw_core::observability::pricing_catalog::empty_pricing_table();
            &fallback_table
        }
    };
    let est_prompt = request_body
        .and_then(|val| serde_json::to_vec(val).ok())
        .map(|bytes| ((bytes.len() / 4) as u64).max(64))
        .unwrap_or(64);
    let direct = table.compute_cost_with_cache_at(
        &mw_core::observability::pricing::CatalogPrices::default(),
        &entry.name,
        lookup_model,
        est_prompt,
        0,
        mw_core::observability::pricing::CacheTokens::default(),
        Some(&entry.model),
        now_unix,
    );
    if !direct.unpriced {
        return (direct.total_cost, direct.currency);
    }
    let mut binding_models = std::collections::HashSet::with_capacity(2);
    binding_models.insert((entry.name.clone(), lookup_model.to_string()));
    binding_models.insert((entry.name.clone(), entry.model.clone()));
    let catalog = mw_core::observability::pricing_catalog::current_catalog_prices(
        config,
        table,
        &binding_models,
    );
    let with_catalog = table.compute_cost_with_cache_at(
        &catalog,
        &entry.name,
        lookup_model,
        est_prompt,
        0,
        mw_core::observability::pricing::CacheTokens::default(),
        Some(&entry.model),
        now_unix,
    );
    if with_catalog.unpriced {
        (0.0, None)
    } else {
        (with_catalog.total_cost, with_catalog.currency)
    }
}

/// Build the never-attempted binding set for a request, ONCE, immediately
/// after route resolution. Cooldown exclusions are classified here —
/// quota-origin when a strike exists (strike entries live until upstream
/// success or restart), otherwise a plain recent-failure cooldown — and
/// their remaining seconds frozen at this instant. That snapshot is the
/// "why": it is what was true when the skip decision was made, and it
/// keeps the terminal emission free of store reads (and of races against
/// concurrent successes).
const OPENCODE_GO_ID_SUFFIX: &str = ".opencode-go-installation-id";

pub(crate) fn opencode_go_id_path(config_path: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut name = config_path.file_name()?.to_os_string();
    name.push(OPENCODE_GO_ID_SUFFIX);
    Some(config_path.with_file_name(name))
}

pub(crate) async fn load_or_create_opencode_go_id(config_path: &std::path::Path) -> Option<String> {
    use mw_core::sensitive_file::{
        create_sensitive_file_if_absent_async, read_sensitive_file_async,
    };

    const UUID_BYTES: usize = 36;
    let path = opencode_go_id_path(config_path)?;
    let bytes = match read_sensitive_file_async(&path, UUID_BYTES).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let generated = uuid::Uuid::new_v4().hyphenated().to_string();
            create_sensitive_file_if_absent_async(&path, generated.as_bytes())
                .await
                .ok()?;
            // Reopen the protected object in either case. A concurrent
            // initializer may have installed its identity first.
            read_sensitive_file_async(&path, UUID_BYTES).await.ok()?
        }
        Err(_) => return None,
    };
    let stored = std::str::from_utf8(bytes.as_slice()).ok()?;
    let id = uuid::Uuid::parse_str(stored).ok()?;
    (id.get_version_num() == 4
        && id.get_variant() == uuid::Variant::RFC4122
        && id.hyphenated().to_string() == stored)
        .then(|| stored.to_owned())
}

/// Supply the installation's derived session-ID header (OpenCode Go, Command
/// Code, or a custom per-transport `session_header`) when the client has left
/// it unset. Initialize the local identity only when needed.
pub(crate) async fn upstream_headers(
    state: &crate::server::AppState,
    entry: &mw_core::types::ProviderEntry,
    headers: axum::http::HeaderMap,
    body: &serde_json::Value,
) -> axum::http::HeaderMap {
    let Some(header_name) =
        mw_core::config::effective_session_header(&entry.endpoint, entry.session_header.as_deref())
    else {
        return headers;
    };
    if headers.contains_key(header_name.as_str()) {
        return headers;
    }

    let Some(installation_id) = state
        .opencode_go_installation_id
        .get_or_init(|| async {
            let persisted = match state.config_file_path.as_deref() {
                Some(config_path) => load_or_create_opencode_go_id(config_path).await,
                None => None,
            };
            if let Some(id) = persisted {
                return Some(id);
            }
            if state.config_file_path.is_some() {
                tracing::warn!(
                    "OpenCode Go installation identity file is unavailable; using process-ephemeral identity"
                );
            }
            Some(uuid::Uuid::new_v4().hyphenated().to_string())
        })
        .await
        .as_deref()
    else {
        return headers;
    };
    crate::judge_subscription::seed_installation_id(installation_id);
    let session_id = crate::response::session_id_from_headers(&headers, &entry.model, body);
    crate::forward::with_transport_session(entry, headers, installation_id, &session_id)
}

pub(crate) fn classify_excluded_bindings(
    state: &crate::server::AppState,
    time_window: Vec<mw_core::types::ProviderEntry>,
    cooldown_excluded: Vec<mw_core::types::ProviderEntry>,
) -> crate::failover_log::ExcludedBindings {
    use crate::failover_log::SkipReason;
    let now = std::time::Instant::now();
    let cooldown = cooldown_excluded
        .into_iter()
        .map(|entry| {
            let account_ref = entry.account_ref.as_deref();
            let remaining_secs = || {
                state
                    .provider_health
                    .cooldown_remaining(&entry.name, account_ref, now)
                    .map(|remaining| remaining.as_secs())
                    .unwrap_or(0)
            };
            let is_quota = state
                .provider_health
                .cooldown_origin(&entry.name, account_ref, now)
                == Some(crate::route::CooldownOrigin::Quota)
                || state.quota_strikes.has_strike(&entry.name, account_ref);
            let reason = if is_quota {
                SkipReason::QuotaCooldown {
                    remaining_secs: remaining_secs(),
                }
            } else {
                SkipReason::HealthCooldown {
                    remaining_secs: remaining_secs(),
                }
            };
            (entry, reason)
        })
        .collect();
    crate::failover_log::ExcludedBindings {
        time_window,
        cooldown,
        context: Vec::new(),
        capability: Vec::new(),
    }
}

/// Request-time capability filter: skip bindings that explicitly report they
/// cannot serve a capability this request needs (tool definitions, document
/// input). Unknown support is kept. When every binding is excluded, today's
/// behaviour is kept (try them all) and the reason is recorded in the routing
/// warn log; no skip rows are emitted for bindings that are then attempted.
pub(crate) fn filter_required_capability_bindings(
    config: &mw_core::config::ModelWardenConfig,
    route_model: &str,
    protocol: crate::protocol_bridge::WireProtocol,
    request_body: Option<&serde_json::Value>,
    capability_snapshots: &[mw_core::types::RouteProviderDiscoverySnapshot],
    excluded: &mut crate::failover_log::ExcludedBindings,
    providers: Vec<mw_core::types::ProviderEntry>,
) -> Vec<mw_core::types::ProviderEntry> {
    let outcome = crate::request_analysis::filter_bindings_for_request(
        config,
        providers,
        capability_snapshots,
        protocol,
        request_body,
    );
    if !outcome.fallback.is_empty() {
        tracing::warn!(
            route = %route_model,
            capabilities = ?outcome.fallback,
            "every binding explicitly lacks a capability this request needs; trying them all instead of failing the request"
        );
    }
    excluded.capability.extend(outcome.excluded);
    let mut providers = outcome.providers;
    function_transport::select_for_request(&mut providers, protocol, request_body);
    providers
}

/// Request-time strict structured-output filter (fail-closed). A request that
/// demands a strict JSON-schema guarantee may only use bindings that are
/// either native Responses pass-through or a provably enforcing Chat binding;
/// everything else gets a skip row and is not attempted. When nothing remains
/// the request is refused with a 400 before any upstream call — a strict
/// request is never quietly downgraded to best effort.
pub(crate) fn filter_strict_output_bindings(
    route_model: &str,
    protocol: crate::protocol_bridge::WireProtocol,
    request_body: Option<&serde_json::Value>,
    excluded: &mut crate::failover_log::ExcludedBindings,
    providers: Vec<mw_core::types::ProviderEntry>,
) -> Result<Vec<mw_core::types::ProviderEntry>, crate::failover_log::StrictField> {
    let outcome = crate::request_analysis::filter_bindings_for_strict_output(
        protocol,
        providers,
        request_body,
    );
    excluded.capability.extend(outcome.excluded);
    match outcome.unsatisfied {
        Some(field) => {
            tracing::warn!(
                route = %route_model,
                field = field.path(),
                "strict structured output requested but no binding on this route can guarantee it; refusing before dispatch"
            );
            Err(field)
        }
        None => Ok(outcome.providers),
    }
}

/// The client-facing refusal for a strict structured-output request that no
/// binding on the route can guarantee: names the field the client set, says no
/// binding on this route guarantees a strict JSON schema, and gives every way
/// out (an enforced binding, `strict: false`, or dropping `--output-schema`).
pub(crate) fn strict_output_unsatisfied_response(
    protocol: crate::protocol_bridge::WireProtocol,
    field: crate::failover_log::StrictField,
) -> axum::response::Response {
    let message = format!(
        "{} asks for a strict JSON schema, but no binding on this route guarantees a strict JSON schema; route to a binding with an enforced strict JSON schema, send strict: false (best effort), or drop --output-schema",
        field.path()
    );
    request_errors::invalid_request_response(protocol, &message)
}

/// Record one skip record per never-attempted route binding at terminal
/// failure or complete pre-dispatch exclusion. Success paths and unrelated
/// client-error aborts stay record-free. A pure writer over the
/// resolution-time reasons computed by [`classify_excluded_bindings`]: no
/// store reads here, so concurrent cooldown changes cannot rewrite the
/// recorded "why" between skip decision and emission.
pub(crate) fn record_exclusion_skips(
    state: &crate::server::AppState,
    route_model: &str,
    excluded: &crate::failover_log::ExcludedBindings,
    terminal: (u32, crate::failover_log::FollowedBy),
) {
    use crate::failover_log::SkipReason;
    let (pass_index, followed_by) = terminal;
    for entry in &excluded.time_window {
        state.failover_log.record_skip(
            route_model,
            entry,
            SkipReason::TimeWindow,
            followed_by,
            pass_index,
        );
    }
    for (entry, reason) in &excluded.cooldown {
        state
            .failover_log
            .record_skip(route_model, entry, *reason, followed_by, pass_index);
    }
    for (entry, reason) in &excluded.context {
        state
            .failover_log
            .record_skip(route_model, entry, *reason, followed_by, pass_index);
    }
    for (entry, reason) in &excluded.capability {
        state
            .failover_log
            .record_skip(route_model, entry, *reason, followed_by, pass_index);
    }
}

/// Flush observed skips only after the whole request failed.
/// Image-stage failure alone is insufficient: a later stage may still serve.
pub(crate) fn record_terminal_skips(
    state: &crate::server::AppState,
    route_model: &str,
    controller: &std::sync::Arc<std::sync::Mutex<crate::retry::RetryController>>,
) {
    let pending = controller
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take_terminal_skips();
    record_deferred_skips(state, route_model, pending);
}

pub(crate) fn record_context_skips_for_invalid_request(
    state: &crate::server::AppState,
    route_model: &str,
    controller: &std::sync::Arc<std::sync::Mutex<crate::retry::RetryController>>,
) {
    let pending = controller
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take_context_skips_for_invalid_request();
    record_deferred_skips(state, route_model, pending);
}

fn record_deferred_skips(
    state: &crate::server::AppState,
    route_model: &str,
    pending: Option<(
        Vec<crate::failover_log::DeferredSkip>,
        crate::failover_log::FollowedBy,
    )>,
) {
    if let Some((skips, followed_by)) = pending {
        for skip in skips {
            state
                .failover_log
                .record_deferred_skip(route_model, &skip, followed_by);
        }
    }
}

/// Context-aware pre-flight gate: classify the resolved chain with one shared
/// request budget and extend `excluded.context` with one `ContextTooSmall`
/// entry per proven hard skip, returning the survivors. Approximate input
/// estimates remain advisory and cannot remove a binding.
/// Pure classification over the passed list — no store reads; callers own
/// the all-survivors-empty terminal envelope. Also used at dispatch level
/// (`try_*_providers`) to re-gate bypass-restored bindings that re-resolve
/// inside the image plan after the handler-level classification.
pub(crate) fn text_exclusion_response(
    state: &crate::server::AppState,
    requested_model: &str,
    route_model: &str,
    excluded: &crate::failover_log::ExcludedBindings,
    cooldown_secs: u64,
    protocol: crate::protocol_bridge::WireProtocol,
) -> axum::response::Response {
    record_exclusion_skips(
        state,
        route_model,
        excluded,
        (1, crate::failover_log::FollowedBy::NoAttempt),
    );
    if !excluded.time_window.is_empty() {
        return crate::response::time_exclusion_response(route_model, false, protocol);
    }
    if excluded.cooldown.is_empty() && !excluded.context.is_empty() {
        return crate::response::context_exclusion_response(route_model, protocol);
    }
    state
        .total_errors
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    crate::handlers::image_plan::record_no_available_provider_failure(state, requested_model);
    crate::response::upstream_failure_response(
        "No available providers".to_string(),
        cooldown_secs,
        protocol,
    )
}

pub(crate) fn uses_historical_image_fallback(
    config: &mw_core::config::ModelWardenConfig,
    protocol: crate::protocol_bridge::WireProtocol,
    request_body: Option<&serde_json::Value>,
) -> bool {
    config.proxy.drop_historical_image_fallback
        && request_body.is_some_and(|body| {
            crate::request_analysis::request_has_images(protocol, body)
                && !crate::request_analysis::body_has_current_message_image(protocol, body)
        })
}

pub(crate) fn gate_context_undersized(
    excluded: &mut crate::failover_log::ExcludedBindings,
    providers: Vec<mw_core::types::ProviderEntry>,
    request: &crate::context_gate::ContextRequest,
) -> Vec<mw_core::types::ProviderEntry> {
    use crate::failover_log::SkipReason;
    let (survivors, undersized) = crate::context_gate::apply_context_gate(providers, request);
    excluded
        .context
        .extend(undersized.into_iter().map(|(entry, skip)| {
            (
                entry,
                SkipReason::ContextTooSmall {
                    limit: skip.limit,
                    limit_source: skip.limit_source,
                    estimated: skip.input_estimate,
                    output_reserve: skip.output_reserve,
                    method: skip.method,
                    confidence: skip.confidence,
                    basis: skip.basis,
                    effective_transport: skip.effective_transport,
                },
            )
        }));
    survivors
}

/// A key-shaped failure with an untried sibling key: cool down only the
/// failed key, honouring the provider's `Retry-After` (megaplan W4.1). The
/// binding itself stays healthy so the sibling key can be tried in place.
pub(crate) fn cool_failed_key(
    state: &crate::server::AppState,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    retry_policy: &crate::retry::RetryPolicy,
    keyed: &mw_core::types::ProviderEntry,
    error: &crate::forward::UpstreamFailure,
    now: std::time::Instant,
) {
    let ttl_secs = retry_policy
        .honored(error.retry_after_secs())
        .map(|duration| duration.as_secs().max(1))
        .unwrap_or(timeouts.provider_health_cooldown_secs.max(1));
    let scope = crate::key_rotation::scope_key(&keyed.endpoint, &keyed.name);
    state.key_cooldowns.record_key(
        &scope,
        keyed.account_ref.as_deref(),
        &keyed.api_key,
        now + std::time::Duration::from_secs(ttl_secs),
    );
}

/// Resolve the starting key index for a binding's pool:
/// - uses the first uncooled key from `key_cooldowns` (scoped by origin + account),
/// - if every key is cooling, aligns `retry_controller`'s `eligible_at` with the
///   pool's earliest expiry (`defer_until`) so `inter_pass_decision` never spins
///   at `Duration::ZERO`, and falls back to the earliest-expiring key on pass 1's
///   last-resort binding whenever waiting cannot finish within the retry budget.
#[allow(clippy::too_many_arguments)]
pub(crate) fn select_pool_key_for_attempt(
    state: &crate::server::AppState,
    retry_policy: &crate::retry::RetryPolicy,
    retry_controller: &std::sync::Arc<std::sync::Mutex<crate::retry::RetryController>>,
    entry: &mw_core::types::ProviderEntry,
    providers: &[mw_core::types::ProviderEntry],
    attempt_index: usize,
    pass: u32,
    pool: &[String],
    now: std::time::Instant,
) -> Option<usize> {
    let scope = crate::key_rotation::scope_key(&entry.endpoint, &entry.name);
    let key_index =
        state
            .key_cooldowns
            .next_live_key_index(&scope, entry.account_ref.as_deref(), pool, 0, now);
    if key_index < pool.len() {
        return Some(key_index);
    }
    let earliest_expiry =
        state
            .key_cooldowns
            .earliest_pool_expiry(&scope, entry.account_ref.as_deref(), pool, now);
    let can_wait_next_pass = if let Some(expiry) = earliest_expiry {
        let mut controller = retry_controller.lock().unwrap_or_else(|e| e.into_inner());
        controller.defer_until(&entry.name, entry.account_ref.as_deref(), expiry);
        retry_policy.enabled
            && pass < retry_policy.max_passes
            && matches!(
                controller.inter_pass_decision(retry_policy, providers, now),
                crate::retry::PassDecision::Continue(_)
            )
    } else {
        false
    };
    if pass == 1 && attempt_index + 1 == providers.len() && !can_wait_next_pass {
        return Some(state.key_cooldowns.earliest_live_fallback_index(
            &scope,
            entry.account_ref.as_deref(),
            pool,
            now,
        ));
    }
    None
}

/// Shared binding-failure accounting after pool rotation has exhausted or a
/// host-shaped error arrived: symmetrically cools the final pool key (for
/// multi-key pools) before recording the binding cooldown, updates
/// `RetryController`, and aligns multi-key pool `eligible_at` to the pool's
/// earliest wake time so last-key `-10%` jitter cannot spin pass 2 prematurely.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_binding_failure_with_pool(
    state: &crate::server::AppState,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    retry_policy: &crate::retry::RetryPolicy,
    retry_controller: &std::sync::Arc<std::sync::Mutex<crate::retry::RetryController>>,
    entry: &mw_core::types::ProviderEntry,
    keyed: &mw_core::types::ProviderEntry,
    pool: &[String],
    error: &crate::forward::UpstreamFailure,
    record_health_flag: bool,
    now: std::time::Instant,
) {
    let key_shaped = error.key_failure_class() == crate::forward::KeyFailureClass::KeyShaped;
    if record_health_flag {
        if key_shaped && pool.len() > 1 && !client_login_failure_is_per_client(entry, error) {
            cool_failed_key(state, timeouts, retry_policy, keyed, error, now);
        }
        cool_failed_binding(state, timeouts, retry_policy, entry, error, now);
    }
    let mut controller = retry_controller.lock().unwrap_or_else(|e| e.into_inner());
    controller.record_failure(
        retry_policy,
        &entry.name,
        entry.account_ref.as_deref(),
        error,
        now,
        crate::retry::default_jitter_factor(),
    );
    if client_login_rate_limited(entry, error) {
        controller.mark_account_rate_limited(&entry.name, entry.account_ref.as_deref(), now);
    }
    if key_shaped && pool.len() > 1 {
        let scope = crate::key_rotation::scope_key(&entry.endpoint, &entry.name);
        if let Some(earliest) = state.key_cooldowns.earliest_pool_expiry(
            &scope,
            entry.account_ref.as_deref(),
            pool,
            now,
        ) {
            controller.defer_until(&entry.name, entry.account_ref.as_deref(), earliest);
        }
    }
}

/// Cross-request cooldown for a whole binding (§4.4), used when no untried
/// sibling key remains (megaplan W4.2) or the failure is host-shaped.
///
/// Quota-exhausted 429s escalate via the two-strike rule unless the provider
/// sent an authoritative wait; everything else cools for the configured
/// default, raised to the error's own floor (a missing model gets at least
/// 600 s — Worker/Gemini-Live #4006).
pub(crate) fn cool_failed_binding(
    state: &crate::server::AppState,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    retry_policy: &crate::retry::RetryPolicy,
    entry: &mw_core::types::ProviderEntry,
    error: &crate::forward::UpstreamFailure,
    now: std::time::Instant,
) {
    cool_failed_binding_stores(
        &state.provider_health,
        &state.quota_strikes,
        timeouts,
        retry_policy,
        entry,
        error,
        now,
    );
}

pub(crate) fn cool_failed_binding_stores(
    provider_health: &crate::route::ProviderHealthStore,
    quota_strikes: &crate::route::QuotaStrikeStore,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    retry_policy: &crate::retry::RetryPolicy,
    entry: &mw_core::types::ProviderEntry,
    error: &crate::forward::UpstreamFailure,
    now: std::time::Instant,
) {
    if client_login_failure_is_per_client(entry, error) {
        return;
    }
    let default_cooldown_secs = timeouts.provider_health_cooldown_secs;
    let (ttl_secs, origin) = if error.quota_exhausted {
        let ttl = match crate::retry::authoritative_quota_ttl_secs(
            retry_policy,
            error.retry_after_secs(),
        ) {
            Some(ttl) => ttl,
            None => quota_strikes.record_strike(
                &entry.name,
                entry.account_ref.as_deref(),
                now,
                crate::retry::QUOTA_STRIKE_WINDOW,
                default_cooldown_secs,
                retry_policy.quota_cooldown_cap_secs,
            ),
        };
        (ttl, crate::route::CooldownOrigin::Quota)
    } else if error.status == 404 && !entry.model.trim().is_empty() {
        (
            default_cooldown_secs.max(error.cooldown_floor_secs()),
            crate::route::CooldownOrigin::MissingModel,
        )
    } else {
        (
            default_cooldown_secs.max(error.cooldown_floor_secs()),
            crate::route::CooldownOrigin::Health,
        )
    };
    let ttl = std::time::Duration::from_secs(ttl_secs.max(1));
    if transient_recall_eligible(error) {
        provider_health.record_transient_failure(
            &entry.name,
            entry.account_ref.as_deref(),
            now,
            ttl,
        );
    } else {
        provider_health.record_failure_with_origin(
            &entry.name,
            entry.account_ref.as_deref(),
            now,
            ttl,
            origin,
        );
    }
}

fn transient_recall_eligible(error: &crate::forward::UpstreamFailure) -> bool {
    !error.non_retryable
        && !error.quota_exhausted
        && !error.html_body
        && error.retry_after_secs().is_none()
        && matches!(error.status, 0 | 408 | 500 | 502 | 503 | 504 | 529)
}

pub(crate) enum OpeningOrPrecollectOutcome {
    Proceed { heal_eligible: bool },
    UpstreamFailure(crate::forward::UpstreamFailure),
    ContextOverflowFailover(crate::forward::UpstreamFailure),
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn inspect_opening_or_precollect_sse(
    state: &crate::server::AppState,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    retry_policy: &crate::retry::RetryPolicy,
    entry: &mw_core::types::ProviderEntry,
    response: &mut crate::forward::ForwardedResponse,
    source_protocol: crate::protocol_bridge::WireProtocol,
    target_protocol: crate::protocol_bridge::WireProtocol,
    bridged: bool,
    client_stream_requested: bool,
    failover_eligible_route: bool,
    has_next_stage: bool,
    has_sibling: bool,
    record_health: bool,
    safety_enabled: bool,
) -> OpeningOrPrecollectOutcome {
    if let Some(opening) = response.opening_error.take() {
        let failure = crate::forward::UpstreamFailure {
            message: opening.message,
            retry_after_secs: opening.retry_after_secs,
            quota_exhausted: opening.quota_exhausted,
            status: opening.status,
            upstream_body: None,
            upstream_format: None,
            upstream_headers: None,
            html_body: false,
            non_retryable: false,
        };
        if opening.context_overflow {
            if failover_eligible_route || has_next_stage {
                return OpeningOrPrecollectOutcome::ContextOverflowFailover(failure);
            }
            return OpeningOrPrecollectOutcome::Proceed {
                heal_eligible: false,
            };
        }
        // Native single-provider `/v1/responses` streams preserve in-band
        // `response.failed`/`response.cancelled` frames at HTTP 200 unless a
        // failover candidate or sibling key exists.
        let allow_same_provider_retry = retry_policy.enabled
            && !(!bridged
                && source_protocol == crate::protocol_bridge::WireProtocol::Responses
                && target_protocol == crate::protocol_bridge::WireProtocol::Responses);
        let recoverable_for_opening = failover_eligible_route
            || has_next_stage
            || allow_same_provider_retry
            || (has_sibling
                && failure.key_failure_class() == crate::forward::KeyFailureClass::KeyShaped);
        if recoverable_for_opening {
            return OpeningOrPrecollectOutcome::UpstreamFailure(failure);
        }
        if record_health {
            cool_failed_binding(
                state,
                timeouts,
                retry_policy,
                entry,
                &failure,
                std::time::Instant::now(),
            );
        }
        return OpeningOrPrecollectOutcome::Proceed {
            heal_eligible: false,
        };
    }

    // Only precollect buffered streams inside the attempt loop when failover
    // actually has another binding, stage, or sibling key to switch to;
    // single-provider streams collect inside `provider_response_bridged_with_request`
    // after `routed_requests` and cancellation guards are armed.
    let can_failover = failover_eligible_route || has_next_stage || has_sibling;
    let should_precollect = !client_stream_requested
        && can_failover
        && (200..300).contains(&response.status)
        && matches!(&response.body, crate::forward::ForwardedBody::Stream(_))
        && (bridged
            || (target_protocol == crate::protocol_bridge::WireProtocol::Responses
                && source_protocol == crate::protocol_bridge::WireProtocol::Responses));
    if !should_precollect {
        return OpeningOrPrecollectOutcome::Proceed {
            heal_eligible: true,
        };
    }
    let parser_format = source_protocol.response_parser_format(entry);
    match crate::response::precollect_bridged_stream_for_failover(
        response,
        source_protocol,
        target_protocol,
        &parser_format,
        timeouts,
        safety_enabled,
    )
    .await
    {
        Ok(()) => OpeningOrPrecollectOutcome::Proceed {
            heal_eligible: true,
        },
        Err(pre) if pre.context_overflow => {
            OpeningOrPrecollectOutcome::ContextOverflowFailover(pre.upstream)
        }
        Err(pre) => OpeningOrPrecollectOutcome::UpstreamFailure(pre.upstream),
    }
}

/// A `claude_client_login` binding carries each calling client's own
/// Claude.ai login, so a failure about that credential (401, 402, 403, any
/// 429, or the request carrying no usable login) belongs to that client: it
/// never cools the shared binding for every other client. Host-shaped
/// failures (5xx, timeouts) still cool it.
pub(crate) fn client_login_failure_is_per_client(
    entry: &mw_core::types::ProviderEntry,
    error: &crate::forward::UpstreamFailure,
) -> bool {
    entry.auth_style == Some(mw_core::config::ProviderAuthStyle::ClaudeClientLogin)
        && (matches!(error.status, 401 | 402 | 403 | 429)
            || (error.status == 0 && error.message().contains("Claude.ai")))
}

/// U6: what an upstream rejected, as a fixed label and a fingerprint slug.
/// Never upstream text: error bodies can echo request data
/// (`forward::upstream_error_summary`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpstreamRejection {
    ContextOverflow,
    ToolSchema,
    Rejected,
    NotFound,
    Conflict,
    TooLarge,
    Validation,
    Refused,
}

impl UpstreamRejection {
    /// Classifies a client-visible upstream 4xx. `body` is the buffered
    /// answer when there is one; `sent` the body that went upstream.
    pub(crate) fn of(status: u16, body: Option<&[u8]>, sent: Option<&serde_json::Value>) -> Self {
        if status == 400
            && let Some(body) = body
        {
            match RequestShaped400::of(body, sent) {
                Some(RequestShaped400::ContextOverflow) => return Self::ContextOverflow,
                Some(RequestShaped400::ToolSchema) => return Self::ToolSchema,
                None => {}
            }
        }
        match status {
            400 => Self::Rejected,
            404 => Self::NotFound,
            409 => Self::Conflict,
            413 => Self::TooLarge,
            422 => Self::Validation,
            _ => Self::Refused,
        }
    }

    pub(crate) fn of_request_shaped(cause: RequestShaped400) -> Self {
        match cause {
            RequestShaped400::ContextOverflow => Self::ContextOverflow,
            RequestShaped400::ToolSchema => Self::ToolSchema,
        }
    }

    /// The route's binding cannot take this request's tools (B1), as opposed
    /// to the request itself being wrong.
    pub(crate) fn blames_the_binding(self) -> bool {
        matches!(self, Self::ToolSchema)
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::ContextOverflow => "context limit exceeded",
            Self::ToolSchema => "the request's tool schema was rejected",
            Self::Rejected => "request rejected",
            Self::NotFound => "resource not found",
            Self::Conflict => "request conflict",
            Self::TooLarge => "request too large",
            Self::Validation => "request validation failed",
            Self::Refused => "request refused",
        }
    }

    pub(crate) fn slug(self) -> &'static str {
        match self {
            Self::ContextOverflow => "context_overflow",
            Self::ToolSchema => "tool_schema",
            Self::Rejected => "rejected",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::TooLarge => "too_large",
            Self::Validation => "validation",
            Self::Refused => "refused",
        }
    }
}

/// Record the upstream answer selected for a client request. A 4xx answer
/// (U6) is a failed request for the binding that gave it: it counts in the
/// models row's failed figure, not as served, like a request every binding
/// failed, while staying in the Overview's request traffic
/// (`ObservabilityStore::record_rejected_request`), and it gets one
/// Errors-page row with a fixed label
/// ([`push_upstream_rejection`]). A generic bridged 4xx already has the
/// bridge's own row (`upstream_validation`), so it gets no second one. Every
/// other answer is a routed request as before.
pub(crate) async fn record_answered_request_for_route(
    state: &crate::server::AppState,
    request: mw_core::observability::request_traffic::RoutedRequest,
    journal_route: Option<&str>,
    response: &crate::forward::ForwardedResponse,
    sent: Option<&serde_json::Value>,
    bridged: bool,
) {
    let status = response.status;
    if !(400..500).contains(&status) {
        state
            .observability_store
            .write()
            .await
            .record_routed_request_for_route(request, journal_route);
        return;
    }
    let body = match &response.body {
        crate::forward::ForwardedBody::Bytes(bytes) => Some(bytes.as_slice()),
        _ => None,
    };
    let rejection = UpstreamRejection::of(status, body, sent);
    let provider = request.provider.clone();
    state
        .observability_store
        .write()
        .await
        .record_rejected_request_for_route(
            request,
            journal_route,
            mw_core::observability::usage_attachment::llm_error_class_from_status(status),
        );
    if !bridged || rejection.blames_the_binding() {
        push_upstream_rejection(state, &provider, status, rejection, false);
    }
}

/// One Errors-page row for an upstream rejection, grouped by provider,
/// status and label only, so a client repeating the same mistake folds into
/// one row. An Error (shown by default) only when the client received a
/// rejection that blames the binding, not the request: the route's bindings
/// cannot take this request's tools (B1 counts those as binding failures).
/// Any other rejection the client received is its own request's problem, not
/// an operational error, and a rejection the route recovered from is a
/// Warning. A context-limit rejection gets no row here (I052 writes its own).
pub(crate) fn push_upstream_rejection(
    state: &crate::server::AppState,
    provider: &str,
    status: u16,
    rejection: UpstreamRejection,
    failed_over: bool,
) {
    // I052 owns context-limit rows: one Warning at the response boundary
    // for a rejection the client receives (`response::record_context_validation`,
    // also for in-band failures) and none for one the route recovered from.
    if rejection == UpstreamRejection::ContextOverflow {
        return;
    }
    use mw_core::observability::error_monitoring::{ErrorCategory, ErrorReport, ErrorSeverity};
    let label = rejection.label();
    let (severity, message, fingerprint) = if failed_over {
        (
            ErrorSeverity::Warning,
            format!(
                "Provider '{provider}' rejected a request with HTTP {status} ({label}); the route tried the next binding."
            ),
            format!(
                "upstream_rejected_failover:{provider}:{status}:{}",
                rejection.slug()
            ),
        )
    } else {
        (
            if rejection.blames_the_binding() {
                ErrorSeverity::Error
            } else {
                ErrorSeverity::Warning
            },
            format!(
                "Provider '{provider}' rejected a request with HTTP {status} ({label}); the client received the rejection."
            ),
            format!("upstream_rejected:{provider}:{status}:{}", rejection.slug()),
        )
    };
    let mut store = state
        .error_store
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    crate::error_capture::push_with_request_stack(
        &mut store,
        ErrorReport::new(
            ErrorCategory::UpstreamError,
            severity,
            message,
            String::new(),
        )
        .with_fingerprint(fingerprint)
        .with_metadata(serde_json::json!({
            "component": "upstream_rejection",
            "provider": provider,
            "status": status,
            "classification": rejection.slug(),
            "failed_over": failed_over,
        })),
    );
}

/// U7: a 429 on a client's own Claude.ai login ends that binding for the
/// request (`RetryController::mark_account_rate_limited`).
pub(crate) fn client_login_rate_limited(
    entry: &mw_core::types::ProviderEntry,
    error: &crate::forward::UpstreamFailure,
) -> bool {
    entry.auth_style == Some(mw_core::config::ProviderAuthStyle::ClaudeClientLogin)
        && error.status == 429
}

#[cfg(test)]
mod client_login_cooldown_tests {
    use super::{client_login_failure_is_per_client, transient_recall_eligible};
    use crate::forward::UpstreamFailure;

    #[test]
    fn transient_recall_keeps_retry_after_quota_and_deterministic_refusals() {
        for status in [0, 408, 500, 502, 503, 504, 529] {
            let mut error = failure(status, "fixture");
            assert!(transient_recall_eligible(&error), "status={status}");
            error.retry_after_secs = Some(0);
            assert!(
                !transient_recall_eligible(&error),
                "status={status}: provider header"
            );
            error.retry_after_secs = None;
            error.non_retryable = true;
            assert!(
                !transient_recall_eligible(&error),
                "status={status}: deterministic"
            );
            error.non_retryable = false;
            error.html_body = true;
            assert!(!transient_recall_eligible(&error), "status={status}: HTML");
        }
        for status in [400, 401, 402, 403, 404, 429, 501] {
            assert!(
                !transient_recall_eligible(&failure(status, "fixture")),
                "status={status}"
            );
        }
    }

    fn failure(status: u16, message: &str) -> UpstreamFailure {
        UpstreamFailure {
            status,
            ..UpstreamFailure::from(message.to_string())
        }
    }

    #[test]
    fn only_a_client_login_credential_failure_skips_the_shared_cooldown() {
        let login = mw_core::types::ProviderEntry {
            name: "claude-login".into(),
            auth_style: Some(mw_core::config::ProviderAuthStyle::ClaudeClientLogin),
            ..Default::default()
        };
        let keyed = mw_core::types::ProviderEntry {
            name: "claude-keyed".into(),
            ..Default::default()
        };
        // The shape of `forward::claude_client_login_material`'s refusal.
        let no_login = "provider 'claude-login' uses the client's Claude.ai login \
             (auth_style claude_client_login), and this request carries no single Bearer \
             Claude.ai access token";
        for (status, message, per_client) in [
            (401, "unauthorized", true),
            (402, "payment required", true),
            (403, "forbidden", true),
            (429, "rate limited", true),
            (0, no_login, true),
            (500, "upstream error", false),
            (503, "overloaded", false),
            (0, "response header timeout after 30s", false),
        ] {
            let error = failure(status, message);
            assert_eq!(
                client_login_failure_is_per_client(&login, &error),
                per_client,
                "{status} {message}"
            );
            assert!(
                !client_login_failure_is_per_client(&keyed, &error),
                "a binding with its own key always cools: {status} {message}"
            );
        }
    }
}

/// Record why a failed request ended (e.g. `Exhausted`) once a real upstream
/// attempt wrote its failover row. `None` means nothing terminal happened yet,
/// so the controller is left untouched.
pub(crate) fn note_terminal(
    retry_controller: &std::sync::Mutex<crate::retry::RetryController>,
    terminal: Option<crate::failover_log::FollowedBy>,
) {
    if let Some(followed_by) = terminal {
        retry_controller
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .note_terminal_attempt(followed_by);
    }
}

pub(crate) fn observe_dispatch_context_gate(
    controller: &std::sync::Arc<std::sync::Mutex<crate::retry::RetryController>>,
    context: &[(
        mw_core::types::ProviderEntry,
        crate::failover_log::SkipReason,
    )],
    context_count_before: usize,
    survivors_empty: bool,
) -> Option<crate::image_routing::ImageAttemptChain> {
    let mut controller = controller.lock().unwrap_or_else(|error| error.into_inner());
    let pass = controller.pass();
    controller.defer_context_skips(&context[context_count_before..], pass);
    if !survivors_empty {
        return None;
    }
    controller.note_terminal_disposition_if_absent(crate::failover_log::FollowedBy::NoAttempt);
    Some(crate::image_routing::ImageAttemptChain {
        attempts: Vec::new(),
        error: crate::protocol_bridge::BridgeError::ContextExcluded,
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "bridge retry audit fields mirror the failover-log contract"
)]
pub(crate) fn record_bridge_retry_metadata(
    state: &crate::server::AppState,
    route_model: &str,
    entry: &mw_core::types::ProviderEntry,
    thinking_strip_retry: Option<&crate::thinking_profiles::StripRetryInfo>,
    transport_flip: Option<&crate::protocol_bridge::TransportFlipInfo>,
    duration_ms: u64,
    succeeded_after_retry: bool,
    key_index: u32,
    pass: u32,
    failover_eligible_route: bool,
) -> bool {
    match (thinking_strip_retry, transport_flip) {
        (Some(retry), _) if failover_eligible_route => {
            state.failover_log.record_thinking_strip_retry(
                route_model,
                &entry.name,
                entry.priority,
                &entry.model,
                &retry.removed_fields,
                duration_ms,
                succeeded_after_retry,
                Some(key_index),
                pass,
            );
            true
        }
        (None, Some(flip)) if failover_eligible_route || flip.new_entry => {
            state.failover_log.record_transport_flip(
                route_model,
                &entry.name,
                entry.priority,
                &entry.model,
                flip.flipped_to.label(),
                flip.original_status,
                flip.new_entry,
                duration_ms,
                succeeded_after_retry,
                Some(key_index),
                pass,
            );
            true
        }
        (Some(_), _) | (None, Some(_)) | (None, None) => false,
    }
}

/// Why a buffered upstream 400 parks its binding for this request only. Both
/// are properties of this request, not of the binding's health: the next
/// binding is tried with no cross-request cooldown and no quota strike, and
/// when every binding refuses, the client gets the parked 400 verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestShaped400 {
    /// The body blames the request's size (megaplan W5.2).
    ContextOverflow,
    /// The body rejects the request's own tool definitions (B1, 2026-11-28).
    /// The schema comes from the client, so it must not cool a shared
    /// binding for every other client.
    ToolSchema,
}

impl RequestShaped400 {
    /// Classifies a buffered 400 body. `sent_body` is the body that went
    /// upstream; its tool names are the ones the upstream could name.
    pub(crate) fn of(body: &[u8], sent_body: Option<&serde_json::Value>) -> Option<Self> {
        if crate::forward::body_matches_context_overflow(body) {
            return Some(Self::ContextOverflow);
        }
        sent_body
            .is_some_and(|sent_body| {
                crate::tool_schema_compat::body_rejects_request_tool_schema(body, sent_body)
            })
            .then_some(Self::ToolSchema)
    }

    fn log_message(self) -> &'static str {
        match self {
            Self::ContextOverflow => "upstream returned 400: context overflow signature matched",
            Self::ToolSchema => "upstream returned 400: the request's tool schema was rejected",
        }
    }

    fn attempt_error(self) -> &'static str {
        match self {
            Self::ContextOverflow => "upstream 400: context overflow",
            Self::ToolSchema => "upstream 400: tool schema rejected",
        }
    }
}

/// A request-shaped 400 ([`RequestShaped400`]) parked while later bindings
/// are tried.
pub(crate) struct PendingContextOverflow<T> {
    forwarded: T,
    entry: mw_core::types::ProviderEntry,
    duration_ms: u64,
    attempt_pass: u32,
    key_index: u32,
    cause: RequestShaped400,
}

impl<T> PendingContextOverflow<T> {
    pub(crate) fn new(
        forwarded: T,
        entry: &mw_core::types::ProviderEntry,
        attempt_started: std::time::Instant,
        attempt_pass: u32,
        key_index: u32,
        cause: RequestShaped400,
    ) -> Self {
        Self {
            forwarded,
            entry: entry.clone(),
            duration_ms: attempt_started.elapsed().as_millis() as u64,
            attempt_pass,
            key_index,
            cause,
        }
    }

    pub(crate) fn into_forwarded(self) -> T {
        self.forwarded
    }

    fn record(
        &self,
        state: &crate::server::AppState,
        route_model: &str,
        followed_by: crate::failover_log::FollowedBy,
    ) {
        state.failover_log.record(
            route_model,
            &self.entry.name,
            self.entry.priority,
            &self.entry.model,
            crate::failover_log::FailoverOutcome::Upstream { status: 400 },
            self.cause.log_message(),
            self.duration_ms,
            followed_by,
            Some(self.key_index),
            self.attempt_pass,
        );
    }

    pub(crate) fn record_retry(
        &self,
        state: &crate::server::AppState,
        route_model: &str,
        attempts: &mut Vec<crate::image_routing::ImageAttempt>,
        terminal: &mut Option<crate::failover_log::FollowedBy>,
    ) {
        self.record(state, route_model, crate::failover_log::FollowedBy::Retried);
        // U6: the rejection stays visible after the route recovers.
        push_upstream_rejection(
            state,
            &self.entry.name,
            400,
            UpstreamRejection::of_request_shaped(self.cause),
            true,
        );
        attempts.push(crate::image_routing::ImageAttempt {
            provider: self.entry.name.clone(),
            model: self.entry.model.trim().to_string(),
            error: self.cause.attempt_error().to_string(),
            status: 400,
        });
        *terminal = Some(crate::failover_log::FollowedBy::Retried);
    }

    pub(crate) fn record_exhausted(&self, state: &crate::server::AppState, route_model: &str) {
        self.record(
            state,
            route_model,
            crate::failover_log::FollowedBy::Exhausted,
        );
    }
}

#[cfg(test)]
mod context_gate_tests {
    use super::*;

    fn entry(name: &str, context_window: Option<u64>) -> mw_core::types::ProviderEntry {
        mw_core::types::ProviderEntry {
            name: name.to_string(),
            context_window,
            ..Default::default()
        }
    }

    #[test]
    fn proven_undersized_entries_extend_context_with_truthful_details() {
        let mut excluded = crate::failover_log::ExcludedBindings::default();
        let request = crate::context_gate::ContextRequest::from_parsed(
            crate::protocol_bridge::WireProtocol::Responses,
            &serde_json::json!({
                "model": "route",
                "input": "hi",
                "max_output_tokens": 300
            }),
        );
        let survivors = gate_context_undersized(
            &mut excluded,
            vec![entry("small", Some(256)), entry("big", Some(512))],
            &request,
        );
        assert_eq!(survivors.len(), 1);
        assert_eq!(survivors[0].name, "big");
        assert_eq!(excluded.context.len(), 1);
        let (dropped, reason) = &excluded.context[0];
        assert_eq!(dropped.name, "small");
        match *reason {
            crate::failover_log::SkipReason::ContextTooSmall {
                limit,
                limit_source,
                estimated,
                output_reserve,
                method,
                confidence,
                basis,
                effective_transport,
            } => {
                assert_eq!(limit, 256);
                assert_eq!(limit_source, mw_core::types::ContextWindowSource::Unknown);
                assert!(estimated > 0);
                assert_eq!(output_reserve, 300);
                assert_eq!(
                    method,
                    crate::context_gate::ContextEstimateMethod::ParsedCompactJsonBytesDiv4
                );
                assert_eq!(
                    confidence,
                    crate::context_gate::ContextEstimateConfidence::TokenizerUncertain
                );
                assert_eq!(
                    basis,
                    crate::context_gate::ContextGateBasis::ExplicitOutputReserve
                );
                assert_eq!(
                    effective_transport,
                    crate::context_gate::ContextTransport::ChatCompletions
                );
            }
            other => panic!("unexpected skip reason: {other:?}"),
        }
    }

    #[test]
    fn unknown_and_zero_limits_never_gate() {
        let mut excluded = crate::failover_log::ExcludedBindings::default();
        let request = crate::context_gate::ContextRequest::from_parsed(
            crate::protocol_bridge::WireProtocol::Messages,
            &serde_json::json!({
                "model": "route",
                "messages": [],
                "max_tokens": u64::MAX
            }),
        );
        let survivors = gate_context_undersized(
            &mut excluded,
            vec![entry("unknown", None), entry("zero", Some(0))],
            &request,
        );
        assert_eq!(survivors.len(), 2);
        assert!(excluded.context.is_empty());
    }

    #[test]
    fn dispatch_context_skip_retains_later_decision_pass() {
        let controller =
            std::sync::Arc::new(std::sync::Mutex::new(crate::retry::RetryController::new()));
        controller
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .advance_pass();
        let context = vec![(
            entry("stage-small", Some(256)),
            crate::failover_log::SkipReason::ContextTooSmall {
                limit: 256,
                limit_source: Default::default(),
                estimated: 128,
                output_reserve: 300,
                method: crate::context_gate::ContextEstimateMethod::ParsedCompactJsonBytesDiv4,
                confidence: crate::context_gate::ContextEstimateConfidence::TokenizerUncertain,
                basis: crate::context_gate::ContextGateBasis::ExplicitOutputReserve,
                effective_transport: crate::context_gate::ContextTransport::ChatCompletions,
            },
        )];

        assert!(observe_dispatch_context_gate(&controller, &context, 0, false).is_none());
        let mut controller = controller.lock().unwrap_or_else(|error| error.into_inner());
        controller.note_terminal_attempt(crate::failover_log::FollowedBy::Exhausted);
        let (skips, disposition) = controller.take_terminal_skips().unwrap();
        assert_eq!(disposition, crate::failover_log::FollowedBy::Exhausted);
        assert_eq!(skips.len(), 1);
        assert_eq!(skips[0].pass, 2);
    }

    #[test]
    fn empty_dispatch_stage_is_typed_context_exclusion_without_new_skips() {
        let controller =
            std::sync::Arc::new(std::sync::Mutex::new(crate::retry::RetryController::new()));

        let chain = observe_dispatch_context_gate(&controller, &[], 0, true)
            .expect("an empty dispatch stage must return a typed exclusion");

        assert!(chain.attempts.is_empty());
        assert!(matches!(
            chain.error,
            crate::protocol_bridge::BridgeError::ContextExcluded
        ));
        let (skips, disposition) = controller
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take_terminal_skips()
            .unwrap();
        assert!(skips.is_empty());
        assert_eq!(disposition, crate::failover_log::FollowedBy::NoAttempt);
    }

    #[test]
    fn pending_context_overflow_retains_attempt_pass() {
        let pending = PendingContextOverflow::new(
            (),
            &entry("overflow", None),
            std::time::Instant::now(),
            2,
            0,
            RequestShaped400::ContextOverflow,
        );

        assert_eq!(pending.attempt_pass, 2);
    }
}

pub(crate) mod function_transport;

#[cfg(test)]
mod function_transport_tests;
