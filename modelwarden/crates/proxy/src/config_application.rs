//! Prepare configuration and its runtime resources before persistence.

use crate::{
    config_publication::{
        ConfigApplyError, ConfigPrepareOptions, PreparedConfigApply, PreparedConfigSources,
    },
    free_config,
    server::AppState,
};
use mw_core::{
    config::{ConfigError, ModelWardenConfig, validate_config},
    observability::AlertChannel,
};
use std::sync::{Arc, atomic::Ordering};

#[cfg(test)]
tokio::task_local! {
    static BEFORE_CONFIG_OBSERVERS: Arc<tokio::sync::Barrier>;
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn notification_channels() -> Vec<AlertChannel> {
    vec![AlertChannel::Email, AlertChannel::Webhook]
}

/// Derive the offline-while-down switch for `config`.
/// The protected-file row's action is its `enabled`
/// value: `"true"` is Block, `"judge"` is Flag and `"false"` is off, so the
/// rule must be enabled *and* blocking (`protected_file_rule_enabled` alone
/// would accept a Flag row). Global audit-only means no rule blocks. The
/// registration and signing come from the live ledger.
pub(crate) fn offline_when_unreachable_derived(
    state: &AppState,
    config: &ModelWardenConfig,
) -> bool {
    let engine = mw_core::heuristic::HeuristicEngine::shared_from_config(config);
    let rule_enabled = engine.protected_file_rule_enabled();
    let rule_blocks = engine.protected_file_rule_blocks();
    mw_core::session_modes::derive_offline_when_unreachable(
        config.proxy.session_modes.offline_when_unreachable,
        rule_enabled,
        rule_blocks,
        state.session_modes.protected_folder_registered(),
        state.session_modes.signed(),
        config.audit_only,
        cfg!(windows),
    )
}

pub(crate) fn apply_offline_derivation(state: &AppState, config: &ModelWardenConfig) {
    let derived = offline_when_unreachable_derived(state, config);
    if let Err(error) = state.session_modes.set_offline_when_unreachable(derived) {
        tracing::warn!(%error, "could not publish offline_when_unreachable policy");
    }
}

/// Advance the monotonic self-protection anchor (persisting the Day-8 latch on
/// disk if crossed), recompute `session_modes.offline_when_unreachable` live,
/// and keep the operator-auth read-only hint synchronized.
pub(crate) fn refresh_self_protection_runtime(
    state: &AppState,
    config: &ModelWardenConfig,
    now_secs: u64,
) {
    mw_core::self_protection::advance_registered_anchor(now_secs);
    mw_core::self_protection::set_dashboard_read_only(state.authentication.is_read_only_mode());
    apply_offline_derivation(state, config);
}

/// Outcome of bootstrapping graduated self-protection and protected-file
/// registrations for a config file path (shared between `server.rs` and
/// standalone `mw-proxy mcp` in `main.rs`).
#[derive(Debug, Clone)]
pub struct SelfProtectionBootstrap {
    pub anchor_outcome: mw_core::self_protection::AnchorLoadOutcome,
    pub note_folder_registered: bool,
}

fn process_home_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|home| !home.is_empty())
        .map(std::path::PathBuf::from)
}

fn add_approvals_grants_file(
    protected: &mut mw_core::protected_files::ProtectedFiles,
    config_path: &std::path::Path,
    discovery: &std::path::Path,
) {
    let config_dir = config_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    protected.add_secret(&config_dir.join(mw_core::approvals::APPROVALS_GRANTS_FILE));
    if let Some(discovery_dir) = discovery
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        && discovery_dir != config_dir
    {
        protected.add_secret(&discovery_dir.join(mw_core::approvals::APPROVALS_GRANTS_FILE));
    }
}

/// Build the complete install-wide [`mw_core::protected_files::ProtectedFiles`]
/// set for `config` at `config_path`, including config-anchored secrets,
/// sidecars, backups, the operator auth store, and persisted approvals grants
/// (`approvals-grants.json`).
pub(crate) fn build_install_protected_files(
    config: &ModelWardenConfig,
    config_path: &std::path::Path,
) -> mw_core::protected_files::ProtectedFiles {
    let discovery = crate::client_discovery::discovery_path(config, config_path);
    let home = process_home_dir();
    let mut protected = mw_core::protected_files::ProtectedFiles::for_install(
        config_path,
        &discovery,
        home.as_deref(),
    )
    .with_config_anchored_secrets(config_path, config);
    add_approvals_grants_file(&mut protected, config_path, &discovery);
    if let Some(store) = mw_core::dashboard_auth_store::StorePaths::for_config(config_path) {
        protected = protected.with_dashboard_auth_store(&store);
    }
    if let Some(sidecar) = crate::handlers::opencode_go_id_path(config_path) {
        protected.add_file(&sidecar);
    }
    protected
}

/// Register the complete install-wide protected files in process-global state
/// and return whether the local Offline notes folder (`session-mode-local/`)
/// was included.
pub(crate) fn register_install_protected_files(
    config: &ModelWardenConfig,
    config_path: &std::path::Path,
) -> bool {
    let protected = build_install_protected_files(config, config_path);
    let note_folder_registered = protected
        .paths()
        .iter()
        .any(|shown| shown.ends_with("session-mode-local/"));
    mw_core::protected_files::register(protected);
    note_folder_registered
}

/// Test-only coordinator protecting process-global `protected_files` and
/// `self_protection` registries from concurrent router builds during invariant sweeps.
#[cfg(test)]
pub(crate) static TEST_GLOBAL_SP_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// Register only paths, never resolve credential values.
pub(crate) fn register_owner_mode_paths(config: &ModelWardenConfig, config_path: &std::path::Path) {
    let discovery = crate::client_discovery::discovery_path(config, config_path);
    let client_key = match &config.api_key_ref {
        Some(mw_core::credentials::SecretReference::File { path }) => Some(path.as_path()),
        _ => None,
    };
    let home = process_home_dir();
    let mut owner_modes = mw_core::protected_files::ProtectedFiles::for_owner_modes(
        &discovery,
        client_key,
        home.as_deref(),
    )
    .with_config_anchored_secrets(config_path, config)
    .with_stealth_runtime_secrets(config_path, &discovery, config);
    add_approvals_grants_file(&mut owner_modes, config_path, &discovery);
    if let Some(pin) = mw_core::discovery_pin::pin_file(config_path) {
        owner_modes = owner_modes.with_discovery_pin(&pin);
    }
    if let Some(store) = mw_core::dashboard_auth_store::StorePaths::for_config(config_path) {
        owner_modes = owner_modes.with_dashboard_auth_store(&store);
        if let mw_core::dashboard_auth_store::StoredAuth::Protected(authentication) =
            mw_core::dashboard_auth_store::load(&store)
            && let mw_core::credentials::SecretReference::File { path } =
                &authentication.admin_bearer_ref
        {
            owner_modes = owner_modes.with_admin_bearer_file(path);
        }
    }
    mw_core::protected_files::register_owner_modes(owner_modes);
}

/// Shared bootstrap helper invoked by both the HTTP proxy server (`server.rs`)
/// and standalone `mw-proxy mcp` (`main.rs`).
pub fn init_self_protection_and_protected_files(
    config: &ModelWardenConfig,
    config_path: &std::path::Path,
) -> SelfProtectionBootstrap {
    register_owner_mode_paths(config, config_path);
    let config_dir = config_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let now_secs = mw_core::self_protection::current_unix_secs();
    let anchor_outcome = mw_core::self_protection::load_or_create_anchor_in_dir(
        config_dir,
        Some(config_path),
        now_secs,
    );
    mw_core::self_protection::register_anchor(
        anchor_outcome.clone(),
        Some(config_dir.to_path_buf()),
    );
    let note_folder_registered = register_install_protected_files(config, config_path);
    SelfProtectionBootstrap {
        anchor_outcome,
        note_folder_registered,
    }
}

/// Persistent engine inputs and the attached behavioral detector generation
/// must change with the active config. Other configuration is supplied per
/// admitted request or through its dedicated runtime mirror, so changing it
/// does not require waiting behind an in-flight Judge network call.
///
/// The heuristic inputs are every input of the compiled heuristic engine,
/// compared by core itself (`HeuristicEngine::inputs_differ` over its
/// `EngineInputs`); raw config writes and watcher applies rebuild only when
/// this reports a change, so a hand-kept list here once missed
/// `on_error` and the two program lists and left the running engine compiled
/// for an older configuration (2026-10-26).
pub(crate) fn pipeline_engine_changed(
    previous: &ModelWardenConfig,
    next: &ModelWardenConfig,
) -> bool {
    previous.enabled != next.enabled
        || previous.loop_prevention.enabled != next.loop_prevention.enabled
        || previous.loop_prevention.behavioral.enabled != next.loop_prevention.behavioral.enabled
        || previous.loop_prevention.max_consecutive != next.loop_prevention.max_consecutive
        || mw_core::heuristic::HeuristicEngine::inputs_differ(previous, next)
        || previous.tool_chains.enabled != next.tool_chains.enabled
        || previous.tool_chains.history_len != next.tool_chains.history_len
        || previous.tool_chains.gap_tolerance != next.tool_chains.gap_tolerance
        || previous.tool_chains.block_on_match != next.tool_chains.block_on_match
}

/// Caller holds the config writer and the active-config write guard. This
/// helper performs no async observer work.
///
/// Publication rule (no global pipeline): the new template (fresh breaker,
/// chain and judge-budget state, D-Q9; the session gates carried over) is
/// swapped in here, inside the active config's write section, with the next
/// generation. Requests admitted before keep the template they captured with
/// their config; hook and owner admissions see the new generation after their
/// waits and admit again.
pub(crate) fn replace_pipeline_for_config(state: &AppState, effective: &ModelWardenConfig) {
    let previous = state.pipeline_templates.current();
    state
        .pipeline_templates
        .replace(crate::pipeline::template::PipelineTemplate::from_config(
            effective,
            crate::server::pipeline_template_parts(state),
            std::sync::Arc::clone(previous.session_gates()),
            previous.generation() + 1,
        ));
}

/// Prepare the effective snapshot without changing runtime state. The caller
/// supplies the last admitted raw preferences and holds the shared config
/// writer through preparation, persistence and publication.
pub(crate) async fn prepare(
    state: &AppState,
    baseline: &ModelWardenConfig,
    candidate: ModelWardenConfig,
    options: ConfigPrepareOptions,
) -> Result<PreparedConfigApply, ConfigApplyError> {
    validate_config(&candidate).map_err(|error| match error {
        ConfigError::Validation(errors) => ConfigApplyError::Validation(errors),
        _ => ConfigApplyError::Validation(vec!["Configuration cannot be validated".into()]),
    })?;
    let errors = free_config::reload_errors(baseline, &candidate);
    if !errors.is_empty() {
        return Err(ConfigApplyError::Validation(errors));
    }
    if options.notification_reload_reference.is_some()
        && options.reload_notification_channel.is_none()
    {
        return Err(ConfigApplyError::Validation(vec![
            "A notification source reload requires a channel".into(),
        ]));
    }

    let (
        revision,
        previous_provider_credentials,
        previous_wrapper_credentials,
        previous_notification_credentials,
        previous_logging,
    ) = {
        let running = state.config.read().await;
        // Compare against the actual chain the process is continuing, even
        // when the saved preferences differ from the effective runtime.
        let conflicts = mw_core::audit_chain::audit_chain_key_conflicts(&candidate, &running);
        if !conflicts.is_empty() {
            return Err(ConfigApplyError::Validation(
                mw_core::audit_chain::chain_key_conflict_messages(&conflicts)
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            ));
        }
        (
            state.config_version.load(Ordering::Relaxed),
            state.provider_credentials.snapshot(),
            state.wrapper_credentials.snapshot(),
            state.notification_credentials.snapshot(),
            state.component_logger.logging_state().snapshot(),
        )
    };

    let client_key = mw_core::client_credentials::PreparedClientKey::prepare(&candidate)
        .await
        .map_err(|_| ConfigApplyError::Credential("Proxy client authentication"))?;
    let provider_credentials = if let Some(account_id) = options.reload_provider_account {
        mw_core::provider_credentials::PreparedProviderCredentials::prepare_account_reload(
            &candidate,
            previous_provider_credentials,
            &account_id,
        )
        .await
    } else if let Some(reference) = options.reload_inline_provider {
        mw_core::provider_credentials::PreparedProviderCredentials::prepare_inline_reload(
            &candidate,
            previous_provider_credentials,
            &reference,
        )
        .await
    } else {
        mw_core::provider_credentials::PreparedProviderCredentials::prepare_update(
            &candidate,
            previous_provider_credentials,
        )
        .await
    }
    .map_err(|_| ConfigApplyError::Credential("Provider credentials"))?;
    let wrapper_credentials = if options.reload_wrapper {
        mw_core::wrapper_credentials::PreparedWrapperCredentials::prepare_reload(
            &candidate.wrapper_runtime,
        )
        .await
    } else {
        mw_core::wrapper_credentials::PreparedWrapperCredentials::prepare_update(
            &candidate.wrapper_runtime,
            previous_wrapper_credentials,
        )
        .await
    }
    .map_err(|_| ConfigApplyError::Credential("Wrapper credentials"))?;
    let notification_credentials = if let Some(name) = options.reload_notification_channel {
        if let Some(reference) = options.notification_reload_reference {
            mw_core::notification_credentials::PreparedNotificationCredentials::prepare_channel_source_reload(
                &candidate, previous_notification_credentials, &name, reference,
            ).await
        } else {
            mw_core::notification_credentials::PreparedNotificationCredentials::prepare_channel_reload(
                &candidate, previous_notification_credentials, &name,
            ).await
        }
    } else {
        mw_core::notification_credentials::PreparedNotificationCredentials::prepare_update(
            &candidate, previous_notification_credentials,
        ).await
    }
    .map_err(|_| ConfigApplyError::Credential("Notification credentials"))?;
    let logging =
        mw_core::logging_runtime::PreparedLogging::prepare_update(&candidate, previous_logging)
            .await
            .map_err(|_| ConfigApplyError::Credential("Logging settings"))?;
    let authentication = state
        .authentication
        .prepare_config_with_client_key(&candidate, &client_key)
        .await
        .map_err(|_| ConfigApplyError::Credential("Operator authentication"))?;
    let mut effective = free_config::effective_config(&candidate);
    state.authentication.mirror_credential(&mut effective);
    let allocations = state
        .allocations_runtime
        .prepare_config(effective.allocations.clone(), chrono::Utc::now())
        .await
        .map_err(ConfigApplyError::Allocation)?;
    let sources = PreparedConfigSources {
        client_key,
        provider_credentials,
        wrapper_credentials,
        notification_credentials,
        logging,
    };
    let state = state.clone();
    Ok(PreparedConfigApply::try_new(async move {
        let mut config = state.config.write().await;
        if state.config_version.load(Ordering::Relaxed) != revision {
            return Err(ConfigApplyError::Publication);
        }
        let publication = state
            .allocations_runtime
            .commit_config_retained(allocations)
            .map_err(|_| ConfigApplyError::Publication)?;
        let rebuild_pipeline = pipeline_engine_changed(&config, &effective);
        // Route readers and discovery publication take the active config lock
        // first. Publish their derived state before releasing that lock.
        crate::route::on_config_applied(
            &effective,
            &state.route_cache,
            &state.provider_cache,
            &state.effective_model_aliases,
            &state.compiled_schedules,
        )
        .await;
        state
            .discovery
            .reset(&effective, &state.model_discovered_limits);
        state.client_key.apply(sources.client_key);
        state
            .provider_credentials
            .apply_snapshot(sources.provider_credentials);
        state
            .wrapper_credentials
            .apply_snapshot(sources.wrapper_credentials);
        state
            .notification_credentials
            .apply_snapshot(sources.notification_credentials);
        state.authentication.apply(authentication);
        state
            .component_logger
            .logging_state()
            .publish(Arc::new(sources.logging.project_config(&effective)));
        state.behavioral.apply_config(&effective);
        state.output_leakage.apply_config(&effective);
        state
            .tool_def_inspector
            .for_config(&effective.blocklist_patterns);
        state.dlp_engine.for_config(&effective.dlp);
        state.extension_runner.apply_config(&effective);
        if let Some(path) = state.config_file_path.as_deref() {
            #[cfg(test)]
            let _sp_read = TEST_GLOBAL_SP_LOCK
                .read()
                .unwrap_or_else(|error| error.into_inner());
            register_owner_mode_paths(&effective, path);
            let note_folder_registered = register_install_protected_files(&effective, path);
            state
                .session_modes
                .set_protected_folder_registered(note_folder_registered);
        }
        *config = effective.clone();
        let effective_approvals = crate::approvals::approvals_snapshot(&effective);
        state.approvals_runtime.registry.set_ceiling_limits(
            effective_approvals.max_approvals_per_session,
            effective_approvals.max_asks_per_session_per_minute,
        );
        if rebuild_pipeline {
            replace_pipeline_for_config(&state, &effective);
        }
        drop(config);
        drop(publication);
        finish_config_publication(&state, &effective, &candidate).await;
        Ok(effective)
    }))
}

pub(crate) async fn finish_config_publication(
    state: &AppState,
    effective: &ModelWardenConfig,
    _raw_config: &ModelWardenConfig,
) {
    #[cfg(test)]
    if let Ok(barrier) = BEFORE_CONFIG_OBSERVERS.try_with(Arc::clone) {
        barrier.wait().await;
        barrier.wait().await;
    }

    if crate::audit_runtime::apply_effective_audit_lifecycle(&state.config)
        .await
        .is_err()
    {
        tracing::warn!("derived audit index lifecycle unavailable; effective config applied");
    }

    state.client_discovery.refresh(effective);
    if let Some(provider_health) = state.provider_health_monitor.get() {
        let _ = provider_health.refresh();
    }
    apply_offline_derivation(state, effective);
    crate::console_log::apply(&effective.logging);
    // Live TLS/PQC & egress proxy reconfiguration (Antinomy #013 Bugs 2 & 9).
    mw_core::egress::reconfigure_global(
        effective.proxy.tls.post_quantum_key_exchange,
        effective.proxy.egress_proxy.clone(),
    );
    let mut listener_tls_ok = true;
    if let Some(dynamic_acceptor) = state.tls_acceptor_handle() {
        if effective.proxy.tls.enabled {
            match crate::tls_listener::build_tls_acceptor(&effective.proxy.tls).await {
                Ok(acceptor) => {
                    dynamic_acceptor.replace(acceptor);
                    tracing::info!(
                        post_quantum_key_exchange = effective.proxy.tls.post_quantum_key_exchange,
                        "reloaded live TLS acceptor after config update"
                    );
                }
                Err(error) => {
                    listener_tls_ok = false;
                    tracing::error!(
                        %error,
                        "failed to rebuild live TLS acceptor on config update; keeping previous acceptor and config version"
                    );
                    state
                        .error_store
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(
                            mw_core::observability::error_monitoring::ErrorReport::new(
                                mw_core::observability::error_monitoring::ErrorCategory::ConfigError,
                                mw_core::observability::error_monitoring::ErrorSeverity::Error,
                                "Live TLS acceptor reload failed; restart required to apply certificate or key changes."
                                    .to_string(),
                                String::new(),
                            )
                            .with_fingerprint("config:tls_reload_failed")
                            .with_metadata(serde_json::json!({
                                "classification": "tls_reload_failed",
                                "terminal": false,
                            })),
                        );
                }
            }
        } else {
            listener_tls_ok = false;
            tracing::error!(
                "proxy.tls.enabled is now false while a TLS listener is active; restart required to disable TLS (running acceptor cannot downgrade to plaintext in place)"
            );
            state
                .error_store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(
                    mw_core::observability::error_monitoring::ErrorReport::new(
                        mw_core::observability::error_monitoring::ErrorCategory::ConfigError,
                        mw_core::observability::error_monitoring::ErrorSeverity::Error,
                        "proxy.tls.enabled was set to false while the TLS listener is running; restart required because the live acceptor cannot downgrade in place."
                            .to_string(),
                        String::new(),
                    )
                    .with_fingerprint("config:tls_disable_restart_required")
                    .with_metadata(serde_json::json!({
                        "classification": "tls_disable_restart_required",
                        "terminal": false,
                    })),
                );
        }
    }
    state
        .approvals_config_observer
        .observe_shared_config(&state.config)
        .await;
    state
        .kill_switch_runtime
        .apply(effective.kill_switch.clone())
        .await;
    state
        .alert_store
        .write()
        .unwrap_or_else(|error| error.into_inner())
        .apply_config_rules(&effective.alerting.rules);
    state
        .trace_store
        .write()
        .await
        .set_redact_keys(effective.redact_keys.clone());
    state
        .error_store
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .set_redact_keys(effective.redact_keys.clone());
    state.audit_store.set_redact_keys(&effective.redact_keys);
    state
        .session_judge_instructions
        .set_idle_ttl_secs(effective.judge.session_instructions_idle_ttl_secs);
    // Do not advance when a dynamic TLS acceptor rebuild or disable failed.
    if listener_tls_ok {
        state.config_version.fetch_add(1, Ordering::Relaxed);
    }
    // Multi-proxy peer config sync is Pro/Enterprise-only and inert in CE.
}

#[cfg(test)]
#[path = "config_application_behavioral_tests.rs"]
mod behavioral_tests;

#[cfg(test)]
#[path = "config_application_audit_chain_tests.rs"]
mod audit_chain_tests;

#[cfg(test)]
#[path = "config_application_allocations_tests.rs"]
mod allocations_tests;

#[cfg(test)]
#[path = "config_application_publication_tests.rs"]
mod publication_tests;

#[cfg(test)]
#[path = "config_application_template_tests.rs"]
mod template_tests;

#[cfg(test)]
pub(crate) struct WatchedConfig {
    path: std::path::PathBuf,
    status: crate::config_file_status::SharedConfigFileStatus,
    watcher: tokio::task::JoinHandle<()>,
}

#[cfg(test)]
impl WatchedConfig {
    pub(crate) async fn start(state: &AppState) -> Self {
        use mw_core::sensitive_file::{
            MAX_TRACKED_CONFIG_BYTES, read_sensitive_file_snapshot_async,
        };

        let path = state.config_file_path.clone().expect("fixture config path");
        let status = state
            .config_file_status
            .clone()
            .expect("fixture watcher enabled");
        let admitted = read_sensitive_file_snapshot_async(&path, MAX_TRACKED_CONFIG_BYTES)
            .await
            .expect("initial protected config");
        let debounce_ms = state.config.read().await.config_watch.debounce_ms;
        let watcher = crate::config_watcher::ConfigWatcher::new(
            state.clone(),
            path.clone(),
            debounce_ms,
            Some(status.clone()),
        );
        Self {
            path,
            status,
            watcher: tokio::spawn(watcher.run(admitted)),
        }
    }

    pub(crate) async fn edit(
        &self,
        config: &ModelWardenConfig,
    ) -> crate::config_file_status::ConfigFileReport {
        self.edit_bytes(&serde_json::to_vec(config).unwrap()).await
    }

    pub(crate) async fn edit_bytes(
        &self,
        bytes: &[u8],
    ) -> crate::config_file_status::ConfigFileReport {
        // Simulate a local edit of the already protected fixture file.
        std::fs::write(&self.path, bytes).expect("write fixture config");
        self.wait_for(bytes, |state| matches!(state, "applied" | "refused"))
            .await
    }

    async fn wait_for(
        &self,
        bytes: &[u8],
        decided: impl Fn(&str) -> bool,
    ) -> crate::config_file_status::ConfigFileReport {
        use crate::config_file_status::{ConfigFileStatus, report};
        use std::time::Duration;

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let decision = {
                    let status = self.status.lock().unwrap();
                    report(Some(&status), bytes, ConfigFileStatus::now_ms())
                };
                if decided(decision.apply_state) {
                    return decision;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("watcher did not decide the fixture edit")
    }
}

#[cfg(test)]
impl Drop for WatchedConfig {
    fn drop(&mut self) {
        self.watcher.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::sync::RwLock as AsyncRwLock;

    pub(super) fn runtime(path: &std::path::Path, raw: &ModelWardenConfig) -> AppState {
        crate::server::config_write_state(Arc::new(AsyncRwLock::new(raw.clone())), path.to_owned())
    }

    /// Raw writes and watcher applies rebuild the pipeline only for an engine
    /// change. Every input that compiles a different heuristic
    /// engine must count as one, and a metadata edit must not.
    #[test]
    fn every_compiled_engine_input_is_an_engine_change() {
        use mw_core::config::heuristics::UnjudgedFlagAction;
        use mw_core::heuristic::HeuristicEngine;
        let base = ModelWardenConfig::default_valid();
        type Change = (&'static str, fn(&mut ModelWardenConfig));
        let changes: [Change; 8] = [
            ("heuristics_only", |config| {
                config.heuristics_only = !config.heuristics_only
            }),
            ("judge providers", |config| {
                config.judge.provider_chain.push(
                    serde_json::from_value(json!({
                        "model": "judge-model",
                        "endpoint": "http://judge.local",
                        "api_key": "synthetic-judge-key"
                    }))
                    .unwrap(),
                )
            }),
            ("unjudged_flag_action", |config| {
                config.heuristics.unjudged_flag_action = UnjudgedFlagAction::Ask
            }),
            ("incomplete_block_overrides_flag", |config| {
                config.heuristics.incomplete_block_overrides_flag =
                    !config.heuristics.incomplete_block_overrides_flag
            }),
            ("command_normalizer", |config| {
                config.command_normalizer.enabled = !config.command_normalizer.enabled
            }),
            // Missed by the hand-kept list until 2026-10-26.
            ("on_error", |config| {
                config.on_error = if config.on_error == "deny" {
                    "allow".into()
                } else {
                    "deny".into()
                }
            }),
            ("non_runner_programs", |config| {
                config.heuristics.non_runner_programs = vec!["mxgit".into()]
            }),
            ("visible_command_programs", |config| {
                config.heuristics.visible_command_programs = vec!["withlock".into()]
            }),
        ];
        let base_engine = HeuristicEngine::shared_from_config(&base);
        for (name, change) in changes {
            let mut next = base.clone();
            change(&mut next);
            assert!(
                !Arc::ptr_eq(&base_engine, &HeuristicEngine::shared_from_config(&next)),
                "{name} must compile a different engine"
            );
            assert!(pipeline_engine_changed(&base, &next), "{name}");
        }
        let mut metadata = base.clone();
        metadata.version = "metadata-only".into();
        assert!(!pipeline_engine_changed(&base, &metadata));
    }

    fn protected_rule_config(enabled: &str, opt_in: bool) -> ModelWardenConfig {
        let mut row = mw_core::heuristic::HeuristicEngine::new()
            .builtin_patterns
            .into_iter()
            .find(|pattern| pattern.name == "modelwarden_protected_file")
            .expect("built-in protected-file row");
        row.enabled = enabled.into();
        let mut config = ModelWardenConfig::default_valid();
        config.heuristic_patterns = vec![serde_json::to_value(row).unwrap()];
        config.proxy.session_modes.offline_when_unreachable = opt_in;
        config
    }

    fn offline_state(signed: bool) -> (tempfile::TempDir, AppState) {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut state = crate::server::test_state(ModelWardenConfig::default_valid());
        state.session_modes = Arc::new(mw_core::session_modes::SessionModes::open(
            dir.path(),
            signed,
            1_800_000_000,
        ));
        state.session_modes.set_protected_folder_registered(true);
        let _ = state
            .session_modes
            .set_instance(mw_core::session_modes::Instance {
                pid: 7,
                started_at: "2026-10-31T09:00:00Z".into(),
            });
        (dir, state)
    }

    fn published_policy(dir: &std::path::Path) -> serde_json::Value {
        serde_json::from_slice(
            &std::fs::read(dir.join(mw_core::session_modes::POLICY_FILE)).unwrap(),
        )
        .unwrap()
    }

    /// Offline-while-down needs opt-in, a blocking protected-file row,
    /// registration and signing, with audit-only disabled.
    #[test]
    fn the_offline_derivation_needs_every_condition() {
        let (_dir, state) = offline_state(true);
        for opt_in in [false, true] {
            for enabled in ["false", "judge", "true"] {
                for audit_only in [false, true] {
                    let mut config = protected_rule_config(enabled, opt_in);
                    config.audit_only = audit_only;
                    let expected = opt_in && enabled == "true" && !audit_only;
                    assert_eq!(
                        offline_when_unreachable_derived(&state, &config),
                        expected,
                        "opt_in={opt_in} enabled={enabled} audit_only={audit_only}"
                    );
                }
            }
        }

        // Global audit-only turns the switch off even when every other input
        // holds.
        let mut audit_only = protected_rule_config("true", true);
        audit_only.audit_only = true;
        assert!(!offline_when_unreachable_derived(&state, &audit_only));

        // Without this start's registration the switch stays off.
        state.session_modes.set_protected_folder_registered(false);
        assert!(!offline_when_unreachable_derived(
            &state,
            &protected_rule_config("true", true)
        ));
        state.session_modes.set_protected_folder_registered(true);

        // Signing must be on.
        let (_unsigned_dir, unsigned) = offline_state(false);
        assert!(!offline_when_unreachable_derived(
            &unsigned,
            &protected_rule_config("true", true)
        ));
    }

    /// An applied config that turns the opt-in or the rule off republishes
    /// `false` with the same instance.
    #[test]
    fn an_applied_config_turning_the_rule_or_the_opt_in_off_republishes_false() {
        let (dir, state) = offline_state(true);
        let on = protected_rule_config("true", true);
        apply_offline_derivation(&state, &on);
        assert!(state.session_modes.offline_when_unreachable());
        assert_eq!(
            published_policy(dir.path())["offline_when_unreachable"],
            true
        );

        let opt_out = protected_rule_config("true", false);
        apply_offline_derivation(&state, &opt_out);
        assert!(!state.session_modes.offline_when_unreachable());
        let policy = published_policy(dir.path());
        assert_eq!(policy["offline_when_unreachable"], false);
        assert_eq!(policy["instance"]["pid"], 7);

        apply_offline_derivation(&state, &on);
        assert!(state.session_modes.offline_when_unreachable());
        let rule_off = protected_rule_config("false", true);
        apply_offline_derivation(&state, &rule_off);
        assert!(!state.session_modes.offline_when_unreachable());
        let policy = published_policy(dir.path());
        assert_eq!(policy["offline_when_unreachable"], false);
        assert_eq!(policy["instance"]["started_at"], "2026-10-31T09:00:00Z");

        // A Flag (`judge`) row is enabled but does not Block.
        apply_offline_derivation(&state, &on);
        assert!(state.session_modes.offline_when_unreachable());
        let rule_flag = protected_rule_config("judge", true);
        apply_offline_derivation(&state, &rule_flag);
        assert!(!state.session_modes.offline_when_unreachable());
        assert_eq!(
            published_policy(dir.path())["offline_when_unreachable"],
            false
        );
    }

    #[tokio::test]
    async fn notification_sources_pair_with_raw_and_effective_publication_without_reopening_on_metadata_saves()
     {
        use mw_core::{
            credentials::SecretReference,
            sensitive_file::{write_sensitive_file_async, write_sensitive_file_sync},
        };
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("config.json");
        let source = dir.path().join("webhook-secret");
        write_sensitive_file_async(&source, b"Bearer webhook-A")
            .await
            .unwrap();
        let reference = SecretReference::File {
            path: source.clone(),
        };
        let mut raw = raw_preferences();
        raw.dashboard.password = "notification-publication-fixture".into();
        raw.logging.folder = dir.path().join("logs").display().to_string();
        raw.audit.log_dir = dir.path().join("audit").display().to_string();
        raw.alerting.notification_channels = vec![
            serde_json::from_value(json!({
                "name": "fixture",
                "kind": "Webhook",
                "endpoint": "http://127.0.0.1:9/no-receiver",
                "credential_refs": {
                    "headers": {"Authorization": reference.clone()}
                }
            }))
            .unwrap(),
        ];
        write_sensitive_file_sync(&path, &serde_json::to_vec(&raw).unwrap()).unwrap();
        let state = runtime(&path, &raw);
        let first = state.notification_credentials.snapshot();
        first.ensure_ready().unwrap();
        let loaded =
            |snapshot: &Arc<mw_core::notification_credentials::PreparedNotificationCredentials>| {
                snapshot
                    .source_for_channel(&raw.alerting.notification_channels[0], &reference)
                    .unwrap()
                    .expose()
                    .to_owned()
            };
        assert_eq!(loaded(&first), "Bearer webhook-A");

        write_sensitive_file_async(&source, b"Bearer webhook-B")
            .await
            .unwrap();
        let mut candidate = raw.clone();
        candidate.version = "metadata".into();
        let writer = state.config_write_lock.clone().lock_owned().await;
        let prepared = prepare(&state, &raw, candidate.clone(), Default::default())
            .await
            .unwrap();
        assert!(Arc::ptr_eq(
            &first,
            &state.notification_credentials.snapshot()
        ));
        prepared.commit().await.unwrap();
        assert!(Arc::ptr_eq(
            &first,
            &state.notification_credentials.snapshot()
        ));
        assert_eq!(
            loaded(&state.notification_credentials.snapshot()),
            "Bearer webhook-A"
        );

        std::fs::remove_file(&source).unwrap();
        let before = serde_json::to_value(&*state.config.read().await).unwrap();
        assert!(
            prepare(
                &state,
                &candidate,
                candidate.clone(),
                ConfigPrepareOptions {
                    reload_notification_channel: Some("fixture".into()),
                    notification_reload_reference: Some(reference.clone()),
                    ..Default::default()
                }
            )
            .await
            .is_err()
        );
        assert_eq!(
            serde_json::to_value(&*state.config.read().await).unwrap(),
            before
        );
        drop(writer);
        candidate.version = "watched-metadata".into();
        let watched = WatchedConfig::start(&state).await;
        let decision = watched.edit(&candidate).await;
        assert_eq!(decision.apply_state, "applied", "{decision:?}");
        assert_eq!(state.config.read().await.version, "watched-metadata");
        assert_eq!(
            loaded(&state.notification_credentials.snapshot()),
            "Bearer webhook-A"
        );
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("Bearer webhook-"));

        write_sensitive_file_async(&source, b"Bearer webhook-B")
            .await
            .unwrap();
        let _writer = state.config_write_lock.clone().lock_owned().await;
        let reloaded = prepare(
            &state,
            &candidate,
            candidate.clone(),
            ConfigPrepareOptions {
                reload_notification_channel: Some("fixture".into()),
                notification_reload_reference: Some(reference.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            loaded(&state.notification_credentials.snapshot()),
            "Bearer webhook-A"
        );
        reloaded.commit().await.unwrap();
        let current = state.notification_credentials.snapshot();
        assert_eq!(loaded(&current), "Bearer webhook-B");
        assert_eq!(loaded(&first), "Bearer webhook-A");
        assert!(!Arc::ptr_eq(&first, &current));
        assert_eq!(
            state.config.read().await.alerting.notification_channels[0].kind,
            AlertChannel::Webhook
        );
        assert!(state.error_store.lock().unwrap().is_empty());

        // A metadata save also reuses the admitted snapshot after its source
        // has been removed.
        std::fs::remove_file(&source).unwrap();
        let mut metadata = candidate.clone();
        metadata.version = "after-credential-reload".into();
        prepare(&state, &candidate, metadata, Default::default())
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        assert!(Arc::ptr_eq(
            &current,
            &state.notification_credentials.snapshot()
        ));
        assert_eq!(
            loaded(&state.notification_credentials.snapshot()),
            "Bearer webhook-B"
        );
    }

    #[tokio::test]
    async fn watched_config_publishes_logging_only_after_an_accepted_edit() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut raw = raw_preferences();
        raw.dashboard.password = "logging-fixture-password".into();
        raw.logging.folder = dir.path().join("initial").display().to_string();
        raw.audit.log_dir = dir.path().join("audit").display().to_string();
        let saved = serde_json::to_vec(&raw).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&path, &saved).unwrap();
        let state = runtime(&path, &raw);
        state
            .component_logger
            .attach_error_store(&state.error_store);
        let logging = state.component_logger.logging_state();
        let initial = logging.snapshot();
        let mut candidate = raw.clone();
        candidate.logging.folder = dir.path().join("saved").display().to_string();
        candidate.redact_keys = vec!["private_current".into()];
        let mut invalid = candidate.clone();
        let missing_secret = dir.path().join("missing-webhook-secret");
        invalid.alerting.notification_channels = vec![
            serde_json::from_value(serde_json::json!({
                "name": "missing-secret",
                "kind": "Webhook",
                "endpoint": "http://127.0.0.1:9/local",
                "credential_refs": {
                    "endpoint": {"kind": "file", "path": missing_secret}
                }
            }))
            .unwrap(),
        ];
        {
            let _writer = state.config_write_lock.clone().lock_owned().await;
            match prepare(&state, &raw, invalid, Default::default()).await {
                Err(ConfigApplyError::Validation(details)) => {
                    assert!(
                        details
                            .iter()
                            .any(|detail| detail.contains("credential_refs"))
                    );
                }
                _ => panic!("conflicting notification sources must fail validation"),
            }
        }
        assert!(Arc::ptr_eq(&initial, &logging.snapshot()));
        assert_eq!(std::fs::read(&path).unwrap(), saved);

        let watched = WatchedConfig::start(&state).await;
        let decision = watched.edit(&candidate).await;
        assert_eq!(decision.apply_state, "applied", "{decision:?}");
        assert!(!Arc::ptr_eq(&initial, &logging.snapshot()));
        let reopened: ModelWardenConfig =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(reopened.logging.folder, candidate.logging.folder);
        assert_eq!(
            state.config.read().await.logging.folder,
            candidate.logging.folder
        );
        {
            let _writer = state.config.write().await;
            state.component_logger.log_event(
                "config.reload.failed",
                &json!({
                    "error":"fixture operational failure", "private_current":"RAW_API_SECRET"
                }),
            );
        }
        state.component_logger.flush_async().await;
        let text = std::fs::read_to_string(
            dir.path()
                .join("saved")
                .join(format!("mw-{}.jsonl", chrono::Local::now().date_naive())),
        )
        .unwrap();
        assert!(text.contains("config.reload.failed"));
        assert!(!text.contains("RAW_API_SECRET"));
        let errors = state.error_store.lock().unwrap();
        let serialized = serde_json::to_string(&errors.all(0, 100)).unwrap();
        assert!(serialized.contains("config.reload.failed"));
        assert!(!serialized.contains("RAW_API_SECRET"));
    }

    #[tokio::test]
    async fn local_logging_publishes_supported_free_settings_and_redacts_secrets() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut raw = raw_preferences();
        raw.logging.folder = dir.path().join("initial").display().to_string();
        raw.audit.log_dir = dir.path().join("audit").display().to_string();
        raw.redact_keys = vec!["private_initial".into()];
        let path = dir.path().join("config.json");
        let state = runtime(&path, &raw);
        let _writer = state.config_write_lock.clone().lock_owned().await;
        let logging = state.component_logger.logging_state();
        let initial = logging.snapshot();

        let mut candidate = raw.clone();
        candidate.logging.folder = dir.path().join("current").display().to_string();
        candidate.redact_keys = vec!["private_current".into()];
        let legacy_drain = dir.path().join("legacy-drain.jsonl");
        let mut legacy_json = serde_json::to_value(&candidate).unwrap();
        legacy_json["logging"]["drains"] = json!([{
            "kind": "file", "name": "retired", "path": legacy_drain
        }]);
        candidate = serde_json::from_value(legacy_json).unwrap();
        let prepared = prepare(&state, &raw, candidate.clone(), Default::default())
            .await
            .unwrap();
        assert!(
            Arc::ptr_eq(&initial, &logging.snapshot()),
            "preparation published settings"
        );
        prepared.commit().await.unwrap();
        assert!(!Arc::ptr_eq(&initial, &logging.snapshot()));
        {
            let _writer = state.config.write().await;
            state
                .component_logger
                .log_event("fixture.free", &json!({"private_current":"CURRENT_SECRET"}));
        }
        state.component_logger.flush_async().await;
        let local = dir
            .path()
            .join("current")
            .join(format!("mw-{}.jsonl", chrono::Local::now().date_naive()));
        let contents = std::fs::read_to_string(&local).unwrap();
        assert!(contents.contains("fixture.free"));
        assert!(!contents.contains("CURRENT_SECRET"));
        assert_eq!(
            std::fs::read_dir(dir.path().join("initial"))
                .unwrap()
                .count(),
            0
        );
        let serialized = serde_json::to_value(&*state.config.read().await).unwrap();
        assert!(
            serialized["logging"]["drains"]
                .as_array()
                .is_none_or(Vec::is_empty)
        );
        assert!(!legacy_drain.exists());

        // An unrelated save keeps logging and its current redaction keys
        // while unsupported drain data stays inert.
        let mut metadata = candidate.clone();
        metadata.version = "logging-metadata".into();
        prepare(&state, &candidate, metadata, Default::default())
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        state.component_logger.log_event(
            "fixture.restricted",
            &json!({"private_current":"RESTRICTED_SECRET"}),
        );
        state.component_logger.flush_async().await;
        let restricted = std::fs::read_to_string(
            state
                .component_logger
                .log_dir()
                .unwrap()
                .join(format!("mw-{}.jsonl", chrono::Local::now().date_naive())),
        )
        .unwrap();
        assert!(restricted.contains("fixture.restricted"));
        assert!(!restricted.contains("RESTRICTED_SECRET"));
    }

    #[tokio::test]
    async fn provider_preparation_failure_keeps_runtime_until_watcher_recovers() {
        use mw_core::credentials::SecretReference;
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let source = directory.path().join("original.secret");
        let replacement = directory.path().join("next.secret");
        let config_path = directory.path().join("config.json");
        mw_core::sensitive_file::write_sensitive_file_async(&source, b"RAW_PROVIDER_A")
            .await
            .unwrap();
        let mut raw = raw_preferences();
        raw.dashboard.password = "fixture-admin-password".into();
        raw.audit.log_dir = directory.path().join("audit").display().to_string();
        raw.logging.folder = directory.path().join("logs").display().to_string();
        let account = raw.provider_accounts.get_mut("account").unwrap();
        account.api_key.clear();
        account.api_key_ref = Some(SecretReference::File {
            path: source.clone(),
        });
        let saved_bytes = serde_json::to_vec(&raw).unwrap();
        mw_core::sensitive_file::write_sensitive_file_async(&config_path, &saved_bytes)
            .await
            .unwrap();
        let state = runtime(&config_path, &raw);
        let original = state.provider_credentials.snapshot();
        let original_config = serde_json::to_vec(&*state.config.read().await).unwrap();
        let mut candidate = raw.clone();
        candidate
            .provider_accounts
            .get_mut("account")
            .unwrap()
            .api_key_ref = Some(SecretReference::File {
            path: replacement.clone(),
        });
        {
            let _writer = state.config_write_lock.clone().lock_owned().await;
            let error = prepare(&state, &raw, candidate, Default::default())
                .await
                .err()
                .expect("missing provider source must be refused");
            assert!(matches!(
                error,
                ConfigApplyError::Credential("Provider credentials")
            ));
            assert!(!format!("{error:?}").contains(&replacement.display().to_string()));
        }
        assert_eq!(tokio::fs::read(&config_path).await.unwrap(), saved_bytes);
        assert_eq!(
            serde_json::to_vec(&*state.config.read().await).unwrap(),
            original_config
        );
        assert!(Arc::ptr_eq(
            &original,
            &state.provider_credentials.snapshot()
        ));
        assert!(state.error_store.lock().unwrap().is_empty());

        // A changed provider endpoint requires preparing its configured source.
        let mut candidate = raw.clone();
        candidate
            .provider_accounts
            .get_mut("account")
            .unwrap()
            .transports
            .values_mut()
            .next()
            .unwrap()
            .endpoint
            .push_str("/changed");
        let watched = WatchedConfig::start(&state).await;
        tokio::fs::remove_file(&source).await.unwrap();
        let attempted_bytes = serde_json::to_vec(&candidate).unwrap();
        let decision = watched.edit_bytes(&attempted_bytes).await;
        assert_eq!(decision.apply_state, "refused");
        assert_eq!(
            decision.saved_not_applied.as_ref().unwrap().code,
            "credential_source_unavailable"
        );
        let body = serde_json::to_string(&decision).unwrap();
        assert!(!body.contains(&replacement.display().to_string()));
        assert!(!body.contains("RAW_PROVIDER_A"));
        assert_eq!(
            tokio::fs::read(&config_path).await.unwrap(),
            attempted_bytes
        );
        assert_eq!(
            serde_json::to_vec(&*state.config.read().await).unwrap(),
            original_config
        );
        assert!(Arc::ptr_eq(
            &original,
            &state.provider_credentials.snapshot()
        ));
        {
            let errors = state.error_store.lock().unwrap();
            assert_eq!(errors.len(), 1);
            assert!(errors.all(0, 1)[0].severity.is_error());
            assert_eq!(
                errors.all(0, 1)[0].metadata.as_ref().unwrap()["classification"],
                "credential_prepare_failed"
            );
        }
        mw_core::sensitive_file::write_sensitive_file_async(&source, b"RAW_PROVIDER_B")
            .await
            .unwrap();
        let decision = watched
            .wait_for(&attempted_bytes, |state| state == "applied")
            .await;
        assert_eq!(decision.apply_state, "applied", "{decision:?}");
        let reopened: ModelWardenConfig =
            serde_json::from_slice(&tokio::fs::read(&config_path).await.unwrap()).unwrap();
        assert_eq!(
            reopened.provider_accounts["account"].api_key_ref,
            candidate.provider_accounts["account"].api_key_ref
        );
        assert!(reopened.provider_accounts["account"].api_key.is_empty());
        assert!(
            !String::from_utf8(tokio::fs::read(&config_path).await.unwrap())
                .unwrap()
                .contains("RAW_PROVIDER_B")
        );
        let current = state.provider_credentials.snapshot();
        assert!(!Arc::ptr_eq(&original, &current));
        assert_eq!(
            current
                .account_pool(&*state.config.read().await, "account")
                .unwrap()
                .unwrap()
                .primary(),
            "RAW_PROVIDER_B"
        );
    }

    #[tokio::test]
    async fn provider_preparation_is_inert_and_unrelated_saves_preserve_admitted_sources() {
        use mw_core::credentials::SecretReference;
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let source = directory.path().join("provider.secret");
        mw_core::sensitive_file::write_sensitive_file_async(&source, b"PROVIDER_A")
            .await
            .unwrap();
        let mut raw = raw_preferences();
        raw.audit.log_dir = directory.path().join("audit").display().to_string();
        raw.logging.folder = directory.path().join("logs").display().to_string();
        let account = raw.provider_accounts.get_mut("account").unwrap();
        account.api_key.clear();
        account.api_key_ref = Some(SecretReference::File {
            path: source.clone(),
        });
        let state = runtime(&directory.path().join("config.json"), &raw);
        let _writer = state.config_write_lock.clone().lock_owned().await;
        let first = state.provider_credentials.snapshot();
        let original_bytes = serde_json::to_vec(&*state.config.read().await).unwrap();
        tokio::fs::remove_file(&source).await.unwrap();
        let mut unrelated = raw.clone();
        unrelated.audit.log_allowed = !unrelated.audit.log_allowed;
        prepare(&state, &raw, unrelated.clone(), Default::default())
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first, &state.provider_credentials.snapshot()));
        assert_eq!(
            first
                .account_pool(&*state.config.read().await, "account")
                .unwrap()
                .unwrap()
                .primary(),
            "PROVIDER_A"
        );
        let second_source = directory.path().join("next.secret");
        let mut candidate = unrelated.clone();
        candidate
            .provider_accounts
            .get_mut("account")
            .unwrap()
            .api_key_ref = Some(SecretReference::File {
            path: second_source.clone(),
        });
        let baseline = serde_json::to_vec(&*state.config.read().await).unwrap();
        assert!(
            prepare(&state, &unrelated, candidate.clone(), Default::default())
                .await
                .is_err()
        );
        assert_eq!(
            serde_json::to_vec(&*state.config.read().await).unwrap(),
            baseline
        );
        assert!(Arc::ptr_eq(&first, &state.provider_credentials.snapshot()));

        mw_core::sensitive_file::write_sensitive_file_async(&second_source, b"PROVIDER_B")
            .await
            .unwrap();
        let prepared = prepare(&state, &unrelated, candidate, Default::default())
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first, &state.provider_credentials.snapshot()));
        assert_eq!(
            serde_json::to_vec(&*state.config.read().await).unwrap(),
            baseline
        );
        prepared.commit().await.unwrap();
        let current = state.provider_credentials.snapshot();
        assert!(!Arc::ptr_eq(&first, &current));
        assert_eq!(
            current
                .account_pool(&*state.config.read().await, "account")
                .unwrap()
                .unwrap()
                .primary(),
            "PROVIDER_B"
        );
        let original: ModelWardenConfig = serde_json::from_slice(&original_bytes).unwrap();
        assert_eq!(
            first
                .account_pool(&original, "account")
                .unwrap()
                .unwrap()
                .primary(),
            "PROVIDER_A"
        );
    }

    #[tokio::test]
    async fn publication_uses_prepared_client_key_and_operator_fallback_after_source_removal() {
        use mw_core::credentials::SecretReference;
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("client.secret");
        mw_core::sensitive_file::write_sensitive_file_async(&path, b"prepared-client-key")
            .await
            .unwrap();
        let mut raw = ModelWardenConfig::default_valid();
        raw.audit.log_dir = directory.path().join("audit").display().to_string();
        raw.logging.folder = directory.path().join("logs").display().to_string();
        raw.api_key_ref = Some(SecretReference::File { path: path.clone() });
        let state = runtime(&directory.path().join("config.json"), &raw);
        let _writer = state.config_write_lock.clone().lock_owned().await;
        let plan = prepare(&state, &raw, raw.clone(), Default::default())
            .await
            .unwrap();
        let cookie = state
            .authentication
            .login("prepared-client-key".into())
            .await
            .unwrap();
        let generation = state.authentication.generation();
        tokio::fs::remove_file(path).await.unwrap();
        plan.commit().await.unwrap();
        assert_eq!(state.authentication.generation(), generation);
        let config = state.config.read().await;
        assert_eq!(
            state.client_key.snapshot().key_for_config(&config).unwrap(),
            Some("prepared-client-key")
        );
        drop(config);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            cookie.split(';').next().unwrap().parse().unwrap(),
        );
        assert!(state.authentication.authenticated(&headers));
        assert!(
            prepare(&state, &raw, raw.clone(), Default::default())
                .await
                .is_err()
        );
        assert!(state.authentication.authenticated(&headers));
    }

    #[tokio::test]
    async fn publication_uses_prepared_operator_auth_after_source_removal() {
        use mw_core::credentials::{DashboardAuthenticationConfig, SecretReference, hash_password};
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let secret_path = directory.path().join("synthetic-bearer");
        mw_core::sensitive_file::write_sensitive_file_async(&secret_path, b"loaded-bearer")
            .await
            .unwrap();
        let mut raw = ModelWardenConfig::default_valid();
        raw.audit.log_dir = directory.path().join("audit").display().to_string();
        raw.logging.folder = directory.path().join("logs").display().to_string();
        raw.dashboard.authentication = Some(DashboardAuthenticationConfig {
            version: 1,
            password_verifier: hash_password("protected-password").unwrap(),
            admin_bearer_ref: SecretReference::File {
                path: secret_path.clone(),
            },
            legacy_admin_bearer: false,
        });
        let state = runtime(&directory.path().join("config.json"), &raw);
        let _writer = state.config_write_lock.clone().lock_owned().await;
        let plan = prepare(&state, &raw, raw.clone(), Default::default())
            .await
            .unwrap();
        let cookie = state
            .authentication
            .login("protected-password".into())
            .await
            .unwrap();
        let generation = state.authentication.generation();
        tokio::fs::remove_file(secret_path).await.unwrap();
        plan.commit().await.unwrap();
        assert_eq!(state.authentication.generation(), generation);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            cookie.split(';').next().unwrap().parse().unwrap(),
        );
        assert!(state.authentication.authenticated(&headers));
        // Explicit settings preparation reloads the reference and rejects its
        // failure before persistence; the already prepared plan did not read again.
        assert!(
            prepare(&state, &raw, raw.clone(), Default::default())
                .await
                .is_err()
        );
        assert!(state.authentication.authenticated(&headers));
    }

    pub(super) fn raw_preferences() -> ModelWardenConfig {
        let mut raw = ModelWardenConfig::default_valid();
        raw.provider_accounts = serde_json::from_value(json!({
            "account": {"api_key": "fixture-key", "transports": {
                "chat": {"endpoint": "http://127.0.0.1:1/v1", "format": "openai"}
            }}
        }))
        .unwrap();
        raw.provider_models = serde_json::from_value(json!({
            "primary": {"account_ref": "account", "transport_ref": "chat", "model": "first", "context_window": 500000},
            "secondary": {"account_ref": "account", "transport_ref": "chat", "model": "second", "context_window": 100000}
        })).unwrap();
        raw.route = serde_json::from_value(json!({"route": [
            {"provider_ref": "primary", "priority": 1},
            {"provider_ref": "secondary", "priority": 2}
        ]}))
        .unwrap();
        raw
    }

    #[tokio::test]
    async fn free_notification_watcher_keeps_webhook_and_refuses_unknown_channel_without_mutation()
    {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut raw = raw_preferences();
        raw.dashboard.password = "notification-fixture-password".into();
        raw.alerting.notification_channels = vec![
            serde_json::from_value(json!({
                "name": "local",
                "kind": "Webhook",
                "endpoint": "http://127.0.0.1:1/local",
                "timeout_ms": 1000
            }))
            .unwrap(),
        ];
        mw_core::sensitive_file::write_sensitive_file_async(
            &path,
            &serde_json::to_vec(&raw).unwrap(),
        )
        .await
        .unwrap();
        let state = runtime(&path, &raw);
        let initial = state.notification_credentials.snapshot();
        assert!(initial.ensure_ready().is_ok());
        let writer = state.config_write_lock.clone().lock_owned().await;
        let plan = prepare(&state, &raw, raw.clone(), Default::default())
            .await
            .unwrap();
        let effective = plan.commit().await.unwrap();
        assert_eq!(effective.alerting.notification_channels.len(), 1);
        assert!(Arc::ptr_eq(
            &initial,
            &state.notification_credentials.snapshot()
        ));

        let mut candidate = raw.clone();
        candidate.alerting.notification_channels[0].timeout_ms = 2100;
        let mut rule = mw_core::observability::alerting::default_alert_rules().remove(0);
        rule.channels
            .extend([AlertChannel::Email, AlertChannel::Webhook]);
        candidate.alerting.rules = vec![rule.clone()];
        drop(writer);
        let watched = WatchedConfig::start(&state).await;
        let decision = watched.edit(&candidate).await;
        assert_eq!(decision.apply_state, "applied", "{decision:?}");
        assert_eq!(
            state
                .config
                .read()
                .await
                .alerting
                .notification_channels
                .len(),
            1
        );
        assert_eq!(
            state.config.read().await.alerting.notification_channels[0].timeout_ms,
            2100
        );
        let saved: ModelWardenConfig =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved.alerting.notification_channels.len(), 1);
        assert_eq!(saved.alerting.rules, candidate.alerting.rules);
        assert_eq!(
            state.config.read().await.alerting.rules,
            candidate.alerting.rules
        );
        assert!(
            state
                .alert_store
                .read()
                .unwrap()
                .stored_rules()
                .contains(&rule)
        );
        assert_eq!(
            saved.alerting.notification_channels[0].timeout_ms,
            candidate.alerting.notification_channels[0].timeout_ms
        );
        assert!(Arc::ptr_eq(
            &initial,
            &state.notification_credentials.snapshot()
        ));

        let before_config = serde_json::to_value(&*state.config.read().await).unwrap();
        let before_file = std::fs::read(&path).unwrap();
        // A genuinely unknown channel variant fails typed decoding without mutating state.
        let mut incompatible = serde_json::to_value(&candidate).unwrap();
        incompatible["alerting"]["notification_channels"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "name": "unknown-channel",
                "kind": "UnknownPigeon",
                "endpoint": "",
                "credential_refs": {
                    "endpoint": {"kind": "file", "path": dir.path().join("missing-secret")}
                }
            }));
        let incompatible_bytes = serde_json::to_vec(&incompatible).unwrap();
        let error = serde_json::from_slice::<ModelWardenConfig>(&incompatible_bytes)
            .expect_err("unknown notification channel must fail typed decoding");
        assert!(error.to_string().contains("unknown variant"));
        assert!(error.to_string().contains("UnknownPigeon"));
        // Pro-only channel kinds (Slack, Discord, PagerDuty) decode cleanly for portable
        // configs but stay filtered out of the active Community Edition runtime projection.
        let mut pro_channel_doc = serde_json::to_value(&candidate).unwrap();
        pro_channel_doc["alerting"]["notification_channels"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "name": "pro-slack",
                "kind": "Slack",
                "endpoint": "https://hooks.example.test/services/T/B/X"
            }));
        let pro_parsed: ModelWardenConfig = serde_json::from_value(pro_channel_doc).unwrap();
        let projected = crate::free_config::effective_config(&pro_parsed);
        assert_eq!(projected.alerting.notification_channels.len(), 1);
        assert_eq!(
            projected.alerting.notification_channels[0].kind,
            AlertChannel::Webhook
        );
        assert_eq!(
            serde_json::to_value(&*state.config.read().await).unwrap(),
            before_config
        );
        assert_eq!(std::fs::read(&path).unwrap(), before_file);
        assert!(Arc::ptr_eq(
            &initial,
            &state.notification_credentials.snapshot()
        ));
        assert!(state.error_store.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn prepare_is_inert_and_commit_projects_routes_and_discovery_through_free() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let raw = raw_preferences();
        let path = dir.path().join("config.json");
        mw_core::sensitive_file::write_sensitive_file_sync(
            &path,
            &serde_json::to_vec(&raw).unwrap(),
        )
        .unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let state = runtime(&path, &raw);
        let _writer = state.config_write_lock.clone().lock_owned().await;
        let mut declaration_seeds = crate::model_discovery::seed_limits_from_declarations(&raw);
        let stale_marker = declaration_seeds
            .remove("route")
            .expect("the raw route produces a typed declaration projection");
        state
            .route_discovered_limits
            .write()
            .unwrap()
            .insert("stale".into(), stale_marker);
        let mut candidate = raw.clone();
        candidate.version = "accepted-preference".into();
        // The saved baseline keeps two bindings; the running projection has one.
        assert_eq!(raw.route["route"].len(), 2);
        assert_eq!(state.config.read().await.route["route"].len(), 1);
        let plan = prepare(&state, &raw, candidate, Default::default())
            .await
            .unwrap();
        assert_eq!(state.config.read().await.version, raw.version);
        assert!(
            state
                .route_discovered_limits
                .read()
                .unwrap()
                .contains_key("stale")
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        assert_eq!(
            state
                .config_version
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        let effective = plan.commit().await.unwrap();
        assert_eq!(
            state
                .config_version
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );

        assert_eq!(effective.version, "accepted-preference");
        assert_eq!(state.judge_concurrency.snapshot().max_permits, 1);
        assert_eq!(effective.route["route"].len(), 1);
        assert_eq!(state.config.read().await.route["route"].len(), 1);
        assert!(
            !state
                .route_discovered_limits
                .read()
                .unwrap()
                .contains_key("stale")
        );
        let route_limit = state.route_discovered_limits.read().unwrap()["route"].clone();
        assert_eq!(route_limit.context, 500000);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes,
            "preparation and application do not persist preferences themselves"
        );
    }

    #[tokio::test]
    async fn static_validation_precedes_credential_preparation_and_does_not_reseed() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let raw = raw_preferences();
        let path = dir.path().join("config.json");
        let state = runtime(&path, &raw);
        let _writer = state.config_write_lock.clone().lock_owned().await;
        let mut declaration_seeds = crate::model_discovery::seed_limits_from_declarations(&raw);
        let stale_marker = declaration_seeds
            .remove("route")
            .expect("the raw route produces a typed declaration projection");
        state
            .route_discovered_limits
            .write()
            .unwrap()
            .insert("stale".into(), stale_marker);
        let mut core_invalid = raw.clone();
        core_invalid.judge.max_tokens = 0;
        let mut non_loopback = raw.clone();
        non_loopback.proxy.host = "0.0.0.0".into();
        let mut changed_schedule = raw.clone();
        changed_schedule.provider_schedules = serde_json::from_value(json!({
            "account": {"first": {"rules": [{
                "kind": "deny", "cron_start": "0 0 * * *", "cron_end": "0 1 * * *"
            }]}}
        }))
        .unwrap();
        let mut changed_alert = raw.clone();
        let mut rule = mw_core::observability::alerting::default_alert_rules().remove(0);
        rule.threshold += 0.1;
        let alert_refusal = "Only builtin alert Email/Webhook delivery may be changed";
        changed_alert.alerting.rules = vec![rule];
        for (mut invalid, expected) in [
            (core_invalid, "judge.max_tokens must be greater than 0"),
            (non_loopback, "Free edition accepts only loopback listeners"),
            (
                changed_schedule,
                "Route aliases and schedules run from config; live authoring is unavailable in Free edition",
            ),
            (changed_alert, alert_refusal),
        ] {
            invalid.version = "must-not-apply".into();
            invalid.api_key.clear();
            invalid.api_key_ref = Some(mw_core::credentials::SecretReference::File {
                path: dir.path().join("missing-client-key"),
            });
            match prepare(&state, &raw, invalid, Default::default()).await {
                Err(ConfigApplyError::Validation(errors)) => {
                    assert!(errors.iter().any(|error| error == expected), "{errors:?}");
                }
                Err(other) => panic!("credential preparation took priority: {other:?}"),
                Ok(_) => panic!("invalid configuration was prepared"),
            }
        }
        assert_ne!(state.config.read().await.version, "must-not-apply");
        assert!(
            state
                .route_discovered_limits
                .read()
                .unwrap()
                .contains_key("stale")
        );
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn obsolete_preparation_leaves_current_config_and_sources_in_place() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let raw = raw_preferences();
        let state = runtime(&dir.path().join("config.json"), &raw);
        let _writer = state.config_write_lock.clone().lock_owned().await;
        let before = state.provider_credentials.snapshot();
        let mut candidate = raw.clone();
        candidate.version = "obsolete-preparation".into();
        let plan = prepare(&state, &raw, candidate, Default::default())
            .await
            .unwrap();
        // Simulate an intervening publication for the currentness check.
        state.config_version.fetch_add(1, Ordering::Relaxed);
        assert!(matches!(
            plan.commit().await,
            Err(ConfigApplyError::Publication)
        ));
        assert_eq!(state.config.read().await.version, raw.version);
        assert!(Arc::ptr_eq(&before, &state.provider_credentials.snapshot()));
    }

    #[test]
    fn configured_notification_delivery_has_only_supported_channels() {
        assert_eq!(
            notification_channels(),
            [AlertChannel::Email, AlertChannel::Webhook]
        );
    }

    #[test]
    fn approvals_grants_file_is_protected_in_install_and_owner_modes() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let cfg = ModelWardenConfig::default_valid();
        let discovery = crate::client_discovery::discovery_path(&cfg, &config_path);
        let install = build_install_protected_files(&cfg, &config_path);
        assert!(
            install
                .paths()
                .iter()
                .any(|p| p.ends_with(mw_core::approvals::APPROVALS_GRANTS_FILE)),
            "install protected files must include {}",
            mw_core::approvals::APPROVALS_GRANTS_FILE
        );
        let mut owner_modes =
            mw_core::protected_files::ProtectedFiles::for_owner_modes(&discovery, None, None)
                .with_config_anchored_secrets(&config_path, &cfg);
        add_approvals_grants_file(&mut owner_modes, &config_path, &discovery);
        assert!(
            owner_modes
                .paths()
                .iter()
                .any(|p| p.ends_with(mw_core::approvals::APPROVALS_GRANTS_FILE)),
            "owner_modes protected files must include {}",
            mw_core::approvals::APPROVALS_GRANTS_FILE
        );
    }
}
