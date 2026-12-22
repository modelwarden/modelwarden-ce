//! Startup authentication is prepared before a router can serve requests.

use crate::operator_auth::OperatorAuthState;
use mw_core::{
    client_credentials::{ClientKeyState, PreparedClientKey},
    config::ModelWardenConfig,
    credentials::CredentialError,
    observability::{ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore},
    provider_credentials::{PreparedProviderCredentials, ProviderCredentialState},
};
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;

pub(crate) struct InitializedCredentials {
    pub dashboard_auth: OperatorAuthState,
    pub client_key: ClientKeyState,
    pub provider_credentials: ProviderCredentialState,
    pub dashboard_ready: bool,
    pub client_key_ready: bool,
    pub wrapper_credentials: mw_core::wrapper_credentials::WrapperCredentialState,
    pub wrapper_ready: bool,
    pub notification_credentials: mw_core::notification_credentials::NotificationCredentialState,
}

/// What `mw-proxy`'s early step found, per store, for the router build to
/// report: a startup save between the two can take the key out of the file,
/// and the router build's own step then finds nothing to report.
#[derive(Debug, Clone, Copy)]
enum EarlyResult {
    Outcome(mw_core::dashboard_auth_store::MigrationOutcome),
    Failed(mw_core::dashboard_auth_store::MigrationError),
}

static EARLY_RESULTS: std::sync::LazyLock<
    Mutex<std::collections::HashMap<std::path::PathBuf, EarlyResult>>,
> = std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

fn take_early_result(store: &std::path::Path) -> Option<EarlyResult> {
    EARLY_RESULTS
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .remove(store)
}

/// `mw-proxy`'s own startup, before it loads the configuration or saves it
/// (plan dashboard-auth-store.md). The loader never carries the dashboard
/// credential, so a startup save (the licence's machine identity or
/// activation) rewrites `config.json` without it: the credential must be in
/// its store first, or the router build's migration would find nothing and
/// the dashboard would come up unprotected. A start that can't make that
/// true stops here, leaving the file as it is. Afterwards the file holds no
/// key, or something beside it (the store, or its migration copy) keeps every
/// later start protected or locked.
pub fn migrate_before_load(config_path: &std::path::Path) -> Result<(), String> {
    use mw_core::dashboard_auth_store::{
        LockReason, MigrationError, MigrationOutcome, StorePaths, StoredAuth,
    };
    let stop = |why: &str| {
        format!(
            "{why}, so startup stopped before anything could save {} without it. {}",
            config_path.display(),
            "Make the configuration's folder writable by this account, with free space, and start again."
        )
    };
    let Some(paths) = StorePaths::for_config(config_path) else {
        if mw_core::dashboard_auth_store::config_holds_authentication(config_path) {
            return Err(stop(
                "The dashboard sign-in in the configuration has no place for its protected store",
            ));
        }
        return Ok(());
    };
    let (stored, early) = match mw_core::dashboard_auth_store::migrate_at_startup(
        config_path,
        &paths,
    ) {
        Ok(startup) => {
            if startup.outcome == MigrationOutcome::IgnoredInConfig
                && startup.stored == StoredAuth::Locked(LockReason::InvalidInConfig)
            {
                return Err(format!(
                    "The dashboard sign-in in {} is not valid and there is no protected store to use instead, so startup stopped. Restore a valid configuration, or remove dashboard.authentication to set a new password.",
                    config_path.display()
                ));
            }
            (startup.stored, EarlyResult::Outcome(startup.outcome))
        }
        Err(MigrationError::Store) => {
            return Err(stop(
                "The dashboard sign-in could not be moved into its protected store",
            ));
        }
        // The store holds it; the router build finishes the rest.
        Err(error) => (
            mw_core::dashboard_auth_store::load(&paths),
            EarlyResult::Failed(error),
        ),
    };
    mw_core::dashboard_auth_store::register_protected(&stored);
    if !matches!(early, EarlyResult::Outcome(MigrationOutcome::NoKey)) {
        EARLY_RESULTS
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(paths.store, early);
    }
    Ok(())
}

/// What the store's startup step reports. Codes and counts only: never a
/// verifier, reference or path.
fn report_store_startup(
    errors: &Arc<Mutex<ErrorStore>>,
    outcome: mw_core::dashboard_auth_store::MigrationOutcome,
    stored: &mw_core::dashboard_auth_store::StoredAuth,
) {
    use mw_core::dashboard_auth_store::{MigrationOutcome, StoredAuth};
    match outcome {
        MigrationOutcome::Migrated => {
            tracing::info!(
                moved = 1,
                "dashboard credential moved into its protected store"
            )
        }
        MigrationOutcome::CompletedStrip => {
            tracing::info!(
                removed = 1,
                "finished removing the moved dashboard credential from the configuration"
            )
        }
        MigrationOutcome::IgnoredInConfig => {
            report_store_problem(errors, "dashboard_auth_in_config_ignored")
        }
        MigrationOutcome::NoKey => {}
    }
    if let StoredAuth::Locked(reason) = stored {
        report_store_problem(errors, reason.code());
    }
}

/// The running configuration was read from a file that never carries the
/// dashboard credential: mirror the attached one into it, so its readers
/// ("is the dashboard protected?") see the store's state from the start.
pub(crate) fn mirror_into_running(
    config: &Arc<RwLock<ModelWardenConfig>>,
    credentials: &InitializedCredentials,
) {
    match config.try_write() {
        Ok(mut running) => credentials.dashboard_auth.mirror_credential(&mut running),
        Err(_) => {
            tracing::warn!("dashboard credential not mirrored: configuration busy at startup")
        }
    }
}

/// The owner's move, named in every pin alert.
pub(crate) const MOVE_PIN_HINT: &str = "To move it, run `mw-proxy --move-discovery-pin <absolute path of client.json> --config <this configuration>` in your own terminal, then restart the proxy.";

/// Format only the immediate parent directory name and basename so full
/// filesystem paths (which may include usernames or home directories) never
/// enter `ErrorStore`.
fn redacted_path_label(path: &std::path::Path) -> String {
    let file = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "<unknown>".to_string());
    let parent = path
        .parent()
        .and_then(|p| p.file_name())
        .map(|name| name.to_string_lossy().into_owned());
    match parent {
        Some(dir) if !dir.is_empty() => format!("{dir}/{file}"),
        _ => file,
    }
}

/// The alert for a configured discovery path that differs from the pin,
/// naming only parent-dir/basename labels (never full paths with usernames).
pub(crate) fn discovery_path_ignored_message(
    configured: &std::path::Path,
    pinned: &std::path::Path,
) -> String {
    format!(
        "The configuration names {} as the client discovery file, but the discovery folder is pinned at {}; the configured value was ignored. If you did not change it, restore the configuration. {MOVE_PIN_HINT}",
        redacted_path_label(configured),
        redacted_path_label(pinned)
    )
}

/// What the discovery pin's startup step reports. A new pin of a folder other
/// than the default beside the configuration is reported once with its path
/// (review #24063: the first pin takes whatever `config.json` held, so the
/// owner sees a custom one); the default is only logged.
pub(crate) fn report_discovery_pin(
    errors: &Arc<Mutex<ErrorStore>>,
    outcome: mw_core::discovery_pin::PinOutcome,
    pinned: &std::path::Path,
    configured: &std::path::Path,
    default: &std::path::Path,
) {
    use mw_core::discovery_pin::PinOutcome;
    let absolute =
        |path: &std::path::Path| std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let (severity, message) = match outcome {
        PinOutcome::Kept => return,
        PinOutcome::Pinned if absolute(pinned) == absolute(default) => {
            tracing::info!("client discovery folder pinned beside the configuration");
            return;
        }
        PinOutcome::Pinned => (
            ErrorSeverity::Warning,
            format!(
                "The client discovery file is now pinned at {}; the plugins' owner-mode folder is beside it. If you did not choose this folder, move the pin before relying on owner modes. {MOVE_PIN_HINT}",
                redacted_path_label(pinned)
            ),
        ),
        PinOutcome::IgnoredInConfig => (
            ErrorSeverity::Error,
            discovery_path_ignored_message(configured, pinned),
        ),
        PinOutcome::Unavailable => (
            ErrorSeverity::Error,
            format!(
                "The pinned client discovery path could not be read or written, so {} (beside the configuration) is used. Repair the pin file beside the configuration. {MOVE_PIN_HINT}",
                redacted_path_label(pinned)
            ),
        ),
    };
    errors
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(
        ErrorReport::new(ErrorCategory::ConfigError, severity, message, String::new())
            .with_fingerprint(outcome.code())
            .with_metadata(
                serde_json::json!({"component": "discovery_pin", "classification": outcome.code()}),
            ),
    );
}

fn report_store_problem(errors: &Arc<Mutex<ErrorStore>>, code: &'static str) {
    let message = match code {
        "dashboard_auth_in_config_ignored" => {
            "The configuration file holds a dashboard sign-in. It was ignored: the dashboard credential lives only in its protected store beside the configuration."
        }
        _ => {
            "The dashboard credential store could not be used, so the dashboard refuses every sign-in. Restore the store file beside the configuration."
        }
    };
    errors
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(
            ErrorReport::new(
                ErrorCategory::ConfigError,
                ErrorSeverity::Error,
                message.into(),
                String::new(),
            )
            .with_fingerprint(code)
            .with_metadata(
                serde_json::json!({"component": "dashboard_auth_store", "classification": code}),
            ),
        );
}

pub(crate) fn initialize_credentials(
    config: &Arc<RwLock<ModelWardenConfig>>,
    config_file_path: Option<&std::path::Path>,
    errors: &Arc<Mutex<ErrorStore>>,
) -> InitializedCredentials {
    let key = crate::operator_session::create_hmac_key();
    let config = config.try_read().map_err(|_| CredentialError::Unavailable);
    let providers = config
        .as_ref()
        .map_err(|error| *error)
        .and_then(|config| PreparedProviderCredentials::prepare_sync(config));
    let provider_ready = providers.as_ref().is_ok_and(|prepared| {
        config
            .as_ref()
            .is_ok_and(|config| prepared.ensure_ready(config).is_ok())
    });
    let provider_credentials = ProviderCredentialState::new(
        providers.unwrap_or_else(|_| PreparedProviderCredentials::locked()),
    );
    if !provider_ready {
        errors.lock().unwrap_or_else(|error| error.into_inner()).push(
            ErrorReport::new(ErrorCategory::ConfigError, ErrorSeverity::Error,
                "Some provider credentials could not be initialized. Check the configured credential sources; affected local accounts are unavailable.".into(), String::new())
                .with_fingerprint("provider_credentials.startup")
                .with_metadata(serde_json::json!({"component":"provider_credentials", "classification":"credential_source_unavailable", "terminal":true})),
        );
    }
    let wrapper = config.as_ref().map_err(|error| *error).and_then(|config| {
        mw_core::wrapper_credentials::PreparedWrapperCredentials::prepare_sync(
            &config.wrapper_runtime,
        )
    });
    let wrapper_ready = wrapper.is_ok();
    let wrapper_credentials =
        mw_core::wrapper_credentials::WrapperCredentialState::new(wrapper.unwrap_or_else(|_| {
            mw_core::wrapper_credentials::PreparedWrapperCredentials::locked()
        }));
    if !wrapper_ready {
        errors.lock().unwrap_or_else(|error| error.into_inner()).push(
            ErrorReport::new(ErrorCategory::ConfigError, ErrorSeverity::Error,
                "Remote wrapper credentials could not be initialized. Check the configured credential source.".into(), String::new())
                .with_fingerprint("wrapper_credentials.startup")
                .with_metadata(serde_json::json!({"component":"wrapper_credentials", "classification":"credential_source_unavailable", "terminal":true})),
        );
    }
    let notifications = config
        .as_ref()
        .map(|config| {
            mw_core::notification_credentials::PreparedNotificationCredentials::prepare_sync(config)
        })
        .unwrap_or_else(|_| {
            mw_core::notification_credentials::PreparedNotificationCredentials::locked()
        });
    if notifications.ensure_ready().is_err() {
        errors.lock().unwrap_or_else(|error| error.into_inner()).push(
            ErrorReport::new(ErrorCategory::ConfigError, ErrorSeverity::Error, "Some notification credential sources could not be initialized; affected channels cannot deliver.".into(), String::new())
                .with_fingerprint("notification_credentials.startup")
                .with_metadata(serde_json::json!({"component":"notification_credentials", "classification":"credential_source_unavailable", "terminal":true})),
        );
    }
    let notification_credentials =
        mw_core::notification_credentials::NotificationCredentialState::new(notifications);
    let client = config
        .as_ref()
        .map_err(|error| *error)
        .and_then(|config| PreparedClientKey::prepare_sync(config));
    let client_key_ready = client.is_ok();
    let client_key = ClientKeyState::new(client.unwrap_or_else(|_| PreparedClientKey::locked()));
    if !client_key_ready {
        errors.lock().unwrap_or_else(|error| error.into_inner()).push(
            ErrorReport::new(ErrorCategory::ConfigError, ErrorSeverity::Error,
                "Proxy client authentication could not be initialized. Check the configured credential source.".into(), String::new())
                .with_fingerprint("client_key:startup")
                .with_metadata(serde_json::json!({"component":"client_key", "classification":"credential_source_unavailable", "terminal":true})),
        );
    }
    // With a configuration file the protected sign-in lives in the credential
    // store beside it (plan dashboard-auth-store.md): move a `config.json`
    // credential there once, then build the state from the store only. A
    // credential still or again in `config.json` is never applied.
    let store = config_file_path.and_then(|path| {
        let paths = mw_core::dashboard_auth_store::StorePaths::for_config(path)?;
        let startup = mw_core::dashboard_auth_store::migrate_at_startup(path, &paths);
        Some((paths, startup))
    });
    let (prepared, store_fallback) = match store {
        Some((paths, startup)) => {
            // What the early step found is reported here, once: a startup
            // save may have taken the key out of the file since.
            let early = take_early_result(&paths.store);
            if let Some(EarlyResult::Failed(error)) = early
                && startup.is_ok()
            {
                report_store_problem(errors, error.code());
            }
            let stored = match startup {
                Ok(startup) => {
                    let outcome = match (early, startup.outcome) {
                        (
                            Some(EarlyResult::Outcome(found)),
                            mw_core::dashboard_auth_store::MigrationOutcome::NoKey,
                        ) => found,
                        (_, outcome) => outcome,
                    };
                    report_store_startup(errors, outcome, &startup.stored);
                    startup.stored
                }
                Err(error) => {
                    report_store_problem(errors, error.code());
                    match error {
                        // The credential is still only in `config.json`, which
                        // is never applied: refuse every sign-in rather than
                        // run unprotected. The next start migrates again.
                        mw_core::dashboard_auth_store::MigrationError::Store => {
                            mw_core::dashboard_auth_store::StoredAuth::Locked(
                                mw_core::dashboard_auth_store::LockReason::MigrationFailed,
                            )
                        }
                        // The store was written; the next start finishes.
                        _ => mw_core::dashboard_auth_store::load(&paths),
                    }
                }
            };
            mw_core::dashboard_auth_store::register_protected(&stored);
            match config.as_ref() {
                Ok(config) => {
                    let (state, result) = OperatorAuthState::from_store(
                        paths,
                        stored,
                        config,
                        key,
                        &client_key.snapshot(),
                    );
                    // A state that can't prepare stays locked with its store
                    // attached, so a later publication still reads only the
                    // store, never `config.json`.
                    (result.map(|()| state.clone()), Some(state))
                }
                Err(error) => {
                    let state = OperatorAuthState::locked(key);
                    state.attach_store(paths, stored);
                    (Err(*error), Some(state))
                }
            }
        }
        None => (
            config.as_ref().map_err(|error| *error).and_then(|config| {
                OperatorAuthState::from_config_with_client_key(config, key, &client_key.snapshot())
            }),
            None,
        ),
    };
    let dashboard_ready = prepared.is_ok();
    let dashboard_auth = match prepared {
        Ok(authentication) => authentication,
        Err(_) => {
            // A missing client key may also prevent legacy dashboard fallback.
            // Its root failure was already recorded above.
            if client_key_ready {
                crate::error_capture::push_with_request_stack(
                &mut errors.lock().unwrap_or_else(|error| error.into_inner()),
                ErrorReport::new(
                    ErrorCategory::ConfigError,
                    ErrorSeverity::Error,
                    "Operator authentication could not be initialized. Check the configured credential source.".into(),
                    String::new(),
                )
                .with_fingerprint("dashboard_auth:startup")
                .with_metadata(serde_json::json!({
                    "component": "dashboard_auth", "classification": "credential_source_unavailable",
                    "terminal": true,
                })),
            );
            }
            store_fallback.unwrap_or_else(|| OperatorAuthState::locked(key))
        }
    };
    dashboard_auth.load_operator_token_from_env();
    InitializedCredentials {
        dashboard_auth,
        client_key,
        provider_credentials,
        dashboard_ready,
        client_key_ready,
        wrapper_credentials,
        wrapper_ready,
        notification_credentials,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_credential_fingerprints_survive_error_store_redaction() {
        let mut store = ErrorStore::with_capacity(16);
        store.set_redact_keys(mw_core::redaction::default_effective_redact_keys().to_vec());
        let expected = [
            "provider_credentials.startup",
            "wrapper_credentials.startup",
            "notification_credentials.startup",
            "client_key:startup",
            "dashboard_auth:startup",
        ];
        for fp in expected {
            store.push(
                ErrorReport::new(
                    ErrorCategory::ConfigError,
                    ErrorSeverity::Error,
                    "credential startup test".into(),
                    String::new(),
                )
                .with_fingerprint(fp),
            );
        }
        let stored: Vec<String> = store
            .grouped_list(0, 16)
            .into_iter()
            .filter_map(|r| r.fingerprint)
            .collect();
        for fp in expected {
            assert!(
                stored.iter().any(|s| s == fp),
                "startup fingerprint `{fp}` must not be mangled by ErrorStore redaction; got {stored:?}"
            );
        }
    }

    #[test]
    fn discovery_pin_messages_redact_full_filesystem_paths() {
        let store = Arc::new(Mutex::new(ErrorStore::with_capacity(8)));
        let configured = std::path::Path::new("/home/alice/.config/modelwarden/client.json");
        let pinned = std::path::Path::new("/var/lib/alice-private/mw/client.json");
        let default = std::path::Path::new("/etc/modelwarden/client.json");

        report_discovery_pin(
            &store,
            mw_core::discovery_pin::PinOutcome::IgnoredInConfig,
            pinned,
            configured,
            default,
        );
        let msg = store.lock().unwrap().all(0, 8)[0].message.clone();
        assert!(!msg.contains("/home/alice"), "{msg}");
        assert!(!msg.contains("alice-private"), "{msg}");
        assert!(msg.contains("modelwarden/client.json"), "{msg}");
        assert!(msg.contains("mw/client.json"), "{msg}");
    }
}
