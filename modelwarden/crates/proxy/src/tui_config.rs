use dialoguer::{Confirm, Input, Password, Select};
use mw_core::config::{AuditConfig, JudgeProvider, ModelWardenConfig, validate_config};
use mw_core::credentials::{
    DashboardAuthenticationConfig, MAX_PASSWORD_BYTES, SecretReference, SecretValue, hash_password,
    stage_config_secret_sync,
};
use std::path::{Path, PathBuf};

/// Serialize `config` as pretty JSON and atomically write it to `path` with
/// owner-only (0600) permissions via `write_sensitive_file_sync`.
fn save_config_to_path(config: &ModelWardenConfig, path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        mw_core::sensitive_file::create_private_directory_tree(parent)
            .map_err(|e| format!("failed to prepare private config folder: {e}"))?;
    }
    let json = serde_json::to_string_pretty(config).map_err(|e| format!("serialize error: {e}"))?;
    mw_core::sensitive_file::write_sensitive_file_sync(path, json.as_bytes())
        .map_err(|e| format!("write error: {e}"))
}

/// Defaults for an actual new installation, separate from config migration.
fn new_wizard_config() -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.dashboard.onboarding.enabled = true;
    config
}

fn default_tui_config_path(initial_config_path: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(path) = initial_config_path {
        return Ok(path.to_path_buf());
    }
    if let Some(path) = mw_core::config_paths::config_file_path() {
        return Ok(path);
    }
    mw_core::config_paths::runtime_paths()
        .map(|paths| paths.config_dir.join("config.json"))
        .map_err(|error| format!("failed to resolve default config path: {error}"))
}

fn ensure_tui_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        mw_core::sensitive_file::create_private_directory_tree(parent).map_err(|e| {
            format!(
                "failed to prepare private config directory {}: {e}",
                parent.display()
            )
        })?;
    }
    Ok(())
}

/// Load and back up an existing protected config before modifying it in TUI setup.
/// Returns `(existing_config, backup_path)` when a config exists, or `Ok(None)` when absent.
fn load_and_backup_existing_config(
    path: &Path,
    timestamp: i64,
) -> Result<Option<(ModelWardenConfig, PathBuf)>, String> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "failed to inspect existing config {}: {error}",
                path.display()
            ));
        }
        Ok(_) => {}
    }

    let raw = mw_core::sensitive_file::read_sensitive_file_sync(
        path,
        mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
    )
    .map_err(|e| format!("failed to read existing config {}: {e}", path.display()))?;
    let existing: ModelWardenConfig = serde_json::from_slice(raw.as_slice())
        .map_err(|e| format!("existing config {} is invalid JSON: {e}", path.display()))?;

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("invalid config file name: {}", path.display()))?;
    let backup_path =
        path.with_file_name(format!("{file_name}.provider-backup-tui-{timestamp}.json"));
    mw_core::sensitive_file::write_sensitive_file_sync(&backup_path, raw.as_slice()).map_err(
        |e| {
            format!(
                "failed to write protected config backup {}: {e}",
                backup_path.display()
            )
        },
    )?;

    Ok(Some((existing, backup_path)))
}

fn build_staged_judge_provider(
    config_path: &Path,
    endpoint: String,
    model: String,
    api_key: String,
) -> Result<JudgeProvider, String> {
    if api_key.trim().is_empty() {
        return Err("Judge API key must not be empty".to_string());
    }
    let secret = SecretValue::new(api_key).map_err(|e| format!("invalid Judge API key: {e}"))?;
    let reference = stage_config_secret_sync(config_path, secret)
        .map_err(|e| format!("failed to stage Judge API key securely: {e}"))?;
    Ok(JudgeProvider {
        enabled: true,
        api_key_ref: Some(reference),
        license_provider: None,
        provider_ref: None,
        reasoning_effort: None,
        model,
        endpoint,
        api_key: String::new(),
        ..Default::default()
    })
}

fn validate_tui_dashboard_password(password: &str) -> Result<(), String> {
    if password.is_empty()
        || password.len() > MAX_PASSWORD_BYTES
        || password.chars().any(char::is_control)
    {
        return Err(
            "dashboard password must be non-empty, <= 1024 bytes, and free of control characters"
                .to_string(),
        );
    }
    Ok(())
}

fn save_tui_dashboard_password(config_path: &Path, password: String) -> Result<(), String> {
    validate_tui_dashboard_password(&password)?;
    let verifier =
        hash_password(&password).map_err(|e| format!("failed to hash dashboard password: {e}"))?;
    let bearer_hex = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let bearer_secret = SecretValue::new(bearer_hex)
        .map_err(|e| format!("failed to validate generated admin bearer: {e}"))?;
    let admin_bearer_ref: SecretReference = stage_config_secret_sync(config_path, bearer_secret)
        .map_err(|e| format!("failed to stage admin bearer securely: {e}"))?;
    let auth = DashboardAuthenticationConfig {
        version: 1,
        password_verifier: verifier,
        admin_bearer_ref,
        legacy_admin_bearer: false,
    };
    let store_paths = mw_core::dashboard_auth_store::StorePaths::for_config(config_path)
        .ok_or_else(|| {
            format!(
                "unable to resolve credential store path for {}",
                config_path.display()
            )
        })?;
    let migrated = mw_core::sensitive_file::open_protected_file(
        &store_paths.migration_copy,
        mw_core::sensitive_file::ProtectedFileAccess::ReadOnly,
    )
    .is_ok();
    mw_core::dashboard_auth_store::save(&store_paths, &auth, migrated)
        .map_err(|_| "failed to save protected dashboard auth store".to_string())?;
    if let Some(token_path) = mw_core::dashboard_auth_store::setup_token_path(config_path) {
        let _ = mw_core::sensitive_file::remove_protected_file(&token_path);
    }
    Ok(())
}

fn persist_tui_configuration(
    path: &Path,
    config: &mut ModelWardenConfig,
    dashboard_password: &str,
) -> Result<(), String> {
    if !dashboard_password.is_empty() {
        validate_tui_dashboard_password(dashboard_password)?;
        config.dashboard.password.clear();
    }
    validate_config(config).map_err(|errors| format!("config validation failed: {:?}", errors))?;
    save_config_to_path(config, path)?;
    if !dashboard_password.is_empty() {
        save_tui_dashboard_password(path, dashboard_password.to_owned())?;
    }
    Ok(())
}

/// Run an interactive terminal wizard to build or update a ModelWardenConfig.
/// Returns the validated config and the chosen save path.
pub fn run_tui_wizard(
    initial_config_path: Option<&Path>,
) -> Result<(ModelWardenConfig, PathBuf), String> {
    println!("\n=== ModelWarden Proxy Setup ===\n");

    let default_path = default_tui_config_path(initial_config_path)?;
    let path_str: String = Input::new()
        .with_prompt("Config file path")
        .default(default_path.to_string_lossy().to_string())
        .interact_text()
        .map_err(|e| e.to_string())?;
    let path = PathBuf::from(path_str);
    ensure_tui_parent_dir(&path)?;

    let existing_backup = load_and_backup_existing_config(&path, chrono::Utc::now().timestamp())?;
    let mut config = if let Some((existing, backup_path)) = existing_backup {
        let proceed = Confirm::new()
            .with_prompt(format!(
                "Configuration already exists at {} (backup saved to {}). Update settings while preserving existing providers and routes?",
                path.display(),
                backup_path.display()
            ))
            .default(false)
            .interact()
            .map_err(|e| e.to_string())?;
        if !proceed {
            return Err(format!(
                "aborted: existing configuration at {} was left unchanged",
                path.display()
            ));
        }
        existing
    } else {
        new_wizard_config()
    };

    let enabled = Confirm::new()
        .with_prompt("Enable safety filtering?")
        .default(config.enabled)
        .interact()
        .map_err(|e| e.to_string())?;

    let heuristics_only = if enabled {
        let default_mode = usize::from(!config.heuristics_only);
        let mode = Select::new()
            .with_prompt("Choose mode")
            .items([
                "Heuristics only (no LLM judge, fast)",
                "Full safety (heuristics + LLM judge)",
            ])
            .default(default_mode)
            .interact()
            .map_err(|e| e.to_string())?;
        mode == 0
    } else {
        true
    };

    if enabled && !heuristics_only {
        let configure_judge = if config.judge.provider_chain.is_empty() {
            true
        } else {
            Confirm::new()
                .with_prompt("Replace existing judge provider configuration?")
                .default(false)
                .interact()
                .map_err(|e| e.to_string())?
        };
        if configure_judge {
            let endpoint: String = Input::new()
                .with_prompt("Judge LLM API endpoint")
                .default("https://api.anthropic.com/v1".into())
                .interact_text()
                .map_err(|e| e.to_string())?;
            let api_key: String = Password::new()
                .with_prompt("Judge LLM API key")
                .interact()
                .map_err(|e| e.to_string())?;
            let model: String = Input::new()
                .with_prompt("Judge model name")
                .default("claude-sonnet-4".into())
                .interact_text()
                .map_err(|e| e.to_string())?;
            let provider = build_staged_judge_provider(&path, endpoint, model, api_key)?;
            config.judge.provider_chain = vec![provider];
        }
    }

    let audit_enabled = Confirm::new()
        .with_prompt("Enable audit logging?")
        .default(config.audit.enabled)
        .interact()
        .map_err(|e| e.to_string())?;

    let dashboard_password: String = Password::new()
        .with_prompt("Dashboard admin password (leave blank to skip/keep existing)")
        .allow_empty_password(true)
        .with_confirmation(
            "Confirm dashboard admin password",
            "Passwords did not match",
        )
        .interact()
        .map_err(|e| e.to_string())?;

    config.enabled = enabled;
    config.heuristics_only = heuristics_only;
    config.audit = AuditConfig {
        enabled: audit_enabled,
        ..config.audit
    };

    persist_tui_configuration(&path, &mut config, &dashboard_password)?;

    println!("\nConfig saved to {}", path.display());
    Ok((config, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::config::ProviderConfig;

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[cfg(unix)]
    fn file_mode(path: &std::path::Path) -> u32 {
        std::fs::metadata(path)
            .expect("metadata for mode check")
            .permissions()
            .mode()
            & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn tui_save_creates_0600_from_absent() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("tui-config.json");
        let config = ModelWardenConfig::default_valid();

        save_config_to_path(&config, &path).expect("save should succeed");

        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(on_disk.contains("\"enabled\""));
        assert_eq!(file_mode(&path), 0o600, "expected 0600 after TUI save");
    }

    #[cfg(unix)]
    #[test]
    fn tui_save_replaces_0664_with_0600() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("tui-config-replace.json");
        std::fs::write(&path, b"{\"old\":\"data\"}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(file_mode(&path), 0o664);

        let config = ModelWardenConfig::default_valid();
        save_config_to_path(&config, &path).expect("save should succeed");

        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(on_disk.contains("\"enabled\""));
        assert_eq!(
            file_mode(&path),
            0o600,
            "expected 0600 after replacing 0664"
        );
    }

    #[cfg(unix)]
    #[test]
    fn tui_save_failure_preserves_prior_destination_and_no_temp() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let old_content = b"{\"old\":\"preserved\"}".to_vec();
        let path = dir.path().join("tui-config-fail.json");
        std::fs::write(&path, &old_content).unwrap();

        let dir_path = path.clone();
        let _ = std::fs::remove_file(&dir_path);
        std::fs::create_dir(&dir_path).unwrap();
        std::fs::write(dir_path.join("blocker.txt"), b"blocker").unwrap();

        let config = ModelWardenConfig::default_valid();
        let result = save_config_to_path(&config, &dir_path);
        assert!(result.is_err(), "save should fail on non-empty dir");

        let preserved = std::fs::read(dir_path.join("blocker.txt")).unwrap();
        assert_eq!(preserved, b"blocker");

        let temps: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.starts_with(".tui-config-fail.") && name.ends_with(".tmp")
            })
            .collect();
        assert!(temps.is_empty(), "no temp files should survive");
    }

    #[test]
    fn tui_save_round_trips_exact_content() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("tui-round-trip.json");
        let config = new_wizard_config();

        save_config_to_path(&config, &path).expect("save should succeed");

        let on_disk = std::fs::read(&path).unwrap();
        let expected = serde_json::to_vec_pretty(&config).unwrap();
        assert_eq!(
            on_disk, expected,
            "persisted bytes must match pretty-serialized config"
        );
        let loaded: ModelWardenConfig = serde_json::from_slice(&on_disk).unwrap();
        assert!(loaded.dashboard.onboarding.enabled);
        assert!(!loaded.dashboard.onboarding.completed);
    }

    #[test]
    fn tui_default_path_honors_explicit_cli_config_and_creates_nested_private_dir() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let explicit = dir.path().join("nested").join("custom").join("config.json");
        assert_eq!(default_tui_config_path(Some(&explicit)).unwrap(), explicit);
        ensure_tui_parent_dir(&explicit).unwrap();
        #[cfg(unix)]
        {
            assert_eq!(file_mode(explicit.parent().unwrap()), 0o700);
            assert_eq!(file_mode(dir.path().join("nested").as_path()), 0o700);
        }
    }

    #[test]
    fn tui_existing_config_creates_backup_and_preserves_providers() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut initial = ModelWardenConfig::default_valid();
        initial.route.insert(
            "custom".into(),
            vec![ProviderConfig {
                name: "custom".into(),
                endpoint: "https://api.example.test/v1".into(),
                ..Default::default()
            }],
        );
        save_config_to_path(&initial, &path).unwrap();

        let (loaded, backup) = load_and_backup_existing_config(&path, 1_700_000_123)
            .unwrap()
            .expect("existing config should load");
        assert!(loaded.route.contains_key("custom"));
        assert!(backup.exists());
        #[cfg(unix)]
        assert_eq!(file_mode(&backup), 0o600);
    }

    #[test]
    fn tui_stages_judge_key_and_dashboard_password_outside_json() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("config.json");
        save_config_to_path(&ModelWardenConfig::default_valid(), &path).unwrap();

        let provider = build_staged_judge_provider(
            &path,
            "https://api.anthropic.com/v1".into(),
            "claude-sonnet-4".into(),
            "sk-tui-secret-test".into(),
        )
        .unwrap();
        assert!(provider.api_key.is_empty());
        assert!(matches!(
            provider.api_key_ref,
            Some(SecretReference::File { .. })
        ));

        save_tui_dashboard_password(&path, "TuiDashPass!1".into()).unwrap();
        let store = mw_core::dashboard_auth_store::StorePaths::for_config(&path).unwrap();
        assert!(matches!(
            mw_core::dashboard_auth_store::load(&store),
            mw_core::dashboard_auth_store::StoredAuth::Protected(_)
        ));
    }

    #[test]
    fn tui_invalid_config_preserves_setup_token_and_skips_auth_store() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("config.json");
        let setup_token = mw_core::dashboard_auth_store::setup_token_path(&path).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&setup_token, b"setup-token-canary")
            .unwrap();

        let mut invalid = ModelWardenConfig::default_valid();
        invalid.audit.log_dir.clear();

        let err = persist_tui_configuration(&path, &mut invalid, "StrongTuiPass!1")
            .expect_err("invalid config must fail before persisting credentials or deleting token");
        assert!(err.contains("validation failed"), "{err}");
        assert!(!path.exists(), "invalid config must not be saved");

        let mut valid_for_ctrl_pw = ModelWardenConfig::default_valid();
        let ctrl_err = persist_tui_configuration(&path, &mut valid_for_ctrl_pw, "bad\npassword")
            .expect_err(
                "control-char password must fail before persisting config or deleting token",
            );
        assert!(!ctrl_err.is_empty());
        assert!(
            !path.exists(),
            "invalid password failure must not write config"
        );
        assert_eq!(
            mw_core::sensitive_file::read_sensitive_file_sync(&setup_token, 1024)
                .unwrap()
                .as_slice(),
            b"setup-token-canary"
        );
        let store = mw_core::dashboard_auth_store::StorePaths::for_config(&path).unwrap();
        assert!(matches!(
            mw_core::dashboard_auth_store::load(&store),
            mw_core::dashboard_auth_store::StoredAuth::Absent
        ));
    }
}
