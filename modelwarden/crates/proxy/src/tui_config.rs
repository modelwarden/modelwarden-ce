use dialoguer::{Confirm, Input, Select};
use mw_core::config::{AuditConfig, JudgeProvider, ModelWardenConfig};
use std::path::{Path, PathBuf};

/// Serialize `config` as pretty JSON and atomically write it to `path` with
/// owner-only (0600) permissions via `write_sensitive_file_sync`.
///
/// Returns `Ok(())` on success; the caller already owns `config` by reference.
fn save_config_to_path(config: &ModelWardenConfig, path: &Path) -> Result<(), String> {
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

/// Run an interactive terminal wizard to build a ModelWardenConfig.
/// Returns the config and the chosen save path.
pub fn run_tui_wizard() -> Result<(ModelWardenConfig, PathBuf), String> {
    println!("\n=== ModelWarden Proxy Setup ===\n");

    let default_path = mw_core::config_paths::config_file_path()
        .unwrap_or_else(|| PathBuf::from("modelwarden.json"));
    let path_str: String = Input::new()
        .with_prompt("Config file path")
        .default(default_path.to_string_lossy().to_string())
        .interact_text()
        .map_err(|e| e.to_string())?;
    let path = PathBuf::from(path_str);

    let enabled = Confirm::new()
        .with_prompt("Enable safety filtering?")
        .default(true)
        .interact()
        .map_err(|e| e.to_string())?;

    let heuristics_only = if enabled {
        let mode = Select::new()
            .with_prompt("Choose mode")
            .items([
                "Heuristics only (no LLM judge, fast)",
                "Full safety (heuristics + LLM judge)",
            ])
            .default(0)
            .interact()
            .map_err(|e| e.to_string())?;
        mode == 0
    } else {
        true
    };

    let mut judge_providers = Vec::new();
    if enabled && !heuristics_only {
        let endpoint: String = Input::new()
            .with_prompt("Judge LLM API endpoint")
            .default("https://api.anthropic.com/v1".into())
            .interact_text()
            .map_err(|e| e.to_string())?;
        let api_key: String = Input::new()
            .with_prompt("Judge LLM API key")
            .interact_text()
            .map_err(|e| e.to_string())?;
        let model: String = Input::new()
            .with_prompt("Judge model name")
            .default("claude-sonnet-4".into())
            .interact_text()
            .map_err(|e| e.to_string())?;
        judge_providers.push(JudgeProvider {
            enabled: true,
            api_key_ref: None,
            provider_ref: None,
            reasoning_effort: None,
            model,
            endpoint,
            api_key,
        });
    }

    let audit_enabled = Confirm::new()
        .with_prompt("Enable audit logging?")
        .default(true)
        .interact()
        .map_err(|e| e.to_string())?;

    let mut config = new_wizard_config();
    config.enabled = enabled;
    config.heuristics_only = heuristics_only;
    config.judge.provider_chain = judge_providers;
    config.audit = AuditConfig {
        enabled: audit_enabled,
        ..config.audit
    };

    save_config_to_path(&config, &path)?;

    println!("\nConfig saved to {}", path.display());
    Ok((config, path))
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // Make the destination a non-empty directory to force rename failure.
        let dir_path = path.clone();
        let _ = std::fs::remove_file(&dir_path);
        std::fs::create_dir(&dir_path).unwrap();
        std::fs::write(dir_path.join("blocker.txt"), b"blocker").unwrap();

        let config = ModelWardenConfig::default_valid();
        let result = save_config_to_path(&config, &dir_path);
        assert!(result.is_err(), "save should fail on non-empty dir");

        // Prior content inside the dir is unchanged
        let preserved = std::fs::read(dir_path.join("blocker.txt")).unwrap();
        assert_eq!(preserved, b"blocker");

        // No temp files left behind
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
}
