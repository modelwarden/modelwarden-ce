use mw_core::config::{ConfigManager, DashboardOnboardingConfig, ModelWardenConfig};

fn private_tempdir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::remove_dir(directory.path()).unwrap();
    mw_core::sensitive_file::create_private_directory(directory.path()).unwrap();
    directory
}

#[tokio::test]
async fn loading_an_existing_document_does_not_enable_or_rewrite_the_guide() {
    let temp = private_tempdir();
    let path = temp.path().join("existing.json");
    let mut value = serde_json::to_value(ModelWardenConfig::default_valid()).unwrap();
    value["dashboard"]
        .as_object_mut()
        .unwrap()
        .remove("onboarding");
    let original = serde_json::to_vec_pretty(&value).unwrap();
    mw_core::sensitive_file::write_sensitive_file_sync(&path, &original).unwrap();
    let manager = ConfigManager::load(&path).await.unwrap();
    assert_eq!(
        manager.config_handle().read().await.dashboard.onboarding,
        DashboardOnboardingConfig::default()
    );
    assert_eq!(std::fs::read(path).unwrap(), original);
}

#[tokio::test]
async fn actual_new_config_creation_enables_the_guide_and_reloads_durably() {
    let temp = private_tempdir();
    let path = temp.path().join("new.json");
    ConfigManager::create_default(&path).await.unwrap();
    let loaded = ConfigManager::load(&path).await.unwrap();
    let config = loaded.config_handle();
    let config = config.read().await;
    assert!(config.dashboard.onboarding.enabled);
    assert!(!config.dashboard.onboarding.completed);
    mw_core::config::validate_config(&config).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn all_operator_states_round_trip_without_changing_runtime_configuration() {
    for enabled in [false, true] {
        for completed in [false, true] {
            let mut config = ModelWardenConfig::default_valid();
            config.dashboard.onboarding = DashboardOnboardingConfig { enabled, completed };
            let loaded: ModelWardenConfig =
                serde_json::from_slice(&serde_json::to_vec(&config).unwrap()).unwrap();
            assert_eq!(loaded.dashboard.onboarding, config.dashboard.onboarding);
            assert_eq!(loaded.enabled, config.enabled);
            assert_eq!(loaded.heuristics_only, config.heuristics_only);
        }
    }
    assert!(
        !ModelWardenConfig::default_valid()
            .dashboard
            .onboarding
            .enabled
    );
}
