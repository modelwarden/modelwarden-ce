//! The executable's router builder publishes the local client discovery file
//! and its build result withdraws it when dropped (shutdown or startup error).

use std::sync::Arc;

use mw_core::config::ModelWardenConfig;
use mw_proxy::client_discovery::CLIENT_DISCOVERY_FILE_NAME;
use mw_proxy::server::build_router_with_config_path_and_kill_switch;
use tokio::sync::RwLock;

fn private_config(config: &ModelWardenConfig) -> (tempfile::TempDir, std::path::PathBuf) {
    let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let directory = root.path().join("protected");
    mw_core::sensitive_file::create_private_directory(&directory).unwrap();
    let path = directory.join("config.json");
    mw_core::sensitive_file::write_sensitive_file_sync(&path, &serde_json::to_vec(config).unwrap())
        .unwrap();
    (root, path)
}

#[tokio::test]
async fn production_builder_publishes_and_drop_withdraws_the_discovery_file() {
    let mut config = ModelWardenConfig::default_valid();
    config.proxy.port = 4102;
    let (_root, config_path) = private_config(&config);
    let discovery_path = config_path.with_file_name(CLIENT_DISCOVERY_FILE_NAME);

    let built =
        build_router_with_config_path_and_kill_switch(Arc::new(RwLock::new(config)), config_path);
    assert!(!discovery_path.exists());
    built
        .start_bound_listener("127.0.0.1:4102".parse().unwrap(), false)
        .await
        .unwrap();
    let document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&discovery_path).unwrap()).unwrap();
    assert_eq!(document["base_url"], "http://127.0.0.1:4102");
    assert_eq!(document["pid"], u64::from(std::process::id()));
    assert_eq!(document["client_key"]["kind"], "none");

    drop(built);
    assert!(!discovery_path.exists());
}

#[tokio::test]
async fn production_builder_respects_disabled_discovery() {
    let mut config = ModelWardenConfig::default_valid();
    config.proxy.client_discovery.enabled = false;
    let (_root, config_path) = private_config(&config);
    let discovery_path = config_path.with_file_name(CLIENT_DISCOVERY_FILE_NAME);

    let built =
        build_router_with_config_path_and_kill_switch(Arc::new(RwLock::new(config)), config_path);
    assert!(!discovery_path.exists());
    drop(built);
}
