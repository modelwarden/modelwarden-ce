//! The protected client discovery file records the bound listener across reloads.

use std::{fs, net::TcpListener, path::Path, sync::Arc};

use mw_core::{
    config::ModelWardenConfig,
    credentials::SecretReference,
    sensitive_file::{private_test_tempdir, write_sensitive_file_sync},
};
use mw_proxy::{
    client_discovery::CLIENT_DISCOVERY_FILE_NAME,
    server::build_router_with_config_path_and_listener,
};
use tokio::sync::RwLock;

fn base_url(directory: &Path) -> String {
    let bytes = fs::read(directory.join(CLIENT_DISCOVERY_FILE_NAME)).expect("discovery file");
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("discovery json");
    document["base_url"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn discovery_file_names_the_effective_listener_and_keeps_it_across_reloads() {
    let directory = private_test_tempdir().unwrap();
    let root = directory.path();
    let config_path = root.join("config.json");
    let key_path = root.join("client-key");
    write_sensitive_file_sync(&key_path, b"fixture-effective-listener-client").unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.proxy.host = "127.0.0.1".into();
    config.proxy.port = 3758;
    config.api_key_ref = Some(SecretReference::File { path: key_path });
    config.audit.enabled = false;
    config.audit.log_dir = root.join("audit").display().to_string();
    config.logging.folder = root.join("logs").display().to_string();
    config.kill_switch.sentinel_path = root.join("kill-switch").display().to_string();
    let saved = serde_json::to_vec(&config).unwrap();
    write_sensitive_file_sync(&config_path, &saved).unwrap();

    let built = build_router_with_config_path_and_listener(
        Arc::new(RwLock::new(config)),
        config_path.clone(),
        "127.0.0.1",
    );
    let discovery = &built.state.client_discovery;
    assert!(!root.join(CLIENT_DISCOVERY_FILE_NAME).exists());

    // Without a bound address, discovery uses the configured listener.
    {
        let configured = built.config.read().await;
        discovery.start(&config_path, &configured);
    }
    assert_eq!(base_url(root), "http://127.0.0.1:3758");

    // Keep the socket open while startup and reload read its real address.
    let first = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let listener = if first.local_addr().unwrap().port() == 3758 {
        // Keep the first reservation until the replacement bind succeeds.
        TcpListener::bind(("127.0.0.1", 0)).unwrap()
    } else {
        first
    };
    let bound = listener.local_addr().unwrap();
    assert_ne!(bound.port(), 3758);
    built.start_bound_listener(bound, false).await.unwrap();
    let actual_url = format!("http://{bound}");
    assert_eq!(base_url(root), actual_url);

    // Publishing the bound address leaves the saved configuration untouched.
    let saved_after_bind: ModelWardenConfig =
        serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    assert_eq!(saved_after_bind.proxy.host, "127.0.0.1");
    assert_eq!(saved_after_bind.proxy.port, 3758);
    assert_eq!(fs::read(&config_path).unwrap(), saved);
    assert_eq!(built.config.read().await.proxy.port, 3758);

    // Apply the same discovery refresh as a configuration reload.
    let mut reloaded = built.config.write().await;
    reloaded.proxy.port = if bound.port() == 4100 { 4101 } else { 4100 };
    discovery.refresh(&reloaded);
    assert_eq!(base_url(root), actual_url);
}
