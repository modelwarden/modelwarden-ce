use super::*;

use mw_core::sensitive_file::private_test_tempdir;

fn config_in(directory: &Path) -> (PathBuf, ModelWardenConfig) {
    (
        directory.join("config.json"),
        ModelWardenConfig::default_valid(),
    )
}

fn read(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("discovery file")).expect("discovery json")
}

fn write_foreign(path: &Path, pid: u32) {
    let bytes = serde_json::to_vec(&json!({"version": 1, "pid": pid})).unwrap();
    write_protected_file_sync(path, &bytes).expect("foreign discovery fixture");
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn start_publishes_owner_only_file_beside_config_without_key() {
    let directory = private_test_tempdir().unwrap();
    let (config_path, config) = config_in(directory.path());
    let discovery = ClientDiscovery::default();
    discovery.start(&config_path, &config);

    let path = directory.path().join(CLIENT_DISCOVERY_FILE_NAME);
    let document = read(&path);
    assert_eq!(document["version"], 1);
    assert_eq!(document["base_url"], "http://127.0.0.1:3758");
    assert_eq!(document["pid"], u64::from(std::process::id()));
    assert_eq!(document["config_path"], json!(config_path));
    assert_eq!(document["client_key"], json!({"kind": "none"}));
    assert!(chrono::DateTime::parse_from_rfc3339(document["started_at"].as_str().unwrap()).is_ok());
    #[cfg(unix)]
    assert_eq!(mode(&path), 0o600);
    // The protected writer replaces atomically through a same-directory
    // temporary; nothing but the config directory's own files remains.
    let names: Vec<_> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, vec![CLIENT_DISCOVERY_FILE_NAME.to_string()]);
}

#[test]
fn key_kinds_follow_the_operator_configuration() {
    let directory = private_test_tempdir().unwrap();
    let (config_path, mut config) = config_in(directory.path());
    let path = directory.path().join(CLIENT_DISCOVERY_FILE_NAME);
    let discovery = ClientDiscovery::default();

    config.api_key_ref = Some(SecretReference::File {
        path: PathBuf::from("/secrets/mw-client-key"),
    });
    discovery.start(&config_path, &config);
    assert_eq!(
        read(&path)["client_key"],
        json!({"kind": "file", "path": "/secrets/mw-client-key"})
    );

    config.api_key_ref = Some(SecretReference::Environment {
        name: "MW_CLIENT_KEY".into(),
    });
    discovery.refresh(&config);
    let document = read(&path);
    assert_eq!(document["client_key"], json!({"kind": "unavailable"}));
    assert!(!document.to_string().contains("MW_CLIENT_KEY"));

    config.api_key_ref = None;
    config.api_key = "inline-operator-key".into();
    discovery.refresh(&config);
    assert_eq!(
        read(&path)["client_key"],
        json!({"kind": "inline", "value": "inline-operator-key"})
    );
    #[cfg(unix)]
    assert_eq!(mode(&path), 0o600);

    config.api_key.clear();
    discovery.refresh(&config);
    assert_eq!(read(&path)["client_key"], json!({"kind": "none"}));
}

#[test]
fn base_url_follows_listener_rules_and_rewrites_on_change() {
    let directory = private_test_tempdir().unwrap();
    let (config_path, mut config) = config_in(directory.path());
    let path = directory.path().join(CLIENT_DISCOVERY_FILE_NAME);
    config.proxy.host = "0.0.0.0".into();
    config.proxy.port = 4100;
    let discovery = ClientDiscovery::default();
    discovery.start(&config_path, &config);
    assert_eq!(read(&path)["base_url"], "http://127.0.0.1:4100");

    config.proxy.host = "::".into();
    config.proxy.tls.enabled = true;
    discovery.refresh(&config);
    assert_eq!(read(&path)["base_url"], "https://[::1]:4100");
}

#[test]
fn disabled_discovery_writes_nothing_and_disabling_removes_own_file() {
    let directory = private_test_tempdir().unwrap();
    let (config_path, mut config) = config_in(directory.path());
    let path = directory.path().join(CLIENT_DISCOVERY_FILE_NAME);
    config.proxy.client_discovery.enabled = false;
    let discovery = ClientDiscovery::default();
    discovery.start(&config_path, &config);
    assert!(!path.exists());

    config.proxy.client_discovery.enabled = true;
    discovery.refresh(&config);
    assert!(path.exists());

    config.proxy.client_discovery.enabled = false;
    discovery.refresh(&config);
    assert!(!path.exists());
}

#[test]
fn custom_path_is_used_and_a_moved_path_removes_the_old_file() {
    let directory = private_test_tempdir().unwrap();
    let (config_path, mut config) = config_in(directory.path());
    let custom = directory.path().join("custom-client.json");
    let default_path = directory.path().join(CLIENT_DISCOVERY_FILE_NAME);
    config.proxy.client_discovery.path = Some(custom.clone());
    let discovery = ClientDiscovery::default();
    discovery.start(&config_path, &config);
    assert!(custom.exists());
    assert!(!default_path.exists());

    config.proxy.client_discovery.path = None;
    discovery.refresh(&config);
    assert!(!custom.exists());
    assert!(default_path.exists());
}

#[test]
fn dormant_discovery_never_writes() {
    let directory = private_test_tempdir().unwrap();
    let (_, config) = config_in(directory.path());
    let discovery = ClientDiscovery::default();
    discovery.refresh(&config);
    discovery.withdraw();
    drop(ClientDiscoveryGuard::new(discovery));
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn guard_drop_removes_only_a_file_that_records_this_process() {
    let directory = private_test_tempdir().unwrap();
    let (config_path, config) = config_in(directory.path());
    let path = directory.path().join(CLIENT_DISCOVERY_FILE_NAME);

    let discovery = ClientDiscovery::default();
    discovery.start(&config_path, &config);
    assert!(path.exists());
    drop(ClientDiscoveryGuard::new(discovery.clone()));
    assert!(!path.exists());

    // A newer instance took over the file: shutdown must leave it alone.
    let discovery = ClientDiscovery::default();
    discovery.start(&config_path, &config);
    let foreign_pid = std::process::id().wrapping_add(1);
    write_foreign(&path, foreign_pid);
    drop(ClientDiscoveryGuard::new(discovery));
    assert_eq!(read(&path)["pid"], u64::from(foreign_pid));
}

#[test]
fn unwritable_location_is_non_fatal() {
    let directory = private_test_tempdir().unwrap();
    let (config_path, mut config) = config_in(directory.path());
    config.proxy.client_discovery.path = Some(directory.path().join("missing/dir/client.json"));
    let discovery = ClientDiscovery::default();
    discovery.start(&config_path, &config);
    discovery.withdraw();
    assert!(!directory.path().join("missing").exists());
}

#[test]
fn debug_output_is_redacted() {
    let directory = private_test_tempdir().unwrap();
    let (config_path, mut config) = config_in(directory.path());
    config.api_key = "inline-operator-key".into();
    let discovery = ClientDiscovery::default();
    discovery.start(&config_path, &config);
    let rendered = format!(
        "{discovery:?} {:?}",
        ClientDiscoveryGuard::new(discovery.clone())
    );
    assert!(!rendered.contains("inline-operator-key"));
    discovery.withdraw();
}
