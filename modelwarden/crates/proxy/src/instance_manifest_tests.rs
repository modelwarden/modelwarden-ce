//! Cross-platform checks of the instance manifest (Windows writes it; the
//! encoding, validation and environment rules are platform-neutral).

use super::*;
use serde_json::json;
use std::path::Path;

fn manifest() -> InstanceManifest {
    InstanceManifest {
        manifest_version: MANIFEST_VERSION,
        pid: 4242,
        process_creation_filetime: 133_500_000_000_000_000,
        unix_identity: None,
        executable: r"C:\Users\u\AppData\Local\Programs\ModelWarden\mw-proxy.exe".into(),
        config_path: r"\\?\C:\Users\u\AppData\Roaming\modelwarden\config.json".into(),
        config_digest: "a".repeat(64),
        listen_addr: "127.0.0.1:3758".into(),
        working_directory: r"\\?\C:\Users\u".into(),
        launch_mode: LaunchMode::Serve,
        host: None,
        port: Some(3758),
        tui: false,
        init: false,
        env_names_set: vec![],
        restart_blockers: vec![],
    }
}

#[test]
fn encode_decode_round_trip_and_strict_fields() {
    let original = manifest();
    let bytes = original.encode().unwrap();
    assert_eq!(InstanceManifest::decode(&bytes).unwrap(), original);
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    value["argv"] = json!(["--config", "x"]);
    assert!(InstanceManifest::decode(value.to_string().as_bytes()).is_err());
    assert!(!String::from_utf8(bytes).unwrap().contains("argv"));
}

#[test]
fn validation_refuses_untrustworthy_records() {
    let cases: Vec<fn(&mut InstanceManifest)> = vec![
        |m| m.manifest_version = 2,
        |m| m.pid = 0,
        |m| m.process_creation_filetime = 0,
        |m| m.config_digest = "A".repeat(64),
        |m| m.config_digest = "a".repeat(63),
        |m| m.executable.clear(),
        |m| m.config_path = "x\0y".into(),
        |m| m.env_names_set = vec!["TZ".into(), "RUST_LOG".into()],
        |m| m.env_names_set = vec!["BAD-NAME".into()],
        |m| m.tui = true,
        |m| m.restart_blockers = vec![RestartBlocker::Init],
    ];
    for (index, mutate) in cases.into_iter().enumerate() {
        let mut candidate = manifest();
        mutate(&mut candidate);
        assert!(candidate.validate().is_err(), "case {index} was accepted");
    }
}

#[test]
fn environment_references_are_found_anywhere_and_lookalikes_are_not() {
    let config = json!({
        "providers": [{"auth": {"api_key_ref": {"kind": "environment", "name": "OPENAI_KEY"}}}],
        "judge": {"provider_chain": [{"api_key_ref": {"kind": "file", "path": "C:/k.txt"}}]},
        "notifications": {"smtp": {"kind": "environment", "name": "SMTP_PASSWORD"}},
        "mcp": {"servers": [{"env": {"kind": "environment", "name": "X", "extra": 1}}]},
        "note": {"kind": "environment"}
    });
    let names: Vec<_> = referenced_env_names(&config).into_iter().collect();
    assert_eq!(names, ["OPENAI_KEY", "SMTP_PASSWORD"]);
}

#[test]
fn only_set_names_are_recorded_and_values_are_never_needed() {
    let config = json!({"a": {"kind": "environment", "name": "OPENAI_KEY"}});
    let set = env_names_set(&config, |name| {
        matches!(name, "OPENAI_KEY" | "RUST_LOG" | "HOME")
    });
    // HOME is baseline: present in every logon environment, never recorded.
    assert_eq!(set, ["OPENAI_KEY", "RUST_LOG"]);
    assert!(env_names_set(&json!({}), |_| false).is_empty());
}

#[test]
fn restart_blockers_follow_the_recorded_facts() {
    let serve = ServeOptions::default();
    assert!(restart_blockers(&serve, LaunchMode::Serve, &[]).is_empty());
    let tui = ServeOptions {
        tui: true,
        init: true,
        ..ServeOptions::default()
    };
    assert_eq!(
        restart_blockers(&tui, LaunchMode::BackgroundRun, &["TZ".into()]),
        [
            RestartBlocker::Tui,
            RestartBlocker::Init,
            RestartBlocker::EnvDependent,
            RestartBlocker::BackgroundRun
        ]
    );
}

/// The pinned lists equal the environment names that non-test proxy and core
/// sources read. `MW_*` names are reserved for test-only child-process markers
/// (each verified under `#[cfg(test)]` or `#[test]`, 2026-10-14). reqwest's
/// system-proxy and native-certificate names are read implicitly and therefore
/// listed by hand.
#[test]
fn env_reads_match_the_pinned_lists() {
    const IMPLICIT: &[&str] = &[
        "ALL_PROXY",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "SSL_CERT_DIR",
        "SSL_CERT_FILE",
        "all_proxy",
        "http_proxy",
        "https_proxy",
        "no_proxy",
    ];
    // Baseline names a dependency reads, not the proxy source: zbus (desktop
    // approval cards, Linux) finds the session bus through these.
    const IMPLICIT_BASELINE: &[&str] = &["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"];
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let pattern =
        regex::Regex::new(r#"(?:env::var(?:_os)?|var_os|env_path)\("([A-Za-z0-9_]+)"\)"#).unwrap();
    let mut found = BTreeSet::new();
    for root in ["proxy/src", "core/src"] {
        let mut stack = vec![crates.join(root)];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if path.is_dir() {
                    if name != "tests" {
                        stack.push(path);
                    }
                } else if name.ends_with(".rs") && !name.contains("test") {
                    let text = std::fs::read_to_string(&path).unwrap();
                    for capture in pattern.captures_iter(&text) {
                        found.insert(capture[1].to_owned());
                    }
                }
            }
        }
    }
    found.retain(|name| !name.starts_with("MW_"));
    let pinned: BTreeSet<String> = SESSION_ENV_NAMES
        .iter()
        .chain(BASELINE_ENV_NAMES)
        .filter(|name| !IMPLICIT.contains(name) && !IMPLICIT_BASELINE.contains(name))
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(
        found, pinned,
        "a new environment read needs SESSION_ENV_NAMES or BASELINE_ENV_NAMES"
    );
    for name in IMPLICIT {
        assert!(SESSION_ENV_NAMES.contains(name), "{name}");
    }
    for name in IMPLICIT_BASELINE {
        assert!(BASELINE_ENV_NAMES.contains(name), "{name}");
    }
    assert!(
        SESSION_ENV_NAMES
            .iter()
            .all(|name| !BASELINE_ENV_NAMES.contains(name))
    );
}

/// Literal released Windows v1 document: no new identity field is needed,
/// and writing it again must not add that optional field.
#[test]
fn released_windows_v1_golden_still_decodes_and_validates() {
    let golden = br#"{
  "manifest_version": 1,
  "pid": 4242,
  "process_creation_filetime": 133500000000000000,
  "executable": "C:\\Users\\u\\AppData\\Local\\Programs\\ModelWarden\\mw-proxy.exe",
  "config_path": "\\\\?\\C:\\Users\\u\\AppData\\Roaming\\modelwarden\\config.json",
  "config_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "listen_addr": "127.0.0.1:3758",
  "working_directory": "\\\\?\\C:\\Users\\u",
  "launch_mode": "serve",
  "host": null,
  "port": 3758,
  "tui": false,
  "init": false,
  "env_names_set": [],
  "restart_blockers": []
}
"#;
    let decoded = InstanceManifest::decode(golden).unwrap();
    assert_eq!(decoded, manifest());
    assert_eq!(decoded.encode().unwrap(), golden);
}

#[test]
fn unix_identity_is_explicit_and_cannot_be_mixed_with_filetime() {
    let mut candidate = manifest();
    candidate.unix_identity = Some(UnixIdentity {
        start_time_us: 123456789,
        device: 1,
        inode: 55,
    });
    assert!(candidate.validate().is_err());
    candidate.process_creation_filetime = 0;
    assert_eq!(
        InstanceManifest::decode(&candidate.encode().unwrap()).unwrap(),
        candidate
    );
    candidate.unix_identity.as_mut().unwrap().start_time_us = 0;
    assert!(candidate.validate().is_err());
    candidate.unix_identity.as_mut().unwrap().start_time_us = 123;
    candidate.unix_identity.as_mut().unwrap().inode = 0;
    assert!(candidate.validate().is_err());
}

#[test]
fn proxy_secret_sources_are_file_and_environment_only() {
    use mw_core::credentials::SecretReference;
    let file: SecretReference =
        serde_json::from_value(json!({"kind":"file","path":"/Users/tester/secret"})).unwrap();
    let environment: SecretReference =
        serde_json::from_value(json!({"kind":"environment","name":"EXAMPLE_SECRET"})).unwrap();
    assert!(matches!(file, SecretReference::File { .. }));
    assert!(matches!(environment, SecretReference::Environment { .. }));
    assert!(
        serde_json::from_value::<SecretReference>(json!({"kind":"keychain","name":"example.test"}))
            .is_err()
    );
}

#[test]
fn unix_tmpdir_is_forwarded_as_a_baseline_name_without_hiding_session_blockers() {
    let options = ServeOptions::default();
    let tmpdir = vec!["TMPDIR".to_owned()];
    assert!(unix_restart_blockers(&options, LaunchMode::Serve, &tmpdir).is_empty());
    let mut candidate = manifest();
    candidate.process_creation_filetime = 0;
    candidate.unix_identity = Some(UnixIdentity {
        start_time_us: 123,
        device: 1,
        inode: 2,
    });
    candidate.env_names_set = tmpdir.clone();
    assert!(candidate.validate().is_ok());
    candidate.env_names_set = vec!["RUST_LOG".into(), "TMPDIR".into()];
    assert_eq!(
        unix_restart_blockers(&options, LaunchMode::Serve, &candidate.env_names_set),
        vec![RestartBlocker::EnvDependent]
    );
    assert!(
        candidate.validate().is_err(),
        "session blocker cannot be omitted"
    );
    candidate.restart_blockers = vec![RestartBlocker::EnvDependent];
    assert!(candidate.validate().is_ok());
    // The released Windows rule is deliberately unchanged.
    assert_eq!(
        restart_blockers(&options, LaunchMode::Serve, &tmpdir),
        vec![RestartBlocker::EnvDependent]
    );
    candidate.unix_identity = None;
    candidate.process_creation_filetime = 123;
    candidate.env_names_set = tmpdir;
    candidate.restart_blockers.clear();
    assert!(candidate.validate().is_err());
}
