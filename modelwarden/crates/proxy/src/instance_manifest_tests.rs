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
        tls_enabled: None,
        tls_cert_path: None,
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

/// Reviewer R4: the pinned lists equal the environment names that non-test proxy
/// and core sources read. `MW_*` names are reserved for test-only child-process
/// markers (each verified under `#[cfg(test)]` or `#[test]`, 2026-10-14).
/// reqwest's system-proxy and native-certificate names are read implicitly and
/// therefore listed by hand.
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
    // approval cards, Linux) finds the session bus through DBUS_SESSION_BUS_ADDRESS.
    const IMPLICIT_BASELINE: &[&str] = &["DBUS_SESSION_BUS_ADDRESS"];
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

#[tokio::test]
async fn tls_health_probe_verifies_pinned_self_signed_cert_and_refuses_http_fallback() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    let cert = params.self_signed(&key).unwrap();
    let cert_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        cert.der().as_ref(),
    );
    let cert_pem = format!("-----BEGIN CERTIFICATE-----\n{cert_b64}\n-----END CERTIFICATE-----\n");
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cert_path = dir.path().join("cert.pem");
    std::fs::write(&cert_path, cert_pem.as_bytes()).unwrap();

    let server_cfg = ServerConfig::builder_with_provider(mw_wrapper::tls::pqc_crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_cfg));
    let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let tls_task = tokio::spawn(async move {
        if let Ok((stream, _)) = tls_listener.accept().await
            && let Ok(mut tls) = acceptor.accept(stream).await
        {
            let mut buf = [0u8; 256];
            let _ = tls.read(&mut buf).await;
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}")
                .await;
            let _ = tls.shutdown().await;
        }
    });

    let plain_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_addr = plain_listener.local_addr().unwrap();
    let plain_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = plain_listener.accept().await {
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}")
                .await;
        }
    });

    let cfg_json = json!({
        "proxy": {"tls": {"enabled": true, "cert_path": cert_path.to_string_lossy()}}
    });
    let (tls_enabled, resolved_cert) = extract_manifest_tls_fields(&cfg_json, dir.path()).unwrap();
    assert_eq!(tls_enabled, Some(true));
    assert_eq!(
        resolved_cert.as_deref(),
        Some(std::fs::canonicalize(&cert_path).unwrap().to_str().unwrap())
    );

    let mut tls_manifest = manifest();
    tls_manifest.tls_enabled = tls_enabled;
    tls_manifest.tls_cert_path = resolved_cert;

    let (client, urls) = build_health_probe_plan(tls_addr, &tls_manifest).unwrap();
    assert!(urls.iter().all(|u| u.starts_with("https://")));
    let response = client.get(&urls[0]).send().await.unwrap();
    assert!(response.status().is_success());

    // TLS enabled must NOT fall back to plain HTTP even if a plain listener returns 200.
    let (client_no_fallback, plain_urls) =
        build_health_probe_plan(plain_addr, &tls_manifest).unwrap();
    assert!(plain_urls.iter().all(|u| u.starts_with("https://")));
    assert!(client_no_fallback.get(&plain_urls[0]).send().await.is_err());

    let _ = tokio::join!(tls_task, plain_task);
}
