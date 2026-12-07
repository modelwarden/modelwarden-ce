use mw_core::credentials::{
    CredentialError, DashboardAuthenticationConfig, MAX_PASSWORD_BYTES, MAX_SECRET_BYTES,
    SecretReference, SecretValue, hash_password, resolve_secret_reference, validate_dashboard_auth,
    validate_password_verifier, validate_secret_reference, verify_password,
};
use std::{path::Path, sync::OnceLock};

const PASSWORD: &str = "  synthetic-dashboard-password-ß  ";
const ENV_NAME: &str = "MW_CREDENTIAL_TEST_CHILD_VALUE";

fn verifier() -> &'static str {
    static VERIFIER: OnceLock<String> = OnceLock::new();
    VERIFIER.get_or_init(|| hash_password(PASSWORD).unwrap())
}

fn reference(path: &Path) -> SecretReference {
    SecretReference::File { path: path.into() }
}

fn write_secret(path: &Path, bytes: &[u8]) {
    #[cfg(windows)]
    mw_core::sensitive_file::write_sensitive_file_sync(path, bytes).unwrap();
    #[cfg(not(windows))]
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn passwords_use_random_salts_and_exact_bounded_inputs() {
    let first = verifier();
    let second = hash_password(PASSWORD).unwrap();
    assert_ne!(first, second);
    assert!(verify_password(PASSWORD, first));
    assert!(verify_password(PASSWORD, &second));
    assert!(!verify_password(PASSWORD.trim(), first));
    assert!(!verify_password("wrong-password", first));
    assert!(!verify_password(first, first));
    assert_eq!(hash_password(""), Err(CredentialError::PasswordSize));
    let oversized = "x".repeat(MAX_PASSWORD_BYTES + 1);
    assert_eq!(
        hash_password(&oversized),
        Err(CredentialError::PasswordSize)
    );
    assert!(!verify_password(&oversized, first));
    assert!(!verify_password("", first));
    let maximum = "x".repeat(MAX_PASSWORD_BYTES);
    assert!(verify_password(&maximum, &hash_password(&maximum).unwrap()));
}

#[test]
fn unsupported_or_unbounded_verifiers_are_rejected_before_hashing() {
    assert!(validate_password_verifier(verifier()).is_ok());
    for invalid in [
        String::new(),
        "a".repeat(513),
        verifier().replace("argon2id", "argon2i"),
        verifier().replace("v=19", "v=16"),
        verifier().replace("m=19456", "m=4294967295"),
        verifier().replace("m=19456", "m=8192"),
        verifier().replace("t=2", "t=4294967295"),
        verifier().replace("p=1", "p=32"),
        verifier().replace("p=1", "p=1,keyid=AAAA"),
        format!("{}$extra", verifier()),
        verifier().rsplit_once('$').unwrap().0.to_owned(),
    ] {
        assert_eq!(
            validate_password_verifier(&invalid),
            Err(CredentialError::InvalidVerifier)
        );
        assert!(!verify_password(PASSWORD, &invalid));
    }
    let parts: Vec<_> = verifier().split('$').collect();
    for (salt, output) in [("YWJjZGVmZ2hp", parts[5]), (parts[4], "YWJjZGVmZ2hp")] {
        let invalid = format!("$argon2id$v=19$m=19456,t=2,p=1${salt}${output}");
        assert_eq!(
            validate_password_verifier(&invalid),
            Err(CredentialError::InvalidVerifier)
        );
    }
}

#[test]
fn reference_schema_is_explicit_and_diagnostics_do_not_disclose_credentials() {
    for invalid in ["", "1BAD", "BAD-NAME", "BAD=NAME", "BAD\0NAME"] {
        assert_eq!(
            validate_secret_reference(&SecretReference::Environment {
                name: invalid.into()
            }),
            Err(CredentialError::InvalidReference)
        );
    }
    assert!(
        validate_secret_reference(&SecretReference::Environment {
            name: "_MW_key1".into()
        })
        .is_ok()
    );
    assert_eq!(
        validate_secret_reference(&reference(Path::new("relative-secret"))),
        Err(CredentialError::InvalidReference)
    );
    assert!(
        serde_json::from_value::<SecretReference>(serde_json::json!({
            "kind":"file", "path":"/tmp/synthetic-only", "unexpected":true
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<SecretReference>(serde_json::json!("secret://not-a-reference"))
            .is_err()
    );
    let mut config = DashboardAuthenticationConfig {
        version: 1,
        password_verifier: verifier().into(),
        admin_bearer_ref: SecretReference::Environment {
            name: ENV_NAME.into(),
        },
        legacy_admin_bearer: false,
    };
    assert!(validate_dashboard_auth(&config).is_ok());
    let debug = format!("{config:?}");
    assert!(!debug.contains(verifier()));
    assert!(!debug.contains(ENV_NAME));
    config.version = 2;
    assert_eq!(
        validate_dashboard_auth(&config),
        Err(CredentialError::InvalidVerifier)
    );
    let secret = SecretValue::new("synthetic-recoverable-canary".into()).unwrap();
    assert_eq!(secret.clone().expose(), "synthetic-recoverable-canary");
    assert!(!format!("{secret:?}").contains(secret.expose()));
    for invalid in [
        String::new(),
        "nul\0inside".into(),
        "x".repeat(MAX_SECRET_BYTES + 1),
    ] {
        assert_eq!(
            SecretValue::new(invalid).unwrap_err(),
            CredentialError::InvalidSecret
        );
    }
}

#[tokio::test]
async fn files_preserve_exact_secret_bytes_and_failed_reads_are_errors() {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    {
        std::fs::remove_dir(dir.path()).unwrap();
        mw_core::sensitive_file::create_private_directory(dir.path()).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = dir.path().join("synthetic-secret");
    write_secret(&path, b"  synthetic-file-secret\n");
    assert_eq!(
        resolve_secret_reference(&reference(&path))
            .await
            .unwrap()
            .expose(),
        "  synthetic-file-secret\n"
    );
    for bytes in [
        b"".as_slice(),
        b"invalid\0value",
        &[0xff, 0xfe],
        &vec![b'x'; MAX_SECRET_BYTES + 1],
    ] {
        write_secret(&path, bytes);
        assert_eq!(
            resolve_secret_reference(&reference(&path))
                .await
                .unwrap_err(),
            CredentialError::InvalidSecret
        );
    }
    write_secret(&path, &vec![b'x'; MAX_SECRET_BYTES]);
    assert_eq!(
        resolve_secret_reference(&reference(&path))
            .await
            .unwrap()
            .expose()
            .len(),
        MAX_SECRET_BYTES
    );
    std::fs::remove_file(&path).unwrap();
    let error = resolve_secret_reference(&reference(&path))
        .await
        .unwrap_err();
    assert_eq!(error, CredentialError::Unavailable);
    assert!(!error.to_string().contains("synthetic-secret"));
    assert!(
        resolve_secret_reference(&reference(dir.path()))
            .await
            .is_err()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn files_reject_symlinks_world_readable_secrets_and_nonregular_sources() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("synthetic-secret");
    write_secret(&path, b"synthetic-secret-canary");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(
        resolve_secret_reference(&reference(&path))
            .await
            .unwrap_err(),
        CredentialError::Unavailable
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.path().join("symlink");
    symlink(&path, &link).unwrap();
    assert_eq!(
        resolve_secret_reference(&reference(&link))
            .await
            .unwrap_err(),
        CredentialError::Unavailable
    );
    let fifo = dir.path().join("fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg("-m")
            .arg("600")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        resolve_secret_reference(&reference(&fifo))
            .await
            .unwrap_err(),
        CredentialError::InvalidSecret
    );
}

#[test]
fn environment_resolution_uses_a_child_process_without_mutating_global_test_state() {
    let executable = std::env::current_exe().unwrap();
    for value in [None, Some("  synthetic-environment-secret\n"), Some("")] {
        let mut child = std::process::Command::new(&executable);
        child
            .args(["--exact", "environment_child", "--nocapture"])
            .env("MW_CREDENTIAL_TEST_CHILD", "1")
            .env_remove(ENV_NAME);
        if let Some(value) = value {
            child.env(ENV_NAME, value);
        }
        let output = child.output().unwrap();
        assert!(
            output.status.success(),
            "isolated environment resolver test failed"
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-environment-secret"));
    }
}

#[test]
fn environment_child() {
    if std::env::var("MW_CREDENTIAL_TEST_CHILD").as_deref() != Ok("1") {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let result = runtime.block_on(resolve_secret_reference(&SecretReference::Environment {
        name: ENV_NAME.into(),
    }));
    match std::env::var(ENV_NAME) {
        Ok(value) if !value.is_empty() => assert_eq!(result.unwrap().expose(), value),
        Ok(_) => assert_eq!(result.unwrap_err(), CredentialError::InvalidSecret),
        Err(_) => assert_eq!(result.unwrap_err(), CredentialError::Unavailable),
    }
}

#[test]
fn config_rejects_plaintext_and_protected_authentication_hybrids() {
    let mut config = mw_core::config::ModelWardenConfig::default_valid();
    config.dashboard.authentication = Some(DashboardAuthenticationConfig {
        version: 1,
        password_verifier: verifier().into(),
        admin_bearer_ref: SecretReference::Environment {
            name: ENV_NAME.into(),
        },
        legacy_admin_bearer: true,
    });
    assert!(mw_core::config::validate_config(&config).is_ok());
    config.dashboard.password = PASSWORD.into();
    let error = mw_core::config::validate_config(&config)
        .unwrap_err()
        .to_string();
    assert!(!error.contains(PASSWORD));
    assert!(!error.contains(verifier()));
    config.dashboard.password.clear();
    config.dashboard.authentication.as_mut().unwrap().version = 99;
    assert!(mw_core::config::validate_config(&config).is_err());
    let legacy = serde_json::to_value(mw_core::config::ModelWardenConfig::default_valid()).unwrap();
    assert!(legacy["dashboard"].get("authentication").is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn staged_credentials_are_immutable_owner_only_and_reject_unsafe_directories() {
    use mw_core::credentials::{SecretValue, stage_config_secret};
    use std::os::unix::fs::{PermissionsExt, symlink};
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = directory.path().join("config.json");
    let first = stage_config_secret(
        &config,
        SecretValue::new("first-credential".into()).unwrap(),
    )
    .await
    .unwrap();
    let second = stage_config_secret(
        &config,
        SecretValue::new("second-credential".into()).unwrap(),
    )
    .await
    .unwrap();
    assert_ne!(first, second);
    assert_eq!(
        resolve_secret_reference(&first).await.unwrap().expose(),
        "first-credential"
    );
    assert_eq!(
        resolve_secret_reference(&second).await.unwrap().expose(),
        "second-credential"
    );
    let SecretReference::File { path } = &first else {
        panic!("file expected")
    };
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let store = path.parent().unwrap();
    assert_eq!(
        std::fs::metadata(store).unwrap().permissions().mode() & 0o777,
        0o700
    );
    std::fs::set_permissions(store, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(
        stage_config_secret(
            &config,
            SecretValue::new("rejected-credential".into()).unwrap()
        )
        .await
        .is_err()
    );
    std::fs::set_permissions(store, std::fs::Permissions::from_mode(0o700)).unwrap();
    let aliased_config = directory.path().join("aliased.json");
    symlink(store, directory.path().join("aliased.json.credentials")).unwrap();
    assert!(
        stage_config_secret(
            &aliased_config,
            SecretValue::new("rejected-credential".into()).unwrap()
        )
        .await
        .is_err()
    );
    // An ancestor others can write. Group write alone is the user's own on
    // Linux when the group is the user's private group (umask 002; Reviewer
    // Reviewer/Home-restart-notice #2721), so the shared-group refusal is pinned
    // with injected accounts in the protected backend's unit tests.
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(
        stage_config_secret(
            &config,
            SecretValue::new("rejected-credential".into()).unwrap()
        )
        .await
        .is_err()
    );
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
}
