//! The audit-chain signing key in a configuration save: a key that cannot
//! sign an existing chain is refused, and the same key at another path is
//! allowed.
use super::{WatchedConfig, prepare, tests::runtime};
use crate::config_publication::ConfigApplyError;
use mw_core::{config::ModelWardenConfig, sensitive_file::write_sensitive_file_sync};

/// A configuration whose evidence chain is signed with the key at `key-a`.
fn chain_config(
    directory: &std::path::Path,
    path: &std::path::Path,
) -> (ModelWardenConfig, std::path::PathBuf) {
    let log_dir = directory.join("audit");
    let first_key = directory.join("key-a");
    let second_key = directory.join("key-b");
    let moved_key = directory.join("key-moved");
    mw_core::sensitive_file::write_sensitive_file_sync(&first_key, &[7u8; 32]).unwrap();
    mw_core::sensitive_file::write_sensitive_file_sync(&second_key, &[9u8; 32]).unwrap();
    // The same key at another path signs the same chain.
    mw_core::sensitive_file::write_sensitive_file_sync(&moved_key, &[7u8; 32]).unwrap();
    let writer = mw_core::audit_chain::AuditChainWriter::new_digest_only(
        &log_dir.join(mw_core::audit_chain::AuditChainName::Evidence.file_name()),
        ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]),
    )
    .unwrap();
    writer.append(&serde_json::json!({"step": 1})).unwrap();
    drop(writer);

    let mut config = ModelWardenConfig::default_valid();
    config.audit.enabled = true;
    config.audit.log_dir = log_dir.display().to_string();
    config.audit_chain.signing_key_path = first_key.display().to_string();
    config.logging.folder = directory.join("logs").display().to_string();
    write_sensitive_file_sync(path, &serde_json::to_vec(&config).unwrap()).unwrap();
    (config, second_key)
}

async fn signing_key_refusal(
    state: &super::AppState,
    baseline: &ModelWardenConfig,
    candidate: &ModelWardenConfig,
) -> Vec<String> {
    let _writer = state.config_write_lock.clone().lock_owned().await;
    match prepare(state, baseline, candidate.clone(), Default::default()).await {
        Err(ConfigApplyError::Validation(details)) => details,
        _ => panic!("the existing audit chain must reject a different or unreadable signing key"),
    }
}

#[tokio::test]
async fn a_config_save_with_a_mismatched_signing_key_is_refused() {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = temp.path().join("config.json");
    let (raw, second_key) = chain_config(temp.path(), &path);
    let state = runtime(&path, &raw);
    let mut candidate = raw.clone();
    candidate.audit_chain.signing_key_path = second_key.display().to_string();
    for baseline in [&raw, &candidate] {
        // The copied file can already name a bad key. Validation must compare
        // against the active chain even when the requested key matches the file.
        let before = serde_json::to_vec(baseline).unwrap();
        write_sensitive_file_sync(&path, &before).unwrap();
        let details = signing_key_refusal(&state, baseline, &candidate).await;
        assert!(
            details
                .iter()
                .any(|detail| detail.contains("audit chain is signed with a different key")),
            "{details:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(
            state.config.read().await.audit_chain.signing_key_path,
            raw.audit_chain.signing_key_path
        );
    }
    write_sensitive_file_sync(&path, &serde_json::to_vec(&raw).unwrap()).unwrap();

    let moved_key = temp.path().join("key-moved");
    let mut candidate = raw.clone();
    candidate.audit_chain.signing_key_path = moved_key.display().to_string();
    let watched = WatchedConfig::start(&state).await;
    let durable = serde_json::to_vec(&candidate).unwrap();
    let decision = watched.edit_bytes(&durable).await;
    assert_eq!(decision.apply_state, "applied", "{decision:?}");
    assert_eq!(std::fs::read(&path).unwrap(), durable);
    assert_eq!(
        state.config.read().await.audit_chain.signing_key_path,
        moved_key.display().to_string()
    );
    let saved: ModelWardenConfig = serde_json::from_slice(&durable).unwrap();
    assert_eq!(
        saved.audit_chain.signing_key_path,
        moved_key.display().to_string()
    );
}

/// A signing key that cannot be read leaves the existing chain unloadable, so
/// the save is refused the same way a mismatched key is.
#[tokio::test]
async fn a_config_save_with_an_unreadable_signing_key_is_refused() {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = temp.path().join("config.json");
    let (raw, _second_key) = chain_config(temp.path(), &path);
    let state = runtime(&path, &raw);

    // A key file that is not there, a key file of the wrong size, and a
    // cleared path (the implicit key file is absent beside the chain).
    let short_key = temp.path().join("key-short");
    mw_core::sensitive_file::write_sensitive_file_sync(&short_key, &[5u8; 31]).unwrap();
    for key_path in [
        temp.path().join("key-missing"),
        short_key,
        std::path::PathBuf::new(),
    ] {
        let mut candidate = raw.clone();
        candidate.audit_chain.signing_key_path = key_path.display().to_string();
        let details = signing_key_refusal(&state, &raw, &candidate).await;
        assert!(
            details.iter().any(|detail| {
                detail.contains(
                "audit chain can't be continued because the configured signing key can't be read"
            )
            }),
            "{details:?}"
        );
        assert!(
            !details
                .iter()
                .any(|detail| detail.contains(&key_path.display().to_string()))
                || key_path.display().to_string().is_empty(),
            "the refusal names no path: {details:?}"
        );
    }

    // The saved configuration keeps the key that signed the chain.
    let saved: ModelWardenConfig = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        saved.audit_chain.signing_key_path,
        raw.audit_chain.signing_key_path
    );
}
