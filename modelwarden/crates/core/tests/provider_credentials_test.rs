use mw_core::{
    config::{
        ModelWardenConfig, ProviderAccountConfig, ProviderAuthStyle, ProviderConfig,
        ProviderModelConfig, ProviderTransportConfig, validate_config,
    },
    credentials::{CredentialError, SecretReference},
    provider_credentials::{PreparedProviderCredentials, ProviderCredentialState},
    sensitive_file::{create_private_directory, write_sensitive_file_sync},
    types::{ProviderAuthConfig, ProviderFormat},
};
use std::{collections::BTreeMap, path::Path};

fn private_tempdir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::remove_dir(directory.path()).unwrap();
    create_private_directory(directory.path()).unwrap();
    directory
}

#[tokio::test]
async fn explicit_account_reload_is_atomic_and_does_not_reread_other_accounts() {
    use std::sync::Arc;
    let directory = private_tempdir();
    let primary = directory.path().join("reload-primary");
    let additional = directory.path().join("reload-additional");
    let sibling = directory.path().join("reload-sibling");
    write_secret(&primary, "OLD_PRIMARY");
    write_secret(&additional, "OLD_ADDITIONAL");
    write_secret(&sibling, "SIBLING");
    let mut config = config_with_account(
        "account",
        referenced_account(
            Some(file_reference(&primary)),
            vec![file_reference(&additional)],
            ProviderAuthStyle::Bearer,
        ),
    );
    config.provider_accounts.insert(
        "sibling".into(),
        referenced_account(
            Some(file_reference(&sibling)),
            vec![],
            ProviderAuthStyle::Bearer,
        ),
    );
    config.provider_accounts.insert(
        "unavailable".into(),
        referenced_account(
            Some(file_reference(&directory.path().join("missing"))),
            vec![],
            ProviderAuthStyle::Bearer,
        ),
    );
    let first = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    write_secret(&primary, "NEW_PRIMARY");
    write_secret(&additional, "NEW_ADDITIONAL");
    std::fs::remove_file(sibling).unwrap();
    let ordinary = PreparedProviderCredentials::prepare_update(&config, first.clone())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&first, &ordinary));
    let next =
        PreparedProviderCredentials::prepare_account_reload(&config, first.clone(), "account")
            .await
            .unwrap();
    assert!(!Arc::ptr_eq(&first, &next));
    assert_eq!(
        next.account_pool(&config, "account")
            .unwrap()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        vec!["NEW_PRIMARY", "NEW_ADDITIONAL"]
    );
    assert_eq!(
        first
            .account_pool(&config, "account")
            .unwrap()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        vec!["OLD_PRIMARY", "OLD_ADDITIONAL"]
    );
    assert_eq!(
        next.account_pool(&config, "sibling")
            .unwrap()
            .unwrap()
            .primary(),
        "SIBLING"
    );
    assert!(next.account_pool(&config, "unavailable").is_err());
    write_secret(&primary, "UNPUBLISHED_PRIMARY");
    std::fs::remove_file(additional).unwrap();
    assert!(
        PreparedProviderCredentials::prepare_account_reload(&config, next.clone(), "account")
            .await
            .is_err()
    );
    assert_eq!(
        next.account_pool(&config, "account")
            .unwrap()
            .unwrap()
            .primary(),
        "NEW_PRIMARY"
    );
    assert!(
        PreparedProviderCredentials::prepare_account_reload(
            &config,
            next.clone(),
            "missing-account"
        )
        .await
        .is_err()
    );
    config
        .provider_accounts
        .get_mut("account")
        .unwrap()
        .transports
        .values_mut()
        .for_each(|transport| transport.auth_style = ProviderAuthStyle::None);
    assert!(
        PreparedProviderCredentials::prepare_account_reload(&config, next, "account")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn settings_update_retains_unchanged_sources_and_generation() {
    use std::sync::Arc;
    let directory = private_tempdir();
    let source = directory.path().join("provider.secret");
    write_secret(&source, "ADMITTED_A");
    let mut config = config_with_account(
        "account",
        referenced_account(
            Some(file_reference(&source)),
            vec![],
            ProviderAuthStyle::Bearer,
        ),
    );
    let first = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    write_secret(&source, "EXTERNAL_B");
    config
        .provider_accounts
        .get_mut("account")
        .unwrap()
        .display_name = "Renamed".into();
    config.audit.log_allowed = !config.audit.log_allowed;
    let unchanged = PreparedProviderCredentials::prepare_update(&config, first.clone())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&first, &unchanged));
    assert_eq!(
        unchanged
            .account_pool(&config, "account")
            .unwrap()
            .unwrap()
            .primary(),
        "ADMITTED_A"
    );
    std::fs::remove_file(source).unwrap();
    let no_source = PreparedProviderCredentials::prepare_update(&config, unchanged.clone())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&unchanged, &no_source));
}

#[tokio::test]
async fn settings_update_prepares_changed_owners_atomically_without_reloading_siblings() {
    use std::sync::Arc;
    let directory = private_tempdir();
    let original_path = directory.path().join("original.secret");
    let next_path = directory.path().join("replacement.secret");
    write_secret(&original_path, "ORIGINAL");
    write_secret(&next_path, "REPLACEMENT");
    let mut config = config_with_account(
        "original",
        referenced_account(
            Some(file_reference(&original_path)),
            vec![],
            ProviderAuthStyle::Bearer,
        ),
    );
    let state =
        ProviderCredentialState::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    let original = state.snapshot();
    std::fs::remove_file(original_path).unwrap();
    config.provider_accounts.insert(
        "added".into(),
        referenced_account(
            Some(file_reference(&next_path)),
            vec![],
            ProviderAuthStyle::Bearer,
        ),
    );
    let next = PreparedProviderCredentials::prepare_update(&config, original.clone())
        .await
        .unwrap();
    assert!(!Arc::ptr_eq(&original, &next));
    assert_eq!(
        next.account_pool(&config, "original")
            .unwrap()
            .unwrap()
            .primary(),
        "ORIGINAL"
    );
    assert_eq!(
        next.account_pool(&config, "added")
            .unwrap()
            .unwrap()
            .primary(),
        "REPLACEMENT"
    );
    assert!(
        Arc::ptr_eq(&original, &state.snapshot()),
        "preparation must not publish"
    );
    state.apply_snapshot(next.clone());
    config
        .provider_accounts
        .get_mut("added")
        .unwrap()
        .api_key_refs
        .push(file_reference(&directory.path().join("absent")));
    assert!(
        PreparedProviderCredentials::prepare_update(&config, next.clone())
            .await
            .is_err()
    );
    assert!(Arc::ptr_eq(&next, &state.snapshot()));
    config.provider_accounts.remove("added");
    let removed = PreparedProviderCredentials::prepare_update(&config, next)
        .await
        .unwrap();
    assert!(removed.ensure_ready(&config).is_ok());
}

#[tokio::test]
async fn unavailable_startup_account_does_not_block_unrelated_repairs() {
    use std::sync::Arc;
    let directory = private_tempdir();
    let missing = directory.path().join("absent");
    let available = directory.path().join("good.secret");
    write_secret(&available, "GOOD");
    let mut config = config_with_account(
        "unavailable",
        referenced_account(
            Some(file_reference(&missing)),
            vec![],
            ProviderAuthStyle::Bearer,
        ),
    );
    let startup = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    config.provider_accounts.insert(
        "new".into(),
        referenced_account(
            Some(file_reference(&available)),
            vec![],
            ProviderAuthStyle::Bearer,
        ),
    );
    let updated = PreparedProviderCredentials::prepare_update(&config, startup)
        .await
        .unwrap();
    assert!(updated.account_pool(&config, "unavailable").is_err());
    assert_eq!(
        updated
            .account_pool(&config, "new")
            .unwrap()
            .unwrap()
            .primary(),
        "GOOD"
    );
    config
        .provider_accounts
        .get_mut("unavailable")
        .unwrap()
        .api_key_ref = Some(file_reference(&available));
    let repaired = PreparedProviderCredentials::prepare_update(&config, updated)
        .await
        .unwrap();
    assert!(repaired.ensure_ready(&config).is_ok());
}

const ENV_NAME: &str = "MW_I08_B2_PROVIDER_KEY";
const CHILD_MARKER: &str = "MW_I08_B2_PROVIDER_CHILD";

#[test]
fn resolved_provider_debug_omits_primary_pool_endpoint_and_oauth_material() {
    let provider = ProviderConfig {
        api_key: "PRIMARY_DEBUG_CANARY".into(),
        api_keys: vec!["POOL_DEBUG_CANARY".into()],
        endpoint: "https://provider.example/ENDPOINT_DEBUG_CANARY".into(),
        auth: Some(ProviderAuthConfig::OpenAiOAuth {
            credential_ref: "OAUTH_DEBUG_CANARY".into(),
        }),
        ..Default::default()
    };
    let entry = mw_core::types::ProviderEntry {
        api_key: provider.api_key.clone(),
        api_keys: provider.api_keys.clone(),
        endpoint: provider.endpoint.clone(),
        auth: provider.auth.clone(),
        ..Default::default()
    };
    for debug in [format!("{provider:?}"), format!("{entry:?}")] {
        assert!(!debug.contains("DEBUG_CANARY"));
        assert!(debug.contains("[REDACTED]"));
    }
}

fn file_reference(path: &Path) -> SecretReference {
    SecretReference::File {
        path: path.to_owned(),
    }
}

fn write_secret(path: &Path, value: &str) {
    write_sensitive_file_sync(path, value.as_bytes()).unwrap();
}

fn transport(auth_style: ProviderAuthStyle) -> ProviderTransportConfig {
    ProviderTransportConfig {
        endpoint: "https://provider.example/v1".into(),
        format: ProviderFormat::OpenAI,
        auth_style,
        post_quantum_key_exchange: None,
        session_header: None,
    }
}

fn referenced_account(
    primary: Option<SecretReference>,
    additional: Vec<SecretReference>,
    auth_style: ProviderAuthStyle,
) -> ProviderAccountConfig {
    ProviderAccountConfig {
        display_name: "Synthetic provider".into(),
        api_key_ref: primary,
        api_key_refs: additional,
        transports: BTreeMap::from([("chat".into(), transport(auth_style))]),
        ..ProviderAccountConfig::default()
    }
}

fn config_with_account(id: &str, account: ProviderAccountConfig) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.provider_accounts.insert(id.into(), account);
    config
}

#[tokio::test]
async fn referenced_pool_preserves_primary_and_deduplicated_key_order() {
    let directory = private_tempdir();
    let primary = directory.path().join("primary.secret");
    let second = directory.path().join("second.secret");
    let duplicate = directory.path().join("duplicate.secret");
    write_secret(&primary, "  PRIMARY_KEY  ");
    write_secret(&second, " SECONDARY_KEY ");
    write_secret(&duplicate, "PRIMARY_KEY");

    let config = config_with_account(
        "referenced",
        referenced_account(
            Some(file_reference(&primary)),
            vec![file_reference(&second), file_reference(&duplicate)],
            ProviderAuthStyle::Bearer,
        ),
    );
    let prepared = PreparedProviderCredentials::prepare(&config).await.unwrap();
    let pool = prepared
        .account_pool(&config, "referenced")
        .unwrap()
        .unwrap();
    assert_eq!(pool.primary(), "  PRIMARY_KEY  ");
    assert_eq!(
        pool.keys().collect::<Vec<_>>(),
        vec!["PRIMARY_KEY", "SECONDARY_KEY"]
    );
    assert_eq!(pool.keys().len(), 2);
    assert!(prepared.ensure_ready(&config).is_ok());

    let pool_primary_absent = directory.path().join("pool-a.secret");
    let pool_second = directory.path().join("pool-b.secret");
    write_secret(&pool_primary_absent, " POOL_A ");
    write_secret(&pool_second, "POOL_B");
    let pool_only = config_with_account(
        "pool-only",
        referenced_account(
            None,
            vec![
                file_reference(&pool_primary_absent),
                file_reference(&pool_second),
            ],
            ProviderAuthStyle::XApiKey,
        ),
    );
    let prepared = PreparedProviderCredentials::prepare_sync(&pool_only).unwrap();
    let pool = prepared
        .account_pool(&pool_only, "pool-only")
        .unwrap()
        .unwrap();
    assert_eq!(pool.primary(), "");
    assert_eq!(pool.keys().collect::<Vec<_>>(), vec!["POOL_A", "POOL_B"]);
}

/// A key file written with `echo key > file` ends in one line break (reviewer's
/// K1 live check, 2026-10-18): it used to make the whole pool unavailable.
#[tokio::test]
async fn one_trailing_line_break_in_a_key_file_is_not_part_of_the_key() {
    let directory = private_tempdir();
    let unix = directory.path().join("unix.secret");
    let windows = directory.path().join("windows.secret");
    write_secret(&unix, "UNIX_KEY\n");
    write_secret(&windows, "WINDOWS_KEY\r\n");
    let config = config_with_account(
        "echoed",
        referenced_account(
            Some(file_reference(&unix)),
            vec![file_reference(&windows)],
            ProviderAuthStyle::Bearer,
        ),
    );
    let prepared = PreparedProviderCredentials::prepare(&config).await.unwrap();
    let pool = prepared.account_pool(&config, "echoed").unwrap().unwrap();
    assert_eq!(
        pool.keys().collect::<Vec<_>>(),
        vec!["UNIX_KEY", "WINDOWS_KEY"]
    );
    // The slots keep their exact bytes for migration and rollback.
    assert_eq!(pool.primary_slot(), Some("UNIX_KEY\n"));
    assert!(prepared.ensure_ready(&config).is_ok());

    // Only one line break is forgiven; any other control character, or a
    // line break inside the key, still refuses the whole pool.
    for bad in ["SPLIT\nKEY", "TWO_BREAKS\n\n", "TAB\tKEY", "BELL\u{7}"] {
        let path = directory.path().join("bad.secret");
        write_secret(&path, bad);
        let config = config_with_account(
            "bad",
            referenced_account(
                Some(file_reference(&path)),
                vec![],
                ProviderAuthStyle::Bearer,
            ),
        );
        let prepared = PreparedProviderCredentials::prepare(&config).await.unwrap();
        assert!(
            prepared.account_pool(&config, "bad").is_err(),
            "{bad:?} must keep the pool unavailable"
        );
    }
}

#[tokio::test]
async fn one_unavailable_member_invalidates_only_its_complete_account_pool() {
    let directory = private_tempdir();
    let good = directory.path().join("good.secret");
    let bad_primary = directory.path().join("bad-primary.secret");
    let missing = directory.path().join("missing.secret");
    write_secret(&good, "GOOD_ACCOUNT_KEY");
    write_secret(&bad_primary, "BAD_ACCOUNT_PRIMARY");

    let mut config = ModelWardenConfig::default_valid();
    config.provider_accounts.insert(
        "good".into(),
        referenced_account(
            Some(file_reference(&good)),
            Vec::new(),
            ProviderAuthStyle::Bearer,
        ),
    );
    config.provider_accounts.insert(
        "partial".into(),
        referenced_account(
            Some(file_reference(&bad_primary)),
            vec![file_reference(&missing)],
            ProviderAuthStyle::Bearer,
        ),
    );

    let prepared = PreparedProviderCredentials::prepare(&config).await.unwrap();
    assert_eq!(
        prepared
            .account_pool(&config, "good")
            .unwrap()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        vec!["GOOD_ACCOUNT_KEY"]
    );
    assert!(prepared.account_pool(&config, "partial").is_err());
    assert_eq!(
        prepared.ensure_ready(&config),
        Err(CredentialError::Unavailable)
    );
    let diagnostic = format!("{prepared:?}");
    assert!(!diagnostic.contains("GOOD_ACCOUNT_KEY"));
    assert!(!diagnostic.contains("BAD_ACCOUNT_PRIMARY"));
    assert!(!diagnostic.contains("missing.secret"));
}

#[tokio::test]
async fn explicitly_unauthenticated_dormant_references_are_not_opened() {
    let directory = private_tempdir();
    let missing = directory.path().join("must-not-be-opened.secret");
    let mut config = config_with_account(
        "dormant",
        referenced_account(
            Some(file_reference(&missing)),
            Vec::new(),
            ProviderAuthStyle::None,
        ),
    );
    let prepared = PreparedProviderCredentials::prepare(&config).await.unwrap();
    assert!(prepared.ensure_ready(&config).is_ok());
    assert!(prepared.account_pool(&config, "dormant").unwrap().is_none());

    config
        .provider_accounts
        .get_mut("dormant")
        .unwrap()
        .transports
        .get_mut("chat")
        .unwrap()
        .auth_style = ProviderAuthStyle::Bearer;
    assert!(prepared.account_pool(&config, "dormant").is_err());
    assert!(prepared.ensure_ready(&config).is_err());
}

#[test]
fn validation_rejects_literal_or_oauth_reference_hybrids() {
    let reference = SecretReference::Environment {
        name: "MW_I08_B2_NEVER_RESOLVED".into(),
    };
    let valid = config_with_account(
        "valid",
        referenced_account(
            Some(reference.clone()),
            Vec::new(),
            ProviderAuthStyle::Bearer,
        ),
    );
    assert!(
        validate_config(&valid).is_ok(),
        "reference validation must not resolve the absent environment source"
    );
    let mut literal = referenced_account(
        Some(reference.clone()),
        Vec::new(),
        ProviderAuthStyle::Bearer,
    );
    literal.api_key = "LITERAL_PRIMARY_CANARY".into();
    assert!(validate_config(&config_with_account("literal", literal)).is_err());

    let mut literal_pool =
        referenced_account(None, vec![reference.clone()], ProviderAuthStyle::Bearer);
    literal_pool.api_keys = vec!["LITERAL_POOL_CANARY".into()];
    assert!(validate_config(&config_with_account("literal-pool", literal_pool)).is_err());

    let mut oauth = referenced_account(Some(reference), Vec::new(), ProviderAuthStyle::Bearer);
    oauth.auth = Some(ProviderAuthConfig::OpenAiOAuth {
        credential_ref: "synthetic-oauth".into(),
    });
    assert!(validate_config(&config_with_account("oauth", oauth)).is_err());
}

#[tokio::test]
async fn prepared_identity_rejects_moved_or_changed_reference_owners() {
    let directory = private_tempdir();
    let first = directory.path().join("first.secret");
    let second = directory.path().join("second.secret");
    write_secret(&first, "FIRST_OWNER_KEY");
    write_secret(&second, "SECOND_OWNER_KEY");
    let config = config_with_account(
        "original",
        referenced_account(
            Some(file_reference(&first)),
            Vec::new(),
            ProviderAuthStyle::Bearer,
        ),
    );
    let prepared = PreparedProviderCredentials::prepare(&config).await.unwrap();

    let mut moved = config.clone();
    let account = moved.provider_accounts.remove("original").unwrap();
    moved.provider_accounts.insert("moved".into(), account);
    assert!(prepared.account_pool(&moved, "moved").is_err());

    let mut changed = config.clone();
    changed
        .provider_accounts
        .get_mut("original")
        .unwrap()
        .api_key_ref = Some(file_reference(&second));
    assert!(prepared.account_pool(&changed, "original").is_err());
    assert!(prepared.ensure_ready(&changed).is_err());

    let mut changed_usage = config.clone();
    changed_usage
        .provider_accounts
        .get_mut("original")
        .unwrap()
        .transports
        .get_mut("chat")
        .unwrap()
        .auth_style = ProviderAuthStyle::XApiKey;
    assert!(
        prepared.account_pool(&changed_usage, "original").is_err(),
        "a prepared pool must stay bound to the owning account shape"
    );

    let mut repointed = config.clone();
    repointed
        .provider_accounts
        .get_mut("original")
        .unwrap()
        .transports
        .get_mut("chat")
        .unwrap()
        .endpoint = "https://other-provider.example/v1".into();
    assert!(prepared.account_pool(&repointed, "original").is_err());
    assert!(prepared.ensure_ready(&repointed).is_err());
}

#[tokio::test]
async fn literal_accounts_need_no_prepared_pool_and_locked_state_fails_closed_for_refs() {
    let mut literal = referenced_account(None, Vec::new(), ProviderAuthStyle::Bearer);
    literal.api_key = "LITERAL_ACCOUNT_KEY".into();
    let literal = config_with_account("literal", literal);
    let prepared = PreparedProviderCredentials::prepare(&literal)
        .await
        .unwrap();
    assert!(
        prepared
            .account_pool(&literal, "literal")
            .unwrap()
            .is_none()
    );
    assert!(prepared.ensure_ready(&literal).is_ok());

    let referenced = config_with_account(
        "referenced",
        referenced_account(
            Some(SecretReference::Environment {
                name: "MW_I08_B2_LOCKED_REFERENCE".into(),
            }),
            Vec::new(),
            ProviderAuthStyle::Bearer,
        ),
    );
    let locked = ProviderCredentialState::locked();
    assert!(
        locked
            .snapshot()
            .account_pool(&referenced, "referenced")
            .is_err()
    );
    assert!(locked.snapshot().ensure_ready(&referenced).is_err());
}

#[test]
fn metadata_projection_and_legacy_migration_do_not_inherit_protected_authority() {
    let protected_reference = SecretReference::File {
        path: "/owned/provider-reference-canary".into(),
    };
    let mut config = config_with_account(
        "protected",
        referenced_account(
            Some(protected_reference),
            Vec::new(),
            ProviderAuthStyle::Bearer,
        ),
    );
    config.provider_models.insert(
        "protected-model".into(),
        ProviderModelConfig {
            account_ref: "protected".into(),
            transport_ref: "chat".into(),
            model: "synthetic-model".into(),
            ..ProviderModelConfig::default()
        },
    );
    let binding = ProviderConfig::reference("protected-model", 17);
    assert!(config.resolve_provider_config(&binding).is_err());
    let metadata = config.resolve_provider_metadata(&binding).unwrap();
    assert_eq!(metadata.endpoint, "https://provider.example/v1");
    assert_eq!(metadata.model, "synthetic-model");
    assert_eq!(metadata.priority, 17);
    assert_eq!(metadata.auth_style, Some(ProviderAuthStyle::Bearer));
    assert!(metadata.api_key.is_empty());
    assert!(metadata.api_keys.is_empty());

    config.route.insert(
        "legacy".into(),
        vec![ProviderConfig {
            name: "legacy-empty".into(),
            endpoint: "https://provider.example/v1".into(),
            api_key: String::new(),
            format: ProviderFormat::OpenAI,
            priority: 1,
            model: "legacy-model".into(),
            auth_style: Some(ProviderAuthStyle::Bearer),
            ..ProviderConfig::default()
        }],
    );
    let report = config.migrate_legacy_provider_config();
    assert_eq!(report.route_entries_migrated, 1);
    assert_eq!(report.accounts_created, 1);
    let migrated = &config.route["legacy"][0];
    assert_ne!(config.provider_account_ref(migrated), Some("protected"));
    assert!(config.provider_accounts["protected"].uses_secret_references());
}

#[tokio::test]
async fn state_rotation_retains_admitted_snapshots_and_failed_replacement_keeps_current() {
    let directory = private_tempdir();
    let source = directory.path().join("provider.secret");
    write_secret(&source, "PROVIDER_KEY_A");
    let config = config_with_account(
        "account",
        referenced_account(
            Some(file_reference(&source)),
            Vec::new(),
            ProviderAuthStyle::Bearer,
        ),
    );
    let state =
        ProviderCredentialState::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    let admitted = state.snapshot();

    write_secret(&source, "PROVIDER_KEY_B");
    assert_eq!(
        state
            .snapshot()
            .account_pool(&config, "account")
            .unwrap()
            .unwrap()
            .primary(),
        "PROVIDER_KEY_A"
    );
    let replacement = PreparedProviderCredentials::prepare(&config).await.unwrap();
    assert!(replacement.ensure_ready(&config).is_ok());
    state.apply(replacement);
    assert_eq!(
        state
            .snapshot()
            .account_pool(&config, "account")
            .unwrap()
            .unwrap()
            .primary(),
        "PROVIDER_KEY_B"
    );
    assert_eq!(
        admitted
            .account_pool(&config, "account")
            .unwrap()
            .unwrap()
            .primary(),
        "PROVIDER_KEY_A"
    );

    std::fs::remove_file(&source).unwrap();
    let unavailable = PreparedProviderCredentials::prepare(&config).await.unwrap();
    assert!(unavailable.ensure_ready(&config).is_err());
    assert_eq!(
        state
            .snapshot()
            .account_pool(&config, "account")
            .unwrap()
            .unwrap()
            .primary(),
        "PROVIDER_KEY_B"
    );
}

#[tokio::test]
async fn absent_schema_and_opaque_diagnostics_do_not_disclose_refs_or_keys() {
    let plain = ProviderAccountConfig::default();
    let value = serde_json::to_value(&plain).unwrap();
    assert!(value.get("api_key_ref").is_none());
    assert!(value.get("api_key_refs").is_none());

    let directory = private_tempdir();
    let source = directory.path().join("source-coordinate-canary.secret");
    write_secret(&source, "PROVIDER_DIAGNOSTIC_KEY_CANARY");
    let config = config_with_account(
        "diagnostic",
        referenced_account(
            Some(file_reference(&source)),
            Vec::new(),
            ProviderAuthStyle::Bearer,
        ),
    );
    let prepared = PreparedProviderCredentials::prepare(&config).await.unwrap();
    let state = ProviderCredentialState::new(prepared);
    let diagnostic = format!(
        "{:?} {:?} {:?}",
        config.provider_accounts["diagnostic"],
        state,
        state.snapshot()
    );
    assert!(!diagnostic.contains("PROVIDER_DIAGNOSTIC_KEY_CANARY"));
    assert!(!diagnostic.contains("source-coordinate-canary"));
}

#[tokio::test]
async fn blank_control_and_non_header_sources_are_retained_as_account_errors() {
    let directory = private_tempdir();
    let source = directory.path().join("invalid.secret");
    let config = config_with_account(
        "invalid",
        referenced_account(
            Some(file_reference(&source)),
            Vec::new(),
            ProviderAuthStyle::Bearer,
        ),
    );
    // One trailing line break ("key\n", "key\r\n") is accepted since
    // 2026-10-18: after the account trim it is a valid header value (see
    // one_trailing_line_break_in_a_key_file_is_not_part_of_the_key). A lone
    // "\r", a tab, NUL or a second line break is still a control character.
    for value in ["", "   ", "key\n\n", "key\r", "key\t", "key\0", "clé"] {
        write_secret(&source, value);
        let asynchronous = PreparedProviderCredentials::prepare(&config).await.unwrap();
        assert!(asynchronous.account_pool(&config, "invalid").is_err());
        assert!(asynchronous.ensure_ready(&config).is_err());
        let synchronous = PreparedProviderCredentials::prepare_sync(&config).unwrap();
        assert!(synchronous.account_pool(&config, "invalid").is_err());
        assert!(synchronous.ensure_ready(&config).is_err());
    }
}

#[test]
fn environment_reference_runs_in_an_isolated_child() {
    if std::env::var_os(CHILD_MARKER).is_some() {
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "environment_reference_child", "--nocapture"])
        .env(CHILD_MARKER, "1")
        .env(ENV_NAME, "  ENVIRONMENT_PROVIDER_KEY  ")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "isolated environment provider test failed"
    );
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.contains("ENVIRONMENT_PROVIDER_KEY"));
}

#[test]
fn environment_reference_child() {
    if std::env::var_os(CHILD_MARKER).is_none() {
        return;
    }
    let config = config_with_account(
        "environment",
        referenced_account(
            Some(SecretReference::Environment {
                name: ENV_NAME.into(),
            }),
            Vec::new(),
            ProviderAuthStyle::Bearer,
        ),
    );
    let prepared = PreparedProviderCredentials::prepare_sync(&config).unwrap();
    let pool = prepared
        .account_pool(&config, "environment")
        .unwrap()
        .unwrap();
    assert_eq!(pool.primary(), "  ENVIRONMENT_PROVIDER_KEY  ");
    assert_eq!(
        pool.keys().collect::<Vec<_>>(),
        vec!["ENVIRONMENT_PROVIDER_KEY"]
    );
    assert!(prepared.ensure_ready(&config).is_ok());
}

#[tokio::test]
async fn admitted_raw_slots_survive_external_changes_and_keep_duplicates() {
    let directory = private_tempdir();
    let a = directory.path().join("a.secret");
    let b = directory.path().join("b.secret");
    write_secret(&a, " PRIMARY ");
    write_secret(&b, " EXTRA ");
    let config = config_with_account(
        "account",
        referenced_account(
            Some(file_reference(&a)),
            vec![file_reference(&b), file_reference(&b)],
            ProviderAuthStyle::Bearer,
        ),
    );
    let prepared = PreparedProviderCredentials::prepare(&config).await.unwrap();
    write_secret(&a, "EXTERNAL_A");
    std::fs::remove_file(b).unwrap();
    let pool = prepared.account_pool(&config, "account").unwrap().unwrap();
    assert_eq!(pool.primary_slot(), Some(" PRIMARY "));
    assert_eq!(
        pool.additional_slots().collect::<Vec<_>>(),
        vec![" EXTRA ", " EXTRA "]
    );
    assert_eq!(pool.keys().collect::<Vec<_>>(), vec!["PRIMARY", "EXTRA"]);
    assert_eq!(format!("{pool:?}"), "PreparedAccountPool([REDACTED])");
}
