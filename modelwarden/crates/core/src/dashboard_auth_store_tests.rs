//! Store, load and the one-time startup migration (plan
//! `dashboard-auth-store.md` R6–R8). Every file is written through the
//! protected writers, as the proxy writes them.

use super::*;
use crate::credentials::{SecretReference, hash_password};

fn auth(password: &str, bearer: &Path) -> DashboardAuthenticationConfig {
    DashboardAuthenticationConfig {
        version: 1,
        password_verifier: hash_password(password).unwrap(),
        admin_bearer_ref: SecretReference::File {
            path: bearer.to_path_buf(),
        },
        legacy_admin_bearer: false,
    }
}

struct Install {
    _dir: tempfile::TempDir,
    config: PathBuf,
    paths: StorePaths,
    bearer: PathBuf,
}

/// A folder the protected-file backend accepts, as a real config folder is.
pub(crate) fn private_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::remove_dir(dir.path()).unwrap();
    crate::sensitive_file::create_private_directory(dir.path()).unwrap();
    dir
}

fn install() -> Install {
    let dir = private_tempdir();
    let config = dir.path().join("config.json");
    let paths = StorePaths::for_config(&config).unwrap();
    let bearer = std::fs::canonicalize(dir.path())
        .unwrap()
        .join("bearer.secret");
    Install {
        _dir: dir,
        config,
        paths,
        bearer,
    }
}

fn write_config(path: &Path, document: &serde_json::Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(document).unwrap();
    bytes.push(b'\n');
    crate::sensitive_file::write_sensitive_file_sync(path, &bytes).unwrap();
    bytes
}

fn read(path: &Path) -> Vec<u8> {
    crate::sensitive_file::read_sensitive_file_sync(path, 1 << 20)
        .unwrap()
        .as_slice()
        .to_vec()
}

fn config_with(authentication: &DashboardAuthenticationConfig) -> serde_json::Value {
    serde_json::json!({
        "listen": "127.0.0.1:1",
        "dashboard": {
            "host": "127.0.0.1",
            "authentication": serde_json::to_value(authentication).unwrap(),
            "onboarding": {"enabled": false, "completed": true}
        },
        "providers": []
    })
}

#[test]
fn the_store_sits_beside_the_resolved_config_named_after_it() {
    let install = install();
    let folder = std::fs::canonicalize(install.config.parent().unwrap()).unwrap();
    assert_eq!(
        install.paths.store,
        folder.join("config.json.dashboard-auth.json")
    );
    assert_eq!(
        install.paths.migration_copy,
        folder.join("config.json.dashboard-auth.migrated-config.json")
    );
}

#[test]
fn nothing_on_disk_is_absent_and_a_saved_store_loads_back() {
    let install = install();
    assert_eq!(load(&install.paths), StoredAuth::Absent);
    let protected = auth("first owner password", &install.bearer);
    save(&install.paths, &protected, false).unwrap();
    assert_eq!(load(&install.paths), StoredAuth::Protected(protected));
}

#[test]
fn a_store_that_is_not_a_valid_document_locks() {
    let install = install();
    let write = |bytes: &[u8]| {
        crate::sensitive_file::write_protected_file_sync(&install.paths.store, bytes).unwrap();
        load(&install.paths)
    };
    assert_eq!(
        write(b"not json"),
        StoredAuth::Locked(LockReason::Malformed)
    );
    let good = auth("owner password", &install.bearer);
    let mut document = serde_json::json!({
        "version": 2,
        "migrated_from_config": false,
        "authentication": serde_json::to_value(&good).unwrap(),
    });
    assert_eq!(
        write(&serde_json::to_vec(&document).unwrap()),
        StoredAuth::Locked(LockReason::Malformed)
    );
    document["version"] = 1.into();
    document["extra"] = true.into();
    assert_eq!(
        write(&serde_json::to_vec(&document).unwrap()),
        StoredAuth::Locked(LockReason::Malformed)
    );
    document.as_object_mut().unwrap().remove("extra");
    document["authentication"]["password_verifier"] =
        "$argon2id$v=19$m=1,t=1,p=1$c2FsdA$aGFzaA".into();
    assert_eq!(
        write(&serde_json::to_vec(&document).unwrap()),
        StoredAuth::Locked(LockReason::Invalid)
    );
}

#[test]
fn a_missing_store_with_its_migration_copy_present_locks() {
    let install = install();
    crate::sensitive_file::write_protected_file_sync(&install.paths.migration_copy, b"{}\n")
        .unwrap();
    assert_eq!(
        load(&install.paths),
        StoredAuth::Locked(LockReason::MissingAfterMigration)
    );
}

#[test]
fn an_invalid_credential_is_never_written() {
    let install = install();
    let mut bad = auth("owner password", &install.bearer);
    bad.version = 9;
    assert_eq!(
        save(&install.paths, &bad, false),
        Err(StoreWriteError::Invalid)
    );
    assert_eq!(load(&install.paths), StoredAuth::Absent);
}

#[test]
fn startup_moves_a_config_credential_into_the_store_once() {
    let install = install();
    let protected = auth("owner password", &install.bearer);
    let original = write_config(&install.config, &config_with(&protected));

    let first = migrate_at_startup(&install.config, &install.paths).unwrap();
    assert_eq!(first.outcome, MigrationOutcome::Migrated);
    assert_eq!(first.stored, StoredAuth::Protected(protected.clone()));
    assert_eq!(
        load(&install.paths),
        StoredAuth::Protected(protected.clone())
    );
    assert_eq!(read(&install.paths.migration_copy), original);

    let stripped: serde_json::Value = serde_json::from_slice(&read(&install.config)).unwrap();
    assert!(!has_authentication_key(&stripped));
    let mut expected = config_with(&protected);
    remove_authentication_key(&mut expected);
    assert_eq!(stripped, expected);
    let keys: Vec<_> = stripped["dashboard"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(keys, ["host", "onboarding"]);

    let second = migrate_at_startup(&install.config, &install.paths).unwrap();
    assert_eq!(second.outcome, MigrationOutcome::NoKey);
    assert_eq!(second.stored, StoredAuth::Protected(protected));
}

#[test]
fn an_interrupted_migration_finishes_the_strip_and_backfills_missing_migration_copy() {
    let install = install();
    let protected = auth("owner password", &install.bearer);
    let original = write_config(&install.config, &config_with(&protected));
    save(&install.paths, &protected, true).unwrap();
    assert!(!install.paths.migration_copy.exists());

    let result = migrate_at_startup(&install.config, &install.paths).unwrap();
    assert_eq!(result.outcome, MigrationOutcome::CompletedStrip);
    assert_eq!(result.stored, StoredAuth::Protected(protected));
    assert_eq!(read(&install.paths.migration_copy), original);
    let stripped: serde_json::Value = serde_json::from_slice(&read(&install.config)).unwrap();
    assert!(!has_authentication_key(&stripped));

    // Once completed, deleting the store locks fail-closed instead of failing open to Absent.
    crate::sensitive_file::remove_protected_file(&install.paths.store).unwrap();
    assert_eq!(
        load(&install.paths),
        StoredAuth::Locked(LockReason::MissingAfterMigration)
    );
}

#[test]
fn a_credential_planted_in_config_after_migration_is_ignored_and_left_unwritten() {
    let install = install();
    let owner = auth("owner password", &install.bearer);
    save(&install.paths, &owner, true).unwrap();
    let planted = auth("an agent's password", &install.bearer);
    let bytes = write_config(&install.config, &config_with(&planted));

    let result = migrate_at_startup(&install.config, &install.paths).unwrap();
    assert_eq!(result.outcome, MigrationOutcome::IgnoredInConfig);
    assert_eq!(result.stored, StoredAuth::Protected(owner.clone()));
    assert_eq!(load(&install.paths), StoredAuth::Protected(owner));
    assert_eq!(read(&install.config), bytes);
}

#[test]
fn a_planted_credential_never_unlocks_a_locked_store() {
    let install = install();
    crate::sensitive_file::write_protected_file_sync(&install.paths.store, b"garbage").unwrap();
    let planted = auth("an agent's password", &install.bearer);
    let bytes = write_config(&install.config, &config_with(&planted));

    let result = migrate_at_startup(&install.config, &install.paths).unwrap();
    assert_eq!(result.outcome, MigrationOutcome::IgnoredInConfig);
    assert_eq!(result.stored, StoredAuth::Locked(LockReason::Malformed));
    assert_eq!(read(&install.config), bytes);
    assert_eq!(read(&install.paths.store), b"garbage");
}

#[test]
fn a_planted_credential_never_replaces_a_deleted_store_after_migration() {
    let install = install();
    crate::sensitive_file::write_protected_file_sync(&install.paths.migration_copy, b"{}\n")
        .unwrap();
    let planted = auth("an agent's password", &install.bearer);
    let bytes = write_config(&install.config, &config_with(&planted));

    let result = migrate_at_startup(&install.config, &install.paths).unwrap();
    assert_eq!(result.outcome, MigrationOutcome::IgnoredInConfig);
    assert_eq!(
        result.stored,
        StoredAuth::Locked(LockReason::MissingAfterMigration)
    );
    assert_eq!(read(&install.config), bytes);
    assert!(read_bytes(&install.paths).unwrap().is_none());
}

#[test]
fn an_invalid_config_credential_without_a_store_locks_and_writes_nothing() {
    let install = install();
    let mut bad = auth("owner password", &install.bearer);
    bad.password_verifier = "plain text".into();
    let bytes = write_config(&install.config, &config_with(&bad));

    let result = migrate_at_startup(&install.config, &install.paths).unwrap();
    assert_eq!(result.outcome, MigrationOutcome::IgnoredInConfig);
    assert_eq!(
        result.stored,
        StoredAuth::Locked(LockReason::InvalidInConfig)
    );
    assert_eq!(read(&install.config), bytes);
    assert!(read_bytes(&install.paths).unwrap().is_none());
    assert!(!install.paths.migration_copy.exists());
}

#[test]
fn no_config_or_no_key_changes_nothing() {
    let install = install();
    let missing = migrate_at_startup(&install.config, &install.paths).unwrap();
    assert_eq!(missing.outcome, MigrationOutcome::NoKey);
    assert_eq!(missing.stored, StoredAuth::Absent);

    let mut plain = config_with(&auth("owner password", &install.bearer));
    remove_authentication_key(&mut plain);
    let bytes = write_config(&install.config, &plain);
    let result = migrate_at_startup(&install.config, &install.paths).unwrap();
    assert_eq!(result.outcome, MigrationOutcome::NoKey);
    assert_eq!(read(&install.config), bytes);
    assert!(read_bytes(&install.paths).unwrap().is_none());
}

#[test]
fn the_key_helpers_see_and_remove_only_dashboard_authentication() {
    let mut document = serde_json::json!({
        "authentication": {"x": 1},
        "dashboard": {"authentication": {"x": 1}, "password": ""}
    });
    assert!(has_authentication_key(&document));
    assert!(remove_authentication_key(&mut document));
    assert!(!has_authentication_key(&document));
    assert!(!remove_authentication_key(&mut document));
    assert_eq!(
        document,
        serde_json::json!({"authentication": {"x": 1}, "dashboard": {"password": ""}})
    );
    assert!(!has_authentication_key(
        &serde_json::json!({"dashboard": {"authentication": null}})
    ));
}
