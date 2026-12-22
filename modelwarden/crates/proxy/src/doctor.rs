//! Local configuration, backup, and operator-authentication recovery CLI (`mw-proxy doctor`).
//!
//! Also provides non-interactive local operator authentication store initialization
//! helpers used by hardened container entrypoints.

use mw_core::config::{ModelWardenConfig, validate_config};
use mw_core::credentials::{
    DashboardAuthenticationConfig, MAX_PASSWORD_BYTES, SecretReference, SecretValue, hash_password,
    stage_config_secret_sync, validate_dashboard_auth,
};
use mw_core::dashboard_auth_store::{StorePaths, StoredAuth, load, save};
use serde::Serialize;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorAction {
    Check,
    Security,
    RestoreLatestBackup,
    AuthRecover,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheckReport {
    pub config_path: String,
    pub config_ok: bool,
    pub config_error: Option<String>,
    pub dashboard_auth_state: String,
    pub dashboard_auth_ok: bool,
    pub license_state_ok: bool,
    pub license_state_error: Option<String>,
    pub available_backups: Vec<String>,
}

/// Inspect config, protected auth store, license state, and available backups.
pub fn inspect_installation(config_path: &Path) -> DoctorCheckReport {
    let available_backups = discover_sorted_backups(config_path)
        .into_iter()
        .map(|(_, path)| path.display().to_string())
        .collect();

    let (parsed_config, config_error) = match read_and_validate_config(config_path) {
        Ok(cfg) => (Some(cfg), None),
        Err(err) => (None, Some(err)),
    };

    let (dashboard_auth_state, dashboard_auth_ok) =
        match StorePaths::for_config(config_path).map(|paths| load(&paths)) {
            Some(StoredAuth::Absent) => ("absent_unprotected".to_string(), true),
            Some(StoredAuth::Protected(_)) => ("protected".to_string(), true),
            Some(StoredAuth::Locked(reason)) => (format!("locked:{}", reason.code()), false),
            None => ("unavailable".to_string(), false),
        };

    let (license_state_ok, license_state_error) = match parsed_config.as_ref() {
        Some(_) => (true, None),
        None => (false, Some("config could not be validated".to_string())),
    };

    DoctorCheckReport {
        config_path: config_path.display().to_string(),
        config_ok: config_error.is_none(),
        config_error,
        dashboard_auth_state,
        dashboard_auth_ok,
        license_state_ok,
        license_state_error,
        available_backups,
    }
}

pub fn run_doctor_check(config_path: &Path) -> Result<(), String> {
    let report = inspect_installation(config_path);
    println!(
        "{}",
        serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize doctor report: {e}"))?
    );
    if !report.config_ok || !report.dashboard_auth_ok || !report.license_state_ok {
        return Err(
            "doctor detected one or more issues; inspect the JSON report above or use --restore-latest-backup / --auth-recover".to_string(),
        );
    }
    Ok(())
}

/// Read a bounded regular non-symlink configuration file (`O_NOFOLLOW` on Unix)
/// and verify file ownership (`euid` or `root`) without rejecting permissive
/// modes like `0o644` so `doctor --security` can still report permission flaws.
fn read_config_for_security_posture(config_path: &Path) -> Result<Vec<u8>, String> {
    let max_bytes = mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES;
    let limit = u64::try_from(max_bytes)
        .ok()
        .and_then(|size| size.checked_add(1))
        .ok_or_else(|| "invalid bounded config read limit".to_string())?;
    let sym = fs::symlink_metadata(config_path)
        .map_err(|e| format!("failed to inspect config file ({:?})", e.kind()))?;
    if sym.file_type().is_symlink() || !sym.is_file() {
        return Err("config path must refer to a regular non-symlink file".to_string());
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        const NOFOLLOW: i32 = libc::O_NOFOLLOW_ANY;
        #[cfg(not(target_os = "macos"))]
        const NOFOLLOW: i32 = libc::O_NOFOLLOW;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(config_path)
            .map_err(|e| format!("failed to open config file ({:?})", e.kind()))?
    };
    #[cfg(not(unix))]
    let file = fs::File::open(config_path)
        .map_err(|e| format!("failed to open config file ({:?})", e.kind()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat config file ({:?})", e.kind()))?;
    if !meta.is_file() {
        return Err("config path is not a regular file".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid reads the current process credentials.
        let effective_uid = unsafe { libc::geteuid() };
        if meta.uid() != effective_uid && meta.uid() != 0 {
            return Err("config file owner does not match the current user or root".to_string());
        }
    }
    if meta.len() >= limit {
        return Err("config file exceeds maximum allowed size".to_string());
    }
    let mut raw = Vec::new();
    file.take(limit)
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed to read config file ({:?})", e.kind()))?;
    if raw.len() > max_bytes {
        return Err("config file exceeds maximum allowed size".to_string());
    }
    Ok(raw)
}

/// Evaluate all 6 secret-safe security posture checks against `config_path`
/// without exposing credentials, passwords, private keys, or secret env values.
pub fn inspect_security_posture(
    config_path: &Path,
    strict: bool,
) -> Result<mw_core::security_posture::SecurityPostureReport, String> {
    let raw = read_config_for_security_posture(config_path)?;
    let config: ModelWardenConfig = serde_json::from_slice(&raw).map_err(|e| {
        format!(
            "failed to parse config JSON (line {}, column {})",
            e.line(),
            e.column()
        )
    })?;
    Ok(
        mw_core::security_posture::evaluate_security_posture(&config, Some(config_path))
            .with_strict(strict),
    )
}

/// Format a [`SecurityPostureReport`] as either pretty JSON or human-readable text.
pub fn render_security_posture(
    report: &mw_core::security_posture::SecurityPostureReport,
    json: bool,
) -> Result<String, String> {
    if json {
        serde_json::to_string_pretty(report)
            .map(|mut s| {
                s.push('\n');
                s
            })
            .map_err(|e| format!("failed to serialize security posture report: {e}"))
    } else {
        Ok(mw_core::security_posture::format_security_posture_text(
            report,
        ))
    }
}

/// Run `mw-proxy doctor --security [--strict] [--json]`.
pub fn run_doctor_security(config_path: &Path, strict: bool, json: bool) -> Result<(), String> {
    let report = inspect_security_posture(config_path, strict)?;
    let output = render_security_posture(&report, json)?;
    print!("{output}");
    if report.exit_code != 0 {
        return Err(format!(
            "security posture checks reported fail={}, warn={} (strict={})",
            report.summary.fail, report.summary.warn, report.strict
        ));
    }
    Ok(())
}

/// Quarantine a corrupt `config_path` (if present) and restore the newest valid
/// `{name}.provider-backup-*` snapshot cleanly under `0600`.
pub fn restore_latest_backup(config_path: &Path, now_secs: i64) -> Result<PathBuf, String> {
    let meta = fs::symlink_metadata(config_path);
    if let Ok(m) = &meta
        && m.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to restore over symlinked config path {}",
            config_path.display()
        ));
    }

    let backups = discover_sorted_backups(config_path);
    if backups.is_empty() {
        return Err(format!(
            "no provider backup snapshots found matching {}*",
            backup_prefix_display(config_path)
        ));
    }

    let mut chosen: Option<(PathBuf, Vec<u8>)> = None;
    for (_, candidate) in backups {
        let Ok(raw) = mw_core::sensitive_file::read_sensitive_file_sync(
            &candidate,
            mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
        ) else {
            continue;
        };
        let Ok(mut doc) = serde_json::from_slice::<serde_json::Value>(raw.as_slice()) else {
            continue;
        };
        mw_core::dashboard_auth_store::remove_authentication_key(&mut doc);
        let Ok(parsed) = serde_json::from_value::<ModelWardenConfig>(doc.clone()) else {
            continue;
        };
        if validate_config(&parsed).is_err() {
            continue;
        }
        let encoded = serde_json::to_vec_pretty(&doc)
            .map_err(|e| format!("failed to serialize restored backup: {e}"))?;
        chosen = Some((candidate, encoded));
        break;
    }

    let (backup_path, restored_bytes) = chosen.ok_or_else(|| {
        "no valid backup snapshot passed JSON parsing and schema validation".to_string()
    })?;

    if meta.is_ok() {
        quarantine_corrupt_config(config_path, now_secs)?;
    }
    if let Some(parent) = config_path.parent()
        && !parent.as_os_str().is_empty()
    {
        mw_core::sensitive_file::create_private_directory_tree(parent)
            .map_err(|e| format!("failed to prepare config directory: {e}"))?;
    }
    mw_core::sensitive_file::write_sensitive_file_sync(config_path, &restored_bytes)
        .map_err(|e| format!("failed to restore {}: {e}", config_path.display()))?;
    Ok(backup_path)
}

/// Recover or initialize a protected dashboard password & admin bearer store
/// for `config_path`. Returns `Some(generated_password)` only when a fresh random
/// password was generated (when `password_override` is `None`).
pub fn recover_dashboard_auth(
    config_path: &Path,
    password_override: Option<String>,
    bearer_file: Option<&Path>,
    require_absent: bool,
) -> Result<Option<String>, String> {
    if let Some(parent) = config_path.parent()
        && !parent.as_os_str().is_empty()
    {
        mw_core::sensitive_file::create_private_directory_tree(parent)
            .map_err(|e| format!("failed to prepare config directory: {e}"))?;
    }
    let store_paths = StorePaths::for_config(config_path).ok_or_else(|| {
        format!(
            "unable to resolve dashboard credential store path for {}",
            config_path.display()
        )
    })?;

    if require_absent && load(&store_paths) != StoredAuth::Absent {
        return Err(format!(
            "protected dashboard store already exists for {}; use `mw-proxy doctor --auth-recover` to reset intentionally",
            config_path.display()
        ));
    }

    let (password, generated) = match password_override {
        Some(value) => (value, None),
        None => {
            let generated = generate_recovery_password()?;
            (generated.clone(), Some(generated))
        }
    };
    validate_password_input(&password)?;

    let password_verifier =
        hash_password(&password).map_err(|e| format!("failed to hash dashboard password: {e}"))?;
    let admin_bearer_ref = resolve_or_stage_admin_bearer(config_path, bearer_file)?;
    let auth = DashboardAuthenticationConfig {
        version: 1,
        password_verifier,
        admin_bearer_ref,
        legacy_admin_bearer: false,
    };
    validate_dashboard_auth(&auth)
        .map_err(|e| format!("constructed dashboard auth failed validation: {e}"))?;

    if let Err(err) = save(&store_paths, &auth, false) {
        return Err(format!("failed to save dashboard auth store: {err:?}"));
    }
    let _ = mw_core::sensitive_file::remove_protected_file(&store_paths.migration_copy);
    if let Some(setup_token) = mw_core::dashboard_auth_store::setup_token_path(config_path) {
        let _ = mw_core::sensitive_file::remove_protected_file(&setup_token);
    }

    if let Ok(raw) = mw_core::sensitive_file::read_sensitive_file_sync(
        config_path,
        mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
    ) && let Ok(mut doc) = serde_json::from_slice::<serde_json::Value>(raw.as_slice())
    {
        let mut touched = mw_core::dashboard_auth_store::has_authentication_key(&doc);
        mw_core::dashboard_auth_store::remove_authentication_key(&mut doc);
        if let Some(dashboard) = doc.get_mut("dashboard").and_then(|d| d.as_object_mut())
            && dashboard
                .get("password")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
        {
            dashboard.insert("password".into(), serde_json::json!(""));
            touched = true;
        }
        if touched && let Ok(updated) = serde_json::to_vec_pretty(&doc) {
            mw_core::sensitive_file::write_sensitive_file_sync(config_path, &updated)
                .map_err(|e| format!("failed to scrub legacy credentials from config: {e}"))?;
        }
    }

    match load(&store_paths) {
        StoredAuth::Protected(_) => Ok(generated),
        StoredAuth::Absent | StoredAuth::Locked(_) => {
            Err("saved dashboard auth store failed post-write verification".to_string())
        }
    }
}

pub fn read_password_from_stdin() -> Result<String, String> {
    let mut raw = String::new();
    io::stdin()
        .take((MAX_PASSWORD_BYTES + 16) as u64)
        .read_to_string(&mut raw)
        .map_err(|e| format!("failed to read password from stdin: {e}"))?;
    let trimmed = raw.trim_end_matches(&['\r', '\n'][..]).to_string();
    validate_password_input(&trimmed)?;
    Ok(trimmed)
}

fn validate_password_input(password: &str) -> Result<(), String> {
    if password.is_empty()
        || password.len() > MAX_PASSWORD_BYTES
        || password.chars().any(char::is_control)
    {
        return Err(
            "dashboard password must be non-empty, <= 1024 bytes, and free of control characters"
                .to_string(),
        );
    }
    Ok(())
}

fn resolve_or_stage_admin_bearer(
    config_path: &Path,
    bearer_file: Option<&Path>,
) -> Result<SecretReference, String> {
    if let Some(path) = bearer_file {
        let canonical = fs::canonicalize(path)
            .map_err(|e| format!("failed to canonicalize bearer file {}: {e}", path.display()))?;
        let bytes =
            mw_core::sensitive_file::read_sensitive_file_sync(&canonical, 1024).map_err(|e| {
                format!(
                    "failed to read protected bearer file {}: {e}",
                    canonical.display()
                )
            })?;
        let bearer_text = std::str::from_utf8(bytes.as_slice())
            .map_err(|_| "bearer file must be valid UTF-8".to_string())?;
        if bearer_text.trim().is_empty() || bearer_text.chars().any(char::is_control) {
            return Err("bearer file must be non-empty and free of control characters".to_string());
        }
        return Ok(SecretReference::File { path: canonical });
    }
    let hex = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let secret = SecretValue::new(hex)
        .map_err(|e| format!("failed to construct admin bearer secret: {e}"))?;
    stage_config_secret_sync(config_path, secret)
        .map_err(|e| format!("failed to stage admin bearer file: {e}"))
}

fn generate_recovery_password() -> Result<String, String> {
    mw_core::config::generate_dashboard_password()
        .map_err(|e| format!("failed to generate recovery password: {e}"))
}

fn read_and_validate_config(config_path: &Path) -> Result<ModelWardenConfig, String> {
    let raw = mw_core::sensitive_file::read_sensitive_file_sync(
        config_path,
        mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
    )
    .map_err(|e| format!("unreadable protected config: {e}"))?;
    let config: ModelWardenConfig =
        serde_json::from_slice(raw.as_slice()).map_err(|e| format!("invalid JSON: {e}"))?;
    validate_config(&config).map_err(|e| format!("schema validation error: {e:?}"))?;
    Ok(config)
}

fn quarantine_corrupt_config(config_path: &Path, now_secs: i64) -> Result<(), String> {
    let file_name = config_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid config file name: {}", config_path.display()))?;
    let quarantine = config_path.with_file_name(format!("{file_name}.corrupt-{now_secs}.json"));
    if let Ok(raw) = mw_core::sensitive_file::read_sensitive_file_sync(
        config_path,
        mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
    ) {
        mw_core::sensitive_file::write_sensitive_file_sync(&quarantine, raw.as_slice())
            .map_err(|e| format!("failed to quarantine corrupt config: {e}"))?;
    } else {
        fs::rename(config_path, &quarantine)
            .map_err(|e| format!("failed to quarantine corrupt config: {e}"))?;
    }
    Ok(())
}

fn backup_prefix_display(config_path: &Path) -> String {
    format!(
        "{}.provider-backup-",
        config_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.json")
    )
}

fn discover_sorted_backups(config_path: &Path) -> Vec<(u128, PathBuf)> {
    let Some(name) = config_path.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let parent = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let prefix = format!("{name}.provider-backup-");
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(text) = file_name.to_str() else {
            continue;
        };
        let Some(tail) = text.strip_prefix(&prefix) else {
            continue;
        };
        if tail.ends_with(".tmp") {
            continue;
        }
        let sort_key = if let Some(tui_secs) = tail
            .strip_prefix("tui-")
            .and_then(|s| s.strip_suffix(".json"))
            .and_then(|s| s.parse::<u128>().ok())
        {
            tui_secs.saturating_mul(1_000_000_000)
        } else if let Some(nanos) = tail.split('-').next().and_then(|s| s.parse::<u128>().ok()) {
            nanos
        } else {
            entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos())
        };
        found.push((sort_key, entry.path()));
    }
    found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_restore_latest_backup_skips_corrupt_quarantines_and_strips_legacy_auth() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        mw_core::sensitive_file::write_sensitive_file_sync(&config_path, b"{truncated").unwrap();

        let older = dir
            .path()
            .join("config.json.provider-backup-1000-aaaaaaaaaaaa");
        let mut older_cfg = ModelWardenConfig::default_valid();
        older_cfg.proxy.port = 4001;
        mw_core::sensitive_file::write_sensitive_file_sync(
            &older,
            &serde_json::to_vec_pretty(&older_cfg).unwrap(),
        )
        .unwrap();

        // Corrupt newest backup must be skipped in favor of the older valid snapshot, wait:
        // or let's make a valid newer one that also has a stray `dashboard.authentication` key!
        let corrupt_newest = dir
            .path()
            .join("config.json.provider-backup-3000-cccccccccccc");
        mw_core::sensitive_file::write_sensitive_file_sync(&corrupt_newest, b"not-json").unwrap();

        let valid_newer = dir
            .path()
            .join("config.json.provider-backup-2000-bbbbbbbbbbbb");
        let mut newer_cfg = ModelWardenConfig::default_valid();
        newer_cfg.proxy.port = 4002;
        let mut newer_val = serde_json::to_value(&newer_cfg).unwrap();
        newer_val["dashboard"]["authentication"] = serde_json::json!({"version": 1});
        mw_core::sensitive_file::write_sensitive_file_sync(
            &valid_newer,
            &serde_json::to_vec_pretty(&newer_val).unwrap(),
        )
        .unwrap();

        let restored_from = restore_latest_backup(&config_path, 1_700_000_000).unwrap();
        assert_eq!(restored_from, valid_newer);
        assert!(
            dir.path()
                .join("config.json.corrupt-1700000000.json")
                .exists()
        );

        let restored = read_and_validate_config(&config_path).unwrap();
        assert_eq!(restored.proxy.port, 4002);
        let raw_doc: serde_json::Value = serde_json::from_slice(
            mw_core::sensitive_file::read_sensitive_file_sync(&config_path, 65536)
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        assert!(!mw_core::dashboard_auth_store::has_authentication_key(
            &raw_doc
        ));
    }

    #[test]
    fn doctor_auth_recover_unlocks_missing_after_migration_and_clears_migration_copy() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let cfg = ModelWardenConfig::default_valid();
        mw_core::sensitive_file::write_sensitive_file_sync(
            &config_path,
            &serde_json::to_vec_pretty(&cfg).unwrap(),
        )
        .unwrap();
        let paths = StorePaths::for_config(&config_path).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&paths.migration_copy, b"old-copy")
            .unwrap();
        assert_eq!(
            load(&paths),
            StoredAuth::Locked(mw_core::dashboard_auth_store::LockReason::MissingAfterMigration)
        );

        let report_before = inspect_installation(&config_path);
        assert!(!report_before.dashboard_auth_ok);

        let generated = recover_dashboard_auth(&config_path, None, None, false)
            .unwrap()
            .expect("auto-generated recovery password");
        assert!(generated.len() >= 24);
        assert!(!paths.migration_copy.exists());
        assert!(matches!(load(&paths), StoredAuth::Protected(_)));

        let report_after = inspect_installation(&config_path);
        assert!(report_after.config_ok);
        assert!(report_after.dashboard_auth_ok);
        assert!(report_after.license_state_ok);
    }

    #[test]
    fn init_dashboard_creates_protected_store_and_refuses_overwrite() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let bearer_path = dir.path().join("admin-bearer");
        mw_core::sensitive_file::write_sensitive_file_sync(&config_path, b"{}").unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&bearer_path, b"test-admin-bearer-hex")
            .unwrap();

        let generated = recover_dashboard_auth(
            &config_path,
            Some("InitDashPass!1".to_string()),
            Some(&bearer_path),
            true,
        )
        .unwrap();
        assert!(generated.is_none());

        let err = recover_dashboard_auth(
            &config_path,
            Some("SecondPass!2".to_string()),
            Some(&bearer_path),
            true,
        )
        .unwrap_err();
        assert!(err.contains("already exists"), "{err}");
    }

    #[test]
    fn doctor_security_checks_strict_exit_and_redacts_sentinels() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config_path = dir.path().join("mw.json");
        let sentinel = "mw_doc_sec_9988776655_UltraSecretCanary";

        let mut cfg = ModelWardenConfig::default_valid();
        cfg.proxy.host = "127.0.0.1".into();
        cfg.dashboard.host = "127.0.0.1".into();
        cfg.dashboard.password.clear();
        cfg.api_key = sentinel.into();
        cfg.route.insert(
            "unsafe".into(),
            vec![mw_core::config::ProviderConfig {
                name: "p-plain".into(),
                endpoint: format!("http://user:{sentinel}@remote.example.test/v1?key={sentinel}"),
                api_key: sentinel.into(),
                format: mw_core::types::ProviderFormat::OpenAI,
                model: "m1".into(),
                ..Default::default()
            }],
        );
        mw_core::sensitive_file::write_protected_file_sync(
            &config_path,
            &serde_json::to_vec_pretty(&cfg).unwrap(),
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o644));
        }

        let report = inspect_security_posture(&config_path, true).unwrap();
        assert_eq!(report.checks.len(), 6);
        assert_eq!(report.exit_code, 1);
        let text = render_security_posture(&report, false).unwrap();
        let json = render_security_posture(&report, true).unwrap();
        assert!(!text.contains(sentinel), "sentinel leaked in text: {text}");
        assert!(!json.contains(sentinel), "sentinel leaked in json: {json}");
        assert!(run_doctor_security(&config_path, true, false).is_err());

        // Safe config with auth initialized + 0o600 passes strict mode cleanly.
        let mut safe_cfg = ModelWardenConfig::default_valid();
        safe_cfg.proxy.host = "127.0.0.1".into();
        safe_cfg.dashboard.host = "127.0.0.1".into();
        safe_cfg.dashboard.password.clear();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600));
        }
        mw_core::sensitive_file::write_protected_file_sync(
            &config_path,
            &serde_json::to_vec_pretty(&safe_cfg).unwrap(),
        )
        .unwrap();
        recover_dashboard_auth(&config_path, Some("SafeDoctorPass!123".into()), None, true)
            .unwrap();
        let safe_report_warn_free = inspect_security_posture(&config_path, false).unwrap();
        assert_eq!(
            safe_report_warn_free.summary.fail, 0,
            "{safe_report_warn_free:?}"
        );
        assert!(run_doctor_security(&config_path, true, true).is_ok());
    }

    #[test]
    fn inspect_security_posture_sanitizes_parse_errors_and_rejects_symlinks() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config_path = dir.path().join("bad.json");
        let canary = "sk-doctor-parse-canary-99887766";
        mw_core::sensitive_file::write_protected_file_sync(
            &config_path,
            format!(r#"{{"version": 1, "proxy": "{canary}"}}"#).as_bytes(),
        )
        .unwrap();
        let err = inspect_security_posture(&config_path, false).unwrap_err();
        assert!(!err.contains(canary), "parse error leaked canary: {err}");
        assert!(err.contains("line"), "{err}");

        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&config_path, &link).unwrap();
            let sym_err = inspect_security_posture(&link, false).unwrap_err();
            assert!(sym_err.contains("non-symlink"), "{sym_err}");
        }
    }
}
