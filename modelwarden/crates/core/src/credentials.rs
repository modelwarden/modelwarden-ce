//! Verification-only passwords and explicit recoverable secret references.
//!
//! File references are external storage, not encryption. Resolved values never
//! implement Serialize or Display and must not be fed into saved configuration.

use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
};
use serde::{Deserialize, Serialize};
use std::{fmt, path::PathBuf};
use zeroize::Zeroizing;

pub const MAX_PASSWORD_BYTES: usize = 1024;
pub const MAX_SECRET_BYTES: usize = 65_536;
pub const MAX_PASSWORD_VERIFIER_BYTES: usize = 512;
const ARGON_MEMORY_KIB: u32 = 19_456;
const ARGON_ITERATIONS: u32 = 2;
const ARGON_PARALLELISM: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretReference {
    File { path: PathBuf },
    Environment { name: String },
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DashboardAuthenticationConfig {
    pub version: u32,
    pub password_verifier: String,
    pub admin_bearer_ref: SecretReference,
    #[serde(default)]
    pub legacy_admin_bearer: bool,
}

impl fmt::Debug for DashboardAuthenticationConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DashboardAuthenticationConfig")
            .field("version", &self.version)
            .field("password_verifier", &"[REDACTED]")
            .field("admin_bearer_ref", &"[REFERENCE]")
            .field("legacy_admin_bearer", &self.legacy_admin_bearer)
            .finish()
    }
}

#[derive(Clone)]
pub struct SecretValue(Zeroizing<String>);

impl SecretValue {
    pub fn new(value: String) -> Result<Self, CredentialError> {
        let value = Zeroizing::new(value);
        if value.is_empty() || value.len() > MAX_SECRET_BYTES || value.contains('\0') {
            return Err(CredentialError::InvalidSecret);
        }
        Ok(Self(value))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// Safe public errors contain neither source identifiers nor credential bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    #[error("The credential reference is invalid.")]
    InvalidReference,
    #[error("The referenced credential is unavailable.")]
    Unavailable,
    #[error("The referenced credential has an invalid value.")]
    InvalidSecret,
    #[error("The password verifier is invalid or unsupported.")]
    InvalidVerifier,
    #[error("The password must contain between 1 and 1024 bytes.")]
    PasswordSize,
    #[error("The password verifier could not be created.")]
    PasswordHash,
    #[error("Secure randomness is unavailable.")]
    Randomness,
}

/// Fill `buf` with cryptographically secure random bytes from the OS CSPRNG.
pub fn fill_credential_random(buf: &mut [u8]) -> Result<(), CredentialError> {
    getrandom::fill(buf).map_err(|_| CredentialError::Randomness)
}

/// Ordinary config editors may preserve protected dashboard/client/provider credentials,
/// but changing their references requires the dedicated migration/rotation
/// transaction and its safe backup. Retain the original helper name for callers.
pub fn dashboard_authentication_change_requires_dedicated_operation(
    previous: &crate::config::ModelWardenConfig,
    candidate: &crate::config::ModelWardenConfig,
) -> bool {
    // `dashboard.authentication` is in memory only (plan
    // dashboard-auth-store.md): editors carry the current value over, and a
    // body that names it is refused before this check.
    previous.dashboard.authentication != candidate.dashboard.authentication
        || previous.api_key_ref != candidate.api_key_ref
        || (previous.api_key_ref.is_some() && previous.api_key != candidate.api_key)
        || previous.wrapper_runtime.auth_token_ref != candidate.wrapper_runtime.auth_token_ref
        || (previous.wrapper_runtime.auth_token_ref.is_some()
            && previous.wrapper_runtime.auth_token != candidate.wrapper_runtime.auth_token)
        || previous.wrapper_runtime.peers != candidate.wrapper_runtime.peers
        || inline_credential_families(previous) != inline_credential_families(candidate)
        || previous.provider_accounts.iter().any(|(id, account)| {
            match candidate.provider_accounts.get(id) {
                Some(next) => {
                    account.api_key_ref != next.api_key_ref
                        || account.api_key_refs != next.api_key_refs
                        || (account.uses_secret_references()
                            && (account.api_key != next.api_key
                                || account.api_keys != next.api_keys))
                }
                None => account.uses_secret_references(),
            }
        })
        || candidate.provider_accounts.iter().any(|(id, account)| {
            !previous.provider_accounts.contains_key(id) && account.uses_secret_references()
        })
        || candidate.logging.drains.iter().any(|drain| {
            match previous
                .logging
                .drains
                .iter()
                .find(|old| old.name == drain.name)
            {
                Some(old) => old.credential_refs != drain.credential_refs,
                None => !drain.credential_refs.is_empty(),
            }
        })
        || previous.logging.drains.iter().any(|old| {
            !old.credential_refs.is_empty()
                && !candidate
                    .logging
                    .drains
                    .iter()
                    .any(|drain| drain.name == old.name)
        })
        || candidate.mcp_gateway.servers.iter().any(|server| {
            match previous
                .mcp_gateway
                .servers
                .iter()
                .find(|old| old.name == server.name)
            {
                Some(old) => {
                    old.command_refs != server.command_refs
                        || old.env_refs != server.env_refs
                        || old.auth_ref != server.auth_ref
                        || old.headers_refs != server.headers_refs
                }
                None => {
                    !server.command_refs.is_empty()
                        || !server.env_refs.is_empty()
                        || server.auth_ref.is_some()
                        || !server.headers_refs.is_empty()
                }
            }
        })
        || previous.mcp_gateway.servers.iter().any(|old| {
            (!old.command_refs.is_empty()
                || !old.env_refs.is_empty()
                || old.auth_ref.is_some()
                || !old.headers_refs.is_empty())
                && !candidate
                    .mcp_gateway
                    .servers
                    .iter()
                    .any(|server| server.name == old.name)
        })
        || candidate
            .alerting
            .notification_channels
            .iter()
            .any(|channel| {
                match previous
                    .alerting
                    .notification_channels
                    .iter()
                    .find(|old| old.name == channel.name)
                {
                    Some(old) => old.credential_refs != channel.credential_refs,
                    None => !channel.credential_refs.is_empty(),
                }
            })
        || previous.alerting.notification_channels.iter().any(|old| {
            !old.credential_refs.is_empty()
                && !candidate
                    .alerting
                    .notification_channels
                    .iter()
                    .any(|channel| channel.name == old.name)
        })
        || {
            let drain_ref_count = |cfg: &crate::config::ModelWardenConfig| {
                cfg.logging
                    .drains
                    .iter()
                    .filter(|d| !d.credential_refs.is_empty())
                    .count()
            };
            let mcp_ref_count = |cfg: &crate::config::ModelWardenConfig| {
                cfg.mcp_gateway
                    .servers
                    .iter()
                    .filter(|s| {
                        !s.command_refs.is_empty()
                            || !s.env_refs.is_empty()
                            || s.auth_ref.is_some()
                            || !s.headers_refs.is_empty()
                    })
                    .count()
            };
            let channel_ref_count = |cfg: &crate::config::ModelWardenConfig| {
                cfg.alerting
                    .notification_channels
                    .iter()
                    .filter(|c| !c.credential_refs.is_empty())
                    .count()
            };
            drain_ref_count(previous) != drain_ref_count(candidate)
                || mcp_ref_count(previous) != mcp_ref_count(candidate)
                || channel_ref_count(previous) != channel_ref_count(candidate)
        }
}

fn inline_credential_families(
    config: &crate::config::ModelWardenConfig,
) -> std::collections::HashMap<(String, SecretReference), usize> {
    let mut families = std::collections::HashMap::new();
    for (route, providers) in &config.route {
        for provider in providers {
            if let Some(reference) = &provider.api_key_ref {
                let owner = serde_json::json!(["route", route, provider.name]).to_string();
                *families.entry((owner, reference.clone())).or_insert(0) += 1;
            }
        }
    }
    for provider in &config.judge.provider_chain {
        if let Some(reference) = &provider.api_key_ref {
            let owner = serde_json::json!(["judge", provider.endpoint, provider.model]).to_string();
            *families.entry((owner, reference.clone())).or_insert(0) += 1;
        }
    }
    families
}

/// Stage a new immutable credential next to a saved config. Never overwrite an
/// old credential: old references must remain usable by protected rollback files.
/// Every platform uses the protected-file backend; unsupported security
/// policies fail closed as `Unavailable`.
pub async fn stage_config_secret(
    config_path: &std::path::Path,
    secret: SecretValue,
) -> Result<SecretReference, CredentialError> {
    let config_path = config_path.to_owned();
    tokio::task::spawn_blocking(move || stage_config_secret_sync(&config_path, secret))
        .await
        .map_err(|_| CredentialError::Unavailable)?
}

/// The directory of the credentials staged for `config_path`: the config
/// file's name plus `.credentials`, beside it (parent with symlinks resolved).
/// The proxy registers it as a protected directory.
pub fn credential_store_directory(config_path: &std::path::Path) -> Option<std::path::PathBuf> {
    credential_store_dir(config_path).ok()
}

fn credential_store_dir(
    config_path: &std::path::Path,
) -> Result<std::path::PathBuf, CredentialError> {
    let parent = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let parent = std::fs::canonicalize(parent).map_err(|_| CredentialError::Unavailable)?;
    let mut name = config_path
        .file_name()
        .ok_or(CredentialError::InvalidReference)?
        .to_owned();
    name.push(".credentials");
    Ok(parent.join(name))
}

pub fn stage_config_secret_sync(
    config_path: &std::path::Path,
    secret: SecretValue,
) -> Result<SecretReference, CredentialError> {
    let unavailable = |_| CredentialError::Unavailable;
    let directory = credential_store_dir(config_path)?;
    crate::sensitive_file::create_private_directory(&directory).map_err(unavailable)?;
    let path = directory.join(format!("{}.secret", uuid::Uuid::new_v4().simple()));
    let staging = directory.join(format!(".stage-{}.tmp", uuid::Uuid::new_v4().simple()));
    crate::sensitive_file::write_protected_file_sync(&staging, secret.expose().as_bytes())
        .map_err(|_| CredentialError::Unavailable)?;
    // Hard-link publication is create-only: a collision never overwrites an
    // earlier credential reference. Both names are in the same protected
    // directory and point to the exact protected inode.
    let publish = std::fs::hard_link(&staging, &path);
    if let Err(error) = crate::sensitive_file::remove_protected_file(&staging) {
        if error.was_removed() {
            tracing::warn!(
                path = %staging.display(),
                error = %error,
                "staged credential was removed, but directory durability needs a retry"
            );
            // The protected rewrite of the published name below syncs this
            // same directory and therefore retries the uncertain durability.
        } else {
            tracing::warn!(
                path = %staging.display(),
                error = %error,
                "failed to remove staged credential after publication attempt"
            );
            return Err(CredentialError::Unavailable);
        }
    }
    publish.map_err(unavailable)?;
    // Re-publish through the backend so the final name also receives its
    // platform durability contract, then verify the exact opened bytes.
    crate::sensitive_file::write_protected_file_sync(&path, secret.expose().as_bytes())
        .map_err(|_| CredentialError::Unavailable)?;
    let bytes = crate::sensitive_file::read_sensitive_file_sync(&path, MAX_SECRET_BYTES)
        .map_err(unavailable)?;
    if bytes.as_slice() != secret.expose().as_bytes() {
        return Err(CredentialError::Unavailable);
    }
    let reference = SecretReference::File { path };
    validate_secret_reference(&reference)?;
    Ok(reference)
}

pub fn validate_secret_reference(reference: &SecretReference) -> Result<(), CredentialError> {
    let valid = match reference {
        SecretReference::File { path } => {
            let bytes = path.as_os_str().as_encoded_bytes();
            let has_parent_dir = path
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir));
            path.is_absolute()
                && !has_parent_dir
                && bytes.len() <= 4096
                && !bytes.contains(&0)
                && !is_forbidden_secret_file_path(path)
        }
        SecretReference::Environment { name } => {
            let mut chars = name.bytes();
            name.len() <= 256
                && !name.eq_ignore_ascii_case("MW_OPERATOR_AUTOMATION_TOKEN")
                && chars
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == b'_')
        }
    };
    if valid {
        Ok(())
    } else {
        Err(CredentialError::InvalidReference)
    }
}

/// Reject obvious non-ModelWarden OS/SSH/cloud private credential locations
/// (Antinomy #007 Bug #6) so a same-UID secret file reference can never target
/// user SSH keys, AWS/GCP/Kube configs, or OS kernel/shadow files.
fn is_forbidden_secret_file_path(path: &std::path::Path) -> bool {
    let components: Vec<String> = path
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => Some(part.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    if components.is_empty() {
        return true;
    }
    // Block kernel virtual filesystems and shadow files.
    if matches!(components[0].as_str(), "proc" | "sys" | "dev") {
        return true;
    }
    if components[0] == "etc"
        && components
            .get(1)
            .is_some_and(|name| matches!(name.as_str(), "shadow" | "gshadow" | "sudoers" | "ssh"))
    {
        return true;
    }
    // Block well-known user private-key / cloud credential directories anywhere in the path.
    components.iter().any(|part| {
        matches!(
            part.as_str(),
            ".ssh" | ".aws" | ".gnupg" | ".kube" | ".docker" | ".netrc"
        )
    })
}

pub fn validate_dashboard_auth(
    auth: &DashboardAuthenticationConfig,
) -> Result<(), CredentialError> {
    if auth.version != 1 {
        return Err(CredentialError::InvalidVerifier);
    }
    validate_password_verifier(&auth.password_verifier)?;
    validate_secret_reference(&auth.admin_bearer_ref)
}

/// Reject unbounded or unrecognized PHC costs before any expensive work.
/// Supporting another version/cost is an explicit format migration.
pub fn validate_password_verifier(verifier: &str) -> Result<(), CredentialError> {
    if verifier.len() > MAX_PASSWORD_VERIFIER_BYTES {
        return Err(CredentialError::InvalidVerifier);
    }
    let hash = PasswordHash::new(verifier).map_err(|_| CredentialError::InvalidVerifier)?;
    if hash.algorithm.as_str() != "argon2id"
        || hash.version != Some(19)
        || hash.params.iter().count() != 3
        || hash.params.get_decimal("m") != Some(ARGON_MEMORY_KIB)
        || hash.params.get_decimal("t") != Some(ARGON_ITERATIONS)
        || hash.params.get_decimal("p") != Some(ARGON_PARALLELISM)
        || hash.hash.as_ref().is_none_or(|value| value.len() != 32)
    {
        return Err(CredentialError::InvalidVerifier);
    }
    let mut salt = [0u8; 64];
    let encoded_salt = hash.salt.ok_or(CredentialError::InvalidVerifier)?;
    let decoded_salt = encoded_salt
        .decode_b64(&mut salt)
        .map_err(|_| CredentialError::InvalidVerifier)?;
    if decoded_salt.len() != 16 {
        return Err(CredentialError::InvalidVerifier);
    }
    Ok(())
}

fn password_hasher() -> Result<Argon2<'static>, CredentialError> {
    let params = Params::new(
        ARGON_MEMORY_KIB,
        ARGON_ITERATIONS,
        ARGON_PARALLELISM,
        Some(32),
    )
    .map_err(|_| CredentialError::PasswordHash)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// CPU/memory work: call from bounded blocking work, never a request executor.
pub fn hash_password(password: &str) -> Result<String, CredentialError> {
    if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
        return Err(CredentialError::PasswordSize);
    }
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|_| CredentialError::Randomness)?;
    let salt = SaltString::encode_b64(&salt).map_err(|_| CredentialError::PasswordHash)?;
    password_hasher()?
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| CredentialError::PasswordHash)
}

/// Input and PHC costs are checked before invoking Argon2.
pub fn verify_password(password: &str, verifier: &str) -> bool {
    if password.is_empty()
        || password.len() > MAX_PASSWORD_BYTES
        || validate_password_verifier(verifier).is_err()
    {
        return false;
    }
    let Ok(hash) = PasswordHash::new(verifier) else {
        return false;
    };
    password_hasher().is_ok_and(|argon| argon.verify_password(password.as_bytes(), &hash).is_ok())
}

/// Read exact bytes from an explicit external source. No newline or whitespace
/// normalization is performed. A failed read never means authentication is off.
pub async fn resolve_secret_reference(
    reference: &SecretReference,
) -> Result<SecretValue, CredentialError> {
    validate_secret_reference(reference)?;
    let reference = reference.clone();
    tokio::task::spawn_blocking(move || resolve_secret_reference_sync(&reference))
        .await
        .map_err(|_| CredentialError::Unavailable)?
}

/// Startup-only synchronous counterpart for router constructors which must
/// establish authentication before returning a servable router. Request paths
/// use the async resolver; no password hashing occurs during this file read.
pub fn resolve_secret_reference_sync(
    reference: &SecretReference,
) -> Result<SecretValue, CredentialError> {
    validate_secret_reference(reference)?;
    match reference {
        SecretReference::Environment { name } => {
            SecretValue::new(std::env::var(name).map_err(|_| CredentialError::Unavailable)?)
        }
        SecretReference::File { path } => read_secret_file(path),
    }
}

fn read_secret_file(path: &std::path::Path) -> Result<SecretValue, CredentialError> {
    let bytes = crate::sensitive_file::read_sensitive_file_sync(path, MAX_SECRET_BYTES).map_err(
        |error| {
            if error.kind() == std::io::ErrorKind::InvalidData {
                CredentialError::InvalidSecret
            } else {
                CredentialError::Unavailable
            }
        },
    )?;
    let value =
        std::str::from_utf8(bytes.as_slice()).map_err(|_| CredentialError::InvalidSecret)?;
    SecretValue::new(value.to_owned())
}

/// Every file path `config` names as a secret: each `{"kind": "file", "path": ...}`
/// [`SecretReference::File`] (providers, license, dashboard bearer, notifications,
/// log drains, MCP gateway refs), plus TLS `key_path` and audit-chain
/// `signing_key_path`. Never opens any file.
pub fn config_secret_files(config: &crate::config::ModelWardenConfig) -> Vec<PathBuf> {
    fn collect(value: &serde_json::Value, out: &mut Vec<PathBuf>) {
        match value {
            serde_json::Value::Object(map) => {
                if map.len() == 2
                    && map.get("kind").and_then(serde_json::Value::as_str) == Some("file")
                    && let Some(path) = map.get("path").and_then(serde_json::Value::as_str)
                    && !path.trim().is_empty()
                {
                    out.push(PathBuf::from(path));
                }
                for (key, item) in map {
                    if matches!(key.as_str(), "key_path" | "signing_key_path")
                        && let Some(path) = item.as_str()
                        && !path.trim().is_empty()
                    {
                        out.push(PathBuf::from(path));
                    }
                    collect(item, out);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    collect(item, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Ok(value) = serde_json::to_value(config) {
        collect(&value, &mut out);
    }
    out
}

#[cfg(all(unix, test))]
fn validate_unix_secret_metadata(
    metadata: &std::fs::Metadata,
    effective_uid: u32,
) -> Result<(), CredentialError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if metadata.uid() != effective_uid || metadata.permissions().mode() & 0o077 != 0 {
        return Err(CredentialError::Unavailable);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_staging_and_resolution_use_protected_files() {
        let temporary = crate::sensitive_file::private_test_tempdir().unwrap();
        let config_dir = temporary.path().join("config");
        crate::sensitive_file::create_private_directory(&config_dir).unwrap();
        let config_path = config_dir.join("config.json");
        let secret = SecretValue::new("opaque credential\n".to_owned()).unwrap();
        let reference = stage_config_secret_sync(&config_path, secret.clone()).unwrap();
        let SecretReference::File { path } = &reference else {
            panic!("staging must produce an immutable file reference");
        };
        assert_eq!(
            crate::sensitive_file::read_sensitive_file_sync(path, MAX_SECRET_BYTES)
                .unwrap()
                .as_slice(),
            secret.expose().as_bytes()
        );
        assert_eq!(
            resolve_secret_reference_sync(&reference).unwrap().expose(),
            secret.expose()
        );
        let rotated = SecretValue::new("replacement credential".to_owned()).unwrap();
        let replacement = stage_config_secret_sync(&config_path, rotated).unwrap();
        assert_ne!(reference, replacement);
        assert_eq!(
            resolve_secret_reference_sync(&reference).unwrap().expose(),
            "opaque credential\n",
            "rotation must retain the prior immutable credential reference"
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_mode_does_not_authorize_a_different_service_owner() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let metadata = file.as_file().metadata().unwrap();
        assert!(validate_unix_secret_metadata(&metadata, metadata.uid()).is_ok());
        // Model a different effective service identity without chown, setuid,
        // elevated test permissions, or process-global mutation.
        assert_eq!(
            validate_unix_secret_metadata(&metadata, metadata.uid().wrapping_add(1)),
            Err(CredentialError::Unavailable)
        );
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o640))
            .unwrap();
        assert_eq!(
            validate_unix_secret_metadata(&file.as_file().metadata().unwrap(), metadata.uid()),
            Err(CredentialError::Unavailable)
        );
    }

    #[test]
    fn secret_reference_rejects_operator_automation_token_env_and_sensitive_paths() {
        for forbidden_env in [
            "MW_OPERATOR_AUTOMATION_TOKEN",
            "mw_operator_automation_token",
            "Mw_Operator_Automation_Token",
        ] {
            assert_eq!(
                validate_secret_reference(&SecretReference::Environment {
                    name: forbidden_env.into(),
                }),
                Err(CredentialError::InvalidReference),
                "expected {forbidden_env} blocked"
            );
        }
        assert!(
            validate_secret_reference(&SecretReference::Environment {
                name: "OPENAI_API_KEY".into(),
            })
            .is_ok()
        );
        for forbidden_path in [
            "/home/user/.ssh/id_ed25519",
            "/home/user/.aws/credentials",
            "/proc/self/environ",
            "/etc/shadow",
            "/tmp/safe/../.ssh/id_rsa",
        ] {
            assert_eq!(
                validate_secret_reference(&SecretReference::File {
                    path: forbidden_path.into(),
                }),
                Err(CredentialError::InvalidReference),
                "expected {forbidden_path} blocked"
            );
        }
    }

    #[test]
    fn dedicated_operation_guard_blocks_removing_referenced_drain_mcp_or_channel() {
        let env_ref = SecretReference::Environment {
            name: "MW_TEST_REF".into(),
        };

        let mut with_drain = crate::config::ModelWardenConfig::default_valid();
        let mut drain: crate::config::LogDrainConfig = serde_json::from_value(serde_json::json!({
            "name": "siem",
            "kind": "http",
            "endpoint": "https://logs.example.test/ingest",
        }))
        .unwrap();
        drain
            .credential_refs
            .headers
            .insert("Authorization".into(), env_ref.clone());
        with_drain.logging.drains.push(drain);
        let without_drain = crate::config::ModelWardenConfig::default_valid();
        assert!(
            dashboard_authentication_change_requires_dedicated_operation(
                &with_drain,
                &without_drain
            )
        );

        let mut with_mcp = crate::config::ModelWardenConfig::default_valid();
        let mut server: crate::config::McpServerConfig =
            serde_json::from_value(serde_json::json!({
                "name": "docs",
                "transport": "streamable_http",
                "command": [],
                "url": "https://mcp.example.test/rpc",
            }))
            .unwrap();
        server.auth_ref = Some(env_ref.clone());
        with_mcp.mcp_gateway.servers.push(server);
        let without_mcp = crate::config::ModelWardenConfig::default_valid();
        assert!(
            dashboard_authentication_change_requires_dedicated_operation(&with_mcp, &without_mcp)
        );

        let mut with_channel = crate::config::ModelWardenConfig::default_valid();
        let mut channel: crate::config::NotificationChannelConfig =
            serde_json::from_value(serde_json::json!({
                "name": "ops",
                "kind": "Webhook",
                "endpoint": "https://hooks.example.test/ops",
            }))
            .unwrap();
        channel
            .credential_refs
            .headers
            .insert("Authorization".into(), env_ref);
        with_channel.alerting.notification_channels.push(channel);
        let without_channel = crate::config::ModelWardenConfig::default_valid();
        assert!(
            dashboard_authentication_change_requires_dedicated_operation(
                &with_channel,
                &without_channel
            )
        );
    }
}
