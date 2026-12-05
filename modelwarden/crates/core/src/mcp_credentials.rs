//! MCP child launch credentials, resolved once before creating a process.
//!
//! These are transport credentials, independent of safety evaluation and its
//! `enabled` flags. A running child's argv/environment cannot be hot-reloaded;
//! a new gateway process resolves the sources again. No resolved value is ever
//! written back into the serializable server configuration.

use std::collections::{BTreeMap, HashMap};
use zeroize::Zeroize;

use crate::config::McpServerConfig;
use crate::credentials::{
    CredentialError, SecretReference, SecretValue, resolve_secret_reference_sync,
    validate_secret_reference,
};

impl McpServerConfig {
    /// Structural validation only: do not open sources during config parsing.
    /// Diagnostics deliberately omit argument values, environment keys and
    /// source coordinates, which may themselves contain sensitive information.
    pub fn validate_launch(&self) -> Vec<&'static str> {
        let mut errors = Vec::new();
        if self.command.is_empty() {
            errors.push("command must list at least one argv entry");
        } else if !self.command_refs.contains_key(&0) && self.command[0].is_empty() {
            errors.push("command executable must not be empty");
        }
        if self.command.iter().any(|value| value.contains('\0')) {
            errors.push("command arguments must not contain NUL");
        }
        for (index, reference) in &self.command_refs {
            if self
                .command
                .get(*index)
                .is_none_or(|value| !value.is_empty())
            {
                errors.push("command_refs require an existing empty command placeholder");
            }
            if validate_secret_reference(reference).is_err() {
                errors.push("command_refs contain an invalid credential reference");
            }
        }
        if self
            .env
            .keys()
            .chain(self.env_refs.keys())
            .any(|key| key.trim().is_empty() || key.contains(['=', '\0']))
        {
            errors.push("environment keys must be nonblank and contain neither '=' nor NUL");
        }
        if self.env.values().any(|value| value.contains('\0')) {
            errors.push("environment values must not contain NUL");
        }
        if self.env_refs.keys().any(|key| self.env.contains_key(key)) {
            errors.push("env and env_refs must not specify the same environment key");
        }
        if self
            .env_refs
            .values()
            .any(|reference| validate_secret_reference(reference).is_err())
        {
            errors.push("env_refs contain an invalid credential reference");
        }
        errors
    }
}

/// Owned, non-serializable launch inputs. Its lifetime ends once the child has
/// received its environment and argv. All owned value buffers are zeroized on
/// drop (the OS and the launched program necessarily retain their own copies).
pub struct PreparedMcpChildCredentials {
    command: Vec<String>,
    env: BTreeMap<String, String>,
}

impl std::fmt::Debug for PreparedMcpChildCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparedMcpChildCredentials([REDACTED])")
    }
}

impl Drop for PreparedMcpChildCredentials {
    fn drop(&mut self) {
        self.command.zeroize();
        for value in self.env.values_mut() {
            value.zeroize();
        }
    }
}

impl PreparedMcpChildCredentials {
    pub fn prepare_sync(server: &McpServerConfig) -> Result<Self, CredentialError> {
        if !server.validate_launch().is_empty() {
            return Err(CredentialError::InvalidReference);
        }
        let mut prepared = Self {
            command: server.command.clone(),
            env: server.env.clone(),
        };
        // One source reused across argv/env is read once, so an atomic source
        // replacement cannot split identical references within this launch.
        let mut sources = HashMap::<SecretReference, SecretValue>::new();
        let mut resolve = |reference: &SecretReference| -> Result<String, CredentialError> {
            if let std::collections::hash_map::Entry::Vacant(entry) =
                sources.entry(reference.clone())
            {
                let value = resolve_secret_reference_sync(entry.key())?;
                entry.insert(value);
            }
            Ok(sources[reference].expose().to_owned())
        };
        for (index, reference) in &server.command_refs {
            prepared.command[*index] = resolve(reference)?;
        }
        for (name, reference) in &server.env_refs {
            prepared.env.insert(name.clone(), resolve(reference)?);
        }
        Ok(prepared)
    }

    pub fn command(&self) -> &[String] {
        &self.command
    }

    pub fn environment(&self) -> &BTreeMap<String, String> {
        &self.env
    }
}
