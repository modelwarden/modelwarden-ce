//! MCP transport launch credentials (stdio child and remote HTTP/SSE),
//! resolved once before establishing the server session.
//!
//! These are transport credentials, independent of safety evaluation and its
//! `enabled` flags. A running session's resolved credentials cannot be
//! hot-reloaded; a new gateway process resolves the sources again. No resolved
//! value is ever written back into the serializable server configuration.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{McpServerConfig, McpServerTransport};
use crate::credentials::{
    CredentialError, SecretReference, SecretValue, resolve_secret_reference_sync,
    validate_secret_reference,
};
use crate::egress::{self, TrustZone};

/// Reserved HTTP headers that remote MCP server configs must never override.
const FORBIDDEN_REMOTE_MCP_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "mcp-session-id",
];

fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_valid_http_header_value(value: &str) -> bool {
    !value.contains(['\r', '\n', '\0']) && value.len() <= 16 * 1024
}

/// Strictly validate a remote MCP transport URL (`streamable_http` or `sse`).
///
/// Enforces:
/// - `https://` or `http://` only (no userinfo, no `file://`, etc.)
/// - Unconditional rejection of IMDS, link-local, unspecified, multicast,
///   and the proxy's own listening socket via `mw_core::egress`
/// - Loopback targets rejected unless `allow_loopback == true`
/// - Plaintext `http://` rejected unless `allow_loopback == true` AND the
///   host is loopback (remote hosts must always use `https://`)
pub fn validate_remote_mcp_url(
    raw: &str,
    allow_loopback: bool,
) -> Result<reqwest::Url, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("url must not be empty");
    }
    let parsed = egress::validate_http_url(
        trimmed,
        TrustZone::OperatorEndpoint,
        egress::self_listener(),
    )
    .map_err(|err| match err {
        egress::EgressError::InvalidUrl(_) => "url is not a valid HTTP(S) URL",
        egress::EgressError::DisallowedScheme(_) => "url scheme must be https (or loopback http)",
        egress::EgressError::UserInfoNotAllowed => "url must not contain embedded credentials",
        egress::EgressError::MissingHost => "url must include a host",
        egress::EgressError::DisallowedHost(_) | egress::EgressError::DisallowedIp(_) => {
            "url targets a blocked IMDS, link-local, or reserved destination"
        }
        egress::EgressError::SelfListenerBlocked => {
            "url must not target ModelWarden's own listener"
        }
        _ => "url failed egress validation",
    })?;
    let is_loopback = egress::is_loopback_url_host(&parsed);
    if is_loopback && !allow_loopback {
        return Err("loopback remote MCP url requires allow_loopback: true");
    }
    if parsed.scheme() == "http" && !(allow_loopback && is_loopback) {
        return Err(
            "remote MCP url must use https:// (plaintext http:// requires allow_loopback on a loopback host)",
        );
    }
    Ok(parsed)
}

impl McpServerConfig {
    /// Structural validation only: do not open sources during config parsing.
    /// Diagnostics deliberately omit argument values, environment keys, header
    /// values, and source coordinates, which may themselves contain sensitive
    /// information.
    pub fn validate_launch(&self) -> Vec<&'static str> {
        let mut errors = Vec::new();
        let container = self.transport == McpServerTransport::ContainerStdio;
        let sandbox = container || self.transport == McpServerTransport::IsolatedStdio;
        if container {
            if !self
                .container_image_id
                .as_deref()
                .and_then(|id| id.strip_prefix("sha256:"))
                .is_some_and(|id| {
                    id.len() == 64
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                })
            {
                errors.push("container_stdio requires a pinned local container_image_id (sha256 followed by 64 lower-case hex digits)");
            }
        } else if self.container_image_id.is_some() {
            errors.push("container_image_id requires container_stdio");
        }
        if !self.https_origins.is_empty()
            && (!sandbox
                || self.https_origins.iter().any(|raw| {
                    let Ok(url) = egress::validate_http_url(
                        raw,
                        TrustZone::PublicStrict,
                        egress::self_listener(),
                    ) else {
                        return true;
                    };
                    let origin = url.origin().ascii_serialization();
                    url.scheme() != "https"
                        || url
                            .host_str()
                            .is_none_or(|h| h.contains('*') || h.ends_with('.'))
                        || (*raw != origin && *raw != format!("{origin}/"))
                }))
        {
            errors.push("https_origins requires isolated_stdio or container_stdio and exact public HTTPS origins without credentials, paths or wildcards");
        }
        if sandbox {
            if !container
                && !cfg!(all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))
            {
                errors.push("isolated_stdio requires Linux x86_64 or aarch64");
            }
            if self
                .env
                .keys()
                .chain(self.env_refs.keys())
                .any(|name| matches!(name.as_str(), "HOME" | "PATH" | "TMPDIR"))
            {
                errors.push("isolated_stdio manages HOME, PATH and TMPDIR");
            }
            if self.read_only_files.iter().any(|(target, source)| {
                // Validate both as POSIX paths, independent of the config editor's OS.
                let clean = |p: &str| {
                    !p.chars().any(|ch| ch.is_control() || ch == '\\')
                        && p.split('/').all(|c| !matches!(c, "" | "." | ".."))
                };
                !clean(target)
                    || !(source.strip_prefix('/').is_some_and(clean)
                        || (container
                            && cfg!(windows)
                            && std::path::Path::new(source).is_absolute()
                            && !source.chars().any(char::is_control)
                            && source.as_bytes().get(1) == Some(&b':')
                            && !source[2..].contains(':')
                            && !source.split(['/', '\\']).any(|c| matches!(c, "." | ".."))))
                    || target
                        .match_indices('/')
                        .any(|(end, _)| self.read_only_files.contains_key(&target[..end]))
            }) {
                errors.push("read_only_files requires distinct relative file names and absolute host paths without empty, dot or parent components");
            }
            if self
                .read_only_files
                .values()
                .any(|source| is_sensitive_read_only_host_path(source))
            {
                errors.push(
                    "read_only_files must not mount sensitive host credential, system auth, or ModelWarden state paths",
                );
            }
        } else if !self.read_only_files.is_empty() {
            errors.push("read_only_files requires transport isolated_stdio or container_stdio");
        }
        match self.transport {
            McpServerTransport::Stdio
            | McpServerTransport::IsolatedStdio
            | McpServerTransport::ContainerStdio => {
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
                    errors
                        .push("environment keys must be nonblank and contain neither '=' nor NUL");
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
                if self.url.is_some()
                    || self.auth_ref.is_some()
                    || !self.headers.is_empty()
                    || !self.headers_refs.is_empty()
                    || self.allow_loopback
                {
                    errors.push(
                        "stdio MCP server must not set remote transport fields (url, auth_ref, headers, headers_refs, allow_loopback)",
                    );
                }
            }
            McpServerTransport::StreamableHttp | McpServerTransport::Sse => {
                if !self.command.is_empty()
                    || !self.command_refs.is_empty()
                    || !self.env.is_empty()
                    || !self.env_refs.is_empty()
                {
                    errors.push(
                        "remote MCP server must not set stdio fields (command, command_refs, env, env_refs)",
                    );
                }
                match self.url.as_deref() {
                    Some(raw) => {
                        if let Err(err) = validate_remote_mcp_url(raw, self.allow_loopback) {
                            errors.push(err);
                        }
                    }
                    None => errors.push("url must be set for remote MCP transports"),
                }
                if let Some(auth_ref) = &self.auth_ref
                    && validate_secret_reference(auth_ref).is_err()
                {
                    errors.push("auth_ref contains an invalid credential reference");
                }
                let mut seen_header_names = BTreeSet::new();
                for (name, value) in &self.headers {
                    if !is_valid_http_header_name(name) {
                        errors.push("headers contain an invalid HTTP header name");
                        continue;
                    }
                    let lower = name.to_ascii_lowercase();
                    if FORBIDDEN_REMOTE_MCP_HEADERS.contains(&lower.as_str()) {
                        errors
                            .push("headers must not override reserved HTTP/MCP transport headers");
                    }
                    if self.auth_ref.is_some() && lower == "authorization" {
                        errors.push("headers must not specify Authorization when auth_ref is set");
                    }
                    if !seen_header_names.insert(lower) {
                        errors.push("headers contain duplicate header names (case-insensitive)");
                    }
                    if !is_valid_http_header_value(value) {
                        errors.push("headers contain an invalid HTTP header value");
                    }
                }
                for (name, reference) in &self.headers_refs {
                    if !is_valid_http_header_name(name) {
                        errors.push("headers_refs contain an invalid HTTP header name");
                        continue;
                    }
                    let lower = name.to_ascii_lowercase();
                    if FORBIDDEN_REMOTE_MCP_HEADERS.contains(&lower.as_str()) {
                        errors.push(
                            "headers_refs must not override reserved HTTP/MCP transport headers",
                        );
                    }
                    if self.auth_ref.is_some() && lower == "authorization" {
                        errors.push(
                            "headers_refs must not specify Authorization when auth_ref is set",
                        );
                    }
                    if !seen_header_names.insert(lower) {
                        errors
                            .push("headers and headers_refs must not specify the same header name");
                    }
                    if validate_secret_reference(reference).is_err() {
                        errors.push("headers_refs contain an invalid credential reference");
                    }
                }
            }
        }
        errors
    }
}

fn is_sensitive_read_only_host_path_lexical(source: &str) -> bool {
    let slash = source.replace('\\', "/");
    let mut parts: Vec<String> = Vec::new();
    for seg in slash.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other.to_ascii_lowercase()),
        }
    }
    if parts.is_empty() {
        return false;
    }
    let norm = format!("/{}", parts.join("/"));
    let with_trailing = format!("{norm}/");
    let file = parts.last().map(String::as_str).unwrap_or_default();

    if [
        "/.ssh/",
        "/.aws/",
        "/.gnupg/",
        "/.kube/",
        "/.config/gcloud/",
        "/.config/gh/",
        "/.credentials/",
        "/.modelwarden/",
        "/.claude/",
        "/.codex/",
        "/.gemini/",
    ]
    .iter()
    .any(|dir| with_trailing.contains(dir))
    {
        return true;
    }

    if matches!(
        norm.as_str(),
        "/etc/shadow" | "/etc/gshadow" | "/etc/sudoers"
    ) || norm.starts_with("/etc/shadow-")
        || norm.starts_with("/etc/gshadow-")
        || with_trailing.starts_with("/etc/sudoers.d/")
        || with_trailing.starts_with("/etc/ssh/")
        || with_trailing.starts_with("/var/lib/modelwarden/")
        || with_trailing.starts_with("/proc/")
        || with_trailing.starts_with("/sys/")
    {
        return true;
    }

    norm.ends_with("/.hermes/.modelwarden-state.json")
        || norm.ends_with("/modelwarden/config.json")
        || norm.ends_with("/.docker/config.json")
        || file.ends_with(".secret")
        || file.ends_with(".pem")
        || file.ends_with(".key")
        || file == ".env"
        || file.starts_with(".env.")
        || matches!(
            file,
            "session-mode-policy.json"
                | "session-modes.json"
                | ".self-protection-state.key"
                | "self-protection-state.json"
                | "dashboard-auth.json"
                | ".netrc"
                | ".git-credentials"
                | ".npmrc"
                | ".pypirc"
        )
}

fn is_sensitive_read_only_host_path(source: &str) -> bool {
    if is_sensitive_read_only_host_path_lexical(source) {
        return true;
    }
    if let Ok(canonical) = std::fs::canonicalize(source)
        && is_sensitive_read_only_host_path_lexical(&canonical.to_string_lossy())
    {
        return true;
    }
    if let Ok(target) = std::fs::read_link(source) {
        let resolved = if target.is_absolute() {
            target
        } else {
            std::path::Path::new(source)
                .parent()
                .map(|parent| parent.join(&target))
                .unwrap_or(target)
        };
        if is_sensitive_read_only_host_path_lexical(&resolved.to_string_lossy()) {
            return true;
        }
    }
    false
}

/// Owned, non-serializable launch inputs for a stdio child. Its lifetime ends
/// once the child has received its environment and argv. All owned value
/// buffers are zeroized on drop.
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
        if !server.transport.is_stdio() || !server.validate_launch().is_empty() {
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

/// Owned, non-serializable HTTP headers and Bearer auth for a remote MCP
/// session (`streamable_http` or `sse`). All resolved values are zeroized on
/// drop.
pub struct PreparedMcpRemoteCredentials {
    headers: Vec<(String, String)>,
}

impl std::fmt::Debug for PreparedMcpRemoteCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparedMcpRemoteCredentials([REDACTED])")
    }
}

impl Drop for PreparedMcpRemoteCredentials {
    fn drop(&mut self) {
        for (name, value) in &mut self.headers {
            name.zeroize();
            value.zeroize();
        }
    }
}

impl PreparedMcpRemoteCredentials {
    pub fn prepare_sync(server: &McpServerConfig) -> Result<Self, CredentialError> {
        if !server.transport.is_remote() || !server.validate_launch().is_empty() {
            return Err(CredentialError::InvalidReference);
        }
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

        let mut prepared = Self {
            headers: Vec::with_capacity(
                server.headers.len()
                    + server.headers_refs.len()
                    + usize::from(server.auth_ref.is_some()),
            ),
        };
        if let Some(auth_ref) = &server.auth_ref {
            let raw = Zeroizing::new(resolve(auth_ref)?);
            let trimmed = Zeroizing::new(raw.trim().to_string());
            if trimmed.is_empty() || !is_valid_http_header_value(&trimmed) {
                return Err(CredentialError::InvalidSecret);
            }
            let auth_value = if trimmed
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
            {
                trimmed.as_str().to_string()
            } else {
                format!("Bearer {}", trimmed.as_str())
            };
            prepared
                .headers
                .push(("Authorization".to_string(), auth_value));
        }
        for (name, value) in &server.headers {
            prepared.headers.push((name.clone(), value.clone()));
        }
        for (name, reference) in &server.headers_refs {
            let resolved = Zeroizing::new(resolve(reference)?);
            let trimmed = Zeroizing::new(resolved.trim_matches(['\r', '\n']).to_string());
            if trimmed.is_empty() || !is_valid_http_header_value(&trimmed) {
                return Err(CredentialError::InvalidSecret);
            }
            prepared
                .headers
                .push((name.clone(), trimmed.as_str().to_string()));
        }
        Ok(prepared)
    }

    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h3_04_read_only_files_rejects_sensitive_host_paths() {
        let sensitive_sources = [
            "/home/u/.ssh/id_rsa",
            "/home/u/.aws/credentials",
            "/home/u/.gnupg/secring.gpg",
            "/home/u/.kube/config",
            "/home/u/.config/gcloud/credentials.db",
            "/etc/shadow",
            "/ETC/SHADOW",
            "/etc/gshadow",
            "/etc/sudoers",
            "/etc/sudoers.d/admin",
            "/home/u/.hermes/.modelwarden-state.json",
            "/home/u/.config/modelwarden/config.json",
            "/etc/modelwarden/config.json",
            "/home/u/.credentials/token.json",
            "/home/u/.config/modelwarden/peer-cluster.secret",
            "/srv/app/api.secret",
            "/home/u/.config/modelwarden/session-mode-policy.json",
            "/home/u/.claude/modelwarden/session-modes.json",
        ];
        for source in sensitive_sources {
            let cfg = McpServerConfig {
                name: "docs".into(),
                transport: McpServerTransport::IsolatedStdio,
                command: vec!["python3".into(), "server.py".into()],
                read_only_files: BTreeMap::from([("mounted.txt".into(), source.into())]),
                ..Default::default()
            };
            let errors = cfg.validate_launch();
            assert!(
                errors.iter().any(|e| e.contains("sensitive host")),
                "expected sensitive host path rejection for {source}, got {errors:?}"
            );
            assert!(
                !errors.iter().any(|e| e.contains(source)),
                "diagnostic must not echo sensitive host path: {errors:?}"
            );
        }

        let benign = McpServerConfig {
            name: "docs".into(),
            transport: McpServerTransport::IsolatedStdio,
            command: vec!["python3".into(), "server.py".into()],
            read_only_files: BTreeMap::from([("server.py".into(), "/srv/notes/server.py".into())]),
            ..Default::default()
        };
        let supported = cfg!(all(
            target_os = "linux",
            any(target_arch = "aarch64", target_arch = "x86_64")
        ));
        assert_eq!(benign.validate_launch().is_empty(), supported);
    }

    #[test]
    fn h53_01_h62_02_expanded_sensitive_paths_and_symlink_targets_rejected() {
        let extra_sensitive = [
            "/var/lib/modelwarden",
            "/var/lib/modelwarden/audit.jsonl",
            "/home/u/.modelwarden/state.json",
            "/etc/modelwarden/.self-protection-state.key",
            "/etc/modelwarden/self-protection-state.json",
            "/etc/modelwarden/dashboard-auth.json",
            "/home/u/.docker/config.json",
            "/home/u/.netrc",
            "/home/u/.git-credentials",
            "/home/u/.npmrc",
            "/home/u/.pypirc",
            "/home/u/.config/gh/hosts.yml",
            "/etc/ssh",
            "/etc/ssh/ssh_host_ed25519_key",
            "/proc/self/environ",
            "/sys/class/dmi/id/product_uuid",
            "/home/u/.claude/settings.json",
            "/home/u/.codex/auth.json",
            "/home/u/.gemini/oauth_creds.json",
            "/srv/tls/cert.pem",
            "/srv/tls/private.key",
            "/srv/app/.env",
            "/srv/app/.env.production",
        ];
        for source in extra_sensitive {
            let cfg = McpServerConfig {
                name: "docs".into(),
                transport: McpServerTransport::IsolatedStdio,
                command: vec!["python3".into(), "server.py".into()],
                read_only_files: BTreeMap::from([("mounted.txt".into(), source.into())]),
                ..Default::default()
            };
            let errors = cfg.validate_launch();
            assert!(
                errors.iter().any(|e| e.contains("sensitive host")),
                "expected sensitive host path rejection for {source}, got {errors:?}"
            );
        }

        #[cfg(unix)]
        {
            let dir = crate::sensitive_file::private_test_tempdir().unwrap();
            let secret_env = dir.path().join(".env");
            crate::sensitive_file::write_sensitive_file_sync(&secret_env, b"TOKEN=secret").unwrap();
            let benign_link = dir.path().join("notes.txt");
            std::os::unix::fs::symlink(&secret_env, &benign_link).unwrap();

            let cfg = McpServerConfig {
                name: "docs".into(),
                transport: McpServerTransport::IsolatedStdio,
                command: vec!["python3".into(), "server.py".into()],
                read_only_files: BTreeMap::from([(
                    "notes.txt".into(),
                    benign_link.to_string_lossy().into_owned(),
                )]),
                ..Default::default()
            };
            let errors = cfg.validate_launch();
            assert!(
                errors.iter().any(|e| e.contains("sensitive host")),
                "symlink to sensitive host file must be rejected: {errors:?}"
            );
        }
    }

    #[test]
    fn h93_b2_dot_dot_traversal_to_sensitive_host_path_is_rejected() {
        for source in [
            "/tmp/../etc/shadow",
            "/home/u/safe/../.ssh/id_rsa",
            "/tmp/a/b/../../../etc/sudoers",
        ] {
            assert!(
                is_sensitive_read_only_host_path_lexical(source),
                "expected lexical traversal rejection for {source}"
            );
            let cfg = McpServerConfig {
                name: "docs".into(),
                transport: McpServerTransport::IsolatedStdio,
                command: vec!["python3".into(), "server.py".into()],
                read_only_files: BTreeMap::from([("mounted.txt".into(), source.into())]),
                ..Default::default()
            };
            let errors = cfg.validate_launch();
            assert!(
                errors.iter().any(|e| e.contains("sensitive host")),
                "expected validate_launch rejection for {source}, got {errors:?}"
            );
        }
    }
}
