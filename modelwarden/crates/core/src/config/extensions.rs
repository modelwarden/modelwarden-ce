//! Out-of-process server-side extension runner configuration.
//!
//! Extensions are process-isolated hooks (`pre_tool_evaluate`, `post_tool_result`,
//! `audit_sink`) communicating over newline-delimited JSON-RPC 2.0 (stdio / Unix
//! domain socket) or local HTTP. Portable configs containing `approval_notifier`
//! hooks parse cleanly, while Community Edition strips `approval_notifier` at
//! runtime because out-of-band remote approval bridges are Pro/Enterprise-only.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};

use crate::credentials::{SecretReference, validate_secret_reference};

static EXT_URL_USERINFO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)([a-z][a-z0-9+.-]*://)[^/\s"'<>@]+@"#).expect("valid url userinfo regex")
});

static EXT_URL_SECRET_QUERY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)([?&][^\s=&"'<>]*(?:token|password|passwd|secret|api[_-]?key|access[_-]?key|key|signature|sig|credential|auth|code)[^\s=&"'<>]*)=[^\s&#"'<>]+"#,
    )
    .expect("valid url secret query regex")
});

static EXT_MW_LICENSE_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:mwf|mwlp|mwsp|mwse|mwle)_[A-Za-z0-9._\-+/=]{8,}")
        .expect("valid license token regex")
});

static EXT_FLAG_EQ_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(--?[a-z0-9_.-]*(?:token|password|passwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|auth|bearer|signing[_-]?key)[a-z0-9_.-]*=).+$",
    )
    .expect("valid flag secret regex")
});

static EXT_SENSITIVE_HEADER_ARG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^((?:proxy-)?authorization|x-api-key|api-key|cookie|set-cookie|[a-z0-9_-]*(?:token|secret|password|key|auth)[a-z0-9_-]*)\s*:\s*.+$",
    )
    .expect("valid sensitive header arg regex")
});

/// Scrub URL userinfo (`user:pass@`), secret-looking query parameters
/// (`?token=...`, `?api_key=...`, etc.), license keys, and embedded token shapes.
pub fn scrub_extension_url_credentials(raw: &str) -> String {
    let step1 = EXT_URL_USERINFO_RE.replace_all(raw, "${1}<redacted>@");
    let step2 = EXT_URL_SECRET_QUERY_RE.replace_all(&step1, "${1}=<redacted>");
    let step3 = crate::redaction::redact_text(&step2);
    EXT_MW_LICENSE_TOKEN_RE
        .replace_all(&step3, "<redacted>")
        .into_owned()
}

fn is_secret_value_flag(arg: &str) -> bool {
    let lower = arg.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "-p") {
        return true;
    }
    if lower.starts_with("-p") && !lower.starts_with("--") && lower.len() > 2 {
        // Attached short password (`-pSECRET`) is scrubbed in place by
        // `scrub_single_stdio_arg` and must not swallow the following argument.
        return false;
    }
    if !lower.starts_with('-') || lower.contains('=') {
        return false;
    }
    let name = lower.trim_start_matches('-');
    const SECRET_STEMS: &[&str] = &[
        "token",
        "password",
        "passwd",
        "secret",
        "api-key",
        "api_key",
        "apikey",
        "access-key",
        "access_key",
        "private-key",
        "private_key",
        "credential",
        "auth",
        "bearer",
        "signing-key",
        "signing_key",
    ];
    SECRET_STEMS.iter().any(|stem| name.contains(stem))
}

fn is_header_flag(arg: &str) -> bool {
    matches!(arg.trim(), "-H" | "--header" | "--headers")
}

fn is_sensitive_url_query_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if matches!(
        lower.as_str(),
        "key" | "sig" | "signature" | "auth" | "code"
    ) || lower.ends_with("_key")
        || lower.ends_with("-key")
    {
        return true;
    }
    const SECRET_QUERY_STEMS: &[&str] = &[
        "token",
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "api-key",
        "access_key",
        "access-key",
        "private_key",
        "private-key",
        "credential",
        "bearer",
    ];
    SECRET_QUERY_STEMS.iter().any(|stem| lower.contains(stem))
}

fn is_standalone_non_secret_flag(arg: &str) -> bool {
    matches!(
        arg.trim(),
        "--verbose" | "-v" | "--quiet" | "-q" | "--debug" | "--help" | "-h" | "--version" | "-V"
    )
}

fn scrub_single_stdio_arg(arg: &str) -> String {
    if arg.starts_with("-p") && !arg.starts_with("--") && arg.len() > 2 {
        return if arg.starts_with("-p=") {
            "-p=<redacted>".to_string()
        } else {
            "-p<redacted>".to_string()
        };
    }
    if let Some(caps) = EXT_FLAG_EQ_SECRET_RE.captures(arg)
        && let Some(prefix) = caps.get(1)
    {
        return format!("{}<redacted>", prefix.as_str());
    }
    if let Some((key, val)) = arg.split_once('=')
        && !key.is_empty()
        && !val.is_empty()
        && !key.starts_with('-')
        && (is_forbidden_child_env_var(key) || {
            let lower = key.to_ascii_lowercase();
            lower.contains("token")
                || lower.contains("secret")
                || lower.contains("password")
                || lower.contains("passwd")
                || lower.contains("api_key")
                || lower.contains("apikey")
                || lower.contains("credential")
                || lower.contains("auth")
        })
    {
        return format!("{key}=<redacted>");
    }
    if let Some(caps) = EXT_SENSITIVE_HEADER_ARG_RE.captures(arg)
        && let Some(header_name) = caps.get(1)
    {
        return format!("{}: <redacted>", header_name.as_str());
    }
    scrub_extension_url_credentials(arg)
}

/// Scrub secret-looking flags, header args, assignments, URLs, and tokens from
/// `stdio.args` while preserving array length and non-secret argument text.
pub fn scrub_extension_stdio_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut mask_next_value = false;
    let mut mask_next_header = false;
    for arg in args {
        if mask_next_value {
            mask_next_value = false;
            if is_standalone_non_secret_flag(arg)
                || is_secret_value_flag(arg)
                || is_header_flag(arg)
            {
                // Do not swallow an unrelated flag (e.g. `-p --verbose`).
                // Fall through to process `arg` normally.
            } else if arg.is_empty() {
                out.push(String::new());
                continue;
            } else {
                out.push("<redacted>".to_string());
                continue;
            }
        }
        if mask_next_header {
            mask_next_header = false;
            if let Some(caps) = EXT_SENSITIVE_HEADER_ARG_RE.captures(arg)
                && let Some(header_name) = caps.get(1)
            {
                out.push(format!("{}: <redacted>", header_name.as_str()));
            } else {
                out.push(scrub_single_stdio_arg(arg));
            }
            continue;
        }
        if is_secret_value_flag(arg) {
            mask_next_value = true;
            out.push(arg.clone());
            continue;
        }
        if is_header_flag(arg) {
            mask_next_header = true;
            out.push(arg.clone());
            continue;
        }
        out.push(scrub_single_stdio_arg(arg));
    }
    out
}

/// Default per-call IPC payload/response cap (256 KiB).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 262_144;
/// Hard upper bound for `max_payload_bytes` (4 MiB).
pub const MAX_PAYLOAD_BYTES_LIMIT: usize = 4 * 1024 * 1024;
/// Default per-hook call timeout in milliseconds (1.5s).
pub const DEFAULT_TIMEOUT_MS: u64 = 1_500;
/// Minimum allowed per-hook call timeout in milliseconds.
pub const MIN_TIMEOUT_MS: u64 = 50;
/// Maximum allowed per-hook call timeout in milliseconds.
pub const MAX_TIMEOUT_MS: u64 = 30_000;
/// Maximum configured extension hooks.
pub const MAX_EXTENSION_HOOKS: usize = 64;
/// Maximum length of an extension hook name.
pub const MAX_HOOK_NAME_LEN: usize = 64;
/// Maximum length of a wildcard pattern (`tool_filter` / `denied_target_sessions`).
pub const MAX_WILDCARD_PATTERN_LEN: usize = 128;
/// Default concurrent calls permitted per extension hook.
pub const DEFAULT_HOOK_MAX_CONCURRENCY: usize = 4;
/// Hard upper bound for per-hook `max_concurrency`.
pub const MAX_HOOK_CONCURRENCY_LIMIT: usize = 64;
/// Default request recycling limit for persistent pooled `stdio` workers.
pub const DEFAULT_POOL_MAX_REQUESTS: u64 = 1_000;

/// Worker lifecycle strategy for `stdio` extension hooks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdioWorkerMode {
    /// Spawn a fresh OS process per JSON-RPC invocation (strongest cross-call
    /// heap isolation; default for backwards compatibility).
    #[default]
    PerCall,
    /// Maintain a bounded pool of persistent long-lived workers reused across
    /// invocations with automatic `max_requests` recycling and drop-on-error
    /// confinement.
    Pooled,
}

impl StdioWorkerMode {
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::PerCall)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerCall => "per_call",
            Self::Pooled => "pooled",
        }
    }
}

/// Returns `true` for dynamic-linker / interpreter / shell-startup hijack
/// variables or ModelWarden internal variables that must NEVER be forwarded
/// into an extension child process (via either `env_allowlist` or `env_refs`).
pub fn is_runtime_hijack_or_mw_env_var(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.contains('=') || trimmed.contains('\0') {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("MW_") || upper.starts_with("MODELWARDEN_") {
        return true;
    }
    const HIJACK_EXACT: &[&str] = &[
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "LD_DEBUG",
        "LD_DYNAMIC_WEAK",
        "LD_ORIGIN_PATH",
        "LD_PROFILE",
        "LD_USE_LOAD_BIAS",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "DYLD_FALLBACK_FRAMEWORK_PATH",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "NODE_OPTIONS",
        "NODE_PATH",
        "RUBYOPT",
        "RUBYLIB",
        "PERL5OPT",
        "PERL5LIB",
        "BASH_ENV",
        "ENV",
        "PROMPT_COMMAND",
        "IFS",
        "GCONV_PATH",
        "HOSTALIASES",
        "LOCALDOMAIN",
        "RES_OPTIONS",
        "ZDOTDIR",
    ];
    HIJACK_EXACT.contains(&upper.as_str())
}

/// Returns `true` for environment variable names that must NEVER be inherited
/// from the ambient proxy environment via `env_allowlist`.
///
/// Operators that intentionally want to inject a secret into a `stdio` hook
/// should configure `transport.env_refs` instead of passing ambient process
/// secrets through `env_allowlist`.
pub fn is_forbidden_child_env_var(name: &str) -> bool {
    if is_runtime_hijack_or_mw_env_var(name) {
        return true;
    }
    let upper = name.trim().to_ascii_uppercase();
    const FORBIDDEN_PREFIXES: &[&str] = &[
        "OPENAI_",
        "ANTHROPIC_",
        "GEMINI_",
        "GOOGLE_API_",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "AWS_SECRET",
        "AWS_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AZURE_OPENAI_",
        "OPENROUTER_",
        "MISTRAL_",
        "XAI_",
        "DEEPSEEK_",
        "GROQ_",
        "COHERE_",
        "TOGETHER_",
        "FIREWORKS_",
        "PERPLEXITY_",
        "PADDLE_",
        "HF_TOKEN",
        "HUGGING_FACE_HUB_TOKEN",
        "CLAUDE_",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITLAB_TOKEN",
        "DATABASE_URL",
        "REDIS_URL",
        "MONGODB_URI",
        "AMQP_URL",
        "PGPASSWORD",
        "MYSQL_PWD",
    ];
    if FORBIDDEN_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
    {
        return true;
    }
    const FORBIDDEN_SUBSTRINGS: &[&str] = &[
        "API_KEY",
        "APIKEY",
        "SECRET_KEY",
        "PRIVATE_KEY",
        "ACCESS_TOKEN",
        "REFRESH_TOKEN",
        "AUTH_TOKEN",
        "BEARER_TOKEN",
        "LICENSE_TOKEN",
        "LICENSE_KEY",
        "DASHBOARD_PASSWORD",
        "_PASSWORD",
        "PASSWORD_",
        "_PASSWD",
        "_SECRET",
        "SECRET_",
    ];
    upper == "PASSWORD"
        || upper == "PASSWD"
        || upper == "SECRET"
        || FORBIDDEN_SUBSTRINGS.iter().any(|sub| upper.contains(sub))
}

/// Returns `true` if `ip` belongs to a cloud instance metadata / link-local
/// SSRF target that extension HTTP transports must unconditionally deny.
///
/// Covers:
/// - IPv4 link-local `169.254.0.0/16` (AWS/GCP/Azure IMDS + RFC 3927)
/// - Azure Wireserver `168.63.129.16`
/// - IPv6 link-local `fe80::/10`
/// - AWS EC2 IMDSv2 IPv6 `fd00:ec2::254`
/// - IPv4-mapped IPv6 (`::ffff:a.b.c.d`)
/// - Deprecated IPv4-compatible IPv6 (`::a.b.c.d`, excluding `::` and `::1`)
/// - RFC 6052 Well-Known NAT64 (`64:ff9b::/96`) embedding a blocked IPv4
/// - RFC 8215 Local-Use NAT64 (`64:ff9b:1::/48`) unconditionally
pub fn is_blocked_imds_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_imds_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_imds_v4(mapped);
            }
            let segs = v6.segments();
            // Deprecated IPv4-compatible IPv6 `::a.b.c.d` (excluding :: and ::1).
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
                let [a, b] = segs[6].to_be_bytes();
                let [c, d] = segs[7].to_be_bytes();
                if is_blocked_imds_v4(Ipv4Addr::new(a, b, c, d)) {
                    return true;
                }
            }
            // RFC 6052 Well-Known NAT64 prefix `64:ff9b::/96`.
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
                let [a, b] = segs[6].to_be_bytes();
                let [c, d] = segs[7].to_be_bytes();
                if is_blocked_imds_v4(Ipv4Addr::new(a, b, c, d)) {
                    return true;
                }
            }
            // RFC 8215 Local-Use NAT64 prefix `64:ff9b:1::/48` (can embed IPv4
            // at multiple prefix offsets; block unconditionally).
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
                return true;
            }
            // Link-local fe80::/10
            if (segs[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // AWS EC2 IMDSv2 IPv6 endpoint fd00:ec2::254
            v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

fn is_blocked_imds_v4(v4: Ipv4Addr) -> bool {
    // 169.254.0.0/16 (AWS/GCP/Azure IMDS + RFC 3927 link-local)
    // 168.63.129.16 (Azure Wireserver)
    v4.is_link_local() || v4 == Ipv4Addr::new(168, 63, 129, 16)
}

pub fn is_blocked_imds_hostname(host: &str) -> bool {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        normalized.as_str(),
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "metadata.azure.internal"
            | "metadata.aws.internal"
    )
}

fn parse_host_ip(host_str: &str) -> Option<IpAddr> {
    let trimmed = host_str
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_str.trim());
    trimmed.parse::<IpAddr>().ok()
}

fn is_loopback_url_host(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if let Some(ip) = parse_host_ip(host) {
        return ip.is_loopback();
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost")
}

/// Validate an HTTP extension target URL against scheme, cloud-IMDS SSRF, and
/// cleartext credential transport rules.
pub fn validate_extension_http_url(
    raw_url: &str,
    _has_secret_headers: bool,
) -> Result<reqwest::Url, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("must be a valid http:// or https:// URL".into());
    }
    let parsed =
        reqwest::Url::parse(trimmed).map_err(|_| "must be a valid http:// or https:// URL")?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("must use http:// or https://".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("must not contain URL userinfo credentials".into());
    }
    if parsed
        .query_pairs()
        .any(|(key, _)| is_sensitive_url_query_key(&key))
    {
        return Err("must not contain sensitive query credentials".into());
    }
    let Some(host) = parsed.host_str() else {
        return Err("must include a target host".into());
    };
    if let Some(ip) = parse_host_ip(host) {
        if is_blocked_imds_ip(ip) {
            return Err("targets a blocked link-local or cloud metadata address".into());
        }
    } else if is_blocked_imds_hostname(host) {
        return Err("targets a blocked cloud metadata hostname".into());
    }
    if scheme == "http" && !is_loopback_url_host(&parsed) {
        return Err("cleartext http:// is permitted only for loopback hosts; use https://".into());
    }
    Ok(parsed)
}

/// Top-level `extensions` configuration section in [`super::ModelWardenConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionsConfig {
    /// Master switch for the out-of-process extension runner (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Maximum serialized IPC payload / response bytes (default 256 KiB, clamped `<= 4 MiB`).
    #[serde(
        default = "default_max_payload_bytes",
        deserialize_with = "deserialize_clamped_max_payload_bytes"
    )]
    pub max_payload_bytes: usize,
    /// Default per-hook call timeout in milliseconds (default `1500`, clamped `[50, 30_000]`).
    #[serde(
        default = "default_timeout_ms",
        deserialize_with = "deserialize_clamped_timeout_ms"
    )]
    pub default_timeout_ms: u64,
    /// Ordered list of configured extension hooks.
    #[serde(default)]
    pub hooks: Vec<ExtensionHookConfig>,
}

impl Default for ExtensionsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
            hooks: Vec::new(),
        }
    }
}

impl ExtensionsConfig {
    /// Effective payload byte cap, always clamped to `[1, 4 MiB]`.
    pub fn effective_max_payload_bytes(&self) -> usize {
        if self.max_payload_bytes == 0 {
            DEFAULT_MAX_PAYLOAD_BYTES
        } else {
            self.max_payload_bytes.min(MAX_PAYLOAD_BYTES_LIMIT)
        }
    }

    /// Effective default timeout in milliseconds, clamped to `[50, 30_000]`.
    pub fn effective_default_timeout_ms(&self) -> u64 {
        clamp_timeout_ms(self.default_timeout_ms)
    }

    /// Validate all configured hooks and return human-readable validation errors.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.max_payload_bytes == 0 || self.max_payload_bytes > MAX_PAYLOAD_BYTES_LIMIT {
            errors.push(format!(
                "extensions.max_payload_bytes must be between 1 and {MAX_PAYLOAD_BYTES_LIMIT}"
            ));
        }
        if self.hooks.len() > MAX_EXTENSION_HOOKS {
            errors.push(format!(
                "extensions.hooks must contain at most {MAX_EXTENSION_HOOKS} hooks"
            ));
        }
        let mut names = HashSet::new();
        for (idx, hook) in self.hooks.iter().enumerate() {
            let prefix = format!("extensions.hooks[{idx}]");
            let name = hook.name.trim();
            if name.is_empty()
                || name.len() > MAX_HOOK_NAME_LEN
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                errors.push(format!(
                    "{prefix}.name must be 1-{MAX_HOOK_NAME_LEN} ASCII letters, digits, '-', '_', or '.'"
                ));
            } else if !names.insert(name.to_ascii_lowercase()) {
                errors.push(format!("{prefix}.name '{name}' is duplicated"));
            }
            if hook.timeout_ms < MIN_TIMEOUT_MS || hook.timeout_ms > MAX_TIMEOUT_MS {
                errors.push(format!(
                    "{prefix}.timeout_ms must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS}"
                ));
            }
            match &hook.transport {
                ExtensionTransport::Stdio {
                    command,
                    args: _,
                    env_allowlist,
                    env_refs,
                    worker_mode: _,
                    max_concurrency,
                    max_requests,
                } => {
                    if command.trim().is_empty() {
                        errors.push(format!("{prefix}.transport.command must be non-empty"));
                    }
                    for var in env_allowlist {
                        let trimmed = var.trim();
                        if trimmed.is_empty() || trimmed.contains('=') || trimmed.contains('\0') {
                            errors.push(format!(
                                "{prefix}.transport.env_allowlist contains an invalid variable name"
                            ));
                            break;
                        }
                        if is_forbidden_child_env_var(trimmed) {
                            errors.push(format!(
                                "{prefix}.transport.env_allowlist variable '{trimmed}' is forbidden; use transport.env_refs for explicit extension credentials"
                            ));
                        }
                    }
                    let mut env_ref_names = HashSet::new();
                    for (env_name, secret_ref) in env_refs {
                        let trimmed = env_name.trim();
                        let upper = trimmed.to_ascii_uppercase();
                        if trimmed.is_empty()
                            || trimmed.contains('=')
                            || trimmed.contains('\0')
                            || !env_ref_names.insert(upper.clone())
                        {
                            errors.push(format!(
                                "{prefix}.transport.env_refs contains an invalid or duplicate variable name"
                            ));
                            break;
                        }
                        if is_runtime_hijack_or_mw_env_var(trimmed)
                            || matches!(
                                upper.as_str(),
                                "PATH" | "HOME" | "USERPROFILE" | "SYSTEMROOT" | "COMSPEC"
                            )
                        {
                            errors.push(format!(
                                "{prefix}.transport.env_refs variable '{trimmed}' is forbidden"
                            ));
                        }
                        if validate_secret_reference(secret_ref).is_err() {
                            errors.push(format!(
                                "{prefix}.transport.env_refs['{env_name}'] is not a valid secret reference"
                            ));
                        }
                    }
                    if let Some(conc) = max_concurrency
                        && (*conc == 0 || *conc > MAX_HOOK_CONCURRENCY_LIMIT)
                    {
                        errors.push(format!(
                            "{prefix}.transport.max_concurrency must be between 1 and {MAX_HOOK_CONCURRENCY_LIMIT}"
                        ));
                    }
                    if let Some(max_req) = max_requests
                        && *max_req == 0
                    {
                        errors.push(format!(
                            "{prefix}.transport.max_requests must be at least 1"
                        ));
                    }
                }
                ExtensionTransport::Unix { path } => {
                    if path.as_os_str().is_empty()
                        || path.as_os_str().as_encoded_bytes().contains(&0)
                    {
                        errors.push(format!(
                            "{prefix}.transport.path must be a valid non-empty path"
                        ));
                    }
                    #[cfg(not(unix))]
                    {
                        errors.push(format!(
                            "{prefix}.transport.kind 'unix' is not supported on this platform"
                        ));
                    }
                }
                ExtensionTransport::Http { url, headers_refs } => {
                    if let Err(reason) = validate_extension_http_url(url, !headers_refs.is_empty())
                    {
                        errors.push(format!("{prefix}.transport.url {reason}"));
                    }
                    let mut header_names = HashSet::new();
                    for (header_name, secret_ref) in headers_refs {
                        if reqwest::header::HeaderName::from_bytes(header_name.as_bytes()).is_err()
                            || !header_names.insert(header_name.to_ascii_lowercase())
                        {
                            errors.push(format!(
                                "{prefix}.transport.headers_refs contains invalid or duplicate header names"
                            ));
                            break;
                        }
                        if validate_secret_reference(secret_ref).is_err() {
                            errors.push(format!(
                                "{prefix}.transport.headers_refs['{header_name}'] is not a valid secret reference"
                            ));
                        }
                    }
                }
            }
            if let Some(secret_ref) = &hook.callback_secret_ref
                && validate_secret_reference(secret_ref).is_err()
            {
                errors.push(format!(
                    "{prefix}.callback_secret_ref is not a valid secret reference"
                ));
            }
            if let Some(expires_at) = hook.expires_at
                && expires_at <= 0
            {
                errors.push(format!(
                    "{prefix}.expires_at must be a positive Unix timestamp"
                ));
            }
            if let Some(limit) = hook.max_decisions_per_hour
                && limit == 0
            {
                errors.push(format!(
                    "{prefix}.max_decisions_per_hour must be at least 1"
                ));
            }
            if hook.tool_filter.iter().any(|entry| {
                let trimmed = entry.trim();
                trimmed.is_empty()
                    || entry.contains('\0')
                    || trimmed.chars().count() > MAX_WILDCARD_PATTERN_LEN
            }) {
                errors.push(format!(
                    "{prefix}.tool_filter entries must be non-empty, contain no NUL bytes, and be at most {MAX_WILDCARD_PATTERN_LEN} characters"
                ));
            }
            for (field_name, list) in [
                ("allowed_workdirs", &hook.allowed_workdirs),
                ("denied_paths", &hook.denied_paths),
                ("denied_target_sessions", &hook.denied_target_sessions),
            ] {
                if list
                    .iter()
                    .any(|entry| entry.trim().is_empty() || entry.contains('\0'))
                {
                    errors.push(format!(
                        "{prefix}.{field_name} entries must be non-empty and must not contain NUL bytes"
                    ));
                }
            }
        }
        errors
    }
}

/// Hook point in the proxy lifecycle where an extension runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionPoint {
    PreToolEvaluate,
    PostToolResult,
    StopEvaluate,
    ApprovalNotifier,
    AuditSink,
}

impl ExtensionPoint {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreToolEvaluate => "pre_tool_evaluate",
            Self::PostToolResult => "post_tool_result",
            Self::StopEvaluate => "stop_evaluate",
            Self::ApprovalNotifier => "approval_notifier",
            Self::AuditSink => "audit_sink",
        }
    }

    /// Canonical JSON-RPC 2.0 method name for this hook point.
    pub const fn rpc_method(self) -> &'static str {
        match self {
            Self::PreToolEvaluate => "mw.extension.pre_tool_evaluate.v1",
            Self::PostToolResult => "mw.extension.post_tool_result.v1",
            Self::StopEvaluate => "mw.extension.stop_evaluate.v1",
            Self::ApprovalNotifier => "mw.extension.approval_notifier.v1",
            Self::AuditSink => "mw.extension.audit_sink.v1",
        }
    }
}

/// Out-of-process transport used to invoke an extension hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExtensionTransport {
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env_allowlist: Vec<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env_refs: BTreeMap<String, SecretReference>,
        #[serde(default, skip_serializing_if = "StdioWorkerMode::is_default")]
        worker_mode: StdioWorkerMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_concurrency: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_requests: Option<u64>,
    },
    Unix {
        path: PathBuf,
    },
    Http {
        url: String,
        #[serde(default)]
        headers_refs: BTreeMap<String, SecretReference>,
    },
}

impl ExtensionTransport {
    /// Return the HTTP `headers_refs` map if this transport is `Http`.
    pub fn headers_refs(&self) -> Option<&BTreeMap<String, SecretReference>> {
        match self {
            Self::Http { headers_refs, .. } => Some(headers_refs),
            Self::Stdio { .. } | Self::Unix { .. } => None,
        }
    }

    /// Return the `stdio` `env_refs` map if this transport is `Stdio`.
    pub fn env_refs(&self) -> Option<&BTreeMap<String, SecretReference>> {
        match self {
            Self::Stdio { env_refs, .. } => Some(env_refs),
            Self::Unix { .. } | Self::Http { .. } => None,
        }
    }

    /// Effective per-hook concurrency limit for this transport.
    pub fn effective_max_concurrency(&self) -> usize {
        match self {
            Self::Stdio {
                max_concurrency: Some(limit),
                ..
            } => (*limit).clamp(1, MAX_HOOK_CONCURRENCY_LIMIT),
            _ => DEFAULT_HOOK_MAX_CONCURRENCY,
        }
    }
}

/// Error-handling policy when an extension fails, times out, or returns invalid output.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionOnError {
    /// Fail closed: treat extension failure as a deny / block (default).
    #[default]
    Deny,
    /// Fail open: allow the call and record an annotation + ErrorStore entry.
    Allow,
    /// Record a flag / warning annotation + ErrorStore entry without blocking.
    Flag,
}

/// Configuration for a single out-of-process extension hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionHookConfig {
    pub name: String,
    #[serde(default = "super::defaults::default_true")]
    pub enabled: bool,
    pub point: ExtensionPoint,
    pub transport: ExtensionTransport,
    #[serde(
        default = "default_timeout_ms",
        deserialize_with = "deserialize_clamped_timeout_ms"
    )]
    pub timeout_ms: u64,
    #[serde(default)]
    pub on_error: ExtensionOnError,
    #[serde(default)]
    pub tool_filter: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_secret_ref: Option<SecretReference>,
    /// Opt-in delegated supervisor guardrail: require verified actor session
    /// identity distinct from the target approval's session/parent/terminal,
    /// require a bounded rationale, and record `decision_source = "coordinator_delegated"`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_distinct_actor_session: bool,
    /// Optional Unix timestamp (seconds) after which delegated callbacks and
    /// snapshot pulls for this hook fail closed with `403 delegation_expired`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// Optional sliding-window (3600s) blast-radius cap on callback decisions
    /// per hour; exceeding it fails closed with `429 delegation_rate_limited`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_decisions_per_hour: Option<u32>,
    /// Optional guardrail refusing callbacks on repeat-floored cards (`403 scope_denied`).
    /// Defaults to `true` when `require_distinct_actor_session == true` and
    /// `false` otherwise unless explicitly overridden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_floored: Option<bool>,
    /// Optional workspace prefix allowlist for delegated callbacks; when
    /// non-empty, the target call's workspace and all `target_paths` must stay
    /// inside an allowed workdir (`403 scope_denied` otherwise).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_workdirs: Vec<String>,
    /// Optional denied path prefixes / globs for delegated callbacks; deny
    /// strictly wins over `allowed_workdirs` (`403 scope_denied`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_paths: Vec<String>,
    /// Optional target session IDs / wildcard patterns this hook may never
    /// decide (`403 self_approval_forbidden`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_target_sessions: Vec<String>,
}

impl ExtensionHookConfig {
    /// Canonical lowercase trimmed hook name used for duplicate detection,
    /// callback matching, and credential identity binding.
    pub fn normalized_name(&self) -> String {
        self.name.trim().to_ascii_lowercase()
    }

    /// Case-insensitive, whitespace-trimmed hook name match consistent with
    /// [`ExtensionsConfig::validate`].
    pub fn matches_name(&self, other: &str) -> bool {
        self.name.trim().eq_ignore_ascii_case(other.trim())
    }

    /// Effective per-call timeout in milliseconds, clamped to `[50, 30_000]`.
    pub fn effective_timeout_ms(&self, default_timeout_ms: u64) -> u64 {
        if self.timeout_ms == 0 {
            clamp_timeout_ms(default_timeout_ms)
        } else {
            clamp_timeout_ms(self.timeout_ms)
        }
    }

    /// Effective repeat-floor refusal policy: defaults to `true` for
    /// distinct-actor supervisor hooks and `false` for ordinary hooks unless
    /// explicitly set.
    pub fn effective_deny_floored(&self) -> bool {
        self.deny_floored
            .unwrap_or(self.require_distinct_actor_session)
    }

    /// Returns `true` when `expires_at` is set and `now_secs >= expires_at`.
    pub fn is_expired(&self, now_secs: i64) -> bool {
        self.expires_at.is_some_and(|exp| now_secs >= exp)
    }

    /// Returns `true` if `session_id` matches any configured entry in
    /// `denied_target_sessions` (case-insensitive, whitespace-trimmed, `*`/`?` wildcard).
    pub fn matches_denied_target_session(&self, session_id: &str) -> bool {
        let trimmed = session_id.trim();
        if trimmed.is_empty() || self.denied_target_sessions.is_empty() {
            return false;
        }
        self.denied_target_sessions
            .iter()
            .any(|pattern| wildcard_match(pattern, trimmed))
    }

    /// Returns `true` if `tool_name` matches `tool_filter` (or if `tool_filter` is empty).
    pub fn matches_tool(&self, tool_name: &str) -> bool {
        if self.tool_filter.is_empty() {
            return true;
        }
        self.tool_filter
            .iter()
            .any(|pattern| wildcard_match(pattern, tool_name))
    }

    /// Returns `true` if this hook references any protected external credentials.
    pub fn uses_secret_references(&self) -> bool {
        self.callback_secret_ref.is_some()
            || self.transport.headers_refs().is_some_and(|h| !h.is_empty())
            || self.transport.env_refs().is_some_and(|e| !e.is_empty())
    }
}

fn default_max_payload_bytes() -> usize {
    DEFAULT_MAX_PAYLOAD_BYTES
}

fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

pub fn clamp_max_payload_bytes(bytes: usize) -> usize {
    if bytes == 0 {
        DEFAULT_MAX_PAYLOAD_BYTES
    } else {
        bytes.min(MAX_PAYLOAD_BYTES_LIMIT)
    }
}

pub fn clamp_timeout_ms(ms: u64) -> u64 {
    ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)
}

fn deserialize_clamped_max_payload_bytes<'de, D>(deserializer: D) -> Result<usize, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = usize::deserialize(deserializer)?;
    Ok(clamp_max_payload_bytes(raw))
}

fn deserialize_clamped_timeout_ms<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = u64::deserialize(deserializer)?;
    Ok(clamp_timeout_ms(raw))
}

/// Simple `*`-wildcard matcher (case-insensitive) for `tool_filter`.
/// Caps pattern length and collapses consecutive `*` to prevent abusive patterns.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() || pattern.chars().count() > MAX_WILDCARD_PATTERN_LEN {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    let mut p: Vec<char> = Vec::with_capacity(pattern.len());
    for ch in pattern.to_ascii_lowercase().chars() {
        if ch == '*' && p.last() == Some(&'*') {
            continue;
        }
        p.push(ch);
    }
    if p.len() == 1 && p[0] == '*' {
        return true;
    }
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || p[pi] == '?') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_clamping_work() {
        let cfg: ExtensionsConfig = serde_json::from_str("{}").unwrap();
        assert!(!cfg.enabled);
        assert_eq!(cfg.max_payload_bytes, DEFAULT_MAX_PAYLOAD_BYTES);
        assert_eq!(cfg.default_timeout_ms, DEFAULT_TIMEOUT_MS);
        assert!(cfg.hooks.is_empty());

        let clamped: ExtensionsConfig = serde_json::from_str(
            r#"{
                "enabled": true,
                "max_payload_bytes": 99999999,
                "default_timeout_ms": 5,
                "hooks": [{
                    "name": "scanner",
                    "point": "pre_tool_evaluate",
                    "transport": { "kind": "stdio", "command": "true" },
                    "timeout_ms": 999999
                }]
            }"#,
        )
        .unwrap();
        assert_eq!(clamped.max_payload_bytes, MAX_PAYLOAD_BYTES_LIMIT);
        assert_eq!(clamped.default_timeout_ms, MIN_TIMEOUT_MS);
        assert_eq!(clamped.hooks[0].timeout_ms, MAX_TIMEOUT_MS);
        assert_eq!(clamped.hooks[0].on_error, ExtensionOnError::Deny);
        assert!(clamped.validate().is_empty());
    }

    #[test]
    fn wildcard_tool_filter_matches_expected_names() {
        let hook = ExtensionHookConfig {
            name: "mcp-filter".into(),
            enabled: true,
            point: ExtensionPoint::PostToolResult,
            transport: ExtensionTransport::Stdio {
                command: "true".into(),
                args: vec![],
                env_allowlist: vec![],
                env_refs: BTreeMap::new(),
                worker_mode: StdioWorkerMode::PerCall,
                max_concurrency: None,
                max_requests: None,
            },
            timeout_ms: DEFAULT_TIMEOUT_MS,
            on_error: ExtensionOnError::Deny,
            tool_filter: vec!["mcp:*".into(), "WebSearch".into()],
            callback_secret_ref: None,
            require_distinct_actor_session: false,
            expires_at: None,
            max_decisions_per_hour: None,
            deny_floored: None,
            allowed_workdirs: vec![],
            denied_paths: vec![],
            denied_target_sessions: vec![],
        };
        assert!(hook.matches_tool("mcp:github:get_issue"));
        assert!(hook.matches_tool("websearch"));
        assert!(!hook.matches_tool("Bash"));
    }

    #[test]
    fn supervisor_guardrails_roundtrip_and_omit_defaults() {
        let plain: ExtensionHookConfig = serde_json::from_str(
            r#"{
                "name": "plain-notifier",
                "point": "approval_notifier",
                "transport": { "kind": "http", "url": "http://127.0.0.1:9001/hook" }
            }"#,
        )
        .unwrap();
        assert!(!plain.require_distinct_actor_session);
        assert!(!plain.effective_deny_floored());
        assert!(!plain.is_expired(1_700_000_000));
        let serialized_plain = serde_json::to_value(&plain).unwrap();
        for omitted in [
            "require_distinct_actor_session",
            "expires_at",
            "max_decisions_per_hour",
            "deny_floored",
            "allowed_workdirs",
            "denied_paths",
            "denied_target_sessions",
        ] {
            assert!(
                serialized_plain.get(omitted).is_none(),
                "default supervisor guardrail {omitted} must be omitted when unset"
            );
        }

        let sup: ExtensionHookConfig = serde_json::from_str(
            r#"{
                "name": "supervisor-bridge",
                "point": "approval_notifier",
                "transport": { "kind": "http", "url": "http://127.0.0.1:9002/hook" },
                "require_distinct_actor_session": true,
                "expires_at": 1800000000,
                "max_decisions_per_hour": 25,
                "allowed_workdirs": ["/workspace/project"],
                "denied_paths": ["/workspace/project/.env", "/etc"],
                "denied_target_sessions": ["coord-*"]
            }"#,
        )
        .unwrap();
        assert!(sup.require_distinct_actor_session);
        assert!(sup.effective_deny_floored());
        assert!(!sup.is_expired(1_799_999_999));
        assert!(sup.is_expired(1_800_000_000));
        assert!(sup.matches_denied_target_session("COORD-MAIN"));
        assert!(!sup.matches_denied_target_session("worker-1"));
        let mut cfg = ExtensionsConfig {
            enabled: true,
            hooks: vec![sup.clone()],
            ..Default::default()
        };
        assert!(cfg.validate().is_empty());

        cfg.hooks[0].max_decisions_per_hour = Some(0);
        cfg.hooks[0].expires_at = Some(0);
        cfg.hooks[0].allowed_workdirs.push("  ".into());
        let errs = cfg.validate();
        assert!(errs.iter().any(|e| e.contains("max_decisions_per_hour")));
        assert!(errs.iter().any(|e| e.contains("expires_at")));
        assert!(errs.iter().any(|e| e.contains("allowed_workdirs")));
    }

    #[test]
    fn validate_blocks_imds_cleartext_secrets_and_forbidden_env() {
        let mut cfg = ExtensionsConfig {
            enabled: true,
            ..Default::default()
        };
        cfg.hooks.push(ExtensionHookConfig {
            name: "imds-hook".into(),
            enabled: true,
            point: ExtensionPoint::AuditSink,
            transport: ExtensionTransport::Http {
                url: "http://169.254.169.254/latest/meta-data/".into(),
                headers_refs: BTreeMap::new(),
            },
            timeout_ms: DEFAULT_TIMEOUT_MS,
            on_error: ExtensionOnError::Deny,
            tool_filter: vec![],
            callback_secret_ref: None,
            require_distinct_actor_session: false,
            expires_at: None,
            max_decisions_per_hour: None,
            deny_floored: None,
            allowed_workdirs: vec![],
            denied_paths: vec![],
            denied_target_sessions: vec![],
        });
        cfg.hooks.push(ExtensionHookConfig {
            name: "cleartext-secret".into(),
            enabled: true,
            point: ExtensionPoint::AuditSink,
            transport: ExtensionTransport::Http {
                url: "http://siem.example.test/rpc".into(),
                headers_refs: BTreeMap::from([(
                    "Authorization".into(),
                    SecretReference::Environment {
                        name: "SIEM_TOKEN".into(),
                    },
                )]),
            },
            timeout_ms: DEFAULT_TIMEOUT_MS,
            on_error: ExtensionOnError::Deny,
            tool_filter: vec![],
            callback_secret_ref: None,
            require_distinct_actor_session: false,
            expires_at: None,
            max_decisions_per_hour: None,
            deny_floored: None,
            allowed_workdirs: vec![],
            denied_paths: vec![],
            denied_target_sessions: vec![],
        });
        cfg.hooks.push(ExtensionHookConfig {
            name: "bad-env".into(),
            enabled: true,
            point: ExtensionPoint::PreToolEvaluate,
            transport: ExtensionTransport::Stdio {
                command: "python3".into(),
                args: vec![],
                env_allowlist: vec!["LD_PRELOAD".into(), "GITHUB_TOKEN".into()],
                env_refs: BTreeMap::from([(
                    "NODE_OPTIONS".into(),
                    SecretReference::Environment {
                        name: "SAFE_REF".into(),
                    },
                )]),
                worker_mode: StdioWorkerMode::Pooled,
                max_concurrency: Some(0),
                max_requests: Some(0),
            },
            timeout_ms: DEFAULT_TIMEOUT_MS,
            on_error: ExtensionOnError::Deny,
            tool_filter: vec![],
            callback_secret_ref: None,
            require_distinct_actor_session: false,
            expires_at: None,
            max_decisions_per_hour: None,
            deny_floored: None,
            allowed_workdirs: vec![],
            denied_paths: vec![],
            denied_target_sessions: vec![],
        });
        let errs = cfg.validate();
        assert!(errs.iter().any(|e| e.contains("cloud metadata")));
        assert!(errs.iter().any(|e| e.contains("cleartext http://")));
        assert!(errs.iter().any(|e| e.contains("LD_PRELOAD")));
        assert!(errs.iter().any(|e| e.contains("GITHUB_TOKEN")));
        assert!(errs.iter().any(|e| e.contains("NODE_OPTIONS")));
        assert!(errs.iter().any(|e| e.contains("max_concurrency")));
        assert!(errs.iter().any(|e| e.contains("max_requests")));
    }

    #[test]
    fn imds_ip_blocks_nat64_and_ipv4_compatible_addresses() {
        for blocked in [
            "169.254.169.254",
            "169.254.170.2",
            "168.63.129.16",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
            "::169.254.169.254",
            "::168.63.129.16",
            "64:ff9b::169.254.169.254",
            "64:ff9b::168.63.129.16",
            "64:ff9b:1::169.254.169.254",
            "64:ff9b:1::1",
            "fe80::1",
            "fd00:ec2::254",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                is_blocked_imds_ip(ip),
                "expected IMDS/NAT64 IP {blocked} to be blocked"
            );
        }
        for allowed in ["127.0.0.1", "::1", "64:ff9b::1.1.1.1", "2001:db8::1"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                !is_blocked_imds_ip(ip),
                "expected non-IMDS IP {allowed} to be allowed"
            );
        }
    }

    #[test]
    fn validate_extension_http_url_requires_https_without_headers_and_rejects_url_creds() {
        assert!(validate_extension_http_url("http://public.example.test/hook", false).is_err());
        assert!(validate_extension_http_url("http://127.0.0.1:9001/hook", false).is_ok());
        assert!(
            validate_extension_http_url("https://user:pass@public.example.test/hook", false)
                .is_err()
        );
        assert!(
            validate_extension_http_url("https://token@public.example.test/hook", false).is_err()
        );
        assert!(
            validate_extension_http_url("https://public.example.test/hook?api_key=abc", false)
                .is_err()
        );
        assert!(
            validate_extension_http_url("https://public.example.test/hook?token=abc", false)
                .is_err()
        );
        assert!(
            validate_extension_http_url("https://public.example.test/hook?ok=1", false).is_ok()
        );
    }

    #[test]
    fn scrub_extension_stdio_args_masks_attached_short_secret_without_swallowing_verbose() {
        let args = vec![
            "-pSECRET123".to_string(),
            "--verbose".to_string(),
            "-p=OTHER456".to_string(),
            "-p".to_string(),
            "--verbose".to_string(),
            "-p".to_string(),
            "spaced_secret".to_string(),
        ];
        assert_eq!(
            scrub_extension_stdio_args(&args),
            vec![
                "-p<redacted>".to_string(),
                "--verbose".to_string(),
                "-p=<redacted>".to_string(),
                "-p".to_string(),
                "--verbose".to_string(),
                "-p".to_string(),
                "<redacted>".to_string(),
            ]
        );
    }

    #[test]
    fn validate_rejects_blank_and_overlong_tool_filter_entries() {
        let mut cfg = ExtensionsConfig {
            enabled: true,
            hooks: vec![ExtensionHookConfig {
                name: "bad-filter".into(),
                enabled: true,
                point: ExtensionPoint::PreToolEvaluate,
                transport: ExtensionTransport::Stdio {
                    command: "true".into(),
                    args: vec![],
                    env_allowlist: vec![],
                    env_refs: BTreeMap::new(),
                    worker_mode: StdioWorkerMode::PerCall,
                    max_concurrency: None,
                    max_requests: None,
                },
                timeout_ms: DEFAULT_TIMEOUT_MS,
                on_error: ExtensionOnError::Deny,
                tool_filter: vec!["   ".into()],
                callback_secret_ref: None,
                require_distinct_actor_session: false,
                expires_at: None,
                max_decisions_per_hour: None,
                deny_floored: None,
                allowed_workdirs: vec![],
                denied_paths: vec![],
                denied_target_sessions: vec![],
            }],
            ..Default::default()
        };
        let errs = cfg.validate();
        assert!(errs.iter().any(|e| e.contains("tool_filter")));
        cfg.hooks[0].tool_filter = vec!["a".repeat(MAX_WILDCARD_PATTERN_LEN + 1)];
        let errs = cfg.validate();
        assert!(errs.iter().any(|e| e.contains("tool_filter")));
        assert!(!wildcard_match(
            &"a*".repeat(MAX_WILDCARD_PATTERN_LEN),
            "aaaa"
        ));
        assert!(wildcard_match("mcp:***:*", "mcp:github:read"));
    }
}
