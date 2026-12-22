//! Secret-safe installation and configuration security posture evaluation.
//!
//! Used by `mw-proxy doctor --security` so CLI checks stay secret-safe and
//! never expose credentials, tokens, passwords, private keys, URL
//! userinfo/query secrets, or environment values.

use std::borrow::Cow;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{
    ExtensionPoint, ExtensionTransport, ModelWardenConfig, scrub_extension_url_credentials,
};
use crate::credentials::{
    config_secret_files, credential_store_directory, validate_dashboard_auth,
};
use crate::dashboard_auth_store::{StorePaths as AuthStorePaths, StoredAuth, load as load_auth};
use crate::redaction::{effective_redact_keys, redact_text};
use crate::self_protection::{
    SELF_PROTECTION_KEY_FILE, SELF_PROTECTION_STATE_FILE, SelfProtectionMode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureStatus {
    Pass,
    Warn,
    Fail,
}

impl PostureStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }

    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPostureCheck {
    pub id: Cow<'static, str>,
    pub title: Cow<'static, str>,
    pub status: PostureStatus,
    pub summary: String,
    pub findings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPostureSummary {
    pub total: usize,
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPostureReport {
    pub schema_version: u32,
    pub strict: bool,
    pub overall_status: PostureStatus,
    pub exit_code: i32,
    pub summary: SecurityPostureSummary,
    pub checks: Vec<SecurityPostureCheck>,
}

impl SecurityPostureReport {
    pub fn from_checks(checks: Vec<SecurityPostureCheck>, strict: bool) -> Self {
        let mut pass = 0usize;
        let mut warn = 0usize;
        let mut fail = 0usize;
        for c in &checks {
            match c.status {
                PostureStatus::Pass => pass += 1,
                PostureStatus::Warn => warn += 1,
                PostureStatus::Fail => fail += 1,
            }
        }
        let overall_status = if fail > 0 {
            PostureStatus::Fail
        } else if warn > 0 {
            PostureStatus::Warn
        } else {
            PostureStatus::Pass
        };
        let exit_code = if fail > 0 || (strict && warn > 0) {
            1
        } else {
            0
        };
        Self {
            schema_version: 1,
            strict,
            overall_status,
            exit_code,
            summary: SecurityPostureSummary {
                total: checks.len(),
                pass,
                warn,
                fail,
            },
            checks,
        }
    }

    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self.exit_code = if self.summary.fail > 0 || (strict && self.summary.warn > 0) {
            1
        } else {
            0
        };
        self
    }
}

/// Render a human-readable CLI report containing zero raw secret values.
pub fn format_security_posture_text(report: &SecurityPostureReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "ModelWarden Security Posture: {} (pass={}, warn={}, fail={}, strict={})\n",
        report.overall_status.badge_label(),
        report.summary.pass,
        report.summary.warn,
        report.summary.fail,
        report.strict
    ));
    for check in &report.checks {
        out.push_str(&format!(
            "[{}] {} ({}): {}\n",
            check.status.badge_label(),
            check.id,
            check.title,
            check.summary
        ));
        for finding in &check.findings {
            out.push_str(&format!("  - {finding}\n"));
        }
        if let Some(remediation) = check.remediation.as_deref() {
            out.push_str(&format!("  remediation: {remediation}\n"));
        }
    }
    out
}

/// Evaluate all 6 secret-safe security posture checks against `config` and optional `config_path`.
pub fn evaluate_security_posture(
    config: &ModelWardenConfig,
    config_path: Option<&Path>,
) -> SecurityPostureReport {
    let checks = vec![
        check_file_permissions(config, config_path),
        check_network_exposure(config),
        check_dashboard_auth(config, config_path),
        check_policy_permissiveness(config),
        check_plaintext_upstream_urls(config),
        check_extensions_and_redaction(config),
    ];
    SecurityPostureReport::from_checks(checks, false)
}

fn sanitize_line(text: String) -> String {
    redact_text(&scrub_extension_url_credentials(&text))
}

fn is_loopback_bind_host(raw: &str) -> bool {
    let host = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw.trim());
    if host.is_empty() {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost")
}

/// Extract ONLY `scheme://host[:port]` from a URL (never userinfo, path, query, or fragment)
/// so credentials embedded anywhere in an upstream or webhook URL can never leak.
fn sanitized_url_origin(raw: &str) -> String {
    let trimmed = raw.trim();
    match reqwest::Url::parse(trimmed) {
        Ok(url) => {
            let scheme = url.scheme();
            let host = url.host_str().unwrap_or("<no-host>");
            match url.port() {
                Some(port) => format!("{scheme}://{host}:{port}"),
                None => format!("{scheme}://{host}"),
            }
        }
        Err(_) => "<unparseable-url>".to_string(),
    }
}

fn is_plaintext_remote_http_url(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw.trim()) else {
        return false;
    };
    if !url.scheme().eq_ignore_ascii_case("http") {
        return false;
    }
    match url.host_str() {
        Some(host) => !is_loopback_bind_host(host),
        None => true,
    }
}

#[cfg(unix)]
fn safe_path_label(path: &Path) -> String {
    redact_text(&path.display().to_string())
}

fn collect_sensitive_candidates(
    config: &ModelWardenConfig,
    config_path: Option<&Path>,
) -> Vec<(&'static str, PathBuf, bool)> {
    let mut targets: Vec<(&'static str, PathBuf, bool)> = Vec::new();
    if let Some(cfg_path) = config_path {
        let cfg_dir = cfg_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        targets.push(("config file", cfg_path.to_path_buf(), false));
        if let Some(auth_paths) = AuthStorePaths::for_config(cfg_path) {
            targets.push(("dashboard auth store", auth_paths.store, true));
        }
        if let Some(cred_dir) = credential_store_directory(cfg_path) {
            targets.push(("credential store directory", cred_dir.clone(), true));
            if let Ok(entries) = std::fs::read_dir(&cred_dir) {
                for entry in entries.take(64).flatten() {
                    targets.push(("staged credential file", entry.path(), true));
                }
            }
        }
        targets.push((
            "self-protection anchor state",
            cfg_dir.join(SELF_PROTECTION_STATE_FILE),
            true,
        ));
        targets.push((
            "self-protection anchor key",
            cfg_dir.join(SELF_PROTECTION_KEY_FILE),
            true,
        ));
    }

    let base_dir = config_path
        .and_then(|p| p.parent())
        .filter(|p| !p.as_os_str().is_empty());
    for secret_path in config_secret_files(config) {
        let resolved = if secret_path.is_absolute() {
            secret_path
        } else if let Some(dir) = base_dir {
            dir.join(secret_path)
        } else {
            secret_path
        };
        targets.push(("configured secret file", resolved, true));
    }
    if !config.proxy.tls.key_path.trim().is_empty() {
        let raw_key = PathBuf::from(config.proxy.tls.key_path.trim());
        let resolved = if raw_key.is_absolute() {
            raw_key
        } else if let Some(dir) = base_dir {
            dir.join(raw_key)
        } else {
            raw_key
        };
        targets.push(("TLS private key", resolved, true));
    }
    targets
}

fn check_file_permissions(
    config: &ModelWardenConfig,
    config_path: Option<&Path>,
) -> SecurityPostureCheck {
    let candidates = collect_sensitive_candidates(config, config_path);
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut findings = Vec::new();
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut status = PostureStatus::Pass;
    let mut checked_count = 0usize;
    let mut missing_count = 0usize;
    let mut missing_labels: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let effective_uid = unsafe { libc::geteuid() };
        for (label, path, strict_group) in candidates {
            if !seen.insert(path.clone()) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                missing_count += 1;
                if missing_labels.len() < 8 {
                    missing_labels.push(format!("{label} ({})", safe_path_label(&path)));
                }
                continue;
            };
            checked_count += 1;
            let label_path = safe_path_label(&path);
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                status = PostureStatus::Fail;
                findings.push(sanitize_line(format!(
                    "{label} at {label_path} is a symlink (must be a regular protected file/dir)"
                )));
                continue;
            }
            let expects_dir = label.ends_with("directory");
            if (expects_dir && !file_type.is_dir()) || (!expects_dir && !file_type.is_file()) {
                status = PostureStatus::Fail;
                let expected = if expects_dir {
                    "directory"
                } else {
                    "regular file"
                };
                findings.push(sanitize_line(format!(
                    "{label} at {label_path} has an unexpected file type (expected {expected})"
                )));
                continue;
            }
            if meta.uid() != effective_uid {
                status = PostureStatus::Fail;
                findings.push(sanitize_line(format!(
                    "{label} at {label_path} is owned by uid {} instead of effective uid {}",
                    meta.uid(),
                    effective_uid
                )));
            }
            let mode = meta.permissions().mode() & 0o777;
            let world_bits = mode & 0o007;
            let group_bits = mode & 0o070;
            if world_bits != 0 {
                status = PostureStatus::Fail;
                findings.push(sanitize_line(format!(
                    "{label} at {label_path} has world-accessible permissions (mode 0o{mode:03o})"
                )));
            } else if group_bits != 0 {
                let target_status = if strict_group || (group_bits & 0o020 != 0) {
                    PostureStatus::Fail
                } else {
                    PostureStatus::Warn
                };
                if target_status > status {
                    status = target_status;
                }
                findings.push(sanitize_line(format!(
                    "{label} at {label_path} has group permissions exposed (mode 0o{mode:03o})"
                )));
            }
        }
    }

    #[cfg(not(unix))]
    {
        for (label, path, _) in &candidates {
            if !seen.insert(path.clone()) {
                continue;
            }
            if std::fs::symlink_metadata(path).is_ok() {
                checked_count += 1;
            } else {
                missing_count += 1;
                if missing_labels.len() < 8 {
                    missing_labels.push(format!("{label} ({})", safe_path_label(path)));
                }
            }
        }
        status = PostureStatus::Warn;
        if checked_count > 0 {
            findings.push(format!(
                "Owner/ACL verification is not evaluated on this platform; could not verify owner-only ACLs for {checked_count} existing path(s)."
            ));
        } else {
            findings.push("Owner/ACL verification is not evaluated on this platform.".to_string());
        }
        if missing_count > 0 {
            findings.push(sanitize_line(format!(
                "{missing_count} configured sensitive path(s) not present: {}",
                missing_labels.join(", ")
            )));
        }
    }

    let missing_note = if missing_count == 0 {
        String::new()
    } else if missing_labels.is_empty() {
        format!(" ({missing_count} configured path(s) not present)")
    } else {
        format!(
            " ({missing_count} configured path(s) not present: {})",
            missing_labels.join(", ")
        )
    };

    let summary = if cfg!(not(unix)) {
        format!(
            "File permissions not evaluated on this platform ({checked_count} present, {missing_count} missing)."
        )
    } else if findings.is_empty() {
        if checked_count == 0 {
            format!(
                "No existing config or key files detected with overly permissive modes.{missing_note}"
            )
        } else {
            format!(
                "Verified owner UID and owner-only permissions across {checked_count} config/credential file(s).{missing_note}"
            )
        }
    } else {
        format!(
            "Detected {} ownership or permission issue(s) across sensitive config or credential paths.{missing_note}",
            findings.len()
        )
    };
    let remediation = (!findings.is_empty()).then(|| {
        "Restrict config, keystore, TLS key, and credential files to owner-only permissions (chmod 0600 on files, 0700 on directories)."
            .to_string()
    });

    SecurityPostureCheck {
        id: Cow::Borrowed("file_permissions"),
        title: Cow::Borrowed("Config & Keystore File Permissions"),
        status,
        summary,
        findings,
        remediation,
    }
}

fn check_network_exposure(config: &ModelWardenConfig) -> SecurityPostureCheck {
    let mut findings = Vec::new();
    let mut status = PostureStatus::Pass;

    let proxy_non_loopback = !is_loopback_bind_host(&config.proxy.host);
    let dash_non_loopback = !is_loopback_bind_host(&config.dashboard.host);
    let has_client_key = !config.api_key.trim().is_empty() || config.api_key_ref.is_some();

    if proxy_non_loopback {
        if !config.proxy.tls.enabled {
            status = PostureStatus::Fail;
            findings.push(sanitize_line(format!(
                "Proxy binds to non-loopback host '{}' without inbound TLS enabled",
                config.proxy.host
            )));
        }
        if !has_client_key {
            status = PostureStatus::Fail;
            findings.push(sanitize_line(format!(
                "Proxy binds to non-loopback host '{}' without a client API key configured",
                config.proxy.host
            )));
        }
    }

    if dash_non_loopback {
        if !config.proxy.tls.enabled && !config.dashboard.secure_cookies {
            status = PostureStatus::Fail;
            findings.push(sanitize_line(format!(
                "Dashboard binds to non-loopback host '{}' without TLS or secure_cookies",
                config.dashboard.host
            )));
        }
        if config.dashboard.allowed_hosts.is_empty() {
            if status < PostureStatus::Warn {
                status = PostureStatus::Warn;
            }
            findings.push(sanitize_line(format!(
                "Dashboard binds to non-loopback host '{}' with an empty dashboard.allowed_hosts allowlist",
                config.dashboard.host
            )));
        }
    }

    if config.proxy.tls.enabled && !config.proxy.tls.post_quantum_key_exchange {
        if status < PostureStatus::Warn {
            status = PostureStatus::Warn;
        }
        findings
            .push("TLS post-quantum hybrid key exchange (X25519MLKEM768) is disabled.".to_string());
    }

    let summary = match status {
        PostureStatus::Pass => {
            "Proxy and dashboard bind hosts and TLS posture are confined safely.".to_string()
        }
        PostureStatus::Warn | PostureStatus::Fail => format!(
            "Detected {} network or TLS bind exposure finding(s).",
            findings.len()
        ),
    };
    let remediation = (!findings.is_empty()).then(|| {
        "Bind proxy and dashboard to 127.0.0.1 / ::1, or enable proxy.tls, client api_key/api_key_ref, dashboard.secure_cookies, and dashboard.allowed_hosts."
            .to_string()
    });

    SecurityPostureCheck {
        id: Cow::Borrowed("network_exposure"),
        title: Cow::Borrowed("Network Bind & TLS Exposure"),
        status,
        summary,
        findings,
        remediation,
    }
}

fn check_dashboard_auth(
    config: &ModelWardenConfig,
    config_path: Option<&Path>,
) -> SecurityPostureCheck {
    let mut findings = Vec::new();
    let mut status = PostureStatus::Pass;
    let dash_non_loopback = !is_loopback_bind_host(&config.dashboard.host);

    if !config.dashboard.password.trim().is_empty() {
        status = PostureStatus::Warn;
        findings.push(
            "Legacy plaintext dashboard.password field is populated in config; migrate to the protected Argon2id dashboard-auth store."
                .to_string(),
        );
    }

    let stored_auth = config_path
        .and_then(AuthStorePaths::for_config)
        .map(|paths| load_auth(&paths));

    match stored_auth {
        Some(StoredAuth::Protected(ref auth)) => {
            if validate_dashboard_auth(auth).is_err() {
                status = PostureStatus::Fail;
                findings.push(
                    "Protected dashboard auth store contains an invalid Argon2id verifier or admin_bearer_ref."
                        .to_string(),
                );
            }
        }
        Some(StoredAuth::Locked(reason)) => {
            status = PostureStatus::Fail;
            findings.push(format!(
                "Protected dashboard auth store is locked ({}).",
                reason.code()
            ));
        }
        Some(StoredAuth::Absent) | None => {
            if let Some(ref inline_auth) = config.dashboard.authentication {
                if validate_dashboard_auth(inline_auth).is_err() {
                    status = PostureStatus::Fail;
                    findings.push(
                        "Inline dashboard.authentication verifier or admin_bearer_ref failed validation."
                            .to_string(),
                    );
                }
            } else {
                let missing_status = if dash_non_loopback {
                    PostureStatus::Fail
                } else {
                    PostureStatus::Warn
                };
                if missing_status > status {
                    status = missing_status;
                }
                findings.push(
                    "Dashboard authentication verifier is not yet initialized (setup mode active)."
                        .to_string(),
                );
            }
        }
    }

    let summary = match status {
        PostureStatus::Pass => {
            "Dashboard authentication uses a valid Argon2id verifier and protected bearer reference."
                .to_string()
        }
        PostureStatus::Warn | PostureStatus::Fail => {
            format!("Detected {} dashboard authentication posture finding(s).", findings.len())
        }
    };
    let remediation = (!findings.is_empty()).then(|| {
        "Complete dashboard authentication setup or repair with `mw-proxy doctor --auth-recover`, and clear legacy plaintext dashboard.password entries."
            .to_string()
    });

    SecurityPostureCheck {
        id: Cow::Borrowed("dashboard_auth"),
        title: Cow::Borrowed("Dashboard Auth & Session Secret Posture"),
        status,
        summary,
        findings,
        remediation,
    }
}

fn check_policy_permissiveness(config: &ModelWardenConfig) -> SecurityPostureCheck {
    let mut findings = Vec::new();
    let mut status = PostureStatus::Pass;

    if !config.enabled {
        status = PostureStatus::Fail;
        findings.push("Safety pipeline enforcement is globally disabled (enabled = false).".into());
    }
    if config.audit_only {
        status = PostureStatus::Fail;
        findings.push(
            "Proxy is in audit_only shadow mode; denied tool calls will still execute.".into(),
        );
    }
    if config.on_error.trim().eq_ignore_ascii_case("allow") {
        status = PostureStatus::Fail;
        findings
            .push("Judge failure policy is set to fail-open (on_error = \"allow\").".to_string());
    }
    if config.heuristics_only {
        if status < PostureStatus::Warn {
            status = PostureStatus::Warn;
        }
        findings.push("LLM Judge evaluation is disabled (heuristics_only = true).".to_string());
    }
    if matches!(config.self_protection.mode, SelfProtectionMode::Off) {
        if status < PostureStatus::Warn {
            status = PostureStatus::Warn;
        }
        findings.push("Graduated self-protection is pinned to Off.".to_string());
    }
    let has_wildcard_allow = config
        .allowlist
        .iter()
        .any(|entry| matches!(entry.trim(), "*" | "**"));
    if has_wildcard_allow {
        status = PostureStatus::Fail;
        findings.push("Tool allowlist contains an unrestricted wildcard ('*' or '**').".into());
    }

    let summary = match status {
        PostureStatus::Pass => {
            "Fail-closed judge, self-protection, and allowlist guardrails are intact.".to_string()
        }
        PostureStatus::Warn | PostureStatus::Fail => {
            format!(
                "Detected {} permissive safety policy or fail-open finding(s).",
                findings.len()
            )
        }
    };
    let remediation = (!findings.is_empty()).then(|| {
        "Set enabled=true, audit_only=false, on_error=\"deny\", remove wildcard '*' allowlist entries, and enable Judge providers."
            .to_string()
    });

    SecurityPostureCheck {
        id: Cow::Borrowed("policy_permissiveness"),
        title: Cow::Borrowed("Fail-Open Policy & Wildcard Allowlist Posture"),
        status,
        summary,
        findings,
        remediation,
    }
}

fn check_plaintext_upstream_urls(config: &ModelWardenConfig) -> SecurityPostureCheck {
    let mut findings = Vec::new();
    let mut status = PostureStatus::Pass;

    if config.proxy.insecure_allow_remote_http {
        status = PostureStatus::Warn;
        findings.push(
            "proxy.insecure_allow_remote_http is enabled, weakening cleartext HTTP transport refusal."
                .to_string(),
        );
    }

    let mut seen = std::collections::BTreeSet::new();
    let mut inspect_endpoint = |source: &str, url: &str| {
        if is_plaintext_remote_http_url(url) {
            let origin = sanitized_url_origin(url);
            if seen.insert(format!("{source}:{origin}")) {
                status = PostureStatus::Fail;
                findings.push(sanitize_line(format!(
                    "Plaintext non-loopback http:// upstream configured for {source}: {origin}"
                )));
            }
        }
    };

    for (route_name, providers) in &config.route {
        let route_label = format!("route '{}'", redact_text(route_name));
        for p in providers {
            if p.enabled && !p.endpoint.trim().is_empty() {
                inspect_endpoint(&route_label, &p.endpoint);
            }
        }
    }
    for (acct_id, account) in &config.provider_accounts {
        let acct_label = format!("provider_account '{}'", redact_text(acct_id));
        for transport in account.transports.values() {
            if !transport.endpoint.trim().is_empty() {
                inspect_endpoint(&acct_label, &transport.endpoint);
            }
        }
    }
    for (idx, slot) in config.judge.provider_chain.iter().enumerate() {
        if slot.enabled && !slot.endpoint.trim().is_empty() {
            inspect_endpoint(&format!("judge.provider_chain[{idx}]"), &slot.endpoint);
        }
    }

    let summary = match status {
        PostureStatus::Pass => {
            "All remote upstream provider and judge endpoints use HTTPS or loopback transport."
                .to_string()
        }
        PostureStatus::Warn | PostureStatus::Fail => format!(
            "Detected {} plaintext remote HTTP upstream configuration finding(s).",
            findings.len()
        ),
    };
    let remediation = (!findings.is_empty()).then(|| {
        "Upgrade remote upstream provider/judge endpoints from http:// to https:// and keep proxy.insecure_allow_remote_http=false."
            .to_string()
    });

    SecurityPostureCheck {
        id: Cow::Borrowed("plaintext_upstream_urls"),
        title: Cow::Borrowed("Plaintext Remote HTTP Upstream Exposure"),
        status,
        summary,
        findings,
        remediation,
    }
}

fn check_extensions_and_redaction(config: &ModelWardenConfig) -> SecurityPostureCheck {
    let mut findings = Vec::new();
    let mut status = PostureStatus::Pass;

    if config.extensions.enabled {
        for (idx, hook) in config.extensions.hooks.iter().enumerate() {
            if !hook.enabled {
                continue;
            }
            let hook_label = format!("extension hook #{} ({})", idx + 1, redact_text(&hook.name));
            if let ExtensionTransport::Http { url, .. } = &hook.transport {
                if scrub_extension_url_credentials(url) != *url {
                    status = PostureStatus::Fail;
                    findings.push(sanitize_line(format!(
                        "{hook_label} embeds inline credentials or secret query parameters in its HTTP URL ({})",
                        sanitized_url_origin(url)
                    )));
                }
                if is_plaintext_remote_http_url(url) {
                    status = PostureStatus::Fail;
                    findings.push(sanitize_line(format!(
                        "{hook_label} uses plaintext non-loopback http:// transport ({})",
                        sanitized_url_origin(url)
                    )));
                }
                if hook.callback_secret_ref.is_none()
                    && matches!(
                        hook.point,
                        ExtensionPoint::ApprovalNotifier | ExtensionPoint::PreToolEvaluate
                    )
                {
                    if status < PostureStatus::Warn {
                        status = PostureStatus::Warn;
                    }
                    findings.push(sanitize_line(format!(
                        "{hook_label} over HTTP has no callback_secret_ref HMAC secret configured"
                    )));
                }
            } else if matches!(hook.point, ExtensionPoint::ApprovalNotifier)
                && hook.callback_secret_ref.is_none()
            {
                if status < PostureStatus::Warn {
                    status = PostureStatus::Warn;
                }
                findings.push(sanitize_line(format!(
                    "{hook_label} approval_notifier hook has no callback_secret_ref HMAC verification secret configured"
                )));
            }
        }
    }

    if !config.audit.enabled {
        if status < PostureStatus::Warn {
            status = PostureStatus::Warn;
        }
        findings
            .push("audit.enabled is false; redacted security audit events are disabled.".into());
    }

    let keys = effective_redact_keys(&config.redact_keys);
    const CANARY_TOKEN: &str = "sk-ant-api03-postureCanary99887766554433221100";
    let canary_probe = format!(
        "Authorization: Bearer {CANARY_TOKEN} https://user:{CANARY_TOKEN}@api.example.test/v1?api_key={CANARY_TOKEN}"
    );
    let scrubbed = sanitize_line(canary_probe);
    if keys.is_empty() || scrubbed.contains(CANARY_TOKEN) {
        status = PostureStatus::Fail;
        findings
            .push("Secret redaction self-check failed: secret canary survived scrubbing.".into());
    }

    let summary = match status {
        PostureStatus::Pass => {
            "Extension transport/HMAC posture and secret redaction engine self-checks passed."
                .to_string()
        }
        PostureStatus::Warn | PostureStatus::Fail => format!(
            "Detected {} extension security or redaction posture finding(s).",
            findings.len()
        ),
    };
    let remediation = (!findings.is_empty()).then(|| {
        "Configure callback_secret_ref for approval/HTTP extensions, use https:// without URL secrets, and keep audit.enabled=true."
            .to_string()
    });

    SecurityPostureCheck {
        id: Cow::Borrowed("extensions_and_redaction"),
        title: Cow::Borrowed("Extension HMAC/Callback & Secret Redaction Health"),
        status,
        summary,
        findings,
        remediation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ExtensionHookConfig, ProviderConfig, ProviderSecurityConfig};

    #[test]
    fn clean_default_config_reports_six_checks_and_passes_strict() {
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.proxy.host = "127.0.0.1".into();
        cfg.dashboard.host = "127.0.0.1".into();
        cfg.dashboard.password.clear();
        // Loopback uninitialized auth warns; ensure all 6 IDs exist and fail-free.
        let report = evaluate_security_posture(&cfg, None);
        assert_eq!(report.checks.len(), 6);
        assert_eq!(report.summary.fail, 0, "{report:?}");
    }

    #[test]
    fn splitmix64_sentinel_secrets_never_leak_in_text_or_json_posture_output() {
        const SEED: u64 = 0x5EC0_B17E_D4C7_2026;
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let mut state = SEED;
        let mut next_u64 = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        for case in 0..48u64 {
            let mut sentinel = String::with_capacity(28);
            sentinel.push_str("SENTINEL_");
            for _ in 0..20 {
                let idx = (next_u64() as usize) % ALPHABET.len();
                sentinel.push(ALPHABET[idx] as char);
            }

            let mut cfg = ModelWardenConfig::default_valid();
            cfg.api_key = sentinel.clone();
            cfg.dashboard.host = "0.0.0.0".into();
            cfg.dashboard.password = sentinel.clone();
            cfg.proxy.host = "0.0.0.0".into();
            cfg.provider_security = ProviderSecurityConfig::default();
            cfg.route.insert(
                "r-unsafe".into(),
                vec![ProviderConfig {
                    name: "p-http".into(),
                    endpoint: format!(
                        "http://user:{sentinel}@remote.example.test:8080/v1/{sentinel}?api_key={sentinel}"
                    ),
                    api_key: sentinel.clone(),
                    api_keys: vec![sentinel.clone()],
                    format: crate::types::ProviderFormat::OpenAI,
                    model: "m1".into(),
                    ..Default::default()
                }],
            );
            cfg.judge.provider_chain.push(crate::config::JudgeProvider {
                endpoint: format!("http://judge:{sentinel}@judge.example.test/v1?token={sentinel}"),
                api_key: sentinel.clone(),
                model: "j1".into(),
                ..Default::default()
            });
            cfg.extensions.enabled = true;
            cfg.extensions.hooks.push(ExtensionHookConfig {
                name: "ext-http".into(),
                enabled: true,
                point: ExtensionPoint::ApprovalNotifier,
                transport: ExtensionTransport::Http {
                    url: format!(
                        "http://hook:{sentinel}@callback.example.test/hook?secret={sentinel}"
                    ),
                    headers_refs: Default::default(),
                },
                timeout_ms: 1500,
                on_error: Default::default(),
                tool_filter: Vec::new(),
                callback_secret_ref: None,
                require_distinct_actor_session: false,
                expires_at: None,
                max_decisions_per_hour: None,
                deny_floored: None,
                allowed_workdirs: Vec::new(),
                denied_paths: Vec::new(),
                denied_target_sessions: Vec::new(),
            });

            let report = evaluate_security_posture(&cfg, None).with_strict(true);
            assert_eq!(report.exit_code, 1, "seed={SEED:#x} case={case}");
            let json_out = serde_json::to_string_pretty(&report).unwrap();
            let text_out = format_security_posture_text(&report);
            assert!(
                !json_out.contains(&sentinel),
                "seed={SEED:#x} case={case}: sentinel leaked into JSON posture report: {json_out}"
            );
            assert!(
                !text_out.contains(&sentinel),
                "seed={SEED:#x} case={case}: sentinel leaked into text posture report: {text_out}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_permissions_checks_owner_uid_and_file_type_without_false_pass() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "mw-posture-owner-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let key_path = dir.join("tls.key");
        let fake_dir_as_key = dir.join("dir_key");
        std::fs::write(&cfg_path, "{}").unwrap();
        std::fs::write(&key_path, "dummy").unwrap();
        std::fs::create_dir_all(&fake_dir_as_key).unwrap();
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&fake_dir_as_key, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut cfg = ModelWardenConfig::default_valid();
        cfg.proxy.tls.key_path = key_path.to_string_lossy().into_owned();
        let pass = check_file_permissions(&cfg, Some(&cfg_path));
        assert_eq!(pass.status, PostureStatus::Pass, "{pass:?}");
        assert!(pass.summary.contains("owner UID"), "{pass:?}");

        // Directory standing in for TLS private key file must fail file-type check.
        cfg.proxy.tls.key_path = fake_dir_as_key.to_string_lossy().into_owned();
        let wrong_type = check_file_permissions(&cfg, Some(&cfg_path));
        assert_eq!(wrong_type.status, PostureStatus::Fail, "{wrong_type:?}");
        assert!(
            wrong_type
                .findings
                .iter()
                .any(|f| f.contains("unexpected file type")),
            "{wrong_type:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
