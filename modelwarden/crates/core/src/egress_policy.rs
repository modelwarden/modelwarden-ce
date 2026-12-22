//! Unified outbound SSRF, DNS-pinning, redirect, and private-LAN egress policy.
//!
//! Shared across HTTP log drains, syslog drains, notification webhooks/SMTP,
//! uptime monitors, and SCM / issue-tracker integrations so no subsystem falls
//! back to permissive defaults or unpinned DNS lookups.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::{Deserialize, Serialize};

tokio::task_local! {
    static PINNED_DNS_OVERRIDE: (String, Vec<SocketAddr>);
}

fn normalize_lookup_key(host: &str) -> String {
    normalize_idna_host(
        host.trim()
            .trim_matches(|c| matches!(c, '[' | ']' | '\u{FF3B}' | '\u{FF3D}')),
    )
    .trim()
    .trim_matches(|c| matches!(c, '[' | ']'))
    .trim_end_matches('.')
    .to_ascii_lowercase()
}

pub type LookupHostFuture = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>;
pub type LookupHostFn = Arc<dyn Fn(&str, u16) -> LookupHostFuture + Send + Sync>;

/// Persisted operator opt-in controlling whether outbound features may connect
/// to loopback or private RFC1918/ULA networks. Cloud metadata, link-local,
/// unspecified, multicast, and ModelWarden's own listener port remain blocked
/// unconditionally.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressPolicyConfig {
    #[serde(default)]
    pub allowed_private_cidrs: Vec<String>,
    #[serde(default)]
    pub allow_loopback: bool,
    #[serde(default)]
    pub allow_private_http: bool,
}

impl EgressPolicyConfig {
    pub fn is_default(&self) -> bool {
        self.allowed_private_cidrs.is_empty() && !self.allow_loopback && !self.allow_private_http
    }

    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        for (idx, cidr) in self.allowed_private_cidrs.iter().enumerate() {
            match IpCidr::from_str(cidr.trim()) {
                Ok(parsed) => {
                    if parsed.prefix_len() == 0 {
                        errors.push(format!(
                            "egress.allowed_private_cidrs[{idx}] prefix length 0 is too broad"
                        ));
                    } else if is_always_blocked_ip(parsed.network_ip()) {
                        errors.push(format!(
                            "egress.allowed_private_cidrs[{idx}] cannot allow reserved, metadata, or link-local ranges"
                        ));
                    }
                }
                Err(err) => {
                    errors.push(format!(
                        "egress.allowed_private_cidrs[{idx}] is invalid: {err}"
                    ));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { net: u32, mask: u32, prefix: u8 },
    V6 { net: u128, mask: u128, prefix: u8 },
}

impl IpCidr {
    pub fn prefix_len(self) -> u8 {
        match self {
            Self::V4 { prefix, .. } | Self::V6 { prefix, .. } => prefix,
        }
    }

    pub fn network_ip(self) -> IpAddr {
        match self {
            Self::V4 { net, .. } => IpAddr::V4(Ipv4Addr::from(net)),
            Self::V6 { net, .. } => IpAddr::V6(Ipv6Addr::from(net)),
        }
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { net, mask, .. }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6 { net, mask, .. }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        let (addr_str, prefix_str) = match trimmed.split_once('/') {
            Some((addr, prefix)) => (addr.trim(), Some(prefix.trim())),
            None => (trimmed, None),
        };
        let ip = addr_str
            .trim_matches(|c| matches!(c, '[' | ']'))
            .parse::<IpAddr>()
            .map_err(|e| format!("invalid IP address in CIDR '{trimmed}': {e}"))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_str {
                    Some(p) => p
                        .parse::<u8>()
                        .map_err(|_| format!("invalid IPv4 prefix in CIDR '{trimmed}'"))?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(format!("IPv4 prefix /{prefix} exceeds 32"));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Ok(Self::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_str {
                    Some(p) => p
                        .parse::<u8>()
                        .map_err(|_| format!("invalid IPv6 prefix in CIDR '{trimmed}'"))?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(format!("IPv6 prefix /{prefix} exceeds 128"));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Ok(Self::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                    prefix,
                })
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressPolicyError {
    InvalidUrl(String),
    UserinfoNotAllowed,
    SchemeNotAllowed(String),
    HttpsRequired,
    BlockedHost(String),
    BlockedIp(IpAddr),
    PrivateIpNotAllowed(IpAddr),
    LoopbackNotAllowed,
    SelfPortBlocked(u16),
    DnsResolutionFailed(String),
}

impl fmt::Display for EgressPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid outbound URL: {msg}"),
            Self::UserinfoNotAllowed => {
                f.write_str("outbound URLs must not contain username or password credentials")
            }
            Self::SchemeNotAllowed(s) => write!(f, "outbound scheme '{s}' is not allowed"),
            Self::HttpsRequired => {
                f.write_str("HTTPS is required for non-allowlisted outbound destinations")
            }
            Self::BlockedHost(h) => write!(f, "outbound host '{h}' is blocked by egress policy"),
            Self::BlockedIp(ip) => {
                write!(
                    f,
                    "outbound destination IP {ip} is blocked by egress policy"
                )
            }
            Self::PrivateIpNotAllowed(ip) => write!(
                f,
                "outbound private destination {ip} requires explicit CIDR allowlist"
            ),
            Self::LoopbackNotAllowed => {
                f.write_str("outbound loopback destinations are disabled by egress policy")
            }
            Self::SelfPortBlocked(port) => {
                write!(
                    f,
                    "outbound connection to local listener port {port} is blocked"
                )
            }
            Self::DnsResolutionFailed(msg) => write!(f, "DNS resolution failed: {msg}"),
        }
    }
}

impl std::error::Error for EgressPolicyError {}

#[derive(Clone)]
pub struct EgressPolicy {
    allowed_private_cidrs: Vec<IpCidr>,
    allow_loopback: bool,
    allow_private_http: bool,
    blocked_local_ports: Vec<u16>,
    blocked_local_addrs: Vec<SocketAddr>,
    custom_lookup: Option<LookupHostFn>,
}

impl fmt::Debug for EgressPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressPolicy")
            .field("allowed_private_cidrs", &self.allowed_private_cidrs)
            .field("allow_loopback", &self.allow_loopback)
            .field("allow_private_http", &self.allow_private_http)
            .field("blocked_local_ports", &self.blocked_local_ports)
            .field("blocked_local_addrs", &self.blocked_local_addrs)
            .field("has_custom_lookup", &self.custom_lookup.is_some())
            .finish()
    }
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self::strict_public()
    }
}

fn fail_closed_reqwest_error() -> reqwest::Error {
    // Unclosed IPv6 bracket is guaranteed invalid per RFC 3986, returning a
    // `reqwest::Error` cleanly without panicking.
    reqwest::Proxy::all("http://[::1")
        .expect_err("syntactically invalid proxy URL always yields reqwest::Error")
}

impl EgressPolicy {
    /// Fail-closed default: blocks metadata, link-local, unspecified, multicast,
    /// IPv4-mapped wrappers, loopback, and private RFC1918/ULA unless opted in.
    pub fn strict_public() -> Self {
        Self {
            allowed_private_cidrs: Vec::new(),
            allow_loopback: false,
            allow_private_http: false,
            blocked_local_ports: Vec::new(),
            blocked_local_addrs: Vec::new(),
            custom_lookup: None,
        }
    }

    pub fn loopback_for_test() -> Self {
        Self {
            allowed_private_cidrs: Vec::new(),
            allow_loopback: true,
            allow_private_http: true,
            blocked_local_ports: Vec::new(),
            blocked_local_addrs: Vec::new(),
            custom_lookup: None,
        }
    }

    pub fn from_config(config: &crate::config::ModelWardenConfig) -> Self {
        let mut policy = Self::from_egress_config(&config.egress);
        if config.proxy.port > 0 {
            policy.blocked_local_ports.push(config.proxy.port);
            if let Ok(ip) = config
                .proxy
                .host
                .trim()
                .trim_matches(|c| matches!(c, '[' | ']'))
                .parse::<IpAddr>()
            {
                let addr = SocketAddr::new(ip, config.proxy.port);
                if !policy.blocked_local_addrs.contains(&addr) {
                    policy.blocked_local_addrs.push(addr);
                }
            }
        }
        if let Some(bound) = crate::egress::self_listener()
            && bound.port() > 0
        {
            if !policy.blocked_local_ports.contains(&bound.port()) {
                policy.blocked_local_ports.push(bound.port());
            }
            if !policy.blocked_local_addrs.contains(&bound) {
                policy.blocked_local_addrs.push(bound);
            }
        }
        policy
    }

    pub fn from_egress_config(cfg: &EgressPolicyConfig) -> Self {
        let allowed_private_cidrs = cfg
            .allowed_private_cidrs
            .iter()
            .filter_map(|raw| IpCidr::from_str(raw).ok())
            .filter(|cidr| cidr.prefix_len() > 0 && !is_always_blocked_ip(cidr.network_ip()))
            .collect();
        Self {
            allowed_private_cidrs,
            allow_loopback: cfg.allow_loopback,
            allow_private_http: cfg.allow_private_http,
            blocked_local_ports: Vec::new(),
            blocked_local_addrs: Vec::new(),
            custom_lookup: None,
        }
    }

    pub fn with_allowed_cidrs(
        cidrs: Vec<IpCidr>,
        allow_loopback: bool,
        allow_private_http: bool,
    ) -> Self {
        Self {
            allowed_private_cidrs: cidrs
                .into_iter()
                .filter(|cidr| cidr.prefix_len() > 0 && !is_always_blocked_ip(cidr.network_ip()))
                .collect(),
            allow_loopback,
            allow_private_http,
            blocked_local_ports: Vec::new(),
            blocked_local_addrs: Vec::new(),
            custom_lookup: None,
        }
    }

    pub fn with_blocked_local_port(mut self, port: u16) -> Self {
        if port > 0 && !self.blocked_local_ports.contains(&port) {
            self.blocked_local_ports.push(port);
        }
        self
    }

    pub fn with_blocked_local_addr(mut self, addr: SocketAddr) -> Self {
        if addr.port() > 0 {
            if !self.blocked_local_addrs.contains(&addr) {
                self.blocked_local_addrs.push(addr);
            }
            if !self.blocked_local_ports.contains(&addr.port()) {
                self.blocked_local_ports.push(addr.port());
            }
        }
        self
    }

    pub fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        if allow {
            self.allow_private_http = true;
        }
        self
    }

    pub fn with_lookup(mut self, lookup: LookupHostFn) -> Self {
        self.custom_lookup = Some(lookup);
        self
    }

    pub fn allows_loopback(&self) -> bool {
        self.allow_loopback
            || self.cidr_allows(IpAddr::V4(Ipv4Addr::LOCALHOST))
            || self.cidr_allows(IpAddr::V6(Ipv6Addr::LOCALHOST))
    }

    pub fn same_rules(&self, other: &Self) -> bool {
        self.allowed_private_cidrs == other.allowed_private_cidrs
            && self.allow_loopback == other.allow_loopback
            && self.allow_private_http == other.allow_private_http
            && self.blocked_local_ports == other.blocked_local_ports
            && self.blocked_local_addrs == other.blocked_local_addrs
            && self.custom_lookup.is_none()
            && other.custom_lookup.is_none()
    }

    pub fn allows_private_http(&self) -> bool {
        self.allow_private_http
    }

    pub fn allows_cidr_for_ip(&self, ip: IpAddr) -> bool {
        let canon = canonicalize_ip(ip);
        !is_always_blocked_ip(ip)
            && !is_always_blocked_ip(canon)
            && (self.cidr_allows(ip) || self.cidr_allows(canon))
    }

    fn cidr_allows(&self, ip: IpAddr) -> bool {
        self.allowed_private_cidrs
            .iter()
            .any(|cidr| cidr.contains(ip))
    }

    pub fn check_ip(&self, ip: IpAddr, port: Option<u16>) -> Result<(), EgressPolicyError> {
        let canon = canonicalize_ip(ip);
        if is_always_blocked_ip(ip) || is_always_blocked_ip(canon) {
            return Err(EgressPolicyError::BlockedIp(ip));
        }
        if let Some(p) = port {
            if (canon.is_loopback() || canon.is_unspecified())
                && self.blocked_local_ports.contains(&p)
            {
                return Err(EgressPolicyError::SelfPortBlocked(p));
            }
            if self
                .blocked_local_addrs
                .iter()
                .any(|bound| crate::egress::is_self_listener_target(ip, p, Some(*bound)))
            {
                return Err(EgressPolicyError::SelfPortBlocked(p));
            }
        }
        if canon.is_loopback() {
            if self.allow_loopback || self.cidr_allows(ip) || self.cidr_allows(canon) {
                return Ok(());
            }
            return Err(EgressPolicyError::LoopbackNotAllowed);
        }
        if is_private_or_cgnat_ip(canon) {
            if self.cidr_allows(ip) || self.cidr_allows(canon) {
                return Ok(());
            }
            return Err(EgressPolicyError::PrivateIpNotAllowed(ip));
        }
        Ok(())
    }

    pub fn check_host(&self, raw_host: &str, port: Option<u16>) -> Result<(), EgressPolicyError> {
        let trimmed = raw_host
            .trim()
            .trim_matches(|c| matches!(c, '[' | ']' | '\u{FF3B}' | '\u{FF3D}'));
        if trimmed.is_empty() {
            return Err(EgressPolicyError::InvalidUrl("host is empty".to_string()));
        }
        let normalized = normalize_idna_host(trimmed);
        let cleaned = normalized
            .trim()
            .trim_matches(|c| matches!(c, '[' | ']'))
            .trim_end_matches('.');
        let lower = cleaned.to_ascii_lowercase();
        if is_blocked_metadata_hostname(&lower) {
            return Err(EgressPolicyError::BlockedHost(raw_host.to_string()));
        }
        if let Some(port) = port
            && (lower == "localhost" || lower.ends_with(".localhost"))
            && self.blocked_local_ports.contains(&port)
        {
            return Err(EgressPolicyError::SelfPortBlocked(port));
        }
        if lower == "localhost" || lower.ends_with(".localhost") {
            if self.allows_loopback() {
                return Ok(());
            }
            return Err(EgressPolicyError::LoopbackNotAllowed);
        }
        if let Some(ip) = parse_obfuscated_ip(cleaned) {
            return self.check_ip(ip, port);
        }
        Ok(())
    }

    /// Structural URL validation without network I/O (safe for config validation
    /// or preflight prior to custom DNS resolution).
    pub fn check_url(
        &self,
        url: &Url,
        require_https_unless_allowed_lan: bool,
    ) -> Result<(), EgressPolicyError> {
        let scheme = url.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(EgressPolicyError::SchemeNotAllowed(scheme.to_string()));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(EgressPolicyError::UserinfoNotAllowed);
        }
        let host = url
            .host_str()
            .ok_or_else(|| EgressPolicyError::InvalidUrl("missing host".to_string()))?;
        let port = url.port_or_known_default();
        self.check_host(host, port)?;

        if scheme == "http" && require_https_unless_allowed_lan {
            let is_allowed_lan_http = self.is_host_allowed_plaintext_http(host);
            if !is_allowed_lan_http {
                return Err(EgressPolicyError::HttpsRequired);
            }
        }
        Ok(())
    }

    fn is_ip_allowed_plaintext_http(&self, ip: IpAddr) -> bool {
        let canon = canonicalize_ip(ip);
        if is_always_blocked_ip(ip) || is_always_blocked_ip(canon) {
            return false;
        }
        if canon.is_loopback() {
            return self.allow_loopback
                || (self.allow_private_http && self.allows_cidr_for_ip(canon));
        }
        if is_private_or_cgnat_ip(canon) {
            return self.allow_private_http && self.allows_cidr_for_ip(canon);
        }
        false
    }

    fn is_host_allowed_plaintext_http(&self, raw_host: &str) -> bool {
        let trimmed = raw_host
            .trim()
            .trim_matches(|c| matches!(c, '[' | ']'))
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if trimmed == "localhost" || trimmed.ends_with(".localhost") {
            return self.allow_loopback
                || (self.allow_private_http
                    && (self.allows_cidr_for_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
                        || self.allows_cidr_for_ip(IpAddr::V6(Ipv6Addr::LOCALHOST))));
        }
        if let Some(ip) = parse_obfuscated_ip(&trimmed) {
            return self.is_ip_allowed_plaintext_http(ip);
        }
        false
    }

    /// Resolve an HTTP(S) URL once, enforcing port-aware `SelfPortBlocked`,
    /// CIDR rules, and post-DNS plaintext-HTTP checks on every resolved IP.
    pub async fn resolve_http_url(
        &self,
        url: &Url,
        require_https_unless_allowed_lan: bool,
    ) -> Result<Vec<SocketAddr>, EgressPolicyError> {
        let scheme = url.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(EgressPolicyError::SchemeNotAllowed(scheme.to_string()));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(EgressPolicyError::UserinfoNotAllowed);
        }
        let host = url
            .host_str()
            .ok_or_else(|| EgressPolicyError::InvalidUrl("missing host".to_string()))?;
        let port = url.port_or_known_default().ok_or_else(|| {
            EgressPolicyError::InvalidUrl("missing default port for scheme".to_string())
        })?;
        self.check_host(host, Some(port))?;

        if scheme == "http" && require_https_unless_allowed_lan {
            if !self.allow_private_http && !self.allows_loopback() {
                return Err(EgressPolicyError::HttpsRequired);
            }
            let cleaned = normalize_lookup_key(host);
            if (cleaned == "localhost"
                || cleaned.ends_with(".localhost")
                || parse_obfuscated_ip(&cleaned).is_some())
                && !self.is_host_allowed_plaintext_http(host)
            {
                return Err(EgressPolicyError::HttpsRequired);
            }
        }

        let addrs = self.resolve_socket_addrs(host, port).await?;
        if scheme == "http" && require_https_unless_allowed_lan {
            for addr in &addrs {
                if !self.is_ip_allowed_plaintext_http(addr.ip()) {
                    return Err(EgressPolicyError::HttpsRequired);
                }
            }
        }
        Ok(addrs)
    }

    /// Pin pre-validated `SocketAddr`s into `PolicyDnsResolver` for the
    /// duration of `fut` so `reqwest` connects using the single validated DNS
    /// result without a second unpinned lookup.
    pub async fn scope_pinned_dns<F, T>(&self, host: &str, addrs: Vec<SocketAddr>, fut: F) -> T
    where
        F: Future<Output = T>,
    {
        PINNED_DNS_OVERRIDE
            .scope((normalize_lookup_key(host), addrs), fut)
            .await
    }

    /// Resolve a hostname or IP literal to validated `SocketAddr`s, rejecting
    /// mixed or malicious DNS responses (fail-closed).
    pub async fn resolve_socket_addrs(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, EgressPolicyError> {
        self.check_host(host, Some(port))?;
        let cleaned = normalize_idna_host(
            host.trim()
                .trim_matches(|c| matches!(c, '[' | ']' | '\u{FF3B}' | '\u{FF3D}')),
        );
        let cleaned = cleaned.trim().trim_matches(|c| matches!(c, '[' | ']'));
        if let Some(ip) = parse_obfuscated_ip(cleaned) {
            self.check_ip(ip, Some(port))?;
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        let resolved: Vec<SocketAddr> = if let Some(lookup) = &self.custom_lookup {
            lookup(cleaned, port)
                .await
                .map_err(|e| EgressPolicyError::DnsResolutionFailed(e.to_string()))?
        } else {
            tokio::net::lookup_host((cleaned, port))
                .await
                .map_err(|e| EgressPolicyError::DnsResolutionFailed(e.to_string()))?
                .collect()
        };

        if resolved.is_empty() {
            return Err(EgressPolicyError::DnsResolutionFailed(
                "DNS returned no addresses".to_string(),
            ));
        }

        let mut verified = Vec::with_capacity(resolved.len());
        for addr in resolved {
            let ip = addr.ip();
            let canon = canonicalize_ip(ip);
            // Fail closed if ANY DNS answer points at metadata/link-local/unspecified/etc.
            if is_always_blocked_ip(ip) || is_always_blocked_ip(canon) {
                return Err(EgressPolicyError::BlockedIp(ip));
            }
            self.check_ip(ip, Some(port))?;
            verified.push(SocketAddr::new(ip, port));
        }
        Ok(verified)
    }

    pub fn build_http_client(
        &self,
        timeout: Option<Duration>,
        connect_timeout: Option<Duration>,
    ) -> Result<reqwest::Client, reqwest::Error> {
        let pqc = crate::egress::global_client_factory().post_quantum_key_exchange();
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(connect_timeout.unwrap_or(crate::egress::DEFAULT_CONNECT_TIMEOUT))
            .pool_idle_timeout(Some(Duration::from_secs(30)))
            .http2_keep_alive_interval(Some(Duration::from_secs(15)))
            .http2_keep_alive_timeout(Duration::from_secs(10))
            .http2_keep_alive_while_idle(true)
            .dns_resolver(Arc::new(PolicyDnsResolver::new(self.clone())));
        let tls_config = match crate::tls::build_client_config(
            pqc,
            true,
            &[],
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ) {
            Ok(tls_config) => tls_config,
            Err(err) => {
                // Fail closed (R4-17 / R20-I-01) by propagating Err without panicking.
                tracing::error!(
                    "refusing to build EgressPolicy HTTP client after TLS configuration error: {err}"
                );
                return Err(fail_closed_reqwest_error());
            }
        };
        builder = builder.use_preconfigured_tls(tls_config);
        if let Some(proxy_url) = crate::egress::global_client_factory().egress_proxy() {
            if let Err(err) = crate::egress::validate_egress_proxy_url_with_listener(
                &proxy_url,
                crate::egress::self_listener(),
            ) {
                // Fail closed (R21-03) by propagating Err without panicking.
                tracing::error!(
                    "refusing to build EgressPolicy HTTP client with invalid egress_proxy: {err}"
                );
                return Err(fail_closed_reqwest_error());
            }
            let proxy = reqwest::Proxy::all(&proxy_url)?;
            builder = builder.proxy(proxy);
        }
        if let Some(t) = timeout {
            builder = builder.timeout(t);
        }
        builder.build()
    }
}

/// DNS resolver plugged into `reqwest::ClientBuilder::dns_resolver`. Ensures
/// reqwest only ever connects to IPs that passed `EgressPolicy` during this
/// exact lookup, preventing DNS rebinding TOCTOU.
#[derive(Clone, Debug)]
pub struct PolicyDnsResolver {
    policy: EgressPolicy,
}

impl PolicyDnsResolver {
    pub fn new(policy: EgressPolicy) -> Self {
        Self { policy }
    }
}

impl Resolve for PolicyDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let host_key = normalize_lookup_key(&host);
        if let Ok(Some(pinned)) = PINNED_DNS_OVERRIDE.try_with(|(target, addrs)| {
            if *target == host_key {
                Some(addrs.clone())
            } else {
                None
            }
        }) {
            return Box::pin(async move {
                let iter: Addrs = Box::new(pinned.into_iter());
                Ok(iter)
            });
        }
        let policy = self.policy.clone();
        Box::pin(async move {
            let addrs = policy.resolve_socket_addrs(&host, 0).await.map_err(|e| {
                Box::new(io::Error::new(io::ErrorKind::PermissionDenied, e))
                    as Box<dyn std::error::Error + Send + Sync>
            })?;
            // Without scoped port validation, refuse loopback or bound listener
            // destinations whenever a local listener is protected against self-SSRF.
            if (!policy.blocked_local_ports.is_empty()
                && addrs
                    .iter()
                    .any(|addr| canonicalize_ip(addr.ip()).is_loopback()))
                || addrs.iter().any(|addr| {
                    let target = canonicalize_ip(addr.ip());
                    policy
                        .blocked_local_addrs
                        .iter()
                        .any(|bound| target == canonicalize_ip(bound.ip()))
                })
            {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "unscoped DNS resolution targeting protected local listener refused",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Config-validation helper usable before a full runtime `EgressPolicy` is
/// constructed: rejects bad schemes, userinfo, and unconditionally blocked
/// SSRF hosts/IPs regardless of CIDR allowlist.
pub fn validate_configured_http_url_syntax(url_str: &str) -> Result<Url, String> {
    let trimmed = url_str.trim();
    if trimmed.is_empty() {
        return Err("URL must not be empty".to_string());
    }
    let url = Url::parse(trimmed).map_err(|e| format!("invalid URL: {e}"))?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(format!("URL scheme must be http or https, got '{scheme}'"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("URL must not contain userinfo credentials".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "URL must contain a host".to_string())?;
    let cleaned = normalize_idna_host(host)
        .trim()
        .trim_matches(|c| matches!(c, '[' | ']'))
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cleaned.is_empty() {
        return Err("URL host must not be empty".to_string());
    }
    if is_blocked_metadata_hostname(&cleaned) {
        return Err("URL references a blocked cloud metadata host".to_string());
    }
    if let Some(ip) = parse_obfuscated_ip(&cleaned) {
        let canon = canonicalize_ip(ip);
        if is_always_blocked_ip(ip) || is_always_blocked_ip(canon) {
            return Err("URL targets a blocked reserved, link-local, or metadata IP".to_string());
        }
    }
    Ok(url)
}

/// Parse `host:port` or `[ipv6]:port` host-port specifications strictly.
pub fn parse_host_port(value: &str) -> Option<(String, u16)> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        let host = host.trim();
        let port = port_part.trim().parse::<u16>().ok()?;
        if host.is_empty() || port == 0 {
            return None;
        }
        return Some((host.to_string(), port));
    }
    let (host, port_part) = trimmed.split_once(':')?;
    // Reject ambiguous bare multi-colon strings (e.g. unbracketed IPv6).
    if port_part.contains(':') {
        return None;
    }
    let host = host.trim();
    let port = port_part.trim().parse::<u16>().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

pub fn validate_host_syntax(host: &str) -> Result<(), String> {
    let cleaned = normalize_idna_host(host)
        .trim()
        .trim_matches(|c| matches!(c, '[' | ']'))
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cleaned.is_empty() {
        return Err("host must not be empty".to_string());
    }
    if is_blocked_metadata_hostname(&cleaned) {
        return Err("host references a blocked cloud metadata target".to_string());
    }
    if let Some(ip) = parse_obfuscated_ip(&cleaned) {
        let canon = canonicalize_ip(ip);
        if is_always_blocked_ip(ip) || is_always_blocked_ip(canon) {
            return Err("host targets a blocked reserved, link-local, or metadata IP".to_string());
        }
    }
    Ok(())
}

pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => ipv6_embedded_ipv4(v6).map_or(IpAddr::V6(v6), IpAddr::V4),
    }
}

pub fn ipv6_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    match crate::egress::canonicalize_ip(IpAddr::V6(v6)) {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}

pub fn is_always_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_always_blocked_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(embedded) = ipv6_embedded_ipv4(v6)
                && is_always_blocked_ipv4(embedded)
            {
                return true;
            }
            const AWS_IMDS_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
            if v6 == AWS_IMDS_V6 {
                return true;
            }
            let seg = v6.segments();
            v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xffc0) == 0xfe80 // unicast link-local fe80::/10
                || (seg[0] & 0xffc0) == 0xfec0 // deprecated site-local fec0::/10
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation 2001:db8::/32
                || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001) // RFC 8215 NAT64 local-use 64:ff9b:1::/48
                || (seg[0] == 0x0064
                    && seg[1] == 0xff9b
                    && seg[2] == 0
                    && seg[3] == 0
                    && seg[4] == 0
                    && seg[5] == 0) // RFC 6052 NAT64 well-known 64:ff9b::/96
        }
    }
}

pub fn is_always_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_unspecified() // 0.0.0.0/8 (whole /8!)
        || o[0] == 0
        || ip.is_link_local() // 169.254.0.0/16 (AWS/GCP/Azure IMDS + ECS)
        || ip.is_multicast() // 224.0.0.0/4
        || ip.is_broadcast() // 255.255.255.255
        || o[0] >= 240 // 240.0.0.0/4 reserved
        || o == [168, 63, 129, 16] // Azure wireserver / IMDS
        || o == [100, 100, 100, 200] // Alibaba Cloud metadata
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1 192.0.2.0/24
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2 198.51.100.0/24
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3 203.0.113.0/24
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // Benchmarking 198.18.0.0/15
}

pub fn is_private_or_cgnat_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private() // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00, // ULA fc00::/7
    }
}

pub fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    let canon = canonicalize_ip(ip);
    canon.is_loopback() || is_private_or_cgnat_ip(canon)
}

fn is_blocked_metadata_hostname(lower_no_dot: &str) -> bool {
    crate::egress::is_imds_hostname(lower_no_dot)
        || matches!(lower_no_dot, "metadata" | "instance-data")
}

fn normalize_idna_host(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\u{3002}' | '\u{FF0E}' | '\u{FF61}' => '.',
            '\u{FF01}'..='\u{FF5E}' => ((c as u32 - 0xFEE0) as u8) as char,
            other => other,
        })
        .collect()
}

pub fn parse_obfuscated_ip(host: &str) -> Option<IpAddr> {
    let no_zone = host.split('%').next().unwrap_or(host);
    if let Ok(v6) = no_zone.parse::<Ipv6Addr>() {
        return Some(IpAddr::V6(v6));
    }
    parse_inet_aton_ipv4(no_zone).map(IpAddr::V4)
}

fn parse_inet_aton_part(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    if part.starts_with('0') && part.len() > 1 {
        if !part.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        return u64::from_str_radix(&part[1..], 8).ok();
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

fn parse_inet_aton_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut values = [0u64; 4];
    for (idx, part) in parts.iter().enumerate() {
        values[idx] = parse_inet_aton_part(part)?;
    }
    let packed = match parts.len() {
        1 => u32::try_from(values[0]).ok()?,
        2 => {
            if values[0] > 0xFF || values[1] > 0x00FF_FFFF {
                return None;
            }
            ((values[0] << 24) | values[1]) as u32
        }
        3 => {
            if values[0] > 0xFF || values[1] > 0xFF || values[2] > 0xFFFF {
                return None;
            }
            ((values[0] << 24) | (values[1] << 16) | values[2]) as u32
        }
        4 => {
            if values.iter().any(|&v| v > 0xFF) {
                return None;
            }
            ((values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]) as u32
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(packed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_and_blocks_ssrf_wrappers() {
        let policy = EgressPolicy::with_allowed_cidrs(
            vec![
                "10.0.0.0/8".parse().unwrap(),
                "192.168.0.0/16".parse().unwrap(),
            ],
            true,
            true,
        );
        // Even with broad RFC1918 + loopback opt-in, metadata & link-local wrappers MUST block.
        for blocked in [
            "169.254.169.254",
            "169.254.170.2",
            "168.63.129.16",
            "100.100.100.200",
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
            "::169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b::8.8.8.8",
            "64:ff9b:1::169.254.169.254",
            "64:ff9b:1::10.1.2.3",
            "64:ff9b:1::8.8.8.8",
            "64:ff9b:1:a9fe:a9fe::",
            "64:ff9b:1:a9fe:a9fe::808:808",
            "64:ff9b:1:0:1::8.8.8.8",
            "64:ff9b:1:abcd:1234:5678:169.254.169.254",
            "2002:a9fe:a9fe::1",
            "fe80::1",
            "fd00:ec2::254",
            "224.0.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                policy.check_ip(ip, None).is_err(),
                "{blocked} must always be blocked"
            );
        }

        assert!(policy.check_ip("10.1.2.3".parse().unwrap(), None).is_ok());
        assert!(
            policy
                .check_ip("172.16.0.5".parse().unwrap(), None)
                .is_err()
        );
        assert!(policy.check_host("metadata.azure.internal", None).is_err());
        assert!(policy.check_host("METADATA.AZURE.INTERNAL.", None).is_err());
    }

    #[test]
    fn self_port_blocked_on_loopback() {
        let policy = EgressPolicy::loopback_for_test().with_blocked_local_port(3758);
        assert!(matches!(
            policy.check_ip("127.0.0.1".parse().unwrap(), Some(3758)),
            Err(EgressPolicyError::SelfPortBlocked(3758))
        ));
        assert!(
            policy
                .check_ip("127.0.0.1".parse().unwrap(), Some(8080))
                .is_ok()
        );
    }

    #[test]
    fn self_listener_blocks_bound_lan_and_public_ip_on_matching_port() {
        let lan_policy =
            EgressPolicy::with_allowed_cidrs(vec!["192.168.1.0/24".parse().unwrap()], false, true)
                .with_blocked_local_addr("192.168.1.50:3758".parse().unwrap());
        assert!(matches!(
            lan_policy.check_ip("192.168.1.50".parse().unwrap(), Some(3758)),
            Err(EgressPolicyError::SelfPortBlocked(3758))
        ));
        assert!(matches!(
            lan_policy.check_ip("::ffff:192.168.1.50".parse().unwrap(), Some(3758)),
            Err(EgressPolicyError::SelfPortBlocked(3758))
        ));
        assert!(
            lan_policy
                .check_ip("192.168.1.50".parse().unwrap(), Some(11434))
                .is_ok()
        );
        assert!(
            lan_policy
                .check_ip("192.168.1.51".parse().unwrap(), Some(3758))
                .is_ok()
        );

        let public_policy = EgressPolicy::strict_public()
            .with_blocked_local_addr("93.184.216.34:3758".parse().unwrap());
        assert!(matches!(
            public_policy.check_ip("93.184.216.34".parse().unwrap(), Some(3758)),
            Err(EgressPolicyError::SelfPortBlocked(3758))
        ));
        assert!(
            public_policy
                .check_ip("93.184.216.34".parse().unwrap(), Some(443))
                .is_ok()
        );
        assert!(
            public_policy
                .check_ip("93.184.216.35".parse().unwrap(), Some(3758))
                .is_ok()
        );
    }

    #[test]
    fn parse_host_port_handles_v4_and_bracketed_v6() {
        assert_eq!(
            parse_host_port("127.0.0.1:514"),
            Some(("127.0.0.1".into(), 514))
        );
        assert_eq!(parse_host_port("[::1]:514"), Some(("::1".into(), 514)));
        assert_eq!(parse_host_port("::1"), None);
        assert_eq!(parse_host_port("host:0"), None);
    }

    #[tokio::test]
    async fn allow_private_http_flag_gates_plaintext_http_for_cidr_ips_and_resolved_hosts() {
        let https_only_lan =
            EgressPolicy::with_allowed_cidrs(vec!["10.0.0.0/8".parse().unwrap()], false, false)
                .with_lookup(Arc::new(|_host, port| {
                    Box::pin(async move {
                        Ok(vec![SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                            port,
                        )])
                    })
                }));

        let http_ip = Url::parse("http://10.0.0.5/hook").unwrap();
        let https_ip = Url::parse("https://10.0.0.5/hook").unwrap();
        let http_host = Url::parse("http://internal.example.test/hook").unwrap();

        assert!(matches!(
            https_only_lan.check_url(&http_ip, true),
            Err(EgressPolicyError::HttpsRequired)
        ));
        assert!(matches!(
            https_only_lan.resolve_http_url(&http_ip, true).await,
            Err(EgressPolicyError::HttpsRequired)
        ));
        assert!(matches!(
            https_only_lan.resolve_http_url(&http_host, true).await,
            Err(EgressPolicyError::HttpsRequired)
        ));
        assert!(https_only_lan.check_url(&https_ip, true).is_ok());
        assert!(
            https_only_lan
                .resolve_http_url(&https_ip, true)
                .await
                .is_ok()
        );

        let http_allowed_lan =
            EgressPolicy::with_allowed_cidrs(vec!["10.0.0.0/8".parse().unwrap()], false, true)
                .with_lookup(Arc::new(|host, port| {
                    let h = host.to_string();
                    Box::pin(async move {
                        let ip = if h.starts_with("public") {
                            Ipv4Addr::new(93, 184, 216, 34)
                        } else {
                            Ipv4Addr::new(10, 0, 0, 5)
                        };
                        Ok(vec![SocketAddr::new(IpAddr::V4(ip), port)])
                    })
                }));
        assert!(http_allowed_lan.check_url(&http_ip, true).is_ok());
        assert!(
            http_allowed_lan
                .resolve_http_url(&http_ip, true)
                .await
                .is_ok()
        );
        assert!(
            http_allowed_lan
                .resolve_http_url(&http_host, true)
                .await
                .is_ok()
        );
        // Host resolving to a public IP must still reject plaintext HTTP.
        let public_http = Url::parse("http://public.example.test/hook").unwrap();
        assert!(matches!(
            http_allowed_lan.resolve_http_url(&public_http, true).await,
            Err(EgressPolicyError::HttpsRequired)
        ));
    }

    #[tokio::test]
    async fn self_port_blocked_and_single_lookup_pinned_for_dns_hostname() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let allowed_port = listener.local_addr().unwrap().port();
        let blocked_port = if allowed_port == 3758 { 3759 } else { 3758 };
        let lookups = Arc::new(AtomicUsize::new(0));
        let lookups_clone = lookups.clone();
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });

        let policy = EgressPolicy::loopback_for_test()
            .with_blocked_local_port(blocked_port)
            .with_lookup(Arc::new(move |_host, port| {
                let n = lookups_clone.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    if n == 0 {
                        Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)])
                    } else {
                        // A second DNS lookup would indicate TOCTOU/unpinned re-resolve.
                        Ok(vec![SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                            port,
                        )])
                    }
                })
            }));

        let blocked_url =
            Url::parse(&format!("http://alias.example.test:{blocked_port}/admin")).unwrap();
        assert!(matches!(
            policy.resolve_http_url(&blocked_url, false).await,
            Err(EgressPolicyError::SelfPortBlocked(p)) if p == blocked_port
        ));

        lookups.store(0, Ordering::SeqCst);
        let ok_url = Url::parse(&format!("http://alias.example.test:{allowed_port}/ok")).unwrap();
        let client = policy.build_http_client(None, None).unwrap();
        assert!(fail_closed_reqwest_error().is_builder());
        let addrs = policy.resolve_http_url(&ok_url, true).await.unwrap();
        let resp = policy
            .scope_pinned_dns("alias.example.test", addrs, client.get(ok_url).send())
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(lookups.load(Ordering::SeqCst), 1);
        server.abort();
    }
}
